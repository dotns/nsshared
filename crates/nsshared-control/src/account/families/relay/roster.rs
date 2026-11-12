use crate::{
    account::AccountError, account::MAX_BYTES, account::MAX_IDENTITIES,
    account::codec::ascending_by, account::codec::bounded, account::codec::identity,
    account::codec::require, account::domains::ROSTER_DOMAIN, account::signing::verify,
};
use nsshared_codec::{cbor::CborReader, cbor::CborWriter};
use nsshared_identity::keys::IdentityKey;
use nsshared_identity::realm::RealmId;
use serde::{
    Deserialize, Deserializer,
    de::{MapAccess, Visitor, value::MapAccessDeserializer},
};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    marker::PhantomData,
    str::FromStr,
};

/// Minimum signed roster lifetime: 24 hours, in milliseconds.
pub const MIN_ROSTER_VALIDITY_MS: u64 = 86_400_000;

/// Roster counter used for publication versions and attribution epochs independently.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct RosterVersion(pub u64);

/// Attribution class published atomically with admission membership.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u64)]
pub enum IdentityClass {
    /// Ordinary membership Node.
    OrdinaryNode,
    /// Gateway acting as an ordinary membership Node.
    GatewayNode,
}

/// Full identity and its inseparable attribution class.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RosterEntry {
    /// Full, validated identity, never NodeId alone.
    pub identity: IdentityKey,
    /// Class used for usage attributed to this attribution epoch.
    pub class: IdentityClass,
    /// Signed Network authorization. Required by schema 3; absent in legacy rosters.
    pub network: Option<RealmId>,
}

/// Identity, class and the start of its current uninterrupted admission.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AdmissionSnapshotEntry {
    /// Full, validated identity, never NodeId alone.
    pub identity: IdentityKey,
    /// Class held throughout this admission.
    pub class: IdentityClass,
    /// Attribution epoch when admission with this class began; removal or reclassification resets it.
    pub admission_since: RosterVersion,
    /// Authorized Network scope in schema 4; absent only in legacy schema 3.
    pub network: Option<RealmId>,
}

/// Validated local JSON schema 3 or 4 content. No file ownership or I/O is implied.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AdmissionSnapshot {
    /// Local JSON schema, 3 or 4 after validation.
    pub schema_version: u8,
    /// Issue time supplied by the controlled-file producer.
    pub issued_at_unix_ms: u64,
    /// Attribution epoch for both membership and classes.
    pub roster_version: RosterVersion,
    /// Complete identity/class/admission-start set; empty withdraws admission.
    pub identities: Vec<AdmissionSnapshotEntry>,
}

// Derived structs also accept positional sequences. Forward map access directly
// so named-field validation sees every key, including duplicates.
pub(in crate::account) struct JsonObject<T>(pub(in crate::account) T);

struct JsonObjectVisitor<T>(PhantomData<T>);

impl<'de, T: Deserialize<'de>> Visitor<'de> for JsonObjectVisitor<T> {
    type Value = JsonObject<T>;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a JSON object")
    }

    fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<Self::Value, A::Error> {
        T::deserialize(MapAccessDeserializer::new(map)).map(JsonObject)
    }
}

impl<'de, T: Deserialize<'de>> Deserialize<'de> for JsonObject<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_map(JsonObjectVisitor(PhantomData))
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct JsonSnapshot {
    schema_version: u8,
    issued_at_unix_ms: u64,
    roster_version: u64,
    identities: Vec<JsonObject<JsonEntry>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct JsonEntry {
    identity: String,
    class: String,
    admission_since: u64,
    network: Option<String>,
}

/// Validates local snapshot bytes, including strict shape, identity and freshness.
/// The caller supplies time and max age and owns the controlled-file trust boundary.
///
/// # Errors
/// Rejects missing/unknown/duplicate fields, invalid keys/classes, duplicate identity/Network pairs,
/// unsupported schemas, zero versions, invalid admission starts, bounds and stale/future times.
pub fn validate_admission_snapshot(
    bytes: &[u8],
    now_ms: u64,
    max_age_ms: u64,
) -> Result<AdmissionSnapshot, AccountError> {
    if bytes.len() > MAX_BYTES {
        return Err(AccountError::Bounds);
    }
    let JsonObject(snapshot): JsonObject<JsonSnapshot> = serde_json::from_slice(bytes)?;
    require(matches!(snapshot.schema_version, 3 | 4) && snapshot.roster_version > 0)?;
    if snapshot.identities.len() > MAX_IDENTITIES {
        return Err(AccountError::Bounds);
    }
    if now_ms
        .checked_sub(snapshot.issued_at_unix_ms)
        .is_none_or(|age| age > max_age_ms)
    {
        return Err(AccountError::Authority);
    }
    let mut seen = BTreeSet::new();
    let mut classes = BTreeMap::new();
    let mut identities = Vec::with_capacity(snapshot.identities.len());
    for JsonObject(entry) in snapshot.identities {
        let identity = IdentityKey::from_str(&entry.identity).map_err(|_| AccountError::Field)?;
        let network = match (snapshot.schema_version, entry.network) {
            (3, None) => None,
            (4, Some(text)) => Some(RealmId::from_str(&text).map_err(|_| AccountError::Field)?),
            _ => return Err(AccountError::Field),
        };
        let class = match entry.class.as_str() {
            "ordinary_node" => IdentityClass::OrdinaryNode,
            "gateway_node" => IdentityClass::GatewayNode,
            _ => return Err(AccountError::Field),
        };
        require(entry.admission_since > 0 && entry.admission_since <= snapshot.roster_version)?;
        require(seen.insert((identity, network)))?;
        require(
            classes
                .insert(identity, (class, entry.admission_since))
                .is_none_or(|previous| previous == (class, entry.admission_since)),
        )?;
        identities.push(AdmissionSnapshotEntry {
            identity,
            class,
            admission_since: RosterVersion(entry.admission_since),
            network,
        });
    }
    Ok(AdmissionSnapshot {
        schema_version: snapshot.schema_version,
        issued_at_unix_ms: snapshot.issued_at_unix_ms,
        roster_version: RosterVersion(snapshot.roster_version),
        identities,
    })
}

/// Complete signed participant roster content, before its signature wrapper.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Roster {
    /// Signed content schema: 1 couples epoch to version; 2 adds epoch; 3 binds Network per identity.
    pub schema_version: u64,
    /// Issuing authority, checked against caller trust during verification.
    pub issuer: IdentityKey,
    /// Independent relay participant receiving admission authority.
    pub recipient: IdentityKey,
    /// Strictly increasing publication version within the issuer/participant scope.
    pub version: RosterVersion,
    /// Positive billing epoch, non-decreasing independently of publication version.
    pub attribution_epoch: RosterVersion,
    /// Issue time in Unix milliseconds.
    pub issued_at_unix_ms: u64,
    /// Exclusive validity deadline; lifetime must be at least 24 hours.
    pub valid_until_unix_ms: u64,
    /// Complete set, sorted by identity and, in schema 3, by Network.
    pub identities: Vec<RosterEntry>,
}

impl Roster {
    pub(super) fn read_header(input: &mut CborReader<'_>) -> Result<Self, AccountError> {
        let arity = input.array_up_to(8)?;
        let schema_version = input.uint()?;
        require(matches!((schema_version, arity), (1, 7) | (2 | 3, 8)))?;
        let issuer = identity(input)?;
        let recipient = identity(input)?;
        let version = RosterVersion(input.uint()?);
        let attribution_epoch = if schema_version == 1 {
            version
        } else {
            RosterVersion(input.uint()?)
        };
        Ok(Self {
            schema_version,
            issuer,
            recipient,
            version,
            attribution_epoch,
            issued_at_unix_ms: input.uint()?,
            valid_until_unix_ms: input.uint()?,
            identities: vec![],
        })
    }

    fn validate(&self) -> Result<(), AccountError> {
        require(self.version.0 > 0 && self.attribution_epoch.0 > 0)?;
        require(match self.schema_version {
            1 => self.attribution_epoch == self.version,
            2 | 3 => true,
            _ => false,
        })?;
        require(
            self.valid_until_unix_ms
                .checked_sub(self.issued_at_unix_ms)
                .is_some_and(|duration| duration >= MIN_ROSTER_VALIDITY_MS),
        )?;
        if self.identities.len() > MAX_IDENTITIES {
            return Err(AccountError::Bounds);
        }
        if self.schema_version == 3 {
            require(self.identities.windows(2).all(|pair| {
                pair[0].identity < pair[1].identity
                    || (pair[0].identity == pair[1].identity
                        && pair[0].class == pair[1].class
                        && pair[0].network < pair[1].network)
            }))?;
        } else {
            require(ascending_by(&self.identities, |value| &value.identity))?;
        }
        require(
            self.identities
                .iter()
                .all(|entry| entry.network.is_some() == (self.schema_version == 3)),
        )
    }

    /// Encodes canonical content for signing with the roster signature domain.
    ///
    /// # Errors
    /// Rejects invalid schema, zero counters, inconsistent legacy epoch, lifetime or ordering.
    pub fn canonical(&self) -> Result<Vec<u8>, AccountError> {
        self.validate()?;
        let mut out = CborWriter::default();
        out.array(if self.schema_version == 1 { 7 } else { 8 })
            .uint(self.schema_version)
            .bytes(self.issuer.as_bytes())
            .bytes(self.recipient.as_bytes())
            .uint(self.version.0);
        if self.schema_version != 1 {
            out.uint(self.attribution_epoch.0);
        }
        out.uint(self.issued_at_unix_ms)
            .uint(self.valid_until_unix_ms)
            .array(self.identities.len());
        for entry in &self.identities {
            out.array(if self.schema_version == 3 { 3 } else { 2 })
                .bytes(entry.identity.as_bytes())
                .uint(entry.class as u64);
            if let Some(network) = entry.network {
                out.bytes(network.as_bytes());
            }
        }
        bounded(out.into_bytes())
    }

    /// Decodes exact canonical roster content without granting trust to its issuer.
    ///
    /// # Errors
    /// Rejects malformed fields, unknown classes, bounds and invalid lifetime/order.
    pub fn decode(bytes: &[u8]) -> Result<Self, AccountError> {
        let mut input = CborReader::new(bytes, MAX_BYTES)?;
        let mut value = Self::read_header(&mut input)?;
        let count = input.array_up_to(MAX_IDENTITIES)?;
        value.identities.reserve(count);
        for _ in 0..count {
            input.array(if value.schema_version == 3 { 3 } else { 2 })?;
            let identity = identity(&mut input)?;
            let class = match input.uint()? {
                0 => IdentityClass::OrdinaryNode,
                1 => IdentityClass::GatewayNode,
                _ => return Err(AccountError::Field),
            };
            let network = if value.schema_version == 3 {
                Some(RealmId::from_bytes(input.fixed_bytes()?))
            } else {
                None
            };
            value.identities.push(RosterEntry {
                identity,
                class,
                network,
            });
        }
        input.finish()?;
        value.validate()?;
        Ok(value)
    }
}

/// Signed carrier. Decoding checks shape; [`Self::verify`] authenticates authority.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SignedRoster {
    /// Canonical roster content, including membership and class in one publication.
    pub content: Roster,
    /// Ed25519 signature over the domain, zero separator and canonical content.
    pub signature: [u8; 64],
}

impl SignedRoster {
    /// Encodes the exact signed carrier, preserving the content's canonical bytes.
    ///
    /// # Errors
    /// Rejects invalid roster content or an oversized carrier.
    pub fn canonical(&self) -> Result<Vec<u8>, AccountError> {
        let content = self.content.canonical()?;
        let mut out = CborWriter::default();
        out.array(2).bytes(&content).bytes(&self.signature);
        bounded(out.into_bytes())
    }

    /// Decodes one carrier; the caller must verify it before installing admission.
    ///
    /// # Errors
    /// Rejects noncanonical bytes, trailing data or invalid roster content.
    pub fn decode(bytes: &[u8]) -> Result<Self, AccountError> {
        let mut input = CborReader::new(bytes, MAX_BYTES)?;
        input.array(2)?;
        let content = Roster::decode(input.bytes_up_to(MAX_BYTES)?)?;
        let signature = input.fixed_bytes()?;
        input.finish()?;
        Ok(Self { content, signature })
    }

    /// Authenticates issuer, recipient, publication and epoch floors, validity and signature.
    /// The caller persists both floors for this exact issuer/recipient scope; zero initializes them.
    ///
    /// # Errors
    /// Rejects invalid content, wrong authority, non-increasing version, decreasing epoch, time or signature.
    pub fn verify(
        &self,
        issuer: IdentityKey,
        recipient: IdentityKey,
        last_version: u64,
        last_attribution_epoch: u64,
        now_ms: u64,
    ) -> Result<(), AccountError> {
        let content = self.content.canonical()?;
        if self.content.issuer != issuer
            || self.content.recipient != recipient
            || self.content.version.0 <= last_version
            || self.content.attribution_epoch.0 < last_attribution_epoch
            || now_ms < self.content.issued_at_unix_ms
            || now_ms >= self.content.valid_until_unix_ms
        {
            return Err(AccountError::Authority);
        }
        verify(issuer, ROSTER_DOMAIN, &content, &self.signature)
            .map_err(|_| AccountError::Signature)
    }
}
