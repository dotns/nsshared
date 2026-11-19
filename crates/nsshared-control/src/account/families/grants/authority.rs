//! Resource authority: active grant claims, retired incarnations, retirement floor,
//! withdrawal and regrant.

use crate::{
    account::MAX_BYTES, account::MAX_IDENTITIES, account::SCHEMA, account::codec::ascending,
    account::codec::identity, account::grants::grant::GrantDiscriminator,
    account::grants::grant::GrantError, account::grants::grant::GrantPublication,
    account::grants::grant::checked_bytes, account::grants::grant::field,
    account::grants::grant::read_reference, account::grants::grant::unique_tokens,
    account::grants::grant::write_reference, service::ServiceRef,
};

use nsshared_codec::{cbor::CborError, cbor::CborReader, cbor::CborWriter};
use nsshared_identity::keys::IdentityKey;

/// Active client/resource claim, independent of grant content.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct GrantClaim {
    /// Full resource scope.
    pub resource: ServiceRef,
    /// Full client.
    pub client: IdentityKey,
    /// Exact protocol or Exit identity.
    pub discriminator: GrantDiscriminator,
    /// Active lifetime token.
    pub incarnation: [u8; 16],
}

/// Retired token for one resource, across all clients.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct RetiredGrant {
    /// Full resource scope.
    pub resource: ServiceRef,
    /// Irrevocably retired token.
    pub incarnation: [u8; 16],
}

/// Schema carrying a retirement floor.
const FLOOR_SCHEMA: u64 = 2;

/// Caller-owned authority snapshot; validation owns no mutable lifecycle state.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ResourceAuthority {
    /// Payload schema, 1 or 2; a nonzero floor always encodes schema 2.
    pub schema_version: u64,
    /// Authenticated issuer.
    pub issuer: IdentityKey,
    /// Exact provider recipient.
    pub recipient: IdentityKey,
    /// Positive complete replacement revision.
    pub revision: u64,
    /// Retirement floor, compared bytewise; zero in schema 1 and covers no token when zero.
    pub floor: [u8; 16],
    /// Current claims in strict resource/client/discriminator order.
    pub active: Vec<GrantClaim>,
    /// Strictly ordered retirements not covered by the floor.
    pub retired: Vec<RetiredGrant>,
}

impl ResourceAuthority {
    /// Whether a token is retired for a resource: explicitly retired, or covered
    /// by the floor without an active claim on the same resource and token.
    ///
    /// The result is defined for canonical snapshots, such as decoded ones.
    #[must_use]
    pub fn is_retired(&self, resource: &ServiceRef, incarnation: &[u8; 16]) -> bool {
        let retired = RetiredGrant {
            resource: *resource,
            incarnation: *incarnation,
        };
        self.retired.binary_search(&retired).is_ok()
            || (self.covers(incarnation)
                && !self
                    .active
                    .iter()
                    .any(|claim| claim.resource == *resource && claim.incarnation == *incarnation))
    }

    fn covers(&self, incarnation: &[u8; 16]) -> bool {
        self.floor != [0; 16] && *incarnation <= self.floor
    }

    fn encoded_schema(&self) -> Result<u64, GrantError> {
        match self.schema_version {
            SCHEMA if self.floor == [0; 16] => Ok(SCHEMA),
            SCHEMA | FLOOR_SCHEMA => Ok(FLOOR_SCHEMA),
            _ => Err(GrantError::Field),
        }
    }

    /// Joins a service publication to this snapshot's exact active claims.
    ///
    /// # Errors
    /// Refuses invalid input, mismatched authority or any absent client/resource/token.
    pub fn validate_grants(&self, grants: &GrantPublication) -> Result<(), GrantError> {
        self.canonical()?;
        grants.canonical()?;
        if self.issuer != grants.issuer || self.recipient != grants.recipient {
            return Err(GrantError::Scope);
        }
        for grant in &grants.grants {
            if !self.active.contains(&GrantClaim {
                resource: grant.resource,
                client: grant.client,
                incarnation: grant.incarnation.0,
                discriminator: grant.details.discriminator(),
            }) {
                return Err(GrantError::Scope);
            }
        }
        Ok(())
    }

    /// Encodes current claims, the floor and retained retired tokens.
    ///
    /// Writes schema 2 when the floor is nonzero or schema 2 is requested.
    ///
    /// # Errors
    /// Refuses retired claims, floor-covered retirements, invalid schema,
    /// ordering, revision and bounds.
    pub fn canonical(&self) -> Result<Vec<u8>, GrantError> {
        let schema = self.encoded_schema()?;
        field(self.revision > 0)?;
        if self.active.len() > MAX_IDENTITIES || self.retired.len() > MAX_IDENTITIES {
            return Err(GrantError::Bounds);
        }
        if !self.active.windows(2).all(|p| {
            (&p[0].resource, p[0].client, p[0].discriminator)
                < (&p[1].resource, p[1].client, p[1].discriminator)
        }) || !ascending(&self.retired)
            || self.retired.iter().any(|old| self.covers(&old.incarnation))
        {
            return Err(GrantError::Ordering);
        }
        unique_tokens(self.active.iter().map(|c| (&c.resource, c.incarnation)))?;
        let mut out = CborWriter::default();
        out.array(if schema == SCHEMA { 7 } else { 8 })
            .uint(schema)
            .uint(6)
            .bytes(self.issuer.as_bytes())
            .bytes(self.recipient.as_bytes())
            .uint(self.revision);
        if schema == FLOOR_SCHEMA {
            out.bytes(&self.floor);
        }
        out.array(self.active.len());
        for claim in &self.active {
            if self
                .retired
                .binary_search(&RetiredGrant {
                    resource: claim.resource,
                    incarnation: claim.incarnation,
                })
                .is_ok()
            {
                return Err(GrantError::RetiredIncarnation);
            }
            out.array(4);
            write_reference(&claim.resource, &mut out)?;
            out.bytes(claim.client.as_bytes()).bytes(&claim.incarnation);
            claim.discriminator.write(&mut out);
        }
        out.array(self.retired.len());
        for old in &self.retired {
            out.array(2);
            write_reference(&old.resource, &mut out)?;
            out.bytes(&old.incarnation);
        }
        checked_bytes(out)
    }

    /// Decodes a present canonical schema 1 or schema 2 snapshot; schema 1 has a zero floor.
    ///
    /// # Errors
    /// Refuses malformed snapshots, floor-covered retirements and active retired tokens.
    pub fn decode(bytes: &[u8]) -> Result<Self, GrantError> {
        let mut input = CborReader::new(bytes, MAX_BYTES)?;
        let arity = input.array_up_to(8)?;
        let schema_version = input.uint()?;
        let expected = match schema_version {
            SCHEMA => 7,
            FLOOR_SCHEMA => 8,
            _ => return Err(GrantError::Field),
        };
        if arity != expected {
            return Err(CborError::ArrayLength {
                expected: expected as u64,
                actual: arity as u64,
            }
            .into());
        }
        field(input.uint()? == 6)?;
        let issuer = identity(&mut input)?;
        let recipient = identity(&mut input)?;
        let revision = input.uint()?;
        let floor = if schema_version == FLOOR_SCHEMA {
            input.fixed_bytes()?
        } else {
            [0; 16]
        };
        let count = input.array_up_to(MAX_IDENTITIES)?;
        let mut active = Vec::with_capacity(count);
        for _ in 0..count {
            input.array(4)?;
            active.push(GrantClaim {
                resource: read_reference(&mut input)?,
                client: identity(&mut input)?,
                incarnation: input.fixed_bytes()?,
                discriminator: GrantDiscriminator::read(&mut input)?,
            });
        }
        let count = input.array_up_to(MAX_IDENTITIES)?;
        let mut retired = Vec::with_capacity(count);
        for _ in 0..count {
            input.array(2)?;
            retired.push(RetiredGrant {
                resource: read_reference(&mut input)?,
                incarnation: input.fixed_bytes()?,
            });
        }
        input.finish()?;
        let value = Self {
            schema_version,
            issuer,
            recipient,
            revision,
            floor,
            active,
            retired,
        };
        value.canonical()?;
        Ok(value)
    }

    /// Validates a replacement without mutating or persisting either snapshot.
    ///
    /// Schema 1 may be followed by schema 2, never the reverse. The floor never
    /// decreases, every previous retirement stays retired, every removed or
    /// replaced claim is retired explicitly or by the floor, and no new active
    /// claim is covered by the previous floor.
    ///
    /// # Errors
    /// Refuses scope/revision mismatch, a lower floor or schema, lost history,
    /// unretired removed claims and new claims covered by the previous floor.
    pub fn validate_successor(&self, previous: &Self) -> Result<(), GrantError> {
        let schema = self.encoded_schema()?;
        self.canonical()?;
        previous.canonical()?;
        if self.issuer != previous.issuer
            || self.recipient != previous.recipient
            || self.revision <= previous.revision
        {
            return Err(GrantError::Scope);
        }
        if schema < previous.encoded_schema()?
            || self.floor < previous.floor
            || previous
                .retired
                .iter()
                .any(|old| !self.is_retired(&old.resource, &old.incarnation))
        {
            return Err(GrantError::History);
        }
        for old in &previous.active {
            if self.active.iter().any(|claim| {
                claim.resource == old.resource
                    && claim.incarnation == old.incarnation
                    && claim != old
            }) {
                return Err(GrantError::ReusedIncarnation);
            }
            if !self.active.contains(old) && !self.is_retired(&old.resource, &old.incarnation) {
                return Err(GrantError::History);
            }
        }
        if self.active.iter().any(|claim| {
            previous.covers(&claim.incarnation)
                && !previous.active.iter().any(|old| {
                    old.resource == claim.resource && old.incarnation == claim.incarnation
                })
        }) {
            return Err(GrantError::RetiredIncarnation);
        }
        Ok(())
    }
}
