//! Consumer-only admission tags; provider grant details retain the v1 codec.

use nsshared_codec::cbor::{CborReader, CborWriter};
use nsshared_identity::keys::IdentityKey;

use super::{MAX_SUBNET_ROUTES, SubnetError, SubnetPublication, SubnetRoute, SubnetSelection};
use crate::account::{MAX_BYTES, codec::ascending_by};
use crate::service::{Id, Identity};

/// Consumer route payload version, independent of account and grant schemas.
pub const CONSUMER_SUBNET_VERSION: u64 = 2;
/// Runtime format support only; callers must prove current runtime custody.
pub const SUBNET_ROUTES_V2_CAPABILITY: &str = "subnet_routes.v2";

/// Signed admission result, never inferred from route shape or previous data.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u64)]
pub enum SubnetAdmission {
    /// Capture additionally requires a current committed explicit selection.
    SelectionRequired = 0,
    /// NSD admitted an ordinary IPv4 Subnet for capture without Select.
    OrdinaryAutomatic = 1,
}

/// One consumer entry wrapping the unchanged inline eight-field route.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ConsumerSubnetEntry {
    /// Signed admission for this exact route and replacement.
    pub admission: SubnetAdmission,
    /// Existing validated route; this is not provider custody evidence.
    pub route: SubnetRoute,
}

/// Complete consumer-only v2 replacement; decoding alone conveys no authority.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ConsumerSubnetPublicationV2 {
    /// Identity-bound NSD identifier.
    pub nsd_id: Id,
    /// Exact membership Network.
    pub network_id: Id,
    /// Full consumer identity.
    pub recipient: Identity,
    /// Positive revision, equal to the signed envelope version.
    pub revision: u64,
    /// Strictly ordered by full ServiceRef; empty withdraws this collection.
    pub entries: Vec<ConsumerSubnetEntry>,
}

impl ConsumerSubnetPublicationV2 {
    fn validate(&self) -> Result<(), SubnetError> {
        if self.entries.len() > MAX_SUBNET_ROUTES {
            return Err(SubnetError::Bounds);
        }
        IdentityKey::from_bytes(&self.recipient).map_err(|_| SubnetError::Identity)?;
        if self.revision == 0 {
            return Err(SubnetError::Scope);
        }
        if !ascending_by(&self.entries, |entry| &entry.route.resource) {
            return Err(SubnetError::NonCanonicalSet);
        }
        for entry in &self.entries {
            let route = &entry.route;
            if route.resource.nsd_id != self.nsd_id
                || route.resource.network_id != self.network_id
                || route.client != self.recipient
            {
                return Err(SubnetError::Scope);
            }
            route.validate()?;
            if entry.admission == SubnetAdmission::OrdinaryAutomatic
                && (!route.real.address.is_ipv4()
                    || !matches!(&route.selection,
                        SubnetSelection::Explicit(prefixes) if prefixes.as_slice() == [route.real]))
            {
                return Err(SubnetError::InvalidAutomatic);
            }
        }
        Ok(())
    }

    /// Encodes without repairing fields, sorting or deduplicating entries.
    /// # Errors
    /// Refuses invalid routes, automatic selection, scope, order or bounds.
    pub fn canonical(&self) -> Result<Vec<u8>, SubnetError> {
        self.validate()?;
        let mut out = CborWriter::default();
        out.array(7)
            .uint(CONSUMER_SUBNET_VERSION)
            .uint(4)
            .bytes(&self.nsd_id)
            .bytes(&self.network_id)
            .bytes(&self.recipient)
            .uint(self.revision)
            .array(self.entries.len());
        for entry in &self.entries {
            out.array(2).uint(entry.admission as u64);
            entry.route.write(&mut out)?;
        }
        let bytes = out.into_bytes();
        if bytes.len() > MAX_BYTES {
            return Err(SubnetError::Bounds);
        }
        Ok(bytes)
    }

    /// Decodes exactly v2; omitted or unknown tags are never automatic.
    /// # Errors
    /// Refuses noncanonical, malformed, unknown, duplicate or out-of-scope input.
    pub fn decode(bytes: &[u8]) -> Result<Self, SubnetError> {
        let mut input = CborReader::new(bytes, MAX_BYTES)?;
        input.array(7)?;
        if input.uint()? != CONSUMER_SUBNET_VERSION {
            return Err(SubnetError::Schema);
        }
        if input.uint()? != 4 {
            return Err(SubnetError::UnknownFamily);
        }
        let nsd_id = input.fixed_bytes()?;
        let network_id = input.fixed_bytes()?;
        let recipient = input.fixed_bytes()?;
        let revision = input.uint()?;
        let count = super::views::read_count(&mut input, MAX_SUBNET_ROUTES)?;
        let mut entries = Vec::with_capacity(count);
        for _ in 0..count {
            input.array(2)?;
            let admission = match input.uint()? {
                0 => SubnetAdmission::SelectionRequired,
                1 => SubnetAdmission::OrdinaryAutomatic,
                _ => return Err(SubnetError::UnknownAdmission),
            };
            entries.push(ConsumerSubnetEntry {
                admission,
                route: SubnetRoute::read(&mut input)?,
            });
        }
        input.finish()?;
        let value = Self {
            nsd_id,
            network_id,
            recipient,
            revision,
            entries,
        };
        value.validate()?;
        Ok(value)
    }
}

/// Version-preserving consumer decode result; provider grants never use this type.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ConsumerSubnetPublication {
    /// Legacy bytes: every route normalizes to SelectionRequired.
    V1(SubnetPublication),
    /// Explicit per-route signed admission.
    V2(ConsumerSubnetPublicationV2),
}

impl ConsumerSubnetPublication {
    /// Decodes only supported canonical consumer versions, without cached state.
    /// # Errors
    /// Refuses unknown versions and all failures of the selected version's codec.
    pub fn decode(bytes: &[u8]) -> Result<Self, SubnetError> {
        let mut input = CborReader::new(bytes, MAX_BYTES)?;
        input.array(7)?;
        match input.uint()? {
            1 => SubnetPublication::decode(bytes).map(Self::V1),
            CONSUMER_SUBNET_VERSION => ConsumerSubnetPublicationV2::decode(bytes).map(Self::V2),
            _ => Err(SubnetError::Schema),
        }
    }

    /// Returns the exact canonical representation in the received version.
    /// # Errors
    /// Refuses invalid constructed publications, without dropping admission.
    pub fn canonical(&self) -> Result<Vec<u8>, SubnetError> {
        match self {
            Self::V1(value) => value.canonical(),
            Self::V2(value) => value.canonical(),
        }
    }

    /// Identity-bound NSD identifier.
    #[must_use]
    pub fn nsd_id(&self) -> Id {
        match self {
            Self::V1(v) => v.nsd_id,
            Self::V2(v) => v.nsd_id,
        }
    }

    /// Exact membership Network.
    #[must_use]
    pub fn network_id(&self) -> Id {
        match self {
            Self::V1(v) => v.network_id,
            Self::V2(v) => v.network_id,
        }
    }

    /// Full consumer identity.
    #[must_use]
    pub fn recipient(&self) -> Identity {
        match self {
            Self::V1(v) => v.recipient,
            Self::V2(v) => v.recipient,
        }
    }

    /// Positive payload revision.
    #[must_use]
    pub fn revision(&self) -> u64 {
        match self {
            Self::V1(v) => v.revision,
            Self::V2(v) => v.revision,
        }
    }

    /// Iterates exact routes with normalized admission, retaining no prior tags.
    pub fn entries(&self) -> impl Iterator<Item = (SubnetAdmission, &SubnetRoute)> {
        let (v1, v2): (&[SubnetRoute], &[ConsumerSubnetEntry]) = match self {
            Self::V1(value) => (&value.routes, &[]),
            Self::V2(value) => (&[], &value.entries),
        };
        v1.iter()
            .map(|route| (SubnetAdmission::SelectionRequired, route))
            .chain(v2.iter().map(|entry| (entry.admission, &entry.route)))
    }
}
