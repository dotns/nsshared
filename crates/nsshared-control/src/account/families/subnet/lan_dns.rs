//! Complete recipient-scoped Subnet LAN DNS authority.

use nsshared_codec::cbor::{CborReader, CborWriter};
use sha2::{Digest as _, Sha256};

use crate::{
    account::{
        MAX_BYTES,
        codec::{
            hostname, read_optional_text, read_reference, write_optional_text, write_reference,
        },
        limits::MAX_HOSTNAME_BYTES,
    },
    service::{Digest, Id, Identity, ServiceRef},
};

use super::{
    MAX_SUBNET_ROUTES, SubnetError, SubnetRoute,
    views::{read_count, validate_identity},
};

/// Capability to receive the separate signed LAN DNS Snapshot.
pub const SUBNET_LAN_DNS_R3_CAPABILITY: &str = "subnet_lan_dns_r3_v1";

/// The exact Subnet resource, publisher, local binding and canonical route.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct SubnetLanDnsRouteRef {
    /// Full route identity, including the NSD and Network.
    pub resource: ServiceRef,
    /// Publisher's authenticated Network identity.
    pub publisher: Identity,
    /// Nonzero generation of the publisher's current binding.
    pub binding_generation: u64,
    /// SHA-256 of the canonical SubnetRoute item.
    pub route_digest: Digest,
}

impl SubnetLanDnsRouteRef {
    /// Constructs a reference to a canonical route and its binding generation.
    ///
    /// # Errors
    /// Refuses invalid Subnet routes and zero generations.
    pub fn from_route(route: &SubnetRoute, binding_generation: u64) -> Result<Self, SubnetError> {
        if binding_generation == 0 {
            return Err(SubnetError::Scope);
        }
        route.validate()?;
        let mut out = CborWriter::default();
        route.write(&mut out)?;
        Ok(Self {
            resource: route.resource,
            publisher: route.provider,
            binding_generation,
            route_digest: Sha256::digest(out.into_bytes()).into(),
        })
    }

    fn validate(self, nsd_id: Id, network_id: Id) -> Result<(), SubnetError> {
        if self.resource.nsd_id != nsd_id
            || self.resource.network_id != network_id
            || self.binding_generation == 0
        {
            return Err(SubnetError::Scope);
        }
        validate_identity(&self.publisher)
    }

    fn write(self, out: &mut CborWriter) -> Result<(), SubnetError> {
        out.array(4);
        write_reference(out, &self.resource)?;
        out.bytes(&self.publisher)
            .uint(self.binding_generation)
            .bytes(&self.route_digest);
        Ok(())
    }

    fn read(input: &mut CborReader<'_>) -> Result<Self, SubnetError> {
        input.array(4)?;
        Ok(Self {
            resource: read_reference(input)?,
            publisher: input.fixed_bytes()?,
            binding_generation: input.uint()?,
            route_digest: input.fixed_bytes()?,
        })
    }
}

/// Names a single admitted mapped route, independent of upstream resolution.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SubnetLanDnsLiteral {
    /// Target route to join with installed Subnet authority.
    pub target: SubnetLanDnsRouteRef,
    /// Canonical DNS suffix in the served Network.
    pub canonical_suffix: String,
    /// Optional locally usable short suffix.
    pub short_suffix: Option<String>,
}

/// Authorization for an ordered source-to-target publisher pair.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SubnetLanDnsPair {
    /// Source publisher's route and binding.
    pub source: SubnetLanDnsRouteRef,
    /// Target publisher's route and binding.
    pub target: SubnetLanDnsRouteRef,
    /// Nonzero Node ACL version.
    pub node_acl_version: u64,
    /// Nonzero Subnet policy generation.
    pub subnet_policy_generation: u64,
    /// Nonzero generation of this exact directed pair.
    pub pair_generation: u64,
}

/// All LAN DNS entries for one recipient and an exact signed route revision.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SubnetLanDnsPublication {
    /// Identity-bound NSD identifier.
    pub nsd_id: Id,
    /// Exact Network identifier, also used by the outer served realm.
    pub network_id: Id,
    /// Full recipient identity, also used by the outer envelope.
    pub recipient: Identity,
    /// Nonzero revision of the associated Subnet routes Snapshot.
    pub routes_version: u64,
    /// Strict order by route reference, canonical suffix, then optional suffix.
    pub literals: Vec<SubnetLanDnsLiteral>,
    /// Strict order by full source and target route references.
    pub directed: Vec<SubnetLanDnsPair>,
}

impl SubnetLanDnsPublication {
    fn validate(&self) -> Result<(), SubnetError> {
        if self.literals.len() > MAX_SUBNET_ROUTES || self.directed.len() > MAX_SUBNET_ROUTES {
            return Err(SubnetError::Bounds);
        }
        if self.routes_version == 0 {
            return Err(SubnetError::Scope);
        }
        validate_identity(&self.recipient)?;
        if !self.literals.windows(2).all(|entries| {
            let [a, b] = entries else {
                unreachable!("window of two entries")
            };
            (&a.target, &a.canonical_suffix, &a.short_suffix)
                < (&b.target, &b.canonical_suffix, &b.short_suffix)
        }) || !self.directed.windows(2).all(|entries| {
            let [a, b] = entries else {
                unreachable!("window of two entries")
            };
            (a.source, a.target) < (b.source, b.target)
        }) {
            return Err(SubnetError::NonCanonicalSet);
        }
        for literal in &self.literals {
            literal.target.validate(self.nsd_id, self.network_id)?;
            hostname(&literal.canonical_suffix)?;
            if let Some(short) = &literal.short_suffix {
                hostname(short)?;
            }
        }
        for pair in &self.directed {
            pair.source.validate(self.nsd_id, self.network_id)?;
            pair.target.validate(self.nsd_id, self.network_id)?;
            if pair.source.resource == pair.target.resource
                || (pair.source.publisher != self.recipient
                    && pair.target.publisher != self.recipient)
                || pair.node_acl_version == 0
                || pair.subnet_policy_generation == 0
                || pair.pair_generation == 0
            {
                return Err(SubnetError::Scope);
            }
        }
        Ok(())
    }

    /// Encodes a complete Snapshot, including an explicit empty withdrawal.
    ///
    /// # Errors
    /// Refuses invalid scope, names, ordering, generations or size.
    pub fn canonical(&self) -> Result<Vec<u8>, SubnetError> {
        self.validate()?;
        let mut out = CborWriter::default();
        out.array(7)
            .uint(1)
            .bytes(&self.nsd_id)
            .bytes(&self.network_id)
            .bytes(&self.recipient)
            .uint(self.routes_version)
            .array(self.literals.len());
        for literal in &self.literals {
            out.array(3);
            literal.target.write(&mut out)?;
            out.text(&literal.canonical_suffix);
            write_optional_text(&mut out, literal.short_suffix.as_deref(), hostname)?;
        }
        out.array(self.directed.len());
        for pair in &self.directed {
            out.array(5);
            pair.source.write(&mut out)?;
            pair.target.write(&mut out)?;
            out.uint(pair.node_acl_version)
                .uint(pair.subnet_policy_generation)
                .uint(pair.pair_generation);
        }
        let bytes = out.into_bytes();
        if bytes.len() > MAX_BYTES {
            return Err(SubnetError::Bounds);
        }
        Ok(bytes)
    }

    /// Decodes only a complete canonical LAN DNS v1 Snapshot.
    ///
    /// # Errors
    /// Refuses malformed CBOR, invalid fields, unknown versions and bounds violations.
    pub fn decode(bytes: &[u8]) -> Result<Self, SubnetError> {
        let mut input = CborReader::new(bytes, MAX_BYTES)?;
        input.array(7)?;
        if input.uint()? != 1 {
            return Err(SubnetError::Schema);
        }
        let nsd_id = input.fixed_bytes()?;
        let network_id = input.fixed_bytes()?;
        let recipient = input.fixed_bytes()?;
        let routes_version = input.uint()?;
        let count = read_count(&mut input, MAX_SUBNET_ROUTES)?;
        let mut literals = Vec::with_capacity(count);
        for _ in 0..count {
            input.array(3)?;
            literals.push(SubnetLanDnsLiteral {
                target: SubnetLanDnsRouteRef::read(&mut input)?,
                canonical_suffix: input.text_up_to(MAX_HOSTNAME_BYTES)?.to_owned(),
                short_suffix: read_optional_text(&mut input, MAX_HOSTNAME_BYTES)?,
            });
        }
        let count = read_count(&mut input, MAX_SUBNET_ROUTES)?;
        let mut directed = Vec::with_capacity(count);
        for _ in 0..count {
            input.array(5)?;
            directed.push(SubnetLanDnsPair {
                source: SubnetLanDnsRouteRef::read(&mut input)?,
                target: SubnetLanDnsRouteRef::read(&mut input)?,
                node_acl_version: input.uint()?,
                subnet_policy_generation: input.uint()?,
                pair_generation: input.uint()?,
            });
        }
        input.finish()?;
        let publication = Self {
            nsd_id,
            network_id,
            recipient,
            routes_version,
            literals,
            directed,
        };
        publication.validate()?;
        Ok(publication)
    }
}
