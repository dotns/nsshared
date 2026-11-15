//! Clientless public route ownership; signatures and retained history stay external.

use crate::{
    account::{
        MAX_BYTES, MAX_IDENTITIES,
        codec::{bounded, identity, reader, token},
        edge::{EdgeProtocol, PublicEdge},
        limits::MAX_TEXT_BYTES,
        publication::{
            MAX_SOURCE_BYTES, PublicationChannel, PublicationContent, PublicationOutcome,
            SourceBinding,
        },
        usage::{UsageError, report::field},
    },
    service::{ServiceRef, domain_digest},
};
use nsshared_codec::cbor::{CborReader, CborWriter};
use nsshared_identity::{keys::IdentityKey, realm::RealmId};

pub use crate::account::domains::PUBLIC_INGRESS_ROUTE_DOMAIN;

/// Immutable public payer; neither identifier names a personal Account or visitor.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PublicIngressPayer {
    /// Historically captured owning Organization ULID bytes.
    pub organization: [u8; 16],
    /// Debited route/resource Network.
    pub network: RealmId,
}
impl PublicIngressPayer {
    pub(in crate::account) fn write(&self, out: &mut CborWriter) -> Result<(), UsageError> {
        field(self.organization != [0; 16] && self.network.as_bytes() != &[0; 16])?;
        out.array(2)
            .bytes(&self.organization)
            .bytes(self.network.as_bytes());
        Ok(())
    }
    pub(in crate::account) fn read(input: &mut CborReader<'_>) -> Result<Self, UsageError> {
        input.array(2)?;
        Ok(Self {
            organization: input.fixed_bytes()?,
            network: RealmId::from_bytes(input.fixed_bytes()?),
        })
    }
}

/// Nonzero NSD-issued route billing lifetime, independent of every other counter.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PublicIngressBillingIncarnation(pub [u8; 16]);

pub(in crate::account) fn protocol(input: &mut CborReader<'_>) -> Result<EdgeProtocol, UsageError> {
    match input.uint()? {
        0 => Ok(EdgeProtocol::Http),
        6 => Ok(EdgeProtocol::Tcp),
        17 => Ok(EdgeProtocol::Udp),
        _ => Err(UsageError::Field),
    }
}

/// Complete immutable attribution retained before publication; grants no traffic permission.
/// Publication versions, expiry refreshes and request/visitor identities are absent.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PublicIngressBillingBinding {
    /// Exact authenticated source lifetime and enclosing authority scope.
    pub source: SourceBinding,
    /// Full M6 resource identity, never a VIP or Snapshot digest.
    pub resource: ServiceRef,
    /// Route's original owning Network.
    pub route_network: RealmId,
    /// Contribution-local route identifier.
    pub route_id: String,
    /// Original public serving protocol.
    pub protocol: EdgeProtocol,
    /// Full reporting gateway identity.
    pub gateway: IdentityKey,
    /// Full publishing Node identity.
    pub backend: IdentityKey,
    /// Domain-separated commitment of the complete canonical route and source lifetime.
    pub route_commitment: [u8; 32],
    /// Immutable NSD-issued billing lifetime.
    pub incarnation: PublicIngressBillingIncarnation,
    /// Original Network and commercial Organization.
    pub payer: PublicIngressPayer,
}
impl PublicIngressBillingBinding {
    fn key(&self) -> (&[u8; 16], &str, EdgeProtocol) {
        (self.route_network.as_bytes(), &self.route_id, self.protocol)
    }
    pub(in crate::account) fn write(&self, out: &mut CborWriter) -> Result<(), UsageError> {
        token(&self.route_id)?;
        field(
            self.incarnation.0 != [0; 16]
                && self.gateway == self.source.recipient
                && self.payer.network == self.route_network
                && self.resource.network_id == *self.route_network.as_bytes(),
        )?;
        out.array(10)
            .bytes(&self.source.canonical().map_err(|_| UsageError::Field)?)
            .bytes(&self.resource.canonical().map_err(|_| UsageError::Field)?)
            .bytes(self.route_network.as_bytes())
            .text(&self.route_id)
            .uint(self.protocol as u64)
            .bytes(self.gateway.as_bytes())
            .bytes(self.backend.as_bytes())
            .bytes(&self.route_commitment)
            .bytes(&self.incarnation.0);
        self.payer.write(out)
    }
    pub(in crate::account) fn read(input: &mut CborReader<'_>) -> Result<Self, UsageError> {
        input.array(10)?;
        Ok(Self {
            source: SourceBinding::decode(input.bytes_up_to(MAX_SOURCE_BYTES)?)
                .map_err(|_| UsageError::Field)?,
            resource: ServiceRef::decode(input.bytes_up_to(MAX_BYTES)?)
                .map_err(|_| UsageError::Field)?,
            route_network: RealmId::from_bytes(input.fixed_bytes()?),
            route_id: input.text_up_to(MAX_TEXT_BYTES)?.to_owned(),
            protocol: protocol(input)?,
            gateway: identity(input)?,
            backend: identity(input)?,
            route_commitment: input.fixed_bytes()?,
            incarnation: PublicIngressBillingIncarnation(input.fixed_bytes()?),
            payer: PublicIngressPayer::read(input)?,
        })
    }
    /// Encodes original attribution without changing history or signing it.
    /// # Errors
    /// Refuses invalid source, payer, route/resource Network, lifetime or bounds.
    pub fn canonical(&self) -> Result<Vec<u8>, UsageError> {
        let mut out = CborWriter::default();
        self.write(&mut out)?;
        Ok(bounded(out.into_bytes())?)
    }
    /// Decodes an exact immutable attribution record; establishes no authority.
    /// # Errors
    /// Refuses malformed, extended, noncanonical or inconsistent attribution.
    pub fn decode(bytes: &[u8]) -> Result<Self, UsageError> {
        let mut input = CborReader::new(bytes, MAX_BYTES)?;
        let value = Self::read(&mut input)?;
        input.finish()?;
        value.canonical()?;
        Ok(value)
    }
    /// Verifies exact immutable history for an already known billing incarnation.
    /// Pure publication refreshes reuse the same binding; retired IDs never become new IDs.
    /// # Errors
    /// Refuses a different incarnation or any changed source, resource, payer or route fact.
    pub fn validate_lifetime(&self, historical: &Self) -> Result<(), UsageError> {
        self.canonical()?;
        historical.canonical()?;
        if self != historical {
            return Err(UsageError::HistoricalBinding);
        }
        Ok(())
    }

    /// Independently joins live route facts and source to retained original attribution.
    /// A billing publication alone never authorizes serving; expiry/fencing stay external.
    /// # Errors
    /// Refuses any source, route, resource, backend, gateway or commitment mismatch.
    pub fn validate_route(
        &self,
        source: &SourceBinding,
        edge: &PublicEdge,
    ) -> Result<(), UsageError> {
        self.canonical()?;
        field(&self.source == source)?;
        let route = edge
            .realms
            .iter()
            .filter(|r| r.realm == self.route_network)
            .flat_map(|r| &r.routes)
            .find(|r| r.id == self.route_id && r.protocol == self.protocol)
            .ok_or(UsageError::Scope)?;
        field(route.service == self.resource && route.backend == Some(self.backend))?;
        field(
            self.route_commitment
                == public_ingress_route_commitment(
                    source,
                    edge,
                    self.route_network,
                    &self.route_id,
                    self.protocol,
                )?,
        )
    }
}

/// Computes SHA-256(domain || zero || canonical [1, source_bytes, Network, route_bytes]).
/// Route bytes include every existing route field; envelope version/expiry are absent.
/// # Errors
/// Refuses malformed route sets, mismatched source scope, missing route or Network.
pub fn public_ingress_route_commitment(
    source: &SourceBinding,
    edge: &PublicEdge,
    route_network: RealmId,
    route_id: &str,
    protocol: EdgeProtocol,
) -> Result<[u8; 32], UsageError> {
    edge.canonical()?;
    field(source.served_realm == edge.served_realm && source.scope == edge.scope)?;
    let route = edge
        .realms
        .iter()
        .filter(|r| r.realm == route_network)
        .flat_map(|r| &r.routes)
        .find(|r| r.id == route_id && r.protocol == protocol)
        .ok_or(UsageError::Scope)?;
    field(route.service.network_id == *route_network.as_bytes() && route.backend.is_some())?;
    let mut facts = CborWriter::default();
    route.write(&mut facts)?;
    let mut out = CborWriter::default();
    out.array(4)
        .uint(1)
        .bytes(&source.canonical().map_err(|_| UsageError::Field)?)
        .bytes(route_network.as_bytes())
        .bytes(&facts.into_bytes());
    Ok(domain_digest(
        PUBLIC_INGRESS_ROUTE_DOMAIN,
        &bounded(out.into_bytes())?,
    ))
}

/// Family-7 complete billing set in one exact source-qualified publication scope.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PublicIngressBillingPublication {
    /// Independently trusted NSD signing identity.
    pub issuer: IdentityKey,
    /// Exact gateway recipient.
    pub recipient: IdentityKey,
    /// Positive publication version; refreshes do not change immutable bindings.
    pub revision: u64,
    /// Strictly ordered by route Network bytes, route id bytes, then protocol; empty withdraws.
    pub bindings: Vec<PublicIngressBillingBinding>,
}
impl PublicIngressBillingPublication {
    /// Encodes a complete set, with no effect on current serving or retained history.
    /// # Errors
    /// Refuses ambiguous routes/lifetimes, mixed sources, issuer/recipient mismatches or bounds.
    pub fn canonical(&self) -> Result<Vec<u8>, UsageError> {
        field(
            self.revision > 0
                && self.bindings.len() <= MAX_IDENTITIES
                && self.bindings.windows(2).all(|w| w[0].key() < w[1].key()),
        )?;
        let mut ids = std::collections::BTreeSet::new();
        let mut out = CborWriter::default();
        out.array(6)
            .uint(1)
            .uint(7)
            .bytes(self.issuer.as_bytes())
            .bytes(self.recipient.as_bytes())
            .uint(self.revision)
            .array(self.bindings.len());
        for binding in &self.bindings {
            field(
                binding.source.nsd == self.issuer
                    && binding.gateway == self.recipient
                    && self
                        .bindings
                        .first()
                        .is_some_and(|first| first.source == binding.source)
                    && ids.insert(binding.incarnation.0),
            )?;
            binding.write(&mut out)?;
        }
        Ok(bounded(out.into_bytes())?)
    }
    /// Decodes one exact complete set; current validity and authority remain external.
    /// # Errors
    /// Refuses malformed fields, noncanonical order, duplicate keys/lifetimes or bounds.
    pub fn decode(bytes: &[u8]) -> Result<Self, UsageError> {
        let mut input = reader(bytes, 6)?;
        field(input.uint()? == 7)?;
        let issuer = identity(&mut input)?;
        let recipient = identity(&mut input)?;
        let revision = input.uint()?;
        let count = input.array_up_to(MAX_IDENTITIES)?;
        let bindings = (0..count)
            .map(|_| PublicIngressBillingBinding::read(&mut input))
            .collect::<Result<_, _>>()?;
        input.finish()?;
        let value = Self {
            issuer,
            recipient,
            revision,
            bindings,
        };
        value.canonical()?;
        Ok(value)
    }
    /// Compares the entire set with the independently authenticated original source.
    /// # Errors
    /// Refuses issuer, recipient or any exact source lifetime disagreement, including empty sets.
    pub fn validate_source(&self, source: &SourceBinding) -> Result<(), UsageError> {
        self.canonical()?;
        source.canonical().map_err(|_| UsageError::Field)?;
        field(
            self.issuer == source.nsd
                && self.recipient == source.recipient
                && self.bindings.iter().all(|b| b.source == *source),
        )
    }
    /// Joins typed payload to signed envelope facts; does not verify signatures itself.
    /// # Errors
    /// Refuses wrong kind/channel/scope/version, incomplete sets, failed fetches or bytes.
    pub fn validate_publication(&self, content: &PublicationContent<'_>) -> Result<(), UsageError> {
        field(
            content.key.family == 7
                && content.key.kind == "public-ingress-billing"
                && content.key.issuer == self.issuer
                && content.key.recipient == self.recipient
                && content.version == self.revision
                && content.channel == PublicationChannel::Stream
                && content.complete
                && content.outcome == PublicationOutcome::Data,
        )?;
        field(self.bindings.iter().all(|b| {
            b.source.served_realm == content.key.served_realm && b.source.scope == content.key.scope
        }))?;
        field(self.canonical()? == content.payload)
    }
}
