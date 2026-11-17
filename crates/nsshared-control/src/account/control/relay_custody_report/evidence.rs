//! Pure signed-evidence joins; storage authority and current floors remain external.
use super::*;
use crate::account::{
    codec::ascending,
    publication::{
        PublicationChannel, PublicationDecision, PublicationEvent, PublicationExpectation,
        PublicationOutcome, PublicationScope, decide_publication,
    },
    relay::SignedDirectoryBinding,
};
use nsshared_identity::relay_id::RelayId;

/// Maximum exact matching slots in a report; aggregate bounds also apply.
pub const MAX_RELAY_CUSTODY_BINDINGS: usize = 256;
/// Inclusive bound for one unchanged signed binding witness.
pub const MAX_RELAY_CUSTODY_BINDING_BYTES: usize = 16_384;
/// Inclusive bound for the encoded publication reference and signed binding list.
pub const MAX_RELAY_CUSTODY_DIRECTORY_BYTES: usize = 60_000;

/// Reference to the installed exact signed inner publication and its matching slots.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RelayCustodyDirectory {
    /// Positive version for the exact source/root/Network directory key.
    pub publication_version: u64,
    /// Digest of original signed PublicationEvent bytes, excluding delivery attempts.
    pub publication_digest: [u8; 32],
    /// Every matching eligible slot, strictly ascending by numeric relay ID.
    pub bindings: Vec<SignedDirectoryBinding>,
}
impl RelayCustodyDirectory {
    /// Encode exact existing signed binding bytes without authenticating current floors.
    /// # Errors
    /// Refuses invalid version, duplicate/unsorted slots or component/aggregate bounds.
    pub fn canonical(&self) -> Result<Vec<u8>, ExchangeError> {
        require(self.publication_version > 0)?;
        ensure(
            self.bindings.len() <= MAX_RELAY_CUSTODY_BINDINGS,
            AccountError::Bounds,
        )?;
        require(ascending(
            &self
                .bindings
                .iter()
                .map(|b| b.content.relay_id)
                .collect::<Vec<_>>(),
        ))?;
        let mut out = CborWriter::default();
        out.array(4)
            .uint(1)
            .uint(self.publication_version)
            .bytes(&self.publication_digest)
            .array(self.bindings.len());
        for binding in &self.bindings {
            let bytes = binding.canonical().map_err(|_| AccountError::Field)?;
            ensure(
                bytes.len() <= MAX_RELAY_CUSTODY_BINDING_BYTES,
                AccountError::Bounds,
            )?;
            out.bytes(&bytes);
        }
        let bytes = out.into_bytes();
        ensure(
            bytes.len() <= MAX_RELAY_CUSTODY_DIRECTORY_BYTES,
            AccountError::Bounds,
        )?;
        Ok(bytes)
    }
    /// Decode bounded exact witnesses, without inferring current directory authority.
    /// # Errors
    /// Refuses malformed, noncanonical, unsorted, duplicate or oversized input.
    pub fn decode(bytes: &[u8]) -> Result<Self, ExchangeError> {
        ensure(
            bytes.len() <= MAX_RELAY_CUSTODY_DIRECTORY_BYTES,
            AccountError::Bounds,
        )?;
        let mut input = reader(bytes, 4)?;
        let publication_version = input.uint().map_err(AccountError::from)?;
        let publication_digest = input.fixed_bytes().map_err(AccountError::from)?;
        let count = input
            .array_up_to(MAX_RELAY_CUSTODY_BINDINGS)
            .map_err(AccountError::from)?;
        let mut bindings = Vec::with_capacity(count);
        for _ in 0..count {
            bindings.push(
                SignedDirectoryBinding::decode(
                    input
                        .bytes_up_to(MAX_RELAY_CUSTODY_BINDING_BYTES)
                        .map_err(AccountError::from)?,
                )
                .map_err(|_| AccountError::Field)?,
            );
        }
        input.finish().map_err(AccountError::from)?;
        let value = Self {
            publication_version,
            publication_digest,
            bindings,
        };
        require(value.canonical()? == bytes)?;
        Ok(value)
    }
}

/// Independently resolved matching directory entry; never trust a client mapping.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RelayCustodySlot {
    /// Permanent numeric slot in the exact authoritative directory publication.
    pub relay_id: u16,
    /// Exact advertised canonical endpoint, distinct from the numeric ID.
    pub relay: RelayId,
    /// Independently enrolled participant owning this slot.
    pub participant: IdentityKey,
}

/// Digest original signed inner PublicationEvent bytes, never a delivery wrapper.
#[must_use]
pub fn relay_custody_directory_digest(publication: &[u8]) -> [u8; 32] {
    domain_digest("ns.node.relay.custody.directory.v1", publication)
}

/// Compute the conservative exclusive minimum using checked second-to-ms conversion.
/// # Errors
/// Refuses overflow, zero deadlines or an empty matching-slot set.
pub fn relay_custody_deadline(
    record_expires_seconds: u64,
    publication_expires_seconds: u64,
    binding_deadlines: &[u64],
    explicit_deadline_unix_ms: Option<u64>,
) -> Result<u64, ExchangeError> {
    require(
        !binding_deadlines.is_empty() && binding_deadlines.len() <= MAX_RELAY_CUSTODY_BINDINGS,
    )?;
    let record = record_expires_seconds
        .checked_mul(1000)
        .ok_or(AccountError::Field)?;
    let publication = publication_expires_seconds
        .checked_mul(1000)
        .ok_or(AccountError::Field)?;
    let mut deadline = record.min(publication);
    for bound in binding_deadlines {
        deadline = deadline.min(*bound);
    }
    if let Some(bound) = explicit_deadline_unix_ms {
        deadline = deadline.min(bound);
    }
    require(deadline > 0)?;
    Ok(deadline)
}

impl RelayCustodyReportRequest {
    /// Join signed facts and compute D from exact retained publication and matching slots.
    /// The caller supplies every eligible match from its independently validated directory,
    /// checks exact current binding bytes/floors and source provenance, and serializes all
    /// registration/business/runtime/record ordering checks before accepting custody.
    /// # Errors
    /// Refuses signed joins, future issue, expiry, unmatched/omitted/extra slots or overflow.
    pub fn validate_evidence(
        &self,
        context: &NodeReportContext,
        publication: &[u8],
        matching_slots: &[RelayCustodySlot],
        explicit_deadline_unix_ms: Option<u64>,
        now_ms: u64,
    ) -> Result<u64, ExchangeError> {
        self.validate_context(context)?;
        let event = PublicationEvent::decode(publication).map_err(|_| AccountError::Field)?;
        let facts = event.content();
        let realm = RealmId::from_bytes(self.scope.network_id);
        let scopes = [PublicationScope {
            served_realm: realm,
            scope: "nodes",
        }];
        let expected = PublicationExpectation {
            issuer: context.authority,
            recipient: context.subject,
            scopes: &scopes,
            channel: PublicationChannel::Snapshot,
            now_seconds: now_ms / 1000,
        };
        require(
            matches!(
                decide_publication(&[], Some(publication), &expected),
                PublicationDecision::Replace(_)
            ) && facts.key.family == 8
                && facts.key.kind == "directory"
                && facts.complete
                && facts.outcome == PublicationOutcome::Data
                && !facts.payload.is_empty()
                && facts.version == self.directory.publication_version
                && relay_custody_directory_digest(publication) == self.directory.publication_digest,
        )?;
        require(
            self.record
                .record()
                .issued_at()
                .checked_mul(1000)
                .ok_or(AccountError::Field)?
                <= now_ms
                && facts
                    .issued_seconds
                    .checked_mul(1000)
                    .ok_or(AccountError::Field)?
                    <= now_ms,
        )?;
        require(
            !matching_slots.is_empty()
                && matching_slots.len() == self.directory.bindings.len()
                && ascending(
                    &matching_slots
                        .iter()
                        .map(|s| s.relay_id)
                        .collect::<Vec<_>>(),
                ),
        )?;
        let mut deadlines = Vec::with_capacity(matching_slots.len());
        for (slot, binding) in matching_slots.iter().zip(&self.directory.bindings) {
            require(
                slot.relay_id == binding.content.relay_id
                    && self.record.record().relays().contains(&slot.relay)
                    && binding
                        .eligible(
                            context.authority,
                            slot.relay_id,
                            slot.participant,
                            realm,
                            now_ms,
                        )
                        .map_err(|_| AccountError::Field)?,
            )?;
            deadlines.push(binding.content.expires_at_unix_ms);
        }
        let deadline = relay_custody_deadline(
            self.record.record().expires(),
            facts.expires_seconds,
            &deadlines,
            explicit_deadline_unix_ms,
        )?;
        require(now_ms < deadline)?;
        Ok(deadline)
    }
}
