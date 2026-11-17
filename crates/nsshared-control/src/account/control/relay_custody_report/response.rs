//! Historical COMMIT receipts and explicit non-authorizing outcomes.
use super::*;

/// Inclusive complete typed response ceiling, before the signed carrier.
pub const MAX_RELAY_CUSTODY_RESPONSE_BYTES: usize = 1_024;

/// Explicit qualification outcome; only Accepted contains a historical receipt.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u64)]
pub enum RelayCustodyReportOutcome {
    /// Exact evidence committed; not current payload readiness.
    Accepted = 0,
    /// Referenced authoritative evidence is not yet available.
    PendingEvidence = 1,
    /// Authenticated candidate presently grants no custody.
    Unqualified = 2,
    /// The request was refused without a new grant.
    Refused = 3,
}

/// Stable refusal vocabulary; no reason erases or renews prior valid authority.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u64)]
pub enum RelayCustodyReportReason {
    /// Exact retained publication is unavailable.
    MissingPublication = 1,
    /// Required signed binding evidence is unavailable.
    MissingBindings = 2,
    /// No advertised endpoint matches an eligible directory slot.
    NoMatchingRelay = 3,
    /// A required bound has expired; the predecessor cannot be renewed.
    Expired = 4,
    /// A semantic successor has replaced the supplied incarnation.
    Superseded = 5,
    /// Current business authority has been withdrawn.
    BusinessWithdrawn = 6,
    /// The exact supplied source has been retired.
    SourceRetired = 7,
    /// Signed or structural evidence is invalid.
    InvalidEvidence = 8,
    /// Independently retained authority differs from the request.
    AuthorityMismatch = 9,
    /// Current runtime admission refuses this fence.
    RuntimeRejected = 10,
    /// First-acquisition or expected-version condition failed.
    RevisionMismatch = 11,
    /// Equal-order changed record bytes conflict.
    RecordConflict = 12,
    /// Evidence is below retained monotonic floors.
    StaleEvidence = 13,
    /// Bounded command or evidence capacity is occupied.
    Capacity = 14,
    /// Storage did not produce a known committed result.
    StorageUnavailable = 15,
    /// Authenticated operation payload version is unsupported.
    UnsupportedVersion = 16,
}
impl RelayCustodyReportReason {
    fn read(value: u64) -> Result<Self, AccountError> {
        Ok(match value {
            1 => Self::MissingPublication,
            2 => Self::MissingBindings,
            3 => Self::NoMatchingRelay,
            4 => Self::Expired,
            5 => Self::Superseded,
            6 => Self::BusinessWithdrawn,
            7 => Self::SourceRetired,
            8 => Self::InvalidEvidence,
            9 => Self::AuthorityMismatch,
            10 => Self::RuntimeRejected,
            11 => Self::RevisionMismatch,
            12 => Self::RecordConflict,
            13 => Self::StaleEvidence,
            14 => Self::Capacity,
            15 => Self::StorageUnavailable,
            16 => Self::UnsupportedVersion,
            _ => return Err(AccountError::Field),
        })
    }
    /// Qualification class fixed by this protocol version.
    #[must_use]
    pub const fn outcome(self) -> RelayCustodyReportOutcome {
        match self {
            Self::MissingPublication | Self::MissingBindings => {
                RelayCustodyReportOutcome::PendingEvidence
            }
            Self::NoMatchingRelay
            | Self::Expired
            | Self::Superseded
            | Self::BusinessWithdrawn
            | Self::SourceRetired => RelayCustodyReportOutcome::Unqualified,
            _ => RelayCustodyReportOutcome::Refused,
        }
    }
    /// Required correlated HTTP status for a signed typed failure.
    #[must_use]
    pub const fn http_status(self) -> u16 {
        match self {
            Self::MissingPublication | Self::MissingBindings => 202,
            Self::NoMatchingRelay | Self::Expired => 422,
            Self::BusinessWithdrawn | Self::SourceRetired | Self::AuthorityMismatch => 403,
            Self::Superseded
            | Self::RuntimeRejected
            | Self::RevisionMismatch
            | Self::RecordConflict
            | Self::StaleEvidence => 409,
            Self::InvalidEvidence | Self::UnsupportedVersion => 400,
            Self::Capacity => 429,
            Self::StorageUnavailable => 503,
        }
    }
}

/// Immutable persisted evidence receipt. Reading it never proves current eligibility.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RelayCustodyReportAccepted {
    /// Exact logical request digest, independent of carrier nonce.
    pub request_digest: [u8; 32],
    /// Committed custody incarnation and increasing revision.
    pub version: RelayCustodyVersion,
    /// Digest of exact immutable source/proof/record/directory witnesses.
    pub evidence_digest: [u8; 32],
    /// Original exclusive payload deadline, never re-dated on replay.
    pub deadline_unix_ms: u64,
    /// Original successful transaction decision time.
    pub committed_at_unix_ms: u64,
}
impl RelayCustodyReportAccepted {
    /// Prepare receipt bytes inside the consumer's qualifying transaction.
    /// Send only after successful COMMIT; this pure function performs no storage.
    /// # Errors
    /// Refuses invalid request correlation, revision, evidence or time bounds.
    pub fn for_commit(
        request: &RelayCustodyReportRequest,
        version: RelayCustodyVersion,
        deadline_unix_ms: u64,
        committed_at_unix_ms: u64,
    ) -> Result<Self, ExchangeError> {
        let value = Self {
            request_digest: request.request_digest()?,
            version,
            evidence_digest: request.evidence_digest()?,
            deadline_unix_ms,
            committed_at_unix_ms,
        };
        value.validate_for(request)?;
        Ok(value)
    }
    /// Encode all persisted fields, retaining the original times on duplicate reads.
    /// # Errors
    /// Refuses zero incarnation/revision or an already-ineligible commit instant.
    pub fn canonical(&self) -> Result<Vec<u8>, ExchangeError> {
        require(
            self.version.custody_id != [0; 16]
                && self.version.revision > 0
                && self.committed_at_unix_ms < self.deadline_unix_ms,
        )?;
        let mut out = CborWriter::default();
        out.array(7)
            .uint(1)
            .bytes(&self.request_digest)
            .bytes(&self.version.custody_id)
            .uint(self.version.revision)
            .bytes(&self.evidence_digest)
            .uint(self.deadline_unix_ms)
            .uint(self.committed_at_unix_ms);
        Ok(out.into_bytes())
    }
    /// Decode a historical receipt, without asserting it remains eligible now.
    /// # Errors
    /// Refuses unsupported, malformed, noncanonical or oversized bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self, ExchangeError> {
        ensure(
            bytes.len() <= MAX_RELAY_CUSTODY_RESPONSE_BYTES,
            AccountError::Bounds,
        )?;
        let mut input = reader(bytes, 7)?;
        let value = Self {
            request_digest: input.fixed_bytes().map_err(AccountError::from)?,
            version: RelayCustodyVersion {
                custody_id: input.fixed_bytes().map_err(AccountError::from)?,
                revision: input.uint().map_err(AccountError::from)?,
            },
            evidence_digest: input.fixed_bytes().map_err(AccountError::from)?,
            deadline_unix_ms: input.uint().map_err(AccountError::from)?,
            committed_at_unix_ms: input.uint().map_err(AccountError::from)?,
        };
        input.finish().map_err(AccountError::from)?;
        require(value.canonical()? == bytes)?;
        Ok(value)
    }
    /// Correlate immutable evidence and comparison condition without current admission.
    /// # Errors
    /// Refuses substituted fields, impossible revision or known signed deadline bounds.
    pub fn validate_for(&self, request: &RelayCustodyReportRequest) -> Result<(), ExchangeError> {
        request.canonical()?;
        self.canonical()?;
        require(
            self.request_digest == request.request_digest()?
                && self.evidence_digest == request.evidence_digest()?,
        )?;
        match request.condition {
            RelayCustodyCondition::FirstAcquisition => require(self.version.revision == 1)?,
            RelayCustodyCondition::Expected(prior) => {
                require(self.version.revision > prior.revision)?
            }
        }
        let bounds = request
            .directory
            .bindings
            .iter()
            .map(|b| b.content.expires_at_unix_ms)
            .collect::<Vec<_>>();
        let ceiling = relay_custody_deadline(
            request.record.record().expires(),
            u64::MAX / 1000,
            &bounds,
            None,
        )?;
        require(
            self.deadline_unix_ms <= ceiling
                && request
                    .record
                    .record()
                    .issued_at()
                    .checked_mul(1000)
                    .ok_or(AccountError::Field)?
                    <= self.committed_at_unix_ms
                && request
                    .directory
                    .bindings
                    .iter()
                    .all(|b| b.content.issued_at_unix_ms <= self.committed_at_unix_ms),
        )?;
        Ok(())
    }
}

/// Explicit failed qualification, with an optional caller-owned reconciliation floor.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RelayCustodyReportFailure {
    /// Digest of the exact logical request, even on an uncertain storage result.
    pub request_digest: [u8; 32],
    /// Stable reason that fixes outcome class and HTTP status.
    pub reason: RelayCustodyReportReason,
    /// Current owned comparison token, never an access grant.
    pub current: Option<RelayCustodyVersion>,
}

/// One explicit accepted, pending, unqualified or refused response.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RelayCustodyReportResponse {
    /// Historical receipt persisted with qualified evidence.
    Accepted(RelayCustodyReportAccepted),
    /// No new retained authority; reason fixes the nonaccepted outcome class.
    Failure(RelayCustodyReportFailure),
}
impl RelayCustodyReportResponse {
    /// Explicit qualification status, distinct from transport success.
    #[must_use]
    pub const fn outcome(&self) -> RelayCustodyReportOutcome {
        match self {
            Self::Accepted(_) => RelayCustodyReportOutcome::Accepted,
            Self::Failure(value) => value.reason.outcome(),
        }
    }
    /// Required HTTP status for the authenticated response payload.
    #[must_use]
    pub const fn http_status(&self) -> u16 {
        match self {
            Self::Accepted(_) => 200,
            Self::Failure(value) => value.reason.http_status(),
        }
    }
    /// Encode the exact status, digest and bounded typed detail.
    /// # Errors
    /// Refuses an invalid receipt or comparison token.
    pub fn canonical(&self) -> Result<Vec<u8>, ExchangeError> {
        let mut out = CborWriter::default();
        out.array(4).uint(1).uint(self.outcome() as u64);
        match self {
            Self::Accepted(value) => {
                out.bytes(&value.request_digest).bytes(&value.canonical()?);
            }
            Self::Failure(value) => {
                out.bytes(&value.request_digest)
                    .array(2)
                    .uint(value.reason as u64);
                if let Some(current) = value.current {
                    current.write(&mut out)?;
                } else {
                    out.null();
                }
            }
        }
        let bytes = out.into_bytes();
        ensure(
            bytes.len() <= MAX_RELAY_CUSTODY_RESPONSE_BYTES,
            AccountError::Bounds,
        )?;
        Ok(bytes)
    }
    /// Decode canonical outcomes, refusing unknown classes, reasons and class mismatch.
    /// # Errors
    /// Refuses malformed, unsupported, oversized or internally inconsistent bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self, ExchangeError> {
        ensure(
            bytes.len() <= MAX_RELAY_CUSTODY_RESPONSE_BYTES,
            AccountError::Bounds,
        )?;
        let mut input = reader(bytes, 4)?;
        let outcome = input.uint().map_err(AccountError::from)?;
        let digest = input.fixed_bytes().map_err(AccountError::from)?;
        let value = if outcome == 0 {
            let receipt = RelayCustodyReportAccepted::decode(
                input
                    .bytes_up_to(MAX_RELAY_CUSTODY_RESPONSE_BYTES)
                    .map_err(AccountError::from)?,
            )?;
            require(receipt.request_digest == digest)?;
            Self::Accepted(receipt)
        } else {
            input.array(2).map_err(AccountError::from)?;
            let reason = RelayCustodyReportReason::read(input.uint().map_err(AccountError::from)?)?;
            require(reason.outcome() as u64 == outcome)?;
            let current = if input.take_null() {
                None
            } else {
                Some(RelayCustodyVersion::read(&mut input)?)
            };
            Self::Failure(RelayCustodyReportFailure {
                request_digest: digest,
                reason,
                current,
            })
        };
        input.finish().map_err(AccountError::from)?;
        require(value.canonical()? == bytes)?;
        Ok(value)
    }
    /// Verify issuer/recipient/operation/nonce, HTTP status and exact pending request.
    /// A historical receipt still requires the caller's time/incarnation check.
    /// # Errors
    /// Refuses any authentication, correlation, status or evidence mismatch.
    pub fn from_envelope(
        envelope: &BootstrapEnvelope,
        expected: &EnvelopeExpectation<'_>,
        pending: &RelayCustodyReportRequest,
        pending_nonce: [u8; 16],
        http_status: u16,
    ) -> Result<Self, ExchangeError> {
        envelope.verify(expected)?;
        require(
            envelope.direction == EnvelopeDirection::Response
                && envelope.kind == RELAY_CUSTODY_REPORT
                && envelope.signer == pending.signed_source.binding.nsd
                && envelope.recipient == Some(pending.binding.identity)
                && expected.recipient == pending.binding.identity
                && pending_nonce != [0; 16]
                && envelope.nonce == pending_nonce,
        )?;
        pending.signed_source.verify(envelope.signer)?;
        let value = Self::decode(&envelope.payload)?;
        require(value.http_status() == http_status)?;
        match &value {
            Self::Accepted(receipt) => receipt.validate_for(pending)?,
            Self::Failure(failure) => {
                pending.canonical()?;
                require(failure.request_digest == pending.request_digest()?)?;
            }
        }
        Ok(value)
    }
}
