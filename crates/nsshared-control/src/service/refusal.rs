use super::{STREAM_ATTESTATION_STALE, STREAM_NOT_ATTESTED};

/// Action for an authenticated, correlated refusal of the affected lease.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LeaseRefusalAction {
    /// Rebind and renew, carrying any still-valid permit to its original deadline.
    RebindThenRenew,
    /// Rebind and carry only with authenticated attribution to the epoch advance.
    RebindIfAttributable,
    /// Retry while the binding is current, retaining the original deadline.
    Retry,
    /// End the affected permit or listener validity immediately.
    Fence,
}

/// Classifies the exact code of a decoded, authenticated and correlated refusal.
///
/// Unlisted M6 lease refusal codes return [`LeaseRefusalAction::Fence`].
/// Pass a Node liveness `code.as_str()` only after decoding and validating
/// the whole refusal and correlating it to the pending request. A Node liveness
/// decode failure has no lease verdict and bypasses this classifier.
///
/// The caller supplies epoch attribution when required and checks current
/// custody, grant facts and permit deadlines. A stream attestation refusal
/// ([`STREAM_NOT_ATTESTED`], [`STREAM_ATTESTATION_STALE`] or the Node liveness
/// `attestation_required`) retries the same logical request only after the
/// caller attests the stream again with its current committed declaration.
#[must_use]
pub fn classify_lease_refusal(code: &str) -> LeaseRefusalAction {
    match code {
        "stale-epoch" | "runtime_rebind_required" => LeaseRefusalAction::RebindThenRenew,
        "stale-runtime" | "stale-session" => LeaseRefusalAction::RebindIfAttributable,
        "authority-unavailable"
        | "storage-unavailable"
        | STREAM_NOT_ATTESTED
        | STREAM_ATTESTATION_STALE
        | "attestation_required" => LeaseRefusalAction::Retry,
        _ => LeaseRefusalAction::Fence,
    }
}

/// Action for an authenticated, correlated refusal of a whole batched
/// `lease.acquire` (a signed Error answering the request, not a per-Service result).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LeaseBatchRefusalAction {
    /// The authority did not accept the batch form. Withdraw verified batch
    /// support for this endpoint and send each Service in its own
    /// single-Service request. Every permit keeps its original deadline.
    Unbatch,
    /// Apply this action to every Service of the batch, as for a
    /// single-Service refusal with the same code.
    Each(LeaseRefusalAction),
}

/// Classifies the exact code of a request-level refusal of a batched acquire.
///
/// `unsupported-field`, `unsupported-version` and `invalid-encoding` answer
/// the batch form itself, so they return [`LeaseBatchRefusalAction::Unbatch`].
/// A single-Service request refused with one of them is fenced as usual.
/// Every other code applies [`classify_lease_refusal`] to each Service.
/// Per-Service results of a `lease.results` reply use [`classify_lease_refusal`]
/// directly.
#[must_use]
pub fn classify_lease_batch_refusal(code: &str) -> LeaseBatchRefusalAction {
    match code {
        "unsupported-field" | "unsupported-version" | "invalid-encoding" => {
            LeaseBatchRefusalAction::Unbatch
        }
        _ => LeaseBatchRefusalAction::Each(classify_lease_refusal(code)),
    }
}
