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
/// custody, grant facts and permit deadlines.
#[must_use]
pub fn classify_lease_refusal(code: &str) -> LeaseRefusalAction {
    match code {
        "stale-epoch" | "runtime_rebind_required" => LeaseRefusalAction::RebindThenRenew,
        "stale-runtime" | "stale-session" => LeaseRefusalAction::RebindIfAttributable,
        "authority-unavailable" | "storage-unavailable" => LeaseRefusalAction::Retry,
        _ => LeaseRefusalAction::Fence,
    }
}
