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

/// Classifies an exact M6 refusal code or a validated Node liveness refusal's
/// `code.as_str()`. Unknown codes and empty input fence.
///
/// The caller verifies and correlates the refusal, supplies epoch attribution
/// when required, and checks current custody, grant facts and permit deadlines.
/// Treat an untyped authenticated refusal as [`LeaseRefusalAction::Fence`].
#[must_use]
pub fn classify_lease_refusal(code: &str) -> LeaseRefusalAction {
    match code {
        "stale-epoch" | "runtime_rebind_required" => LeaseRefusalAction::RebindThenRenew,
        "stale-runtime" | "stale-session" => LeaseRefusalAction::RebindIfAttributable,
        "authority-unavailable" | "storage-unavailable" => LeaseRefusalAction::Retry,
        _ => LeaseRefusalAction::Fence,
    }
}
