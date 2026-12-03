use super::{LeaseRefusalAction, classify_lease_refusal};
use crate::account::control::NodeLivenessRefusalCode;

#[test]
fn classifies_every_m6_refusal() {
    use LeaseRefusalAction::{Fence, RebindIfAttributable, RebindThenRenew, Retry};

    let cases = [
        ("invalid-floor-cidr", Fence),
        ("invalid-floor-binding", Fence),
        ("invalid-floor-order", Fence),
        ("default-exit-unsupported", Fence),
        ("floor-limit", Fence),
        ("unsupported-version", Fence),
        ("unsupported-field", Fence),
        ("invalid-encoding", Fence),
        ("unauthorized", Fence),
        ("stale-runtime", RebindIfAttributable),
        ("stale-epoch", RebindThenRenew),
        ("stale-session", RebindIfAttributable),
        ("stale-report", Fence),
        ("stale-snapshot", Fence),
        ("stale-listener", Fence),
        ("stale-proposal", Fence),
        ("stale-refresh", Fence),
        ("enforcement-not-applied", Fence),
        ("runtime-recovery-required", Fence),
        ("digest-conflict", Fence),
        ("state-inconsistent", Fence),
        ("port-unavailable", Fence),
        ("port-pool-exhausted", Fence),
        ("allocation-exhausted", Fence),
        ("recovery-required", Fence),
        ("apply-failed", Fence),
        ("lease-expired", Fence),
        ("storage-unavailable", Retry),
        ("counter-exhausted", Fence),
        ("authority-unavailable", Retry),
        ("scope-mismatch", Fence),
        ("publisher-not-ready", Fence),
        ("stream-not-attested", Retry),
        ("stream-attestation-stale", Retry),
    ];
    for (code, action) in cases {
        assert_eq!(classify_lease_refusal(code), action, "{code}");
    }
}

#[test]
fn classifies_every_node_liveness_refusal_code() {
    use LeaseRefusalAction::{Fence, RebindThenRenew, Retry};
    use NodeLivenessRefusalCode::{
        AttestationRequired, AuthorityRevoked, RuntimeConflict, RuntimeRebindRequired,
    };

    for (code, action) in [
        (RuntimeRebindRequired, RebindThenRenew),
        (RuntimeConflict, Fence),
        (AuthorityRevoked, Fence),
        (AttestationRequired, Retry),
    ] {
        assert_eq!(classify_lease_refusal(code.as_str()), action, "{code:?}");
    }
}

#[test]
fn fences_unknown_codes_without_normalizing_them() {
    for code in [
        "",
        "future-code",
        "STALE-EPOCH",
        "stale-epoch ",
        "lease_elapsed",
        "authority_epoch_changed",
        "stream_not_attested",
        "attestation_stale",
        "stream_attestation_required",
    ] {
        assert_eq!(
            classify_lease_refusal(code),
            LeaseRefusalAction::Fence,
            "{code:?}"
        );
    }
}
