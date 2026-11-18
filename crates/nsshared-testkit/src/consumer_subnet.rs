//! Independently generated consumer v1/v2 payloads and signed source-publication mocks.
//!
//! AC01-AC32 retain their product acceptance requirements. These fixtures prove
//! codec and signed boundaries; consumers must drive their mounted/runtime paths
//! to qualify negotiation, permissions, host application, expiry and retirement.

/// Canonical shared JSON corpus, including all AC01-AC32 and negative wire vectors.
/// Seed identities are deterministic test authorities, never live credentials.
#[must_use]
pub const fn shared_vectors() -> &'static str {
    include_str!("../tests/vectors/subnet-routes-v2/shared-vectors.json")
}
