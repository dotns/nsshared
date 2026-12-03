//! Caller-side alignment of consumer lease renewals into batched acquires.

use super::{LEASE_BATCH_WINDOW_MS, MAX_LEASE_BATCH};

/// Selects the Services to renew now in one batched `lease.acquire`.
///
/// `due_ms[i]` is Service `i`'s own renewal time under the existing lease
/// schedule, on the caller's monotonic clock. A Service that needs its
/// first lease is due immediately. The caller MUST leave out every Service
/// that has an unanswered logical request, including one awaiting a retry:
/// one logical request per Service at a time. Selecting it again would send
/// a higher `consumer_seq`, and a late retry of the older request would then
/// get `stale-refresh`, which fences a valid permit. All entries must share one Network,
/// Service session, applied snapshot, lease ceiling and stream attestation
/// reference, because one acquire carries one of each.
///
/// Nothing is selected until the earliest Service is due. Then every
/// Service due within [`LEASE_BATCH_WINDOW_MS`] after `now_ms` joins, earliest
/// first, up to [`MAX_LEASE_BATCH`] Services. Joining renews a Service early,
/// never late, so no lease is kept beyond its own renewal time. The returned
/// indices are ordered by renewal time, then by index. Services left out
/// because of the bound are selected by the next call.
#[must_use]
pub fn select_lease_batch(now_ms: u64, due_ms: &[u64]) -> Vec<usize> {
    if !due_ms.iter().any(|due| *due <= now_ms) {
        return Vec::new();
    }
    let window = now_ms.saturating_add(LEASE_BATCH_WINDOW_MS);
    let mut selected: Vec<usize> = (0..due_ms.len())
        .filter(|index| due_ms[*index] <= window)
        .collect();
    selected.sort_by_key(|index| (due_ms[*index], *index));
    selected.truncate(MAX_LEASE_BATCH);
    selected
}
