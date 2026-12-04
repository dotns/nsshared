//! Caller-side jitter for reconnects, retries and epoch rebinds.
//!
//! Every client of one authority otherwise retries on the same schedule after
//! an authority restart. These helpers spread that load. They change no
//! deadline: a carried permit keeps its original deadline throughout.

use rand_core::Rng;

/// Base delay of every reconnect and retry backoff, in milliseconds.
pub const RETRY_BACKOFF_BASE_MS: u64 = 1_000;
/// Backoff cap of a retry loop that used a fixed delay, in milliseconds.
pub const RETRY_BACKOFF_DEFAULT_CAP_MS: u64 = 30_000;
/// Lifetime a retry wait leaves on the earliest deadline the retried request
/// keeps alive, in milliseconds.
pub const RETRY_DEADLINE_MARGIN_MS: u64 = 15_000;
/// Shortest wait between attempts of a deadline-bound retry in the last
/// [`RETRY_DEADLINE_MARGIN_MS`] before its deadline, in milliseconds.
pub const DEADLINE_RETRY_FLOOR_MIN_MS: u64 = 500;
/// Longest wait between attempts of a deadline-bound retry in the last
/// [`RETRY_DEADLINE_MARGIN_MS`] before its deadline, in milliseconds.
pub const DEADLINE_RETRY_FLOOR_MAX_MS: u64 = 2_000;
/// Epoch rebind spread window of a gateway, in milliseconds.
pub const GATEWAY_REBIND_WINDOW_MS: u64 = 2_000;
/// Epoch rebind spread window of a runtime with publisher listeners, in milliseconds.
pub const PUBLISHER_REBIND_WINDOW_MS: u64 = 10_000;
/// Epoch rebind spread window of a consumer-only runtime, in milliseconds.
pub const CONSUMER_REBIND_WINDOW_MS: u64 = 30_000;
/// Lifetime an epoch rebind delay leaves on the earliest carried permit, in milliseconds.
///
/// The rebind, its admission, the Service session and the first renewal run
/// within this margin.
pub const REBIND_PERMIT_MARGIN_MS: u64 = 45_000;

/// The client role that selects the epoch rebind spread window.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum RebindRole {
    /// A gateway, including its home runtime and contributions.
    Gateway,
    /// A Node runtime with at least one publisher listener.
    Publisher,
    /// A Node runtime without publisher listeners.
    ConsumerOnly,
}

impl RebindRole {
    /// Returns the spread window of this role in milliseconds.
    #[must_use]
    pub const fn window_ms(self) -> u64 {
        match self {
            Self::Gateway => GATEWAY_REBIND_WINDOW_MS,
            Self::Publisher => PUBLISHER_REBIND_WINDOW_MS,
            Self::ConsumerOnly => CONSUMER_REBIND_WINDOW_MS,
        }
    }
}

/// Draws a full-jitter backoff delay in milliseconds.
///
/// The delay is uniform over `[0, min(cap_ms, base_ms * 2^attempt)]`, both
/// ends included. `attempt` is the zero-based index of the retry: `0` after
/// the first failure, reset after a success. The exponential term saturates
/// instead of overflowing, so a large `attempt` gives the cap.
#[must_use]
pub fn full_jitter_backoff<R: Rng + ?Sized>(
    base_ms: u64,
    cap_ms: u64,
    attempt: u32,
    rng: &mut R,
) -> u64 {
    let exponential = 1_u64
        .checked_shl(attempt)
        .map_or(u64::MAX, |factor| base_ms.saturating_mul(factor));
    uniform_inclusive(exponential.min(cap_ms), rng)
}

/// Draws the delay before an epoch rebind, in milliseconds.
///
/// `min_remaining_ms` is the remaining lifetime of the earliest-ending
/// carried consumer permit, publisher listener validity or runtime lease
/// (from the last heartbeat receipt) when the evidence of the epoch advance
/// is accepted, or `None` when the client carries none of them. The delay is uniform over `[0, bound]`, both ends included, where
/// `bound` is the role's [`RebindRole::window_ms`], lowered to
/// `min_remaining_ms - REBIND_PERMIT_MARGIN_MS` and to zero when less remains.
/// The clamp narrows the range instead of moving draws onto its end, so
/// clients with similar deadlines stay spread.
#[must_use]
pub fn epoch_rebind_delay<R: Rng + ?Sized>(
    role: RebindRole,
    min_remaining_ms: Option<u64>,
    rng: &mut R,
) -> u64 {
    let window = role.window_ms();
    let bound = min_remaining_ms.map_or(window, |remaining| {
        window.min(remaining.saturating_sub(REBIND_PERMIT_MARGIN_MS))
    });
    uniform_inclusive(bound, rng)
}

/// Bounds a retry wait by the earliest deadline the retried request keeps alive.
///
/// Applies to every retry wait: a backoff draw, a `Retry-After` hint and a
/// loop cap. `min_remaining_ms` is the remaining lifetime of the earliest
/// carried deadline that depends on the request, directly or through the
/// rebind it belongs to, or `None` when no future deadline depends on it.
/// The wait ends no later than [`RETRY_DEADLINE_MARGIN_MS`] before that
/// deadline, and is zero when less remains.
#[must_use]
pub const fn clamp_retry_wait(wait_ms: u64, min_remaining_ms: Option<u64>) -> u64 {
    let Some(remaining) = min_remaining_ms else {
        return wait_ms;
    };
    let bound = remaining.saturating_sub(RETRY_DEADLINE_MARGIN_MS);
    if wait_ms < bound { wait_ms } else { bound }
}

/// Returns the wait before the next attempt of a deadline-bound retry, in
/// milliseconds, or `None` when no further attempt may start before the
/// deadline.
///
/// Applies to every retry that [`clamp_retry_wait`] bounds: runtime
/// heartbeats, publisher `LeaseRefresh`, consumer permit renewals and the
/// steps of a rebind. `loop_wait_ms` is the loop's own wait before any hint:
/// the backoff draw or the fixed delay, within the loop cap. `retry_after_ms`
/// is the clamped `Retry-After` hint of the failure, if any.
/// `min_remaining_ms` is as for [`clamp_retry_wait`].
///
/// With no carried deadline, or more than [`RETRY_DEADLINE_MARGIN_MS`] left,
/// the result is `clamp_retry_wait(max(loop_wait_ms, retry_after_ms),
/// min_remaining_ms)` and nothing is drawn.
///
/// With that margin or less left, `loop_wait_ms` is ignored. A floor is drawn
/// uniformly from `[DEADLINE_RETRY_FLOOR_MIN_MS, DEADLINE_RETRY_FLOOR_MAX_MS]`,
/// both ends included, narrowed to end at least 1 ms before the deadline. The
/// result is the larger of the floor and the hint, with the hint bounded at
/// [`DEADLINE_RETRY_FLOOR_MIN_MS`] before the deadline. A hint that ends
/// later therefore still leaves one last attempt at that bound, or after the
/// floor if it ends later. The result is `None` when
/// [`DEADLINE_RETRY_FLOOR_MIN_MS`] or less remains, so at most one retry
/// starts in that last stretch and none at or after the deadline.
#[must_use]
pub fn deadline_retry_wait<R: Rng + ?Sized>(
    loop_wait_ms: u64,
    retry_after_ms: Option<u64>,
    min_remaining_ms: Option<u64>,
    rng: &mut R,
) -> Option<u64> {
    let hint = retry_after_ms.unwrap_or(0);
    let Some(remaining) = min_remaining_ms.filter(|r| *r <= RETRY_DEADLINE_MARGIN_MS) else {
        return Some(clamp_retry_wait(loop_wait_ms.max(hint), min_remaining_ms));
    };
    if remaining <= DEADLINE_RETRY_FLOOR_MIN_MS {
        return None;
    }
    // The narrowed floor ends at least 1 ms before the deadline.
    let top = DEADLINE_RETRY_FLOOR_MAX_MS.min(remaining - 1);
    let floor =
        DEADLINE_RETRY_FLOOR_MIN_MS + uniform_inclusive(top - DEADLINE_RETRY_FLOOR_MIN_MS, rng);
    // The last attempt starts no later than the floor minimum before the deadline.
    let last_attempt = remaining - DEADLINE_RETRY_FLOOR_MIN_MS;
    Some(floor.max(hint.min(last_attempt)))
}

/// Draws a uniform value in `[0, bound]` without modulo bias.
fn uniform_inclusive<R: Rng + ?Sized>(bound: u64, rng: &mut R) -> u64 {
    let Some(span) = bound.checked_add(1) else {
        return rng.next_u64();
    };
    // Values below `2^64 mod span` would make the low residues more likely.
    let reject_below = span.wrapping_neg() % span;
    loop {
        let draw = rng.next_u64();
        if draw >= reject_below {
            return draw % span;
        }
    }
}
