//! Caller-side jitter for reconnects, retries and epoch rebinds.
//!
//! Every client of one authority otherwise retries on the same schedule after
//! an authority restart. These helpers spread that load. They change no
//! deadline: a carried permit keeps its original deadline throughout.

use rand_core::Rng;

/// Base delay of every reconnect and retry backoff, in milliseconds.
pub const RETRY_BACKOFF_BASE_MS: u64 = 1_000;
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
/// carried consumer permit or publisher listener validity when the evidence
/// of the epoch advance is accepted, or `None` when the client carries
/// neither. The delay is uniform over `[0, bound]`, both ends included, where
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
