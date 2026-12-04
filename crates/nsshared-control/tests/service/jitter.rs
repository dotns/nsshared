//! Reconnect, retry and epoch rebind jitter: exact bounds, saturation and the permit clamp.
#![allow(clippy::unwrap_used, clippy::panic)]
use std::collections::VecDeque;
use std::convert::Infallible;

use nsshared_control::service::{
    CONSUMER_REBIND_WINDOW_MS, DEADLINE_RETRY_FLOOR_MAX_MS, DEADLINE_RETRY_FLOOR_MIN_MS,
    GATEWAY_REBIND_WINDOW_MS, PUBLISHER_REBIND_WINDOW_MS, REBIND_PERMIT_MARGIN_MS,
    RETRY_BACKOFF_BASE_MS, RETRY_BACKOFF_DEFAULT_CAP_MS, RETRY_DEADLINE_MARGIN_MS, RebindRole,
    clamp_retry_wait, deadline_retry_wait, epoch_rebind_delay, full_jitter_backoff,
};
use proptest::prelude::*;
use rand_core::{Rng, TryRng};

/// Returns scripted words, so a test can hit each end of a range exactly.
struct Scripted(VecDeque<u64>);

impl Scripted {
    fn new(words: &[u64]) -> Self {
        Self(words.iter().copied().collect())
    }
}

impl TryRng for Scripted {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        panic!("the helpers draw whole words")
    }

    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        Ok(self
            .0
            .pop_front()
            .unwrap_or_else(|| panic!("script exhausted")))
    }

    fn try_fill_bytes(&mut self, _: &mut [u8]) -> Result<(), Infallible> {
        panic!("the helpers draw whole words")
    }
}

/// SplitMix64, for spread checks over many draws.
struct SplitMix(u64);

impl TryRng for SplitMix {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        Ok((self.try_next_u64()? >> 32) as u32)
    }

    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        Ok(z ^ (z >> 31))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Infallible> {
        for chunk in dst.chunks_mut(8) {
            let word = self.try_next_u64()?.to_le_bytes();
            chunk.copy_from_slice(&word[..chunk.len()]);
        }
        Ok(())
    }
}

/// Asserts that `draw` covers exactly `[0, bound]`: the word `bound` maps to
/// the top and the word `bound + 1` wraps to zero. Neither word is rejected,
/// because only words below `2^64 mod (bound + 1)` are.
fn assert_exact_range(bound: u64, draw: impl Fn(&mut Scripted) -> u64) {
    assert_eq!(
        draw(&mut Scripted::new(&[bound])),
        bound,
        "top of [0, {bound}]"
    );
    assert_eq!(
        draw(&mut Scripted::new(&[bound + 1])),
        0,
        "span of [0, {bound}]"
    );
    let top_word = u64::MAX % (bound + 1);
    assert_eq!(draw(&mut Scripted::new(&[u64::MAX])), top_word);
}

#[test]
fn backoff_ceiling_doubles_from_the_base_up_to_the_cap() {
    assert_eq!(RETRY_BACKOFF_BASE_MS, 1_000);
    let cap = 60_000;
    for (attempt, ceiling) in [(0, 1_000), (1, 2_000), (3, 8_000), (5, 32_000), (6, cap)] {
        assert_exact_range(ceiling, |rng| {
            full_jitter_backoff(RETRY_BACKOFF_BASE_MS, cap, attempt, rng)
        });
    }
}

#[test]
fn backoff_saturates_at_the_cap_for_any_attempt() {
    for attempt in [16, 53, 63, 64, 65, 200, u32::MAX] {
        assert_exact_range(30_000, |rng| {
            full_jitter_backoff(1_000, 30_000, attempt, rng)
        });
    }
    // A base above the cap and a huge base both give the cap.
    assert_exact_range(5_000, |rng| full_jitter_backoff(9_000, 5_000, 0, rng));
    assert_exact_range(5_000, |rng| full_jitter_backoff(u64::MAX, 5_000, 2, rng));
}

#[test]
fn backoff_with_a_zero_base_or_cap_is_immediate() {
    for word in [0, 1, u64::MAX] {
        assert_eq!(
            full_jitter_backoff(0, 60_000, 10, &mut Scripted::new(&[word])),
            0
        );
        assert_eq!(
            full_jitter_backoff(1_000, 0, 10, &mut Scripted::new(&[word])),
            0
        );
    }
}

#[test]
fn an_unbounded_range_takes_the_word_as_drawn() {
    for word in [0, 1, u64::MAX] {
        let mut rng = Scripted::new(&[word]);
        assert_eq!(full_jitter_backoff(u64::MAX, u64::MAX, 0, &mut rng), word);
    }
}

#[test]
fn the_draw_rejects_words_that_would_bias_low_values() {
    // 2^64 mod 3 = 1, so the word 0 is rejected and the next word decides.
    let mut rng = Scripted::new(&[0, 5]);
    assert_eq!(full_jitter_backoff(1, 2, 1, &mut rng), 2);
    assert!(rng.0.is_empty());
    let mut rng = Scripted::new(&[1]);
    assert_eq!(full_jitter_backoff(1, 2, 1, &mut rng), 1);
}

#[test]
fn backoff_spreads_over_its_whole_range() {
    let mut rng = SplitMix(7);
    let draws: Vec<u64> = (0..10_000)
        .map(|_| full_jitter_backoff(1_000, 60_000, 10, &mut rng))
        .collect();
    assert!(draws.iter().all(|draw| *draw <= 60_000));
    assert!(draws.iter().any(|draw| *draw < 6_000));
    assert!(draws.iter().any(|draw| *draw > 54_000));
    let below_half = draws.iter().filter(|draw| **draw < 30_000).count();
    assert!((4_500..=5_500).contains(&below_half), "{below_half}");
}

#[test]
fn rebind_windows_follow_the_role() {
    assert_eq!(GATEWAY_REBIND_WINDOW_MS, 2_000);
    assert_eq!(PUBLISHER_REBIND_WINDOW_MS, 10_000);
    assert_eq!(CONSUMER_REBIND_WINDOW_MS, 30_000);
    assert_eq!(REBIND_PERMIT_MARGIN_MS, 45_000);
    for (role, window) in [
        (RebindRole::Gateway, 2_000),
        (RebindRole::Publisher, 10_000),
        (RebindRole::ConsumerOnly, 30_000),
    ] {
        assert_eq!(role.window_ms(), window);
        // Without a carried permit, and with one that ends long after the window.
        assert_exact_range(window, |rng| epoch_rebind_delay(role, None, rng));
        assert_exact_range(window, |rng| epoch_rebind_delay(role, Some(120_000), rng));
        assert_exact_range(window, |rng| {
            epoch_rebind_delay(role, Some(window + REBIND_PERMIT_MARGIN_MS), rng)
        });
    }
}

#[test]
fn rebind_delay_leaves_the_margin_on_the_earliest_permit() {
    let consumer = RebindRole::ConsumerOnly;
    assert_exact_range(15_000, |rng| {
        epoch_rebind_delay(consumer, Some(60_000), rng)
    });
    assert_exact_range(1, |rng| epoch_rebind_delay(consumer, Some(45_001), rng));
    assert_exact_range(1_000, |rng| {
        epoch_rebind_delay(RebindRole::Gateway, Some(46_000), rng)
    });
    assert_exact_range(9_999, |rng| {
        epoch_rebind_delay(RebindRole::Publisher, Some(54_999), rng)
    });
}

#[test]
fn rebind_is_immediate_when_the_margin_is_not_left() {
    for role in [
        RebindRole::Gateway,
        RebindRole::Publisher,
        RebindRole::ConsumerOnly,
    ] {
        for remaining in [0, 1, 10_000, 44_999, 45_000] {
            for word in [0, 1, 29_999, u64::MAX] {
                let mut rng = Scripted::new(&[word]);
                assert_eq!(epoch_rebind_delay(role, Some(remaining), &mut rng), 0);
            }
        }
    }
}

#[test]
fn clamped_rebind_delays_stay_spread() {
    // Narrowing the range, not clamping each draw, keeps clients apart.
    let mut rng = SplitMix(11);
    let draws: Vec<u64> = (0..10_000)
        .map(|_| epoch_rebind_delay(RebindRole::ConsumerOnly, Some(55_000), &mut rng))
        .collect();
    assert!(draws.iter().all(|draw| *draw <= 10_000));
    let at_bound = draws.iter().filter(|draw| **draw == 10_000).count();
    assert!(at_bound < 10, "{at_bound} draws at the clamp bound");
    assert!(draws.iter().any(|draw| *draw < 1_000));
}

#[test]
fn retry_waits_leave_the_margin_on_the_deadline_they_keep_alive() {
    assert_eq!(RETRY_DEADLINE_MARGIN_MS, 15_000);
    assert_eq!(RETRY_BACKOFF_DEFAULT_CAP_MS, 30_000);
    for wait in [0, 1, 20_000, 30_000, u64::MAX] {
        // Nothing carried: the wait is unchanged.
        assert_eq!(clamp_retry_wait(wait, None), wait);
        // 15 s or less left, or a deadline already passed in the caller's
        // check: retry at once.
        for remaining in [0, 1, 14_999, 15_000] {
            assert_eq!(clamp_retry_wait(wait, Some(remaining)), 0);
        }
    }
    assert_eq!(clamp_retry_wait(30_000, Some(75_000)), 30_000);
    assert_eq!(clamp_retry_wait(30_000, Some(45_000)), 30_000);
    assert_eq!(clamp_retry_wait(30_000, Some(40_000)), 25_000);
    assert_eq!(clamp_retry_wait(30_000, Some(15_001)), 1);
    assert_eq!(
        clamp_retry_wait(u64::MAX, Some(u64::MAX)),
        u64::MAX - 15_000
    );
}

#[test]
fn shed_retries_after_a_spread_rebind_keep_the_permit() {
    // 75 s left on the earliest carried permit; the consumer-only rebind
    // delay takes its whole 30 s range.
    let mut remaining: u64 = 75_000;
    let delay = epoch_rebind_delay(
        RebindRole::ConsumerOnly,
        Some(remaining),
        &mut Scripted::new(&[30_000]),
    );
    assert_eq!(delay, 30_000);
    remaining -= delay;
    // `info.get` is shed with `Retry-After: 30`, then `lease.acquire` with
    // `Retry-After: 20`. Each wait still starts the retry 15 s before the
    // deadline at the latest.
    for hint_ms in [30_000, 20_000] {
        let wait = clamp_retry_wait(hint_ms, Some(remaining));
        assert!(wait + RETRY_DEADLINE_MARGIN_MS <= remaining || wait == 0);
        remaining -= wait;
    }
    assert_eq!(remaining, RETRY_DEADLINE_MARGIN_MS);
}

#[test]
fn deadline_retries_wait_the_floor_in_the_last_margin() {
    assert_eq!(DEADLINE_RETRY_FLOOR_MIN_MS, 500);
    assert_eq!(DEADLINE_RETRY_FLOOR_MAX_MS, 2_000);
    for loop_wait in [0, 1, 20_000, 30_000, u64::MAX] {
        // 15 s down to just over 2 s left: the whole floor range, whatever
        // the loop would have waited. The word 1_500 maps to the top, and
        // 1_501 wraps to the bottom.
        for remaining in [2_001, 14_999, 15_000] {
            let floor =
                |rng: &mut Scripted| deadline_retry_wait(loop_wait, None, Some(remaining), rng);
            assert_eq!(floor(&mut Scripted::new(&[1_500])), Some(2_000));
            assert_eq!(floor(&mut Scripted::new(&[1_501])), Some(500));
            assert_eq!(
                floor(&mut Scripted::new(&[u64::MAX])),
                Some(500 + u64::MAX % 1_501)
            );
        }
        // Nothing carried, or more than 15 s left: the deadline bound on the
        // larger of the loop's wait and the hint, without a draw (an empty
        // script panics on a draw).
        for remaining in [None, Some(15_001), Some(40_000), Some(u64::MAX)] {
            for hint in [None, Some(1_000), Some(60_000)] {
                let wait = loop_wait.max(hint.unwrap_or(0));
                assert_eq!(
                    deadline_retry_wait(loop_wait, hint, remaining, &mut Scripted::new(&[])),
                    Some(clamp_retry_wait(wait, remaining))
                );
            }
        }
    }
}

#[test]
fn outside_the_last_margin_the_hint_enters_once() {
    // The hint is not folded into the loop's wait by the caller.
    let wait = |loop_wait, hint, remaining| {
        deadline_retry_wait(loop_wait, hint, remaining, &mut Scripted::new(&[]))
    };
    assert_eq!(wait(1_000, Some(20_000), None), Some(20_000));
    assert_eq!(wait(1_000, Some(20_000), Some(60_000)), Some(20_000));
    assert_eq!(wait(1_000, Some(60_000), Some(40_000)), Some(25_000));
    assert_eq!(wait(8_000, Some(1_000), Some(60_000)), Some(8_000));
    assert_eq!(wait(8_000, None, Some(15_001)), Some(1));
}

#[test]
fn the_floor_narrows_so_no_attempt_starts_at_the_deadline() {
    // 1.2 s left: the floor covers [500, 1_199].
    let near = |rng: &mut Scripted| deadline_retry_wait(0, None, Some(1_200), rng);
    assert_eq!(near(&mut Scripted::new(&[699])), Some(1_199));
    assert_eq!(near(&mut Scripted::new(&[700])), Some(500));
    // 501 ms left: only 500 ms fits.
    for word in [0, 1, u64::MAX] {
        assert_eq!(
            deadline_retry_wait(0, None, Some(501), &mut Scripted::new(&[word])),
            Some(500)
        );
    }
    // 500 ms or less left, including a deadline reached: no further attempt
    // and no draw, whatever the hint.
    for remaining in [0, 1, 499, 500] {
        for hint in [None, Some(1_000), Some(60_000)] {
            assert_eq!(
                deadline_retry_wait(0, hint, Some(remaining), &mut Scripted::new(&[])),
                None
            );
        }
    }
}

#[test]
fn a_retry_after_hint_in_the_last_margin_raises_the_floor_up_to_the_last_attempt() {
    let with_hint = |hint, word| {
        deadline_retry_wait(
            30_000,
            Some(hint),
            Some(15_000),
            &mut Scripted::new(&[word]),
        )
    };
    // The larger of the floor draw and the hint.
    assert_eq!(with_hint(1_000, 1_501), Some(1_000));
    assert_eq!(with_hint(1_000, 1_500), Some(2_000));
    assert_eq!(with_hint(14_000, 1_500), Some(14_000));
    assert_eq!(with_hint(14_500, 1_501), Some(14_500));
    // A hint that ends within 0.5 s of the deadline, or past it, leaves one
    // last attempt 0.5 s before the deadline.
    for hint in [14_501, 14_999, 15_000, 60_000] {
        assert_eq!(with_hint(hint, 1_501), Some(14_500), "hint {hint}");
    }
    // The floor wins when it ends later than that last attempt: 1.2 s left,
    // the last attempt bound is 700 ms and the floor covers [500, 1_199].
    let late =
        |word| deadline_retry_wait(0, Some(60_000), Some(1_200), &mut Scripted::new(&[word]));
    assert_eq!(late(699), Some(1_199));
    assert_eq!(late(700), Some(700));
    // After the last attempt fails, 0.5 s is left: no further attempt.
    assert_eq!(
        deadline_retry_wait(0, Some(60_000), Some(500), &mut Scripted::new(&[])),
        None
    );
}

#[test]
fn failing_retries_in_the_last_margin_stay_spread_and_bounded() {
    // A deadline-bound retry whose every attempt fails at once. The first
    // attempt in the margin starts at the latest start; later attempts wait
    // the floor and none starts at or after the deadline.
    for seed in 0..64 {
        let mut rng = SplitMix(seed);
        let mut remaining = RETRY_DEADLINE_MARGIN_MS;
        let mut attempts = 1;
        while let Some(wait) = deadline_retry_wait(0, None, Some(remaining), &mut rng) {
            assert!((500..=2_000).contains(&wait), "{wait}");
            assert!(wait < remaining);
            remaining -= wait;
            attempts += 1;
        }
        assert!((1..=500).contains(&remaining), "{remaining} ms left");
        assert!((9..=30).contains(&attempts), "{attempts} attempts");
    }
}

#[test]
fn a_long_hint_leaves_exactly_one_last_attempt() {
    // Every in-window failure carries a hint of 15 s or more: the retry
    // after the first in-window attempt is the last one, 0.5 s before the
    // deadline.
    for hint in [15_000, 30_000, 60_000] {
        let mut remaining = RETRY_DEADLINE_MARGIN_MS;
        let mut starts = vec![remaining];
        while let Some(wait) =
            deadline_retry_wait(0, Some(hint), Some(remaining), &mut SplitMix(hint))
        {
            remaining -= wait;
            starts.push(remaining);
        }
        assert_eq!(starts, [15_000, 500]);
    }
}

#[test]
fn at_most_one_retry_starts_in_the_last_floor_minimum() {
    // Mixed hints, including none and ones past the deadline.
    for seed in 0..256 {
        let mut rng = SplitMix(seed);
        let mut remaining = RETRY_DEADLINE_MARGIN_MS;
        let mut late_starts = 0;
        loop {
            let word = rng.next_u64();
            let hint = (!word.is_multiple_of(3)).then_some(word % 20_000);
            let Some(wait) = deadline_retry_wait(0, hint, Some(remaining), &mut rng) else {
                break;
            };
            assert!(wait >= DEADLINE_RETRY_FLOOR_MIN_MS && wait < remaining);
            remaining -= wait;
            if remaining <= DEADLINE_RETRY_FLOOR_MIN_MS {
                late_starts += 1;
            }
        }
        assert!(remaining > 0 && remaining <= DEADLINE_RETRY_FLOOR_MIN_MS);
        assert_eq!(late_starts, 1);
    }
}

fn role() -> impl Strategy<Value = RebindRole> {
    prop_oneof![
        Just(RebindRole::Gateway),
        Just(RebindRole::Publisher),
        Just(RebindRole::ConsumerOnly),
    ]
}

proptest! {
    #[test]
    fn backoff_never_exceeds_its_ceiling(
        base in 0_u64..=u64::MAX,
        cap in 0_u64..=u64::MAX,
        attempt in 0_u32..=80,
        seed in any::<u64>(),
    ) {
        let ceiling = 2_u64
            .checked_pow(attempt)
            .map_or(u64::MAX, |factor| base.saturating_mul(factor))
            .min(cap);
        let delay = full_jitter_backoff(base, cap, attempt, &mut SplitMix(seed));
        prop_assert!(delay <= ceiling);
    }

    #[test]
    fn a_retry_wait_never_passes_the_margin(
        wait in any::<u64>(),
        remaining in proptest::option::of(any::<u64>()),
    ) {
        let bounded = clamp_retry_wait(wait, remaining);
        prop_assert!(bounded <= wait);
        match remaining {
            None => prop_assert_eq!(bounded, wait),
            Some(remaining) => {
                prop_assert!(bounded == 0 || bounded + RETRY_DEADLINE_MARGIN_MS <= remaining);
                prop_assert!(bounded == wait || bounded == remaining.saturating_sub(RETRY_DEADLINE_MARGIN_MS));
            }
        }
    }

    #[test]
    fn a_deadline_retry_never_spins_in_the_margin(
        loop_wait in any::<u64>(),
        hint in proptest::option::of(0_u64..=60_000),
        remaining in proptest::option::of(prop_oneof![0_u64..=20_000, any::<u64>()]),
        seed in any::<u64>(),
    ) {
        let next = deadline_retry_wait(loop_wait, hint, remaining, &mut SplitMix(seed));
        let hint = hint.unwrap_or(0);
        match remaining {
            Some(remaining) if remaining <= RETRY_DEADLINE_MARGIN_MS => {
                if remaining <= DEADLINE_RETRY_FLOOR_MIN_MS {
                    prop_assert_eq!(next, None);
                } else {
                    let next = next.unwrap();
                    let last_attempt = remaining - DEADLINE_RETRY_FLOOR_MIN_MS;
                    prop_assert!(next >= DEADLINE_RETRY_FLOOR_MIN_MS);
                    prop_assert!(next < remaining);
                    prop_assert!(next >= hint.min(last_attempt));
                    prop_assert!(next <= DEADLINE_RETRY_FLOOR_MAX_MS.max(hint.min(last_attempt)));
                }
            }
            _ => prop_assert_eq!(next, Some(clamp_retry_wait(loop_wait.max(hint), remaining))),
        }
    }

    #[test]
    fn rebind_delay_never_lets_a_carried_permit_lapse(
        role in role(),
        remaining in proptest::option::of(0_u64..=200_000),
        seed in any::<u64>(),
    ) {
        let delay = epoch_rebind_delay(role, remaining, &mut SplitMix(seed));
        prop_assert!(delay <= role.window_ms());
        if let Some(remaining) = remaining {
            prop_assert!(delay == 0 || delay + REBIND_PERMIT_MARGIN_MS <= remaining);
        }
    }
}
