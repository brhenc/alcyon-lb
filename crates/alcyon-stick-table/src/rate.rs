// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! Sliding window frequency & rate calculation for stick tables.

use alcyon_peers::data::Rate;
use std::time::{Duration, Instant};

/// Sliding window frequency rate tracker
#[derive(Debug, Clone)]
pub struct SlidingRate {
    period_millis: u64,
    current_count: u64,
    previous_count: u64,
    window_start: Instant,
}

impl SlidingRate {
    /// Creates a sliding rate calculator for the given period in milliseconds.
    #[must_use]
    pub fn new(period_millis: u64) -> Self {
        Self::new_at(period_millis, Instant::now())
    }

    /// Creates a sliding rate calculator initialized at `now`.
    #[must_use]
    pub fn new_at(period_millis: u64, now: Instant) -> Self {
        Self {
            period_millis: period_millis.max(1),
            current_count: 0,
            previous_count: 0,
            window_start: now,
        }
    }

    /// Resets counts and window start in place without reallocating.
    pub fn reset_at(&mut self, now: Instant) {
        self.current_count = 0;
        self.previous_count = 0;
        self.window_start = now;
    }

    /// Creates a sliding rate calculator with explicit initial counts (for testing and simulation).
    #[must_use]
    pub fn with_counts(period_millis: u64, current_count: u64, previous_count: u64) -> Self {
        Self {
            period_millis: period_millis.max(1),
            current_count,
            previous_count,
            window_start: Instant::now(),
        }
    }

    /// Records `n` events (e.g. requests, connections, errors).
    pub fn tick(&mut self, n: u64) {
        self.advance_window();
        self.current_count = self.current_count.saturating_add(n);
    }

    /// Records `n` events at `now`, a clock reading the caller already has. One taken before the
    /// window began (another thread moved it on meanwhile) counts in that window.
    #[inline]
    pub fn tick_at(&mut self, n: u64, now: Instant) {
        let elapsed = now.saturating_duration_since(self.window_start);
        let elapsed_ms = elapsed.as_secs().saturating_mul(1000) + u64::from(elapsed.subsec_millis());
        if elapsed_ms >= self.period_millis {
            self.previous_count = if elapsed_ms >= self.period_millis.saturating_mul(2) { 0 } else { self.current_count };
            self.current_count = 0;
            self.window_start = now;
        }
        self.current_count = self.current_count.saturating_add(n);
    }

    /// Records `n` events at an explicit elapsed time offset from window start (useful for deterministic tests).
    pub fn tick_at_elapsed(&mut self, n: u64, elapsed_ms: u64) {
        self.advance_by_millis(elapsed_ms);
        self.current_count = self.current_count.saturating_add(n);
    }

    /// Sets the current count to `value` and clears the previous count, as `HAProxy` does when
    /// a `set table` stores a frequency counter: the reported rate then reads as `value`
    /// (`curr_ctr = value`, `prev_ctr = 0`, `curr_tick = now`).
    pub fn set_value(&mut self, value: u64) {
        self.current_count = value;
        self.previous_count = 0;
        self.window_start = Instant::now();
    }

    /// Computes the current rate (events per period) using weighted sliding window.
    #[must_use]
    pub fn rate(&self) -> u64 {
        let elapsed_ms = u64::try_from(self.window_start.elapsed().as_millis()).unwrap_or(u64::MAX);
        self.rate_at_elapsed(elapsed_ms)
    }

    /// Computes the sliding window rate at a specific elapsed duration (in milliseconds).
    ///
    /// Uses 128-bit intermediate arithmetic to guarantee zero overflow even under extreme
    /// counter magnitudes and wrap-around test conditions.
    #[must_use]
    pub fn rate_at_elapsed(&self, elapsed_ms: u64) -> u64 {
        if self.period_millis == 0 {
            return 0;
        }
        let two_periods = self.period_millis.saturating_mul(2);
        if elapsed_ms >= two_periods {
            0
        } else if elapsed_ms >= self.period_millis {
            let remaining = two_periods.saturating_sub(elapsed_ms);
            let num = u128::from(self.current_count) * u128::from(remaining);
            u64::try_from(num / u128::from(self.period_millis)).unwrap_or(u64::MAX)
        } else {
            let remaining = self.period_millis.saturating_sub(elapsed_ms);
            let num = u128::from(self.previous_count) * u128::from(remaining);
            let prev_weighted =
                u64::try_from(num / u128::from(self.period_millis)).unwrap_or(u64::MAX);
            self.current_count.saturating_add(prev_weighted)
        }
    }

    /// Advances the window given elapsed milliseconds since `window_start`.
    pub fn advance_by_millis(&mut self, elapsed_ms: u64) {
        let two_periods = self.period_millis.saturating_mul(2);
        if elapsed_ms >= two_periods {
            self.previous_count = 0;
            self.current_count = 0;
            self.window_start = Instant::now();
        } else if elapsed_ms >= self.period_millis {
            self.previous_count = self.current_count;
            self.current_count = 0;
            self.window_start = Instant::now();
        }
    }

    fn advance_window(&mut self) {
        let elapsed_ms = u64::try_from(self.window_start.elapsed().as_millis()).unwrap_or(u64::MAX);
        self.advance_by_millis(elapsed_ms);
    }

    /// The rate as a peer is told it: the age of the window and its two counts. The period is not
    /// part of it.
    #[must_use]
    pub fn to_wire(&self, now: Instant) -> Rate {
        let cut = |v: u64| u32::try_from(v).unwrap_or(u32::MAX);
        let age = now.saturating_duration_since(self.window_start).as_millis();
        Rate { age_ms: u32::try_from(age).unwrap_or(u32::MAX), current: cut(self.current_count), previous: cut(self.previous_count) }
    }

    /// Takes the window and the counts a peer sent.
    pub fn set_from_wire(&mut self, now: Instant, rate: Rate) {
        self.current_count = rate.current.into();
        self.previous_count = rate.previous.into();
        // Older than the clock can tell: two periods ago at least, so nothing counts any more.
        self.window_start = now.checked_sub(Duration::from_millis(rate.age_ms.into())).unwrap_or(self.window_start);
    }

    /// Returns the period in milliseconds.
    #[must_use]
    pub const fn period_millis(&self) -> u64 {
        self.period_millis
    }

    /// Returns the current count.
    #[must_use]
    pub const fn current_count(&self) -> u64 {
        self.current_count
    }

    /// Returns the previous count.
    #[must_use]
    pub const fn previous_count(&self) -> u64 {
        self.previous_count
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sliding_rate() {
        let mut rate = SlidingRate::new(1000);
        rate.tick(10);
        assert!(rate.rate() >= 10);
    }

    #[test]
    fn a_tick_at_a_given_time_moves_the_window_as_the_clock_would() {
        let t0 = Instant::now();
        let at = |ms| t0 + std::time::Duration::from_millis(ms);
        let mut r = SlidingRate::new_at(1000, t0);
        r.tick_at(5, at(999));
        assert_eq!((r.current_count(), r.previous_count()), (5, 0));
        r.tick_at(1, at(1000));
        assert_eq!((r.current_count(), r.previous_count()), (1, 5), "the next period");
        r.tick_at(1, at(500));
        assert_eq!((r.current_count(), r.previous_count()), (2, 5), "a reading from before the window");
        r.tick_at(3, at(3000));
        assert_eq!((r.current_count(), r.previous_count()), (3, 0), "two periods without an event");
    }
}
