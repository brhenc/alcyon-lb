// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from HAProxy src/flt_bwlim.c and include/haproxy/freq_ctr.h.
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! What a `filter bwlim-in|bwlim-out` lets go now, and how long the rest waits
//! (`bwlim_apply_limit`, T701): arithmetic on a frequency counter's values, no clock and no
//! state of its own.

/// A frequency counter as it reads now: the time since its period began, and its counts.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Counts {
    pub elapsed_ms: u64,
    pub curr: u64,
    pub prev: u64,
}

impl Counts {
    /// `freq_ctr_total`: the events of the sliding period, `pend` more included, times `period`.
    fn total(self, period: u64, pend: u64) -> u64 {
        let (past, curr, left) = if self.elapsed_ms <= period {
            (self.prev, self.curr, period - self.elapsed_ms)
        } else {
            (self.curr, 0, (2 * period).saturating_sub(self.elapsed_ms))
        };
        past.saturating_mul(left).saturating_add((curr + pend).saturating_mul(period))
    }

    /// `freq_ctr_overshoot_period`: how far the period's count is ahead of a steady `limit`.
    fn overshoot(self, period: u64, limit: u64) -> u64 {
        if self.elapsed_ms > period {
            return 0;
        }
        self.curr.saturating_sub(self.elapsed_ms * limit / period)
    }
}

/// The limit applied: `limit` bytes per `period_ms`, both above 0, shared by `users` streams.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limit {
    pub limit: u32,
    pub period_ms: u32,
    pub min_size: u32,
    pub users: u32,
}

/// What may go, and the milliseconds before anything more may (0: no wait).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Grant {
    pub send: u64,
    pub wait_ms: u32,
}

/// The longest wait given: half the range of a tick is the most a timer can express.
const MAX_WAIT: u64 = 1 << 30;

/// What of `len` bytes (at least 1) may go now. The caller counts `send` and, with a wait, asks
/// again only once it is over.
#[must_use]
pub fn decide(counts: Counts, l: Limit, len: u64) -> Grant {
    let (limit, period, min_size, users) = (u64::from(l.limit), u64::from(l.period_ms), u64::from(l.min_size), u64::from(l.users.max(1)));
    let after = |ms: u64| u32::try_from(ms.clamp(1, MAX_WAIT)).unwrap_or(1);
    let per_limit = |bytes: u64| bytes.saturating_mul(period).saturating_mul(users);
    // Ahead of a steady rate: nothing goes. Without this a stream would spend the limit as
    // fast as it can, then stand still for the rest of the period.
    let over = counts.overshoot(period, limit);
    if over > 0 {
        return Grant { send: 0, wait_ms: after(per_limit(min_size + over) / limit) };
    }
    let remain = limit - limit.min(counts.total(period, 0) / period);
    let tokens = remain.div_ceil(users);
    let (mut send, mut wait) = (len.min(tokens), 0);
    if tokens < len && tokens < min_size {
        // A small burst when the whole quota has room for it, paid for by a longer wait.
        send = len.min(min_size);
        if send <= remain {
            wait = per_limit(send - tokens).div_ceil(limit);
        } else {
            send = if limit < send { remain } else { 0 };
        }
    }
    if send == len {
        return Grant { send, wait_ms: 0 };
    }
    // `next_event_delay_period`, once `send` is counted.
    let pend = (len - send).min(min_size.saturating_mul(users));
    let excess = counts.total(period, send + pend).checked_sub(limit * period);
    wait += excess.map_or(0, |e| (e / limit).max(1));
    Grant { send, wait_ms: after(wait) }
}

#[cfg(test)]
mod tests {
    use super::*;

    const L: Limit = Limit { limit: 20_000, period_ms: 1000, min_size: 0, users: 1 };

    fn at(elapsed_ms: u64, curr: u64, prev: u64) -> Counts {
        Counts { elapsed_ms, curr, prev }
    }

    #[test]
    fn an_empty_counter_gives_what_there_is_up_to_the_limit() {
        assert_eq!(decide(at(0, 0, 0), L, 15_000), Grant { send: 15_000, wait_ms: 0 });
        // The rest waits for the sliding period: the counter is full, 1 ms at least.
        assert_eq!(decide(at(0, 0, 0), L, 50_000), Grant { send: 20_000, wait_ms: 1 });
    }

    #[test]
    fn ahead_of_the_steady_rate_nothing_goes() {
        // 15 kB at 0 ms are due at 750 ms; `min-size` more makes it 1 s.
        assert_eq!(decide(at(0, 15_000, 0), L, 9000), Grant { send: 0, wait_ms: 750 });
        assert_eq!(decide(at(0, 15_000, 0), Limit { min_size: 5000, ..L }, 9000), Grant { send: 0, wait_ms: 1000 });
        // Twice as long with two users.
        assert_eq!(decide(at(0, 15_000, 0), Limit { users: 2, ..L }, 9000).wait_ms, 1500);
        assert_eq!(decide(at(750, 15_000, 0), L, 9000), Grant { send: 5000, wait_ms: 1 });
    }

    #[test]
    fn the_period_slides() {
        // Half of the last period still counts at its middle, none of it two periods on.
        assert_eq!(decide(at(500, 0, 20_000), L, 20_000).send, 10_000);
        assert_eq!(decide(at(1500, 20_000, 20_000), L, 20_000).send, 10_000);
        assert_eq!(decide(at(5000, 20_000, 20_000), L, 20_000), Grant { send: 20_000, wait_ms: 0 });
    }

    #[test]
    fn min_size_is_a_burst_when_the_quota_has_room() {
        let l = Limit { min_size: 5000, users: 10, ..L };
        // 2000 each: 5000 go, the 3000 more than its share wait 1.5 s.
        assert_eq!(decide(at(0, 0, 0), l, 5000), Grant { send: 5000, wait_ms: 0 });
        assert_eq!(decide(at(0, 0, 0), l, 9000), Grant { send: 5000, wait_ms: 1500 });
        // Not enough left for one: nothing.
        let g = decide(at(900, 18_000, 0), Limit { users: 1, ..l }, 9000);
        assert_eq!((g.send, g.wait_ms), (0, 150));
        // A limit under `min-size`: what is left goes.
        assert_eq!(decide(at(0, 0, 0), Limit { limit: 1000, min_size: 5000, ..L }, 9000).send, 1000);
    }

    #[test]
    fn a_wait_is_never_longer_than_a_timer() {
        let l = Limit { limit: 1, period_ms: u32::MAX, min_size: u32::MAX, users: u32::MAX };
        assert_eq!(decide(at(0, u64::from(u32::MAX), 0), l, 1).wait_ms, 1 << 30);
    }
}
