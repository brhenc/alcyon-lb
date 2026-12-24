// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! The bandwidth limits of a stream (`filter bwlim-in|bwlim-out`, `set-bandwidth-limit`; C0383,
//! T701), as `HAProxy`'s `flt_bwlim.c` applies them. What goes and how long the rest waits is
//! [`alcyon_stick_table::bwlim::decide`]; here is the state a stream keeps, only once a rule
//! limits it ([`crate::proxy::RareStream`]), and what of a buffer the limits let through.
//!
//! Only payload is limited: heads, chunk lines and trailers go freely. What a limiter let
//! through is counted once, when it does; what the socket or the client's window did not take
//! of it stays granted ([`Limiter::granted`]).

use crate::txn::MsgState;
use alcyon_config::{BwlimDirection, BwlimFilter};
use alcyon_sched::Tick;
use alcyon_stick_table::bwlim::{decide, Counts, Limit};

/// One filter's limit on the stream.
struct Limiter {
    /// The filter: the address of its declaration.
    of: usize,
    out: bool,
    limit: Limit,
    /// The bytes let through (`bytes_rate`): when the period began, its count, the last one's.
    /// They outlive another run of the rule, as in `HAProxy`.
    tick: Tick,
    curr: u64,
    prev: u64,
    /// Nothing goes before this.
    exp: Tick,
    /// Let through and not gone yet.
    granted: u64,
}

impl Limiter {
    /// What of `len` more bytes goes, counted.
    fn allow(&mut self, now: Tick, len: u64) -> u64 {
        if self.exp.is_set() && !self.exp.is_expired(now) {
            return 0;
        }
        self.exp = Tick::ETERNITY;
        if len == 0 {
            return 0;
        }
        let period = self.limit.period_ms;
        // A counter that never ran has no period: nothing of it counts.
        let elapsed = if self.tick.is_set() { now.0.wrapping_sub(self.tick.0) } else { u32::MAX };
        let g = decide(Counts { elapsed_ms: elapsed.into(), curr: self.curr, prev: self.prev }, self.limit, len);
        if elapsed >= period {
            // `update_freq_ctr_period_slow`: the next period follows the last without a gap.
            let next = self.tick.0.wrapping_add(period);
            let missed = !self.tick.is_set() || now.0.wrapping_sub(next) >= period;
            (self.prev, self.tick) = if missed { (0, now) } else { (self.curr, Tick(next)) };
            self.curr = 0;
        }
        self.curr += g.send;
        self.granted += g.send;
        if g.wait_ms > 0 {
            self.exp = now.add(g.wait_ms);
        }
        g.send
    }
}

/// One direction's side of [`Bwlims`].
#[derive(Clone, Copy)]
struct Side {
    /// When the next bytes may go: a deadline of the stream.
    wake: Tick,
    /// What the last [`Bwlims::window`] let through, less what went.
    granted: u64,
    /// The limits hold all there is: the socket is not polled for writing.
    held: bool,
}

const IDLE: Side = Side { wake: Tick::ETERNITY, granted: 0, held: false };

/// The limits of a stream, in the order the rules set them.
pub struct Bwlims {
    list: Vec<Limiter>,
    /// The time of the pass ([`Bwlims::stamp`]).
    now: Tick,
    /// `bwlim-in`'s and `bwlim-out`'s.
    sides: [Side; 2],
}

impl Default for Bwlims {
    fn default() -> Self {
        Bwlims { list: Vec::new(), now: Tick::ETERNITY, sides: [IDLE; 2] }
    }
}

impl Bwlims {
    /// Whether a rule limits the stream.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.list.is_empty()
    }

    /// The stream is over; the room for the limits stays.
    pub fn clear(&mut self) {
        self.list.clear();
        self.sides = [IDLE; 2];
    }

    #[must_use]
    pub fn footprint(&self) -> usize {
        self.list.capacity() * std::mem::size_of::<Limiter>()
    }

    pub fn stamp(&mut self, now: Tick) {
        self.now = now;
    }

    /// `set-bandwidth-limit` (`bwlim_set_limit`) for the filter `name` of `filters`: a limit or
    /// a period not given, or 0, is the filter's default. A name no filter has (the load refuses
    /// it) limits nothing.
    pub fn arm(&mut self, filters: &[BwlimFilter], name: &str, limit: Option<u32>, period_ms: Option<u32>) {
        let Some(f) = filters.iter().find(|f| f.name == name) else { return };
        let limit = Limit {
            limit: limit.filter(|v| *v > 0).unwrap_or(f.default_limit),
            period_ms: period_ms.filter(|v| *v > 0).unwrap_or(f.default_period_ms),
            min_size: f.min_size,
            users: 1,
        };
        let of = std::ptr::from_ref(f).addr();
        if let Some(l) = self.list.iter_mut().find(|l| l.of == of) {
            l.limit = limit;
            l.exp = Tick::ETERNITY;
        } else {
            let out = f.direction == BwlimDirection::Out;
            self.list.push(Limiter { of, out, limit, tick: Tick::ETERNITY, curr: 0, prev: 0, exp: Tick::ETERNITY, granted: 0 });
        }
    }

    /// How many bytes of `data` go now, `msg` being the message at its start.
    pub fn window(&mut self, out: bool, msg: MsgState, data: &[u8]) -> usize {
        let now = self.now;
        let there = msg.payload_upto(data, u64::MAX).1;
        let (mut pay, mut wake) = (there, Tick::ETERNITY);
        for l in self.list.iter_mut().filter(|l| l.out == out) {
            // Each limit sees what the ones before let through, and counts it once.
            let fresh = pay.saturating_sub(l.granted);
            l.allow(now, fresh);
            pay = pay.min(l.granted);
            wake = wake.earliest(l.exp);
        }
        let n = if pay == there { data.len() } else { msg.payload_upto(data, pay).0 };
        self.sides[usize::from(out)] = Side { wake, granted: pay, held: n == 0 && !data.is_empty() };
        n
    }

    /// Of what [`Self::window`] let through, `rest` did not go; `msg` is the message at its start.
    pub fn sent(&mut self, out: bool, msg: MsgState, rest: &[u8]) {
        let side = &mut self.sides[usize::from(out)];
        let left = msg.payload_upto(rest, u64::MAX).1;
        let went = side.granted.saturating_sub(left);
        side.granted = left;
        for l in self.list.iter_mut().filter(|l| l.out == out) {
            l.granted = l.granted.saturating_sub(went);
        }
    }

    /// Whether the limits hold back some of what there is, for later.
    #[must_use]
    pub fn holds_some(&self, out: bool) -> bool {
        self.sides[usize::from(out)].wake.is_set()
    }

    /// Whether the limits hold all there is to send.
    #[must_use]
    pub fn held(&self, out: bool) -> bool {
        let s = &self.sides[usize::from(out)];
        s.held && s.wake.is_set()
    }

    /// The next time held bytes may go.
    #[must_use]
    pub fn wake(&self) -> Tick {
        self.sides[0].wake.earliest(self.sides[1].wake)
    }

    /// The deadlines that passed are over: the pass that follows sends what may go and sets the
    /// next.
    pub fn expire(&mut self, now: Tick) {
        for s in &mut self.sides {
            if s.wake.is_expired(now) {
                s.wake = Tick::ETERNITY;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn filter(name: &str, limit: u32, direction: BwlimDirection) -> BwlimFilter {
        BwlimFilter { direction, name: name.into(), default_limit: limit, default_period_ms: 1000, min_size: 0 }
    }

    const TCP: MsgState = MsgState::Tunnel;

    #[test]
    fn what_was_let_through_and_did_not_go_is_not_counted_again() {
        let mut b = Bwlims::default();
        b.arm(&[filter("l", 1000, BwlimDirection::Out)], "l", None, None);
        b.stamp(Tick(5000));
        let data = [0u8; 4000];
        assert_eq!(b.window(true, TCP, &data), 1000);
        // The socket took 300 of them: the 700 others still may go, and nothing more.
        b.sent(true, TCP, &data[..700]);
        assert_eq!(b.window(true, TCP, &data), 700);
        b.sent(true, TCP, &[]);
        assert_eq!(b.window(true, TCP, &data), 0);
        assert!(b.held(true) && !b.held(false));
        // At the full rate a second later: a period of 1000 bytes, not 300.
        assert_eq!(b.wake(), Tick(5001));
        b.stamp(Tick(5999));
        assert_eq!(b.window(true, TCP, &data), 0);
        b.stamp(Tick(7000));
        assert_eq!(b.window(true, TCP, &data), 1000);
    }

    /// Half a second after the clock began, a counter that never ran is not half a period old.
    #[test]
    fn a_new_counter_starts_at_its_first_bytes() {
        let mut b = Bwlims::default();
        b.arm(&[filter("l", 1000, BwlimDirection::Out)], "l", None, None);
        b.stamp(Tick(500));
        assert_eq!(b.window(true, TCP, &[0; 400]), 400);
        b.sent(true, TCP, &[]);
        assert_eq!(b.window(true, TCP, &[0; 400]), 0);
        assert_eq!(b.wake(), Tick(900));
    }

    #[test]
    fn two_limits_count_each_byte_once() {
        let f = [filter("fast", 3000, BwlimDirection::Out), filter("slow", 1000, BwlimDirection::Out)];
        let mut b = Bwlims::default();
        b.arm(&f, "fast", None, None);
        b.arm(&f, "slow", None, None);
        b.arm(&f, "nosuch", None, None);
        b.stamp(Tick(5000));
        let data = [0u8; 4000];
        assert_eq!(b.window(true, TCP, &data), 1000);
        b.sent(true, TCP, &[]);
        assert_eq!((b.list[0].granted, b.list[0].curr), (2000, 3000), "2000 wait for the slow one");
        b.stamp(Tick(6500));
        assert_eq!(b.window(true, TCP, &data), 500);
        assert_eq!(b.window(false, TCP, &data), 4000, "the other direction has no limit");
    }

    #[test]
    fn the_rule_run_again_keeps_what_was_counted() {
        let f = [filter("l", 1000, BwlimDirection::In)];
        let mut b = Bwlims::default();
        b.arm(&f, "l", None, None);
        b.stamp(Tick(5000));
        assert_eq!(b.window(false, TCP, &[0; 4000]), 1000);
        b.sent(false, TCP, &[]);
        b.arm(&f, "l", Some(2000), Some(0));
        assert_eq!((b.list.len(), b.list[0].curr, b.list[0].limit.limit, b.list[0].limit.period_ms), (1, 1000, 2000, 1000));
        assert_eq!(b.window(false, TCP, &[0; 4000]), 0);
        b.expire(Tick(6000));
        assert_eq!(b.wake(), Tick::ETERNITY);
        b.clear();
        assert!(b.is_empty() && !b.held(false));
    }
}
