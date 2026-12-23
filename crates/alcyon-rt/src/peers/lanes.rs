// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! What the threads of one peer share: which session, or which connections of one, they are at.
//!
//! Between two Alcyon a session may be several connections, *lanes* (`tune.alcyon.peers-lanes`),
//! with a thread each at both ends. Every lane is a session of the protocol for the entries of
//! some shards. An entry goes over one lane only, so what is sent of it stays in order, and the
//! lanes need not wait for each other.
//!
//! The first lane is the ordinary session: it agrees with the peer on how many there are, and
//! the side that connected it connects the others. They are one *group*, told by its epoch: when
//! one is lost all are, or the entries of that one would silently go stale. **No lane of a group
//! begins before the last one of the group before has ended**: an entry may be in another lane
//! than it was, and what the old one still held would come after what is newer.

use super::session::RETRY;
use std::net::SocketAddr;
use std::time::Instant;

#[derive(Debug, Default)]
pub(super) struct Group {
    /// 0 when there is none.
    epoch: u64,
    /// How many lanes it has, and where this side connects them to: all to one address. `None`
    /// when the peer connects them.
    count: usize,
    to: Option<SocketAddr>,
    /// The epoch each thread is at work for, 0 for none.
    at_work: Vec<u64>,
    /// When its size was agreed, and how many of its lanes were open since.
    since: Option<Instant>,
    opened: usize,
    /// The peer teaches: how many lanes are at their end, and one of them said it was not all.
    lesson: bool,
    learned: usize,
    partial: bool,
    /// Lanes over which the peer confirmed it has learned; and the same for a whole group.
    confirmed: usize,
    all_confirmed: bool,
    /// The lanes could not be opened: the next group is one session.
    alone: bool,
    /// The threads are not needed any more.
    over: bool,
}

impl Group {
    pub(super) fn new(threads: usize) -> Self {
        Self { at_work: vec![0; threads], count: 1, ..Self::default() }
    }

    /// Every thread is done with the group before.
    pub(super) fn is_quiet(&self) -> bool {
        self.at_work.iter().all(|e| *e == 0)
    }

    /// The first lane begins a group.
    pub(super) fn begin(&mut self, epoch: u64, to: Option<SocketAddr>) {
        debug_assert!(self.is_quiet());
        let at_work = std::mem::take(&mut self.at_work);
        *self = Self { epoch, to, at_work, all_confirmed: self.all_confirmed, alone: self.alone, ..Self::new(0) };
        self.at_work[0] = epoch;
    }

    /// How many lanes to ask for: once only one after they could not be opened.
    pub(super) fn wanted(&mut self) -> usize {
        if std::mem::take(&mut self.alone) { 1 } else { self.at_work.len() }
    }

    /// Both sides agree that the group of the first lane has `count` lanes.
    pub(super) fn agreed(&mut self, count: usize, now: Instant) {
        (self.count, self.since) = (count, Some(now));
    }

    pub(super) fn count(&self) -> usize {
        self.count
    }

    pub(super) fn is(&self, epoch: u64) -> bool {
        self.epoch == epoch
    }

    /// Whether the peer may open `lane` of the group `epoch`.
    pub(super) fn awaits(&self, lane: usize, epoch: u64) -> bool {
        self.is(epoch) && self.to.is_none() && self.is_free(lane)
    }

    fn is_free(&self, lane: usize) -> bool {
        lane < self.count && self.at_work[lane] == 0
    }

    /// `lane` goes to work when it is to be connected from here: for which group, and to where.
    pub(super) fn connects(&mut self, lane: usize) -> Option<(u64, SocketAddr)> {
        let to = self.to.filter(|_| self.epoch != 0 && self.is_free(lane))?;
        self.at_work[lane] = self.epoch;
        Some((self.epoch, to))
    }

    /// The peer is at `new` now: whether the group is with the address before.
    pub(super) fn moved(&mut self, new: SocketAddr) -> bool {
        // What could not be done there may be possible here.
        self.alone = false;
        self.to.is_some_and(|to| to != new)
    }

    /// `lane` goes to work on a connection of the peer.
    pub(super) fn takes(&mut self, lane: usize, epoch: u64) -> bool {
        let takes = self.awaits(lane, epoch);
        if takes {
            self.at_work[lane] = epoch;
        }
        takes
    }

    pub(super) fn opened(&mut self) {
        self.opened += 1;
    }

    /// Lanes are missing, and were waited for.
    pub(super) fn is_overdue(&self, now: Instant) -> bool {
        self.opened < self.count && self.since.is_some_and(|t| now >= t + RETRY)
    }

    /// A lane of `epoch` is lost, and the group with it; `true` the first time. `alone` when it
    /// may be because of there being several.
    pub(super) fn end(&mut self, epoch: u64, alone: bool) -> bool {
        let ends = epoch != 0 && self.is(epoch);
        if ends {
            self.epoch = 0;
            self.alone = alone && self.to.is_some();
        }
        ends
    }

    /// The thread of `lane` holds nothing of its group any more.
    pub(super) fn leave(&mut self, lane: usize) {
        self.at_work[lane] = 0;
    }

    /// The peer teaches, over all lanes; `false` when the group of `epoch` is over.
    pub(super) fn teaches(&mut self, epoch: u64) -> bool {
        self.lesson |= self.is(epoch);
        self.is(epoch)
    }

    pub(super) fn has_lesson(&self) -> bool {
        self.lesson
    }

    /// The lesson over a lane of `epoch` is at its end. When it was the last one: whether it was all.
    pub(super) fn learned(&mut self, epoch: u64, complete: bool) -> Option<bool> {
        if !self.is(epoch) {
            return None;
        }
        self.learned += 1;
        self.partial |= !complete;
        (self.learned == self.count).then_some(!self.partial)
    }

    pub(super) fn confirmed(&mut self) {
        self.confirmed += 1;
        self.all_confirmed |= self.confirmed == self.count;
    }

    /// The process that takes over knows all this one taught it.
    pub(super) fn all_confirmed(&self) -> bool {
        self.all_confirmed
    }

    pub(super) fn finish(&mut self) {
        self.over = true;
    }

    pub(super) fn is_over(&self) -> bool {
        self.over
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_next_group_waits_for_the_last_lane_of_the_one_before() {
        let now = Instant::now();
        let mut g = Group::new(3);
        let to = SocketAddr::from(([127, 0, 0, 1], 1));
        assert_eq!(g.wanted(), 3);
        g.begin(7, Some(to));
        assert_eq!(g.connects(1), None, "nothing is agreed yet");
        g.agreed(2, now);
        assert_eq!((g.connects(1), g.connects(1), g.connects(2)), (Some((7, to)), None, None));
        assert!(!g.takes(1, 7) && !g.is_overdue(now) && g.is_overdue(now + RETRY));
        assert!(g.end(7, true) && !g.end(7, true), "once");
        g.leave(0);
        assert!(!g.is_quiet() && g.connects(1).is_none());
        g.leave(1);
        assert!(g.is_quiet());
        assert_eq!((g.wanted(), g.wanted()), (1, 3), "one session, then lanes again");
        g.begin(8, Some(to));
        assert!(g.end(8, true) && !g.moved(to) && g.moved(SocketAddr::from(([127, 0, 0, 2], 1))));
        assert_eq!(g.wanted(), 3, "lanes may be possible there");
    }

    #[test]
    fn what_a_group_that_is_over_learned_does_not_count() {
        let mut g = Group::new(2);
        g.begin(7, None);
        g.agreed(2, Instant::now());
        assert!(g.teaches(7) && g.has_lesson());
        assert_eq!(g.learned(7, true), None);
        assert!(g.end(7, true));
        assert!(!g.teaches(7) && g.learned(7, true).is_none());
        g.leave(0);
        g.begin(8, None);
        assert!(!g.has_lesson() && g.wanted() == 2, "it was the peer's");
        assert_eq!(g.learned(8, false), Some(false));
    }
}
