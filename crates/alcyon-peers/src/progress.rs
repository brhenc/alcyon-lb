// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! How far one peer has followed one table.
//!
//! The sender's changes are kept in `N` shards, each with positions of its own, but a peer
//! acknowledges update ids, one sequence for the table. The ids belong to the session: this
//! remembers which positions they stood for. It never holds the sender back, and what it no
//! longer knows it takes as not received: that is sent again at the next session, and an
//! entry received twice is the same entry.

/// Ids in a run at most: an acknowledgement inside a run says nothing about its position.
const RUN_IDS: u32 = 64;
/// Runs remembered. The oldest is forgotten first; a later one of the same shard covers it.
const RUNS: usize = 256;

/// Ids that follow one another and went to one shard.
#[derive(Debug, Clone, Copy, Default)]
struct Run {
    last_id: u32,
    ids: u32,
    shard: usize,
    position: u64,
}

#[derive(Debug, Clone)]
pub struct Progress<const N: usize> {
    sent: [u64; N],
    acked: [u64; N],
    /// The positions a lesson began at, while there is one.
    lesson: Option<[u64; N]>,
    /// The last id of the session, 0 before the first.
    last_id: u32,
    /// The last id the peer acknowledged.
    acked_id: u32,
    runs: [Run; RUNS],
    /// The oldest run, and how many there are.
    first: usize,
    len: usize,
}

impl<const N: usize> Default for Progress<N> {
    fn default() -> Self {
        Self { sent: [0; N], acked: [0; N], lesson: None, last_id: 0, acked_id: 0, runs: [Run::default(); RUNS], first: 0, len: 0 }
    }
}

impl<const N: usize> Progress<N> {
    /// The position of `shard` after which the peer has yet to be sent the changes.
    #[must_use]
    pub fn position(&self, shard: usize) -> u64 {
        self.sent[shard]
    }

    /// The id of the next update. A peer counts by itself those that follow one another, but
    /// not from the last one back to 1.
    #[must_use]
    pub fn next_id(&self) -> u32 {
        // 0 is what a peer that has received nothing acknowledges.
        self.last_id.checked_add(1).unwrap_or(1)
    }

    /// As if `last_id` updates were sent: a test cannot send the four billion before the ids go round.
    #[doc(hidden)]
    pub fn count_from(&mut self, last_id: u32) {
        self.last_id = last_id;
    }

    /// The id of the last update of the session and of the last one acknowledged, 0 for none.
    #[must_use]
    pub fn last_ids(&self) -> (u32, u32) {
        (self.last_id, self.acked_id)
    }

    fn count_id(&mut self) -> u32 {
        self.last_id = self.next_id();
        self.last_id
    }

    /// Nothing is to be written for `shard` up to `position`: what was there is gone.
    pub fn skipped(&mut self, shard: usize, position: u64) {
        self.sent[shard] = position;
    }

    /// The change at `position` of `shard` was written.
    pub fn sent(&mut self, shard: usize, position: u64) {
        let last_id = self.count_id();
        self.sent[shard] = position;
        if self.len > 0 {
            let run = &mut self.runs[(self.first + self.len - 1) % RUNS];
            if run.shard == shard && run.ids < RUN_IDS && last_id == run.last_id.wrapping_add(1) {
                *run = Run { last_id, ids: run.ids + 1, shard, position };
                return;
            }
        }
        if self.len == RUNS {
            self.forget_first();
        }
        self.runs[(self.first + self.len) % RUNS] = Run { last_id, ids: 1, shard, position };
        self.len += 1;
    }

    fn forget_first(&mut self) {
        self.first = (self.first + 1) % RUNS;
        self.len -= 1;
    }

    /// The peer received every update up to `id`. An id that was not sent means nothing.
    pub fn acknowledged(&mut self, id: u32) {
        let up_to = |id: u32, last: u32| last.wrapping_sub(id) < 1 << 31;
        if !up_to(id, self.last_id) {
            return;
        }
        self.acked_id = id;
        while self.len > 0 && up_to(self.runs[self.first].last_id, id) {
            let run = self.runs[self.first];
            self.acked[run.shard] = run.position;
            self.forget_first();
        }
    }

    /// A new session: what was not acknowledged is sent again, and the ids start over.
    pub fn restart(&mut self) {
        self.sent = self.acked;
        self.lesson = None;
        (self.last_id, self.acked_id) = (0, 0);
        (self.first, self.len) = (0, 0);
    }

    /// The positions the peer has acknowledged, to go on from in another session.
    #[must_use]
    pub fn reached(&self) -> &[u64; N] {
        &self.acked
    }

    /// Goes on from `reached` at the next [`Self::restart`].
    pub fn resume(&mut self, reached: &[u64; N]) {
        self.acked = *reached;
    }

    /// The peer asked for the whole table, whose shards are at `positions`.
    pub fn lesson_begins(&mut self, positions: [u64; N]) {
        self.lesson = Some(positions);
    }

    /// An entry of the lesson was written. It has an id as any update, but no position.
    pub fn taught(&mut self) {
        self.count_id();
    }

    /// The peer confirmed the lesson: it has all there was when it began, and is sent what
    /// changed since. `false` when there was no lesson to confirm.
    pub fn lesson_confirmed(&mut self) -> bool {
        let Some(positions) = self.lesson.take() else { return false };
        (self.sent, self.acked) = (positions, positions);
        (self.first, self.len) = (0, 0);
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_go_round_without_a_zero() {
        let mut p = Progress::<2> { last_id: u32::MAX - 1, ..Default::default() };
        p.sent(0, 10);
        assert_eq!((p.last_id, p.next_id()), (u32::MAX, 1));
        p.sent(0, 11);
        p.sent(1, 5);
        p.acknowledged(1);
        assert_eq!(p.acked, [11, 0]);
        p.acknowledged(2);
        assert_eq!(p.acked, [11, 5]);
    }
}
