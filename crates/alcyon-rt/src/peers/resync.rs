// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from HAProxy src/peers.c.
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! Who a process that has just started learns the tables of a section from: the process it
//! replaces, else one of the other peers, one at a time, else nobody.

use std::time::{Duration, Instant};

/// How long each of them is waited for.
const PATIENCE: Duration = Duration::from_secs(5);
/// How long the names of the peers are waited for, when DNS has them.
const NAMES: Duration = Duration::from_secs(30);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Stage {
    FromLocal,
    FromRemote,
    Finished,
}

#[derive(Debug)]
pub(super) struct Resync {
    stage: Stage,
    /// When to give the stage up, unless a peer is teaching.
    deadline: Instant,
    /// The peer that is teaching.
    teacher: Option<usize>,
    /// This process replaces another one.
    replaces: bool,
    /// How many remote peers there are; the local one comes after them.
    remotes: usize,
    /// The part of the tables each remote peer has, 0 for all; and whether that was learned.
    parts: Vec<i32>,
    known: Vec<bool>,
    /// Who the peers are is not known yet.
    unnamed: bool,
}

impl Resync {
    pub(super) fn new(now: Instant, replaces: bool, remotes: usize) -> Self {
        Self { stage: Stage::FromLocal, deadline: now + PATIENCE, teacher: None, replaces, remotes, parts: vec![0; remotes], known: vec![false; remotes], unnamed: false }
    }

    /// The peers have parts of the tables only: one of each part is to teach.
    pub(super) fn in_parts(self, parts: Vec<i32>) -> Self {
        Self { parts, ..self }
    }

    /// DNS says who the peers are ([`Self::named`]).
    pub(super) fn by_name(self) -> Self {
        Self { unnamed: true, ..self }
    }

    /// DNS has answered: from here on the peers have the usual time.
    pub(super) fn named(&mut self, now: Instant) {
        if std::mem::take(&mut self.unnamed) && self.stage == Stage::FromRemote && self.teacher.is_none() {
            self.deadline = now + PATIENCE;
        }
    }

    /// `peer` has taught its part. Whether nothing is left to learn from another one.
    fn knows(&mut self, peer: usize) -> bool {
        // The process before has all of it.
        let part = self.parts.get(peer).copied().unwrap_or(0);
        self.known.iter_mut().zip(&self.parts).filter(|(_, p)| **p == part).for_each(|(k, _)| *k = true);
        part == 0 || self.known.iter().zip(&self.parts).all(|(known, p)| *known || *p == 0)
    }

    /// Where it has come to.
    pub(super) fn stage(&mut self, now: Instant) -> Stage {
        if self.teacher.is_none() {
            if self.stage == Stage::FromLocal && (!self.replaces || now >= self.deadline) {
                self.stage = Stage::FromRemote;
                self.deadline = now + if self.unnamed { NAMES } else { PATIENCE };
            }
            if self.stage == Stage::FromRemote && (self.remotes == 0 || now >= self.deadline) {
                self.stage = Stage::Finished;
            }
        }
        self.stage
    }

    /// When [`Self::stage`] may change by itself.
    pub(super) fn deadline(&self) -> Option<Instant> {
        (self.stage != Stage::Finished && self.teacher.is_none()).then_some(self.deadline)
    }

    /// Whether the changes made here may go out. What a new process counted before it learned
    /// the tables would replace what the others have counted; one that replaces no other has
    /// nothing better to wait for.
    pub(super) fn may_push(&mut self, now: Instant) -> bool {
        !self.replaces || self.stage(now) == Stage::Finished
    }

    /// Has remote peer `peer` teach, if one is wanted.
    pub(super) fn ask(&mut self, peer: usize, now: Instant) -> bool {
        let wanted = self.stage(now) == Stage::FromRemote && self.teacher.is_none() && !self.known[peer];
        if wanted {
            self.teacher = Some(peer);
        }
        wanted
    }

    /// The process before this one has connected and teaches, unasked; `false` when it is no
    /// longer waited for.
    pub(super) fn came(&mut self, now: Instant) -> bool {
        let wanted = self.stage(now) == Stage::FromLocal && self.teacher.is_none();
        if wanted {
            self.teacher = Some(self.remotes);
        }
        wanted
    }

    /// `peer` has taught all it knows, which is everything if `complete`.
    pub(super) fn learned(&mut self, peer: usize, complete: bool, now: Instant) {
        if self.teacher != Some(peer) {
            return;
        }
        self.left(peer, now);
        if complete && self.knows(peer) {
            self.stage = Stage::Finished;
        } else if self.stage == Stage::FromLocal {
            // The others may know the rest.
            self.stage = Stage::FromRemote;
        }
    }

    /// The session with `peer` is over. One that was teaching may come back.
    pub(super) fn left(&mut self, peer: usize, now: Instant) {
        if self.teacher == Some(peer) {
            self.teacher = None;
            self.deadline = now + PATIENCE;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_process_that_replaces_none_asks_a_remote_peer_at_once_and_pushes_meanwhile() {
        let t = Instant::now();
        let mut r = Resync::new(t, false, 2);
        assert!(r.may_push(t) && r.ask(1, t));
        assert!(!r.ask(0, t), "one at a time");
        assert_eq!((r.stage(t + PATIENCE * 9), r.deadline()), (Stage::FromRemote, None), "a teacher is not hurried");
        r.learned(0, true, t);
        assert_eq!(r.stage(t), Stage::FromRemote, "not the teacher");
        r.learned(1, true, t);
        assert_eq!((r.stage(t), r.deadline()), (Stage::Finished, None));
        assert!(!r.ask(0, t));
    }

    #[test]
    fn the_next_peer_is_asked_when_one_leaves_or_knows_a_part() {
        let t = Instant::now();
        let mut r = Resync::new(t, false, 2);
        assert!(r.ask(0, t));
        r.left(0, t + PATIENCE);
        assert!(r.ask(1, t + PATIENCE));
        r.learned(1, false, t + PATIENCE * 2);
        assert_eq!(r.deadline(), Some(t + PATIENCE * 3));
        assert_eq!(r.stage(t + PATIENCE * 3), Stage::Finished);
    }

    #[test]
    fn a_process_that_replaces_another_waits_for_it_and_pushes_when_it_knows() {
        let t = Instant::now();
        let mut r = Resync::new(t, true, 1);
        assert!(!r.may_push(t) && !r.ask(0, t));
        let later = t + PATIENCE;
        assert!(r.ask(0, later) && !r.may_push(later));
        r.learned(0, true, later);
        assert!(r.may_push(later));
    }

    #[test]
    fn one_peer_of_each_part_teaches() {
        let t = Instant::now();
        let mut r = Resync::new(t, false, 4).in_parts(vec![1, 1, 2, 0]);
        assert!(r.ask(0, t));
        r.learned(0, true, t);
        assert!(r.stage(t) == Stage::FromRemote && !r.ask(1, t) && !r.ask(0, t));
        assert!(r.ask(2, t));
        r.learned(2, true, t);
        assert_eq!(r.stage(t), Stage::Finished);
        // One that has all of it is enough.
        let mut r = Resync::new(t, false, 4).in_parts(vec![1, 1, 2, 0]);
        assert!(r.ask(3, t));
        r.learned(3, true, t);
        assert_eq!(r.stage(t), Stage::Finished);
        // A part nobody teaches is given up.
        let mut r = Resync::new(t, false, 2).in_parts(vec![1, 2]);
        assert!(r.ask(0, t));
        r.learned(0, true, t);
        assert_eq!(r.stage(t + PATIENCE), Stage::Finished);
    }

    #[test]
    fn the_process_before_teaches_when_it_comes_in_time() {
        let t = Instant::now();
        let mut r = Resync::new(t, true, 1);
        assert!(r.came(t) && !r.came(t));
        assert_eq!(r.stage(t + PATIENCE * 9), Stage::FromLocal, "a teacher is not hurried");
        r.left(1, t);
        assert!(r.came(t), "it may come back");
        r.learned(1, false, t);
        assert!(r.ask(0, t) && !r.came(t), "the others know the rest");
        let mut r = Resync::new(t, true, 1);
        assert!(r.came(t));
        r.learned(1, true, t);
        assert!(r.may_push(t) && !r.ask(0, t));
        assert!(!Resync::new(t, true, 1).came(t + PATIENCE), "too late");
        assert!(!Resync::new(t, false, 1).came(t), "this process replaces none");
    }

    #[test]
    fn the_time_for_the_peers_begins_when_they_have_names() {
        let t = Instant::now();
        let mut r = Resync::new(t, false, 2).by_name();
        assert_eq!(r.stage(t + PATIENCE * 2), Stage::FromRemote, "nobody could be asked yet");
        let at = t + PATIENCE * 3;
        r.named(at);
        assert_eq!((r.stage(at), r.deadline()), (Stage::FromRemote, Some(at + PATIENCE)));
        r.named(at + PATIENCE / 2);
        assert_eq!(r.deadline(), Some(at + PATIENCE), "only the first answer counts");
        assert!(r.ask(1, at));
        r.learned(1, true, at);
        assert_eq!(r.stage(at), Stage::Finished);
        // No answer at all.
        let mut r = Resync::new(t, false, 2).by_name();
        assert_eq!((r.stage(t), r.stage(t + NAMES)), (Stage::FromRemote, Stage::Finished));
        // A peer that needs no DNS teaches meanwhile, and the answer does not hurry it.
        let mut r = Resync::new(t, false, 2).by_name();
        assert!(r.ask(0, t));
        r.named(t);
        assert_eq!((r.deadline(), r.stage(t + NAMES)), (None, Stage::FromRemote));
        // The process before comes first, and has its own time.
        let mut r = Resync::new(t, true, 2).by_name();
        assert_eq!((r.stage(t), r.deadline()), (Stage::FromLocal, Some(t + PATIENCE)));
        r.named(t + PATIENCE / 2);
        assert_eq!(r.deadline(), Some(t + PATIENCE));
        assert_eq!((r.stage(t + PATIENCE), r.deadline()), (Stage::FromRemote, Some(t + PATIENCE * 2)));
    }

    #[test]
    fn alone_it_has_nobody_to_ask() {
        let t = Instant::now();
        assert_eq!(Resync::new(t, false, 0).stage(t), Stage::Finished);
        let mut r = Resync::new(t, true, 0);
        assert_eq!((r.stage(t), r.stage(t + PATIENCE)), (Stage::FromLocal, Stage::Finished));
    }
}
