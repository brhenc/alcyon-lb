// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! Who has which place among the peers DNS names (`peer-template`): no socket and no clock.
//!
//! The places are as many as the line says, and stay: a thread that looks at one never finds it
//! gone, only taken by another peer.

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Instant;

/// A peer, as its line or a record of the answer has it.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(super) struct Who {
    /// What it calls itself: of a record, the first label of the target.
    pub(super) name: String,
    /// The target, which its certificate is for; empty for one that has a line.
    pub(super) target: String,
    pub(super) port: u16,
    /// When it came with the record.
    pub(super) ip: Option<IpAddr>,
}

#[derive(Debug)]
struct Occupant {
    who: Arc<Who>,
    /// Since when it is in the answers no more.
    gone: Option<Instant>,
}

#[derive(Debug)]
pub(super) struct Members {
    places: Vec<Option<Occupant>>,
    /// Names that take no place: the local peer, and those with a line of their own.
    others: Vec<String>,
    /// The last answer had more peers than there are places.
    lacking: bool,
}

/// What an answer changed.
#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct Settled {
    /// Places with a new occupant, which begins from nothing.
    pub(super) taken: Vec<usize>,
    /// Places whose occupant has another address, or is back.
    pub(super) moved: Vec<usize>,
    /// Places whose occupant is in the answers no more.
    pub(super) gone: Vec<usize>,
    /// How many peers found no place.
    pub(super) without: usize,
}

impl Members {
    pub(super) fn new(places: usize, others: Vec<String>) -> Self {
        Self { places: (0..places).map(|_| None).collect(), others, lacking: false }
    }

    pub(super) fn places(&self) -> usize {
        self.places.len()
    }

    /// Whether places are missing now, `without` peers having none, and were not before.
    pub(super) fn lacks(&mut self, without: usize) -> bool {
        !std::mem::replace(&mut self.lacking, without > 0) && without > 0
    }

    /// Who has `place`.
    pub(super) fn who(&self, place: usize) -> Option<&Arc<Who>> {
        self.places[place].as_ref().map(|o| &o.who)
    }

    /// Whether to connect to whoever has `place`. A session there is goes on without.
    pub(super) fn is_wanted(&self, place: usize) -> bool {
        self.places[place].as_ref().is_some_and(|o| o.gone.is_none())
    }

    fn find(&self, name: &str) -> Option<usize> {
        self.places.iter().position(|p| p.as_ref().is_some_and(|o| o.who.name == name))
    }

    /// One nobody ever had, else that of the peer gone for the longest time. One that is `busy`
    /// has a session.
    fn vacant(&self, busy: impl Fn(usize) -> bool) -> Option<usize> {
        self.places.iter().position(Option::is_none).or_else(|| {
            let gone = self.places.iter().enumerate().filter_map(|(at, p)| Some((p.as_ref()?.gone?, at)));
            gone.filter(|(_, at)| !busy(*at)).min().map(|(_, at)| at)
        })
    }

    /// Takes over an answer.
    pub(super) fn settle(&mut self, answer: &[Who], busy: impl Fn(usize) -> bool, now: Instant) -> Settled {
        let mut settled = Settled::default();
        // The first record of a name counts.
        let known = |at: usize, who: &Who| answer[..at].iter().any(|w| w.name == who.name) || self.others.contains(&who.name);
        let answer: Vec<&Who> = answer.iter().enumerate().filter(|(at, who)| !known(*at, who)).map(|(_, who)| who).collect();
        for (at, o) in self.places.iter_mut().enumerate().filter_map(|(at, p)| Some((at, p.as_mut()?))) {
            if o.gone.is_none() && answer.iter().all(|w| w.name != o.who.name) {
                o.gone = Some(now);
                settled.gone.push(at);
            }
        }
        // Those that have a place first: a new one must not take it.
        for who in &answer {
            let Some(at) = self.find(&who.name) else { continue };
            let Some(o) = &mut self.places[at] else { continue };
            let back = o.gone.take().is_some();
            if *o.who != **who {
                o.who = Arc::new((*who).clone());
                settled.moved.push(at);
            } else if back {
                settled.moved.push(at);
            }
        }
        for who in answer {
            if self.find(&who.name).is_some() {
                continue;
            }
            match self.vacant(&busy) {
                Some(at) => {
                    self.places[at] = Some(Occupant { who: Arc::new(who.clone()), gone: None });
                    settled.taken.push(at);
                }
                None => settled.without += 1,
            }
        }
        settled
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn who(name: &str, last: u8) -> Who {
        Who { name: name.into(), target: format!("{name}.mesh.test"), port: 1024, ip: Some([10, 0, 0, last].into()) }
    }

    fn names(m: &Members) -> Vec<&str> {
        (0..m.places.len()).map(|at| m.who(at).map_or("-", |w| w.name.as_str())).collect()
    }

    fn settled(taken: &[usize], moved: &[usize], without: usize) -> Settled {
        Settled { taken: taken.into(), moved: moved.into(), gone: vec![], without }
    }

    #[test]
    fn each_new_peer_takes_a_place_and_the_local_one_none() {
        let now = Instant::now();
        let mut m = Members::new(3, vec!["p1".into(), "fixed".into()]);
        let answer = [who("p2", 2), who("p1", 1), who("fixed", 9), who("p0", 3), who("p2", 8)];
        assert_eq!(m.settle(&answer, |_| false, now), settled(&[0, 1], &[], 0));
        assert_eq!(names(&m), ["p2", "p0", "-"]);
        assert_eq!(m.who(0).unwrap().ip, who("p2", 2).ip, "the first record of a name");
        assert_eq!(m.settle(&answer, |_| false, now), Settled::default(), "the same answer changes nothing");
        assert!(m.is_wanted(1) && !m.is_wanted(2));
    }

    #[test]
    fn a_peer_that_comes_back_has_its_place_and_its_new_address() {
        let now = Instant::now();
        let mut m = Members::new(3, vec![]);
        m.settle(&[who("a", 1), who("b", 2)], |_| false, now);
        let before = Arc::clone(m.who(0).unwrap());
        assert_eq!(m.settle(&[who("b", 2)], |_| false, now), Settled { gone: vec![0], ..Settled::default() });
        assert_eq!(m.settle(&[who("b", 2)], |_| false, now), Settled::default(), "said once");
        assert!(!m.is_wanted(0) && Arc::ptr_eq(m.who(0).unwrap(), &before), "gone, and still known");
        assert_eq!(m.settle(&[who("c", 3), who("b", 2), who("a", 7)], |_| false, now), settled(&[2], &[0], 0));
        assert_eq!((names(&m), m.who(0).unwrap().ip), (vec!["a", "b", "c"], who("a", 7).ip));
        // Back with the address it had.
        m.settle(&[who("b", 2)], |_| false, now);
        assert_eq!(m.settle(&[who("a", 7), who("b", 2)], |_| false, now), settled(&[], &[0], 0));
        assert!(m.is_wanted(0));
    }

    #[test]
    fn the_place_of_the_one_gone_longest_is_given_away_unless_it_has_a_session() {
        let t = Instant::now();
        // `c` is gone for longer than `b`.
        let gone = || {
            let mut m = Members::new(3, vec![]);
            m.settle(&[who("a", 1), who("b", 2), who("c", 3)], |_| false, t);
            for (after, answer) in [(1, &[who("a", 1), who("b", 2)][..]), (2, &[who("a", 1)]), (3, &[who("a", 1)])] {
                m.settle(answer, |_| false, t + Duration::from_secs(after));
            }
            m
        };
        let answer = [who("a", 1), who("d", 4)];
        let mut m = gone();
        assert_eq!(m.settle(&answer, |_| false, t), settled(&[2], &[], 0));
        assert_eq!(names(&m), ["a", "b", "d"]);
        let mut m = gone();
        assert_eq!(m.settle(&answer, |at| at == 2, t), settled(&[1], &[], 0));
        assert_eq!(names(&m), ["a", "d", "c"]);
        assert_eq!(m.settle(&[who("a", 1), who("d", 4), who("e", 5)], |at| at == 2, t), settled(&[], &[], 1));
    }

    #[test]
    fn a_new_peer_never_takes_the_place_of_one_that_is_back_in_the_same_answer() {
        let now = Instant::now();
        let mut m = Members::new(1, vec![]);
        m.settle(&[who("a", 1)], |_| false, now);
        m.settle(&[], |_| false, now);
        assert!(!m.is_wanted(0));
        assert_eq!(m.settle(&[who("b", 2), who("a", 1)], |_| false, now), settled(&[], &[0], 1));
        assert_eq!(names(&m), ["a"]);
    }
}
