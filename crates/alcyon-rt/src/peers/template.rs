// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! `peer-template`: the peers of a section that DNS names (T684). The resolvers section hands each
//! answer over, on its own thread, and the peers of [`Members`] are told what changed for them.
//!
//! DNS says whom to connect to, not whom to leave: a session goes on when its peer is in the
//! answers no more, and a place is given to another peer only when it has none.

use super::members::{Settled, Who};
use super::{lock, sections, Follower, Section};
use std::net::IpAddr;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Instant;

/// The places of one section, for the resolvers section that looks its name up.
#[derive(Clone)]
pub(crate) struct Template {
    section: Arc<Section>,
}

impl std::fmt::Debug for Template {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.section.name)
    }
}

/// An SRV record, and the address that came with it.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Record<'a> {
    pub(crate) target: &'a str,
    pub(crate) port: u16,
    pub(crate) ip: Option<IpAddr>,
}

/// What is to be done for the address of a peer.
#[derive(Debug)]
pub(crate) enum Look {
    /// Its target is looked up, if that is not done yet.
    Up(Follower, String),
    /// Nothing is looked up for this number any more.
    Off(usize),
}

/// Whether a target can be looked up and be the name of a peer.
fn is_name(target: &str) -> bool {
    let label = target.split('.').next().unwrap_or_default();
    !label.is_empty() && target.len() <= 255 && target.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}

impl Template {
    pub(crate) fn section(&self) -> &str {
        &self.section.name
    }

    /// Takes over an answer.
    pub(crate) fn answered<'a>(&self, records: impl Iterator<Item = Record<'a>>, now: Instant) -> Vec<Look> {
        let s = &self.section;
        let Some(members) = &s.template else { return Vec::new() };
        let answer: Vec<Who> = records
            .filter(|r| is_name(r.target) && r.port != 0)
            .map(|r| Who { name: r.target.split('.').next().unwrap_or_default().to_owned(), target: r.target.to_owned(), port: r.port, ip: r.ip })
            .collect();
        let mut members = lock(members);
        let first = s.remotes.len() - members.places();
        let Settled { taken, moved, gone, without } = members.settle(&answer, |at| s.remotes[first + at].is_connected(), now);
        let mut looks = Vec::new();
        for at in gone {
            let peer = &s.remotes[first + at];
            peer.addr.set(None, peer.addr.port());
            looks.push(Look::Off(first + at));
            self.say(&format!("'{}' is in the SRV records no more", peer.who().name));
        }
        for (at, new) in taken.iter().map(|at| (*at, true)).chain(moved.iter().map(|at| (*at, false))) {
            let (Some(who), peer) = (members.who(at), &s.remotes[first + at]) else { continue };
            // Who it is comes first: whoever sees the address has to find the peer.
            *lock(&peer.who) = Arc::clone(who);
            let before = peer.addr.get().filter(|_| !new).map(|a| a.ip());
            peer.addr.set(who.ip.or(before), who.port);
            peer.lanes[0].wake();
            looks.push(Look::Off(first + at));
            let ip = who.ip.map_or_else(|| "(its address is looked up)".to_owned(), |ip| ip.to_string());
            self.say(&format!("'{}' is at {ip}, port {}, by the SRV record of '{}'", who.name, who.port, who.target));
        }
        for at in (0..members.places()).filter(|at| members.is_wanted(*at)) {
            if let Some(who) = members.who(at).filter(|w| w.ip.is_none()) {
                looks.push(Look::Up(Follower { section: Arc::clone(s), index: first + at }, who.target.clone()));
            }
        }
        if members.lacks(without) {
            self.say(&format!("the number of 'peer-template' is too low: {without} more peers are in the SRV records"));
        }
        if let Some(last) = taken.iter().max() {
            s.used.fetch_max(first + last + 1, Ordering::AcqRel);
            let _ = rustix::io::write(&s.grown, &1u64.to_ne_bytes());
        }
        drop(members);
        s.resync().named(now);
        looks
    }

    fn say(&self, what: &str) {
        crate::stderr_line!("[WARNING]  ({}) : Peers {self:?}: {what}.", std::process::id());
    }
}

/// Those of the sections at work, each with the number of its section.
pub(crate) fn templates() -> Vec<(usize, Template)> {
    let all = sections().into_iter().enumerate();
    all.filter(|(_, s)| s.template.is_some()).map(|(at, section)| (at, Template { section })).collect()
}
