// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! Where a peer is. With `resolvers` on its line that follows its name (T684): the resolvers
//! section looks it up as it does for a server, and tells the first lane of the peer
//! ([`super::session`]) when it is somewhere else.

use super::{lock, sections, Section};
use alcyon_config::ast::ServerName;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

pub(crate) struct Address {
    /// No IP address while the name has none.
    at: Mutex<(Option<IpAddr>, u16)>,
    /// How often it changed.
    moves: AtomicUsize,
}

impl Address {
    pub(super) fn new(at: SocketAddr, known: bool) -> Self {
        Self { at: Mutex::new((known.then_some(at.ip()), at.port())), moves: AtomicUsize::new(0) }
    }

    pub(super) fn get(&self) -> Option<SocketAddr> {
        let (ip, port) = *lock(&self.at);
        ip.map(|ip| SocketAddr::new(ip, port))
    }

    pub(super) fn port(&self) -> u16 {
        lock(&self.at).1
    }

    pub(super) fn moves(&self) -> usize {
        self.moves.load(Ordering::Acquire)
    }

    pub(super) fn set(&self, ip: Option<IpAddr>, port: u16) {
        *lock(&self.at) = (ip, port);
        self.moves.fetch_add(1, Ordering::Release);
    }
}

/// A remote peer that follows its name, for the resolvers section that looks it up.
#[derive(Clone)]
pub(crate) struct Follower {
    pub(super) section: Arc<Section>,
    pub(super) index: usize,
}

impl std::fmt::Debug for Follower {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.section.name, self.peer().who().name)
    }
}

impl Follower {
    fn peer(&self) -> &super::Peer {
        &self.section.remotes[self.index]
    }

    pub(crate) fn index(&self) -> usize {
        self.index
    }

    pub(crate) fn ip(&self) -> Option<IpAddr> {
        self.peer().addr.get().map(|a| a.ip())
    }

    /// The peer is at `ip` from now on; or nowhere, and then a session with it goes on, but none
    /// is begun. `why` is for the operator.
    pub(crate) fn set(&self, ip: Option<IpAddr>, why: &str) {
        let name = |ip: Option<IpAddr>| ip.map_or_else(|| "(none)".to_owned(), |ip| ip.to_string());
        let (from, to) = (name(self.ip()), name(ip));
        self.peer().addr.set(ip, self.peer().addr.port());
        // The first lane has the others follow.
        self.peer().lanes[0].wake();
        crate::stderr_line!("[WARNING]  ({}) : Peer {self:?}: IP changed from '{from}' to '{to}' by {why}.", std::process::id());
    }
}

/// The peers that the resolvers section `name` looks up, and what they are called, for each
/// `peers` section.
pub(crate) fn followers(name: &str) -> Vec<Vec<(Follower, ServerName)>> {
    let of = |s: &Arc<Section>| {
        let named = s.remotes.iter().enumerate().filter_map(|(index, p)| {
            let follows = p.follow.as_ref().filter(|f| f.resolvers.as_deref() == Some(name))?;
            Some((Follower { section: Arc::clone(s), index }, ServerName::clone(follows)))
        });
        named.collect()
    };
    sections().iter().map(of).collect()
}
