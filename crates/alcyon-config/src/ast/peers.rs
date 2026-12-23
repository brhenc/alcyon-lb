// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! `peers` sections: who the stick tables are shared with.

use super::{BindConfig, Server, ServerName, SocketTuning, StickTableConfigAst};
use std::net::SocketAddr;

/// Another process a `peers` section names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Peer {
    pub name: String,
    /// Of a name, what it was at the start; see [`ServerName::unresolved`].
    pub addr: SocketAddr,
    /// `resolvers <section>`: the name it is looked up by all the time (Alcyon only).
    pub follow: Option<Box<ServerName>>,
    pub line: usize,
    /// `shard <n>`: it is sent the keys of this part of [`PeersSection::parts`] only; all with 0.
    pub part: i32,
    pub connect: PeerConnect,
}

/// How a peer is connected to: the options of its line that change it.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PeerConnect {
    /// `source`: where the connections come from.
    pub source: Option<SocketAddr>,
    pub tfo: bool,
    pub cc: Option<String>,
    pub md5sig: Option<String>,
    /// `tcp-ut`, in ms.
    pub tcp_ut: Option<u32>,
    /// The line, when it has `ssl`: only its TLS is used.
    pub tls: Option<Box<Server>>,
}

/// `peer-template <max> <name>`: peers that come and go, each an SRV record of the name (Alcyon only).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerTemplate {
    /// How many there may be at a time, beside those with a line.
    pub max: usize,
    pub name: Box<ServerName>,
    pub line: usize,
    pub connect: PeerConnect,
}

/// A `peers` section, with a listener for the local peer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeersSection {
    pub name: String,
    pub line: usize,
    /// What this process calls itself to the others.
    pub local: String,
    /// How the process that stops connects to the next one, to teach it.
    pub local_connect: PeerConnect,
    /// Where the others connect to.
    pub listen: SocketAddr,
    /// `bind ... accept-proxy`: a PROXY header comes before anything else.
    pub accept_proxy: bool,
    /// The `bind` line, when it has `ssl`: only its TLS is used.
    pub tls: Option<Box<BindConfig>>,
    /// The other options of the `bind` and `default-bind` lines.
    pub sock: SocketTuning,
    /// The other peers, in the order written.
    pub remotes: Vec<Peer>,
    pub template: Option<PeerTemplate>,
    /// `shards <n>`: the keys of a table are shared out in as many parts, 0 for not at all.
    /// ("Part", as a shard is something else in the stick tables.)
    pub parts: i32,
}

/// A `table` line of a `peers` section: a table that belongs to no proxy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SectionTable {
    /// `<section>/<name>`: how rules, fetches and the CLI call it.
    pub name: String,
    /// The length of `<section>`.
    pub(crate) prefix: usize,
    pub line: usize,
    /// Its `peers` is the section, or nothing when that was dropped.
    pub table: StickTableConfigAst,
}

impl SectionTable {
    /// What the peers call it: `/<name>`, whatever the section is called on either side.
    #[must_use]
    pub fn wire_name(&self) -> &str {
        &self.name[self.prefix..]
    }
}
