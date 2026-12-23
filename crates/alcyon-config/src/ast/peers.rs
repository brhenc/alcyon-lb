// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! `peers` sections: who the stick tables are shared with.

use std::net::SocketAddr;

/// Another process a `peers` section names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Peer {
    pub name: String,
    pub addr: SocketAddr,
    pub line: usize,
}

/// A `peers` section, with a listener for the local peer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeersSection {
    pub name: String,
    pub line: usize,
    /// What this process calls itself to the others.
    pub local: String,
    /// Where the others connect to.
    pub listen: SocketAddr,
    /// The other peers, in the order written.
    pub remotes: Vec<Peer>,
}
