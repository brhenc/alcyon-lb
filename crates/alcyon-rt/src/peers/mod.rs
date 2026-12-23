// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from HAProxy src/peers.c.
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! `peers` sections at work. Each remote peer has a thread, which owns the session with it and
//! all that was sent and received ([`session`], [`link`]); one more thread per section accepts
//! connections and hands them over once they said who they are ([`accept`]). The workers do none
//! of it: they mark what they change in a table, and wake the threads when these sleep.

mod accept;
mod link;
mod resync;
mod session;
mod show;

use crate::engine::Proxy;
use alcyon_config::ast::{PeerConnect, SocketTuning};
use alcyon_config::{Config, PeersSection};
use alcyon_stick_table::StickTable;
use link::{Numbers, Parts, Shared};
pub(crate) use show::show;
use resync::Resync;
use rustix::event::{eventfd, EventfdFlags};
use std::io;
use std::net::{SocketAddr, TcpStream};
use std::os::fd::OwnedFd;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

/// Set by [`soft_stop`].
static STOPPING: AtomicBool = AtomicBool::new(false);
/// The sections at work, for `show peers`.
static SECTIONS: Mutex<Vec<Arc<Section>>> = Mutex::new(Vec::new());
/// Set by [`replaces_another`].
static REPLACES: AtomicBool = AtomicBool::new(false);
/// How often a thread that has nothing to do looks at [`STOPPING`].
const STOP_POLL: Duration = Duration::from_millis(200);
/// `tune.peers.max-updates-at-once` by default.
const UPDATES_AT_ONCE: usize = 200;

/// A connection that said who it is, on its way to the thread of that peer.
#[derive(Debug)]
struct Incoming {
    sock: TcpStream,
    minor: u32,
    /// What came after the hello.
    rest: Vec<u8>,
}

/// What `show peers` tells of a peer.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct Info {
    pub(crate) connected: bool,
    /// The last status sent or received; 0 before the first.
    pub(crate) status: u32,
    pub(crate) learning: bool,
    pub(crate) teaching: bool,
    pub(crate) connections: u32,
    pub(crate) collisions: u32,
    pub(crate) protocol_errors: u32,
    pub(crate) heartbeats_sent: u32,
    pub(crate) heartbeats_received: u32,
    /// Sessions closed because nothing came for too long.
    pub(crate) silent: u32,
    /// When the peer said yes.
    pub(crate) handshake: Option<Instant>,
    pub(crate) reconnect: Option<Instant>,
    pub(crate) heartbeat: Option<Instant>,
}

#[derive(Debug, Default)]
struct Shown {
    info: Info,
    tables: Vec<Numbers>,
}

/// A remote peer, as the other threads see it.
#[derive(Debug)]
pub(crate) struct Remote {
    pub(crate) name: String,
    pub(crate) addr: SocketAddr,
    /// The part of the tables it is sent, 0 for all.
    part: i32,
    connect: PeerConnect,
    inbox: Mutex<Option<Incoming>>,
    wake: OwnedFd,
    /// Its thread found nothing to send: the next change has to wake it.
    sleeps: AtomicBool,
    shown: Mutex<Shown>,
}

impl Remote {
    fn wake(&self) {
        let _ = rustix::io::write(&self.wake, &1u64.to_ne_bytes());
    }
}

#[derive(Debug)]
pub(crate) struct Section {
    pub(crate) name: String,
    pub(crate) local: String,
    pub(crate) listen: SocketAddr,
    accept_proxy: bool,
    pub(crate) tables: Vec<Shared>,
    pub(crate) remotes: Vec<Remote>,
    resync: Mutex<Resync>,
    updates_at_once: usize,
    /// The size of the buffers, and of the longest message.
    bufsize: usize,
}

impl Section {
    fn wake_all(&self) {
        self.remotes.iter().for_each(Remote::wake);
    }

    fn resync(&self) -> MutexGuard<'_, Resync> {
        lock(&self.resync)
    }
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The sections at work.
fn sections() -> Vec<Arc<Section>> {
    lock(&SECTIONS).clone()
}

/// How `table` is shared out among the peers, for the CLI.
pub(crate) fn parts(table: &Arc<StickTable>) -> Parts {
    let sections = lock(&SECTIONS);
    let shared = sections.iter().flat_map(|s| &s.tables).find(|s| Arc::ptr_eq(&s.table, table));
    shared.map_or_else(Parts::default, |s| s.parts)
}

/// This process takes over from another one, which may know the tables.
pub fn replaces_another() {
    REPLACES.store(true, Ordering::Relaxed);
}

/// Soft stop: the next process has the peers' sessions; the threads end within [`STOP_POLL`].
pub fn soft_stop() {
    STOPPING.store(true, Ordering::Relaxed);
}

fn stopping() -> bool {
    STOPPING.load(Ordering::Relaxed)
}

fn spawn(name: &str, f: impl FnOnce() + Send + 'static) -> io::Result<()> {
    std::thread::Builder::new().name(name.to_owned()).spawn(f).map(|_| ())
}

/// Binds the listener of each `peers` section of `config` and starts its threads.
///
/// # Errors
/// An address that cannot be bound, a thread that cannot be started.
pub(crate) fn start(config: &Config, proxies: &[Proxy]) -> io::Result<()> {
    let updates_at_once = config.global.as_ref().and_then(|g| g.peers_updates_at_once).unwrap_or(UPDATES_AT_ONCE);
    let asts = config.listens.iter().map(|p| (&p.name, &p.stick_table));
    let asts = asts.chain(config.frontends.iter().map(|p| (&p.name, &p.stick_table)));
    let asts: Vec<_> = asts.chain(config.backends.iter().map(|p| (&p.name, &p.stick_table))).collect();
    for section in &config.peers {
        let shared = |name: &str| {
            asts.iter().any(|(n, t)| *n == name && t.as_ref().and_then(|t| t.peers.as_ref()) == Some(&section.name))
        };
        let own = |name: &str| config.section_tables.iter().find(|t| t.name == name && t.table.peers.as_ref() == Some(&section.name));
        let tables = proxies.iter().filter_map(|p| {
            let name = own(&p.name).map(|t| t.wire_name()).or_else(|| shared(&p.name).then_some(p.name.as_str()))?;
            Some(Shared { table: Arc::clone(p.stick_table.as_ref()?), name: name.to_owned(), parts: Parts::new(&p.name, section.parts) })
        });
        let started = start_section(section, tables.collect(), updates_at_once)?;
        lock(&SECTIONS).push(started);
    }
    Ok(())
}

fn start_section(section: &PeersSection, tables: Vec<Shared>, updates_at_once: usize) -> io::Result<Arc<Section>> {
    let remotes = section.remotes.iter().map(|p| {
        let wake = eventfd(0, EventfdFlags::CLOEXEC | EventfdFlags::NONBLOCK)?;
        Ok(Remote { name: p.name.clone(), addr: p.addr, part: p.part, connect: p.connect.clone(), inbox: Mutex::default(), wake, sleeps: AtomicBool::new(false), shown: Mutex::default() })
    });
    let remotes = remotes.collect::<io::Result<Vec<_>>>()?;
    let resync = Resync::new(Instant::now(), REPLACES.load(Ordering::Relaxed), remotes.len()).in_parts(remotes.iter().map(|r| r.part).collect());
    let s = Arc::new(Section {
        name: section.name.clone(),
        local: section.local.clone(),
        listen: section.listen,
        accept_proxy: section.accept_proxy,
        tables,
        remotes,
        resync: Mutex::new(resync),
        updates_at_once,
        bufsize: crate::buf::get_bufsize(),
    });
    // As before `v6only` was one: an IPv6 address takes IPv4 too, if the system says so.
    let tuning = SocketTuning { v6only: Some(section.sock.v6only.unwrap_or(false)), ..section.sock.clone() };
    let bind = || {
        let backlog = tuning.backlog.and_then(|n| i32::try_from(n).ok()).filter(|n| *n > 0).unwrap_or(128);
        let mut l = crate::listener::Listener::bind_tuned_no_listen(s.listen, backlog, 0, &tuning)?;
        l.listen()?;
        Ok(l.into_fd())
    };
    let listeners = crate::logfwd::sockets_or(crate::handover::Kind::Tcp, s.listen, bind)
        .map_err(|e| io::Error::new(e.kind(), format!("peers '{}': cannot bind {}: {e}", s.name, s.listen)))?;
    for shared in &s.tables {
        // Weak: the section holds the table.
        let section = Arc::downgrade(&s);
        shared.table.on_change(move || {
            if let Some(s) = section.upgrade() {
                // A thread that is at work, or cannot send, is left alone.
                s.remotes.iter().filter(|r| r.sleeps.swap(false, Ordering::AcqRel)).for_each(Remote::wake);
            }
        });
    }
    for fd in listeners {
        let section = Arc::clone(&s);
        spawn("peers-accept", move || accept::run(&section, &fd.into()))?;
    }
    for at in 0..s.remotes.len() {
        let section = Arc::clone(&s);
        spawn("peer", move || session::run(&section, at))?;
    }
    Ok(s)
}
