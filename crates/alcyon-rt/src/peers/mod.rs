// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from HAProxy src/peers.c.
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! `peers` sections at work. Each peer has a thread, or one per lane ([`lanes`]), which owns the session with it and all that
//! was sent and received ([`session`], [`link`]); one more thread per section accepts connections
//! and hands them over once they said who they are ([`accept`]). The workers do none of it: they
//! mark what they change in a table, and wake the threads when these sleep.
//!
//! The local peer is this process, and the one before or after it: a process that stops connects
//! to the one that took its address over and teaches it all it knows, and exits only then.

mod accept;
mod address;
mod keys;
mod lanes;
mod link;
mod members;
mod resync;
mod session;
mod show;
mod stream;
mod template;

use crate::engine::Proxy;
use address::Address;
pub(crate) use address::{followers, Follower};
pub(crate) use template::{templates, Look, Record, Template};
use alcyon_config::ast::{PeerConnect, ServerName, SocketTuning};
use alcyon_config::{Config, PeersSection};
use alcyon_stick_table::StickTable;
use alcyon_tls::config::CrtStoreMap;
use alcyon_tls::tcp::BindTls;
use crate::srv_tls::ServerTls;
use stream::Stream;
use lanes::Group;
use members::{Members, Who};
use link::{Numbers, Parts, Reached, Shared};
use alcyon_peers::handshake::Lanes;
pub(crate) use show::show;
use resync::Resync;
use rustix::event::{eventfd, EventfdFlags};
use std::io;
use std::net::SocketAddr;
use std::os::fd::OwnedFd;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Instant;

/// Set by [`soft_stop`].
static STOPPING: AtomicBool = AtomicBool::new(false);
/// The sections at work, for `show peers`.
static SECTIONS: Mutex<Vec<Arc<Section>>> = Mutex::new(Vec::new());
/// Set by [`replaces_another`].
static REPLACES: AtomicBool = AtomicBool::new(false);
/// The sections the next process may still learn from this one.
static TO_HAND_OVER: AtomicUsize = AtomicUsize::new(0);
/// `tune.peers.max-updates-at-once` by default.
const UPDATES_AT_ONCE: usize = 200;

/// A connection that said who it is, on its way to the thread of that peer.
struct Incoming {
    sock: Stream,
    /// What it calls itself.
    caller: String,
    minor: u32,
    /// The lane it asks to be.
    lanes: Option<Lanes>,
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

/// A thread of a peer, as the other ones see it. The first one has the session, or the first of
/// the connections it is made of.
struct Lane {
    inbox: Mutex<Option<Incoming>>,
    wake: OwnedFd,
    /// It found nothing to send, as one of this many lanes: the next change of an entry it sends
    /// has to wake it. 0 while it is at work.
    sleeps: AtomicUsize,
    shown: Mutex<Shown>,
}

impl Lane {
    fn new() -> io::Result<Self> {
        Ok(Self { inbox: Mutex::default(), wake: event()?, sleeps: AtomicUsize::new(0), shown: Mutex::default() })
    }

    fn wake(&self) {
        let _ = rustix::io::write(&self.wake, &1u64.to_ne_bytes());
    }
}

#[derive(Debug, Default)]
struct Shown {
    info: Info,
    tables: Vec<Numbers>,
}

/// A peer, as the other threads see it.
pub(crate) struct Peer {
    /// Of a place that DNS fills, whoever has it now; nobody until it is first taken.
    who: Mutex<Arc<Who>>,
    /// Its threads are there: of a place, from the first time it is taken.
    started: AtomicBool,
    addr: Address,
    /// `resolvers` of its line.
    follow: Option<Box<ServerName>>,
    /// The part of the tables it is sent, 0 for all.
    part: i32,
    connect: PeerConnect,
    /// `ssl` of its line.
    tls: Option<Arc<ServerTls>>,
    lanes: Vec<Lane>,
    group: Mutex<Group>,
    /// What it has of each table: a session goes on where the one before ended.
    reached: Mutex<Vec<Reached>>,
}

impl Peer {
    /// With `lanes` connections at most, for `tables` tables.
    fn new(name: &str, addr: SocketAddr, lanes: usize, tables: usize) -> io::Result<Self> {
        Ok(Self {
            who: Mutex::new(Arc::new(Who { name: name.to_owned(), ..Who::default() })),
            started: AtomicBool::new(false),
            addr: Address::new(addr, true),
            follow: None,
            part: 0,
            connect: PeerConnect::default(),
            tls: None,
            lanes: (0..lanes).map(|_| Lane::new()).collect::<io::Result<_>>()?,
            group: Mutex::new(Group::new(lanes)),
            reached: Mutex::new(vec![[0; link::SHARDS]; tables]),
        })
    }

    fn wake(&self) {
        self.lanes.iter().for_each(Lane::wake);
    }

    fn who(&self) -> Arc<Who> {
        Arc::clone(&lock(&self.who))
    }

    fn is_connected(&self) -> bool {
        lock(&self.lanes[0].shown).info.connected
    }
}

pub(crate) struct Section {
    pub(crate) name: String,
    /// The local peer, where this process listens.
    pub(crate) local: Peer,
    accept_proxy: bool,
    /// `ssl` of the `bind` line.
    tls: Option<Arc<BindTls>>,
    pub(crate) tables: Vec<Shared>,
    /// Those with a line, then the places for those that DNS names. Neither the number nor the
    /// order changes.
    remotes: Vec<Peer>,
    /// How many of them, from the first, there is or was a peer for.
    used: AtomicUsize,
    template: Option<Mutex<Members>>,
    /// Readable when places are taken whose threads are not there yet.
    grown: OwnedFd,
    resync: Mutex<Resync>,
    updates_at_once: usize,
    /// The size of the buffers, and of the longest message.
    bufsize: usize,
    /// Readable once the process stops.
    stop: OwnedFd,
    /// The threads that accept.
    accepting: AtomicUsize,
}

impl Section {
    fn wake_all(&self) {
        self.used().iter().chain([&self.local]).for_each(Peer::wake);
    }

    /// An entry of `shard` changed.
    fn changed(&self, shard: usize) {
        for (at, lane) in self.used().iter().flat_map(|r| r.lanes.iter().enumerate()) {
            // A thread that is at work, or cannot send, is left alone; so is one that does not
            // send this entry.
            let lanes = lane.sleeps.load(Ordering::Acquire);
            if lanes > 0 && shard % lanes == at && lane.sleeps.swap(0, Ordering::AcqRel) > 0 {
                lane.wake();
            }
        }
    }

    fn used(&self) -> &[Peer] {
        &self.remotes[..self.used.load(Ordering::Acquire)]
    }

    /// The peer at `index`: the remote ones, then the local one.
    fn peer(&self, index: usize) -> &Peer {
        self.remotes.get(index).unwrap_or(&self.local)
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

/// Soft stop: the next process has the peers' sessions, and learns the tables from this one
/// ([`handed_over`]).
pub fn soft_stop() {
    // Once for the process, not once a worker.
    if !STOPPING.swap(true, Ordering::Relaxed) {
        for s in sections() {
            let _ = rustix::io::write(&s.stop, &1u64.to_ne_bytes());
            s.wake_all();
        }
    }
}

/// The next process knows the tables, or there is none: this one may exit.
pub(crate) fn handed_over() -> bool {
    TO_HAND_OVER.load(Ordering::Acquire) == 0
}

fn event() -> io::Result<OwnedFd> {
    Ok(eventfd(0, EventfdFlags::CLOEXEC | EventfdFlags::NONBLOCK)?)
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
    let lanes = config.global.as_ref().and_then(|g| g.peers_lanes).unwrap_or(1);
    let asts = config.listens.iter().map(|p| (&p.name, &p.stick_table));
    let asts = asts.chain(config.frontends.iter().map(|p| (&p.name, &p.stick_table)));
    let asts: Vec<_> = asts.chain(config.backends.iter().map(|p| (&p.name, &p.stick_table))).collect();
    if config.peers.is_empty() {
        return Ok(());
    }
    let stores = alcyon_tls::config::build_crt_store_map(&config.crt_stores, &config.global).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let stores = Arc::new(stores);
    for section in &config.peers {
        let shared = |name: &str| {
            asts.iter().any(|(n, t)| *n == name && t.as_ref().and_then(|t| t.peers.as_ref()) == Some(&section.name))
        };
        let own = |name: &str| config.section_tables.iter().find(|t| t.name == name && t.table.peers.as_ref() == Some(&section.name));
        let tables = proxies.iter().filter_map(|p| {
            let name = own(&p.name).map(|t| t.wire_name()).or_else(|| shared(&p.name).then_some(p.name.as_str()))?;
            Some(Shared { table: Arc::clone(p.stick_table.as_ref()?), name: name.to_owned(), parts: Parts::new(&p.name, section.parts) })
        });
        let started = start_section(section, tls(section, &stores, config)?, tables.collect(), updates_at_once, lanes)?;
        lock(&SECTIONS).push(started);
    }
    Ok(())
}

/// The TLS of the listener of a section, and of its peers: the remote ones, those of the template,
/// then the local one.
type SectionTls = (Option<Arc<BindTls>>, Vec<Option<Arc<ServerTls>>>);

/// Loads the certificates of a section.
///
/// # Errors
/// Those of the `bind` and `server` lines of a proxy.
pub(crate) fn tls(section: &PeersSection, stores: &Arc<CrtStoreMap>, config: &Config) -> io::Result<SectionTls> {
    let listener = section.tls.as_ref().map_or(Ok(None), |b| crate::engine::bind_tls_for(&section.local, b, stores, config, &[]))?;
    let peers = section.remotes.iter().map(|p| (p.name.as_str(), &p.connect));
    let peers = peers.chain(section.template.iter().map(|t| (&*t.name.fqdn, &t.connect))).chain([(section.local.as_str(), &section.local_connect)]);
    let peers = peers.map(|(name, connect)| {
        let server = |s| ServerTls::from_server(s, false, &format!("'server {}/{name}'", section.local));
        connect.tls.as_deref().map_or(Ok(None), server).map(|tls| tls.map(Arc::new))
    });
    Ok((listener, peers.collect::<io::Result<_>>()?))
}

fn start_section(section: &PeersSection, (listener_tls, mut peers_tls): SectionTls, tables: Vec<Shared>, updates_at_once: usize, lanes: usize) -> io::Result<Arc<Section>> {
    let local_tls = peers_tls.pop().flatten();
    let peer = |name: &str, addr, part, connect: &PeerConnect, tls| {
        Ok::<_, io::Error>(Peer { part, tls, connect: PeerConnect { tls: None, ..connect.clone() }, ..Peer::new(name, addr, lanes, tables.len())? })
    };
    let template_tls = section.template.as_ref().and_then(|_| peers_tls.pop().flatten());
    let places = section.template.iter().flat_map(|t| std::iter::repeat_n(t, t.max)).map(|t| peer("", section.listen, 0, &t.connect, template_tls.clone()));
    let places = places.map(|p| Ok(Peer { addr: Address::new(section.listen, false), ..p? }));
    let fixed = section.remotes.len();
    let remotes = section.remotes.iter().zip(peers_tls).map(|(p, tls)| {
        let known = p.follow.as_ref().is_none_or(|f| !f.unresolved);
        Ok(Peer { addr: Address::new(p.addr, known), follow: p.follow.clone(), ..peer(&p.name, p.addr, p.part, &p.connect, tls)? })
    });
    let remotes = remotes.chain(places).collect::<io::Result<Vec<_>>>()?;
    // An IPv6 address takes IPv4 too, unless the line or the system says otherwise.
    let tuning = SocketTuning { v6only: Some(section.sock.v6only.unwrap_or(false)), ..section.sock.clone() };
    let bind = || {
        let backlog = tuning.backlog.and_then(|n| i32::try_from(n).ok()).filter(|n| *n > 0).unwrap_or(128);
        let mut l = crate::listener::Listener::bind_tuned_no_listen(section.listen, backlog, 0, &tuning)?;
        l.listen()?;
        Ok(l.into_fd())
    };
    let listeners = crate::logfwd::sockets_or(crate::handover::Kind::Tcp, section.listen, bind)
        .map_err(|e| io::Error::new(e.kind(), format!("peers '{}': cannot bind {}: {e}", section.name, section.listen)))?;
    let resync = Resync::new(Instant::now(), REPLACES.load(Ordering::Relaxed), remotes.len()).in_parts(remotes.iter().map(|r| r.part).collect());
    let resync = if section.template.is_some() { resync.by_name() } else { resync };
    let template = section.template.as_ref().map(|t| {
        let others = section.remotes.iter().map(|p| &p.name).chain([&section.local]).cloned();
        Mutex::new(Members::new(t.max, others.collect()))
    });
    let local = peer(&section.local, section.listen, 0, &section.local_connect, local_tls)?;
    let s = Arc::new(Section {
        name: section.name.clone(),
        local,
        accept_proxy: section.accept_proxy,
        tls: listener_tls,
        tables,
        remotes,
        used: AtomicUsize::new(fixed),
        template,
        grown: event()?,
        resync: Mutex::new(resync),
        updates_at_once,
        bufsize: crate::buf::get_bufsize(),
        stop: event()?,
        accepting: AtomicUsize::new(listeners.len()),
    });
    for shared in &s.tables {
        // Weak: the section holds the table.
        let section = Arc::downgrade(&s);
        shared.table.on_change(move |shard| {
            if let Some(s) = section.upgrade() {
                s.changed(shard);
            }
        });
    }
    for fd in listeners {
        let section = Arc::clone(&s);
        spawn("peers-accept", move || accept::run(&section, fd.into()))?;
    }
    TO_HAND_OVER.fetch_add(1, Ordering::Relaxed);
    start_threads(&s)?;
    Ok(s)
}

/// Starts those of the peers that have none yet.
fn start_threads(s: &Arc<Section>) -> io::Result<()> {
    for at in (0..s.used().len()).chain([s.remotes.len()]) {
        let peer = s.peer(at);
        if peer.started.swap(true, Ordering::AcqRel) {
            continue;
        }
        for lane in 0..peer.lanes.len() {
            let section = Arc::clone(s);
            spawn("peer", move || session::run(&section, at, lane))?;
        }
    }
    Ok(())
}
