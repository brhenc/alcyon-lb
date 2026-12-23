// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from HAProxy src/peers.c.
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! The thread of a peer, or of one of its lanes: it connects, or takes the connection the peer
//! made, and keeps the tables of both the same over it. The one of the local peer is for the time of a reload.

use super::lanes::Group;
use super::link::{Event, Link, Sent, SHARDS};
use super::members::Who;
use super::{lock, resync, stopping, Incoming, Info, Section, Stream, TO_HAND_OVER};
use alcyon_peers::frame::{write_error, ErrorMessage};
use alcyon_peers::handshake::{line, status_lanes, status_line, write_hello, write_lanes, write_status, Lanes, Status, DOWNGRADED_MINOR, MINOR};
use alcyon_peers::wire::Writer;
use rustix::event::{poll, PollFd, PollFlags};
use std::io::{self, ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::atomic::Ordering;
use std::sync::{Arc, MutexGuard};
use std::time::{Duration, Instant};

/// Before another try after one that failed; and how long a peer may say nothing before it is
/// looked at again.
pub(super) const RETRY: Duration = Duration::from_secs(5);
const HEARTBEAT: Duration = Duration::from_secs(3);
const CONNECT: Duration = Duration::from_secs(1);
/// The same as [`RETRY`] for the process that takes over, and how long it is tried.
const RETRY_LOCAL: Duration = Duration::from_millis(500);
const HAND_OVER: Duration = Duration::from_secs(5);
const STATUS: Duration = Duration::from_secs(5);
/// While entries change all the time they are looked for this often: one that changes a
/// thousand times in between is sent once, and no worker has to wake the thread.
const GATHER: Duration = Duration::from_millis(1);
/// How soon the first lane looks again whether the others are done.
const QUIET: Duration = Duration::from_millis(5);
/// The longest header of a message.
const HEADER: usize = 16;

enum State {
    /// Nothing until `at`.
    Idle,
    Connecting(TcpStream, SocketAddr),
    /// The hello is on its way, or the answer.
    Hello(Stream),
    Running(Stream),
}

/// What to wait for after a pass.
enum Next {
    /// There is more to do.
    Now,
    /// Changes, for a moment.
    Gather,
    Sleep,
}

struct Peer<'a> {
    section: &'a Section,
    peer: &'a super::Peer,
    /// Its place in the section.
    index: usize,
    /// Who has that place, as far as this thread knows.
    whom: Arc<Who>,
    /// Which lane this is, and the group it is at work for, 0 for none.
    lane: usize,
    epoch: u64,
    state: State,
    /// When the state has lasted too long.
    at: Instant,
    /// How many of the changes of the address are done with.
    moves: usize,
    link: Link,
    minor: u32,
    /// How many lanes it asks for.
    asks: usize,
    /// What the peer teaches in this session was asked for.
    asked: bool,
    heartbeat: Instant,
    /// Something came since `at` was set.
    alive: bool,
    /// Received and not used yet: `rx[..got]`.
    rx: Vec<u8>,
    got: usize,
    /// To send: `tx[sent..filled]`.
    tx: Vec<u8>,
    sent: usize,
    filled: usize,
    info: Info,
}

/// Sessions that collided must not do it again.
fn soon(now: Instant) -> Instant {
    now + Duration::from_millis(50 + u64::from(crate::check::random_u32() % 2000))
}

fn connect(peer: &super::Peer, to: SocketAddr) -> io::Result<TcpStream> {
    let how = &peer.connect;
    let md5sig = how.md5sig.as_ref().map(String::as_bytes);
    crate::raw::connect_opts(to, how.tfo, md5sig, how.source, how.cc.as_deref(), how.tcp_ut).map(|(fd, _)| fd.into())
}

/// Tells a group from the ones before it.
fn epoch() -> u64 {
    (u64::from(crate::check::random_u32()) << 32 | u64::from(crate::check::random_u32())).max(1)
}

fn not_now(e: &io::Error) -> bool {
    matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted)
}

impl<'a> Peer<'a> {
    fn new(section: &'a Section, index: usize, lane: usize, now: Instant) -> Self {
        Self {
            section,
            peer: section.peer(index),
            index,
            whom: section.peer(index).who(),
            lane,
            epoch: 0,
            state: State::Idle,
            at: now,
            moves: 0,
            link: Link::new(section.tables.len(), section.peer(index).part),
            minor: MINOR,
            asks: 1,
            asked: false,
            heartbeat: now,
            alive: false,
            rx: vec![0; section.bufsize + HEADER],
            got: 0,
            tx: vec![0; section.bufsize],
            sent: 0,
            filled: 0,
            info: Info::default(),
        }
    }

    fn is_local(&self) -> bool {
        self.index == self.section.remotes.len()
    }

    /// Whether it is this process that connects: to the process after it only when it stops, and
    /// not to a peer whose name has no address.
    fn connects(&self) -> bool {
        if self.is_local() { stopping() } else { self.peer.addr.get().is_some() }
    }

    fn group(&self) -> MutexGuard<'_, Group> {
        lock(&self.peer.group)
    }

    fn own(&self) -> &'a super::Lane {
        &self.peer.lanes[self.lane]
    }

    fn close(&mut self, next: Instant) {
        self.end(next, false);
    }

    /// A lane that could not be opened: `next` is for the first one, which does without.
    fn fail(&mut self, next: Instant) {
        self.end(next, self.lane > 0);
    }

    fn end(&mut self, next: Instant, alone: bool) {
        let first = self.group().end(self.epoch, alone);
        if matches!(self.state, State::Running(_)) {
            self.link.leave(&mut lock(&self.peer.reached));
        }
        self.state = State::Idle;
        if first {
            self.section.resync().left(self.index, Instant::now());
            // The other lanes end too, and another peer may be the one to teach.
            self.section.wake_all();
        }
        if self.epoch != 0 {
            // Nothing of the group is left here: the next one may begin.
            self.epoch = 0;
            self.group().leave(self.lane);
        }
        self.at = next;
        (self.got, self.sent, self.filled) = (0, 0, 0);
        (self.info.connected, self.info.learning, self.info.teaching) = (false, false, false);
    }

    /// Puts what `fill` writes into the empty buffer.
    fn fill(&mut self, fill: impl FnOnce(&mut Writer<'_>) -> bool) {
        let mut w = Writer::new(&mut self.tx);
        // A name too long for the buffer is one the peer does not know either.
        let _ = fill(&mut w);
        (self.sent, self.filled) = (0, w.len());
    }

    fn running(&mut self, sock: Stream, now: Instant) {
        let lanes = {
            let mut g = self.group();
            g.opened();
            g.count()
        };
        self.link.enter(self.lane, lanes, &lock(&self.peer.reached));
        self.link.begin(self.minor == DOWNGRADED_MINOR);
        self.state = State::Running(sock);
        (self.asked, self.alive) = (false, true);
        (self.at, self.heartbeat) = (now + RETRY, now + HEARTBEAT);
        self.info.connected = true;
        self.info.handshake = Some(now);
        self.info.status = Status::Success.code().into();
    }

    /// The peer connected: takes the connection, unless it has to wait for something.
    fn look(&mut self, now: Instant) {
        if lock(&self.own().inbox).is_none() {
            return;
        }
        if self.lane == 0 {
            // Its session takes the place of the one there is.
            if !matches!(self.state, State::Idle) {
                self.info.collisions += 1;
                self.close(now);
            }
            if !self.group().is_quiet() {
                return;
            }
        }
        let new = lock(&self.own().inbox).take();
        self.meet();
        // Its place may be another one's by now: it will call again.
        if let Some(new) = new.filter(|new| new.caller == self.whom.name) {
            self.take(new, now);
        }
    }

    /// The place may have gone to another peer, for which nothing of the one before counts. Not
    /// before all lanes are done with that one.
    fn meet(&mut self) {
        let who = self.peer.who();
        if who.name != self.whom.name {
            if self.lane == 0 {
                if !self.group().is_quiet() {
                    return;
                }
                lock(&self.peer.reached).iter_mut().for_each(|r| *r = [0; SHARDS]);
            }
            self.link = Link::new(self.section.tables.len(), self.peer.part);
            self.minor = MINOR;
            self.info = Info::default();
        }
        self.whom = who;
    }

    /// The peer may be somewhere else since the last look: what is connected to the address before
    /// ends, and a new try is made at once. A session the peer made is with the right one, whatever
    /// its address was then; and with no address at all the one there is goes on.
    fn follow(&mut self, now: Instant) {
        let moves = self.peer.addr.moves();
        if self.lane > 0 || moves == self.moves {
            return;
        }
        self.moves = moves;
        if self.peer.who().name != self.whom.name && !matches!(self.state, State::Idle) {
            self.close(now);
        }
        let Some(new) = self.peer.addr.get() else { return };
        let elsewhere = self.group().moved(new);
        if matches!(self.state, State::Idle) {
            self.at = now;
        } else if elsewhere {
            self.close(now);
        }
    }

    /// The group a new connection is for, and how many lanes it has; `None` when it is over.
    fn group_of(&self, new: &Incoming, now: Instant) -> Option<(u64, usize)> {
        let mut g = self.group();
        if self.lane > 0 {
            let epoch = new.lanes.map(|l| l.epoch).filter(|e| g.takes(self.lane, *e))?;
            return Some((epoch, g.count()));
        }
        let (epoch, count) = new.lanes.map_or_else(|| (epoch(), 1), |l| (l.epoch, l.count.min(self.peer.lanes.len())));
        g.begin(epoch, None);
        g.agreed(count, now);
        Some((epoch, count))
    }

    fn take(&mut self, new: Incoming, now: Instant) {
        let Some((epoch, count)) = self.group_of(&new, now) else { return };
        self.epoch = epoch;
        self.minor = if new.minor == DOWNGRADED_MINOR { DOWNGRADED_MINOR } else { MINOR };
        self.fill(|w| if count > 1 { write_lanes(w, count) } else { write_status(w, Status::Success) });
        self.got = new.rest.len().min(self.rx.len());
        self.rx[..self.got].copy_from_slice(&new.rest[..self.got]);
        let _ = new.sock.set_nodelay(true);
        self.running(new.sock, now);
        if self.lane == 0 && self.is_local() && self.section.resync().came(now) {
            self.taught_by(epoch);
        }
    }

    /// The section takes the peer for its teacher.
    fn taught_by(&self, epoch: u64) {
        if self.group().teaches(epoch) {
            self.peer.wake();
        } else {
            // Another lane was lost meanwhile.
            self.section.resync().left(self.index, Instant::now());
        }
    }

    /// The group this lane is to connect for, if there is one, and to where.
    fn begin(&mut self, now: Instant) -> Option<(Lanes, SocketAddr)> {
        let mut g = self.group();
        if self.lane > 0 {
            let (epoch, to) = g.connects(self.lane)?;
            return Some((Lanes { count: g.count(), lane: self.lane, epoch }, to));
        }
        if now < self.at || !self.connects() {
            return None;
        }
        if !g.is_quiet() {
            drop(g);
            self.at = now + QUIET;
            return None;
        }
        let lanes = Lanes { count: g.wanted(), lane: 0, epoch: epoch() };
        let to = self.peer.addr.get()?;
        g.begin(lanes.epoch, Some(to));
        Some((lanes, to))
    }

    fn write(&mut self) -> io::Result<()> {
        let (State::Hello(sock) | State::Running(sock)) = &mut self.state else { return Ok(()) };
        while self.sent < self.filled {
            match sock.write(&self.tx[self.sent..self.filled]) {
                Ok(n) => self.sent += n,
                Err(e) if not_now(&e) => break,
                Err(e) => return Err(e),
            }
        }
        sock.flush().or_else(|e| if not_now(&e) { Ok(()) } else { Err(e) })
    }

    fn read(&mut self) -> io::Result<()> {
        let (State::Hello(sock) | State::Running(sock)) = &mut self.state else { return Ok(()) };
        if self.got == self.rx.len() {
            return Ok(());
        }
        match sock.read(&mut self.rx[self.got..]) {
            Ok(0) => Err(ErrorKind::UnexpectedEof.into()),
            Ok(n) => {
                self.got += n;
                Ok(())
            }
            Err(e) if not_now(&e) => Ok(()),
            Err(e) => Err(e),
        }
    }

    fn used(&mut self, n: usize) {
        self.rx.copy_within(n..self.got, 0);
        self.got -= n;
    }

    /// Does what can be done now.
    fn pass(&mut self, now: Instant) -> Next {
        if self.epoch != 0 && !self.group().is(self.epoch) {
            // Another lane was lost.
            self.close(soon(now));
            return Next::Now;
        }
        match &self.state {
            State::Idle => {
                self.meet();
                if let Some((lanes, to)) = self.begin(now) {
                    (self.epoch, self.asks) = (lanes.epoch, lanes.count);
                    self.info.connections += 1;
                    self.info.status = 100;
                    match connect(self.peer, to) {
                        Ok(sock) => {
                            self.at = now + CONNECT;
                            self.state = State::Connecting(sock, to);
                        }
                        Err(_) => self.fail(now + RETRY),
                    }
                }
            }
            State::Connecting(sock, _) => {
                let mut fds = [PollFd::new(sock, PollFlags::OUT)];
                let done = poll(&mut fds, 0).is_ok_and(|n| n > 0);
                let failed = !matches!(sock.take_error(), Ok(None));
                if failed || (!done && now >= self.at) {
                    self.fail(now + RETRY);
                } else if done {
                    let State::Connecting(sock, to) = std::mem::replace(&mut self.state, State::Idle) else { return Next::Now };
                    let _ = sock.set_nodelay(true);
                    // The process that takes over waits for a header (`accept-proxy`), and this
                    // one connects to it straight. A new socket takes that much.
                    if self.is_local() && self.section.accept_proxy {
                        let _ = (&sock).write(b"PROXY UNKNOWN\r\n");
                    }
                    let sock = match &self.peer.tls {
                        Some(tls) => Stream::connected(sock, tls.session(Some(self.whom.target.as_str()).filter(|t| !t.is_empty()), to.ip())),
                        None => Stream::new(sock),
                    };
                    let (minor, peer, local) = (self.minor, Arc::clone(&self.whom), self.section.local.who());
                    let lanes = Lanes { count: self.asks, lane: self.lane, epoch: self.epoch };
                    let lanes = (lanes.count > 1).then_some(lanes);
                    self.fill(|w| write_hello(w, minor, &peer.name, &local.name, std::process::id(), lanes));
                    self.info.status = 110;
                    self.at = now + STATUS;
                    self.state = State::Hello(sock);
                    return Next::Now;
                }
            }
            State::Hello(_) => return self.hello(now),
            State::Running(_) => return self.run(now),
        }
        Next::Sleep
    }

    fn hello(&mut self, now: Instant) -> Next {
        if self.write().is_err() || self.read().is_err() || now >= self.at {
            self.fail(now + RETRY);
            return Next::Sleep;
        }
        let Some((status, count, n)) = line(&self.rx[..self.got]).map(|(l, n)| (status_line(l), status_lanes(l), n)) else {
            // No status is that long.
            if self.got == self.rx.len() {
                self.fail(now + RETRY);
            }
            return Next::Sleep;
        };
        self.used(n);
        if status == u32::from(Status::Success.code()) {
            if self.lane == 0 {
                self.group().agreed(count.clamp(1, self.asks), now);
            } else if count < 2 {
                // It takes this for a new session, in place of the first one.
                self.fail(now + RETRY);
                return Next::Sleep;
            }
            let State::Hello(sock) = std::mem::replace(&mut self.state, State::Idle) else { return Next::Now };
            self.running(sock, now);
            if self.is_local() {
                self.link.teach(&self.section.tables);
            }
            if self.lane == 0 && count > 1 {
                self.peer.wake();
            }
            return Next::Now;
        }
        if status == u32::from(Status::Version.code()) {
            self.minor = DOWNGRADED_MINOR;
        }
        if status == u32::from(Status::TryAgain.code()) {
            // As when both sides connect at once.
            self.close(now + RETRY);
        } else {
            self.fail(now + RETRY);
        }
        self.info.status = status;
        Next::Sleep
    }

    /// Whether the peer still says something.
    fn is_alive(&mut self, now: Instant) -> bool {
        if now >= self.at {
            if !self.alive {
                return false;
            }
            self.alive = false;
            self.at = now + RETRY;
        }
        true
    }

    /// Uses what was received; `true` if there may be more.
    fn receive(&mut self, now: Instant) -> Result<bool, ErrorMessage> {
        let mut from = 0;
        let mut left = self.section.updates_at_once;
        while left > 0 {
            let Some((n, event)) = self.link.receive(&self.section.tables, &self.rx[from..self.got], self.section.bufsize)? else { break };
            from += n;
            left -= 1;
            self.alive = true;
            match event {
                Event::Heartbeat => {
                    self.info.heartbeats_received += 1;
                    self.at = now + RETRY;
                }
                Event::Learned { complete } => {
                    let learned = self.group().learned(self.epoch, complete);
                    if let Some(complete) = learned {
                        self.section.resync().learned(self.index, complete, now);
                        self.section.wake_all();
                    }
                }
                Event::Confirmed => {
                    self.group().confirmed();
                    self.peer.wake();
                }
                Event::None => {}
            }
        }
        self.used(from);
        Ok(left == 0)
    }

    fn run(&mut self, now: Instant) -> Next {
        if !self.is_alive(now) {
            self.info.silent += 1;
            self.close(soon(now));
            return Next::Sleep;
        }
        // What came before the end counts.
        let over = self.read().is_err();
        let full = self.got == self.rx.len();
        let more = match self.receive(now) {
            Ok(more) => more || full,
            Err(e) => {
                self.info.protocol_errors += 1;
                if self.sent == self.filled {
                    self.fill(|w| write_error(w, e));
                    let _ = self.write();
                }
                self.close(now + RETRY);
                return Next::Sleep;
            }
        };
        if over {
            if more {
                return Next::Now;
            }
            self.close(soon(now));
            return Next::Sleep;
        }
        let (overdue, lesson) = {
            let g = self.group();
            (g.is_overdue(now), g.has_lesson())
        };
        if overdue {
            self.end(soon(now), true);
            return Next::Sleep;
        }
        if self.lane == 0 && !lesson && !self.is_local() {
            // Once in a session: what it said it knows in part it does not know better later.
            let asks = self.section.resync().ask(self.index, now);
            if asks {
                self.taught_by(self.epoch);
            }
        }
        if !self.asked && self.group().has_lesson() {
            self.asked = true;
            if self.is_local() {
                self.link.listen();
            } else {
                self.link.learn();
            }
        }
        let (push, complete) = {
            let mut r = self.section.resync();
            (!self.is_local() && r.may_push(now), r.stage(now) == resync::Stage::Finished)
        };
        if now >= self.heartbeat {
            self.link.beat();
            self.heartbeat = now + HEARTBEAT;
            self.info.heartbeats_sent += 1;
        }
        let mut all = true;
        let mut wrote = false;
        if self.write().is_ok() && self.sent == self.filled {
            let mut w = Writer::new(&mut self.tx);
            all = matches!(self.link.send(&self.section.tables, &mut w, push, complete, self.section.updates_at_once), Sent::All);
            (self.sent, self.filled) = (0, w.len());
            wrote = self.filled > 0;
            if wrote {
                self.heartbeat = now + HEARTBEAT;
            }
        }
        if self.write().is_err() {
            self.close(soon(now));
            return Next::Sleep;
        }
        let blocked = self.sent < self.filled;
        if more || (!all && !blocked) {
            Next::Now
        } else if blocked || !push {
            // Nothing that changes can be sent: no need to hear of it.
            Next::Sleep
        } else if wrote {
            Next::Gather
        } else if self.own().sleeps.load(Ordering::Acquire) == self.link.lanes() {
            Next::Sleep
        } else {
            // The next change wakes this thread; one that came before is found by another pass.
            // One that slept as a lane of another number of them heard of other entries.
            self.own().sleeps.store(self.link.lanes(), Ordering::Release);
            for t in &self.section.tables {
                self.link.shards().for_each(|shard| t.table.heard(shard));
            }
            Next::Now
        }
    }

    /// Has `show peers` see how things are.
    fn tell(&mut self) {
        if self.info.connected {
            (self.info.learning, self.info.teaching) = (self.link.is_learning(), self.link.is_teaching());
        }
        self.info.reconnect = (self.lane == 0 && self.connects()).then_some(self.at);
        self.info.heartbeat = self.info.connected.then_some(self.heartbeat);
        let mut shown = lock(&self.own().shown);
        shown.info = self.info;
        shown.tables.clear();
        shown.tables.extend(self.link.numbers());
    }

    /// Whether it does nothing, and at no time, until another thread wakes it.
    fn is_called(&self) -> bool {
        self.lane > 0 || !self.connects()
    }

    fn wait(&self, next: &Next, now: Instant) {
        let until = match next {
            Next::Now => return,
            // Not cut short by the peer: it acknowledges each message, and one that wakes this
            // thread at once has it send the changes one by one.
            Next::Gather => return std::thread::sleep(GATHER),
            Next::Sleep if matches!(self.state, State::Idle) && self.is_called() => None,
            Next::Sleep => {
                let mut until = self.at;
                if matches!(self.state, State::Running(_)) {
                    until = until.min(self.heartbeat);
                    until = self.section.resync().deadline().map_or(until, |d| until.min(d));
                }
                Some(until.saturating_duration_since(now))
            }
        };
        let mut fds = Vec::with_capacity(2);
        match &self.state {
            State::Idle => {}
            State::Connecting(sock, _) => fds.push(PollFd::new(sock, PollFlags::OUT)),
            State::Hello(sock) | State::Running(sock) => fds.push(sock.poll(self.sent < self.filled)),
        }
        fds.push(PollFd::new(&self.own().wake, PollFlags::IN));
        // Rounded up: not in a spin until the time has come.
        let ms = until.map_or(-1, |t| i32::try_from(t.as_micros().div_ceil(1000)).unwrap_or(1));
        let _ = poll(&mut fds, ms);
        if fds.last().is_some_and(|f| !f.revents().is_empty()) {
            let _ = rustix::io::read(&self.own().wake, &mut [0u8; 8]);
            // The request that changed an entry goes on to change it: a rule tracks it, then the
            // request is counted. Sent at once it would go out again a moment later, over what
            // the peer counted in between.
            std::thread::sleep(GATHER);
        }
    }
}

/// Waits until this process listens no more: until then whoever connects to the section reaches it.
fn accepts_no_more(peer: &Peer<'_>) {
    while peer.section.accepting.load(Ordering::Acquire) > 0 {
        let _ = poll(&mut [PollFd::new(&peer.own().wake, PollFlags::IN)], 10);
        let _ = rustix::io::read(&peer.own().wake, &mut [0u8; 8]);
    }
}

/// Teaches the process that takes over, if there is one, all this one knows.
fn hand_over(peer: &mut Peer<'_>) {
    accepts_no_more(peer);
    let now = Instant::now();
    peer.close(now);
    let mut until = now + HAND_OVER;
    loop {
        let now = Instant::now();
        let waited = matches!(peer.state, State::Idle) && now < peer.at;
        let ran = matches!(peer.state, State::Running(_));
        let next = peer.pass(now);
        if peer.group().all_confirmed() {
            return;
        }
        if matches!(peer.state, State::Idle) && !waited {
            if ran {
                until = now + HAND_OVER;
            }
            // Nobody listens there, or it is another one: only what may go better next time is
            // tried again.
            if now >= until || !matches!(peer.info.status, 110 | 200 | 300) {
                return;
            }
            peer.at = now + RETRY_LOCAL;
        }
        peer.wait(&next, now);
    }
}

/// The other lanes meanwhile.
fn hand_over_with(peer: &mut Peer<'_>) {
    while !peer.group().is_over() {
        let now = Instant::now();
        let next = peer.pass(now);
        peer.wait(&next, now);
    }
}

pub(super) fn run(section: &Section, index: usize, lane: usize) {
    let mut peer = Peer::new(section, index, lane, Instant::now());
    keep(&mut peer);
    if !peer.is_local() {
        return;
    }
    if lane > 0 {
        return hand_over_with(&mut peer);
    }
    hand_over(&mut peer);
    peer.group().finish();
    peer.peer.wake();
    TO_HAND_OVER.fetch_sub(1, Ordering::Release);
}

fn keep(peer: &mut Peer<'_>) {
    while !stopping() {
        let now = Instant::now();
        peer.follow(now);
        peer.look(now);
        let next = peer.pass(now);
        peer.tell();
        peer.wait(&next, now);
    }
}

#[cfg(test)]
mod tests;
