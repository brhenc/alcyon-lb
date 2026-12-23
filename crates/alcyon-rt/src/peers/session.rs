// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from HAProxy src/peers.c.
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! The thread of a remote peer: it connects, or takes the connection the peer made, and keeps
//! the tables of both the same over it.

use super::link::{Event, Link, Sent};
use super::{lock, resync, stopping, Incoming, Info, Remote, Section, STOP_POLL};
use alcyon_peers::frame::{write_error, ErrorMessage};
use alcyon_peers::handshake::{line, status_line, write_hello, write_status, Status, DOWNGRADED_MINOR, MINOR};
use alcyon_peers::wire::Writer;
use rustix::event::{poll, PollFd, PollFlags};
use rustix::net::{AddressFamily, SocketFlags, SocketType};
use std::io::{self, ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

/// Before another try after one that failed; and how long a peer may say nothing before it is
/// looked at again.
const RETRY: Duration = Duration::from_secs(5);
const HEARTBEAT: Duration = Duration::from_secs(3);
const CONNECT: Duration = Duration::from_secs(1);
const STATUS: Duration = Duration::from_secs(5);
/// While entries change all the time they are looked for this often: one that changes a
/// thousand times in between is sent once, and no worker has to wake the thread.
const GATHER: Duration = Duration::from_millis(1);
/// The longest header of a message.
const HEADER: usize = 16;

enum State {
    /// Nothing until `at`.
    Idle,
    Connecting(TcpStream),
    /// The hello is on its way, or the answer.
    Hello(TcpStream),
    Running(TcpStream),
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
    remote: &'a Remote,
    /// Its place in the section.
    index: usize,
    state: State,
    /// When the state has lasted too long.
    at: Instant,
    link: Link,
    minor: u32,
    /// It came to the end of what it knows, which was not all: not to be asked again.
    partial: bool,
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

fn connect(addr: SocketAddr) -> io::Result<TcpStream> {
    let family = if addr.is_ipv4() { AddressFamily::INET } else { AddressFamily::INET6 };
    let fd = rustix::net::socket_with(family, SocketType::STREAM, SocketFlags::CLOEXEC | SocketFlags::NONBLOCK, None)?;
    match rustix::net::connect(&fd, &addr) {
        Ok(()) | Err(rustix::io::Errno::INPROGRESS) => Ok(fd.into()),
        Err(e) => Err(e.into()),
    }
}

fn not_now(e: &io::Error) -> bool {
    matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted)
}

impl<'a> Peer<'a> {
    fn new(section: &'a Section, index: usize, now: Instant) -> Self {
        Self {
            section,
            remote: &section.remotes[index],
            index,
            state: State::Idle,
            at: now,
            link: Link::new(section.tables.len(), section.remotes[index].part),
            minor: MINOR,
            partial: false,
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

    fn close(&mut self, next: Instant) {
        if matches!(self.state, State::Running(_)) {
            self.section.resync().left(self.index, Instant::now());
            self.section.wake_all();
        }
        self.state = State::Idle;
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

    fn running(&mut self, sock: TcpStream, now: Instant) {
        self.link.begin(self.minor == DOWNGRADED_MINOR);
        self.state = State::Running(sock);
        (self.partial, self.alive) = (false, true);
        (self.at, self.heartbeat) = (now + RETRY, now + HEARTBEAT);
        self.info.connected = true;
        self.info.handshake = Some(now);
        self.info.status = Status::Success.code().into();
    }

    /// The peer connected: its session takes the place of the one there is.
    fn take(&mut self, new: Incoming, now: Instant) {
        if !matches!(self.state, State::Idle) {
            self.info.collisions += 1;
        }
        self.close(now);
        self.minor = if new.minor == DOWNGRADED_MINOR { DOWNGRADED_MINOR } else { MINOR };
        self.fill(|w| write_status(w, Status::Success));
        self.got = new.rest.len().min(self.rx.len());
        self.rx[..self.got].copy_from_slice(&new.rest[..self.got]);
        let _ = new.sock.set_nodelay(true);
        self.running(new.sock, now);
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
        Ok(())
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
        match &self.state {
            State::Idle => {
                if now >= self.at {
                    self.info.connections += 1;
                    match connect(self.remote.addr) {
                        Ok(sock) => {
                            self.info.status = 100;
                            self.at = now + CONNECT;
                            self.state = State::Connecting(sock);
                        }
                        Err(_) => self.at = now + RETRY,
                    }
                }
            }
            State::Connecting(sock) => {
                let mut fds = [PollFd::new(sock, PollFlags::OUT)];
                let done = poll(&mut fds, 0).is_ok_and(|n| n > 0);
                let failed = !matches!(sock.take_error(), Ok(None));
                if failed || (!done && now >= self.at) {
                    self.close(now + RETRY);
                } else if done {
                    let State::Connecting(sock) = std::mem::replace(&mut self.state, State::Idle) else { return Next::Now };
                    let _ = sock.set_nodelay(true);
                    let (minor, remote, local) = (self.minor, self.remote, self.section);
                    self.fill(|w| write_hello(w, minor, &remote.name, &local.local, std::process::id()));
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
            self.close(now + RETRY);
            return Next::Sleep;
        }
        let Some((status, n)) = line(&self.rx[..self.got]).map(|(l, n)| (status_line(l), n)) else {
            // No status is that long.
            if self.got == self.rx.len() {
                self.close(now + RETRY);
            }
            return Next::Sleep;
        };
        self.used(n);
        if status == u32::from(Status::Success.code()) {
            let State::Hello(sock) = std::mem::replace(&mut self.state, State::Idle) else { return Next::Now };
            self.running(sock, now);
            return Next::Now;
        }
        if status == u32::from(Status::Version.code()) {
            self.minor = DOWNGRADED_MINOR;
        }
        self.close(now + RETRY);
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
                    self.partial = !complete;
                    self.section.resync().learned(self.index, complete, now);
                    self.section.wake_all();
                }
                Event::None | Event::Confirmed => {}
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
        let (push, complete) = {
            let mut r = self.section.resync();
            if !self.partial && r.ask(self.index, now) {
                self.link.learn();
            }
            (r.may_push(now), r.stage(now) == resync::Stage::Finished)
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
        } else if self.remote.sleeps.load(Ordering::Acquire) {
            Next::Sleep
        } else {
            // The next change wakes this thread; one that came before is found by another pass.
            self.remote.sleeps.store(true, Ordering::Release);
            self.section.tables.iter().for_each(|t| t.table.heard());
            Next::Now
        }
    }

    /// Has `show peers` see how things are.
    fn tell(&mut self) {
        if self.info.connected {
            (self.info.learning, self.info.teaching) = (self.link.is_learning(), self.link.is_teaching());
        }
        self.info.reconnect = Some(self.at);
        self.info.heartbeat = self.info.connected.then_some(self.heartbeat);
        let mut shown = lock(&self.remote.shown);
        shown.info = self.info;
        shown.tables.clear();
        shown.tables.extend(self.link.numbers());
    }

    fn wait(&self, next: &Next, now: Instant) {
        let until = match next {
            Next::Now => return,
            // Not cut short by the peer: it acknowledges each message, and one that wakes this
            // thread at once has it send the changes one by one.
            Next::Gather => return std::thread::sleep(GATHER),
            Next::Sleep => {
                let mut until = self.at;
                if matches!(self.state, State::Running(_)) {
                    until = until.min(self.heartbeat);
                    until = self.section.resync().deadline().map_or(until, |d| until.min(d));
                }
                until.saturating_duration_since(now).min(STOP_POLL)
            }
        };
        let mut fds = Vec::with_capacity(2);
        match &self.state {
            State::Idle => {}
            State::Connecting(sock) => fds.push(PollFd::new(sock, PollFlags::OUT)),
            State::Hello(sock) | State::Running(sock) => {
                let out = if self.sent < self.filled { PollFlags::OUT } else { PollFlags::empty() };
                fds.push(PollFd::new(sock, PollFlags::IN | out));
            }
        }
        if matches!(next, Next::Sleep) {
            fds.push(PollFd::new(&self.remote.wake, PollFlags::IN));
        }
        // Rounded up: not in a spin until the time has come.
        let ms = until.as_micros().div_ceil(1000);
        let _ = poll(&mut fds, i32::try_from(ms).unwrap_or(1));
        if matches!(next, Next::Sleep) && fds.last().is_some_and(|f| !f.revents().is_empty()) {
            let _ = rustix::io::read(&self.remote.wake, &mut [0u8; 8]);
            // The request that changed an entry goes on to change it: a rule tracks it, then the
            // request is counted. Sent at once it would go out again a moment later, over what
            // the peer counted in between.
            std::thread::sleep(GATHER);
        }
    }
}

pub(super) fn run(section: &Section, index: usize) {
    let mut peer = Peer::new(section, index, Instant::now());
    while !stopping() {
        let now = Instant::now();
        let new = lock(&peer.remote.inbox).take();
        if let Some(new) = new {
            peer.take(new, now);
        }
        let next = peer.pass(now);
        peer.tell();
        peer.wait(&next, now);
    }
}

#[cfg(test)]
mod tests;
