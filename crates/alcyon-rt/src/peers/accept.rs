// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from HAProxy src/peers.c.
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! The connections to a section, until they said who they are.

use super::{lock, stopping, Incoming, Section};
use alcyon_peers::handshake::{caller_line, line, version_line, write_status, Status};
use alcyon_peers::wire::Writer;
use rustix::event::{poll, PollFd, PollFlags};
use std::io::{ErrorKind, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

/// How many may be on their way in. More than that is not peers: the oldest makes room.
const PENDING: usize = 64;
/// A hello is three short lines.
const HELLO: usize = 4096;
/// How long it may take, `timeout client` of the peers in `HAProxy`.
const PATIENCE: Duration = Duration::from_secs(5);

struct Pending {
    sock: TcpStream,
    since: Instant,
    got: Vec<u8>,
    /// A PROXY header comes first (`accept-proxy`).
    header: bool,
}

/// Takes the PROXY header off the front; `None` when it is not one. Nothing is read from it: a
/// peer says itself who it is.
fn skip_header(p: &mut Pending) -> Option<()> {
    if p.header {
        if let Some((_, used)) = alcyon_proto::parse_proxy_header(&p.got).ok()? {
            p.got.drain(..used);
            p.header = false;
        }
    }
    Some(())
}

/// A whole hello: the version, the caller and where what follows begins. `None` until it is
/// there.
fn hello(got: &[u8], section: &Section) -> Result<Option<(u32, usize, usize)>, Status> {
    let Some((first, a)) = line(got) else { return Ok(None) };
    let minor = version_line(first)?;
    let Some((called, b)) = line(&got[a..]) else { return Ok(None) };
    if called != section.local.name.as_bytes() {
        return Err(Status::Host);
    }
    let Some((caller, c)) = line(&got[a + b..]) else { return Ok(None) };
    let caller = caller_line(caller)?;
    let at = if caller == section.local.name.as_bytes() {
        // The process this one takes over from. One at a time.
        if lock(&section.local.shown).info.connected {
            return Err(Status::TryAgain);
        }
        section.remotes.len()
    } else {
        section.remotes.iter().position(|r| r.name.as_bytes() == caller).ok_or(Status::Peer)?
    };
    Ok(Some((minor, at, a + b + c)))
}

/// Reads what is there; `false` when the connection is done with.
fn step(p: &mut Pending, section: &Section) -> bool {
    let from = p.got.len();
    p.got.resize(HELLO, 0);
    let read = p.sock.read(&mut p.got[from..]);
    p.got.truncate(from + *read.as_ref().unwrap_or(&0));
    match read {
        Ok(0) => return false,
        Err(e) => return matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted),
        Ok(_) => {}
    }
    if skip_header(p).is_none() {
        return false;
    }
    if p.header {
        return p.got.len() < HELLO;
    }
    match hello(&p.got, section) {
        Ok(Some((minor, at, used))) => {
            if let Ok(sock) = p.sock.try_clone() {
                let peer = section.peer(at);
                // One that was not taken yet is closed: the last one counts.
                *lock(&peer.inbox) = Some(Incoming { sock, minor, rest: p.got.split_off(used) });
                peer.wake();
            }
            false
        }
        // A hello that does not fit is none.
        Ok(None) => p.got.len() < HELLO,
        Err(status) => {
            let mut buf = [0u8; 16];
            let mut w = Writer::new(&mut buf);
            if write_status(&mut w, status) {
                let _ = p.sock.write(w.written());
            }
            false
        }
    }
}

pub(super) fn run(section: &Section, listener: TcpListener) {
    serve(section, &listener);
    // What comes from here on is for the next process.
    drop(listener);
    section.accepting.fetch_sub(1, Ordering::Release);
    section.local.wake();
}

fn serve(section: &Section, listener: &TcpListener) {
    let _ = listener.set_nonblocking(true);
    let mut pending: Vec<Pending> = Vec::new();
    while !stopping() {
        let mut fds: Vec<PollFd<'_>> = pending.iter().map(|p| PollFd::new(&p.sock, PollFlags::IN)).collect();
        fds.push(PollFd::new(&section.stop, PollFlags::IN));
        fds.push(PollFd::new(listener, PollFlags::IN));
        // Only those on their way in have a time to end at. Interrupted, none is ready.
        let _ = poll(&mut fds, if pending.is_empty() { -1 } else { 200 });
        let ready: Vec<bool> = fds.iter().map(|f| !f.revents().is_empty()).collect();
        let now = Instant::now();
        let mut at = 0;
        pending.retain_mut(|p| {
            at += 1;
            (!ready[at - 1] || step(p, section)) && now < p.since + PATIENCE
        });
        if ready.last() == Some(&true) {
            match listener.accept() {
                Ok((sock, _)) => {
                    let _ = sock.set_nonblocking(true);
                    if pending.len() == PENDING {
                        pending.remove(0);
                    }
                    pending.push(Pending { sock, since: now, got: Vec::new(), header: section.accept_proxy });
                }
                // Out of descriptors, for one: not in a spin.
                Err(_) => std::thread::sleep(Duration::from_millis(10)),
            }
        }
    }
}
