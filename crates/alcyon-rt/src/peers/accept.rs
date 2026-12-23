// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from HAProxy src/peers.c.
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! The connections to a section, until they said who they are.

use super::{lock, start_threads, stopping, Incoming, Section, Stream};
use alcyon_peers::handshake::{caller_lanes, caller_line, line, version_line, write_status, Lanes, Status};
use alcyon_peers::wire::Writer;
use rustix::event::{poll, PollFd, PollFlags};
use std::io::{ErrorKind, Read, Write};
use std::net::TcpListener;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// How many may be on their way in. More than that is not peers: the oldest makes room.
const PENDING: usize = 64;
/// A hello is three short lines.
const HELLO: usize = 4096;
/// How long it may take, `timeout client` of the peers in `HAProxy`.
const PATIENCE: Duration = Duration::from_secs(5);

struct Pending {
    sock: Stream,
    since: Instant,
    got: Vec<u8>,
    /// A PROXY header comes first (`accept-proxy`).
    header: bool,
}

/// Takes the PROXY header off the front, before TLS begins; `None` when it is not one. Nothing is
/// read from it: a peer says itself who it is.
fn skip_header(p: &mut Pending, section: &Section) -> Option<()> {
    if let Some((_, used)) = alcyon_proto::parse_proxy_header(&p.got).ok()? {
        p.got.drain(..used);
        p.header = false;
        if let Some(tls) = &section.tls {
            p.sock.secure(tls, &std::mem::take(&mut p.got));
        }
    }
    Some(())
}

/// A whole hello: the version, the caller and its place, the lane and where what follows begins.
type Hello = (u32, String, usize, Option<Lanes>, usize);

/// `None` until all of it is there.
fn hello(got: &[u8], section: &Section) -> Result<Option<Hello>, Status> {
    let Some((first, a)) = line(got) else { return Ok(None) };
    let minor = version_line(first)?;
    let Some((called, b)) = line(&got[a..]) else { return Ok(None) };
    if called != section.local.who().name.as_bytes() {
        return Err(Status::Host);
    }
    let Some((caller, c)) = line(&got[a + b..]) else { return Ok(None) };
    let lanes = caller_lanes(caller);
    let caller = caller_line(caller)?;
    let at = if caller == section.local.who().name.as_bytes() {
        // The process this one takes over from. One at a time.
        if lanes.is_none_or(|l| l.lane == 0) && section.local.is_connected() {
            return Err(Status::TryAgain);
        }
        section.remotes.len()
    } else {
        section.used().iter().position(|r| r.who().name.as_bytes() == caller).ok_or(Status::Peer)?
    };
    // One of a group that is over, or that has all its lanes.
    if lanes.is_some_and(|l| l.lane > 0 && !lock(&section.peer(at).group).awaits(l.lane, l.epoch)) {
        return Err(Status::TryAgain);
    }
    Ok(Some((minor, String::from_utf8_lossy(caller).into_owned(), at, lanes, a + b + c)))
}

/// Reads what is there; `false` when the connection is done with.
fn step(p: &mut Pending, section: &Section) -> bool {
    if p.header {
        // What follows it may be there already.
        return read(p) && skip_header(p, section).is_some() && if p.header { p.got.len() < HELLO } else { said(p, section) };
    }
    said(p, section)
}

/// Adds what is there to what was received; `false` at the end.
fn read(p: &mut Pending) -> bool {
    let from = p.got.len();
    p.got.resize(HELLO, 0);
    let read = p.sock.read(&mut p.got[from..]);
    p.got.truncate(from + *read.as_ref().unwrap_or(&0));
    match read {
        Ok(n) => n > 0,
        Err(e) => matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted),
    }
}

/// Reads the hello; `false` when the connection is done with.
fn said(p: &mut Pending, section: &Section) -> bool {
    // After a header the hello may be there, and nothing more to come.
    let open = read(p);
    if !open && p.got.is_empty() {
        return false;
    }
    match hello(&p.got, section) {
        Ok(Some((minor, caller, at, lanes, used))) => {
            if let Ok(sock) = p.sock.detach() {
                let lane = &section.peer(at).lanes[lanes.map_or(0, |l| l.lane)];
                // One that was not taken yet is closed: the last one counts.
                *lock(&lane.inbox) = Some(Incoming { sock, caller, minor, lanes, rest: p.got.split_off(used) });
                lane.wake();
            }
            false
        }
        // A hello that does not fit is none.
        Ok(None) => open && p.got.len() < HELLO,
        Err(status) => {
            let mut buf = [0u8; 16];
            let mut w = Writer::new(&mut buf);
            if write_status(&mut w, status) {
                let _ = p.sock.write(w.written()).and_then(|_| p.sock.flush());
            }
            false
        }
    }
}

pub(super) fn run(section: &Arc<Section>, listener: TcpListener) {
    serve(section, &listener);
    // What comes from here on is for the next process.
    drop(listener);
    section.accepting.fetch_sub(1, Ordering::Release);
    section.local.wake();
}

fn serve(section: &Arc<Section>, listener: &TcpListener) {
    let _ = listener.set_nonblocking(true);
    let mut pending: Vec<Pending> = Vec::new();
    while !stopping() {
        let mut fds: Vec<PollFd<'_>> = pending.iter().map(|p| p.sock.poll(false)).collect();
        fds.push(PollFd::new(&section.stop, PollFlags::IN));
        fds.push(PollFd::new(&section.grown, PollFlags::IN));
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
        // Not from the thread that has the answers of DNS: a worker, whose CPU they would share.
        if ready[ready.len() - 2] && rustix::io::read(&section.grown, &mut [0u8; 8]).is_ok() {
            if let Err(e) = start_threads(section) {
                crate::stderr_line!("[ALERT]    ({}) : Peers {}: cannot start a thread for a new peer: {e}.", std::process::id(), section.name);
            }
        }
        if ready.last() == Some(&true) {
            match listener.accept() {
                Ok((sock, _)) => {
                    let _ = sock.set_nonblocking(true);
                    if pending.len() == PENDING {
                        pending.remove(0);
                    }
                    let mut sock = Stream::new(sock);
                    if let Some(tls) = section.tls.as_ref().filter(|_| !section.accept_proxy) {
                        sock.secure(tls, &[]);
                    }
                    pending.push(Pending { sock, since: now, got: Vec::new(), header: section.accept_proxy });
                }
                // Out of descriptors, for one: not in a spin.
                Err(_) => std::thread::sleep(Duration::from_millis(10)),
            }
        }
    }
}
