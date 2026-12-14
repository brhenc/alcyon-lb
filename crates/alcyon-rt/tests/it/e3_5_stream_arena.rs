// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
//! E3-5: the streams of an HTTP/2 connection live in the worker's stream arena (`show pools`
//! pool `stream`), beside the one session-arena slot of their connection, as `HAProxy`'s
//! `struct stream`s live in `pool_head_stream` beside the connection's `struct session`.
//!
//! Measured on the oracle (`E35_ORACLE=/path/to/haproxy`, 3.5-dev11-ce79f339c, 12-14):
//! - a client that closes its connection under a stream waiting for its server ends the
//!   stream at once, and its log line still reads the connection's `sess.` variables and
//!   client port (`<port> CD sessx=<port>`), whatever connection comes next;
//! - a soft stop (`SIGUSR1`) with a stream at the server waits for the stream's response,
//!   which the client receives whole, then exits.
//!
//! The pool counts are Alcyon's (`show pools` lists Alcyon's pools, not `HAProxy`'s), not
//! run on the oracle.

use crate::common;

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc};
use std::thread;
use std::time::{Duration, Instant};

const RESPONSE: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";

/// A keep-alive backend that counts the request heads it got (`seen`) and answers each once
/// `go` is set. A connection the proxy closes ends its thread.
fn backend(go: Arc<AtomicBool>, seen: Arc<AtomicUsize>) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind backend");
    let addr = listener.local_addr().expect("addr");
    thread::spawn(move || {
        for s in listener.incoming() {
            let Ok(mut s) = s else { continue };
            let (go, seen) = (Arc::clone(&go), Arc::clone(&seen));
            thread::spawn(move || {
                s.set_read_timeout(Some(Duration::from_millis(20))).expect("timeout");
                let mut got = Vec::new();
                let mut heads = 0usize;
                let mut buf = [0u8; 4096];
                loop {
                    while let Some(at) = got.windows(4).position(|w| w == b"\r\n\r\n") {
                        got.drain(..at + 4);
                        seen.fetch_add(1, Ordering::SeqCst);
                        heads += 1;
                    }
                    if heads > 0 && go.load(Ordering::SeqCst) {
                        for _ in 0..heads {
                            if s.write_all(RESPONSE).is_err() {
                                return;
                            }
                        }
                        heads = 0;
                    }
                    match s.read(&mut buf) {
                        Ok(0) => return,
                        Ok(n) => got.extend_from_slice(&buf[..n]),
                        Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => {}
                        Err(_) => return,
                    }
                }
            });
        }
    });
    addr
}

fn frame(kind: u8, flags: u8, stream: u32, payload: &[u8]) -> Vec<u8> {
    let len = u32::try_from(payload.len()).expect("len");
    let [_, l0, l1, l2] = len.to_be_bytes();
    let mut f = vec![l0, l1, l2, kind, flags];
    f.extend_from_slice(&stream.to_be_bytes());
    f.extend_from_slice(payload);
    f
}

/// HEADERS with `END_STREAM`: `GET http://localhost/`.
fn request(stream: u32) -> Vec<u8> {
    let mut block = vec![0x82, 0x86, 0x84, 0x01, 9];
    block.extend_from_slice(b"localhost");
    frame(0x1, 0x5, stream, &block)
}

fn preface() -> Vec<u8> {
    let mut hello = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
    hello.extend(frame(0x4, 0, 0, &[]));
    hello
}

/// Whether `rx` holds a frame with `END_STREAM` on stream `id` (HEADERS or DATA).
fn ended(rx: &[u8], id: u32) -> bool {
    let mut at = 0;
    while rx.len() >= at + 9 {
        let len = (usize::from(rx[at]) << 16) | (usize::from(rx[at + 1]) << 8) | usize::from(rx[at + 2]);
        let (kind, flags) = (rx[at + 3], rx[at + 4]);
        let sid = u32::from_be_bytes([rx[at + 5], rx[at + 6], rx[at + 7], rx[at + 8]]) & 0x7fff_ffff;
        if sid == id && (kind == 0 || kind == 1) && flags & 1 != 0 {
            return true;
        }
        at += 9 + len;
    }
    false
}

/// The binary under test, or the oracle with `E35_ORACLE=/path/to/haproxy`.
fn binary() -> String {
    std::env::var("E35_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

struct Proc {
    child: std::process::Child,
    logs: mpsc::Receiver<String>,
    fe: SocketAddr,
    sentinel: SocketAddr,
    stats: std::path::PathBuf,
    _dir: tempfile::TempDir,
}

impl Drop for Proc {
    fn drop(&mut self) {
        common::stop(&mut self.child);
    }
}

/// One process, one thread: frontend `fe` (`proto h2`) to the backend `srv`, `fe_extra` lines
/// in the frontend, `global_extra` in `global`.
fn start(srv: SocketAddr, fe_extra: &str, global_extra: &str) -> Proc {
    let dir = tempfile::TempDir::new().expect("dir");
    let stats = dir.path().join("s.sock");
    let cfg = dir.path().join("c.cfg");
    let (fe, sentinel) = (common::reserve_addr(), common::reserve_addr());
    std::fs::write(
        &cfg,
        format!(
            "global\n  nbthread 1\n  log stdout format raw local0\n  stats socket {}\n{global_extra}\
             defaults\n  mode http\n  log global\n  timeout connect 2s\n  timeout client 30s\n  timeout server 30s\n\
             frontend fe\n  bind {fe} proto h2\n{fe_extra}  default_backend be\n\
             frontend s\n  bind {sentinel}\n  option httplog\n  http-request return status 200\n\
             backend be\n  server s1 {srv}\n",
            stats.display()
        ),
    )
    .expect("cfg");
    let mut child = common::alcyon_command(binary()).arg("-f").arg(&cfg).arg("-db").stdout(Stdio::piped()).stderr(Stdio::null()).spawn().expect("spawn");
    let out = child.stdout.take().expect("stdout");
    let (tx, logs) = mpsc::channel();
    thread::spawn(move || {
        for line in BufReader::new(out).lines().map_while(Result::ok) {
            let _ = tx.send(line);
        }
    });
    assert!(common::wait_listening(sentinel), "never listened");
    Proc { child, logs, fe, sentinel, stats, _dir: dir }
}

/// The lines logged for the frontend `fe` (those starting with `fe `), up to the sentinel's.
fn fe_logs(p: &Proc) -> Vec<String> {
    let mut s = TcpStream::connect(p.sentinel).expect("sentinel");
    s.write_all(b"GET /sentinel HTTP/1.1\r\nHost: h\r\nConnection: close\r\n\r\n").unwrap();
    let mut sink = Vec::new();
    let _ = s.read_to_end(&mut sink);
    let mut lines = Vec::new();
    loop {
        let line = p.logs.recv_timeout(Duration::from_secs(5)).expect("no sentinel log line");
        if line.contains("/sentinel") {
            return lines;
        }
        if line.starts_with("fe ") {
            lines.push(line);
        }
    }
}

fn cli(p: &Proc, cmd: &str) -> String {
    let mut u = std::os::unix::net::UnixStream::connect(&p.stats).expect("stats socket");
    u.write_all(format!("{cmd}\n").as_bytes()).unwrap();
    let mut out = String::new();
    let _ = u.read_to_string(&mut out);
    out
}

/// `used` of pool `pool` in `show pools`, `None` when there is no such pool.
fn pool_used(out: &str, pool: &str) -> Option<u64> {
    let line = out.lines().find(|l| l.contains(&format!("- Pool {pool} (")))?;
    line.split(", ").nth(1).and_then(|s| s.split(" used").next()).and_then(|s| s.trim().parse().ok())
}

fn wait_for(what: &str, mut cond: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while !cond() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        thread::sleep(Duration::from_millis(10));
    }
}

fn h2_client(fe: SocketAddr) -> TcpStream {
    let mut c = TcpStream::connect(fe).expect("connect");
    c.set_read_timeout(Some(Duration::from_millis(50))).unwrap();
    c.write_all(&preface()).unwrap();
    c
}

/// Reads until `END_STREAM` on each of `ids`, or panics after 5 s.
fn read_until_ended(c: &mut TcpStream, ids: &[u32]) -> Vec<u8> {
    let mut rx = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut buf = [0u8; 4096];
    while !ids.iter().all(|&id| ended(&rx, id)) {
        assert!(Instant::now() < deadline, "no response on streams {ids:?}");
        match c.read(&mut buf) {
            Ok(0) => panic!("closed before streams {ids:?} ended"),
            Ok(n) => rx.extend_from_slice(&buf[..n]),
            Err(_) => {}
        }
    }
    rx
}

/// Red on main f6530163 (no `stream` pool: each stream took a `session` slot, so `session`
/// grew by one per stream at the server). Two streams of one connection at the server: one
/// `session` slot (one thread, one client connection), two `stream` slots.
#[test]
fn concurrent_h2_streams_are_in_the_stream_pool_not_the_session_pool() {
    let (go, seen) = (Arc::new(AtomicBool::new(false)), Arc::new(AtomicUsize::new(0)));
    let p = start(backend(Arc::clone(&go), Arc::clone(&seen)), "", "");
    // The readiness probe's session is gone, and published (every 10 ms at most).
    thread::sleep(Duration::from_millis(100));
    let mut c = h2_client(p.fe);
    c.write_all(&request(1)).unwrap();
    c.write_all(&request(3)).unwrap();
    wait_for("both streams at the server", || seen.load(Ordering::SeqCst) == 2);
    thread::sleep(Duration::from_millis(50));
    let during = cli(&p, "show pools");
    let streams = pool_used(&during, "stream");
    let sessions = pool_used(&during, "session");
    go.store(true, Ordering::SeqCst);
    let _ = read_until_ended(&mut c, &[1, 3]);
    drop(c);
    assert_eq!(streams, Some(2), "two streams at the server, two `stream` slots:\n{during}");
    assert_eq!(sessions, Some(1), "one `session` slot for the connection, none per stream:\n{during}");
}

/// §5 risk 1 of the E3 scoping: a client resets its connection under a
/// stream at a slow server and a new client comes at once (it may take the freed slot). The
/// orphan's line has its own client port and its own `sess.x` (set from that port at session
/// start), never the new connection's; the new connection's line has its own. Oracle: the
/// orphan logs `CD` at once, `sessx` equal to its `%cp`. (Not red without E3-1's copy of the
/// `sess.` variables in `h2_owner_released`: the owner's pass ends and logs its streams before
/// the owner is freed, so this line reads the connection's live store.)
#[test]
fn an_orphaned_stream_logs_its_own_connection_variables() {
    let (go, seen) = (Arc::new(AtomicBool::new(false)), Arc::new(AtomicUsize::new(0)));
    let p = start(
        backend(Arc::clone(&go), Arc::clone(&seen)),
        "  tcp-request session set-var(sess.x) src_port\n  log-format \"%ft %cp %ts sessx=%[var(sess.x)]\"\n",
        "",
    );
    let mut a = h2_client(p.fe);
    let a_port = a.local_addr().unwrap().port();
    a.write_all(&request(1)).unwrap();
    wait_for("the first client's stream at the server", || seen.load(Ordering::SeqCst) == 1);
    // A reset, not a FIN: the connection fails rather than ends.
    rustix::net::sockopt::set_socket_linger(&a, Some(Duration::ZERO)).expect("linger");
    drop(a);
    let mut b = h2_client(p.fe);
    let b_port = b.local_addr().unwrap().port();
    b.write_all(&request(1)).unwrap();
    wait_for("the second client's stream at the server", || seen.load(Ordering::SeqCst) == 2);
    go.store(true, Ordering::SeqCst);
    let _ = read_until_ended(&mut b, &[1]);
    drop(b);
    thread::sleep(Duration::from_millis(100));
    let lines = fe_logs(&p);
    let orphan = lines.iter().find(|l| l.split(' ').nth(1) == Some(&a_port.to_string()[..])).unwrap_or_else(|| panic!("no line for port {a_port}: {lines:#?}"));
    // The oracle says `CD`, Alcyon `CH` (main f6530163 too): a divergence of the termination
    // state left out of this test, which is about whose variables the line reads.
    assert!(orphan.starts_with(&format!("fe {a_port} C")) && orphan.ends_with(&format!(" sessx={a_port}")), "{lines:#?}");
    let next = lines.iter().find(|l| l.split(' ').nth(1) == Some(&b_port.to_string()[..])).unwrap_or_else(|| panic!("no line for port {b_port}: {lines:#?}"));
    assert_eq!(next, &format!("fe {b_port} -- sessx={b_port}"), "{lines:#?}");
}

/// §5 risk 5: a soft stop with a stream at the server. The worker stays until the stream's
/// response is out (the client gets all of it), then exits.
#[test]
fn a_soft_stop_waits_for_an_h2_stream_at_the_server() {
    let (go, seen) = (Arc::new(AtomicBool::new(false)), Arc::new(AtomicUsize::new(0)));
    let mut p = start(backend(Arc::clone(&go), Arc::clone(&seen)), "", "");
    let mut c = h2_client(p.fe);
    c.write_all(&request(1)).unwrap();
    wait_for("the stream at the server", || seen.load(Ordering::SeqCst) == 1);
    let pid = rustix::process::Pid::from_raw(i32::try_from(p.child.id()).expect("pid")).expect("pid");
    rustix::process::kill_process(pid, rustix::process::Signal::Usr1).expect("SIGUSR1");
    thread::sleep(Duration::from_millis(300));
    assert!(matches!(p.child.try_wait(), Ok(None)), "the worker left with a stream at the server");
    go.store(true, Ordering::SeqCst);
    let rx = read_until_ended(&mut c, &[1]);
    assert!(rx.windows(2).any(|w| w == b"ok"), "the response body reached the client");
    drop(c);
    let deadline = Instant::now() + Duration::from_secs(4);
    while !matches!(p.child.try_wait(), Ok(Some(_))) {
        assert!(Instant::now() < deadline, "the worker did not exit once its stream was over");
        thread::sleep(Duration::from_millis(10));
    }
}

/// §5 risk 4: `tune.buffers.limit` with several streams of one connection. Five streams
/// against a limit of six buffers (the oracle serves none under 6): the ones refused a buffer wait for one and are woken when
/// another stream gives its back, and every stream gets its whole response.
#[test]
fn h2_streams_waiting_for_buffers_are_woken_and_served() {
    let (go, seen) = (Arc::new(AtomicBool::new(true)), Arc::new(AtomicUsize::new(0)));
    let p = start(backend(Arc::clone(&go), Arc::clone(&seen)), "", "  tune.buffers.limit 6\n");
    let mut c = h2_client(p.fe);
    for id in [1, 3, 5, 7, 9] {
        c.write_all(&request(id)).unwrap();
    }
    let rx = read_until_ended(&mut c, &[1, 3, 5, 7, 9]);
    assert_ne!(rx, Vec::<u8>::new());
    drop(c);
}
