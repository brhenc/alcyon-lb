// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
//! A server's `maxconn` holds across workers (T590).
//!
//! `maxconn` on a server is a hard limit: `HAProxy` admits a stream to it only while
//! `srv->served < srv_dynamic_maxconn(srv)`, taken under the server's lock (`assign_server`,
//! `pendconn_dequeue`, `process_srv_queue` in src/queue.c), so no two threads take its last
//! slot. Alcyon's workers checked the server's count and raised it later, apart: two workers
//! that both saw `0 < 1` both connected, and a server with `maxconn 1` held two connections
//! (`cli_changes_all_workers::set_maxconn_server_reaches_every_worker`, 2 of 30 runs).
//!
//! Here eight workers send 48 concurrent requests to a slow server with `maxconn 1`; the
//! server counts the connections it holds at once (released before it answers, so that the
//! next connection, which Alcyon opens only after the answer, never overlaps it here). The
//! peak must be 1, and so must `smax` in `show stat`.

use crate::common;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

const CLIENTS: usize = 48;

struct Backend {
    addr: SocketAddr,
    peak: Arc<AtomicUsize>,
}

fn backend(delay: Duration) -> Backend {
    backend_on(TcpListener::bind("127.0.0.1:0").expect("bind backend"), delay)
}

fn backend_on(listener: TcpListener, delay: Duration) -> Backend {
    let addr = listener.local_addr().expect("addr");
    let cur = Arc::new(AtomicUsize::new(0));
    let peak = Arc::new(AtomicUsize::new(0));
    let (c2, p2) = (cur.clone(), peak.clone());
    std::thread::spawn(move || {
        for conn in listener.incoming() {
            let Ok(mut conn) = conn else { continue };
            let (cur, peak) = (c2.clone(), p2.clone());
            std::thread::spawn(move || {
                let now = cur.fetch_add(1, Ordering::SeqCst) + 1;
                peak.fetch_max(now, Ordering::SeqCst);
                let _ = conn.set_read_timeout(Some(Duration::from_secs(10)));
                let mut buf = Vec::new();
                let mut chunk = [0u8; 4096];
                while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    match conn.read(&mut chunk) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => buf.extend_from_slice(&chunk[..n]),
                    }
                }
                std::thread::sleep(delay);
                cur.fetch_sub(1, Ordering::SeqCst);
                let _ = conn.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\nconnection: close\r\n\r\n");
            });
        }
    });
    Backend { addr, peak }
}

struct Alcyon {
    child: Child,
    sock: PathBuf,
    cfg: PathBuf,
    fe: SocketAddr,
}

impl Drop for Alcyon {
    fn drop(&mut self) {
        common::stop(&mut self.child);
        let _ = std::fs::remove_file(&self.sock);
        let _ = std::fs::remove_file(&self.cfg);
    }
}

/// A keep-alive server: every request on a connection answered at once.
fn keepalive_backend() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind backend");
    let addr = listener.local_addr().expect("addr");
    std::thread::spawn(move || {
        for conn in listener.incoming() {
            let Ok(mut conn) = conn else { continue };
            std::thread::spawn(move || {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 4096];
                loop {
                    while let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        buf.drain(..end + 4);
                        if conn.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n").is_err() {
                            return;
                        }
                    }
                    match conn.read(&mut chunk) {
                        Ok(0) | Err(_) => return,
                        Ok(n) => buf.extend_from_slice(&chunk[..n]),
                    }
                }
            });
        }
    });
    addr
}

fn start(servers: &str) -> Alcyon {
    static N: AtomicUsize = AtomicUsize::new(0);
    let n = N.fetch_add(1, Ordering::Relaxed);
    let tag = format!("alcyon_t590_{}_{n}", std::process::id());
    let tmp = std::env::temp_dir();
    let (sock, cfg) = (tmp.join(format!("{tag}.sock")), tmp.join(format!("{tag}.cfg")));
    let fe = common::reserve_addr();
    let text = format!(
        "global\n  stats socket {sock} mode 600 level admin\n  nbthread 8\n\
         defaults\n  mode http\n  timeout connect 1s\n  timeout client 30s\n  timeout server 30s\n  timeout queue 30s\n\
         frontend f\n  bind {fe}\n  maxconn 200\n  default_backend be\n\
         backend be\n  balance roundrobin\n{servers}",
        sock = sock.display(),
    );
    std::fs::write(&cfg, &text).expect("cfg");
    let child = Command::new(env!("CARGO_BIN_EXE_alcyon"))
        .arg("-f")
        .arg(&cfg)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn alcyon");
    let alcyon = Alcyon { child, sock, cfg, fe };
    assert!(common::wait_listening(fe), "alcyon never listened with:\n{text}");
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while !alcyon.sock.exists() && std::time::Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(5));
    }
    alcyon
}

fn cli(alcyon: &Alcyon, cmd: &str) -> String {
    let mut s = UnixStream::connect(&alcyon.sock).expect("connect to the stats socket");
    s.set_read_timeout(Some(Duration::from_secs(3))).expect("timeout");
    s.write_all(format!("{cmd}\n").as_bytes()).expect("send");
    let mut out = String::new();
    let _ = s.read_to_string(&mut out);
    out
}

/// Field `n` of `be,<sv>` in `show stat` (4: `scur`, 5: `smax`).
fn stat(alcyon: &Alcyon, sv: &str, n: usize) -> String {
    let text = cli(alcyon, "show stat");
    text.lines()
        .find(|l| l.starts_with(&format!("be,{sv},")))
        .and_then(|l| l.split(',').nth(n))
        .map_or_else(|| format!("<no be,{sv} in {text:?}>"), str::to_string)
}

fn smax(alcyon: &Alcyon, sv: &str) -> String {
    stat(alcyon, sv, 5)
}

/// `CLIENTS` requests at once; every one is answered.
fn burst(fe: SocketAddr) {
    burst_of(fe, b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
}

/// `CLIENTS` requests `req` at once; every one is answered.
fn burst_of(fe: SocketAddr, req: &'static [u8]) {
    let threads: Vec<_> = (0..CLIENTS)
        .map(|_| {
            std::thread::spawn(move || {
                let mut c = TcpStream::connect(fe).expect("connect");
                c.set_read_timeout(Some(Duration::from_secs(30))).expect("timeout");
                c.write_all(req).expect("send");
                let mut got = Vec::new();
                let _ = c.read_to_end(&mut got);
                String::from_utf8_lossy(&got).into_owned()
            })
        })
        .collect();
    for t in threads {
        let text = t.join().expect("client");
        assert!(text.starts_with("HTTP/1.1 200"), "{text:?}");
    }
}

#[test]
fn server_maxconn_one_holds_across_workers() {
    let a = backend(Duration::from_millis(20));
    let alcyon = start(&format!("  server a {} maxconn 1\n", a.addr));
    burst(alcyon.fe);
    assert_eq!(a.peak.load(Ordering::SeqCst), 1, "server a held more than its maxconn 1");
    assert_eq!(smax(&alcyon, "a"), "1");
}

#[test]
fn set_maxconn_server_holds_across_workers() {
    let a = backend(Duration::from_millis(20));
    let b = backend(Duration::from_millis(20));
    let alcyon = start(&format!("  server a {}\n  server b {}\n", a.addr, b.addr));
    assert_eq!(cli(&alcyon, "set maxconn server be/a 1"), "\n");
    assert_eq!(cli(&alcyon, "set maxconn server be/b 1"), "\n");
    burst(alcyon.fe);
    assert_eq!((a.peak.load(Ordering::SeqCst), b.peak.load(Ordering::SeqCst)), (1, 1), "a server held more than its maxconn 1");
}

/// Under `http-reuse never` the server connection stays on its session between requests and
/// is counted as in use there; the slot a later request on it takes with the pick goes back,
/// since that connection holds one already: `scur` stays 1 and is 0 once the client left.
#[test]
fn kept_connection_gives_back_the_slot_of_its_next_request() {
    let be = keepalive_backend();
    let alcyon = start(&format!("  http-reuse never\n  server a {be} maxconn 2\n"));
    let mut c = TcpStream::connect(alcyon.fe).expect("connect");
    c.set_read_timeout(Some(Duration::from_secs(5))).expect("timeout");
    for _ in 0..3 {
        c.write_all(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n").expect("send");
        let mut got = Vec::new();
        let mut chunk = [0u8; 1024];
        while !got.windows(4).any(|w| w == b"\r\n\r\n") {
            match c.read(&mut chunk) {
                Ok(0) | Err(_) => break,
                Ok(n) => got.extend_from_slice(&chunk[..n]),
            }
        }
        assert!(got.starts_with(b"HTTP/1.1 200"), "{:?}", String::from_utf8_lossy(&got));
        // The slot goes back after the response left: the client may be here first.
        let deadline = std::time::Instant::now() + Duration::from_secs(3);
        while stat(&alcyon, "a", 4) != "0" && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(stat(&alcyon, "a", 4), "0", "scur with one connection kept, as HAProxy (T592)");
    }
    drop(c);
    let deadline = std::time::Instant::now() + Duration::from_secs(3);
    while stat(&alcyon, "a", 4) != "0" && std::time::Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(stat(&alcyon, "a", 4), "0", "scur once the client left");
}

/// One request on `c`, read up to the end of its head (the keep-alive server sends no body).
fn ask(c: &mut TcpStream, req: &[u8]) -> String {
    c.write_all(req).expect("send");
    let mut got = Vec::new();
    let mut chunk = [0u8; 1024];
    while !got.windows(4).any(|w| w == b"\r\n\r\n") {
        match c.read(&mut chunk) {
            Ok(0) | Err(_) => break,
            Ok(n) => got.extend_from_slice(&chunk[..n]),
        }
    }
    String::from_utf8_lossy(&got).into_owned()
}

/// `HAProxy` counts a server's streams (`served`), not its connections: the connection a
/// session keeps between requests (`http-reuse never`) holds no slot of the server's
/// `maxconn`, so that session's next request is not queued behind its own idle connection
/// (T592). Alcyon counted it in use until the session ended: with `maxconn 1` the next
/// request waited in the queue (`qcur` 1) while it went out on the kept connection, and once
/// `timeout queue` was over the request after it got the 503. HAProxy 3.5-dev8, same
/// config, `nbthread` 1 and 4: three 200s, `scur` 0 and `qcur` 0 between requests, one
/// server connection.
#[test]
fn kept_connection_holds_no_slot_between_requests() {
    let be = keepalive_backend();
    let alcyon = start(&format!("  http-reuse never\n  timeout queue 200ms\n  server a {be} maxconn 1\n"));
    let mut c = TcpStream::connect(alcyon.fe).expect("connect");
    c.set_read_timeout(Some(Duration::from_secs(5))).expect("timeout");
    for i in 0..3 {
        let got = ask(&mut c, b"GET / HTTP/1.1\r\nHost: x\r\n\r\n");
        assert!(got.starts_with("HTTP/1.1 200"), "request {i}: {got:?}");
        // The slot goes back after the response left: the client may be here first.
        let deadline = std::time::Instant::now() + Duration::from_secs(3);
        while stat(&alcyon, "a", 4) != "0" && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(stat(&alcyon, "a", 4), "0", "request {i}: scur between requests");
        assert_eq!(stat(&alcyon, "BACKEND", 2), "0", "request {i}: qcur between requests");
        std::thread::sleep(Duration::from_millis(400));
    }
}

/// A request a client sends and reads to the end, in a thread: the status line.
fn request_in_thread(fe: SocketAddr) -> std::thread::JoinHandle<String> {
    std::thread::spawn(move || {
        let mut c = TcpStream::connect(fe).expect("connect");
        c.set_read_timeout(Some(Duration::from_secs(10))).expect("timeout");
        c.write_all(b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n").expect("send");
        let mut got = Vec::new();
        let _ = c.read_to_end(&mut got);
        String::from_utf8_lossy(&got).lines().next().unwrap_or_default().to_string()
    })
}

/// A retry keeps the slot of the attempt that failed (T592): `HAProxy` keeps `s->srv_conn`
/// over the turnaround after a connect error and connects the same server again without
/// asking its queue (`assign_server_and_queue`). Alcyon gave the slot back when the attempt
/// failed and took one again, unchecked, when the retry connected: a request that came
/// during the turnaround took the slot, and the `maxconn 1` server held two connections.
/// HAProxy 3.5-dev8 (`nbthread` 1 and 4): the second request waits in the queue (`qmax` 1),
/// both 200, server peak 1, `smax` 1; Alcyon before: peak 2, `smax` 2.
#[test]
fn retry_keeps_its_slot_over_the_turnaround() {
    // Nothing listens there yet: the first connect fails (asynchronously, on loopback) and
    // the retry waits `MIN(1s, timeout connect)` to connect the same server again.
    let addr = common::reserve_addr();
    let alcyon = start(&format!("  retries 3\n  timeout connect 500ms\n  server a {addr} maxconn 1\n"));
    let first = request_in_thread(alcyon.fe);
    std::thread::sleep(Duration::from_millis(100));
    let a = backend_on(TcpListener::bind(addr).expect("bind the server"), Duration::from_millis(800));
    let second = request_in_thread(alcyon.fe);
    let (first, second) = (first.join().expect("first"), second.join().expect("second"));
    assert!(first.starts_with("HTTP/1.1 200") && second.starts_with("HTTP/1.1 200"), "{first:?} {second:?}");
    assert_eq!(a.peak.load(Ordering::SeqCst), 1, "server a held more than its maxconn 1");
    assert_eq!(smax(&alcyon, "a"), "1");
}

/// A server `use-server` or a persistence cookie names (`SF_ASSIGNED`) takes a slot as a
/// pick does, or the request waits for that server (`pendconn_add` with the server set,
/// `assign_server_and_queue`, T592). Alcyon connected to it whether it was full or not.
/// HAProxy 3.5-dev8 (`nbthread` 1 and 8), 48 requests at once to a `maxconn 1` server:
/// 48x200, server peak 1, `smax` 1; Alcyon before: peak 22 to 43, `smax` up to 48.
#[test]
fn use_server_waits_for_a_full_server() {
    let a = backend(Duration::from_millis(20));
    let b = backend(Duration::from_millis(20));
    let alcyon = start(&format!("  use-server a if {{ path_beg /a }}\n  server a {} maxconn 1\n  server b {}\n", a.addr, b.addr));
    burst_of(alcyon.fe, b"GET /a HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
    assert_eq!(a.peak.load(Ordering::SeqCst), 1, "server a held more than its maxconn 1");
    assert_eq!(smax(&alcyon, "a"), "1");
    assert_eq!(b.peak.load(Ordering::SeqCst), 0, "the requests for a went to b");
}

#[test]
fn cookie_persistence_waits_for_a_full_server() {
    let a = backend(Duration::from_millis(20));
    let b = backend(Duration::from_millis(20));
    let alcyon = start(&format!("  cookie SRV insert indirect\n  server a {} maxconn 1 cookie a\n  server b {} cookie b\n", a.addr, b.addr));
    burst_of(alcyon.fe, b"GET / HTTP/1.1\r\nHost: x\r\nCookie: SRV=a\r\nConnection: close\r\n\r\n");
    assert_eq!(a.peak.load(Ordering::SeqCst), 1, "server a held more than its maxconn 1");
    assert_eq!(smax(&alcyon, "a"), "1");
    assert_eq!(b.peak.load(Ordering::SeqCst), 0, "the requests for a went to b");
}
