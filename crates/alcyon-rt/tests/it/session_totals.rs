// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! When a session counts in `stot`, `rate` and `lastsess` (T763): on the backend once the stream
//! is given to it (`stream_set_backend`), on the server at each connection attempt
//! (`srv_inc_sess_ctr`), so a websocket or a long TCP session is seen while it lives; `lastsess`
//! of a backend is the last time a server was assigned (`be_set_sess_last`). What a `listen`
//! answers itself (a stats page, a monitor request) is no session of its backend.
//! (`T281_ORACLE=<haproxy>` runs this file against it.)

use crate::common;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::process::{Child, Stdio};
use std::time::{Duration, Instant};

struct Proxy {
    child: Child,
    dir: PathBuf,
    /// A frontend with `backend b`, and `listen l` with the same lines.
    at: [SocketAddr; 2],
}

impl Drop for Proxy {
    fn drop(&mut self) {
        common::stop(&mut self.child);
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// A server that answers a request (`/ws`: 101; `/slow`: never) and reads on.
fn origin() -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").expect("server");
    let addr = l.local_addr().expect("address");
    std::thread::spawn(move || {
        for mut c in l.incoming().flatten() {
            std::thread::spawn(move || {
                let (mut got, mut buf) = (Vec::new(), [0u8; 4096]);
                while let Ok(n @ 1..) = c.read(&mut buf) {
                    got.extend_from_slice(&buf[..n]);
                    while let Some(p) = got.windows(4).position(|w| w == b"\r\n\r\n") {
                        let head: Vec<u8> = got.drain(..p + 4).collect();
                        let answer: &[u8] = match () {
                            () if head.starts_with(b"GET /slow") => b"",
                            () if head.starts_with(b"GET /ws") => b"HTTP/1.1 101 S\r\nUpgrade: x\r\nConnection: upgrade\r\n\r\n",
                            () => b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
                        };
                        let _ = c.write_all(answer);
                    }
                }
            });
        }
    });
    addr
}

/// `fe`: lines of the frontend and of the `listen`; `be`: of the backend and of the `listen`.
fn start(name: &str, mode: &str, fe: &str, be: &str) -> Proxy {
    start_with(name, "", mode, fe, be)
}

/// The same with a line in `global`.
fn start_with(name: &str, global: &str, mode: &str, fe: &str, be: &str) -> Proxy {
    let dir = std::env::temp_dir().join(format!("stot-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("directory");
    let at = [common::reserve_addr(), common::reserve_addr()];
    let sock = dir.join("cli.sock");
    let cfg = format!(
        "global\n  nbthread 1\n  stats socket {} level admin\n{global}defaults\n  mode {mode}\n  timeout connect 200ms\n  timeout client 9s\n  \
         timeout server 9s\n  timeout tunnel 9s\nfrontend f\n  bind {}\n{fe}  default_backend b\nbackend b\n{be}listen l\n  bind {}\n{fe}{be}",
        sock.display(),
        at[0],
        at[1]
    );
    let file = dir.join("cfg");
    std::fs::write(&file, cfg).expect("config");
    let bin = std::env::var_os("T281_ORACLE").unwrap_or_else(|| env!("CARGO_BIN_EXE_alcyon").into());
    let child = common::alcyon_command(bin).args(["-db", "-f"]).arg(&file).stdout(Stdio::null()).stderr(Stdio::null()).spawn().expect("spawn");
    let p = Proxy { child, dir, at };
    assert!(common::wait_bound(&at, &[&sock]), "{name}: the proxy listens");
    p
}

/// `(stot, whether lastsess is set)` of a row of `show stat`.
type Row = (u64, bool);

impl Proxy {
    fn row(&self, px: &str, sv: &str) -> Row {
        let mut s = UnixStream::connect(self.dir.join("cli.sock")).expect("cli");
        s.write_all(b"show stat -1 -1 -1\n").expect("command");
        let mut out = String::new();
        s.read_to_string(&mut out).expect("answer");
        let line = out.lines().find(|l| l.starts_with(&format!("{px},{sv},"))).unwrap_or_else(|| panic!("no {px}/{sv} in {out}"));
        let f: Vec<&str> = line.split(',').collect();
        (f[7].parse().expect("stot"), f[55] != "-1")
    }

    /// Waits for `want` of `b` or `l`'s server `s` (`None`: not looked at) and backend, then sees that it stays.
    fn sees(&self, what: &str, px: &str, server: Option<Row>, backend: Row) {
        let read = || (server.map(|_| self.row(px, "s")), self.row(px, "BACKEND"));
        let end = Instant::now() + Duration::from_secs(5);
        while read() != (server, backend) && Instant::now() < end {
            std::thread::sleep(Duration::from_millis(10));
        }
        std::thread::sleep(Duration::from_millis(50));
        assert_eq!(read(), (server, backend), "{what}: {px}: server and backend (stot, lastsess set)");
    }

    /// `scur` of a backend.
    fn scur(&self, px: &str) -> u64 {
        let mut s = UnixStream::connect(self.dir.join("cli.sock")).expect("cli");
        s.write_all(b"show stat -1 2 -1\n").expect("command");
        let mut out = String::new();
        s.read_to_string(&mut out).expect("answer");
        let line = out.lines().find(|l| l.starts_with(&format!("{px},BACKEND,"))).expect("the row");
        line.split(',').nth(4).expect("scur").parse().expect("a number")
    }

    fn client(&self, i: usize, send: &str) -> TcpStream {
        let mut c = TcpStream::connect(self.at[i]).expect("connect");
        c.set_read_timeout(Some(Duration::from_secs(5))).expect("timeout");
        c.write_all(send.as_bytes()).expect("send");
        c
    }
}

const NAMES: [&str; 2] = ["b", "l"];

fn get(path: &str) -> String {
    format!("GET {path} HTTP/1.1\r\nHost: h\r\nConnection: upgrade\r\nUpgrade: x\r\n\r\n")
}

/// One client: counted while its stream lives, and not once more when it ends.
fn counted_at_once(name: &str, mode: &str, send: &str) {
    let p = start(name, mode, "", &format!("  server s {}\n", origin()));
    for (i, px) in NAMES.into_iter().enumerate() {
        p.sees("before", px, Some((0, false)), (0, false));
        let c = p.client(i, send);
        p.sees("while it lives", px, Some((1, true)), (1, true));
        assert_eq!(p.scur(px), 1, "{name}: {px}: scur");
        drop(c);
        p.sees("after it", px, Some((1, true)), (1, true));
        assert_eq!(p.scur(px), 0, "{name}: {px}: scur after it");
    }
}

#[test]
fn a_waiting_request_counts() {
    counted_at_once("slow", "http", &get("/slow"));
}

#[test]
fn an_open_websocket_counts() {
    counted_at_once("ws", "http", &get("/ws"));
}

#[test]
fn an_open_tcp_session_counts() {
    counted_at_once("tcp", "tcp", "hello");
}

#[test]
fn a_silent_tcp_client_counts() {
    counted_at_once("silent", "tcp", "");
}

/// Each request of a connection counts once, on the kept server connection too.
#[test]
fn requests_of_one_connection_count_once_each() {
    let p = start("kept", "http", "", &format!("  server s {}\n", origin()));
    for (i, px) in NAMES.into_iter().enumerate() {
        let mut c = p.client(i, "");
        for n in 1..=3 {
            c.write_all(b"GET / HTTP/1.1\r\nHost: h\r\n\r\n").expect("send");
            assert!(c.read(&mut [0; 4096]).expect("answer") > 0);
            p.sees("a request more", px, Some((n, true)), (n, true));
        }
    }
}

/// A request in the queue of the server is the backend's; the server's once it goes there.
#[test]
fn a_queued_request_is_the_backends_only() {
    let p = start("queue", "http", "  timeout queue 9s\n", &format!("  timeout queue 9s\n  server s {} maxconn 1\n", origin()));
    for (i, px) in NAMES.into_iter().enumerate() {
        let first = p.client(i, &get("/slow"));
        p.sees("one", px, Some((1, true)), (1, true));
        let _second = p.client(i, &get("/slow"));
        p.sees("one waits", px, Some((1, true)), (2, true));
        drop(first);
        p.sees("it goes", px, Some((2, true)), (2, true));
    }
}

/// The attempts of a refused connection count on the server, the stream once on the backend.
#[test]
fn a_refused_connection_counts_each_attempt() {
    for mode in ["http", "tcp"] {
        let closed = common::reserve_addr();
        let p = start(&format!("refused-{mode}"), mode, "", &format!("  retries 2\n  server s {closed}\n"));
        for (i, px) in NAMES.into_iter().enumerate() {
            let _c = p.client(i, &get("/"));
            p.sees(mode, px, Some((3, true)), (1, true));
        }
    }
}

/// Answered by a rule of the backend: its session, without a server assigned. The `listen`'s
/// rules are its frontend's.
#[test]
fn what_a_rule_refuses_assigns_no_server() {
    let server = format!("  server s {}\n", origin());
    for (name, mode, rule) in [
        ("deny", "http", "  http-request deny\n"),
        ("redirect", "http", "  redirect prefix http://x\n"),
        ("content", "http", "  tcp-request content reject\n"),
        ("tcp", "tcp", "  tcp-request content reject\n"),
    ] {
        let p = start(&format!("rule-{name}"), mode, "", &format!("{rule}{server}"));
        for (i, px) in NAMES.into_iter().enumerate() {
            let mut c = p.client(i, &get("/"));
            let _ = c.read(&mut [0; 4096]);
            p.sees(name, px, Some((0, false)), (u64::from(px == "b"), false));
        }
    }
}

/// The stats page and the monitor of a `listen` are no session of its backend; the stats page is
/// the last time it did something.
#[test]
fn what_a_listen_answers_itself_is_no_session() {
    let server = format!("  server s {}\n", origin());
    let p = start("stats", "http", "", &format!("  stats enable\n  stats uri /\n{server}"));
    for (i, px) in NAMES.into_iter().enumerate() {
        let mut c = p.client(i, &get("/"));
        assert!(c.read(&mut [0; 4096]).expect("page") > 0);
        p.sees("stats", px, Some((0, false)), (u64::from(px == "b"), true));
    }
    let p = start("monitor", "http", "  monitor-uri /\n", &server);
    for (i, px) in NAMES.into_iter().enumerate() {
        let mut c = p.client(i, &get("/"));
        assert!(c.read(&mut [0; 4096]).expect("answer") > 0);
        p.sees("monitor", px, Some((0, false)), (0, false));
    }
}

/// A server with `redir` answers without a connection: a session of it all the same, also where
/// each thread has its own counters (Alcyon's setting).
#[test]
fn a_server_redirect_counts() {
    let own = if std::env::var_os("T281_ORACLE").is_none() { "  tune.alcyon.counters per-thread\n" } else { "" };
    for (name, global) in [("redir", ""), ("redir-own", own)] {
        let p = start_with(name, global, "http", "", &format!("  server s {} redir http://x\n", origin()));
        for (i, px) in NAMES.into_iter().enumerate() {
            let mut c = p.client(i, &get("/"));
            assert!(c.read(&mut [0; 4096]).expect("answer") > 0);
            p.sees(name, px, Some((1, true)), (1, true));
        }
    }
}
