// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! The queue of one server: what puts a request there, and what becomes of it when the server
//! goes. A hash keeps a key on its server when that one is full (`hash-preserve-affinity
//! always`, the default); a request assigned to a server that is put in maintenance is
//! balanced anew (`pendconn_redistribute`, `src/queue.c`); any other waits until `timeout
//! queue`, which counts and logs the server.
//! (`T281_ORACLE=<haproxy>` runs this file against it.)

use crate::common;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::process::{Child, Stdio};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

const LONG: Duration = Duration::from_secs(8);

fn oracle() -> Option<std::ffi::OsString> {
    std::env::var_os("T281_ORACLE")
}

/// The gate the slow requests wait at.
type Gate = Arc<(Mutex<bool>, Condvar)>;

struct Lab {
    child: Child,
    dir: PathBuf,
    fe: SocketAddr,
    log: UdpSocket,
    gate: Gate,
}

impl Drop for Lab {
    fn drop(&mut self) {
        self.release();
        common::stop(&mut self.child);
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// An origin whose answers are its number; those for `/slow…` wait at the gate.
fn origin(n: usize, gate: &Gate) -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").expect("origin");
    let addr = l.local_addr().expect("address");
    let gate = Arc::clone(gate);
    std::thread::spawn(move || {
        for c in l.incoming() {
            let Ok(mut c) = c else { break };
            let gate = Arc::clone(&gate);
            std::thread::spawn(move || {
                let mut buf = [0u8; 2048];
                while let Ok(got @ 1..) = c.read(&mut buf) {
                    if buf[..got].windows(8).any(|w| w.eq_ignore_ascii_case(b"x-slow: ")) {
                        let (open, cv) = &*gate;
                        drop(cv.wait_while(open.lock().expect("gate"), |o| !*o));
                    }
                    if c.write_all(format!("HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\n{n}").as_bytes()).is_err() {
                        break;
                    }
                }
            });
        }
    });
    addr
}

impl Lab {
    /// `servers` servers `s1`… with `maxconn 1`, `words` after them, and `lines` in the backend.
    fn new(name: &str, mode: &str, lines: &str, servers: usize, words: &str) -> Self {
        let gate = Gate::default();
        let fe = common::reserve_addr();
        let log = UdpSocket::bind("127.0.0.1:0").expect("log socket");
        log.set_read_timeout(Some(LONG)).expect("timeout");
        let dir = std::env::temp_dir().join(format!("srv-queue-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("directory");
        let sock = dir.join("cli.sock");
        let mut cfg = format!(
            "global\n  nbthread 1\n  stats socket {} mode 600 level admin\n  log {} local0\ndefaults\n  mode {mode}\n  \
             log global\n  log-format \"QQ %ts %Tw %sq/%bq %s %rc\"\n  timeout connect 2s\n  timeout client 9s\n  \
             timeout server 9s\n  timeout queue 700ms\nfrontend f\n  bind {fe}\n  default_backend b\nbackend b\n{lines}",
            sock.display(),
            log.local_addr().expect("log address"),
        );
        for n in 1..=servers {
            cfg.push_str(&format!("  server s{n} {} maxconn 1 cookie c{n} {words}\n", origin(n, &gate)));
        }
        let path = dir.join("cfg");
        std::fs::write(&path, cfg).expect("config");
        let bin = oracle().unwrap_or_else(|| env!("CARGO_BIN_EXE_alcyon").into());
        let child = common::alcyon_command(bin)
            .args(["-db", "-f"])
            .arg(&path)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn");
        assert!(common::wait_bound(&[fe], &[&sock]), "the proxy listens");
        Self { child, dir, fe, log, gate }
    }

    fn release(&self) {
        *self.gate.0.lock().expect("gate") = true;
        self.gate.1.notify_all();
    }

    fn send(&self, path: &str, slow: bool) -> TcpStream {
        let mut c = TcpStream::connect(self.fe).expect("connect");
        c.set_read_timeout(Some(LONG)).expect("timeout");
        let slow = if slow { "X-Slow: 1\r\n" } else { "" };
        c.write_all(format!("GET {path} HTTP/1.1\r\nHost: h\r\nCookie: K=c1\r\n{slow}Connection: close\r\n\r\n").as_bytes()).expect("send");
        c
    }

    fn cli(&self, cmd: &str) -> String {
        let mut s = UnixStream::connect(self.dir.join("cli.sock")).expect("cli");
        s.write_all(format!("{cmd}\n").as_bytes()).expect("cli command");
        let mut out = String::new();
        s.read_to_string(&mut out).expect("cli answer");
        out
    }

    /// Field `field` of `show stat` for server `s<n>`.
    fn stat(&self, n: usize, field: usize) -> u64 {
        let all = self.cli("show stat b 4 -1");
        let row = all.lines().find(|l| l.starts_with(&format!("b,s{n},"))).unwrap_or_else(|| panic!("no s{n} in {all}"));
        row.split(',').nth(field).expect("field").parse().unwrap_or(0)
    }

    /// Waits until `field` of server `s<n>` is `want`.
    fn until(&self, n: usize, field: usize, want: u64) {
        let end = Instant::now() + LONG;
        while self.stat(n, field) != want {
            assert!(Instant::now() < end, "field {field} of s{n} is {}, not {want}", self.stat(n, field));
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    /// The next line of the proxy's log.
    fn logged(&self) -> String {
        let mut buf = [0u8; 2048];
        loop {
            let n = self.log.recv(&mut buf).expect("a log line");
            let line = String::from_utf8_lossy(&buf[..n]).into_owned();
            if let Some((_, l)) = line.split_once("QQ ") {
                // The time in the queue: only whether there is one.
                let mut f: Vec<&str> = l.split_whitespace().collect();
                f[1] = if f[1] == "-1" { "-1" } else { "t" };
                return f.join(" ");
            }
        }
    }
}

/// The status and the last byte (the origin's number) of an answer; empty when closed at once.
fn answer(mut c: TcpStream) -> String {
    let mut all = Vec::new();
    let _ = c.read_to_end(&mut all);
    let text = String::from_utf8_lossy(&all);
    match text.get(9..12) {
        Some("200") => format!("200 by {}", text.chars().last().unwrap_or('?')),
        Some(status) => status.to_string(),
        None => String::new(),
    }
}

const QCUR: usize = 2;
const SCUR: usize = 4;
const ECON: usize = 13;
const WREDIS: usize = 16;

/// The server of `/k`, which a slow request then fills.
fn fill(lab: &Lab) -> (usize, TcpStream) {
    let own = answer(lab.send("/k", false));
    let n: usize = own.strip_prefix("200 by ").and_then(|n| n.parse().ok()).unwrap_or_else(|| panic!("{own:?}"));
    lab.logged();
    lab.until(n, SCUR, 0);
    let slow = lab.send("/k", true);
    lab.until(n, SCUR, 1);
    (n, slow)
}

/// A key whose server is full waits for that server, with every kind of hash.
#[test]
fn a_hashed_request_waits_for_its_own_full_server() {
    for (i, lines) in [
        "  balance uri\n",
        "  balance source\n",
        "  balance uri\n  hash-type consistent\n",
        "  balance source\n  hash-type consistent\n",
    ]
    .iter()
    .enumerate()
    {
        let lab = Lab::new(&format!("own{i}"), "http", lines, 3, "");
        let (n, slow) = fill(&lab);
        let waiting = lab.send("/k", false);
        lab.until(n, QCUR, 1);
        lab.release();
        assert_eq!(answer(waiting), format!("200 by {n}"), "{lines}");
        assert_eq!(answer(slow), format!("200 by {n}"), "{lines}");
        let mut lines_logged = [lab.logged(), lab.logged()];
        lines_logged.sort();
        assert_eq!(lines_logged, [format!("-- t 0/0 s{n} 0"), format!("-- t 1/0 s{n} 0")], "{lines}");
    }
}

/// `hash-preserve-affinity maxconn` is the setting that goes on to the next server.
#[test]
fn preserve_affinity_maxconn_leaves_the_full_server() {
    let lab = Lab::new("next", "http", "  balance uri\n  hash-type consistent\n  hash-preserve-affinity maxconn\n", 3, "");
    let (n, _slow) = fill(&lab);
    let other = answer(lab.send("/k", false));
    assert!(other.starts_with("200 by ") && other != format!("200 by {n}"), "{other}");
}

/// The server's queue is full too (`maxqueue`): the request is refused at once.
#[test]
fn a_hashed_request_is_refused_when_the_queue_of_its_server_is_full() {
    let lab = Lab::new("maxqueue", "http", "  balance uri\n  timeout queue 8s\n", 3, "maxqueue 1");
    let (n, _slow) = fill(&lab);
    let _waiting = lab.send("/k", false);
    lab.until(n, QCUR, 1);
    assert_eq!(answer(lab.send("/k", false)), "503");
    assert_eq!(lab.logged(), format!("SQ -1 0/0 s{n} 0"));
    assert_eq!(lab.stat(n, ECON), 1, "it counts on the server");
}

/// A request waits for `s1` (full), which is then put in state `state`: the answer and log.
fn leaves(name: &str, mode: &str, lines: &str, servers: usize, state: &str) -> (String, String, Lab) {
    let lab = Lab::new(name, mode, &format!("  balance roundrobin\n{lines}"), servers, "");
    let _slow = lab.send("/k", true);
    lab.until(1, SCUR, 1);
    let waiting = lab.send("/k", false);
    lab.until(1, QCUR, 1);
    lab.cli(&format!("set server b/s1 state {state}"));
    let got = answer(waiting);
    let line = lab.logged();
    (got, line, lab)
}

const PICKS: [(&str, &str); 3] =
    [("http", "  cookie K indirect\n"), ("http", "  use-server s1 if TRUE\n"), ("tcp", "  use-server s1 if TRUE\n")];

/// Maintenance: those waiting for the server are balanced anew at once.
#[test]
fn maintenance_sends_the_waiting_requests_to_another_server() {
    for (i, (mode, pick)) in PICKS.iter().enumerate() {
        let (got, line, lab) = leaves(&format!("maint{i}"), mode, pick, 2, "maint");
        assert_eq!((got.as_str(), line.as_str()), ("200 by 2", "-- t 1/0 s2 +0"), "{mode} {pick}");
        assert_eq!((lab.stat(1, QCUR), lab.stat(1, WREDIS), lab.stat(2, WREDIS)), (0, 1, 0), "{mode} {pick}");
    }
}

/// Maintenance of the only server: nothing is left to wait for.
#[test]
fn maintenance_of_the_only_server_ends_the_wait() {
    let (got, line, _lab) = leaves("only", "http", "  cookie K indirect\n", 1, "maint");
    assert_eq!((got.as_str(), line.as_str()), ("503", "SC -1 1/0 <NOSRV> +0"));
}

/// A server that drains keeps its requests, and `force-persist` keeps them on any: they end
/// with `timeout queue`, which counts and logs that server.
#[test]
fn the_others_wait_for_their_server_until_timeout_queue() {
    for (i, (mode, pick)) in PICKS.iter().enumerate() {
        let mut cases = vec![("drain", String::new()), ("drain", "  option redispatch\n  option persist\n".into())];
        if *mode == "http" {
            cases.push(("maint", "  force-persist if TRUE\n".into()));
        }
        for (k, (state, lines)) in cases.iter().enumerate() {
            let (got, line, lab) = leaves(&format!("stay{i}{k}"), mode, &format!("{pick}{lines}"), 2, state);
            let refused = if *mode == "http" { "503" } else { "" };
            assert_eq!((got.as_str(), line.as_str()), (refused, "sQ t 1/0 s1 0"), "{mode} {pick} {state} {lines}");
            assert_eq!((lab.stat(1, ECON), lab.stat(1, WREDIS)), (1, 0), "{mode} {pick} {state} {lines}");
        }
    }
}

/// `option redispatch`: a server that drains lets its waiting requests go too. (`HAProxy`
/// 3.6-dev1 sends them to that very server, past its `maxconn`: `docs/differences.md`.)
#[test]
fn option_redispatch_moves_the_requests_of_a_draining_server() {
    if oracle().is_some() {
        return;
    }
    for (i, (mode, pick)) in PICKS.iter().enumerate() {
        for state in ["drain", "maint"] {
            let (got, line, _lab) = leaves(&format!("redisp{i}{state}"), mode, &format!("{pick}  option redispatch\n"), 2, state);
            assert_eq!((got.as_str(), line.as_str()), ("200 by 2", "-- t 1/0 s2 +0"), "{mode} {pick} {state}");
        }
    }
}
