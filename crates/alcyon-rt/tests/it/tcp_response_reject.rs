// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! `tcp-response content reject` and `silent-drop`: the log's `%ts`, the `dresp`/`dreq`
//! counters of the frontend, the backend and the server rows, and how the server connection
//! is closed. Measured on `HAProxy` 3.5-dev11 (the oracle):
//!
//! | rule (after `tcp-response inspect-delay 1s`, unless noted) | client sees | server sees | log (`%ts %B`) | `dresp` fe/be/s1 | `dreq` fe/be |
//! |---|---|---|---|---|---|
//! | `content reject if { res.len gt 0 }` | EOF at once, no data | EOF at once | `PD 6` | 1/1/1 | 0/0 |
//! | `content silent-drop if { res.len gt 0 }` | reset at once, no data | EOF at once | `PR 6` | 0/0/0 | 1/1 |
//! | `content reject if { res.payload(0,2) -m str no }`, reply `yes please\n` | the reply, EOF at 3 s | still open at 3 s | `-- 11` | 0/0/0 | 0/0 |
//! | `content reject` (no delay) | EOF at once, no data | EOF at once | `PD` | 1/1/1 | 0/0 |
//! | `content silent-drop` (no delay) | reset at once, no data | EOF at once | `PR` | 0/0/0 | 1/1 |
//!
//! "At once" is under a second. On the last two rows `HAProxy` evaluates the rule before
//! the response arrives, so its `%B` and `bout` are 0 where Alcyon's are 6: the when of the
//! evaluation is a separate task, so those rows use `log-format "%ts"` and assert no `%B`
//! or `bout`. On the first three the response has arrived, so `bout` is asserted (6, 6, 11
//! on all three rows). The server row has no `dreq`.
//!
//! Set `T281_ORACLE=/path/to/haproxy` to run against `HAProxy`: it passes all the rows.

use crate::common;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::os::unix::net::UnixStream;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};
use tempfile::NamedTempFile;

struct Proxy {
    child: Child,
    fe: SocketAddr,
    sock: std::path::PathBuf,
    collector: UdpSocket,
    _dir: tempfile::TempDir,
    _cfg: NamedTempFile,
}

impl Drop for Proxy {
    fn drop(&mut self) {
        common::stop(&mut self.child);
    }
}

/// The row's server: accepts until a line arrives (the readiness probe sends none),
/// answers it with `reply`, then keeps the connection open for 3 s, reading. It records
/// how that read ends -- EOF, a reset, or still open at 3 s.
fn server(reply: Vec<u8>, seen: Arc<Mutex<Option<String>>>) -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").expect("bind the row's server");
    let addr = l.local_addr().expect("address");
    thread::spawn(move || {
        for c in l.incoming() {
            let Ok(mut c) = c else { continue };
            let _ = c.set_read_timeout(Some(Duration::from_millis(500)));
            let mut line = Vec::new();
            let mut b = [0u8; 64];
            while !line.ends_with(b"\n") {
                match c.read(&mut b) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => line.extend_from_slice(&b[..n]),
                }
            }
            if !line.ends_with(b"\n") {
                continue;
            }
            // A rejection may close before the reply is written: the read tells how it ended.
            let _ = c.write_all(&reply);
            let _ = c.set_read_timeout(Some(Duration::from_secs(3)));
            let mut b = [0u8; 64];
            match c.read(&mut b) {
                Ok(0) => {
                    seen.lock().unwrap().replace("eof".to_string());
                }
                Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => {
                    seen.lock().unwrap().replace("reset".to_string());
                }
                Err(e)
                    if e.kind() == std::io::ErrorKind::TimedOut
                        || e.kind() == std::io::ErrorKind::WouldBlock =>
                {
                    seen.lock().unwrap().replace("open".to_string());
                }
                _ => {}
            }
            return;
        }
    });
    addr
}

fn start(rules: &str, reply: &[u8], logfmt: &str) -> (Proxy, Arc<Mutex<Option<String>>>) {
    let fe = common::reserve_addr();
    let sentinel = common::reserve_addr();
    let collector = UdpSocket::bind("127.0.0.1:0").expect("collector");
    collector.set_read_timeout(Some(Duration::from_millis(100))).expect("timeout");
    let udp = collector.local_addr().expect("address");
    let seen: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    let srv = server(reply.to_vec(), Arc::clone(&seen));
    let dir = tempfile::tempdir().expect("dir");
    let sock = dir.path().join("s");
    let mut cfg = NamedTempFile::new().expect("cfg");
    let cfg_text = format!(
        "global\n  stats socket {} level admin\ndefaults\n  mode tcp\n  timeout connect 1s\n  \
         timeout client 5s\n  timeout server 5s\nfrontend f\n  bind {}\n  log {} local0 debug\n  \
         log-format \"{}\"\n  default_backend be\nfrontend s\n  option dontlognull\n  bind {}\n\
         backend be\n{}\n  server s1 {}\n",
        sock.display(),
        fe,
        udp,
        logfmt,
        sentinel,
        rules,
        srv
    );
    write!(cfg, "{cfg_text}").expect("write the config");
    let bin = std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string());
    let child = Command::new(&bin)
        .arg("-f")
        .arg(cfg.path())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn the proxy");
    assert!(common::wait_listening(sentinel), "the proxy never listened");
    (Proxy { child, fe, sock, collector, _dir: dir, _cfg: cfg }, seen)
}

/// The client: connects, sends `x\n` and reads until the connection ends or 4 s pass.
/// Returns the bytes, how the read ended, and how long it took.
fn client(p: &Proxy) -> (Vec<u8>, String, f64) {
    let mut c = TcpStream::connect(p.fe).expect("connect");
    let _ = c.set_read_timeout(Some(Duration::from_secs(4)));
    c.write_all(b"x\n").expect("send");
    let t0 = Instant::now();
    let mut got = Vec::new();
    let mut b = [0u8; 4096];
    let end = loop {
        match c.read(&mut b) {
            Ok(0) => break "eof",
            Ok(n) => got.extend_from_slice(&b[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => break "reset",
            Err(e)
                if e.kind() == std::io::ErrorKind::TimedOut
                    || e.kind() == std::io::ErrorKind::WouldBlock =>
                break "timeout",
            Err(_) => break "error",
        }
    };
    (got, end.to_string(), t0.elapsed().as_secs_f64())
}

/// The syslog lines of the exchange, until the row's line arrives and the collector is
/// quiet (the stream's log is written when the stream ends).
fn logs(p: &Proxy) -> Option<String> {
    let mut lines: Vec<String> = Vec::new();
    let t0 = Instant::now();
    let mut quiet = None;
    let mut b = [0u8; 4096];
    while t0.elapsed() < Duration::from_secs(4) {
        match p.collector.recv(&mut b) {
            Ok(n) => {
                let l = String::from_utf8_lossy(&b[..n]).into_owned();
                lines.push(l.split_once("]: ").map_or("", |(_, body)| body.trim_end()).to_string());
                quiet = None;
            }
            Err(_) => {
                if quiet.is_none() {
                    quiet = Some(Instant::now());
                }
                if lines.len() >= 2 && quiet.unwrap().elapsed() > Duration::from_millis(300) {
                    break;
                }
            }
        }
    }
    lines.last().cloned()
}

/// `(bout, dreq, dresp)` of the `show stat` row `px`/`sv`, read on the admin stats socket.
fn stat(p: &Proxy, px: &str, sv: &str) -> Option<(String, String, String)> {
    let mut c = UnixStream::connect(&p.sock).ok()?;
    let _ = c.set_read_timeout(Some(Duration::from_secs(2)));
    c.write_all(b"show stat\n").ok()?;
    let mut data = Vec::new();
    let mut b = [0u8; 65536];
    while let Ok(n) = c.read(&mut b) {
        if n == 0 {
            break;
        }
        data.extend_from_slice(&b[..n]);
    }
    let text = String::from_utf8_lossy(&data);
    let lines: Vec<&str> = text.lines().collect();
    let head: Vec<&str> = lines.first()?.trim_start_matches("# ").split(',').collect();
    let col = |name: &str| -> Option<usize> { head.iter().position(|h| *h == name) };
    let (i_bout, i_dreq, i_dresp) = (col("bout")?, col("dreq")?, col("dresp")?);
    for l in lines.iter().skip(1) {
        let r: Vec<&str> = l.split(',').collect();
        if r.len() > 1 && r[0] == px && r.get(1) == Some(&sv) {
            return Some((r[i_bout].to_string(), r[i_dreq].to_string(), r[i_dresp].to_string()));
        }
    }
    None
}

fn run_row(rules: &str, reply: &[u8], logfmt: &str) -> (Vec<u8>, String, f64, Option<String>, Option<String>, (String, String, String), (String, String, String), (String, String, String)) {
    let (p, seen) = start(rules, reply, logfmt);
    let (got, end, t) = client(&p);
    // The server thread records its read's end within 3 s of the reply; wait for it.
    let t0 = Instant::now();
    loop {
        if seen.lock().unwrap().is_some() || t0.elapsed() > Duration::from_secs(8) {
            break;
        }
        thread::sleep(Duration::from_millis(10));
    }
    let srv = seen.lock().unwrap().clone().unwrap_or_else(|| "<no server connection>".to_string());
    let log = logs(&p);
    let fe = stat(&p, "f", "FRONTEND").unwrap_or_else(|| ("?".into(), "?".into(), "?".into()));
    let s1 = stat(&p, "be", "s1").unwrap_or_else(|| ("?".into(), "?".into(), "?".into()));
    let be = stat(&p, "be", "BACKEND").unwrap_or_else(|| ("?".into(), "?".into(), "?".into()));
    (got, end, t, Some(srv), log, fe, s1, be)
}

/// The row's expectations: the client's bytes and end, the server's read's end, the log
/// line, and the rows' `bout`/`dresp`/`dreq`. `want_bout` is `None` on the rows whose
/// `bout` the separate when-of-evaluation task owns.
struct Expect {
    name: &'static str,
    client: &'static [u8],
    client_end: &'static str,
    at_once: bool,
    client_range: Option<(f64, f64)>,
    srv: &'static str,
    log: &'static str,
    bout: Option<&'static str>,
    dresp: (&'static str, &'static str, &'static str),
    dreq: (&'static str, &'static str),
}

fn check(e: &Expect, got: &[u8], end: &str, t: f64, srv: Option<&str>, log: Option<&str>, fe: &(String, String, String), s1: &(String, String, String), be: &(String, String, String)) {
    let n = e.name;
    assert_eq!(got, e.client, "{n}: the client's bytes");
    assert_eq!(end, e.client_end, "{n}: the client's read ended");
    if e.at_once {
        assert!(t < 1.0, "{n}: the client's read ended after {t}s");
    }
    if let Some((lo, hi)) = e.client_range {
        assert!((lo..=hi).contains(&t), "{n}: the client's read took {t}s, wanted {lo}..={hi}");
    }
    assert_eq!(srv, Some(e.srv), "{n}: the server's read ended");
    assert_eq!(log, Some(e.log), "{n}: the log line");
    if let Some(bout) = e.bout {
        assert_eq!(fe.0, bout, "{n}: f,FRONTEND bout");
        assert_eq!(s1.0, bout, "{n}: be,s1 bout");
        assert_eq!(be.0, bout, "{n}: be,BACKEND bout");
    }
    assert_eq!((fe.2.as_str(), be.2.as_str(), s1.2.as_str()), e.dresp, "{n}: dresp fe/be/s1 is ({},{},{})", fe.2, be.2, s1.2);
    assert_eq!((fe.1.as_str(), be.1.as_str()), e.dreq, "{n}: dreq fe/be is ({},{})", fe.1, be.1);
}

#[test]
fn row1_reject_after_inspect_delay() {
    let e = Expect {
        name: "row1 reject",
        client: b"",
        client_end: "eof",
        at_once: true,
        client_range: None,
        srv: "eof",
        log: "PD 6",
        bout: Some("6"),
        dresp: ("1", "1", "1"),
        dreq: ("0", "0"),
    };
    let (got, end, t, srv, log, fe, s1, be) = run_row(
        "  tcp-response inspect-delay 1s\n  tcp-response content reject if { res.len gt 0 }\n",
        b"hello\n",
        "%ts %B",
    );
    check(&e, &got, &end, t, srv.as_deref(), log.as_deref(), &fe, &s1, &be);
}

#[test]
fn row2_silent_drop_after_inspect_delay() {
    let e = Expect {
        name: "row2 silent-drop",
        client: b"",
        client_end: "reset",
        at_once: true,
        client_range: None,
        srv: "eof",
        log: "PR 6",
        bout: Some("6"),
        dresp: ("0", "0", "0"),
        dreq: ("1", "1"),
    };
    let (got, end, t, srv, log, fe, s1, be) = run_row(
        "  tcp-response inspect-delay 1s\n  tcp-response content silent-drop if { res.len gt 0 }\n",
        b"hello\n",
        "%ts %B",
    );
    check(&e, &got, &end, t, srv.as_deref(), log.as_deref(), &fe, &s1, &be);
}

#[test]
fn row3_reject_that_does_not_match() {
    let e = Expect {
        name: "row3 no match",
        client: b"yes please\n",
        client_end: "eof",
        at_once: false,
        client_range: Some((2.5, 4.0)),
        srv: "open",
        log: "-- 11",
        bout: Some("11"),
        dresp: ("0", "0", "0"),
        dreq: ("0", "0"),
    };
    let (got, end, t, srv, log, fe, s1, be) = run_row(
        "  tcp-response inspect-delay 1s\n  tcp-response content reject if { res.payload(0,2) -m str no }\n",
        b"yes please\n",
        "%ts %B",
    );
    check(&e, &got, &end, t, srv.as_deref(), log.as_deref(), &fe, &s1, &be);
}

#[test]
fn row4_reject_without_delay() {
    let e = Expect {
        name: "row4 reject, no delay",
        client: b"",
        client_end: "eof",
        at_once: true,
        client_range: None,
        srv: "eof",
        log: "PD",
        bout: None,
        dresp: ("1", "1", "1"),
        dreq: ("0", "0"),
    };
    let (got, end, t, srv, log, fe, s1, be) = run_row("  tcp-response content reject\n", b"hello\n", "%ts");
    check(&e, &got, &end, t, srv.as_deref(), log.as_deref(), &fe, &s1, &be);
}

#[test]
fn row5_silent_drop_without_delay() {
    let e = Expect {
        name: "row5 silent-drop, no delay",
        client: b"",
        client_end: "reset",
        at_once: true,
        client_range: None,
        srv: "eof",
        log: "PR",
        bout: None,
        dresp: ("0", "0", "0"),
        dreq: ("1", "1"),
    };
    let (got, end, t, srv, log, fe, s1, be) = run_row("  tcp-response content silent-drop\n", b"hello\n", "%ts");
    check(&e, &got, &end, t, srv.as_deref(), log.as_deref(), &fe, &s1, &be);
}
