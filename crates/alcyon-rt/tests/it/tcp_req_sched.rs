// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
//! `tcp-request content set-retries` / `set-priority-class` / `set-priority-offset` in a
//! `listen` (C0382), measured on HAProxy `3.6-dev1-c28e778eb`.
//!
//! T1: with `retries 0` in defaults and a closed server port, `set-retries 3` makes the
//! server's retry counter (`wretr` in `show stat`) reach 3, where the control stays at 0.
//! T2/T3: the priority actions set the values the queue reads, seen through a
//! `log-format "pc=%[prio_class] po=%[prio_offset]"`: `int(5)` logs `pc=5 po=0`,
//! `int(-3)` logs `pc=-3 po=0`, `int(100)` logs `pc=0 po=100`, control `pc=0 po=0`.
//! `set-nice` is acceptance-only (config tests); queue order is not asserted.

use crate::common;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::os::unix::net::UnixStream;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};
use tempfile::{NamedTempFile, TempDir};

fn bin() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

fn start(cfg: &str) -> (Child, NamedTempFile) {
    let mut f = NamedTempFile::new().expect("tmp cfg");
    write!(f, "{cfg}").unwrap();
    let child = Command::new(bin())
        .arg("-f")
        .arg(f.path())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn proxy");
    (child, f)
}

/// A backend that accepts and immediately closes: the stream connects, the client
/// closes, and the log line is emitted.
fn dummy_backend() -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").expect("dummy backend");
    let addr = l.local_addr().expect("addr");
    thread::spawn(move || {
        for s in l.incoming() {
            if let Ok(mut s) = s {
                let _ = s.set_read_timeout(Some(Duration::from_millis(200)));
                let mut buf = [0u8; 64];
                let _ = s.read(&mut buf);
                let _ = s.shutdown(Shutdown::Both);
            }
        }
    });
    addr
}

fn query(sock: &std::path::Path, cmd: &str) -> String {
    let mut s = UnixStream::connect(sock).expect("stats socket");
    s.write_all(format!("{cmd}\n").as_bytes()).expect("query");
    let mut out = String::new();
    s.read_to_string(&mut out).expect("read stats");
    out
}

fn wretr(sock: &std::path::Path) -> Option<u32> {
    let stat = query(sock, "show stat");
    let mut lines = stat.lines();
    let header = lines.next()?;
    let header: Vec<&str> = header.trim_start_matches("# ").split(',').collect();
    let row = lines.find(|l| l.split(',').nth(1) == Some("s"))?;
    let cols: Vec<&str> = row.split(',').collect();
    let idx = header.iter().position(|h| *h == "wretr")?;
    cols[idx].parse().ok()
}

/// Poll `show stat` until the retry counter reaches `want` or the deadline passes.
fn wretr_eventually(sock: &std::path::Path, want: u32) -> u32 {
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut got = 0;
    while Instant::now() < deadline {
        if let Some(v) = wretr(sock) {
            got = v;
            if got >= want {
                return got;
            }
        }
        thread::sleep(Duration::from_millis(100));
    }
    got
}

#[test]
fn t1_set_retries_overrides_the_backend_retry_budget() {
    for (rule, want) in [("", 0u32), ("tcp-request content set-retries 3", 3)] {
        let dir = TempDir::new().expect("tmp");
        let sock = dir.path().join("stats.sock");
        let fe = common::reserve_addr();
        let dead = common::reserve_addr(); // nothing listens: ECONNREFUSED, retries spent
        let cfg = format!(
            "global\n  stats socket {} level admin\ndefaults\n  mode tcp\n  retries 0\n  \
             timeout connect 1s\n  timeout client 10s\n  timeout server 2s\n\
             listen l\n  bind {fe}\n  tcp-request inspect-delay 1s\n  {rule}\n  server s {dead}\n",
            sock.display()
        );
        let (mut child, _cfg) = start(&cfg);
        assert!(common::wait_listening(fe), "never listened (rule: {rule:?})");
        let deadline = Instant::now() + Duration::from_secs(5);
        while !sock.exists() && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(20));
        }
        // One connection, no data: hold it past the 1s inspect delay so the rule
        // fires, then the connect retries run against the closed port (about a
        // second per attempt, as on the oracle).
        let s = TcpStream::connect(fe).expect("connect");
        thread::sleep(Duration::from_millis(5500));
        drop(s);
        let got = wretr_eventually(&sock, want);
        if want == 0 {
            assert_eq!(got, 0, "control: no rule, retries 0 in defaults");
        } else {
            // At least the three retries of the held connection; the
            // `wait_listening` probe may add one more.
            assert!(got >= want, "set-retries 3 must retry three times, got {got}");
        }
        common::stop(&mut child);
    }
}

struct LoggedProxy {
    child: Child,
    _cfg: NamedTempFile,
    fe: SocketAddr,
    logs: mpsc::Receiver<String>,
}

impl Drop for LoggedProxy {
    fn drop(&mut self) {
        common::stop(&mut self.child);
    }
}

fn start_logged(rule: &str, be: SocketAddr) -> LoggedProxy {
    let fe = common::reserve_addr();
    let mut cfg = NamedTempFile::new().expect("tmp");
    write!(
        cfg,
        "global\n  log stdout format raw local0\ndefaults\n  mode tcp\n  log global\n  \
         timeout connect 1s\n  timeout client 2s\n  timeout server 2s\n\
         listen l\n  bind {fe}\n  log-format \"pc=%[prio_class] po=%[prio_offset]\"\n  \
         tcp-request inspect-delay 1s\n  {rule}\n  server s {be}\n"
    )
    .unwrap();
    let cfg_path = cfg.path().to_path_buf();
    let mut child = Command::new(bin())
        .arg("-f")
        .arg(&cfg_path)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn proxy");
    let out = child.stdout.take().expect("stdout piped");
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        for line in BufReader::new(out).lines() {
            let Ok(l) = line else { break };
            if tx.send(l).is_err() {
                break;
            }
        }
    });
    if !common::wait_listening(fe) {
        let check = Command::new(bin()).arg("-c").arg("-f").arg(&cfg_path).output();
        panic!(
            "never listened; `{}` -c says:\n{}",
            bin(),
            check.map_or_default(|o| String::from_utf8_lossy(&o.stderr).into_owned())
        );
    }
    LoggedProxy { child, _cfg: cfg, fe, logs: rx }
}

fn logged_prio(p: &LoggedProxy, rule: &str, want: &str) {
    let mut s = TcpStream::connect(p.fe).expect("connect");
    let _ = s.write_all(b"x");
    let _ = s.set_read_timeout(Some(Duration::from_millis(300)));
    let mut buf = [0u8; 16];
    let _ = s.read(&mut buf);
    drop(s);
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut seen = Vec::new();
    while Instant::now() < deadline {
        while let Ok(l) = p.logs.try_recv() {
            seen.push(l.clone());
            if l.trim() == want {
                return;
            }
        }
        thread::sleep(Duration::from_millis(25));
    }
    panic!("rule {rule:?}: never logged {want:?}; recent: {:?}", seen.iter().take(10).collect::<Vec<_>>());
}

#[test]
fn t2_t3_priority_actions_set_the_values_the_queue_reads() {
    let be = dummy_backend();
    for (rule, want) in [
        ("tcp-request content set-priority-class int(5)", "pc=5 po=0"),
        ("tcp-request content set-priority-class int(-3)", "pc=-3 po=0"),
        ("tcp-request content set-priority-offset int(100)", "pc=0 po=100"),
        ("", "pc=0 po=0"),
    ] {
        let p = start_logged(rule, be);
        logged_prio(&p, rule, want);
    }
}
