// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
//! `set server <b>/<s> health stopping` (T281, review 12-12).
//!
//! Measured on HAProxy 3.5-dev11-ce79f339c with `server s1 ... check inter 5s rise 1 fall 1`
//! and `server s2 ... track b/s1`:
//!
//! * `set server b/s1 health stopping` answers an empty line; `show servers state b` shows
//!   s1 `srv_op_state` 3 and s2 (which tracks s1) `srv_op_state` 3;
//! * a stopping server takes no new connections: four requests through the frontend answer
//!   `503`, and `show stat` shows `NOLB` for s1 and s2 and `DOWN` for the backend;
//! * `set server b/s1 health up` after stopping answers an empty line and returns s1 to 2
//!   (and s2 follows);
//! * a passing check returns a stopping server to 2 (`Server b/s1 is UP, reason: Layer4 check passed`);
//! * `set server b/s1 health down` after stopping returns s1 to 0 and s2 to 0;
//! * a tracking server refuses `health` changes: `cannot change health on a tracking server.`
//!
//! Set `T281_ORACLE=/path/to/haproxy` to run these tests against HAProxy: it passes all.

use crate::common;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};
use tempfile::NamedTempFile;

struct Alcyon {
    child: Child,
    _cfg: NamedTempFile,
    sock: PathBuf,
    fe: SocketAddr,
}

impl Drop for Alcyon {
    fn drop(&mut self) {
        common::stop(&mut self.child);
        let _ = std::fs::remove_file(&self.sock);
    }
}

/// A server that accepts and closes every connection: a passing Layer4 check.
fn live() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    thread::spawn(move || {
        for mut c in listener.incoming().flatten() {
            let _ = c.read(&mut [0u8; 1]);
            let _ = c.shutdown(std::net::Shutdown::Both);
        }
    });
    addr
}

fn start() -> Alcyon {
    start_with("check inter 5s rise 1 fall 1")
}

/// As [`start`], with `server s1 <be> <s1_opts>`. Returns once the first check has passed: a
/// check that passes after `health stopping` rightly brings the server back up.
fn start_with(s1_opts: &str) -> Alcyon {
    let fe = common::reserve_addr();
    static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let sock = std::env::temp_dir().join(format!("alcyon_t281_stop_{}_{n}.sock", std::process::id()));
    let be = live();
    let text = format!(
        "global\n  nbthread 1\n  stats socket {sock} mode 600 level admin\ndefaults\n  mode http\n  timeout connect 2s\n  timeout client 5s\n  timeout server 5s\n\
         frontend f\n  bind {fe}\n  default_backend b\nbackend b\n  server s1 {be} {s1_opts}\n  server s2 {be} track b/s1\n",
        sock = sock.display()
    );
    let mut f = NamedTempFile::new().expect("tmp");
    f.write_all(text.as_bytes()).expect("write cfg");
    let bin = std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string());
    let child = Command::new(bin).arg("-f").arg(f.path()).stdout(Stdio::null()).stderr(Stdio::null()).spawn().expect("spawn");
    let alcyon = Alcyon { child, _cfg: f, sock, fe };
    assert!(common::wait_listening(fe), "never listened on {fe} with:\n{text}");
    let deadline = Instant::now() + Duration::from_secs(5);
    while !alcyon.sock.exists() && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(5));
    }
    while !cli(&alcyon, "show stat").contains(",L4OK,") {
        assert!(Instant::now() < deadline, "the first check of s1 never passed");
        thread::sleep(Duration::from_millis(5));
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

/// The `srv_op_state` column of server `name` in `show servers state b`.
fn op_state(alcyon: &Alcyon, name: &str) -> String {
    let out = cli(alcyon, "show servers state b");
    let line = out.lines().find(|l| l.split(' ').nth(3) == Some(name)).unwrap_or_else(|| panic!("no {name} in {out}"));
    line.split(' ').nth(5).unwrap_or("").to_string()
}

/// The `srv_check_health` column of server `name` in `show servers state b`.
fn check_health(alcyon: &Alcyon, name: &str) -> String {
    let out = cli(alcyon, "show servers state b");
    let line = out.lines().find(|l| l.split(' ').nth(3) == Some(name)).unwrap_or_else(|| panic!("no {name} in {out}"));
    line.split(' ').nth(12).unwrap_or("").to_string()
}

/// One request through the frontend; the status line of the answer.
fn get(alcyon: &Alcyon) -> String {
    let mut c = TcpStream::connect(alcyon.fe).expect("connect");
    c.set_read_timeout(Some(Duration::from_secs(5))).expect("timeout");
    c.write_all(b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n").expect("send");
    let mut out = String::new();
    let _ = c.read_to_string(&mut out);
    out.lines().next().unwrap_or("").to_string()
}

#[test]
fn stopping_sets_op_state_3_and_the_tracker_follows() {
    let alcyon = start();
    assert_eq!(cli(&alcyon, "set server b/s1 health stopping"), "\n");
    assert_eq!(op_state(&alcyon, "s1"), "3");
    assert_eq!(op_state(&alcyon, "s2"), "3");
}

#[test]
fn stopping_takes_no_new_requests() {
    let alcyon = start();
    cli(&alcyon, "set server b/s1 health stopping");
    for i in 0..4 {
        assert!(get(&alcyon).starts_with("HTTP/1.1 503"), "request {i}: {:?}", get(&alcyon));
    }
    let out = cli(&alcyon, "show stat");
    assert!(out.contains("NOLB"), "{out}");
    assert!(out.contains("DOWN"), "{out}");
}

#[test]
fn health_up_after_stopping_returns_to_running() {
    let alcyon = start();
    cli(&alcyon, "set server b/s1 health stopping");
    assert_eq!(op_state(&alcyon, "s1"), "3");
    assert_eq!(cli(&alcyon, "set server b/s1 health up"), "\n");
    assert_eq!(op_state(&alcyon, "s1"), "2");
    assert_eq!(op_state(&alcyon, "s2"), "2");
}

#[test]
fn a_passing_check_returns_a_stopping_server_to_up() {
    let alcyon = start();
    cli(&alcyon, "set server b/s1 health stopping");
    assert_eq!(op_state(&alcyon, "s1"), "3");
    // The next check (inter 5s) passes and brings the server back to up.
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut seen = String::new();
    while Instant::now() < deadline {
        seen = op_state(&alcyon, "s1");
        if seen == "2" {
            break;
        }
        thread::sleep(Duration::from_millis(200));
    }
    assert_eq!(seen, "2", "a passing check did not return the stopping server to up");
    assert_eq!(op_state(&alcyon, "s2"), "2");
}

#[test]
fn health_down_after_stopping_returns_to_stopped() {
    let alcyon = start();
    cli(&alcyon, "set server b/s1 health stopping");
    assert_eq!(cli(&alcyon, "set server b/s1 health down"), "\n");
    assert_eq!(op_state(&alcyon, "s1"), "0");
    assert_eq!(op_state(&alcyon, "s2"), "0");
}

#[test]
fn a_tracking_server_refuses_health_changes() {
    let alcyon = start();
    assert_eq!(cli(&alcyon, "set server b/s2 health down"), "cannot change health on a tracking server.\n\n");
    assert_eq!(cli(&alcyon, "set server b/s2 health stopping"), "cannot change health on a tracking server.\n\n");
    assert_eq!(op_state(&alcyon, "s2"), "2");
}

/// `health stopping` sets the counter to full health (`rise + fall - 1`), as `health up`
/// does (`cli_parse_set_server`, `src/server.c`): measured on HAProxy 3.5-dev11 with `rise 2
/// fall 3`, `health down` then `health stopping` shows `srv_check_health` 4 and op state 3.
#[test]
fn stopping_after_down_sets_the_counter_to_full_health() {
    let alcyon = start_with("check inter 1h rise 2 fall 3");
    assert_eq!(cli(&alcyon, "set server b/s1 health down"), "\n");
    assert_eq!(check_health(&alcyon, "s1"), "0");
    assert_eq!(cli(&alcyon, "set server b/s1 health stopping"), "\n");
    assert_eq!(op_state(&alcyon, "s1"), "3");
    assert_eq!(check_health(&alcyon, "s1"), "4");
}
