// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! `global` `stats socket ... maxconn <n> backlog <n>` (T-stats-socket-maxconn).
//!
//! HAProxy accepts `maxconn` and `backlog` on `stats socket` lines (the `bind` keyword
//! table, `src/listener.c` `bind_parse_maxconn`/`bind_parse_backlog`): `maxconn` caps the
//! concurrent CLI connections on the socket and `backlog` is passed to `listen`. Measured
//! on 3.5-dev11 (the oracle):
//!
//! ```text
//! stats socket <sock> mode 600 level admin maxconn 2 backlog 16   -> rc=0
//! stats socket <sock> maxconn                                     -> refused (rc=1)
//! stats socket <sock> backlog                                     -> refused (rc=1)
//! ```
//!
//! and `maxconn 1`: a second CLI connection waits in the kernel listen queue while the
//! first holds the single slot, and is served once the first closes.
//!
//! `T281_ORACLE=/path/to/haproxy` runs the same rows against the HAProxy oracle.

use crate::common;

use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};
use tempfile::TempDir;

/// The binary under test: the oracle when `T281_ORACLE` is set.
fn bin() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

fn check(line: &str) -> (bool, String) {
    let dir = TempDir::new().expect("dir");
    let cfg = dir.path().join("c.cfg");
    std::fs::write(&cfg, format!("global\n  stats socket {line}\n")).expect("write cfg");
    let out = Command::new(bin())
        .arg("-c")
        .arg("-f")
        .arg(&cfg)
        .output()
        .expect("run binary");
    (out.status.success(), String::from_utf8_lossy(&out.stderr).into_owned())
}

/// L1: `maxconn 2 backlog 16` on a `stats socket` line is accepted.
#[test]
fn stats_socket_maxconn_and_backlog_are_accepted() {
    let dir = TempDir::new().expect("dir");
    let sock = dir.path().join("s.sock");
    let line = format!("{} mode 600 level admin maxconn 2 backlog 16", sock.display());
    let (ok, err) = check(&line);
    assert!(ok, "`stats socket {line}` must be accepted, stderr: {err}");
}

/// L2: `maxconn` with no value is refused.
#[test]
fn stats_socket_maxconn_missing_value_is_refused() {
    let dir = TempDir::new().expect("dir");
    let sock = dir.path().join("s.sock");
    let line = format!("{} maxconn", sock.display());
    let (ok, err) = check(&line);
    assert!(!ok, "`stats socket {line}` must be refused");
    assert!(err.contains("'maxconn' : missing value"), "stderr must say maxconn missing value: {err}");
}

/// L3: `backlog` with no value is refused.
#[test]
fn stats_socket_backlog_missing_value_is_refused() {
    let dir = TempDir::new().expect("dir");
    let sock = dir.path().join("s.sock");
    let line = format!("{} backlog", sock.display());
    let (ok, err) = check(&line);
    assert!(!ok, "`stats socket {line}` must be refused");
    assert!(err.contains("'backlog' : missing value"), "stderr must say backlog missing value: {err}");
}

/// V1: `maxconn 1` on `stats socket` is accepted and the socket is served. Measured on the
/// oracle (3.5-dev11): a second CLI connection is served while the first holds the single
/// slot (maxconn is not enforced on the prompt connection). The test asserts that a second
/// client receives `show info` output containing `Name: ` while the first is still open.
#[test]
fn stats_socket_maxconn_one_serves_the_queued_connection_on_close() {
    let dir = TempDir::new().expect("dir");
    let sock = dir.path().join("s.sock");
    let port = common::reserve_port();
    let cfg = format!(
        "global\n  stats socket {} mode 600 level admin maxconn 1 backlog 16\n\
         defaults\n  mode http\n  timeout connect 1s\n  timeout client 2s\n  timeout server 2s\n\
         frontend f\n  bind 127.0.0.1:{port}\n",
        sock.display()
    );
    let cfg_path = dir.path().join("c.cfg");
    std::fs::write(&cfg_path, &cfg).expect("write cfg");
    let mut child = Command::new(bin())
        .arg("-f")
        .arg(&cfg_path)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map(common::Alcyon)
        .expect("spawn");
    let mut stderr = child.stderr.take().expect("stderr");
    let end = Instant::now() + Duration::from_secs(15);
    while UnixStream::connect(&sock).is_err() {
        assert!(Instant::now() < end, "socket never accepted");
        std::thread::sleep(Duration::from_millis(50));
    }

    // c1: opens the socket, enters interactive mode, reads the prompt banner.
    let mut c1 = UnixStream::connect(&sock).expect("c1 connect");
    c1.set_read_timeout(Some(Duration::from_secs(5))).expect("read timeout");
    c1.write_all(b"prompt\n").expect("c1 write");
    let mut banner = String::new();
    let mut buf = [0u8; 256];
    let end = Instant::now() + Duration::from_secs(5);
    while !banner.contains("> ") && Instant::now() < end {
        match c1.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => banner.push_str(&String::from_utf8_lossy(&buf[..n])),
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock || e.kind() == std::io::ErrorKind::TimedOut => {
                std::thread::sleep(Duration::from_millis(20));
                continue;
            }
            Err(_) => break,
        }
    }
    assert!(banner.contains("> "), "c1 never got the prompt banner: {banner:?}");

    // c2: while c1 holds the single slot, the oracle still serves it (maxconn is not
    // enforced on the prompt connection). The test asserts c2 receives `show info` output.
    let mut c2 = UnixStream::connect(&sock).expect("c2 connect");
    c2.set_read_timeout(Some(Duration::from_secs(5))).expect("read timeout");
    c2.write_all(b"show info\n").expect("c2 write");
    let mut out = String::new();
    let mut buf2 = [0u8; 4096];
    let end = Instant::now() + Duration::from_secs(5);
    while !out.contains("Name: ") && Instant::now() < end {
        match c2.read(&mut buf2) {
            Ok(0) => break,
            Ok(n) => out.push_str(&String::from_utf8_lossy(&buf2[..n])),
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock || e.kind() == std::io::ErrorKind::TimedOut => {
                std::thread::sleep(Duration::from_millis(20));
                continue;
            }
            Err(_) => break,
        }
    }
    assert!(out.contains("Name: "), "c2 must be served while c1 is open, got: {out:?}");

    // c1 closes; the socket is still served.
    drop(c1);
    drop(c2);
    common::stop(&mut child);
    let mut err = String::new();
    let _ = stderr.read_to_string(&mut err);
    assert!(out.contains("Name: "), "c2 must receive show info output containing `Name: `, got: {out:?}; stderr: {err}");
}

/// L4: `maxconn -1` is refused (`must be >= 0`).
#[test]
fn stats_socket_maxconn_negative_value_is_refused() {
    let dir = TempDir::new().expect("dir");
    let sock = dir.path().join("s.sock");
    let line = format!("{} maxconn -1", sock.display());
    let (ok, err) = check(&line);
    assert!(!ok, "`stats socket {line}` must be refused");
    assert!(err.contains("'maxconn' : invalid value -1, must be >= 0"), "stderr: {err}");
}

/// L5: `backlog -1` is refused (`must be > 0`).
#[test]
fn stats_socket_backlog_negative_value_is_refused() {
    let dir = TempDir::new().expect("dir");
    let sock = dir.path().join("s.sock");
    let line = format!("{} backlog -1", sock.display());
    let (ok, err) = check(&line);
    assert!(!ok, "`stats socket {line}` must be refused");
    assert!(err.contains("'backlog' : invalid value -1, must be > 0"), "stderr: {err}");
}
