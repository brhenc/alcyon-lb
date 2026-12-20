// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! `backlog <n>` in a `log-forward` section. Measured on the reference `HAProxy`
//! (3.5-dev11-ce79f339c, 2026-12-08): `backlog` is parsed as `atol(args[1])` into the
//! section's backlog, used as the TCP listen backlog for `bind` sockets in the section
//! (falling back to the default when `<= 0`). `atol` accepts `0`, `-1` and `abc` (all
//! treated as 0 -> default backlog), while a missing argument or a trailing extra
//! argument is refused with HAProxy's standard messages.
//!
//! Set `T281_ORACLE=/path/to/haproxy` to run every row against the HAProxy oracle (all
//! rows pass).

use crate::common;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream, UdpSocket};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

static SEQ: AtomicUsize = AtomicUsize::new(0);

fn tmp_cfg(tag: &str) -> std::path::PathBuf {
    std::env::temp_dir().join(format!(
        "alcyon_lf_backlog_{}_{}_{}.cfg",
        std::process::id(),
        tag,
        SEQ.fetch_add(1, Ordering::Relaxed)
    ))
}

fn bin() -> String {
    std::env::var("T281_ORACLE")
        .unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

fn cfg(backlog_line: &str, fe: SocketAddr, udp: u16) -> String {
    format!(
        "global\n  nbthread 1\nlog-forward lf\n  bind {fe}\n  {backlog_line}\n  log 127.0.0.1:{udp} local0\n"
    )
}

/// Runs `<bin> -c -f` on `cfg` and returns `(exit_code, stderr)`.
fn run_check(cfg: &str) -> (i32, String) {
    let path = tmp_cfg("check");
    std::fs::write(&path, cfg).expect("write cfg");
    let out = Command::new(bin())
        .args(["-c", "-f"])
        .arg(&path)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .output()
        .expect("run -c");
    let _ = std::fs::remove_file(&path);
    (out.status.code().unwrap_or(-1), String::from_utf8_lossy(&out.stderr).into_owned())
}

/// Starts the binary on `cfg`, waits for the TCP `fe` to listen, and returns the child.
fn start(cfg: &str, fe: SocketAddr) -> std::process::Child {
    let path = tmp_cfg("run");
    std::fs::write(&path, cfg).expect("write cfg");
    let mut child = Command::new(bin())
        .arg("-f")
        .arg(&path)
        .arg("-d")
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn");
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut listened = false;
    while Instant::now() < deadline {
        if common::wait_listening(fe) {
            listened = true;
            break;
        }
        if matches!(child.try_wait(), Ok(Some(_))) {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    if !listened {
        let mut stderr = String::new();
        if let Some(mut se) = child.stderr.take() {
            let _ = se.read_to_string(&mut stderr);
        }
        let _ = child.kill();
        let _ = child.wait();
        let _ = std::fs::remove_file(&path);
        panic!("log-forward listener never listened on {fe}: {stderr}");
    }
    child
}

/// Sends `msg` over TCP to `fe` and returns what the UDP collector received.
fn through(fe: SocketAddr, collector: &UdpSocket, msg: &[u8]) -> Option<String> {
    let mut c = TcpStream::connect(fe).expect("connect");
    c.write_all(msg).expect("write");
    drop(c);
    let mut buf = [0u8; 2048];
    collector.recv(&mut buf).ok().map(|n| String::from_utf8_lossy(&buf[..n]).into_owned())
}

fn collector_within(wait: Duration) -> (UdpSocket, u16) {
    let s = UdpSocket::bind("127.0.0.1:0").expect("bind");
    s.set_read_timeout(Some(wait)).expect("timeout");
    let p = s.local_addr().expect("addr").port();
    (s, p)
}

// --- runtime rows -----------------------------------------------------------

#[test]
fn v1_backlog_128_forwards_a_tcp_syslog_message() {
    let (col, udp) = collector_within(Duration::from_millis(1500));
    let fe = common::reserve_addr();
    let cfg = cfg("backlog 128", fe, udp);
    let mut child = start(&cfg, fe);
    let got = through(fe, &col, b"<134>hello\n");
    common::stop(&mut child);
    let got = got.expect("a datagram must arrive");
    assert!(got.contains("hello"), "datagram must contain 'hello': {got:?}");
}

#[test]
fn v2_backlog_0_falls_back_to_the_default_and_forwards() {
    let (col, udp) = collector_within(Duration::from_millis(1500));
    let fe = common::reserve_addr();
    let cfg = cfg("backlog 0", fe, udp);
    let mut child = start(&cfg, fe);
    let got = through(fe, &col, b"<134>hi\n");
    common::stop(&mut child);
    let got = got.expect("a datagram must arrive");
    assert!(got.contains("hi"), "datagram must contain 'hi': {got:?}");
}

// --- load rows --------------------------------------------------------------

#[test]
fn l1_backlog_128_is_valid() {
    let fe = common::reserve_addr();
    let (code, err) = run_check(&cfg("backlog 128", fe, 1));
    assert_eq!(code, 0, "stderr: {err}");
}

#[test]
fn l2_backlog_0_is_valid() {
    let fe = common::reserve_addr();
    let (code, err) = run_check(&cfg("backlog 0", fe, 1));
    assert_eq!(code, 0, "stderr: {err}");
}

#[test]
fn l3_backlog_minus_1_is_valid() {
    let fe = common::reserve_addr();
    let (code, err) = run_check(&cfg("backlog -1", fe, 1));
    assert_eq!(code, 0, "stderr: {err}");
}

#[test]
fn l4_backlog_abc_is_valid() {
    let fe = common::reserve_addr();
    let (code, err) = run_check(&cfg("backlog abc", fe, 1));
    assert_eq!(code, 0, "stderr: {err}");
}

#[test]
fn l5_backlog_missing_argument_is_refused() {
    let fe = common::reserve_addr();
    let (code, err) = run_check(&cfg("backlog", fe, 1));
    assert_ne!(code, 0, "must be refused");
    assert!(err.contains("'backlog' expects an integer argument."), "stderr: {err}");
}

#[test]
fn l6_backlog_extra_argument_is_refused() {
    let fe = common::reserve_addr();
    let (code, err) = run_check(&cfg("backlog 128 extra", fe, 1));
    assert_ne!(code, 0, "must be refused");
    assert!(err.contains("'backlog' cannot handle unexpected argument 'extra'."), "stderr: {err}");
}

// Keep `Path` referenced: the helper above writes the config next to the test's temp dir.
#[allow(dead_code)]
fn _unused(_: &Path) {}
