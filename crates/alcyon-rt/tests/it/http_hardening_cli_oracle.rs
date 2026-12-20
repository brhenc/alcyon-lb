// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
//! `show http-hardening` and `set http-hardening` (NEW-IN-3.5), run against the real
//! `HAProxy` binary: the CLI text and the effect on live traffic.
//!
//! The CLI commands are one line each and are sent over the stats socket; each line goes
//! on its own connection (two lines on one connection made the oracle's second `set` not
//! apply). Every expected text was measured on `HAProxy` 3.6-dev1-c28e778eb (12-20):
//! 19 rows, the `basic-web` implicit profile, and `untrusted` with rows 5, 6, 14, 15,
//! 16 on.
//! Set `T281_ORACLE=/path/to/haproxy` to run these tests against `HAProxy`: it passes all.

use crate::common;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};
use tempfile::NamedTempFile;

fn oracle_bin() -> Option<std::path::PathBuf> {
    std::env::var("T281_ORACLE").ok().map(std::path::PathBuf::from)
}

fn bin() -> std::path::PathBuf {
    oracle_bin().unwrap_or_else(|| std::path::PathBuf::from(env!("CARGO_BIN_EXE_alcyon")))
}

fn echo_head_server(port: u16) -> SocketAddr {
    let listener = TcpListener::bind(("127.0.0.1", port)).expect("bind echo");
    let addr = listener.local_addr().expect("echo addr");
    thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut s) = stream else { continue };
            let mut buf = vec![0u8; 4096];
            let mut total = 0usize;
            loop {
                let n = match s.read(&mut buf[total..]) {
                    Ok(0) => break,
                    Ok(n) => n,
                    Err(_) => break,
                };
                total += n;
                if buf[..total].windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
            }
            let head_end = buf[..total].windows(4).position(|w| w == b"\r\n\r\n").map(|i| i + 4).unwrap_or(total);
            let head = &buf[..head_end];
            let body = String::from_utf8_lossy(head).into_owned();
            let resp = format!("HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}", body.len(), body);
            let _ = s.write_all(resp.as_bytes());
            let _ = s.shutdown(std::net::Shutdown::Both);
        }
    });
    addr
}

fn build_config(sock: &std::path::Path, fe: u16, be: u16) -> String {
    format!(
        "global\n    stats socket {s} level admin\n    thread-groups 1\ndefaults\n    mode http\n    timeout client 5s\n    timeout server 5s\n    timeout connect 2s\nfrontend f\n    bind 127.0.0.1:{fe} http-hardening untrusted\n    mode http\n    default_backend b\nbackend b\n    mode http\n    server s1 127.0.0.1:{be}\n",
        s = sock.display(),
        fe = fe,
        be = be,
    )
}

struct Harness {
    child: std::process::Child,
    sock: std::path::PathBuf,
    fe: SocketAddr,
    _tmp: NamedTempFile,
}

impl Harness {
    fn start() -> Harness {
        let _g = BUFSIZE.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let sock = std::env::temp_dir().join(format!("alcyon_http_hardening_oracle_{}_{}.sock", std::process::id(), seq()));
        let _ = std::fs::remove_file(&sock);
        let fe = common::reserve_port();
        let be = common::reserve_port();
        let _be_addr = echo_head_server(be);
        let cfg = build_config(&sock, fe, be);
        let tmp = NamedTempFile::new().expect("temp config");
        {
            use std::io::Write as _;
            let mut f = tmp.as_file();
            f.write_all(cfg.as_bytes()).expect("write config");
        }
        let child = Command::new(bin())
            .arg("-f")
            .arg(tmp.path())
            .arg("-d")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn alcyon");
        let deadline = Instant::now() + Duration::from_secs(10);
        while !sock.exists() && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(20));
        }
        assert!(sock.exists(), "stats socket did not appear");
        Harness {
            child,
            sock,
            fe: SocketAddr::from(([127, 0, 0, 1], fe)),
            _tmp: tmp,
        }
    }

    fn cli(&self, cmd: &str) -> String {
        let mut last = String::new();
        for _ in 0..5 {
            let Ok(mut stream) = std::os::unix::net::UnixStream::connect(&self.sock) else {
                thread::sleep(Duration::from_millis(20));
                continue;
            };
            stream.set_read_timeout(Some(Duration::from_secs(2))).expect("timeout");
            if stream.write_all(format!("{cmd}\n").as_bytes()).is_err() {
                continue;
            }
            let mut out = String::new();
            let _ = stream.read_to_string(&mut out);
            if out.ends_with("\n\n") {
                return out;
            }
            last = out;
            thread::sleep(Duration::from_millis(10));
        }
        last
    }
}

impl Drop for Harness {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_file(&self.sock);
    }
}

static BUFSIZE: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn seq() -> u32 {
    static SEQ: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
}

fn status_of(fe: SocketAddr) -> String {
    let mut stream = TcpStream::connect(fe).expect("connect frontend");
    stream.set_read_timeout(Some(Duration::from_secs(5))).expect("timeout");
    stream.write_all(b"get / HTTP/1.1\r\nhost: x\r\n\r\n").expect("send request");
    let mut buf = Vec::new();
    let mut chunk = [0u8; 1024];
    loop {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
            Err(_) => break,
        }
    }
    String::from_utf8_lossy(&buf).into_owned()
}

#[test]
fn show_lists_profiles_and_options() {
    let h = Harness::start();
    let _ = h.cli("expert-mode on");
    assert_eq!(
        h.cli("show http-hardening"),
        "untrusted (implicit)\ntrusted (implicit)\nbasic-web (implicit)\n\n"
    );
}

#[test]
fn show_one_profile_lists_rows() {
    let h = Harness::start();
    let _ = h.cli("expert-mode on");
    let rows = h.cli("show http-hardening untrusted");
    let lines: Vec<&str> = rows.lines().filter(|l| !l.is_empty()).collect();
    assert_eq!(lines.len(), 19, "expected 19 rows, got {rows:?}");
    let expected = [
        (1, "reject-duplicate-host-header", "req", "off"),
        (2, "reject-lowercase-method", "req", "on"),
        (3, "reject-underscore-in-header-name", "-", "off"),
        (4, "reject-underscore-in-trailer-name", "-", "off"),
        (5, "delete-underscore-in-header-name", "-", "on"),
        (6, "delete-underscore-in-trailer-name", "-", "on"),
        (7, "delete-unregistered-header-fields", "-", "off"),
        (8, "delete-unregistered-trailer-fields", "-", "off"),
        (9, "delete-all-trailer-fields", "-", "off"),
        (10, "reject-header-trailer-folding", "-", "on"),
        (11, "reject-ctl-in-header-trailer", "-", "on"),
        (12, "reject-content-length-with-te", "-", "on"),
        (13, "reject-content-length-leading-zero", "-", "on"),
        (14, "reject-duplicate-content-length", "-", "on"),
        (15, "reject-forbidden-payload", "res", "on"),
        (16, "reject-out-of-range-status", "res", "on"),
        (17, "reject-advanced-methods", "req", "off"),
        (18, "reject-unexpected-request-payload", "req", "off"),
        (19, "reject-unexpected-request-upgrade", "req", "off"),
    ];
    for (i, (n, name, dir, state)) in expected.iter().enumerate() {
        let label = format!("{n:2} {name}");
        let line = format!("{label:<45}{dir:<5}{state}");
        assert_eq!(lines[i], line, "row {n} of {rows:?}");
    }
}

#[test]
fn set_flips_an_option_by_name_and_by_number() {
    let h = Harness::start();
    let _ = h.cli("expert-mode on");
    assert_eq!(h.cli("set http-hardening untrusted reject-lowercase-method off"), "\n");
    let rows = h.cli("show http-hardening untrusted");
    assert!(rows.lines().any(|l| l.contains("reject-lowercase-method") && l.trim_end().ends_with("off")),
        "row 2 must show off: {rows:?}");

    assert_eq!(h.cli("set http-hardening untrusted 2 on"), "\n");
    let rows = h.cli("show http-hardening untrusted");
    assert!(rows.lines().any(|l| l.contains("reject-lowercase-method") && l.trim_end().ends_with("on")),
        "row 2 must show on: {rows:?}");
}

#[test]
fn set_all_off_and_all_on() {
    let h = Harness::start();
    let _ = h.cli("expert-mode on");
    assert_eq!(h.cli("set http-hardening untrusted all off"), "\n");
    let rows = h.cli("show http-hardening untrusted");
    let lines: Vec<&str> = rows.lines().filter(|l| !l.is_empty()).collect();
    assert_eq!(lines.len(), 19, "expected 19 rows, got {rows:?}");
    for line in &lines {
        assert!(line.trim_end().ends_with("off"), "every row must be off: {line:?}");
    }

    assert_eq!(h.cli("set http-hardening untrusted all on"), "\n");
    let rows = h.cli("show http-hardening untrusted");
    let lines: Vec<&str> = rows.lines().filter(|l| !l.is_empty()).collect();
    for line in &lines {
        assert!(line.trim_end().ends_with("on"), "every row must be on: {line:?}");
    }
}

#[test]
fn set_unknown_profile_is_an_error() {
    let h = Harness::start();
    let _ = h.cli("expert-mode on");
    assert_eq!(h.cli("set http-hardening nosuch 13 on"), "Unknown http-hardening profile.\n\n");
}

#[test]
fn set_flips_live_traffic() {
    let h = Harness::start();
    let _ = h.cli("expert-mode on");
    let before = status_of(h.fe);
    assert!(before.contains("400"), "lowercase method must be rejected before set: {before:?}");
    assert_eq!(h.cli("set http-hardening untrusted reject-lowercase-method off"), "\n");
    let after = status_of(h.fe);
    assert!(after.contains("200"), "lowercase method must be accepted after set off: {after:?}");
    assert_eq!(h.cli("set http-hardening untrusted reject-lowercase-method on"), "\n");
    let again = status_of(h.fe);
    assert!(again.contains("400"), "lowercase method must be rejected again after set on: {again:?}");
}
