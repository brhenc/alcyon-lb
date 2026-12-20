// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! `bind abns@<name>` and `bind abnsz@<name>` (Linux abstract UNIX sockets).
//!
//! Measured on the reference `HAProxy` 3.5-dev11 (`/var/tmp/qwen-next-eval/oracle/haproxy`,
//! 2026-12-06): `abns@` binds a 108-byte NUL-padded abstract socket (`sun_path[0] = 0`,
//! `sun_path[1..1+len] = name`, remaining bytes `0`, `addrlen = sizeof(sockaddr_un)`), so an
//! exact-length connect is refused; `abnsz@` binds the exact-length form (`addrlen = 2 + len`),
//! so an exact-length connect succeeds. Rows 1-3 start the binary and connect via `AF_UNIX`
//! `SOCK_STREAM`; rows 4-5 are load checks (`-c -f`).
//!
//! Set `T281_ORACLE=/path/to/haproxy` to run every row against the HAProxy oracle (all rows
//! pass). Set `ALCYON_BIN=/path/to/alcyon` to run the alcyon expectations against that binary
//! instead of `CARGO_BIN_EXE_alcyon`, so the test can be shown red on the pre-fix base.

use crate::common;

use std::io::{Read, Write};
use std::os::linux::net::SocketAddrExt;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

fn bin() -> String {
    std::env::var("T281_ORACLE")
        .or_else(|_| std::env::var("ALCYON_BIN"))
        .unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

/// One frontend per bind, each answering 200 with a fixed body.
fn cfg(name: &str, prefix: &str, body: &str) -> String {
    format!(
        "defaults\n  mode http\n  timeout connect 1s\n  timeout client 2s\n  timeout server 2s\n\
         frontend f1\n  bind {prefix}{name}\n  http-request return status 200 content-type text/plain string \"{body}\"\n"
    )
}

/// Connects to an abstract socket. `padded` keeps the whole 108-byte `sun_path`
/// (`abns@`), otherwise the address is `sun_path[0] = 0` plus the name only (`abnsz@`).
fn connect_abstract(name: &str, padded: bool) -> std::io::Result<std::os::unix::net::UnixStream> {
    use std::os::unix::net::UnixStream;
    let mut bytes = name.as_bytes().to_vec();
    if padded {
        bytes.resize(107, 0);
    }
    let addr = std::os::unix::net::SocketAddr::from_abstract_name(&bytes)?;
    UnixStream::connect_addr(&addr)
}

/// Starts the proxy with `cfg`, waits for the abstract socket to accept, and returns the child.
fn start(cfg: &str) -> (common::Alcyon, tempfile::TempDir) {
    let dir = tempfile::tempdir().expect("tempdir");
    let cfg_path = dir.path().join("haproxy.cfg");
    std::fs::write(&cfg_path, cfg).expect("write cfg");
    let child = common::alcyon_command(bin())
        .args(["-f", cfg_path.to_str().unwrap()])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn proxy");
    let mut proc = common::Alcyon(child);
    let name = cfg
        .lines()
        .find_map(|l| l.trim().strip_prefix("bind "))
        .map(|s| {
            let s = s.trim();
            s.strip_prefix("abns@").or_else(|| s.strip_prefix("abnsz@")).unwrap_or(s).to_string()
        })
        .expect("bind line");
    let padded = cfg.contains("abns@");
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if connect_abstract(&name, padded).is_ok() {
            break;
        }
        if Instant::now() >= deadline {
            let mut stderr = String::new();
            if let Some(mut err) = proc.stderr.as_mut() {
                let _ = err.read_to_string(&mut stderr);
            }
            panic!("proxy did not listen on abstract socket {name}: {stderr}");
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    (proc, dir)
}

#[test]
fn v1_abns_padded_connect_succeeds() {
    let name = format!("alcyon_probe_abns_v1_{}", std::process::id());
    let cfg = cfg(&name, "abns@", "ok-abns");
    let (mut child, _dir) = start(&cfg);
    let mut stream = connect_abstract(&name, true).expect("connect padded abns@");
    stream.write_all(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n").expect("write");
    let mut resp = String::new();
    stream.read_to_string(&mut resp).expect("read");
    assert!(resp.contains("200"), "row V1: expected 200, got: {resp:.200}");
    assert!(resp.contains("ok-abns"), "row V1: expected body ok-abns, got: {resp:.200}");
    common::stop(&mut child);
}

#[test]
fn v2_abns_exact_length_connect_refused() {
    let name = format!("alcyon_probe_abns_v2_{}", std::process::id());
    let cfg = cfg(&name, "abns@", "ok-abns");
    let (mut child, _dir) = start(&cfg);
    let err = connect_abstract(&name, false).expect_err("row V2: exact-length connect must be refused");
    assert_eq!(err.kind(), std::io::ErrorKind::ConnectionRefused, "row V2: expected ECONNREFUSED, got {err:?}");
    common::stop(&mut child);
}

#[test]
fn v3_abnsz_exact_length_connect_succeeds() {
    let name = format!("alcyon_probe_abnsz_v3_{}", std::process::id());
    let cfg = cfg(&name, "abnsz@", "ok-abnsz");
    let (mut child, _dir) = start(&cfg);
    let mut stream = connect_abstract(&name, false).expect("connect exact abnsz@");
    stream.write_all(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n").expect("write");
    let mut resp = String::new();
    stream.read_to_string(&mut resp).expect("read");
    assert!(resp.contains("200"), "row V3: expected 200, got: {resp:.200}");
    assert!(resp.contains("ok-abnsz"), "row V3: expected body ok-abnsz, got: {resp:.200}");
    common::stop(&mut child);
}

#[test]
fn l1_abns_load_check() {
    let dir = tempfile::tempdir().expect("tempdir");
    let cfg_path = dir.path().join("haproxy.cfg");
    std::fs::write(&cfg_path, cfg("alcyon_probe_abns", "abns@", "ok")).expect("write cfg");
    let out = Command::new(bin()).args(["-c", "-f", cfg_path.to_str().unwrap()]).output().expect("run -c");
    assert!(out.status.success(), "row L1: expected rc=0, got {:?}\n{}", out.status.code(), String::from_utf8_lossy(&out.stderr));
}

#[test]
fn l2_abnsz_load_check() {
    let dir = tempfile::tempdir().expect("tempdir");
    let cfg_path = dir.path().join("haproxy.cfg");
    std::fs::write(&cfg_path, cfg("alcyon_probe_abnsz", "abnsz@", "ok")).expect("write cfg");
    let out = Command::new(bin()).args(["-c", "-f", cfg_path.to_str().unwrap()]).output().expect("run -c");
    assert!(out.status.success(), "row L2: expected rc=0, got {:?}\n{}", out.status.code(), String::from_utf8_lossy(&out.stderr));
}
