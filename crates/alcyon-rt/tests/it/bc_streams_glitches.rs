// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
//! `bc_settings_streams_limit` and `bc_glitches`: the backend connection's stream limit and
//! glitch count, read on a forwarded request (HTTP/1.1 backend) and absent on a local reply.
//!
//! Every expected value was measured on HAProxy 3.5-dev11 (the oracle). Set
//! `T281_ORACLE=/path/to/haproxy` to run these tests against HAProxy: they all pass.

use crate::common;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

struct Alcyon(Child, std::path::PathBuf);

impl Drop for Alcyon {
    fn drop(&mut self) {
        common::stop(&mut self.0);
        let _ = std::fs::remove_dir_all(&self.1);
    }
}

fn bin() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

/// A keep-alive server on `bind`: answers every request of every connection with a 2-byte 200.
fn backend(bind: &str) -> SocketAddr {
    let l = TcpListener::bind(bind).unwrap();
    let addr = l.local_addr().unwrap();
    std::thread::spawn(move || {
        for c in l.incoming() {
            let Ok(mut c) = c else { continue };
            std::thread::spawn(move || {
                let _ = c.set_read_timeout(Some(Duration::from_secs(5)));
                let (mut pending, mut b) = (Vec::new(), [0u8; 4096]);
                loop {
                    while let Some(end) = pending.windows(4).position(|w| w == b"\r\n\r\n") {
                        pending.drain(..end + 4);
                        if c.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok").is_err() {
                            return;
                        }
                    }
                    match c.read(&mut b) {
                        Ok(0) | Err(_) => return,
                        Ok(n) => pending.extend_from_slice(&b[..n]),
                    }
                }
            });
        }
    });
    addr
}

fn start(tag: &str, cfg: &str, addrs: &[SocketAddr]) -> Alcyon {
    let dir = std::env::temp_dir().join(format!("bc-streams-glitches-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("c.cfg");
    std::fs::write(&path, cfg).unwrap();
    let child = Command::new(bin())
        .arg("-f")
        .arg(&path)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn");
    let alcyon = Alcyon(child, dir);
    for a in addrs {
        assert!(common::wait_listening(*a), "proxy did not listen on {a}");
    }
    alcyon
}

/// One GET / on a fresh connection; the raw answer.
fn get(addr: SocketAddr, path: &str) -> String {
    let mut s = TcpStream::connect_timeout(&addr, Duration::from_secs(2)).expect("connect");
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    s.write_all(format!("GET {path} HTTP/1.1\r\nHost: a\r\n\r\n").as_bytes()).unwrap();
    let mut out = Vec::new();
    let mut b = [0u8; 4096];
    loop {
        match s.read(&mut b) {
            Ok(0) => break,
            Ok(n) => out.extend_from_slice(&b[..n]),
            Err(_) => break,
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn header(answer: &str, name: &str) -> Option<String> {
    let head = answer.split("\r\n\r\n").next().unwrap_or("");
    head.lines()
        .find_map(|l| l.split_once(':').filter(|(n, _)| n.eq_ignore_ascii_case(name)).map(|(_, v)| v.trim().to_string()))
}

fn config(fe: SocketAddr, be: SocketAddr, fe_opts: &str) -> String {
    format!(
        "global\n  nbthread 1\ndefaults\n  mode http\n  timeout connect 1s\n  timeout client 5s\n  timeout server 5s\n\
         frontend fe\n  bind {fe}\n{fe_opts}\n  default_backend be\n\
         backend be\n  server s1 {be}\n"
    )
}

#[test]
fn v1_forwarded_request_reports_stream_limit_and_glitches() {
    let fe = common::reserve_addr();
    let be = backend("127.0.0.1:0");
    let cfg = config(fe, be, "  http-response set-header x-bc-streams \"%[bc_settings_streams_limit]\"\n  http-response set-header x-bc-glitches \"%[bc_glitches]\"\n");
    let _p = start("v1", &cfg, &[fe]);
    let answer = get(fe, "/");
    assert_eq!(header(&answer, "x-bc-streams").as_deref(), Some("1"), "{answer:?}");
    assert_eq!(header(&answer, "x-bc-glitches").as_deref(), Some("0"), "{answer:?}");
}

#[test]
fn v2_local_reply_has_no_backend_connection() {
    // The oracle refuses both fetches in `http-request return` (they need the server), so
    // the local reply is answered by `http-request return` and the fetches are read by
    // `http-response` rules: for the local reply there is no backend connection, so both
    // are absent (no header); for a forwarded request both are present.
    let fe = common::reserve_addr();
    let be = backend("127.0.0.1:0");
    let cfg = config(fe, be, "  http-request return status 200 if { path /local }\n  http-response set-header x-bc-streams \"%[bc_settings_streams_limit]\"\n  http-response set-header x-bc-glitches \"%[bc_glitches]\"\n");
    let _p = start("v2", &cfg, &[fe]);
    let local = get(fe, "/local");
    assert_eq!(header(&local, "x-bc-streams"), None, "{local:?}");
    assert_eq!(header(&local, "x-bc-glitches"), None, "{local:?}");
    let forwarded = get(fe, "/");
    assert_eq!(header(&forwarded, "x-bc-streams").as_deref(), Some("1"), "{forwarded:?}");
    assert_eq!(header(&forwarded, "x-bc-glitches").as_deref(), Some("0"), "{forwarded:?}");
}

#[test]
fn v3_acl_comparisons_work_on_both_fetches() {
    let fe = common::reserve_addr();
    let be = backend("127.0.0.1:0");
    let cfg = config(fe, be, "  http-response set-header x-acl 1 if { bc_settings_streams_limit eq 1 }\n  http-response set-header x-acl 1 if { bc_glitches eq 0 }\n");
    let _p = start("v3", &cfg, &[fe]);
    let answer = get(fe, "/");
    assert_eq!(header(&answer, "x-acl").as_deref(), Some("1"), "{answer:?}");
}

fn check_config(tag: &str, fe_opts: &str) -> (Option<i32>, String) {
    let fe = common::reserve_addr();
    let cfg = config(fe, SocketAddr::from(([127, 0, 0, 1], 1)), fe_opts);
    let dir = std::env::temp_dir().join(format!("bc-streams-glitches-check-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("c.cfg");
    std::fs::write(&path, cfg).unwrap();
    let out = Command::new(bin()).arg("-c").arg("-f").arg(&path).output().expect("proxy -c");
    let _ = std::fs::remove_dir_all(&dir);
    (
        out.status.code(),
        format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr)),
    )
}

#[test]
fn l1_streams_limit_loads() {
    let (code, text) = check_config("l1", "  http-response set-header x-v \"%[bc_settings_streams_limit]\"\n");
    assert_eq!(code, Some(0), "{text}");
}

#[test]
fn l2_glitches_loads() {
    let (code, text) = check_config("l2", "  http-response set-header x-v \"%[bc_glitches]\"\n");
    assert_eq!(code, Some(0), "{text}");
}

#[test]
fn l3_glitches_takes_no_arguments() {
    let (code, text) = check_config("l3", "  http-response set-header x-v \"%[bc_glitches(1)]\"\n");
    assert_eq!(code, Some(1), "{text}");
    assert!(text.contains("bc_glitches"), "{text}");
}

#[test]
fn l4_streams_limit_takes_no_arguments() {
    let (code, text) = check_config("l4", "  http-response set-header x-v \"%[bc_settings_streams_limit(1)]\"\n");
    assert_eq!(code, Some(1), "{text}");
    assert!(text.contains("bc_settings_streams_limit"), "{text}");
}
