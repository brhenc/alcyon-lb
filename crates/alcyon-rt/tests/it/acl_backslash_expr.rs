// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! An ACL sample expression containing a backslash (`regsub(:\d+$,,)`) loads and evaluates,
//! in a named ACL and in an inline `{ ... }` condition, as `HAProxy` (3.5-dev8-885761-29)
//! does: `parse_acl_expr` reads the fetch, converters and patterns with `sample_parse_expr`,
//! and `\d` is not a special escape in a config line, so the expression reaches the parser
//! verbatim.
//!
//! Every expected value was measured on the oracle (2026-12-08). Set
//! `T281_ORACLE=/path/to/haproxy` to run these tests against `HAProxy`: they all pass there.

use crate::common;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};
use tempfile::NamedTempFile;

const MAP: &str = "example.org https://www.example.org\nsubdomain.example.org https://www.subdomain.example.org\n";

/// The binary under test: the oracle when `T281_ORACLE` is set.
fn bin() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

fn map_file() -> NamedTempFile {
    let mut f = NamedTempFile::new().expect("map tmp");
    f.write_all(MAP.as_bytes()).expect("write map");
    f
}

fn cfg_file(contents: &str) -> NamedTempFile {
    let mut f = NamedTempFile::new().expect("cfg tmp");
    f.write_all(contents.as_bytes()).expect("write cfg");
    f
}

/// Rows L1-L4: the four load checks, as `HAProxy` answers them (exit 0).
#[test]
fn load_checks_accept_backslash_regsub_in_acls() {
    let map = map_file();
    let map = map.path().to_string_lossy().into_owned();
    let rules = [
        format!("http-request redirect prefix /x if {{ hdr(Host),regsub(:\\d+$,,),map_str({map}) -m found }}"),
        format!("acl a hdr(Host),regsub(:\\d+$,,),map_str({map}) -m found"),
        format!("acl a hdr(Host),regsub(:\\d+$,,) -m found"),
        format!("http-request set-var(txn.x) str(1) if {{ hdr(Host),regsub(:\\d+$,,),map_str({map}) -m found }}"),
    ];
    let mut wrong = Vec::new();
    for rule in rules {
        let tail = if rule.starts_with("acl ") {
            format!("  {rule}\n  default_backend b\nbackend b\n  server s 127.0.0.1:1\n")
        } else {
            format!("  {rule}\n  default_backend b\nbackend b\n  server s 127.0.0.1:1\n")
        };
        let cfg = format!(
            "defaults\n  mode http\n  timeout connect 1s\n  timeout client 1s\n  timeout server 1s\nfrontend f\n  bind 127.0.0.1:1\n{tail}"
        );
        let f = cfg_file(&cfg);
        let out = Command::new(bin()).arg("-c").arg("-f").arg(f.path()).output().expect("run");
        if !out.status.success() {
            wrong.push(format!("{rule}: exit {:?}, stderr={:?}", out.status.code(), String::from_utf8_lossy(&out.stderr)));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// Spawn the proxy with `cfg`; returns the child and everything it logged.
fn spawn(cfg: &str) -> (std::process::Child, SocketAddr) {
    let fe = common::reserve_addr();
    let cfg = cfg.replace("@FE@", &fe.to_string());
    let f = cfg_file(&cfg);
    let mut child = Command::new(bin())
        .arg("-f")
        .arg(f.path())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn");
    let deadline = Instant::now() + Duration::from_secs(5);
    while !common::wait_listening(fe) {
        if Instant::now() >= deadline {
            common::stop(&mut child);
            panic!("proxy never listened on {fe}");
        }
        if matches!(child.try_wait(), Ok(Some(_))) {
            panic!("proxy exited at startup");
        }
        thread::sleep(Duration::from_millis(10));
    }
    // Keep the temp file alive by leaking it into the child's lifetime: the child holds the
    // path, so the file must exist while it runs.
    std::mem::forget(f);
    (child, fe)
}

fn get(fe: SocketAddr, host: &str) -> String {
    let mut s = TcpStream::connect(fe).expect("connect");
    s.set_read_timeout(Some(Duration::from_secs(5))).expect("timeout");
    write!(s, "GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n").expect("send");
    let mut out = String::new();
    let _ = s.read_to_string(&mut out);
    out
}

/// Rows V1-V3: the inline ACL with `regsub(:\d+$,,)` strips the port and matches `map_str`.
#[test]
fn inline_acl_strips_port_and_matches_map() {
    let map = map_file();
    let map = map.path().to_string_lossy().into_owned();
    let cfg = format!(
        "global\n  nbthread 1\ndefaults\n  mode http\n  timeout connect 1s\n  timeout client 1s\n  timeout server 1s\n\
         frontend fe\n  bind @FE@\n  \
         acl has_host hdr(Host),lower,regsub(:\\d+$,,),map_str({map}) -m found\n  \
         http-request redirect prefix %[req.hdr(Host),lower,regsub(:\\d+$,,),map_str({map})] code 301 if {{ hdr(Host),lower,regsub(:\\d+$,,),map_str({map}) -m found }}\n  \
         http-request set-header x-named 1 if has_host\n  \
         http-request return status 200 hdr x-named %[req.hdr(x-named)]\n"
    );
    let (mut child, fe) = spawn(&cfg);
    let v1 = get(fe, "example.org:8443");
    let v2 = get(fe, "subdomain.example.org");
    let v3 = get(fe, "other.example.org:8443");
    common::stop(&mut child);
    let location = |r: &str| {
        r.lines()
            .find_map(|l| l.to_ascii_lowercase().strip_prefix("location:").map(|v| v.trim().to_string()))
            .unwrap_or_default()
    };
    assert!(v1.starts_with("HTTP/1.1 301"), "V1: {v1:?}");
    assert_eq!(location(&v1), "https://www.example.org/", "V1: {v1:?}");
    assert!(v2.starts_with("HTTP/1.1 301"), "V2: {v2:?}");
    assert_eq!(location(&v2), "https://www.subdomain.example.org/", "V2: {v2:?}");
    assert!(v3.starts_with("HTTP/1.1 200"), "V3: {v3:?}");
    assert!(!location(&v3).contains("example.org"), "V3: {v3:?}");
}

/// Row V4: the named ACL evaluates identically at runtime.
#[test]
fn named_acl_evaluates_at_runtime() {
    let map = map_file();
    let map = map.path().to_string_lossy().into_owned();
    let cfg = format!(
        "global\n  nbthread 1\ndefaults\n  mode http\n  timeout connect 1s\n  timeout client 1s\n  timeout server 1s\n\
         frontend fe\n  bind @FE@\n  \
         acl has_host hdr(Host),lower,regsub(:\\d+$,,),map_str({map}) -m found\n  \
         http-request return status 200 hdr x-matched 1 if has_host\n  \
         http-request return status 200 hdr x-matched 0\n"
    );
    let (mut child, fe) = spawn(&cfg);
    let v1 = get(fe, "example.org:8443");
    let v2 = get(fe, "other.org:8443");
    common::stop(&mut child);
    let matched = |r: &str| {
        r.lines()
            .find_map(|l| {
                let l = l.to_ascii_lowercase();
                l.strip_prefix("x-matched:").map(|v| v.trim().to_string())
            })
            .unwrap_or_default()
    };
    assert_eq!(matched(&v1), "1", "V4 example.org:8443: {v1:?}");
    assert_eq!(matched(&v2), "0", "V4 other.org:8443: {v2:?}");
}
