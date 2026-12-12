// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
//! `option forwardfor header <name>` and `option originalto header <name>` (T281).
//!
//! The custom header name replaces the standard `X-Forwarded-For` / `X-Original-To` header; the
//! standard name is no longer sent when a custom one is configured. `if-none` checks for the
//! presence of the *custom* header name (case-insensitively), not `X-Forwarded-For`. The
//! `except <net>` and `if-none` sub-options can appear in any order alongside `header <name>`.
//!
//! Every expected value was measured on `HAProxy 3.5-dev11-ce79f339c`. Set
//! `T281_ORACLE=/path/to/haproxy` to run these tests against `HAProxy`: it passes all.

use crate::common;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::process::{Command, Stdio};
use std::time::Duration;
use tempfile::NamedTempFile;

/// The backend: echoes the request header lines back in the response body, so a test can see
/// exactly which headers were added by the proxy. Answers `200` with `Connection: close`.
fn server() -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = l.local_addr().expect("addr");
    std::thread::spawn(move || {
        for c in l.incoming() {
            let Ok(mut c) = c else { continue };
            std::thread::spawn(move || {
                let mut buf = Vec::new();
                let mut b = [0u8; 65536];
                // Read until the end of the request head.
                while buf.windows(4).all(|w| w != b"\r\n\r\n") {
                    match c.read(&mut b) {
                        Ok(0) => return,
                        Err(_) => return,
                        Ok(n) => buf.extend_from_slice(&b[..n]),
                    }
                }
                let head = String::from_utf8_lossy(&buf);
                let mut lines = Vec::new();
                for line in head.lines() {
                    if line.is_empty() || line.starts_with("GET ") || line.starts_with("POST ") {
                        continue;
                    }
                    if line.contains(':') {
                        lines.push(line.to_string());
                    }
                }
                let body = lines.join("\r\n") + "\r\n";
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = c.write_all(resp.as_bytes());
                let _ = c.flush();
            });
        }
    });
    addr
}

/// The proxy, keeping its config file alive and holding the child process.
#[derive(Debug)]
struct Proxy {
    child: std::process::Child,
    fe: SocketAddr,
    _cfg: NamedTempFile,
}

impl Drop for Proxy {
    fn drop(&mut self) {
        common::stop(&mut self.child);
    }
}

/// Spawns the proxy with the given defaults/frontend/backend option lines. Returns `Ok(Proxy)`
/// when the proxy came up listening, or `Err(stderr)` when it was refused at startup.
fn start(defaults_opts: &str, fe_opts: &str, be_opts: &str) -> Result<Proxy, String> {
    let fe = common::reserve_addr();
    let be = server();
    let mut cfg = NamedTempFile::new().expect("tmp");
    write!(
        cfg,
        "global\n  maxconn 4096\n\
         defaults\n  mode http\n  timeout client 5s\n  timeout connect 1s\n  timeout server 5s\n\
         {defaults_opts}\n\
         frontend f\n  bind {fe}\n{fe_opts}  default_backend be\n\
         backend be\n  server s {be}\n{be_opts}\n"
    )
    .expect("cfg");
    let bin = std::env::var("T281_ORACLE")
        .unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string());
    let mut child = Command::new(bin)
        .arg("-f")
        .arg(cfg.path())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn");
    if !common::wait_listening(fe) {
        // The proxy was refused at startup: read the (now closed) stderr.
        let mut stderr = child.stderr.take().expect("stderr");
        let mut err = Vec::new();
        let _ = stderr.read_to_end(&mut err);
        let _ = child.kill();
        let _ = child.wait();
        return Err(String::from_utf8_lossy(&err).to_string());
    }
    Ok(Proxy { child, fe, _cfg: cfg })
}

/// Sends a request (with optional extra headers) and returns the full response.
fn request(p: &Proxy, extra_headers: &str) -> String {
    let mut s = TcpStream::connect(p.fe).expect("connect");
    s.set_read_timeout(Some(Duration::from_secs(5))).expect("timeout");
    let req = format!(
        "GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n{extra_headers}\r\n"
    );
    s.write_all(req.as_bytes()).expect("send");
    let mut out = Vec::new();
    let mut chunk = [0u8; 65536];
    loop {
        match s.read(&mut chunk) {
            Ok(0) => break,
            Err(_) => break,
            Ok(n) => out.extend_from_slice(&chunk[..n]),
        }
    }
    // Lowercase the body: HAProxy lowercases all header names in the forwarded request while
    // Alcyon preserves the configured case, so comparisons here are case-insensitive.
    String::from_utf8_lossy(&out).to_string().to_lowercase()
}

/// The header lines the backend echoed back (one per line).
fn headers(resp: &str) -> Vec<String> {
    resp.split("\r\n")
        .filter(|l| !l.is_empty() && l.contains(':') && !l.starts_with("HTTP/"))
        .map(|l| l.to_string())
        .collect()
}

/// Whether the echoed headers contain a header whose name equals `name` (case-insensitive) with
/// value `value`.
fn has_hdr(headers: &[String], name: &str, value: &str) -> bool {
    headers.iter().any(|h| {
        let (n, v) = match h.split_once(':') {
            Some((n, v)) => (n.trim(), v.trim()),
            None => return false,
        };
        n.eq_ignore_ascii_case(name) && v == value
    })
}

#[test]
fn f1_forwardfor_custom_header() {
    let p = start(
        "",
        "  option forwardfor header X-Real-IP\n",
        "",
    )
    .expect("config loads");
    let body = request(&p, "");
    assert!(
        body.contains("x-real-ip: 127.0.0.1"),
        "backend should see X-Real-IP: 127.0.0.1, got: {body}"
    );
    assert!(
        !body.contains("x-forwarded-for"),
        "no standard X-Forwarded-For when a custom header is set, got: {body}"
    );
}

#[test]
fn f2_forwardfor_custom_header_if_none() {
    let p = start(
        "",
        "  option forwardfor header X-Real-IP if-none\n",
        "",
    )
    .expect("config loads");
    // No X-Real-IP in the request: the proxy adds it.
    let body = request(&p, "");
    assert!(
        body.contains("x-real-ip: 127.0.0.1"),
        "if-none + absent header: proxy adds X-Real-IP, got: {body}"
    );
    // X-Real-IP already present: if-none checks the custom name, so it is preserved.
    let body = request(&p, "X-Real-IP: 10.0.0.9\r\n");
    assert!(
        body.contains("x-real-ip: 10.0.0.9") && !body.contains("127.0.0.1"),
        "if-none + present custom header: kept, not overwritten/appended, got: {body}"
    );
}

#[test]
fn f3_forwardfor_except_custom_header() {
    let p = start(
        "",
        "  option forwardfor except 127.0.0.0/8 header X-Real-IP\n",
        "",
    )
    .expect("config loads");
    let body = request(&p, "");
    assert!(
        !body.contains("x-real-ip"),
        "client matches except: no X-Real-IP header, got: {body}"
    );
}

#[test]
fn f4_originalto_custom_header() {
    let p = start(
        "",
        "",
        "  option originalto header X-Orig-Dst\n",
    )
    .expect("config loads");
    let body = request(&p, "");
    assert!(
        body.contains("x-orig-dst: 127.0.0.1"),
        "backend should see X-Orig-Dst: 127.0.0.1, got: {body}"
    );
    assert!(
        !body.contains("x-original-to"),
        "no standard X-Original-To when a custom header is set, got: {body}"
    );
}

#[test]
fn f5_originalto_except_custom_header() {
    let p = start(
        "",
        "",
        "  option originalto except 127.0.0.0/8 header X-Orig-Dst\n",
    )
    .expect("config loads");
    let body = request(&p, "");
    assert!(
        !body.contains("x-orig-dst"),
        "destination matches except: no X-Orig-Dst header, got: {body}"
    );
}

#[test]
fn f6_defaults_inheritance_and_override() {
    let fe = common::reserve_addr();
    let fe2 = common::reserve_addr();
    let be = server();
    let mut cfg = NamedTempFile::new().expect("tmp");
    write!(
        cfg,
        "global\n  maxconn 4096\n\
         defaults\n  mode http\n  timeout client 5s\n  timeout connect 1s\n  timeout server 5s\n\
         option forwardfor header X-Def-FF\n  option originalto header X-Def-OT\n\
         frontend f\n  bind {fe}\n  default_backend be\n\
         frontend f2\n  bind {fe2}\n  option forwardfor\n  default_backend be\n\
         backend be\n  server s {be}\n"
    )
    .expect("cfg");
    let bin = std::env::var("T281_ORACLE")
        .unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string());
    let mut child = Command::new(bin)
        .arg("-f")
        .arg(cfg.path())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn");
    assert!(common::wait_listening(fe), "frontend f should listen");
    assert!(common::wait_listening(fe2), "frontend f2 should listen");

    // First frontend inherits the custom headers from defaults.
    let body = request_at(&child, fe, "");
    assert!(
        body.contains("x-def-ff: 127.0.0.1") && body.contains("x-def-ot: 127.0.0.1"),
        "frontend f should inherit X-Def-FF + X-Def-OT, got: {body}"
    );
    assert!(
        !body.contains("x-forwarded-for") && !body.contains("x-original-to"),
        "frontend f should not send standard names, got: {body}"
    );

    // Second frontend sets `option forwardfor` without `header`. The backend inherits the
    // custom name from defaults and drives the header name (as in HAProxy's
    // `http_handle_xff_header`), so the custom name is kept rather than reverted.
    let body = request_at(&child, fe2, "");
    assert!(
        body.contains("x-def-ff: 127.0.0.1") && body.contains("x-def-ot: 127.0.0.1"),
        "frontend f2: backend drives the inherited header name, got: {body}"
    );
    assert!(
        !body.contains("x-forwarded-for") && !body.contains("x-original-to"),
        "frontend f2: standard names not used, got: {body}"
    );

    common::stop(&mut child);
    drop(cfg);
}

#[test]
fn f6_override_reverts_to_standard_name() {
    // The custom header is set on the frontend only; the backend has no forwardfor, so the
    // frontend drives the header name. A second frontend that sets `option forwardfor`
    // without `header` reverts to the standard name.
    let fe = common::reserve_addr();
    let fe2 = common::reserve_addr();
    let be = server();
    let mut cfg = NamedTempFile::new().expect("tmp");
    write!(
        cfg,
        "global\n  maxconn 4096\n\
         defaults\n  mode http\n  timeout client 5s\n  timeout connect 1s\n  timeout server 5s\n\
         frontend f\n  bind {fe}\n  option forwardfor header X-Def-FF\n  option originalto header X-Def-OT\n  default_backend be\n\
         frontend f2\n  bind {fe2}\n  option forwardfor\n  option originalto\n  default_backend be\n\
         backend be\n  server s {be}\n"
    )
    .expect("cfg");
    let bin = std::env::var("T281_ORACLE")
        .unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string());
    let mut child = Command::new(bin)
        .arg("-f")
        .arg(cfg.path())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn");
    assert!(common::wait_listening(fe), "frontend f should listen");
    assert!(common::wait_listening(fe2), "frontend f2 should listen");

    // f: custom header (the frontend drives the name, the backend has none).
    let body = request_at(&child, fe, "");
    assert!(
        body.contains("x-def-ff: 127.0.0.1") && body.contains("x-def-ot: 127.0.0.1"),
        "frontend f should send X-Def-FF + X-Def-OT, got: {body}"
    );
    assert!(
        !body.contains("x-forwarded-for") && !body.contains("x-original-to"),
        "frontend f should not send standard names, got: {body}"
    );

    // f2: override without header -> standard names.
    let body = request_at(&child, fe2, "");
    assert!(
        body.contains("x-forwarded-for: 127.0.0.1") && body.contains("x-original-to: 127.0.0.1"),
        "frontend f2 override: X-Forwarded-For + X-Original-To, got: {body}"
    );
    assert!(
        !body.contains("x-def-ff") && !body.contains("x-def-ot"),
        "frontend f2: custom names not used, got: {body}"
    );

    common::stop(&mut child);
    drop(cfg);
}

/// Sends a request to the given frontend address and returns the full response.
fn request_at(child: &std::process::Child, fe: SocketAddr, extra_headers: &str) -> String {
    let mut s = TcpStream::connect(fe).expect("connect");
    s.set_read_timeout(Some(Duration::from_secs(5))).expect("timeout");
    let req = format!(
        "GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n{extra_headers}\r\n"
    );
    s.write_all(req.as_bytes()).expect("send");
    let mut out = Vec::new();
    let mut chunk = [0u8; 65536];
    loop {
        match s.read(&mut chunk) {
            Ok(0) => break,
            Err(_) => break,
            Ok(n) => out.extend_from_slice(&chunk[..n]),
        }
    }
    // Lowercase the body (see `request`): case-insensitive comparison.
    String::from_utf8_lossy(&out).to_string().to_lowercase()
}

#[test]
fn f7_missing_header_argument_is_refused() {
    // `option forwardfor header` without `<header_name>`.
    let err = start("", "  option forwardfor header\n", "").expect_err("config must be refused");
    assert!(
        err.contains("'option forwardfor header' expects <header_name> as argument."),
        "expected the missing-argument message, got: {err}"
    );
    // `option originalto header` without `<header_name>`.
    let err = start("", "", "  option originalto header\n").expect_err("config must be refused");
    assert!(
        err.contains("'option originalto header' expects <header_name> as argument."),
        "expected the missing-argument message, got: {err}"
    );
}
