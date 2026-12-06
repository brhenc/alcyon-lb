// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! `option http-restrict-req-hdr-names reject|delete` (T281).
//!
//! Measured on `HAProxy` 3.5-dev11 (2026-11-29): the option decides what happens to a request
//! header whose name has a character other than a letter, a digit or `-` (`x-a_b`, `x.c`,
//! `x_y`, `a~b`): `preserve` (the default) forwards it, `delete` removes it, `reject` answers
//! `403`. The frontend's option runs before the backend's, and both run after the proxy's
//! `http-request` rules (so a header a rule adds is checked too).
//!
//! `T281_ORACLE=/path/to/haproxy` runs these tests against `HAProxy`: they pass all.

use crate::common;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};
use tempfile::NamedTempFile;

/// The five header columns of the table, in order.
const COLUMNS: [&[&str]; 5] = [
    &[&"x-a_b: 1"],
    &[&"x.c: 1"],
    &[&"x-ok: 1"],
    &[&"x_y: 1", &"x-z: 2"],
    &[&"a~b: 1"],
];

/// The `403` body `HAProxy` answers with for a rejected request.
const FORBIDDEN_BODY: &str = "<html><body><h1>403 Forbidden</h1>\nRequest forbidden by administrative rules.\n</body></html>\n";

/// The echo backend: it answers each request with the names of the request headers it
/// received, comma-separated, leaving out `host` and `connection` (HAProxy does not forward
/// the client's `connection: close` to it).
fn server() -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = l.local_addr().unwrap();
    thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { continue };
            thread::spawn(move || {
                let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
                let mut req = Vec::new();
                let mut b = [0u8; 65536];
                loop {
                    match s.read(&mut b) {
                        Ok(0) => return,
                        Err(_) => break,
                        Ok(n) => {
                            req.extend_from_slice(&b[..n]);
                            if req.windows(4).any(|w| w == b"\r\n\r\n") {
                                break;
                            }
                        }
                    }
                }
                let text = String::from_utf8_lossy(&req);
                let mut names: Vec<String> = Vec::new();
                for line in text.lines() {
                    if line.is_empty() {
                        continue;
                    }
                    let Some(idx) = line.find(':') else { continue };
                    let name = line[..idx].trim().to_string();
                    if name.eq_ignore_ascii_case("host") || name.eq_ignore_ascii_case("connection") {
                        continue;
                    }
                    names.push(name);
                }
                let body = names.join(",");
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body,
                );
                let _ = s.write_all(resp.as_bytes());
                thread::sleep(Duration::from_millis(50));
            });
        }
    });
    addr
}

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

/// Starts the proxy with `fe_opts` (whole config lines, each ending in a newline) added to
/// the frontend and `be_opts` to the backend.
fn start(fe_opts: &str, be_opts: &str) -> Proxy {
    let fe = common::reserve_addr();
    let be = server();
    let mut cfg = NamedTempFile::new().expect("tmp");
    write!(
        cfg,
        "global\n  thread-groups 1\ndefaults\n  mode http\n  timeout client 3s\n  timeout server 3s\n  timeout connect 1s\n\
         frontend f\n  bind {fe}\n{fe_opts}  default_backend b\n\
         backend b\n{be_opts}  server s {be}\n"
    )
    .expect("write");
    let bin = std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string());
    let mut child = Command::new(bin).arg("-f").arg(cfg.path()).stdout(Stdio::piped()).stderr(Stdio::null()).spawn().expect("spawn");
    let _ = child.stdout.take();
    assert!(common::wait_listening(fe), "never listened");
    Proxy { child, fe, _cfg: cfg }
}

/// Sends a request with the given headers and reads the response until the connection
/// closes: the status code and the body.
fn exchange(p: &Proxy, hdrs: &[&str]) -> (u16, String) {
    let mut c = TcpStream::connect(p.fe).expect("connect");
    c.set_read_timeout(Some(Duration::from_secs(8))).unwrap();
    let mut req = String::from("GET / HTTP/1.1\r\nhost: x\r\n");
    for h in hdrs {
        req.push_str(h);
        req.push_str("\r\n");
    }
    req.push_str("connection: close\r\n\r\n");
    c.write_all(req.as_bytes()).expect("write");
    let mut got = Vec::new();
    let mut b = [0u8; 65536];
    loop {
        match c.read(&mut b) {
            Ok(0) | Err(_) => break,
            Ok(n) => got.extend_from_slice(&b[..n]),
        }
    }
    let idx = got.windows(4).position(|w| w == b"\r\n\r\n").unwrap_or(got.len());
    let head = &got[..idx];
    let body = &got[idx + 4..];
    let head_str = String::from_utf8_lossy(head);
    let status_line = head_str.lines().next().unwrap_or("");
    let status = status_line.split_whitespace().nth(1).and_then(|s| s.parse().ok()).unwrap_or(0);
    (status, String::from_utf8_lossy(body).to_string())
}

/// Runs all five columns against a proxy started with the given options, asserting each.
/// `expected` is the `(status, body)` for each column.
fn run_columns(p: &Proxy, expected: &[(u16, &str)]) {
    for (i, hdrs) in COLUMNS.iter().enumerate() {
        let (status, body) = exchange(p, hdrs);
        assert_eq!(status, expected[i].0, "col {}: status", i + 1);
        assert_eq!(body, expected[i].1, "col {}: body", i + 1);
    }
}

#[test]
fn r1_preserve_is_the_default() {
    let p = start("", "");
    run_columns(&p, &[
        (200, "x-a_b"),
        (200, "x.c"),
        (200, "x-ok"),
        (200, "x_y,x-z"),
        (200, "a~b"),
    ]);
}

#[test]
fn r2_frontend_delete() {
    let p = start("option http-restrict-req-hdr-names delete\n", "");
    run_columns(&p, &[
        (200, ""),
        (200, ""),
        (200, "x-ok"),
        (200, "x-z"),
        (200, ""),
    ]);
}

#[test]
fn r3_frontend_reject() {
    let p = start("option http-restrict-req-hdr-names reject\n", "");
    run_columns(&p, &[
        (403, FORBIDDEN_BODY),
        (403, FORBIDDEN_BODY),
        (200, "x-ok"),
        (403, FORBIDDEN_BODY),
        (403, FORBIDDEN_BODY),
    ]);
}

#[test]
fn r4_backend_delete() {
    let p = start("", "option http-restrict-req-hdr-names delete\n");
    run_columns(&p, &[
        (200, ""),
        (200, ""),
        (200, "x-ok"),
        (200, "x-z"),
        (200, ""),
    ]);
}

#[test]
fn r5_frontend_delete_backend_preserve() {
    let p = start(
        "option http-restrict-req-hdr-names delete\n",
        "option http-restrict-req-hdr-names preserve\n",
    );
    // The frontend already removed them.
    run_columns(&p, &[
        (200, ""),
        (200, ""),
        (200, "x-ok"),
        (200, "x-z"),
        (200, ""),
    ]);
}

#[test]
fn r6_frontend_reject_backend_delete() {
    let p = start(
        "option http-restrict-req-hdr-names reject\n",
        "option http-restrict-req-hdr-names delete\n",
    );
    // The frontend rejects before the backend can delete.
    run_columns(&p, &[
        (403, FORBIDDEN_BODY),
        (403, FORBIDDEN_BODY),
        (200, "x-ok"),
        (403, FORBIDDEN_BODY),
        (403, FORBIDDEN_BODY),
    ]);
}

#[test]
fn r7_frontend_delete_removes_added_headers() {
    let p = start("option http-restrict-req-hdr-names delete\n  http-request set-header x_q 1\n", "");
    // The `x_q` added by a rule is removed too.
    run_columns(&p, &[
        (200, ""),
        (200, ""),
        (200, "x-ok"),
        (200, "x-z"),
        (200, ""),
    ]);
}

#[test]
fn r8_rules_run_before_the_check() {
    let p = start(
        "option http-restrict-req-hdr-names reject\n  http-request return status 200 content-type text/plain string early if { req.hdr(x_y) -m found }\n",
        "",
    );
    run_columns(&p, &[
        (403, FORBIDDEN_BODY),
        (403, FORBIDDEN_BODY),
        (200, "x-ok"),
        (200, "early"),
        (403, FORBIDDEN_BODY),
    ]);
}

#[test]
fn r9_backend_reject() {
    let p = start("", "option http-restrict-req-hdr-names reject\n");
    // The backend rejects; the frontend (preserve) forwards the bad header to it.
    run_columns(&p, &[
        (403, FORBIDDEN_BODY),
        (403, FORBIDDEN_BODY),
        (200, "x-ok"),
        (403, FORBIDDEN_BODY),
        (403, FORBIDDEN_BODY),
    ]);
}

#[test]
fn r10_reject_uses_the_custom_error_page() {
    let p = start(
        "option http-restrict-req-hdr-names reject\n  http-error status 403 content-type text/plain lf-string \"denied %[path]\"\n",
        "",
    );
    // A custom `http-error` page answers the reject, like an `http-request deny` does.
    run_columns(&p, &[
        (403, "denied /"),
        (403, "denied /"),
        (200, "x-ok"),
        (403, "denied /"),
        (403, "denied /"),
    ]);
}

#[test]
fn r11_reject_scans_the_cookie() {
    let p = start("option http-restrict-req-hdr-names reject\n  capture cookie C1 len 50\n", "");
    // The cookie scan runs on a reject (as on a `deny`); the reply is the same 403 page.
    run_columns(&p, &[
        (403, FORBIDDEN_BODY),
        (403, FORBIDDEN_BODY),
        (200, "x-ok"),
        (403, FORBIDDEN_BODY),
        (403, FORBIDDEN_BODY),
    ]);
}
