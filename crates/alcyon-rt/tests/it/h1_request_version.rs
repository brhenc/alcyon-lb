// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
//
// HTTP/1 request version: only `HTTP/1.0` and `HTTP/1.1` are accepted by
// default (`h1_process_req_vsn`, since 3.5-dev12); `option
// accept-unsafe-violations-in-http-request` keeps the relaxed behaviour
// (any `HTTP/d.d`, any other non-empty version token, and a bare
// HTTP/0.9 `GET` line). Responses are unchanged: any `HTTP/d.d` is fine.
//
// Measured on the 3.6-dev1 oracle (2026-12-21) with
// `http-request return status 200` in the frontend, one connection per row.
// The same tests run against the oracle when `T281_ORACLE` is set.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream, SocketAddr};
use std::process::Stdio;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::Duration;

use crate::common::{reserve_port, wait_listening, Alcyon};

static RUN: AtomicUsize = AtomicUsize::new(0);

fn bin() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

fn start(with_option: bool, backend: Option<SocketAddr>) -> (u16, Alcyon) {
    let port = reserve_port();
    let option = if with_option {
        "  option accept-unsafe-violations-in-http-request\n"
    } else {
        ""
    };
    // With a backend the rule forwards; without one the `return` answers.
    let (rule, tail) = match backend {
        Some(b) => ("", format!("  default_backend b\nbackend b\n  server s 127.0.0.1:{}\n", b.port())),
        None => ("  http-request return status 200\n", String::new()),
    };
    let cfg = format!(
        "global\n  thread-groups 1\n\
         defaults\n  mode http\n  timeout connect 1s\n  timeout client 2s\n  timeout server 2s\n\
         frontend f\n  bind 127.0.0.1:{port}\n{option}{rule}{tail}",
        option = option,
    );
    let run_id = RUN.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!("alcyon_h1ver_{}_{}.cfg", std::process::id(), run_id));
    std::fs::write(&path, cfg).expect("write config");
    let child = crate::common::alcyon_command(bin())
        .arg("-f")
        .arg(&path)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map(Alcyon)
        .expect("spawn proxy");
    let addr = SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, port));
    assert!(wait_listening(addr), "the daemon never listened on {port} (with_option={with_option})");
    let _ = std::fs::remove_file(&path);
    (port, child)
}

/// Sends `req` on one connection and returns the status code of the
/// answer's status line.
fn status_of(port: u16, req: &[u8]) -> u16 {
    let mut client = TcpStream::connect(("127.0.0.1", port)).expect("connect");
    client.set_read_timeout(Some(Duration::from_secs(3))).ok();
    client.write_all(req).expect("send");
    client.flush().ok();
    let mut head = Vec::new();
    let mut buf = [0u8; 4096];
    while !head.windows(4).any(|w| w == b"\r\n\r\n") {
        match client.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => head.extend_from_slice(&buf[..n]),
        }
    }
    let text = String::from_utf8_lossy(&head);
    text.lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or_else(|| panic!("no status line in response head: {text:?}"))
}

fn version_req(version: &[u8]) -> Vec<u8> {
    let mut req = b"GET / ".to_vec();
    req.extend_from_slice(version);
    req.extend_from_slice(b"\r\nHost: x\r\n\r\n");
    req
}

fn check_version(version: &[u8], with_option: bool, want: u16) {
    let (port, _child) = start(with_option, None);
    let got = status_of(port, &version_req(version));
    assert_eq!(got, want, "version {:?} with_option={with_option}: status {got}, want {want}",
        String::from_utf8_lossy(version));
}

#[test]
fn v1_v2_valid_versions() {
    check_version(b"HTTP/1.0", false, 200);
    check_version(b"HTTP/1.1", false, 200);
}

#[test]
fn v3_v8_other_versions_are_400_without_the_option() {
    for v in [b"HTTP/1.2".as_slice(), b"HTTP/1.9", b"HTTP/2.0", b"HTTP/3.0", b"HTTP/0.9", b"HTTP/9.9"] {
        check_version(v, false, 400);
    }
}

#[test]
fn v9_long_version_is_400_without_the_option() {
    check_version(b"HTTP/1.10", false, 400);
}

#[test]
fn relaxed_versions_with_the_option() {
    for v in [b"HTTP/1.2".as_slice(), b"HTTP/2.0", b"HTTP/0.9", b"HTTP/1.10", b"FOO/1.1"] {
        check_version(v, true, 200);
    }
}

#[test]
fn bare_http09_line() {
    // `GET /\r\n`: no version at all. With the option it is an HTTP/0.9
    // request, converted to HTTP/1.0; without it, a 400.
    let (port, _child) = start(false, None);
    assert_eq!(status_of(port, b"GET /\r\nHost: x\r\n\r\n"), 400, "bare line without the option");
    let (port, _child) = start(true, None);
    assert_eq!(status_of(port, b"GET /\r\nHost: x\r\n\r\n"), 200, "bare line with the option");
}

#[test]
fn response_version_12_stays_accepted() {
    // `h1_process_res_vsn` is unchanged: a server answering `HTTP/1.2`
    // is forwarded, not refused.
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind backend");
    let addr = listener.local_addr().expect("backend addr");
    thread::spawn(move || {
        for mut c in listener.incoming().flatten() {
            let _ = c.set_read_timeout(Some(Duration::from_secs(3)));
            let mut buf = [0u8; 4096];
            let _ = c.read(&mut buf);
            let _ = c.write_all(b"HTTP/1.2 200 OK\r\ncontent-length: 2\r\n\r\nok");
        }
    });
    let (port, _child) = start(false, Some(addr));
    let mut client = TcpStream::connect(("127.0.0.1", port)).expect("connect");
    client.set_read_timeout(Some(Duration::from_secs(3))).ok();
    client.write_all(b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n").expect("send");
    let mut resp = Vec::new();
    let mut buf = [0u8; 4096];
    while let Ok(n) = client.read(&mut buf) {
        if n == 0 {
            break;
        }
        resp.extend_from_slice(&buf[..n]);
    }
    let text = String::from_utf8_lossy(&resp);
    // Accepted either way: the oracle rewrites the version to HTTP/1.1,
    // Alcyon forwards HTTP/1.2 as received.
    assert!(text.starts_with("HTTP/1.1 200") || text.starts_with("HTTP/1.2 200"),
        "server HTTP/1.2 answer refused: {text:?}");
    assert!(text.ends_with("ok"), "body missing: {text:?}");
}
