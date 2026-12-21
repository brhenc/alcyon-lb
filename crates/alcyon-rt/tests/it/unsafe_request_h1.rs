// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE for terms.
//
// `option accept-unsafe-violations-in-http-request` on a frontend makes the proxy accept and
// forward several malformed HTTP/1 requests that it otherwise answers with `400`. This module
// checks each relaxed row (U1-U8) and its no-option counterpart (N1-N7), with one test per
// row. The backend records the raw head (up to and including the blank line) of every request
// and answers `200` with that head (up to the blank line) as its body.
//
// The same tests run against the HAProxy oracle when `T281_ORACLE=/path/to/haproxy` is set: it
// passes all rows. The oracle is the judge.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream, SocketAddr};
use std::process::Stdio;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use crate::common::{reserve_port, wait_listening, Alcyon};

static RUN: AtomicUsize = AtomicUsize::new(0);

fn bin() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

/// A backend that records the raw head (up to and including the blank line) of each request
/// and answers `200` with that head (up to the blank line) as the body.
fn backend() -> (SocketAddr, Arc<Mutex<Vec<Vec<u8>>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind backend");
    let addr = listener.local_addr().expect("backend addr");
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&seen);
    thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut s) = stream else {
                continue;
            };
            let log = Arc::clone(&log);
            thread::spawn(move || {
                let _ = s.set_read_timeout(Some(Duration::from_secs(3)));
                let mut head = Vec::new();
                let mut buf = [0u8; 4096];
                while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                    match s.read(&mut buf) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => head.extend_from_slice(&buf[..n]),
                    }
                }
                {
                    let mut g = log.lock().unwrap();
                    g.push(head.clone());
                }
                let body: &[u8] = match head.windows(4).rposition(|w| w == b"\r\n\r\n") {
                    Some(pos) => &head[..pos],
                    None => head.as_slice(),
                };
                let resp = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", body.len());
                let _ = s.write_all(resp.as_bytes());
                let _ = s.write_all(body);
                let _ = s.flush();
            });
        }
    });
    (addr, seen)
}

struct Case {
    name: &'static str,
    req: &'static [u8],
    status: u16,
    /// Expected raw head the server receives (up to and including the blank line).
    /// `None` means the server must not be contacted at all.
    server_head: Option<&'static [u8]>,
    /// Expected `connection: close` in the client answer (only checked for 200 rows).
    conn_close: Option<bool>,
    /// Whether the frontend carries `option accept-unsafe-violations-in-http-request`.
    with_option: bool,
}

/// Starts the proxy (alcyon, or the oracle when `T281_ORACLE` is set) with the given option
/// state, behind the backend, and returns the frontend port together with the child (which
/// keeps running until it is dropped).
fn start(be: SocketAddr, with_option: bool) -> (u16, Alcyon) {
    let port = reserve_port();
    let option = if with_option {
        "  option accept-unsafe-violations-in-http-request\n"
    } else {
        ""
    };
    let cfg = format!(
        "global\n  thread-groups 1\n\
         defaults\n  mode http\n  timeout client 2s\n  timeout server 2s\n  timeout connect 1s\n\
         frontend f\n  bind 127.0.0.1:{port}\n{option}  default_backend b\n\
         backend b\n  server s 127.0.0.1:{bport}\n",
        option = option,
        bport = be.port(),
    );
    let run_id = RUN.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!("alcyon_unsaferq_{}_{}.cfg", std::process::id(), run_id));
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
    assert!(
        wait_listening(addr),
        "the daemon never listened on {port} (with_option={with_option})"
    );
    let _ = std::fs::remove_file(&path);
    (port, child)
}

/// Sends `c.req` to the proxy and checks the status, the server-received head and (for 200
/// rows) the `connection: close` marker. Returns a list of human-readable mismatches (empty on
/// success).
fn run_case(c: &Case) -> Vec<String> {
    let (be_addr, seen) = backend();
    let (port, _child) = start(be_addr, c.with_option);

    let mut wrong = Vec::new();
    let mut client = match TcpStream::connect(("127.0.0.1", port)) {
        Ok(s) => s,
        Err(e) => return vec![format!("connect: {e}")],
    };
    let _ = client.set_read_timeout(Some(Duration::from_secs(3)));
    let _ = client.write_all(c.req);
    let _ = client.flush();

    let mut resp_head = Vec::new();
    let mut buf = [0u8; 4096];
    while !resp_head.windows(4).any(|w| w == b"\r\n\r\n") {
        match client.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => resp_head.extend_from_slice(&buf[..n]),
        }
    }
    let text = String::from_utf8_lossy(&resp_head);

    let status = text.lines().next().and_then(|l| l.split_whitespace().nth(1)).and_then(|s| s.parse::<u16>().ok());
    if let Some(w) = status {
        if w != c.status {
            wrong.push(format!("{}: status {w}, want {}", c.name, c.status));
        }
    } else {
        wrong.push(format!("{}: no status line in response head: {:?}", c.name, resp_head));
    }
    if c.status == 200 {
        let has_conn_close = text.to_lowercase().contains("connection: close");
        if let Some(want) = c.conn_close {
            if has_conn_close != want {
                wrong.push(format!("{}: connection:close {has_conn_close}, want {want}", c.name));
            }
        }
    }
    let got_head = seen.lock().unwrap().first().cloned();
    match (c.server_head, &got_head) {
        (None, None) => {}
        (None, Some(h)) => wrong.push(format!("{}: server got head {:?}, expected none", c.name, h)),
        (Some(want), None) => wrong.push(format!("{}: server got no head, expected {:?}", c.name, want)),
        (Some(want), Some(g)) => {
            if g.as_slice() != want {
                wrong.push(format!("{}: server head {:?} != {:?}", c.name, g, want));
            }
        }
    }
    wrong
}

/// Runs one row and fails with its mismatches.
fn check(c: &Case) {
    let wrong = run_case(c);
    assert!(wrong.is_empty(), "{} failed:\n{}", c.name, wrong.join("\n"));
}

#[test]
fn u1() {
    check(&Case {
        name: "U1",
        req: b"GET /a\xe9 HTTP/1.1\r\nhost: x\r\n\r\n",
        status: 200,
        server_head: Some(b"GET /a\xe9 HTTP/1.1\r\nhost: x\r\n\r\n"),
        conn_close: Some(false),
        with_option: true,
    });
}

#[test]
fn u2() {
    check(&Case {
        name: "U2",
        req: b"GET / HTTP/1.1\r\nhost: x\r\na(b: 1\r\nx-ok: 2\r\n\r\n",
        status: 200,
        server_head: Some(b"GET / HTTP/1.1\r\nhost: x\r\nx-ok: 2\r\n\r\n"),
        conn_close: Some(false),
        with_option: true,
    });
}

#[test]
fn u3() {
    check(&Case {
        name: "U3",
        req: b"GET / HTTP/1.1\r\nhost: x\r\na b: 1\r\n\r\n",
        status: 200,
        server_head: Some(b"GET / HTTP/1.1\r\nhost: x\r\n\r\n"),
        conn_close: Some(false),
        with_option: true,
    });
}

#[test]
fn u4() {
    check(&Case {
        name: "U4",
        req: b"GET / HTTP/1.1\r\nhost: x\r\nx: a\0b\r\n\r\n",
        status: 200,
        server_head: Some(b"GET / HTTP/1.1\r\nhost: x\r\nx: a\0b\r\n\r\n"),
        conn_close: Some(false),
        with_option: true,
    });
}

#[test]
fn u5() {
    check(&Case {
        name: "U5",
        req: b"GET / HTTP/1.10\r\nhost: x\r\n\r\n",
        status: 200,
        server_head: Some(b"GET / HTTP/1.10\r\nhost: x\r\nconnection: keep-alive\r\n\r\n"),
        conn_close: Some(true),
        with_option: true,
    });
}

#[test]
fn u6() {
    check(&Case {
        name: "U6",
        req: b"GET / FOO\r\nhost: x\r\n\r\n",
        status: 200,
        server_head: Some(b"GET / FOO\r\nhost: x\r\nconnection: keep-alive\r\n\r\n"),
        conn_close: Some(true),
        with_option: true,
    });
}

#[test]
fn u7() {
    check(&Case {
        name: "U7",
        req: b"GET / http/1.1\r\nhost: x\r\n\r\n",
        status: 400,
        server_head: None,
        conn_close: None,
        with_option: true,
    });
}

#[test]
fn u8() {
    check(&Case {
        name: "U8",
        req: b"GET / HTTP/1.1\r\nhost: x\r\nx:a: 1\r\n\r\n",
        status: 200,
        server_head: Some(b"GET / HTTP/1.1\r\nhost: x\r\nx: a: 1\r\n\r\n"),
        conn_close: Some(false),
        with_option: true,
    });
}

#[test]
fn n1() {
    check(&Case {
        name: "N1",
        req: b"GET /a\xe9 HTTP/1.1\r\nhost: x\r\n\r\n",
        status: 400,
        server_head: None,
        conn_close: None,
        with_option: false,
    });
}

#[test]
fn n2() {
    check(&Case {
        name: "N2",
        req: b"GET / HTTP/1.1\r\nhost: x\r\na(b: 1\r\nx-ok: 2\r\n\r\n",
        status: 400,
        server_head: None,
        conn_close: None,
        with_option: false,
    });
}

#[test]
fn n3() {
    check(&Case {
        name: "N3",
        req: b"GET / HTTP/1.1\r\nhost: x\r\na b: 1\r\n\r\n",
        status: 400,
        server_head: None,
        conn_close: None,
        with_option: false,
    });
}

#[test]
fn n4() {
    check(&Case {
        name: "N4",
        req: b"GET / HTTP/1.1\r\nhost: x\r\nx: a\0b\r\n\r\n",
        status: 400,
        server_head: None,
        conn_close: None,
        with_option: false,
    });
}

#[test]
fn n5() {
    check(&Case {
        name: "N5",
        req: b"GET / HTTP/1.10\r\nhost: x\r\n\r\n",
        status: 400,
        server_head: None,
        conn_close: None,
        with_option: false,
    });
}

#[test]
fn n6() {
    check(&Case {
        name: "N6",
        req: b"GET / FOO\r\nhost: x\r\n\r\n",
        status: 400,
        server_head: None,
        conn_close: None,
        with_option: false,
    });
}

#[test]
fn n7() {
    // Since 3.5-dev12 only `HTTP/1.0` and `HTTP/1.1` are valid request
    // versions by default; `HTTP/2.0` is a 400 without the option.
    check(&Case {
        name: "N7",
        req: b"GET / HTTP/2.0\r\nhost: x\r\n\r\n",
        status: 400,
        server_head: None,
        conn_close: None,
        with_option: false,
    });
}
