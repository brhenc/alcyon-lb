// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! `show stat` `intercepted` (T674): the HTTP requests the frontend answered itself
//! instead of passing them to a backend -- an `http-request return`, `redirect` or
//! `auth`, a `monitor-uri` hit, and the stats page. A backend's rules never count
//! (the stream's backend is then not the frontend).
//!
//! Every expected value was measured on the 3.5-dev11 oracle
//! (`/var/tmp/qwen-next-eval/oracle/haproxy`, 2026-11-29):
//!
//! | #   | frontend rule                                  | backend rule                             | status | `intercepted` |
//! |-----|------------------------------------------------|------------------------------------------|--------|---------------|
//! | I1  | `http-request return status 200 if { path /r }`|                                        | 200    | 1             |
//! | I2  | `http-request redirect location /x if { path /r }`|                                       | 302    | 1             |
//! | I3  | `http-request auth if { path /r }`             |                                        | 401    | 1             |
//! | I4  | `monitor-uri /r`                              |                                        | 200    | 1             |
//! | I5  | `stats enable`, `stats uri /r`                |                                        | 200    | 1             |
//! | I6  | `http-request deny if { path /r }`             |                                        | 403    | 0             |
//! | I7  | `timeout tarpit 1ms`, `http-request tarpit if { path /r }`|                                  | 500    | 0             |
//! | I8  |                                              | `http-request redirect location /x if { path /r }`| 302    | 0             |
//! | I9  |                                              | `stats enable`, `stats uri /r`           | 200    | 0             |
//! | I10 |                                              | `http-request auth if { path /r }`       | 401    | 0             |
//! | I11 | `http-response return status 200`             |                                        | 200    | 0             |
//! | I12 |                                              |                                        | 200    | 0             |
//! | I13 | I1's rule, 3 requests on fresh connections     |                                        | 200    | 3             |
//! | I14 | I1's rule, `clear counters all`               |                                        |        | 0             |
//! | I15 | `stats http-request auth`                     |                                        | 401    | 1             |
//!
//! Set `T281_ORACLE=/path/to/haproxy` to run the same tests against `HAProxy`: they pass.

use crate::common;

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

/// The binary under test: alcyon, or the oracle when `T281_ORACLE` is set.
fn bin() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

struct Proxy {
    child: std::process::Child,
    sock: PathBuf,
    cfg: PathBuf,
    http: u16,
    srv: u16,
}

impl Drop for Proxy {
    fn drop(&mut self) {
        common::stop(&mut self.child);
        let _ = std::fs::remove_file(&self.sock);
        let _ = std::fs::remove_file(&self.cfg);
    }
}

/// A keep-alive server answering 200 with `ok`, closing when the request asked for it.
fn backend() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind backend");
    let port = listener.local_addr().expect("addr").port();
    thread::spawn(move || {
        for mut c in listener.incoming().flatten() {
            thread::spawn(move || {
                c.set_read_timeout(Some(Duration::from_secs(10))).ok();
                let mut buf = Vec::new();
                let mut chunk = [0u8; 4096];
                loop {
                    while let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        let head = String::from_utf8_lossy(&buf[..p]).to_ascii_lowercase();
                        let len = head.lines().find_map(|l| l.strip_prefix("content-length:")).map_or(0, |v| v.trim().parse().unwrap_or(0));
                        if buf.len() < p + 4 + len {
                            break;
                        }
                        buf.drain(..p + 4 + len);
                        if head.contains("connection: close") {
                            let _ = c.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
                            return;
                        }
                        let _ = c.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
                    }
                    match c.read(&mut chunk) {
                        Ok(0) | Err(_) => return,
                        Ok(n) => buf.extend_from_slice(&chunk[..n]),
                    }
                }
            });
        }
    });
    port
}

/// The task's configuration: a frontend, its rules, a backend, its rules.
fn start(fe_rules: &str, be_rules: &str) -> Proxy {
    let (http, dead) = (common::reserve_port(), common::reserve_port());
    let srv = backend();
    let dir = std::env::temp_dir();
    let id = format!("alcyon_stats_intercepted_{}_{}", std::process::id(), std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos());
    let sock = dir.join(format!("{id}.sock"));
    let cfg = dir.join(format!("{id}.cfg"));
    std::fs::write(
        &cfg,
        format!(
            "global\n  thread-groups 1\n  stats socket {} level admin\n\
             defaults\n  mode http\n  timeout client 3s\n  timeout server 3s\n  timeout connect 1s\n\
             frontend f\n  bind 127.0.0.1:{http}\n{fe_rules}  default_backend b\n\
             backend b\n{be_rules}  server s 127.0.0.1:{srv}\n",
            sock.display()
        ),
    )
    .expect("write config");
    let child = Command::new(bin()).arg("-db").arg("-f").arg(&cfg).stdout(Stdio::null()).stderr(Stdio::null()).spawn().expect("spawn proxy");
    let p = Proxy { child, sock, cfg, http, srv };
    let deadline = Instant::now() + Duration::from_secs(10);
    while TcpStream::connect(("127.0.0.1", p.http)).is_err() || !p.sock.exists() {
        assert!(Instant::now() < deadline, "the proxy never listened");
        thread::sleep(Duration::from_millis(20));
    }
    p
}

/// Sends `req` on a new connection and reads until the proxy closes; returns the status
/// line of the first answer.
fn send(port: u16, req: &[u8]) -> String {
    let mut s = TcpStream::connect(("127.0.0.1", port)).expect("connect");
    s.set_read_timeout(Some(Duration::from_secs(8))).ok();
    s.write_all(req).expect("write");
    let mut out = Vec::new();
    let _ = s.read_to_end(&mut out);
    String::from_utf8_lossy(&out).lines().next().unwrap_or("").to_string()
}

const REQ: &[u8] = b"GET /r HTTP/1.1\r\nhost: x\r\nconnection: close\r\n\r\n";

fn cli(p: &Proxy, cmd: &str) -> String {
    let mut c = UnixStream::connect(&p.sock).expect("connect cli");
    c.write_all(format!("{cmd}\n").as_bytes()).expect("write");
    let mut out = String::new();
    c.read_to_string(&mut out).expect("read");
    out
}

fn intercepted(p: &Proxy) -> Option<String> {
    let out = cli(p, "show stat");
    let mut lines = out.lines();
    let header = lines.next().expect("header").trim_start_matches("# ").split(',').collect::<Vec<_>>();
    let col = header.iter().position(|h| *h == "intercepted").expect("intercepted column");
    for l in lines.filter(|l| !l.is_empty()) {
        let f: Vec<&str> = l.split(',').collect();
        if f[0] == "f" && f[1] == "FRONTEND" {
            return Some(f.get(col).copied().unwrap_or("").to_string());
        }
    }
    None
}

/// One row: start, send, check the status and `intercepted`.
fn row(p: &Proxy, status: &str, want: &str, what: &str) {
    let got = send(p.http, REQ);
    assert!(got.starts_with(status), "{what}: status {got:?}, want {status}");
    thread::sleep(Duration::from_millis(200));
    let got = intercepted(p).expect("frontend row");
    assert_eq!(got, want, "{what}: intercepted");
}

/// I1-I12: one request, the row's expected status and `intercepted` count.
fn one_request(fe_rules: &str, be_rules: &str, status: &str, want: &str, what: &str) {
    let p = start(fe_rules, be_rules);
    row(&p, status, want, what);
}

#[test]
fn i1_return_counts() {
    one_request("    http-request return status 200 if { path /r }\n", "", "HTTP/1.1 200", "1", "I1");
}

#[test]
fn i2_redirect_counts() {
    one_request("    http-request redirect location /x if { path /r }\n", "", "HTTP/1.1 302", "1", "I2");
}

#[test]
fn i3_auth_counts() {
    one_request("    http-request auth if { path /r }\n", "", "HTTP/1.1 401", "1", "I3");
}

#[test]
fn i4_monitor_uri_counts() {
    one_request("    monitor-uri /r\n", "", "HTTP/1.1 200", "1", "I4");
}

#[test]
fn i5_stats_page_counts() {
    one_request("    stats enable\n    stats uri /r\n", "", "HTTP/1.1 200", "1", "I5");
}

#[test]
fn i6_deny_does_not_count() {
    one_request("    http-request deny if { path /r }\n", "", "HTTP/1.1 403", "0", "I6");
}

#[test]
fn i7_tarpit_does_not_count() {
    one_request("    timeout tarpit 1ms\n    http-request tarpit if { path /r }\n", "", "HTTP/1.1 500", "0", "I7");
}

#[test]
fn i8_backend_redirect_does_not_count() {
    one_request("", "    http-request redirect location /x if { path /r }\n", "HTTP/1.1 302", "0", "I8");
}

#[test]
fn i9_backend_stats_page_does_not_count() {
    one_request("", "    stats enable\n    stats uri /r\n", "HTTP/1.1 200", "0", "I9");
}

#[test]
fn i10_backend_auth_does_not_count() {
    one_request("", "    http-request auth if { path /r }\n", "HTTP/1.1 401", "0", "I10");
}

#[test]
fn i11_http_response_return_does_not_count() {
    one_request("    http-response return status 200\n", "", "HTTP/1.1 200", "0", "I11");
}

#[test]
fn i12_plain_proxy_does_not_count() {
    one_request("", "", "HTTP/1.1 200", "0", "I12");
}

#[test]
fn i13_counts_every_request() {
    let p = start("    http-request return status 200 if { path /r }\n", "");
    for _ in 0..3 {
        let got = send(p.http, REQ);
        assert!(got.starts_with("HTTP/1.1 200"), "I13: status {got:?}");
    }
    thread::sleep(Duration::from_millis(200));
    let got = intercepted(&p).expect("frontend row");
    assert_eq!(got, "3", "I13: intercepted");
}

#[test]
fn i14_clear_counters_all_resets() {
    let p = start("    http-request return status 200 if { path /r }\n", "");
    let got = send(p.http, REQ);
    assert!(got.starts_with("HTTP/1.1 200"), "I14: status {got:?}");
    thread::sleep(Duration::from_millis(200));
    let got = intercepted(&p).expect("frontend row");
    assert_eq!(got, "1", "I14: intercepted before clear");
    assert!(cli(&p, "clear counters all").trim().is_empty(), "clear counters all");
    let got = intercepted(&p).expect("frontend row");
    assert_eq!(got, "0", "I14: intercepted after clear");
}

#[test]
fn i15_stats_http_request_auth_counts() {
    // A frontend's `stats http-request auth` answers the stats request itself (401). Like
    // `http-request auth`, HAProxy runs it through `http_action_auth`, which counts it as
    // intercepted (measured 1 on the oracle).
    one_request("    stats enable\n    stats uri /r\n    stats http-request auth\n", "", "HTTP/1.1 401", "1", "I15");
}
