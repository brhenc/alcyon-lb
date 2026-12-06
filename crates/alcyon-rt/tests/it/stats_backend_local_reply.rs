// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! `show stat` counters on the BACKEND row when the backend's own rules answer the request.
//!
//! When a backend's `http-request` rules reply themselves (`return`, `redirect`, `auth`,
//! `deny`) or the backend's `stats uri` serves the page, HAProxy counts that request on the
//! BACKEND row: `stot`, `req_tot`, the `hrsp_*` class, `bin`, `bout` and the four
//! `reqbin`/`reqbout`/`resbin`/`resbout` columns, and `dreq` for a deny. No server is used,
//! so the server row (`b/s`) stays 0. A frontend's own rules (or the frontend's stats page)
//! answer before `default_backend` assigns a backend, so the BACKEND row stays 0 for those.
//!
//! Every expected value was measured on the 3.5-dev11 oracle
//! (`/var/tmp/qwen-next-eval/oracle/haproxy`, 2026-11-29). Set
//! `T281_ORACLE=/path/to/haproxy` to run against HAProxy instead of Alcyon.

use crate::common;
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

fn bin() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

/// A tiny HTTP server that answers `200 OK` with body `ok`, to be used as the backend's
/// single server. Only R9 actually reaches it; the others never do.
fn backend() -> u16 {
    let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind backend listener");
    let port = listener.local_addr().unwrap().port();
    thread::spawn(move || {
        for stream in listener.incoming() {
            if let Ok(mut stream) = stream {
                let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
                let mut buf = Vec::new();
                while buf.len() < 1024 {
                    match stream.read(&mut buf) {
                        Ok(0) => break,
                        Ok(_) => {}
                        Err(_) => break,
                    }
                    if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                }
                let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
                let _ = stream.flush();
            }
        }
    });
    port
}

struct Proxy {
    child: std::process::Child,
    sock: PathBuf,
    cfg: PathBuf,
    http: u16,
}

impl Drop for Proxy {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_file(&self.sock);
        let _ = std::fs::remove_file(&self.cfg);
    }
}

fn start(be_rules: &str, fe_rules: &str) -> Proxy {
    let http = common::reserve_port();
    let srv = backend();
    let dir = std::env::temp_dir();
    let id = format!(
        "alcyon_be_{}_{}",
        std::process::id(),
        SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos()
    );
    let sock = dir.join(format!("{id}.sock"));
    let cfg = dir.join(format!("{id}.cfg"));
    let fe = fe_rules.lines().map(|l| format!("  {l}")).collect::<Vec<_>>().join("\n");
    let be = be_rules.lines().map(|l| format!("  {l}")).collect::<Vec<_>>().join("\n");
    let text = format!(
        "global\n\
         \tthread-groups 1\n\
         \tstats socket {} level admin\n\
         defaults\n\
         \tmode http\n\
         \ttimeout client 3s\n\
         \ttimeout server 3s\n\
         \ttimeout connect 1s\n\
         frontend f\n\
         \tbind 127.0.0.1:{}\n{}\n\
         \tdefault_backend b\n\
         backend b\n{}\n\
         \tserver s 127.0.0.1:{}\n",
        sock.display(),
        http,
        fe,
        be,
        srv
    );
    std::fs::write(&cfg, text).expect("write config");
    let child = Command::new(bin())
        .arg("-db")
        .arg("-f")
        .arg(&cfg)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn proxy");
    let p = Proxy { child, sock, cfg, http };
    let deadline = Instant::now() + Duration::from_secs(10);
    while TcpStream::connect(("127.0.0.1", p.http)).is_err() || !p.sock.exists() {
        assert!(Instant::now() < deadline, "the proxy never listened");
        thread::sleep(Duration::from_millis(20));
    }
    p
}

fn send(port: u16, req: &[u8]) -> String {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).expect("connect");
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .expect("read timeout");
    stream.write_all(req).expect("write request");
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).expect("read response");
    String::from_utf8_lossy(&buf).into_owned()
}

fn cli(p: &Proxy, cmd: &str) -> String {
    let mut stream = UnixStream::connect(&p.sock).expect("connect stats socket");
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("read timeout");
    stream.write_all(cmd.as_bytes()).expect("send command");
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).expect("read stat");
    String::from_utf8_lossy(&buf).into_owned()
}

type Rows = BTreeMap<(String, String), BTreeMap<String, String>>;

fn csv(p: &Proxy) -> Rows {
    let text = cli(p, "show stat\n");
    let mut rows = BTreeMap::new();
    let mut lines = text.lines();
    let Some(header) = lines.next() else {
        panic!("no header in show stat output");
    };
    let header: Vec<String> = header.split(',').map(|h| h.trim().to_string()).collect();
    for line in lines {
        let fields: Vec<String> = line.split(',').map(|f| f.trim().to_string()).collect();
        if fields.len() != header.len() {
            continue;
        }
        let name = fields[0].clone();
        let sv = fields[1].clone();
        let mut row = BTreeMap::new();
        for (h, f) in header.iter().zip(fields.iter()) {
            row.insert(h.clone(), f.clone());
        }
        rows.insert((name, sv), row);
    }
    rows
}

fn v(row: &BTreeMap<String, String>, col: &str) -> u64 {
    row.get(col)
        .map(|s| s.parse::<u64>().unwrap_or(0))
        .unwrap_or(0)
}

const BYTE_COLS: [&str; 6] = ["bin", "bout", "reqbin", "reqbout", "resbin", "resbout"];
const ALL_COLS: [&str; 13] = [
    "stot",
    "req_tot",
    "hrsp_2xx",
    "hrsp_3xx",
    "hrsp_4xx",
    "hrsp_5xx",
    "dreq",
    "bin",
    "bout",
    "reqbin",
    "reqbout",
    "resbin",
    "resbout",
];

fn be_row(rows: &Rows) -> &BTreeMap<String, String> {
    &rows[&("b".to_string(), "BACKEND".to_string())]
}
fn fe_row(rows: &Rows) -> &BTreeMap<String, String> {
    &rows[&("f".to_string(), "FRONTEND".to_string())]
}
fn srv_row(rows: &Rows) -> &BTreeMap<String, String> {
    &rows[&("b".to_string(), "s".to_string())]
}

/// The backend's own rules answered: the BACKEND row is counted (stot/req_tot, the matching
/// `hrsp_*` class, `dreq` for a deny) and its byte columns equal the frontend's (same stream).
fn assert_backend_counted(rows: &Rows, hrsp: &str, dreq: u64, label: &str) {
    let be = be_row(rows);
    let fe = fe_row(rows);
    assert_eq!(v(be, "stot"), 1, "{label} backend stot");
    assert_eq!(v(be, "req_tot"), 1, "{label} backend req_tot");
    assert_eq!(v(be, hrsp), 1, "{label} backend {hrsp}");
    assert_eq!(v(be, "dreq"), dreq, "{label} backend dreq");
    for col in BYTE_COLS {
        assert_eq!(v(be, col), v(fe, col), "{label} backend {} == frontend {}", col, col);
    }
}

/// No backend was assigned: the BACKEND row is all zero.
fn assert_backend_zero(rows: &Rows, label: &str) {
    let be = be_row(rows);
    for col in ALL_COLS {
        assert_eq!(v(be, col), 0, "{label} backend {}", col);
    }
}

fn assert_server_zero(rows: &Rows, label: &str) {
    let srv = srv_row(rows);
    for col in ALL_COLS {
        assert_eq!(v(srv, col), 0, "{label} server {}", col);
    }
}

/// The request was routed to the server: the server row is counted, matching the backend.
fn assert_server_counted(rows: &Rows, label: &str) {
    let srv = srv_row(rows);
    let be = be_row(rows);
    assert_eq!(v(srv, "stot"), 1, "{label} server stot");
    assert_eq!(v(srv, "req_tot"), 1, "{label} server req_tot");
    assert_eq!(v(srv, "hrsp_2xx"), 1, "{label} server hrsp_2xx");
    for col in BYTE_COLS {
        assert_eq!(v(srv, col), v(be, col), "{label} server {} == backend {}", col, col);
    }
}

const REQUEST: &[u8] = b"GET /r HTTP/1.1\r\nhost: x\r\nconnection: close\r\n\r\n";

fn run_case(status: &str, be_rules: &str, fe_rules: &str) -> Rows {
    let p = start(be_rules, fe_rules);
    let resp = send(p.http, REQUEST);
    assert_eq!(
        resp.lines().next().unwrap_or(""),
        status,
        "unexpected status line"
    );
    thread::sleep(Duration::from_millis(300));
    csv(&p)
}

#[test]
fn r1_backend_return() {
    let rows = run_case(
        "HTTP/1.1 200 OK",
        "http-request return status 200 content-type text/plain string hello if { path /r }",
        "",
    );
    assert_backend_counted(&rows, "hrsp_2xx", 0, "r1");
    assert_server_zero(&rows, "r1");
}

#[test]
fn r2_backend_redirect() {
    let rows = run_case("HTTP/1.1 302 Found", "http-request redirect location /x if { path /r }", "");
    assert_backend_counted(&rows, "hrsp_3xx", 0, "r2");
    assert_server_zero(&rows, "r2");
}

#[test]
fn r3_backend_auth() {
    let rows = run_case("HTTP/1.1 401 Unauthorized", "http-request auth if { path /r }", "");
    assert_backend_counted(&rows, "hrsp_4xx", 0, "r3");
    assert_server_zero(&rows, "r3");
}

#[test]
fn r4_backend_deny() {
    let rows = run_case("HTTP/1.1 403 Forbidden", "http-request deny if { path /r }", "");
    assert_backend_counted(&rows, "hrsp_4xx", 1, "r4");
    assert_server_zero(&rows, "r4");
}

#[test]
fn r5_backend_stats_page() {
    let rows = run_case(
        "HTTP/1.1 200 OK",
        "stats enable\nstats uri /r",
        "",
    );
    assert_backend_counted(&rows, "hrsp_2xx", 0, "r5");
    assert_server_zero(&rows, "r5");
}

#[test]
fn r6_frontend_return() {
    let rows = run_case("HTTP/1.1 200 OK", "", "http-request return status 200 if { path /r }");
    assert_backend_zero(&rows, "r6");
    assert_server_zero(&rows, "r6");
}

#[test]
fn r7_frontend_redirect() {
    let rows = run_case("HTTP/1.1 302 Found", "", "http-request redirect location /x if { path /r }");
    assert_backend_zero(&rows, "r7");
    assert_server_zero(&rows, "r7");
}

#[test]
fn r8_frontend_deny() {
    let rows = run_case("HTTP/1.1 403 Forbidden", "", "http-request deny if { path /r }");
    assert_backend_zero(&rows, "r8");
    assert_server_zero(&rows, "r8");
}

#[test]
fn r9_routed() {
    let rows = run_case("HTTP/1.1 200 OK", "", "");
    assert_backend_counted(&rows, "hrsp_2xx", 0, "r9");
    assert_server_counted(&rows, "r9");
}
