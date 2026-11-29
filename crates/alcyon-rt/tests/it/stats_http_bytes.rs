// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! `show stat` `reqbin`, `reqbout`, `resbin`, `resbout` (T664) on FRONTEND, BACKEND, server
//! and `option socket-stats` listener rows, in CSV, `typed` and `json`, and their reset by
//! `clear counters all` (not by plain `clear counters`).
//!
//! The four count `HAProxy`'s HTX sizes as the stream connectors move them
//! (`stream_process_counters`): `reqbin`/`resbin` are `bin`/`bout`; `reqbout` is the request
//! after the `http-request` rules of the frontend and the backend, 0 when no server got it;
//! `resbout` the response after the `http-response` rules, a reply the proxy made counted
//! twice (`http_ana.c` credits it when built, the mux again when sent). `mode tcp` counts
//! wire bytes on both sides.
//!
//! Every expected value was measured on the 3.5-dev11 oracle
//! (`/var/tmp/qwen-next-eval/oracle/haproxy`, 2026-11-29). Set `T281_ORACLE=/path/to/haproxy`
//! to run the oracle's test against `HAProxy`: it passes. The per-thread test is Alcyon-only
//! (`tune.alcyon.counters` is not a `HAProxy` keyword).
//!
//! Per request (HTX size = 21 + start line parts + every kept header's name and value + body;
//! no `Connection` header):
//!
//! | request | `bin` | `reqbout` | `bout` | `resbout` |
//! |---|---|---|---|---|
//! | `GET /proxy` | 43 | 43 + 15 (`x-add`) + 7 (`x-be`) = 65 | 51 | 51 + 10 (`x-res`) = 61 |
//! | `POST /post`, 5-byte body | 63 | 85 | 51 | 61 |
//! | `GET /drop` + `X-Drop: 12345678` | 56 | 56 + 22 - 14 = 64 | 51 | 61 |
//! | `/a`, `/b` kept alive | 39 + 39 | 61 + 61 | 51 + 51 | 61 + 61 |
//! | `GET /proxy HTTP/1.0` (sent with `connection: keep-alive`, not counted) | 43 | 65 | 51 | 61 |
//! | `GARBAGE` (400 from the mux, no stream) | 0 | 0 | 0 | 0 |
//! | `GET /conn`, a rule sets `Connection: close` (counted: 10 + 5) | 42 | 42 + 22 + 15 = 79 | 51 | 61 |
//! | `GET /deny` (403) | 42 | 0 | 0 | 2 x 192 = 384 |
//! | `GET /redir` (302) | 43 | 0 | 0 | 2 x 83 = 166 |
//! | `GET /local` (`return`) | 43 | 0 | 0 | 2 x 73 = 146 |
//! | `GET /rdeny` (`http-response deny`, 502) | 43 | 65 | 51 | 2 x 209 = 418 |
//! | `GET /dead` (refused, 503) | 42 | 0 | 0 | 2 x 217 = 434 |
//! | `mode tcp`, 49 bytes | 49 | 49 | 59 | 59 |

use crate::common;

use std::collections::BTreeMap;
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

/// A keep-alive server: every complete request (head and `Content-Length` body) gets
/// `200` with `ok`, with `Connection: close` (and a close) when the request asked for it.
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

struct Proxy {
    child: std::process::Child,
    sock: PathBuf,
    cfg: PathBuf,
    http: u16,
    tcp: u16,
}

impl Drop for Proxy {
    fn drop(&mut self) {
        common::stop(&mut self.child);
        let _ = std::fs::remove_file(&self.sock);
        let _ = std::fs::remove_file(&self.cfg);
    }
}

/// The measured configuration: a frontend with a listener row, generated replies and
/// header edits in both directions, a backend that edits too, a backend whose server
/// refuses, and a `mode tcp` proxy. `global` is extra `global` lines (Alcyon only).
fn start(global: &str) -> Proxy {
    let (http, tcp, dead) = (common::reserve_port(), common::reserve_port(), common::reserve_port());
    let srv = backend();
    let dir = std::env::temp_dir();
    let id = format!("alcyon_stats_http_bytes_{}_{}", std::process::id(), std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos());
    let sock = dir.join(format!("{id}.sock"));
    let cfg = dir.join(format!("{id}.cfg"));
    std::fs::write(
        &cfg,
        format!(
            "global\n  thread-groups 1\n{global}  stats socket {} level admin\n\
             defaults\n  mode http\n  timeout connect 2s\n  timeout client 5s\n  timeout server 5s\n\
             frontend f_http\n  bind 127.0.0.1:{http} name l1\n  option socket-stats\n\
             \x20 http-request deny if {{ path /deny }}\n\
             \x20 http-request redirect location /x if {{ path /redir }}\n\
             \x20 http-request return status 200 content-type text/plain string ok if {{ path /local }}\n\
             \x20 http-request set-header x-add 1234567890\n\
             \x20 http-request del-header x-drop\n\
             \x20 http-request set-header Connection close if {{ path /conn }}\n\
             \x20 http-request set-var(txn.p) path\n\
             \x20 http-response deny if {{ var(txn.p) -m str /rdeny }}\n\
             \x20 http-response set-header x-res 12345\n\
             \x20 use_backend be_dead if {{ path /dead }}\n\
             \x20 default_backend be_http\n\
             backend be_http\n  http-request set-header x-be abc\n  server s1 127.0.0.1:{srv}\n\
             backend be_dead\n  retries 0\n  server sd 127.0.0.1:{dead}\n\
             listen l_tcp\n  mode tcp\n  bind 127.0.0.1:{tcp}\n  server st1 127.0.0.1:{srv}\n",
            sock.display()
        ),
    )
    .expect("write config");
    let child = Command::new(bin()).arg("-db").arg("-f").arg(&cfg).stdout(Stdio::null()).stderr(Stdio::null()).spawn().expect("spawn proxy");
    let p = Proxy { child, sock, cfg, http, tcp };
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

fn get(path: &str, extra: &str) -> Vec<u8> {
    format!("GET {path} HTTP/1.1\r\nHost: h\r\n{extra}Connection: close\r\n\r\n").into_bytes()
}

/// The requests of the module's table.
fn traffic(p: &Proxy) {
    for (req, want) in [
        (get("/proxy", ""), "HTTP/1.1 200"),
        (b"POST /post HTTP/1.1\r\nHost: h\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello".to_vec(), "HTTP/1.1 200"),
        (get("/drop", "X-Drop: 12345678\r\n"), "HTTP/1.1 200"),
        ([b"GET /a HTTP/1.1\r\nHost: h\r\n\r\n".to_vec(), get("/b", "")].concat(), "HTTP/1.1 200"),
        (b"GET /proxy HTTP/1.0\r\nHost: h\r\n\r\n".to_vec(), "HTTP/1.1 200"),
        (b"GARBAGE\r\n\r\n".to_vec(), "HTTP/1.1 400"),
        (get("/conn", ""), "HTTP/1.1 200"),
        (get("/deny", ""), "HTTP/1.1 403"),
        (get("/redir", ""), "HTTP/1.1 302"),
        (get("/local", ""), "HTTP/1.1 200"),
        (get("/rdeny", ""), "HTTP/1.1 502"),
        (get("/dead", ""), "HTTP/1.1 503"),
    ] {
        let got = send(p.http, &req);
        assert!(got.starts_with(want), "{:?}: {got:?}", String::from_utf8_lossy(&req));
    }
    let got = send(p.tcp, &get("/tcp", ""));
    assert!(got.starts_with("HTTP/1.1 200"), "tcp: {got:?}");
}

fn cli(p: &Proxy, cmd: &str) -> String {
    let mut c = UnixStream::connect(&p.sock).expect("connect cli");
    c.write_all(format!("{cmd}\n").as_bytes()).expect("write");
    let mut out = String::new();
    c.read_to_string(&mut out).expect("read");
    out
}

type Rows = BTreeMap<(String, String), BTreeMap<String, String>>;

/// `show stat` CSV, `(pxname, svname)` to its fields.
fn csv(p: &Proxy) -> Rows {
    let out = cli(p, "show stat");
    let mut lines = out.lines();
    let header: Vec<&str> = lines.next().expect("header").trim_start_matches("# ").split(',').collect();
    let mut res = Rows::new();
    for l in lines.filter(|l| !l.is_empty()) {
        let f: Vec<&str> = l.split(',').collect();
        res.insert((f[0].to_string(), f[1].to_string()), header.iter().zip(&f).map(|(h, v)| (h.to_string(), v.to_string())).collect());
    }
    res
}

const COLS: [&str; 6] = ["bin", "bout", "reqbin", "reqbout", "resbin", "resbout"];

/// The rows and their six byte columns, as the oracle printed them.
const WANT: [(&str, &str, [u64; 6]); 9] = [
    ("f_http", "FRONTEND", [538, 408, 538, 545, 408, 1975]),
    ("f_http", "l1", [538, 408, 538, 545, 408, 1975]),
    ("be_http", "s1", [368, 408, 368, 545, 408, 845]),
    ("be_http", "BACKEND", [368, 408, 368, 545, 408, 845]),
    ("be_dead", "sd", [42, 0, 42, 0, 0, 434]),
    ("be_dead", "BACKEND", [42, 0, 42, 0, 0, 434]),
    ("l_tcp", "FRONTEND", [49, 59, 49, 49, 59, 59]),
    ("l_tcp", "st1", [49, 59, 49, 49, 59, 59]),
    ("l_tcp", "BACKEND", [49, 59, 49, 49, 59, 59]),
];

fn check_csv(rows: &Rows, zero: bool, what: &str) {
    for (px, sv, want) in WANT {
        let r = rows.get(&(px.to_string(), sv.to_string())).unwrap_or_else(|| panic!("{what}: no row {px}/{sv}"));
        let got: Vec<String> = COLS.iter().map(|c| r.get(*c).cloned().unwrap_or_default()).collect();
        let want: Vec<String> = want.iter().map(|v| if zero { "0".into() } else { v.to_string() }).collect();
        assert_eq!(got, want, "{what}: {px}/{sv} {COLS:?}");
    }
}

/// `show stat typed`: each row's four columns, found by the row's type, `iid` and `sid` as
/// the CSV names them.
fn check_typed(p: &Proxy, rows: &Rows) {
    let out = cli(p, "show stat typed");
    for (px, sv, want) in WANT {
        let r = &rows[&(px.to_string(), sv.to_string())];
        let obj = ["F", "B", "S", "L"][r["type"].parse::<usize>().expect("type")];
        let prefix = format!("{obj}.{}.{}.", r["iid"], r["sid"]);
        for (name, v) in COLS[2..].iter().zip(&want[2..]) {
            let line = out
                .lines()
                .find(|l| l.starts_with(&prefix) && l.contains(&format!(".{name}.")))
                .unwrap_or_else(|| panic!("typed: no {name} for {px}/{sv} ({prefix})"));
            assert!(line.ends_with(&format!(":MCPP:u64:{v}")), "typed {px}/{sv}: {line}");
        }
    }
}

/// `show stat json`: each row's four columns, by `objType`, `proxyId` and `id`.
fn check_json(p: &Proxy, rows: &Rows) {
    let out = cli(p, "show stat json");
    let doc: serde_json::Value = serde_json::from_str(&out).expect("json");
    let fields: Vec<&serde_json::Value> = doc.as_array().expect("array").iter().flat_map(|row| row.as_array().expect("row")).collect();
    for (px, sv, want) in WANT {
        let r = &rows[&(px.to_string(), sv.to_string())];
        let obj = ["Frontend", "Backend", "Server", "Listener"][r["type"].parse::<usize>().expect("type")];
        let (iid, sid): (u64, u64) = (r["iid"].parse().expect("iid"), r["sid"].parse().expect("sid"));
        for (name, v) in COLS[2..].iter().zip(&want[2..]) {
            let f = fields
                .iter()
                .find(|f| f["objType"] == obj && f["proxyId"] == iid && f["id"] == sid && f["field"]["name"] == *name)
                .unwrap_or_else(|| panic!("json: no {name} for {px}/{sv}"));
            assert_eq!(f["value"]["value"], *v, "json {px}/{sv} {name}: {f}");
            assert_eq!(f["value"]["type"], "u64", "json {px}/{sv} {name}: {f}");
            assert_eq!(f["tags"]["nature"], "Counter", "json {px}/{sv} {name}: {f}");
        }
    }
}

fn scenario(global: &str) {
    let p = start(global);
    traffic(&p);
    // The stream ends (and is counted) after the client has its answer.
    thread::sleep(Duration::from_millis(200));
    let rows = csv(&p);
    check_csv(&rows, false, "after the traffic");
    check_typed(&p, &rows);
    check_json(&p, &rows);
    assert!(cli(&p, "clear counters").trim().is_empty(), "clear counters");
    check_csv(&csv(&p), false, "after clear counters");
    assert!(cli(&p, "clear counters all").trim().is_empty(), "clear counters all");
    check_csv(&csv(&p), true, "after clear counters all");
    // Counting starts again from zero.
    assert!(send(p.http, &get("/proxy", "")).starts_with("HTTP/1.1 200"));
    thread::sleep(Duration::from_millis(200));
    let rows = csv(&p);
    for row in [("f_http", "FRONTEND"), ("f_http", "l1"), ("be_http", "s1"), ("be_http", "BACKEND")] {
        let r = &rows[&(row.0.to_string(), row.1.to_string())];
        let got: Vec<&str> = COLS.iter().map(|c| r[*c].as_str()).collect();
        assert_eq!(got, ["43", "51", "43", "65", "51", "61"], "{row:?} recounts from zero");
    }
}

#[test]
fn byte_columns_by_direction_on_every_row() {
    scenario("");
}

/// `tune.alcyon.counters per-thread`: the same numbers from the threads' own rows, two
/// workers.
#[test]
fn byte_columns_by_direction_on_per_thread_rows() {
    if std::env::var("T281_ORACLE").is_ok() {
        return;
    }
    scenario("  nbthread 2\n  tune.alcyon.counters per-thread\n");
}
