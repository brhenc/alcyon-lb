// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
//! `http-check disable-on-404`: a `404` health-check response puts a server in `NOLB`
//! (`L7OKC`), stopping new non-persistent traffic while keeping cookie-persistent traffic
//! on it; a subsequent `2xx` returns the server to `UP` (`L7OK`); a non-404 failure (e.g.
//! `500`) still marks it `DOWN`. Measured on `HAProxy 3.5-dev11-ce79f339c` (rows D1-D6).
//!
//! Backend `be` (`balance roundrobin`, `cookie SRV insert`, `option httpchk GET /health`,
//! `http-check disable-on-404`), servers `s1` (`cookie c1`) and `s2` (`cookie c2`),
//! `check inter 100ms rise 1 fall 2`.
//!
//! Run against `HAProxy` with `T281_ORACLE=/path/to/haproxy`.

use crate::common;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::unix::net::UnixStream;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

const OK: u8 = 0;
const NOT_FOUND: u8 = 1;
const INTERNAL: u8 = 2;

struct Alcyon {
    child: Child,
}

impl Drop for Alcyon {
    fn drop(&mut self) {
        common::stop(&mut self.child);
    }
}

/// An HTTP server that answers every request with the status selected by `mode` and an
/// `X-Server: <name>` header.
fn backend(name: &'static str, mode: Arc<AtomicU8>) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    thread::spawn(move || {
        for s in listener.incoming() {
            let Ok(mut s) = s else {
                break;
            };
            let mode = mode.clone();
            thread::spawn(move || {
                let mut b = [0u8; 4096];
                let _ = s.read(&mut b);
                let m = mode.load(Ordering::Relaxed);
                let status = match m {
                    NOT_FOUND => "404 Not Found",
                    INTERNAL => "500 Internal Server Error",
                    _ => "200 OK",
                };
                let _ = s.write_all(format!("HTTP/1.1 {status}\r\nContent-Length: 2\r\nX-Server: {name}\r\n\r\nok").as_bytes());
                thread::sleep(Duration::from_millis(20));
            });
        }
    });
    addr
}

struct Rig {
    sock: std::path::PathBuf,
    s1: Arc<AtomicU8>,
    front: SocketAddr,
    stderr: Arc<Mutex<String>>,
    _alcyon: Alcyon,
    _dir: tempfile::TempDir,
}

fn query(sock: &std::path::Path, cmd: &str) -> String {
    let mut s = UnixStream::connect(sock).expect("connect stats");
    s.write_all(format!("{cmd}\n").as_bytes()).expect("write");
    let mut out = String::new();
    s.read_to_string(&mut out).expect("read");
    out
}

/// The `(status, check_status)` of server `s1`.
fn row(sock: &std::path::Path) -> (String, String) {
    let stat = query(sock, "show stat");
    let mut lines = stat.lines();
    let header: Vec<&str> = lines.next().expect("header").trim_start_matches("# ").split(',').collect();
    let row: Vec<&str> = lines
        .find(|l| l.split(',').nth(1) == Some("s1"))
        .expect("server row")
        .split(',')
        .collect();
    let col = |n: &str| row[header.iter().position(|h| *h == n).expect(n)].to_string();
    (col("status"), col("check_status"))
}

fn bin() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

/// The `X-Server` of the answer to `GET <path>` on `front` with an optional cookie.
fn served_by(front: SocketAddr, path: &str, cookie: Option<&str>) -> String {
    let mut c = TcpStream::connect(front).expect("connect");
    c.set_read_timeout(Some(Duration::from_secs(5))).expect("timeout");
    let mut req = format!("GET {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n");
    if let Some(cook) = cookie {
        req.push_str(&format!("Cookie: {cook}\r\n"));
    }
    req.push_str("\r\n");
    c.write_all(req.as_bytes()).expect("send");
    let mut got = Vec::new();
    let _ = c.read_to_end(&mut got);
    let text = String::from_utf8_lossy(&got).into_owned();
    text.split("\r\n")
        .find_map(|l| l.split_once(": ").filter(|(n, _)| n.eq_ignore_ascii_case("X-Server")).map(|(_, v)| v))
        .map_or_else(|| format!("<no X-Server in {:?}>", text.lines().next().unwrap_or_default()), str::to_string)
}

fn start_rig(s1_mode: u8, extra_defaults: &str) -> Rig {
    let s1 = Arc::new(AtomicU8::new(s1_mode));
    let s1_addr = backend("S1", s1.clone());
    let s2_addr = backend("S2", Arc::new(AtomicU8::new(OK)));
    let dir = tempfile::TempDir::new().expect("tmp");
    let sock = dir.path().join("stats.sock");
    let front = common::reserve_addr();
    let path = dir.path().join("alcyon.cfg");
    std::fs::write(
        &path,
        &format!(
            "global\n  stats socket {} level admin\ndefaults\n  mode http\n  timeout connect 1s\n  \
             timeout client 2s\n  timeout server 2s\n  timeout check 5s\n  {extra_defaults}\n\
             frontend f\n  bind {front}\n  default_backend b\nbackend b\n  balance roundrobin\n  \
             cookie SRV insert\n  option httpchk GET /health\n  http-check disable-on-404\n  \
             server s1 {} check inter 100ms rise 1 fall 2 cookie c1\n  server s2 {} check inter \
             100ms rise 1 fall 2 cookie c2\n",
            sock.display(),
            s1_addr,
            s2_addr
        ),
    )
    .expect("write cfg");
    let mut child = Command::new(bin())
        .arg("-f")
        .arg(&path)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn");
    let stderr = Arc::new(Mutex::new(String::new()));
    let mut err = child.stderr.take().expect("stderr");
    let alcyon = Alcyon { child };
    let stderr2 = stderr.clone();
    thread::spawn(move || {
        let mut buf = String::new();
        let _ = err.read_to_string(&mut buf);
        *stderr2.lock().expect("lock") = buf;
    });
    let start = Instant::now();
    while !sock.exists() && start.elapsed() < Duration::from_secs(5) {
        thread::sleep(Duration::from_millis(5));
    }
    let err_msg = stderr.lock().expect("lock").clone();
    assert!(
        sock.exists(),
        "proxy never created stats socket; config has:\n{extra_defaults}\nstderr: {err_msg}"
    );
    Rig {
        sock,
        s1,
        front,
        stderr,
        _alcyon: alcyon,
        _dir: dir,
    }
}

impl Rig {
    fn status(&self) -> String {
        row(&self.sock).0
    }

    fn check_status(&self) -> String {
        row(&self.sock).1
    }

    /// Wait until `want` matches, polling `show stat` for up to `deadline`.
    fn wait_until(&self, deadline: Duration, want: impl Fn(&str, &str) -> bool) {
        let start = Instant::now();
        while start.elapsed() < deadline {
            let (s, cs) = row(&self.sock);
            if want(&s, &cs) {
                return;
            }
            thread::sleep(Duration::from_millis(20));
        }
        let (s, cs) = row(&self.sock);
        let err_msg = self.stderr.lock().expect("lock").clone();
        assert!(
            want(&s, &cs),
            "never reached target (last status={s:?} check_status={cs:?}) stderr: {err_msg}"
        );
    }

    /// The `X-Server` of the answer to `GET /` with an optional cookie.
    fn served_by(&self, path: &str, cookie: Option<&str>) -> String {
        served_by(self.front, path, cookie)
    }
}

#[test]
fn d1_both_200_is_up_l7ok_and_balanced() {
    let r = start_rig(OK, "");
    r.wait_until(Duration::from_secs(2), |s, cs| s == "UP" && cs == "L7OK");
    let got: Vec<String> = (0..4).map(|_| r.served_by("/p", None)).collect();
    assert!(
        got.contains(&"S1".to_string()) && got.contains(&"S2".to_string()),
        "D1 expected traffic on both servers, got {got:?}"
    );
}

#[test]
fn d2_404_makes_nolb_l7okc_and_all_new_traffic_to_s2() {
    let r = start_rig(OK, "");
    r.wait_until(Duration::from_secs(2), |s, cs| s == "UP" && cs == "L7OK");
    r.s1.store(NOT_FOUND, Ordering::Relaxed);
    r.wait_until(Duration::from_secs(2), |s, cs| s.starts_with("NOLB") && cs == "L7OKC");
    let got: Vec<String> = (0..4).map(|_| r.served_by("/p", None)).collect();
    assert!(
        got.iter().all(|s| s == "S2"),
        "D2 expected all new requests on s2, got {got:?}"
    );
}

#[test]
fn d3_cookie_still_reaches_nolb_server() {
    let r = start_rig(OK, "");
    r.wait_until(Duration::from_secs(2), |s, cs| s == "UP" && cs == "L7OK");
    r.s1.store(NOT_FOUND, Ordering::Relaxed);
    r.wait_until(Duration::from_secs(2), |s, cs| s.starts_with("NOLB") && cs == "L7OKC");
    let got: Vec<String> = (0..2).map(|_| r.served_by("/p", Some("SRV=c1"))).collect();
    assert!(
        got.iter().all(|s| s == "S1"),
        "D3 expected cookie-persistent requests on s1, got {got:?}"
    );
}

#[test]
fn d4_back_to_200_returns_to_up_l7ok_and_balanced() {
    let r = start_rig(OK, "");
    r.wait_until(Duration::from_secs(2), |s, cs| s == "UP" && cs == "L7OK");
    r.s1.store(NOT_FOUND, Ordering::Relaxed);
    r.wait_until(Duration::from_secs(2), |s, cs| s.starts_with("NOLB") && cs == "L7OKC");
    r.s1.store(OK, Ordering::Relaxed);
    r.wait_until(Duration::from_secs(2), |s, cs| s == "UP" && cs == "L7OK");
    let got: Vec<String> = (0..4).map(|_| r.served_by("/p", None)).collect();
    assert!(
        got.contains(&"S1".to_string()) && got.contains(&"S2".to_string()),
        "D4 expected traffic on both servers again, got {got:?}"
    );
}

#[test]
fn d5_500_is_down_and_cookie_fails_over_to_s2() {
    let r = start_rig(OK, "");
    r.wait_until(Duration::from_secs(2), |s, cs| s == "UP" && cs == "L7OK");
    r.s1.store(INTERNAL, Ordering::Relaxed);
    r.wait_until(Duration::from_secs(2), |s, cs| s == "DOWN" && cs == "L7STS");
    let got: Vec<String> = (0..2).map(|_| r.served_by("/p", Some("SRV=c1"))).collect();
    assert!(
        got.iter().all(|s| s == "S2"),
        "D5 expected cookie requests to fail over to s2, got {got:?}"
    );
}

#[test]
fn d6_inherited_from_defaults_loads_and_balances() {
    let r = start_rig(OK, "http-check disable-on-404");
    r.wait_until(Duration::from_secs(2), |s, cs| s == "UP" && cs == "L7OK");
    let got: Vec<String> = (0..4).map(|_| r.served_by("/p", None)).collect();
    assert!(
        got.contains(&"S1".to_string()) && got.contains(&"S2".to_string()),
        "D6 expected traffic on both servers, got {got:?}"
    );
}

#[test]
fn stats_pages_render_nolb_server_as_drain() {
    // A NOLB (stopping) server must be counted as drained and carry the drain badge in both
    // the HTML and JSON stats pages (stats_html.rs), exactly like a DRAIN server.
    let config = alcyon_config::parse_str(
        r#"
        defaults
            mode http
        listen web
            bind 127.0.0.1:8080
            server s1 127.0.0.1:5000 check inter 100ms rise 1 fall 2
        "#,
    )
    .expect("config");
    let engine = alcyon_rt::Engine::new(&config, 64).expect("engine");
    for proxy in engine.proxies.iter() {
        if proxy.name == "web" {
            proxy
                .srv_set()
                .at(0)
                .expect("s1")
                .store_status(alcyon_rt::ServerStatus::Nolb as u8);
        }
    }
    let html = alcyon_rt::render_stats_html(&engine.proxies, &engine.checks, 1234);
    assert!(
        html.contains("badge-drain"),
        "HTML page should show the drain badge for a NOLB server"
    );
    let json = alcyon_rt::render_stats_json(&engine.proxies, &engine.checks, 1234);
    assert!(
        json.contains("\"drain\":1"),
        "JSON page should count the NOLB server as drained, got: {}",
        json
    );
}
