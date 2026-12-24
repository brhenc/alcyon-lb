// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! `show servers conn [<backend>]` on the stats socket.
//!
//! Oracle-switchable via `T281_ORACLE=/path/to/haproxy`. Covers the header line, one row per
//! server in backend then server order, the `pool-max-conn 0` row ending at `idle_cur`, the
//! per-thread list, the idle relations after four sequential GETs, the backend filter, the
//! "Can't find backend." error, a server added at run time, and the held-open `served`/`used_cur`.

use crate::common;

use std::fs::File;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::unix::net::UnixStream;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

struct Proc(Child, std::path::PathBuf);

impl Drop for Proc {
    fn drop(&mut self) {
        common::stop(&mut self.0);
        let _ = std::fs::remove_dir_all(&self.1);
    }
}

fn binary() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

const CFG: &str = r####"global
  stats socket {sock} level admin
  nbthread 4
defaults
  mode http
  timeout client 5s
  timeout server 5s
  timeout connect 1s
frontend f
  bind 127.0.0.1:{fe}
  default_backend b
backend b
  balance roundrobin
  http-reuse always
  server s1 127.0.0.1:{q}
  server s2 127.0.0.1:{q} pool-max-conn 0
backend c
  server s3 127.0.0.1:{q}
listen l
  bind 127.0.0.1:{l}
  http-request return status 200
"####;

struct Ctx {
    _proc: Proc,
    sock: String,
    fe: SocketAddr,
    be: SocketAddr,
    _backend: Backend,
}

/// A backend that answers with a small HTTP response and keeps the connection open, so the
/// proxy keeps it idle for reuse.
struct Backend(std::sync::Arc<std::sync::atomic::AtomicBool>);

impl Backend {
    fn start(addr: SocketAddr) -> Self {
        Self::start_with_delay(addr, 0)
    }

    fn start_with_delay(addr: SocketAddr, delay_ms: u64) -> Self {
        let listener = TcpListener::bind(addr).unwrap();
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stop2 = stop.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                if stop2.load(std::sync::atomic::Ordering::Relaxed) { break; }
                let mut stream = stream;
                std::thread::spawn(move || {
                    // Answer every request on the connection: the proxy keeps it idle and
                    // reuses it, so this loop may see several requests.
                    let mut pending = Vec::new();
                    let mut buf = [0u8; 8192];
                    loop {
                        match stream.read(&mut buf) {
                            Ok(0) => break,
                            Ok(n) => {
                                pending.extend_from_slice(&buf[..n]);
                                if !pending.windows(4).any(|w| w == b"\r\n\r\n") { continue; }
                                if delay_ms > 0 { std::thread::sleep(Duration::from_millis(delay_ms)); }
                                let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nok");
                                pending.clear();
                            }
                            Err(_) => break,
                        }
                    }
                });
            }
        });
        Backend(stop)
    }
}

impl Drop for Backend {
    fn drop(&mut self) {
        self.0.store(true, std::sync::atomic::Ordering::Relaxed);
    }
}

fn start() -> Ctx {
    start_with_delay(0)
}

fn start_with_delay(delay_ms: u64) -> Ctx {
    let fe = common::reserve_addr();
    let be = common::reserve_addr();
    let l = common::reserve_addr();
    let tmp = std::env::temp_dir().join(format!("srvconn-{}-{}", std::process::id(), fe.port()));
    std::fs::create_dir_all(&tmp).unwrap();
    let sock = tmp.join("cli.sock").to_string_lossy().into_owned();
    let cfg = CFG
        .replace("{sock}", &sock)
        .replace("{fe}", &fe.port().to_string())
        .replace("{q}", &be.port().to_string())
        .replace("{l}", &l.port().to_string());
    let cfg_path = tmp.join("cfg");
    std::fs::write(&cfg_path, &cfg).unwrap();
    let mut proc = Command::new(binary())
        .arg("-f")
        .arg(&cfg_path)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn proxy");
    let deadline = Instant::now() + Duration::from_secs(10);
    while !std::path::Path::new(&sock).exists() {
        if Instant::now() >= deadline {
            let mut err = String::new();
            if let Some(mut e) = proc.stderr.as_mut() { let _ = e.read_to_string(&mut err); }
            panic!("no stats socket at {sock}; stderr: {err}");
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(common::wait_config(&cfg), "the proxy never listened on all of its sockets");
    let backend = Backend::start_with_delay(be, delay_ms);
    Ctx { _proc: Proc(proc, tmp), sock, fe, be, _backend: backend }
}

fn cli(sock: &str, cmd: &str) -> String {
    let mut s = UnixStream::connect(sock).expect("cli connect");
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    s.write_all(format!("{cmd}\n").as_bytes()).unwrap();
    let mut out = String::new();
    let _ = s.read_to_string(&mut out);
    out
}

/// One row of the dump: the fields after the header, split on spaces.
#[derive(Debug)]
struct Row(Vec<String>);

impl Row {
    fn field(&self, i: usize) -> &str {
        self.0.get(i).map(String::as_str).unwrap_or("")
    }
    fn int(&self, i: usize) -> i64 {
        self.field(i).parse().unwrap_or(-1)
    }
}

fn rows_of(out: &str) -> Vec<Row> {
    out.lines()
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(|l| Row(l.split_whitespace().map(str::to_string).collect()))
        .collect()
}

fn header(out: &str) -> &str {
    out.lines().find(|l| l.starts_with('#')).unwrap_or("")
}

fn get(addr: SocketAddr, path: &str) -> String {
    let mut s = TcpStream::connect_timeout(&addr, Duration::from_secs(3)).expect("connect");
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    s.write_all(format!("GET {path} HTTP/1.1\r\nHost: x\r\nConnection: keep-alive\r\n\r\n").as_bytes())
        .unwrap();
    // Read the response headers and the body: the backend keeps the connection open, so
    // there is no EOF to wait for.
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    let mut content_length: Option<usize> = None;
    loop {
        match s.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                out.extend_from_slice(&buf[..n]);
                if content_length.is_none() {
                    if let Some(pos) = find_header_end(&out) {
                        let headers = String::from_utf8_lossy(&out[..pos]);
                        for line in headers.lines() {
                            if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                                content_length = v.trim().parse().ok();
                            }
                        }
                        if content_length.is_some() {
                            let body_start = pos + 4;
                            if out.len() >= body_start + content_length.unwrap() { break; }
                        }
                    }
                } else {
                    let body_start = find_header_end(&out).map(|p| p + 4).unwrap_or(0);
                    if out.len() >= body_start + content_length.unwrap() { break; }
                }
            }
            Err(_) => break,
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

#[test]
fn start_header_and_rows() {
    let ctx = start();
    let out = cli(&ctx.sock, "show servers conn");
    let h = header(&out);
    assert!(
        h.contains("bkname/svname bkid/svid addr port - purge_delay served used_cur used_max need_est idle_sess unsafe_nb safe_nb idle_lim idle_cur idle_per_thr[4]"),
        "header: {h:?}\nfull: {out:?}"
    );
    let rows = rows_of(&out);
    assert_eq!(rows.len(), 3, "rows: {out:?}");
    let s1 = &rows[0];
    assert_eq!(s1.field(0), "b/s1", "row: {s1:?}\n{out:?}");
    assert_eq!(s1.field(1), "3/1", "row: {s1:?}\n{out:?}");
    assert_eq!(s1.field(2), "127.0.0.1", "row: {s1:?}\n{out:?}");
    assert_eq!(s1.field(3), ctx.be.port().to_string(), "row: {s1:?}\n{out:?}");
    assert_eq!(s1.field(4), "-", "row: {s1:?}\n{out:?}");
    assert_eq!(s1.field(5), "5000", "row: {s1:?}\n{out:?}");
    assert_eq!(s1.field(6), "0", "row: {s1:?}\n{out:?}"); // served
    assert_eq!(s1.field(7), "0", "row: {s1:?}\n{out:?}"); // used_cur
    assert_eq!(s1.field(8), "0", "row: {s1:?}\n{out:?}"); // used_max
    assert_eq!(s1.field(9), "0", "row: {s1:?}\n{out:?}"); // need_est
    assert_eq!(s1.field(10), "0", "row: {s1:?}\n{out:?}"); // idle_sess
    assert_eq!(s1.field(11), "0", "row: {s1:?}\n{out:?}"); // unsafe_nb
    assert_eq!(s1.field(12), "0", "row: {s1:?}\n{out:?}"); // safe_nb
    assert_eq!(s1.field(13), "-1", "row: {s1:?}\n{out:?}"); // idle_lim
    assert_eq!(s1.field(14), "0", "row: {s1:?}\n{out:?}"); // idle_cur
    assert_eq!(s1.0.len(), 19, "per-thread values: {s1:?}\n{out:?}");
    let s2 = &rows[1];
    assert_eq!(s2.field(0), "b/s2", "row: {s2:?}\n{out:?}");
    assert_eq!(s2.field(1), "3/2", "row: {s2:?}\n{out:?}");
    assert_eq!(s2.field(13), "0", "row: {s2:?}\n{out:?}"); // idle_lim 0
    assert_eq!(s2.0.len(), 15, "no per-thread values: {s2:?}\n{out:?}");
    let s3 = &rows[2];
    assert_eq!(s3.field(0), "c/s3", "row: {s3:?}\n{out:?}");
    assert_eq!(s3.field(1), "4/1", "row: {s3:?}\n{out:?}");
    assert_eq!(s3.field(13), "-1", "row: {s3:?}\n{out:?}");
    assert_eq!(s3.0.len(), 19, "per-thread values: {s3:?}\n{out:?}");
}

#[test]
fn idle_relations_after_gets() {
    let ctx = start();
    for _ in 0..4 {
        get(ctx.fe, "/");
    }
    // The proxy keeps the backend connection idle asynchronously; poll until it shows up.
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut out = String::new();
    loop {
        out = cli(&ctx.sock, "show servers conn");
        let rows = rows_of(&out);
        let s1 = rows.iter().find(|r| r.field(0) == "b/s1").unwrap();
        if s1.int(14) >= 1 { break; }
        if Instant::now() >= deadline { break; }
        std::thread::sleep(Duration::from_millis(100));
    }
    let rows = rows_of(&out);
    let s1 = rows.iter().find(|r| r.field(0) == "b/s1").expect("b/s1 row");
    assert!(s1.int(8) >= 1, "used_max: {s1:?}\n{out:?}");
    assert!(s1.int(9) >= 1, "need_est: {s1:?}\n{out:?}");
    let unsafe_nb = s1.int(11);
    let safe_nb = s1.int(12);
    let idle_cur = s1.int(14);
    assert_eq!(unsafe_nb + safe_nb, idle_cur, "unsafe+safe == idle_cur: {s1:?}\n{out:?}");
    assert!(idle_cur >= 1, "idle_cur: {s1:?}\n{out:?}");
    let per_thr: i64 = s1.0[15..].iter().map(|v| v.parse::<i64>().unwrap_or(-1)).sum();
    assert_eq!(per_thr, idle_cur, "per-thread sum == idle_cur: {s1:?}\n{out:?}");
    let s2 = rows.iter().find(|r| r.field(0) == "b/s2").expect("b/s2 row");
    assert!(s2.int(8) >= 1, "s2 used_max: {s2:?}\n{out:?}");
    assert!(s2.int(9) >= 1, "s2 need_est: {s2:?}\n{out:?}");
    assert_eq!(s2.int(14), 0, "s2 idle_cur: {s2:?}\n{out:?}");
}

#[test]
fn backend_filter() {
    let ctx = start();
    let out = cli(&ctx.sock, "show servers conn b");
    let rows = rows_of(&out);
    assert_eq!(rows.len(), 2, "rows: {out:?}");
    assert_eq!(rows[0].field(0), "b/s1", "rows: {out:?}");
    assert_eq!(rows[1].field(0), "b/s2", "rows: {out:?}");
    let out = cli(&ctx.sock, "show servers conn c");
    let rows = rows_of(&out);
    assert_eq!(rows.len(), 1, "rows: {out:?}");
    assert_eq!(rows[0].field(0), "c/s3", "rows: {out:?}");
}

#[test]
fn unknown_backend() {
    let ctx = start();
    let out = cli(&ctx.sock, "show servers conn nope");
    assert!(out.contains("Can't find backend."), "out: {out:?}");
}

#[test]
fn frontend_name_is_not_a_backend() {
    let ctx = start();
    let out = cli(&ctx.sock, "show servers conn f");
    assert!(out.contains("Can't find backend."), "out: {out:?}");
}

#[test]
fn add_server_at_runtime_is_listed() {
    let ctx = start();
    let out = cli(&ctx.sock, &format!("add server c/x 127.0.0.1:{}", ctx.be.port()));
    assert!(!out.contains("Can't find backend."), "add: {out:?}");
    let out = cli(&ctx.sock, "show servers conn c");
    let rows = rows_of(&out);
    assert_eq!(rows.len(), 2, "rows: {out:?}");
    assert_eq!(rows[0].field(0), "c/s3", "rows: {out:?}");
    assert_eq!(rows[1].field(0), "c/x", "rows: {out:?}");
    assert_eq!(rows[1].field(1), "4/2", "rows: {out:?}");
}

#[test]
fn add_server_at_runtime_is_listed_with_its_idle_connection() {
    let ctx = start();
    let out = cli(&ctx.sock, &format!("add server b/x 127.0.0.1:{}", ctx.be.port()));
    assert!(!out.contains("Can't find backend."), "add: {out:?}");
    // A dynamic server starts in maintenance mode; bring it up.
    let out = cli(&ctx.sock, "set server b/x state ready");
    assert!(out.is_empty() || !out.contains("Can't find"), "set ready: {out:?}");
    // Round-robin across s1, s2 and x: six GETs land on each of the three servers.
    for _ in 0..6 {
        get(ctx.fe, "/");
    }
    // Poll until the added server shows an idle connection (the dense-map path for a
    // runtime-added server).
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut out = String::new();
    while Instant::now() < deadline {
        out = cli(&ctx.sock, "show servers conn b");
        let rows = rows_of(&out);
        if let Some(x) = rows.iter().find(|r| r.field(0) == "b/x") {
            if x.int(14) >= 1 { break; }
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let rows = rows_of(&out);
    let x = rows.iter().find(|r| r.field(0) == "b/x").expect("b/x row");
    assert!(x.int(14) >= 1, "b/x idle_cur: {x:?}\n{out:?}");
}

#[test]
fn help_lists_the_command() {
    let ctx = start();
    let out = cli(&ctx.sock, "help");
    assert!(out.contains("show servers conn"), "out: {out:?}");
}

#[test]
fn held_open_request_shows_served_and_used() {
    // A proxy whose backend answers only after a delay, so the request is held open.
    let ctx = start_with_delay(1500);
    let fe = ctx.fe;
    let req = std::thread::spawn(move || get(fe, "/"));
    // Wait for the request to be in flight: the request may land on either server.
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut served = 0;
    while Instant::now() < deadline {
        let out = cli(&ctx.sock, "show servers conn");
        let rows = rows_of(&out);
        for r in &rows {
            if r.field(0) == "b/s1" || r.field(0) == "b/s2" {
                served = served.max(r.int(6));
                let _ = r.int(7);
                if served >= 1 { break; }
            }
        }
        if served >= 1 { break; }
        std::thread::sleep(Duration::from_millis(50));
    }
    let out = cli(&ctx.sock, "show servers conn");
    let rows = rows_of(&out);
    let mut found = None;
    for r in &rows {
        if r.field(0) == "b/s1" || r.field(0) == "b/s2" {
            if r.int(6) >= 1 { found = Some(r); break; }
        }
    }
    let s = found.expect("a b/ server with served >= 1");
    assert_eq!(s.int(6), 1, "served while held open: {s:?}\n{out:?}");
    assert_eq!(s.int(7), 1, "used_cur while held open: {s:?}\n{out:?}");
    req.join().unwrap();
}
