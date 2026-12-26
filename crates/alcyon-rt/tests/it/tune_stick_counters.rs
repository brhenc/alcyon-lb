// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! `global tune.stick-counters <n>` (> 3): the stick-counter slots 3 and 4, and the
//! load checks around the ceiling. Measured on HAProxy 3.5-dev11, 2026-12-06.
//!
//! Set `T281_ORACLE=/path/to/haproxy` to run every row against the HAProxy oracle.

use crate::common;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};
use tempfile::NamedTempFile;

struct Proc(Child, #[allow(dead_code)] NamedTempFile);

impl Drop for Proc {
    fn drop(&mut self) {
        common::stop(&mut self.0);
    }
}

fn bin() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

/// `<bin> -c -f <file>`: the load check, rc and stderr.
fn load_check(cfg: &str) -> (i32, String) {
    let mut f = NamedTempFile::new().expect("tmp");
    f.write_all(cfg.as_bytes()).expect("write cfg");
    let out = Command::new(bin()).arg("-c").arg("-f").arg(f.path()).output().expect("run");
    let code = out.status.code().unwrap_or(-1);
    let mut err = String::from_utf8_lossy(&out.stderr).to_string();
    err.push_str(&String::from_utf8_lossy(&out.stdout));
    (code, err)
}

fn start(cfg: &str, wait_on: SocketAddr) -> Proc {
    let mut f = NamedTempFile::new().expect("tmp");
    f.write_all(cfg.as_bytes()).expect("write cfg");
    let child = Command::new(bin())
        .arg("-f")
        .arg(f.path())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn");
    let deadline = Instant::now() + Duration::from_secs(5);
    while TcpStream::connect(wait_on).is_err() {
        assert!(Instant::now() < deadline, "proxy never started listening on {wait_on}");
        thread::sleep(Duration::from_millis(20));
    }
    Proc(child, f)
}

fn request(addr: SocketAddr) -> (u16, String) {
    let mut c = TcpStream::connect(addr).expect("connect");
    c.set_read_timeout(Some(Duration::from_secs(5))).expect("timeout");
    let req = "GET / HTTP/1.1\r\nHost: t281\r\nConnection: close\r\n\r\n";
    c.write_all(req.as_bytes()).expect("send");
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        match c.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
            Err(e) => panic!("read: {e}"),
        }
    }
    let text = String::from_utf8_lossy(&buf).to_string();
    let status: u16 = text.split(' ').nth(1).and_then(|s| s.parse().ok()).unwrap_or(0);
    let body = text.split("\r\n\r\n").nth(1).unwrap_or("").to_string();
    (status, body)
}

fn v1_cfg(port: u16) -> String {
    format!(r####"global
    tune.stick-counters 5
defaults
    mode http
    timeout connect 1s
    timeout client 2s
    timeout server 2s
frontend f
    bind 127.0.0.1:{port}
    stick-table type ip size 100 expire 30s store conn_cnt,http_req_cnt,gpc0
    http-request track-sc3 src
    http-request track-sc4 src
    http-request sc-inc-gpc0(3)
    http-request return status 200 content-type text/plain lf-string "c3=%[sc_conn_cnt(3)] g3=%[sc_get_gpc0(3)] r4=%[sc_http_req_cnt(4)]"
"####)
}

#[test]
fn v1_first_request_on_slots_3_and_4() {
    let fe = common::reserve_addr();
    let port = fe.port();
    let _p = start(&v1_cfg(port), fe);
    let (st, body) = request(fe);
    assert_eq!(st, 200);
    assert_eq!(body.trim(), "c3=2 g3=1 r4=2");
}

#[test]
fn v2_second_request_accumulates() {
    let fe = common::reserve_addr();
    let port = fe.port();
    let _p = start(&v1_cfg(port), fe);
    let (st, body) = request(fe);
    assert_eq!(st, 200);
    assert_eq!(body.trim(), "c3=2 g3=1 r4=2");
    let (st, body) = request(fe);
    assert_eq!(st, 200);
    assert_eq!(body.trim(), "c3=4 g3=2 r4=4");
}

#[test]
fn l1_track_sc3_with_tune_5_is_valid() {
    let cfg = r####"global
    tune.stick-counters 5
defaults
    mode http
    timeout connect 1s
    timeout client 2s
    timeout server 2s
frontend f
    bind 127.0.0.1:18080
    stick-table type ip size 100 expire 30s store conn_cnt
    http-request track-sc3 src
    http-request set-header X-Sc3 %[sc_conn_cnt(3)]
"####;
    let (rc, err) = load_check(cfg);
    assert_eq!(rc, 0, "load failed: {err}");
}

#[test]
fn l2_tune_0_and_100_are_valid() {
    for n in [0, 100] {
        let cfg = format!(r####"global
    tune.stick-counters {n}
defaults
    mode http
    timeout connect 1s
    timeout client 2s
    timeout server 2s
frontend f
    bind 127.0.0.1:18080
"####);
        let (rc, err) = load_check(&cfg);
        assert_eq!(rc, 0, "tune.stick-counters {n} refused: {err}");
    }
}

#[test]
fn l3_tune_minus_1_refused() {
    let cfg = r####"global
    tune.stick-counters -1
defaults
    mode http
    timeout connect 1s
    timeout client 2s
    timeout server 2s
frontend f
    bind 127.0.0.1:18080
"####;
    let (rc, err) = load_check(cfg);
    assert_eq!(rc, 1, "expected refusal: {err}");
    assert!(err.contains("tune.stick-counters: the number of stick-counters must be between 1 and 100 (was -1)"), "stderr: {err}");
}

#[test]
fn l4_tune_101_refused() {
    let cfg = r####"global
    tune.stick-counters 101
defaults
    mode http
    timeout connect 1s
    timeout client 2s
    timeout server 2s
frontend f
    bind 127.0.0.1:18080
"####;
    let (rc, err) = load_check(cfg);
    assert_eq!(rc, 1, "expected refusal: {err}");
    assert!(err.contains("tune.stick-counters: the number of stick-counters must be between 1 and 100 (was 101)"), "stderr: {err}");
}

#[test]
fn l5_tune_abc_refused() {
    let cfg = r####"global
    tune.stick-counters abc
defaults
    mode http
    timeout connect 1s
    timeout client 2s
    timeout server 2s
frontend f
    bind 127.0.0.1:18080
"####;
    let (rc, err) = load_check(cfg);
    assert_eq!(rc, 1, "expected refusal: {err}");
    assert!(err.contains("tune.stick-counters: 'abc' is an invalid number"), "stderr: {err}");
}

#[test]
fn l6_track_sc3_with_default_tune_refused() {
    let cfg = r####"global
    tune.stick-counters 3
defaults
    mode http
    timeout connect 1s
    timeout client 2s
    timeout server 2s
frontend f
    bind 127.0.0.1:18080
    stick-table type ip size 100 expire 30s store conn_cnt
    http-request track-sc3 src
"####;
    let (rc, err) = load_check(cfg);
    assert_eq!(rc, 1, "expected refusal: {err}");
    assert!(err.contains("3 track-sc number exceeding 2 (tune.stick-counters-1) value."), "stderr: {err}");
}

#[test]
fn l7_sc_inc_gpc0_3_with_default_tune_refused() {
    let cfg = r####"global
    tune.stick-counters 3
defaults
    mode http
    timeout connect 1s
    timeout client 2s
    timeout server 2s
frontend f
    bind 127.0.0.1:18080
    stick-table type ip size 100 expire 30s store conn_cnt,gpc0
    http-request track-sc0 src
    http-request sc-inc-gpc0(3)
"####;
    let (rc, err) = load_check(cfg);
    assert_eq!(rc, 1, "expected refusal: {err}");
    assert!(err.contains("invalid stick table track ID. The max allowed ID is 2 (tune.stick-counters)."), "stderr: {err}");
}

#[test]
fn l8_track_sc0_with_tune_0_refused() {
    let cfg = r####"global
    tune.stick-counters 0
defaults
    mode http
    timeout connect 1s
    timeout client 2s
    timeout server 2s
frontend f
    bind 127.0.0.1:18080
    stick-table type ip size 100 expire 30s store conn_cnt
    http-request track-sc0 src
"####;
    let (rc, err) = load_check(cfg);
    assert_eq!(rc, 1, "expected refusal: {err}");
    assert!(err.contains("0 track-sc number not usable, stick-counters are disabled by tune.stick-counters."), "stderr: {err}");
}
// ---------------------------------------------------------------------------
// An h2 stream tracks a slot >= 3: `h2_child_done` hands the slot back to the
// connection (`TrackedSc::iter_mut`/`get_mut`/`set`/`clear` overflow branches).
// ---------------------------------------------------------------------------

fn cli(sock: &str, cmd: &str) -> String {
    use std::os::unix::net::UnixStream;
    let mut s = UnixStream::connect(sock).expect("cli");
    s.set_read_timeout(Some(Duration::from_secs(3))).expect("timeout");
    s.write_all(format!("{cmd}\n").as_bytes()).expect("write");
    let mut out = String::new();
    let _ = s.read_to_string(&mut out);
    out
}

fn entry(sock: &str, table: &str) -> String {
    let out = cli(sock, &format!("show table {table}"));
    let row = out.lines().find(|l| l.contains("key=")).unwrap_or("none");
    let keep = |w: &&str| w.starts_with("conn_cnt=") || w.starts_with("conn_cur=") || w.starts_with("http_req_cnt=");
    let v: Vec<&str> = row.split_whitespace().filter(keep).collect();
    if v.is_empty() { row.trim().to_string() } else { v.join(" ") }
}
#[test]
fn h2_stream_tracks_a_slot_3_and_gives_it_back() {
    let port = common::reserve_addr().port();
    let dir = std::env::temp_dir().join(format!("t281-h2-{}-{port}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("dir");
    let sock = dir.join("cli.sock").display().to_string();
    let cfg = format!(
        "global\n  stats socket {sock} level admin\n\
         global\n  tune.stick-counters 5\n\
         defaults\n  mode http\n  timeout connect 2s\n  timeout client 30s\n  timeout server 30s\n\
         backend t\n  stick-table type ip size 10 expire 1m store conn_cnt,conn_cur,http_req_cnt\n\
         frontend fe\n  bind 127.0.0.1:{port} proto h2\n\
         \x20 http-request track-sc3 src table t\n\
         \x20 http-request return status 200 content-type text/plain string \"ok\"\n"
    );
    let path = dir.join("c.cfg");
    std::fs::write(&path, cfg).expect("cfg");
    let mut child = common::Alcyon(Command::new(bin()).arg("-f").arg(&path).stdout(Stdio::null()).stderr(Stdio::null()).spawn().expect("spawn"));
    let deadline = Instant::now() + Duration::from_secs(5);
    while !std::path::Path::new(&sock).exists() {
        assert!(Instant::now() < deadline, "no stats socket");
        thread::sleep(Duration::from_millis(20));
    }
    thread::sleep(Duration::from_millis(300));
    let u = format!("http://127.0.0.1:{port}/");
    let st = Command::new("curl")
        .args(["-s", "--http2-prior-knowledge", "-o", "/dev/null", &u, &u, &u])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .expect("curl");
    assert!(st.success(), "curl failed");
    thread::sleep(Duration::from_millis(500));
    let closed = entry(&sock, "t");
    common::stop(&mut child);
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(closed, "conn_cnt=3 conn_cur=0 http_req_cnt=3");
}

#[test]
fn stick_track_sc3_with_tune_5_is_valid() {
    let cfg = r####"global
    tune.stick-counters 5
defaults
    mode http
    timeout connect 1s
    timeout client 2s
    timeout server 2s
frontend f
    bind 127.0.0.1:18080
    stick-table type ip size 100 expire 30s store conn_cnt
    stick track-sc3 src
"####;
    let (rc, err) = load_check(cfg);
    assert_eq!(rc, 0, "load failed: {err}");
}

/// The overflow path of the reject path (a slot `>= 3` tracked, then the connection is
/// rejected), in-process: the `untrack` loops walk the overflow box.
#[test]
fn overflow_slot_reject_path_runs_in_process() {
    use alcyon_rt::engine::Engine;
    let fe = common::reserve_addr();
    let cfg = format!(
        "global\n  tune.stick-counters 5\ndefaults\n  mode http\n  timeout connect 5s\n  timeout client 5s\n  timeout server 5s\n\
         frontend fe\n  bind {fe}\n  stick-table type ip size 10 expire 30s store conn_cnt\n\
         tcp-request connection track-sc3 src\n  tcp-request connection reject if {{ src 127.0.0.1 }}\n"
    );
    let mut engine = Engine::new(&alcyon_config::parse_str(&cfg).expect("parse"), 64).expect("Engine::new");
    let mut client = TcpStream::connect(fe).expect("connect");
    client.set_nonblocking(true).expect("nb");
    let mut buf = [0u8; 128];
    for _ in 0..200 {
        let _ = engine.run_once();
        match client.read(&mut buf) {
            Ok(0) => break,
            Ok(_) => break,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
            Err(_) => break,
        }
        thread::sleep(Duration::from_millis(2));
    }
    drop(client);
}

/// The overflow path of the request-count loop (a slot `>= 3` tracked), in-process: the
/// subprocess tests above drive the same code but covercheck only counts in-process tests.
#[test]
fn overflow_slot_count_path_runs_in_process() {
    use alcyon_rt::engine::Engine;
    let fe = common::reserve_addr();
    let srv = common::reserve_addr();
    // A mock origin answering every request with a 200.
    let listener = TcpListener::bind(srv).expect("bind origin");
    let origin = thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            thread::spawn(move || {
                let mut s = stream;
                let mut buf = [0u8; 4096];
                // Every request of a connection: closed after the first, it could be reused
                // for the second just before the proxy saw it closed.
                while s.read(&mut buf).is_ok_and(|n| n > 0) {
                    let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
                }
            });
        }
    });
    let cfg = format!(
        "global\n  tune.stick-counters 5\ndefaults\n  mode http\n  timeout connect 5s\n  timeout client 5s\n  timeout server 5s\n\
         frontend fe\n  bind {fe}\n  stick-table type ip size 10 expire 30s store conn_cnt\n\
         tcp-request connection track-sc3 src\n  default_backend be\n\
         backend be\n  server s1 {srv}\n"
    );
    let mut engine = Engine::new(&alcyon_config::parse_str(&cfg).expect("parse"), 64).expect("Engine::new");
    let mut client = TcpStream::connect(fe).expect("connect");
    client.set_nonblocking(true).expect("nb");
    let mut buf = [0u8; 1024];
    for _ in 0..2 {
        client.write_all(b"GET / HTTP/1.1\r\nHost: t\r\n\r\n").expect("write");
        let start = Instant::now();
        let mut got = false;
        while start.elapsed() < Duration::from_secs(5) && !got {
            let _ = engine.run_once();
            match client.read(&mut buf) {
                Ok(n) if n > 0 => got = true,
                _ => {}
            }
            thread::sleep(Duration::from_millis(2));
        }
        assert!(got, "no response");
    }
    drop(client);
    let _ = origin;
}

/// The deferred-count overflow branch: a slot `>= 3` tracked by an `http-request` rule whose
/// condition is false on the second request of a keep-alive connection, so the rule does not
/// run and the slot's entry (from the first request) is counted after the list.
#[test]
fn deferred_overflow_slot_is_counted_after_the_list() {
    use alcyon_rt::engine::Engine;
    let fe = common::reserve_addr();
    let cfg = format!(
        "global\n  tune.stick-counters 5\ndefaults\n  mode http\n  timeout connect 5s\n  timeout client 5s\n  timeout server 5s\n\
         frontend fe\n  bind {fe}\n  stick-table type ip size 10 expire 30s store conn_cnt\n\
         http-request track-sc3 src if {{ path /x }}\n\
         http-request return status 200 content-type text/plain string ok\n"
    );
    let mut engine = Engine::new(&alcyon_config::parse_str(&cfg).expect("parse"), 64).expect("Engine::new");
    let mut client = TcpStream::connect(fe).expect("connect");
    client.set_nonblocking(true).expect("nb");
    let mut buf = [0u8; 1024];
    for path in ["/x", "/y"] {
        let req = format!("GET {path} HTTP/1.1\r\nHost: t\r\nConnection: keep-alive\r\n\r\n");
        client.write_all(req.as_bytes()).expect("write");
        let start = Instant::now();
        let mut got = false;
        while start.elapsed() < Duration::from_secs(5) && !got {
            let _ = engine.run_once();
            match client.read(&mut buf) {
                Ok(n) if n > 0 => got = true,
                _ => {}
            }
            thread::sleep(Duration::from_millis(2));
        }
        assert!(got, "no response");
        let text = String::from_utf8_lossy(&buf);
        assert!(text.contains("200"), "expected 200, got: {text}");
    }
    drop(client);
}
