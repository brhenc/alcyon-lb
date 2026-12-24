// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
//! T713b: Prometheus exporter (`http-request use-service prometheus-exporter`) log lines.
//!
//! Measured on `HAProxy` 3.6-dev1 (`~/reference/haproxy-quic/haproxy`, built with `USE_PROMEX=1`):
//! - `GET /metrics`: `s=<PROMEX> T=0/0/0 ST=200 B=<116 + unchunked_body> ts=LR fwd=- app=1`
//! - `GET /metrics?scope=`: `s=<PROMEX> T=0/0/0 ST=200 B=116 ts=LR fwd=- app=1`
//! - `HEAD /metrics`: `s=<PROMEX> T=0/0/0 ST=200 ts=LR fwd=- app=1` (`HAProxy` logs one
//!   generated-but-dropped HTX buffer chunk for HEAD; Alcyon does not generate a body for
//!   HEAD, so `%B` is the 116-byte HTX head alone)
//! - `GET /metrics?bad=1&scope=zz`: `s=<PROMEX> T=0/0/0 ST=400 B=206 ts=LR fwd=- app=1`
//! - Mid-scrape client abort: `s=<PROMEX> T=0/0/0 ST=200` with partial `116 <= B < full_B`.

use crate::common;

use std::fmt::Write as _;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream, UdpSocket};
use std::process::{Child, Command, Stdio};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc, Mutex,
};
use std::thread;
use std::time::{Duration, Instant};

struct Collector {
    addr: SocketAddr,
    lines: Arc<Mutex<Vec<String>>>,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl Collector {
    fn start() -> Self {
        let sock = UdpSocket::bind("127.0.0.1:0").expect("bind syslog udp");
        let addr = sock.local_addr().expect("syslog local_addr");
        sock.set_read_timeout(Some(Duration::from_millis(50))).expect("udp timeout");
        let lines = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let lines_bg = Arc::clone(&lines);
        let stop_bg = Arc::clone(&stop);
        let handle = thread::spawn(move || {
            let mut buf = [0u8; 8192];
            while !stop_bg.load(Ordering::Relaxed) {
                match sock.recv(&mut buf) {
                    Ok(n) if n > 0 => {
                        let s = String::from_utf8_lossy(&buf[..n]).trim().to_string();
                        lines_bg.lock().unwrap().push(s);
                    }
                    _ => {}
                }
            }
        });
        Self { addr, lines, stop, handle: Some(handle) }
    }

    fn wait_len(&self, want: usize, timeout: Duration) -> Vec<String> {
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            let got = self.lines.lock().unwrap().clone();
            if got.len() >= want {
                return got;
            }
            thread::sleep(Duration::from_millis(15));
        }
        self.lines.lock().unwrap().clone()
    }
}

impl Drop for Collector {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

struct Rig {
    child: Child,
    _dir: tempfile::TempDir,
}

impl Rig {
    fn start(cfg: &str, ready: SocketAddr) -> Self {
        let dir = tempfile::tempdir().expect("tempdir");
        let cfg_path = dir.path().join("alcyon.cfg");
        std::fs::write(&cfg_path, cfg).expect("write cfg");
        let child = Command::new(env!("CARGO_BIN_EXE_alcyon"))
            .args(["-db", "-f"])
            .arg(&cfg_path)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn alcyon");
        assert!(common::wait_listening(ready), "alcyon never listened on {ready}");
        Self { child, _dir: dir }
    }
}

impl Drop for Rig {
    fn drop(&mut self) {
        common::stop(&mut self.child);
    }
}

fn send_req(addr: SocketAddr, raw: &[u8]) -> Vec<u8> {
    let mut s = TcpStream::connect(addr).expect("connect");
    s.set_read_timeout(Some(Duration::from_secs(5))).expect("read timeout");
    s.write_all(raw).expect("write req");
    let mut out = Vec::new();
    let _ = s.read_to_end(&mut out);
    out
}

fn unchunk(mut data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    while let Some(pos) = data.windows(2).position(|w| w == b"\r\n") {
        let sz_str = std::str::from_utf8(&data[..pos]).expect("chunk hex");
        let sz = usize::from_str_radix(sz_str.split(';').next().unwrap().trim(), 16).expect("parse chunk hex");
        data = &data[pos + 2..];
        if sz == 0 {
            break;
        }
        out.extend_from_slice(&data[..sz]);
        data = &data[sz + 2..];
    }
    out
}

fn split_http(resp: &[u8]) -> (&[u8], &[u8]) {
    let pos = resp.windows(4).position(|w| w == b"\r\n\r\n").expect("http eoh");
    (&resp[..pos + 4], &resp[pos + 4..])
}

fn syslog_body(line: &str) -> &str {
    line.split_once("]: ").map_or(line, |(_, rest)| rest)
}

fn kv<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    let prefix = format!("{key}=");
    line.split_whitespace().find_map(|tok| tok.strip_prefix(&prefix))
}

#[test]
fn promex_log_format_get_head_empty_and_bad_query() {
    let col = Collector::start();
    let p_fe = common::reserve_addr();
    let p_be = common::reserve_addr();
    let cfg = format!(
        "global\n  nbthread 1\n  maxconn 64\n\
         defaults\n  mode http\n  timeout connect 1s\n  timeout client 5s\n  timeout server 5s\n\
           log {log} local0\n\
           log-format \"b=%b s=%s T=%Tw/%Tc/%Tr ST=%ST B=%B ts=%ts fwd=%[int(1),when(forwarded)] app=%[int(1),when(toapplet)]\"\n\
         frontend f\n  bind {p_fe}\n  http-request use-service prometheus-exporter if {{ path /metrics }}\n\
         frontend f_be\n  bind {p_be}\n  default_backend b_pm\n\
         backend b_pm\n  http-request use-service prometheus-exporter\n",
        log = col.addr,
    );
    let _rig = Rig::start(&cfg, p_fe);
    // Drain the readiness probe's 400 log line before sending test requests.
    let _ = col.wait_len(1, Duration::from_millis(500));
    col.lines.lock().unwrap().clear();

    // 1. GET /metrics (chunked 200)
    let r_get = send_req(p_fe, b"GET /metrics HTTP/1.1\r\nhost: x\r\nconnection: close\r\n\r\n");
    let (_, body_get) = split_http(&r_get);
    let plain_get = unchunk(body_get);
    assert!(!plain_get.is_empty());

    // 2. GET /metrics?scope= (empty body, 0-byte chunk)
    let r_empty = send_req(p_fe, b"GET /metrics?scope= HTTP/1.1\r\nhost: x\r\nconnection: close\r\n\r\n");
    let (_, body_empty) = split_http(&r_empty);
    assert!(unchunk(body_empty).is_empty());

    // 3. HEAD /metrics (head only, no generated-but-dropped body in Alcyon)
    let r_head = send_req(p_fe, b"HEAD /metrics HTTP/1.1\r\nhost: x\r\nconnection: close\r\n\r\n");
    let (_, body_head) = split_http(&r_head);
    assert!(body_head.is_empty());

    // 4. GET /metrics?bad=1&scope=zz (400 Bad request, 90-byte HTML body)
    let r_bad = send_req(p_fe, b"GET /metrics?bad=1&scope=zz HTTP/1.1\r\nhost: x\r\nconnection: close\r\n\r\n");
    assert!(r_bad.starts_with(b"HTTP/1.1 400 "));

    // 5. Backend use-service prometheus-exporter
    let r_be = send_req(p_be, b"GET /metrics HTTP/1.1\r\nhost: x\r\nconnection: close\r\n\r\n");
    let (_, body_be) = split_http(&r_be);
    let plain_be = unchunk(body_be);
    assert!(!plain_be.is_empty());

    let lines = col.wait_len(5, Duration::from_secs(3));
    assert_eq!(lines.len(), 5, "expected 5 log lines, got {lines:?}");

    let l_get = syslog_body(&lines[0]);
    let l_empty = syslog_body(&lines[1]);
    let l_head = syslog_body(&lines[2]);
    let l_bad = syslog_body(&lines[3]);
    let l_be = syslog_body(&lines[4]);

    let expect_get_b = (116 + plain_get.len()).to_string();
    assert_eq!(kv(l_get, "b"), Some("f"), "{l_get}");
    assert_eq!(kv(l_get, "s"), Some("<PROMEX>"), "{l_get}");
    assert_eq!(kv(l_get, "T"), Some("0/0/0"), "{l_get}");
    assert_eq!(kv(l_get, "ST"), Some("200"), "{l_get}");
    assert_eq!(kv(l_get, "B"), Some(expect_get_b.as_str()), "{l_get}");
    assert_eq!(kv(l_get, "ts"), Some("LR"), "{l_get}");
    assert_eq!(kv(l_get, "fwd"), Some("-"), "{l_get}");
    assert_eq!(kv(l_get, "app"), Some("1"), "{l_get}");

    assert_eq!(kv(l_empty, "s"), Some("<PROMEX>"), "{l_empty}");
    assert_eq!(kv(l_empty, "T"), Some("0/0/0"), "{l_empty}");
    assert_eq!(kv(l_empty, "ST"), Some("200"), "{l_empty}");
    assert_eq!(kv(l_empty, "B"), Some("116"), "{l_empty}");
    assert_eq!(kv(l_empty, "ts"), Some("LR"), "{l_empty}");
    assert_eq!(kv(l_empty, "fwd"), Some("-"), "{l_empty}");
    assert_eq!(kv(l_empty, "app"), Some("1"), "{l_empty}");

    assert_eq!(kv(l_head, "s"), Some("<PROMEX>"), "{l_head}");
    assert_eq!(kv(l_head, "T"), Some("0/0/0"), "{l_head}");
    assert_eq!(kv(l_head, "ST"), Some("200"), "{l_head}");
    assert_eq!(kv(l_head, "B"), Some("116"), "{l_head}");
    assert_eq!(kv(l_head, "ts"), Some("LR"), "{l_head}");
    assert_eq!(kv(l_head, "fwd"), Some("-"), "{l_head}");
    assert_eq!(kv(l_head, "app"), Some("1"), "{l_head}");

    assert_eq!(kv(l_bad, "s"), Some("<PROMEX>"), "{l_bad}");
    assert_eq!(kv(l_bad, "T"), Some("0/0/0"), "{l_bad}");
    assert_eq!(kv(l_bad, "ST"), Some("400"), "{l_bad}");
    assert_eq!(kv(l_bad, "B"), Some("206"), "{l_bad}");
    assert_eq!(kv(l_bad, "ts"), Some("LR"), "{l_bad}");
    assert_eq!(kv(l_bad, "fwd"), Some("-"), "{l_bad}");
    assert_eq!(kv(l_bad, "app"), Some("1"), "{l_bad}");

    let expect_be_b = (116 + plain_be.len()).to_string();
    assert_eq!(kv(l_be, "b"), Some("b_pm"), "{l_be}");
    assert_eq!(kv(l_be, "s"), Some("<PROMEX>"), "{l_be}");
    assert_eq!(kv(l_be, "T"), Some("0/0/0"), "{l_be}");
    assert_eq!(kv(l_be, "ST"), Some("200"), "{l_be}");
    assert_eq!(kv(l_be, "B"), Some(expect_be_b.as_str()), "{l_be}");
    assert_eq!(kv(l_be, "ts"), Some("LR"), "{l_be}");
    assert_eq!(kv(l_be, "fwd"), Some("-"), "{l_be}");
    assert_eq!(kv(l_be, "app"), Some("1"), "{l_be}");
}

#[test]
fn promex_httplog_and_client_abort_mid_scrape() {
    let col = Collector::start();
    let p_fe = common::reserve_addr();
    let mut bks = String::new();
    for i in 0..120 {
        let _ = writeln!(bks, "backend bk_{i:03}\n  server s1 127.0.0.1:1\n  server s2 127.0.0.1:1");
    }
    let cfg = format!(
        "global\n  nbthread 1\n  maxconn 64\n\
         defaults\n  mode http\n  timeout connect 1s\n  timeout client 5s\n  timeout server 5s\n\
         frontend f\n  bind {p_fe}\n  log {log} local0\n  option httplog\n\
           http-request use-service prometheus-exporter if {{ path /metrics }}\n\
         {bks}",
        log = col.addr,
    );
    let _rig = Rig::start(&cfg, p_fe);
    let _ = col.wait_len(1, Duration::from_millis(500));
    col.lines.lock().unwrap().clear();

    // 1. Full large scrape
    let r_full = send_req(p_fe, b"GET /metrics HTTP/1.1\r\nhost: x\r\nconnection: close\r\n\r\n");
    let (_, body_full) = split_http(&r_full);
    let plain_full = unchunk(body_full);
    let full_b = 116 + plain_full.len();
    assert!(full_b > 200_000, "expected large scrape (>200KB), got {full_b}");

    // 2. Client abort mid-scrape with tiny receive buffer and RST linger
    {
        let mut s = TcpStream::connect(p_fe).expect("connect abort");
        let _ = rustix::net::sockopt::set_socket_recv_buffer_size(&s, 4096);
        let _ = rustix::net::sockopt::set_socket_linger(&s, Some(Duration::ZERO));
        s.set_read_timeout(Some(Duration::from_secs(3))).expect("timeout");
        s.write_all(b"GET /metrics HTTP/1.1\r\nhost: x\r\nconnection: close\r\n\r\n").expect("write");
        let mut head_buf = [0u8; 100];
        let _ = s.read(&mut head_buf);
    }

    let lines = col.wait_len(2, Duration::from_secs(3));
    assert_eq!(lines.len(), 2, "expected 2 httplog lines, got {lines:?}");

    let l_full = syslog_body(&lines[0]);
    let full_toks: Vec<&str> = l_full.split_whitespace().collect();
    assert_eq!(full_toks.get(3).copied(), Some("f/<PROMEX>"), "{l_full}");
    let timers: Vec<i64> = full_toks[4].split('/').map(|t| t.parse().expect("timer")).collect();
    assert_eq!(&timers[1..4], &[0, 0, 0], "Tw/Tc/Tr must be 0/0/0: {l_full}");
    assert_eq!(full_toks[5], "200", "{l_full}");
    assert_eq!(full_toks[6].parse::<usize>().expect("B"), full_b, "{l_full}");
    assert_eq!(full_toks[9], "LR--", "{l_full}");

    let l_abort = syslog_body(&lines[1]);
    let abort_toks: Vec<&str> = l_abort.split_whitespace().collect();
    assert_eq!(abort_toks.get(3).copied(), Some("f/<PROMEX>"), "{l_abort}");
    let abort_timers: Vec<i64> = abort_toks[4].split('/').map(|t| t.parse().expect("timer")).collect();
    assert_eq!(&abort_timers[1..4], &[0, 0, 0], "Tw/Tc/Tr must be 0/0/0: {l_abort}");
    assert_eq!(abort_toks[5], "200", "{l_abort}");
    let abort_b: usize = abort_toks[6].parse().expect("abort B");
    assert!(
        abort_b >= 116 && abort_b < full_b,
        "expected partial bytes in [116, {full_b}), got {abort_b} in {l_abort}"
    );
}
