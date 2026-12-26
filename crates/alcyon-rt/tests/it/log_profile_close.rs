// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! `log-profile` `on close` (and `on any` at close) without a frontend `log-format` or
//! `option httplog`, and `%ST` on `http-request return`. Measured on the oracle
//! (3.5-dev11) with a UDP syslog collector; each frontend logs the same request:
//!
//! ```text
//! fe1 (no log-format, http-request return 200) : ACCEPT txn_accept, REQ txn_request, CLOSE 200 txn_close
//! fe2 (log-format dummy, http-request return 200) : ACCEPT txn_accept, REQ txn_request, CLOSE 200 txn_close
//! fe3 (no log-format, proxied 200) : ACCEPT txn_accept, REQ txn_request, CONN txn_connect, RESP txn_response, CLOSE 200 txn_close
//! fe4 (no log-format, on any, http-request return 201) : ANY 201 txn_close
//! fe5 (no log-format, no profile) : (nothing)
//! ```
//!
//! Run against `HAProxy` with `T281_ORACLE=/path/to/haproxy`; it passes all.

use crate::common;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

const REQUEST: &str = "GET /hello HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n";

fn bin() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

/// The tiny HTTP server standing in for the vtc's backends.
fn responder() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind responder");
    let addr = listener.local_addr().expect("addr");
    thread::spawn(move || {
        for mut c in listener.incoming().flatten() {
            let mut buf = Vec::new();
            let mut chunk = [0u8; 4096];
            while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                match c.read(&mut chunk) {
                    Ok(n) if n > 0 => buf.extend_from_slice(&chunk[..n]),
                    _ => break,
                }
            }
            let _ = c.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello");
        }
    });
    addr
}

/// A thread draining one collector until `stop` is signalled.
fn drain(sock: UdpSocket, stop: Arc<AtomicBool>, lines: Arc<Mutex<Vec<String>>>) {
    sock.set_read_timeout(Some(Duration::from_millis(50))).expect("timeout");
    let mut buf = [0u8; 8192];
    while !stop.load(Ordering::Relaxed) {
        if let Ok((n, _)) = sock.recv_from(&mut buf) {
            lines.lock().unwrap().push(String::from_utf8_lossy(&buf[..n]).into_owned());
        }
    }
}

/// `get`, retrying while the listener is not up yet.
fn get_wait(addr: SocketAddr) {
    let deadline = Instant::now() + Duration::from_secs(15);
    let mut s = loop {
        match TcpStream::connect(addr) {
            Ok(s) => break s,
            Err(_) => {
                if Instant::now() >= deadline {
                    panic!("no listener on {addr}");
                }
                thread::sleep(Duration::from_millis(50));
            }
        }
    };
    s.write_all(REQUEST.as_bytes()).expect("send");
    let mut b = [0u8; 4096];
    while s.read(&mut b).map(|n| n > 0).unwrap_or(false) {}
}

fn normalize(line: &str) -> String {
    let t: Vec<&str> = line.split_whitespace().collect();
    if t.len() < 7 {
        return line.to_string();
    }
    // rfc5424: `<134>1 <TS> - <tag> <pid> <msgid> <sd> <msg...>`
    t[7..].join(" ")
}

/// Runs `cfg` on one frontend, sends one request, waits for the collector to be quiet,
/// and returns the lines it saw (normalized: the syslog header stripped).
fn run_one(cfg: &str, addr: SocketAddr, collector: UdpSocket, want_lines: usize) -> Vec<String> {
    let mut f = tempfile::NamedTempFile::new().expect("tempfile");
    f.write_all(cfg.as_bytes()).expect("write cfg");
    let mut child = common::alcyon_command(bin())
        .arg("-f")
        .arg(f.path())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("spawn");

    let stop = Arc::new(AtomicBool::new(false));
    let lines = Arc::new(Mutex::new(Vec::new()));
    let holder = lines.clone();
    let stop_bg = Arc::clone(&stop);
    let drain_handle = thread::spawn(move || drain(collector, stop_bg, holder));

    assert!(common::wait_config(cfg), "proxy never listened on {addr}");
    get_wait(addr);

    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        if lines.lock().unwrap().len() >= want_lines {
            break;
        }
        thread::sleep(Duration::from_millis(50));
    }
    thread::sleep(Duration::from_millis(200));
    stop.store(true, Ordering::Relaxed);
    let _ = drain_handle.join();

    let got: Vec<String> = lines
        .lock()
        .unwrap()
        .iter()
        .map(|s| normalize(s))
        .collect();

    common::stop(&mut child);
    got
}

/// The shared profile body: one `on` step per log step.
const LP1: &str = "  on accept format \"ACCEPT %OG\"\n  on request format \"REQ %OG\"\n  on connect format \"CONN %OG\"\n  on response format \"RESP %OG\"\n  on close format \"CLOSE %ST %OG\"";

#[test]
fn v1_on_close_without_log_format() {
    let collector = UdpSocket::bind("127.0.0.1:0").expect("collector bind");
    let collector_addr = collector.local_addr().expect("addr");
    let addr = common::reserve_addr();
    let cfg = format!(
        "defaults\n  mode http\n  timeout connect 5s\n  timeout client 5s\n  timeout server 5s\n\nfrontend fe\n  bind {addr}\n  log-steps accept,request,close\n  log udp@{collector_addr} format rfc5424 profile lp1 local0\n  http-request return status 200\n\nlog-profile lp1\n{LP1}\n"
    );
    let got = run_one(&cfg, addr, collector, 3);
    assert_eq!(got, vec!["ACCEPT txn_accept", "REQ txn_request", "CLOSE 200 txn_close"]);
}

#[test]
fn v2_on_close_with_log_format() {
    let collector = UdpSocket::bind("127.0.0.1:0").expect("collector bind");
    let collector_addr = collector.local_addr().expect("addr");
    let addr = common::reserve_addr();
    let cfg = format!(
        "defaults\n  mode http\n  timeout connect 5s\n  timeout client 5s\n  timeout server 5s\n\nfrontend fe\n  bind {addr}\n  log-format \"dummy\"\n  log-steps accept,request,close\n  log udp@{collector_addr} format rfc5424 profile lp1 local0\n  http-request return status 200\n\nlog-profile lp1\n{LP1}\n"
    );
    let got = run_one(&cfg, addr, collector, 3);
    assert_eq!(got, vec!["ACCEPT txn_accept", "REQ txn_request", "CLOSE 200 txn_close"]);
}

#[test]
fn v3_proxied_on_close_without_log_format() {
    let be = responder();
    let collector = UdpSocket::bind("127.0.0.1:0").expect("collector bind");
    let collector_addr = collector.local_addr().expect("addr");
    let addr = common::reserve_addr();
    let cfg = format!(
        "defaults\n  mode http\n  timeout connect 5s\n  timeout client 5s\n  timeout server 5s\n\nfrontend fe\n  bind {addr}\n  log-steps all\n  log udp@{collector_addr} format rfc5424 profile lp1 local0\n  default_backend be\n\nlog-profile lp1\n{LP1}\n\nbackend be\n  mode http\n  server app1 {be}\n"
    );
    let got = run_one(&cfg, addr, collector, 5);
    assert_eq!(got, vec!["ACCEPT txn_accept", "REQ txn_request", "CONN txn_connect", "RESP txn_response", "CLOSE 200 txn_close"]);
}

#[test]
fn v4_on_any_at_close_without_log_format() {
    let collector = UdpSocket::bind("127.0.0.1:0").expect("collector bind");
    let collector_addr = collector.local_addr().expect("addr");
    let addr = common::reserve_addr();
    let cfg = format!(
        "defaults\n  mode http\n  timeout connect 5s\n  timeout client 5s\n  timeout server 5s\n\nfrontend fe\n  bind {addr}\n  log-steps close\n  log udp@{collector_addr} format rfc5424 profile lp_any local0\n  http-request return status 201\n\nlog-profile lp_any\n  on any format \"ANY %ST %OG\"\n"
    );
    let got = run_one(&cfg, addr, collector, 1);
    assert_eq!(got, vec!["ANY 201 txn_close"]);
}

#[test]
fn v5_no_profile_no_close_line() {
    let collector = UdpSocket::bind("127.0.0.1:0").expect("collector bind");
    let collector_addr = collector.local_addr().expect("addr");
    let addr = common::reserve_addr();
    let cfg = format!(
        "defaults\n  mode http\n  timeout connect 5s\n  timeout client 5s\n  timeout server 5s\n\nfrontend fe\n  bind {addr}\n  log-steps close\n  log udp@{collector_addr} format rfc5424 local0\n  http-request return status 200\n\nlog-profile unused_profile\n  on close format \"CLOSE %OG\"\n"
    );
    let got = run_one(&cfg, addr, collector, 0);
    assert_eq!(got, Vec::<String>::new());
}
