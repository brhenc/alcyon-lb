// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
//! `req.bytes_out` (HAProxy `smp_fetch_bytes`, `src/sample.c`) must be `0` for a request that
//! never reached a server: its server-side stream connector wrote nothing
//! (`s->scb->bytes_out`, `src/stream.c`), while the proxy had only queued or connected-to-a-dead
//! server. Alcyon counted the request as sent as soon as it was queued for a server, so a
//! refused connection, an exhausted retry and a request that timed out in the queue all logged
//! the full request size.
//!
//! Measured on the HAProxy 3.6-dev1 oracle with
//! `log-format "bo=%[req.bytes_out] bi=%[req.bytes_in] rbo=%[res.bytes_out] st=%ST ts=%ts"`;
//! run with `T281_ORACLE=/var/tmp/ibex-oracles/dev36-1/haproxy` to re-verify. The oracle is
//! the judge: a row it does not pass is a wrong row, not a pass.
//!
//! The client sends `GET / HTTP/1.1\r\nhost: x\r\nconnection: close\r\n\r\n` (38 bytes) or
//! the POST below (59 bytes); the live backend answers
//! `HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok` and closes.

use crate::common;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};
use tempfile::NamedTempFile;

/// The live backend: reads the request, holds the connection for `hold`, answers `200`,
/// closes. `hold` of zero answers immediately (rows B1, B4); B5 holds each connection 1.5s so
/// a second request has to wait on the server's `maxconn 1`.
fn live_server(hold: Duration) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind backend");
    let addr = listener.local_addr().expect("addr");
    thread::spawn(move || {
        for mut c in listener.incoming().flatten() {
            thread::spawn(move || {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 4096];
                while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    match c.read(&mut chunk) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => buf.extend_from_slice(&chunk[..n]),
                    }
                }
                thread::sleep(hold);
                let _ = c.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok");
            });
        }
    });
    addr
}

const GET: &[u8] = b"GET / HTTP/1.1\r\nhost: x\r\nconnection: close\r\n\r\n";
const POST: &[u8] = b"POST / HTTP/1.1\r\nhost: x\r\nconnection: close\r\ncontent-length: 5\r\n\r\nhello";

/// Starts the proxy for `backend` (the `backend b` section, servers included) bound on `fe`,
/// sends `requests` (each `data`, sleeping `delay` before the first one and between them), and
/// returns the `bo=...` log lines after the syslog header. One request per thread so a held
/// first response does not delay the next request (B5).
fn drive(
    fe: SocketAddr,
    backend: &str,
    requests: &[(&[u8], Duration)],
    expected: usize,
) -> Vec<String> {
    let log = UdpSocket::bind("127.0.0.1:0").expect("bind log");
    log.set_read_timeout(Some(Duration::from_millis(500))).expect("timeout");
    let log_addr = log.local_addr().expect("addr");
    let cfg = format!(
        "global\n  thread-groups 1\ndefaults\n  mode http\n  timeout client 3s\n  timeout server 3s\n  timeout connect 1s\n\
         frontend f\n  bind {fe}\n  log {log_addr} format raw local0\n  log-format \"bo=%[req.bytes_out] bi=%[req.bytes_in] rbo=%[res.bytes_out] st=%ST ts=%ts\"\n  default_backend b\n\
         backend b\n{backend}"
    );
    let bin = std::env::var("T281_ORACLE")
        .unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string());
    let mut f = NamedTempFile::new().expect("tmp");
    f.write_all(cfg.as_bytes()).expect("write cfg");
    // Capture the proxy's output so a start-up failure is visible instead of a bare
    // "never listened".
    let logf = NamedTempFile::new().expect("tmp log");
    let logf_path = logf.path().to_path_buf();
    let out = logf.as_file().try_clone().expect("clone log");
    let err = logf.as_file().try_clone().expect("clone log");
    let mut child = Command::new(&bin)
        .arg("-f")
        .arg(f.path())
        .stdout(Stdio::from(out))
        .stderr(Stdio::from(err))
        .spawn()
        .expect("spawn proxy");
    assert!(
        common::wait_listening(fe),
        "proxy never listened; proxy log:\n{}",
        std::fs::read_to_string(&logf_path).unwrap_or_default()
    );

    let mut handles = Vec::new();
    for (data, delay) in requests {
        if *delay > Duration::ZERO {
            thread::sleep(*delay);
        }
        let d = (*data).to_vec();
        handles.push(thread::spawn(move || {
            let mut s = TcpStream::connect(fe).expect("connect");
            s.set_read_timeout(Some(Duration::from_secs(5))).expect("timeout");
            s.write_all(&d).expect("send");
            let mut got = Vec::new();
            let _ = s.read_to_end(&mut got);
        }));
    }

    let mut lines = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(4);
    let mut buf = [0u8; 4096];
    while lines.len() < expected && Instant::now() < deadline {
        match log.recv(&mut buf) {
            Ok(n) => {
                let l = String::from_utf8_lossy(&buf[..n]).into_owned();
                // A syslog header, if the format adds one, is not part of the line.
                let line = l.find("bo=").map_or(l.clone(), |i| l[i..].trim().to_string());
                // The `wait_listening` probe connection carries nothing and is logged as 400.
                if line.starts_with("bo=") && !line.contains("st=400") {
                    lines.push(line);
                }
            }
            Err(_) => thread::sleep(Duration::from_millis(20)),
        }
    }
    common::stop(&mut child);
    for h in handles {
        let _ = h.join();
    }
    lines
}

#[test]
fn b1_live_server_counts_the_request() {
    let be = live_server(Duration::ZERO);
    let fe = common::reserve_addr();
    let lines = drive(
        fe,
        &format!("  server s {be}\n"),
        &[(GET, Duration::ZERO)],
        1,
    );
    assert_eq!(lines, vec!["bo=38 bi=38 rbo=51 st=200 ts=--"], "{lines:?}");
}

#[test]
fn b2_refused_server_counts_no_bytes_out() {
    let dead = common::reserve_addr();
    let fe = common::reserve_addr();
    let lines = drive(
        fe,
        &format!("  server s {dead}\n"),
        &[(GET, Duration::ZERO)],
        1,
    );
    assert_eq!(lines, vec!["bo=0 bi=38 rbo=217 st=503 ts=SC"], "{lines:?}");
}

#[test]
fn b3_retries_exhausted_count_no_bytes_out() {
    let dead = common::reserve_addr();
    let fe = common::reserve_addr();
    let lines = drive(
        fe,
        &format!("  retries 2\n  server s {dead}\n"),
        &[(GET, Duration::ZERO)],
        1,
    );
    assert_eq!(lines, vec!["bo=0 bi=38 rbo=217 st=503 ts=SC"], "{lines:?}");
}

#[test]
fn b4_redispatch_counts_the_request_sent_once() {
    let dead = common::reserve_addr();
    let live = live_server(Duration::ZERO);
    let fe = common::reserve_addr();
    let lines = drive(
        fe,
        &format!("  retries 1\n  option redispatch\n  balance first\n  server s {dead}\n  server t {live}\n"),
        &[(GET, Duration::ZERO)],
        1,
    );
    assert_eq!(lines, vec!["bo=38 bi=38 rbo=51 st=200 ts=--"], "{lines:?}");
}

#[test]
fn b5_queue_timeout_counts_no_bytes_out() {
    let be = live_server(Duration::from_millis(1500));
    let fe = common::reserve_addr();
    let lines = drive(
        fe,
        &format!("  timeout queue 300ms\n  server s {be} maxconn 1\n"),
        &[(GET, Duration::ZERO), (GET, Duration::from_millis(200))],
        2,
    );
    let mut sorted = lines.clone();
    sorted.sort();
    assert_eq!(
        sorted,
        vec!["bo=0 bi=38 rbo=217 st=503 ts=sQ", "bo=38 bi=38 rbo=51 st=200 ts=--"],
        "{lines:?}"
    );
}

#[test]
fn b6_refused_post_counts_no_bytes_out() {
    let dead = common::reserve_addr();
    let fe = common::reserve_addr();
    let lines = drive(
        fe,
        &format!("  server s {dead}\n"),
        &[(POST, Duration::ZERO)],
        1,
    );
    assert_eq!(lines, vec!["bo=0 bi=59 rbo=217 st=503 ts=SC"], "{lines:?}");
}
