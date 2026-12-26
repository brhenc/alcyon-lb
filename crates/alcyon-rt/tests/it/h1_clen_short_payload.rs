// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! H1 backend short payload after `http-request set-header content-length` widens the
//! announced length (`http-messaging/h1_clen_short_payload.vtc`, T720.5).
//!
//! Oracle: HAProxy 3.6-dev1-c28e778eb:
//! - H1 POST CL:3 + "abc" sent together, rewritten to CL:10: server sees headers with
//!   `content-length: 10` then EOF (no body bytes); client gets `500 Internal Server Error`.
//! - H1 POST CL:3 headers first, server receives headers, then client sends "abc",
//!   rewritten to CL:10: server sees headers + "abc" then EOF; client gets `502 Bad Gateway`.
//! - Control (CL:3 rewritten to CL:3): server sees headers + "abc" and replies 200 OK.
//! - Boundary (`body == 0`, CL:0 rewritten to CL:10): server sees `content-length: 10`
//!   with `connection: close` and may reply 200 OK (no premature error).

use crate::common;

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

fn temp_dir(tag: &str) -> PathBuf {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("alcyon_clen_short_{tag}_{}_{n}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn spawn_alcyon(tag: &str, fe_port: u16, be_port: u16, rule: &str) -> (std::process::Child, PathBuf) {
    let dir = temp_dir(tag);
    let cfg = format!(
        "global\n\
         defaults\n\
         mode http\n\
         timeout connect 3s\n\
         timeout client 3s\n\
         timeout server 3s\n\
         frontend fe\n\
         bind 127.0.0.1:{fe_port}\n\
         {rule}\n\
         default_backend be\n\
         backend be\n\
         server s1 127.0.0.1:{be_port}\n"
    );
    let cfg_path = dir.join("t.cfg");
    std::fs::write(&cfg_path, cfg).expect("write cfg");
    let mut child = Command::new(env!("CARGO_BIN_EXE_alcyon"))
        .args(["-f", cfg_path.to_str().expect("utf-8 path")])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn alcyon");

    let deadline = Instant::now() + Duration::from_secs(5);
    let mut ok = false;
    while Instant::now() < deadline {
        if TcpStream::connect(("127.0.0.1", fe_port)).is_ok() {
            ok = true;
            break;
        }
        if child.try_wait().ok().flatten().is_some() {
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }
    if !ok {
        let _ = child.kill();
        let out = child.wait_with_output().expect("wait");
        panic!(
            "alcyon failed to start on {fe_port}; stderr:\n{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    (child, dir)
}

fn run_h1_case(
    tag: &str,
    rule: &str,
    parts: &[&[u8]],
    wait_hdrs_before_second: bool,
    srv_reply: Option<&[u8]>,
) -> (String, Vec<u8>, u16, Duration) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock server");
    let be_port = listener.local_addr().unwrap().port();
    let fe_port = common::reserve_port();
    let (mut child, dir) = spawn_alcyon(tag, fe_port, be_port, rule);

    let hdrs_ready = Arc::new((Mutex::new(false), Condvar::new()));
    let hdrs_ready_srv = Arc::clone(&hdrs_ready);
    let reply_bytes = srv_reply.map(|b| b.to_vec());

    let srv_thread = thread::spawn(move || {
        listener.set_nonblocking(false).ok();
        let (mut conn, _) = listener.accept().expect("server accept");
        conn.set_read_timeout(Some(Duration::from_secs(2))).ok();
        let mut raw = Vec::new();
        let mut buf = [0u8; 4096];
        let hdr_end = loop {
            let n = conn.read(&mut buf).expect("read req hdrs");
            assert!(n > 0, "server EOF before request headers");
            raw.extend_from_slice(&buf[..n]);
            if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos + 4;
            }
        };
        let hdrs = String::from_utf8_lossy(&raw[..hdr_end]).into_owned();
        let mut body = raw[hdr_end..].to_vec();
        {
            let (lk, cv) = &*hdrs_ready_srv;
            *lk.lock().unwrap() = true;
            cv.notify_all();
        }
        if let Some(rep) = reply_bytes {
            conn.write_all(&rep).ok();
        } else {
            loop {
                match conn.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => body.extend_from_slice(&buf[..n]),
                    Err(_) => break,
                }
            }
        }
        (hdrs, body)
    });

    let started = Instant::now();
    let mut cli = TcpStream::connect(("127.0.0.1", fe_port)).expect("connect fe");
    cli.set_read_timeout(Some(Duration::from_secs(4))).ok();
    for (i, part) in parts.iter().enumerate() {
        cli.write_all(part).expect("write req part");
        if wait_hdrs_before_second && i == 0 {
            let (lk, cv) = &*hdrs_ready;
            let mut g = lk.lock().unwrap();
            while !*g {
                g = cv.wait_timeout(g, Duration::from_secs(2)).unwrap().0;
            }
            thread::sleep(Duration::from_millis(30));
        }
    }
    let mut resp = Vec::new();
    let mut rbuf = [0u8; 4096];
    loop {
        match cli.read(&mut rbuf) {
            Ok(0) => break,
            Ok(n) => {
                resp.extend_from_slice(&rbuf[..n]);
                if resp.windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
            }
            Err(_) => break,
        }
    }
    let elapsed = started.elapsed();
    let status = String::from_utf8_lossy(&resp)
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or_else(|| panic!("{tag}: unexpected response: {:?}", String::from_utf8_lossy(&resp)));

    let (srv_hdrs, srv_body) = srv_thread.join().expect("server thread");
    let _ = child.kill();
    let _ = child.wait();
    let _ = std::fs::remove_dir_all(&dir);
    (srv_hdrs, srv_body, status, elapsed)
}

#[test]
fn h1_short_payload_buffered_returns_500_without_body() {
    let (hdrs, body, status, elapsed) = run_h1_case(
        "c1_buf",
        "http-request set-header content-length 10",
        &[b"POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 3\r\n\r\nabc"],
        false,
        None,
    );
    assert!(
        hdrs.to_ascii_lowercase().contains("content-length: 10"),
        "expected rewritten content-length: 10 in server headers:\n{hdrs}"
    );
    assert!(body.is_empty(), "buffered short payload should not be forwarded to server, got {body:?}");
    assert_eq!(status, 500, "buffered short payload should return 500 (elapsed {elapsed:?})");
    assert!(elapsed < Duration::from_secs(2), "should fail immediately, not wait for timeout server ({elapsed:?})");
}

#[test]
fn h1_short_payload_streamed_returns_502_after_body() {
    let (hdrs, body, status, elapsed) = run_h1_case(
        "c3_stream",
        "http-request set-header content-length 10",
        &[b"POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 3\r\n\r\n", b"abc"],
        true,
        None,
    );
    assert!(
        hdrs.to_ascii_lowercase().contains("content-length: 10"),
        "expected rewritten content-length: 10 in server headers:\n{hdrs}"
    );
    assert_eq!(body, b"abc", "streamed short payload should forward available bytes before closing");
    assert_eq!(status, 502, "streamed short payload should return 502 (elapsed {elapsed:?})");
    assert!(elapsed < Duration::from_secs(2), "should fail immediately, not wait for timeout server ({elapsed:?})");
}

#[test]
fn h1_matching_and_zero_length_controls_succeed() {
    let ok_reply = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
    let (hdrs_eq, _, status_eq, _) = run_h1_case(
        "ctrl_eq",
        "http-request set-header content-length 3",
        &[b"POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 3\r\n\r\nabc"],
        false,
        Some(ok_reply),
    );
    assert!(hdrs_eq.to_ascii_lowercase().contains("content-length: 3"), "{hdrs_eq}");
    assert_eq!(status_eq, 200);

    let (hdrs_zero, _, status_zero, _) = run_h1_case(
        "ctrl_zero",
        "http-request set-header content-length 10",
        &[b"POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\n\r\n"],
        false,
        Some(ok_reply),
    );
    assert!(hdrs_zero.to_ascii_lowercase().contains("content-length: 10"), "{hdrs_zero}");
    assert!(hdrs_zero.to_ascii_lowercase().contains("connection: close"), "{hdrs_zero}");
    assert_eq!(status_zero, 200);
}
