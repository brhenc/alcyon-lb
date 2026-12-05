// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! `hash-balance-factor` with `hash-type consistent` (bounded load). With the factor set, a
//! server whose share is already full is skipped and the next server on the ring is tried, as
//! if the key had hashed to it. Measured on the reference `HAProxy` 3.5-dev11
//! (`/var/tmp/qwen-next-eval/oracle/haproxy`, 2026-11-30): each of the three backends waits
//! 1.5 s, then answers `200` with the body `s1`/`s2`/`s3` and closes. The cell is the server
//! digit of each answer, in the order the requests were sent.
//!
//! "Concurrent" opens a connection, sends `GET <uri> HTTP/1.1` `host: x`, waits until a backend
//! has read it (so the proxy has picked its server), then opens the next, and so on, then reads
//! every answer (each request is still in progress when the next one is sent). "Sequential" reads each answer before the next request is sent.
//!
//! The reach into the data path is `lb::consistent_pick`, which the eligibility test extends;
//! the factor is stored on the backend (from `defaults` or the backend section) and read at
//! pick time.
//!
//! `T281_ORACLE=/path/to/haproxy` to run these tests against `HAProxy`: it passes all.

use crate::common;

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

/// A backend that waits 1.5 s, then answers `200` with the body `s<id>` and closes. Each
/// connection is handled in its own thread so the responses are not serialized (which would
/// push the later ones past the proxy's `timeout server`). `seen` counts the requests read.
fn backend(id: usize, seen: Arc<AtomicUsize>) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind backend");
    let port = listener.local_addr().expect("addr").port();
    thread::spawn(move || {
        for c in listener.incoming().flatten() {
            let body = format!("s{id}");
            let seen = Arc::clone(&seen);
            thread::spawn(move || {
                let mut c = c;
                let mut buf = [0u8; 4096];
                let _ = c.read(&mut buf);
                seen.fetch_add(1, Ordering::SeqCst);
                thread::sleep(Duration::from_millis(1500));
                let _ = write!(c, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{body}");
            });
        }
    });
    port
}

/// Reads one answer on `s`; the server digit of the body, `'x'` on failure.
fn read_one(mut s: TcpStream) -> char {
    let mut out = String::new();
    let _ = s.read_to_string(&mut out);
    if out.starts_with("HTTP/1.1 200") {
        out.chars().last().unwrap_or('x')
    } else {
        'x'
    }
}

/// Sends the requests on `uris` concurrently: connect, send, wait until a backend has read the
/// request, repeat; then read all. Waiting on the backend rather than a fixed delay keeps the
/// order the proxy picks servers in the order the requests were sent, however loaded the host.
fn send_concurrent(port: u16, seen: &AtomicUsize, uris: &[&str]) -> String {
    let mut streams = Vec::new();
    for (k, uri) in uris.iter().enumerate() {
        let mut s = TcpStream::connect(("127.0.0.1", port)).expect("connect");
        s.set_read_timeout(Some(Duration::from_secs(10))).ok();
        write!(s, "GET {uri} HTTP/1.1\r\nhost: x\r\nConnection: close\r\n\r\n").expect("write");
        streams.push(s);
        let deadline = Instant::now() + Duration::from_secs(5);
        while seen.load(Ordering::SeqCst) <= k {
            assert!(Instant::now() < deadline, "no backend read request {k}");
            thread::sleep(Duration::from_millis(2));
        }
    }
    streams.into_iter().map(read_one).collect()
}

/// Sends the requests on `uris` sequentially: each answer is read before the next is sent.
fn send_sequential(port: u16, uris: &[&str]) -> String {
    let mut cells = String::new();
    for uri in uris {
        let mut s = TcpStream::connect(("127.0.0.1", port)).expect("connect");
        s.set_read_timeout(Some(Duration::from_secs(10))).ok();
        write!(s, "GET {uri} HTTP/1.1\r\nhost: x\r\nConnection: close\r\n\r\n").expect("write");
        cells.push(read_one(s));
    }
    cells
}

/// Starts the proxy for the given backend/defaults/server options and runs `run` on it.
fn with_proxy(
    hash_type: &str,
    backend_line: &str,
    defaults_line: &str,
    server_options: &str,
    run: impl FnOnce(u16, &AtomicUsize) -> String,
) -> String {
    static RUN: AtomicUsize = AtomicUsize::new(0);
    let seen = Arc::new(AtomicUsize::new(0));
    let mut servers = String::new();
    for i in 1..=3 {
        servers.push_str(&format!("  server s{} 127.0.0.1:{} {}\n", i, backend(i, Arc::clone(&seen)), server_options));
    }
    let port = common::reserve_port();
    let backend_line = if backend_line.is_empty() {
        String::new()
    } else {
        format!("  {backend_line}\n")
    };
    let defaults_line = if defaults_line.is_empty() {
        String::new()
    } else {
        format!("  {defaults_line}\n")
    };
    let cfg = format!(
        "global\n  thread-groups 1\n\
         defaults\n  mode http\n  timeout client 5s\n  timeout server 5s\n  timeout connect 1s\n{defaults_line}\
         frontend f\n  bind 127.0.0.1:{port}\n  default_backend b\n\
         backend b\n  balance uri\n  hash-type {hash_type}\n{backend_line}{servers}"
    );
    let path = std::env::temp_dir()
        .join(format!("alcyon_hbf_{}_{}", std::process::id(), RUN.fetch_add(1, Ordering::Relaxed)));
    std::fs::write(&path, cfg).expect("write config");
    let bin = std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string());
    let _child = Command::new(&bin)
        .arg("-f")
        .arg(&path)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map(common::Alcyon)
        .expect("spawn alcyon");
    let deadline = Instant::now() + Duration::from_secs(5);
    while TcpStream::connect(("127.0.0.1", port)).is_err() {
        assert!(Instant::now() < deadline, "the daemon never listened on {port}");
        thread::sleep(Duration::from_millis(25));
    }
    let got = run(port, &seen);
    let _ = std::fs::remove_file(&path);
    got
}

fn concurrent(hash_type: &str, backend_line: &str, defaults_line: &str, server_options: &str, uris: &[&str]) -> String {
    with_proxy(hash_type, backend_line, defaults_line, server_options, |port, seen| send_concurrent(port, seen, uris))
}

fn sequential(hash_type: &str, backend_line: &str, defaults_line: &str, server_options: &str, uris: &[&str]) -> String {
    with_proxy(hash_type, backend_line, defaults_line, server_options, |port, _| send_sequential(port, uris))
}

#[test]
fn b1_no_factor() {
    assert_eq!(concurrent("consistent", "", "", "", &["/a", "/a", "/a", "/a", "/a", "/a"]), "222222");
}

#[test]
fn b2_factor_zero() {
    assert_eq!(concurrent("consistent", "hash-balance-factor 0", "", "", &["/a", "/a", "/a", "/a", "/a", "/a"]), "222222");
}

#[test]
fn b3_factor_101() {
    assert_eq!(concurrent("consistent", "hash-balance-factor 101", "", "", &["/a", "/a", "/a", "/a", "/a", "/a"]), "233213");
}

#[test]
fn b4_factor_125() {
    assert_eq!(concurrent("consistent", "hash-balance-factor 125", "", "", &["/a", "/a", "/a", "/a", "/a", "/a"]), "233232");
}

#[test]
fn b5_factor_150() {
    assert_eq!(concurrent("consistent", "hash-balance-factor 150", "", "", &["/a", "/a", "/a", "/a", "/a", "/a"]), "232323");
}

#[test]
fn b6_factor_200() {
    assert_eq!(concurrent("consistent", "hash-balance-factor 200", "", "", &["/a", "/a", "/a", "/a", "/a", "/a"]), "232232");
}

#[test]
fn b7_factor_150_weight_2() {
    assert_eq!(concurrent("consistent", "hash-balance-factor 150", "", "weight 2", &["/a", "/a", "/a", "/a", "/a", "/a"]), "212121");
}

#[test]
fn b8_factor_150_three_uris() {
    assert_eq!(concurrent("consistent", "hash-balance-factor 150", "", "", &["/a", "/b", "/c", "/a", "/b", "/c"]), "212321");
}

#[test]
fn b9_no_factor_three_uris() {
    assert_eq!(concurrent("consistent", "", "", "", &["/a", "/b", "/c", "/a", "/b", "/c"]), "221221");
}

#[test]
fn b10_factor_150_sequential() {
    assert_eq!(sequential("consistent", "hash-balance-factor 150", "", "", &["/a", "/a", "/a", "/a"]), "2222");
}

#[test]
fn b11_factor_in_defaults() {
    assert_eq!(concurrent("consistent", "", "hash-balance-factor 150", "", &["/a", "/a", "/a", "/a", "/a", "/a"]), "232323");
}

#[test]
fn b12_factor_with_map_based() {
    assert_eq!(concurrent("map-based", "hash-balance-factor 150", "", "", &["/a", "/a", "/a", "/a", "/a", "/a"]), "111111");
}

/// Runs `<bin> -c -f <config>` and returns `(exit code, stderr)`.
fn config_check(cfg: &str) -> (i32, String) {
    use std::sync::atomic::{AtomicUsize, Ordering};
    static RUN: AtomicUsize = AtomicUsize::new(0);
    let path = std::env::temp_dir()
        .join(format!("alcyon_hbf_check_{}_{}", std::process::id(), RUN.fetch_add(1, Ordering::Relaxed)));
    std::fs::write(&path, cfg).expect("write config");
    let bin = std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string());
    let out = Command::new(&bin)
        .arg("-c")
        .arg("-f")
        .arg(&path)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .output()
        .expect("run config check");
    let _ = std::fs::remove_file(&path);
    (out.status.code().unwrap_or(-1), String::from_utf8_lossy(&out.stderr).to_string())
}

fn check_config(cfg: &str, expected_code: i32, expect: &str) {
    let (code, stderr) = config_check(cfg);
    assert_eq!(code, expected_code, "exit code");
    assert!(stderr.contains(expect), "stderr does not contain {expect}: {stderr}");
}

fn check_config_ok(cfg: &str) {
    let (code, stderr) = config_check(cfg);
    assert_eq!(code, 0, "exit code (stderr: {stderr})");
}

/// The base config with the `hash-balance-factor` line in the backend section.
fn backend_cfg(factor: &str) -> String {
    format!(
        "global\n  thread-groups 1\n\
         defaults\n  mode http\n  timeout client 5s\n  timeout server 5s\n  timeout connect 1s\n\
         frontend f\n  bind 127.0.0.1:8080\n  default_backend b\n\
         backend b\n  balance uri\n  hash-type consistent\n  {factor}\n\
         server s1 127.0.0.1:1\n  server s2 127.0.0.1:2\n  server s3 127.0.0.1:3\n"
    )
}

#[test]
fn l1_missing_argument() {
    check_config(&backend_cfg("hash-balance-factor"), 1, "'hash-balance-factor' expects an integer argument.");
}

#[test]
fn l2_factor_100() {
    check_config(&backend_cfg("hash-balance-factor 100"), 1, "'hash-balance-factor' must be 0 or greater than 100.");
}

#[test]
fn l3_factor_50() {
    check_config(&backend_cfg("hash-balance-factor 50"), 1, "'hash-balance-factor' must be 0 or greater than 100.");
}

#[test]
fn l4_factor_negative() {
    check_config(&backend_cfg("hash-balance-factor -5"), 1, "'hash-balance-factor' must be 0 or greater than 100.");
}

#[test]
fn l5_factor_non_numeric() {
    check_config_ok(&backend_cfg("hash-balance-factor abc"));
}

#[test]
fn l6_frontend() {
    let cfg = format!(
        "global\n  thread-groups 1\n\
         defaults\n  mode http\n  timeout client 5s\n  timeout server 5s\n  timeout connect 1s\n\
         frontend f\n  bind 127.0.0.1:8080\n  default_backend b\n  hash-balance-factor 150\n\
         backend b\n  balance uri\n  hash-type consistent\n\
         server s1 127.0.0.1:1\n  server s2 127.0.0.1:2\n  server s3 127.0.0.1:3\n"
    );
    let (code, stderr) = config_check(&cfg);
    assert_eq!(code, 0, "exit code (stderr: {stderr})");
    assert!(
        stderr.contains("'hash-balance-factor' ignored because frontend 'f' has no backend capability."),
        "stderr does not contain the frontend warning: {stderr}"
    );
}
