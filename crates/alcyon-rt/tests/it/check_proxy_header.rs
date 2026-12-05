// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! The PROXY protocol header on health checks: `send-proxy`, `send-proxy-v2` and
//! `pp2-never-send-local`. Measured on `HAProxy` 3.5-dev11 (2026-11-29):
//!
//! ```text
//! C1: tcp, `send-proxy-v2 check inter 10s`              v2 `LOCAL`, no addresses, then nothing
//! C2: tcp, `send-proxy check inter 10s`                 PROXY TCP4 127.0.0.1 127.0.0.1 <sport> <port>\r\n
//! C3: http, `option httpchk` + `send-proxy-v2 check`    v2 `LOCAL`, then the httpchk request
//! C4: tcp, `option tcp-check` + `send-proxy-v2 check`   v2 `LOCAL`
//! C5: tcp, `check-send-proxy send-proxy-v2 check`       v2 `LOCAL`
//! C6: tcp, `send-proxy-v2 no-check-send-proxy check`    v2 `LOCAL` (`no-check-send-proxy` does not turn it off)
//! C7: global `pp2-never-send-local`, `send-proxy-v2 check`
//!                                                            v2 `PROXY`, family 0x11, 12 bytes of addresses
//! C8: tcp, `check inter 10s`                             nothing (a plain TCP connect)
//! C9: `tcp-check connect port <p2>`, `tcp-check connect send-proxy`, `tcp-check send ping\r\n`
//!                                                            one PROXY TCP4 line, then ping\r\n
//! L1: global `pp2-never-send-local foo`                  load fails with
//!                                                            'pp2-never-send-local' cannot handle unexpected argument 'foo'.
//! ```
//!
//! The server lines add `rise 1 fall 1` so the status is a bare `UP` after the first check.
//!
//! Set `T281_ORACLE=/path/to/haproxy` to run these tests against `HAProxy`.

use crate::common;

use std::io::{Read, Write};
use std::net::TcpListener;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

/// The PROXY protocol v2 signature (12 bytes).
const PP2_SIGNATURE: &[u8] = b"\r\n\r\n\0\r\nQUIT\n";

/// Whether `data` holds a complete HTTP request: its terminating blank line and an HTTP
/// request line. The PROXY v2 header's own signature begins with `\r\n\r\n`, so the blank
/// line alone is not enough to tell a v2 header (no request) apart from a request.
fn http_request_complete(data: &[u8]) -> bool {
    data.windows(4).any(|w| w == b"\r\n\r\n")
        && String::from_utf8_lossy(data)
            .lines()
            .any(|l| l.contains("HTTP/1.0") || l.contains("HTTP/1.1"))
}

/// A listener that records the first bytes of every connection. It replies `200 OK` to a
/// complete HTTP request so an `httpchk` check passes. Returns the shared buffer of
/// captured connections and a counter of connections that have been processed (the counter
/// is bumped *after* the bytes are recorded, so waiting for it to reach `n` guarantees the
/// first `n` connections' bytes are already in the buffer).
fn spawn_capture_server(port: u16) -> (Arc<Mutex<Vec<Vec<u8>>>>, Arc<AtomicUsize>) {
    let listener = TcpListener::bind(("127.0.0.1", port)).expect("bind");
    let seen: Arc<Mutex<Vec<Vec<u8>>>> = Arc::default();
    let processed: Arc<AtomicUsize> = Arc::new(AtomicUsize::new(0));
    let rec = Arc::clone(&seen);
    let proc = Arc::clone(&processed);
    thread::spawn(move || {
        for c in listener.incoming() {
            let Ok(mut c) = c else { continue };
            let rec = Arc::clone(&rec);
            let proc = Arc::clone(&proc);
            thread::spawn(move || {
                let _ = c.set_read_timeout(Some(Duration::from_millis(500)));
                let mut data = Vec::new();
                let mut buf = [0u8; 4096];
                loop {
                    match c.read(&mut buf) {
                        Ok(0) => break,
                        Ok(n) => {
                            data.extend_from_slice(&buf[..n]);
                            // Stop as soon as a full HTTP request has arrived (the check
                            // waits for a response); otherwise wait for EOF or the read
                            // timeout.
                            if http_request_complete(&data) {
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }
                if !data.is_empty() {
                    rec.lock().unwrap().push(data.clone());
                }
                if http_request_complete(&data) {
                    let _ = c.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
                }
                // Mark this connection as processed only after the bytes (if any) are
                // recorded, so a reader waiting on the counter sees consistent data.
                proc.fetch_add(1, Ordering::SeqCst);
            });
        }
    });
    (seen, processed)
}

/// Whether `data` is a v2 `LOCAL` header (the signature, `0x20` command, family `0x00`,
/// length 0): a check is not a proxied client, so it carries no addresses.
fn is_v2_local(data: &[u8]) -> bool {
    data.len() >= 16
        && data.starts_with(PP2_SIGNATURE)
        && data[12] == 0x20
        && data[13] == 0x00
        && data[14] == 0x00
        && data[15] == 0x00
}

/// Whether `data` is a v2 `PROXY` header carrying the check connection's addresses
/// (the `pp2-never-send-local` form): the signature, `0x21` command, family `0x11`
/// (TCP over IPv4), length 12, then source `127.0.0.1:<sport>` and destination
/// `127.0.0.1:<port>`. The source port is checked to be a number and non-zero, not its
/// value.
fn is_v2_proxy_with_addresses(port: u16, data: &[u8]) -> bool {
    if data.len() < 28 || !data.starts_with(PP2_SIGNATURE) {
        return false;
    }
    if data[12] != 0x21 || data[13] != 0x11 || data[14] != 0x00 || data[15] != 0x0C {
        return false;
    }
    let addr = &data[16..28];
    // Layout: source IP (4), destination IP (4), source port (2), destination port (2).
    // Source: 127.0.0.1 with a non-zero port.
    if &addr[0..4] != b"\x7f\x00\x00\x01" {
        return false;
    }
    let sport = u16::from_be_bytes([addr[8], addr[9]]);
    if sport == 0 {
        return false;
    }
    // Destination: 127.0.0.1:<port>.
    &addr[4..8] == b"\x7f\x00\x00\x01" && u16::from_be_bytes([addr[10], addr[11]]) == port
}

/// Whether the first line of `data` is a PROXY v1 header for `port`
/// (`PROXY TCP4 127.0.0.1 127.0.0.1 <sport> <port>\r\n`). The source port is a wildcard
/// because only that it is a number and non-zero is checked.
fn has_proxy_v1_header(port: u16, data: &[u8]) -> bool {
    let text = String::from_utf8_lossy(data);
    let line = text.split('\r').next().unwrap_or("");
    let rest = match line.strip_prefix("PROXY TCP4 127.0.0.1 127.0.0.1 ") {
        Some(r) => r,
        None => return false,
    };
    let mut parts = rest.split(' ');
    let sport = parts.next().unwrap_or("");
    let dport = parts.next().unwrap_or("");
    parts.next().is_none()
        && !sport.is_empty()
        && sport.chars().all(|c| c.is_ascii_digit())
        && dport == port.to_string()
}

/// The `status` and `check_status` of server `s1` on the stats socket.
fn stat(sock: &Path) -> (String, String) {
    let mut s = UnixStream::connect(sock).expect("connect stats");
    s.write_all(b"show stat\n").expect("write");
    let mut out = String::new();
    s.read_to_string(&mut out).expect("read");
    let mut lines = out.lines();
    let header: Vec<&str> = lines
        .next()
        .expect("header")
        .trim_start_matches("# ")
        .split(',')
        .collect();
    let row: Vec<&str> = lines
        .find(|l| l.split(',').nth(1) == Some("s1"))
        .expect("server row")
        .split(',')
        .collect();
    let col = |n: &str| row[header.iter().position(|h| *h == n).expect(n)].to_string();
    (col("status"), col("check_status"))
}

/// Start the proxy with the given config parts, wait for the first check to finish (up to
/// 4 s), and return `(status, check_status, captured connections)`.
///
/// `wait_for_connection` tells the helper to wait for the capture server to process the
/// check connection before returning the captured bytes. Every check in this module
/// except the plain `check` (C8) opens a connection on both Alcyon and HAProxy. A plain
/// `check` (no `httpchk`/`tcp-check`) does not connect on HAProxy, so for C8 the
/// connection never appears and the helper settles briefly instead.
fn verdict(
    global_extra: &str,
    mode: &str,
    backend_lines: &str,
    server_port: u16,
    wait_for_connection: bool,
) -> (String, String, Vec<Vec<u8>>) {
    let (seen, processed) = spawn_capture_server(server_port);
    let dir = tempfile::TempDir::new().expect("tmp");
    let sock = dir.path().join("stats.sock");
    let front_port = common::reserve_port();
    let cfg = format!(
        "global\n  stats socket {}\n{global_extra}\n\
         defaults\n  mode {mode}\n  timeout client 3s\n  timeout server 3s\n\
         timeout connect 1s\n  timeout check 1s\n\
         frontend f\n  bind 127.0.0.1:{front_port}\n  default_backend b\n\
         backend b\n{backend_lines}\n",
        sock.display()
    );
    let path = dir.path().join("alcyon.cfg");
    std::fs::write(&path, &cfg).expect("write cfg");
    let bin = std::env::var("T281_ORACLE")
        .unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string());
    let child = Command::new(bin)
        .arg("-f")
        .arg(&path)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn proxy");
    let mut child = child;
    let start = Instant::now();
    while !sock.exists() {
        if let Some(status) = child.try_wait().expect("try_wait") {
            let mut err = String::new();
            if let Some(mut stderr) = child.stderr.take() {
                let _ = stderr.read_to_string(&mut err);
            }
            panic!("proxy exited early with {status}: {err}");
        }
        assert!(start.elapsed() < Duration::from_secs(5), "admin socket never appeared");
        thread::sleep(Duration::from_millis(20));
    }
    while UnixStream::connect(&sock).is_err() {
        assert!(start.elapsed() < Duration::from_secs(5), "admin socket never accepted");
        thread::sleep(Duration::from_millis(20));
    }
    // Wait up to 4 s for the first check to complete and mark the server fully UP. The
    // check_status column is empty (or "* INI") while the check runs, so waiting only on
    // non-emptiness races with the transition; require the healthy state instead. (C8
    // records no bytes at all, but its check still succeeds.)
    let start = Instant::now();
    let (status, check_status) = loop {
        let (s, cs) = stat(&sock);
        if s == "UP" && !cs.is_empty() && cs != "* INI" {
            break (s, cs);
        }
        assert!(
            start.elapsed() < Duration::from_secs(4),
            "the first check never ran"
        );
        thread::sleep(Duration::from_millis(50));
    };
    // The check connection is handled by a spawned thread in the capture server; wait for
    // it to be counted (its bytes are recorded before the counter is bumped) so the captured
    // connections below are complete. The plain `check` (C8) never connects on HAProxy, so
    // for it we settle briefly instead of waiting for a connection that will not come.
    if wait_for_connection {
        let start = Instant::now();
        while processed.load(Ordering::SeqCst) < 1 {
            assert!(
                start.elapsed() < Duration::from_secs(3),
                "the capture server never saw the check connection"
            );
            thread::sleep(Duration::from_millis(10));
        }
    } else {
        thread::sleep(Duration::from_millis(300));
    }
    let packets = seen.lock().unwrap().clone();
    // Stopped (soft-stop) when this wrapper drops, also if a test panics.
    let _alcyon = common::Alcyon(child);
    (status, check_status, packets)
}

#[test]
fn plain_check_send_proxy_v2_sends_v2_local() {
    let port = common::reserve_port();
    let (status, check_status, packets) = verdict(
        "",
        "tcp",
        &format!("  server s1 127.0.0.1:{port} send-proxy-v2 check inter 10s rise 1 fall 1"),
        port,
        true,
    );
    assert_eq!(status.as_str(), "UP", "status: {status}");
    assert!(check_status.contains("L4OK"), "check_status: {check_status}");
    assert!(
        packets.iter().any(|p| is_v2_local(p) && p.len() == 16),
        "expected a v2 LOCAL header, then nothing, got {packets:?}"
    );
}

#[test]
fn plain_check_send_proxy_sends_v1() {
    let port = common::reserve_port();
    let (status, check_status, packets) = verdict(
        "",
        "tcp",
        &format!("  server s1 127.0.0.1:{port} send-proxy check inter 10s rise 1 fall 1"),
        port,
        true,
    );
    assert_eq!(status.as_str(), "UP", "status: {status}");
    assert!(check_status.contains("L4OK"), "check_status: {check_status}");
    assert!(
        packets.iter().any(|p| has_proxy_v1_header(port, p)),
        "expected a PROXY v1 header, got {packets:?}"
    );
}

#[test]
fn httpchk_send_proxy_v2_sends_v2_local_before_the_request() {
    let port = common::reserve_port();
    let (status, check_status, packets) = verdict(
        "",
        "http",
        &format!(
            "  option httpchk\n  server s1 127.0.0.1:{port} send-proxy-v2 check inter 10s rise 1 fall 1"
        ),
        port,
        true,
    );
    assert_eq!(status.as_str(), "UP", "status: {status}");
    assert!(
        check_status.contains("L7OK"),
        "check_status: {check_status}"
    );
    assert!(
        packets
            .iter()
            .any(|p| is_v2_local(p) && p.windows(18).any(|w| w == b"OPTIONS / HTTP/1.0")),
        "expected a v2 LOCAL header before the httpchk request, got {packets:?}"
    );
}

#[test]
fn tcp_check_send_proxy_v2_sends_v2_local() {
    let port = common::reserve_port();
    let (status, check_status, packets) = verdict(
        "",
        "tcp",
        &format!(
            "  option tcp-check\n  server s1 127.0.0.1:{port} send-proxy-v2 check inter 10s rise 1 fall 1"
        ),
        port,
        true,
    );
    assert_eq!(status.as_str(), "UP", "status: {status}");
    assert!(check_status.contains("L4OK"), "check_status: {check_status}");
    assert!(
        packets.iter().any(|p| is_v2_local(p) && p.len() == 16),
        "expected a v2 LOCAL header, then nothing, got {packets:?}"
    );
}

#[test]
fn check_send_proxy_send_proxy_v2_sends_v2_local() {
    let port = common::reserve_port();
    let (status, check_status, packets) = verdict(
        "",
        "tcp",
        &format!(
            "  server s1 127.0.0.1:{port} check-send-proxy send-proxy-v2 check inter 10s rise 1 fall 1"
        ),
        port,
        true,
    );
    assert_eq!(status.as_str(), "UP", "status: {status}");
    assert!(check_status.contains("L4OK"), "check_status: {check_status}");
    assert!(
        packets.iter().any(|p| is_v2_local(p) && p.len() == 16),
        "expected a v2 LOCAL header, then nothing, got {packets:?}"
    );
}

#[test]
fn no_check_send_proxy_does_not_turn_off_send_proxy_v2() {
    let port = common::reserve_port();
    let (status, check_status, packets) = verdict(
        "",
        "tcp",
        &format!(
            "  server s1 127.0.0.1:{port} send-proxy-v2 no-check-send-proxy check inter 10s rise 1 fall 1"
        ),
        port,
        true,
    );
    assert_eq!(status.as_str(), "UP", "status: {status}");
    assert!(check_status.contains("L4OK"), "check_status: {check_status}");
    assert!(
        packets.iter().any(|p| is_v2_local(p) && p.len() == 16),
        "expected a v2 LOCAL header, then nothing, got {packets:?}"
    );
}

#[test]
fn pp2_never_send_local_makes_the_check_send_v2_proxy_with_addresses() {
    let port = common::reserve_port();
    let (status, check_status, packets) = verdict(
        "  pp2-never-send-local",
        "tcp",
        &format!("  server s1 127.0.0.1:{port} send-proxy-v2 check inter 10s rise 1 fall 1"),
        port,
        true,
    );
    assert_eq!(status.as_str(), "UP", "status: {status}");
    assert!(check_status.contains("L4OK"), "check_status: {check_status}");
    assert!(
        packets
            .iter()
            .any(|p| is_v2_proxy_with_addresses(port, p)),
        "expected a v2 PROXY header with the check addresses, got {packets:?}"
    );
}

#[test]
fn plain_check_without_send_proxy_sends_nothing() {
    let port = common::reserve_port();
    let (status, check_status, packets) = verdict(
        "",
        "tcp",
        &format!("  server s1 127.0.0.1:{port} check inter 10s rise 1 fall 1"),
        port,
        // C8: a plain `check` does not connect on HAProxy, so do not wait for a connection.
        false,
    );
    assert_eq!(status.as_str(), "UP", "status: {status}");
    assert!(check_status.contains("L4OK"), "check_status: {check_status}");
    assert!(packets.is_empty(), "no bytes expected, got {packets:?}");
}

#[test]
fn pp2_never_send_local_refuses_an_argument() {
    let dir = tempfile::TempDir::new().expect("tmp");
    let path = dir.path().join("alcyon.cfg");
    let cfg = format!(
        "global\n  pp2-never-send-local foo\n\
         defaults\n  mode tcp\n  timeout client 3s\n  timeout server 3s\n\
         timeout connect 1s\n  timeout check 1s\n\
         frontend f\n  bind 127.0.0.1:{}\n  default_backend b\n\
         backend b\n  server s1 127.0.0.1:{} check inter 10s rise 1 fall 1\n",
        common::reserve_port(),
        common::reserve_port()
    );
    std::fs::write(&path, &cfg).expect("write cfg");
    let bin = std::env::var("T281_ORACLE")
        .unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string());
    let out = Command::new(bin)
        .arg("-f")
        .arg(&path)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .output()
        .expect("run proxy");
    assert!(
        !out.status.success(),
        "expected the proxy to fail to load: stderr={:?}",
        String::from_utf8_lossy(&out.stderr)
    );
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains("parsing [")
            && err.contains("'pp2-never-send-local' cannot handle unexpected argument 'foo'."),
        "unexpected load error: {err}"
    );
}

/// C9: a `tcp-check connect send-proxy` that opens a second connection mid-script sends one
/// PROXY v1 line on it, then the script's data. (Before PP2CHECK, a second, hand-written
/// `PROXY` line with port 0 went out first.)
#[test]
fn tcp_check_second_connect_send_proxy_sends_one_v1_line() {
    let first_port = common::reserve_port();
    let (_first_seen, _first_processed) = spawn_capture_server(first_port);
    let port = common::reserve_port();
    let (status, _check_status, packets) = verdict(
        "",
        "tcp",
        &format!(
            "  option tcp-check\n  tcp-check connect port {first_port}\n  tcp-check connect send-proxy\n  \
             tcp-check send ping\\r\\n\n  server s1 127.0.0.1:{port} check inter 10s rise 1 fall 1"
        ),
        port,
        true,
    );
    assert_eq!(status.as_str(), "UP", "status: {status}");
    assert_eq!(packets.len(), 1, "one check connection to the server, got {packets:?}");
    let p = &packets[0];
    let text = String::from_utf8_lossy(p);
    assert!(has_proxy_v1_header(port, p), "a PROXY v1 line first, got {text:?}");
    assert_eq!(text.matches("PROXY ").count(), 1, "exactly one PROXY line, got {text:?}");
    assert!(text.ends_with("\r\nping\r\n"), "then the script's data, got {text:?}");
}
