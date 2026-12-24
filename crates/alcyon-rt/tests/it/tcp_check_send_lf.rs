// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! `tcp-check send-lf` / `send-binary-lf`: the log-format is rendered at check time and
//! the rendered bytes (`parse_binary`-decoded for `send-binary-lf`) are what is sent.
//! Every expectation was measured on `HAProxy` 3.5-dev11 (2026-11-23, a server that
//! answers `GOT:` plus the request, `id 7`); set `CHECK_BIN=$ALCYON_REFERENCE/haproxy/
//! haproxy` to run this file against it.

use crate::common;

use std::fs::File;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{channel, Receiver};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

struct Proxy {
    child: Child,
    dir: Option<tempfile::TempDir>,
}

impl Drop for Proxy {
    fn drop(&mut self) {
        common::stop(&mut self.child);
    }
}

/// A fake server: `handler` runs per connection.
fn fake(handler: impl Fn(TcpStream) + Send + Sync + 'static) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let handler = Arc::new(handler);
    thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(s) = stream else { break };
            let h = Arc::clone(&handler);
            thread::spawn(move || h(s));
        }
    });
    addr
}

/// A server that answers the first `n` request bytes with `GOT:` plus those bytes.
/// Sends to the channel `(connection number, bytes actually read, read complete?)`.
fn echo_first(n: usize) -> (SocketAddr, Receiver<(usize, Vec<u8>, bool)>) {
    let (tx, rx) = channel();
    let tx = Mutex::new(tx);
    let counter = Mutex::new(0usize);
    let addr = fake(move |mut s| {
        let mut got = vec![0u8; n];
        let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
        let read_all = s.read_exact(&mut got).is_ok();
        let conn = *counter.lock().unwrap() + 1;
        *counter.lock().unwrap() = conn;
        let _ = s.write_all(b"GOT:");
        let _ = s.write_all(&got);
        let _ = tx.lock().map(|t| t.send((conn, got, read_all)));
    });
    (addr, rx)
}

/// Drains the fake's channel until a connection that delivered all of `expected` shows up
/// (or `timeout`), and returns every connection seen so far.
fn wait_for_bytes(
    rx: Receiver<(usize, Vec<u8>, bool)>,
    expected: &[u8],
    timeout: Duration,
) -> Vec<(usize, Vec<u8>, bool)> {
    let deadline = Instant::now() + timeout;
    let mut all: Vec<(usize, Vec<u8>, bool)> = Vec::new();
    loop {
        if all.iter().any(|c| c.1 == expected.to_vec() && c.2) {
            return all;
        }
        match rx.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
            Ok(m) => all.push(m),
            Err(_) => return all,
        }
    }
}

/// A server that accepts and holds the connection in silence.
fn silent() -> SocketAddr {
    fake(move |_s| thread::sleep(Duration::from_secs(3)))
}

/// Runs the proxy with `option log-health-checks` to UDP, logging health checks, and
/// returns the first health-check log line for server `b/s`.
fn check_line(body: &str) -> String {
    let dir = tempfile::TempDir::new().expect("tmp");
    let syslog = UdpSocket::bind("127.0.0.1:0").expect("udp");
    syslog.set_read_timeout(Some(Duration::from_millis(200))).ok();
    let front = common::reserve_addr();
    let cfg = format!(
        "defaults\n  mode tcp\n  log 127.0.0.1:{} local0\n  option log-health-checks\n  timeout connect 1s\n  \
         timeout client 2s\n  timeout server 2s\n  timeout check 1s\nfrontend f\n  bind {front}\n  \
         default_backend b\nbackend b\n{body}\n",
        syslog.local_addr().unwrap().port()
    );
    let path = dir.path().join("p.cfg");
    let err_path = dir.path().join("err.log");
    std::fs::write(&path, &cfg).expect("write cfg");
    let bin = std::env::var("CHECK_BIN").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string());
    let child = Command::new(bin)
        .arg("-f")
        .arg(&path)
        .stdout(Stdio::null())
        .stderr(Stdio::from(File::create(&err_path).expect("err")))
        .spawn()
        .expect("spawn");
    let _p = Proxy { child, dir: Some(dir) };
    // 30 s, not 5: the 8 MiB renders below make a config that takes over 5 s to load in a
    // debug build on a slower host (5.3 s measured, 12-12).
    assert!(common::wait_listening_for(front, Duration::from_secs(30)), "never listened:\n{cfg}");
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut buf = [0u8; 2048];
    while Instant::now() < deadline {
        if let Ok((n, _)) = syslog.recv_from(&mut buf) {
            let line = String::from_utf8_lossy(&buf[..n]).into_owned();
            if line.contains("Health check for server b/s") {
                if let Ok(err) = std::fs::read_to_string(&err_path) {
                    if !err.is_empty() {
                        eprintln!("PROXY STDERR:\n{err}");
                    }
                }
                return line;
            }
        }
    }
    panic!("no health-check log line within 5s for:\n{cfg}");
}

fn has(line: &str, parts: &[&str]) {
    for p in parts {
        assert!(line.contains(p), "expected `{p}` in:\n{line}");
    }
}

fn tcp_body(srv: SocketAddr, rules: &str, timeout: &str) -> String {
    format!("  timeout check {timeout}\n  option tcp-check\n{rules}\n  server s {srv} check inter 200ms rise 1 fall 1")
}

fn tcp_body_id7(srv: SocketAddr, rules: &str, timeout: &str) -> String {
    format!("  timeout check {timeout}\n  option tcp-check\n{rules}\n  server s {srv} id 7 check inter 200ms rise 1 fall 1")
}

/// `send-lf` renders its log-format at check time: `%[srv_id]` is the server's id and the
/// rendered bytes are sent as the request (`HAProxy`: L7OK, `info: "(tcp-check)"`).
#[test]
fn send_lf_renders_the_format_and_sends_the_result() {
    let (srv, rx) = echo_first(6);
    let rules = "  tcp-check send-lf \"PING:%[srv_id]\"\n  tcp-check expect string GOT:PING:7";
    let line = check_line(&tcp_body_id7(srv, rules, "1s"));
    has(&line, &["succeeded, reason: Layer7 check passed"]);
    // `wait_listening`'s probe is itself a client connection that `mode tcp` forwards to
    // the server, so the check is the connection that carries the rendered bytes, not the
    // first one the server sees.
    let all = wait_for_bytes(rx, b"PING:7", Duration::from_secs(5));
    assert!(
        all.iter().any(|c| c.1 == b"PING:7".to_vec() && c.2),
        "no connection sent the rendered bytes. line: {line}\nconnections: {all:?}"
    );
}

/// `send-binary-lf` renders the format and `parse_binary`-decodes it: `5049` + `str(4e47)`
/// renders `50494e47`, which decodes to `PING` (`HAProxy`: L7OK, `info: "(tcp-check)"`).
#[test]
fn send_binary_lf_decodes_the_rendered_hex() {
    let (srv, rx) = echo_first(4);
    let rules = "  tcp-check send-binary-lf \"5049%[str(4e47)]\"\n  tcp-check expect string GOT:PING";
    let line = check_line(&tcp_body(srv, rules, "1s"));
    has(&line, &["succeeded, reason: Layer7 check passed"]);
    let all = wait_for_bytes(rx, b"PING", Duration::from_secs(5));
    assert!(
        all.iter().any(|c| c.1 == b"PING".to_vec() && c.2),
        "no connection sent the decoded bytes. line: {line}\nconnections: {all:?}"
    );
}

/// An empty rendering sends nothing and the step passes (`HAProxy`: the check reaches the
/// next rule and times out on it, at step 2 of the tcp-check).
#[test]
fn send_lf_with_an_empty_rendering_advances_without_writing() {
    let srv = silent();
    let rules = "  tcp-check send-lf \"%[env(NO_VAR)]\"\n  tcp-check expect string NOPE";
    let line = check_line(&tcp_body(srv, rules, "300ms"));
    has(&line, &["failed, reason: Layer7 timeout", "\" at step 2 of tcp-check (expect string 'NOPE')\""]);
}

/// Hex that `parse_binary` rejects fails the step at check time, at the step's own id
/// (`HAProxy`: L7RSP, `info: "tcp-check send : failed to build log-format string at step 1"`).
#[test]
fn send_binary_lf_with_invalid_hex_fails_with_the_build_error() {
    let srv = silent();
    let rules = "  tcp-check send-binary-lf \"zz%[str(qq)]\"\n  tcp-check expect string NOPE";
    let line = check_line(&tcp_body(srv, rules, "1s"));
    has(
        &line,
        &["failed, reason: Layer7 invalid response", "tcp-check send : failed to build log-format string at step 1"],
    );
}

/// An odd number of rendered characters is no hex at all: the same build failure as a bad
/// digit pair (`HAProxy` 3.5-dev11, measured: the same line on both binaries).
#[test]
fn send_binary_lf_with_an_odd_rendering_fails_with_the_build_error() {
    let srv = silent();
    let rules = "  tcp-check send-binary-lf \"%[str(x)]\"\n  tcp-check expect string NOPE";
    let line = check_line(&tcp_body(srv, rules, "1s"));
    has(
        &line,
        &["failed, reason: Layer7 invalid response", "tcp-check send : failed to build log-format string at step 1"],
    );
}

/// A socket reset mid-send fails the send step. Not reproducible on `HAProxy`: its check
/// buffer caps the rendered format at 16 KB, so the send is one syscall that beats the
/// reset (measured: the check passes there, 4/4).
///
/// Deterministic here for two reasons. The server consumes the first data before
/// closing with `SO_LINGER` 0, so the reset is strictly after the check's connect
/// completed (an immediate reset also loses the connect race, which is a different
/// failure). And the render is 8 MiB, twice the largest socket send buffer this
/// kernel allows (`tcp_wmem` max 4 MiB): after the reset the peer never ACKs again,
/// so the check's `send` cannot complete before the reset tears the connection down,
/// whatever the scheduling.
#[test]
fn send_lf_whose_socket_is_reset_mid_send_fails_the_step() {
    if std::env::var("CHECK_BIN").is_ok() {
        return; // not reproducible on `HAProxy`: see above
    }
    let srv = fake(|mut s| {
        // Read the check's first data, then let the close be a reset.
        let mut sink = [0u8; 64 * 1024];
        let _ = s.read(&mut sink);
        let _ = rustix::net::sockopt::set_socket_linger(&s, Some(Duration::ZERO));
    });
    let rules = format!("  tcp-check send-lf \"{}\"\n", "A".repeat(8 * 1024 * 1024));
    // 4 s: the render alone took 1.8 s in a debug build on a loaded host (12-24).
    let line = check_line(&tcp_body(srv, &rules, "4s"));
    has(&line, &["failed, reason: Layer7 invalid response", "at step 2 of tcp-check"]);
}

/// A render larger than the check socket's send buffer makes the send stop mid-step
/// and resume when the window opens: the full payload still arrives and the check
/// passes. `send` only stops when its socket buffer is full, and auto-tuning grows it
/// to `tcp_wmem`'s max (4 MiB here); an 8 MiB render against a receiver that reads
/// nothing for 250 ms therefore must stop and be resumed from its offset. Not
/// reproducible on `HAProxy`: its check buffer truncates the render to 16 KB, which
/// queues in one call and never stalls (measured).
#[test]
fn send_lf_that_stalls_mid_send_resumes_and_sends_everything() {
    if std::env::var("CHECK_BIN").is_ok() {
        return; // not reproducible on `HAProxy`: see above
    }
    const N: usize = 8 * 1024 * 1024;
    let srv = fake(move |mut s| {
        // Hold the window closed until the check has no choice but to stop sending.
        thread::sleep(Duration::from_millis(250));
        let mut got = 0usize;
        let mut buf = [0u8; 8192];
        while got < N {
            match s.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(k) => got += k,
            }
        }
        let _ = s.write_all(b"GOT");
    });
    let rules = format!("  tcp-check send-lf \"{}\"\n  tcp-check expect string GOT", "A".repeat(N));
    let line = check_line(&tcp_body(srv, &rules, "2s"));
    has(&line, &["succeeded, reason: Layer7 check passed"]);
}
