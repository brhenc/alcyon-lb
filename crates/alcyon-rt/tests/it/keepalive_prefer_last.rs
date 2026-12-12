// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and the HAProxy contributors. See the
// `LICENSE` file in the repository for the full text.
//
// `option prefer-last-server`, NTLM/Negotiate 401 stickiness, and
// `max-keep-alive-queue` (T281).
//
// A client's keep-alive connection already holds a private connection to a server (one that
// belongs to the client's session). This module checks that the server, its `x-conn` number,
// and the timing (at once vs queued after the slow request) match HAProxy for:
//
//   * `option prefer-last-server` (F, B rows),
//   * an NTLM/Negotiate `401` making the server connection private (A rows),
//   * `max-keep-alive-queue <n>` limiting how many requests may already be queued on the
//     last server (B3-B5, Q rows),
//   * the `max-keep-alive-queue` config lines loading (L1-L6).
//
// Set `T281_ORACLE=/path/to/haproxy` to run these tests against the HAProxy oracle: it
// passes all.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream, TcpListener};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use crate::common;
use crate::common::Alcyon;

/// A backend server that keeps connections alive. Answers every request with `200`
/// (`content-length: 2`, body `s1`/`s2`, header `x-conn: <n>` numbering the server's
/// connections from 1). `GET /slow` waits 1 s before the answer. `GET /auth` (`/proxyauth`),
/// when `auth` is set, gets `401` (`407`) with `www-authenticate` (`proxy-authenticate`):
/// `<auth>`. Returns the bound address.
fn server(name: &str, auth: Option<&str>) -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").expect("bind backend");
    let laddr = l.local_addr().unwrap();
    let counter = Arc::new(AtomicUsize::new(0));
    let name = Arc::new(name.to_string());
    let auth = auth.map(|a| Arc::new(a.to_string()));
    thread::spawn(move || {
        for s in l.incoming() {
            let Ok(s) = s else { continue };
            let num = counter.fetch_add(1, Ordering::SeqCst) + 1;
            let (name, auth) = (Arc::clone(&name), auth.clone());
            thread::spawn(move || handle_conn(s, &name, auth.as_deref().map(String::as_str), num));
        }
    });
    laddr
}

fn handle_conn(mut s: TcpStream, name: &str, auth: Option<&str>, conn: usize) {
    let _ = s.set_read_timeout(Some(Duration::from_secs(10)));
    let mut buf: Vec<u8> = Vec::new();
    loop {
        // Read until we have a complete request head.
        loop {
            if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                break;
            }
            let mut chunk = [0u8; 4096];
            match s.read(&mut chunk) {
                Ok(0) | Err(_) => return,
                Ok(n) => buf.extend_from_slice(&chunk[..n]),
            }
        }
        let pos = buf.windows(2).position(|w| w == b"\r\n").unwrap_or(buf.len());
        let first_line = String::from_utf8_lossy(&buf[..pos]).to_string();
        let path = first_line.split_whitespace().nth(1).unwrap_or("").to_string();
        if path == "/slow" {
            thread::sleep(Duration::from_secs(1));
        }
        let status_line = if path == "/auth" {
            "HTTP/1.1 401 Unauthorized\r\nContent-Length: 2\r\nX-Conn: "
        } else if path == "/proxyauth" {
            "HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 2\r\nX-Conn: "
        } else {
            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nX-Conn: "
        };
        let mut resp = format!("{status_line}{conn}\r\n");
        match (path.as_str(), auth) {
            ("/auth", Some(a)) => drop(std::fmt::Write::write_fmt(&mut resp, format_args!("WWW-Authenticate: {a}\r\n"))),
            ("/proxyauth", Some(a)) => drop(std::fmt::Write::write_fmt(&mut resp, format_args!("Proxy-Authenticate: {a}\r\n"))),
            _ => {}
        }
        resp.push_str("Connection: keep-alive\r\n\r\n");
        let _ = s.write_all(resp.as_bytes());
        let _ = s.write_all(name.as_bytes());
        // Strip the processed head, keep the rest.
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            buf = buf[pos + 4..].to_vec();
        } else {
            buf.clear();
        }
    }
}

struct Proxy {
    child: Alcyon,
    fe: SocketAddr,
}

impl Drop for Proxy {
    fn drop(&mut self) {
        common::stop(&mut self.child);
    }
}

struct World {
    proxy: Proxy,
}

impl World {
    fn client(&self) -> TcpStream {
        let c = TcpStream::connect(self.proxy.fe).expect("connect");
        let _ = c.set_read_timeout(Some(Duration::from_secs(5)));
        c
    }
}

/// The binary under test: `T281_ORACLE` if set, else the built `alcyon`.
fn bin() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

/// Starts the proxy and two backend servers (`s1`, `s2`), both `maxconn 1`. `backend_lines`
/// are the backend lines (each ending in a newline). `defaults_lines` are optional
/// additional `defaults` lines. `auth` is the `www-authenticate` value for `GET /auth`
/// (None in the non-A rows). Returns the world (proxy + backend counters).
fn start(backend_lines: &str, defaults_lines: &str, auth: Option<&str>) -> World {
    start_in(backend_lines, defaults_lines, auth, false)
}

/// [`start`]; `listen`: the lines go in one `listen` section instead of a frontend and a backend.
fn start_in(backend_lines: &str, defaults_lines: &str, auth: Option<&str>, listen: bool) -> World {
    let fe = common::reserve_addr();
    let s1_addr = server("s1", auth);
    let s2_addr = server("s2", auth);
    let mut cfg = tempfile::NamedTempFile::new().expect("tmp");
    let proxies = if listen {
        "listen b\n  bind 127.0.0.1:{fe}\n"
    } else {
        "frontend f\n  bind 127.0.0.1:{fe}\n  default_backend b\nbackend b\n"
    };
    std::io::Write::write_all(
        &mut cfg,
        format!(
            "global\n  nbthread 1\ndefaults\n  mode http\n  timeout client 5s\n  timeout server 5s\n  timeout connect 1s\n  timeout queue 5s\n{defaults}\n{proxies}{bl}\n  server s1 127.0.0.1:{p1} maxconn 1\n  server s2 127.0.0.1:{p2} maxconn 1\n",
            proxies = proxies.replace("{fe}", &fe.port().to_string()),
            defaults = defaults_lines,
            bl = backend_lines,
            p1 = s1_addr.port(),
            p2 = s2_addr.port()
        )
        .as_bytes(),
    )
    .expect("write");
    let mut child = std::process::Command::new(bin())
        .arg("-f")
        .arg(cfg.path())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("spawn");
    let mut out = child.stdout.take().expect("stdout");
    let (tx, _logs) = std::sync::mpsc::channel();
    thread::spawn(move || {
        let mut buf = String::new();
        let _ = std::io::Read::read_to_string(&mut out, &mut buf);
        for line in buf.lines() {
            let _ = tx.send(line.to_string());
        }
    });
    assert!(common::wait_listening(fe), "never listened");
    // Give the backend accept loops a moment to be ready so the first request lands on the
    // first server (s1) deterministically.
    thread::sleep(Duration::from_millis(500));
    World { proxy: Proxy { child: Alcyon(child), fe } }
}

/// Runs the binary with `-f <config> -c` (config check) and returns `(exit_code, output)`.
fn config_check(config: &str) -> (i32, String) {
    let mut cfg = tempfile::NamedTempFile::new().expect("tmp");
    std::io::Write::write_all(&mut cfg, config.as_bytes()).expect("write");
    let mut child = std::process::Command::new(bin())
        .arg("-f")
        .arg(cfg.path())
        .arg("-c")
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn");
    let (out, err) = (child.stdout.take().expect("stdout"), child.stderr.take().expect("stderr"));
    let mut out_buf = String::new();
    let mut err_buf = String::new();
    let mut o = out;
    let _ = std::io::Read::read_to_string(&mut o, &mut out_buf);
    let mut e = err;
    let _ = std::io::Read::read_to_string(&mut e, &mut err_buf);
    let status = child.wait().expect("wait");
    (status.code().unwrap_or(-1), out_buf + &err_buf)
}

/// Sends `req` on `c` and reads the full response (head + 2-byte body). Returns the status,
/// the `x-conn` number, the body, and how long the response took.
fn send_and_read(c: &mut TcpStream, req: &str) -> (String, usize, String, Duration) {
    let t0 = Instant::now();
    c.write_all(req.as_bytes()).expect("write");
    let mut data: Vec<u8> = Vec::new();
    loop {
        let mut chunk = [0u8; 4096];
        match c.read(&mut chunk) {
            Ok(0) | Err(_) => break,
            Ok(n) => data.extend_from_slice(&chunk[..n]),
        }
        if let Some(pos) = data.windows(4).position(|w| w == b"\r\n\r\n") {
            if data.len() >= pos + 4 + 2 {
                break;
            }
        }
    }
    let head = String::from_utf8_lossy(&data).to_string();
    let status = head.split(' ').nth(1).unwrap_or("").to_string();
    let mut xc = 0usize;
    for line in head.lines() {
        if let Some(v) = line.strip_prefix("X-Conn:").or_else(|| line.strip_prefix("x-conn:")) {
            xc = v.trim().parse().unwrap_or(0);
        }
    }
    let body = head.split("\r\n\r\n").nth(1).unwrap_or("").to_string();
    (status, xc, body, t0.elapsed())
}

/// "at once" if the response arrived quickly (before the slow request finished), else "queued".
fn at_once(elapsed: Duration) -> bool {
    elapsed < Duration::from_millis(150)
}

const FAST: &str = "GET /fast HTTP/1.1\r\nHost: x\r\n\r\n";
const SLOW: &str = "GET /slow HTTP/1.1\r\nHost: x\r\n\r\n";
const PAUTH: &str = "GET /proxyauth HTTP/1.1\r\nHost: x\r\n\r\n";
const AUTH: &str = "GET /auth HTTP/1.1\r\nHost: x\r\n\r\n";

// ---------- F rows: s1 free (steps 1 and 5 only), balance roundrobin ----------

#[test]
fn f1() {
    let w = start("balance roundrobin\n    http-reuse never\n", "", None);
    let mut k = w.client();
    let r1 = send_and_read(&mut k, FAST);
    assert_eq!(r1.2, "s1", "F1: K1 -> s1, got {:?}", r1.2);
    assert_eq!(r1.1, 1, "F1: K1 x-conn 1");
    let r2 = send_and_read(&mut k, FAST);
    assert_eq!(r2.2, "s2", "F1: K2 -> s2 (round robin), got {:?}", r2.2);
    assert!(at_once(r2.3), "F1: K2 at once");
}

#[test]
fn f2() {
    let w = start("balance roundrobin\n    http-reuse never\n    option prefer-last-server\n", "", None);
    let mut k = w.client();
    let r1 = send_and_read(&mut k, FAST);
    assert_eq!(r1.2, "s1", "F2: K1 -> s1, got {:?}", r1.2);
    assert_eq!(r1.1, 1, "F2: K1 x-conn 1");
    let r2 = send_and_read(&mut k, FAST);
    assert_eq!(r2.2, "s1", "F2: K2 -> s1 (prefer-last), got {:?}", r2.2);
    assert_eq!(r2.1, 1, "F2: K2 same connection x-conn 1");
    assert!(at_once(r2.3), "F2: K2 at once");
}

#[test]
fn f3() {
    let w = start("balance roundrobin\n    option prefer-last-server\n", "", None);
    let mut k = w.client();
    let r1 = send_and_read(&mut k, FAST);
    assert_eq!(r1.2, "s1", "F3: K1 -> s1, got {:?}", r1.2);
    let r2 = send_and_read(&mut k, FAST);
    assert_eq!(r2.2, "s2", "F3: K2 -> s2 (reuse safe: not the session's own), got {:?}", r2.2);
    assert!(at_once(r2.3), "F3: K2 at once");
}

#[test]
fn f4() {
    let w = start("balance roundrobin\n    http-reuse always\n    option prefer-last-server\n", "", None);
    let mut k = w.client();
    let r1 = send_and_read(&mut k, FAST);
    assert_eq!(r1.2, "s1", "F4: K1 -> s1, got {:?}", r1.2);
    let r2 = send_and_read(&mut k, FAST);
    assert_eq!(r2.2, "s2", "F4: K2 -> s2 (round robin), got {:?}", r2.2);
    assert!(at_once(r2.3), "F4: K2 at once");
}

// ---------- B rows: s1 busy with C, balance first ----------

#[test]
fn b1() {
    let w = start("balance first\n    http-reuse never\n", "", None);
    let mut k = w.client();
    let r1 = send_and_read(&mut k, FAST);
    assert_eq!(r1.2, "s1", "B1: K1 -> s1, got {:?}", r1.2);
    let mut c = w.client();
    c.write_all(SLOW.as_bytes()).expect("write");
    thread::sleep(Duration::from_millis(200));
    let r2 = send_and_read(&mut k, FAST);
    assert_eq!(r2.2, "s2", "B1: K2 -> s2 (s1 busy), got {:?}", r2.2);
    assert!(at_once(r2.3), "B1: K2 at once");
}

#[test]
fn b2() {
    let w = start("balance first\n    http-reuse never\n    option prefer-last-server\n", "", None);
    let mut k = w.client();
    let r1 = send_and_read(&mut k, FAST);
    assert_eq!(r1.2, "s1", "B2: K1 -> s1, got {:?}", r1.2);
    let mut c = w.client();
    c.write_all(SLOW.as_bytes()).expect("write");
    thread::sleep(Duration::from_millis(200));
    let r2 = send_and_read(&mut k, FAST);
    assert_eq!(r2.2, "s1", "B2: K2 -> s1 (prefer-last, queued), got {:?}", r2.2);
    assert_eq!(r2.1, 1, "B2: K2 same connection x-conn 1");
    assert!(!at_once(r2.3), "B2: K2 queued");
}

#[test]
fn b3() {
    let w = start("balance first\n    http-reuse never\n    option prefer-last-server\n    max-keep-alive-queue -1\n", "", None);
    let mut k = w.client();
    let r1 = send_and_read(&mut k, FAST);
    assert_eq!(r1.2, "s1", "B3: K1 -> s1, got {:?}", r1.2);
    let mut c = w.client();
    c.write_all(SLOW.as_bytes()).expect("write");
    thread::sleep(Duration::from_millis(200));
    let r2 = send_and_read(&mut k, FAST);
    assert_eq!(r2.2, "s1", "B3: K2 -> s1 (no limit), got {:?}", r2.2);
    assert_eq!(r2.1, 1, "B3: K2 on K's own connection");
    assert!(!at_once(r2.3), "B3: K2 queued");
}

#[test]
fn b4() {
    let w = start("balance first\n    http-reuse never\n    option prefer-last-server\n    max-keep-alive-queue 0\n", "", None);
    let mut k = w.client();
    let r1 = send_and_read(&mut k, FAST);
    assert_eq!(r1.2, "s1", "B4: K1 -> s1, got {:?}", r1.2);
    let mut c = w.client();
    c.write_all(SLOW.as_bytes()).expect("write");
    thread::sleep(Duration::from_millis(200));
    let r2 = send_and_read(&mut k, FAST);
    assert_eq!(r2.2, "s2", "B4: K2 -> s2 (never queue for keep-alive), got {:?}", r2.2);
    assert!(at_once(r2.3), "B4: K2 at once");
}

#[test]
fn b5() {
    let w = start("balance first\n    http-reuse never\n    option prefer-last-server\n    max-keep-alive-queue 1\n", "", None);
    let mut k = w.client();
    let r1 = send_and_read(&mut k, FAST);
    assert_eq!(r1.2, "s1", "B5: K1 -> s1, got {:?}", r1.2);
    let mut c = w.client();
    c.write_all(SLOW.as_bytes()).expect("write");
    thread::sleep(Duration::from_millis(200));
    let r2 = send_and_read(&mut k, FAST);
    assert_eq!(r2.2, "s1", "B5: K2 -> s1 (queue length 0: 1 < 2), got {:?}", r2.2);
    assert_eq!(r2.1, 1, "B5: K2 on K's own connection");
    assert!(!at_once(r2.3), "B5: K2 queued");
}

#[test]
fn b6() {
    let w = start("balance first\n    option prefer-last-server\n", "", None);
    let mut k = w.client();
    let r1 = send_and_read(&mut k, FAST);
    assert_eq!(r1.2, "s1", "B6: K1 -> s1, got {:?}", r1.2);
    let mut c = w.client();
    c.write_all(SLOW.as_bytes()).expect("write");
    thread::sleep(Duration::from_millis(200));
    let r2 = send_and_read(&mut k, FAST);
    assert_eq!(r2.2, "s2", "B6: K2 -> s2 (reuse safe), got {:?}", r2.2);
    assert!(at_once(r2.3), "B6: K2 at once");
}

// ---------- Q rows: s1 busy with C and J already queued on s1 ----------

#[test]
fn q1() {
    let w = start("balance first\n    http-reuse never\n    option prefer-last-server\n    max-keep-alive-queue 1\n", "", None);
    let mut k = w.client();
    let r1 = send_and_read(&mut k, FAST);
    assert_eq!(r1.2, "s1", "Q1: K1 -> s1, got {:?}", r1.2);
    let mut j = w.client();
    let rj1 = send_and_read(&mut j, FAST);
    assert_eq!(rj1.2, "s1", "Q1: J1 -> s1, got {:?}", rj1.2);
    let mut c = w.client();
    c.write_all(SLOW.as_bytes()).expect("write");
    thread::sleep(Duration::from_millis(200));
    // J's second: queued on s1, do not read it yet.
    j.write_all(FAST.as_bytes()).expect("write");
    thread::sleep(Duration::from_millis(100));
    // K's second: s1 queue full (1 queued + 1 = 2, not < 2), so s2.
    let r2 = send_and_read(&mut k, FAST);
    assert_eq!(r2.2, "s2", "Q1: K2 -> s2 (queue full), got {:?}", r2.2);
    assert!(at_once(r2.3), "Q1: K2 at once");
}

#[test]
fn q2() {
    let w = start("balance first\n    http-reuse never\n    option prefer-last-server\n    max-keep-alive-queue 2\n", "", None);
    let mut k = w.client();
    let r1 = send_and_read(&mut k, FAST);
    assert_eq!(r1.2, "s1", "Q2: K1 -> s1, got {:?}", r1.2);
    let mut j = w.client();
    let rj1 = send_and_read(&mut j, FAST);
    assert_eq!(rj1.2, "s1", "Q2: J1 -> s1, got {:?}", rj1.2);
    let mut c = w.client();
    c.write_all(SLOW.as_bytes()).expect("write");
    thread::sleep(Duration::from_millis(200));
    j.write_all(FAST.as_bytes()).expect("write");
    thread::sleep(Duration::from_millis(100));
    let r2 = send_and_read(&mut k, FAST);
    assert_eq!(r2.2, "s1", "Q2: K2 -> s1 (queued), got {:?}", r2.2);
    assert_eq!(r2.1, 1, "Q2: K2 on K's own connection");
    assert!(!at_once(r2.3), "Q2: K2 queued");
}

#[test]
fn q3() {
    let w = start("balance first\n    http-reuse never\n    option prefer-last-server\n", "", None);
    let mut k = w.client();
    let r1 = send_and_read(&mut k, FAST);
    assert_eq!(r1.2, "s1", "Q3: K1 -> s1, got {:?}", r1.2);
    let mut j = w.client();
    let rj1 = send_and_read(&mut j, FAST);
    assert_eq!(rj1.2, "s1", "Q3: J1 -> s1, got {:?}", rj1.2);
    let mut c = w.client();
    c.write_all(SLOW.as_bytes()).expect("write");
    thread::sleep(Duration::from_millis(200));
    j.write_all(FAST.as_bytes()).expect("write");
    thread::sleep(Duration::from_millis(100));
    let r2 = send_and_read(&mut k, FAST);
    assert_eq!(r2.2, "s1", "Q3: K2 -> s1 (no limit, queued), got {:?}", r2.2);
    assert_eq!(r2.1, 1, "Q3: K2 on K's own connection");
    assert!(!at_once(r2.3), "Q3: K2 queued");
}

// ---------- A rows: the first answer is a 401 (K's first request is GET /auth) ----------

#[test]
fn a1() {
    let w = start("balance roundrobin\n", "", Some("NTLM"));
    let mut k = w.client();
    let r1 = send_and_read(&mut k, AUTH);
    assert_eq!(r1.0, "401", "A1: K1 401, got {:?}", r1.0);
    assert_eq!(r1.2, "s1", "A1: K1 -> s1, got {:?}", r1.2);
    let r2 = send_and_read(&mut k, FAST);
    assert_eq!(r2.2, "s1", "A1: K2 -> s1 (401 NTLM private), got {:?}", r2.2);
    assert!(at_once(r2.3), "A1: K2 at once");
}

/// `407` with `Proxy-Authenticate: NTLM` is private too (`http_ana.c`: `Proxy-Authenticate`).
#[test]
fn a8() {
    let w = start("balance roundrobin\n", "", Some("NTLM"));
    let mut k = w.client();
    let r1 = send_and_read(&mut k, PAUTH);
    assert_eq!(r1.0, "407", "A8: K1 407, got {:?}", r1.0);
    assert_eq!(r1.2, "s1", "A8: K1 -> s1, got {:?}", r1.2);
    let r2 = send_and_read(&mut k, FAST);
    assert_eq!(r2.2, "s1", "A8: K2 -> s1 (407 NTLM private), got {:?}", r2.2);
    assert_eq!(r2.1, 1, "A8: K2 same connection");
    assert!(at_once(r2.3), "A8: K2 at once");
}

#[test]
fn a2() {
    let w = start("balance roundrobin\n", "", Some("Basic realm=x"));
    let mut k = w.client();
    let r1 = send_and_read(&mut k, AUTH);
    assert_eq!(r1.0, "401", "A2: K1 401, got {:?}", r1.0);
    assert_eq!(r1.2, "s1", "A2: K1 -> s1 (round robin), got {:?}", r1.2);
    let r2 = send_and_read(&mut k, FAST);
    assert_eq!(r2.2, "s2", "A2: K2 -> s2 (no prefer-last, round robin), got {:?}", r2.2);
    assert!(at_once(r2.3), "A2: K2 at once");
}

#[test]
fn a3() {
    let w = start("balance roundrobin\n    http-reuse never\n", "", Some("NTLM"));
    let mut k = w.client();
    let r1 = send_and_read(&mut k, AUTH);
    assert_eq!(r1.0, "401", "A3: K1 401, got {:?}", r1.0);
    assert_eq!(r1.2, "s1", "A3: K1 -> s1, got {:?}", r1.2);
    let r2 = send_and_read(&mut k, FAST);
    assert_eq!(r2.2, "s1", "A3: K2 -> s1 (401 NTLM private), got {:?}", r2.2);
    assert!(at_once(r2.3), "A3: K2 at once");
}

#[test]
fn a4() {
    let w = start("balance first\n    http-reuse never\n    max-keep-alive-queue 0\n", "", Some("NTLM"));
    let mut k = w.client();
    let r1 = send_and_read(&mut k, AUTH);
    assert_eq!(r1.0, "401", "A4: K1 401, got {:?}", r1.0);
    assert_eq!(r1.2, "s1", "A4: K1 -> s1, got {:?}", r1.2);
    let mut c = w.client();
    c.write_all(SLOW.as_bytes()).expect("write");
    thread::sleep(Duration::from_millis(200));
    let r2 = send_and_read(&mut k, FAST);
    assert_eq!(r2.2, "s1", "A4: K2 -> s1 (401, limit does not apply), got {:?}", r2.2);
    assert_eq!(r2.1, 1, "A4: K2 on K's own connection");
    assert!(!at_once(r2.3), "A4: K2 queued");
}

#[test]
fn a5() {
    let w = start("balance first\n    http-reuse never\n    max-keep-alive-queue 0\n", "", Some("Negotiate"));
    let mut k = w.client();
    let r1 = send_and_read(&mut k, AUTH);
    assert_eq!(r1.0, "401", "A5: K1 401, got {:?}", r1.0);
    assert_eq!(r1.2, "s1", "A5: K1 -> s1, got {:?}", r1.2);
    let mut c = w.client();
    c.write_all(SLOW.as_bytes()).expect("write");
    thread::sleep(Duration::from_millis(200));
    let r2 = send_and_read(&mut k, FAST);
    assert_eq!(r2.2, "s1", "A5: K2 -> s1 (401 Negotiate, limit does not apply), got {:?}", r2.2);
    assert_eq!(r2.1, 1, "A5: K2 on K's own connection");
    assert!(!at_once(r2.3), "A5: K2 queued");
}

#[test]
fn a6() {
    let w = start("balance first\n    http-reuse never\n    max-keep-alive-queue 0\n", "", Some("Basic realm=x"));
    let mut k = w.client();
    let r1 = send_and_read(&mut k, AUTH);
    assert_eq!(r1.0, "401", "A6: K1 401, got {:?}", r1.0);
    assert_eq!(r1.2, "s1", "A6: K1 -> s1, got {:?}", r1.2);
    let mut c = w.client();
    c.write_all(SLOW.as_bytes()).expect("write");
    thread::sleep(Duration::from_millis(200));
    let r2 = send_and_read(&mut k, FAST);
    assert_eq!(r2.2, "s2", "A6: K2 -> s2 (Basic, not private), got {:?}", r2.2);
    assert!(at_once(r2.3), "A6: K2 at once");
}

#[test]
fn a7() {
    let w = start("balance first\n    option prefer-last-server\n    max-keep-alive-queue 0\n", "", Some("NTLM"));
    let mut k = w.client();
    let r1 = send_and_read(&mut k, AUTH);
    assert_eq!(r1.0, "401", "A7: K1 401, got {:?}", r1.0);
    assert_eq!(r1.2, "s1", "A7: K1 -> s1, got {:?}", r1.2);
    let mut c = w.client();
    c.write_all(SLOW.as_bytes()).expect("write");
    thread::sleep(Duration::from_millis(200));
    let r2 = send_and_read(&mut k, FAST);
    assert_eq!(r2.2, "s1", "A7: K2 -> s1 (401 + prefer-last, limit does not apply), got {:?}", r2.2);
    assert_eq!(r2.1, 1, "A7: K2 on K's own connection");
    assert!(!at_once(r2.3), "A7: K2 queued");
}

// ---------- L rows: config load ----------

#[test]
fn l1() {
    let cfg = "global\n  nbthread 1\ndefaults\n  mode http\nfrontend f\n  bind 127.0.0.1:12345\n  default_backend b\nbackend b\n  max-keep-alive-queue\n  server s1 127.0.0.1:12346 maxconn 1\n  server s2 127.0.0.1:12347 maxconn 1\n";
    let (code, out) = config_check(cfg);
    assert_eq!(code, 1, "L1: fatal, got {code}");
    assert!(out.contains("max-keep-alive-queue"), "L1: mentions the option, got: {out}");
}

#[test]
fn l2() {
    let cfg = "global\n  nbthread 1\ndefaults\n  mode http\nfrontend f\n  bind 127.0.0.1:12345\n  default_backend b\nbackend b\n  max-keep-alive-queue 5x\n  server s1 127.0.0.1:12346 maxconn 1\n  server s2 127.0.0.1:12347 maxconn 1\n";
    let (code, out) = config_check(cfg);
    assert_eq!(code, 1, "L2: fatal, got {code}");
    assert!(out.contains("unexpected character 'x' in integer value '5x'"), "L2: message, got: {out}");
}

#[test]
fn l3() {
    let cfg = "global\n  nbthread 1\ndefaults\n  mode http\nfrontend f\n  bind 127.0.0.1:12345\n  default_backend b\nbackend b\n  max-keep-alive-queue abc\n  server s1 127.0.0.1:12346 maxconn 1\n  server s2 127.0.0.1:12347 maxconn 1\n";
    let (code, out) = config_check(cfg);
    assert_eq!(code, 1, "L3: fatal, got {code}");
    assert!(out.contains("unexpected character 'a' in integer value 'abc'"), "L3: message, got: {out}");
}

#[test]
fn l4() {
    // `0x10` is parsed with strtol base 0 -> 16 (a large limit, so K may queue on s1).
    let w = start("balance first\n    http-reuse never\n    option prefer-last-server\n    max-keep-alive-queue 0x10\n", "", None);
    let mut k = w.client();
    let r1 = send_and_read(&mut k, FAST);
    assert_eq!(r1.2, "s1", "L4: K1 -> s1, got {:?}", r1.2);
    let mut c = w.client();
    c.write_all(SLOW.as_bytes()).expect("write");
    thread::sleep(Duration::from_millis(200));
    let r2 = send_and_read(&mut k, FAST);
    assert_eq!(r2.2, "s1", "L4: K2 -> s1 (0x10 = 16, queue allowed), got {:?}", r2.2);
    assert_eq!(r2.1, 1, "L4: K2 on K's own connection");
    assert!(!at_once(r2.3), "L4: K2 queued (~0.8s)");
}

#[test]
fn l5() {
    let cfg = "global\n  nbthread 1\ndefaults\n  mode http\nfrontend f\n  bind 127.0.0.1:12345\n  max-keep-alive-queue 3\n  default_backend b\nbackend b\n  server s1 127.0.0.1:12346 maxconn 1\n  server s2 127.0.0.1:12347 maxconn 1\n";
    let (code, out) = config_check(cfg);
    assert_eq!(code, 0, "L5: loads, got {code}: {out}");
    assert!(out.contains("max-keep-alive-queue will be ignored because frontend"), "L5: warning, got: {out}");
}

#[test]
fn l6() {
    let w = start("balance first\n    http-reuse never\n    option prefer-last-server\n", "  max-keep-alive-queue 0\n", None);
    let mut k = w.client();
    let r1 = send_and_read(&mut k, FAST);
    assert_eq!(r1.2, "s1", "L6: K1 -> s1, got {:?}", r1.2);
    let mut c = w.client();
    c.write_all(SLOW.as_bytes()).expect("write");
    thread::sleep(Duration::from_millis(200));
    let r2 = send_and_read(&mut k, FAST);
    assert_eq!(r2.2, "s2", "L6: K2 -> s2 (inherited 0 -> never queue), got {:?}", r2.2);
    assert!(at_once(r2.3), "L6: K2 at once");
}

// ---------- H row: hash algorithms are not asked (`BE_LB_KIND_HI`) ----------

/// Under `balance uri` the preference is skipped: K's requests follow the hash of their URI,
/// so across several URIs both servers answer, though K holds a private connection.
#[test]
fn h1() {
    let w = start("balance uri\n    http-reuse never\n    option prefer-last-server\n", "", None);
    let mut k = w.client();
    let mut seen = std::collections::BTreeSet::new();
    for i in 0..12 {
        let r = send_and_read(&mut k, &format!("GET /u{i} HTTP/1.1\r\nHost: x\r\n\r\n"));
        seen.insert(r.2);
    }
    assert_eq!(seen.len(), 2, "H1: the URI hash picks both servers, got {seen:?}");
}

// ---------- The same B2 setup, the lines coming from `defaults` or a `listen` section ----------

/// B2 with `option prefer-last-server` and `max-keep-alive-queue 0`'s sibling set in `defaults`.
#[test]
fn d1_defaults() {
    let w = start("balance first\n    http-reuse never\n", "  option prefer-last-server\n", None);
    let mut k = w.client();
    let r1 = send_and_read(&mut k, FAST);
    assert_eq!(r1.2, "s1", "D1: K1 -> s1, got {:?}", r1.2);
    let mut c = w.client();
    c.write_all(SLOW.as_bytes()).expect("write");
    thread::sleep(Duration::from_millis(200));
    let r2 = send_and_read(&mut k, FAST);
    assert_eq!(r2.2, "s1", "D1: K2 -> s1 (inherited prefer-last), got {:?}", r2.2);
    assert!(!at_once(r2.3), "D1: K2 queued");
}

/// B4 in a `listen` section: the limit 0 sends K to s2 at once.
#[test]
fn d2_listen_limit() {
    let w = start_in("balance first\n  http-reuse never\n  option prefer-last-server\n  max-keep-alive-queue 0\n", "", None, true);
    let mut k = w.client();
    let r1 = send_and_read(&mut k, FAST);
    assert_eq!(r1.2, "s1", "D2: K1 -> s1, got {:?}", r1.2);
    let mut c = w.client();
    c.write_all(SLOW.as_bytes()).expect("write");
    thread::sleep(Duration::from_millis(200));
    let r2 = send_and_read(&mut k, FAST);
    assert_eq!(r2.2, "s2", "D2: K2 -> s2 (listen limit 0), got {:?}", r2.2);
    assert!(at_once(r2.3), "D2: K2 at once");
}

/// B2 in a `listen` section: K queues on s1.
#[test]
fn d3_listen_prefer() {
    let w = start_in("balance first\n  http-reuse never\n  option prefer-last-server\n", "", None, true);
    let mut k = w.client();
    let r1 = send_and_read(&mut k, FAST);
    assert_eq!(r1.2, "s1", "D3: K1 -> s1, got {:?}", r1.2);
    let mut c = w.client();
    c.write_all(SLOW.as_bytes()).expect("write");
    thread::sleep(Duration::from_millis(200));
    let r2 = send_and_read(&mut k, FAST);
    assert_eq!(r2.2, "s1", "D3: K2 -> s1 (listen prefer-last), got {:?}", r2.2);
    assert_eq!(r2.1, 1, "D3: K2 on K's own connection");
    assert!(!at_once(r2.3), "D3: K2 queued");
}
