// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
//! `option http-use-proxy-header`: a request whose target is not origin-form (an absolute
//! URI or `CONNECT x:443`) is treated as a forward-proxy request: basic auth reads
//! `Proxy-Authorization`, and `http-request auth` answers 407 with `Proxy-Authenticate`.
//! Measured on HAProxy 3.5-dev11 (the oracle), rows U1-U6 / P1-P2 in the task table.

use crate::common;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

struct Alcyon(Child, std::path::PathBuf);

impl Drop for Alcyon {
    fn drop(&mut self) {
        common::stop(&mut self.0);
        let _ = std::fs::remove_dir_all(&self.1);
    }
}

/// The proxy's captured stderr, for the assertion message.
fn stderr_of(dir: &std::path::Path) -> String {
    std::fs::read_to_string(dir.join("stderr.log")).unwrap_or_default()
}

/// Starts alcyon on `cfg` (`{sock}` replaced by the stats socket path), waits for `addrs`.
fn start(tag: &str, cfg: &str, addrs: &[SocketAddr]) -> (Alcyon, String) {
    let dir = std::env::temp_dir().join(format!("qh-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let sock = dir.join("cli.sock").display().to_string();
    let path = dir.join("c.cfg");
    std::fs::write(&path, cfg.replace("{sock}", &sock).replace("{dir}", &dir.display().to_string())).unwrap();
    let err_path = dir.join("stderr.log");
    let err_file = std::fs::File::create(&err_path).unwrap();
    let bin = std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string());
    let child = Command::new(bin).arg("-f").arg(&path).stdout(Stdio::null()).stderr(Stdio::from(err_file)).spawn().unwrap();
    let alcyon = Alcyon(child, dir);
    for a in addrs {
        assert!(common::wait_listening(*a), "alcyon did not listen on {a}\n--- stderr ---\n{}", stderr_of(&alcyon.1));
    }
    let deadline = Instant::now() + Duration::from_secs(5);
    while !std::path::Path::new(&sock).exists() {
        assert!(Instant::now() < deadline, "no stats socket\n--- stderr ---\n{}", stderr_of(&alcyon.1));
        std::thread::sleep(Duration::from_millis(20));
    }
    (alcyon, sock)
}

/// One request on a new connection; the whole raw answer.
fn get(addr: SocketAddr, req: &[u8]) -> Vec<u8> {
    let mut s = TcpStream::connect_timeout(&addr, Duration::from_secs(2)).expect("connect");
    s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    s.write_all(req).unwrap();
    let mut out = Vec::new();
    let _ = s.read_to_end(&mut out);
    out
}

/// A backend thread: accepts one connection, records the raw request, answers 200.
fn answer_once(listener: &TcpListener) -> std::thread::JoinHandle<String> {
    let listener = listener.try_clone().unwrap();
    std::thread::spawn(move || {
        backend_request(&listener)
    })
}

/// The raw request the backend received on the next connection.
fn backend_request(listener: &TcpListener) -> String {
    listener.set_nonblocking(true).unwrap();
    let deadline = Instant::now() + Duration::from_secs(3);
    let (mut c, _) = loop {
        match listener.accept() {
            Ok(x) => break x,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                if Instant::now() >= deadline { return String::new(); }
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(e) => panic!("backend accept: {e}"),
        }
    };
    listener.set_nonblocking(false).unwrap();
    c.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    let mut data = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        match c.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                data.extend_from_slice(&buf[..n]);
                if data.windows(4).any(|w| w == b"\r\n\r\n") { break; }
            }
            Err(_) => break,
        }
    }
    let _ = c.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\nconnection: close\r\n\r\n");
    String::from_utf8_lossy(&data).into_owned()
}

#[test]
fn test_http_use_proxy_header_rows() {
    // A backend that records one request and answers 200.
    let be = TcpListener::bind("127.0.0.1:0").expect("backend");
    let be_addr = be.local_addr().unwrap();

    let a = common::reserve_addr();
    let cfg = format!(
        "global\n  stats socket {{sock}} level admin\nuserlist u\n  user bob insecure-password pw\ndefaults\n  mode http\n  timeout client 5s\n  timeout server 5s\n  timeout connect 1s\nfrontend f\n  option http-use-proxy-header\n  bind {a}\n  http-request auth realm R if !{{ http_auth(u) }}\n  default_backend b\nbackend b\n  server s 127.0.0.1:{be}\n",
        a = a,
        be = be_addr.port(),
    );
    let (alcyon, _sock) = start("t-use-px-hdr", &cfg, &[a]);
    let dir = alcyon.1.clone();

    let cred = "Basic Ym9iOnB3";
    let mut bad = Vec::new();

    // U1: absolute URI, no credentials -> 407 Unauthorized + proxy-authenticate.
    let r = get(a, b"GET http://x/a HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
    let s = String::from_utf8_lossy(&r);
    if !s.starts_with("HTTP/1.1 407 Unauthorized\r\n") || !s.to_ascii_lowercase().contains("proxy-authenticate: basic realm=\"r\"") {
        bad.push(format!("U1: got {s:?}"));
    }

    // U2: origin-form -> 401 + www-authenticate (not proxied).
    let r = get(a, b"GET /a HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
    let s = String::from_utf8_lossy(&r);
    if !s.starts_with("HTTP/1.1 401") || !s.to_ascii_lowercase().contains("www-authenticate: basic realm=\"r\"") {
        bad.push(format!("U2: got {s:?}"));
    }

    // U3: absolute URI + Proxy-Authorization -> 200, server sees proxy-authorization.
    let be_thread = answer_once(&be);
    let req = format!("GET http://x/a HTTP/1.1\r\nHost: x\r\nProxy-Authorization: {cred}\r\nConnection: close\r\n\r\n");
    let r = get(a, req.as_bytes());
    let s = String::from_utf8_lossy(&r);
    if !s.starts_with("HTTP/1.1 200") {
        bad.push(format!("U3: got {s:?}"));
    }
    let seen = be_thread.join().unwrap();
    if !seen.to_ascii_lowercase().contains("proxy-authorization: basic ym9ionb3") {
        bad.push(format!("U3: backend saw {seen:?}"));
    }

    // U4: absolute URI + Authorization -> 407 (basic auth reads Proxy-Authorization).
    let req = format!("GET http://x/a HTTP/1.1\r\nHost: x\r\nAuthorization: {cred}\r\nConnection: close\r\n\r\n");
    let r = get(a, req.as_bytes());
    let s = String::from_utf8_lossy(&r);
    if !s.starts_with("HTTP/1.1 407") {
        bad.push(format!("U4: got {s:?}"));
    }

    // U5: origin-form + Proxy-Authorization -> 401.
    let req = format!("GET /a HTTP/1.1\r\nHost: x\r\nProxy-Authorization: {cred}\r\nConnection: close\r\n\r\n");
    let r = get(a, req.as_bytes());
    let s = String::from_utf8_lossy(&r);
    if !s.starts_with("HTTP/1.1 401") {
        bad.push(format!("U5: got {s:?}"));
    }

    // U6: CONNECT -> 407 Unauthorized + proxy-authenticate.
    let r = get(a, b"CONNECT x:443 HTTP/1.1\r\nHost: x:443\r\nConnection: close\r\n\r\n");
    let s = String::from_utf8_lossy(&r);
    if !s.starts_with("HTTP/1.1 407 Unauthorized\r\n") || !s.to_ascii_lowercase().contains("proxy-authenticate: basic realm=\"r\"") {
        bad.push(format!("U6: got {s:?}"));
    }

    let stderr = stderr_of(&dir);
    if stderr.contains("not implemented") {
        bad.push(format!("unexpected 'not implemented' warning in stderr: {stderr:?}"));
    }

    assert!(bad.is_empty(), "{}\n--- stderr ---\n{}", bad.join("\n"), stderr);
}

/// P1/P2: no auth rule; `Proxy-Connection` is ignored with or without the option.
#[test]
fn test_http_use_proxy_header_proxy_connection() {
    let be = TcpListener::bind("127.0.0.1:0").expect("backend");
    let be_addr = be.local_addr().unwrap();

    let a = common::reserve_addr();
    let cfg = format!(
        "global\n  stats socket {{sock}} level admin\ndefaults\n  mode http\n  timeout client 5s\n  timeout server 5s\n  timeout connect 1s\nfrontend f\n  option http-use-proxy-header\n  bind {a}\n  default_backend b\nbackend b\n  server s 127.0.0.1:{be}\n",
        a = a,
        be = be_addr.port(),
    );
    let (alcyon, _sock) = start("t-use-px-hdr-p", &cfg, &[a]);
    let dir = alcyon.1.clone();

    let mut bad = Vec::new();

    // P1: absolute URI + Proxy-Connection: close -> 200, connection kept open.
    let be_thread = answer_once(&be);
    let r = get(a, b"GET http://x/a HTTP/1.1\r\nHost: x\r\nProxy-Connection: close\r\n\r\n");
    let s = String::from_utf8_lossy(&r);
    if !s.starts_with("HTTP/1.1 200") {
        bad.push(format!("P1: got {s:?}"));
    }
    let _ = be_thread.join().unwrap();

    // P2: absolute URI HTTP/1.0 + Proxy-Connection: keep-alive -> 200 + connection: close, closed.
    let be_thread = answer_once(&be);
    let r = get(a, b"GET http://x/a HTTP/1.0\r\nHost: x\r\nProxy-Connection: keep-alive\r\n\r\n");
    let s = String::from_utf8_lossy(&r);
    if !s.starts_with("HTTP/1.0 200") && !s.starts_with("HTTP/1.1 200") {
        bad.push(format!("P2: got {s:?}"));
    }
    if !s.to_ascii_lowercase().contains("connection: close") {
        bad.push(format!("P2: no connection: close in {s:?}"));
    }
    let _ = be_thread.join().unwrap();

    assert!(bad.is_empty(), "{}\n--- stderr ---\n{}", bad.join("\n"), stderr_of(&dir));
}

/// `http_auth_group` / `http_auth_user` / `http_auth` read `Proxy-Authorization` under the
/// option (measured on the oracle: `grp=bob user=bob auth=1` for a U3-style request).
#[test]
fn test_http_use_proxy_header_auth_fetches() {
    let a = common::reserve_addr();
    let cfg = format!(
        "global\n  stats socket {{sock}} level admin\nuserlist u\n  user bob insecure-password pw\n  group g1 users bob\ndefaults\n  mode http\n  timeout client 5s\n  timeout server 5s\n  timeout connect 1s\nfrontend f\n  option http-use-proxy-header\n  bind {a}\n  http-request return status 200 content-type text/plain lf-string \"grp=%[http_auth_group(u)] user=%[http_auth_user] auth=%[http_auth(u)]\"\nbackend b\n  server s 127.0.0.1:9\n",
        a = a,
    );
    let (alcyon, _sock) = start("t-use-px-hdr-fetch", &cfg, &[a]);
    let dir = alcyon.1.clone();

    let cred = "Basic Ym9iOnB3";
    let r = get(a, format!("GET http://x/a HTTP/1.1\r\nHost: x\r\nProxy-Authorization: {cred}\r\nConnection: close\r\n\r\n").as_bytes());
    let s = String::from_utf8_lossy(&r);
    let body = s.split("\r\n\r\n").nth(1).unwrap_or("").trim().to_string();
    assert!(s.starts_with("HTTP/1.1 200") && body == "grp=bob user=bob auth=1", "got {s:?}\n--- stderr ---\n{}", stderr_of(&dir));
}

/// `http_auth_bearer` with no argument calls `get_http_auth`, so under `option
/// http-use-proxy-header` on an absolute URI it reads `Proxy-Authorization` (confirmed on
/// HAProxy 3.5-dev11); with an explicit header argument it reads that header. `no option
/// http-use-proxy-header` in a `listen` clears the defaults option and yields 401.
#[test]
fn test_http_use_proxy_header_bearer_and_negation() {
    let a = common::reserve_addr();
    let b = common::reserve_addr();
    let cfg = format!(
        "global\n  stats socket {{sock}} level admin\nuserlist u\n  user bob insecure-password pw\ndefaults\n  mode http\n  timeout client 5s\n  timeout server 5s\n  timeout connect 1s\n  option http-use-proxy-header\nfrontend f\n  bind {a}\n  http-request return status 200 content-type text/plain lf-string \"bearer=%[http_auth_bearer] explicit=%[http_auth_bearer(Authorization)]\"\nlisten l\n  no option http-use-proxy-header\n  bind {b}\n  http-request auth realm R if !{{ http_auth(u) }}\n  http-request return status 200 content-type text/plain string ok\n",
        a = a,
        b = b,
    );
    let (alcyon, _sock) = start("t-use-px-hdr-bearer", &cfg, &[a, b]);
    let dir = alcyon.1.clone();

    // `http_auth_bearer` reads `Proxy-Authorization` on an absolute URI under the option;
    // explicit `http_auth_bearer(Authorization)` still reads `Authorization`.
    let r = get(a, b"GET http://x/a HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer tok123\r\nProxy-Authorization: Bearer px999\r\nConnection: close\r\n\r\n");
    let s = String::from_utf8_lossy(&r);
    let body = s.split("\r\n\r\n").nth(1).unwrap_or("").trim().to_string();
    assert!(s.starts_with("HTTP/1.1 200") && body == "bearer=px999 explicit=tok123", "bearer got {s:?}\n--- stderr ---\n{}", stderr_of(&dir));

    // `no option http-use-proxy-header` in `listen` clears the defaults option -> 401.
    let r = get(b, b"GET http://x/a HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
    let s = String::from_utf8_lossy(&r);
    assert!(
        s.starts_with("HTTP/1.1 401 Unauthorized\r\n") && s.to_ascii_lowercase().contains("www-authenticate: basic realm=\"r\""),
        "negated listen got {s:?}\n--- stderr ---\n{}",
        stderr_of(&dir)
    );
}
