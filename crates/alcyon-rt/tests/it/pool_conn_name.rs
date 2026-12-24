// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
//! `server ... pool-conn-name <expr>` (and `default-server pool-conn-name <expr>`) against the
//! real binary (T281).
//!
//! Every expected sequence was measured on HAProxy 3.5-dev11 (`/var/tmp/qwen-next-eval/oracle/haproxy`),
//! and verified to fail on the Alcyon base binary. The backend numbers the connections it accepts in
//! arrival order and returns them in an `X-Conn` header; the proxy uses `http-reuse always` so the
//! server's idle connection pool is exercised.
//!
//! What the numbers say, in the sources' terms (`srv_parse_pool_conn_name`, `connect_server`,
//! `be_calculate_conn_hash`, `be_reuse_connection`):
//! - `pool-conn-name <expr>` partitions the server's idle connection pool by the evaluated sample
//!   expression: a request only reuses a pooled connection whose stored key matches the current
//!   request's key, so requests with different `x-tenant` values do not share a server connection.
//! - without `pool-conn-name`, all requests on the server share the pooled connection.
//! - the expression is inherited from `default-server` unless a server sets its own.
//! - an invalid or missing expression is refused at config load.

use crate::common;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};
use tempfile::NamedTempFile;

/// A backend that numbers its accepted connections in arrival order and returns the id in an
/// `X-Conn` header, keeping the connection open (keep-alive) so the proxy's server idle pool is
/// exercised.
fn backend() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind backend");
    let addr = listener.local_addr().expect("addr");
    let count = Arc::new(AtomicUsize::new(0));
    thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut s) = stream else { continue };
            let id = count.fetch_add(1, Ordering::SeqCst) + 1;
            thread::spawn(move || {
                let mut buf = [0u8; 4096];
                while let Ok(n) = s.read(&mut buf) {
                    if n == 0 {
                        break;
                    }
                    let rsp = format!("HTTP/1.1 200 OK\r\nContent-Length: 0\r\nX-Conn: {id}\r\n\r\n");
                    if s.write_all(rsp.as_bytes()).is_err() {
                        break;
                    }
                }
            });
        }
    });
    addr
}

struct Proxy {
    child: Child,
    _cfg: NamedTempFile,
    fe: SocketAddr,
}

impl Drop for Proxy {
    fn drop(&mut self) {
        common::stop(&mut self.child);
    }
}

/// Starts the proxy (Alcyon, or the HAProxy oracle when `T281_ORACLE` is set) on `fe`.
fn start(cfg: &str, fe: SocketAddr) -> Proxy {
    let mut f = NamedTempFile::new().expect("tmp");
    f.write_all(cfg.as_bytes()).expect("write cfg");
    let bin = std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string());
    let mut child = Command::new(bin)
        .arg("-f")
        .arg(f.path())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn proxy");
    let deadline = Instant::now() + Duration::from_secs(5);
    while TcpStream::connect(fe).is_err() {
        assert!(Instant::now() < deadline, "proxy never started listening on {fe}");
        thread::sleep(Duration::from_millis(20));
    }
    Proxy { child, _cfg: f, fe }
}

/// Sends `reqs` sequential requests (each `GET /` with the given `x-tenant` header, `None` for
/// absent) over a single keep-alive client connection, and returns the `X-Conn` id of each
/// request's response as a string.
fn cids(p: &Proxy, tenants: &[Option<&str>]) -> Vec<String> {
    let mut c = TcpStream::connect(p.fe).expect("connect");
    c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let mut out = Vec::new();
    for tenant in tenants {
        let mut req = String::from("GET / HTTP/1.1\r\nHost: x\r\n");
        if let Some(t) = tenant {
            req.push_str(&format!("X-Tenant: {t}\r\n"));
        }
        req.push_str("\r\n");
        c.write_all(req.as_bytes()).unwrap();
        let mut resp = Vec::new();
        let mut buf = [0u8; 4096];
        while !resp.windows(4).any(|w| w == b"\r\n\r\n") {
            match c.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => resp.extend_from_slice(&buf[..n]),
            }
        }
        // Extract the X-Conn header value. The header name may be lowercased by the proxy
        // (HAProxy normalizes response header names), so match case-insensitively.
        let text = String::from_utf8_lossy(&resp);
        let conn = text
            .lines()
            .find_map(|l| {
                let l = l.to_ascii_lowercase();
                l.strip_prefix("x-conn: ").map(|v| v.trim().to_string())
            })
            .unwrap_or_else(|| "MISSING".to_string());
        out.push(conn);
    }
    c.shutdown(std::net::Shutdown::Both).ok();
    out
}

/// Runs a scenario: `server_extra` is appended to the server line, `default_server_extra` is
/// appended to a `default-server` line (if not empty), and returns the observed CIDs for `tenants`.
fn run(server_extra: &str, default_server_extra: &str, be: SocketAddr, tenants: &[Option<&str>]) -> Vec<String> {
    let fe = common::reserve_addr();
    let dse = if default_server_extra.is_empty() {
        String::new()
    } else {
        format!("  default-server {default_server_extra}\n")
    };
    let p = start(
        &format!(
            "global\n  nbthread 1\ndefaults\n  mode http\n  timeout connect 2s\n  timeout client 5s\n  timeout server 5s\n\
             listen sender\n  bind {fe}\n  http-reuse always\n{dse}  server srv {be} {server_extra}\n"
        ),
        fe,
    );
    let c = cids(&p, tenants);
    c
}

// P1: pool-conn-name partitions the idle pool by the evaluated expression.
#[test]
fn p1_pool_conn_name_partitions() {
    let be = backend();
    let tenants = [Some("alpha"), Some("alpha"), Some("beta"), Some("alpha"), Some("beta")];
    let cids = run("pool-conn-name req.hdr(x-tenant) pool-low-conn 1", "", be, &tenants);
    // alpha reuses its own pooled connection, beta gets a distinct one and reuses it:
    // [A, A, B, A, B] with A != B. `pool-low-conn 1` keeps the second key's connection in
    // the idle pool (matching the oracle, which otherwise drops it once the pool is full).
    assert_eq!(cids.len(), 5, "expected 5 cids, got {cids:?}");
    assert_eq!(cids[0], cids[1], "alpha should reuse: {cids:?}");
    assert_eq!(cids[3], cids[0], "alpha should reuse: {cids:?}");
    assert_eq!(cids[2], cids[4], "beta should reuse: {cids:?}");
    assert_ne!(cids[0], cids[2], "alpha and beta must not share: {cids:?}");
}

// P2: a request with an absent x-tenant does not reuse a request's pooled connection.
#[test]
fn p2_absent_header_distinct() {
    let be = backend();
    let tenants = [Some("alpha"), None, Some("alpha"), None];
    let cids = run("pool-conn-name req.hdr(x-tenant) pool-low-conn 1", "", be, &tenants);
    assert_eq!(cids.len(), 4, "expected 4 cids, got {cids:?}");
    // alpha reuses its connection, but absent-tenant requests get a distinct connection.
    assert_eq!(cids[0], cids[2], "alpha should reuse: {cids:?}");
    assert_ne!(cids[0], cids[1], "absent x-tenant must not reuse alpha's: {cids:?}");
    assert_eq!(cids[1], cids[3], "absent x-tenant should reuse its own: {cids:?}");
}

// P3a: pool-conn-name inherited from default-server.
#[test]
fn p3a_default_server_inherited() {
    let be = backend();
    let tenants = [Some("alpha"), Some("beta"), Some("alpha"), Some("beta")];
    let cids = run("", "pool-conn-name req.hdr(x-tenant) pool-low-conn 1", be, &tenants);
    assert_eq!(cids.len(), 4, "expected 4 cids, got {cids:?}");
    assert_eq!(cids[0], cids[2], "alpha should reuse: {cids:?}");
    assert_eq!(cids[1], cids[3], "beta should reuse: {cids:?}");
    assert_ne!(cids[0], cids[1], "alpha and beta must not share: {cids:?}");
}

// P3b: a server's own pool-conn-name overrides the default-server one.
#[test]
fn p3b_server_override() {
    let be = backend();
    // s1 inherits pool-conn-name req.hdr(x-tenant) from default-server, but here we override it
    // with req.hdr(x-other) which is never set, so all requests share one connection.
    let tenants = [Some("alpha"), Some("beta"), Some("alpha"), Some("beta")];
    let cids = run(
        "pool-conn-name req.hdr(x-other) pool-low-conn 1",
        "pool-conn-name req.hdr(x-tenant)",
        be,
        &tenants,
    );
    assert_eq!(cids.len(), 4, "expected 4 cids, got {cids:?}");
    // x-other is absent for every request -> all share one connection.
    assert_eq!(cids[0], cids[1], "all should share (x-other absent): {cids:?}");
    assert_eq!(cids[1], cids[2], "all should share (x-other absent): {cids:?}");
    assert_eq!(cids[2], cids[3], "all should share (x-other absent): {cids:?}");
}

// P4: control - without pool-conn-name, alpha and beta share the same pooled connection.
#[test]
fn p4_control_shared() {
    let be = backend();
    let tenants = [Some("alpha"), Some("beta"), Some("alpha"), Some("beta")];
    let cids = run("", "", be, &tenants);
    assert_eq!(cids.len(), 4, "expected 4 cids, got {cids:?}");
    assert_eq!(cids[0], cids[1], "alpha and beta must share: {cids:?}");
    assert_eq!(cids[1], cids[2], "alpha and beta must share: {cids:?}");
    assert_eq!(cids[2], cids[3], "alpha and beta must share: {cids:?}");
}

// P5: `pool-conn-name` must be parsed and validated as a sample expression at config load, so
// a missing expression or an invalid expression is refused (rc=1) for the right reason -- not
// as "not supported". `alcyon -c` validates the config without listening.
fn check_bin() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

/// Run `<bin> -c -f <cfg>` (config check only, no listen) and return (exit code, output).
fn check_cfg(name: &str, body: &str) -> (Option<i32>, String) {
    let p = std::env::temp_dir().join(format!(
        "alcyon_pool_conn_name_{}_{}",
        std::process::id(),
        name
    ));
    std::fs::write(&p, body).expect("write config");
    let out = Command::new(check_bin())
        .arg("-c")
        .arg("-f")
        .arg(&p)
        .output()
        .expect("run alcyon -c");
    let _ = std::fs::remove_file(&p);
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    (out.status.code(), text)
}

// P5a: `pool-conn-name` with a missing expression is refused at config load.
#[test]
fn p5a_missing_expr_rejected() {
    let cfg = "global\n  nbthread 1\ndefaults\n  mode http\n  timeout connect 2s\n  timeout client 5s\n  timeout server 5s\n\
               listen sender\n  bind 127.0.0.1:39901\n  http-reuse always\n\
               backend be\n  server srv 127.0.0.1:39902 pool-conn-name\n";
    let (code, err) = check_cfg("p5a", cfg);
    assert!(
        !code.map_or(false, |c| c == 0),
        "missing expression must be rejected at config load, but check passed (rc={code:?})"
    );
    assert!(
        err.contains("as argument"),
        "missing expression must be rejected as a missing argument, not as unsupported: {err}"
    );
    assert!(
        !err.contains("not supported"),
        "missing expression must not be rejected as 'not supported': {err}"
    );
}

// P5b: `pool-conn-name` with an invalid sample expression is refused at config load.
#[test]
fn p5b_invalid_expr_rejected() {
    let cfg = "global\n  nbthread 1\ndefaults\n  mode http\n  timeout connect 2s\n  timeout client 5s\n  timeout server 5s\n\
               listen sender\n  bind 127.0.0.1:39901\n  http-reuse always\n\
               backend be\n  server srv 127.0.0.1:39902 pool-conn-name nonexistent_fetch\n";
    let (code, err) = check_cfg("p5b", cfg);
    assert!(
        !code.map_or(false, |c| c == 0),
        "invalid expression must be rejected at config load, but check passed (rc={code:?})"
    );
    assert!(
        err.contains("nonexistent_fetch"),
        "invalid expression must be rejected as an unknown fetch, not as unsupported: {err}"
    );
    assert!(
        !err.contains("not supported"),
        "invalid expression must not be rejected as 'not supported': {err}"
    );
}

// P5c: `default-server pool-conn-name` with a missing expression is refused at config load (the
// same `srv_parse_pool_conn_name` argument check, but at the default-server level, which no
// individual server line carries).
#[test]
fn p5c_default_server_missing_expr_rejected() {
    let cfg = "global\n  nbthread 1\ndefaults\n  mode http\n  timeout connect 2s\n  timeout client 5s\n  timeout server 5s\n\
               listen sender\n  bind 127.0.0.1:39901\n  http-reuse always\n\
               backend be\n  default-server pool-conn-name\n  server srv 127.0.0.1:39902\n";
    let (code, err) = check_cfg("p5c", cfg);
    assert!(
        !code.map_or(false, |c| c == 0),
        "missing expression must be rejected at config load, but check passed (rc={code:?})"
    );
    assert!(
        err.contains("as argument"),
        "missing expression must be rejected as a missing argument, not as unsupported: {err}"
    );
    assert!(
        !err.contains("not supported"),
        "missing expression must not be rejected as 'not supported': {err}"
    );
}

/// `1` for each request that opened a TLS connection to the server, `0` for each that took a
/// pooled one: one client, a request for each `(x-sni, x-name)` pair.
fn tls_opens(server_extra: &str, asks: &[(&str, &str)]) -> Vec<String> {
    let (fe, rcv) = (common::reserve_addr(), common::reserve_addr());
    let ck = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).expect("cert");
    let mut pem = NamedTempFile::new().expect("tmp");
    write!(pem, "{}{}", ck.cert.pem(), ck.key_pair.serialize_pem()).expect("write pem");
    let cfg = format!(
        "global\n  nbthread 1\ndefaults\n  mode http\n  timeout connect 5s\n  timeout client 5s\n  timeout server 5s\n\
         listen sender\n  bind {fe}\n  http-reuse always\n  server srv {rcv} ssl verify none sni req.hdr(x-sni) pool-low-conn 4 {server_extra}\n\
         listen receiver\n  bind {rcv} ssl crt {}\n  http-request return status 200 hdr x-first %[http_first_req]\n",
        pem.path().display()
    );
    let p = start(&cfg, fe);
    let mut c = TcpStream::connect(p.fe).expect("connect");
    c.set_read_timeout(Some(Duration::from_secs(5))).expect("timeout");
    asks.iter()
        .map(|(sni, name)| {
            c.write_all(format!("GET / HTTP/1.1\r\nHost: x\r\nx-sni: {sni}\r\nx-name: {name}\r\n\r\n").as_bytes()).expect("send");
            let (mut head, mut b) = (Vec::new(), [0u8; 1]);
            while !head.ends_with(b"\r\n\r\n") && c.read(&mut b).is_ok_and(|n| n == 1) {
                head.push(b[0]);
            }
            let head = String::from_utf8_lossy(&head).to_ascii_lowercase();
            head.lines().find_map(|l| l.strip_prefix("x-first: ")).unwrap_or("none").to_string()
        })
        .collect()
}

/// `server_parse_exprs`: the `sni` names the pooled connections of a TLS server only when it
/// has no `pool-conn-name` (the reg-test `connection/http_reuse_conn_hash.vtc`).
#[test]
fn p6_the_name_stands_in_for_the_sni() {
    let asks = [("a", "1"), ("b", "1"), ("b", "2"), ("c", "2"), ("a", "1")];
    assert_eq!(tls_opens("pool-conn-name req.hdr(x-name)", &asks), ["1", "0", "1", "0", "0"]);
    assert_eq!(tls_opens("", &asks), ["1", "1", "0", "1", "0"]);
    // A name without a value is a name of its own, whatever the sni.
    assert_eq!(tls_opens("pool-conn-name req.hdr(x-none)", &asks), ["1", "0", "0", "0", "0"]);
}

/// A server without a port is connected where each request's destination says, and its
/// connections are pooled by that address (`be_calculate_conn_hash`; the same reg-test).
fn mapped_destination(ip: &str) -> Vec<String> {
    let (fe, one, two) = (common::reserve_addr(), common::reserve_addr(), common::reserve_addr());
    let part = |n: u32, a: SocketAddr| format!("listen l{n}\n  bind {ip}:{}\n  http-request return status 200 hdr x-got \"{n}/%[http_first_req]\"\n", a.port());
    let cfg = format!(
        "global\n  nbthread 1\ndefaults\n  mode http\n  timeout connect 5s\n  timeout client 5s\n  timeout server 5s\n\
         listen sender\n  bind {fe}\n  http-request set-dst-port hdr(x-port)\n  server srv {ip}:0 pool-low-conn 4\n{}{}",
        part(1, one),
        part(2, two)
    );
    let p = start(&cfg, fe);
    let mut c = TcpStream::connect(p.fe).expect("connect");
    c.set_read_timeout(Some(Duration::from_secs(5))).expect("timeout");
    [one, one, two, one, two]
        .iter()
        .map(|a| {
            c.write_all(format!("GET / HTTP/1.1\r\nHost: x\r\nx-port: {}\r\n\r\n", a.port()).as_bytes()).expect("send");
            let (mut head, mut b) = (Vec::new(), [0u8; 1]);
            while !head.ends_with(b"\r\n\r\n") && c.read(&mut b).is_ok_and(|n| n == 1) {
                head.push(b[0]);
            }
            let head = String::from_utf8_lossy(&head).to_ascii_lowercase();
            head.lines().find_map(|l| l.strip_prefix("x-got: ")).unwrap_or("none").to_string()
        })
        .collect()
}

#[test]
fn p7_a_mapped_destination_is_part_of_the_key() {
    assert_eq!(mapped_destination("127.0.0.1"), ["1/1", "1/0", "2/1", "1/0", "2/0"]);
    assert_eq!(mapped_destination("[::1]"), ["1/1", "1/0", "2/1", "1/0", "2/0"]);
}
