// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! `healthcheck <name>` sections and `server ... healthcheck <name>` (T3xx). Every row
//! was measured on `HAProxy` 3.5-dev11 (reg-tests/checks/healthcheck-section.vtc). Set
//! `T281_ORACLE=/path/to/haproxy` to run the same file against the oracle.

use crate::common;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{channel, Receiver};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

fn bin() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

struct Proxy {
    child: Child,
    _dir: tempfile::TempDir,
    stderr: std::path::PathBuf,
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

/// Reads one request as bytes. HTTP requests are read until the head is complete
/// (`\r\n\r\n`); anything else (a redis PING, a tcp-check send) is read once.
fn read_request(s: &mut TcpStream) -> Vec<u8> {
    s.set_read_timeout(Some(Duration::from_secs(5))).ok();
    let mut got = Vec::new();
    let mut b = [0u8; 4096];
    // One read is the whole request for non-HTTP probes (redis, tcp-check send).
    if let Ok(n) = s.read(&mut b) {
        if n > 0 {
            got.extend_from_slice(&b[..n]);
        }
    }
    if got.windows(4).any(|w| w == b"\r\n\r\n") {
        return got;
    }
    // An HTTP request that arrived in more than one read: keep reading until the
    // head is complete.
    let head = String::from_utf8_lossy(&got).to_ascii_uppercase();
    if !head.starts_with("GET ") && !head.starts_with("OPTIONS ") && !head.starts_with("HEAD ") && !head.starts_with("POST ") && !head.starts_with("PUT ") && !head.starts_with("DELETE ") {
        return got;
    }
    loop {
        match s.read(&mut b) {
            Ok(0) => break,
            Ok(n) => {
                got.extend_from_slice(&b[..n]);
                if got.windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
            }
            Err(_) => break,
        }
    }
    got
}

/// A server that records each request it receives and answers `reply`.
fn recording_server(reply: &'static [u8]) -> (SocketAddr, Receiver<Vec<u8>>) {
    let (tx, rx) = channel();
    let tx = Mutex::new(tx);
    let addr = fake(move |mut s| {
        let req = read_request(&mut s);
        let _ = tx.lock().map(|t| t.send(req));
        let _ = s.write_all(reply);
    });
    (addr, rx)
}

const OK: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
const PONG: &[u8] = b"+PONG\r\n";

/// Runs the proxy on `cfg`, waits for it to listen, and returns the syslog receiver.
fn run_proxy(cfg: &str) -> (UdpSocket, Proxy) {
    let dir = tempfile::TempDir::new().expect("tmp");
    let syslog = UdpSocket::bind("127.0.0.1:0").expect("udp");
    syslog.set_read_timeout(Some(Duration::from_millis(200))).ok();
    let front = common::reserve_addr();
    let front2 = common::reserve_addr();
    let has_front2 = cfg.contains("{{FRONT2}}");
    let cfg = cfg.replace("{{SYSLOG_PORT}}", &syslog.local_addr().unwrap().port().to_string());
    let cfg = cfg.replace("{{FRONT}}", &front.to_string());
    let cfg = cfg.replace("{{FRONT2}}", &front2.to_string());
    let path = dir.path().join("p.cfg");
    std::fs::write(&path, &cfg).expect("write cfg");
    let stderr = dir.path().join("stderr.log");
    let err = std::fs::File::create(&stderr).expect("stderr file");
    let child = Command::new(bin())
        .arg("-f")
        .arg(&path)
        .stdout(Stdio::null())
        .stderr(Stdio::from(err))
        .spawn()
        .expect("spawn");
    let p = Proxy { child, _dir: dir, stderr };
    assert!(common::wait_listening(front), "never listened:\n{cfg}\nstderr:\n{}", std::fs::read_to_string(&p.stderr).unwrap_or_default());
    if has_front2 {
        assert!(common::wait_listening(front2), "never listened on f2:\n{cfg}\nstderr:\n{}", std::fs::read_to_string(&p.stderr).unwrap_or_default());
    }
    (syslog, p)
}

fn recv_req(rx: &Receiver<Vec<u8>>) -> String {
    // The first connection is a spurious one that the proxy closes without sending
    // anything (the initial check); skip empty reads.
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    loop {
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        let bytes = rx.recv_timeout(remaining).expect("the server saw no request");
        if !bytes.is_empty() {
            return String::from_utf8_lossy(&bytes).into_owned();
        }
    }
}

fn succeeded(syslog: &UdpSocket, server: &str, deadline: Duration) -> bool {
    let deadline = Instant::now() + deadline;
    let mut buf = [0u8; 2048];
    while Instant::now() < deadline {
        if let Ok((n, _)) = syslog.recv_from(&mut buf) {
            let line = String::from_utf8_lossy(&buf[..n]).into_owned();
            if line.contains(&format!("Health check for server {server}")) && line.contains("succeeded") {
                return true;
            }
        }
    }
    false
}

// ---- V1-V6: runtime behaviour ---------------------------------------------------------

fn runtime_config(be1_servers: &str, be2_servers: &str, be2_default_server: &str) -> String {
    format!(
        "defaults\n  mode tcp\n  timeout connect 5s\n  timeout client 5s\n  timeout server 5s\n  timeout check 2s\n\n\
         healthcheck http-status\n  type httpchk GET /status HTTP/1.1 www.haproxy.org\n\n\
         healthcheck http-health\n  type httpchk\n  http-check send meth GET uri /health ver HTTP/1.1\n\n\
         healthcheck tcpchk\n  type tcp-check\n  tcp-check connect\n  tcp-check send GET\\ /tcp\\ HTTP/1.0\\r\\n\n  tcp-check send Host:\\ www.haproxy.org\\r\\n\n  tcp-check send \\r\\n\n  tcp-check expect rstring (2..|3..)\n\n\
         healthcheck redis\n  type redis-check\n\n\
         backend be1\n  log 127.0.0.1:{{{{SYSLOG_PORT}}}} local0\n  option log-health-checks\n  option httpchk\n{be1_servers}\n\n\
         backend be2\n  log 127.0.0.1:{{{{SYSLOG_PORT}}}} local0\n  option log-health-checks\n{be2_default_server}{be2_servers}\n\n\
         frontend f\n  bind {{{{FRONT}}}}\n  default_backend be1\n"
    )
}

#[test]
fn v1_server_without_healthcheck_keeps_backend_option_httpchk() {
    let (srv, rx) = recording_server(OK);
    let cfg = runtime_config(
        &format!("  server srv1 {srv} check inter 100ms rise 1 fall 1"),
        "",
        "",
    );
    let (syslog, p) = run_proxy(&cfg);
    let stderr = std::fs::read_to_string(&p.stderr).unwrap_or_default();
    let req = recv_req(&rx);
    let stderr = std::fs::read_to_string(&p.stderr).unwrap_or_default();
    assert!(req.starts_with("OPTIONS / HTTP/1.0"), "request was:\n{req}\nstderr:\n{stderr}");
    assert!(!req.to_ascii_lowercase().contains("host:"), "request was:\n{req}");
    assert!(succeeded(&syslog, "be1/srv1", Duration::from_secs(5)), "check did not succeed:\n{cfg}");
}

#[test]
fn v2_named_healthcheck_httpchk_overrides_backend() {
    let (srv, rx) = recording_server(OK);
    let cfg = runtime_config(
        &format!("  server srv2 {srv} check inter 100ms rise 1 fall 1 healthcheck http-status"),
        "",
        "",
    );
    let (syslog, _p) = run_proxy(&cfg);
    let req = recv_req(&rx);
    assert!(req.starts_with("GET /status HTTP/1.1"), "request was:\n{req}");
    assert!(req.to_ascii_lowercase().contains("host: www.haproxy.org"), "request was:\n{req}");
    assert!(succeeded(&syslog, "be1/srv2", Duration::from_secs(5)), "check did not succeed:\n{cfg}");
}

#[test]
fn v3_named_healthcheck_httpchk_with_http_check_rules() {
    let (srv, rx) = recording_server(OK);
    let cfg = runtime_config(
        &format!("  server srv3 {srv} check inter 100ms rise 1 fall 1 healthcheck http-health"),
        "",
        "",
    );
    let (syslog, _p) = run_proxy(&cfg);
    let req = recv_req(&rx);
    assert!(req.starts_with("GET /health HTTP/1.1"), "request was:\n{req}");
    assert!(succeeded(&syslog, "be1/srv3", Duration::from_secs(5)), "check did not succeed:\n{cfg}");
}

#[test]
fn v4_named_healthcheck_tcp_check_rules() {
    let (srv, rx) = recording_server(OK);
    let cfg = runtime_config(
        &format!("  server srv4 {srv} check inter 100ms rise 1 fall 1 healthcheck tcpchk"),
        "",
        "",
    );
    let (syslog, _p) = run_proxy(&cfg);
    let req = recv_req(&rx);
    assert!(req.starts_with("GET /tcp HTTP/1.0"), "request was:\n{req}");
    assert!(req.to_ascii_lowercase().contains("host: www.haproxy.org"), "request was:\n{req}");
    assert!(succeeded(&syslog, "be1/srv4", Duration::from_secs(5)), "check did not succeed:\n{cfg}");
}

#[test]
fn v5_named_healthcheck_redis_check() {
    let (srv, rx) = recording_server(PONG);
    let cfg = runtime_config(
        &format!("  server srv5 {srv} check inter 100ms rise 1 fall 1 healthcheck redis"),
        "",
        "",
    );
    let (syslog, _p) = run_proxy(&cfg);
    let req = recv_req(&rx);
    assert!(req.contains("PING"), "request was:\n{req}");
    let mut buf = [0u8; 2048];
    let mut syslog_lines = String::new();
    let dl = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while std::time::Instant::now() < dl {
        if let Ok((n, _)) = syslog.recv_from(&mut buf) {
            syslog_lines.push_str(&String::from_utf8_lossy(&buf[..n]));
        }
    }
    assert!(syslog_lines.contains("be1/srv5") && syslog_lines.contains("succeeded"), "check did not succeed:\n{cfg}\nsyslog:\n{syslog_lines}");
}

#[test]
fn v6_default_server_healthcheck_is_inherited() {
    let (srv, rx) = recording_server(OK);
    // be2 is referenced by a second frontend so the soft stop completes (an
    // unreferenced backend does not stop on SIGUSR1 in Alcyon).
    let (srv1, _rx1) = recording_server(OK);
    let cfg = runtime_config(
        &format!("  server srv1 {srv1} check inter 100ms rise 1 fall 1"),
        &format!("  server ds1 {srv}"),
        "  default-server check inter 100ms rise 1 fall 1 healthcheck http-health\n",
    )
    .replace(
        "  default_backend be1\n",
        "  default_backend be1\n\nfrontend f2\n  bind {{FRONT2}}\n  default_backend be2\n",
    );
    let (syslog, p) = run_proxy(&cfg);
    let req = recv_req(&rx);
    assert!(req.starts_with("GET /health HTTP/1.1"), "request was:\n{req}");
    let stderr = std::fs::read_to_string(&p.stderr).unwrap_or_default();
    assert!(succeeded(&syslog, "be2/ds1", Duration::from_secs(5)), "check did not succeed:\n{cfg}\nstderr:\n{stderr}");
}

// ---- L1-L5: load checks ----------------------------------------------------------------

fn load_check(cfg: &str) -> (bool, String) {
    let dir = tempfile::TempDir::new().expect("tmp");
    let path = dir.path().join("p.cfg");
    std::fs::write(&path, cfg).expect("write cfg");
    let out = Command::new(bin()).arg("-c").arg("-f").arg(&path).output().expect("run -c");
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    (out.status.success(), text)
}

#[test]
fn l1_missing_name_for_healthcheck_section() {
    let (ok, text) = load_check("healthcheck\n");
    assert!(!ok, "expected refusal, got:\n{text}");
    assert!(text.contains("missing name for healthcheck section."), "got:\n{text}");
}

#[test]
fn l2_duplicate_healthcheck_section() {
    let (ok, text) = load_check("healthcheck hc1\n  type redis-check\nhealthcheck hc1\n  type redis-check\n");
    assert!(!ok, "expected refusal, got:\n{text}");
    assert!(text.contains("healthcheck section 'hc1' already defined"), "got:\n{text}");
}

#[test]
fn l3_unknown_healthcheck_type() {
    let (ok, text) = load_check("healthcheck hc1\n  type bogus-check\n");
    assert!(!ok, "expected refusal, got:\n{text}");
    assert!(text.contains("unknown healthcheck type 'bogus-check'"), "got:\n{text}");
}

#[test]
fn l4_undefined_healthcheck_reference() {
    let (ok, text) = load_check(
        "defaults\n  mode tcp\n  timeout connect 5s\n  timeout client 5s\n  timeout server 5s\n\n\
         backend be1\n  server s1 127.0.0.1:1 check healthcheck nope\n",
    );
    assert!(!ok, "expected refusal, got:\n{text}");
    assert!(text.contains("healthcheck section '*healthcheck-nope' not found for server 's1'."), "got:\n{text}");
}

#[test]
fn l4b_default_server_undefined_healthcheck_reference() {
    let (ok, text) = load_check(
        "defaults\n  mode tcp\n  timeout connect 5s\n  timeout client 5s\n  timeout server 5s\n\n\
         backend be1\n  default-server check healthcheck nope\n  server s1 127.0.0.1:1\n",
    );
    assert!(!ok, "expected refusal, got:\n{text}");
    assert!(text.contains("healthcheck section '*healthcheck-nope' not found for server 's1'."), "got:\n{text}");
}

#[test]
fn l6_type_without_argument_is_refused() {
    let (ok, text) = load_check("healthcheck hc1\n  type\n");
    assert!(!ok, "expected refusal, got:\n{text}");
    assert!(text.contains("'type' expects a healthcheck type."), "got:\n{text}");
}

#[test]
fn l7_unknown_keyword_in_healthcheck_section_is_refused() {
    let (ok, text) = load_check("healthcheck hc1\n  bogus-kw\n");
    assert!(!ok, "expected refusal, got:\n{text}");
    assert!(text.contains("unknown keyword 'bogus-kw' in 'healthcheck' section"), "got:\n{text}");
}

#[test]
fn l5_default_server_healthcheck_is_valid() {
    let (ok, text) = load_check(
        "healthcheck hc1\n  type httpchk GET /status HTTP/1.1\n\n\
         defaults\n  mode tcp\n  timeout connect 5s\n  timeout client 5s\n  timeout server 5s\n\n\
         backend be1\n  default-server check healthcheck hc1\n  server s1 127.0.0.1:1\n",
    );
    assert!(ok, "expected valid, got:\n{text}");
}
