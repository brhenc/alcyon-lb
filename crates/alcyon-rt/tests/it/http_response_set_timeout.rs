// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
//! `http-response set-timeout <timeout-type> <delay>` (`parse_http_set_timeout`,
//! src/http_act.c): the same targets and section-capability rules as
//! `http-request set-timeout` -- `client` needs the frontend capability, `server`,
//! `connect`, `queue` and `tunnel` the backend one, `tarpit` neither -- and the same
//! effect on the stream: the timeouts it sets are the ones the stream runs on from here.
//!
//! Measured on the oracle (HAProxy 3.5-dev11) and the base Alcyon:
//!
//! ```text
//!   backend `http-response set-timeout server 200ms`, the server sends the head plus
//!   2 of the 5 body bytes, waits 1.5 s, then the rest:
//!     oracle and the base Alcyon with a static `timeout server 200ms`:
//!       the client gets head + `he` and EOF after ~0.2 s
//!   `http-response set-timeout client 1s` in a backend:
//!     `error detected in backend 'b' while parsing 'http-response set-timeout' rule
//!      : 'b' has no frontend capability.`
//!   `http-response set-timeout server 1s` in a frontend:
//!     `error detected in frontend 'f' while parsing 'http-response set-timeout' rule
//!      : 'f' has no backend capability.`
//!
//! The base Alcyon refused the rule at load: `unknown http-response action <set-timeout>`.

use crate::common;

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};
use tempfile::NamedTempFile;

/// `parse_config` of a config whose last section is `section` (a `frontend`, a `backend` or
/// a `listen` named by it), holding `rules` in it.
fn cfg(section: &str, rules: &str) -> String {
    let def = "defaults\n    mode http\n    timeout connect 5s\n    timeout client 5s\n    timeout server 5s\n\n";
    if section.starts_with("backend") {
        // The rules and the server stay in the backend; the frontend routing to it comes
        // after it, another section.
        format!("{def}{section}\n{rules}    server s1 127.0.0.1:8081\n\nfrontend f\n    bind 127.0.0.1:8080\n    default_backend b\n")
    } else {
        let server = if section.starts_with("listen") { "    server s1 127.0.0.1:8081\n" } else { "" };
        format!("{def}{section}\n{rules}{server}")
    }
}

fn refused(section: &str, rules: &str) -> String {
    match alcyon_config::parse_config(&cfg(section, rules)) {
        Ok(_) => panic!("accepted in {section}: {rules}"),
        Err(e) => e.to_string(),
    }
}

#[test]
fn a_timeout_of_a_side_the_proxy_does_not_have_is_refused() {
    for kind in ["server", "connect", "queue", "tunnel"] {
        let e = refused("frontend f", &format!("    http-response set-timeout {kind} 1s\n"));
        assert!(
            e.contains("error detected in frontend 'f' while parsing 'http-response set-timeout' rule : 'f' has no backend capability."),
            "{kind}: {e}"
        );
    }
    let e = refused("backend b", "    http-response set-timeout client 1s\n");
    assert!(
        e.contains("error detected in backend 'b' while parsing 'http-response set-timeout' rule : 'b' has no frontend capability."),
        "{e}"
    );
}

#[test]
fn an_unknown_timeout_a_null_one_or_one_with_one_argument_is_refused() {
    let e = refused("frontend f", "    http-response set-timeout foo 1s\n");
    assert!(
        e.contains("error detected in frontend 'f' while parsing 'http-response set-timeout' rule : 'set-timeout' rule supports 'client'/'connect'/'queue'/'server'/'tarpit'/'tunnel' (got 'foo')."),
        "{e}"
    );
    let e = refused("frontend f", "    http-response set-timeout client 0\n");
    assert!(
        e.contains("error detected in frontend 'f' while parsing 'http-response set-timeout' rule : null value is not valid for a 'set-timeout client' rule."),
        "{e}"
    );
    for rules in ["    http-response set-timeout\n", "    http-response set-timeout client\n"] {
        let e = refused("frontend f", rules);
        assert!(
            e.contains("error detected in frontend 'f' while parsing 'http-response set-timeout' rule : expects exactly 2 arguments."),
            "{rules}: {e}"
        );
    }
}

#[test]
fn what_haproxy_accepts_is_accepted() {
    for (section, rules) in [
        ("frontend f", "    http-response set-timeout tarpit 1s\n    http-response set-timeout client 1s\n"),
        (
            "backend b",
            "    http-response set-timeout server 1s\n    http-response set-timeout connect 1s\n\
             \x20   http-response set-timeout queue 1s\n    http-response set-timeout tunnel 1s\n\
             \x20   http-response set-timeout tarpit 1s\n",
        ),
        (
            "listen l",
            "    http-response set-timeout client 1s\n    http-response set-timeout server 1s\n    http-response set-timeout connect 1s\n\
             \x20   http-response set-timeout queue 1s\n    http-response set-timeout tunnel 1s\n\
             \x20   http-response set-timeout tarpit 1s\n",
        ),
    ] {
        if let Err(e) = alcyon_config::parse_config(&cfg(section, rules)) {
            panic!("{section}: {rules}: {e}");
        }
    }
}

struct Alcyon {
    child: Child,
    _cfg: NamedTempFile,
}

impl Drop for Alcyon {
    fn drop(&mut self) {
        common::stop(&mut self.child);
    }
}

/// A server that answers every request with a 200 of body `hello`: the head plus `he` at
/// once, then -- after `delay` ms -- `llo`.
fn split_server(delay: u64) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    thread::spawn(move || {
        for c in listener.incoming().flatten() {
            thread::spawn(move || {
                let mut c = c;
                let mut got_head = false;
                let mut buf = Vec::new();
                let mut chunk = [0u8; 65536];
                while !got_head {
                    match c.read(&mut chunk) {
                        Ok(k) if k > 0 => {
                            buf.extend_from_slice(&chunk[..k]);
                            if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                                got_head = true;
                            }
                        }
                        _ => return,
                    }
                }
                if c.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhe").is_err() {
                    return;
                }
                thread::sleep(Duration::from_millis(delay));
                let _ = c.write_all(b"llo");
                thread::sleep(Duration::from_millis(1500));
            });
        }
    });
    addr
}

fn start(body: &str) -> (Alcyon, SocketAddr) {
    let fe = common::reserve_addr();
    let text = format!(
        "global\n  nbthread 1\n\
         defaults\n  mode http\n  retries 0\n  timeout connect 10s\n  timeout client 30s\n  timeout server 10s\n\
         frontend f\n  bind {fe}\n{body}"
    );
    let mut f = NamedTempFile::new().expect("tmp");
    f.write_all(text.as_bytes()).expect("write cfg");
    let child = Command::new(env!("CARGO_BIN_EXE_alcyon"))
        .arg("-f")
        .arg(f.path())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn alcyon");
    let alcyon = Alcyon { child, _cfg: f };
    assert!(common::wait_listening(fe), "alcyon never listened on {fe} with:\n{text}");
    (alcyon, fe)
}

/// As [`start`] but the section is a `listen` (both capabilities, so `client` and `connect`
/// are among the timeouts its response rules may set).
fn start_listen(body: &str) -> (Alcyon, SocketAddr) {
    let fe = common::reserve_addr();
    let text = format!(
        "global\n  nbthread 1\n\
         defaults\n  mode http\n  retries 0\n  timeout connect 10s\n  timeout client 30s\n  timeout server 10s\n\
         listen l\n  bind {fe}\n{body}"
    );
    let mut f = NamedTempFile::new().expect("tmp");
    f.write_all(text.as_bytes()).expect("write cfg");
    let child = Command::new(env!("CARGO_BIN_EXE_alcyon"))
        .arg("-f")
        .arg(f.path())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn alcyon");
    let alcyon = Alcyon { child, _cfg: f };
    assert!(common::wait_listening(fe), "alcyon never listened on {fe} with:\n{text}");
    (alcyon, fe)
}

/// Sends `req` and reads until EOF: the whole answer.
fn exchange_all(fe: SocketAddr, req: &str) -> (Vec<u8>, Duration) {
    let s = TcpStream::connect(fe).expect("connect");
    s.set_read_timeout(Some(Duration::from_secs(10))).expect("timeout");
    let t0 = Instant::now();
    (&s).write_all(req.as_bytes()).expect("send");
    let mut r = BufReader::new(s);
    let mut data = Vec::new();
    let _ = r.read_to_end(&mut data);
    (data, t0.elapsed())
}

/// Sends `req` and reads status and headers only.
fn exchange_head(fe: SocketAddr, req: &str) -> Option<(u16, String)> {
    let s = TcpStream::connect(fe).expect("connect");
    s.set_read_timeout(Some(Duration::from_secs(10))).expect("timeout");
    (&s).write_all(req.as_bytes()).expect("send");
    let mut r = BufReader::new(s);
    let mut line = String::new();
    r.read_line(&mut line).ok()?;
    let status = line.split(' ').nth(1)?.parse().ok()?;
    let mut hdrs = String::new();
    loop {
        line.clear();
        if r.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
            break;
        }
        hdrs.push_str(&line);
    }
    Some((status, hdrs))
}

/// The rule sets the server timeout once the head is here: the body that follows is read on
/// it, and the stream ends on it (the base Alcyon does the same with a static
/// `timeout server 200ms`, measured above).
#[test]
fn the_server_timeout_set_on_the_response_applies_to_the_rest_of_the_body() {
    let srv = split_server(1500);
    let (_alcyon, fe) = start(&format!(
        "  default_backend b\nbackend b\n  http-response set-timeout server 200ms\n  server s {srv}\n"
    ));
    let (data, took) = exchange_all(fe, "GET / HTTP/1.1\r\nHost: x\r\n\r\n");
    let s = String::from_utf8_lossy(&data);
    assert!(
        s.ends_with("\r\n\r\nhe"),
        "the client got the body past the 200 ms the response rule set (took {took:?}): {s:?}"
    );
    assert!(took < Duration::from_millis(1200), "the stream ended after {took:?}, not after the 200 ms set");
}

/// A condition that does not hold leaves the stream on the backend's own timeout: the whole
/// body arrives at 1.5 s.
#[test]
fn the_rule_only_fires_when_its_condition_does() {
    let srv = split_server(1500);
    let (_alcyon, fe) = start(&format!(
        "  default_backend b\nbackend b\n  http-request set-var(txn.p) path\n  http-response set-timeout server 200ms if {{ var(txn.p) -m str /short }}\n  server s {srv}\n"
    ));
    let (data, _) = exchange_all(fe, "GET /short HTTP/1.1\r\nHost: x\r\n\r\n");
    let s = String::from_utf8_lossy(&data);
    assert!(s.ends_with("\r\n\r\nhe"), "/short: the condition held: {s:?}");
    let (data, took) = exchange_all(fe, "GET /long HTTP/1.1\r\nHost: x\r\n\r\n");
    let s = String::from_utf8_lossy(&data);
    assert!(
        s.ends_with("\r\n\r\nhello"),
        "/long: the condition did not hold, the body went on past 200 ms (took {took:?}): {s:?}"
    );
}

/// The timeout the rule sets is the one the stream reports (`cur_server_timeout`), as
/// `http-request set-timeout`'s is.
#[test]
fn the_stream_reports_the_timeout_the_response_rule_set() {
    let srv = split_server(1500);
    let (_alcyon, fe) = start(&format!(
        "  default_backend b\nbackend b\n  http-response set-timeout server 12345ms\n\
         \x20 http-response set-header x-id %[cur_server_timeout]\n  server s {srv}\n"
    ));
    let (st, hdrs) = exchange_head(fe, "GET / HTTP/1.1\r\nHost: x\r\n\r\n").expect("a reply");
    assert_eq!(st, 200);
    assert!(
        hdrs.contains("x-id: 12345"),
        "cur_server_timeout in the response is what the rule set: {hdrs:?}"
    );
}

/// Queue, tunnel and tarpit have no stream of their own at the response: the rule records
/// them in the stream's set of timeouts and the stream reports them, as the oracle does
/// (measured: `x-tarpit: 12345`, `x-queue: 678`, `x-tunnel: 910`).
#[test]
fn the_stream_reports_the_queue_tunnel_and_tarpit_the_response_rule_set() {
    let srv = split_server(1500);
    let (_alcyon, fe) = start(&format!(
        "  default_backend b\nbackend b\n  http-response set-timeout tarpit 12345ms\n\
         \x20 http-response set-header x-tarpit %[cur_tarpit_timeout]\n\
         \x20 http-response set-timeout queue 678ms\n\
         \x20 http-response set-header x-queue %[cur_queue_timeout]\n\
         \x20 http-response set-timeout tunnel 910ms\n\
         \x20 http-response set-header x-tunnel %[cur_tunnel_timeout]\n  server s {srv}\n"
    ));
    let (st, hdrs) = exchange_head(fe, "GET / HTTP/1.1\r\nHost: x\r\n\r\n").expect("a reply");
    assert_eq!(st, 200);
    for (name, val) in [("x-tarpit", "12345"), ("x-queue", "678"), ("x-tunnel", "910")] {
        assert!(hdrs.contains(&format!("{name}: {val}")), "the stream reports {name}: {hdrs:?}");
    }
}

/// `client` and `connect` need both capabilities, so they are set in a `listen`; the stream
/// runs on them from the response on (measured on the oracle: `x-client: 4444`, `x-connect:
/// 5555`).
#[test]
fn the_client_and_connect_the_response_rule_set_are_reported() {
    let srv = split_server(1500);
    let (_alcyon, fe) = start_listen(&format!(
        "  http-response set-timeout client 4444ms\n\
         \x20 http-response set-header x-client %[cur_client_timeout]\n\
         \x20 http-response set-timeout connect 5555ms\n\
         \x20 http-response set-header x-connect %[cur_connect_timeout]\n  server s {srv}\n"
    ));
    let (st, hdrs) = exchange_head(fe, "GET / HTTP/1.1\r\nHost: x\r\n\r\n").expect("a reply");
    assert_eq!(st, 200);
    for (name, val) in [("x-client", "4444"), ("x-connect", "5555")] {
        assert!(hdrs.contains(&format!("{name}: {val}")), "the stream reports {name}: {hdrs:?}");
    }
}

/// A value that is not a time is a sample expression, evaluated when the rule fires and cast
/// to an integer of milliseconds, as `http-request set-timeout`'s: `int(5)` is a Sint sample
/// and `str(7)` a string one (measured on the oracle: `x-sint: 5`, `x-str: 7`).
#[test]
fn an_expression_value_is_evaluated_when_the_rule_fires() {
    let srv = split_server(1500);
    let (_alcyon, fe) = start(&format!(
        "  default_backend b\nbackend b\n  http-response set-timeout server int(5)\n\
         \x20 http-response set-header x-sint %[cur_server_timeout]\n\
         \x20 http-response set-timeout server str(7)\n\
         \x20 http-response set-header x-str %[cur_server_timeout]\n  server s {srv}\n"
    ));
    let (st, hdrs) = exchange_head(fe, "GET / HTTP/1.1\r\nHost: x\r\n\r\n").expect("a reply");
    assert_eq!(st, 200);
    for (name, val) in [("x-sint", "5"), ("x-str", "7")] {
        assert!(hdrs.contains(&format!("{name}: {val}")), "the stream reports {name}: {hdrs:?}");
    }
}
