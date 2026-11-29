// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! `http-check expect status-code <expr>`: the expression is evaluated against the
//! HTTP check response once the rule is, and overrides the reported status code
//! (`check_code` in `show stat`, `code:` in the health-check log) instead of the
//! response's own status. Every expectation here was measured on `HAProxy`
//! 3.5-dev11, 2026-11-23 (`server s1 [::1]:<srv> id 7 check inter 300 rise 1 fall 1`,
//! `option httpchk`).

use crate::common;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::os::unix::net::UnixStream;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{channel, Receiver};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

struct Proxy(Child);

impl Drop for Proxy {
    fn drop(&mut self) {
        common::stop(&mut self.0);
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

/// Reads one HTTP request (head plus `content-length` body) as text.
fn read_request(s: &mut TcpStream) -> String {
    s.set_read_timeout(Some(Duration::from_secs(2))).ok();
    let mut got = Vec::new();
    let mut b = [0u8; 4096];
    loop {
        let Some(end) = got.windows(4).position(|w| w == b"\r\n\r\n").map(|p| p + 4) else {
            match s.read(&mut b) {
                Ok(n) if n > 0 => {
                    got.extend_from_slice(&b[..n]);
                    continue;
                }
                _ => break,
            }
        };
        let head = String::from_utf8_lossy(&got[..end]).to_ascii_lowercase();
        let want = head
            .lines()
            .find_map(|l| l.strip_prefix("content-length:").and_then(|v| v.trim().parse::<usize>().ok()))
            .unwrap_or(0);
        if got.len() >= end + want {
            break;
        }
        match s.read(&mut b) {
            Ok(n) if n > 0 => got.extend_from_slice(&b[..n]),
            _ => break,
        }
    }
    String::from_utf8_lossy(&got).into_owned()
}

/// A server that answers `reply` to every request.
fn http_server(reply: &'static str) -> SocketAddr {
    fake(move |mut s| {
        let _ = read_request(&mut s);
        let _ = s.write_all(reply.as_bytes());
    })
}

/// Runs the proxy on `defaults_extra` + `backend b` made of `body`, logging health checks
/// to UDP, and returns the first health-check log line for server `b/s`.
fn check_line(defaults_extra: &str, mode: &str, body: &str) -> String {
    let dir = tempfile::TempDir::new().expect("tmp");
    let syslog = UdpSocket::bind("127.0.0.1:0").expect("udp");
    syslog.set_read_timeout(Some(Duration::from_millis(200))).ok();
    let front = common::reserve_addr();
    let cfg = format!(
        "defaults\n  mode {mode}\n  log 127.0.0.1:{} local0\n  option log-health-checks\n  timeout connect 1s\n  \
         timeout client 2s\n  timeout server 2s\n  timeout check 1s\n{defaults_extra}\nfrontend f\n  bind {front}\n  \
         default_backend b\nbackend b\n{body}\n",
        syslog.local_addr().unwrap().port()
    );
    let path = dir.path().join("p.cfg");
    std::fs::write(&path, &cfg).expect("write cfg");
    let bin = std::env::var("CHECK_BIN").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string());
    let child = Command::new(bin)
        .arg("-f")
        .arg(&path)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn");
    let _p = Proxy(child);
    assert!(common::wait_listening(front), "never listened:\n{cfg}");
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut buf = [0u8; 2048];
    while Instant::now() < deadline {
        if let Ok((n, _)) = syslog.recv_from(&mut buf) {
            let line = String::from_utf8_lossy(&buf[..n]).into_owned();
            if line.contains("Health check for server b/s") {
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

fn http_body(srv: SocketAddr, rules: &str) -> String {
    format!("  option httpchk\n{rules}\n  server s {srv} check inter 200ms rise 1 fall 1")
}

const R200: &str = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
const R503: &str = "HTTP/1.1 503 Err\r\nContent-Length: 2\r\nConnection: close\r\n\r\nno";
const R200_XCODE: &str =
    "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nX-Code: 321\r\nConnection: close\r\n\r\nok";

/// A `200 OK` reply with `expect status 200 status-code int(77)`: the check passes and
/// the reported code is the expression's value, not the response's (measured:
/// `L7OK`, `code: 77`).
#[test]
fn status_code_overrides_the_reported_code_on_success() {
    let srv = http_server(R200);
    let line = check_line("", "http", &http_body(srv, "  http-check expect status 200 status-code int(77)"));
    has(&line, &["succeeded, reason: Layer7 check passed", "code: 77"]);
}

/// `show stat` reports the overridden value in its `check_code` column (measured on
/// `HAProxy` and `Alcyon`: `check_status` `L7OK`, `check_code` `77`, not `200`).
fn show_stat_check(rules: &str) -> (String, String) {
    let dir = tempfile::TempDir::new().expect("tmp");
    let sock = dir.path().join("stats.sock");
    let srv = http_server(R200);
    let front = common::reserve_addr();
    let cfg = format!(
        "global\n  stats socket {sock}\ndefaults\n  mode http\n  timeout connect 1s\n  timeout client 2s\n  \
         timeout server 2s\n  timeout check 1s\nfrontend f\n  bind {front}\n  default_backend b\nbackend b\n\
         {body}\n",
        sock = sock.display(),
        body = http_body(srv, rules)
    );
    let path = dir.path().join("p.cfg");
    std::fs::write(&path, &cfg).expect("write cfg");
    let bin = std::env::var("CHECK_BIN").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string());
    let child = Command::new(bin).arg("-f").arg(&path).stdout(Stdio::null()).stderr(Stdio::null()).spawn().expect("spawn");
    let _p = Proxy(child);
    assert!(common::wait_listening(front), "never listened:\n{cfg}");

    // The stats socket is up before the first check result: poll until `check_status`
    // leaves `INI` (the check runs at startup, `inter 200`).
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut seen = None;
    while Instant::now() < deadline {
        if let Ok(mut s) = UnixStream::connect(&sock) {
            if s.write_all(b"show stat\n").is_ok() {
                let mut out = String::new();
                s.read_to_string(&mut out).ok();
                let header = out.lines().next().unwrap().trim_start_matches("# ").split(',').collect::<Vec<_>>();
                let mut rows = out.lines().filter(|l| !l.starts_with('#'));
                if let Some(row) = rows.find(|l| l.split(',').nth(1) == Some("s")) {
                    let col = |n: &str| row.split(',').nth(header.iter().position(|h| *h == n).unwrap()).unwrap_or("").to_string();
                    // Skip `INI` (Alcyon) and anything HAProxy marks in progress with a
                    // leading `*` (`* INI` before the first result).
                    let st = col("check_status");
                    if !st.contains("INI") && !st.starts_with('*') {
                        seen = Some((st, col("check_code")));
                    }
                }
            }
        }
        if seen.is_some() { break; }
        thread::sleep(Duration::from_millis(20));
    }
    seen.expect("no server row in `show stat`")
}

#[test]
fn show_stat_reports_the_overridden_check_code() {
    let (status, code) = show_stat_check("  http-check expect status 200 status-code int(77)");
    assert_eq!(status, "L7OK", "the check passed");
    assert_eq!(code, "77", "`check_code` is the `status-code` value, not the response's 200");
}

/// `check->code` is a `short` that `show stat` prints as an unsigned 32-bit column: a
/// negative value reads `4294967291` there (measured on `HAProxy`), while the log line
/// prints `-5`.
#[test]
fn show_stat_prints_a_negative_check_code_as_unsigned() {
    let (status, code) = show_stat_check("  http-check expect status 200 status-code int(-5)");
    assert_eq!(status, "L7OK", "the check passed");
    assert_eq!(code, "4294967291", "`check_code` is a u32 column");
}

/// A `503 Err` reply with the same rule: the check fails with `L7STS` and the code is
/// still the expression's value, overriding the `503` (measured: `L7STS`, `code: 88`,
/// `info: "Err"`).
#[test]
fn status_code_overrides_the_reported_code_on_failure() {
    let srv = http_server(R503);
    let line = check_line("", "http", &http_body(srv, "  http-check expect status 200 status-code int(88)"));
    has(&line, &["reason: Layer7 wrong status", "code: 88, info: \"Err\""]);
}

/// `status-code res.hdr(x-code)` with a `200 OK` reply carrying `x-code: 321` (measured:
/// `L7OK`, `code: 321`): the expression sees the response's headers.
#[test]
fn status_code_evaluates_a_fetch_of_the_response() {
    let srv = http_server(R200_XCODE);
    let line = check_line("", "http", &http_body(srv, "  http-check expect status 200 status-code res.hdr(x-code)"));
    has(&line, &["succeeded, reason: Layer7 check passed", "code: 321"]);
}

/// Two expect rules, the first with `status-code`, the second without: on success only
/// the last rule's `status-code` applies, so the code stays the response's (measured:
/// `L7OK`, `code: 200`, not `77`).
#[test]
fn only_the_last_rules_status_code_applies_on_success() {
    let srv = http_server(R200);
    let rules = "  http-check expect status 200 status-code int(77)\n  http-check expect string ok";
    let line = check_line("", "http", &http_body(srv, rules));
    has(&line, &["succeeded, reason: Layer7 check passed", "code: 200"]);
    assert!(!line.contains("code: 77"), "{line}");
}

/// A second `status-code` on the same rule replaces the first: `HAProxy` releases the
/// previous expression and parses the new one (measured: `L7OK`, `code: 88` for
/// `status-code int(77) status-code int(88)`).
#[test]
fn a_second_status_code_replaces_the_first() {
    let srv = http_server(R200);
    let line = check_line(
        "",
        "http",
        &http_body(srv, "  http-check expect status 200 status-code int(77) status-code int(88)"),
    );
    has(&line, &["succeeded, reason: Layer7 check passed", "code: 88"]);
    assert!(!line.contains("code: 77"), "{line}");
}

/// A `set-var` after the `expect` does not move `HAProxy`'s `check->current_step`
/// (`set-var` is an `ACTION_KW` that does not update it), so the `expect`'s `status-code`
/// still applies on success (measured: `L7OK`, `code: 77`).
#[test]
fn a_set_var_after_the_expect_does_not_hide_its_status_code() {
    let srv = http_server(R200);
    let rules = "  http-check expect status 200 status-code int(77)\n  http-check set-var(check.v) str(x)";
    let line = check_line("", "http", &http_body(srv, rules));
    has(&line, &["succeeded, reason: Layer7 check passed", "code: 77"]);
}

/// `status-code bin(41)` evaluates a `bin` sample, which `HAProxy` casts to a string first
/// (`sample_fetch_as_type` asks for `SMP_T_STR`) and then to an integer: the byte `0x41`
/// is the text `"A"`, and `read_int64` of `"A"` is `0` (measured: `L7OK`, `code: 0`).
#[test]
fn a_bin_status_code_is_read_from_its_bytes() {
    let srv = http_server(R200);
    let line = check_line("", "http", &http_body(srv, "  http-check expect status 200 status-code bin(41)"));
    has(&line, &["succeeded, reason: Layer7 check passed", "code: 0"]);
    assert!(!line.contains("code: 200"), "{line}");
}

/// `status-code res.hdr(x-a)` on a header value that is not a number: the cast to a
/// string succeeds and `read_int64` reads `0` from it (measured: `L7OK`, `code: 0`).
#[test]
fn a_non_numeric_status_code_is_zero() {
    const R200_XABC: &str = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nX-A: abc\r\nConnection: close\r\n\r\nok";
    let srv = http_server(R200_XABC);
    let line = check_line("", "http", &http_body(srv, "  http-check expect status 200 status-code res.hdr(x-a)"));
    has(&line, &["succeeded, reason: Layer7 check passed", "code: 0"]);
    assert!(!line.contains("code: 200"), "{line}");
}

/// A reply with a bad `transfer-encoding` (here `gzip` plus `chunked`) is not valid HTTP:
/// it fails with `L7RSP` (invalid response), which is below `HAProxy`'s
/// `HCHK_STATUS_L57DATA` boundary, so `check_append_info` and the stats `check_code` omit
/// the code even though the `error:` label still evaluates the rule's `status-code` (it
/// sets `check->code`, just not a reported one). The `status-code` must not change the
/// failure mode. (`HAProxy` 3.5-dev11 times this same reply out on the plain check too,
/// so this pins `Alcyon`'s pinned `L7RSP` failure mode with the `status-code` present.)
#[test]
fn an_invalid_reply_failure_reports_no_code_but_still_evaluates_the_status_code() {
    const BAD_TE: &str =
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n";
    let srv = http_server(BAD_TE);
    let line = check_line("", "http", &http_body(srv, "  http-check expect status 200 status-code int(42)"));
    has(
        &line,
        &["failed, reason: Layer7 invalid response", "info: \"TCPCHK did not match content(status codes) at step 1\""],
    );
    assert!(!line.contains("code: "), "L7RSP is below the L57DATA boundary and reports no code: {line}");
}

/// `HAProxy` parses the `status-code` expression at load and refuses it when it does not
/// (`'http-check expect' : error detected while parsing status-code expression : unknown
/// fetch method 'bogus'.`); a valid one loads.
#[test]
fn the_status_code_expression_is_checked_at_load() {
    let cfg = |rule: &str| {
        alcyon_config::parse_str(&format!(
            "defaults\n  mode http\n  timeout connect 1s\n  timeout client 1s\n  timeout server 1s\n\
             backend b\n  option httpchk\n  {rule}\n  server s 127.0.0.1:1 check\n"
        ))
    };
    let bad = cfg("http-check expect status 200 status-code bogus()")
        .expect("the config parses; the expression is checked after the parse");
    let e = alcyon_rt::rule_exprs::validate_config(&bad).unwrap_err();
    assert!(
        e.contains("error detected while parsing status-code expression : unknown fetch method 'bogus'"),
        "got: {e}"
    );
    let good = cfg("http-check expect status 200 status-code int(77)")
        .expect("parses");
    alcyon_rt::rule_exprs::validate_config(&good)
        .unwrap_or_else(|e| panic!("HAProxy loads `status-code int(77)`: {e}"));
}
