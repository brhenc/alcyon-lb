// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! `http-check expect` `ok-status` / `error-status` / `tout-status`: the check status they
//! make the check report, measured on `HAProxy` 3.5-dev11 (2026-11-23). `L7OKC` is refused:
//! it needs the stopping (`NOLB`) state Alcyon does not have.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use crate::common;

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
    let handler = std::sync::Arc::new(handler);
    thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(s) = stream else { break };
            let h = std::sync::Arc::clone(&handler);
            thread::spawn(move || h(s));
        }
    });
    addr
}

const OK200: &str = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
const MAINT503: &str = "HTTP/1.1 503 MaintMsg\r\nContent-Length: 3\r\n\r\nbad";
const BODYNO: &str = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nno";

fn says(reply: &'static str) -> impl Fn(TcpStream) + Send + Sync + 'static {
    move |mut s| {
        let _ = s.write_all(reply.as_bytes());
    }
}

/// Reads the request, then sends nothing for 3 s (`timeout check` is 500 ms).
fn silent(mut s: TcpStream) {
    let mut b = [0u8; 4096];
    s.set_read_timeout(Some(Duration::from_secs(2))).ok();
    let _ = s.read(&mut b);
    thread::sleep(Duration::from_secs(3));
}

/// Runs the proxy with `rules` in an http backend checked against `srv`, and returns the
/// first health-check log line for `b/s` (UDP syslog).
fn check_line(rules: &str, srv: SocketAddr) -> String {
    let dir = tempfile::TempDir::new().expect("tmp");
    let syslog = UdpSocket::bind("127.0.0.1:0").expect("udp");
    syslog.set_read_timeout(Some(Duration::from_millis(200))).ok();
    let front = common::reserve_addr();
    let cfg = format!(
        "defaults\n  mode http\n  log 127.0.0.1:{} local0\n  option log-health-checks\n  timeout connect 1s\n  \
         timeout client 2s\n  timeout server 2s\n  timeout check 500ms\nfrontend f\n  bind {front}\n  \
         default_backend b\nbackend b\n  option httpchk\n{rules}\n  server s {srv} check inter 300 rise 1 fall 1\n",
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
    let deadline = Instant::now() + Duration::from_secs(6);
    let mut buf = [0u8; 2048];
    while Instant::now() < deadline {
        if let Ok((n, _)) = syslog.recv_from(&mut buf) {
            let line = String::from_utf8_lossy(&buf[..n]).into_owned();
            if line.contains("Health check for server b/s") {
                return line;
            }
        }
    }
    panic!("no health-check log line within 6s for:\n{cfg}");
}

fn has(line: &str, parts: &[&str]) {
    for p in parts {
        assert!(line.contains(p), "expected `{p}` in:\n{line}");
    }
}

fn has_not(line: &str, parts: &[&str]) {
    for p in parts {
        assert!(!line.contains(p), "did not expect `{p}` in:\n{line}");
    }
}

// ---- load time ------------------------------------------------------------------------

/// `alcyon -c` on a `mode http` backend with one `http-check expect status 200 {rule}` line.
fn load_check(rule: &str) -> (bool, String) {
    let dir = tempfile::TempDir::new().expect("tmp");
    let cfg = format!(
        "defaults\n  mode http\n  timeout connect 1s\n  timeout client 5s\n  timeout server 5s\n  \
         timeout check 500ms\nbackend be\n  option httpchk\n  http-check expect status 200 {rule}\n  \
         server s1 127.0.0.1:1 id 7 check inter 300 rise 1 fall 1\n"
    );
    let path = dir.path().join("p.cfg");
    std::fs::write(&path, &cfg).expect("write cfg");
    let out = Command::new(env!("CARGO_BIN_EXE_alcyon"))
        .arg("-c")
        .arg("-f")
        .arg(&path)
        .output()
        .expect("run alcyon -c");
    (out.status.success(), String::from_utf8_lossy(&out.stderr).into_owned())
}

/// A bogus value is refused, per keyword, as `HAProxy` refuses it.
#[test]
fn status_keywords_refuse_bogus_values() {
    let rows = [
        ("ok-status BOGUS", "'ok-status' only supports 'L4OK', 'L6OK', 'L7OK' or 'L7OKC' status (got 'BOGUS')"),
        ("error-status L7OK", "'error-status' only supports 'L4CON', 'L6RSP', 'L7RSP' or 'L7STS' status (got 'L7OK')"),
        ("tout-status L7RSP", "'tout-status' only supports 'L4TOUT', 'L6TOUT' or 'L7TOUT' status (got 'L7RSP')"),
    ];
    for (rule, want) in rows {
        let (ok, err) = load_check(rule);
        assert!(!ok, "`{rule}` loaded:\n{err}");
        assert!(err.contains(want), "`{rule}` gave:\n{err}");
    }
}

/// Without its argument the keyword is refused, as `HAProxy` refuses it.
#[test]
fn status_keywords_refuse_a_missing_argument() {
    for rule in ["ok-status", "error-status", "tout-status"] {
        let (ok, err) = load_check(rule);
        assert!(!ok, "`{rule}` loaded:\n{err}");
        assert!(
            err.contains(&format!("'{kw}' expects a string as argument", kw = rule)),
            "`{rule}` gave:\n{err}"
        );
    }
}

/// `L7OKC` puts the server in the stopping (`NOLB`) state `HAProxy` has and Alcyon does
/// not; it is refused in `ok-status` and `error-status`, whatever the case.
#[test]
fn l7okc_is_refused() {
    for (rule, what) in [
        ("ok-status L7OKC", "ok-status"),
        ("ok-status l7okc", "ok-status"),
        ("ok-status L7oKc", "ok-status"),
        ("error-status L7OKC", "error-status"),
        ("error-status l7okC", "error-status"),
    ] {
        let (ok, err) = load_check(rule);
        assert!(!ok, "`{rule}` loaded:\n{err}");
        assert!(
            err.contains(&format!(
                "'http-check expect {what} L7OKC' is not implemented in Alcyon: the server has no stopping (NOLB) state"
            )),
            "`{rule}` gave:\n{err}"
        );
    }
}

/// `[!]` does not combine with a status keyword.
#[test]
fn bang_is_not_supported_with_a_status_keyword() {
    for kw in ["ok-status", "error-status", "tout-status"] {
        let (ok, err) = load_check(&format!("! {kw} L7OK"));
        assert!(!ok, "`! {kw}` loaded:\n{err}");
        assert!(err.contains(&format!("[!] not supported with '{kw}'")), "`! {kw}` gave:\n{err}");
    }
}

/// The accepted statuses load, in any case.
#[test]
fn the_accepted_statuses_load() {
    for rule in [
        "ok-status L4OK",
        "ok-status L6OK",
        "ok-status L7OK",
        "ok-status l4ok",
        "error-status L4CON",
        "error-status L6RSP",
        "error-status L7RSP",
        "error-status L7STS",
        "error-status l7sts",
        "tout-status L4TOUT",
        "tout-status L6TOUT",
        "tout-status L7TOUT",
        "tout-status l6tout",
    ] {
        let (ok, err) = load_check(rule);
        assert!(ok, "`{rule}` was refused:\n{err}");
    }
}

// ---- at check time --------------------------------------------------------------------

/// `ok-status` makes the success report that status: `L4OK` and `L6OK` without a code,
/// `L7OK` (or the default) with the response code. Each row measured on `HAProxy`.
#[test]
fn ok_status_overrides_the_success() {
    let srv = fake(says(OK200));
    let rows: Vec<(&str, Vec<&str>, Vec<&str>)> = vec![
        (
            "  http-check expect status 200 ok-status L6OK",
            vec!["succeeded, reason: Layer6 check passed"],
            vec!["code:"],
        ),
        (
            "  http-check expect status 200 ok-status L4OK",
            vec!["succeeded, reason: Layer4 check passed"],
            vec!["code:"],
        ),
        // Any case of the accepted statuses, the code is still reported.
        (
            "  http-check expect status 200 ok-status l7ok",
            vec!["succeeded, reason: Layer7 check passed, code: 200"],
            vec![],
        ),
        // The last rule wins.
        (
            "  http-check expect status 200 ok-status L4OK\n  http-check expect string ok ok-status L6OK",
            vec!["succeeded, reason: Layer6 check passed"],
            vec!["code:"],
        ),
        // ... a rule without the keyword keeps the default `L7OK`.
        (
            "  http-check expect status 200 ok-status L4OK\n  http-check expect string ok",
            vec!["succeeded, reason: Layer7 check passed, code: 200"],
            vec![],
        ),
    ];
    for (rules, want, unwanted) in rows {
        let line = check_line(rules, srv);
        has(&line, &want);
        has_not(&line, &unwanted);
    }
}

/// `error-status` makes the failure of that rule report that status; the code is only
/// kept for `L7STS`. Each row measured on `HAProxy`.
#[test]
fn error_status_overrides_the_failure() {
    let rows: Vec<(&str, &'static str, Vec<&str>, Vec<&str>)> = vec![
        (
            "  http-check expect status 200 error-status L7RSP",
            MAINT503,
            vec!["failed, reason: Layer7 invalid response, info: \"MaintMsg\""],
            vec!["code:"],
        ),
        (
            "  http-check expect status 200 error-status L4CON",
            MAINT503,
            vec!["failed, reason: Layer4 connection problem, info: \"MaintMsg\""],
            vec!["code:"],
        ),
        (
            "  http-check expect status 200 error-status L6RSP",
            MAINT503,
            vec!["failed, reason: Layer6 invalid response, info: \"MaintMsg\""],
            vec!["code:"],
        ),
        (
            "  http-check expect string ok error-status L7STS",
            BODYNO,
            vec!["failed, reason: Layer7 wrong status, code: 200, info: \"HTTP content check did not match\""],
            vec![],
        ),
    ];
    for (rules, reply, want, unwanted) in rows {
        let srv = fake(says(reply));
        let line = check_line(rules, srv);
        has(&line, &want);
        has_not(&line, &unwanted);
    }
}

/// `tout-status` makes the `timeout check` of that rule report that status; the connect
/// of the check still fails as `L4CON` before any rule runs. Each row measured on
/// `HAProxy`.
#[test]
fn tout_status_overrides_the_timeout() {
    let silent_srv = fake(silent);
    let rows: Vec<(&str, SocketAddr, Vec<&str>)> = vec![
        (
            "  http-check expect string ok tout-status L6TOUT",
            silent_srv,
            vec!["failed, reason: Layer6 timeout"],
        ),
        (
            "  http-check expect string ok tout-status L4TOUT",
            silent_srv,
            vec!["failed, reason: Layer4 timeout"],
        ),
        // The default stays `L7TOUT`.
        (
            "  http-check expect string ok",
            silent_srv,
            vec!["failed, reason: Layer7 timeout"],
        ),
        // A connection error is not a timeout of a rule: `tout-status` does not apply.
        (
            "  http-check expect status 200 tout-status L6TOUT",
            SocketAddr::from(([127, 0, 0, 1], common::reserve_port())),
            vec!["failed, reason: Layer4 connection problem, info: \"ECONNREFUSED returned by OS (Connection refused)\""],
        ),
    ];
    for (rules, srv, want) in rows {
        let line = check_line(rules, srv);
        has(&line, &want);
    }
}
