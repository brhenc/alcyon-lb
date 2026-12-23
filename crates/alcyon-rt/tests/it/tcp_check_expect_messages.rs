// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! The `on-success` and `on-error` log-format messages of `tcp-check expect` (T146). A
//! rule's `on-success <fmt>` overrides the `info` reported when the check succeeds on that
//! expect rule; `on-error <fmt>` when it fails on it. Both are log-format strings evaluated
//! at check time; a comment of the failing rule is appended to the `on-error` result, and
//! `on-error` is not used on a timeout. Every expectation here was measured on `HAProxy`
//! 3.5-dev11 (2026-11-23): set `CHECK_BIN=$ALCYON_REFERENCE/haproxy/haproxy` to run the
//! same file against it.

use crate::common;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, UdpSocket};
use std::os::unix::net::UnixStream;
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

struct Proxy(Child);

impl Drop for Proxy {
    fn drop(&mut self) {
        common::stop(&mut self.0);
    }
}

/// A server: send `reply` on each connection, then hold it (3 s) or close it.
fn server(reply: &'static [u8], close: bool) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    thread::spawn(move || {
        for s in listener.incoming() {
            let Ok(mut s) = s else { break };
            thread::spawn(move || {
                if !reply.is_empty() {
                    let _ = s.write_all(reply);
                }
                if !close {
                    thread::sleep(Duration::from_secs(3));
                }
            });
        }
    });
    addr
}

const SETTLE: Duration = Duration::from_secs(3);

/// The first check's `show stat` columns and health-check log line.
struct Outcome {
    check_status: String,
    last_chk: String,
    log: String,
}

/// Runs the proxy with the backend's `option tcp-check` rules `rules` against `srv` and
/// waits until the first check settled.
fn run(rules: &str, srv: SocketAddr) -> Outcome {
    let dir = tempfile::TempDir::new().expect("tmp");
    let sock = dir.path().join("stats.sock");
    let syslog = UdpSocket::bind("127.0.0.1:0").expect("udp");
    syslog.set_read_timeout(Some(Duration::from_millis(100))).ok();
    let front = common::reserve_addr();
    let cfg = format!(
        "global\n  stats socket {sock} level admin\ndefaults\n  mode tcp\n  timeout connect 1s\n  timeout client 5s\n  \
         timeout server 5s\n  timeout check 500ms\nfrontend f\n  bind {front}\n  default_backend b\nbackend b\n  \
         log 127.0.0.1:{udp} local0 debug\n  option log-health-checks\n{rules}\n  server s {srv} check inter 300ms rise \
         1 fall 1\n",
        sock = sock.display(),
        udp = syslog.local_addr().unwrap().port()
    );
    let path = dir.path().join("p.cfg");
    std::fs::write(&path, &cfg).expect("write cfg");
    let bin = std::env::var("CHECK_BIN").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string());
    let child = Command::new(&bin)
        .arg("-f")
        .arg(&path)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn");
    let _p = Proxy(child);
    assert!(common::wait_listening(front), "never listened (load failed):\n{cfg}");

    let mut buf = [0u8; 2048];
    let mut log = String::new();
    let mut last = (String::new(), String::new());
    let deadline = Instant::now() + SETTLE;
    while Instant::now() < deadline {
        while let Ok((n, _)) = syslog.recv_from(&mut buf) {
            let line = String::from_utf8_lossy(&buf[..n]).into_owned();
            if log.is_empty() && line.contains("Health check for server b/s") {
                log = line;
            }
        }
        if let Some((st, lc)) = stat_columns(&sock) {
            last = (st, lc);
            // The check may have settled after the log was read: read on for its line.
            if !last.0.starts_with('*') && !log.is_empty() {
                return Outcome { check_status: last.0, last_chk: last.1, log };
            }
        }
        thread::sleep(Duration::from_millis(50));
    }
    panic!("the first check did not settle within {SETTLE:?}:\n{cfg}\nlast status: {:?}\nlog: {log}", last);
}

/// The server's `check_status` and `last_chk` columns of `show stat`.
fn stat_columns(sock: &std::path::Path) -> Option<(String, String)> {
    let mut s = UnixStream::connect(sock).ok()?;
    s.write_all(b"show stat\n").ok()?;
    let mut out = String::new();
    s.read_to_string(&mut out).ok()?;
    let mut lines = out.lines();
    let header = lines.next()?.trim_start_matches("# ").split(',').map(str::to_string).collect::<Vec<_>>();
    let sc = header.iter().position(|h| h == "check_status")?;
    let lc = header.iter().position(|h| h == "last_chk")?;
    let row = lines.find(|l| l.split(',').nth(1) == Some("s"))?;
    let cols: Vec<&str> = row.split(',').collect();
    Some((cols[sc].to_string(), cols[lc].to_string()))
}

fn info(o: &Outcome, want: &str) {
    assert!(o.log.contains(&format!("info: \"{want}\"")), "expected info `{want}` in:\n{}", o.log);
}

#[test]
fn on_success_renders_the_info() {
    let o = run(
        "  option tcp-check\n  tcp-check expect string PONG on-success \"alive:%[srv_id]\"",
        server(b"PONG\n", false),
    );
    assert_eq!(o.check_status, "L7OK");
    assert_eq!(o.last_chk, "alive:1");
    info(&o, "alive:1");
}

#[test]
fn an_on_success_that_renders_empty_gives_no_info() {
    let o = run(
        "  option tcp-check\n  tcp-check expect string PONG on-success \"%[env(NONE)]\"",
        server(b"PONG\n", false),
    );
    assert_eq!(o.check_status, "L7OK");
    assert_eq!(o.last_chk, "");
    assert!(!o.log.contains("info:"), "the empty format must not be printed:\n{}", o.log);
}

#[test]
fn an_on_success_is_not_followed_by_the_comment() {
    let o = run(
        "  option tcp-check\n  tcp-check expect string PONG on-success \"ok:%[str(hi)]\" comment \"step1\"",
        server(b"PONG\n", false),
    );
    assert_eq!(o.check_status, "L7OK");
    assert_eq!(o.last_chk, "ok:hi");
    info(&o, "ok:hi");
}

#[test]
fn the_last_on_success_wins() {
    let o = run(
        "  option tcp-check\n  tcp-check expect string PONG on-success \"first\"\n  tcp-check expect string PONG \
         on-success \"second\"",
        server(b"PONG\n", false),
    );
    assert_eq!(o.check_status, "L7OK");
    assert_eq!(o.last_chk, "second");
    info(&o, "second");
}

#[test]
fn a_send_after_the_expect_keeps_the_tcp_check_info() {
    let o = run(
        "  option tcp-check\n  tcp-check expect string PONG on-success \"ok-expect\"\n  tcp-check send QUIT",
        server(b"PONG\n", false),
    );
    assert_eq!(o.check_status, "L7OK");
    assert_eq!(o.last_chk, "(tcp-check)");
    info(&o, "(tcp-check)");
}

// A standalone `comment` rule never becomes the rule a check ends on (it leaves
// `current_step` where it is, src/tcpcheck.c), so it does not hide the `on-success`
// of the rule before it.
#[test]
fn a_trailing_comment_keeps_the_last_rules_on_success() {
    let o = run(
        "  option tcp-check\n  tcp-check expect string PONG on-success \"still\"\n  tcp-check comment \"tail\"",
        server(b"PONG\n", false),
    );
    assert_eq!(o.check_status, "L7OK");
    assert_eq!(o.last_chk, "still");
    info(&o, "still");
}

#[test]
fn on_error_renders_the_info_on_a_mismatch() {
    let o = run(
        "  option tcp-check\n  tcp-check expect string PONG on-error \"bad:%[srv_id]\"",
        server(b"NOPE\n", true),
    );
    assert_eq!(o.check_status, "L7RSP");
    assert_eq!(o.last_chk, "bad:1");
    info(&o, "bad:1");
}

#[test]
fn an_on_error_is_followed_by_the_comment() {
    let o = run(
        "  option tcp-check\n  tcp-check expect string PONG on-error \"bad:%[srv_id]\" comment \"c1\"",
        server(b"NOPE\n", true),
    );
    assert_eq!(o.check_status, "L7RSP");
    assert_eq!(o.last_chk, "bad:1 comment: c1");
    info(&o, "bad:1 comment: c1");
}

#[test]
fn on_error_overrides_the_empty_response_info() {
    let o = run(
        "  option tcp-check\n  tcp-check expect string PONG on-error \"eof:%[srv_id]\"",
        server(b"", true),
    );
    assert_eq!(o.check_status, "L7RSP");
    assert_eq!(o.last_chk, "eof:1");
    info(&o, "eof:1");
}

#[test]
fn on_error_overrides_the_short_read_info() {
    let o = run(
        "  option tcp-check\n  tcp-check expect string PONG min-recv 4 on-error \"short:%[srv_id]\"",
        server(b"NOPE\n", false),
    );
    assert_eq!(o.check_status, "L7RSP");
    assert_eq!(o.last_chk, "short:1");
    info(&o, "short:1");
}

#[test]
fn on_error_is_not_used_on_a_timeout() {
    let o = run(
        "  option tcp-check\n  tcp-check expect string PONG on-error \"bad:%[srv_id]\" comment \"c1\"",
        server(b"", false),
    );
    assert_eq!(o.check_status, "L7TOUT");
    assert!(
        o.log.contains("info: \" at step 1 of tcp-check (expect string 'PONG') comment: 'c1'\""),
        "the timeout must keep its own info:\n{}",
        o.log
    );
}

/// Runs the binary with `-c -f` on the config; returns whether it loaded and its stderr.
fn load(rules: &str) -> (bool, String) {
    let dir = tempfile::TempDir::new().expect("tmp");
    let cfg = format!(
        "defaults\n  mode tcp\n  timeout connect 1s\n  timeout client 5s\n  timeout server 5s\n  timeout check \
         500ms\nbackend be\n  option tcp-check\n{rules}\n  server s1 127.0.0.1:9 check inter 300 rise 1 fall 1\n"
    );
    let path = dir.path().join("p.cfg");
    std::fs::write(&path, &cfg).expect("write cfg");
    let bin = std::env::var("CHECK_BIN").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string());
    let out = Command::new(&bin).arg("-c").arg("-f").arg(&path).output().expect("run -c");
    (out.status.success(), String::from_utf8_lossy(&out.stderr).into_owned())
}

#[test]
fn a_banged_on_success_is_refused() {
    let (ok, err) = load("  tcp-check expect ! on-success x");
    assert!(!ok, "accepted: {err}");
    assert!(
        err.contains("'tcp-check expect' : [!] not supported with 'on-success'."),
        "stderr: {err}"
    );
}

#[test]
fn a_banged_on_error_is_refused() {
    let (ok, err) = load("  tcp-check expect ! on-error x");
    assert!(!ok, "accepted: {err}");
    assert!(
        err.contains("'tcp-check expect' : [!] not supported with 'on-error'."),
        "stderr: {err}"
    );
}

#[test]
fn an_on_success_without_a_string_is_refused() {
    let (ok, err) = load("  tcp-check expect string a on-success");
    assert!(!ok, "accepted: {err}");
    assert!(
        err.contains("'tcp-check expect' : 'on-success' expects a string as argument."),
        "stderr: {err}"
    );
}

#[test]
fn an_on_error_without_a_string_is_refused() {
    let (ok, err) = load("  tcp-check expect string a on-error");
    assert!(!ok, "accepted: {err}");
    assert!(
        err.contains("'tcp-check expect' : 'on-error' expects a string as argument."),
        "stderr: {err}"
    );
}

#[test]
fn an_invalid_on_success_log_format_is_refused() {
    let (ok, err) = load("  tcp-check expect string a on-success \"%[no_such_fetch]\"");
    assert!(!ok, "accepted: {err}");
    assert!(
        err.contains(
            "'tcp-check expect' : '%[no_such_fetch]' invalid log-format string (failed to parse \
             sample expression <no_such_fetch]> : unknown fetch method 'no_such_fetch')."
        ),
        "stderr: {err}"
    );
}

#[test]
fn an_invalid_on_error_log_format_is_refused() {
    let (ok, err) = load("  tcp-check expect string a on-error \"%[no_such_fetch]\"");
    assert!(!ok, "accepted: {err}");
    assert!(
        err.contains(
            "'tcp-check expect' : '%[no_such_fetch]' invalid log-format string (failed to parse \
             sample expression <no_such_fetch]> : unknown fetch method 'no_such_fetch')."
        ),
        "stderr: {err}"
    );
}
