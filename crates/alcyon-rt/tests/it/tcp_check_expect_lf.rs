// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! `tcp-check expect [!]string-lf <fmt>` and `[!]binary-lf <fmt>` (`tcpcheck_eval_expect`):
//! the pattern is a log-format rendered in the check's session (`sess_build_logline`),
//! searched in the received buffer; `binary-lf` parses the render as hex digits first.
//! Every row here was measured on `HAProxy` 3.5-dev11: set `CHECK_BIN` to the reference
//! binary to run the same file against it. The script starts without a `connect`, so the
//! connect `HAProxy` adds is step 0 and the `expect` is step 1.

use std::io::Write;
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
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

/// Replies `bytes`; with `hold` the connection stays open (the check times out on it).
fn says(bytes: &'static [u8], hold: bool) -> impl Fn(TcpStream) + Send + Sync + 'static {
    move |mut s| {
        let _ = s.write_all(bytes);
        if hold {
            thread::sleep(Duration::from_millis(800));
        }
    }
}

/// Runs the proxy with the given `tcp-check` rules and a server at `srv`, and returns the
/// first health-check log line for it.
fn check_line(srv: SocketAddr, rules: &str, timeout: &str) -> String {
    let dir = tempfile::TempDir::new().expect("tmp");
    let syslog = UdpSocket::bind("127.0.0.1:0").expect("udp");
    syslog.set_read_timeout(Some(Duration::from_millis(200))).ok();
    let front = common::reserve_addr();
    let cfg = format!(
        "defaults\n  mode tcp\n  log 127.0.0.1:{} local0\n  option log-health-checks\n  timeout connect 1s\n  \
         timeout client 2s\n  timeout server 2s\nfrontend f\n  bind {front}\n  default_backend b\nbackend b\n  \
         timeout check {timeout}\n  option tcp-check\n{rules}\n  server s {srv} check inter 200ms rise 1 fall 1\n",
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
    panic!("no health-check line:\n{cfg}");
}

/// The rows, as measured on the oracle: (script, reply, hold the connection, expected
/// substrings of the health-check log line).
#[test]
fn string_lf_renders_the_format_and_matches_the_result() {
    let rows: Vec<(&str, &'static [u8], bool, Vec<&str>)> = vec![
        // The render matches: the check passes.
        ("  tcp-check expect string-lf \"srv=%[srv_id]-%[str(ok)]\"", b"srv=1-ok\n", false, vec!["succeeded"]),
        // The render does not match, the response ends: L7RSP, the oracle's words.
        (
            "  tcp-check expect string-lf \"srv=%[srv_id]-%[str(ok)]\"",
            b"srv=1-bad\n",
            false,
            vec!["Layer7 invalid response", "TCPCHK did not match content (log-format string) at step 1"],
        ),
        // `!`: a non-match is a pass ...
        ("  tcp-check expect ! string-lf \"bad-%[srv_id]\"", b"ok-1\n", false, vec!["succeeded"]),
        // ... a match is the failure it names.
        (
            "  tcp-check expect ! string-lf \"bad-%[srv_id]\"",
            b"bad-1\n",
            true,
            vec!["Layer7 invalid response", "TCPCHK matched unwanted content (log-format string) at step 1"],
        ),
        // A render that is empty fails whatever `!` says.
        (
            "  tcp-check expect string-lf \"%[env(NO_SUCH_VAR)]\"",
            b"anything\n",
            false,
            vec!["Layer7 invalid response", "log-format string evaluated to an empty string"],
        ),
        (
            "  tcp-check expect ! string-lf \"%[env(NO_SUCH_VAR)]\"",
            b"anything\n",
            false,
            vec!["Layer7 invalid response", "log-format string evaluated to an empty string"],
        ),
        // Nothing received, the response ends: the empty-response words.
        ("  tcp-check expect string-lf \"ok-%[srv_id]\"", b"", false, vec!["TCPCHK got an empty response at step 1"]),
        // Nothing received, more to come: the timeout names the rule it was on.
        (
            "  tcp-check expect string-lf \"hi-%[srv_id]\"",
            b"",
            true,
            vec!["Layer7 timeout", " at step 1 of tcp-check (expect log-format string)"],
        ),
        // A mismatch waits for more data without min-recv, until the timeout.
        (
            "  tcp-check expect string-lf \"zzz\"",
            b"ab",
            true,
            vec!["Layer7 timeout", " at step 1 of tcp-check (expect log-format string)"],
        ),
        // min-recv above what arrives: the same wait, the same name.
        (
            "  tcp-check expect min-recv 10 string-lf \"hi-%[srv_id]\"",
            b"hi-1\n",
            true,
            vec!["Layer7 timeout", " at step 1 of tcp-check (expect log-format string)"],
        ),
    ];
    for (rules, reply, hold, expected) in rows {
        let srv = fake(says(reply, hold));
        let line = check_line(srv, rules, "300ms");
        for e in &expected {
            assert!(line.contains(e), "rules:\n{rules}\nexpected `{e}` in:\n{line}");
        }
    }
}

#[test]
fn binary_lf_parses_the_render_as_hex_and_matches_the_bytes() {
    // `4f` + `str(4b)` renders `4f4b`, the hex of `OK`; `42 41 44` renders `424144` = `BAD`.
    let rows: Vec<(&str, &'static [u8], bool, Vec<&str>)> = vec![
        ("  tcp-check expect binary-lf \"4f%[str(4b)]\"", b"OK\n", false, vec!["succeeded"]),
        (
            "  tcp-check expect binary-lf \"4f%[str(4b)]\"",
            b"NO\n",
            false,
            vec!["Layer7 invalid response", "TCPCHK did not match content (log-format binary) at step 1"],
        ),
        ("  tcp-check expect ! binary-lf \"42%[str(41)]44\"", b"OK\n", false, vec!["succeeded"]),
        (
            "  tcp-check expect ! binary-lf \"4f%[str(4b)]\"",
            b"OK\n",
            true,
            vec!["Layer7 invalid response", "TCPCHK matched unwanted content (log-format binary) at step 1"],
        ),
        // The render is not a hex string: L7RSP with the oracle's words.
        (
            "  tcp-check expect binary-lf \"4z%[str(zz)]\"",
            b"anything\n",
            false,
            vec!["Layer7 invalid response", "Failed to parse hexastring resulting of eval of a log-format string"],
        ),
        // An empty render fails before the hex is parsed, with the oracle's words.
        (
            "  tcp-check expect binary-lf \"%[env(NO_SUCH_VAR)]\"",
            b"anything\n",
            false,
            vec!["Layer7 invalid response", "log-format string evaluated to an empty string"],
        ),
        // The timeout names the rule it was on.
        (
            "  tcp-check expect binary-lf \"4f4b\"",
            b"",
            true,
            vec!["Layer7 timeout", " at step 1 of tcp-check (expect log-format binary)"],
        ),
    ];
    for (rules, reply, hold, expected) in rows {
        let srv = fake(says(reply, hold));
        let line = check_line(srv, rules, "300ms");
        for e in &expected {
            assert!(line.contains(e), "rules:\n{rules}\nexpected `{e}` in:\n{line}");
        }
    }
}

/// A short first read is not conclusive: the check waits, the data completes the needle
/// and the render of each evaluation sees the same format (the wait re-enters the rule).
#[test]
fn string_lf_waits_for_the_needle_and_matches_the_completed_buffer() {
    let srv = fake(|mut s| {
        let _ = s.write_all(b"srv=");
        thread::sleep(Duration::from_millis(120));
        let _ = s.write_all(b"1-ok\n");
        thread::sleep(Duration::from_millis(800));
    });
    let line = check_line(srv, "  tcp-check expect string-lf \"srv=%[srv_id]-%[str(ok)]\"", "1s");
    assert!(line.contains("succeeded"), "{line}");
}

/// `HAProxy -c` refuses the format it cannot compile; so must the binary refuse to start.
#[test]
fn a_log_format_with_an_unknown_fetch_is_refused_at_load() {
    for rules in [
        "  tcp-check expect string-lf \"%[no_such_fetch]\"",
        "  tcp-check expect binary-lf \"%[no_such_fetch]\"",
        "  tcp-check expect string-lf",
        "  tcp-check expect binary-lf",
    ] {
        let dir = tempfile::TempDir::new().expect("tmp");
        let path = dir.path().join("p.cfg");
        let cfg = format!(
            "defaults\n  mode tcp\n  timeout connect 1s\n  timeout client 1s\n  timeout server 1s\nbackend b\n  \
             option tcp-check\n{rules}\n  server s 127.0.0.1:1 check\n"
        );
        std::fs::write(&path, cfg).expect("write");
        let bin = std::env::var("CHECK_BIN").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string());
        let out = Command::new(&bin).arg("-c").arg("-f").arg(&path).output().expect("run");
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(!out.status.success(), "`{rules}` was accepted: {text}");
        if rules.contains("no_such_fetch") {
            assert!(text.contains("no_such_fetch"), "`{rules}`: {text}");
        }
    }
}
