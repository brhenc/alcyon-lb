// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See the
// LICENSE file in the repository root for full license text.
//! `tcp-check expect [!]rbinary <regex>`: a regular expression matched against the reply
//! dumped as uppercase hexadecimal (the bytes `01 ab ff` are the text `01ABFF`).
//!
//! Set `T281_ORACLE=/path/to/haproxy` to run the same rows against the HAProxy oracle.
//!
//! Every row was measured on the oracle (3.5-dev11, 2026-11-29): the test server sends the 5
//! bytes `01 ab ff 00 7a` (hex dump `01ABFF007A`) on accept, then either holds the connection
//! open for 3 s or closes it at once. The test compares the first
//! `Health check for server be/s1 ...` syslog line up to and including `info: "..."` (the
//! `check duration` / `status:` tail is not compared). The load-time rows run the binary
//! with `-c` and compare the rejection text.

use std::io::Write;
use std::net::{SocketAddr, TcpListener, UdpSocket};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use crate::common;

fn bin() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

fn is_oracle() -> bool {
    std::env::var("T281_ORACLE").is_ok()
}

/// The 5 bytes the test server sends on accept: hex dump `01ABFF007A`.
const REPLY: &[u8] = &[0x01, 0xab, 0xff, 0x00, 0x7a];

/// One of the test-server behaviours.
#[derive(Debug, Clone, Copy)]
enum Behavior {
    /// Send `REPLY` at once on accept, then hold the connection open for 3 s.
    Reply,
    /// Send `REPLY` at once on accept, then close at once.
    ReplyAndClose,
}

fn spawn_server(behavior: Behavior) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind the test server");
    let addr = listener.local_addr().expect("test server addr");
    thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { break };
            thread::spawn(move || {
                let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
                if !REPLY.is_empty() {
                    let _ = stream.write_all(REPLY);
                }
                match behavior {
                    Behavior::Reply => {
                        // hold the connection open: the check times out on the wait
                        thread::sleep(Duration::from_secs(3));
                    }
                    Behavior::ReplyAndClose => {
                        // dropped here: close at once
                    }
                }
            });
        }
    });
    addr
}

/// Runs `bin -c -f <cfg>` and returns the exit code and the combined output.
fn config_check(rule: &str) -> (Option<i32>, String) {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("cfg");
    let cfg = format!(
        "global\n\
         defaults\n\
         \tmode tcp\n\
         \ttimeout connect 1s\n\
         \ttimeout client 5s\n\
         \ttimeout server 5s\n\
         \ttimeout check 500ms\n\
         backend be\n\
         \toption tcp-check\n\
         \t{rule}\n\
         \tserver s1 127.0.0.1:61001 check inter 300 rise 1 fall 1\n"
    );
    std::fs::write(&path, cfg).expect("write cfg");
    let out = Command::new(bin())
        .arg("-c")
        .arg("-f")
        .arg(&path)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .expect("spawn the binary with -c");
    let mut combined = String::from_utf8_lossy(&out.stdout).into_owned();
    combined.push_str(&String::from_utf8_lossy(&out.stderr));
    (out.status.code(), combined)
}

struct Proc(Child);

impl Drop for Proc {
    fn drop(&mut self) {
        common::stop(&mut self.0);
    }
}

/// Runs the check with `rule` against a server with `behavior` and returns the first
/// `Health check for server be/s1` line up to and including the `info` part.
fn first_verdict(rule: &str, behavior: Behavior) -> String {
    let dir = tempfile::tempdir().expect("tempdir");
    let syslog = UdpSocket::bind("127.0.0.1:0").expect("bind the syslog socket");
    syslog
        .set_read_timeout(Some(Duration::from_millis(200)))
        .expect("syslog read timeout");
    let srv = spawn_server(behavior);
    let cfg = format!(
        "global\n\
         \tstats socket {} level admin\n\
         defaults\n\
         \tmode tcp\n\
         \ttimeout connect 1s\n\
         \ttimeout client 5s\n\
         \ttimeout server 5s\n\
         \ttimeout check 500ms\n\
         backend be\n\
         \tlog 127.0.0.1:{} local0 debug\n\
         \toption log-health-checks\n\
         \toption tcp-check\n\
         \ttcp-check {rule}\n\
         \tserver s1 {} check inter 300 rise 1 fall 1\n",
        dir.path().join("s").display(),
        syslog.local_addr().expect("syslog addr").port(),
        srv
    );
    let path = dir.path().join("cfg");
    std::fs::write(&path, &cfg).expect("write cfg");
    let child = Command::new(bin())
        .arg("-f")
        .arg(&path)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn the proxy");
    let mut proc = Proc(child);
    let start = Instant::now();
    let mut buf = vec![0u8; 65536];
    while start.elapsed() < Duration::from_secs(10) {
        if let Ok(Some(st)) = proc.0.try_wait() {
            panic!("the proxy exited ({st}) before logging a check, for:\n{cfg}");
        }
        if let Ok((n, _)) = syslog.recv_from(&mut buf) {
            let line = String::from_utf8_lossy(&buf[..n]).into_owned();
            if let Some(at) = line.find("Health check for server be/s1") {
                let end = line.find(", check duration").unwrap_or(line.len());
                let got = line[at..end].to_string();
                assert!(matches!(proc.0.try_wait(), Ok(None)), "the proxy exited after the line:\n{line}");
                return got;
            }
        }
    }
    panic!("no health-check line within 10 s, for:\n{cfg}");
}

/// One runtime row: `rule` against a server with `behavior`, and the expected first
/// `Health check` line up to and including `info: "..."`.
#[allow(dead_code)]
fn row(rule: &str, behavior: Behavior, want: &str) {
    let got = first_verdict(rule, behavior);
    assert_eq!(
        got, want,
        "rule {rule}\ngot:  {got}\nwant: {want}"
    );
}

#[test]
fn r1_holds_prefix_match_succeeds() {
    row(
        "expect rbinary ^01ABFF",
        Behavior::Reply,
        "Health check for server be/s1 succeeded, reason: Layer7 check passed, code: 0, info: \"(tcp-check)\"",
    );
}

#[test]
fn r2_holds_suffix_match_succeeds() {
    row(
        "expect rbinary FF007A$",
        Behavior::Reply,
        "Health check for server be/s1 succeeded, reason: Layer7 check passed, code: 0, info: \"(tcp-check)\"",
    );
}

#[test]
fn r3_holds_middle_match_succeeds() {
    row(
        "expect rbinary AB.F",
        Behavior::Reply,
        "Health check for server be/s1 succeeded, reason: Layer7 check passed, code: 0, info: \"(tcp-check)\"",
    );
}

#[test]
fn r4_holds_lowercase_regex_times_out() {
    row(
        "expect rbinary ^01abff",
        Behavior::Reply,
        "Health check for server be/s1 failed, reason: Layer7 timeout, info: \" at step 1 of tcp-check (expect binary regex)\"",
    );
}

#[test]
fn r5_holds_negated_match_fails() {
    row(
        "expect !rbinary ^01",
        Behavior::Reply,
        "Health check for server be/s1 failed, reason: Layer7 invalid response, info: \"TCPCHK matched unwanted content (binary regex) at step 1\"",
    );
}

#[test]
fn r6_closes_nonmatching_regex_fails() {
    row(
        "expect rbinary ^02",
        Behavior::ReplyAndClose,
        "Health check for server be/s1 failed, reason: Layer7 invalid response, info: \"TCPCHK did not match content (binary regex) at step 1\"",
    );
}

#[test]
fn r7_closes_negated_nonmatching_succeeds() {
    row(
        "expect !rbinary ^FF",
        Behavior::ReplyAndClose,
        "Health check for server be/s1 succeeded, reason: Layer7 check passed, code: 0, info: \"(tcp-check)\"",
    );
}

/// L1: `tcp-check expect rbinary` with no pattern.
#[test]
fn l1_missing_pattern_refused() {
    let (code, out) = config_check("tcp-check expect rbinary");
    assert_ne!(code, Some(0), "`tcp-check expect rbinary` was accepted");
    assert!(
        out.contains("'rbinary' expects a <pattern> as argument"),
        "{out}"
    );
}

/// L2: `tcp-check expect rbinary (` with an invalid regex.
#[test]
fn l2_invalid_regex_refused() {
    let (code, out) = config_check("tcp-check expect rbinary (");
    assert_ne!(code, Some(0), "`tcp-check expect rbinary (` was accepted");
    if is_oracle() {
        assert!(
            out.contains("regex '(' is invalid (error=missing closing parenthesis, erroffset=1)."),
            "{out}"
        );
    } else {
        // Alcyon keeps its own regex-error wording (it differs from HAProxy's only in the
        // PCRE details).
        assert!(
            out.contains("bad regular expression <(>: Parsing error at position 1: Opening parenthesis without closing parenthesis"),
            "{out}"
        );
    }
}

/// L3: `tcp-check expect rbinary ^01 rbinary ^02` with two patterns.
#[test]
fn l3_two_patterns_refused() {
    let (code, out) = config_check("tcp-check expect rbinary ^01 rbinary ^02");
    assert_ne!(code, Some(0), "`tcp-check expect rbinary ^01 rbinary ^02` was accepted");
    assert!(
        out.contains("only one pattern expected"),
        "{out}"
    );
}
