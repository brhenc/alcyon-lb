// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See the
// LICENSE file in the repository root for full license text.
//! `tcp-check expect` `ok-status`, `error-status` and `tout-status`, and the rule that decides
//! the status a successful check reports (the last rule evaluated).
//!
//! Set `T281_ORACLE=/path/to/haproxy` to run the same rows against the HAProxy oracle (the
//! `L7OKC` refusal row is Alcyon-only: on the oracle the server would enter the stopping (NOLB)
//! state).
//!
//! Every row was measured on the oracle (3.5-dev11, 2026-11-23) with one `tcp-check` line per
//! row, `timeout check 500ms`, and a test server that either replies `X` at once (holding the
//! connection open 3 s, or closing at once), or says nothing for 3 s. The test compares the
//! first `Health check for server be/s1 ...` syslog line up to and including `info: "..."`
//! (the `check duration` / `status:` tail is not compared). The load-time rows run the binary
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

/// One of the test-server behaviours.
#[derive(Debug, Clone, Copy)]
enum Behavior {
    /// Send `data` at once on accept, then hold the connection open for 3 s.
    Reply(&'static [u8]),
    /// Send `data` at once on accept, then close at once.
    ReplyAndClose(&'static [u8]),
    /// Accept and say nothing for 3 s.
    Silent,
}

fn spawn_server(behavior: Behavior) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind the test server");
    let addr = listener.local_addr().expect("test server addr");
    thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { break };
            thread::spawn(move || {
                let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
                match behavior {
                    Behavior::Reply(data) => {
                        if !data.is_empty() {
                            let _ = stream.write_all(data);
                        }
                        // hold the connection open: the check times out on the wait
                        thread::sleep(Duration::from_secs(3));
                    }
                    Behavior::ReplyAndClose(data) => {
                        if !data.is_empty() {
                            let _ = stream.write_all(data);
                        }
                        // dropped here: close at once
                    }
                    Behavior::Silent => {
                        // say nothing; the read times out after 3 s at the latest
                        thread::sleep(Duration::from_secs(3));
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

/// Runs the check with `rules` against a server with `behavior` and returns the first
/// `Health check for server be/s1` line up to and including the `info` part.
fn first_verdict(rules: &[&str], behavior: Behavior) -> String {
    let dir = tempfile::tempdir().expect("tempdir");
    let syslog = UdpSocket::bind("127.0.0.1:0").expect("bind the syslog socket");
    syslog
        .set_read_timeout(Some(Duration::from_millis(200)))
        .expect("syslog read timeout");
    let srv = spawn_server(behavior);
    let mut rule_lines = String::new();
    for r in rules {
        rule_lines.push_str(&format!("  tcp-check {r}\n"));
    }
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
         {}\
         \tserver s1 {} check inter 300 rise 1 fall 1\n",
        dir.path().join("s").display(),
        syslog.local_addr().expect("syslog addr").port(),
        rule_lines,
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

const NOLB_MSG: &str =
    "is not implemented in Alcyon: the server has no stopping (NOLB) state";

/// The rows measured on the oracle (2026-11-23). `want` is the first `Health check` line up to
/// and including `info: "..."`.
const ROWS: [(&str, &[&str], Behavior, &str); 27] = [
    (
        "1",
        &["expect string OK"],
        Behavior::Reply(b"OK\n"),
        "Health check for server be/s1 succeeded, reason: Layer7 check passed, code: 0, info: \"(tcp-check)\"",
    ),
    (
        "2",
        &["expect string OK ok-status L4OK"],
        Behavior::Reply(b"OK\n"),
        "Health check for server be/s1 succeeded, reason: Layer4 check passed, info: \"(tcp-check)\"",
    ),
    (
        "3",
        &["expect string OK ok-status L6OK"],
        Behavior::Reply(b"OK\n"),
        "Health check for server be/s1 succeeded, reason: Layer6 check passed, info: \"(tcp-check)\"",
    ),
    (
        "4",
        &["expect string OK ok-status L7OK"],
        Behavior::Reply(b"OK\n"),
        "Health check for server be/s1 succeeded, reason: Layer7 check passed, code: 0, info: \"(tcp-check)\"",
    ),
    (
        "5",
        &["expect string OK ok-status l4ok"],
        Behavior::Reply(b"OK\n"),
        "Health check for server be/s1 succeeded, reason: Layer4 check passed, info: \"(tcp-check)\"",
    ),
    (
        "6",
        &["expect string OK"],
        Behavior::ReplyAndClose(b"NO\n"),
        "Health check for server be/s1 failed, reason: Layer7 invalid response, info: \"TCPCHK did not match content 'OK' at step 1\"",
    ),
    (
        "7",
        &["expect string OK error-status L6RSP"],
        Behavior::ReplyAndClose(b"NO\n"),
        "Health check for server be/s1 failed, reason: Layer6 invalid response, info: \"TCPCHK did not match content 'OK' at step 1\"",
    ),
    (
        "8",
        &["expect string OK error-status L4CON"],
        Behavior::ReplyAndClose(b"NO\n"),
        "Health check for server be/s1 failed, reason: Layer4 connection problem, info: \"TCPCHK did not match content 'OK' at step 1\"",
    ),
    (
        "9",
        &["expect string OK error-status L7STS"],
        Behavior::ReplyAndClose(b"NO\n"),
        "Health check for server be/s1 failed, reason: Layer7 wrong status, code: 0, info: \"TCPCHK did not match content 'OK' at step 1\"",
    ),
    (
        "10",
        &["expect string OK error-status L6RSP"],
        Behavior::ReplyAndClose(b""),
        "Health check for server be/s1 failed, reason: Layer6 invalid response, info: \"TCPCHK got an empty response at step 1\"",
    ),
    (
        "11",
        &["expect string OK tout-status L6TOUT"],
        Behavior::Silent,
        "Health check for server be/s1 failed, reason: Layer6 timeout, info: \" at step 1 of tcp-check (expect string 'OK')\"",
    ),
    (
        "12",
        &["expect string OK tout-status L4TOUT"],
        Behavior::Silent,
        "Health check for server be/s1 failed, reason: Layer4 timeout, info: \" at step 1 of tcp-check (expect string 'OK')\"",
    ),
    (
        "13",
        &["expect string OK tout-status L6TOUT ok-status L4OK error-status L6RSP"],
        Behavior::Reply(b"OK\n"),
        "Health check for server be/s1 succeeded, reason: Layer4 check passed, info: \"(tcp-check)\"",
    ),
    (
        "14",
        &["connect", "expect string OK", "connect"],
        Behavior::Reply(b"OK\n"),
        "Health check for server be/s1 succeeded, reason: Layer4 check passed, info: \"(tcp-check)\"",
    ),
    (
        "15",
        &["expect string OK", "send x\n"],
        Behavior::Reply(b"OK\n"),
        "Health check for server be/s1 succeeded, reason: Layer7 check passed, code: 0, info: \"(tcp-check)\"",
    ),
    (
        "16",
        &["expect string O ok-status L4OK", "expect string K"],
        Behavior::Reply(b"OK\n"),
        "Health check for server be/s1 succeeded, reason: Layer7 check passed, code: 0, info: \"(tcp-check)\"",
    ),
    (
        "17",
        &["expect string O", "expect string K ok-status L6OK"],
        Behavior::Reply(b"OK\n"),
        "Health check for server be/s1 succeeded, reason: Layer6 check passed, info: \"(tcp-check)\"",
    ),
    (
        "18",
        &["expect string O ok-status L4OK", "comment hello"],
        Behavior::Reply(b"OK\n"),
        "Health check for server be/s1 succeeded, reason: Layer4 check passed, info: \"(tcp-check)\"",
    ),
    (
        "19",
        &["expect string x", "expect string OK tout-status L6TOUT"],
        Behavior::Reply(b"x"),
        "Health check for server be/s1 failed, reason: Layer6 timeout, info: \" at step 2 of tcp-check (expect string 'OK')\"",
    ),
    (
        "20",
        &["expect !string ERR", "expect string OK tout-status L6TOUT"],
        Behavior::Reply(b"x"),
        "Health check for server be/s1 failed, reason: Layer7 timeout, info: \" at step 1 of tcp-check (expect string 'ERR')\"",
    ),
    (
        "21",
        &["expect !string ERR tout-status L4TOUT", "expect string OK"],
        Behavior::Reply(b"x"),
        "Health check for server be/s1 failed, reason: Layer4 timeout, info: \" at step 1 of tcp-check (expect string 'ERR')\"",
    ),
    // A `comment` is not a rule that is evaluated: the status is the one of the last rule
    // before it, or of the implicit `connect` when it is all the script holds.
    (
        "22",
        &["comment hello"],
        Behavior::Reply(b"OK\n"),
        "Health check for server be/s1 succeeded, reason: Layer4 check passed",
    ),
    (
        "23",
        &["connect", "comment hello"],
        Behavior::Reply(b"OK\n"),
        "Health check for server be/s1 succeeded, reason: Layer4 check passed, info: \"(tcp-check)\"",
    ),
    // The same decisions on the other pattern kinds and on a negated match (measured on the
    // oracle the same day).
    (
        "24",
        &["expect min-recv 2 string OK tout-status L6TOUT"],
        Behavior::Silent,
        "Health check for server be/s1 failed, reason: Layer6 timeout, info: \" at step 1 of tcp-check (expect string 'OK')\"",
    ),
    (
        "25",
        &["expect rstring OK ok-status L4OK"],
        Behavior::Reply(b"OK\n"),
        "Health check for server be/s1 succeeded, reason: Layer4 check passed, info: \"(tcp-check)\"",
    ),
    (
        "26",
        &["expect binary 4f4b error-status L6RSP"],
        Behavior::ReplyAndClose(b"NO\n"),
        "Health check for server be/s1 failed, reason: Layer6 invalid response, info: \"TCPCHK did not match content (binary) at step 1\"",
    ),
    (
        "27",
        &["expect !string OK error-status L4CON"],
        Behavior::ReplyAndClose(b"OK\n"),
        "Health check for server be/s1 failed, reason: Layer4 connection problem, info: \"TCPCHK matched unwanted content 'OK' at step 1\"",
    ),
];

#[test]
fn the_expect_status_rows_agree_with_haproxy() {
    // Each row runs in its own thread with its own ports and its own copy of the binary path,
    // so the wall time is one row, not all of them.
    let mut handles = Vec::new();
    for (no, rules, behavior, want) in ROWS {
        let bin = bin();
        let rules: Vec<String> = rules.iter().map(|r| r.to_string()).collect();
        let want = want.to_string();
        let no = no.to_string();
        handles.push(thread::spawn(move || {
            let got = first_verdict(&rules.iter().map(|r| r.as_str()).collect::<Vec<_>>(), behavior);
            assert_eq!(
                got, want,
                "row {no}: rules {:?}\ngot:  {got}\nwant: {want}",
                rules
            );
        }));
    }
    for h in handles {
        h.join().expect("a row panicked");
    }
}

/// The load-time rows: `haproxy -c` on a `mode tcp` backend with `option tcp-check` and one
/// rule. The expected text is what the binary must print, up to the final `.` that HAProxy's
/// config printer adds on top of the parser's own message.
const LOAD_ROWS: &[(&str, &str)] = &[
    (
        "tcp-check expect string OK ok-status",
        "'ok-status' expects a string as argument",
    ),
    (
        "tcp-check expect string OK error-status",
        "'error-status' expects a string as argument",
    ),
    (
        "tcp-check expect string OK tout-status",
        "'tout-status' expects a string as argument",
    ),
    (
        "tcp-check expect string OK ok-status L5OK",
        "'ok-status' only supports 'L4OK', 'L6OK', 'L7OK' or 'L7OKC' status (got 'L5OK').",
    ),
    (
        "tcp-check expect string OK error-status L7OK",
        "'error-status' only supports 'L4CON', 'L6RSP', 'L7RSP' or 'L7STS' status (got 'L7OK').",
    ),
    (
        "tcp-check expect string OK tout-status L7RSP",
        "'tout-status' only supports 'L4TOUT', 'L6TOUT' or 'L7TOUT' status (got 'L7RSP').",
    ),
    (
        "tcp-check expect string OK !ok-status L4OK",
        "[!] not supported with 'ok-status'",
    ),
];

#[test]
fn the_expect_status_load_time_rows_agree_with_haproxy() {
    for (rule, want) in LOAD_ROWS {
        let (code, out) = config_check(rule);
        assert_ne!(code, Some(0), "`{rule}` was accepted");
        assert!(out.contains(want), "`{rule}`:\n{out}\n(want a line containing `{want}`)");
    }
    // `tcp-check expect ok-status L4OK`: no pattern at all. HAProxy says `pattern not found`;
    // Alcyon says its own `tcp-check expect requires a pattern`. Both must refuse it.
    let (code, out) = config_check("tcp-check expect ok-status L4OK");
    assert_ne!(code, Some(0), "`tcp-check expect ok-status L4OK` was accepted");
    if is_oracle() {
        assert!(out.contains("pattern not found"), "{out}");
    } else {
        assert!(out.contains("tcp-check expect requires a pattern"), "{out}");
    }
}

/// `L7OKC` puts the server in HAProxy's stopping (NOLB) state, which Alcyon has no notion
/// of: Alcyon refuses it, in `ok-status` and in `error-status`, in any letter case. This row
/// runs on Alcyon only.
#[test]
fn l7okc_is_refused() {
    if is_oracle() {
        // on the oracle the rule is accepted and the server ends in NOLB: not a row we can
        // compare.
        return;
    }
    for rule in [
        "tcp-check expect string OK ok-status L7OKC",
        "tcp-check expect string OK error-status L7OKC",
        "tcp-check expect string OK ok-status l7okc",
        "tcp-check expect string OK ok-status L7oKc",
        "tcp-check expect string OK error-status l7Okc",
    ] {
        let (code, out) = config_check(rule);
        assert_ne!(code, Some(0), "`{rule}` was accepted");
        assert!(out.contains(NOLB_MSG), "`{rule}`:\n{out}");
    }
    // the refusal names the keyword and the value, in the fixed form
    let (_, out) = config_check("tcp-check expect string OK ok-status L7OKC");
    assert!(
        out.contains("'tcp-check expect ok-status L7OKC' is not implemented in Alcyon"),
        "{out}"
    );
    let (_, out) = config_check("tcp-check expect string OK error-status L7OKC");
    assert!(
        out.contains("'tcp-check expect error-status L7OKC' is not implemented in Alcyon"),
        "{out}"
    );
}
