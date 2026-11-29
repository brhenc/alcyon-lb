// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! The stick-counter number of `sc-inc-gpc0(<n>)`, `sc-inc-gpc1(<n>)`, `sc-set-gpt0(<n>)` and
//! `track-sc<n>` in `tcp-request connection`, `tcp-request session`, `tcp-request content` and
//! `http-request`.
//!
//! Every row was measured on the oracle (`/var/tmp/qwen-next-eval/oracle/haproxy`,
//! 3.5-dev11, 2026-11-23) by running `<bin> -c` on the configuration of the task with the
//! row's line as the rule: `defaults` in `mode http`, frontend `f` with the rule and
//! `default_backend b`, backend `b` with `stick-table type ip size 1k store gpc0,gpc1,gpt0`.
//! The message is the exact `haproxy -c` output; for `http-request` rows the message is the
//! unwrapped one inside HAProxy's `error detected ... while parsing 'http-request <action>'
//! rule : <message>.` wrapper (the wrapper is not asserted). With
//! `T281_ORACLE=<haproxy>` the very same rows are run against HAProxy itself.
//!
//! The `valid` rows (exit 0) behave exactly like the canonical form they name: rows 8, 11
//! and 15 are counters `sc-inc-gpc0(0)`, `sc-inc-gpc0(1)` and `sc-set-gpt0(0)`, and row 24 is
//! `track-sc0`. The runtime test below checks one of them end to end on both binaries.

use crate::common;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// The binary under test: the oracle when `T281_ORACLE` is set, alcyon otherwise.
fn bin() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

/// (the rule line in the frontend, the expected message, or `None` when the row is valid).
struct Row {
    rule: &'static str,
    expect: Option<&'static str>,
}

/// HAProxy's exact messages, measured on 3.5-dev11 (2026-11-23).
const ROWS: &[Row] = &[
    // --- the task's table ---
    // `sc-inc-gpc0`/`sc-inc-gpc1`: strtol base 10, only the byte right after the digits must
    // be `)`, values outside 0..=2 are the "max allowed ID" error.
    Row { rule: "tcp-request content sc-inc-gpc0(3)", expect: Some("invalid stick table track ID. The max allowed ID is 2 (tune.stick-counters)") },
    Row { rule: "tcp-request content sc-inc-gpc1(3)", expect: Some("invalid stick table track ID. The max allowed ID is 2 (tune.stick-counters)") },
    Row { rule: "tcp-request content sc-inc-gpc0(-1)", expect: Some("invalid stick table track ID. The max allowed ID is 2 (tune.stick-counters)") },
    Row { rule: "tcp-request content sc-inc-gpc0(abc)", expect: Some("invalid stick table track ID. Expects sc-inc-gpc0(abc)(<Track ID>)") },
    Row { rule: "tcp-request content sc-inc-gpc0(0x1)", expect: Some("invalid stick table track ID. Expects sc-inc-gpc0(0x1)(<Track ID>)") },
    Row { rule: "tcp-request content sc-inc-gpc0(1", expect: Some("invalid stick table track ID. Expects sc-inc-gpc0(1(<Track ID>)") },
    // The match stays a prefix match: `sc-inc-gpc0x` is this action with a bad number.
    Row { rule: "tcp-request content sc-inc-gpc0x", expect: Some("invalid stick table track ID. Expects sc-inc-gpc0x(<Track ID>)") },
    // strtol converts nothing, returns 0, `error` at the start: valid counter 0.
    Row { rule: "tcp-request content sc-inc-gpc0()", expect: None },
    Row { rule: "tcp-request content sc-inc-gpc0(+1)", expect: None },
    Row { rule: "tcp-request content sc-inc-gpc0(01)", expect: None },
    // Only the byte right after the number is checked, so `(1)x` is valid, counter 1.
    Row { rule: "tcp-request content sc-inc-gpc0(1)x", expect: None },
    // `rule->arg.gpc.sc` and `arg.gpt.sc` are `int`: the `strtol` result (a `long`) is truncated
    // to 32 bits, so 2^32 is counter 0 and a saturated negative overflow is 0 too.
    Row { rule: "tcp-request content sc-inc-gpc0(4294967296)", expect: None },
    Row { rule: "http-request sc-inc-gpc1(-99999999999999999999)", expect: None },
    Row { rule: "tcp-request content sc-set-gpt0(4294967296) 1", expect: None },
    // `sc-set-gpt0` quotes the word and has no `(tune.stick-counters)` on the limit.
    Row { rule: "tcp-request content sc-set-gpt0(3) 1", expect: Some("invalid stick table track ID 'sc-set-gpt0(3)'. The max allowed ID is 2") },
    Row { rule: "tcp-request content sc-set-gpt0(abc) 1", expect: Some("invalid stick table track ID 'sc-set-gpt0(abc)'. Expects sc-set-gpt0(<Track ID>)") },
    Row { rule: "tcp-request content sc-set-gpt0x 1", expect: Some("invalid stick table track ID 'sc-set-gpt0x'. Expects sc-set-gpt0(<Track ID>)") },
    Row { rule: "tcp-request content sc-set-gpt0() 1", expect: None },
    Row { rule: "http-request sc-inc-gpc0(3)", expect: Some("invalid stick table track ID. The max allowed ID is 2 (tune.stick-counters)") },
    Row { rule: "tcp-request session sc-inc-gpc0(3)", expect: Some("invalid stick table track ID. The max allowed ID is 2 (tune.stick-counters)") },
    // `track-sc<n>`: `read_uint64` (decimal digits, saturating) into an `unsigned int` (the
    // number is truncated to 32 bits), then compared against 3; the tcp-request caller puts
    // the rule in front, `http-request` returns the message as it is.
    Row { rule: "tcp-request content track-sc3 src", expect: Some("'tcp-request content track-sc3' : 3 track-sc number exceeding 2 (tune.stick-counters-1) value") },
    Row { rule: "tcp-request content track-sc10 src", expect: Some("'tcp-request content track-sc10' : 10 track-sc number exceeding 2 (tune.stick-counters-1) value") },
    Row { rule: "tcp-request content track-scx src", expect: Some("'tcp-request content track-scx' : Wrong track-sc number 'x'") },
    Row { rule: "tcp-request content track-sc-1 src", expect: Some("'tcp-request content track-sc-1' : Wrong track-sc number '-1'") },
    Row { rule: "tcp-request connection track-sc3 src", expect: Some("'tcp-request connection track-sc3' : 3 track-sc number exceeding 2 (tune.stick-counters-1) value") },
    Row { rule: "http-request track-sc3 src", expect: Some("3 track-sc number exceeding 2 (tune.stick-counters-1) value") },
    // `track-sc` with an empty number is `track-sc0`.
    Row { rule: "tcp-request content track-sc src table b", expect: None },
    // --- measured extras: the same rules, other numbers, signs and suffixes ---
    Row { rule: "tcp-request content track-sc0 src table b", expect: None },
    Row { rule: "tcp-request content track-sc1 src table b", expect: None },
    Row { rule: "tcp-request content track-sc2 src table b", expect: None },
    // The message prints the parsed number, not the string.
    Row { rule: "tcp-request content track-sc007 src table b", expect: Some("'tcp-request content track-sc007' : 7 track-sc number exceeding 2 (tune.stick-counters-1) value") },
    // Truncated to 32 bits before the comparison: 2^32, 2^32+1 and 2^32+2 are 0, 1 and 2.
    Row { rule: "tcp-request content track-sc4294967296 src table b", expect: None },
    Row { rule: "tcp-request content track-sc4294967297 src table b", expect: None },
    Row { rule: "tcp-request content track-sc4294967298 src table b", expect: None },
    // ... and 2^32-1, the saturating u64 overflow and its neighbour print 4294967295.
    Row { rule: "tcp-request content track-sc4294967295 src table b", expect: Some("'tcp-request content track-sc4294967295' : 4294967295 track-sc number exceeding 2 (tune.stick-counters-1) value") },
    Row { rule: "tcp-request content track-sc18446744073709551616 src table b", expect: Some("'tcp-request content track-sc18446744073709551616' : 4294967295 track-sc number exceeding 2 (tune.stick-counters-1) value") },
    Row { rule: "tcp-request content track-sc1x src", expect: Some("'tcp-request content track-sc1x' : Wrong track-sc number '1x'") },
    Row { rule: "tcp-request content track-sc+1 src", expect: Some("'tcp-request content track-sc+1' : Wrong track-sc number '+1'") },
    Row { rule: "tcp-request content sc-inc-gpc0(2)", expect: None },
    Row { rule: "tcp-request content sc-inc-gpc0(02)", expect: None },
    Row { rule: "tcp-request content sc-inc-gpc1(2)", expect: None },
    Row { rule: "tcp-request content sc-inc-gpc1()", expect: None },
    Row { rule: "tcp-request content sc-inc-gpc0(1)3", expect: None },
    Row { rule: "tcp-request content sc-inc-gpc0(12)3", expect: Some("invalid stick table track ID. The max allowed ID is 2 (tune.stick-counters)") },
    // strtol clamps overflow instead of failing.
    Row { rule: "tcp-request content sc-inc-gpc0(99999999999999999999)", expect: Some("invalid stick table track ID. The max allowed ID is 2 (tune.stick-counters)") },
    Row { rule: "tcp-request content sc-inc-gpc0(00000000000000000000002)", expect: None },
    // A sign with no digits still stops at the first other byte.
    Row { rule: "tcp-request content sc-inc-gpc0(-0)", expect: None },
    Row { rule: "tcp-request content sc-inc-gpc0(-)", expect: Some("invalid stick table track ID. Expects sc-inc-gpc0(-)(<Track ID>)") },
    Row { rule: "tcp-request content sc-inc-gpc0(+)", expect: Some("invalid stick table track ID. Expects sc-inc-gpc0(+)(<Track ID>)") },
    Row { rule: "tcp-request content sc-inc-gpc0(+-1)", expect: Some("invalid stick table track ID. Expects sc-inc-gpc0(+-1)(<Track ID>)") },
    Row { rule: "tcp-request content sc-inc-gpc1x", expect: Some("invalid stick table track ID. Expects sc-inc-gpc1x(<Track ID>)") },
    // `10` is not one of the legacy counters: the digit after `sc-inc-gpc` is `1`, so it is
    // `sc-inc-gpc1` with the number `0(1)`; anything else dispatches to the array forms.
    Row { rule: "tcp-request content sc-inc-gpc10(1)", expect: Some("invalid stick table track ID. Expects sc-inc-gpc10(1)(<Track ID>)") },
    Row { rule: "tcp-request content sc-inc-gpc10x", expect: Some("invalid stick table track ID. Expects sc-inc-gpc10x(<Track ID>)") },
    Row { rule: "tcp-request content sc-inc-gpc2(1)", expect: Some("invalid gpc ID 'sc-inc-gpc2(1)'. Expects sc-inc-gpc(<GPC ID>,<Track ID>)") },
    Row { rule: "tcp-request content sc-inc-gpc2", expect: Some("invalid gpc ID 'sc-inc-gpc2'. Expects sc-inc-gpc(<GPC ID>,<Track ID>)") },
    Row { rule: "tcp-request content sc-inc-gpcx", expect: Some("invalid gpc ID 'sc-inc-gpcx'. Expects sc-inc-gpc(<GPC ID>,<Track ID>)") },
    Row { rule: "tcp-request content sc-set-gpt0(2) 1", expect: None },
    Row { rule: "tcp-request content sc-set-gpt0(01) 1", expect: None },
    Row { rule: "tcp-request content sc-set-gpt0(-1) 1", expect: Some("invalid stick table track ID 'sc-set-gpt0(-1)'. The max allowed ID is 2") },
    Row { rule: "http-request sc-inc-gpc1(3)", expect: Some("invalid stick table track ID. The max allowed ID is 2 (tune.stick-counters)") },
    Row { rule: "http-request sc-set-gpt0(3) 1", expect: Some("invalid stick table track ID 'sc-set-gpt0(3)'. The max allowed ID is 2") },
    Row { rule: "http-request sc-set-gpt0x 1", expect: Some("invalid stick table track ID 'sc-set-gpt0x'. Expects sc-set-gpt0(<Track ID>)") },
    Row { rule: "http-request sc-inc-gpc0(abc)", expect: Some("invalid stick table track ID. Expects sc-inc-gpc0(abc)(<Track ID>)") },
    Row { rule: "http-request track-scx src", expect: Some("Wrong track-sc number 'x'") },
    Row { rule: "http-request track-sc-1 src", expect: Some("Wrong track-sc number '-1'") },
    Row { rule: "http-request track-sc src table b", expect: None },
    Row { rule: "tcp-request session track-sc3 src", expect: Some("'tcp-request session track-sc3' : 3 track-sc number exceeding 2 (tune.stick-counters-1) value") },
    Row { rule: "tcp-request session track-scx src", expect: Some("'tcp-request session track-scx' : Wrong track-sc number 'x'") },
    Row { rule: "tcp-request session sc-inc-gpc0(-1)", expect: Some("invalid stick table track ID. The max allowed ID is 2 (tune.stick-counters)") },
    // The `tcp-request connection` list has no sc-* actions in Alcyon at all (the base
    // binary refuses them as unknown actions, where HAProxy accepts them): a separate
    // missing-action gap, not a number-reading one, so no connection-list sc-* rows here.
    Row { rule: "tcp-request connection track-sc src table b", expect: None },
    // A space splits the word in both lexers; the error names the half word it got.
    Row { rule: "tcp-request content sc-inc-gpc0( 1)", expect: Some("invalid stick table track ID. Expects sc-inc-gpc0((<Track ID>)") },
    Row { rule: "tcp-request content sc-inc-gpc0(1 )", expect: Some("invalid stick table track ID. Expects sc-inc-gpc0(1(<Track ID>)") },
    Row { rule: "tcp-request content sc-inc-gpc0(- 1)", expect: Some("invalid stick table track ID. Expects sc-inc-gpc0(-(<Track ID>)") },
];

fn check_row(index: usize, row: &Row) {
    let port = common::reserve_port();
    let cfg = format!(
        "defaults\n  mode http\n  timeout connect 1s\n  timeout client 1s\n  timeout server 1s\n\
         frontend f\n  bind 127.0.0.1:{port}\n  {rule}\n  default_backend b\n\
         backend b\n  stick-table type ip size 1k store gpc0,gpc1,gpt0\n  server s1 127.0.0.1:1\n",
        port = port,
        rule = row.rule,
    );
    let dir = std::env::temp_dir().join(format!("sc-counter-number-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join(format!("row-{index:02}.cfg"));
    std::fs::write(&path, &cfg).unwrap();
    let out = Command::new(bin())
        .arg("-c")
        .arg("-f")
        .arg(&path)
        .output()
        .unwrap_or_else(|e| panic!("spawning `{}` failed: {e}", bin()));
    let txt = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    match row.expect {
        None => assert!(
            out.status.success(),
            "row {index} `{rule}` should be accepted:\n{txt}",
            rule = row.rule,
        ),
        Some(msg) => {
            assert!(!out.status.success(), "row {index} `{rule}` should be refused:\n{txt}", rule = row.rule);
            assert!(
                txt.contains(msg),
                "row {index} `{rule}`: missing the message {msg:?}\n{txt}",
                rule = row.rule,
            );
        }
    }
}

/// Every row through `<bin> -c`, on the binary selected by `T281_ORACLE`, parallel threads.
#[test]
fn sc_counter_number_config_rows() {
    let handles: Vec<_> = ROWS
        .iter()
        .enumerate()
        .map(|(i, row)| std::thread::spawn(move || check_row(i, row)))
        .collect();
    for h in handles {
        h.join().expect("row thread panicked");
    }
}

/// `track-sc` (no number) and `sc-inc-gpc0()` (empty number) are counters 0: they must act as
/// `track-sc0` and `sc-inc-gpc0(0)`. One request, then `show table b` on the stats socket must
/// show the client's entry with `gpc0=1`, on both binaries.
#[test]
fn sc_counter_number_runtime() {
    let addr: SocketAddr = common::reserve_addr();
    static RUN: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let dir = std::env::temp_dir().join(format!(
        "sc-counter-number-rt-{}-{}",
        std::process::id(),
        RUN.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let sock = dir.join("cli.sock");
    let cfg = format!(
        "global\n  stats socket {sock} level admin\n\
         defaults\n  mode http\n  timeout connect 1s\n  timeout client 1s\n  timeout server 1s\n\
         frontend f\n  bind {addr}\n\
         tcp-request content track-sc src table b\n\
         tcp-request content sc-inc-gpc0()\n\
         default_backend b\n\
         backend b\n  stick-table type ip size 1k store gpc0,gpc1,gpt0\n  server s1 127.0.0.1:1\n",
        sock = sock.display(),
        addr = addr,
    );
    let path = dir.join("c.cfg");
    std::fs::write(&path, &cfg).unwrap();
    let mut child = Command::new(bin())
        .arg("-f")
        .arg(&path)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap_or_else(|e| panic!("spawning `{}` failed: {e}", bin()));
    let deadline = Instant::now() + Duration::from_secs(5);
    while !sock.exists() {
        assert!(Instant::now() < deadline, "no stats socket at {}", sock.display());
        std::thread::sleep(Duration::from_millis(20));
    }
    // Connect, retrying until it is accepted. That single connection is the one request:
    // every accepted connection runs the content rules (`track-sc` and `sc-inc-gpc0`),
    // so no extra probe connection may reach the listener. Refused connects before the
    // listener exists never reach it, so the retry loop is safe.
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut s = loop {
        match TcpStream::connect_timeout(&addr, Duration::from_secs(2)) {
            Ok(s) => break s,
            Err(_) => {
                assert!(Instant::now() < deadline, "no listener at {addr}");
                std::thread::sleep(Duration::from_millis(20));
            }
        }
    };
    s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    s.write_all(b"GET / HTTP/1.1\r\nHost: b\r\nConnection: close\r\n\r\n").unwrap();

    let mut dump = String::new();
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        dump = show_table(&sock);
        if dump.contains("gpc0=1") {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    common::stop(&mut child);
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        dump.contains("gpc0=1"),
        "show table b must show the client's entry with gpc0=1:\n{dump}"
    );
}

/// One `show table b` command on the stats socket, read until the socket closes.
fn show_table(sock: &Path) -> String {
    let mut stream = match UnixStream::connect(sock) {
        Ok(s) => s,
        Err(_) => return String::new(),
    };
    stream.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    if stream.write_all(b"show table b\n").is_err() {
        return String::new();
    }
    let mut out = String::new();
    let _ = stream.read_to_string(&mut out);
    out
}
