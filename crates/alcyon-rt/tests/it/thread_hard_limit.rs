// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
//! The global `thread-hard-limit <n>`: the automatic thread count and an explicit
//! `nbthread` above `<n>` are both cut to `<n>`, the latter with a start-up warning.
//!
//! Every expected value was measured on `HAProxy` 3.5-dev11 (the process sees 48 CPUs, not
//! the 64 the host has): H1 is the CPU count, H2 4, H3 4 plus the warning, H4 2, H5 the
//! CPU count; L1 and L2 are parse errors (rc 1), L3 is the warning with rc 0.
//!
//! Set `T281_ORACLE=/path/to/haproxy` to run these tests against `HAProxy`: it passes all.

use crate::common;

use std::io::{BufRead, BufReader, Read, Write};
use std::net::SocketAddr;
use std::os::unix::net::UnixStream;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};
use tempfile::NamedTempFile;

const WARNING: &str = "nbthread forced to a higher value (8) than the configured thread-hard-limit (4), enforcing the limit. Please fix either value to remove this warning.";

fn binary() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

/// The automatic thread count this process sees: the CPUs in the affinity mask, clamped to
/// 64 (HAProxy's `MAX_THREADS_DEFAULT` and Alcyon's cap).
fn auto_threads() -> u32 {
    std::thread::available_parallelism().map_or(1, |n| n.get()).clamp(1, 64) as u32
}

struct Proxy {
    child: Child,
    logs: mpsc::Receiver<String>,
    fe: SocketAddr,
    sock: String,
    _cfg: NamedTempFile,
}

impl Drop for Proxy {
    fn drop(&mut self) {
        common::stop(&mut self.child);
    }
}

/// Starts the proxy with `global_extra` lines in the global section, waiting for the
/// frontend and the stats socket.
fn start(global_extra: &str, fe: SocketAddr) -> Proxy {
    // A unique config (and stats socket) per test: the tests run in parallel in one process.
    let cfg = NamedTempFile::new().expect("cfg");
    let sock = format!("{}.sock", cfg.path().to_str().unwrap());
    std::fs::write(
        cfg.path(),
        format!(
            "global\n  thread-groups 1\n  stats socket {sock} level admin\n  {global_extra}\
             defaults\n  mode http\n  timeout client 1s\n  timeout server 1s\n  timeout connect 1s\n\
             frontend f\n  bind {fe}\n",
            fe = fe
        ),
    )
    .unwrap();
    let mut child = Command::new(binary())
        .arg("-f")
        .arg(cfg.path())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn");
    let err = child.stderr.take().expect("stderr");
    let (tx, logs) = mpsc::channel();
    thread::spawn(move || {
        for line in BufReader::new(err).lines().filter_map(Result::ok) {
            let _ = tx.send(line);
        }
    });
    assert!(common::wait_listening(fe), "never listened");
    Proxy { child, logs, fe, sock, _cfg: cfg }
}

/// The `Nbthread` value of `show info`.
fn nbthread_of(info: &str) -> u32 {
    info.lines()
        .find_map(|l| l.strip_prefix("Nbthread:").map(|v| v.trim().parse::<u32>().unwrap()))
        .expect("show info has no Nbthread line")
}

/// Sends `cmd` on the stats socket and returns the whole reply.
fn cli(sock: &str, cmd: &str) -> String {
    let mut s = UnixStream::connect(sock).expect("cli");
    s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    s.write_all(format!("{cmd}\n").as_bytes()).unwrap();
    let mut out = String::new();
    s.read_to_string(&mut out).unwrap();
    out
}

/// Waits for a start-up line matching `pred`, panics if none comes within 5 s.
fn wait_for_line(logs: &mpsc::Receiver<String>, pred: impl Fn(&str) -> bool, what: &str) -> String {
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        match logs.recv_timeout(Duration::from_millis(100)) {
            Ok(line) if pred(&line) => return line,
            Ok(_) => {}
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(_) => break,
        }
    }
    panic!("{what} never appeared in the start-up output");
}

/// The start-up lines already printed, waiting a little for the last ones.
fn start_up_lines(logs: &mpsc::Receiver<String>) -> Vec<String> {
    let mut lines = Vec::new();
    let deadline = Instant::now() + Duration::from_millis(500);
    while Instant::now() < deadline {
        match logs.recv_timeout(Duration::from_millis(50)) {
            Ok(line) => lines.push(line),
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(_) => break,
        }
    }
    lines
}

/// Runs `alcyon -c` on the given config; the exit code and everything it printed.
fn check(cfg_text: &str) -> (i32, String) {
    // A unique config per test: the tests run in parallel in one process.
    let cfg = NamedTempFile::new().expect("cfg");
    std::fs::write(cfg.path(), cfg_text).unwrap();
    let out = Command::new(binary())
        .arg("-f")
        .arg(cfg.path())
        .arg("-c")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .expect("run");
    let text = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    (out.status.code().unwrap_or(-1), text)
}

/// The full config used by the check-mode tests, with `global_extra` lines in the global section.
fn check_config(global_extra: &str) -> String {
    format!(
        "global\n  thread-groups 1\n  stats socket /nonexistent/cli.sock level admin\n  {global_extra}\
         defaults\n  mode http\n  timeout client 1s\n  timeout server 1s\n  timeout connect 1s\n\
         frontend f\n  bind 127.0.0.1:1\n"
    )
}

#[test]
fn h1_without_a_limit_uses_the_cpu_count() {
    let fe = common::reserve_addr();
    let p = start("", fe);
    assert_eq!(nbthread_of(&cli(&p.sock, "show info")), auto_threads());
}

#[test]
fn h2_the_limit_cuts_the_auto_count() {
    let fe = common::reserve_addr();
    let p = start("thread-hard-limit 4\n", fe);
    assert_eq!(nbthread_of(&cli(&p.sock, "show info")), 4);
}

#[test]
fn h3_the_limit_cuts_nbthread_and_warns() {
    let fe = common::reserve_addr();
    let p = start("nbthread 8\n  thread-hard-limit 4\n", fe);
    assert_eq!(nbthread_of(&cli(&p.sock, "show info")), 4);
    wait_for_line(&p.logs, |l| l.contains(WARNING), "the thread-hard-limit warning");
}

#[test]
fn h4_an_nbthread_below_the_limit_is_kept() {
    let fe = common::reserve_addr();
    let p = start("nbthread 2\n  thread-hard-limit 4\n", fe);
    assert_eq!(nbthread_of(&cli(&p.sock, "show info")), 2);
    let lines = start_up_lines(&p.logs);
    assert!(!lines.iter().any(|l| l.contains("thread-hard-limit")), "unexpected warning: {lines:?}");
}

#[test]
fn h5_a_high_limit_is_inert() {
    let fe = common::reserve_addr();
    let p = start("thread-hard-limit 1000\n", fe);
    assert_eq!(nbthread_of(&cli(&p.sock, "show info")), auto_threads());
}

#[test]
fn l1_a_missing_value_is_an_error() {
    let (rc, out) = check(&check_config("thread-hard-limit\n"));
    assert_eq!(rc, 1, "expected rc 1, got {rc}: {out}");
    assert!(
        out.contains("'thread-hard-limit' passed a missing or unparsable integer value in ''"),
        "missing-value message not found: {out}"
    );
}

#[test]
fn l2_zero_is_an_error() {
    let (rc, out) = check(&check_config("thread-hard-limit 0\n"));
    assert_eq!(rc, 1, "expected rc 1, got {rc}: {out}");
    assert!(
        out.contains("'thread-hard-limit' value must be at least 1 (was 0)"),
        "zero-value message not found: {out}"
    );
}

#[test]
fn l3_check_mode_prints_the_warning() {
    let (rc, out) = check(&check_config("nbthread 8\n  thread-hard-limit 4\n"));
    assert_eq!(rc, 0, "expected rc 0, got {rc}: {out}");
    assert!(out.contains(WARNING), "warning not found in -c output: {out}");
}

#[test]
fn l4_an_over_max_value_is_an_error() {
    let (rc, out) = check(&check_config("thread-hard-limit 1000000\n"));
    assert_eq!(rc, 1, "expected rc 1, got {rc}: {out}");
    assert!(
        out.contains("'thread-hard-limit' value must be at least 1 (was 1000000)"),
        "over-max message not found: {out}"
    );
}

#[test]
fn l5_an_unexpected_argument_is_an_error() {
    let (rc, out) = check(&check_config("thread-hard-limit 4 5\n"));
    assert_eq!(rc, 1, "expected rc 1, got {rc}: {out}");
    assert!(
        out.contains("'thread-hard-limit' cannot handle unexpected argument '5'."),
        "unexpected-argument message not found: {out}"
    );
}

#[test]
fn l6_an_unparsable_value_is_an_error() {
    let (rc, out) = check(&check_config("thread-hard-limit abc\n"));
    assert_eq!(rc, 1, "expected rc 1, got {rc}: {out}");
    assert!(
        out.contains("'thread-hard-limit' passed a missing or unparsable integer value in 'abc'"),
        "unparsable message not found: {out}"
    );
}

#[test]
fn l7_an_overflow_is_an_error() {
    // `HAProxy`'s `strtol` clamps the overflow to `LONG_MAX`, which is over the limit.
    let (rc, out) = check(&check_config("thread-hard-limit 999999999999999999999999\n"));
    assert_eq!(rc, 1, "expected rc 1, got {rc}: {out}");
    assert!(
        out.contains("'thread-hard-limit' value must be at least 1 (was 9223372036854775807)"),
        "overflow message not found: {out}"
    );
}

#[test]
fn l8_the_limit_before_nbthread_cuts_and_warns() {
    let (rc, out) = check(&check_config("thread-hard-limit 4\n  nbthread 8\n"));
    assert_eq!(rc, 0, "expected rc 0, got {rc}: {out}");
    assert!(out.contains(WARNING), "warning not found in -c output: {out}");
}

#[test]
fn l9_a_negative_value_is_an_error() {
    // `HAProxy` parses with `strtol`, so `-4` is -4, rejected by the range check (not
    // accepted as 4).
    let (rc, out) = check(&check_config("thread-hard-limit -4\n"));
    assert_eq!(rc, 1, "expected rc 1, got {rc}: {out}");
    assert!(
        out.contains("'thread-hard-limit' value must be at least 1 (was -4)"),
        "negative-value message not found: {out}"
    );
}

#[test]
fn l10_trailing_garbage_is_an_error() {
    // `HAProxy`'s `strtol` stops at the first non-digit, so `4x` is unparsable.
    let (rc, out) = check(&check_config("thread-hard-limit 4x\n"));
    assert_eq!(rc, 1, "expected rc 1, got {rc}: {out}");
    assert!(
        out.contains("'thread-hard-limit' passed a missing or unparsable integer value in '4x'"),
        "trailing-garbage message not found: {out}"
    );
}

#[test]
fn l11_a_leading_plus_is_accepted() {
    // `HAProxy`'s `strtol` accepts a leading `+` (so `+4` is 4, not unparsable).
    let (rc, out) = check(&check_config("thread-hard-limit +4\n"));
    assert_eq!(rc, 0, "expected rc 0, got {rc}: {out}");
}
