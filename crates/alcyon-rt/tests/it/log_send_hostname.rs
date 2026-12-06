// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from HAProxy src/log.c (build_log_header) and src/cfgparse-global.c (log-send-hostname).
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! `global log-send-hostname [<name>]`.
//!
//! The name of the hostname field of the syslog header: the system's hostname when none is
//! given. A second line keeps the first and only warns. The datagrams were measured on the
//! oracle (HAProxy 3.5-dev11, 2026-11-29); run the module with `T281_ORACLE=<haproxy>` to
//! check the same rows against the reference binary:
//!
//! | #  | global                        | target opts    | format | datagram                                     |
//! |----|-------------------------------|----------------|--------|----------------------------------------------|
//! | N1 | (none)                        |                | `x`    | `<134><date> haproxy[<pid>]: x\n`            |
//! | N2 | `log-send-hostname`           |                | `x`    | `<134><date> <host> haproxy[<pid>]: x\n`     |
//! | N3 | `log-send-hostname myhost`    |                | `x`    | `<134><date> myhost haproxy[<pid>]: x\n`     |
//! | N4 | (none)                        | `format rfc5424` | `x` | `<134>1 <date> - haproxy <pid> - - x\n`       |
//! | N5 | `log-send-hostname myhost`    | `format rfc5424` | `x` | `<134>1 <date> myhost haproxy <pid> - - x\n` |
//! | N6 | `log-send-hostname myhost`    |                | `x %H` | `<134><date> myhost haproxy[<pid>]: x <host>\n` |
//! | N7 | `log-send-hostname myhost`    | `format short` | `x`    | `<6>x\n` (no header, no hostname)            |
//! | N8 | `log-send-hostname myhost`    | `format raw`   | `x`    | `x\n`                                         |
//! | N9 | `log-send-hostname first` then `log-send-hostname second` | | `x` | `<134><date> first haproxy[<pid>]: x\n` + warning at load |

use crate::common;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream, UdpSocket};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

/// The binary under test: `T281_ORACLE` for the reference, the built `alcyon` otherwise.
fn binary() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

/// The system's hostname, as the proxy reads it: `uname(2)`, trimmed, the part before the
/// first dot (the `hostname` of `HAProxy`'s `log-send-hostname`).
fn system_hostname() -> String {
    rustix::system::uname()
        .nodename()
        .to_string_lossy()
        .into_owned()
        .trim()
        .split('.')
        .next()
        .unwrap_or("-")
        .to_string()
}

/// Run one row: the extra `global` section lines (`global`), the `log` target options
/// (`target`), and the `log-format` (`fmt`); send one request; return the log datagram,
/// the binary's stderr, and its pid.
fn run_row(global: &str, target: &str, fmt: &str) -> (String, String, u32) {
    use std::sync::atomic::{AtomicUsize, Ordering};
    static RUN: AtomicUsize = AtomicUsize::new(0);
    let collector = UdpSocket::bind("127.0.0.1:0").expect("collector");
    let udp_port = collector.local_addr().expect("addr").port();
    let fe: SocketAddr = common::reserve_addr();
    let cfg = format!(
        "global\n    thread-groups 1\n{global}defaults\n    mode http\n    timeout client 2s\n    timeout server 2s\n    timeout connect 1s\nfrontend f\n    bind {fe}\n    log 127.0.0.1:{udp_port} {target} local0\n    log-format \"{fmt}\"\n    http-request return status 200\n"
    );
    let path = std::env::temp_dir().join(format!(
        "alcyon_loghost_{}_{}.cfg",
        std::process::id(),
        RUN.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::write(&path, &cfg).expect("write config");
    let mut child = Command::new(binary())
        .arg("-f")
        .arg(&path)
        .arg("-d")
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn binary");
    // Connect once the frontend listens, so the single request is the only connection
    // logged (an empty one logs its own line).
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut client = None;
    while client.is_none() {
        match TcpStream::connect(fe) {
            Ok(s) => client = Some(s),
            Err(_) if Instant::now() < deadline => thread::sleep(Duration::from_millis(10)),
            _ => panic!("frontend never listened (global {global:?}, target {target:?}, format {fmt:?})"),
        }
    }
    let mut client = client.unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("read timeout");
    client
        .write_all(b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
        .expect("send request");
    let mut response = Vec::new();
    let _ = client.read_to_end(&mut response);
    drop(client);
    // One request, one line.
    collector
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("read timeout");
    let mut buf = [0u8; 2048];
    let n = collector.recv(&mut buf).expect("log datagram");
    let line = String::from_utf8_lossy(&buf[..n]).into_owned();
    let pid = child.id();
    common::stop(&mut child);
    let mut stderr = String::new();
    child.stderr.take().unwrap().read_to_string(&mut stderr).ok();
    let _ = std::fs::remove_file(&path);
    (line, stderr, pid)
}

/// The rfc3164/local datagram: `<134>MMM DD HH:MM:SS [host] haproxy[pid]: <msg>\n`, with the
/// priority glued to the date. The date is 15 bytes wide: a day below 10 is padded with a
/// space (`Dec  5`), so it is read by position, not split on spaces.
fn check_legacy(line: &str, pid: u32, host: Option<&str>, msg: &str) {
    let line = line.strip_suffix('\n').expect("line feed");
    assert!(line.starts_with("<134>"), "no <134>: {line}");
    let date = line.get(5..20).expect("date");
    assert!(date.get(0..3).is_some_and(|m| m.chars().all(|c| c.is_ascii_alphabetic())), "month: {line}");
    let day = date.get(4..6).map(str::trim_start).unwrap_or_default();
    assert!(!day.is_empty() && day.chars().all(|c| c.is_ascii_digit()) && date.get(3..4) == Some(" "), "day: {line}");
    assert!(date.get(6..7) == Some(" ") && date.get(7..).is_some_and(|t| t.len() == 8), "time: {line}");
    assert_eq!(line.get(20..21), Some(" "), "after the date: {line}");
    let parts: Vec<&str> = line.get(21..).unwrap_or_default().split(' ').collect();
    let mut rest = parts.iter().copied();
    if let Some(h) = host {
        assert_eq!(rest.next(), Some(h), "hostname: {line}");
    }
    assert_eq!(rest.next(), Some(format!("haproxy[{pid}]:").as_str()), "tag: {line}");
    assert_eq!(rest.collect::<Vec<_>>(), msg.split(' ').collect::<Vec<_>>(), "message: {line}");
}

/// The rfc5424 datagram: `<134>1 <iso> <host> haproxy <pid> - - <msg>\n`.
fn check_rfc5424(line: &str, pid: u32, host: &str, msg: &str) {
    let line = line.strip_suffix('\n').expect("line feed");
    assert!(line.starts_with("<134>"), "no <134>: {line}");
    let parts: Vec<&str> = line[5..].split(' ').collect();
    assert_eq!(parts[0], "1", "version: {line}");
    assert!(parts[1].starts_with('0') || parts[1].starts_with('1') || parts[1].starts_with('2'), "iso time: {line}");
    assert!(parts[1].len() >= 20, "iso time: {line}");
    assert_eq!(parts[2], host, "hostname: {line}");
    assert_eq!(parts[3], "haproxy", "tag: {line}");
    assert_eq!(parts[4], pid.to_string().as_str(), "pid: {line}");
    assert_eq!(parts[5], "-", "msgid: {line}");
    assert_eq!(parts[6], "-", "stdata: {line}");
    assert_eq!(parts[7..].to_vec(), msg.split(' ').collect::<Vec<_>>(), "message: {line}");
}

#[test]
fn n1_default_has_no_hostname() {
    let (line, _stderr, pid) = run_row("", "", "x");
    check_legacy(&line, pid, None, "x");
}

#[test]
fn n2_uses_the_system_hostname() {
    let (line, _stderr, pid) = run_row("    log-send-hostname\n", "", "x");
    check_legacy(&line, pid, Some(system_hostname().as_str()), "x");
}

#[test]
fn n3_uses_the_given_name() {
    let (line, _stderr, pid) = run_row("    log-send-hostname myhost\n", "", "x");
    check_legacy(&line, pid, Some("myhost"), "x");
}

#[test]
fn n4_rfc5424_has_no_hostname() {
    let (line, _stderr, pid) = run_row("", "format rfc5424", "x");
    check_rfc5424(&line, pid, "-", "x");
}

#[test]
fn n5_rfc5424_uses_the_given_name() {
    let (line, _stderr, pid) = run_row("    log-send-hostname myhost\n", "format rfc5424", "x");
    check_rfc5424(&line, pid, "myhost", "x");
}

#[test]
fn n6_hostname_in_header_and_fetch() {
    let (line, _stderr, pid) = run_row("    log-send-hostname myhost\n", "", "x %H");
    check_legacy(&line, pid, Some("myhost"), &format!("x {}", system_hostname()));
}

#[test]
fn n7_short_format_has_no_header() {
    let (line, _stderr, _pid) = run_row("    log-send-hostname myhost\n", "format short", "x");
    assert_eq!(line, "<6>x\n");
}

#[test]
fn n8_raw_format_has_no_header() {
    let (line, _stderr, _pid) = run_row("    log-send-hostname myhost\n", "format raw", "x");
    assert_eq!(line, "x\n");
}

#[test]
fn n9_first_hostname_wins_and_warns() {
    let (line, stderr, pid) = run_row(
        "    log-send-hostname first\n    log-send-hostname second\n",
        "",
        "x",
    );
    check_legacy(&line, pid, Some("first"), "x");
    assert!(
        stderr.contains("'log-send-hostname' already specified. Continuing."),
        "no duplicate warning: {stderr}"
    );
}
