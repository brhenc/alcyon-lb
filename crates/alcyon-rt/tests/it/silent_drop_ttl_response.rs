// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! `silent-drop rst-ttl <n>` on the response side: `http-response silent-drop` and
//! `tcp-response content silent-drop` (tasks/T302 item 7). Measured with
//! `strace -f -e trace=setsockopt` on `HAProxy` 3.5-dev11, a backend answering `HTTP/1.1 200
//! OK` with `content-length: 2` and one `GET /` from the client: with a TTL, the client
//! socket gets `IP_TTL` set to that value (`IPV6_UNICAST_HOPS` on a `[::1]` listener) and
//! the connection is reset, and there is no `TCP_REPAIR` call at all; a plain `silent-drop`
//! calls `TCP_REPAIR` first, then sets the TTL to 1. The client never sees the response.
//! Set `T306C_ORACLE` to run it against `HAProxy`. It needs `strace` and fails, rather than
//! skipping, without it.

use crate::common;

use std::io::{Read, Write};
use std::net::TcpStream;
use std::process::{Command, Stdio};
use std::thread;
use std::time::Duration;
use tempfile::NamedTempFile;

struct Trace {
    ttls: Vec<String>,
    tcp_repair: bool,
    reset: bool,
    out: Vec<u8>,
}

/// Runs `rule` (a backend rule) in the given mode under strace, makes one HTTP request reach
/// a backend that answers `200` with `content-length: 2`, and returns the `IP_TTL` (or
/// `IPV6_UNICAST_HOPS`) values set on any socket (HAProxy and Alcyon both set it twice),
/// whether a `TCP_REPAIR` call was made, whether the client saw a reset, and the bytes the
/// client received.
fn trace(rule: &str, mode: &str, v6: bool) -> Trace {
    let ls = std::net::TcpListener::bind("127.0.0.1:0").expect("bind backend");
    let be = ls.local_addr().expect("addr");
    thread::spawn(move || {
        for s in ls.incoming() {
            let Ok(mut s) = s else { continue };
            thread::spawn(move || {
                let _ = s.set_read_timeout(Some(Duration::from_millis(2000)));
                let mut buf = Vec::new();
                while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    let mut chunk = [0u8; 1024];
                    match s.read(&mut chunk) {
                        Ok(0) | Err(_) => return,
                        Ok(n) => buf.extend_from_slice(&chunk[..n]),
                    }
                }
                let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
            });
        }
    });
    let mut fe = common::reserve_addr();
    if v6 {
        fe.set_ip(std::net::Ipv6Addr::LOCALHOST.into());
    }
    let mut cfg = NamedTempFile::new().expect("cfg");
    write!(
        cfg,
        "global\n    nbthread 1\ndefaults\n    mode {mode}\n    timeout client 3s\n    timeout server 3s\n    timeout connect 1s\n\
         frontend f\n    bind {fe}\n    default_backend b\nbackend b\n    {rule}\n    server s {be}\n"
    )
    .expect("write cfg");
    let trace = NamedTempFile::new().expect("trace");
    let bin = std::env::var("T306C_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string());
    let mut child = common::Alcyon(Command::new("strace")
        .args(["-f", "-o"])
        .arg(trace.path())
        .args(["-e", "trace=setsockopt", &bin, "-f"])
        .arg(cfg.path())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("strace must be installed"));
    assert!(common::wait_listening(fe), "never listened:\n{rule}");
    let mut c = TcpStream::connect(fe).expect("connect");
    let _ = c.write_all(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n");
    c.set_read_timeout(Some(Duration::from_secs(3)));
    let mut out = Vec::new();
    let reset = c.read_to_end(&mut out).is_err();
    // SIGUSR1 to the traced proxy (strace's child; not the first pid in the trace, which on
    // `HAProxy` is a short-lived fork), not to strace: the proxy exits normally, which writes
    // the coverage profile, and strace ends with it.
    let traced = std::fs::read_to_string(format!("/proc/{0}/task/{0}/children", child.id()))
        .unwrap_or_default()
        .split_whitespace()
        .next()
        .and_then(|p| p.parse::<i32>().ok())
        .and_then(rustix::process::Pid::from_raw);
    if let Some(pid) = traced {
        let _ = rustix::process::kill_process(pid, rustix::process::Signal::Usr1);
        // strace ends once the proxy has exited; stopping it sooner would detach the proxy
        // while it writes its coverage profile.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while std::time::Instant::now() < deadline && matches!(child.try_wait(), Ok(None)) {
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
    }
    common::stop(&mut child);
    // strace detaches from a proxy still running when it is stopped, which would leave the
    // proxy orphaned.
    if let Some(pid) = traced {
        let _ = rustix::process::kill_process(pid, rustix::process::Signal::Kill);
    }
    let log = std::fs::read_to_string(trace.path()).expect("trace");
    let ttls = log
        .lines()
        .filter(|l| !l.contains("= -1"))
        .filter_map(|l| l.split(if v6 { "IPV6_UNICAST_HOPS, [" } else { "IP_TTL, [" }).nth(1).and_then(|r| r.split(']').next()).map(str::to_string))
        .collect();
    let tcp_repair = log.lines().any(|l| l.contains("TCP_REPAIR"));
    Trace { ttls, tcp_repair, reset, out }
}

#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "follows the calls with strace")]
fn response_silent_drop_ttl_is_set_on_the_socket_before_the_reset() {
    for (rule, mode, want) in [
        ("http-response silent-drop rst-ttl 7", "http", "7"),
        ("tcp-response content silent-drop rst-ttl 7", "http", "7"),
        ("tcp-response content silent-drop rst-ttl 7", "tcp", "7"),
        ("http-response silent-drop rst-ttl 9 if { status 200 }", "http", "9"),
    ] {
        let t = trace(rule, mode, false);
        assert_eq!(t.ttls.last().map(String::as_str), Some(want), "{rule}: {:?}", t.ttls);
        assert!(!t.tcp_repair, "{rule}: no TCP_REPAIR when a TTL is given");
        assert!(t.reset, "{rule}: the client should see the connection reset");
        assert!(
            !std::string::String::from_utf8_lossy(&t.out).contains("200"),
            "{rule}: the client sees no response: {:?}",
            t.out
        );
    }
    // A plain `silent-drop` keeps the TTL of 1 (and tries `TCP_REPAIR` first).
    for (rule, mode) in [
        ("http-response silent-drop", "http"),
        ("tcp-response content silent-drop", "tcp"),
    ] {
        let t = trace(rule, mode, false);
        assert_eq!(t.ttls.last().map(String::as_str), Some("1"), "{rule}: {:?}", t.ttls);
        assert!(t.reset, "{rule}: the client should see the connection reset");
        assert!(
            !std::string::String::from_utf8_lossy(&t.out).contains("200"),
            "{rule}: the client sees no response: {:?}",
            t.out
        );
    }
}

#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "follows the calls with strace")]
fn response_silent_drop_ttl_on_an_ipv6_listener_sets_the_hop_limit() {
    let t = trace("http-response silent-drop rst-ttl 9", "http", true);
    assert_eq!(t.ttls.last().map(String::as_str), Some("9"), "{:?}", t.ttls);
    assert!(!t.tcp_repair, "no TCP_REPAIR when a TTL is given");
    assert!(t.reset, "the client should see the connection reset");
    assert!(
        !std::string::String::from_utf8_lossy(&t.out).contains("200"),
        "the client sees no response: {:?}",
        t.out
    );
}

#[test]
fn response_silent_drop_ttl_load_errors() {
    let bin = std::env::var("T306C_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string());
    // Runs `rule` in an http backend, returns (exit code, stderr).
    let load = |rule: &str| -> (i32, String) {
        let fe = common::reserve_addr();
        let mut cfg = NamedTempFile::new().expect("cfg");
        write!(
            cfg,
            "defaults\n    mode http\n    timeout client 3s\n    timeout server 3s\n    timeout connect 1s\n\
             frontend f\n    bind {fe}\n    default_backend b\nbackend b\n    {rule}\n    server s 127.0.0.1:1\n"
        )
        .expect("write cfg");
        let p = Command::new(&bin).args(["-c", "-f"]).arg(cfg.path())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn");
        let out = p.wait_with_output().expect("wait");
        (out.status.code().unwrap_or(-1), std::string::String::from_utf8_lossy(&out.stderr).into_owned())
    };
    // L1-L5: the same messages `HAProxy` gives.
    for (rule, want) in [
        ("http-response silent-drop rst-ttl 0", "valid rst-ttl values are [1-255]"),
        ("http-response silent-drop rst-ttl", "missing rst-ttl value"),
        ("http-response silent-drop rst-ttl 5x", "invalid character starting at 'x' (value 1-255 expected)"),
        ("tcp-response content silent-drop rst-ttl 256", "valid rst-ttl values are [1-255]"),
        ("http-response silent-drop rst-ttl 9 foo",
         "'http-response silent-drop' expects either 'if' or 'unless' followed by a condition but found 'foo'."),
    ] {
        let (code, err) = load(rule);
        assert_eq!(code, 1, "{rule}: exit code");
        assert!(err.contains(want), "{rule}: {err}");
    }
    // L6: it loads.
    let (code, err) = load("http-response silent-drop rst-ttl 9 if { status 200 }");
    assert_eq!(code, 0, "L6 should load: {err}");
}
