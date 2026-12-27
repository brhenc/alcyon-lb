// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! `tcp-request content` rules as the peers reg-tests of `HAProxy` use them: they count a
//! request once, and in a TCP proxy they read an HTTP request from the bytes received
//! (`smp_prefetch_htx`, `src/http_fetch.c`). What each connection leaves in the table is the
//! same from Alcyon and from `$ALCYON_REFERENCE/haproxy/haproxy` (3.6-dev1).

use crate::common;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::process::Stdio;
use std::time::{Duration, Instant};

const REQUEST: &str = "GET /u?x=1 HTTP/1.1\r\nHost: h.example\r\nX-K: v w\r\n\r\n";

/// A proxy of `sections` (`@ADDR@` is where it listens) and a table `t`.
struct Proxy {
    _process: common::Alcyon,
    dir: tempfile::TempDir,
    addr: SocketAddr,
}

impl Proxy {
    fn start(binary: &Path, sections: &str) -> Self {
        let dir = tempfile::tempdir().expect("tempdir");
        let addr = common::reserve_addr();
        let cfg = format!(
            "global\n  stats socket {}/cli level operator\n\
             defaults\n  timeout client 5s\n  timeout server 5s\n  timeout connect 1s\n\
             backend t\n  stick-table type string len 64 size 1k store gpc0\n{}",
            dir.path().display(),
            sections.replace("@ADDR@", &addr.to_string())
        );
        std::fs::write(dir.path().join("cfg"), cfg).expect("cfg");
        let mut command = common::alcyon_command(binary);
        command.arg("-db").arg("-f").arg(dir.path().join("cfg")).stdout(Stdio::null()).stderr(Stdio::null());
        let process = common::Alcyon(command.spawn().expect("spawn"));
        // A connection to `addr` would be counted.
        assert!(common::wait_bound(&[addr], &[&dir.path().join("cli")]), "not started");
        Self { _process: process, dir, addr }
    }

    /// Sends `parts` with a pause between them and reads until the proxy closes. How long
    /// that took after the last part.
    fn send(&self, parts: &[&str]) -> Duration {
        let mut s = TcpStream::connect(self.addr).expect("connect");
        s.set_read_timeout(Some(Duration::from_secs(10))).expect("timeout");
        for (i, part) in parts.iter().enumerate() {
            if i > 0 {
                std::thread::sleep(Duration::from_millis(150));
            }
            // The proxy closes once its rules have decided, which may be before the last part.
            let _ = s.write_all(part.as_bytes());
        }
        let sent = Instant::now();
        let _ = s.read_to_end(&mut Vec::new());
        sent.elapsed()
    }

    /// The table's keys with their counters, in order.
    fn counted(&self) -> Vec<(String, u32)> {
        let mut s = UnixStream::connect(self.dir.path().join("cli")).expect("cli");
        s.write_all(b"show table t\n").expect("command");
        let mut table = String::new();
        s.read_to_string(&mut table).expect("answer");
        let mut keys: Vec<_> = table
            .lines()
            .filter_map(|l| {
                let (key, rest) = l.split_once("key=")?.1.split_once(" use=")?;
                Some((key.to_string(), rest.split_once("gpc0=")?.1.split(' ').next()?.parse().ok()?))
            })
            .collect();
        keys.sort();
        keys
    }
}

/// What `parts` leave in the table is `wanted`, from both programs.
fn leaves(sections: &str, parts: &[&str], wanted: &[(&str, u32)]) {
    let wanted: Vec<_> = wanted.iter().map(|&(k, n)| (k.to_string(), n)).collect();
    let haproxy = common::reference("haproxy/haproxy");
    for binary in haproxy.iter().map(std::path::PathBuf::as_path).chain([Path::new(env!("CARGO_BIN_EXE_alcyon"))]) {
        let proxy = Proxy::start(binary, sections);
        proxy.send(parts);
        let counted = proxy.counted();
        assert_eq!(counted, wanted, "{} with {parts:?} on\n{sections}", binary.display());
    }
}

const COUNT: &str = "  tcp-request content track-sc0 str(k) table t\n  tcp-request content sc-inc-gpc0(0)\n";

#[test]
fn a_proxy_that_is_its_own_backend_counts_once() {
    for mode in ["tcp", "http"] {
        for section in ["frontend f", "listen f"] {
            let sections = format!("{section}\n  mode {mode}\n  bind @ADDR@\n{COUNT}");
            leaves(&sections, &[REQUEST], &[("k", 1)]);
        }
    }
}

#[test]
fn a_frontend_and_its_backend_count_once_each() {
    for mode in ["tcp", "http"] {
        let sections = format!("frontend f\n  mode {mode}\n  bind @ADDR@\n{COUNT}  default_backend b\nbackend b\n  mode {mode}\n{COUNT}");
        leaves(&sections, &[REQUEST], &[("k", 2)]);
    }
}

#[test]
fn each_request_of_a_connection_counts_once() {
    let sections = format!("listen f\n  mode http\n  bind @ADDR@\n{COUNT}  http-request return status 200\n");
    let last = "GET / HTTP/1.1\r\nHost: h\r\nConnection: close\r\n\r\n";
    leaves(&sections, &[REQUEST, REQUEST, last], &[("k", 3)]);
}

/// A TCP frontend that tracks `expr` where `cond` holds.
fn tracks(expr: &str, cond: &str) -> String {
    format!("frontend f\n  mode tcp\n  bind @ADDR@\n  tcp-request inspect-delay 1s\n  tcp-request content track-sc0 {expr} table t {cond}\n  tcp-request content sc-inc-gpc0(0)\n")
}

#[test]
fn a_tcp_proxy_reads_the_request() {
    for (expr, value) in [
        ("url", "/u?x\\=1"),
        ("path", "/u"),
        ("method", "GET"),
        ("req.ver", "1.1"),
        ("req.hdr(x-k)", r"v\ w"),
        ("hdr(host)", "h.example"),
        ("req.hdr_cnt(host)", "1"),
        ("url_param(x)", "1"),
        ("base", "h.example/u"),
    ] {
        leaves(&tracks(expr, ""), &[REQUEST], &[(value, 1)]);
    }
}

#[test]
fn a_named_acl_and_a_format_read_the_request() {
    let acl = tracks("str(k)", "if p").replace("  tcp-request inspect", "  acl p path /other\n  acl p path /u\n  tcp-request inspect");
    leaves(&acl, &[REQUEST], &[("k", 1)]);
    // A format does not wait for the request: without the condition it is evaluated on nothing
    // when the rules run before the first bytes are in.
    let fmt = tracks("var(txn.p)", "").replace("  tcp-request content track", "  tcp-request content set-var-fmt(txn.p) <%[path]> if { path -m found }\n  tcp-request content track");
    leaves(&fmt, &[REQUEST], &[("</u>", 1)]);
    leaves(&tracks("str(k)", "if { always_true }"), &[REQUEST], &[("k", 1)]);
}

#[test]
fn a_key_is_shown_on_one_line_and_in_one_word() {
    let sections = "frontend f\n  mode tcp\n  bind @ADDR@\n  tcp-request inspect-delay 1s\n  \
        tcp-request content track-sc0 req.payload(0,12) table t\n  tcp-request content sc-inc-gpc0(0)\n";
    leaves(sections, &["a b=\\\t\r\n\x1b\x01é"], &[(r"a\ b\=\\\t\r\n\e\x01\xC3\xA9", 1)]);
}

/// A client that connects and sends nothing at first: a key that may still change is waited
/// for, be there one already (`req.hdr_cnt` of nothing is 0) or not.
#[test]
fn a_key_that_may_still_come_is_waited_for() {
    for (expr, value) in [("req.payload(0,3)", "abc"), ("req.len", "6"), ("req.payload(0,0)", "abcdef")] {
        leaves(&tracks(expr, ""), &["", "abcdef"], &[(value, 1)]);
    }
    leaves(&tracks("req.hdr_cnt(host)", ""), &["", REQUEST], &[("1", 1)]);
}

#[test]
fn a_capture_waits_for_what_it_captures() {
    let sections = tracks("capture.req.hdr(0)", "").replace("  tcp-request content track", "  tcp-request content capture req.payload(0,3) len 8\n  tcp-request content track");
    leaves(&sections, &["", "abcdef"], &[("abc", 1)]);
}

/// A rule with nothing to do does not wait: its slot is taken.
#[test]
fn a_rule_with_nothing_to_do_does_not_wait() {
    let sections = "frontend f\n  mode tcp\n  bind @ADDR@\n  tcp-request inspect-delay 4s\n  \
        tcp-request content track-sc0 str(k) table t\n  tcp-request content track-sc0 req.payload(0,9) table t\n  \
        tcp-request content sc-inc-gpc0(0)\n  default_backend b\nbackend b\n  mode tcp\n  tcp-request content reject\n";
    let haproxy = common::reference("haproxy/haproxy");
    for binary in haproxy.iter().map(std::path::PathBuf::as_path).chain([Path::new(env!("CARGO_BIN_EXE_alcyon"))]) {
        let proxy = Proxy::start(binary, sections);
        let took = proxy.send(&["abc"]);
        assert!(took < Duration::from_secs(2), "{} waited {took:?}", binary.display());
        assert_eq!(proxy.counted(), [("k".to_string(), 1)], "{}", binary.display());
    }
}

#[test]
fn a_tcp_proxy_waits_for_the_whole_head() {
    let parts = ["GE", "T /u?x=1 HT", "TP/1.1\r\nHost: h.exa", "mple\r\n", "\r\n"];
    leaves(&tracks("path", ""), &parts, &[("/u", 1)]);
    leaves(&tracks("str(k)", "if { path /u }"), &parts, &[("k", 1)]);
    leaves(&tracks("str(k)", "if { hdr(host) h.example }"), &parts, &[("k", 1)]);
    leaves(&tracks("str(k)", "if !{ path /u }"), &parts, &[]);
}

#[test]
fn an_action_that_waits_does_not_repeat_the_ones_before() {
    let sections = "frontend f\n  mode tcp\n  bind @ADDR@\n  tcp-request inspect-delay 1s\n  \
        tcp-request content track-sc0 str(k) table t\n  tcp-request content sc-inc-gpc0(0)\n  \
        tcp-request content track-sc1 path table t\n  tcp-request content sc-inc-gpc0(1)\n";
    let parts = ["GET ", "/u HTTP/1.1\r\n", "Host: h\r\n", "\r\n"];
    leaves(sections, &parts, &[("/u", 1), ("k", 1)]);
}

#[test]
fn what_is_no_request_is_not_waited_for() {
    let sections = tracks("path", "").replace("delay 1s", "delay 4s") + "  tcp-request content reject\n";
    for bytes in ["\x16\x03\x01", "hello\r\n", "GET /u HTTP/1.1\r\nno colon\r\n"] {
        let haproxy = common::reference("haproxy/haproxy");
        for binary in haproxy.iter().map(std::path::PathBuf::as_path).chain([Path::new(env!("CARGO_BIN_EXE_alcyon"))]) {
            let proxy = Proxy::start(binary, &sections);
            let took = proxy.send(&[bytes]);
            assert!(took < Duration::from_secs(2), "{} waited {took:?} after {bytes:?}", binary.display());
            assert_eq!(proxy.counted(), [], "{} after {bytes:?}", binary.display());
        }
    }
}
