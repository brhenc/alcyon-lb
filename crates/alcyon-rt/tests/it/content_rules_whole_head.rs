// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
//! In `mode http` the `tcp-request content` rules run once a whole, valid request head is in:
//! `HAProxy`'s stream begins there. A connection closed before it (a port check, a scanner), one
//! that times out (408) and one refused (400) run none, `inspect-delay` or not. In `mode tcp`
//! the stream begins with the connection, and they always run.
//! Measured on 3.6-dev1; `T281_ORACLE=/path/to/haproxy` runs these tests against it.

use crate::common;

use std::io::{Read, Write};
use std::net::{Shutdown, SocketAddr, TcpStream};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

struct Fixture {
    addr: SocketAddr,
    dir: PathBuf,
    child: Child,
}

impl Fixture {
    /// A frontend whose content rules count in `gpc0` how often they ran.
    fn start(mode: &str, rules: &str) -> Fixture {
        let addr = common::reserve_addr();
        let dir = PathBuf::from(format!("/tmp/whole-head-{}-{}", std::process::id(), addr.port()));
        std::fs::create_dir_all(&dir).unwrap();
        let cfg = dir.join("c.cfg");
        std::fs::write(
            &cfg,
            format!(
                "global\n  stats socket {}/s level operator\ndefaults\n  timeout connect 1s\n  timeout client 5s\n  \
                 timeout server 5s\n  timeout http-request 400ms\nbackend t\n  stick-table type string len 9 size 10 store gpc0\n\
                 frontend f\n  mode {mode}\n  bind {addr}\n{rules}  tcp-request content track-sc0 str(k) table t\n  \
                 tcp-request content sc-inc-gpc0(0)\n",
                dir.display()
            ),
        )
        .unwrap();
        let bin = std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string());
        let child = Command::new(bin).arg("-f").arg(&cfg).stdout(Stdio::null()).stderr(Stdio::null()).spawn().unwrap();
        // Not by a connection to `addr`, which is what the tests count.
        let sock = dir.join("s");
        assert!(common::wait_bound(&[addr], &[&sock]));
        Fixture { addr, dir, child }
    }

    /// Sends `data`, then closes its side or waits; the status of the answer, 0 without one.
    fn send(&self, data: &str, close: bool) -> u16 {
        let mut c = TcpStream::connect(self.addr).unwrap();
        c.set_read_timeout(Some(Duration::from_secs(4))).unwrap();
        c.write_all(data.as_bytes()).unwrap();
        if close {
            c.shutdown(Shutdown::Write).unwrap();
        }
        let mut out = Vec::new();
        let _ = c.read_to_end(&mut out);
        String::from_utf8_lossy(&out).split(' ').nth(1).map_or(0, |s| s.parse().unwrap())
    }

    /// How often the rules have run.
    fn runs(&self) -> u32 {
        let mut s = UnixStream::connect(self.dir.join("s")).unwrap();
        s.write_all(b"show table t\n").unwrap();
        let mut out = String::new();
        s.read_to_string(&mut out).unwrap();
        out.split_once("gpc0=").map_or(0, |(_, n)| n.trim().parse().unwrap())
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        common::stop(&mut self.child);
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

const DELAY: &str = "  tcp-request inspect-delay 200ms\n";
const WHOLE: &str = "GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n";

#[test]
fn an_http_connection_closed_before_a_whole_head_runs_no_content_rule() {
    for rules in ["", DELAY] {
        let f = Fixture::start("http", rules);
        for data in ["", "\r\n", "GET / HT", "GET / HTTP/1.1\r\nHost: x\r\n"] {
            f.send(data, true);
            assert_eq!(f.runs(), 0, "{data:?} with {rules:?}");
        }
        assert_eq!(f.send(WHOLE, false), 503);
        assert_eq!(f.runs(), 1, "a request runs them, with {rules:?}");
    }
}

#[test]
fn nor_does_one_that_times_out_or_is_refused() {
    for rules in ["", DELAY] {
        let f = Fixture::start("http", rules);
        for (data, status) in [("", 408), ("GET / HT", 408), ("\u{1}\u{2}\r\n\r\n", 400), ("GET / HTTP/1.1\r\nHo st: x\r\n\r\n", 400)] {
            assert_eq!(f.send(data, false), status, "{data:?} with {rules:?}");
            assert_eq!(f.runs(), 0, "{data:?} with {rules:?}");
        }
    }
}

/// A `reject` that an empty buffer would match does not refuse a request still on its way.
#[test]
fn a_reject_waits_for_the_head() {
    let f = Fixture::start("http", &format!("{DELAY}  tcp-request content reject if !{{ path /ok }}\n"));
    let mut c = TcpStream::connect(f.addr).unwrap();
    c.set_read_timeout(Some(Duration::from_secs(4))).unwrap();
    c.write_all(b"GET /ok HTTP/1.1\r\n").unwrap();
    std::thread::sleep(Duration::from_millis(300)); // past the inspect-delay
    c.write_all(b"Host: x\r\nConnection: close\r\n\r\n").unwrap();
    let mut out = String::new();
    c.read_to_string(&mut out).unwrap();
    assert!(out.starts_with("HTTP/1.1 503"), "{out:?}");
    assert_eq!(f.runs(), 1);
}

#[test]
fn a_tcp_connection_runs_them_even_empty() {
    for rules in ["", DELAY] {
        let f = Fixture::start("tcp", rules);
        f.send("", true);
        assert_eq!(f.runs(), 1, "with {rules:?}");
    }
}
