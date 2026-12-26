// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from HAProxy src/tcpcheck.c (tcpcheck_eval_connect) and src/proto_tcp.c (tcp_connect_server).
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! What a server line says about its connections holds for the connections of its checks
//! (T734): an agent check takes the `socks4` tunnel under `check-via-socks4`, and health and
//! agent checks are signed with the server's `tcp-md5sig` key.
//!
//! `T281_ORACLE=<haproxy>` runs the same tests on `HAProxy`.

use crate::common;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::os::unix::net::UnixStream;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

struct Proxy {
    child: Child,
    dir: tempfile::TempDir,
}

impl Drop for Proxy {
    fn drop(&mut self) {
        common::stop(&mut self.child);
    }
}

fn start(conf: &str) -> Proxy {
    let bin = std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string());
    let dir = tempfile::tempdir().expect("tempdir");
    let sock = dir.path().join("s");
    let cfg = dir.path().join("c");
    let head = format!(
        "global\n  stats socket {} level admin\n  max-spread-checks 50ms\ndefaults\n  mode http\n  timeout connect 5s\n  timeout client 5s\n  timeout server 5s\n",
        sock.display()
    );
    std::fs::write(&cfg, head + conf).expect("write the configuration");
    let child = Command::new(bin).arg("-db").arg("-f").arg(&cfg).stdout(Stdio::null()).stderr(Stdio::null()).spawn().expect("spawn");
    let p = Proxy { child, dir };
    assert!(common::wait_bound(&[], &[&sock]), "the proxy never listened");
    p
}

impl Proxy {
    /// The columns `cols` of `show stat` for server `b/s`.
    fn stat<const N: usize>(&self, cols: [&str; N]) -> [String; N] {
        let mut c = UnixStream::connect(self.dir.path().join("s")).expect("connect the CLI");
        c.write_all(b"show stat\n").expect("send");
        let mut out = String::new();
        c.read_to_string(&mut out).expect("read");
        let names: Vec<&str> = out.lines().next().expect("a header").trim_start_matches("# ").split(',').collect();
        let row: Vec<&str> = out.lines().find(|l| l.starts_with("b,s,")).expect("the row of b/s").split(',').collect();
        // "* " marks a check in progress: whether one is depends on the moment.
        cols.map(|c| row[names.iter().position(|n| *n == c).expect("the column")].trim_start_matches("* ").to_string())
    }

    /// Waits until the columns read `want`; the last reading is returned.
    fn wait_stat<const N: usize>(&self, cols: [&str; N], want: [&str; N]) -> [String; N] {
        let end = Instant::now() + Duration::from_secs(8);
        loop {
            let got = self.stat(cols);
            if got == want || Instant::now() > end {
                return got;
            }
            thread::sleep(Duration::from_millis(50));
        }
    }
}

/// An agent that answers `reply` to every connection.
fn agent(reply: &'static [u8]) -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").expect("bind the agent");
    let addr = l.local_addr().expect("addr");
    thread::spawn(move || {
        for mut s in l.incoming().flatten() {
            let _ = s.write_all(reply);
        }
    });
    addr
}

/// A SOCKS4 proxy that notes each 16-byte request, answers `reply` and, when that grants the
/// request, `then`; with no reply it keeps the connection and says nothing.
fn socks(reply: Option<&'static [u8]>, then: &'static [u8]) -> (SocketAddr, Arc<Mutex<Vec<Vec<u8>>>>) {
    let l = TcpListener::bind("127.0.0.1:0").expect("bind the SOCKS4 proxy");
    let addr = l.local_addr().expect("addr");
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = seen.clone();
    thread::spawn(move || {
        let mut held = Vec::new();
        for mut s in l.incoming().flatten() {
            let mut req = vec![0; 16];
            if s.read_exact(&mut req).is_err() {
                continue;
            }
            log.lock().expect("log").push(req);
            match reply {
                Some(r) => {
                    let _ = s.write_all(r);
                    let _ = s.write_all(then);
                }
                None => held.push(s),
            }
        }
    });
    (addr, seen)
}

const AGENT_COLS: [&str; 5] = ["agent_status", "agent_code", "agent_desc", "last_agt", "weight"];

#[test]
fn an_agent_check_takes_the_socks4_tunnel() {
    let (px, seen) = socks(Some(&[0, 0x5a, 0, 0, 0, 0, 0, 0]), b"up 50%\n");
    // Nothing listens on the agent's port: only the tunnel can answer.
    let ag = common::reserve_addr();
    let p = start(&format!(
        "backend b\n  server s 127.0.0.1:1 weight 100 socks4 {px} check-via-socks4 agent-check agent-port {} agent-inter 200ms\n",
        ag.port()
    ));
    let want = ["L7OK", "0", "Layer7 check passed", "via agent : up", "50"];
    assert_eq!(p.wait_stat(AGENT_COLS, want), want);
    let port = ag.port().to_be_bytes();
    let mut want = vec![4, 1, port[0], port[1], 127, 0, 0, 1];
    want.extend_from_slice(b"HAProxy\0");
    assert_eq!(seen.lock().expect("log")[0], want, "the request names the agent");
}

#[test]
fn an_agent_check_ignores_the_tunnel_without_check_via_socks4() {
    let (px, seen) = socks(Some(&[0, 0x5a, 0, 0, 0, 0, 0, 0]), b"50%\n");
    let ag = agent(b"25%\n");
    let p = start(&format!("backend b\n  server s 127.0.0.1:1 weight 100 socks4 {px} agent-check agent-port {} agent-inter 200ms\n", ag.port()));
    assert_eq!(p.wait_stat(["weight"], ["25"]), ["25"]);
    assert!(seen.lock().expect("log").is_empty(), "the proxy saw an agent check");
}

/// A tunnel that fails is reported, for the agent and for the health check; the agent's leaves
/// the server as it is.
#[test]
fn a_failed_tunnel_is_reported() {
    let cases: [(&str, Option<&'static [u8]>, [&str; 3]); 4] = [
        ("refused", Some(&[0, 0x5b, 0, 0, 0, 0, 0, 0]), ["SOCKERR", "Socket error", "SOCKS4 Proxy deny the request"]),
        ("closed", Some(&[]), ["SOCKERR", "Socket error", "SOCKS4 Proxy read error during handshake"]),
        ("short", Some(&[0, 0x5a]), ["L7TOUT", "Layer7 timeout", ""]),
        ("silent", None, ["L7TOUT", "Layer7 timeout", ""]),
    ];
    let mut bad = Vec::new();
    for (name, reply, want) in cases {
        let (px, _seen) = socks(reply, b"");
        for (cols, line) in [
            (["agent_status", "agent_desc", "last_agt"], "agent-check agent-port 1 agent-inter 300ms"),
            (["check_status", "check_desc", "last_chk"], "check inter 300ms"),
        ] {
            let p = start(&format!("backend b\n  option httpchk\n  server s 127.0.0.1:1 weight 100 socks4 {px} check-via-socks4 {line}\n"));
            let got = p.wait_stat(cols, want);
            if got != want {
                bad.push(format!("{name}, {}: {got:?}, expected {want:?}", cols[0]));
            }
            if cols[0] == "agent_status" {
                assert_eq!(p.stat(["status", "agent_code"]), ["no check", ""], "{name}");
            }
        }
    }
    assert!(bad.is_empty(), "{}", bad.join("\n"));
}

/// The checked port and the agent's port take only segments signed with the key.
#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "tcp-md5sig is of Linux and refused elsewhere")]
fn checks_are_signed_with_the_servers_md5_key() {
    let (web, ag, plain) = (common::reserve_addr(), common::reserve_addr(), agent(b"up 50%\n"));
    let _keyed = start(&format!(
        "listen web\n  bind {web} tcp-md5sig mypass\n  http-request return status 200\nlisten ag\n  mode tcp\n  bind {ag} tcp-md5sig mypass\n  server a {plain}\n"
    ));
    let p = start(&format!(
        "backend b\n  option httpchk\n  server s {web} weight 100 tcp-md5sig mypass check inter 500ms agent-check agent-port {} agent-inter 500ms\n",
        ag.port()
    ));
    let cols = ["check_status", "agent_status", "weight"];
    assert_eq!(p.wait_stat(cols, ["L7OK", "L7OK", "50"]), ["L7OK", "L7OK", "50"]);
}
