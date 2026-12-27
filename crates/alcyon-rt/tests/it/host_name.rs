// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! The name of the host is used whole, with its dots, in `%H` and in the `node=` of a health
//! check's `X-Haproxy-Server-State` (measured on HAProxy 3.6-dev1; `T281_ORACLE=<binary>` runs
//! this there). The proxy gets a name of its own in a UTS namespace; where an ordinary user may
//! not make one, there is nothing to test.

use crate::common;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream, UdpSocket};
use std::process::{Command, Stdio};
use std::time::Duration;

#[test]
fn the_host_name_keeps_its_dots() {
    if !Command::new("unshare").args(["-Uru", "hostname", "a.b.example"]).stderr(Stdio::null()).status().is_ok_and(|s| s.success()) {
        return;
    }
    let (fe, back) = (common::reserve_addr(), TcpListener::bind("127.0.0.1:0").expect("a server"));
    let log = UdpSocket::bind("127.0.0.1:0").expect("a log socket");
    log.set_read_timeout(Some(Duration::from_secs(5))).expect("set a timeout");
    let cfg = format!(
        "global\n log {} local0\ndefaults\n mode http\n timeout connect 2s\n timeout client 2s\n timeout server 2s\n log global\n log-format \"host=%H.\"\n\
         frontend f\n bind {fe}\n http-request return status 200\n\
         backend b\n option httpchk\n http-check send-state\n server s {} check inter 100\n",
        log.local_addr().expect("an address"),
        back.local_addr().expect("an address")
    );
    let dir = tempfile::tempdir().expect("a directory");
    let path = dir.path().join("c.cfg");
    std::fs::write(&path, &cfg).expect("write the configuration");
    let bin = std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_owned());
    let mut p = Command::new("unshare")
        .args(["-Uru", "sh", "-c", "hostname a.b.example && exec \"$0\" -db -f \"$1\""])
        .arg(bin)
        .arg(&path)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("start the proxy");
    let up = common::wait_config(&cfg);
    let mut state = String::new();
    let mut line = String::new();
    if up {
        let (check, _) = back.accept().expect("a health check");
        check.set_read_timeout(Some(Duration::from_secs(5))).expect("set a timeout");
        state = BufReader::new(check).lines().map_while(Result::ok).take_while(|l| !l.is_empty()).find(|l| l.to_ascii_lowercase().starts_with("x-haproxy-server-state")).unwrap_or_default();
        let mut c = TcpStream::connect(fe).expect("connect");
        c.write_all(b"GET / HTTP/1.0\r\n\r\n").expect("send");
        c.read_to_end(&mut Vec::new()).expect("the answer");
        let mut b = [0u8; 2048];
        while !line.contains("host=") {
            let n = log.recv(&mut b).expect("a log line");
            line = String::from_utf8_lossy(&b[..n]).into_owned();
        }
    }
    common::stop(&mut p);
    assert!(up, "the proxy did not start:\n{cfg}");
    assert!(line.trim_end().ends_with("host=a.b.example."), "%H: {line:?}");
    assert!(state.contains("node=a.b.example;"), "the check's node: {state:?}");
}
