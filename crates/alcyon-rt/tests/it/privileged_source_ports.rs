// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! `harden.reject-privileged-ports.{tcp,quic}`: a client whose source port is 1 to 1023 is not
//! served. On for QUIC and off for TCP unless set, as on HAProxy 3.5-dev11, the QUIC oracle
//! (`T281_ORACLE=<binary>` runs this there). Taking such a port needs root, so the test runs
//! itself again in a user and network namespace; where an ordinary user may not make one, there
//! is nothing to test.

use crate::common;
use std::net::UdpSocket;
use std::process::{Command, Stdio};
use std::time::Duration;

const INSIDE: &str = "ALCYON_TEST_NETNS";

/// A QUIC packet of a version no one speaks: the answer is a Version Negotiation, at once.
fn unknown_version() -> Vec<u8> {
    let mut p = vec![0xc0, 0x1a, 0x2a, 0x3a, 0x4a, 8];
    p.extend([7; 8]);
    p.push(8);
    p.extend([9; 8]);
    p.resize(1200, 0);
    p
}

fn quic_answers(from: u16, port: u16) -> bool {
    let s = UdpSocket::bind(("127.0.0.1", from)).expect("a source port");
    s.set_read_timeout(Some(Duration::from_secs(1))).expect("set a timeout");
    s.send_to(&unknown_version(), ("127.0.0.1", port)).expect("send");
    s.recv(&mut [0u8; 1500]).is_ok()
}

fn http_status(from: u16, port: u16) -> String {
    let out = Command::new("curl")
        .args(["-s", "-m", "3", "-o", "/dev/null", "-w", "%{http_code}", "--local-port", &from.to_string(), &format!("http://127.0.0.1:{port}/")])
        .output()
        .expect("curl");
    String::from_utf8_lossy(&out.stdout).into_owned()
}

#[test]
fn a_privileged_source_port_is_refused_where_the_setting_says_so() {
    if std::env::var_os(INSIDE).is_none() {
        if !Command::new("unshare").args(["-Urn", "ip", "link", "set", "lo", "up"]).stderr(Stdio::null()).status().is_ok_and(|s| s.success()) {
            return;
        }
        let out = Command::new("unshare")
            .args(["-Urn", "sh", "-c", "ip link set lo up && exec \"$0\" --exact \"$1\" --nocapture"])
            .arg(std::env::current_exe().expect("this binary"))
            .arg("privileged_source_ports::a_privileged_source_port_is_refused_where_the_setting_says_so")
            .env(INSIDE, "1")
            .stdin(Stdio::null())
            .output()
            .expect("run in a namespace");
        let said = String::from_utf8_lossy(&out.stdout);
        assert!(out.status.success() && said.contains("1 passed"), "{said}\n{}", String::from_utf8_lossy(&out.stderr));
        return;
    }
    let crt = concat!(env!("CARGO_MANIFEST_DIR"), "/../../examples/certs/localhost.pem");
    let bin = std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_owned());
    let dir = tempfile::tempdir().expect("a directory");
    let path = dir.path().join("c.cfg");
    // (settings, TCP from port 1000, QUIC from port 1000)
    for (i, (set, tcp, quic)) in [
        ("", "200", false),
        (" harden.reject-privileged-ports.tcp on\n harden.reject-privileged-ports.quic off\n", "000", true),
        (" harden.reject-privileged-ports.tcp off\n harden.reject-privileged-ports.quic on\n", "200", false),
    ]
    .into_iter()
    .enumerate()
    {
        // The namespace is this test's alone: any port is free, but for a TCP source port of
        // the round before.
        let (h1, h3) = (20_000 + 2 * i as u16, 20_001 + 2 * i as u16);
        let cfg = format!(
            "global\n{set}defaults\n mode http\n timeout connect 2s\n timeout client 2s\n timeout server 2s\n\
             frontend f\n bind 127.0.0.1:{h1}\n bind quic4@127.0.0.1:{h3} ssl crt {crt} alpn h3\n http-request return status 200\n"
        );
        std::fs::write(&path, &cfg).expect("write the configuration");
        let mut p = Command::new(&bin).arg("-db").arg("-f").arg(&path).stdout(Stdio::null()).stderr(Stdio::null()).spawn().expect("start the proxy");
        let up = common::wait_config(&cfg);
        let got = up.then(|| (http_status(40_000 + i as u16, h1), quic_answers(40_000, h3), http_status(1000 + i as u16, h1), quic_answers(1000, h3)));
        common::stop(&mut p);
        assert_eq!(got, Some(("200".to_owned(), true, tcp.to_owned(), quic)), "{set:?}");
    }
}
