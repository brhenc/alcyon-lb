// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! What `dst`, `fc_dst` and `%fi` give for a connection to a wildcard bind: the address the
//! client connected to, not the `0.0.0.0` or `::` of the `bind` line (T704). A rule on `dst`
//! refused every connection there, and a server at `0.0.0.0` was looked for on `127.0.0.1`
//! whatever the client had asked for.
//!
//! Set `T281_ORACLE=/path/to/haproxy` to run these tests against `HAProxy`: they pass.

use crate::common;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::process::{Command, Stdio};
use std::time::Duration;

/// The `x` header of the answer to a request sent to `to`, or `None` without an answer.
fn ask(to: &str) -> Option<String> {
    let mut s = TcpStream::connect(to).ok()?;
    s.set_read_timeout(Some(Duration::from_secs(5))).ok()?;
    s.write_all(b"GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n").ok()?;
    let mut out = String::new();
    s.read_to_string(&mut out).ok()?;
    out.lines().find_map(|l| l.strip_prefix("x: ")).map(str::to_string)
}

#[test]
#[cfg_attr(target_os = "openbsd", ignore = "no IPv6 socket there takes IPv4 connections: `v4v6` is refused")]
fn a_wildcard_bind_gives_the_address_the_client_connected_to() {
    let [v4, v46, tcp, any] = std::array::from_fn(|_| common::reserve_port());
    let mut cfg = tempfile::NamedTempFile::new().expect("config file");
    cfg.write_all(format!(
        "defaults\n mode http\n timeout client 5s\n timeout server 5s\n timeout connect 5s\n\
         frontend v4\n bind *:{v4}\n http-request return status 200 hdr x \"%[dst] %[dst_port] %[fc_dst] %fi %fp\"\n\
         frontend v46\n bind :::{v46} v4v6\n http-request return status 200 hdr x \"%[dst] %[dst_port] %[fc_dst] %fi %fp\"\n\
         frontend tcp\n mode tcp\n bind *:{tcp}\n tcp-request connection reject if !{{ dst 127.0.0.2 }}\n default_backend one\n\
         backend one\n mode tcp\n server s 127.0.0.1:{v4}\n\
         frontend any\n bind *:{any}\n http-request set-dst-port int({v4})\n default_backend same\n\
         backend same\n server s 0.0.0.0:0\n"
    ).as_bytes()).expect("write the config");
    let bin = std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string());
    let mut child = Command::new(bin).arg("-db").arg("-f").arg(cfg.path()).stdout(Stdio::null()).stderr(Stdio::null()).spawn().expect("spawn");
    common::wait_listening(SocketAddr::from(([127, 0, 0, 1], any)));

    let got = [
        ask(&format!("127.0.0.1:{v4}")),
        ask(&format!("127.0.0.2:{v4}")),
        ask(&format!("127.0.0.2:{v46}")),
        ask(&format!("[::1]:{v46}")),
        // The rule refuses the first and lets the second through, to the first frontend.
        ask(&format!("127.0.0.1:{tcp}")),
        ask(&format!("127.0.0.2:{tcp}")),
        // The server's address is the one the client connected to.
        ask(&format!("127.0.0.3:{any}")),
    ];
    common::stop(&mut child);
    let line = |ip: &str, port: u16| Some(format!("{ip} {port} {ip} {ip} {port}"));
    assert_eq!(
        got,
        [
            line("127.0.0.1", v4),
            line("127.0.0.2", v4),
            line("::ffff:127.0.0.2", v46),
            line("::1", v46),
            None,
            line("127.0.0.1", v4),
            line("127.0.0.3", v4),
        ]
    );
}
