// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
//! When a `tcp-request content` condition is decided under an `inspect-delay`, and how: a term
//! that does not match and whose sample may still change (`SMP_F_MAY_CHANGE`) waits, any other
//! is settled at once, whatever the client has sent, be it nothing.
//! Measured on 3.6-dev1; `T281_ORACLE=/path/to/haproxy` runs this test against it.

use crate::common;

use std::fmt::Write as _;
use std::io::{ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const DELAY: Duration = Duration::from_millis(1500);

/// What becomes of the connection, and whether before the `inspect-delay` is over.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum End {
    /// The condition holds: rejected.
    Reject,
    /// It does not: the server's greeting comes.
    Pass,
}
use End::{Pass, Reject};

const ACLS: &str = "  acl hit_first req.payload(0,2) -m str he\n  acl hit_first req.payload(0,9) -m found\n  \
                    acl hit_last req.payload(0,9) -m found\n  acl hit_last req.payload(0,2) -m str he\n  \
                    acl one_open req.payload(0,2) -m str xx\n  acl one_open req.payload(0,9) -m found\n  \
                    acl none_open req.payload(0,2) -m str xx\n  acl none_open req.payload(1,2) -m str xx\n";

/// The condition of a `reject`, what the client sends, the end, and whether it is early.
const ROWS: &[(&str, &str, End, bool)] = &[
    // No data needed: a server that speaks first is reached at once.
    ("{ src 127.0.0.2 }", "", Pass, true),
    ("{ src 127.0.0.1 }", "", Reject, true),
    ("!{ req.len 0 }", "", Pass, true),
    ("{ req.len gt 3 }", "", Pass, false),
    ("{ req.payload(0,0) -m found }", "", Reject, true),
    // A range with an end is settled once it is received, by any match.
    ("{ req.payload(0,2) -m str xx }", "hello", Pass, true),
    ("{ req.payload(0,2) -m sub zz }", "hello", Pass, true),
    ("{ req.payload(0,2) -m str he }", "hello", Reject, true),
    ("!{ req.payload(0,2) -m str xx }", "hello", Reject, true),
    ("{ req.payload(0,2),hex -m str 00 }", "hello", Pass, true),
    // Not received whole it has no sample, then or when the delay is over.
    ("{ req.payload(0,9) -m found }", "hello", Pass, false),
    ("!{ req.payload(0,9) -m found }", "hello", Reject, false),
    ("{ payload(0,9) -m found }", "hello", Pass, false),
    ("{ req.payload(0,2) -m str xx }", "h", Pass, false),
    // No buffer holds it: never a sample.
    ("{ req.payload(0,99999) -m found }", "hello", Pass, true),
    ("!{ req.payload(99999,1) -m found }", "hello", Reject, true),
    ("{ req.payload(99999,0) -m found }", "hello", Pass, true),
    // One with no end is open while it does not match, by any match and whatever it ends with.
    ("{ req.payload(0,0) -m beg he }", "hello", Reject, true),
    ("{ req.payload(0,0) -m beg xx }", "hello", Pass, false),
    ("!{ req.payload(0,0) -m beg xx }", "hello", Reject, false),
    ("{ req.payload(0,0) -m str hello }", "hello", Reject, true),
    ("{ req.payload(0,0) -m str hello }", "GET /", Pass, false),
    ("{ req.payload(0,0) -m sub zz }", "hel\n", Pass, false),
    ("{ req.payload(0,0) -m len 9 }", "hello", Pass, false),
    ("{ req.payload(0,0) -m bin 6868 }", "hello", Pass, false),
    ("{ req.payload(0,0),length 6 }", "hello", Pass, false),
    ("{ req.payload(3,0) -m str lo }", "hello", Reject, true),
    // `payload_lv` has always been so.
    ("{ req.payload_lv(0,1) -m found }", "\u{2}ab", Reject, true),
    ("{ req.payload_lv(9,1) -m found }", "hello", Pass, false),
    // The first term that is open decides, and the terms after it are not looked at.
    ("{ req.payload(0,9) -m found } { always_false }", "hello", Pass, false),
    ("{ always_false } { req.payload(0,9) -m found }", "hello", Pass, true),
    ("{ req.payload(0,9) -m found } || { always_true }", "hello", Reject, true),
    ("{ req.payload(0,9) -m found } || { always_false }", "hello", Pass, false),
    ("{ req.len 99 } { always_false }", "hello", Pass, false),
    ("{ wait_end } { always_false }", "hello", Pass, false),
    // An ACL of several lines: one that matches settles it, one that is open keeps it open.
    ("hit_first", "hello", Reject, true),
    ("hit_last", "hello", Reject, true),
    ("!hit_last", "hello", Pass, true),
    ("one_open", "hello", Pass, false),
    ("!one_open", "hello", Reject, false),
    ("none_open", "hello", Pass, true),
    // The HTTP fetches wait for a head only while what is there may become one.
    ("{ req.proto_http }", "hel\n", Pass, true),
    ("{ req.proto_http }", "GET /", Pass, false),
    ("{ method GET }", "hello", Pass, false),
    ("{ method GET }", "\u{2}ab", Pass, true),
];

/// How the connection ended, and whether before the delay. `early` is what is expected: on a loaded
/// machine a decision made at once can be seen late, so a late one is tried twice more. A rule that
/// waits is late each time.
fn talk(addr: SocketAddr, data: &str, early: bool) -> (End, bool) {
    let first = talk_once(addr, data);
    if early && !first.1 {
        return (0..2).map(|_| talk_once(addr, data)).find(|got| got.1).unwrap_or(first);
    }
    first
}

fn talk_once(addr: SocketAddr, data: &str) -> (End, bool) {
    let mut c = TcpStream::connect(addr).unwrap();
    c.set_read_timeout(Some(Duration::from_secs(8))).unwrap();
    let from = Instant::now();
    c.write_all(data.as_bytes()).unwrap();
    let end = match c.read(&mut [0u8; 9]) {
        Ok(0) => Reject,
        Ok(_) => Pass,
        Err(e) if e.kind() == ErrorKind::ConnectionReset => Reject,
        Err(e) => panic!("{data:?}: {e}"),
    };
    (end, from.elapsed() < DELAY / 2)
}

#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "expects the source 127.0.0.1 towards other loopback addresses, a BSD takes the destination's")]
fn a_content_condition_is_decided_as_soon_as_no_data_can_change_it() {
    let server = TcpListener::bind("127.0.0.1:0").unwrap();
    let server_addr = server.local_addr().unwrap();
    std::thread::spawn(move || {
        for c in server.incoming() {
            let Ok(mut c) = c else { return };
            let _ = c.write_all(b"greeting");
            std::thread::spawn(move || std::io::copy(&mut c, &mut std::io::sink()));
        }
    });
    let full = common::reserve_addr();
    let mut cfg = "defaults\n  mode tcp\n  timeout connect 2s\n  timeout client 9s\n  timeout server 9s\n".to_string();
    let addrs: Vec<SocketAddr> = ROWS
        .iter()
        .enumerate()
        .map(|(i, (cond, ..))| {
            // One reserved port on as many loopback addresses: each reserved port is an open file.
            let addr = SocketAddr::from(([127, 0, 1, u8::try_from(i + 1).unwrap()], full.port()));
            writeln!(
                cfg,
                "frontend f{i}\n  bind {addr}\n  tcp-request inspect-delay {}ms\n{ACLS}  \
                 tcp-request content reject if {cond}\n  default_backend b",
                DELAY.as_millis()
            )
            .unwrap();
            addr
        })
        .collect();
    // A full buffer has no room for more: nothing to wait for.
    writeln!(
        cfg,
        "frontend full\n  bind {full}\n  tcp-request inspect-delay {}ms\n  \
         tcp-request content reject if {{ req.payload(0,0) -m beg yy }}\n  default_backend b\nbackend b\n  server s {server_addr}",
        DELAY.as_millis()
    )
    .unwrap();
    let path = format!("/tmp/when-decided-{}-{}.cfg", std::process::id(), full.port());
    std::fs::write(&path, cfg).unwrap();
    let bin = std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string());
    let mut child = Command::new(bin).arg("-f").arg(&path).stdout(Stdio::null()).stderr(Stdio::null()).spawn().unwrap();
    assert!(common::wait_listening(full));
    let mut wrong: Vec<String> = std::thread::scope(|s| {
        let rows: Vec<_> = ROWS.iter().zip(&addrs).map(|(row, addr)| (row, s.spawn(move || talk(*addr, row.1, row.3)))).collect();
        rows.into_iter()
            .filter_map(|(row, t)| {
                let got = t.join().unwrap();
                (got != (row.2, row.3)).then(|| format!("{row:?}: {got:?}"))
            })
            .collect()
    });
    let got = talk(full, &"x".repeat(40_000), true);
    if got != (Pass, true) {
        wrong.push(format!("full buffer: {got:?}"));
    }
    common::stop(&mut child);
    let _ = std::fs::remove_file(&path);
    assert!(wrong.is_empty(), "(condition, data, end, early): got\n{}", wrong.join("\n"));
}
