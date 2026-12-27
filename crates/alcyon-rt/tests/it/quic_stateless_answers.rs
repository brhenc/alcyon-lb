// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! What a QUIC bind answers to a packet of no connection: a Version Negotiation to one of an
//! unknown version, a stateless reset to a 1-RTT one. Measured on HAProxy 3.5-dev11, the QUIC
//! oracle (`T281_ORACLE=<binary>` runs this there); the versions listed differ (HAProxy also
//! speaks draft 29 and version 2, which are answered here with version 1).

use crate::common;
use std::net::UdpSocket;
use std::process::{Command, Stdio};
use std::time::Duration;

fn long(first: u8, version: u32, dcid: usize, scid: usize, size: usize) -> Vec<u8> {
    let mut p = vec![first];
    p.extend(version.to_be_bytes());
    p.push(u8::try_from(dcid).expect("small"));
    p.extend(vec![7; dcid]);
    p.push(u8::try_from(scid).expect("small"));
    p.extend(vec![9; scid]);
    p.resize(size, 0);
    p
}

#[test]
fn packets_of_no_connection_are_answered_as_haproxy_does() {
    let (fe, tcp) = (common::reserve_addr(), common::reserve_addr());
    let crt = concat!(env!("CARGO_MANIFEST_DIR"), "/../../examples/certs/localhost.pem");
    let cfg = format!(
        "defaults\n mode http\n timeout connect 2s\n timeout client 2s\n timeout server 2s\n\
         frontend f\n bind {tcp}\n bind quic4@{fe} ssl crt {crt} alpn h3\n http-request return status 200\n"
    );
    let dir = tempfile::tempdir().expect("a directory");
    let path = dir.path().join("c.cfg");
    std::fs::write(&path, &cfg).expect("write the configuration");
    let bin = std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_owned());
    let mut p = Command::new(bin).arg("-db").arg("-f").arg(&path).stdout(Stdio::null()).stderr(Stdio::null()).spawn().expect("start the proxy");
    let up = common::wait_config(&cfg);
    let s = UdpSocket::bind("127.0.0.1:0").expect("a client");
    s.connect(fe).expect("connect");
    let mut wrong = Vec::new();
    if up {
        let ask = |pkt: &[u8], wait: u64| {
            s.set_read_timeout(Some(Duration::from_millis(wait))).expect("set a timeout");
            s.send(pkt).expect("send");
            let mut b = [0u8; 1500];
            s.recv(&mut b).ok().map(|n| b[..n].to_vec())
        };
        let unknown = 0x1a2a_3a4a;
        for (first, dcid, scid, size) in [(0xc0, 8, 8, 1200), (0xc0, 8, 8, 100), (0xc0, 0, 8, 1200), (0xc0, 20, 0, 1200), (0xe0, 8, 8, 1200)] {
            let got = ask(&long(first, unknown, dcid, scid, size), 2000).unwrap_or_default();
            // Version 0, the two IDs the other way round, then the versions.
            let head = long(0, 0, scid, dcid, 7 + scid + dcid);
            let (h, v) = got.split_at(got.len().min(head.len()));
            let ids = |n: usize, c: u8| vec![c; n];
            let want: Vec<u8> = [vec![0; 4], vec![u8::try_from(scid).expect("small")], ids(scid, 9), vec![u8::try_from(dcid).expect("small")], ids(dcid, 7)].concat();
            if h.len() < head.len() || h[0] & 0x80 == 0 || h[1..] != want[..] || !v.chunks(4).any(|v| v == [0, 0, 0, 1]) {
                wrong.push(format!("first {first:#x}, IDs of {dcid} and {scid}, {size} bytes: {got:02x?}"));
            }
        }
        for (size, answer) in [(1200, 21), (44, 21), (43, 42), (25, 24)] {
            let mut pkt = vec![5u8; size];
            pkt[0] = 0x40;
            let got = ask(&pkt, 2000).unwrap_or_default();
            if got.len() != answer || got[0] & 0xc0 != 0x40 {
                wrong.push(format!("1-RTT, {size} bytes: {got:02x?}"));
            }
        }
        let mut no_fixed_bit = vec![5u8; 100];
        no_fixed_bit[0] = 0;
        let mut short = vec![5u8; 24];
        short[0] = 0x40;
        for (what, pkt) in [
            ("no fixed bit", long(0x80, unknown, 8, 8, 1200)),
            ("an ID of 21", long(0xc0, unknown, 21, 8, 1200)),
            ("a source ID of 21", long(0xc0, unknown, 8, 21, 1200)),
            ("version 0", long(0xc0, 0, 8, 8, 1200)),
            ("cut in the IDs", long(0xc0, unknown, 8, 8, 100)[..20].to_vec()),
            ("cut in the version", vec![0xc0, 1, 2]),
            ("1-RTT without the fixed bit", no_fixed_bit),
            ("1-RTT of 24 bytes", short),
        ] {
            if let Some(got) = ask(&pkt, 200) {
                wrong.push(format!("{what}: {got:02x?}"));
            }
        }
    }
    common::stop(&mut p);
    assert!(up, "the proxy did not start");
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// `tune.quic.sec.stateless-reset-rate`: no more resets than that in a second.
#[test]
fn no_more_resets_than_the_configured_rate() {
    let (fe, tcp) = (common::reserve_addr(), common::reserve_addr());
    let crt = concat!(env!("CARGO_MANIFEST_DIR"), "/../../examples/certs/localhost.pem");
    let cfg = format!(
        "global\n nbthread 1\n tune.quic.sec.stateless-reset-rate 2\n\
         defaults\n mode http\n timeout connect 2s\n timeout client 2s\n timeout server 2s\n\
         frontend f\n bind {tcp}\n bind quic4@{fe} ssl crt {crt} alpn h3\n http-request return status 200\n"
    );
    let dir = tempfile::tempdir().expect("a directory");
    let path = dir.path().join("c.cfg");
    std::fs::write(&path, &cfg).expect("write the configuration");
    let bin = std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_owned());
    let mut p = Command::new(bin).arg("-db").arg("-f").arg(&path).stdout(Stdio::null()).stderr(Stdio::null()).spawn().expect("start the proxy");
    let up = common::wait_config(&cfg);
    let s = UdpSocket::bind("127.0.0.1:0").expect("a client");
    s.connect(fe).expect("connect");
    s.set_read_timeout(Some(Duration::from_millis(500))).expect("set a timeout");
    let mut pkt = [5u8; 100];
    pkt[0] = 0x40;
    let start = std::time::Instant::now();
    (0..40).for_each(|_| drop(s.send(&pkt)));
    let got = std::iter::from_fn(|| s.recv(&mut [0u8; 1500]).ok()).count();
    let seconds = usize::try_from(start.elapsed().as_secs()).expect("small") + 2;
    common::stop(&mut p);
    assert!(up, "the proxy does not listen");
    // The packets may fall in two periods of a second, or more on a slow machine.
    assert!((2..=2 * seconds).contains(&got), "{got} resets to 40 packets");
}
