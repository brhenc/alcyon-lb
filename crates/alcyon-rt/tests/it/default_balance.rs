// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! A backend without a `balance` line draws one server at random by weight, HAProxy's default
//! since 3.3; `balance random` draws two different ones and takes the less loaded, then the one
//! with the lower rate (`get_server_rnd`; T704). Alcyon went round robin by default; its
//! `random` could draw one server twice and kept the second of two that were equally loaded.
//!
//! Set `T281_ORACLE=/path/to/haproxy` to run against the HAProxy oracle.

use crate::common;

use std::io::{Read, Write};
use std::net::TcpStream;
use std::process::{Command, Stdio};

/// The server each of `n` requests went to, one after the other.
fn picks(mode: &str, extra: &str, servers: &str, n: usize) -> String {
    let (fe, a, b, c) = (common::reserve_addr(), common::reserve_addr(), common::reserve_addr(), common::reserve_addr());
    let mut cfg = tempfile::NamedTempFile::new().expect("cfg");
    let _ = writeln!(
        cfg,
        "global\n  nbthread 1\ndefaults\n  mode http\n  timeout connect 5s\n  timeout client 5s\n  timeout server 5s\n{extra}\
         listen l\n  mode {mode}\n  bind {fe}\n{}\n\
         listen a\n  mode http\n  bind {a}\n  http-request return content-type text/plain string a hdr connection close\n\
         listen b\n  mode http\n  bind {b}\n  http-request return content-type text/plain string b hdr connection close\n\
         listen c\n  mode http\n  bind {c}\n  http-request return content-type text/plain string c hdr connection close",
        servers.replace("A:1", &a.to_string()).replace("B:1", &b.to_string()).replace("C:1", &c.to_string())
    );
    let bin = std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string());
    let mut child = Command::new(bin).arg("-db").arg("-f").arg(cfg.path()).stdout(Stdio::null()).stderr(Stdio::null()).spawn().expect("spawn");
    assert!(common::wait_listening(fe), "never listened");
    let got = (0..n)
        .map(|_| {
            let mut s = TcpStream::connect(fe).expect("connect");
            s.write_all(b"GET / HTTP/1.1\r\nhost: a\r\nconnection: close\r\n\r\n").expect("send");
            let mut r = String::new();
            let _ = s.read_to_string(&mut r);
            r.chars().last().expect("an answer")
        })
        .collect();
    common::stop(&mut child);
    got
}

#[test]
fn without_a_balance_line_servers_are_drawn_at_random() {
    for (mode, extra) in [("http", ""), ("tcp", ""), ("http", "  balance random\n")] {
        let got = picks(mode, extra, "  server a A:1\n  server b B:1", 60);
        println!("{mode} {extra:?} {got}");
        let count = |c| got.matches(c).count();
        assert!(count('a') >= 10 && count('b') >= 10, "both of them: {got}");
        // Two draws are two different servers here: the lower rate evens them out.
        assert!(extra.is_empty() || count('a').abs_diff(count('b')) <= 6, "the lower rate: {got}");
        assert!(got.contains("aa") || got.contains("bb"), "not round robin: {got}");
    }
    // As `static-rr` and the others go on doing, a line in `defaults` is the backend's.
    let got = picks("http", "  balance roundrobin\n", "  server a A:1\n  server b B:1", 20);
    println!("{got}");
    assert!(!got.contains("aa") && !got.contains("bb"), "round robin: {got}");
}

#[test]
fn a_random_draw_follows_the_weights_and_spares_the_backup() {
    let got = picks("http", "", "  server a A:1 weight 30\n  server b B:1 weight 10\n  server c C:1 backup", 80);
    println!("{got}");
    let count = |c| got.matches(c).count();
    assert!(count('c') == 0 && (45..=74).contains(&count('a')), "{got}");
    // Draws twice as many times as there are servers.
    let got = picks("http", "  balance random(6)\n", "  server a A:1\n  server b B:1\n  server c C:1", 60);
    println!("{got}");
    assert!("abc".chars().all(|c| (10..=30).contains(&got.matches(c).count())), "{got}");
}
