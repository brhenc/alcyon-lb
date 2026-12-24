// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! `server ... maxconn` in `mode tcp`: a connection past it waits in the queue for `timeout
//! queue` (T704). It was closed at once, `SC`; one that `use-server` or a stick table sent to a
//! full server was connected past the limit.
//!
//! Set `T281_ORACLE=/path/to/haproxy` to run every row against the HAProxy oracle.

use crate::common;

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream, UdpSocket};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// A server that greets each connection and holds it until its client leaves; counts the most
/// it had at once.
fn server() -> (std::net::SocketAddr, Arc<AtomicUsize>) {
    let l = TcpListener::bind("127.0.0.1:0").expect("server");
    let addr = l.local_addr().expect("addr");
    let most = Arc::new(AtomicUsize::new(0));
    let (now, m) = (Arc::new(AtomicUsize::new(0)), most.clone());
    std::thread::spawn(move || {
        for mut c in l.incoming().flatten() {
            // The one before has been closed by now, but on a busy machine its thread may not have
            // run yet.
            let accepted = Instant::now();
            while now.load(Ordering::SeqCst) > 0 && accepted.elapsed() < Duration::from_millis(300) {
                std::thread::sleep(Duration::from_millis(1));
            }
            m.fetch_max(now.fetch_add(1, Ordering::SeqCst) + 1, Ordering::SeqCst);
            let now = now.clone();
            std::thread::spawn(move || {
                let _ = c.write_all(b"hi");
                let _ = c.read_to_end(&mut Vec::new());
                now.fetch_sub(1, Ordering::SeqCst);
            });
        }
    });
    (addr, most)
}

/// Two connections, the first ended after `free`: whether the second was greeted, when, the most
/// the server had, and the second's log line.
fn second(sections: &str, free: Duration) -> (bool, Duration, usize, String) {
    let (addr, most) = server();
    let fe = common::reserve_addr();
    let log = UdpSocket::bind("127.0.0.1:0").expect("log");
    log.set_read_timeout(Some(Duration::from_secs(10))).expect("timeout");
    let mut cfg = tempfile::NamedTempFile::new().expect("cfg");
    write!(
        cfg,
        "global\n  log {} local0\ndefaults\n  mode tcp\n  log global\n  log-format \"%ST %ts %rc %B %ci:%cp\"\n\
         \x20 timeout connect 5s\n  timeout client 9s\n  timeout server 9s\n{}",
        log.local_addr().expect("addr"),
        sections.replace("FE", &fe.to_string()).replace("SRV", &addr.to_string())
    )
    .expect("write");
    let bin = std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string());
    let mut child = Command::new(bin).arg("-db").arg("-f").arg(cfg.path()).stdout(Stdio::null()).stderr(Stdio::null()).spawn().expect("spawn");
    assert!(common::wait_listening(fe), "never listened");
    std::thread::sleep(Duration::from_millis(100));
    let mut b = [0u8; 1024];
    let mut first = TcpStream::connect(fe).expect("connect");
    first.write_all(b"1").expect("send");
    first.read_exact(&mut b[..2]).expect("the first is served");
    let mut s = TcpStream::connect(fe).expect("connect");
    let t = Instant::now();
    s.write_all(b"2").expect("send");
    let me = s.local_addr().expect("addr").to_string();
    std::thread::scope(|sc| {
        sc.spawn(move || {
            std::thread::sleep(free);
            drop(first);
        });
        let greeted = s.read(&mut b).is_ok_and(|n| n > 0);
        let after = t.elapsed();
        drop(s);
        let line = loop {
            let Ok(n) = log.recv(&mut b) else { break "no line".into() };
            if let Some(l) = String::from_utf8_lossy(&b[..n]).trim_end().strip_suffix(&me) {
                break l.split("]: ").nth(1).expect("a message").trim_end().to_string();
            }
        };
        common::stop(&mut child);
        (greeted, after, most.load(Ordering::SeqCst), line)
    })
}

#[test]
fn a_connection_past_maxconn_waits_for_a_slot() {
    let direct = "listen l\n  bind FE\n";
    let routed = "frontend f\n  bind FE\n  default_backend b\nbackend b\n";
    let inspected = "listen l\n  bind FE\n  tcp-request inspect-delay 2s\n  tcp-request content accept if { req.len gt 0 }\n";
    std::thread::scope(|t| {
        for (name, head) in [("a listen", direct), ("a backend", routed), ("behind an inspection", inspected)] {
            // The balancer's pick, and a server a rule names.
            for (how, rule) in [("balanced", ""), ("use-server", "  use-server s if TRUE\n")] {
                let sections = format!("{head}{rule}  server s SRV maxconn 1\n");
                let short = sections.replacen("  server", "  timeout queue 400ms\n  server", 1);
                t.spawn(move || {
                    let (greeted, after, most, line) = second(&sections, Duration::from_millis(500));
                    assert!(greeted && after >= Duration::from_millis(400), "{name}, {how}: greeted {greeted} after {after:?}, {line}");
                    assert_eq!((most, line.as_str()), (1, "0 -- 0 2"), "{name}, {how}");
                });
                t.spawn(move || {
                    let (greeted, after, most, line) = second(&short, Duration::from_millis(1500));
                    assert!(!greeted && after >= Duration::from_millis(350) && after < Duration::from_millis(1400), "{name}, {how}: greeted {greeted} after {after:?}");
                    assert_eq!((most, line.as_str()), (1, "0 sQ 0 0"), "{name}, {how}");
                });
            }
        }
    });
}
