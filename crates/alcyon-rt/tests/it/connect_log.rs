// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors.
//
// The `Connect from` line of a frontend that logs with no format (no `option httplog`,
// `tcplog` or `log-format`): HAProxy writes it when a stream starts (`frontend_accept`), not
// when a connection does. So in `mode http` every request has one, on a kept-alive connection
// and in HTTP/2 too, and a connection that never sent a whole request has none.
//
// Measured on 3.6-dev1 (T734); `T281_ORACLE=<haproxy>` runs the same rows against HAProxy.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::Duration;

use crate::common::{reserve_port, stop, wait_bound};

const GET: &[u8] = b"GET / HTTP/1.1\r\nHost: x\r\n\r\n";

/// Sends each part after the answers to the one before, reads an answer for each request in it
/// (closing with one unread resets the connection under the requests after it), closes.
fn talk(port: u16, parts: &[&[u8]]) {
    let mut c = TcpStream::connect(("127.0.0.1", port)).unwrap();
    c.set_read_timeout(Some(Duration::from_millis(300))).unwrap();
    let mut buf = [0_u8; 4096];
    if parts.is_empty() {
        // Until the proxy closes or has had the time to take it: of two connections that wait
        // on two listeners, the later one may be taken first.
        let _ = c.read(&mut buf);
    }
    for p in parts {
        if c.write_all(p).is_err() {
            break;
        }
        let wanted = p.windows(4).filter(|w| w == b"GET ").count().max(1);
        let mut got = Vec::new();
        while got.windows(7).filter(|w| w == b"HTTP/1.").count() < wanted {
            match c.read(&mut buf) {
                Ok(n) if n > 0 => got.extend_from_slice(&buf[..n]),
                _ => break,
            }
        }
    }
}

#[test]
fn one_line_for_each_stream_and_none_without_a_request() {
    let bin = std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string());
    let ports: Vec<u16> = (0..6).map(|_| reserve_port()).collect();
    let [http, h2, tcp, up, rej, end] = ports[..] else { unreachable!() };
    let dir = std::env::temp_dir().join(format!("connect_log_{}_{http}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let cfg = dir.join("p.cfg");
    std::fs::write(
        &cfg,
        format!(
            "global\n nbthread 1\n log stdout format raw local0\ndefaults\n log global\n mode http\n timeout client 5s\n timeout server 5s\n timeout connect 1s\n\
             frontend http\n bind 127.0.0.1:{http}\n http-request deny if {{ path /deny }}\n http-request return status 200\n\
             frontend h2\n bind 127.0.0.1:{h2} proto h2\n http-request return status 200\n\
             frontend tcp\n mode tcp\n bind 127.0.0.1:{tcp}\n tcp-request content reject\n\
             frontend up\n mode tcp\n bind 127.0.0.1:{up}\n tcp-request inspect-delay 5s\n tcp-request content switch-mode http if HTTP\n default_backend ok\n\
             frontend rej\n bind 127.0.0.1:{rej}\n tcp-request content reject\n\
             frontend end\n bind 127.0.0.1:{end}\n http-request return status 200\n\
             backend ok\n http-request return status 200\n"
        ),
    )
    .unwrap();
    let mut child = Command::new(bin).arg("-db").arg("-f").arg(&cfg).stdout(Stdio::piped()).stderr(Stdio::null()).spawn().unwrap();
    let out = child.stdout.take().unwrap();
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || BufReader::new(out).lines().map_while(Result::ok).for_each(|l| drop(tx.send(l))));
    let addrs: Vec<std::net::SocketAddr> = ports.iter().map(|&p| ([127, 0, 0, 1], p).into()).collect();
    assert!(wait_bound(&addrs, &[]), "the proxy never listened");

    let three = GET.repeat(3);
    // Preface, empty SETTINGS, then two requests: streams 1 and 3, GET http / with authority x.
    let mut h2_two = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\0\0\0\x04\0\0\0\0\0".to_vec();
    for id in [1_u8, 3] {
        h2_two.extend_from_slice(&[0, 0, 6, 1, 5, 0, 0, 0, id, 0x82, 0x86, 0x84, 0x41, 1, b'x']);
    }
    let rows: Vec<(&str, u16, Vec<&[u8]>, &str, usize)> = vec![
        ("three requests, one after the other", http, vec![GET, GET, GET], "http/HTTP", 3),
        ("three pipelined requests", http, vec![&three], "http/HTTP", 3),
        ("a denied request is a stream too", http, vec![b"GET /deny HTTP/1.1\r\nHost: x\r\n\r\n", GET], "http/HTTP", 2),
        ("no request", http, vec![], "http/HTTP", 0),
        ("half a request", http, vec![b"GET / HTTP/1.1\r\nHo"], "http/HTTP", 0),
        ("no HTTP", http, vec![b"BAD\r\n\r\n"], "http/HTTP", 0),
        ("a request, then no HTTP", http, vec![GET, b"BAD\r\n\r\n"], "http/HTTP", 1),
        ("two HTTP/2 requests", h2, vec![&h2_two], "h2/HTTP", 2),
        ("TCP, no data", tcp, vec![], "tcp/TCP", 1),
        ("TCP that became HTTP, three requests", up, vec![GET, GET, GET], "up/TCP", 3),
        ("a request a content rule rejects", rej, vec![GET], "rej/HTTP", 1),
    ];
    let mut wrong = Vec::new();
    for (what, port, parts, who, want) in rows {
        talk(port, &parts);
        // The line of a request sent afterwards ends what this row wrote.
        talk(end, &[GET]);
        let mut lines = Vec::new();
        loop {
            let l = rx.recv_timeout(Duration::from_secs(5)).expect("the last frontend's line");
            if l.ends_with("(end/HTTP)") {
                break;
            }
            lines.push(l);
        }
        if lines.len() != want || !lines.iter().all(|l| l.starts_with("Connect from 127.0.0.1:") && l.ends_with(&format!("({who})"))) {
            wrong.push(format!("{what}: {want} lines wanted, got {lines:?}"));
        }
    }
    stop(&mut child);
    let _ = std::fs::remove_dir_all(&dir);
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}
