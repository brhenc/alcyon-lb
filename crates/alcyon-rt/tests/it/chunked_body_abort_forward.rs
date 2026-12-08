// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
//
// Regression test for a race in the unbuffered HTTP path: when the client abandons a
// chunked request body (sends a half of it, then half-closes), the server's response must
// not be forwarded to the client (`HAProxy`'s `return_cli_abort`: nothing more goes to a
// half-closed client whose request never completed).
//
// A single scenario is fast enough that the race (the server response read and forwarded
// before the client's FIN is processed) is only hit sometimes. Running many scenarios in
// one test widens the timing window enough to make the bug reproducible on the unfixed code
// and stable on the fixed code. See `chunked_body_abort.rs` for the single-scenario test.
use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream, UdpSocket};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use alcyon_rt::Engine;

use crate::common;

/// A server answering 200 to anything once it has read the request head.
fn server() -> std::net::SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    thread::spawn(move || {
        for mut c in listener.incoming().flatten() {
            thread::spawn(move || {
                let mut d = Vec::new();
                let mut buf = [0u8; 4096];
                while !d.windows(4).any(|w| w == b"\r\n\r\n") {
                    match c.read(&mut buf) {
                        Ok(n) if n > 0 => d.extend_from_slice(&buf[..n]),
                        _ => return,
                    }
                }
                let _ = c.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nxyz");
            });
        }
    });
    addr
}

/// Runs one unbuffered scenario in which the client sends a partial chunked body and
/// half-closes, and returns the log line and everything the client read back.
fn probe(client: impl FnOnce(&mut TcpStream) -> Vec<u8> + Send + 'static) -> (Option<String>, Vec<u8>) {
    let srv = server();
    let collector = UdpSocket::bind("127.0.0.1:0").expect("collector");
    collector.set_nonblocking(true).expect("nonblocking");
    let fe = common::reserve_addr();
    let cfg = format!(
        "defaults\n  mode http\n  timeout connect 1s\n  timeout client 300ms\n  timeout server 1s\n\
         frontend fe\n  bind {fe}\n  log {} local0\n  option httplog\n\
         use_backend be\n\
         backend be\n  server s {srv}\n",
        collector.local_addr().expect("addr")
    );
    let mut engine = Engine::new(&alcyon_config::parse_str(&cfg).expect("parse"), 64).expect("Engine::new");
    let (tx, rx) = mpsc::channel();
    let c = thread::spawn(move || {
        let mut s = TcpStream::connect(fe).expect("connect");
        s.set_read_timeout(Some(Duration::from_secs(3))).expect("timeout");
        let out = client(&mut s);
        let _ = tx.send(out);
    });
    let mut line: Option<String> = None;
    let mut buf = [0u8; 2048];
    let deadline = Instant::now() + Duration::from_secs(5);
    while line.is_none() && Instant::now() < deadline {
        let _ = engine.run_once();
        if let Ok(n) = collector.recv(&mut buf) {
            line = Some(String::from_utf8_lossy(&buf[..n]).split_once("]: ").map_or(String::new(), |(_, b)| b.trim_end().to_string()));
        }
        thread::sleep(Duration::from_millis(1));
    }
    let _ = c.join();
    (line, rx.try_iter().next().unwrap_or_default())
}

#[test]
fn abandoned_chunked_body_response_is_not_forwarded() {
    // Many scenarios: the race is only hit when the server's response is read and
    // forwarded before the client's half-close is processed.
    for i in 0..100 {
        let (_line, resp) = probe(|s| {
            s.write_all(b"POST /chunked-abort-raw HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nabcd\r\n3\r\na")
                .expect("send");
            s.shutdown(Shutdown::Write).expect("half-close");
            let mut out = Vec::new();
            let _ = s.read_to_end(&mut out);
            out
        });
        assert!(
            resp.is_empty(),
            "client's abandoned chunked body: HAProxy forwards nothing, got {resp:?} (scenario {i})"
        );
    }
}
