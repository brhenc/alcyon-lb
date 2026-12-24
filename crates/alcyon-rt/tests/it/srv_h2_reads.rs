// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! T708: a server connection that speaks h2 (`proto h2`, or `ssl alpn h2`) is read when the
//! poller says it is readable, as a cleartext HTTP/1.1 one is (`reads_per_request`):
//! `HAProxy` stops at a short read or `EAGAIN` (`fd_cant_recv`, `src/raw_sock.c`) and reads
//! the socket again on the next readiness event. Before T708 the server side of an h2 or
//! TLS connection was read until `EAGAIN` on every pass of the session: 7 `EAGAIN` reads a
//! request on `tools/measure/scenarios/h2backend.body`. Counted in-process
//! (`raw::read_counters`), the engine and its sockets on the test's thread.

use crate::common;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use alcyon_rt::engine::Engine;
use alcyon_rt::raw::read_counters;

/// A keep-alive HTTP/1.1 backend answering every request head with `200`, `ok`.
fn h1_backend(listener: TcpListener, running: Arc<AtomicBool>) -> thread::JoinHandle<()> {
    thread::spawn(move || {
        listener.set_nonblocking(true).expect("nonblocking");
        while running.load(Ordering::Relaxed) {
            let Ok((mut s, _)) = listener.accept() else {
                thread::sleep(Duration::from_millis(1));
                continue;
            };
            s.set_nonblocking(false).expect("blocking");
            s.set_read_timeout(Some(Duration::from_millis(200))).expect("timeout");
            let (mut pending, mut buf) = (Vec::new(), [0u8; 4096]);
            while running.load(Ordering::Relaxed) {
                match s.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => pending.extend_from_slice(&buf[..n]),
                    Err(_) => continue,
                }
                while let Some(end) = pending.windows(4).position(|w| w == b"\r\n\r\n") {
                    pending.drain(..end + 4);
                    if s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok").is_err() {
                        break;
                    }
                }
            }
        }
    })
}

/// Sends one request on `client` and steps the engine until its whole response is back.
fn one_request(engine: &mut Engine, client: &mut TcpStream) {
    client.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n").expect("write request");
    let deadline = Instant::now() + Duration::from_secs(3);
    let (mut got, mut buf) = (Vec::new(), [0u8; 1024]);
    loop {
        if let Some(end) = got.windows(4).position(|w| w == b"\r\n\r\n") {
            if got.len() >= end + 4 + 2 {
                break;
            }
        }
        assert!(Instant::now() < deadline, "no response: {:?}", String::from_utf8_lossy(&got));
        let _ = engine.run_once();
        if let Ok(n) = client.read(&mut buf) {
            assert!(n > 0, "the proxy closed the connection");
            got.extend_from_slice(&buf[..n]);
        }
    }
    assert!(got.starts_with(b"HTTP/1.1 200"), "{:?}", String::from_utf8_lossy(&got));
    assert!(got.ends_with(b"\r\n\r\nok"), "{:?}", String::from_utf8_lossy(&got));
}

/// Reads and `EAGAIN`s of `N` keep-alive requests after 5 that open the connections.
fn count(engine: &mut Engine, fe: SocketAddr) -> (u64, u64, u64) {
    const N: u64 = 200;
    let mut client = TcpStream::connect(fe).expect("connect");
    client.set_nonblocking(true).expect("nonblocking");
    for _ in 0..5 {
        one_request(engine, &mut client);
    }
    let (reads0, blocked0) = read_counters();
    for _ in 0..N {
        one_request(engine, &mut client);
    }
    let (reads1, blocked1) = read_counters();
    (N, reads1 - reads0, blocked1 - blocked0)
}

/// `proto h2` to an h2c server: one read of the request, one of the response, as for an
/// HTTP/1.1 server. Before T708: 3.0 reads a request, 1.0 of them `EAGAIN`.
#[test]
fn an_h2c_server_connection_is_read_when_the_poller_says_so() {
    let srv = crate::server_h2::scripted(crate::server_h2::Script::Ok { goaway_after: 0 });
    let fe = common::reserve_addr();
    let cfg = format!(
        "defaults\n  mode http\n  timeout connect 5s\n  timeout client 5s\n  timeout server 5s\n\
         frontend fe\n  bind {fe}\n  default_backend be\n\
         backend be\n  server s {} proto h2\n",
        srv.addr
    );
    let mut engine = Engine::new(&alcyon_config::parse_str(&cfg).expect("parse"), 64).expect("Engine::new");
    let (n, reads, blocked) = count(&mut engine, fe);
    println!("{n} requests: {reads} reads, {blocked} EAGAIN");
    // A little slack for the rare readiness event that arrives with nothing left to read.
    assert!(
        blocked * 10 <= n && reads * 10 <= n * 22,
        "{reads} reads ({blocked} EAGAIN) for {n} requests: the h2 server connection is read \
         when the poller has not said it is readable"
    );
}

/// `ssl alpn h2` to a TLS h2 server, this engine's own `listen` (as in
/// `tools/measure/scenarios/h2backend.body`): its four sockets are read once a request each.
#[test]
fn a_tls_h2_server_connection_is_read_when_the_poller_says_so() {
    let mut params = rcgen::CertificateParams::new(vec!["localhost".to_string()]).expect("params");
    params.subject_alt_names.push(rcgen::SanType::IpAddress(std::net::IpAddr::from([127, 0, 0, 1])));
    let key = rcgen::KeyPair::generate().expect("key");
    let cert = params.self_signed(&key).expect("cert");
    let mut pem = tempfile::NamedTempFile::new().expect("tmp");
    pem.write_all(format!("{}{}", cert.pem(), key.serialize_pem()).as_bytes()).expect("pem");

    let be_listener = TcpListener::bind("127.0.0.1:0").expect("bind backend");
    let be_addr = be_listener.local_addr().expect("addr");
    let running = Arc::new(AtomicBool::new(true));
    let be = h1_backend(be_listener, Arc::clone(&running));
    let (fe, h2s) = (common::reserve_addr(), common::reserve_addr());
    let cfg = format!(
        "defaults\n  mode http\n  timeout connect 5s\n  timeout client 5s\n  timeout server 5s\n\
         frontend fe\n  bind {fe}\n  default_backend be\n\
         backend be\n  server s {h2s} ssl verify none alpn h2\n\
         listen h2server\n  bind {h2s} ssl crt {} alpn h2\n  server b {be_addr}\n",
        pem.path().display()
    );
    let mut engine = Engine::new(&alcyon_config::parse_str(&cfg).expect("parse"), 64).expect("Engine::new");
    let (n, reads, blocked) = count(&mut engine, fe);
    println!("{n} requests: {reads} reads, {blocked} EAGAIN");
    assert!(
        blocked * 10 <= n && reads * 10 <= n * 44,
        "{reads} reads ({blocked} EAGAIN) for {n} requests: the TLS h2 server connection is \
         read when the poller has not said it is readable"
    );
    running.store(false, Ordering::Relaxed);
    let _ = be.join();
}
