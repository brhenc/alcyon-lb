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
/// `tools/measure/scenarios/h2backend.body`): five reads per request, zero `EAGAIN`:
///   1. `fe` reads the client's HTTP/1.1 request,
///   2. `h2server` reads `be`'s TLS+H2 `HEADERS` frame,
///   3. `h2server` reads `h1_backend`'s HTTP/1.1 response,
///   4. `be` reads `h2server`'s TLS+H2 `HEADERS` + `DATA("ok")` frames,
///   5. `h2server` reads the connection `WINDOW_UPDATE(0, 2)` that `be`'s `H2Layer::recv`
///      flushes once `advance_response` drains the 2-byte response body.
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
    // 5.0 reads/req as above, plus 0.2 slack for rare spurious readiness events.
    assert!(
        blocked * 10 <= n && reads * 10 <= n * 52,
        "{reads} reads ({blocked} EAGAIN) for {n} requests: the TLS h2 server connection is \
         read when the poller has not said it is readable"
    );
    running.store(false, Ordering::Relaxed);
    let _ = be.join();
}

/// Writes one HTTP/2 frame into `out`.
fn push_h2_frame(out: &mut Vec<u8>, typ: u8, flags: u8, stream_id: u32, payload: &[u8]) {
    let len = payload.len() as u32;
    out.extend_from_slice(&[(len >> 16) as u8, (len >> 8) as u8, len as u8, typ, flags]);
    out.extend_from_slice(&(stream_id & 0x7fff_ffff).to_be_bytes());
    out.extend_from_slice(payload);
}

/// Reads the h2c client preface + first HEADERS frame on `s`, sends server SETTINGS +
/// SETTINGS ACK, and returns the opened stream id.
fn accept_h2c_stream(s: &mut TcpStream) -> u32 {
    use std::io::Read as _;
    let mut preface = [0u8; 24];
    s.read_exact(&mut preface).expect("h2 preface");
    assert_eq!(&preface, b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
    let mut settings = Vec::new();
    push_h2_frame(&mut settings, 4, 0, 0, &[]);
    s.write_all(&settings).expect("server settings");
    loop {
        let mut hdr = [0u8; 9];
        s.read_exact(&mut hdr).expect("frame header");
        let len = ((hdr[0] as usize) << 16) | ((hdr[1] as usize) << 8) | (hdr[2] as usize);
        let typ = hdr[3];
        let flags = hdr[4];
        let sid = u32::from_be_bytes([hdr[5], hdr[6], hdr[7], hdr[8]]) & 0x7fff_ffff;
        let mut payload = vec![0u8; len];
        if len > 0 {
            s.read_exact(&mut payload).expect("frame payload");
        }
        if typ == 4 && (flags & 1) == 0 {
            let mut ack = Vec::new();
            push_h2_frame(&mut ack, 4, 1, 0, &[]);
            s.write_all(&ack).expect("settings ack");
        } else if typ == 1 {
            return sid;
        }
    }
}

/// T708 stall audit (case 1a): frames held in `H2SrvCodec::inb` behind `RSP_ROOM` (32 KiB)
/// must drain completely without stalling on `srv_cant_recv`.
#[test]
fn frames_held_behind_rsp_room_drain_without_stalling() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let srv_addr = listener.local_addr().expect("addr");
    let body_chunk = vec![b'a'; 12 * 1024];
    let total_body = body_chunk.len() * 5; // 60 KiB > 32 KiB RSP_ROOM
    let srv = thread::spawn(move || {
        let (mut s, _) = listener.accept().expect("accept");
        s.set_read_timeout(Some(Duration::from_secs(5))).expect("timeout");
        let sid = accept_h2c_stream(&mut s);
        let mut burst = Vec::new();
        // :status 200 (indexed 0x88)
        push_h2_frame(&mut burst, 1, 0x4, sid, &[0x88]);
        for i in 0..5 {
            let flags = if i == 4 { 0x1 } else { 0x0 }; // END_STREAM on last DATA
            push_h2_frame(&mut burst, 0, flags, sid, &body_chunk);
        }
        s.write_all(&burst).expect("write burst");
        // Keep socket open so any stall is not masked by TCP FIN.
        thread::sleep(Duration::from_millis(500));
    });

    let fe = common::reserve_addr();
    let cfg = format!(
        "global\n  tune.bufsize 65536\n\
         defaults\n  mode http\n  timeout connect 5s\n  timeout client 5s\n  timeout server 5s\n\
         frontend fe\n  bind {fe}\n  default_backend be\n\
         backend be\n  server s {srv_addr} proto h2\n"
    );
    let mut engine = Engine::new(&alcyon_config::parse_str(&cfg).expect("parse"), 64).expect("Engine::new");
    let mut client = TcpStream::connect(fe).expect("connect");
    client.set_nonblocking(true).expect("nonblocking");
    client.write_all(b"GET /big HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").expect("write");

    let deadline = Instant::now() + Duration::from_secs(3);
    let (mut got, mut buf) = (Vec::new(), [0u8; 4096]);
    loop {
        assert!(Instant::now() < deadline, "stalled with {} bytes received", got.len());
        let _ = engine.run_once();
        match client.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => got.extend_from_slice(&buf[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
            Err(e) => panic!("client read error: {e}"),
        }
    }
    let sep = got.windows(4).position(|w| w == b"\r\n\r\n").expect("response head");
    assert!(got[..sep].starts_with(b"HTTP/1.1 200"), "head: {:?}", String::from_utf8_lossy(&got[..sep]));
    // Chunked transfer encoding (no Content-Length in H2 HEADERS): count `'a'` bytes.
    let a_count = got[sep + 4..].iter().filter(|&&b| b == b'a').count();
    assert_eq!(a_count, total_body, "expected {total_body} body bytes, got {a_count}");
    let _ = srv.join();
}

/// T708 stall audit (case 1b): a `RST_STREAM` frame sitting in `H2SrvCodec::inb` behind
/// `> RSP_ROOM` (32 KiB) of `DATA` in the same socket read must be delivered as a stream
/// abort without stalling when the server keeps the h2 connection open.
#[test]
fn reset_held_behind_rsp_room_is_delivered_without_stalling() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let srv_addr = listener.local_addr().expect("addr");
    let done = Arc::new(AtomicBool::new(false));
    let done_srv = Arc::clone(&done);
    let srv = thread::spawn(move || {
        let (mut s, _) = listener.accept().expect("accept");
        s.set_read_timeout(Some(Duration::from_secs(5))).expect("timeout");
        let sid = accept_h2c_stream(&mut s);
        let chunk = vec![b'b'; 12 * 1024];
        let mut burst = Vec::new();
        // :status 200 (0x88) + content-length: 65536 (literal without indexing, name idx 28 = 0x0f 0x0d)
        let mut hblk = vec![0x88, 0x0f, 0x0d, 5];
        hblk.extend_from_slice(b"65536");
        push_h2_frame(&mut burst, 1, 0x4, sid, &hblk);
        // 36 KiB of DATA (> 32 KiB RSP_ROOM), followed immediately by RST_STREAM(INTERNAL_ERROR=2)
        for _ in 0..3 {
            push_h2_frame(&mut burst, 0, 0x0, sid, &chunk);
        }
        push_h2_frame(&mut burst, 3, 0x0, sid, &2u32.to_be_bytes());
        s.write_all(&burst).expect("write burst");
        // Keep TCP connection open with no further frames: a stall would hang until timeout server.
        let end = Instant::now() + Duration::from_secs(5);
        while !done_srv.load(Ordering::Relaxed) && Instant::now() < end {
            thread::sleep(Duration::from_millis(10));
        }
    });

    let fe = common::reserve_addr();
    let cfg = format!(
        "global\n  tune.bufsize 65536\n\
         defaults\n  mode http\n  timeout connect 5s\n  timeout client 5s\n  timeout server 5s\n\
         frontend fe\n  bind {fe}\n  default_backend be\n\
         backend be\n  server s {srv_addr} proto h2\n"
    );
    let mut engine = Engine::new(&alcyon_config::parse_str(&cfg).expect("parse"), 64).expect("Engine::new");
    let mut client = TcpStream::connect(fe).expect("connect");
    client.set_nonblocking(true).expect("nonblocking");
    client.write_all(b"GET /rst HTTP/1.1\r\nHost: localhost\r\n\r\n").expect("write");

    let deadline = Instant::now() + Duration::from_secs(3);
    let (mut got, mut buf) = (Vec::new(), [0u8; 4096]);
    loop {
        assert!(
            Instant::now() < deadline,
            "stalled waiting for held RST_STREAM behind RSP_ROOM (received {} bytes)",
            got.len()
        );
        let _ = engine.run_once();
        match client.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => got.extend_from_slice(&buf[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
            Err(e) => panic!("client read error: {e}"),
        }
    }
    done.store(true, Ordering::Relaxed);
    let _ = srv.join();
    let sep = got.windows(4).position(|w| w == b"\r\n\r\n").expect("response head");
    assert!(got[..sep].starts_with(b"HTTP/1.1 200"));
    assert_eq!(got.len() - (sep + 4), 36 * 1024, "expected truncated 36 KiB before RST_STREAM");
}

/// Builds a self-signed rustls `ServerConfig` for localhost with optional ALPN protocols.
fn tls_server_config(alpn: &[&[u8]]) -> Arc<rustls::ServerConfig> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let mut params = rcgen::CertificateParams::new(vec!["localhost".to_string()]).expect("params");
    params.subject_alt_names.push(rcgen::SanType::IpAddress(std::net::IpAddr::from([127, 0, 0, 1])));
    let key = rcgen::KeyPair::generate().expect("key");
    let cert = params.self_signed(&key).expect("cert");
    let cert_der = rustls::pki_types::CertificateDer::from(cert.der().to_vec());
    let key_der = rustls::pki_types::PrivateKeyDer::try_from(key.serialize_der()).expect("key der");
    let mut cfg = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)
        .expect("server config");
    cfg.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
    Arc::new(cfg)
}

/// T708 stall audit (cases 2 & 3):
/// - Case 2: multiple TLS records / buffered plaintext (`has_plain`) in one burst with a
///   slow client reader must drain completely without stalling.
/// - Case 3: `close_notify` arriving immediately behind close-delimited data in the same
///   TCP write, with the TCP socket kept open (no FIN), must report EOF without stalling.
#[test]
fn tls_buffered_plaintext_and_close_notify_behind_data_do_not_stall() {
    let tls_cfg = tls_server_config(&[]);
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let srv_addr = listener.local_addr().expect("addr");
    let done = Arc::new(AtomicBool::new(false));
    let done_srv = Arc::clone(&done);
    let srv = thread::spawn(move || {
        // Connection 1: 64 KiB Content-Length response (multiple TLS records in one burst).
        {
            let (mut tcp, _) = listener.accept().expect("accept 1");
            let mut conn = rustls::ServerConnection::new(Arc::clone(&tls_cfg)).expect("conn 1");
            let mut stream = rustls::Stream::new(&mut conn, &mut tcp);
            let mut req = [0u8; 512];
            let _ = stream.read(&mut req).expect("read req 1");
            let mut rsp = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", 64 * 1024).into_bytes();
            rsp.resize(rsp.len() + 64 * 1024, b'z');
            stream.write_all(&rsp).expect("write rsp 1");
            stream.flush().expect("flush 1");
            conn.send_close_notify();
            let _ = conn.write_tls(&mut tcp);
        }
        // Connection 2: close-delimited response + close_notify coalesced in one TCP write,
        // TCP socket kept open (no FIN) until the test signals `done`.
        {
            let (mut tcp, _) = listener.accept().expect("accept 2");
            let mut conn = rustls::ServerConnection::new(Arc::clone(&tls_cfg)).expect("conn 2");
            {
                let mut stream = rustls::Stream::new(&mut conn, &mut tcp);
                let mut req = [0u8; 512];
                let _ = stream.read(&mut req).expect("read req 2");
            }
            conn.writer().write_all(b"HTTP/1.1 200 OK\r\n\r\nclose-notify-behind-data").expect("queue rsp 2");
            conn.send_close_notify();
            let mut wire = Vec::new();
            while conn.wants_write() {
                conn.write_tls(&mut wire).expect("encode tls");
            }
            tcp.write_all(&wire).expect("write coalesced data+close_notify");
            let end = Instant::now() + Duration::from_secs(5);
            while !done_srv.load(Ordering::Relaxed) && Instant::now() < end {
                thread::sleep(Duration::from_millis(10));
            }
        }
    });

    let fe = common::reserve_addr();
    let cfg = format!(
        "defaults\n  mode http\n  timeout connect 5s\n  timeout client 5s\n  timeout server 5s\n\
         frontend fe\n  bind {fe}\n  default_backend be\n\
         backend be\n  server s {srv_addr} ssl verify none\n"
    );
    let mut engine = Engine::new(&alcyon_config::parse_str(&cfg).expect("parse"), 64).expect("Engine::new");

    // Case 2: slow 512-byte client reads over a 64 KiB multi-record TLS response.
    {
        let mut client = TcpStream::connect(fe).expect("connect 1");
        client.set_nonblocking(true).expect("nonblocking");
        client.write_all(b"GET /multi HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").expect("write 1");
        let deadline = Instant::now() + Duration::from_secs(3);
        let (mut got, mut buf) = (Vec::new(), [0u8; 512]);
        'read1: loop {
            assert!(Instant::now() < deadline, "stalled on multi-record TLS response at {} bytes", got.len());
            let _ = engine.run_once();
            loop {
                match client.read(&mut buf) {
                    Ok(0) => break 'read1,
                    Ok(n) => got.extend_from_slice(&buf[..n]),
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                    Err(e) => panic!("read 1: {e}"),
                }
            }
        }
        let sep = got.windows(4).position(|w| w == b"\r\n\r\n").expect("head 1");
        assert_eq!(got.len() - (sep + 4), 64 * 1024);
    }

    // Case 3: close_notify coalesced behind close-delimited data, no TCP FIN.
    {
        let mut client = TcpStream::connect(fe).expect("connect 2");
        client.set_nonblocking(true).expect("nonblocking");
        client.write_all(b"GET /cn HTTP/1.1\r\nHost: localhost\r\n\r\n").expect("write 2");
        let deadline = Instant::now() + Duration::from_secs(3);
        let (mut got, mut buf) = (Vec::new(), [0u8; 1024]);
        'read2: loop {
            assert!(
                Instant::now() < deadline,
                "stalled waiting for close_notify behind data (got {:?})",
                String::from_utf8_lossy(&got)
            );
            let _ = engine.run_once();
            loop {
                match client.read(&mut buf) {
                    Ok(0) => break 'read2,
                    Ok(n) => got.extend_from_slice(&buf[..n]),
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                    Err(e) => panic!("read 2: {e}"),
                }
            }
        }
        assert!(got.ends_with(b"\r\n\r\nclose-notify-behind-data"), "{:?}", String::from_utf8_lossy(&got));
    }

    done.store(true, Ordering::Relaxed);
    let _ = srv.join();
}

/// T708 stall audit (case 5): `alpn h2,http/1.1` falling back to `http/1.1` against a TLS
/// server that only speaks HTTP/1.1 must not stall across keep-alive and multi-record bodies.
#[test]
fn alpn_fallback_to_http11_does_not_stall() {
    let tls_cfg = tls_server_config(&[b"http/1.1"]);
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let srv_addr = listener.local_addr().expect("addr");
    let done = Arc::new(AtomicBool::new(false));
    let done_srv = Arc::clone(&done);
    let srv = thread::spawn(move || {
        let (mut tcp, _) = listener.accept().expect("accept");
        let mut conn = rustls::ServerConnection::new(tls_cfg).expect("conn");
        let mut stream = rustls::Stream::new(&mut conn, &mut tcp);
        let (mut pending, mut buf) = (Vec::new(), [0u8; 4096]);
        let mut count = 0usize;
        while !done_srv.load(Ordering::Relaxed) && count < 5 {
            let n = match stream.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => n,
                Err(_) => break,
            };
            pending.extend_from_slice(&buf[..n]);
            while let Some(end) = pending.windows(4).position(|w| w == b"\r\n\r\n") {
                pending.drain(..end + 4);
                count += 1;
                let body_len = if count == 3 { 48 * 1024 } else { 2 };
                let mut rsp = format!("HTTP/1.1 200 OK\r\nContent-Length: {body_len}\r\n\r\n").into_bytes();
                rsp.resize(rsp.len() + body_len, b'k');
                stream.write_all(&rsp).expect("write rsp");
                stream.flush().expect("flush");
            }
        }
    });

    let fe = common::reserve_addr();
    let cfg = format!(
        "defaults\n  mode http\n  timeout connect 5s\n  timeout client 5s\n  timeout server 5s\n\
         frontend fe\n  bind {fe}\n  default_backend be\n\
         backend be\n  server s {srv_addr} ssl verify none alpn h2,http/1.1\n"
    );
    let mut engine = Engine::new(&alcyon_config::parse_str(&cfg).expect("parse"), 64).expect("Engine::new");
    let mut client = TcpStream::connect(fe).expect("connect");
    client.set_nonblocking(true).expect("nonblocking");
    for i in 1..=5 {
        let want = if i == 3 { 48 * 1024 } else { 2 };
        client.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n").expect("write");
        let deadline = Instant::now() + Duration::from_secs(3);
        let (mut got, mut buf) = (Vec::new(), [0u8; 4096]);
        loop {
            if let Some(sep) = got.windows(4).position(|w| w == b"\r\n\r\n") {
                if got.len() >= sep + 4 + want {
                    break;
                }
            }
            assert!(Instant::now() < deadline, "stalled on ALPN fallback req #{i} ({} bytes)", got.len());
            let _ = engine.run_once();
            match client.read(&mut buf) {
                Ok(0) => panic!("closed on req #{i}"),
                Ok(n) => got.extend_from_slice(&buf[..n]),
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                Err(e) => panic!("read req #{i}: {e}"),
            }
        }
        assert!(got.starts_with(b"HTTP/1.1 200"));
    }
    done.store(true, Ordering::Relaxed);
    let _ = srv.join();
}
