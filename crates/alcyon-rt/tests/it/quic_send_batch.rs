// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! `QuicListener::send_batch` asks a connection for packets once per datagram it sends and once
//! more, the `None` that ends the round (H3-A, 12-12).
//!
//! A guard, not a red test: the 12-12 change to `send_batch` (stop after a short round, build
//! only the one or two messages of the common case) changes the instructions per request, not
//! the behaviour (h3fit, slot B: 86.8k -> 85.6k and 87.1k -> 84.9k). This test passed before
//! it and after it. It pins down what the change relies on: the endpoint does not ask a connection
//! again once that connection has answered `None` (Q1's dirty list), so the round the change
//! drops only swept the endpoint.

use alcyon_quic::quinn_proto::{crypto::rustls::QuicClientConfig, ClientConfig, Connection, Endpoint, EndpointConfig};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use std::net::UdpSocket;
use std::sync::Arc;
use std::time::{Duration, Instant};

#[derive(Debug)]
struct Any;

impl ServerCertVerifier for Any {
    fn verify_server_cert(&self, _: &CertificateDer<'_>, _: &[CertificateDer<'_>], _: &ServerName<'_>, _: &[u8], _: UnixTime) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(&self, _: &[u8], _: &CertificateDer<'_>, _: &rustls::DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }
    fn verify_tls13_signature(&self, _: &[u8], _: &CertificateDer<'_>, _: &rustls::DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::ring::default_provider().signature_verification_algorithms.supported_schemes()
    }
}

/// Everything the client has to send goes out; everything waiting for it is read.
fn client_round(sock: &UdpSocket, ep: &mut Endpoint, conn: &mut Connection, server: std::net::SocketAddr) {
    let mut buf = vec![0u8; 65536];
    let now = Instant::now();
    while let Ok((n, from)) = sock.recv_from(&mut buf) {
        let mut resp = Vec::new();
        if let Some(alcyon_quic::quinn_proto::DatagramEvent::ConnectionEvent(_, e)) = ep.handle(now, from, None, None, buf[..n].into(), &mut resp) {
            conn.handle_event(e);
        }
    }
    if conn.poll_timeout().is_some_and(|t| t <= now) {
        conn.handle_timeout(now);
    }
    while conn.poll_endpoint_events().is_some() {}
    while conn.poll().is_some() {}
    let mut out = Vec::new();
    while let Some(t) = conn.poll_transmit(now, 1, &mut out) {
        let _ = sock.send_to(&out[..t.size], server);
        out.clear();
    }
}

/// One connection, handshaken and quiet; the client pings it, and the one `send_batch` that
/// answers asks the connection once per datagram it sends plus the once that came back `None`.
#[test]
fn a_short_round_ends_the_send() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let crt = std::path::Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../../examples/certs/localhost.pem"));
    let (certs, key) = alcyon_tls::config::load_cert_file(crt, &alcyon_config::SslExtraFiles::all(), false).expect("cert");
    let tls = alcyon_tls::tcp::BindTls::single_tls13(certs, key, vec![b"h3".to_vec()]).expect("tls");
    let mut server = alcyon_rt::quic_listener::QuicListener::bind("127.0.0.1:0".parse().expect("addr"), &tls, None).expect("bind");
    server.set_frontend(0);
    let addr = server.addr();

    let mut ctls = rustls::ClientConfig::builder().dangerous().with_custom_certificate_verifier(Arc::new(Any)).with_no_client_auth();
    ctls.alpn_protocols = vec![b"h3".to_vec()];
    let cfg = ClientConfig::new(Arc::new(QuicClientConfig::try_from(ctls).expect("client config")));
    let sock = UdpSocket::bind("127.0.0.1:0").expect("client socket");
    sock.set_nonblocking(true).expect("nonblocking");
    let mut ep = Endpoint::new(Arc::new(EndpointConfig::default()), None, true, None);
    let (_, mut conn) = ep.connect(Instant::now(), cfg, addr, "localhost").expect("connect");

    // The handshake, and then until neither side has anything left to say.
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut quiet = 0;
    while Instant::now() < deadline && quiet < 5 {
        client_round(&sock, &mut ep, &mut conn, addr);
        std::thread::sleep(Duration::from_millis(5));
        let before = server.transport().transmit_polls();
        server.pump(Instant::now()).expect("pump");
        std::thread::sleep(Duration::from_millis(5));
        let asked = server.transport().transmit_polls() - before;
        quiet = if !conn.is_handshaking() && asked == 0 { quiet + 1 } else { 0 };
    }
    assert!(!conn.is_handshaking() && !conn.is_closed(), "the handshake did not complete");

    // A PING: ack-eliciting, so the server owes one ACK.
    conn.ping();
    client_round(&sock, &mut ep, &mut conn, addr);
    std::thread::sleep(Duration::from_millis(20));
    server.serve(Instant::now(), false).expect("serve");
    // The ACK of one ack-eliciting packet waits for `max_ack_delay` (25 ms) to pass.
    std::thread::sleep(Duration::from_millis(40));
    server.handle_timeout(Instant::now());
    let before = server.transport().transmit_polls();
    let sent = server.send_batch(Instant::now()).expect("send");
    let asked = server.transport().transmit_polls() - before;
    assert!(sent >= 1, "the PING was not acknowledged");
    assert_eq!(
        asked,
        sent as u64 + 1,
        "sent {sent} datagrams: the connection should be asked once per datagram and once more, not {asked} times"
    );
}

fn load_test_tls() -> Arc<alcyon_tls::tcp::BindTls> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let crt = std::path::Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../../examples/certs/localhost.pem"));
    let (certs, key) = alcyon_tls::config::load_cert_file(crt, &alcyon_config::SslExtraFiles::all(), false).expect("cert");
    alcyon_tls::tcp::BindTls::single_tls13(certs, key, vec![b"h3".to_vec()]).expect("tls")
}

fn connect_client(addr: std::net::SocketAddr) -> (UdpSocket, Endpoint, Connection) {
    let mut ctls = rustls::ClientConfig::builder().dangerous().with_custom_certificate_verifier(Arc::new(Any)).with_no_client_auth();
    ctls.alpn_protocols = vec![b"h3".to_vec()];
    let cfg = ClientConfig::new(Arc::new(QuicClientConfig::try_from(ctls).expect("client config")));
    let sock = UdpSocket::bind("127.0.0.1:0").expect("client socket");
    sock.set_nonblocking(true).expect("nonblocking");
    let mut ep = Endpoint::new(Arc::new(EndpointConfig::default()), None, true, None);
    let (_, conn) = ep.connect(Instant::now(), cfg, addr, "localhost").expect("connect");
    (sock, ep, conn)
}

fn complete_handshake(server: &mut alcyon_rt::quic_listener::QuicListener, sock: &UdpSocket, ep: &mut Endpoint, conn: &mut Connection, addr: std::net::SocketAddr) {
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut quiet = 0;
    while Instant::now() < deadline && quiet < 5 {
        client_round(sock, ep, conn, addr);
        std::thread::sleep(Duration::from_millis(5));
        let before = server.transport().transmit_polls();
        server.pump(Instant::now()).expect("pump");
        std::thread::sleep(Duration::from_millis(5));
        let asked = server.transport().transmit_polls() - before;
        quiet = if !conn.is_handshaking() && asked == 0 { quiet + 1 } else { 0 };
    }
    assert!(!conn.is_handshaking() && !conn.is_closed(), "the handshake did not complete");
}

/// Multiple stream events for the same owned connection in a single `serve` pass coalesce into
/// one owner wakeup (`H3-A-rest-1` Rule 1 red test).
#[test]
fn multiple_events_in_one_pass_wake_the_owner_once() {
    use alcyon_quic::quinn_proto::Dir;

    let tls = load_test_tls();
    let mut server = alcyon_rt::quic_listener::QuicListener::bind("127.0.0.1:0".parse().expect("addr"), &tls, None).expect("bind");
    server.set_frontend(0);
    server.gate_connections();
    server.serve_by_mux();
    let addr = server.addr();

    let (sock, mut ep, mut conn) = connect_client(addr);
    complete_handshake(&mut server, &sock, &mut ep, &mut conn, addr);

    // While the connection is still gated (pending), open and write s0 so it is held until admit.
    let s0 = conn.streams().open(Dir::Bi).expect("s0");
    conn.send_stream(s0).write(b"a").expect("write s0");
    client_round(&sock, &mut ep, &mut conn, addr);
    std::thread::sleep(Duration::from_millis(10));
    server.serve(Instant::now(), false).expect("serve held");

    // Admit and register owner; `set_owner` wakes immediately because `oc.read` already holds s0.
    let cid = server.take_handshaken()[0];
    server.admit_next();
    assert_eq!(server.take_new_owned(), vec![cid]);
    let owner = alcyon_sched::TaskRef(7);
    server.set_owner(cid, 0, owner);
    let mut woke = Vec::new();
    server.take_wake(&mut woke);
    assert_eq!(woke, vec![owner]);
    woke.clear();

    // Multi-event pass: two new streams with data in one flight must produce a single wakeup.
    let s1 = conn.streams().open(Dir::Bi).expect("s1");
    let s2 = conn.streams().open(Dir::Bi).expect("s2");
    conn.send_stream(s1).write(b"one").expect("write s1");
    conn.send_stream(s2).write(b"two").expect("write s2");
    client_round(&sock, &mut ep, &mut conn, addr);
    std::thread::sleep(Duration::from_millis(10));
    server.serve(Instant::now(), false).expect("serve multi");
    server.take_wake(&mut woke);
    assert_eq!(woke, vec![owner], "multiple events on one connection in one pass must wake owner once");
    woke.clear();

    // Subsequent readable event still wakes the owner (no lost wakeup).
    conn.send_stream(s1).write(b"!").expect("write s1 more");
    client_round(&sock, &mut ep, &mut conn, addr);
    std::thread::sleep(Duration::from_millis(10));
    server.serve(Instant::now(), false).expect("serve followup");
    server.take_wake(&mut woke);
    assert_eq!(woke, vec![owner], "follow-up event must still wake owner");
    woke.clear();

    // ConnectionClose wakes the owner once.
    conn.close(Instant::now(), 0u32.into(), (&b"bye"[..]).into());
    client_round(&sock, &mut ep, &mut conn, addr);
    std::thread::sleep(Duration::from_millis(10));
    server.serve(Instant::now(), false).expect("serve close");
    server.take_wake(&mut woke);
    assert_eq!(woke, vec![owner], "ConnectionClosed must wake owner");
}

/// Guard for the `count >= 3` (`std::array::from_fn`) and `wildcard == true` branches of
/// `QuicListener::send_batch`: a burst larger than two datagrams sends at least 3 in one call
/// and delivers the full payload to the client.
#[test]
fn a_burst_over_two_datagrams_sends_all_in_one_batch() {
    use alcyon_quic::quinn_proto::{Dir, ReadError};
    use alcyon_quic::QuicTransport;

    let tls = load_test_tls();
    let mut server = alcyon_rt::quic_listener::QuicListener::bind("0.0.0.0:0".parse().expect("addr"), &tls, None).expect("bind");
    server.set_frontend(0);
    server.gate_connections();
    let connect_addr = std::net::SocketAddr::from(([127, 0, 0, 1], server.addr().port()));

    let (sock, mut ep, mut conn) = connect_client(connect_addr);
    complete_handshake(&mut server, &sock, &mut ep, &mut conn, connect_addr);

    let cid = server.take_handshaken()[0];
    let sid = server.transport_mut().open_stream(cid, alcyon_quic::StreamDirection::Unidirectional).expect("uni");
    let payload = vec![b'x'; 8 * 1024];
    server.transport_mut().write_stream(cid, sid, &payload, true).expect("write");

    let sent = server.send_batch(Instant::now()).expect("send_batch");
    assert!(sent >= 3, "expected a multi-datagram batch (>= 3), got {sent}");

    // Drain any remaining datagrams and verify the client receives the full 8 KiB stream.
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut uni_stream = None;
    let mut received = Vec::with_capacity(payload.len());
    let mut fin = false;
    while Instant::now() < deadline && !fin {
        client_round(&sock, &mut ep, &mut conn, connect_addr);
        if uni_stream.is_none() {
            uni_stream = conn.streams().accept(Dir::Uni);
        }
        if let Some(s) = uni_stream {
            let mut rs = conn.recv_stream(s);
            let res = rs.read(true);
            if let Ok(mut chunks) = res {
                loop {
                    match chunks.next(usize::MAX) {
                        Ok(Some(chunk)) => received.extend_from_slice(&chunk.bytes),
                        Ok(None) => {
                            fin = true;
                            break;
                        }
                        Err(ReadError::Blocked) => break,
                        Err(e) => panic!("unexpected read error: {e:?}"),
                    }
                }
                let _ = chunks.finalize();
            }
        }
        if !fin {
            std::thread::sleep(Duration::from_millis(5));
            server.pump(Instant::now()).expect("pump");
        }
    }
    assert!(fin, "client did not receive FIN on server uni stream (got {} bytes)", received.len());
    assert_eq!(received, payload);
}
