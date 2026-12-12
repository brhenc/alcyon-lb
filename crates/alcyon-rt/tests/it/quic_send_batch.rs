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
