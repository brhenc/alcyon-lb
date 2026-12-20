// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! Q-2: `FusedEndpoint` completes a TLS 1.3 handshake with ALPN `h3`, including
//! `quic-force-retry`, when `tune.alcyon.quic-transport fused` is configured.

use crate::common;

use alcyon_quic::quinn_proto::{
    crypto::rustls::QuicClientConfig, ClientConfig, Connection, ConnectionHandle, Endpoint,
    EndpointConfig,
};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use std::io::Write;
use std::net::{SocketAddr, UdpSocket};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tempfile::NamedTempFile;

#[derive(Debug)]
struct Any;
impl ServerCertVerifier for Any {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &rustls::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }
    fn verify_tls13_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &rustls::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::CryptoProvider::get_default()
            .map(|p| p.signature_verification_algorithms.supported_schemes())
            .unwrap_or_default()
    }
}

struct Alcyon {
    child: Child,
    quic: SocketAddr,
    _cfg: NamedTempFile,
}

impl Drop for Alcyon {
    fn drop(&mut self) {
        common::stop(&mut self.child);
    }
}

fn spawn_alcyon(global: &str, bind_opts: &str) -> Alcyon {
    let tcp = common::reserve_addr();
    let quic = common::reserve_addr();
    let crt = format!("{}/../../examples/certs/localhost.pem", env!("CARGO_MANIFEST_DIR"));
    let mut cfg = NamedTempFile::new().expect("cfg");
    write!(
        cfg,
        "global\n    nbthread 1\n    hard-stop-after 300ms\n{global}defaults\n    mode http\n    timeout client 10s\n    timeout server 3s\n    \
         timeout connect 1s\nfrontend f\n    bind {tcp}\n    bind quic4@{quic} ssl crt {crt} alpn h3{bind_opts}\n    \
         http-request return status 200\n"
    )
    .expect("write cfg");
    let bin = std::env::var("ALCYON_TEST_BIN")
        .unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string());
    let child = Command::new(&bin)
        .arg("-f")
        .arg(cfg.path())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn alcyon");
    assert!(
        common::wait_listening(tcp),
        "alcyon never listened (cfg global={global:?} bind_opts={bind_opts:?})"
    );
    Alcyon { child, quic, _cfg: cfg }
}

fn kind(d: &[u8]) -> &'static str {
    match d.first() {
        Some(b) if b & 0x80 == 0 => "short",
        Some(b) => ["Initial", "0-RTT", "Handshake", "Retry"][usize::from((b >> 4) & 3)],
        None => "empty",
    }
}

struct Client {
    sock: UdpSocket,
    ep: Endpoint,
    handle: ConnectionHandle,
    conn: Connection,
    server: SocketAddr,
}

impl Client {
    fn new(server: SocketAddr) -> Self {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let mut ctls = rustls::ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(Any))
            .with_no_client_auth();
        ctls.alpn_protocols = vec![b"h3".to_vec()];
        let client_cfg =
            ClientConfig::new(Arc::new(QuicClientConfig::try_from(ctls).expect("client config")));
        let sock = UdpSocket::bind("127.0.0.1:0").expect("client socket");
        sock.set_read_timeout(Some(Duration::from_millis(20))).expect("timeout");
        let mut ep = Endpoint::new(Arc::new(EndpointConfig::default()), None, true, None);
        let (handle, conn) =
            ep.connect(Instant::now(), client_cfg, server, "localhost").expect("connect");
        Self { sock, ep, handle, conn, server }
    }

    fn send(&mut self) {
        let mut out = Vec::new();
        while let Some(t) = self.conn.poll_transmit(Instant::now(), 1, &mut out) {
            let _ = self.sock.send_to(&out[..t.size], self.server);
            out.clear();
        }
    }

    fn recv(&self, wait: Duration) -> Vec<Vec<u8>> {
        let mut got = Vec::new();
        let mut buf = vec![0u8; 65536];
        let deadline = Instant::now() + wait;
        while Instant::now() < deadline {
            if let Ok(n) = self.sock.recv(&mut buf) {
                got.push(buf[..n].to_vec());
            }
        }
        got
    }

    fn feed(&mut self, dgrams: &[Vec<u8>]) {
        let now = Instant::now();
        for d in dgrams {
            let mut resp = Vec::new();
            if let Some(alcyon_quic::quinn_proto::DatagramEvent::ConnectionEvent(_, e)) =
                self.ep.handle(now, self.server, None, None, d[..].into(), &mut resp)
            {
                self.conn.handle_event(e);
            }
        }
        if self.conn.poll_timeout().is_some_and(|t| t <= now) {
            self.conn.handle_timeout(now);
        }
        while let Some(e) = self.conn.poll_endpoint_events() {
            if let Some(ce) = self.ep.handle_event(self.handle, e) {
                self.conn.handle_event(ce);
            }
        }
        while self.conn.poll().is_some() {}
    }

    fn first_flight(&mut self) -> Vec<&'static str> {
        self.send();
        let got = self.recv(Duration::from_millis(300));
        let kinds = got.iter().map(|d| kind(d)).collect();
        self.feed(&got);
        kinds
    }

    fn handshake(&mut self) -> bool {
        let deadline = Instant::now() + Duration::from_secs(4);
        while Instant::now() < deadline && self.conn.is_handshaking() {
            self.send();
            let got = self.recv(Duration::from_millis(20));
            self.feed(&got);
        }
        !self.conn.is_handshaking() && !self.conn.is_closed()
    }

    fn alpn(&self) -> Option<Vec<u8>> {
        self.conn.crypto_session().handshake_data().and_then(|d| {
            d.downcast::<alcyon_quic::quinn_proto::crypto::rustls::HandshakeData>()
                .ok()
                .and_then(|h| h.protocol)
        })
    }
}

#[test]
fn fused_handshake_completes_tls13_with_alpn_h3() {
    let alcyon = spawn_alcyon("    tune.alcyon.quic-transport fused\n", "");
    let mut c = Client::new(alcyon.quic);
    let first = c.first_flight();
    assert_eq!(
        first.first(),
        Some(&"Initial"),
        "expected Initial without quic-force-retry, got {first:?}"
    );
    assert!(c.handshake(), "TLS 1.3 handshake against FusedEndpoint failed");
    assert_eq!(c.alpn().as_deref(), Some(b"h3".as_slice()), "expected ALPN h3");
}

#[test]
fn fused_handshake_with_force_retry_completes_tls13_with_alpn_h3() {
    let alcyon = spawn_alcyon("    tune.alcyon.quic-transport fused\n", " quic-force-retry");
    let mut c = Client::new(alcyon.quic);
    let first = c.first_flight();
    assert_eq!(first, ["Retry"], "expected Retry on first Initial with quic-force-retry, got {first:?}");
    assert!(
        c.handshake(),
        "TLS 1.3 handshake against FusedEndpoint after Retry failed"
    );
    assert_eq!(c.alpn().as_deref(), Some(b"h3".as_slice()), "expected ALPN h3");
}
