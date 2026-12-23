// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! `do-ocsp-request` live behaviour (C0385), measured on HAProxy 3.6-dev1:
//! a TLS frontend whose client presents no certificate, with
//! `http-request do-ocsp-request status-var txn.ocsp_status reason-var txn.ocsp_reason`,
//! logs `st=inapplicable rs=0`: no client certificate means there is nothing to check.
//!
//! Set `T281_ORACLE=/path/to/haproxy` to run against the HAProxy oracle.

use crate::common;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

fn bin() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

struct Proc(Child);

impl Drop for Proc {
    fn drop(&mut self) {
        common::stop(&mut self.0);
    }
}

#[derive(Debug)]
struct Any;

impl rustls::client::danger::ServerCertVerifier for Any {
    fn verify_server_cert(
        &self,
        _: &rustls::pki_types::CertificateDer<'_>,
        _: &[rustls::pki_types::CertificateDer<'_>],
        _: &rustls::pki_types::ServerName<'_>,
        _: &[u8],
        _: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &rustls::pki_types::CertificateDer<'_>,
        _: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _: &[u8],
        _: &rustls::pki_types::CertificateDer<'_>,
        _: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// A self-signed EC certificate (no OCSP responder URI in it), written to `dir`.
fn cert(dir: &tempfile::TempDir, name: &str) -> String {
    let mut params = rcgen::CertificateParams::new(vec![name.to_string()]).expect("params");
    let mut dn = rcgen::DistinguishedName::new();
    dn.push(rcgen::DnType::CommonName, name);
    params.distinguished_name = dn;
    let key_pair = rcgen::KeyPair::generate().expect("key");
    let cert = params.self_signed(&key_pair).expect("cert");
    let path = dir.path().join(format!("{name}.pem"));
    std::fs::write(&path, format!("{}{}", cert.pem(), key_pair.serialize_pem())).expect("write pem");
    path.display().to_string()
}

/// Answers one HTTP request with a bare 200.
fn http_server(mut stream: TcpStream) {
    let mut buf = [0u8; 4096];
    let _ = stream.read(&mut buf);
    let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
}

fn fake(handler: fn(TcpStream)) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(s) = stream else { break };
            thread::spawn(move || handler(s));
        }
    });
    addr
}

/// One TLS GET with no client certificate; returns the response head.
fn get(addr: SocketAddr) -> String {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let mut cfg = rustls::ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(Any))
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let name = rustls::pki_types::ServerName::try_from("127.0.0.1").unwrap();
    let mut conn = rustls::ClientConnection::new(Arc::new(cfg), name).expect("client");
    let mut tcp = TcpStream::connect(addr).expect("connect");
    tcp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let mut tls = rustls::Stream::new(&mut conn, &mut tcp);
    tls.write_all(b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n").expect("write");
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    while let Ok(n) = tls.read(&mut buf) {
        if n == 0 {
            break;
        }
        out.extend_from_slice(&buf[..n]);
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[test]
fn do_ocsp_request_without_a_client_certificate_is_inapplicable() {
    let dir = tempfile::TempDir::new().expect("tmp");
    let crt = cert(&dir, "x.test");
    let syslog = UdpSocket::bind("127.0.0.1:0").expect("udp");
    syslog.set_read_timeout(Some(Duration::from_millis(200))).ok();
    let front = common::reserve_addr();
    let be = fake(http_server);
    let cfg = format!(
        "defaults\n  mode http\n  log 127.0.0.1:{} local0\n  option httplog\n  \
         timeout connect 1s\n  timeout client 2s\n  timeout server 2s\n\
         frontend f\n  bind {front} ssl crt {crt}\n  \
         http-request do-ocsp-request status-var txn.ocsp_status reason-var txn.ocsp_reason\n  \
         log-format \"st=%[var(txn.ocsp_status)] rs=%[var(txn.ocsp_reason)] %ci\"\n  default_backend b\n\
         backend b\n  server s {be}\n",
        syslog.local_addr().unwrap().port()
    );
    let path = dir.path().join("alcyon.cfg");
    std::fs::write(&path, &cfg).expect("write cfg");
    let child = Command::new(bin())
        .arg("-f")
        .arg(&path)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn binary");
    let _proc = Proc(child);
    assert!(common::wait_listening(front), "binary never listened on {front}");

    let resp = get(front);
    assert!(resp.contains("200"), "expected a 200 from the backend, got: {resp:?}");

    let deadline = Instant::now() + Duration::from_secs(5);
    let mut buf = [0u8; 2048];
    while Instant::now() < deadline {
        if let Ok((n, _)) = syslog.recv_from(&mut buf) {
            let line = String::from_utf8_lossy(&buf[..n]).into_owned();
            if line.contains("st=") {
                assert!(
                    line.contains("st=inapplicable rs=0"),
                    "expected `st=inapplicable rs=0` in the log line:\n{line}"
                );
                return;
            }
        }
    }
    panic!("no log line with st= within 5s for:\n{cfg}");
}

/// Alcyon does not ask the responder, so a rule on `revoked` never matches: it says so at load.
#[test]
fn a_status_that_is_never_asked_for_is_warned_about() {
    let rule = "do-ocsp-request status-var txn.st";
    for (rule, warned) in [
        (format!("http-request {rule}"), true),
        (format!("tcp-request inspect-delay 1s\n  tcp-request content {rule}"), true),
        ("http-request set-var(txn.st) str(unknown)".to_string(), false),
    ] {
        for section in ["frontend", "listen", "backend"] {
            let bind = if section == "backend" { "" } else { "  bind 127.0.0.1:1\n" };
            let listener = "frontend other\n  bind 127.0.0.1:2\n"; // HAProxy's -c exits 2 without one
            let mut f = tempfile::NamedTempFile::new().unwrap();
            write!(f, "defaults\n  mode http\n  timeout connect 1s\n  timeout client 2s\n  timeout server 2s\n{listener}{section} p\n{bind}  {rule}\n").unwrap();
            let out = Command::new(bin()).arg("-c").arg("-f").arg(f.path()).output().unwrap();
            let text = String::from_utf8_lossy(&out.stderr);
            assert_eq!(out.status.code(), Some(0), "{section}, {rule}: {text}");
            let warned = warned && std::env::var_os("T281_ORACLE").is_none();
            assert_eq!(text.matches("'do-ocsp-request' does not contact the OCSP responder").count(), usize::from(warned), "{section}, {rule}: {text}");
        }
    }
}
