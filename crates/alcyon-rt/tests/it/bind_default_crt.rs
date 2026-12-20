// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! `bind ... ssl default-crt <file>` (T281).
//!
//! HAProxy loads `default-crt <file>` as a fallback certificate: the first `crt` or
//! `default-crt` encountered on the `bind` line is the fallback when SNI does not match or is
//! absent. Measured on the oracle (3.5-dev11):
//!
//! * V1: `bind ... ssl default-crt <fallback.pem> crt <alpha.pem>`, client SNI `alpha.example`
//!   -> body `alpha.example`
//! * V2: same config, client SNI `other.example` -> body `fallback.example`
//! * V3: same config, no SNI -> body `fallback.example`
//! * V4: reversed order `bind ... ssl crt <alpha.pem> default-crt <fallback.pem>`, client SNI
//!   `other.example` -> body `alpha.example` (both certs are ECDSA; the tie is broken by
//!   insertion order, so the first `crt` wins)
//! * L1: `bind ... ssl default-crt <fallback.pem> crt <alpha.pem>` -> `-c -f` rc=0
//! * L2: `bind ... ssl default-crt` (missing filename) -> `-c -f` rc=1
//!
//! Set `T281_ORACLE=/path/to/haproxy` to run every row against the HAProxy oracle.

use crate::common;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};
use tempfile::{NamedTempFile, TempDir};

fn bin() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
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
        rustls::crypto::ring::default_provider().signature_verification_algorithms.supported_schemes()
    }
}

/// A self-signed EC cert with CN and SAN `name`, written to `dir`; returns its path.
fn cert(dir: &TempDir, name: &str) -> String {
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

struct Alcyon(Child, NamedTempFile);

impl Drop for Alcyon {
    fn drop(&mut self) {
        let _ = Command::new("kill").arg("-USR1").arg(self.0.id().to_string()).status();
        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline {
            if matches!(self.0.try_wait(), Ok(Some(_))) {
                return;
            }
            thread::sleep(Duration::from_millis(20));
        }
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn start(bind: &str) -> Alcyon {
    let mut f = NamedTempFile::new().expect("tmp");
    let cfg = format!(
        "defaults\n  mode http\n  timeout connect 1s\n  timeout client 2s\n  timeout server 2s\n\
         frontend f\n  bind {bind}\n  http-request return status 200 content-type text/plain lf-string \"%[ssl_f_s_dn(cn)]\"\n"
    );
    f.write_all(cfg.as_bytes()).unwrap();
    let child = Command::new(bin())
        .arg("-f")
        .arg(f.path())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn");
    let alcyon = Alcyon(child, f);
    let addr: SocketAddr = bind.split_whitespace().next().unwrap().parse().unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if TcpStream::connect(addr).is_ok() {
            break;
        }
        assert!(Instant::now() < deadline, "binary never started listening on {addr}");
        thread::sleep(Duration::from_millis(20));
    }
    alcyon
}

/// Send one GET with `sni` (`None` for no SNI) and return the response body.
fn get(addr: SocketAddr, sni: Option<&str>) -> String {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let mut cfg = rustls::ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(Any))
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let name = match sni {
        Some(s) => rustls::pki_types::ServerName::try_from(s.to_string()).unwrap(),
        // An IP name is never sent as SNI.
        None => rustls::pki_types::ServerName::try_from("127.0.0.1").unwrap(),
    };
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

fn body_of(resp: &str) -> String {
    let mut body = resp.split("\r\n\r\n").nth(1).unwrap_or("").to_string();
    if let Some(pos) = body.find("\r\n\r\n") {
        body = body[pos + 4..].to_string();
    }
    body.trim().to_string()
}

#[test]
fn v1_matching_sni_selects_crt() {
    let dir = TempDir::new().unwrap();
    let alpha = cert(&dir, "alpha.example");
    let fallback = cert(&dir, "fallback.example");
    let addr = common::reserve_addr();
    let _alcyon = start(&format!("{addr} ssl default-crt {fallback} crt {alpha}"));
    let resp = get(addr, Some("alpha.example"));
    assert!(resp.starts_with("HTTP/1.1 200"), "must serve, got {resp:?}");
    assert_eq!(body_of(&resp), "alpha.example", "matching SNI must serve the crt cert");
}

#[test]
fn v2_unmatched_sni_falls_back_to_default_crt() {
    let dir = TempDir::new().unwrap();
    let alpha = cert(&dir, "alpha.example");
    let fallback = cert(&dir, "fallback.example");
    let addr = common::reserve_addr();
    let _alcyon = start(&format!("{addr} ssl default-crt {fallback} crt {alpha}"));
    let resp = get(addr, Some("other.example"));
    assert!(resp.starts_with("HTTP/1.1 200"), "must serve, got {resp:?}");
    assert_eq!(body_of(&resp), "fallback.example", "unmatched SNI must serve the default-crt cert");
}

#[test]
fn v3_absent_sni_falls_back_to_default_crt() {
    let dir = TempDir::new().unwrap();
    let alpha = cert(&dir, "alpha.example");
    let fallback = cert(&dir, "fallback.example");
    let addr = common::reserve_addr();
    let _alcyon = start(&format!("{addr} ssl default-crt {fallback} crt {alpha}"));
    let resp = get(addr, None);
    assert!(resp.starts_with("HTTP/1.1 200"), "must serve, got {resp:?}");
    assert_eq!(body_of(&resp), "fallback.example", "absent SNI must serve the default-crt cert");
}

#[test]
fn v4_reversed_order_first_crt_stays_default() {
    let dir = TempDir::new().unwrap();
    let alpha = cert(&dir, "alpha.example");
    let fallback = cert(&dir, "fallback.example");
    let addr = common::reserve_addr();
    let _alcyon = start(&format!("{addr} ssl crt {alpha} default-crt {fallback}"));
    let resp = get(addr, Some("other.example"));
    assert!(resp.starts_with("HTTP/1.1 200"), "must serve, got {resp:?}");
    // Both certificates are ECDSA: the tie is broken by insertion order, so the first
    // `crt` wins (the oracle serves alpha.example here).
    assert_eq!(body_of(&resp), "alpha.example", "first-loaded certificate must win the tie");
}

#[test]
fn l1_default_crt_load_check_passes() {
    let dir = TempDir::new().unwrap();
    let alpha = cert(&dir, "alpha.example");
    let fallback = cert(&dir, "fallback.example");
    let addr = common::reserve_addr();
    let mut f = NamedTempFile::new().unwrap();
    write!(
        f,
        "defaults\n  mode http\n  timeout connect 1s\n  timeout client 2s\n  timeout server 2s\n\
         frontend f\n  bind {addr} ssl default-crt {fallback} crt {alpha}\n  http-request return status 200\n"
    )
    .unwrap();
    let out = Command::new(bin()).arg("-c").arg("-f").arg(f.path()).output().unwrap();
    assert!(out.status.success(), "L1 must be valid: {}", String::from_utf8_lossy(&out.stderr));
}

#[test]
fn l2_default_crt_missing_filename_refused() {
    let addr = common::reserve_addr();
    let mut f = NamedTempFile::new().unwrap();
    write!(
        f,
        "defaults\n  mode http\n  timeout connect 1s\n  timeout client 2s\n  timeout server 2s\n\
         frontend f\n  bind {addr} ssl default-crt\n  http-request return status 200\n"
    )
    .unwrap();
    let out = Command::new(bin()).arg("-c").arg("-f").arg(f.path()).output().unwrap();
    assert!(!out.status.success(), "L2 must be refused");
}
