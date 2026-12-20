// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! `ssl_fc_curve`, `ssl_fc_use_keysize` and `ssl_fc_alg_keysize` (T281): the negotiated
//! key-exchange group name and the symmetric cipher key size in bits of the frontend TLS
//! connection.
//!
//! Measured on `HAProxy` 3.5-dev11 (`/var/tmp/qwen-next-eval/oracle/haproxy`) on 2026-12-06:
//! TLS 1.2 with `ECDHE-RSA-AES128-GCM-SHA256` (X25519): `x-fccurve: x25519`, `x-fcusekey: 128`,
//! `x-fcalgkey: 128`; TLS 1.3 with AES-256-GCM: `x-fccurve` non-empty, `x-fcusekey: 256`,
//! `x-fcalgkey: 256`; on a plain bind all three yield no sample. Load checks: all three load
//! with zero arguments; `%[ssl_fc_curve(1)]` and `%[ssl_fc_use_keysize(1)]` are refused with
//! `expected ')' before '1'`.
//!
//! Set `T281_ORACLE=/path/to/haproxy` to run these tests against the `HAProxy` oracle.

use crate::common;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::Duration;
use tempfile::NamedTempFile;

use rustls::crypto::{ring, CryptoProvider};
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, ClientConnection, RootCertStore, Stream, SupportedCipherSuite};

fn bin() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

/// An RSA certificate for `localhost` (the pinned TLS 1.2 cipher is `ECDHE-RSA-...`), as one
/// PEM file with the key in it (`crt` reads cert and key together).
fn rsa_cert() -> NamedTempFile {
    let mut cert = NamedTempFile::new().unwrap();
    let mut key = NamedTempFile::new().unwrap();
    let out = Command::new("openssl")
        .args([
            "req", "-x509", "-newkey", "rsa:2048", "-nodes",
            "-addext", "basicConstraints=CA:FALSE",
            "-addext", "subjectAltName=DNS:localhost",
            "-keyout", &key.path().display().to_string(),
            "-out", &cert.path().display().to_string(),
            "-days", "1", "-subj", "/CN=localhost",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .expect("openssl req");
    assert!(out.status.success(), "openssl req failed");
    let mut combined = NamedTempFile::new().unwrap();
    combined.write_all(&std::fs::read(cert.path()).unwrap()).unwrap();
    combined.write_all(&std::fs::read(key.path()).unwrap()).unwrap();
    combined
}

/// The DER form of that PEM, for the client's trust store.
fn der_of(pem: &std::path::Path) -> CertificateDer<'static> {
    let mut der = NamedTempFile::new().unwrap();
    let out = Command::new("openssl")
        .args(["x509", "-in", &pem.display().to_string(), "-outform", "der", "-out", &der.path().display().to_string()])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .expect("openssl x509");
    assert!(out.status.success(), "openssl x509 failed");
    CertificateDer::from(std::fs::read(der.path()).unwrap())
}

struct Proc(Child);

impl Drop for Proc {
    fn drop(&mut self) {
        common::stop(&mut self.0);
    }
}

fn start(cfg: &str, listening: &[SocketAddr], files: Vec<NamedTempFile>) -> Proc {
    let mut f = NamedTempFile::new().unwrap();
    f.write_all(cfg.as_bytes()).unwrap();
    let child = Command::new(bin())
        .arg("-f")
        .arg(f.path())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn proxy");
    let p = Proc(child);
    for a in listening {
        assert!(common::wait_listening(*a), "proxy never listened on {a}");
    }
    // Keep the config and cert files alive for the life of the proxy.
    std::mem::forget(f);
    for f in files {
        std::mem::forget(f);
    }
    p
}

fn suite(name: &str) -> SupportedCipherSuite {
    ring::default_provider()
        .cipher_suites
        .into_iter()
        .find(|s| format!("{:?}", s.suite()) == name)
        .unwrap_or_else(|| panic!("no suite {name}"))
}

/// One GET over TLS offering only `suite`, at the given protocol version(s). The response, lowercased.
fn https(addr: SocketAddr, cert: &CertificateDer<'static>, suite: SupportedCipherSuite, versions: &[&'static rustls::SupportedProtocolVersion], path: &str) -> String {
    let provider = Arc::new(CryptoProvider { cipher_suites: vec![suite], ..ring::default_provider() });
    let mut roots = RootCertStore::empty();
    roots.add(cert.clone()).unwrap();
    let cfg = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(versions)
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let mut conn = ClientConnection::new(Arc::new(cfg), ServerName::try_from("localhost").unwrap()).unwrap();
    let mut tcp = TcpStream::connect(addr).unwrap();
    tcp.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    let mut tls = Stream::new(&mut conn, &mut tcp);
    tls.write_all(format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").as_bytes()).unwrap();
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    while let Ok(n) = tls.read(&mut buf) {
        if n == 0 {
            break;
        }
        out.extend_from_slice(&buf[..n]);
    }
    String::from_utf8_lossy(&out).to_lowercase()
}

fn plain(addr: SocketAddr, path: &str) -> String {
    let mut tcp = TcpStream::connect(addr).unwrap();
    tcp.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    tcp.write_all(format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").as_bytes()).unwrap();
    let mut out = Vec::new();
    let _ = tcp.read_to_end(&mut out);
    String::from_utf8_lossy(&out).to_lowercase()
}

fn header(resp: &str, name: &str) -> Option<String> {
    resp.split("\r\n").find_map(|l| {
        let (k, v) = l.split_once(':')?;
        k.eq_ignore_ascii_case(name).then(|| v.trim().to_string())
    })
}

const FRONT_RULE: &str = "  http-request return status 200 content-type text/plain hdr x-fccurve \"%[ssl_fc_curve]\" hdr x-fcusekey \"%[ssl_fc_use_keysize]\" hdr x-fcalgkey \"%[ssl_fc_alg_keysize]\" string ok\n";

fn cfg(fe_tls: SocketAddr, fe_plain: SocketAddr, crt: &std::path::Path) -> String {
    format!(
        "global\ndefaults\n  mode http\n  timeout connect 5s\n  timeout client 5s\n  timeout server 5s\n\
         frontend fe_tls\n  bind {fe_tls} ssl crt {}\n{FRONT_RULE}\
         frontend fe_plain\n  bind {fe_plain}\n{FRONT_RULE}",
        crt.display()
    )
}

#[test]
fn tls12_frontend_answers_curve_and_keysize() {
    let cert = rsa_cert();
    let der = der_of(cert.path());
    let (fe_tls, fe_plain) = (common::reserve_addr(), common::reserve_addr());
    let _proxy = start(&cfg(fe_tls, fe_plain, cert.path()), &[fe_tls, fe_plain], vec![cert]);
    let r = https(fe_tls, &der, suite("TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"), &[&rustls::version::TLS12], "/");
    assert!(r.starts_with("http/1.1 200") || r.starts_with("http/1.0 200"), "{r}");
    assert_eq!(header(&r, "x-fccurve").as_deref(), Some("x25519"), "{r}");
    assert_eq!(header(&r, "x-fcusekey").as_deref(), Some("128"), "{r}");
    assert_eq!(header(&r, "x-fcalgkey").as_deref(), Some("128"), "{r}");
}

#[test]
fn tls13_frontend_answers_keysize() {
    let cert = rsa_cert();
    let der = der_of(cert.path());
    let (fe_tls, fe_plain) = (common::reserve_addr(), common::reserve_addr());
    let _proxy = start(&cfg(fe_tls, fe_plain, cert.path()), &[fe_tls, fe_plain], vec![cert]);
    let r = https(fe_tls, &der, suite("TLS13_AES_256_GCM_SHA384"), &[&rustls::version::TLS13], "/");
    assert!(r.starts_with("http/1.1 200") || r.starts_with("http/1.0 200"), "{r}");
    let curve = header(&r, "x-fccurve").unwrap_or_default();
    assert!(!curve.is_empty(), "{r}");
    assert_eq!(header(&r, "x-fcusekey").as_deref(), Some("256"), "{r}");
    assert_eq!(header(&r, "x-fcalgkey").as_deref(), Some("256"), "{r}");
}

#[test]
fn plain_frontend_yields_no_sample() {
    let cert = rsa_cert();
    let (fe_tls, fe_plain) = (common::reserve_addr(), common::reserve_addr());
    let _proxy = start(&cfg(fe_tls, fe_plain, cert.path()), &[fe_tls, fe_plain], vec![cert]);
    let r = plain(fe_plain, "/");
    assert!(r.starts_with("http/1.1 200") || r.starts_with("http/1.0 200"), "{r}");
    assert_eq!(header(&r, "x-fccurve").as_deref(), None, "{r}");
    assert_eq!(header(&r, "x-fcusekey").as_deref(), None, "{r}");
    assert_eq!(header(&r, "x-fcalgkey").as_deref(), None, "{r}");
}

fn check(rule: &str) -> (Option<i32>, String) {
    let mut f = NamedTempFile::new().unwrap();
    write!(f, "defaults\n  mode http\n  timeout client 5s\n  timeout server 5s\n  timeout connect 5s\n\
              frontend fe\n  bind 127.0.0.1:1\n  {rule}\n  default_backend be\n\
              backend be\n  server s1 127.0.0.1:1\n").unwrap();
    let out = Command::new(bin()).arg("-c").arg("-f").arg(f.path()).output().unwrap();
    (out.status.code(), format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr)))
}

#[test]
fn the_three_fetches_load_with_zero_arguments() {
    for rule in [
        "http-request set-header X-A %[ssl_fc_curve]",
        "http-request set-header X-A %[ssl_fc_use_keysize]",
        "http-request set-header X-A %[ssl_fc_alg_keysize]",
    ] {
        let (code, err) = check(rule);
        assert_eq!(code, Some(0), "{rule} refused: {err}");
    }
}

#[test]
fn arguments_are_refused() {
    for rule in [
        "http-request set-header X-A %[ssl_fc_curve(1)]",
        "http-request set-header X-A %[ssl_fc_use_keysize(1)]",
    ] {
        let (code, err) = check(rule);
        assert_ne!(code, Some(0), "{rule} loaded");
        assert!(err.contains("expected ')' before '1"), "{err}");
    }
}
