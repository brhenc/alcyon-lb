// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! `ssl_fc_has_crt` and `ssl_fc_has_sni` (T-ssl-fc-has), measured on `HAProxy` 3.5-dev11
//! (2026-12-06) with a frontend binding TLS with `verify optional` and a client that may
//! present a certificate and/or send an SNI:
//!
//! * TLS + client cert + SNI: `x-hascrt: 1`, `x-hassni: 1`;
//! * TLS + client cert + no SNI: `x-hascrt: 1`, `x-hassni: 0`;
//! * TLS + no client cert + SNI: `x-hascrt: 0`, `x-hassni: 1`;
//! * TLS + no client cert + no SNI: `x-hascrt: 0`, `x-hassni: 0`;
//! * plaintext: `x-hascrt` absent (no sample), `x-hassni: 0`;
//! * `ssl_fc_has_crt(1)` / `ssl_fc_has_sni(1)` are refused at load: `expected ')' before '1`.
//!
//! Set `T281_ORACLE=/path/to/haproxy` to run the same rows against the oracle.

use crate::common;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::Duration;
use tempfile::NamedTempFile;

use rustls::crypto::ring;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, IpAddr, ServerName};
use rustls::{ClientConfig, ClientConnection, RootCertStore, Stream};

fn bin() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

fn cert() -> (NamedTempFile, CertificateDer<'static>) {
    let _ = ring::default_provider().install_default();
    let mut params = rcgen::CertificateParams::new(vec!["localhost".to_string()]).unwrap();
    params.subject_alt_names.push(rcgen::SanType::IpAddress(std::net::IpAddr::from([127, 0, 0, 1])));
    let key = rcgen::KeyPair::generate().unwrap();
    let c = params.self_signed(&key).unwrap();
    let mut f = NamedTempFile::new().unwrap();
    f.write_all(format!("{}{}", c.pem(), key.serialize_pem()).as_bytes()).unwrap();
    (f, c.der().clone())
}

struct Ca {
    cert: rcgen::Certificate,
    key: rcgen::KeyPair,
}

fn make_ca() -> Ca {
    let _ = ring::default_provider().install_default();
    let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let key = rcgen::KeyPair::generate().unwrap();
    Ca { cert: params.self_signed(&key).unwrap(), key }
}

/// A client certificate signed by `ca`, as PEM for the `ca-file` and DER + key for the client.
fn client_cert(ca: &Ca) -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
    let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    params.distinguished_name.push(rcgen::DnType::CommonName, "client");
    params.extended_key_usages.push(rcgen::ExtendedKeyUsagePurpose::ClientAuth);
    let key = rcgen::KeyPair::generate().unwrap();
    let cert = params.signed_by(&key, &ca.cert, &ca.key).unwrap();
    (
        cert.der().clone(),
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
    )
}

fn ca_pem(ca: &Ca) -> String {
    ca.cert.pem()
}

struct Proxy {
    child: std::process::Child,
    _files: Vec<NamedTempFile>,
    stderr: std::path::PathBuf,
}

impl Drop for Proxy {
    fn drop(&mut self) {
        common::stop(&mut self.child);
    }
}

impl Proxy {
    fn stderr_text(&self) -> String {
        std::fs::read_to_string(&self.stderr).unwrap_or_default()
    }
}

fn start(cfg: &str, files: Vec<NamedTempFile>, ports: &[SocketAddr]) -> Proxy {
    let _ = ring::default_provider().install_default();
    let mut f = NamedTempFile::new().unwrap();
    f.write_all(cfg.as_bytes()).unwrap();
    let mut err = NamedTempFile::new().unwrap();
    let child = Command::new(bin())
        .arg("-f")
        .arg(f.path())
        .stdout(Stdio::null())
        .stderr(Stdio::from(err.as_file().try_clone().unwrap()))
        .spawn()
        .expect("spawn proxy");
    let mut files = files;
    files.push(f);
    let proxy = Proxy { child, _files: files, stderr: err.path().to_path_buf() };
    for p in ports {
        assert!(common::wait_listening(*p), "proxy never listened on {p}: {}", proxy.stderr_text());
    }
    proxy
}

fn config(tls: SocketAddr, plain: SocketAddr, srv_pem: &std::path::Path, ca_pem: &std::path::Path) -> String {
    format!(
        "global\ndefaults\n  mode http\n  timeout connect 5s\n  timeout client 5s\n  timeout server 5s\n\
         frontend fe_tls\n  bind {tls} ssl crt {} ca-file {} verify optional\n\
         \x20 http-request return status 200 content-type text/plain hdr X-HasCrt %[ssl_fc_has_crt] hdr X-HasSni %[ssl_fc_has_sni] string ok\n\
         frontend fe_plain\n  bind {plain}\n\
         \x20 http-request return status 200 content-type text/plain hdr X-HasCrt %[ssl_fc_has_crt] hdr X-HasSni %[ssl_fc_has_sni] string ok\n",
        srv_pem.display(),
        ca_pem.display()
    )
}

/// One GET over TLS with the SNI of `localhost` (or the address itself, no SNI), offering a
/// client certificate when `client` is `Some`. The response, lowercased.
fn https(
    addr: SocketAddr,
    server_cert: &CertificateDer<'static>,
    client: Option<(CertificateDer<'static>, PrivateKeyDer<'static>)>,
    sni: bool,
) -> String {
    let provider = Arc::new(ring::default_provider());
    let mut roots = RootCertStore::empty();
    roots.add(server_cert.clone()).unwrap();
    let builder = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots);
    let cfg = match client {
        Some((cert, key)) => builder.with_client_auth_cert(vec![cert], key).unwrap(),
        None => builder.with_no_client_auth(),
    };
    let name = if sni { ServerName::try_from("localhost").unwrap() } else { ServerName::IpAddress(IpAddr::try_from(addr.ip()).unwrap()) };
    let mut conn = ClientConnection::new(Arc::new(cfg), name).unwrap();
    let mut tcp = TcpStream::connect(addr).unwrap();
    tcp.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    let mut tls = Stream::new(&mut conn, &mut tcp);
    tls.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").unwrap();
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

fn plain(addr: SocketAddr) -> String {
    let mut tcp = TcpStream::connect(addr).unwrap();
    tcp.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    tcp.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").unwrap();
    let mut out = Vec::new();
    let _ = tcp.read_to_end(&mut out);
    String::from_utf8_lossy(&out).to_lowercase()
}

fn hdr(resp: &str, name: &str) -> String {
    resp.lines()
        .find_map(|l| l.strip_prefix(&format!("{name}:")))
        .map_or_else(|| "<none>".to_string(), |v| v.trim().to_string())
}

struct Fixture {
    tls: SocketAddr,
    plain: SocketAddr,
    srv: NamedTempFile,
    ca: NamedTempFile,
    server_der: CertificateDer<'static>,
    client: Option<(CertificateDer<'static>, PrivateKeyDer<'static>)>,
}

fn fixture(with_client_cert: bool) -> Fixture {
    let (srv, server_der) = cert();
    let ca = make_ca();
    let mut ca_f = NamedTempFile::new().unwrap();
    ca_f.write_all(ca_pem(&ca).as_bytes()).unwrap();
    let client = with_client_cert.then(|| client_cert(&ca));
    Fixture {
        tls: common::reserve_addr(),
        plain: common::reserve_addr(),
        srv,
        ca: ca_f,
        server_der,
        client,
    }
}

fn run(f: Fixture, sni: bool) -> String {
    let cfg = config(f.tls, f.plain, f.srv.path(), f.ca.path());
    let _proxy = start(&cfg, vec![f.srv, f.ca], &[f.tls, f.plain]);
    https(f.tls, &f.server_der, f.client, sni)
}

#[test]
fn v1_tls_with_client_cert_and_sni() {
    let f = fixture(true);
    let r = run(f, true);
    assert_eq!(hdr(&r, "x-hascrt"), "1", "{r}");
    assert_eq!(hdr(&r, "x-hassni"), "1", "{r}");
}

#[test]
fn v2_tls_with_client_cert_and_no_sni() {
    let f = fixture(true);
    let r = run(f, false);
    assert_eq!(hdr(&r, "x-hascrt"), "1", "{r}");
    assert_eq!(hdr(&r, "x-hassni"), "0", "{r}");
}

#[test]
fn v3_tls_with_no_client_cert_and_sni() {
    let f = fixture(false);
    let r = run(f, true);
    assert_eq!(hdr(&r, "x-hascrt"), "0", "{r}");
    assert_eq!(hdr(&r, "x-hassni"), "1", "{r}");
}

#[test]
fn v4_tls_with_no_client_cert_and_no_sni() {
    let f = fixture(false);
    let r = run(f, false);
    assert_eq!(hdr(&r, "x-hascrt"), "0", "{r}");
    assert_eq!(hdr(&r, "x-hassni"), "0", "{r}");
}

#[test]
fn v5_plaintext_has_no_crt_sample_and_zero_sni() {
    let f = fixture(false);
    let cfg = config(f.tls, f.plain, f.srv.path(), f.ca.path());
    let _proxy = start(&cfg, vec![f.srv, f.ca], &[f.tls, f.plain]);
    let r = plain(f.plain);
    assert_eq!(hdr(&r, "x-hascrt"), "<none>", "{r}");
    assert_eq!(hdr(&r, "x-hassni"), "0", "{r}");
}

fn load_check(rule: &str) -> (Option<i32>, String) {
    let addr = common::reserve_addr();
    let mut f = NamedTempFile::new().unwrap();
    write!(f, "defaults\n  mode http\n  timeout client 5s\nfrontend f\n  bind {addr}\n  {rule}\n").unwrap();
    let out = Command::new(bin()).arg("-c").arg("-f").arg(f.path()).output().unwrap();
    (out.status.code(), String::from_utf8_lossy(&out.stderr).to_string())
}

#[test]
fn l1_both_fetches_load() {
    let (code, err) = load_check("http-request return status 200 content-type text/plain hdr X-A %[ssl_fc_has_crt] hdr X-B %[ssl_fc_has_sni] string ok");
    assert_eq!(code, Some(0), "{err}");
}

#[test]
fn l2_has_crt_refuses_an_argument() {
    let (code, err) = load_check("http-request return status 200 content-type text/plain hdr X-A %[ssl_fc_has_crt(1)] string ok");
    assert_ne!(code, Some(0), "{err}");
    assert!(err.contains("expected ')' before '1"), "{err}");
}

#[test]
fn l3_has_sni_refuses_an_argument() {
    let (code, err) = load_check("http-request return status 200 content-type text/plain hdr X-B %[ssl_fc_has_sni(1)] string ok");
    assert_ne!(code, Some(0), "{err}");
    assert!(err.contains("expected ')' before '1"), "{err}");
}
