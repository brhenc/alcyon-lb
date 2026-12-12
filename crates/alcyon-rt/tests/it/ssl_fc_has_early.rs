// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! The `ssl_fc_has_early` fetch (T281).
//!
//! On a frontend TLS connection it returns a boolean: `0` when no TLS 1.3 early data (0-RTT)
//! was received, `1` when early data was received; on a plaintext frontend connection it
//! yields no sample (absent in a header, false in an ACL). Alcyon/rustls does not enable
//! 0-RTT early data, so the boolean is always `0`; the row that matters is the plaintext one.
//!
//! Measured on HAProxy 3.5-dev11 (`T281_ORACLE=<haproxy>` runs this file against the oracle):
//!
//! * V1 (TLS, no 0-RTT): `x-early` is `0` and the `!{ ssl_fc_has_early }` ACL is true, so the
//!   first rule matches and `x-acl-false` is `1`;
//! * V2 (plaintext): `x-early` is absent (no sample);
//! * L1: `http-request set-header x-e "%[ssl_fc_has_early]"` is valid (exit 0);
//! * L2: `http-request set-header x-e "%[ssl_fc_has_early(1)]"` is refused (exit 1): the
//!   fetch takes no arguments.

use crate::common;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

use rustls::crypto::{ring, CryptoProvider};
use rustls::pki_types::{CertificateDer, IpAddr, ServerName};
use rustls::{ClientConfig, ClientConnection, RootCertStore, Stream};
use tempfile::NamedTempFile;

fn proxy_bin() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

/// A certificate for `localhost` and 127.0.0.1 (ECDSA, as rcgen makes it): the combined PEM
/// in a temp file, and the DER for the client to trust.
fn cert() -> (NamedTempFile, CertificateDer<'static>) {
    let mut params = rcgen::CertificateParams::new(vec!["localhost".to_string()]).unwrap();
    params.subject_alt_names.push(rcgen::SanType::IpAddress(std::net::IpAddr::from([127, 0, 0, 1])));
    let key = rcgen::KeyPair::generate().unwrap();
    let c = params.self_signed(&key).unwrap();
    let mut f = NamedTempFile::new().unwrap();
    f.write_all(format!("{}{}", c.pem(), key.serialize_pem()).as_bytes()).unwrap();
    (f, c.der().clone())
}

fn start(cfg: &str, files: Vec<NamedTempFile>, ports: &[SocketAddr]) -> (std::process::Child, Vec<NamedTempFile>) {
    let _ = ring::default_provider().install_default();
    let mut f = NamedTempFile::new().unwrap();
    f.write_all(cfg.as_bytes()).unwrap();
    let child = Command::new(proxy_bin())
        .arg("-f")
        .arg(f.path())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn proxy");
    let mut files = files;
    files.push(f);
    for p in ports {
        assert!(common::wait_listening(*p), "proxy never listened on {p}");
    }
    (child, files)
}

fn https(addr: SocketAddr, cert: &CertificateDer<'static>, path: &str) -> String {
    let provider = Arc::new(CryptoProvider { cipher_suites: vec![suite("TLS13_CHACHA20_POLY1305_SHA256")], ..ring::default_provider() });
    let mut roots = RootCertStore::empty();
    roots.add(cert.clone()).unwrap();
    let cfg = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let name = ServerName::try_from("localhost").unwrap();
    let mut conn = ClientConnection::new(Arc::new(cfg), name).unwrap();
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

fn suite(name: &str) -> rustls::SupportedCipherSuite {
    let all = ring::default_provider().cipher_suites;
    all.into_iter()
        .find(|s| format!("{:?}", s.suite()) == name)
        .unwrap_or_else(|| panic!("no suite {name}"))
}

fn plain(addr: SocketAddr, path: &str) -> String {
    let mut tcp = TcpStream::connect(addr).unwrap();
    tcp.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    tcp.write_all(format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").as_bytes()).unwrap();
    let mut out = Vec::new();
    let _ = tcp.read_to_end(&mut out);
    String::from_utf8_lossy(&out).to_lowercase()
}

/// The value of header `name` in a response, or `<none>` when the header is absent.
fn hdr(resp: &str, name: &str) -> String {
    resp.lines()
        .find_map(|l| l.strip_prefix(&format!("{name}:")))
        .map_or_else(|| "<none>".to_string(), |v| v.trim().to_string())
}

fn cfg(tls_addr: SocketAddr, plain_addr: SocketAddr, crt: &Path) -> String {
    format!(
        "global\n  nbthread 1\n\ndefaults\n  mode http\n  timeout connect 1s\n  timeout client 1s\n  timeout server 1s\n\n\
         frontend fe_tls\n  bind {tls_addr} ssl crt {}\n\
         http-request return status 200 hdr x-early \"%[ssl_fc_has_early]\" hdr x-acl-false 1 if !{{ ssl_fc_has_early }}\n\
         http-request return status 200 hdr x-early \"%[ssl_fc_has_early]\"\n\n\
         frontend fe_plain\n  bind {plain_addr}\n\
         http-request return status 200 hdr x-early \"%[ssl_fc_has_early]\"\n",
        crt.display()
    )
}

#[test]
fn v1_tls_no_early_data() {
    let (crt, der) = cert();
    let (tls, plain_addr) = (common::reserve_addr(), common::reserve_addr());
    let cfg = cfg(tls, plain_addr, crt.path());
    let (mut child, _files) = start(&cfg, vec![crt], &[tls, plain_addr]);
    let r = https(tls, &der, "/");
    common::stop(&mut child);
    assert!(r.starts_with("http/1.1 200"), "{r}");
    assert_eq!(hdr(&r, "x-early"), "0", "{r}");
    assert_eq!(hdr(&r, "x-acl-false"), "1", "{r}");
}

#[test]
fn v2_plaintext_no_sample() {
    let (crt, _der) = cert();
    let (tls, plain_addr) = (common::reserve_addr(), common::reserve_addr());
    let cfg = cfg(tls, plain_addr, crt.path());
    let (mut child, _files) = start(&cfg, vec![crt], &[tls, plain_addr]);
    let r = plain(plain_addr, "/");
    common::stop(&mut child);
    assert!(r.starts_with("http/1.1 200"), "{r}");
    assert_eq!(hdr(&r, "x-early"), "<none>", "{r}");
}

/// Runs `<bin> -c -f` with the given rule; returns the exit code and the combined output.
fn config_check(rule: &str) -> (Option<i32>, String) {
    let dir = tempfile::TempDir::new().expect("tmpdir");
    let crt = dir.path().join("crt.pem");
    // The config does not need a real certificate for a load check; a dummy PEM is not
    // parsed by `-c`... it is: HAProxy parses the crt at load. Use a real one.
    let (crt_file, _der) = cert();
    std::fs::copy(crt_file.path(), &crt).expect("copy cert");
    let cfg_path = dir.path().join("cfg");
    std::fs::write(
        &cfg_path,
        format!(
            "global\n  nbthread 1\n\ndefaults\n  mode http\n  timeout connect 1s\n  timeout client 1s\n  timeout server 1s\n\n\
             frontend fe_tls\n  bind 127.0.0.1:1 ssl crt {}\n  {}\n",
            crt.display(),
            rule
        ),
    )
    .expect("write cfg");
    let out = Command::new(proxy_bin())
        .arg("-c")
        .arg("-f")
        .arg(&cfg_path)
        .output()
        .expect("proxy -c");
    let combined = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    let _ = crt_file;
    (out.status.code(), combined)
}

#[test]
fn l1_set_header_is_valid() {
    let (rc, out) = config_check("http-request set-header x-e \"%[ssl_fc_has_early]\"");
    assert_eq!(rc, Some(0), "{out}");
}

#[test]
fn l2_argument_is_refused() {
    let (rc, out) = config_check("http-request set-header x-e \"%[ssl_fc_has_early(1)]\"");
    assert_eq!(rc, Some(1), "{out}");
}
