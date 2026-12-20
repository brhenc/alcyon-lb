// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! The `ssl_c_r_dn` fetch (client certificate root CA subject DN), measured on `HAProxy`
//! 3.5-dev11.
//!
//! Test PKI (generated with rcgen): Root CA `/C=US/O=RootOrg/CN=TestRootCA` signs Intermediate
//! CA `/C=US/O=InterOrg/CN=TestInterCA`, which signs client `cli1` (`CN=alice`, sent with
//! `cli1.crt + inter.crt` chain); Root CA directly signs client `cli2` (`CN=bob`). `ca.crt`
//! contains `root.crt + inter.crt`.
//!
//! | #  | connection | oracle |
//! |----|------------|--------|
//! | V1 | TLS with 3-tier `cli1` chain (`root -> inter -> alice`) | `x-rdn: /C=US/O=RootOrg/CN=TestRootCA`, `x-rdn-cn: TestRootCA`, `x-rdn-rfc: CN=TestRootCA,O=RootOrg,C=US`, `x-idn-cn: TestInterCA` |
//! | V2 | TLS with 2-tier `cli2` (`root -> bob`) | `x-rdn: /C=US/O=RootOrg/CN=TestRootCA`, `x-rdn-cn: TestRootCA`, `x-rdn-rfc: CN=TestRootCA,O=RootOrg,C=US` |
//! | V3 | TLS with no client certificate | `x-rdn` header absent |
//! | V4 | Plaintext HTTP | `x-rdn` header absent |
//!
//! Load checks (`<bin> -c -f`):
//! | #  | rule | oracle |
//! |----|------|--------|
//! | L1 | `%[ssl_c_r_dn(,0,rfc2253)]` | valid (exit 0) |
//! | L2 | `%[ssl_c_r_dn(,0,bogus)]` | refused: `only rfc2253 or a blank value are currently supported` |
//! | L3 | `%[ssl_c_r_dn(cn,notanint)]` | refused: `failed to parse 'notanint' as type 'integer'` |
//! | L4 | `%[ssl_c_r_dn(cn,1,rfc2253,extra)]` | refused: `expected ')' before ',extra` |
//!
//! Set `T281_ORACLE=/path/to/haproxy` to run these tests against `HAProxy`: it passes all.

use crate::common;

use std::fs::File;
use tempfile::NamedTempFile;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

fn bin() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

/// The PKI: root CA, intermediate CA, two clients (cli1 signed by inter, cli2 by root),
/// the server certificate, and the combined `ca.crt`.
struct Pki {
    dir: tempfile::TempDir,
    server_pem: PathBuf,
    ca_crt: PathBuf,
    cli1_crt: PathBuf,
    cli1_key: PathBuf,
    cli2_crt: PathBuf,
    cli2_key: PathBuf,
    inter_pem: PathBuf,
}

fn dn(parts: &[(rcgen::DnType, &str)]) -> rcgen::DistinguishedName {
    let mut d = rcgen::DistinguishedName::new();
    for (t, v) in parts {
        d.push(t.clone(), *v);
    }
    d
}

fn make_pki() -> Pki {
    let dir = tempfile::tempdir().expect("tempdir");
    let root_key = rcgen::KeyPair::generate().unwrap();
    let mut root_params = rcgen::CertificateParams::new(vec!["localhost".to_string()]).unwrap();
    root_params.distinguished_name = dn(&[
        (rcgen::DnType::CountryName, "US"),
        (rcgen::DnType::OrganizationName, "RootOrg"),
        (rcgen::DnType::CommonName, "TestRootCA"),
    ]);
    root_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    root_params.key_usages = vec![rcgen::KeyUsagePurpose::KeyCertSign, rcgen::KeyUsagePurpose::CrlSign];
    let root = root_params.self_signed(&root_key).unwrap();

    let inter_key = rcgen::KeyPair::generate().unwrap();
    let mut inter_params = rcgen::CertificateParams::new(vec!["localhost".to_string()]).unwrap();
    inter_params.distinguished_name = dn(&[
        (rcgen::DnType::CountryName, "US"),
        (rcgen::DnType::OrganizationName, "InterOrg"),
        (rcgen::DnType::CommonName, "TestInterCA"),
    ]);
    inter_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    inter_params.key_usages = vec![rcgen::KeyUsagePurpose::KeyCertSign, rcgen::KeyUsagePurpose::CrlSign];
    let inter = inter_params.signed_by(&inter_key, &root, &root_key).unwrap();

    let cli1_key = rcgen::KeyPair::generate().unwrap();
    let mut cli1_params = rcgen::CertificateParams::new(vec!["localhost".to_string()]).unwrap();
    cli1_params.distinguished_name = dn(&[(rcgen::DnType::CommonName, "alice")]);
    cli1_params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ClientAuth];
    let cli1 = cli1_params.signed_by(&cli1_key, &inter, &inter_key).unwrap();

    let cli2_key = rcgen::KeyPair::generate().unwrap();
    let mut cli2_params = rcgen::CertificateParams::new(vec!["localhost".to_string()]).unwrap();
    cli2_params.distinguished_name = dn(&[(rcgen::DnType::CommonName, "bob")]);
    cli2_params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ClientAuth];
    let cli2 = cli2_params.signed_by(&cli2_key, &root, &root_key).unwrap();

    let server_key = rcgen::KeyPair::generate().unwrap();
    let mut server_params = rcgen::CertificateParams::new(vec!["localhost".to_string()]).unwrap();
    server_params.subject_alt_names = vec![rcgen::SanType::IpAddress(std::net::IpAddr::from([127, 0, 0, 1]))];
    server_params.distinguished_name = dn(&[(rcgen::DnType::CommonName, "localhost")]);
    let server = server_params.self_signed(&server_key).unwrap();

    let p = dir.path();
    let root_pem = p.join("root.pem");
    let inter_pem = p.join("inter.pem");
    let cli1_crt = p.join("cli1.crt");
    let cli1_key_f = p.join("cli1.key");
    let cli2_crt = p.join("cli2.crt");
    let cli2_key_f = p.join("cli2.key");
    let server_pem = p.join("server.pem");
    let ca_crt = p.join("ca.crt");

    std::fs::write(&root_pem, root.pem()).unwrap();
    std::fs::write(&inter_pem, inter.pem()).unwrap();
    std::fs::write(&cli1_crt, cli1.pem()).unwrap();
    std::fs::write(&cli1_key_f, cli1_key.serialize_pem()).unwrap();
    std::fs::write(&cli2_crt, cli2.pem()).unwrap();
    std::fs::write(&cli2_key_f, cli2_key.serialize_pem()).unwrap();
    std::fs::write(&server_pem, format!("{}{}", server.pem(), server_key.serialize_pem())).unwrap();
    std::fs::write(&ca_crt, format!("{}{}", root.pem(), inter.pem())).unwrap();

    Pki {
        dir,
        server_pem,
        ca_crt,
        cli1_crt,
        cli1_key: cli1_key_f,
        cli2_crt,
        cli2_key: cli2_key_f,
        inter_pem,
    }
}

struct Proxy {
    child: Child,
    addr: SocketAddr,
    _cfg: tempfile::NamedTempFile,
    stderr: tempfile::NamedTempFile,
}

impl Proxy {
    fn stderr_text(&self) -> String {
        std::fs::read_to_string(self.stderr.path()).unwrap_or_default()
    }
}

impl Drop for Proxy {
    fn drop(&mut self) {
        common::stop(&mut self.child);
    }
}

fn start(pki: &Pki, plain: bool) -> Proxy {
    let addr = common::reserve_addr();
    let cfg = tempfile::NamedTempFile::new().expect("tmp");
    let bind = if plain {
        format!("bind {}\n", addr)
    } else {
        format!(
            "bind {} ssl crt {} ca-file {} verify optional\n",
            addr,
            pki.server_pem.display(),
            pki.ca_crt.display()
        )
    };
    std::fs::write(
        cfg.path(),
        format!(
            "global\n  thread-groups 1\ndefaults\n  mode http\n  timeout connect 2s\n  timeout client 2s\n  timeout server 2s\n\
             frontend fe_tls\n  {bind}  \
             http-request return status 200 content-type text/plain hdr X-RDN %[ssl_c_r_dn] hdr X-RDN-CN %[ssl_c_r_dn(cn)] hdr X-RDN-RFC %[ssl_c_r_dn(,0,rfc2253)] string ok\n"
        ),
    )
    .expect("write config");
    let err_file = NamedTempFile::new().expect("stderr temp file");
    let mut child = Command::new(bin())
        .arg("-f")
        .arg(cfg.path())
        .stdout(Stdio::null())
        .stderr(std::fs::File::from(err_file.reopen().unwrap()))
        .spawn()
        .expect("spawn proxy");
    if !common::wait_listening(addr) {
        let err = std::fs::read_to_string(err_file.path()).unwrap_or_default();
        panic!("proxy never listened on {addr} (stderr: {err})");
    }
    let stderr = err_file;
    Proxy { child, addr, _cfg: cfg, stderr }
}

/// Runs `openssl s_client` with `-cert`/`-key`/`-cert_chain` when given, and returns the
/// combined stdout+stderr.
fn s_client(addr: SocketAddr, cert: Option<(&Path, &Path, Option<&Path>)>) -> String {
    let mut cmd = Command::new("openssl");
    cmd.arg("s_client").arg("-connect").arg(addr.to_string()).arg("-ign_eof");
    if let Some((crt, key, chain)) = cert {
        cmd.arg("-cert").arg(crt).arg("-key").arg(key);
        if let Some(ch) = chain {
            cmd.arg("-cert_chain").arg(ch);
        }
    }
    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn openssl s_client");
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    }
    let out = child.wait_with_output().expect("wait openssl s_client");
    let mut combined = String::from_utf8_lossy(&out.stdout).into_owned();
    combined.push_str(&String::from_utf8_lossy(&out.stderr));
    combined
}

fn header_value(output: &str, name: &str) -> Option<String> {
    let prefix = format!("{}:", name.to_ascii_lowercase());
    for line in output.lines() {
        let trimmed = line.trim_end_matches('\r');
        let lower = trimmed.to_ascii_lowercase();
        if let Some(rest) = lower.strip_prefix(&prefix) {
            return Some(rest.trim().to_string());
        }
    }
    None
}

#[test]
fn v1_three_tier_chain_returns_root_ca_dn() {
    let pki = make_pki();
    let proxy = start(&pki, false);
    let out = s_client(proxy.addr, Some((&pki.cli1_crt, &pki.cli1_key, Some(&pki.inter_pem))));
    assert!(out.contains("HTTP/1.1 200 OK"), "no 200: {out}");
    assert_eq!(header_value(&out, "x-rdn").as_deref(), Some("/c=us/o=rootorg/cn=testrootca"), "{out}\nstderr: {}", proxy.stderr_text());
    assert_eq!(header_value(&out, "x-rdn-cn").as_deref(), Some("testrootca"), "{out}");
    assert_eq!(header_value(&out, "x-rdn-rfc").as_deref(), Some("cn=testrootca,o=rootorg,c=us"), "{out}");
}

#[test]
fn v5_chain_including_root_returns_root_ca_dn() {
    let pki = make_pki();
    let root_pem = pki.dir.path().join("root.pem");
    let chain = pki.dir.path().join("chain.pem");
    std::fs::write(&chain, format!("{}{}", std::fs::read_to_string(&pki.inter_pem).unwrap(), std::fs::read_to_string(&root_pem).unwrap())).unwrap();
    let proxy = start(&pki, false);
    let out = s_client(proxy.addr, Some((&pki.cli1_crt, &pki.cli1_key, Some(&chain))));
    assert!(out.contains("HTTP/1.1 200 OK"), "no 200: {out}");
    assert_eq!(header_value(&out, "x-rdn").as_deref(), Some("/c=us/o=rootorg/cn=testrootca"), "{out}
stderr: {}", proxy.stderr_text());
    assert_eq!(header_value(&out, "x-rdn-cn").as_deref(), Some("testrootca"), "{out}");
}

#[test]
fn v2_two_tier_chain_returns_root_ca_dn() {
    let pki = make_pki();
    let proxy = start(&pki, false);
    let out = s_client(proxy.addr, Some((&pki.cli2_crt, &pki.cli2_key, None)));
    assert!(out.contains("HTTP/1.1 200 OK"), "no 200: {out}");
    assert_eq!(header_value(&out, "x-rdn").as_deref(), Some("/c=us/o=rootorg/cn=testrootca"), "{out}\nstderr: {}", proxy.stderr_text());
    assert_eq!(header_value(&out, "x-rdn-cn").as_deref(), Some("testrootca"), "{out}");
    assert_eq!(header_value(&out, "x-rdn-rfc").as_deref(), Some("cn=testrootca,o=rootorg,c=us"), "{out}");
}

#[test]
fn v3_no_client_cert_no_sample() {
    let pki = make_pki();
    let proxy = start(&pki, false);
    let out = s_client(proxy.addr, None);
    assert!(out.contains("HTTP/1.1 200 OK"), "no 200: {out}");
    assert_eq!(header_value(&out, "x-rdn"), None, "{out}");
}

#[test]
fn v4_plaintext_no_sample() {
    let pki = make_pki();
    let proxy = start(&pki, true);
    let mut c = TcpStream::connect(proxy.addr).expect("connect");
    c.set_read_timeout(Some(Duration::from_secs(5))).expect("read timeout");
    c.set_write_timeout(Some(Duration::from_secs(5))).expect("write timeout");
    c.write_all(b"GET / HTTP/1.1
Host: localhost
Connection: close

").expect("write");
    let mut buf = Vec::new();
    let mut b = [0u8; 8192];
    loop {
        match c.read(&mut b) {
            Ok(0) => break,
            Ok(n) => buf.extend_from_slice(&b[..n]),
            Err(_) => break,
        }
    }
    let out = String::from_utf8_lossy(&buf).into_owned();
    assert!(out.contains("HTTP/1.1 200 OK"), "no 200: {out}");
    assert_eq!(header_value(&out, "x-rdn"), None, "{out}");
}

fn load_check(expr: &str) -> (i32, String) {
    let cfg = tempfile::NamedTempFile::new().expect("tmp");
    std::fs::write(
        cfg.path(),
        format!(
            "global\n  thread-groups 1\ndefaults\n  mode http\n  timeout client 1s\n  timeout server 1s\n  timeout connect 1s\n\
             frontend f\n  bind 127.0.0.1:46199\n  http-request return status 200 content-type text/plain hdr X-V %[{expr}] string ok\n"
        ),
    )
    .expect("write cfg");
    let out = Command::new(bin())
        .arg("-c")
        .arg("-f")
        .arg(cfg.path())
        .output()
        .expect("run -c -f");
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    (out.status.code().unwrap_or(-1), text)
}

#[test]
fn l1_load_check_rfc2253_ok() {
    let (code, _text) = load_check("ssl_c_r_dn(,0,rfc2253)");
    assert_eq!(code, 0, "load must succeed");
}

#[test]
fn l2_load_check_bogus_format_refused() {
    let (code, text) = load_check("ssl_c_r_dn(,0,bogus)");
    assert_ne!(code, 0, "load must refuse: {text}");
    assert!(text.contains("only rfc2253 or a blank value are currently supported"), "{text}");
}

#[test]
fn l3_load_check_bad_int_refused() {
    let (code, text) = load_check("ssl_c_r_dn(cn,notanint)");
    assert_ne!(code, 0, "load must refuse: {text}");
    assert!(text.contains("failed to parse 'notanint' as type 'integer'"), "{text}");
}

#[test]
fn l4_load_check_extra_arg_refused() {
    let (code, text) = load_check("ssl_c_r_dn(cn,1,rfc2253,extra)");
    assert_ne!(code, 0, "load must refuse: {text}");
    assert!(text.contains("expected ')' before ',extra"), "{text}");
}
