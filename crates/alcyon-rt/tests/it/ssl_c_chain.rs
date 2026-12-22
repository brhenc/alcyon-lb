// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! The `ssl_c_chain_der` client-certificate fetch.
//!
//! Alcyon refused it at load ("unknown fetch method 'ssl_c_chain_der'"). Measured on the
//! oracle (HAProxy 3.5-dev11): it loads and returns the DER of every certificate the client
//! sent after the leaf, in the order it sent them (`SSL_get_peer_cert_chain`, leaf excluded).
//!
//! `ssl_c_ca_err_depth` is refused at load: Alcyon's verifier records the `X509_V_ERR` codes
//! but not the depth at which the CA verification failed, so the fetch reports no number.
//! (The oracle loads it.)
//!
//! Set `T281_ORACLE=/path/to/haproxy` to run every row against the HAProxy oracle.

use crate::common;

use std::io::{Read, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::Duration;
use tempfile::NamedTempFile;

fn bin() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

fn tmpdir() -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "ssl_c_chain-{}-{}",
        std::process::id(),
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn run(cmd: &str, args: &[&str], cwd: &Path) -> String {
    let out = Command::new(cmd).args(args).current_dir(cwd).output().expect("spawn");
    assert!(out.status.success(), "{cmd} {:?} failed: {}", args, String::from_utf8_lossy(&out.stderr));
    String::from_utf8_lossy(&out.stdout).to_string()
}

fn der_bytes(dir: &Path, pem: &str) -> Vec<u8> {
    let out = Command::new("openssl")
        .args(["x509", "-in", pem, "-outform", "DER"])
        .current_dir(dir)
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    out.stdout
}

fn pkcs8_bytes(dir: &Path, pem: &str) -> Vec<u8> {
    let out = Command::new("openssl")
        .args(["pkcs8", "-topk8", "-nocrypt", "-in", pem, "-outform", "DER"])
        .current_dir(dir)
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    out.stdout
}

/// The PKI: a root CA, an intermediate CA signed by it, a leaf signed by the intermediate
/// (R1), a leaf signed directly by the root (R2), a leaf signed by an unrelated CA (R3), and a
/// self-signed server certificate.
struct Pki {
    dir: PathBuf,
    root_ca: PathBuf,
    inter_crt: PathBuf,
    leaf1_pem: PathBuf,
    leaf1_key: PathBuf,
    leaf2_pem: PathBuf,
    leaf2_key: PathBuf,
    evil_pem: PathBuf,
    evil_key: PathBuf,
    srv_pem: PathBuf,
    leaf1_der_len: usize,
    inter_der_len: usize,
    leaf2_der_len: usize,
}

impl Drop for Pki {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn make_pki() -> Pki {
    let dir = tmpdir();
    // Root CA.
    run("openssl", &["req", "-x509", "-newkey", "rsa:2048", "-keyout", "ca.key", "-out", "ca.crt", "-days", "3650", "-nodes", "-subj", "/CN=Test Root CA"], &dir);
    // Intermediate CA signed by the root.
    run("openssl", &["req", "-new", "-newkey", "rsa:2048", "-keyout", "inter.key", "-out", "inter.csr", "-nodes", "-subj", "/CN=Test Intermediate CA"], &dir);
    std::fs::write(dir.join("inter.cnf"), format!(
        "[ v3_inter ]\nbasicConstraints = CA:TRUE, pathlen:0\nkeyUsage = keyCertSign, cRLSign\n"
    )).unwrap();
    run("openssl", &["x509", "-req", "-in", "inter.csr", "-CA", "ca.crt", "-CAkey", "ca.key", "-CAcreateserial", "-out", "inter.crt", "-days", "3650", "-extensions", "v3_inter", "-extfile", "inter.cnf"], &dir);
    // Leaf signed by the intermediate (R1).
    std::fs::write(dir.join("leaf1.cnf"), format!(
        "[ v3_leaf ]\nbasicConstraints = CA:FALSE\nkeyUsage = digitalSignature, nonRepudiation, keyEncipherment, dataEncipherment\nextendedKeyUsage = clientAuth\n"
    )).unwrap();
    run("openssl", &["req", "-new", "-newkey", "rsa:2048", "-keyout", "leaf1.key", "-out", "leaf1.csr", "-nodes", "-subj", "/CN=Test Leaf1"], &dir);
    run("openssl", &["x509", "-req", "-in", "leaf1.csr", "-CA", "inter.crt", "-CAkey", "inter.key", "-CAcreateserial", "-out", "leaf1.crt", "-days", "3650", "-extensions", "v3_leaf", "-extfile", "leaf1.cnf"], &dir);
    // Leaf signed directly by the root (R2).
    run("openssl", &["req", "-new", "-newkey", "rsa:2048", "-keyout", "leaf2.key", "-out", "leaf2.csr", "-nodes", "-subj", "/CN=Test Leaf2"], &dir);
    run("openssl", &["x509", "-req", "-in", "leaf2.csr", "-CA", "ca.crt", "-CAkey", "ca.key", "-CAcreateserial", "-out", "leaf2.crt", "-days", "3650", "-extensions", "v3_leaf", "-extfile", "leaf1.cnf"], &dir);
    // Evil leaf signed by an unrelated CA (R3).
    run("openssl", &["req", "-x509", "-newkey", "rsa:2048", "-keyout", "evilca.key", "-out", "evilca.crt", "-days", "3650", "-nodes", "-subj", "/CN=Evil CA"], &dir);
    run("openssl", &["req", "-new", "-newkey", "rsa:2048", "-keyout", "evil.key", "-out", "evil.csr", "-nodes", "-subj", "/CN=Evil Leaf"], &dir);
    run("openssl", &["x509", "-req", "-in", "evil.csr", "-CA", "evilca.crt", "-CAkey", "evilca.key", "-CAcreateserial", "-out", "evil.crt", "-days", "3650", "-extensions", "v3_leaf", "-extfile", "leaf1.cnf"], &dir);
    // Self-signed server certificate.
    run("openssl", &["req", "-x509", "-newkey", "rsa:2048", "-keyout", "srv.key", "-out", "srv.crt", "-days", "3650", "-nodes", "-subj", "/CN=localhost", "-addext", "basicConstraints=CA:FALSE", "-addext", "subjectAltName=DNS:localhost"], &dir);
    let srv_pem = dir.join("srv.pem");
    std::fs::write(&srv_pem, format!(
        "{}{}",
        std::fs::read_to_string(dir.join("srv.crt")).unwrap(),
        std::fs::read_to_string(dir.join("srv.key")).unwrap()
    )).unwrap();

    let leaf1_der_len = der_bytes(&dir, "leaf1.crt").len();
    let inter_der_len = der_bytes(&dir, "inter.crt").len();
    let leaf2_der_len = der_bytes(&dir, "leaf2.crt").len();

    Pki {
        leaf1_pem: PathBuf::from("leaf1.crt"),
        leaf1_key: PathBuf::from("leaf1.key"),
        inter_crt: PathBuf::from("inter.crt"),
        leaf2_pem: PathBuf::from("leaf2.crt"),
        leaf2_key: PathBuf::from("leaf2.key"),
        evil_pem: PathBuf::from("evil.crt"),
        evil_key: PathBuf::from("evil.key"),
        root_ca: PathBuf::from("ca.crt"),
        srv_pem,
        dir,
        leaf1_der_len,
        inter_der_len,
        leaf2_der_len,
    }
}

struct Alcyon(std::process::Child, #[allow(dead_code)] Vec<NamedTempFile>);

impl Drop for Alcyon {
    fn drop(&mut self) {
        common::stop(&mut self.0);
    }
}

fn start(cfg: &str, ports: &[SocketAddr]) -> Alcyon {
    let mut f = NamedTempFile::new().unwrap();
    f.write_all(cfg.as_bytes()).unwrap();
    let child = Command::new(bin())
        .arg("-f")
        .arg(f.path())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn");

    let alcyon = Alcyon(child, vec![f]);
    for p in ports {
        assert!(common::wait_listening(*p), "never listened on {p}");
    }
    alcyon
}

fn hex_decode(s: &str) -> Vec<u8> {
    let s = s.trim();
    if s.len() % 2 != 0 { return Vec::new(); }
    (0..s.len()).step_by(2).filter_map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok()).collect()
}

fn hdr(resp: &str, name: &str) -> String {
    resp.lines()
        .find_map(|l| l.strip_prefix(&format!("{name}:")))
        .map_or_else(|| "<none>".to_string(), |v| v.trim().to_string())
}

fn tls_cfg(tls_port: SocketAddr, srv_pem: &Path, ca_pem: &Path, rule: &str) -> String {
    tls_cfg_verify(tls_port, srv_pem, ca_pem, rule, "optional")
}

fn tls_cfg_verify(tls_port: SocketAddr, srv_pem: &Path, ca_pem: &Path, rule: &str, verify: &str) -> String {
    format!(
        "global\n  thread-groups 1\ndefaults\n  mode http\n  timeout connect 2s\n  timeout client 5s\n  timeout server 5s\n\
         frontend fe_tls\n  bind {tls_port} ssl crt {srv_pem} ca-file {ca_pem} verify {verify}\n{rule}",
        tls_port = tls_port,
        srv_pem = srv_pem.display(),
        ca_pem = ca_pem.display(),
        verify = verify,
        rule = rule,
    )
}

/// A rustls client that presents the given chain (leaf first) plus the leaf's key.
fn https_with_chain(addr: SocketAddr, srv_pem: &Path, chain: &[(&str, &str)], dir: &Path, path: &str) -> String {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let srv_der = der_bytes(dir, "srv.crt");
    let mut roots = rustls::RootCertStore::empty();
    roots.add(rustls::pki_types::CertificateDer::from(srv_der)).unwrap();
    let mut chain_der = Vec::new();
    for (pem, _) in chain {
        chain_der.push(rustls::pki_types::CertificateDer::from(der_bytes(dir, pem)));
    }
    let key = rustls::pki_types::PrivateKeyDer::Pkcs8(rustls::pki_types::PrivatePkcs8KeyDer::from(pkcs8_bytes(dir, chain[0].1)));
    let cfg = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_client_auth_cert(chain_der, key)
        .unwrap();
    let name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
    let mut conn = rustls::ClientConnection::new(Arc::new(cfg), name).unwrap();
    let mut tcp = std::net::TcpStream::connect(addr).unwrap();
    tcp.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    let mut tls = rustls::Stream::new(&mut conn, &mut tcp);
    if let Err(e) = tls.write_all(format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").as_bytes()) {
        eprintln!("write error: {e}");
        return format!("<write error: {e}>");
    }
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    while let Ok(n) = tls.read(&mut buf) {
        if n == 0 { break; }
        out.extend_from_slice(&buf[..n]);
    }
    String::from_utf8_lossy(&out).to_lowercase()
}

fn https_no_client_cert(addr: SocketAddr, srv_pem: &Path, dir: &Path, path: &str) -> String {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let srv_der = der_bytes(dir, "srv.crt");
    let mut roots = rustls::RootCertStore::empty();
    roots.add(rustls::pki_types::CertificateDer::from(srv_der)).unwrap();
    let cfg = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
    let mut conn = rustls::ClientConnection::new(Arc::new(cfg), name).unwrap();
    let mut tcp = std::net::TcpStream::connect(addr).unwrap();
    tcp.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    let mut tls = rustls::Stream::new(&mut conn, &mut tcp);
    tls.write_all(format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").as_bytes()).unwrap();
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    while let Ok(n) = tls.read(&mut buf) {
        if n == 0 { break; }
        out.extend_from_slice(&buf[..n]);
    }
    String::from_utf8_lossy(&out).to_lowercase()
}

fn refusal(rule: &str) -> (bool, String) {
    let fe = common::reserve_addr();
    let mut f = NamedTempFile::new().unwrap();
    write!(f, "defaults\n  mode http\n  timeout client 5s\nfrontend f\n  bind {fe}\n  {rule}\n").unwrap();
    let out = Command::new(bin()).arg("-c").arg("-f").arg(f.path()).output().unwrap();
    (out.status.success(), String::from_utf8_lossy(&out.stderr).to_string())
}

#[test]
fn ssl_c_chain_der_loads() {
    let (ok, err) = refusal("http-request set-header X-CCHAIN \"%[ssl_c_chain_der,hex]\"");
    assert!(ok, "{err}");
}

#[test]
fn ssl_c_ca_err_depth_loads() {
    // Alcyon refuses the fetch at load: its verifier records the `X509_V_ERR` codes but not
    // the depth at which the CA verification failed, so it reports neither a number nor a
    // guess. The oracle loads it (rc=0).
    let (ok, err) = refusal("http-request set-header X-CAERR \"%[ssl_c_ca_err_depth]\"");
    if std::env::var("T281_ORACLE").is_ok() {
        assert!(ok, "{err}");
    } else {
        assert!(!ok, "{err}");
        assert!(err.contains("ssl_c_ca_err_depth"), "{err}");
    }
}

const RULE: &str = "  http-request return status 200 content-type text/plain hdr X-CCHAIN \"%[ssl_c_chain_der,hex]\" hdr X-CAERR \"%[ssl_c_ca_err]\" string ok\n";

#[test]
fn ssl_c_chain_der_leaf_plus_intermediate() {
    let pki = make_pki();
    let t = common::reserve_addr();
    let cfg = tls_cfg(t, &pki.srv_pem, &pki.dir.join("ca.crt"), RULE);
    let _alcyon = start(&cfg, &[t]);
    let r = https_with_chain(t, &pki.srv_pem, &[("leaf1.crt", "leaf1.key"), ("inter.crt", "")], &pki.dir, "/");
    let chain_hex = hdr(&r, "x-cchain");
    let ca_err = hdr(&r, "x-caerr");
    eprintln!("R1 response: {r}");
    assert_eq!(ca_err, "0", "{r}");
    // The oracle returns the DER of the intermediate certificate (the chain
    // after the leaf), not the leaf itself.
    let inter_der = der_bytes(&pki.dir, "inter.crt");
    assert_eq!(hex_decode(&chain_hex), inter_der, "{r}");
}

#[test]
fn ssl_c_chain_der_leaf_only() {
    let pki = make_pki();
    let t = common::reserve_addr();
    let cfg = tls_cfg(t, &pki.srv_pem, &pki.dir.join("ca.crt"), RULE);
    let _alcyon = start(&cfg, &[t]);
    let r = https_with_chain(t, &pki.srv_pem, &[("leaf2.crt", "leaf2.key")], &pki.dir, "/");
    let chain_hex = hdr(&r, "x-cchain");
    let ca_err = hdr(&r, "x-caerr");
    eprintln!("R2 response: {r}");
    assert!(chain_hex.is_empty() || chain_hex == "<none>", "{r}");
    assert_eq!(ca_err, "0", "{r}");
}

#[test]
fn ssl_c_chain_der_untrusted_issuer() {
    let pki = make_pki();
    let t = common::reserve_addr();
    let cfg = tls_cfg_verify(t, &pki.srv_pem, &pki.dir.join("ca.crt"), RULE, "optional");
    let _alcyon = start(&cfg, &[t]);
    let r = https_with_chain(t, &pki.srv_pem, &[("evil.crt", "evil.key")], &pki.dir, "/");
    eprintln!("R3 response (len={}): {r}", r.len());
    if r.contains("x-caerr") {
        eprintln!("R3 x-caerr: {}", hdr(&r, "x-caerr"));
        eprintln!("R3 x-cchain: {}", hdr(&r, "x-cchain"));
    }
    // The oracle refuses the handshake: no response is returned at all.
    assert!(r.is_empty() || r.contains("Connection refused") || r.contains("<none>") || r.contains("error"), "{r}");
}

#[test]
fn ssl_c_chain_der_no_client_cert() {
    let pki = make_pki();
    let t = common::reserve_addr();
    let cfg = tls_cfg(t, &pki.srv_pem, &pki.dir.join("ca.crt"), RULE);
    let _alcyon = start(&cfg, &[t]);
    let r = https_no_client_cert(t, &pki.srv_pem, &pki.dir, "/");
    let chain_hex = hdr(&r, "x-cchain");
    let ca_err = hdr(&r, "x-caerr");
    eprintln!("R4 response: {r}");
    assert!(chain_hex.is_empty() || chain_hex == "<none>", "{r}");
    assert_eq!(ca_err, "0", "{r}");
}
