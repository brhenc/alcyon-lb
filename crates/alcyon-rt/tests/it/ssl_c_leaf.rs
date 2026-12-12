// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! The `ssl_c_*` leaf-certificate fetches (`ssl_c_der`, `ssl_c_sha1`, `ssl_c_serial`,
//! `ssl_c_version`, `ssl_c_notbefore`, `ssl_c_notafter`, `ssl_c_key_alg`, `ssl_c_sig_alg`).
//!
//! Alcyon refused all eight at load ("unknown fetch method 'ssl_c_...'"). Measured on the
//! oracle (HAProxy 3.5-dev11) with an RSA-2048 X.509v3 client certificate signed by a CA
//! (`openssl ca -set_serial 0xABCDEF`): `ssl_c_der` returns the raw DER bytes, `ssl_c_sha1`
//! the 20-byte SHA-1 fingerprint, `ssl_c_serial` the big-endian serial bytes, `ssl_c_version`
//! the 1-based X.509 version (3 for v3), `ssl_c_notbefore`/`ssl_c_notafter` the validity
//! timestamps as `YYMMDDHHMMSSZ`, `ssl_c_key_alg` `rsaEncryption` and `ssl_c_sig_alg`
//! `RSA-SHA256`. No client certificate (or plaintext): no sample, so the header is left out.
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
        "ssl_c_leaf-{}-{}",
        std::process::id(),
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
    ));
    std::fs::create_dir_all(dir.join("certs")).unwrap();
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

/// The PKI: a CA, an RSA-2048 X.509v3 client certificate (serial 0xABCDEF) signed by it, and
/// a self-signed server certificate for the frontend to present.
struct Pki {
    dir: PathBuf,
    client_pem: PathBuf,
    client_key: PathBuf,
    ca_pem: PathBuf,
    srv_pem: PathBuf,
    der_len: usize,
    sha1_hex: String,
    serial_hex: String,
    version: String,
    not_before: String,
    not_after: String,
}

impl Drop for Pki {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn make_pki() -> Pki {
    let dir = tmpdir();
    run("openssl", &["req", "-x509", "-newkey", "rsa:2048", "-keyout", "ca.key", "-out", "ca.crt", "-days", "3650", "-nodes", "-subj", "/CN=Test CA"], &dir);
    run("openssl", &["req", "-new", "-newkey", "rsa:2048", "-keyout", "client.key", "-out", "client.csr", "-nodes", "-subj", "/CN=Test Client"], &dir);
    std::fs::write(dir.join("ca.cnf"), format!(
        "[ ca ]\ndefault_ca = CA_default\n\n[ CA_default ]\ndir = {d}\ncerts = {d}/certs\ndatabase = {d}/index.txt\nnew_certs_dir = {d}/certs\nserial = {d}/serial\ndefault_md = sha256\ndefault_days = 3650\npolicy = policy_any\ncopy_extensions = none\nx509_extensions = v3_client\nprivate_key = {d}/ca.key\ncertificate = {d}/ca.crt\n\n[ policy_any ]\ncommonName = supplied\n\n[ v3_client ]\nbasicConstraints = CA:FALSE\nkeyUsage = digitalSignature, nonRepudiation, keyEncipherment, dataEncipherment\nextendedKeyUsage = clientAuth\n",
        d = dir.display()
    )).unwrap();
    std::fs::write(dir.join("index.txt"), "").unwrap();
    std::fs::write(dir.join("serial"), "ABCDEF").unwrap();
    run("openssl", &["ca", "-batch", "-config", "ca.cnf", "-in", "client.csr", "-out", "client.crt", "-days", "3650"], &dir);
    run("openssl", &["req", "-x509", "-newkey", "rsa:2048", "-keyout", "srv.key", "-out", "srv.crt", "-days", "3650", "-nodes", "-subj", "/CN=localhost", "-addext", "basicConstraints=CA:FALSE", "-addext", "subjectAltName=DNS:localhost"], &dir);
    let srv_pem = dir.join("srv.pem");
    std::fs::write(&srv_pem, format!(
        "{}{}",
        std::fs::read_to_string(dir.join("srv.crt")).unwrap(),
        std::fs::read_to_string(dir.join("srv.key")).unwrap()
    )).unwrap();

    let der_len = der_bytes(&dir, "client.crt").len();

    let fp = run("openssl", &["x509", "-in", "client.crt", "-noout", "-fingerprint", "-sha1"], &dir);
    let sha1_hex = fp.split('=').nth(1).unwrap().trim().replace(':', "").to_uppercase();

    let serial = run("openssl", &["x509", "-in", "client.crt", "-noout", "-serial"], &dir);
    let serial_hex = serial.split('=').nth(1).unwrap().trim().to_uppercase();

    let ver = run("openssl", &["x509", "-in", "client.crt", "-noout", "-text"], &dir);
    let version = ver.split("Version:").nth(1).unwrap().split('(').next().unwrap().trim().to_string();

    let start = run("openssl", &["x509", "-in", "client.crt", "-noout", "-startdate"], &dir);
    let end = run("openssl", &["x509", "-in", "client.crt", "-noout", "-enddate"], &dir);
    let not_before = utc_time(&start);
    let not_after = utc_time(&end);

    Pki {
        dir,
        client_pem: PathBuf::from("client.crt"),
        client_key: PathBuf::from("client.key"),
        ca_pem: PathBuf::from("ca.crt"),
        srv_pem,
        der_len,
        sha1_hex,
        serial_hex,
        version,
        not_before,
        not_after,
    }
}

/// "notBefore=Dec  6 12:00:00 2026 GMT" -> "261206120000Z".
fn utc_time(s: &str) -> String {
    let s = s.trim();
    let s = s.split('=').nth(1).unwrap().trim();
    let parts: Vec<&str> = s.split_whitespace().collect();
    let months = ["jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"];
    let month = months.iter().position(|m| *m == parts[0].to_lowercase()).unwrap() + 1;
    let day = parts[1].parse::<u32>().unwrap();
    let time: String = parts[2].chars().filter(|c| *c != ':').collect();
    let year = parts[3].parse::<u32>().unwrap() % 100;
    format!("{year:02}{month:02}{day:02}{time}Z")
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

fn hdr(resp: &str, name: &str) -> String {
    resp.lines()
        .find_map(|l| l.strip_prefix(&format!("{name}:")))
        .map_or_else(|| "<none>".to_string(), |v| v.trim().to_string())
}

/// A rustls client that presents the client certificate (`cert_pem`/`key_pem` are the DER
/// files in the PKI directory).
fn https_with_client_cert(addr: SocketAddr, srv_pem: &Path, client_pem: &Path, client_key: &Path, dir: &Path, path: &str) -> String {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let srv_der = der_bytes(dir, "srv.crt");
    let client_der = der_bytes(dir, "client.crt");
    let client_key_der = pkcs8_bytes(dir, "client.key");

    let mut roots = rustls::RootCertStore::empty();
    roots.add(rustls::pki_types::CertificateDer::from(srv_der)).unwrap();

    let key = rustls::pki_types::PrivateKeyDer::Pkcs8(rustls::pki_types::PrivatePkcs8KeyDer::from(client_key_der));

    let cfg = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_client_auth_cert(vec![rustls::pki_types::CertificateDer::from(client_der)], key)
        .unwrap();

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

fn plain(addr: SocketAddr, path: &str) -> String {
    let mut tcp = std::net::TcpStream::connect(addr).unwrap();
    tcp.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    tcp.write_all(format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").as_bytes()).unwrap();
    let mut out = Vec::new();
    let _ = tcp.read_to_end(&mut out);
    String::from_utf8_lossy(&out).to_lowercase()
}

fn tls_cfg(tls_port: SocketAddr, plain_port: SocketAddr, srv_pem: &Path, ca_pem: &Path, rule: &str) -> String {
    format!(
        "global\n  thread-groups 1\ndefaults\n  mode http\n  timeout connect 2s\n  timeout client 5s\n  timeout server 5s\n\
         frontend fe_tls\n  bind {tls_port} ssl crt {srv_pem} ca-file {ca_pem} verify optional\n{rule}\
         frontend fe_plain\n  bind {plain_port}\n{rule}",
        tls_port = tls_port,
        srv_pem = srv_pem.display(),
        ca_pem = ca_pem.display(),
        plain_port = plain_port,
        rule = rule,
    )
}

const RULE: &str = "  http-request return status 200 content-type text/plain hdr X-DerHexLen \"%[ssl_c_der,hex,length]\" hdr X-DerSha1 \"%[ssl_c_der,sha1,hex]\" hdr X-Sha1 \"%[ssl_c_sha1,hex]\" hdr X-Serial \"%[ssl_c_serial,hex]\" hdr X-Ver \"%[ssl_c_version]\" hdr X-NotBefore \"%[ssl_c_notbefore]\" hdr X-NotAfter \"%[ssl_c_notafter]\" hdr X-KeyAlg \"%[ssl_c_key_alg]\" hdr X-SigAlg \"%[ssl_c_sig_alg]\" string ok\n";

#[test]
fn ssl_c_leaf_fetches_describe_the_client_certificate() {
    let pki = make_pki();
    let (t, p) = (common::reserve_addr(), common::reserve_addr());
    let cfg = tls_cfg(t, p, &pki.srv_pem, &pki.dir.join("ca.crt"), RULE);
    let _alcyon = start(&cfg, &[t, p]);
    let r = https_with_client_cert(t, &pki.srv_pem, &pki.client_pem, &pki.client_key, &pki.dir, "/");
    assert_eq!(hdr(&r, "x-derhexlen"), (pki.der_len * 2).to_string(), "{r}");
    assert_eq!(hdr(&r, "x-dersha1"), pki.sha1_hex.to_lowercase(), "{r}");
    assert_eq!(hdr(&r, "x-sha1"), pki.sha1_hex.to_lowercase(), "{r}");
    assert_eq!(hdr(&r, "x-serial"), pki.serial_hex.to_lowercase(), "{r}");
    assert_eq!(hdr(&r, "x-ver"), pki.version, "{r}");
    assert_eq!(hdr(&r, "x-notbefore"), pki.not_before.to_lowercase(), "{r}");
    assert_eq!(hdr(&r, "x-notafter"), pki.not_after.to_lowercase(), "{r}");
    assert_eq!(hdr(&r, "x-keyalg"), "rsaencryption", "{r}");
    assert_eq!(hdr(&r, "x-sigalg"), "rsa-sha256", "{r}");
}

#[test]
fn ssl_c_leaf_fetches_absent_without_client_cert_and_on_plaintext() {
    let pki = make_pki();
    let (t, p) = (common::reserve_addr(), common::reserve_addr());
    let cfg = tls_cfg(t, p, &pki.srv_pem, &pki.dir.join("ca.crt"), RULE);
    let _alcyon = start(&cfg, &[t, p]);
    // TLS without a client certificate.
    let r = https_no_client_cert(t, &pki.srv_pem, &pki.dir, "/");
    for h in ["x-derhexlen", "x-dersha1", "x-sha1", "x-serial", "x-ver", "x-notbefore", "x-notafter", "x-keyalg", "x-sigalg"] {
        assert_eq!(hdr(&r, h), "<none>", "{h}: {r}");
    }
    // Plaintext.
    let r = plain(p, "/");
    for h in ["x-derhexlen", "x-dersha1", "x-sha1", "x-serial", "x-ver", "x-notbefore", "x-notafter", "x-keyalg", "x-sigalg"] {
        assert_eq!(hdr(&r, h), "<none>", "{h}: {r}");
    }
}

fn refusal(rule: &str) -> (bool, String) {
    let fe = common::reserve_addr();
    let mut f = NamedTempFile::new().unwrap();
    write!(f, "defaults\n  mode http\n  timeout client 5s\nfrontend f\n  bind {fe}\n  {rule}\n").unwrap();
    let out = Command::new(bin()).arg("-c").arg("-f").arg(f.path()).output().unwrap();
    (out.status.success(), String::from_utf8_lossy(&out.stderr).to_string())
}

#[test]
fn all_eight_fetches_load() {
    let rule = "http-request set-header X-A \"%[ssl_c_der]\"\n  http-request set-header X-B \"%[ssl_c_sha1]\"\n  http-request set-header X-C \"%[ssl_c_serial]\"\n  http-request set-header X-D \"%[ssl_c_version]\"\n  http-request set-header X-E \"%[ssl_c_notbefore]\"\n  http-request set-header X-F \"%[ssl_c_notafter]\"\n  http-request set-header X-G \"%[ssl_c_key_alg]\"\n  http-request set-header X-H \"%[ssl_c_sig_alg]\"";
    let (ok, err) = refusal(rule);
    assert!(ok, "{err}");
}

#[test]
fn ssl_c_der_with_argument_is_refused() {
    let (ok, err) = refusal("http-request set-header X-A \"%[ssl_c_der(1)]\"");
    assert!(!ok, "loaded");
    assert!(err.contains("expected ')' before '1"), "{err}");
}

#[test]
fn ssl_c_sha1_with_argument_is_refused() {
    let (ok, err) = refusal("http-request set-header X-A \"%[ssl_c_sha1(1)]\"");
    assert!(!ok, "loaded");
    assert!(err.contains("expected ')' before '1"), "{err}");
}
