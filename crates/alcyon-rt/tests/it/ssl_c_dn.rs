// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! `ssl_c_s_dn` and `ssl_c_i_dn`: the subject and issuer DN of the client certificate the
//! peer presented (`smp_fetch_ssl_x_s_dn`/`smp_fetch_ssl_x_i_dn`, `src/ssl_sample.c`).
//!
//! Measured on `HAProxy` 3.5-dev11 (`/var/tmp/qwen-next-eval/oracle/haproxy`) on 2026-12-06
//! with a CA `/C=US/O=CliCAOrg/CN=CliTestCA` signing a client cert `/C=US/O=CliOrg/CN=alice.example`:
//!
//! * TLS with the client cert: `x-csdn` `/C=US/O=CliOrg/CN=alice.example`, `x-csdn-cn`
//!   `alice.example`, `x-csdn-rfc` `CN=alice.example,O=CliOrg,C=US`;
//! * TLS with the client cert: `x-cidn` `/C=US/O=CliCAOrg/CN=CliTestCA`, `x-cidn-cn`
//!   `CliTestCA`;
//! * TLS with no client certificate: `x-csdn` and `x-cidn` absent;
//! * plaintext: `x-csdn` and `x-cidn` absent;
//! * load checks: `%[ssl_c_s_dn(,0,rfc2253)]` and `%[ssl_c_i_dn(cn)]` load;
//!   `%[ssl_c_s_dn(,0,bogus)]` is refused ("only rfc2253 or a blank value are currently
//!   supported"); `%[ssl_c_i_dn(cn,1,rfc2253,extra)]` is refused ("expected ')' before
//!   ',extra").
//!
//! Set `T281_ORACLE=/path/to/haproxy` to run these tests against `HAProxy`.

use crate::common;

use std::io::{Read, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

fn bin() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

struct Pki {
    dir: PathBuf,
    ca_crt: PathBuf,
    client_pem: PathBuf,
    srv_pem: PathBuf,
}

/// The CA and the client certificate the rows are measured with, plus a self-signed server
/// certificate for the bind.
fn make_pki(dir: &Path) -> Pki {
    use rcgen::{BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair};

    let mut ca_p = CertificateParams::new(Vec::<String>::new()).expect("ca params");
    ca_p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_p.distinguished_name = rcgen::DistinguishedName::new();
    ca_p.distinguished_name.push(DnType::CountryName, "US");
    ca_p.distinguished_name.push(DnType::OrganizationName, "CliCAOrg");
    ca_p.distinguished_name.push(DnType::CommonName, "CliTestCA");
    let ca_k = KeyPair::generate().expect("ca key");
    let ca_c = ca_p.self_signed(&ca_k).expect("ca cert");
    let ca_crt = dir.join("ca.crt");
    std::fs::write(&ca_crt, ca_c.pem()).expect("write ca");

    let mut leaf_p = CertificateParams::new(Vec::<String>::new()).expect("leaf params");
    leaf_p.distinguished_name = rcgen::DistinguishedName::new();
    leaf_p.distinguished_name.push(DnType::CountryName, "US");
    leaf_p.distinguished_name.push(DnType::OrganizationName, "CliOrg");
    leaf_p.distinguished_name.push(DnType::CommonName, "alice.example");
    leaf_p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    let leaf_k = KeyPair::generate().expect("leaf key");
    let leaf_c = leaf_p.signed_by(&leaf_k, &ca_c, &ca_k).expect("leaf cert");
    let client_pem = dir.join("client.pem");
    std::fs::write(&client_pem, format!("{}{}", leaf_c.pem(), leaf_k.serialize_pem())).expect("write client");

    let srv = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).expect("srv cert");
    let srv_pem = dir.join("srv.pem");
    std::fs::write(&srv_pem, format!("{}{}", srv.cert.pem(), srv.key_pair.serialize_pem())).expect("write srv");

    Pki { dir: dir.to_path_buf(), ca_crt, client_pem, srv_pem }
}

struct Daemon {
    child: Child,
    _dir: PathBuf,
}

impl Drop for Daemon {
    fn drop(&mut self) {
        common::stop(&mut self.child);
        let _ = std::fs::remove_dir_all(&self._dir);
    }
}

fn start(cfg: &str, dir: &Path) -> Daemon {
    let cfg_path = dir.join("proxy.cfg");
    std::fs::write(&cfg_path, cfg).expect("write cfg");
    let child = Command::new(bin())
        .arg("-f")
        .arg(&cfg_path)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn proxy");
    Daemon { child, _dir: dir.to_path_buf() }
}

/// One GET over TLS with the optional client certificate, returning combined stdout+stderr.
fn s_client(addr: SocketAddr, cert: Option<&Path>) -> String {
    let mut cmd = Command::new("openssl");
    cmd.arg("s_client").arg("-connect").arg(addr.to_string()).arg("-ign_eof");
    if let Some(c) = cert {
        cmd.arg("-cert").arg(c).arg("-key").arg(c);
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

/// The value of header `name` in s_client output, or `<none>` when absent.
fn hdr(out: &str, name: &str) -> String {
    let prefix = format!("{}:", name.to_ascii_lowercase());
    for line in out.lines() {
        let trimmed = line.trim_end_matches('\r');
        let lower = trimmed.to_ascii_lowercase();
        if lower.starts_with(&prefix) {
            return trimmed[prefix.len()..].trim().to_string();
        }
    }
    "<none>".to_string()
}

fn plain_get(addr: SocketAddr) -> String {
    use std::io::Read;
    let mut tcp = std::net::TcpStream::connect(addr).expect("connect");
    tcp.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    tcp.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").unwrap();
    let mut out = Vec::new();
    let _ = tcp.read_to_end(&mut out);
    String::from_utf8_lossy(&out).into_owned()
}

fn pki_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("alcyon-ssl-c-dn-{}-{}-{}", tag, std::process::id(), common::reserve_port()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("mkdir");
    dir
}

fn tls_cfg(fe_tls: SocketAddr, fe_plain: SocketAddr, pki: &Pki) -> String {
    format!(
        "global\n  nbthread 1\ndefaults\n  mode http\n  timeout connect 5s\n  timeout client 5s\n  timeout server 5s\n\
         frontend fe_tls\n  bind {fe_tls} ssl crt {} ca-file {} verify optional\n\
         \x20 http-request return status 200 content-type text/plain hdr X-CSDN %[ssl_c_s_dn] hdr X-CSDN-CN %[ssl_c_s_dn(cn)] hdr X-CSDN-RFC %[ssl_c_s_dn(,0,rfc2253)] hdr X-CIDN %[ssl_c_i_dn] hdr X-CIDN-CN %[ssl_c_i_dn(cn)] string ok\n\
         frontend fe_plain\n  bind {fe_plain}\n\
         \x20 http-request return status 200 content-type text/plain hdr X-CSDN %[ssl_c_s_dn] hdr X-CIDN %[ssl_c_i_dn] string ok\n",
        pki.srv_pem.display(),
        pki.ca_crt.display(),
    )
}


#[test]
fn v1_subject_dn_of_the_client_certificate() {
    let dir = pki_dir("v1");
    let pki = make_pki(&dir);
    let fe_tls = common::reserve_addr();
    let fe_plain = common::reserve_addr();
    let cfg = tls_cfg(fe_tls, fe_plain, &pki);
    let _proxy = start(&cfg, &dir);
    assert!(common::wait_listening(fe_tls), "tls frontend never listened");

    let out = s_client(fe_tls, Some(&pki.client_pem));
    assert!(out.contains("HTTP/1.1 200"), "no 200: {out}");
    assert_eq!(hdr(&out, "x-csdn"), "/C=US/O=CliOrg/CN=alice.example", "{out}");
    assert_eq!(hdr(&out, "x-csdn-cn"), "alice.example", "{out}");
    assert_eq!(hdr(&out, "x-csdn-rfc"), "CN=alice.example,O=CliOrg,C=US", "{out}");
}

#[test]
fn v2_issuer_dn_of_the_client_certificate() {
    let dir = pki_dir("v2");
    let pki = make_pki(&dir);
    let fe_tls = common::reserve_addr();
    let fe_plain = common::reserve_addr();
    let cfg = tls_cfg(fe_tls, fe_plain, &pki);
    let _proxy = start(&cfg, &dir);
    assert!(common::wait_listening(fe_tls), "tls frontend never listened");

    let out = s_client(fe_tls, Some(&pki.client_pem));
    assert!(out.contains("HTTP/1.1 200"), "no 200: {out}");
    assert_eq!(hdr(&out, "x-cidn"), "/C=US/O=CliCAOrg/CN=CliTestCA", "{out}");
    assert_eq!(hdr(&out, "x-cidn-cn"), "CliTestCA", "{out}");
}

#[test]
fn v3_no_client_certificate_gives_no_sample() {
    let dir = pki_dir("v3");
    let pki = make_pki(&dir);
    let fe_tls = common::reserve_addr();
    let fe_plain = common::reserve_addr();
    let cfg = tls_cfg(fe_tls, fe_plain, &pki);
    let _proxy = start(&cfg, &dir);
    assert!(common::wait_listening(fe_tls), "tls frontend never listened");

    let out = s_client(fe_tls, None);
    assert!(out.contains("HTTP/1.1 200"), "no 200: {out}");
    assert_eq!(hdr(&out, "x-csdn"), "<none>", "{out}");
    assert_eq!(hdr(&out, "x-cidn"), "<none>", "{out}");
}

#[test]
fn v4_plaintext_gives_no_sample() {
    let dir = pki_dir("v4");
    let pki = make_pki(&dir);
    let fe_tls = common::reserve_addr();
    let fe_plain = common::reserve_addr();
    let cfg = tls_cfg(fe_tls, fe_plain, &pki);
    let _proxy = start(&cfg, &dir);
    assert!(common::wait_listening(fe_plain), "plain frontend never listened");

    let out = plain_get(fe_plain);
    assert!(out.contains("HTTP/1.1 200"), "no 200: {out}");
    assert_eq!(hdr(&out, "x-csdn"), "<none>", "{out}");
    assert_eq!(hdr(&out, "x-cidn"), "<none>", "{out}");
}

fn load_check(rule: &str) -> (i32, String) {
    let dir = pki_dir("loadcheck");
    let cfg_path = dir.join("check.cfg");
    let addr = common::reserve_addr();
    std::fs::write(
        &cfg_path,
        format!("defaults\n  mode http\n  timeout client 5s\nfrontend f\n  bind {addr}\n  {rule}\n"),
    )
    .expect("write cfg");
    let out = Command::new(bin())
        .arg("-c")
        .arg("-f")
        .arg(&cfg_path)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .output()
        .expect("run -c");
    let _ = std::fs::remove_dir_all(&dir);
    (out.status.code().unwrap_or(-1), String::from_utf8_lossy(&out.stderr).into_owned())
}

#[test]
fn l1_dn_fetches_load() {
    let (code, err) = load_check("http-request set-header X-A %[ssl_c_s_dn(,0,rfc2253)]");
    assert_eq!(code, 0, "{err}");
    let (code, err) = load_check("http-request set-header X-A %[ssl_c_i_dn(cn)]");
    assert_eq!(code, 0, "{err}");
}

#[test]
fn l2_bogus_format_is_refused() {
    let (code, err) = load_check("http-request set-header X-A %[ssl_c_s_dn(,0,bogus)]");
    assert_ne!(code, 0, "{err}");
    assert!(err.contains("only rfc2253 or a blank value are currently supported"), "{err}");
}

#[test]
fn l3_extra_argument_is_refused() {
    let (code, err) = load_check("http-request set-header X-A %[ssl_c_i_dn(cn,1,rfc2253,extra)]");
    assert_ne!(code, 0, "{err}");
    assert!(err.contains("expected ')' before ',extra"), "{err}");
}
