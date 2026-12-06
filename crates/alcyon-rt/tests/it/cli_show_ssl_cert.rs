// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! T281: `show ssl cert` and `show ssl cert <file>`

use crate::common;

use std::io::{Read, Write};
use std::net::SocketAddr;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

struct Alcyon(Child, PathBuf);

impl Drop for Alcyon {
    fn drop(&mut self) {
        common::stop(&mut self.0);
        let _ = std::fs::remove_dir_all(&self.1);
    }
}

/// The repository's test certificates.
fn data_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests").join("data")
}

fn start() -> (Alcyon, String) {
    static N: AtomicUsize = AtomicUsize::new(0);
    let dir = std::env::temp_dir().join(format!(
        "qh-sslcrt-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let sock = dir.join("cli.sock").display().to_string();
    let path = dir.join("c.cfg");

    let data = data_dir();
    let common_pem = data.join("ssl_f_common.pem");
    let ecdsa_pem = data.join("ssl_f_ecdsa.pem");
    let port = common::reserve_port();
    let cfg = format!(
        "global\n  stats socket {{sock}} level admin\n  thread-groups 1\n\
         defaults\n  mode http\n  timeout client 3s\n  timeout server 3s\n  timeout connect 1s\n\
         frontend f\n  bind 127.0.0.1:{port} ssl crt {} crt {}\n  http-request return status 200\n",
        common_pem.display(),
        ecdsa_pem.display()
    );
    std::fs::write(&path, cfg.replace("{sock}", &sock)).unwrap();

    let bin = std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string());
    let child = Command::new(bin)
        .arg("-f")
        .arg(&path)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let alcyon = Alcyon(child, dir);

    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    assert!(common::wait_listening(addr), "did not listen on {addr}");
    let deadline = Instant::now() + Duration::from_secs(5);
    while !std::path::Path::new(&sock).exists() {
        assert!(Instant::now() < deadline, "no stats socket");
        std::thread::sleep(Duration::from_millis(20));
    }
    (alcyon, sock)
}

fn cli(sock: &str, cmd: &str) -> String {
    let mut s = UnixStream::connect(sock).expect("cli");
    s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    s.write_all(format!("{cmd}\n").as_bytes()).unwrap();
    let mut out = String::new();
    let _ = s.read_to_string(&mut out);
    out
}

/// The detail block for one certificate file. `chain_*` are empty (and omitted) for a
/// self-signed leaf and present for a chain file.
fn detail(
    pem: &str,
    serial: &str,
    not_before: &str,
    not_after: &str,
    san: &str,
    algo: &str,
    fingerprint: &str,
    subject: &str,
    issuer: &str,
    chain_subject: &str,
    chain_issuer: &str,
) -> String {
    let chain = if chain_subject.is_empty() {
        String::new()
    } else {
        format!("Chain Subject: {chain_subject}\nChain Issuer: {chain_issuer}\n")
    };
    let mut out = format!(
        "Filename: {pem}\n\
         Crt filename: {pem}\n\
         Key filename: {pem}\n\
         OCSP filename: {pem}.ocsp\n\
         SCTL filename: {pem}.sctl\n\
         Option: ocsp-update off\n\
         Option: jwt off\n\
         Status: Used\n\
         Serial: {serial}\n\
         notBefore: {not_before}\n\
         notAfter: {not_after}\n\
         Subject Alternative Name: {san}\n\
         Algorithm: {algo}\n\
         SHA1 FingerPrint: {fingerprint}\n\
         Subject: {subject}\n\
         Issuer: {issuer}\n\
         {chain}"
    );
    out.push_str("OCSP Response Key: ");
    out.push_str("\n\n");
    out
}

#[test]
fn show_ssl_cert_list() {
    let (_alcyon, sock) = start();
    let data = data_dir();
    let common_pem = data.join("ssl_f_common.pem").display().to_string();
    let ecdsa_pem = data.join("ssl_f_ecdsa.pem").display().to_string();
    let expected = format!("# filename\n{common_pem}\n{ecdsa_pem}\n\n");
    assert_eq!(cli(&sock, "show ssl cert"), expected);
}

#[test]
fn show_ssl_cert_detail_ecdsa() {
    let (_alcyon, sock) = start();
    let ecdsa_pem = data_dir().join("ssl_f_ecdsa.pem").display().to_string();
    let expected = detail(
        &ecdsa_pem,
        "6038257B288B25229B496CE55373D3081FCF3D82",
        "Dec 19 09:31:12 2019 GMT",
        "Jan 18 09:31:12 2020 GMT",
        "DNS:localhost",
        "EC384",
        "A490D069DBAFBEE66DE434BEC34030ADE8BCCBF1",
        "/CN=localhost",
        "/CN=localhost",
        "",
        "",
    );
    assert_eq!(cli(&sock, &format!("show ssl cert {ecdsa_pem}")), expected);
}

#[test]
fn show_ssl_cert_detail_common() {
    let (_alcyon, sock) = start();
    let common_pem = data_dir().join("ssl_f_common.pem").display().to_string();
    let expected = detail(
        &common_pem,
        "45B6C777A017159A19126340C1053521B91E123B",
        "Sep 20 16:26:00 2023 GMT",
        "Sep 17 16:26:00 2033 GMT",
        "DNS:www.test1.com",
        "RSA2048",
        "DF3B6E847A7BF83DFAAFCFEC65EE9BC36230D3EA",
        "/C=FR/L=Paris/O=test1/CN=www.test1.com",
        "/C=FR/L=Paris/O=HAProxy Technologies/CN=HAProxy Test Intermediate CA",
        "/C=FR/L=Paris/O=HAProxy Technologies/CN=HAProxy Test Intermediate CA",
        "/C=FR/L=Paris/O=HAProxy Technologies/CN=HAProxy Root Test Authority",
    );
    assert_eq!(cli(&sock, &format!("show ssl cert {common_pem}")), expected);
}

#[test]
fn show_ssl_cert_not_found() {
    let (_alcyon, sock) = start();
    let expected = "Can't display the certificate: Not found or the certificate is a bundle!\n\n";
    assert_eq!(cli(&sock, "show ssl cert nosuch"), expected);
}

#[test]
fn show_ssl_cert_relative() {
    let (_alcyon, sock) = start();
    let expected = "Can't display the certificate: Not found or the certificate is a bundle!\n\n";
    assert_eq!(cli(&sock, "show ssl cert ssl_f_ecdsa.pem"), expected);
}
