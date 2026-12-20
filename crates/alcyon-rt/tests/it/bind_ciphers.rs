// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! `ciphers`, `ciphersuites` and `prefer-client-ciphers` on a `bind ... ssl` line.
//!
//! Measured on HAProxy 3.5-dev11 (2026-12-12), oracle `/var/tmp/qwen-next-eval/oracle/haproxy`:
//!
//! | # | rule | oracle |
//! |----|------|--------|
//! | L1 | `bind ... ssl crt <pem> ciphers ECDHE-RSA-AES128-GCM-SHA256` | rc=0 |
//! | L2 | `bind ... ssl crt <pem> ciphersuites TLS_AES_128_GCM_SHA256` | rc=0 |
//! | L3 | `bind ... ssl crt <pem> prefer-client-ciphers` | rc=0 |
//! | S1 | `ciphers NOT-A-CIPHER` | rc=1, `Proxy 'f': unable to set SSL cipher list to 'NOT-A-CIPHER' for bind '127.0.0.1:<p>' at [<file>:<line>].` |
//! | S1b | `ciphersuites NOT-A-SUITE` | rc=1, `Proxy 'f': unable to set TLS 1.3 cipher suites to 'NOT-A-SUITE' for bind '127.0.0.1:<p>' at [<file>:<line>].` |
//! | S2 | client offering only `TLS_CHACHA20_POLY1305_SHA256` vs `ciphersuites TLS_AES_128_GCM_SHA256` | handshake refused |
//! | S3 | `ciphers ECDHE-RSA-AES128-GCM-SHA256` | negotiated `ECDHE-RSA-AES128-GCM-SHA256` |
//! | S3b | `ciphersuites TLS_AES_128_GCM_SHA256` | negotiated `TLS_AES_128_GCM_SHA256` |
//! | S4 | `prefer-client-ciphers`, client lists AES_128 first | negotiated `TLS_AES_128_GCM_SHA256` |
//! | S4b | no keyword, client lists AES_128 first | negotiated `TLS_AES_256_GCM_SHA384` |
//! | S4c | `prefer-client-ciphers`, client lists AES_256 first | negotiated `TLS_AES_256_GCM_SHA384` |
//!
//! Set `T281_ORACLE=/path/to/haproxy` to run these tests against `HAProxy`.

use crate::common;

use std::io::{Read, Write};
use std::net::SocketAddr;
use std::process::{Command, Stdio};
use std::time::Duration;

const CERT: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/ssl_f_common.pem");

fn bin() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

fn load(bind: &str) -> (std::process::Output, String) {
    let addr = common::reserve_addr();
    let cfg = tempfile::NamedTempFile::new().expect("tmp");
    std::fs::write(
        cfg.path(),
        format!(
            "global\n  thread-groups 1\ndefaults\n  mode http\n  timeout client 2s\n  timeout server 2s\n  timeout connect 1s\n\
             frontend f\n  bind 127.0.0.1:{} ssl crt {CERT} {bind}\n  http-request return status 200\n",
            addr.port()
        ),
    )
    .expect("write config");
    let out = Command::new(bin()).arg("-c").arg("-f").arg(cfg.path()).output().expect("run -c");
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    (out, text)
}

#[test]
fn l1_ciphers_loads() {
    let (out, _) = load("ciphers ECDHE-RSA-AES128-GCM-SHA256");
    assert!(out.status.success(), "l1: {:?}", String::from_utf8_lossy(&out.stderr));
}

#[test]
fn l2_ciphersuites_loads() {
    let (out, _) = load("ciphersuites TLS_AES_128_GCM_SHA256");
    assert!(out.status.success(), "l2: {:?}", String::from_utf8_lossy(&out.stderr));
}

#[test]
fn l3_prefer_client_ciphers_loads() {
    let (out, _) = load("prefer-client-ciphers");
    assert!(out.status.success(), "l3: {:?}", String::from_utf8_lossy(&out.stderr));
}

#[test]
fn s1_unknown_ciphers_refused() {
    let (out, text) = load("ciphers NOT-A-CIPHER");
    assert!(!out.status.success(), "s1: load must fail");
    assert!(
        text.contains("unable to set SSL cipher list to 'NOT-A-CIPHER'"),
        "s1: {text}"
    );
}

#[test]
fn s1b_unknown_ciphersuites_refused() {
    let (out, text) = load("ciphersuites NOT-A-SUITE");
    assert!(!out.status.success(), "s1b: load must fail");
    assert!(
        text.contains("unable to set TLS 1.3 cipher suites to 'NOT-A-SUITE'"),
        "s1b: {text}"
    );
}

struct Proxy {
    child: std::process::Child,
    addr: SocketAddr,
    _cfg: tempfile::NamedTempFile,
}

impl Drop for Proxy {
    fn drop(&mut self) {
        common::stop(&mut self.child);
    }
}

fn start(bind: &str) -> Proxy {
    let addr = common::reserve_addr();
    let cfg = tempfile::NamedTempFile::new().expect("tmp");
    std::fs::write(
        cfg.path(),
        format!(
            "global\n  thread-groups 1\ndefaults\n  mode http\n  timeout client 2s\n  timeout server 2s\n  timeout connect 1s\n\
             frontend f\n  bind 127.0.0.1:{} ssl crt {CERT} {bind}\n  http-request return status 200\n",
            addr.port()
        ),
    )
    .expect("write config");
    let mut child = Command::new(bin())
        .arg("-f")
        .arg(cfg.path())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn");
    let err = child.stderr.take().expect("stderr");
    let stderr = std::sync::Arc::new(std::sync::Mutex::new(String::new()));
    let sink = std::sync::Arc::clone(&stderr);
    std::thread::spawn(move || {
        let mut r = std::io::BufReader::new(err);
        let mut chunk = vec![0u8; 65536];
        loop {
            match r.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    let mut s = sink.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                    s.push_str(&String::from_utf8_lossy(&chunk[..n]));
                }
                Err(_) => break,
            }
        }
    });
    assert!(
        common::wait_listening(addr),
        "proxy never listened ({}): {}",
        bin(),
        &*stderr.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    );
    std::thread::sleep(Duration::from_millis(100));
    Proxy { child, addr, _cfg: cfg }
}

fn s_client(addr: SocketAddr, args: &[&str]) -> String {
    let mut cmd = Command::new("openssl");
    cmd.arg("s_client").arg("-connect").arg(addr.to_string()).arg("-ign_eof");
    for a in args {
        cmd.arg(a);
    }
    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn openssl");
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(b"");
    }
    let out = child.wait_with_output().expect("wait openssl");
    let mut combined = String::from_utf8_lossy(&out.stdout).into_owned();
    combined.push_str(&String::from_utf8_lossy(&out.stderr));
    combined
}

fn negotiated_cipher(out: &str) -> Option<String> {
    for line in out.lines() {
        if let Some(rest) = line.strip_prefix("New, TLSv1.3, Cipher is ") {
            return Some(rest.trim().to_string());
        }
        if let Some(rest) = line.strip_prefix("New, TLSv1.2, Cipher is ") {
            return Some(rest.trim().to_string());
        }
    }
    None
}

#[test]
fn s2_client_only_unsupported_suite_refused() {
    let p = start("ciphersuites TLS_AES_128_GCM_SHA256");
    let out = s_client(p.addr, &["-tls1_3", "-ciphersuites", "TLS_CHACHA20_POLY1305_SHA256"]);
    assert!(
        negotiated_cipher(&out).is_none(),
        "s2: client must not negotiate a suite the server does not offer:\n{out}"
    );
}

#[test]
fn s3_ciphers_negotiates_listed_suite() {
    let p = start("ciphers ECDHE-RSA-AES128-GCM-SHA256");
    let out = s_client(p.addr, &["-tls1_2", "-cipher", "ECDHE-RSA-AES128-GCM-SHA256"]);
    assert_eq!(negotiated_cipher(&out).as_deref(), Some("ECDHE-RSA-AES128-GCM-SHA256"), "s3: {out}");
}

#[test]
fn s3b_ciphersuites_negotiates_listed_suite() {
    let p = start("ciphersuites TLS_AES_128_GCM_SHA256");
    let out = s_client(p.addr, &["-tls1_3", "-ciphersuites", "TLS_AES_128_GCM_SHA256"]);
    assert_eq!(negotiated_cipher(&out).as_deref(), Some("TLS_AES_128_GCM_SHA256"), "s3b: {out}");
}

#[test]
fn s4_prefer_client_ciphers_follows_client_order() {
    let p = start("prefer-client-ciphers");
    let out = s_client(p.addr, &["-tls1_3", "-ciphersuites", "TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384"]);
    assert_eq!(negotiated_cipher(&out).as_deref(), Some("TLS_AES_128_GCM_SHA256"), "s4: {out}");
}

#[test]
fn s4b_no_keyword_server_order_wins() {
    let p = start("ciphersuites TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384");
    let out = s_client(p.addr, &["-tls1_3", "-ciphersuites", "TLS_AES_256_GCM_SHA384:TLS_AES_128_GCM_SHA256"]);
    assert_eq!(negotiated_cipher(&out).as_deref(), Some("TLS_AES_128_GCM_SHA256"), "s4b: {out}");
}

#[test]
fn s4c_prefer_client_ciphers_client_first() {
    let p = start("ciphersuites TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384 prefer-client-ciphers");
    let out = s_client(p.addr, &["-tls1_3", "-ciphersuites", "TLS_AES_256_GCM_SHA384:TLS_AES_128_GCM_SHA256"]);
    assert_eq!(negotiated_cipher(&out).as_deref(), Some("TLS_AES_256_GCM_SHA384"), "s4c: {out}");
}
