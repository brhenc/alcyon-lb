// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! `ssl_bc_curve`, `ssl_bc_use_keysize` and `ssl_bc_alg_keysize` (T281): the negotiated
//! key-exchange group name and the symmetric cipher key size in bits of the backend TLS
//! connection.
//!
//! Measured on `HAProxy` 3.5-dev11 (`/var/tmp/qwen-next-eval/oracle/haproxy`) on 2026-12-06 with
//! a TLS 1.2 backend pinned to `ECDHE-RSA-AES128-GCM-SHA256` and curve `prime256v1`:
//! `x-bccurve: secp256r1`, `x-bcusekey: 128`, `x-bcalgkey: 128`. Over a plaintext backend all
//! three yield no sample (the header is left empty by `set-header`). Load checks: all three
//! load with zero arguments; `%[ssl_bc_curve(1)]` and `%[ssl_bc_use_keysize(1)]` are refused
//! with `expected ')' before '1'`.
//!
//! Set `T281_ORACLE=/path/to/haproxy` to run these tests against the `HAProxy` oracle.

use crate::common;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};
use tempfile::NamedTempFile;

fn bin() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

/// An RSA certificate for `localhost` (the pinned cipher is `ECDHE-RSA-...`), as one PEM file.
fn rsa_cert() -> (NamedTempFile, NamedTempFile) {
    let mut cert = NamedTempFile::new().unwrap();
    let mut key = NamedTempFile::new().unwrap();
    let out = Command::new("openssl")
        .args([
            "req", "-x509", "-newkey", "rsa:2048", "-nodes",
            "-keyout", &key.path().display().to_string(),
            "-out", &cert.path().display().to_string(),
            "-days", "1", "-subj", "/CN=localhost",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .expect("openssl req");
    assert!(out.status.success(), "openssl req failed");
    (cert, key)
}

struct Proc(Child);

impl Drop for Proc {
    fn drop(&mut self) {
        common::stop(&mut self.0);
    }
}

/// A plain HTTP/1.1 server that answers every request with a 200.
fn plain_backend() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind backend");
    let addr = listener.local_addr().expect("addr");
    thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut s) = stream else { continue };
            thread::spawn(move || {
                let mut buf = [0u8; 2048];
                while let Ok(n) = s.read(&mut buf) {
                    if n == 0 || s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok").is_err() {
                        break;
                    }
                }
            });
        }
    });
    addr
}

/// A TLS 1.2 server pinned to `ECDHE-RSA-AES128-GCM-SHA256` and curve `prime256v1`.
fn tls12_backend() -> (Proc, SocketAddr) {
    let (cert, key) = rsa_cert();
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().expect("addr").port();
    drop(listener);
    let child = Command::new("openssl")
        .args([
            "s_server", "-accept", &format!("127.0.0.1:{port}"),
            "-cert", &cert.path().display().to_string(),
            "-key", &key.path().display().to_string(),
            "-tls1_2",
            "-cipher", "ECDHE-RSA-AES128-GCM-SHA256",
            "-curves", "prime256v1",
            "-www", "-quiet",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("openssl s_server");
    let p = Proc(child);
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    assert!(common::wait_listening(addr), "s_server never listened");
    // Keep the cert files alive for the life of the server.
    std::mem::forget(cert);
    std::mem::forget(key);
    (p, addr)
}

fn start(cfg: &str, listening: &[SocketAddr]) -> (Proc, NamedTempFile) {
    let mut f = NamedTempFile::new().expect("tmp");
    f.write_all(cfg.as_bytes()).expect("write cfg");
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
    (p, f)
}

fn header(resp: &str, name: &str) -> Option<String> {
    resp.split("\r\n").find_map(|l| {
        let (k, v) = l.split_once(':')?;
        k.eq_ignore_ascii_case(name).then(|| v.trim().to_string())
    })
}

fn get(addr: SocketAddr, path: &str) -> String {
    let mut tcp = TcpStream::connect(addr).expect("connect");
    tcp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    tcp.write_all(format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").as_bytes()).unwrap();
    let mut out = Vec::new();
    let _ = tcp.read_to_end(&mut out);
    String::from_utf8_lossy(&out).to_lowercase()
}

fn cfg(fe: SocketAddr, be_tls: SocketAddr, be_plain: SocketAddr) -> String {
    format!(
        "global\ndefaults\n  mode http\n  timeout connect 5s\n  timeout client 5s\n  timeout server 5s\n\
         frontend fe\n    bind {fe}\n    use_backend be_tls12 if {{ path /tls12 }}\n    default_backend be_plain\n\
         backend be_tls12\n    http-response set-header X-BcCurve %[ssl_bc_curve]\n    http-response set-header X-BcUseKey %[ssl_bc_use_keysize]\n    http-response set-header X-BcAlgKey %[ssl_bc_alg_keysize]\n    server s1 127.0.0.1:{} ssl verify none\n\
         backend be_plain\n    http-response set-header X-BcCurve %[ssl_bc_curve]\n    http-response set-header X-BcUseKey %[ssl_bc_use_keysize]\n    http-response set-header X-BcAlgKey %[ssl_bc_alg_keysize]\n    server s1 127.0.0.1:{}\n",
        be_tls.port(),
        be_plain.port()
    )
}

#[test]
fn tls12_backend_answers_curve_and_keysize() {
    let (_srv, be_tls) = tls12_backend();
    let be_plain = plain_backend();
    let fe = common::reserve_addr();
    let _proxy = start(&cfg(fe, be_tls, be_plain), &[fe]);
    let r = get(fe, "/tls12");
    assert!(r.starts_with("http/1.1 200") || r.starts_with("http/1.0 200"), "{r}");
    assert_eq!(header(&r, "x-bccurve").as_deref(), Some("secp256r1"), "{r}");
    assert_eq!(header(&r, "x-bcusekey").as_deref(), Some("128"), "{r}");
    assert_eq!(header(&r, "x-bcalgkey").as_deref(), Some("128"), "{r}");
}

#[test]
fn plain_backend_yields_no_curve_or_keysize() {
    let (_srv, be_tls) = tls12_backend();
    let be_plain = plain_backend();
    let fe = common::reserve_addr();
    let _proxy = start(&cfg(fe, be_tls, be_plain), &[fe]);
    let r = get(fe, "/plain");
    assert!(r.starts_with("http/1.1 200") || r.starts_with("http/1.0 200"), "{r}");
    assert_eq!(header(&r, "x-bccurve").as_deref(), Some(""), "{r}");
    assert_eq!(header(&r, "x-bcusekey").as_deref(), Some(""), "{r}");
    assert_eq!(header(&r, "x-bcalgkey").as_deref(), Some(""), "{r}");
}

fn check(rule: &str) -> (Option<i32>, String) {
    let mut f = NamedTempFile::new().unwrap();
    write!(f, "defaults\n  mode http\n  timeout client 5s\n  timeout server 5s\n  timeout connect 5s\n\
              frontend fe\n  bind 127.0.0.1:1\n  default_backend be\n\
              backend be\n  {rule}\n  server s1 127.0.0.1:1\n").unwrap();
    let out = Command::new(bin()).arg("-c").arg("-f").arg(f.path()).output().unwrap();
    (out.status.code(), format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr)))
}

#[test]
fn the_three_fetches_load_with_zero_arguments() {
    for rule in [
        "http-response set-header X-A %[ssl_bc_curve]",
        "http-response set-header X-A %[ssl_bc_use_keysize]",
        "http-response set-header X-A %[ssl_bc_alg_keysize]",
    ] {
        let (code, err) = check(rule);
        assert_eq!(code, Some(0), "{rule} refused: {err}");
    }
}

#[test]
fn arguments_are_refused() {
    for rule in [
        "http-response set-header X-A %[ssl_bc_curve(1)]",
        "http-response set-header X-A %[ssl_bc_use_keysize(1)]",
    ] {
        let (code, err) = check(rule);
        assert_ne!(code, Some(0), "{rule} loaded");
        assert!(err.contains("expected ')' before '1"), "{err}");
    }
}
