// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! The `ssl_s_chain_der` fetch: the DER of the whole certificate chain the backend server
//! presented, in the order it was sent.
//!
//! Measured on `HAProxy` 3.5-dev11 (see the task): accepted with zero arguments in
//! `http-response set-header`, with or without the `hex` converter, and yields the DER of
//! every certificate in the chain the backend server sent. The chain value is longer than
//! the leaf-only `ssl_s_der` value, and its first certificate is the leaf.
//!
//! Set `T281_ORACLE=/path/to/haproxy` to run every row against the `HAProxy` oracle.

use crate::common;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;
use tempfile::NamedTempFile;

use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{ServerConfig, ServerConnection};
use rustls::pki_types::pem::PemObject;

const DATA: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data");

struct Proxy(std::process::Child, #[allow(dead_code)] Vec<NamedTempFile>);

impl Drop for Proxy {
    fn drop(&mut self) {
        common::stop(&mut self.0);
    }
}

/// The test certificate chain: `ssl_f_common.pem` holds a leaf and an intermediate CA,
/// plus the leaf's RSA private key.
fn chain() -> (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>) {
    let pem = std::fs::read_to_string(format!("{DATA}/ssl_f_common.pem")).expect("cert");
    let mut certs = Vec::new();
    for blk in pem.split("-----BEGIN CERTIFICATE-----").skip(1) {
        let end = blk.split("-----END CERTIFICATE-----").next().unwrap_or("");
        let one = format!("-----BEGIN CERTIFICATE-----{end}-----END CERTIFICATE-----\n");
        if let Ok(der) = CertificateDer::from_pem_slice(one.as_bytes()) {
            certs.push(der);
        }
    }
    let key_pem = pem
        .split("-----BEGIN RSA PRIVATE KEY-----")
        .nth(1)
        .map(|rest| format!("-----BEGIN RSA PRIVATE KEY-----{}", rest))
        .expect("key");
    let key = PrivateKeyDer::from_pem_slice(key_pem.as_bytes()).expect("key pem");
    (certs, key)
}

fn binary() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

/// A TLS server that answers one HTTP request per connection, as a backend does.
fn tls_server(certs: Vec<CertificateDer<'static>>, key: PrivateKeyDer<'static>) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let mut cfg = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .expect("server config");
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let cfg = Arc::new(cfg);
    thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { break };
            let cfg = cfg.clone();
            thread::spawn(move || {
                let mut conn = ServerConnection::new(cfg).expect("conn");
                let mut tls = rustls::Stream::new(&mut conn, &mut stream);
                while tls.conn.is_handshaking() {
                    if tls.conn.complete_io(tls.sock).is_err() {
                        return;
                    }
                }
                let mut buf = [0u8; 4096];
                if matches!(tls.read(&mut buf), Ok(n) if n > 0) {
                    let reply = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
                    let _ = tls.write_all(reply);
                }
                tls.conn.send_close_notify();
                let _ = tls.flush();
            });
        }
    });
    addr
}

fn start(cfg: &str, ports: &[SocketAddr]) -> Proxy {
    let mut f = NamedTempFile::new().unwrap();
    f.write_all(cfg.as_bytes()).unwrap();
    let mut err = NamedTempFile::new().unwrap();
    let child = Command::new(binary())
        .arg("-f")
        .arg(f.path())
        .stdout(Stdio::null())
        .stderr(Stdio::from(err.as_file().try_clone().unwrap()))
        .spawn()
        .expect("spawn proxy");
    let mut files = vec![f];
    for p in ports {
        if !common::wait_listening(*p) {
            let _ = err.flush();
            let text = std::fs::read_to_string(err.path()).unwrap_or_default();
            panic!("proxy never listened on {p}: {text}");
        }
    }
    Proxy(child, files)
}

fn get(addr: SocketAddr, path: &str) -> String {
    let mut tcp = TcpStream::connect(addr).unwrap();
    tcp.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    tcp.write_all(format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").as_bytes()).unwrap();
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    while let Ok(n) = tcp.read(&mut buf) {
        if n == 0 {
            break;
        }
        out.extend_from_slice(&buf[..n]);
    }
    String::from_utf8_lossy(&out).to_lowercase()
}

fn hdr(resp: &str, name: &str) -> String {
    resp.lines()
        .find_map(|l| l.strip_prefix(&format!("{name}:")))
        .map_or_else(|| "<none>".to_string(), |v| v.trim().to_string())
}

fn unhex(s: &str) -> Vec<u8> {
    let s = s.trim();
    let mut out = Vec::new();
    let mut it = s.chars();
    while let Some(h) = it.next() {
        let l = it.next().unwrap();
        let b = u8::from_str_radix(&format!("{h}{l}"), 16).unwrap();
        out.push(b);
    }
    out
}

fn config(tls: SocketAddr, fe: SocketAddr) -> String {
    format!(
        "defaults\n  mode http\n  timeout connect 2s\n  timeout client 5s\n  timeout server 5s\n\
         frontend f\n  bind {fe}\n  default_backend be\n\
         backend be\n  http-response set-header X-Schain %[ssl_s_chain_der,hex]\n\
         \x20 http-response set-header X-SDer %[ssl_s_der,hex]\n\
         server s1 {tls} ssl verify none\n"
    )
}

fn setup() -> (Proxy, SocketAddr, Vec<CertificateDer<'static>>) {
    let (certs, key) = chain();
    let tls = tls_server(certs.clone(), key);
    let fe = common::reserve_addr();
    let cfg = config(tls, fe);
    let proxy = start(&cfg, &[tls, fe]);
    (proxy, fe, certs)
}

#[test]
fn chain_der_is_longer_than_leaf_and_starts_with_leaf() {
    let (_proxy, fe, certs) = setup();
    let r = get(fe, "/");
    assert!(r.starts_with("http/1.1 200"), "{r}");
    let chain_hex = hdr(&r, "x-schain");
    let leaf_hex = hdr(&r, "x-sder");
    assert!(!chain_hex.is_empty() && chain_hex != "<none>", "{r}");
    assert!(!leaf_hex.is_empty() && leaf_hex != "<none>", "{r}");
    let chain = unhex(&chain_hex);
    let leaf = unhex(&leaf_hex);
    assert!(chain.len() > leaf.len(), "chain {chain_hex} not longer than leaf {leaf_hex}");
    // The first certificate in the chain is the leaf.
    assert!(chain.starts_with(&leaf), "chain does not start with the leaf");
    // And the leaf is exactly the first certificate of the chain.
    assert_eq!(leaf, certs[0].as_ref(), "leaf mismatch");
}

#[test]
fn chain_der_load_with_hex_converter() {
    let (_crt, _key) = chain();
    let fe = common::reserve_addr();
    let cfg = format!(
        "defaults\n  mode http\n  timeout connect 2s\n  timeout client 5s\n  timeout server 5s\n\
         frontend f\n  bind {fe}\n  http-response set-header X-A %[ssl_s_chain_der,hex]\n\
         backend be\n  server s1 127.0.0.1:9 ssl verify none\n"
    );
    let mut f = NamedTempFile::new().unwrap();
    f.write_all(cfg.as_bytes()).unwrap();
    let out = Command::new(binary())
        .arg("-c")
        .arg("-f")
        .arg(f.path())
        .output()
        .expect("spawn proxy");
    assert!(out.status.success(), "expected load success: {:?}", out);
}

#[test]
fn chain_der_load_without_converter() {
    let (_crt, _key) = chain();
    let fe = common::reserve_addr();
    let cfg = format!(
        "defaults\n  mode http\n  timeout connect 2s\n  timeout client 5s\n  timeout server 5s\n\
         frontend f\n  bind {fe}\n  http-response set-header X-A %[ssl_s_chain_der]\n\
         backend be\n  server s1 127.0.0.1:9 ssl verify none\n"
    );
    let mut f = NamedTempFile::new().unwrap();
    f.write_all(cfg.as_bytes()).unwrap();
    let out = Command::new(binary())
        .arg("-c")
        .arg("-f")
        .arg(f.path())
        .output()
        .expect("spawn proxy");
    assert!(out.status.success(), "expected load success: {:?}", out);
}
