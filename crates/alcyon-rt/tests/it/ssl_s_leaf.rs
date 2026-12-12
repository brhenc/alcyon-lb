// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! The `ssl_s_*` backend server leaf certificate fetches.
//!
//! `ssl_s_der`, `ssl_s_sha1`, `ssl_s_serial`, `ssl_s_version`, `ssl_s_notbefore`,
//! `ssl_s_notafter`, `ssl_s_key_alg` and `ssl_s_sig_alg` read the leaf certificate of the
//! backend server's TLS connection. Measured on `HAProxy` 3.5-dev11 (see the task): all eight
//! are accepted with zero arguments in `http-response set-header`, and yield the corresponding
//! X.509 field of the backend server's leaf certificate.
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

struct Proxy(std::process::Child, #[allow(dead_code)] Vec<NamedTempFile>);

impl Drop for Proxy {
    fn drop(&mut self) {
        common::stop(&mut self.0);
    }
}

/// A certificate for `localhost` and 127.0.0.1 (ECDSA, as rcgen makes it).
fn cert() -> (NamedTempFile, CertificateDer<'static>, PrivateKeyDer<'static>) {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let mut params = rcgen::CertificateParams::new(vec!["localhost".to_string()]).unwrap();
    params.not_before = rcgen::date_time_ymd(2020, 1, 1);
    params.not_after = rcgen::date_time_ymd(2030, 1, 1);
    params.subject_alt_names.push(rcgen::SanType::IpAddress(std::net::IpAddr::from([127, 0, 0, 1])));
    let key = rcgen::KeyPair::generate().unwrap();
    let c = params.self_signed(&key).unwrap();
    let mut f = NamedTempFile::new().unwrap();
    f.write_all(format!("{}{}", c.pem(), key.serialize_pem()).as_bytes()).unwrap();
    let der = CertificateDer::from(c.der().to_vec());
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der()));
    (f, der, key_der)
}

fn binary() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

/// A TLS server that answers one HTTP request per connection, as a backend does.
fn tls_server(der: CertificateDer<'static>, key: PrivateKeyDer<'static>) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let mut cfg = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![der], key)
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

/// A plaintext HTTP server.
fn plain_server() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { break };
            thread::spawn(move || {
                let mut buf = [0u8; 4096];
                if matches!(stream.read(&mut buf), Ok(n) if n > 0) {
                    let reply = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
                    let _ = stream.write_all(reply);
                }
            });
        }
    });
    addr
}

fn start(cfg: &str, files: Vec<NamedTempFile>, ports: &[SocketAddr]) -> Proxy {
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
    let mut files = files;
    files.push(f);
    for p in ports {
        if !common::wait_listening(*p) {
            let _ = err.flush();
            let text = std::fs::read_to_string(err.path()).unwrap_or_default();
            panic!("proxy never listened on {p}: {text}");
        }
    }
    Proxy(child, files)
}

const FETCHES: &str = "  http-response set-header X-DerHexLen %[ssl_s_der,hex,length]\n\
        http-response set-header X-DerSha1 %[ssl_s_der,sha1,hex]\n\
        http-response set-header X-Sha1 %[ssl_s_sha1,hex]\n\
        http-response set-header X-Serial %[ssl_s_serial,hex]\n\
        http-response set-header X-Ver %[ssl_s_version]\n\
        http-response set-header X-NotBefore %[ssl_s_notbefore]\n\
        http-response set-header X-NotAfter %[ssl_s_notafter]\n\
        http-response set-header X-KeyAlg %[ssl_s_key_alg]\n\
        http-response set-header X-SigAlg %[ssl_s_sig_alg]\n";

fn config(tls: SocketAddr, plain: SocketAddr, fe: SocketAddr) -> String {
    format!(
        "defaults\n  mode http\n  timeout connect 2s\n  timeout client 5s\n  timeout server 5s\n\
         frontend f\n  bind {fe}\n  use_backend be if {{ path /tls }}\n  default_backend bp\n\
         backend be\n{FETCHES}  server s1 {tls} ssl verify none\n\
         backend bp\n  http-response set-header X-DerHexLen %[ssl_s_der,hex,length]\n\
         \x20 http-response set-header X-Sha1 %[ssl_s_sha1,hex]\n\
         \x20 http-response set-header X-Ver %[ssl_s_version]\n\
         server s1 {plain}\n",
    )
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

fn setup() -> (Proxy, SocketAddr, CertificateDer<'static>) {
    let (crt, der, key) = cert();
    let tls = tls_server(der.clone(), key);
    let plain = plain_server();
    let fe = common::reserve_addr();
    let cfg = config(tls, plain, fe);
    let proxy = start(&cfg, vec![crt], &[tls, plain, fe]);
    (proxy, fe, der)
}

#[test]
fn v1_der_and_sha1() {
    let (_proxy, fe, der) = setup();
    let r = get(fe, "/tls");
    let der_hex = hdr(&r, "x-derhexlen");
    assert_eq!(der_hex, format!("{}", der.len() * 2), "{r}");
    let sha1 = sha1_hex(der.as_ref());
    assert_eq!(hdr(&r, "x-dersha1"), sha1.to_lowercase(), "{r}");
    assert_eq!(hdr(&r, "x-sha1"), sha1.to_lowercase(), "{r}");
}

#[test]
fn v2_serial_and_version() {
    let (_proxy, fe, der) = setup();
    let r = get(fe, "/tls");
    let cert = alcyon_tls::x509::Cert::parse(der.as_ref()).unwrap();
    assert_eq!(hdr(&r, "x-serial"), alcyon_tls::x509::serial_hex(cert.serial).to_lowercase(), "{r}");
    assert_eq!(hdr(&r, "x-ver"), "3", "{r}");
}

#[test]
fn v3_notbefore_and_notafter() {
    let (_proxy, fe, der) = setup();
    let r = get(fe, "/tls");
    let cert = alcyon_tls::x509::Cert::parse(der.as_ref()).unwrap();
    let nb = String::from_utf8_lossy(alcyon_tls::x509::time_text(cert.not_before).unwrap()).to_string();
    let na = String::from_utf8_lossy(alcyon_tls::x509::time_text(cert.not_after).unwrap()).to_string();
    assert_eq!(hdr(&r, "x-notbefore"), nb.to_lowercase(), "{r}");
    assert_eq!(hdr(&r, "x-notafter"), na.to_lowercase(), "{r}");
}

#[test]
fn v4_key_alg_and_sig_alg() {
    let (_proxy, fe, der) = setup();
    let r = get(fe, "/tls");
    let cert = alcyon_tls::x509::Cert::parse(der.as_ref()).unwrap();
    assert_eq!(hdr(&r, "x-keyalg"), alcyon_tls::x509::key_alg_name(cert.key_oid).to_lowercase(), "{r}");
    assert_eq!(hdr(&r, "x-sigalg"), alcyon_tls::x509::sig_alg_name(cert.sig_oid).to_lowercase(), "{r}");
}

#[test]
fn v5_plain_backend_yields_no_sample() {
    let (_proxy, fe, _der) = setup();
    let r = get(fe, "/plain");
    assert_eq!(hdr(&r, "x-derhexlen"), "", "{r}");
    assert_eq!(hdr(&r, "x-sha1"), "", "{r}");
    assert_eq!(hdr(&r, "x-ver"), "", "{r}");
}

#[test]
fn l1_all_eight_fetches_are_valid() {
    let (_proxy, fe, _der) = setup();
    let r = get(fe, "/tls");
    assert!(r.starts_with("http/1.1 200"), "{r}");
}

#[test]
fn l2_der_with_arg_is_refused() {
    let (_crt, _der, _key) = cert();
    let fe = common::reserve_addr();
    let cfg = format!(
        "defaults\n  mode http\n  timeout connect 2s\n  timeout client 5s\n  timeout server 5s\n\
         frontend f\n  bind {fe}\n  http-response set-header X-A %[ssl_s_der(1)]\n\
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
    assert!(!out.status.success(), "expected refusal: {:?}", out);
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("expected ')' before '1"), "{err}");
}

#[test]
fn l3_sha1_with_arg_is_refused() {
    let (_crt, _der, _key) = cert();
    let fe = common::reserve_addr();
    let cfg = format!(
        "defaults\n  mode http\n  timeout connect 2s\n  timeout client 5s\n  timeout server 5s\n\
         frontend f\n  bind {fe}\n  http-response set-header X-A %[ssl_s_sha1(1)]\n\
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
    assert!(!out.status.success(), "expected refusal: {:?}", out);
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("expected ')' before '1"), "{err}");
}

fn sha1_hex(input: &[u8]) -> String {
    let d = alcyon_sample::hash::sha1_digest(input);
    let mut out = String::new();
    for b in d {
        out.push_str(&format!("{b:02X}"));
    }
    out
}
