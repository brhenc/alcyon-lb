// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! `ssl_bc_sni` and `ssl_bc_alpn`, the backend TLS server's SNI and negotiated ALPN.
//!
//! Measured on `HAProxy` 3.5-dev11 (`/var/tmp/qwen-next-eval/oracle/haproxy`) on 2026-12-06,
//! a backend `be_tls_sni` that is a TLS server offering ALPN `http/1.1`, one
//! `be_tls_noalpn` (the same server, the client offering no ALPN) and one plaintext
//! backend, all three answering `http-response set-header X-BcSni %[ssl_bc_sni]` and
//! `X-BcAlpn %[ssl_bc_alpn]`:
//!
//! | # | request      | X-BcSni     | X-BcAlpn |
//! |---|--------------|-------------|----------|
//! | V1 | /tls-sni     | be.example  | http/1.1 |
//! | V2 | /tls-noalpn  | alt.example | <empty>  |
//! | V3 | /plain       | <empty>     | <empty>  |
//!
//! Load checks (`-c -f`): both fetches load with no argument; `%[ssl_bc_sni(1)]` and
//! `%[ssl_bc_alpn(1)]` are refused with `expected ')' before '1`.
//!
//! Set `T281_ORACLE=/path/to/haproxy` to run these tests against `HAProxy`: it passes all.

use crate::common;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use rcgen::{CertificateParams, KeyPair};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{ServerConfig, ServerConnection};

fn bin() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

/// A self-signed certificate and key for the test TLS backend.
fn certs() -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let mut params = CertificateParams::new(vec!["localhost".to_string()]).expect("params");
    params.subject_alt_names.push(rcgen::SanType::IpAddress(std::net::IpAddr::from([127, 0, 0, 1])));
    let key = KeyPair::generate().expect("key");
    let cert = params.self_signed(&key).expect("cert");
    (cert.der().clone(), PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())))
}

/// A TLS (`alpn`) or plaintext HTTP server that answers 200 to every request.
fn serve(alpn: Option<&[&str]>) -> (SocketAddr, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let cfg = alpn.map(|alpn| {
        let (cert, key) = certs();
        let mut cfg = ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![cert], key)
            .expect("server config");
        cfg.alpn_protocols = alpn.iter().map(|a| a.as_bytes().to_vec()).collect();
        Arc::new(cfg)
    });
    let handle = thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { break };
            let cfg = cfg.clone();
            thread::spawn(move || {
                stream.set_read_timeout(Some(Duration::from_secs(5))).ok();
                let reply = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
                match cfg {
                    Some(cfg) => {
                        let mut conn = ServerConnection::new(cfg).expect("conn");
                        let mut tls = rustls::Stream::new(&mut conn, &mut stream);
                        while tls.conn.is_handshaking() {
                            if tls.conn.complete_io(tls.sock).is_err() {
                                return;
                            }
                        }
                        let mut buf = [0u8; 4096];
                        loop {
                            match tls.read(&mut buf) {
                                Ok(0) | Err(_) => break,
                                Ok(_) => {
                                    if tls.write_all(reply).is_err() {
                                        break;
                                    }
                                }
                            }
                        }
                        tls.conn.send_close_notify();
                        let _ = tls.flush();
                    }
                    None => {
                        let mut buf = [0u8; 4096];
                        if matches!(stream.read(&mut buf), Ok(n) if n > 0) {
                            let _ = stream.write_all(reply);
                        }
                    }
                }
            });
        }
    });
    (addr, handle)
}

struct Proxy {
    child: Child,
    _cfg: tempfile::NamedTempFile,
}

impl Drop for Proxy {
    fn drop(&mut self) {
        common::stop(&mut self.child);
    }
}

/// The proxy of the oracle's configuration: three backends, `use_backend` on the path.
fn start(fe: SocketAddr, tls_be: SocketAddr, plain_be: SocketAddr) -> Proxy {
    let cfg = tempfile::NamedTempFile::new().expect("tmp");
    std::fs::write(
        cfg.path(),
        format!(
            "defaults\n  mode http\n  timeout connect 5s\n  timeout client 5s\n  timeout server 5s\n\
             frontend fe\n  bind 127.0.0.1:{}\n  \
             use_backend be_tls_sni if {{ path /tls-sni }}\n  \
             use_backend be_tls_noalpn if {{ path /tls-noalpn }}\n  \
             default_backend be_plain\n\
             backend be_tls_sni\n  http-response set-header X-BcSni %[ssl_bc_sni]\n  \
             http-response set-header X-BcAlpn %[ssl_bc_alpn]\n  \
             server s1 127.0.0.1:{} ssl verify none sni str(be.example) alpn http/1.1\n\
             backend be_tls_noalpn\n  http-response set-header X-BcSni %[ssl_bc_sni]\n  \
             http-response set-header X-BcAlpn %[ssl_bc_alpn]\n  \
             server s1 127.0.0.1:{} ssl verify none sni str(alt.example)\n\
             backend be_plain\n  http-response set-header X-BcSni %[ssl_bc_sni]\n  \
             http-response set-header X-BcAlpn %[ssl_bc_alpn]\n  \
             server s1 127.0.0.1:{}\n",
            fe.port(),
            tls_be.port(),
            tls_be.port(),
            plain_be.port()
        ),
    )
    .expect("write config");
    let mut child = Command::new(bin())
        .arg("-f")
        .arg(cfg.path())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn proxy");
    let deadline = Instant::now() + Duration::from_secs(5);
    while TcpStream::connect(fe).is_err() {
        assert!(Instant::now() < deadline, "proxy never listened on {fe}");
        thread::sleep(Duration::from_millis(20));
    }
    Proxy { child, _cfg: cfg }
}

/// One GET over plain TCP; the response, lowercased.
fn get(addr: SocketAddr, path: &str) -> String {
    let mut c = TcpStream::connect(addr).expect("connect");
    c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    c.write_all(format!("GET {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n").as_bytes()).unwrap();
    let mut resp = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        match c.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => resp.extend_from_slice(&buf[..n]),
        }
    }
    String::from_utf8_lossy(&resp).to_lowercase()
}

fn hdr(resp: &str, name: &str) -> Option<String> {
    resp.lines().find_map(|l| {
        let (k, v) = l.split_once(':')?;
        k.trim().eq_ignore_ascii_case(name).then(|| v.trim().to_string())
    })
}

#[test]
fn tls_backend_reports_sni_and_alpn() {
    let (tls_be, _t) = serve(Some(&["http/1.1"]));
    let (plain_be, _p) = serve(None);
    let fe = common::reserve_addr();
    let _proxy = start(fe, tls_be, plain_be);
    let r = get(fe, "/tls-sni");
    assert!(r.starts_with("http/1.1 200"), "{r}");
    assert_eq!(hdr(&r, "x-bcsni").as_deref(), Some("be.example"), "{r}");
    assert_eq!(hdr(&r, "x-bcalpn").as_deref(), Some("http/1.1"), "{r}");
}

#[test]
fn tls_backend_without_alpn_reports_sni_only() {
    let (tls_be, _t) = serve(Some(&["http/1.1"]));
    let (plain_be, _p) = serve(None);
    let fe = common::reserve_addr();
    let _proxy = start(fe, tls_be, plain_be);
    let r = get(fe, "/tls-noalpn");
    assert!(r.starts_with("http/1.1 200"), "{r}");
    assert_eq!(hdr(&r, "x-bcsni").as_deref(), Some("alt.example"), "{r}");
    assert_eq!(hdr(&r, "x-bcalpn").as_deref(), Some(""), "{r}");
}

#[test]
fn plain_backend_reports_nothing() {
    let (tls_be, _t) = serve(Some(&["http/1.1"]));
    let (plain_be, _p) = serve(None);
    let fe = common::reserve_addr();
    let _proxy = start(fe, tls_be, plain_be);
    let r = get(fe, "/plain");
    assert!(r.starts_with("http/1.1 200"), "{r}");
    assert_eq!(hdr(&r, "x-bcsni").as_deref(), Some(""), "{r}");
    assert_eq!(hdr(&r, "x-bcalpn").as_deref(), Some(""), "{r}");
}

fn refusal(rule: &str) -> String {
    let mut f = tempfile::NamedTempFile::new().unwrap();
    let fe = common::reserve_addr();
    write!(f, "defaults\n  mode http\n  timeout client 5s\nfrontend f\n  bind 127.0.0.1:{}\n  {rule}\n", fe.port()).unwrap();
    let out = Command::new(bin()).arg("-c").arg("-f").arg(f.path()).output().unwrap();
    assert!(!out.status.success(), "{rule} loaded");
    String::from_utf8_lossy(&out.stderr).to_string()
}

#[test]
fn load_accepts_both_fetches() {
    let mut f = tempfile::NamedTempFile::new().unwrap();
    let fe = common::reserve_addr();
    write!(
        f,
        "defaults\n  mode http\n  timeout client 5s\nfrontend f\n  bind 127.0.0.1:{}\n  http-response set-header X-A %[ssl_bc_sni]\n  http-response set-header X-B %[ssl_bc_alpn]\n",
        fe.port()
    )
    .unwrap();
    let out = Command::new(bin()).arg("-c").arg("-f").arg(f.path()).output().unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
}

#[test]
fn load_refuses_sni_with_an_argument() {
    let e = refusal("http-response set-header X-A %[ssl_bc_sni(1)]");
    assert!(e.contains("expected ')' before '1"), "{e}");
}

#[test]
fn load_refuses_alpn_with_an_argument() {
    let e = refusal("http-response set-header X-A %[ssl_bc_alpn(1)]");
    assert!(e.contains("expected ')' before '1"), "{e}");
}
