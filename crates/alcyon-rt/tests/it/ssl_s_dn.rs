// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! `ssl_s_s_dn` and `ssl_s_i_dn`: the subject and issuer DN of the backend server's TLS
//! certificate (`smp_fetch_ssl_x_s_dn`/`smp_fetch_ssl_x_i_dn`, `src/ssl_sample.c`).
//!
//! Measured on `HAProxy` 3.5-dev11 (`/var/tmp/qwen-next-eval/oracle/haproxy`) on 2026-12-06,
//! a backend `be_tls` presenting a leaf cert `/C=US/O=BeSrvOrg/CN=be.example` signed by CA
//! `/C=US/O=BeCAOrg/CN=BeTestCA`, and a plaintext backend:
//!
//! | # | request | X-SDN | X-SDN-CN | X-SDN-RFC | X-IDN | X-IDN-CN |
//! |---|---------|-------|----------|-----------|-------|----------|
//! | V1 | /tls | /C=US/O=BeSrvOrg/CN=be.example | be.example | CN=be.example,O=BeSrvOrg,C=US | /C=US/O=BeCAOrg/CN=BeTestCA | BeTestCA |
//! | V2 | /plain | <empty> | | | <empty> | |
//!
//! Load checks (`-c -f`): `%[ssl_s_s_dn(,0,rfc2253)]` and `%[ssl_s_i_dn(cn)]` load;
//! `%[ssl_s_s_dn(,0,bogus)]` is refused ("only rfc2253 or a blank value are currently supported");
//! `%[ssl_s_i_dn(cn,1,rfc2253,extra)]` is refused ("expected ')' before ',extra").
//!
//! Set `T281_ORACLE=/path/to/haproxy` to run these tests against `HAProxy`.

use crate::common;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use rcgen::{BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{ServerConfig, ServerConnection};

fn bin() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

/// The CA `/C=US/O=BeCAOrg/CN=BeTestCA` and the leaf `/C=US/O=BeSrvOrg/CN=be.example` it signs.
fn leaf_cert() -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let mut ca_p = CertificateParams::new(Vec::<String>::new()).expect("ca params");
    ca_p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_p.distinguished_name = rcgen::DistinguishedName::new();
    ca_p.distinguished_name.push(DnType::CountryName, "US");
    ca_p.distinguished_name.push(DnType::OrganizationName, "BeCAOrg");
    ca_p.distinguished_name.push(DnType::CommonName, "BeTestCA");
    let ca_k = KeyPair::generate().expect("ca key");
    let ca_c = ca_p.self_signed(&ca_k).expect("ca cert");

    let mut leaf_p = CertificateParams::new(Vec::<String>::new()).expect("leaf params");
    leaf_p.distinguished_name = rcgen::DistinguishedName::new();
    leaf_p.distinguished_name.push(DnType::CountryName, "US");
    leaf_p.distinguished_name.push(DnType::OrganizationName, "BeSrvOrg");
    leaf_p.distinguished_name.push(DnType::CommonName, "be.example");
    leaf_p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let leaf_k = KeyPair::generate().expect("leaf key");
    let leaf_c = leaf_p.signed_by(&leaf_k, &ca_c, &ca_k).expect("leaf cert");
    (leaf_c.der().clone(), PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_k.serialize_der())))
}

/// A TLS server presenting the leaf cert, or a plaintext HTTP server, answering 200.
fn serve(tls: bool) -> (SocketAddr, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let cfg = tls.then(|| {
        let (cert, key) = leaf_cert();
        let mut cfg = ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![cert], key)
            .expect("server config");
        cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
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

/// The proxy of the oracle's configuration: two backends, `use_backend` on the path.
fn start(fe: SocketAddr, tls_be: SocketAddr, plain_be: SocketAddr) -> Proxy {
    let cfg = tempfile::NamedTempFile::new().expect("tmp");
    std::fs::write(
        cfg.path(),
        format!(
            "defaults\n  mode http\n  timeout connect 5s\n  timeout client 5s\n  timeout server 5s\n\
             frontend fe\n  bind 127.0.0.1:{}\n  \
             use_backend be_tls if {{ path /tls }}\n  \
             default_backend be_plain\n\
             backend be_tls\n  http-response set-header X-SDN %[ssl_s_s_dn]\n  \
             http-response set-header X-SDN-CN %[ssl_s_s_dn(cn)]\n  \
             http-response set-header X-SDN-RFC %[ssl_s_s_dn(,0,rfc2253)]\n  \
             http-response set-header X-IDN %[ssl_s_i_dn]\n  \
             http-response set-header X-IDN-CN %[ssl_s_i_dn(cn)]\n  \
             server s1 127.0.0.1:{} ssl verify none\n\
             backend be_plain\n  http-response set-header X-SDN %[ssl_s_s_dn]\n  \
             http-response set-header X-IDN %[ssl_s_i_dn]\n  \
             server s1 127.0.0.1:{}\n",
            fe.port(),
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

/// One GET over plain TCP; the response as sent (the DN values keep their case: review, C0297).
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
    String::from_utf8_lossy(&resp).into_owned()
}

fn hdr(resp: &str, name: &str) -> Option<String> {
    resp.lines().find_map(|l| {
        let (k, v) = l.split_once(':')?;
        k.trim().eq_ignore_ascii_case(name).then(|| v.trim().to_string())
    })
}

#[test]
fn v1_subject_dn_of_the_backend_server_certificate() {
    let (tls_be, _t) = serve(true);
    let (plain_be, _p) = serve(false);
    let fe = common::reserve_addr();
    let _proxy = start(fe, tls_be, plain_be);
    let r = get(fe, "/tls");
    assert!(r.to_ascii_lowercase().starts_with("http/1.1 200"), "{r}");
    assert_eq!(hdr(&r, "x-sdn").as_deref(), Some("/C=US/O=BeSrvOrg/CN=be.example"), "{r}");
    assert_eq!(hdr(&r, "x-sdn-cn").as_deref(), Some("be.example"), "{r}");
    assert_eq!(hdr(&r, "x-sdn-rfc").as_deref(), Some("CN=be.example,O=BeSrvOrg,C=US"), "{r}");
}

#[test]
fn v2_issuer_dn_of_the_backend_server_certificate() {
    let (tls_be, _t) = serve(true);
    let (plain_be, _p) = serve(false);
    let fe = common::reserve_addr();
    let _proxy = start(fe, tls_be, plain_be);
    let r = get(fe, "/tls");
    assert!(r.to_ascii_lowercase().starts_with("http/1.1 200"), "{r}");
    assert_eq!(hdr(&r, "x-idn").as_deref(), Some("/C=US/O=BeCAOrg/CN=BeTestCA"), "{r}");
    assert_eq!(hdr(&r, "x-idn-cn").as_deref(), Some("BeTestCA"), "{r}");
}

#[test]
fn v3_plaintext_backend_gives_no_sample() {
    let (tls_be, _t) = serve(true);
    let (plain_be, _p) = serve(false);
    let fe = common::reserve_addr();
    let _proxy = start(fe, tls_be, plain_be);
    let r = get(fe, "/plain");
    assert!(r.to_ascii_lowercase().starts_with("http/1.1 200"), "{r}");
    assert_eq!(hdr(&r, "x-sdn").as_deref(), Some(""), "{r}");
    assert_eq!(hdr(&r, "x-idn").as_deref(), Some(""), "{r}");
}

fn load_check(rule: &str) -> (i32, String) {
    let mut f = tempfile::NamedTempFile::new().unwrap();
    let fe = common::reserve_addr();
    write!(
        f,
        "defaults\n  mode http\n  timeout client 5s\nfrontend f\n  bind 127.0.0.1:{}\n  {rule}\n",
        fe.port()
    )
    .unwrap();
    let out = Command::new(bin()).arg("-c").arg("-f").arg(f.path()).output().unwrap();
    (out.status.code().unwrap_or(-1), String::from_utf8_lossy(&out.stderr).to_string())
}

#[test]
fn l1_dn_fetches_load() {
    let (code, err) = load_check("http-response set-header X-A %[ssl_s_s_dn(,0,rfc2253)]");
    assert_eq!(code, 0, "{err}");
    let (code, err) = load_check("http-response set-header X-A %[ssl_s_i_dn(cn)]");
    assert_eq!(code, 0, "{err}");
}

#[test]
fn l2_bogus_format_is_refused() {
    let (code, err) = load_check("http-response set-header X-A %[ssl_s_s_dn(,0,bogus)]");
    assert_ne!(code, 0, "{err}");
    assert!(err.contains("only rfc2253 or a blank value are currently supported"), "{err}");
}

#[test]
fn l3_extra_argument_is_refused() {
    let (code, err) = load_check("http-response set-header X-A %[ssl_s_i_dn(cn,1,rfc2253,extra)]");
    assert_ne!(code, 0, "{err}");
    assert!(err.contains("expected ')' before ',extra"), "{err}");
}
