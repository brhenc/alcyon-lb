// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! `ssl_fc_crtname`: the filename/name of the certificate selected for the frontend TLS
//! connection (`smp_fetch_ssl_fc_crtname`).
//!
//! Measured on `HAProxy` 3.5-dev11 (`/var/tmp/qwen-next-eval/oracle/haproxy`) on 2026-12-06
//! with two self-signed EC certificates: `<a.pem>` (`CN=a.example`, `SAN=DNS:a.example`) and
//! `<b.pem>` (`CN=b.example`, `SAN=DNS:b.example`), and the config below (V1-V3):
//!
//! ```text
//! defaults
//!     mode http
//!     timeout connect 1s
//!     timeout client 2s
//!     timeout server 2s
//! frontend f
//!     bind 127.0.0.1:<tls_port> ssl crt <a.pem> crt <b.pem>
//!     bind 127.0.0.1:<plain_port>
//!     http-request return status 200 content-type text/plain lf-string "crt=%[ssl_fc_crtname]"
//! ```
//!
//! | # | connection | oracle |
//! |---|---|---|
//! | V1 | TLS to `<tls_port>` with SNI `a.example` | `200`, body `crt=<a.pem>` |
//! | V2 | TLS to `<tls_port>` with SNI `b.example` | `200`, body `crt=<b.pem>` |
//! | V3 | plain HTTP to `<plain_port>` | `200`, body `crt=` |
//!
//! Load check (`<bin> -c -f`): `http-request return status 200 content-type text/plain lf-string
//! "crt=%[ssl_fc_crtname]"` is valid (`rc=0`). The task's L1 row wrote the rule without
//! `content-type`; the oracle refuses that (`a content type must be defined with a log-format
//! payload`, rc=1), so the row is corrected to the config the other rows use.
//!
//! Set `T281_ORACLE=/path/to/haproxy` to run these tests against `HAProxy`: it passes all.

use crate::common;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tempfile::{NamedTempFile, TempDir};

fn bin() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

/// A self-signed certificate with `CN=<name>` and `SAN=DNS:<name>`, written to `dir`.
fn cert(dir: &TempDir, name: &str) -> (String, rustls::pki_types::CertificateDer<'static>) {
    let ck = rcgen::generate_simple_self_signed(vec![name.to_string()]).expect("cert");
    let path = dir.path().join(format!("{name}.pem"));
    std::fs::write(&path, format!("{}{}", ck.cert.pem(), ck.key_pair.serialize_pem())).expect("write pem");
    (path.display().to_string(), ck.cert.der().clone())
}

struct Proxy {
    child: std::process::Child,
    tls_addr: SocketAddr,
    plain_addr: SocketAddr,
    _cfg: NamedTempFile,
    stderr: Arc<std::sync::Mutex<String>>,
}

impl Drop for Proxy {
    fn drop(&mut self) {
        common::stop(&mut self.child);
    }
}

impl Proxy {
    fn stderr(&self) -> String {
        self.stderr.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clone()
    }
}

fn start(a_path: &str, b_path: &str) -> Proxy {
    let tls_addr = common::reserve_addr();
    let plain_addr = common::reserve_addr();
    let mut f = NamedTempFile::new().expect("tmp");
    let cfg = format!(
        "defaults\n  mode http\n  timeout connect 1s\n  timeout client 2s\n  timeout server 2s\n\
         frontend f\n  bind 127.0.0.1:{} ssl crt {a_path} crt {b_path}\n  bind 127.0.0.1:{}\n  \
         http-request return status 200 content-type text/plain lf-string \"crt=%[ssl_fc_crtname]\"\n",
        tls_addr.port(),
        plain_addr.port()
    );
    f.write_all(cfg.as_bytes()).unwrap();
    let mut child = Command::new(bin())
        .arg("-f")
        .arg(f.path())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn");
    let err = child.stderr.take().expect("stderr");
    let stderr = Arc::new(std::sync::Mutex::new(String::new()));
    let sink = Arc::clone(&stderr);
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
        common::wait_listening(tls_addr) && common::wait_listening(plain_addr),
        "proxy never listened ({}): {}",
        bin(),
        stderr.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    );
    Proxy { child, tls_addr, plain_addr, _cfg: f, stderr }
}

fn https_get(addr: SocketAddr, sni: &str, cert: &rustls::pki_types::CertificateDer<'static>) -> String {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.clone()).expect("root");
    let cfg = rustls::ClientConfig::builder().with_root_certificates(roots).with_no_client_auth();
    let name = rustls::pki_types::ServerName::try_from(sni.to_string()).expect("sni");
    let mut conn = rustls::ClientConnection::new(Arc::new(cfg), name).expect("client");
    let mut tcp = TcpStream::connect(addr).expect("connect");
    tcp.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    let mut tls = rustls::Stream::new(&mut conn, &mut tcp);
    tls.write_all(b"GET / HTTP/1.1\r\nHost: a.example\r\nConnection: close\r\n\r\n").expect("write");
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    while let Ok(n) = tls.read(&mut buf) {
        if n == 0 {
            break;
        }
        out.extend_from_slice(&buf[..n]);
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn plain_get(addr: SocketAddr) -> Vec<u8> {
    let mut tcp = TcpStream::connect(addr).expect("connect");
    tcp.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    let _ = tcp.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    while let Ok(n) = tcp.read(&mut buf) {
        if n == 0 {
            break;
        }
        out.extend_from_slice(&buf[..n]);
    }
    out
}

#[test]
fn ssl_fc_crtname_v1_sni_a_example_serves_a_pem() {
    let dir = TempDir::new().unwrap();
    let (a_path, a_der) = cert(&dir, "a.example");
    let (_b_path, _b_der) = cert(&dir, "b.example");
    let proxy = start(&a_path, &_b_path);

    let resp = https_get(proxy.tls_addr, "a.example", &a_der);
    assert!(resp.starts_with("HTTP/1.1 200"), "TLS request must be served, got {resp:?}");
    assert!(
        resp.contains(&format!("crt={a_path}")),
        "body must name the a.example certificate, got {resp:?} (stderr: {})",
        proxy.stderr()
    );
}

#[test]
fn ssl_fc_crtname_v2_sni_b_example_serves_b_pem() {
    let dir = TempDir::new().unwrap();
    let (a_path, _a_der) = cert(&dir, "a.example");
    let (b_path, b_der) = cert(&dir, "b.example");
    let proxy = start(&a_path, &b_path);

    let resp = https_get(proxy.tls_addr, "b.example", &b_der);
    assert!(resp.starts_with("HTTP/1.1 200"), "TLS request must be served, got {resp:?}");
    assert!(
        resp.contains(&format!("crt={b_path}")),
        "body must name the b.example certificate, got {resp:?} (stderr: {})",
        proxy.stderr()
    );
}

#[test]
fn ssl_fc_crtname_v3_plain_connection_has_no_sample() {
    let dir = TempDir::new().unwrap();
    let (a_path, _a_der) = cert(&dir, "a.example");
    let (b_path, _b_der) = cert(&dir, "b.example");
    let proxy = start(&a_path, &b_path);

    let resp = plain_get(proxy.plain_addr);
    let resp = String::from_utf8_lossy(&resp).into_owned();
    assert!(resp.starts_with("HTTP/1.1 200"), "plain request must be served, got {resp:?}");
    assert!(
        resp.contains("crt=") && !resp.contains("crt=/"),
        "a plain connection has no crtname, got {resp:?} (stderr: {})",
        proxy.stderr()
    );
}

#[test]
fn ssl_fc_crtname_l1_load_check_is_valid() {
    let dir = TempDir::new().unwrap();
    let (a_path, _a_der) = cert(&dir, "a.example");
    let (b_path, _b_der) = cert(&dir, "b.example");
    let mut f = NamedTempFile::new().expect("tmp");
    let cfg = format!(
        "defaults\n  mode http\n  timeout connect 1s\n  timeout client 2s\n  timeout server 2s\n\
         frontend f\n  bind 127.0.0.1:{} ssl crt {a_path} crt {b_path}\n  \
         http-request return status 200 content-type text/plain lf-string \"crt=%[ssl_fc_crtname]\"\n",
        common::reserve_addr().port()
    );
    f.write_all(cfg.as_bytes()).unwrap();
    let out = Command::new(bin()).arg("-c").arg("-f").arg(f.path()).output().expect("run");
    assert!(
        out.status.success(),
        "load check must be valid ({}): {}",
        bin(),
        String::from_utf8_lossy(&out.stderr)
    );
}
