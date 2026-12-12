// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! The `ssl_bc_is_resumed` fetch (T281).
//!
//! Alcyon refused `ssl_bc_is_resumed` at config load ("unknown fetch method"), blocking the
//! backend TLS session resumption rows. Measured on HAProxy 3.5-dev11:
//!
//! * a plaintext backend answers `0`;
//! * the first TLS handshake answers `0`, the second (new TCP connection, same server,
//!   `option httpclose` so no connection is reused) answers `1`;
//! * a `no-ssl-reuse` server answers `0` on every handshake;
//! * `ssl_bc_is_resumed(1)` is refused at load (takes no arguments);
//! * `http-response set-header x-res "%[ssl_bc_is_resumed]"` loads.
//!
//! Run against `HAProxy` with `T281_ORACLE=/path/to/haproxy`.

use crate::common;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::process::{Child, Command, Stdio};
use std::time::Duration;
use tempfile::NamedTempFile;

/// The binary under test: `HAProxy` when `T281_ORACLE` is set, Alcyon otherwise.
fn proxy_bin() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

struct Proc(Child);

impl Drop for Proc {
    fn drop(&mut self) {
        common::stop(&mut self.0);
    }
}

/// A self-signed `localhost` certificate (ECDSA), combined PEM in a temp file.
fn cert() -> NamedTempFile {
    let mut params = rcgen::CertificateParams::new(vec!["localhost".to_string()]).unwrap();
    params.subject_alt_names.push(rcgen::SanType::IpAddress(std::net::IpAddr::from([127, 0, 0, 1])));
    let key = rcgen::KeyPair::generate().unwrap();
    let c = params.self_signed(&key).unwrap();
    let mut f = NamedTempFile::new().unwrap();
    f.write_all(format!("{}{}", c.pem(), key.serialize_pem()).as_bytes()).unwrap();
    f
}

fn config(fe: SocketAddr, tls: SocketAddr, plain: SocketAddr, crt: &std::path::Path) -> String {
    format!(
        "defaults\n  mode http\n  timeout connect 5s\n  timeout client 5s\n  timeout server 5s\n  option httpclose\n\
         frontend fe\n  bind {fe}\n  http-response set-header x-res \"%[ssl_bc_is_resumed]\"\n\
         use_backend be_plain if {{ path /plain }}\n\
         use_backend be_noreuse if {{ path /noreuse }}\n\
         default_backend be_tls\n\
         backend be_tls\n  server s1 127.0.0.1:{} ssl verify none\n\
         backend be_noreuse\n  server s2 127.0.0.1:{} ssl verify none no-ssl-reuse\n\
         backend be_plain\n  server s3 127.0.0.1:{}\n\
         listen tls_be\n  bind 127.0.0.1:{} ssl crt {}\n  http-request return status 200\n\
         listen plain_be\n  bind 127.0.0.1:{}\n  http-request return status 200\n",
        tls.port(), tls.port(), plain.port(), tls.port(), crt.display(), plain.port()
    )
}

fn start(fe: SocketAddr, tls: SocketAddr, plain: SocketAddr) -> (Proc, NamedTempFile, NamedTempFile) {
    let crt = cert();
    let cfg = config(fe, tls, plain, crt.path());
    let mut f = NamedTempFile::new().unwrap();
    f.write_all(cfg.as_bytes()).unwrap();
    let child = Command::new(proxy_bin())
        .arg("-f")
        .arg(f.path())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn proxy");
    let proc = Proc(child);
    assert!(common::wait_listening(fe), "proxy never listened on {fe}");
    assert!(common::wait_listening(tls), "tls backend never listened on {tls}");
    assert!(common::wait_listening(plain), "plain backend never listened on {plain}");
    (proc, f, crt)
}

/// One GET, the response lowercased.
fn get(addr: SocketAddr, path: &str) -> String {
    let mut tcp = TcpStream::connect(addr).expect("connect");
    tcp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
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

/// The value of header `name`, or `<none>` when absent.
fn hdr(resp: &str, name: &str) -> String {
    resp.lines()
        .find_map(|l| l.strip_prefix(&format!("{name}:")))
        .map_or_else(|| "<none>".to_string(), |v| v.trim().to_string())
}

#[test]
fn v1_plaintext_backend_returns_zero() {
    let (fe, tls, plain) = (common::reserve_addr(), common::reserve_addr(), common::reserve_addr());
    let (_p, _f, _c) = start(fe, tls, plain);
    let r = get(fe, "/plain");
    assert_eq!(hdr(&r, "x-res"), "0", "{r}");
}

#[test]
fn v2_first_tls_handshake_is_not_resumed() {
    let (fe, tls, plain) = (common::reserve_addr(), common::reserve_addr(), common::reserve_addr());
    let (_p, _f, _c) = start(fe, tls, plain);
    let r = get(fe, "/tls");
    assert_eq!(hdr(&r, "x-res"), "0", "{r}");
}

#[test]
fn v3_second_tls_handshake_is_resumed() {
    let (fe, tls, plain) = (common::reserve_addr(), common::reserve_addr(), common::reserve_addr());
    let (_p, _f, _c) = start(fe, tls, plain);
    let _first = get(fe, "/tls");
    let r = get(fe, "/tls");
    assert_eq!(hdr(&r, "x-res"), "1", "{r}");
}

#[test]
fn v4_noreuse_never_resumes() {
    let (fe, tls, plain) = (common::reserve_addr(), common::reserve_addr(), common::reserve_addr());
    let (_p, _f, _c) = start(fe, tls, plain);
    let first = get(fe, "/noreuse");
    let second = get(fe, "/noreuse");
    assert_eq!(hdr(&first, "x-res"), "0", "{first}");
    assert_eq!(hdr(&second, "x-res"), "0", "{second}");
}

/// Runs the proxy's config check on a config that only contains the global `keyword`; returns the
/// exit code and the combined output.
fn config_check(rule: &str) -> (i32, String) {
    let crt = cert();
    let mut path = NamedTempFile::new().unwrap();
    let cfg = format!(
        "defaults\n  mode http\n  timeout client 2s\n  timeout server 2s\n  timeout connect 1s\n\
         frontend fe\n  bind 127.0.0.1:1\n  {rule}\n"
    );
    path.write_all(cfg.as_bytes()).unwrap();
    let out = Command::new(proxy_bin())
        .arg("-c")
        .arg("-f")
        .arg(path.path())
        .output()
        .expect("run -c");
    let code = out.status.code().unwrap_or(-1);
    let mut text = String::from_utf8_lossy(&out.stdout).into_owned();
    text.push_str(&String::from_utf8_lossy(&out.stderr));
    (code, text)
}

#[test]
fn l1_extra_argument_is_refused() {
    let (code, text) = config_check("http-response set-header x-res \"%[ssl_bc_is_resumed(1)]\"");
    assert_ne!(code, 0, "must be refused:\n{text}");
}

#[test]
fn l2_loads() {
    let (code, text) = config_check("http-response set-header x-res \"%[ssl_bc_is_resumed]\"");
    assert_eq!(code, 0, "must load:\n{text}");
}
