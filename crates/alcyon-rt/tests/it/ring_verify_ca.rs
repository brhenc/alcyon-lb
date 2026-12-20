// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! `ring` `server ... ssl verify required ca-file <path>`: config load and live TLS forwarding.
//!
//! Every row was measured on `HAProxy` 3.5-dev11: set `CHECK_BIN=/var/tmp/qwen-next-eval/oracle/haproxy`
//! to run the same file against it.

use crate::common;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{channel, Receiver};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

struct Proxy(Child);

impl Drop for Proxy {
    fn drop(&mut self) {
        common::stop(&mut self.0);
    }
}

fn bin() -> String {
    std::env::var("CHECK_BIN").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

fn dir(tag: &str) -> std::path::PathBuf {
    use std::sync::atomic::{AtomicU64, Ordering};
    static N: AtomicU64 = AtomicU64::new(0);
    let d = std::env::temp_dir().join(format!("alcyon-ringverify-{tag}-{}-{}-{}", common::h3_path_name(), std::process::id(), N.fetch_add(1, Ordering::SeqCst)));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// A CA and a leaf signed by it, with SAN `IP:127.0.0.1`. Returns (ca.pem, leaf.pem, leaf.key).
fn make_ca_and_leaf(d: &std::path::Path, name: &str) -> (std::path::PathBuf, std::path::PathBuf, std::path::PathBuf) {
    use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, KeyPair, SanType};

    let mut ca_p = CertificateParams::new(Vec::<String>::new()).expect("ca params");
    ca_p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_p.distinguished_name.push(DnType::CommonName, format!("{name} CA"));
    let ca_k = KeyPair::generate().expect("ca key");
    let ca_c = ca_p.self_signed(&ca_k).expect("ca cert");
    let ca_path = d.join(format!("{name}-ca.pem"));
    std::fs::write(&ca_path, ca_c.pem()).expect("write ca");

    let mut leaf_p = CertificateParams::new(Vec::<String>::new()).expect("leaf params");
    leaf_p.distinguished_name.push(DnType::CommonName, format!("{name} leaf"));
    leaf_p.subject_alt_names = vec![SanType::IpAddress(std::net::IpAddr::from([127, 0, 0, 1]))];
    let leaf_k = KeyPair::generate().expect("leaf key");
    let leaf_c = leaf_p.signed_by(&leaf_k, &ca_c, &ca_k).expect("leaf cert");
    let leaf_cert = d.join(format!("{name}-leaf.pem"));
    let leaf_key = d.join(format!("{name}-leaf.key"));
    std::fs::write(&leaf_cert, leaf_c.pem()).expect("write leaf cert");
    std::fs::write(&leaf_key, leaf_k.serialize_pem()).expect("write leaf key");
    (ca_path, leaf_cert, leaf_key)
}

/// A TLS server that accepts connections, handshakes and reads one line per connection.
/// Returns its address and a receiver of the lines it got.
fn tls_server(cert: &std::path::Path, key: &std::path::Path) -> (SocketAddr, Receiver<String>) {
    use rustls::pki_types::pem::PemObject;

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let (tx, rx) = channel::<String>();
    let tx = Arc::new(Mutex::new(tx));
    let cert_pem = std::fs::read_to_string(cert).expect("read cert");
    let key_pem = std::fs::read_to_string(key).expect("read key");
    thread::spawn(move || {
        let certs = rustls::pki_types::CertificateDer::pem_slice_iter(cert_pem.as_bytes())
            .collect::<Result<Vec<_>, _>>()
            .expect("cert der");
        let key = rustls::pki_types::PrivateKeyDer::Pkcs8(
            rustls::pki_types::pem::PemObject::from_pem_slice(key_pem.as_bytes()).expect("key pem"),
        );
        let cfg = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .expect("server config");
        for stream in listener.incoming() {
            let Ok(s) = stream else { break };
            let tx = Arc::clone(&tx);
            let cfg = cfg.clone();
            thread::spawn(move || {
                let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
                let _ = s.set_write_timeout(Some(Duration::from_secs(5)));
                let conn = match rustls::ServerConnection::new(Arc::new(cfg)) {
                    Ok(c) => c,
                    Err(_) => return,
                };
                let mut tls = rustls::StreamOwned::new(conn, s);
                let mut total = Vec::new();
                let mut buf = [0u8; 4096];
                loop {
                    match tls.read(&mut buf) {
                        Ok(0) => break,
                        Ok(n) => total.extend_from_slice(&buf[..n]),
                        Err(_) => break,
                    }
                }
                if !total.is_empty() {
                    let _ = tx.lock().map(|t| t.send(String::from_utf8_lossy(&total).into_owned()));
                }
            });
        }
    });
    (addr, rx)
}

fn check_config(cfg: &str) -> (i32, String) {
    let d = dir("check");
    let path = d.join("p.cfg");
    std::fs::write(&path, cfg).expect("write cfg");
    let out = Command::new(bin())
        .arg("-c")
        .arg("-f")
        .arg(&path)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .expect("run -c");
    let mut text = String::from_utf8_lossy(&out.stdout).into_owned();
    text.push_str(&String::from_utf8_lossy(&out.stderr));
    (out.status.code().unwrap_or(-1), text)
}

/// An HTTP frontend that logs to `ring@myring`.
fn live_config(ring_server_line: &str, tls_addr: SocketAddr, fe: SocketAddr) -> String {
    format!(
        "global\n  log ring@myring local0\nring myring\n  server s1 {tls_addr} {ring_server_line}\n\
         frontend fe\n  mode http\n  bind {fe}\n  option dontlognull\n  log ring@myring local0\n  log-format \"%t %ST\"\n  http-request return status 200\n"
    )
}

fn start_proxy(cfg: &str) -> (Proxy, std::path::PathBuf) {
    let d = dir("live");
    let path = d.join("p.cfg");
    std::fs::write(&path, cfg).expect("write cfg");
    let child = Command::new(bin())
        .arg("-f")
        .arg(&path)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn");
    (Proxy(child), d)
}

fn request(fe: SocketAddr) -> String {
    let mut c = TcpStream::connect(fe).expect("connect fe");
    c.write_all(b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n").expect("write");
    let mut resp = String::new();
    let _ = c.read_to_string(&mut resp);
    resp
}

fn recv_line(rx: &Receiver<String>, timeout: Duration) -> Option<String> {
    rx.recv_timeout(timeout).ok()
}

#[test]
fn r1_verify_required_with_valid_ca_file_loads() {
    let d = dir("r1");
    let (ca, _leaf, _key) = make_ca_and_leaf(&d, "r1");
    let cfg = format!("ring myring\n  server s1 127.0.0.1:1514 ssl verify required ca-file {}\n", ca.display());
    let (rc, text) = check_config(&cfg);
    assert_eq!(rc, 0, "R1: rc={rc}\n{text}");
}

#[test]
fn r2_verify_none_still_loads() {
    let cfg = "ring myring\n  server s1 127.0.0.1:1514 ssl verify none\n";
    let (rc, text) = check_config(cfg);
    assert_eq!(rc, 0, "R2: rc={rc}\n{text}");
}

#[test]
fn r3_verify_bogus_is_refused_with_haproxy_message() {
    let cfg = "ring myring\n  server s1 127.0.0.1:1514 ssl verify bogus\n";
    let (rc, text) = check_config(cfg);
    assert_eq!(rc, 1, "R3: rc={rc}\n{text}");
    assert!(text.contains("'verify' : unknown verify method 'bogus', only 'none' and 'required' are supported."), "R3 message:\n{text}");
}

#[test]
fn r4_missing_ca_file_is_refused_at_load() {
    let d = dir("r4");
    let missing = d.join("no-such-ca.pem");
    let cfg = format!("ring myring\n  server s1 127.0.0.1:1514 ssl verify required ca-file {}\n", missing.display());
    let (rc, text) = check_config(&cfg);
    assert_eq!(rc, 1, "R4: rc={rc}\n{text}");

    let cfg2 = "ring myring\n  server s1 127.0.0.1:1514 ssl verify required ca-file\n";
    let (rc2, text2) = check_config(cfg2);
    assert_eq!(rc2, 1, "R4 (missing path): rc={rc2}\n{text2}");
}

#[test]
fn r5_trusted_cert_forwards_the_line() {
    let d = dir("r5");
    let (ca, leaf, key) = make_ca_and_leaf(&d, "r5");
    let (tls_addr, rx) = tls_server(&leaf, &key);
    let fe = common::reserve_addr();
    let cfg = live_config(&format!("ssl verify required ca-file {}", ca.display()), tls_addr, fe);
    let (_proxy, _d) = start_proxy(&cfg);
    assert!(common::wait_listening(fe), "frontend did not start");
    let resp = request(fe);
    assert!(resp.starts_with("HTTP/1.1 200"), "{resp:?}");
    let line = recv_line(&rx, Duration::from_secs(10)).expect("the trusted line never arrived");
    assert!(line.contains("200"), "{line:?}");
}

#[test]
fn r6_untrusted_cert_drops_the_line() {
    let d = dir("r6");
    let (_ca_untrusted, leaf, key) = make_ca_and_leaf(&d, "r6-untrusted");
    let (ca_trusted, _l, _k) = make_ca_and_leaf(&d, "r6-ca");
    let (tls_addr, rx) = tls_server(&leaf, &key);
    let fe = common::reserve_addr();
    let cfg = live_config(&format!("ssl verify required ca-file {}", ca_trusted.display()), tls_addr, fe);
    let (_proxy, _d) = start_proxy(&cfg);
    assert!(common::wait_listening(fe), "frontend did not start");
    let resp = request(fe);
    assert!(resp.starts_with("HTTP/1.1 200"), "{resp:?}");
    assert!(recv_line(&rx, Duration::from_secs(5)).is_none(), "the untrusted line arrived");
}

#[test]
fn r7_verify_none_against_untrusted_cert_forwards() {
    let d = dir("r7");
    let (_ca, leaf, key) = make_ca_and_leaf(&d, "r7");
    let (tls_addr, rx) = tls_server(&leaf, &key);
    let fe = common::reserve_addr();
    let cfg = live_config("ssl verify none", tls_addr, fe);
    let (_proxy, _d) = start_proxy(&cfg);
    assert!(common::wait_listening(fe), "frontend did not start");
    let resp = request(fe);
    assert!(resp.starts_with("HTTP/1.1 200"), "{resp:?}");
    let line = recv_line(&rx, Duration::from_secs(10)).expect("the verify-none line never arrived");
    assert!(line.contains("200"), "{line:?}");
}

#[test]
fn r8_verify_required_without_ca_file_is_refused() {
    let cfg = "ring myring\n  server s1 127.0.0.1:1514 ssl verify required\n";
    let (rc, text) = check_config(cfg);
    assert_eq!(rc, 1, "R8: rc={rc}\n{text}");
    assert!(text.contains("verify is enabled by default but no CA file specified"), "{text}");
}

#[test]
fn r9_verify_required_without_ca_file_with_global_none_is_refused() {
    let cfg = "global\n  ssl-server-verify none\nring myring\n  server s1 127.0.0.1:1514 ssl verify required\n";
    let (rc, text) = check_config(cfg);
    assert_eq!(rc, 1, "R9: rc={rc}\n{text}");
    assert!(text.contains("verify is enabled but no CA file specified"), "{text}");
    assert!(!text.contains("by default"), "{text}");
}

#[test]
fn r10_ca_base_rebases_relative_ca_file() {
    let d = dir("r10");
    let (ca, _leaf, _key) = make_ca_and_leaf(&d, "r10");
    let base = d.join("base");
    std::fs::create_dir_all(&base).expect("mkdir base");
    let rel = base.join("ca.pem");
    std::fs::copy(&ca, &rel).expect("copy ca");
    let cfg = format!("global\n  ca-base {}\nring myring\n  server s1 127.0.0.1:1514 ssl verify required ca-file ca.pem\n", base.display());
    let (rc, text) = check_config(&cfg);
    assert_eq!(rc, 0, "R10: rc={rc}\n{text}");
}

/// A ring `ssl` server that names no `verify` takes the global `ssl-server-verify`, which is
/// `required` unless the global section says `none`: HAProxy refuses the line without a CA file.
#[test]
fn r11_ssl_without_verify_defaults_to_required() {
    let cfg = "ring myring\n  server s1 127.0.0.1:1514 ssl\n";
    let (rc, text) = check_config(cfg);
    assert_eq!(rc, 1, "R11: rc={rc}\n{text}");
    assert!(text.contains("verify is enabled by default but no CA file specified"), "{text}");
}

/// `ssl-server-verify none` in the global section makes the unverified default explicit.
#[test]
fn r12_ssl_without_verify_under_global_none_loads() {
    let cfg = "global\n  ssl-server-verify none\nring myring\n  server s1 127.0.0.1:1514 ssl\n";
    let (rc, text) = check_config(cfg);
    assert_eq!(rc, 0, "R12: rc={rc}\n{text}");
}

/// The `ca-file` error names the server once, quoted once, as HAProxy's does.
#[test]
fn r13_ca_file_error_quotes_the_server_once() {
    let cfg = "ring myring\n  server s1 127.0.0.1:1514 ssl verify required ca-file /nonexistent/ca.pem\n";
    let (rc, text) = check_config(cfg);
    assert_eq!(rc, 1, "R13: rc={rc}\n{text}");
    assert!(!text.contains("''server"), "{text}");
    assert!(text.contains("'ca-file' : unable to load /nonexistent/ca.pem"), "{text}");
}
