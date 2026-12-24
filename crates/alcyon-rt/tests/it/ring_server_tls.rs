// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! `ring` `server ... sni <expr> ssl-min-ver <v> ssl-max-ver <v>`.
//!
//! Measured on the reference `HAProxy` (3.5-dev11, 2026-12-06): a ring whose server is
//! `ssl verify none sni str(logs.example) ssl-min-ver TLSv1.3 ssl-max-ver TLSv1.3` sends the
//! SNI and negotiates exactly TLS 1.3; the event reaches the collector over that connection.
//!
//! V1: the local TLS server records the client SNI and the negotiated version.
//! V2: the same connection carries the syslog event.
//! L1: `sni str(logs.example) ssl-min-ver TLSv1.2 ssl-max-ver TLSv1.3` loads (`rc=0`).
//! L2: `sni` with no argument is refused (`rc=1`).
//! L3: `ssl-min-ver BOGUS` is refused (`rc=1`).
//!
//! Set `T281_ORACLE=/path/to/haproxy` to run these tests against `HAProxy`: it passes all.

use crate::common;

use std::io::{Read, Write};
use std::net::TcpListener;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;

fn bin() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

/// What the local TLS server saw.
#[derive(Default, Clone)]
struct Seen {
    sni: Option<String>,
    version: Option<String>,
    payload: Vec<u8>,
}

/// A local TLS server for `logs.example`, recording what the client sent. Returns the port
/// and the recorder.
fn tls_server() -> (u16, Arc<Mutex<Seen>>) {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let cert = rcgen::generate_simple_self_signed(vec!["logs.example".to_string()]).expect("cert");
    let cert_der = rustls::pki_types::CertificateDer::from(cert.cert.der().to_vec());
    let key_der = rustls::pki_types::PrivateKeyDer::Pkcs8(
        rustls::pki_types::PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der()),
    );
    let mut server_cfg = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)
        .expect("server config");
    server_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let seen = Arc::new(Mutex::new(Seen::default()));
    let seen2 = Arc::clone(&seen);
    std::thread::spawn(move || {
        let (mut sock, _) = listener.accept().expect("accept");
        sock.set_read_timeout(Some(Duration::from_secs(20))).ok();
        let mut conn = rustls::ServerConnection::new(Arc::new(server_cfg)).expect("conn");
        // Handshake: pump until the connection is established.
        loop {
            let mut progress = false;
            while conn.wants_write() {
                match conn.write_tls(&mut sock) {
                    Ok(0) => break,
                    Ok(_) => progress = true,
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                    Err(e) => panic!("server write_tls: {e}"),
                }
            }
            if conn.is_handshaking() {
                match conn.read_tls(&mut sock) {
                    Ok(0) => {}
                    Ok(_) => {
                        let _ = conn.process_new_packets().expect("process_new_packets");
                        progress = true;
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                    Err(e) => panic!("server read_tls: {e}"),
                }
            }
            while conn.wants_write() {
                match conn.write_tls(&mut sock) {
                    Ok(0) => break,
                    Ok(_) => progress = true,
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                    Err(e) => panic!("server write_tls: {e}"),
                }
            }
            if !conn.is_handshaking() {
                break;
            }
            if !progress {
                std::thread::sleep(Duration::from_millis(5));
            }
        }
        let (sni, version) = {
            let sni = conn.server_name().map(|n| n.to_string());
            let version = conn.protocol_version().map(|v| format!("{v:?}"));
            (sni, version)
        };
        {
            let mut s = seen2.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            s.sni = sni;
            s.version = version;
        }
        // Read the payload; record it as soon as it arrives.
        let mut payload = Vec::new();
        let mut buf = [0u8; 512];
        loop {
            // Pump the connection: read TLS records, process them, then read plaintext.
            while conn.wants_read() {
                match conn.read_tls(&mut sock) {
                    Ok(0) => break,
                    Ok(_) => {
                        let _ = conn.process_new_packets();
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                    Err(_) => break,
                }
            }
            while conn.wants_write() {
                match conn.write_tls(&mut sock) {
                    Ok(0) => break,
                    Ok(_) => {}
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                    Err(_) => break,
                }
            }
            match conn.reader().read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    payload.extend_from_slice(&buf[..n]);
                    seen2.lock().unwrap_or_else(std::sync::PoisonError::into_inner).payload = payload.clone();
                }
                Err(_) => break,
            }
        }
    });
    (port, seen)
}

/// The proxy for one row: a `log-forward` listener that forwards to a ring whose server is
/// the TLS collector. Returns the child, the log-forward port and the stderr sink.
struct Proxy {
    child: std::process::Child,
    port: u16,
    _cfg: tempfile::NamedTempFile,
    stderr: Arc<Mutex<String>>,
}

impl Drop for Proxy {
    fn drop(&mut self) {
        common::stop(&mut self.child);
    }
}

fn start_proxy(tls_port: u16, server_options: &str) -> Proxy {
    let lf = common::reserve_port();
    let cfg = tempfile::NamedTempFile::new().expect("tmp");
    std::fs::write(
        cfg.path(),
        format!(
            "defaults\n  timeout client 2s\nring r1\n  size 4096\n  server s1 127.0.0.1:{tls_port} ssl verify none {server_options}\n\
             log-forward lf1\n  bind 127.0.0.1:{lf}\n  log ring@r1 local0\n"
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
    let stderr = Arc::new(Mutex::new(String::new()));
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
    // The oracle's log-forward listener does not survive a bare connect/drop probe, so
    // wait on the port with a plain connect loop that never sends anything.
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while std::time::Instant::now() < deadline {
        if std::net::TcpStream::connect(("127.0.0.1", lf)).is_ok() {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(
        std::net::TcpStream::connect(("127.0.0.1", lf)).is_ok(),
        "proxy never listened ({}): {}",
        bin(),
        &*stderr.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    );
    Proxy { child, port: lf, _cfg: cfg, stderr }
}

/// Sends the message to the log-forward listener and waits for the TLS server to see it.
fn send_and_wait(proxy: &Proxy, seen: &Arc<Mutex<Seen>>) -> Seen {
    std::thread::sleep(Duration::from_millis(500));
    let mut c = std::net::TcpStream::connect(("127.0.0.1", proxy.port)).expect("connect");
    c.write_all(b"<134>Jan  1 00:00:00 host app: ring-sni-ok\n").expect("write");
    drop(c);
    // Give the forwarder time to connect and write; poll the recorder.
    let deadline = std::time::Instant::now() + Duration::from_secs(15);
    loop {
        let (sni, version, payload) = {
            let s = seen.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            (s.sni.clone(), s.version.clone(), s.payload.clone())
        };
        if !payload.is_empty() {
            return Seen { sni, version, payload };
        }
        if std::time::Instant::now() >= deadline {
            let err = proxy.stderr.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clone();
            panic!("the TLS server never saw the event ({}): sni={:?} version={:?} payload={:?} stderr={}", bin(), sni, version, payload, err);
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// A `mode log` backend's server reached over TLS (T704).
#[test]
fn a_log_backend_server_is_sent_its_lines_over_tls() {
    let (port, seen) = tls_server();
    let fe = common::reserve_addr();
    let mut cfg = tempfile::NamedTempFile::new().expect("tmp");
    write!(
        cfg,
        "defaults\n  timeout connect 5s\n  timeout client 5s\n  timeout server 5s\n\
         frontend f\n  mode http\n  bind {fe}\n  log backend@lb format raw local0\n  log-format \"M %HP\"\n  http-request return status 200\n\
         backend lb\n  mode log\n  server s 127.0.0.1:{port} ssl verify none\n"
    )
    .expect("write config");
    let mut child = Command::new(bin()).arg("-db").arg("-f").arg(cfg.path()).stdout(Stdio::null()).stderr(Stdio::null()).spawn().expect("spawn");
    assert!(common::wait_listening(fe), "never listened");
    let mut c = std::net::TcpStream::connect(fe).expect("connect");
    c.write_all(b"GET /over-tls HTTP/1.1\r\nhost: a\r\nconnection: close\r\n\r\n").expect("send");
    let _ = c.read_to_end(&mut Vec::new());
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    let got = loop {
        let got = String::from_utf8_lossy(&seen.lock().expect("lock").payload).into_owned();
        if got.contains("M /over-tls\n") || std::time::Instant::now() > deadline {
            break got;
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    common::stop(&mut child);
    assert!(got.contains("M /over-tls\n"), "{got:?}");
}

/// V1: the ring TLS forwarder sends the configured SNI and enforces the TLS version range.
#[test]
fn a_ring_server_sends_the_configured_sni_and_enforces_the_version_range() {
    let (tls_port, seen) = tls_server();
    let proxy = start_proxy(tls_port, "sni str(logs.example) ssl-min-ver TLSv1.3 ssl-max-ver TLSv1.3");
    let got = send_and_wait(&proxy, &seen);
    assert_eq!(got.sni.as_deref(), Some("logs.example"), "SNI ({}): {}", bin(), proxy.stderr.lock().unwrap_or_else(std::sync::PoisonError::into_inner));
    assert_eq!(got.version.as_deref(), Some("TLSv1_3"), "version ({}): {}", bin(), proxy.stderr.lock().unwrap_or_else(std::sync::PoisonError::into_inner));
}

/// V2: the ring forwarder delivers the log event over the configured TLS connection.
#[test]
fn a_ring_server_delivers_the_event_over_the_configured_tls_connection() {
    let (tls_port, seen) = tls_server();
    let proxy = start_proxy(tls_port, "sni str(logs.example) ssl-min-ver TLSv1.3 ssl-max-ver TLSv1.3");
    let got = send_and_wait(&proxy, &seen);
    let text = String::from_utf8_lossy(&got.payload).into_owned();
    assert!(text.contains("ring-sni-ok"), "payload ({}): {text:?}", bin());
}

/// L1: `sni str(...)` with a version range loads.
#[test]
fn a_ring_server_with_sni_and_a_version_range_loads() {
    let port = common::reserve_port();
    let cfg = tempfile::NamedTempFile::new().expect("tmp");
    std::fs::write(
        cfg.path(),
        format!("ring r1\n  size 4096\n  server s1 127.0.0.1:{port} ssl verify none sni str(logs.example) ssl-min-ver TLSv1.2 ssl-max-ver TLSv1.3\n"),
    )
    .expect("write config");
    let out = Command::new(bin()).arg("-c").arg("-f").arg(cfg.path()).output().expect("run -c");
    assert!(out.status.success(), "rc={:?}: {}", out.status.code(), String::from_utf8_lossy(&out.stderr));
}

/// L2: `sni` with no argument is refused.
#[test]
fn a_ring_server_sni_without_an_argument_is_refused() {
    let port = common::reserve_port();
    let cfg = tempfile::NamedTempFile::new().expect("tmp");
    std::fs::write(
        cfg.path(),
        format!("ring r1\n  size 4096\n  server s1 127.0.0.1:{port} ssl verify none sni\n"),
    )
    .expect("write config");
    let out = Command::new(bin()).arg("-c").arg("-f").arg(cfg.path()).output().expect("run -c");
    assert!(!out.status.success(), "rc={:?}: {}", out.status.code(), String::from_utf8_lossy(&out.stderr));
}

/// L3: `ssl-min-ver BOGUS` is refused.
#[test]
fn a_ring_server_with_a_bogus_min_version_is_refused() {
    let port = common::reserve_port();
    let cfg = tempfile::NamedTempFile::new().expect("tmp");
    std::fs::write(
        cfg.path(),
        format!("ring r1\n  size 4096\n  server s1 127.0.0.1:{port} ssl verify none ssl-min-ver BOGUS\n"),
    )
    .expect("write config");
    let out = Command::new(bin()).arg("-c").arg("-f").arg(cfg.path()).output().expect("run -c");
    assert!(!out.status.success(), "rc={:?}: {}", out.status.code(), String::from_utf8_lossy(&out.stderr));
}
