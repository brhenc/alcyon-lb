// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! T721: Binds referencing the same `crt-store` entry (`crt @m/c1` or `default-crt @m/c1`)
//! must never inherit another bind's TLS configuration (`verify required`, `verify optional`,
//! `crl-file`, `alpn`, `ssl-min-ver`, `strict-sni`, `ciphersuites`, QUIC vs TCP).
//!
//! `T281_ORACLE=/path/to/haproxy` runs the TCP tests against `HAProxy` 3.6-dev1;
//! `T281_ORACLE=/path/to/haproxy-quic` also runs the QUIC/HTTP-3 test.

use crate::common;

use alcyon_quic::quinn_proto::{
    crypto::rustls::QuicClientConfig, ClientConfig as QuinnClientConfig, Dir, Endpoint,
    EndpointConfig, Event,
};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tempfile::TempDir;

fn bin() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

fn oracle_has_quic() -> bool {
    let Ok(oracle) = std::env::var("T281_ORACLE") else {
        return true;
    };
    let out = Command::new(oracle).arg("-vv").output().expect("oracle -vv");
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    text.contains("+QUIC")
}

fn client_auth_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data/client_auth")
}

#[derive(Debug)]
struct AcceptAnyServer;

impl ServerCertVerifier for AcceptAnyServer {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &rustls::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }
    fn verify_tls13_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &rustls::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

struct Daemon {
    child: Child,
    _dir: TempDir,
}

impl Drop for Daemon {
    fn drop(&mut self) {
        common::stop(&mut self.child);
    }
}

fn start_daemon(cfg: &str, ready_addrs: &[SocketAddr]) -> Daemon {
    start_daemon_env(cfg, ready_addrs, &[])
}

fn start_daemon_env(cfg: &str, ready_addrs: &[SocketAddr], env: &[(&str, &Path)]) -> Daemon {
    let dir = TempDir::new().expect("tempdir");
    let cfg_path = dir.path().join("alcyon.cfg");
    std::fs::write(&cfg_path, cfg).expect("write cfg");
    let child = Command::new(bin())
        .envs(env.iter().copied())
        .arg("-f")
        .arg(&cfg_path)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn proxy");
    let mut daemon = Daemon { child, _dir: dir };
    for &addr in ready_addrs {
        if !common::wait_listening(addr) {
            let mut err = String::new();
            if let Some(mut se) = daemon.child.stderr.take() {
                let _ = se.read_to_string(&mut err);
            }
            panic!("proxy never listened on {addr}; stderr:\n{err}");
        }
    }
    daemon
}

fn load_client_identity(pem_path: &Path) -> (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>) {
    let bytes = std::fs::read(pem_path).expect("read client pem");
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(&bytes)
        .map(|r| r.expect("cert"))
        .collect();
    let key = PrivateKeyDer::from_pem_slice(&bytes).expect("key");
    (certs, key)
}

#[derive(Debug)]
struct HttpsOutcome {
    alpn: Option<String>,
    cipher: String,
    response: String,
}

fn https_get(
    addr: SocketAddr,
    sni: &str,
    client_pem: Option<&Path>,
    alpn: &[&[u8]],
    versions: &[&'static rustls::SupportedProtocolVersion],
) -> Result<HttpsOutcome, String> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(versions)
        .map_err(|e| format!("versions: {e}"))?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAnyServer));
    let mut cfg = if let Some(pem) = client_pem {
        let (certs, key) = load_client_identity(pem);
        builder
            .with_client_auth_cert(certs, key)
            .map_err(|e| format!("client auth: {e}"))?
    } else {
        builder.with_no_client_auth()
    };
    cfg.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();

    let name = ServerName::try_from(sni.to_string()).map_err(|e| format!("sni: {e}"))?;
    let mut conn = rustls::ClientConnection::new(Arc::new(cfg), name).map_err(|e| format!("conn: {e}"))?;
    let mut tcp = TcpStream::connect(addr).map_err(|e| format!("tcp connect: {e}"))?;
    tcp.set_read_timeout(Some(Duration::from_secs(3))).ok();
    tcp.set_write_timeout(Some(Duration::from_secs(3))).ok();

    let mut tls = rustls::Stream::new(&mut conn, &mut tcp);
    if let Err(e) = tls.write_all(b"GET / HTTP/1.1\r\nHost: www.test1.com\r\nConnection: close\r\n\r\n") {
        return Err(format!("tls write: {e}"));
    }
    let _ = tls.flush();
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        match tls.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => out.extend_from_slice(&buf[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => break,
            Err(e) => {
                if out.is_empty() {
                    return Err(format!("tls read: {e}"));
                }
                break;
            }
        }
    }
    if out.is_empty() {
        return Err("empty response (peer closed or rejected handshake)".to_string());
    }
    let alpn = conn
        .alpn_protocol()
        .map(|p| String::from_utf8_lossy(p).into_owned());
    let cipher = conn
        .negotiated_cipher_suite()
        .map_or_default(|c| format!("{:?}", c.suite()));
    Ok(HttpsOutcome {
        alpn,
        cipher,
        response: String::from_utf8_lossy(&out).into_owned(),
    })
}

/// Drive a single HTTP/3 GET `/` over QUIC using `quinn_proto`, optionally presenting a client cert.
/// Returns `Ok(status)` on a completed HTTP/3 response or `Err(reason)` if the handshake fails.
fn http3_get(addr: SocketAddr, sni: &str, client_pem: Option<&Path>) -> Result<String, String> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let builder = rustls::ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAnyServer));
    let mut tls = if let Some(pem) = client_pem {
        let (certs, key) = load_client_identity(pem);
        builder
            .with_client_auth_cert(certs, key)
            .map_err(|e| format!("quic client auth: {e}"))?
    } else {
        builder.with_no_client_auth()
    };
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let quic_cfg = QuinnClientConfig::new(Arc::new(
        QuicClientConfig::try_from(tls).map_err(|e| format!("quic tls: {e}"))?,
    ));

    let sock = UdpSocket::bind("127.0.0.1:0").map_err(|e| format!("udp bind: {e}"))?;
    sock.set_read_timeout(Some(Duration::from_millis(20))).ok();
    let mut ep = Endpoint::new(Arc::new(EndpointConfig::default()), None, true, None);
    let (handle, mut conn) = ep
        .connect(Instant::now(), quic_cfg, addr, sni)
        .map_err(|e| format!("quic connect: {e}"))?;

    let mut tx_buf = Vec::new();
    let mut rx_buf = vec![0u8; 65536];
    let mut req_stream = None;
    let mut resp_bytes = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(4);

    while Instant::now() < deadline {
        let now = Instant::now();
        while let Some(t) = conn.poll_transmit(now, 1, &mut tx_buf) {
            let _ = sock.send_to(&tx_buf[..t.size], addr);
            tx_buf.clear();
        }
        while let Some(ev) = conn.poll() {
            match ev {
                Event::Connected => {
                    if req_stream.is_none() {
                        let ctrl = conn.streams().open(Dir::Uni).expect("ctrl stream");
                        conn.send_stream(ctrl).write(&[0, 4, 0]).expect("ctrl settings");
                        let sid = conn.streams().open(Dir::Bi).expect("req stream");
                        let req = crate::quic_0rtt::request("/", 0);
                        conn.send_stream(sid).write(&req).expect("write req");
                        conn.send_stream(sid).finish().expect("finish req");
                        req_stream = Some(sid);
                    }
                }
                Event::ConnectionLost { reason } => {
                    return Err(format!("quic connection lost: {reason}"));
                }
                _ => {}
            }
        }
        while let Some(ev) = conn.poll_endpoint_events() {
            if let Some(ce) = ep.handle_event(handle, ev) {
                conn.handle_event(ce);
            }
        }
        if let Some(sid) = req_stream {
            if let Ok(mut chunks) = conn.recv_stream(sid).read(true) {
                while let Ok(Some(ch)) = chunks.next(4096) {
                    resp_bytes.extend_from_slice(&ch.bytes);
                }
            }
            if let Some(st) = decode_h3_status(&resp_bytes) {
                return Ok(st);
            }
        }
        match sock.recv_from(&mut rx_buf) {
            Ok((n, from)) => {
                let mut resp = Vec::new();
                if let Some(ev) = ep.handle(Instant::now(), from, None, None, rx_buf[..n].into(), &mut resp) {
                    match ev {
                        alcyon_quic::quinn_proto::DatagramEvent::ConnectionEvent(_, ce) => {
                            conn.handle_event(ce);
                        }
                        alcyon_quic::quinn_proto::DatagramEvent::Response(t) => {
                            let _ = sock.send_to(&resp[..t.size], t.destination);
                        }
                        alcyon_quic::quinn_proto::DatagramEvent::NewConnection(_) => {}
                    }
                }
            }
            Err(_) => {
                if let Some(t) = conn.poll_timeout() {
                    if Instant::now() >= t {
                        conn.handle_timeout(Instant::now());
                    }
                }
            }
        }
        // Check if peer sent CONNECTION_CLOSE after handle_event.
        if conn.is_drained() {
            return Err("quic connection drained before response".to_string());
        }
    }
    Err("quic timed out waiting for HTTP/3 response".to_string())
}

fn decode_varint(b: &[u8]) -> Option<(usize, usize)> {
    let n = 1usize << (b.first()? >> 6);
    let mut v = u64::from(b[0] & 0x3f);
    for x in b.get(1..n)? {
        v = v << 8 | u64::from(*x);
    }
    Some((usize::try_from(v).ok()?, n))
}

fn decode_h3_status(raw: &[u8]) -> Option<String> {
    let (ty, a) = decode_varint(raw)?;
    let (len, b) = decode_varint(&raw[a..])?;
    if ty != 1 {
        return None;
    }
    let fields = alcyon_proto::qpack::decode_qpack_static(raw.get(a + b..a + b + len)?).ok()?;
    fields
        .iter()
        .find(|h| h.name.as_bytes() == b":status")
        .map(|h| String::from_utf8_lossy(h.value.as_bytes()).into_owned())
}

fn body_of(resp: &str) -> &str {
    resp.split("\r\n\r\n").nth(1).unwrap_or("").trim()
}

/// The proven auth bypass from T721: `open` first, `closed` (`verify required`) second.
#[test]
fn verify_required_not_lost_on_crt_store_open_first() {
    let d = client_auth_dir();
    let srv_pem = d.join("common.pem");
    let ca_crt = d.join("crl-root-ca.crt");
    let valid_cli = d.join("crl-direct-ok.pem");
    let open_addr = common::reserve_addr();
    let closed_addr = common::reserve_addr();

    let cfg = format!(
        "global\n  nbthread 1\n\
         crt-store m\n  load crt {} alias c1\n\
         defaults\n  mode http\n  timeout connect 2s\n  timeout client 3s\n  timeout server 3s\n\
         frontend open\n  bind {open_addr} ssl crt @m/c1 alpn http/1.1\n  http-request return status 200 content-type text/plain lf-string \"open\"\n\
         frontend closed\n  bind {closed_addr} ssl crt @m/c1 alpn http/1.1 verify required ca-file {}\n  http-request return status 200 content-type text/plain lf-string \"closed:%[ssl_c_used]\"\n",
        srv_pem.display(),
        ca_crt.display(),
    );
    let _daemon = start_daemon(&cfg, &[open_addr, closed_addr]);

    // Unauthenticated client succeeds on `open`.
    let r_open = https_get(open_addr, "www.test1.com", None, &[b"http/1.1"], rustls::ALL_VERSIONS)
        .expect("open bind must accept client without cert");
    assert!(r_open.response.starts_with("HTTP/1.1 200"), "open: {:?}", r_open.response);
    assert_eq!(body_of(&r_open.response), "open");

    // Unauthenticated client MUST be rejected on `closed`.
    let r_closed_nocert = https_get(closed_addr, "www.test1.com", None, &[b"http/1.1"], rustls::ALL_VERSIONS);
    assert!(
        r_closed_nocert.is_err(),
        "AUTH BYPASS: bind with `crt @m/c1 verify required` accepted a client WITHOUT a certificate: {r_closed_nocert:?}"
    );

    // Control: authenticated client succeeds on `closed`.
    let r_closed_ok = https_get(
        closed_addr,
        "www.test1.com",
        Some(&valid_cli),
        &[b"http/1.1"],
        rustls::ALL_VERSIONS,
    )
    .expect("closed bind must accept client with valid CA-signed cert");
    assert!(r_closed_ok.response.starts_with("HTTP/1.1 200"), "closed ok: {:?}", r_closed_ok.response);
    assert_eq!(body_of(&r_closed_ok.response), "closed:1");
}

/// Reversed bind order: `closed` (`verify required`) first, `open` (no verify) second.
#[test]
fn verify_required_not_leaked_on_crt_store_closed_first() {
    let d = client_auth_dir();
    let srv_pem = d.join("common.pem");
    let ca_crt = d.join("crl-root-ca.crt");
    let valid_cli = d.join("crl-direct-ok.pem");
    let closed_addr = common::reserve_addr();
    let open_addr = common::reserve_addr();

    let cfg = format!(
        "global\n  nbthread 1\n\
         crt-store m\n  load crt {} alias c1\n\
         defaults\n  mode http\n  timeout connect 2s\n  timeout client 3s\n  timeout server 3s\n\
         frontend closed\n  bind {closed_addr} ssl crt @m/c1 alpn http/1.1 verify required ca-file {}\n  http-request return status 200 content-type text/plain lf-string \"closed:%[ssl_c_used]\"\n\
         frontend open\n  bind {open_addr} ssl crt @m/c1 alpn http/1.1\n  http-request return status 200 content-type text/plain lf-string \"open:%[ssl_c_used]\"\n",
        srv_pem.display(),
        ca_crt.display(),
    );
    let _daemon = start_daemon(&cfg, &[closed_addr, open_addr]);

    // Unauthenticated client rejected on `closed`.
    let r_closed = https_get(closed_addr, "www.test1.com", None, &[b"http/1.1"], rustls::ALL_VERSIONS);
    assert!(r_closed.is_err(), "closed bind must reject client without cert: {r_closed:?}");

    // Authenticated client accepted on `closed`.
    let r_closed_ok = https_get(
        closed_addr,
        "www.test1.com",
        Some(&valid_cli),
        &[b"http/1.1"],
        rustls::ALL_VERSIONS,
    )
    .expect("closed bind must accept valid client cert");
    assert_eq!(body_of(&r_closed_ok.response), "closed:1");

    // Unauthenticated client MUST still succeed on `open` (must not inherit `verify required` from `closed`).
    let r_open = https_get(open_addr, "www.test1.com", None, &[b"http/1.1"], rustls::ALL_VERSIONS)
        .expect("open bind must not inherit verify required from earlier closed bind");
    assert!(r_open.response.starts_with("HTTP/1.1 200"), "open: {:?}", r_open.response);
    assert_eq!(body_of(&r_open.response), "open:0");
}

/// `verify optional` and `crl-file` on binds sharing `@m/c1`.
#[test]
fn verify_optional_and_crl_file_isolated_on_crt_store() {
    let d = client_auth_dir();
    let srv_pem = d.join("common.pem");
    let ca_crt = d.join("crl-root-ca.crt");
    let crl_pem = d.join("crl-root.pem");
    let valid_cli = d.join("crl-direct-ok.pem");
    let revoked_cli = d.join("crl-direct-revoked.pem");
    let untrusted_cli = d.join("crl-cab-leaf.pem");

    let open_addr = common::reserve_addr();
    let opt_addr = common::reserve_addr();
    let crl_addr = common::reserve_addr();

    let cfg = format!(
        "global\n  nbthread 1\n\
         crt-store m\n  load crt {} alias c1\n\
         defaults\n  mode http\n  timeout connect 2s\n  timeout client 3s\n  timeout server 3s\n\
         frontend open\n  bind {open_addr} ssl crt @m/c1 alpn http/1.1\n  http-request return status 200 content-type text/plain lf-string \"open:%[ssl_c_used]\"\n\
         frontend opt\n  bind {opt_addr} ssl crt @m/c1 alpn http/1.1 verify optional ca-file {}\n  http-request return status 200 content-type text/plain lf-string \"opt:%[ssl_c_used]\"\n\
         frontend crl\n  bind {crl_addr} ssl crt @m/c1 alpn http/1.1 verify required ca-file {} crl-file {}\n  http-request return status 200 content-type text/plain lf-string \"crl:%[ssl_c_used]\"\n",
        srv_pem.display(),
        ca_crt.display(),
        ca_crt.display(),
        crl_pem.display(),
    );
    let _daemon = start_daemon(&cfg, &[open_addr, opt_addr, crl_addr]);

    // `opt`: no cert -> 200 (ssl_c_used=0); valid cert -> 200 (ssl_c_used=1); untrusted cert -> rejected.
    let r_opt_none = https_get(opt_addr, "www.test1.com", None, &[b"http/1.1"], rustls::ALL_VERSIONS)
        .expect("verify optional must accept no cert");
    assert_eq!(body_of(&r_opt_none.response), "opt:0");

    let r_opt_valid = https_get(
        opt_addr,
        "www.test1.com",
        Some(&valid_cli),
        &[b"http/1.1"],
        rustls::ALL_VERSIONS,
    )
    .expect("verify optional must accept valid cert");
    assert_eq!(
        body_of(&r_opt_valid.response),
        "opt:1",
        "verify optional bind lost client verification (ssl_c_used was 0)"
    );

    let r_opt_bad = https_get(
        opt_addr,
        "www.test1.com",
        Some(&untrusted_cli),
        &[b"http/1.1"],
        rustls::ALL_VERSIONS,
    );
    assert!(
        r_opt_bad.is_err(),
        "verify optional must reject untrusted client cert: {r_opt_bad:?}"
    );

    // `crl`: valid cert -> 200; revoked cert -> rejected; no cert -> rejected.
    let r_crl_valid = https_get(
        crl_addr,
        "www.test1.com",
        Some(&valid_cli),
        &[b"http/1.1"],
        rustls::ALL_VERSIONS,
    )
    .expect("crl bind must accept valid cert");
    assert_eq!(body_of(&r_crl_valid.response), "crl:1");

    let r_crl_revoked = https_get(
        crl_addr,
        "www.test1.com",
        Some(&revoked_cli),
        &[b"http/1.1"],
        rustls::ALL_VERSIONS,
    );
    assert!(
        r_crl_revoked.is_err(),
        "crl-file bind must reject revoked client cert: {r_crl_revoked:?}"
    );

    let r_crl_none = https_get(crl_addr, "www.test1.com", None, &[b"http/1.1"], rustls::ALL_VERSIONS);
    assert!(
        r_crl_none.is_err(),
        "crl bind with verify required must reject client without cert: {r_crl_none:?}"
    );
}

/// `alpn`, `ssl-min-ver`, `strict-sni`, and `ciphersuites` differing between binds on the same cert.
#[test]
fn alpn_min_ver_strict_sni_and_ciphersuites_isolated() {
    let d = client_auth_dir();
    let srv_pem = d.join("common.pem");
    let a_h1 = common::reserve_addr();
    let a_h2 = common::reserve_addr();
    let a_tls13 = common::reserve_addr();
    let a_strict = common::reserve_addr();
    let a_cipher1 = common::reserve_addr();
    let a_cipher2 = common::reserve_addr();

    let cfg = format!(
        "global\n  nbthread 1\n\
         crt-store m\n  load crt {} alias c1\n\
         defaults\n  mode http\n  timeout connect 2s\n  timeout client 3s\n  timeout server 3s\n\
         frontend fh1\n  bind {a_h1} ssl crt @m/c1 alpn http/1.1\n  http-request return status 200 content-type text/plain lf-string \"h1\"\n\
         frontend fh2\n  bind {a_h2} ssl crt @m/c1 alpn h2\n  http-request return status 200 content-type text/plain lf-string \"h2\"\n\
         frontend ftls13\n  bind {a_tls13} ssl crt @m/c1 alpn http/1.1 ssl-min-ver TLSv1.3\n  http-request return status 200 content-type text/plain lf-string \"tls13\"\n\
         frontend fstrict\n  bind {a_strict} ssl crt @m/c1 alpn http/1.1 strict-sni\n  http-request return status 200 content-type text/plain lf-string \"strict\"\n\
         frontend fc1\n  bind {a_cipher1} ssl crt {} alpn http/1.1 ssl-min-ver TLSv1.3 ciphersuites TLS_AES_128_GCM_SHA256\n  http-request return status 200 content-type text/plain lf-string \"c1\"\n\
         frontend fc2\n  bind {a_cipher2} ssl crt {} alpn http/1.1 ssl-min-ver TLSv1.3 ciphersuites TLS_CHACHA20_POLY1305_SHA256\n  http-request return status 200 content-type text/plain lf-string \"c2\"\n",
        srv_pem.display(),
        srv_pem.display(),
        srv_pem.display(),
    );
    let _daemon = start_daemon(&cfg, &[a_h1, a_h2, a_tls13, a_strict, a_cipher1, a_cipher2]);

    // ALPN: client offers [h2, http/1.1] -> fh1 negotiates http/1.1, fh2 negotiates h2.
    let r_h1 = https_get(a_h1, "www.test1.com", None, &[b"h2", b"http/1.1"], rustls::ALL_VERSIONS)
        .expect("fh1");
    assert_eq!(r_h1.alpn.as_deref(), Some("http/1.1"), "fh1 must negotiate http/1.1");

    // For fh2, verify ALPN negotiation via handshake (even though we speak HTTP/1.1 bytes after,
    // rustls completes the handshake and records negotiated ALPN).
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut cfg_h2 = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAnyServer))
        .with_no_client_auth();
    cfg_h2.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let mut conn = rustls::ClientConnection::new(
        Arc::new(cfg_h2),
        ServerName::try_from("www.test1.com".to_string()).unwrap(),
    )
    .unwrap();
    let mut tcp = TcpStream::connect(a_h2).unwrap();
    tcp.set_read_timeout(Some(Duration::from_secs(3))).ok();
    while conn.is_handshaking() {
        conn.complete_io(&mut tcp).expect("fh2 handshake");
    }
    assert_eq!(
        conn.alpn_protocol(),
        Some(&b"h2"[..]),
        "fh2 (alpn h2 on @m/c1) must negotiate h2, not inherit fh1's http/1.1"
    );

    // ssl-min-ver TLSv1.3: TLS 1.2 client succeeds on fh1, MUST fail on ftls13; TLS 1.3 succeeds on ftls13.
    let r_12_open = https_get(a_h1, "www.test1.com", None, &[b"http/1.1"], &[&rustls::version::TLS12]);
    assert!(r_12_open.is_ok(), "fh1 must accept TLS 1.2: {r_12_open:?}");

    let r_12_strict = https_get(a_tls13, "www.test1.com", None, &[b"http/1.1"], &[&rustls::version::TLS12]);
    assert!(
        r_12_strict.is_err(),
        "ftls13 (ssl-min-ver TLSv1.3 on @m/c1) must refuse TLS 1.2: {r_12_strict:?}"
    );
    let r_13_strict = https_get(a_tls13, "www.test1.com", None, &[b"http/1.1"], &[&rustls::version::TLS13]);
    assert!(r_13_strict.is_ok(), "ftls13 must accept TLS 1.3: {r_13_strict:?}");

    // strict-sni: unmatched SNI succeeds on fh1, MUST fail on fstrict; matching SNI succeeds on fstrict.
    let r_sni_open = https_get(a_h1, "other.invalid", None, &[b"http/1.1"], rustls::ALL_VERSIONS);
    assert!(r_sni_open.is_ok(), "fh1 (no strict-sni) must accept unmatched SNI: {r_sni_open:?}");

    let r_sni_strict = https_get(a_strict, "other.invalid", None, &[b"http/1.1"], rustls::ALL_VERSIONS);
    assert!(
        r_sni_strict.is_err(),
        "fstrict (strict-sni on @m/c1) must refuse unmatched SNI: {r_sni_strict:?}"
    );
    let r_sni_match = https_get(a_strict, "www.test1.com", None, &[b"http/1.1"], rustls::ALL_VERSIONS);
    assert!(r_sni_match.is_ok(), "fstrict must accept matching SNI: {r_sni_match:?}");

    // ciphersuites on plain file crt (caught by shared_key audit): each bind picks its own suite.
    let cipher1_res = https_get(a_cipher1, "www.test1.com", None, &[b"http/1.1"], &[&rustls::version::TLS13])
        .expect("fc1");
    let cipher2_res = https_get(a_cipher2, "www.test1.com", None, &[b"http/1.1"], &[&rustls::version::TLS13])
        .expect("fc2");
    assert!(
        cipher1_res.cipher.contains("AES_128_GCM"),
        "fc1 expected TLS13_AES_128_GCM_SHA256, got {}",
        cipher1_res.cipher
    );
    assert!(
        cipher2_res.cipher.contains("CHACHA20_POLY1305"),
        "fc2 expected TLS13_CHACHA20_POLY1305_SHA256 (must not share fc1's cipher list), got {}",
        cipher2_res.cipher
    );
}

/// `default-crt @m/c1` (both alongside `crt` and standalone) must not lose `verify required`.
#[test]
fn default_crt_store_isolated() {
    let d = client_auth_dir();
    let srv_pem = d.join("common.pem");
    let ca_crt = d.join("crl-root-ca.crt");
    let valid_cli = d.join("crl-direct-ok.pem");
    let open_addr = common::reserve_addr();
    let closed_addr = common::reserve_addr();
    let solo_open = common::reserve_addr();
    let solo_closed = common::reserve_addr();

    let cfg = format!(
        "global\n  nbthread 1\n\
         crt-store m\n  load crt {} alias c1\n\
         defaults\n  mode http\n  timeout connect 2s\n  timeout client 3s\n  timeout server 3s\n\
         frontend dc_open\n  bind {open_addr} ssl crt {} default-crt @m/c1 alpn http/1.1\n  http-request return status 200 content-type text/plain lf-string \"dc_open\"\n\
         frontend dc_closed\n  bind {closed_addr} ssl crt {} default-crt @m/c1 alpn http/1.1 verify required ca-file {}\n  http-request return status 200 content-type text/plain lf-string \"dc_closed:%[ssl_c_used]\"\n\
         frontend solo_open\n  bind {solo_open} ssl default-crt @m/c1 alpn http/1.1\n  http-request return status 200 content-type text/plain lf-string \"solo_open\"\n\
         frontend solo_closed\n  bind {solo_closed} ssl default-crt @m/c1 alpn http/1.1 verify required ca-file {}\n  http-request return status 200 content-type text/plain lf-string \"solo_closed:%[ssl_c_used]\"\n",
        srv_pem.display(),
        srv_pem.display(),
        srv_pem.display(),
        ca_crt.display(),
        ca_crt.display(),
    );
    let _daemon = start_daemon(&cfg, &[open_addr, closed_addr, solo_open, solo_closed]);

    let r_open = https_get(open_addr, "other.invalid", None, &[b"http/1.1"], rustls::ALL_VERSIONS)
        .expect("dc_open must accept client without cert");
    assert_eq!(body_of(&r_open.response), "dc_open");

    let r_closed = https_get(closed_addr, "other.invalid", None, &[b"http/1.1"], rustls::ALL_VERSIONS);
    assert!(
        r_closed.is_err(),
        "AUTH BYPASS: default-crt @m/c1 bind with verify required accepted client without cert: {r_closed:?}"
    );

    let r_closed_ok = https_get(
        closed_addr,
        "other.invalid",
        Some(&valid_cli),
        &[b"http/1.1"],
        rustls::ALL_VERSIONS,
    )
    .expect("dc_closed must accept valid client cert");
    assert_eq!(body_of(&r_closed_ok.response), "dc_closed:1");

    // Standalone `default-crt @m/c1` (without `crt`): open accepts, closed rejects without cert and accepts with cert.
    let r_solo_open = https_get(solo_open, "other.invalid", None, &[b"http/1.1"], rustls::ALL_VERSIONS)
        .expect("solo_open must accept client without cert");
    assert_eq!(body_of(&r_solo_open.response), "solo_open");

    let r_solo_closed = https_get(solo_closed, "other.invalid", None, &[b"http/1.1"], rustls::ALL_VERSIONS);
    assert!(
        r_solo_closed.is_err(),
        "AUTH BYPASS: standalone default-crt @m/c1 bind with verify required accepted client without cert: {r_solo_closed:?}"
    );

    let r_solo_ok = https_get(
        solo_closed,
        "other.invalid",
        Some(&valid_cli),
        &[b"http/1.1"],
        rustls::ALL_VERSIONS,
    )
    .expect("solo_closed must accept valid client cert");
    assert_eq!(body_of(&r_solo_ok.response), "solo_closed:1");
}

/// TCP + QUIC binds sharing `@m/c1` (TCP `verify required` + QUIC open + QUIC `strict-sni`).
#[test]
fn quic_bind_isolated_on_crt_store() {
    if !oracle_has_quic() {
        eprintln!("skipping QUIC test: T281_ORACLE binary was built without +QUIC");
        return;
    }
    let d = client_auth_dir();
    let srv_pem = d.join("common.pem");
    let ca_crt = d.join("crl-root-ca.crt");
    let valid_cli = d.join("crl-direct-ok.pem");
    let tcp_closed = common::reserve_addr();
    let quic_open = common::reserve_addr();
    let quic_strict = common::reserve_addr();

    let cfg = format!(
        "global\n  nbthread 1\n\
         crt-store m\n  load crt {} alias c1\n\
         defaults\n  mode http\n  timeout connect 2s\n  timeout client 3s\n  timeout server 3s\n\
         frontend tcp_closed\n  bind {tcp_closed} ssl crt @m/c1 alpn http/1.1 verify required ca-file {}\n  http-request return status 200 content-type text/plain lf-string \"tcp\"\n\
         frontend quic_open\n  bind quic4@{quic_open} ssl crt @m/c1 alpn h3\n  http-request return status 200 content-type text/plain lf-string \"qopen\"\n\
         frontend quic_strict\n  bind quic4@{quic_strict} ssl crt @m/c1 alpn h3 strict-sni\n  http-request return status 200 content-type text/plain lf-string \"qstrict\"\n",
        srv_pem.display(),
        ca_crt.display(),
    );
    let _daemon = start_daemon(&cfg, &[tcp_closed]);

    // TCP bind still requires client cert.
    let r_tcp_nocert = https_get(tcp_closed, "www.test1.com", None, &[b"http/1.1"], rustls::ALL_VERSIONS);
    assert!(r_tcp_nocert.is_err(), "tcp_closed must reject client without cert: {r_tcp_nocert:?}");
    let r_tcp_ok = https_get(tcp_closed, "www.test1.com", Some(&valid_cli), &[b"http/1.1"], rustls::ALL_VERSIONS)
        .expect("tcp_closed must accept valid client cert");
    assert_eq!(body_of(&r_tcp_ok.response), "tcp");

    // QUIC open bind serves HTTP/3 without client cert (must not inherit tcp_closed's ALPN or verify required).
    let r_qopen = http3_get(quic_open, "other.invalid", None)
        .expect("quic_open must serve HTTP/3 without client cert and with unmatched SNI");
    assert_eq!(r_qopen, "200");

    // QUIC strict-sni bind MUST reject an unmatched SNI, and accept a matching SNI.
    let r_qstrict_bad = http3_get(quic_strict, "other.invalid", None);
    assert!(
        r_qstrict_bad.is_err(),
        "quic_strict (strict-sni on @m/c1) must refuse unmatched SNI: {r_qstrict_bad:?}"
    );
    let r_qstrict_ok = http3_get(quic_strict, "www.test1.com", None)
        .expect("quic_strict must accept matching SNI www.test1.com");
    assert_eq!(r_qstrict_ok, "200");
}

/// The system's bundle (`SSL_CERT_FILE` for Alcyon, `SSL_CERT_DIR` for `HAProxy`) as `ca-file`
/// next to an open bind on the same certificate.
#[test]
fn system_ca_isolated_on_crt_store() {
    let d = client_auth_dir();
    let ca = d.join("crl-root-ca.crt");
    let dir = TempDir::new().expect("tempdir");
    std::fs::copy(&ca, dir.path().join("ca.crt")).expect("copy");
    let [open, closed] = [common::reserve_addr(), common::reserve_addr()];
    let cfg = format!(
        "global\n  nbthread 1\n\
         crt-store m\n  load crt {} alias c1\n\
         defaults\n  mode http\n  timeout connect 2s\n  timeout client 3s\n  timeout server 3s\n\
         frontend open\n  bind {open} ssl crt @m/c1 alpn http/1.1\n  http-request return status 200\n\
         frontend closed\n  bind {closed} ssl crt @m/c1 alpn http/1.1 verify required ca-file @system-ca\n  http-request return status 200\n",
        d.join("common.pem").display()
    );
    let _daemon = start_daemon_env(&cfg, &[open, closed], &[("SSL_CERT_FILE", &ca), ("SSL_CERT_DIR", dir.path())]);
    let get = |addr, pem: Option<&Path>| https_get(addr, "www.test1.com", pem, &[b"http/1.1"], rustls::ALL_VERSIONS);
    get(open, None).expect("the open bind serves everyone");
    get(closed, Some(&d.join("crl-direct-ok.pem"))).expect("a client the system's CA signed");
    let r = get(closed, None);
    assert!(r.is_err(), "served without a certificate: {r:?}");
    let r = get(closed, Some(&d.join("crl-cab-leaf.pem")));
    assert!(r.is_err(), "served with another CA's certificate: {r:?}");
}

/// Two lists that differ in the `crl-file` of their line only.
#[test]
fn a_crl_file_of_a_crt_list_line_is_isolated() {
    let d = client_auth_dir();
    let dir = TempDir::new().expect("tempdir");
    let list = |name: &str, more: &str| {
        let path = dir.path().join(name);
        let (pem, ca) = (d.join("common.pem"), d.join("crl-root-ca.crt"));
        std::fs::write(&path, format!("{} [verify required ca-file {}{more}]\n", pem.display(), ca.display())).expect("list");
        path
    };
    let plain = list("plain", "");
    let with_crl = list("crl", &format!(" crl-file {}", d.join("crl-root.pem").display()));
    let [a, b] = [common::reserve_addr(), common::reserve_addr()];
    let cfg = format!(
        "global\n  nbthread 1\n\
         defaults\n  mode http\n  timeout connect 2s\n  timeout client 3s\n  timeout server 3s\n\
         frontend plain\n  bind {a} ssl crt-list {}\n  http-request return status 200\n\
         frontend crl\n  bind {b} ssl crt-list {}\n  http-request return status 200\n",
        plain.display(),
        with_crl.display()
    );
    let _daemon = start_daemon(&cfg, &[a, b]);
    let get = |addr, pem: &str| https_get(addr, "www.test1.com", Some(&d.join(pem)), &[b"http/1.1"], rustls::ALL_VERSIONS);
    get(a, "crl-direct-revoked.pem").expect("no CRL on this list");
    get(b, "crl-direct-ok.pem").expect("not revoked");
    let r = get(b, "crl-direct-revoked.pem");
    assert!(r.is_err(), "served a revoked certificate: {r:?}");
}
