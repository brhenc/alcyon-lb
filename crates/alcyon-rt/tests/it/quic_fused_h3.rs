// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! Q-3: `FusedEndpoint` 1-RTT stream state and direct-to-`H3MuxContext` RX/TX.
//!
//! Uses `quinn-proto` as an independent QUIC v1 client speaking HTTP/3 against a
//! real `alcyon` server configured with `tune.alcyon.quic-transport fused`.

use crate::common;

use alcyon_quic::quinn_proto::{
    crypto::rustls::QuicClientConfig, ClientConfig, Connection, ConnectionHandle, Dir, Endpoint,
    EndpointConfig, Event, StreamEvent, StreamId, VarInt,
};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, UdpSocket};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};
use tempfile::NamedTempFile;

#[derive(Debug)]
struct Any;
impl ServerCertVerifier for Any {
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
        rustls::crypto::CryptoProvider::get_default()
            .map(|p| p.signature_verification_algorithms.supported_schemes())
            .unwrap_or_default()
    }
}

struct Alcyon {
    child: Child,
    quic: SocketAddr,
    _cfg: NamedTempFile,
}

impl Drop for Alcyon {
    fn drop(&mut self) {
        common::stop(&mut self.child);
    }
}

fn spawn_alcyon_with_backend(backend: SocketAddr) -> Alcyon {
    let tcp = common::reserve_addr();
    let quic = common::reserve_addr();
    let crt = format!("{}/../../examples/certs/localhost.pem", env!("CARGO_MANIFEST_DIR"));
    let mut cfg = NamedTempFile::new().expect("cfg");
    write!(
        cfg,
        "global\n    nbthread 1\n    hard-stop-after 300ms\n    tune.alcyon.quic-transport fused\n\
         defaults\n    mode http\n    timeout client 10s\n    timeout server 10s\n    timeout connect 2s\n\
         frontend f\n    bind {tcp}\n    bind quic4@{quic} ssl crt {crt} alpn h3\n    \
         http-request return status 200 content-type text/plain string \"LOCAL\" if {{ path /local }}\n    \
         default_backend be\n\
         backend be\n    server s1 {backend}\n"
    )
    .expect("write cfg");
    let bin = std::env::var("ALCYON_TEST_BIN")
        .unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string());
    let child = Command::new(&bin)
        .arg("-f")
        .arg(cfg.path())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn alcyon");
    assert!(common::wait_listening(tcp), "alcyon never listened on {tcp}");
    Alcyon { child, quic, _cfg: cfg }
}

/// Echo backend supporting GET `/echo?...`, `/big/<size>`, and POST `/echo` (echoes body).
fn spawn_backend(stop: Arc<AtomicBool>) -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").expect("bind backend");
    let addr = l.local_addr().expect("backend addr");
    l.set_nonblocking(true).expect("nonblocking");
    thread::spawn(move || {
        while !stop.load(Ordering::Relaxed) {
            match l.accept() {
                Ok((mut c, _)) => {
                    let stop_c = Arc::clone(&stop);
                    thread::spawn(move || {
                        let _ = c.set_read_timeout(Some(Duration::from_secs(5)));
                        let mut buf = Vec::new();
                        let mut tmp = [0u8; 8192];
                        loop {
                            if stop_c.load(Ordering::Relaxed) {
                                break;
                            }
                            let n = match c.read(&mut tmp) {
                                Ok(0) | Err(_) => break,
                                Ok(n) => n,
                            };
                            buf.extend_from_slice(&tmp[..n]);
                            let Some(hdr_end) =
                                buf.windows(4).position(|w| w == b"\r\n\r\n").map(|p| p + 4)
                            else {
                                continue;
                            };
                            let head = String::from_utf8_lossy(&buf[..hdr_end]).to_string();
                            let content_len: usize = head
                                .lines()
                                .find_map(|l| {
                                    let (k, v) = l.split_once(':')?;
                                    k.eq_ignore_ascii_case("content-length")
                                        .then(|| v.trim().parse().ok())
                                        .flatten()
                                })
                                .unwrap_or(0);
                            while buf.len() < hdr_end + content_len {
                                match c.read(&mut tmp) {
                                    Ok(0) | Err(_) => return,
                                    Ok(m) => buf.extend_from_slice(&tmp[..m]),
                                }
                            }
                            let req_line = head.lines().next().unwrap_or("");
                            let path = req_line.split_whitespace().nth(1).unwrap_or("/");
                            let req_body = &buf[hdr_end..hdr_end + content_len];
                            let body: Vec<u8> = if let Some(sz) = path.strip_prefix("/big/") {
                                let len: usize = sz.parse().unwrap_or(65536);
                                (0..len).map(|i| b'A' + (i % 26) as u8).collect()
                            } else if !req_body.is_empty() {
                                let mut out = format!("POST:{path}:").into_bytes();
                                out.extend_from_slice(req_body);
                                out
                            } else {
                                format!("OK:{path}").into_bytes()
                            };
                            let resp_head = format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n",
                                body.len()
                            );
                            if c.write_all(resp_head.as_bytes()).is_err()
                                || c.write_all(&body).is_err()
                            {
                                break;
                            }
                            buf.drain(..hdr_end + content_len);
                        }
                    });
                }
                Err(_) => thread::sleep(Duration::from_millis(2)),
            }
        }
    });
    addr
}

fn encode_varint(v: u64, out: &mut Vec<u8>) {
    if v < 64 {
        out.push(v as u8);
    } else if v < 16_384 {
        out.extend_from_slice(&((v as u16) | 0x4000).to_be_bytes());
    } else if v < 1_073_741_824 {
        out.extend_from_slice(&((v as u32) | 0x8000_0000).to_be_bytes());
    } else {
        out.extend_from_slice(&(v | 0xc000_0000_0000_0000).to_be_bytes());
    }
}

fn decode_varint(buf: &[u8]) -> Option<(u64, usize)> {
    let first = *buf.first()?;
    let len = 1usize << (first >> 6);
    if buf.len() < len {
        return None;
    }
    let mut val = u64::from(first & 0x3f);
    for &b in &buf[1..len] {
        val = (val << 8) | u64::from(b);
    }
    Some((val, len))
}

fn encode_h3_request(method: &str, path: &str, body: Option<&[u8]>) -> Vec<u8> {
    let mut qpack = vec![0x00, 0x00]; // RIC=0, DeltaBase=0
    match method {
        "GET" => qpack.push(0xc0 | 17),
        "POST" => qpack.push(0xc0 | 20),
        _ => panic!("unsupported method {method}"),
    }
    qpack.push(0xc0 | 23); // :scheme https
    // :authority localhost (static name index 0)
    qpack.push(0x50);
    qpack.push(b"localhost".len() as u8);
    qpack.extend_from_slice(b"localhost");
    // :path <path> (static name index 1)
    qpack.push(0x51);
    assert!(path.len() < 127);
    qpack.push(path.len() as u8);
    qpack.extend_from_slice(path.as_bytes());
    if let Some(b) = body {
        // content-length (static name index 4)
        let cl = b.len().to_string();
        qpack.push(0x54);
        qpack.push(cl.len() as u8);
        qpack.extend_from_slice(cl.as_bytes());
    }

    let mut frame = Vec::new();
    encode_varint(0x01, &mut frame); // HEADERS
    encode_varint(qpack.len() as u64, &mut frame);
    frame.extend_from_slice(&qpack);

    if let Some(b) = body {
        encode_varint(0x00, &mut frame); // DATA
        encode_varint(b.len() as u64, &mut frame);
        frame.extend_from_slice(b);
    }
    frame
}

fn extract_h3_body(raw: &[u8]) -> (bool, Vec<u8>) {
    let mut pos = 0;
    let mut saw_headers = false;
    let mut body = Vec::new();
    while pos < raw.len() {
        let Some((ty, n1)) = decode_varint(&raw[pos..]) else {
            break;
        };
        pos += n1;
        let Some((len, n2)) = decode_varint(&raw[pos..]) else {
            break;
        };
        pos += n2;
        let len = len as usize;
        if pos + len > raw.len() {
            break;
        }
        let payload = &raw[pos..pos + len];
        pos += len;
        if ty == 0x01 {
            saw_headers = true;
        } else if ty == 0x00 {
            body.extend_from_slice(payload);
        }
    }
    (saw_headers, body)
}

struct H3Client {
    sock: UdpSocket,
    ep: Endpoint,
    handle: ConnectionHandle,
    conn: Connection,
    server: SocketAddr,
    recv_bufs: HashMap<StreamId, Vec<u8>>,
    finished: HashMap<StreamId, bool>,
}

impl H3Client {
    fn connect(server: SocketAddr) -> Self {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let mut ctls = rustls::ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(Any))
            .with_no_client_auth();
        ctls.alpn_protocols = vec![b"h3".to_vec()];
        let client_cfg =
            ClientConfig::new(Arc::new(QuicClientConfig::try_from(ctls).expect("client config")));
        let sock = UdpSocket::bind("127.0.0.1:0").expect("client socket");
        sock.set_read_timeout(Some(Duration::from_millis(5))).expect("timeout");
        let mut ep = Endpoint::new(Arc::new(EndpointConfig::default()), None, true, None);
        let (handle, conn) =
            ep.connect(Instant::now(), client_cfg, server, "localhost").expect("connect");
        let mut c = Self {
            sock,
            ep,
            handle,
            conn,
            server,
            recv_bufs: HashMap::new(),
            finished: HashMap::new(),
        };
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            c.step();
            if !c.conn.is_handshaking() {
                break;
            }
        }
        assert!(!c.conn.is_handshaking(), "client handshake did not complete");
        // Open H3 client control stream (uni stream 2): type=0x00, SETTINGS frame (0x04, len=0).
        let ctrl = c.conn.streams().open(Dir::Uni).expect("open ctrl stream");
        let _ = c.conn.send_stream(ctrl).write(&[0x00, 0x04, 0x00]);
        c.step();
        c
    }

    fn step(&mut self) {
        let now = Instant::now();
        if let Some(t) = self.conn.poll_timeout() {
            if t <= now {
                self.conn.handle_timeout(now);
            }
        }
        let mut out = Vec::new();
        while let Some(t) = self.conn.poll_transmit(now, 1, &mut out) {
            let _ = self.sock.send_to(&out[..t.size], self.server);
            out.clear();
        }
        let mut buf = [0u8; 65536];
        for _ in 0..32 {
            match self.sock.recv(&mut buf) {
                Ok(n) => {
                    let mut resp = Vec::new();
                    if let Some(alcyon_quic::quinn_proto::DatagramEvent::ConnectionEvent(_, e)) =
                        self.ep.handle(
                            Instant::now(),
                            self.server,
                            None,
                            None,
                            buf[..n].into(),
                            &mut resp,
                        )
                    {
                        self.conn.handle_event(e);
                    }
                }
                Err(_) => break,
            }
        }
        while let Some(ev) = self.conn.poll_endpoint_events() {
            if let Some(ce) = self.ep.handle_event(self.handle, ev) {
                self.conn.handle_event(ce);
            }
        }
        while let Some(ev) = self.conn.poll() {
            if let Event::Stream(StreamEvent::Readable { id }) = ev {
                self.drain_stream(id);
            }
        }
        // Also drain any already-open bidi streams to catch incremental data.
        let ids: Vec<StreamId> = self.recv_bufs.keys().copied().collect();
        for id in ids {
            if !self.finished.get(&id).copied().unwrap_or(false) {
                self.drain_stream(id);
            }
        }
    }

    fn drain_stream(&mut self, id: StreamId) {
        let mut rs = self.conn.recv_stream(id);
        let Ok(mut chunks) = rs.read(true) else {
            return;
        };
        loop {
            match chunks.next(usize::MAX) {
                Ok(Some(chunk)) => {
                    self.recv_bufs.entry(id).or_default().extend_from_slice(&chunk.bytes);
                }
                Ok(None) => {
                    self.finished.insert(id, true);
                    break;
                }
                Err(_) => break,
            }
        }
        let _ = chunks.finalize();
    }

    fn open_request(&mut self, method: &str, path: &str, body: Option<&[u8]>) -> StreamId {
        let id = self.conn.streams().open(Dir::Bi).expect("open bidi stream");
        self.recv_bufs.insert(id, Vec::new());
        self.finished.insert(id, false);
        let bytes = encode_h3_request(method, path, body);
        let mut off = 0;
        let deadline = Instant::now() + Duration::from_secs(5);
        while off < bytes.len() {
            assert!(Instant::now() < deadline, "timed out writing request body");
            match self.conn.send_stream(id).write(&bytes[off..]) {
                Ok(n) if n > 0 => off += n,
                _ => self.step(),
            }
        }
        self.conn.send_stream(id).finish().expect("finish send stream");
        self.step();
        id
    }

    fn wait_response(&mut self, id: StreamId, timeout: Duration) -> (bool, Vec<u8>) {
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            self.step();
            if self.finished.get(&id).copied().unwrap_or(false) {
                let raw = self.recv_bufs.remove(&id).unwrap_or_default();
                return extract_h3_body(&raw);
            }
        }
        panic!(
            "timed out waiting for response on stream {id:?}; got {} bytes so far",
            self.recv_bufs.get(&id).map_or(0, Vec::len)
        );
    }
}

#[test]
fn fused_h3_get_and_post_end_to_end() {
    let stop = Arc::new(AtomicBool::new(false));
    let backend = spawn_backend(Arc::clone(&stop));
    let alcyon = spawn_alcyon_with_backend(backend);

    let mut client = H3Client::connect(alcyon.quic);

    // 1. Simple GET
    let s0 = client.open_request("GET", "/hello", None);
    let (hdrs0, body0) = client.wait_response(s0, Duration::from_secs(5));
    assert!(hdrs0, "expected H3 HEADERS frame on GET");
    assert_eq!(String::from_utf8_lossy(&body0), "OK:/hello");

    // 2. POST with request body
    let payload = b"fused-quic-post-payload-12345";
    let s1 = client.open_request("POST", "/submit", Some(payload));
    let (hdrs1, body1) = client.wait_response(s1, Duration::from_secs(5));
    assert!(hdrs1, "expected H3 HEADERS frame on POST");
    assert_eq!(body1, b"POST:/submit:fused-quic-post-payload-12345");

    // 3. Peer-initiated RFC 9001 §6 1-RTT key update mid-connection + local reply (synchronous child release)
    client.conn.force_key_update();
    let s2 = client.open_request("GET", "/after-key-update", None);
    let (hdrs2, body2) = client.wait_response(s2, Duration::from_secs(5));
    assert!(hdrs2, "expected H3 HEADERS frame after key update");
    assert_eq!(String::from_utf8_lossy(&body2), "OK:/after-key-update");

    let s3 = client.open_request("GET", "/local", None);
    let (hdrs3, body3) = client.wait_response(s3, Duration::from_secs(5));
    assert!(hdrs3, "expected H3 HEADERS frame on local return");
    assert_eq!(String::from_utf8_lossy(&body3), "LOCAL");

    drop(alcyon);
    stop.store(true, Ordering::Relaxed);
}

#[test]
fn fused_h3_concurrent_streams_and_large_body_flow_control() {
    let stop = Arc::new(AtomicBool::new(false));
    let backend = spawn_backend(Arc::clone(&stop));
    let alcyon = spawn_alcyon_with_backend(backend);

    let mut client = H3Client::connect(alcyon.quic);

    // 1. 8 concurrent GET streams on one connection
    let streams: Vec<(usize, StreamId)> = (0..8)
        .map(|i| (i, client.open_request("GET", &format!("/stream/{i}"), None)))
        .collect();
    for (i, id) in streams {
        let (hdrs, body) = client.wait_response(id, Duration::from_secs(5));
        assert!(hdrs, "stream {i} missing HEADERS");
        assert_eq!(String::from_utf8_lossy(&body), format!("OK:/stream/{i}"));
    }

    // 2. Large response body (128 KiB) + large POST body (96 KiB) exercising flow control
    let s_big_get = client.open_request("GET", "/big/131072", None);
    let (hdrs_g, body_g) = client.wait_response(s_big_get, Duration::from_secs(5));
    assert!(hdrs_g, "large GET missing HEADERS");
    assert_eq!(body_g.len(), 131_072);
    assert!(body_g.iter().enumerate().all(|(i, &b)| b == b'A' + (i % 26) as u8));

    let post_body: Vec<u8> = (0..98_304).map(|i| b'a' + (i % 26) as u8).collect();
    let s_big_post = client.open_request("POST", "/bigpost", Some(&post_body));
    let (hdrs_p, body_p) = client.wait_response(s_big_post, Duration::from_secs(5));
    assert!(hdrs_p, "large POST missing HEADERS");
    assert_eq!(&body_p[..14], b"POST:/bigpost:");
    assert_eq!(&body_p[14..], &post_body[..]);

    drop(alcyon);
    stop.store(true, Ordering::Relaxed);
}

#[test]
fn fused_h3_reset_stream_and_stop_sending_keep_connection_alive() {
    let stop = Arc::new(AtomicBool::new(false));
    let backend = spawn_backend(Arc::clone(&stop));
    let alcyon = spawn_alcyon_with_backend(backend);

    let mut client = H3Client::connect(alcyon.quic);

    // Open a stream, send partial HEADERS, then RESET_STREAM + STOP_SENDING.
    let doomed = client.conn.streams().open(Dir::Bi).expect("open doomed stream");
    let _ = client.conn.send_stream(doomed).write(&[0x01, 0x10, 0x00, 0x00]);
    client.step();
    let _ = client.conn.send_stream(doomed).reset(VarInt::from_u32(0x010c)); // H3_REQUEST_CANCELLED
    let _ = client.conn.recv_stream(doomed).stop(VarInt::from_u32(0x010c));
    // Also open a second stream and immediately reset it so owner_recv observes StreamReset directly.
    let doomed2 = client.conn.streams().open(Dir::Bi).expect("open doomed2");
    let _ = client.conn.send_stream(doomed2).reset(VarInt::from_u32(0x010c));
    for _ in 0..10 {
        client.step();
        std::thread::sleep(Duration::from_millis(5));
    }

    // Subsequent request on the same connection must still succeed.
    let s_ok = client.open_request("GET", "/after-reset", None);
    let (hdrs, body) = client.wait_response(s_ok, Duration::from_secs(5));
    assert!(hdrs, "expected HEADERS after reset");
    assert_eq!(String::from_utf8_lossy(&body), "OK:/after-reset");

    drop(alcyon);
    stop.store(true, Ordering::Relaxed);
}

#[test]
fn fused_transport_warns_when_h3_path_is_relay() {
    let tcp = common::reserve_addr();
    let quic = common::reserve_addr();
    let crt = format!("{}/../../examples/certs/localhost.pem", env!("CARGO_MANIFEST_DIR"));
    let mut cfg = NamedTempFile::new().expect("cfg");
    write!(
        cfg,
        "global\n    nbthread 1\n    hard-stop-after 300ms\n    \
         tune.alcyon.h3-path relay\n    \
         tune.alcyon.quic-transport fused\n\
         defaults\n    mode http\n    timeout client 10s\n    timeout server 10s\n    timeout connect 2s\n\
         frontend f\n    bind {tcp}\n    bind quic4@{quic} ssl crt {crt} alpn h3\n    \
         http-request return status 200 content-type text/plain string \"OK\"\n"
    )
    .expect("write cfg");
    let bin = std::env::var("ALCYON_TEST_BIN")
        .unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string());
    let mut child = Command::new(&bin)
        .arg("-f")
        .arg(cfg.path())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn alcyon");
    assert!(common::wait_listening(tcp), "alcyon never listened on {tcp}");
    let mut stderr_pipe = child.stderr.take().expect("stderr");
    common::stop(&mut child);
    let mut stderr = String::new();
    let _ = stderr_pipe.read_to_string(&mut stderr);
    assert!(
        stderr.contains("tune.alcyon.quic-transport fused") && stderr.contains("quinn"),
        "expected startup warning naming tune.alcyon.quic-transport fused and quinn fallback, got stderr:\n{stderr}"
    );
}

#[test]
fn default_quic_transport_is_fused_and_quinn_is_selectable() {
    let crt = format!("{}/../../examples/certs/localhost.pem", env!("CARGO_MANIFEST_DIR"));
    let build = |global_extra: &str| {
        let quic = common::reserve_addr();
        let cfg = format!(
            "global\n    nbthread 1\n{global_extra}\
             defaults\n    mode http\n    timeout client 5s\n    timeout server 5s\n    timeout connect 2s\n\
             frontend f\n    bind quic4@{quic} ssl crt {crt} alpn h3\n    \
             http-request return status 200 content-type text/plain string \"OK\"\n"
        );
        alcyon_rt::engine::Engine::new(&alcyon_config::parse_str(&cfg).expect("parse"), 16)
            .expect("Engine::new")
    };

    // Unset in config (and no ALCYON_QUIC_TRANSPORT override): default is fused.
    let default_eng = build("");
    assert_eq!(
        default_eng.quic_transport_is_fused(),
        Some(true),
        "default QUIC transport must be fused"
    );

    // Explicit `tune.alcyon.quic-transport quinn` remains selectable.
    let quinn_eng = build("    tune.alcyon.quic-transport quinn\n");
    assert_eq!(
        quinn_eng.quic_transport_is_fused(),
        Some(false),
        "explicit tune.alcyon.quic-transport quinn must select quinn"
    );

    // `tune.alcyon.h3-path relay` automatically selects quinn without needing an explicit override.
    let relay_eng = build("    tune.alcyon.h3-path relay\n");
    assert_eq!(
        relay_eng.quic_transport_is_fused(),
        Some(false),
        "relay mode must fall back to quinn"
    );
}

fn require_curl_http3() {
    let ok = Command::new("curl")
        .arg("--version")
        .output()
        .is_ok_and(|o| String::from_utf8_lossy(&o.stdout).contains("HTTP3"));
    assert!(ok, "this test needs a curl with HTTP/3; it fails rather than skips");
}

fn require_h2load_http3() {
    let ok = Command::new("h2load")
        .arg("--help")
        .output()
        .is_ok_and(|o| {
            o.status.success() && String::from_utf8_lossy(&o.stdout).contains("--h3")
        });
    assert!(
        ok,
        "this test needs h2load from nghttp2 built with HTTP/3 (--h3); it fails rather than skips"
    );
}

#[test]
fn default_fused_interop_curl_and_h2load() {
    require_curl_http3();
    require_h2load_http3();
    let stop = Arc::new(AtomicBool::new(false));
    let be_addr = spawn_backend(Arc::clone(&stop));
    // No `tune.alcyon.quic-transport` line: exercises the default (`fused`).
    let tcp = common::reserve_addr();
    let quic = common::reserve_addr();
    let crt = format!("{}/../../examples/certs/localhost.pem", env!("CARGO_MANIFEST_DIR"));
    let mut cfg = NamedTempFile::new().expect("cfg");
    write!(
        cfg,
        "global\n    nbthread 1\n    hard-stop-after 300ms\n\
         defaults\n    mode http\n    timeout client 10s\n    timeout server 10s\n    timeout connect 2s\n\
         frontend f\n    bind {tcp}\n    bind quic4@{quic} ssl crt {crt} alpn h3\n    default_backend b\n\
         backend b\n    server s1 {be_addr}\n"
    )
    .expect("write cfg");
    let bin = std::env::var("ALCYON_TEST_BIN")
        .unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string());
    let child = Command::new(&bin)
        .env_remove("ALCYON_QUIC_TRANSPORT")
        .arg("-f")
        .arg(cfg.path())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn alcyon");
    assert!(common::wait_listening(tcp), "alcyon never listened on {tcp}");
    let _alcyon = Alcyon { child, quic, _cfg: cfg };

    // 1. curl (ngtcp2 + nghttp3) HTTP/3 GET
    let get_out = Command::new("curl")
        .args(["-sS", "--http3-only", "-k", "--max-time", "5", "--resolve"])
        .arg(format!("localhost:{}:127.0.0.1", quic.port()))
        .arg(format!("https://localhost:{}/curl-get", quic.port()))
        .output()
        .expect("curl GET");
    assert!(
        get_out.status.success(),
        "curl GET failed: {}",
        String::from_utf8_lossy(&get_out.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&get_out.stdout), "OK:/curl-get");

    // 2. curl (ngtcp2 + nghttp3) HTTP/3 POST with body
    let post_out = Command::new("curl")
        .args([
            "-sS",
            "--http3-only",
            "-k",
            "--max-time",
            "5",
            "-X",
            "POST",
            "--data-binary",
            "interop-payload-12345",
            "--resolve",
        ])
        .arg(format!("localhost:{}:127.0.0.1", quic.port()))
        .arg(format!("https://localhost:{}/curl-post", quic.port()))
        .output()
        .expect("curl POST");
    assert!(
        post_out.status.success(),
        "curl POST failed: {}",
        String::from_utf8_lossy(&post_out.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&post_out.stdout),
        "POST:/curl-post:interop-payload-12345"
    );

    // 3. h2load (ngtcp2 + nghttp3) concurrent multi-connection, multi-stream load
    let h2load_out = Command::new("h2load")
        .args(["--alpn-list=h3", "-n", "40", "-c", "4", "-m", "4"])
        .arg(format!("https://127.0.0.1:{}/h2load", quic.port()))
        .output()
        .expect("h2load (from nghttp2 built with HTTP/3) failed to spawn");
    let h2load_stdout = String::from_utf8_lossy(&h2load_out.stdout);
    let h2load_stderr = String::from_utf8_lossy(&h2load_out.stderr);
    assert!(
        h2load_out.status.success(),
        "h2load failed:\nstdout:\n{h2load_stdout}\nstderr:\n{h2load_stderr}"
    );
    assert!(
        h2load_stdout.contains("40 succeeded, 0 failed, 0 errored"),
        "h2load did not succeed all 40 requests:\n{h2load_stdout}"
    );

    drop(_alcyon);
    stop.store(true, Ordering::Relaxed);
}

#[test]
fn default_fused_interop_curl_retry() {
    require_curl_http3();
    let stop = Arc::new(AtomicBool::new(false));
    let be_addr = spawn_backend(Arc::clone(&stop));
    let tcp = common::reserve_addr();
    let quic = common::reserve_addr();
    let crt = format!("{}/../../examples/certs/localhost.pem", env!("CARGO_MANIFEST_DIR"));
    let mut cfg = NamedTempFile::new().expect("cfg");
    write!(
        cfg,
        "global\n    nbthread 1\n    hard-stop-after 300ms\n\
         defaults\n    mode http\n    timeout client 10s\n    timeout server 10s\n    timeout connect 2s\n\
         frontend f\n    bind {tcp}\n    bind quic4@{quic} ssl crt {crt} alpn h3 quic-force-retry\n    default_backend b\n\
         backend b\n    server s1 {be_addr}\n"
    )
    .expect("write cfg");
    let bin = std::env::var("ALCYON_TEST_BIN")
        .unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string());
    let child = Command::new(&bin)
        .env_remove("ALCYON_QUIC_TRANSPORT")
        .arg("-f")
        .arg(cfg.path())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn alcyon");
    assert!(common::wait_listening(tcp), "alcyon never listened on {tcp}");
    let _alcyon = Alcyon { child, quic, _cfg: cfg };

    let out = Command::new("curl")
        .args(["-sS", "--http3-only", "-k", "--max-time", "5", "--resolve"])
        .arg(format!("localhost:{}:127.0.0.1", quic.port()))
        .arg(format!("https://localhost:{}/curl-retry", quic.port()))
        .output()
        .expect("curl Retry GET");
    assert!(
        out.status.success(),
        "curl Retry GET failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&out.stdout), "OK:/curl-retry");

    drop(_alcyon);

    // Also verify ALCYON_QUIC_TRANSPORT=quinn env fallback serves HTTP/3 end-to-end.
    let tcp_q = common::reserve_addr();
    let quic_q = common::reserve_addr();
    let mut cfg_q = NamedTempFile::new().expect("cfg_q");
    write!(
        cfg_q,
        "global\n    nbthread 1\n    hard-stop-after 300ms\n\
         defaults\n    mode http\n    timeout client 10s\n    timeout server 10s\n    timeout connect 2s\n\
         frontend f\n    bind {tcp_q}\n    bind quic4@{quic_q} ssl crt {crt} alpn h3\n    default_backend b\n\
         backend b\n    server s1 {be_addr}\n"
    )
    .expect("write cfg_q");
    let child_q = Command::new(&bin)
        .env("ALCYON_QUIC_TRANSPORT", "quinn")
        .arg("-f")
        .arg(cfg_q.path())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn alcyon quinn");
    assert!(common::wait_listening(tcp_q), "alcyon quinn never listened on {tcp_q}");
    let _alcyon_q = Alcyon { child: child_q, quic: quic_q, _cfg: cfg_q };
    let q_out = Command::new("curl")
        .args(["-sS", "--http3-only", "-k", "--max-time", "5", "--resolve"])
        .arg(format!("localhost:{}:127.0.0.1", quic_q.port()))
        .arg(format!("https://localhost:{}/quinn-env", quic_q.port()))
        .output()
        .expect("curl quinn GET");
    assert!(
        q_out.status.success(),
        "curl quinn GET failed: {}",
        String::from_utf8_lossy(&q_out.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&q_out.stdout), "OK:/quinn-env");

    drop(_alcyon_q);
    stop.store(true, Ordering::Relaxed);
}
