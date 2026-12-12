// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
//! `fs.id`: the frontend stream ID sample fetch, against the real binary.
//!
//! HAProxy 3.5-dev11 (measured 2026-12-06): `fs.id` takes zero arguments and returns the
//! frontend stream ID as a signed integer -- the HTTP/1 keep-alive request index (0, 1, ...),
//! the HTTP/2 stream ID (1, 3, 5, ...). `fs.id(1)` is refused at load.
//!
//! Set `T281_ORACLE=/path/to/haproxy` to run these tests against HAProxy: it passes all.

use crate::common;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};
use tempfile::NamedTempFile;

fn bin() -> std::path::PathBuf {
    std::env::var("T281_ORACLE")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|_| std::path::PathBuf::from(env!("CARGO_BIN_EXE_alcyon")))
}

struct Proxy(Child, NamedTempFile);

impl Drop for Proxy {
    fn drop(&mut self) {
        common::stop(&mut self.0);
    }
}

fn start(cfg: &str, fe: SocketAddr) -> Proxy {
    let mut f = NamedTempFile::new().expect("tmp");
    f.write_all(cfg.as_bytes()).expect("write cfg");
    let child = Command::new(bin())
        .arg("-f")
        .arg(f.path())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn proxy");
    let deadline = Instant::now() + Duration::from_secs(5);
    while TcpStream::connect(fe).is_err() {
        assert!(Instant::now() < deadline, "proxy never started listening on {fe}");
        thread::sleep(Duration::from_millis(20));
    }
    Proxy(child, f)
}

fn header(resp: &str, name: &str) -> Option<String> {
    resp.split("\r\n").find_map(|l| {
        let (k, v) = l.split_once(':')?;
        k.eq_ignore_ascii_case(name).then(|| v.trim().to_string())
    })
}

/// Reads the whole response body (up to `end`) from the socket.
fn read_all(s: &mut TcpStream, end: &[u8]) -> String {
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut resp = Vec::new();
    let mut buf = [0u8; 4096];
    while !resp.ends_with(end) && Instant::now() < deadline {
        match s.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => resp.extend_from_slice(&buf[..n]),
        }
    }
    String::from_utf8_lossy(&resp).into_owned()
}

/// V1/V2: the HTTP/1 keep-alive request index.
#[test]
fn h1_keep_alive_requests_increment_fs_id() {
    let fe = common::reserve_addr();
    let _p = start(
        &format!(
            "global\n  maxconn 100\ndefaults\n  mode http\n  timeout connect 5s\n  timeout client 5s\n  timeout server 5s\n\
             frontend fe_h1\n  bind {fe}\n  acl is_s0 fs.id eq 0\n\
             http-request return status 200 content-type text/plain hdr X-FsId %[fs.id] hdr X-Eq0 1 lf-string \"id=%[fs.id]\" if is_s0\n\
             http-request return status 200 content-type text/plain hdr X-FsId %[fs.id] hdr X-Eq0 0 lf-string \"id=%[fs.id]\"\n"
        ),
        fe,
    );

    let mut c = TcpStream::connect(fe).expect("connect");
    c.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    c.write_all(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n").unwrap();
    let r1 = read_all(&mut c, b"id=0");
    assert!(r1.starts_with("HTTP/1.1 200"), "no response: {r1:?}");
    assert_eq!(header(&r1, "X-FsId").as_deref(), Some("0"), "{r1}");
    assert_eq!(header(&r1, "X-Eq0").as_deref(), Some("1"), "{r1}");
    assert!(r1.ends_with("id=0"), "{r1}");

    c.write_all(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n").unwrap();
    let r2 = read_all(&mut c, b"id=1");
    assert!(r2.starts_with("HTTP/1.1 200"), "no response: {r2:?}");
    assert_eq!(header(&r2, "X-FsId").as_deref(), Some("1"), "{r2}");
    assert_eq!(header(&r2, "X-Eq0").as_deref(), Some("0"), "{r2}");
    assert!(r2.ends_with("id=1"), "{r2}");
}

/// L1: `fs.id` with zero arguments loads.
#[test]
fn fs_id_loads_with_zero_arguments() {
    let dir = tempfile::tempdir().expect("dir");
    let cfg = dir.path().join("cfg");
    std::fs::write(
        &cfg,
        "defaults\n  mode http\n  timeout connect 5s\n  timeout client 5s\n  timeout server 5s\n\
         frontend fe\n  bind 127.0.0.1:20001\n  http-request set-header X-Val %[fs.id]\n",
    )
    .expect("cfg");
    let out = Command::new(bin()).arg("-c").arg("-f").arg(&cfg).output().expect("run");
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
}

/// L2: `fs.id(1)` is refused at load.
#[test]
fn fs_id_with_arguments_is_refused() {
    let dir = tempfile::tempdir().expect("dir");
    let cfg = dir.path().join("cfg");
    std::fs::write(
        &cfg,
        "defaults\n  mode http\n  timeout connect 5s\n  timeout client 5s\n  timeout server 5s\n\
         frontend fe\n  bind 127.0.0.1:20001\n  http-request set-header X-Val %[fs.id(1)]\n",
    )
    .expect("cfg");
    let out = Command::new(bin()).arg("-c").arg("-f").arg(&cfg).output().expect("run");
    assert!(!out.status.success(), "fs.id(1) must be refused");
    let text = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    assert!(text.contains("expected ')' before '1"), "{text}");
}


// --- HTTP/2 ---

/// One HTTP/2 frame: 24-bit length, type, flags, 31-bit stream id, payload.
fn frame(ftype: u8, flags: u8, stream_id: u32, payload: &[u8]) -> Vec<u8> {
    let len = u32::try_from(payload.len()).expect("frame payload fits in 24 bits");
    let mut v = Vec::with_capacity(9 + payload.len());
    v.extend_from_slice(&len.to_be_bytes()[1..]);
    v.push(ftype);
    v.push(flags);
    v.extend_from_slice(&stream_id.to_be_bytes());
    v.extend_from_slice(payload);
    v
}

/// A minimal HPACK block for `GET <path> HTTP/2` on `localhost` (static-table indices only).
fn hpack_get(path: &str) -> Vec<u8> {
    let mut v = vec![0x82, 0x86];
    v.push(0x04);
    v.push(u8::try_from(path.len()).expect("short path"));
    v.extend_from_slice(path.as_bytes());
    v.push(0x01);
    v.push(9);
    v.extend_from_slice(b"localhost");
    v
}

/// Reads one frame from the stream; `None` on EOF or timeout.
fn read_frame(s: &mut impl Read) -> Option<(u8, u8, u32, Vec<u8>)> {
    let mut hdr = [0u8; 9];
    s.read_exact(&mut hdr).ok()?;
    let len = u32::from(hdr[0]) << 16 | u32::from(hdr[1]) << 8 | u32::from(hdr[2]);
    let mut payload = vec![0u8; len as usize];
    s.read_exact(&mut payload).ok()?;
    let id = u32::from_be_bytes([hdr[5], hdr[6], hdr[7], hdr[8]]) & 0x7fffffff;
    Some((hdr[3], hdr[4], id, payload))
}

/// Reads the body of the response to `stream_id` (the DATA payloads, concatenated).
fn h2_body(s: &mut impl Read, stream_id: u32) -> String {
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut body = Vec::new();
    while Instant::now() < deadline {
        let Some((ftype, flags, id, payload)) = read_frame(s) else { break };
        if id != stream_id {
            continue;
        }
        if ftype == 0x00 {
            body.extend_from_slice(&payload);
            if flags & 0x01 != 0 {
                break; // END_STREAM
            }
        } else if ftype == 0x01 && flags & 0x01 != 0 {
            break; // HEADERS with END_STREAM: no body at all.
        }
    }
    String::from_utf8_lossy(&body).into_owned()
}

/// V5: cleartext `proto h2` reports HTTP/2 stream IDs (1, 3, ...).
#[test]
fn h2c_prior_knowledge_reports_stream_ids() {
    let fe = common::reserve_addr();
    let _p = start(
        &format!(
            "global\n  maxconn 100\ndefaults\n  mode http\n  timeout connect 5s\n  timeout client 5s\n  timeout server 5s\n\
             frontend fe_h2c\n  bind {fe} proto h2\n\
             http-request return status 200 content-type text/plain hdr X-FsId %[fs.id] lf-string \"id=%[fs.id]\"\n"
        ),
        fe,
    );

    let mut s = TcpStream::connect(fe).expect("connect");
    s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    s.write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n").expect("preface");
    s.write_all(&frame(0x04, 0, 0, &[])).expect("settings");

    for sid in [1u32, 3] {
        s.write_all(&frame(0x01, 0x05, sid, &hpack_get("/"))).expect("headers");
        s.flush().ok();
        let body = h2_body(&mut s, sid);
        assert_eq!(body, format!("id={sid}"), "stream {sid}");
    }
}


/// V3/V4: HTTP/2 over TLS reports the stream ID (1, 3, ...).
#[test]
fn h2_over_tls_reports_stream_ids() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let dir = tempfile::tempdir().expect("dir");
    let ck = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).expect("cert");
    let pem = dir.path().join("c.pem");
    std::fs::write(&pem, format!("{}{}", ck.cert.pem(), ck.key_pair.serialize_pem())).expect("pem");
    let fe = common::reserve_addr();
    let cfg = dir.path().join("cfg");
    std::fs::write(
        &cfg,
        format!(
            "global\n  maxconn 100\ndefaults\n  mode http\n  timeout connect 5s\n  timeout client 5s\n  timeout server 5s\n\
             frontend fe_h2\n  bind {fe} ssl crt {} alpn h2,http/1.1\n  acl is_s1 fs.id eq 1\n  acl is_s3 fs.id eq 3\n\
             http-request return status 200 content-type text/plain hdr X-FsId %[fs.id] hdr X-S1 1 lf-string \"id=%[fs.id]\" if is_s1\n\
             http-request return status 200 content-type text/plain hdr X-FsId %[fs.id] hdr X-S3 1 lf-string \"id=%[fs.id]\" if is_s3\n\
             http-request return status 200 content-type text/plain hdr X-FsId %[fs.id] lf-string \"id=%[fs.id]\"\n",
            pem.display()
        ),
    )
    .expect("cfg");
    let mut child = Command::new(bin())
        .arg("-f")
        .arg(&cfg)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn proxy");
    let deadline = Instant::now() + Duration::from_secs(5);
    while TcpStream::connect(fe).is_err() {
        assert!(Instant::now() < deadline, "proxy never started listening on {fe}");
        thread::sleep(Duration::from_millis(20));
    }

    use rustls::pki_types::{CertificateDer, ServerName};
    use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
    use std::sync::Arc;
    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from(ck.cert.der().to_vec())).expect("root");
    let mut conf = ClientConfig::builder().with_root_certificates(roots).with_no_client_auth();
    conf.alpn_protocols = vec![b"h2".to_vec()];
    let conn = ClientConnection::new(Arc::new(conf), ServerName::try_from("localhost").expect("name")).expect("client");
    let sock = TcpStream::connect(fe).expect("connect");
    sock.set_read_timeout(Some(Duration::from_secs(3))).expect("timeout");
    let mut s = StreamOwned::new(conn, sock);
    while s.conn.is_handshaking() {
        s.conn.complete_io(&mut s.sock).expect("handshake");
    }
    assert_eq!(s.conn.alpn_protocol(), Some(&b"h2"[..]));

    s.write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n").expect("preface");
    s.write_all(&frame(0x04, 0, 0, &[])).expect("settings");

    for sid in [1u32, 3] {
        s.write_all(&frame(0x01, 0x05, sid, &hpack_get("/"))).expect("headers");
        s.flush().ok();
        let body = h2_body(&mut s, sid);
        assert_eq!(body, format!("id={sid}"), "stream {sid}");
    }
    drop(s);
    common::stop(&mut child);
}
