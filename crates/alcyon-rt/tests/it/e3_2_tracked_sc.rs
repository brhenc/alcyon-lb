// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! E3-2: H2/H3 streams do not clone their connection's `tracked_sc`; they hold only
//! stream-level `track-sc*` slots and fall back to the owner's slots when unset.
//!
//! Oracle: `/home/bhenc/reference/haproxy/haproxy` (3.5-dev11-ce79f339c).

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use crate::common;

const H2_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

fn h2_frame(ty: u8, flags: u8, sid: u32, payload: &[u8]) -> Vec<u8> {
    let len = payload.len();
    let mut out = Vec::with_capacity(9 + len);
    out.push(((len >> 16) & 0xff) as u8);
    out.push(((len >> 8) & 0xff) as u8);
    out.push((len & 0xff) as u8);
    out.push(ty);
    out.push(flags);
    out.extend_from_slice(&(sid & 0x7fff_ffff).to_be_bytes());
    out.extend_from_slice(payload);
    out
}

fn hpack_lit(out: &mut Vec<u8>, name: &str, val: &str) {
    assert!(name.len() < 127 && val.len() < 127);
    out.push(0x00);
    out.push(name.len() as u8);
    out.extend_from_slice(name.as_bytes());
    out.push(val.len() as u8);
    out.extend_from_slice(val.as_bytes());
}

fn hpack_req(method: &str, path: &str, extra: &[(&str, &str)]) -> Vec<u8> {
    let mut out = Vec::new();
    hpack_lit(&mut out, ":method", method);
    hpack_lit(&mut out, ":path", path);
    hpack_lit(&mut out, ":scheme", "http");
    hpack_lit(&mut out, ":authority", "localhost");
    for (k, v) in extra {
        hpack_lit(&mut out, k, v);
    }
    out
}

fn read_h2_frame(s: &mut TcpStream) -> Option<(u8, u8, u32, Vec<u8>)> {
    let mut hdr = [0u8; 9];
    s.read_exact(&mut hdr).ok()?;
    let len = (usize::from(hdr[0]) << 16) | (usize::from(hdr[1]) << 8) | usize::from(hdr[2]);
    let ty = hdr[3];
    let flags = hdr[4];
    let sid = u32::from_be_bytes([hdr[5] & 0x7f, hdr[6], hdr[7], hdr[8]]);
    let mut payload = vec![0u8; len];
    if len > 0 {
        s.read_exact(&mut payload).ok()?;
    }
    Some((ty, flags, sid, payload))
}

fn h2_connect(addr: SocketAddr) -> TcpStream {
    let mut s = TcpStream::connect(addr).expect("connect h2");
    s.set_nodelay(true).ok();
    s.set_read_timeout(Some(Duration::from_secs(5))).ok();
    s.write_all(H2_PREFACE).expect("preface");
    s.write_all(&h2_frame(0x04, 0, 0, &[])).expect("client settings");
    // Read server SETTINGS and ACK it.
    let (ty, _, _, _) = read_h2_frame(&mut s).expect("server settings");
    assert_eq!(ty, 0x04, "expected server SETTINGS");
    s.write_all(&h2_frame(0x04, 0x01, 0, &[])).expect("settings ack");
    s
}

/// Extract a plain-text (non-Huffman) literal header value from an HPACK header block.
/// Our response rules emit literal header names/values or ASCII tokens; we decode with
/// `alcyon_proto::hpack::Decoder` so Huffman or indexed encodings are handled accurately.
fn decode_headers(dec: &mut alcyon_proto::hpack::HpackDecoder, block: &[u8]) -> Vec<(String, String)> {
    dec.decode(block)
        .expect("valid hpack")
        .into_iter()
        .map(|f| (f.name, f.value))
        .collect()
}

fn hdr_val<'a>(hdrs: &'a [(String, String)], name: &str) -> Option<&'a str> {
    hdrs.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
}

fn cli_cmd(sock: &PathBuf, cmd: &str) -> String {
    let mut u = UnixStream::connect(sock).expect("connect cli");
    u.set_read_timeout(Some(Duration::from_secs(3))).ok();
    writeln!(u, "{cmd}").expect("write cli");
    let mut out = String::new();
    let _ = u.read_to_string(&mut out);
    out
}

fn table_field(table: &str, key: &str, field: &str) -> Option<u64> {
    let line = table.lines().find(|l| l.contains(&format!("key={key} ")))?;
    let tok = line.split_whitespace().find(|t| t.starts_with(&format!("{field}=")))?;
    tok.split_once('=')?.1.parse().ok()
}

struct Gate {
    mu: Mutex<bool>,
    cv: Condvar,
}

impl Gate {
    fn new() -> Arc<Self> {
        Arc::new(Self { mu: Mutex::new(false), cv: Condvar::new() })
    }
    fn wait(&self, timeout: Duration) {
        let mut open = self.mu.lock().unwrap();
        let deadline = Instant::now() + timeout;
        while !*open {
            let Some(rem) = deadline.checked_duration_since(Instant::now()) else { break };
            let (g, _) = self.cv.wait_timeout(open, rem).unwrap();
            open = g;
        }
    }
    fn open(&self) {
        let mut open = self.mu.lock().unwrap();
        *open = true;
        self.cv.notify_all();
    }
}

struct TestBackend {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl TestBackend {
    fn start(slow_gate: Arc<Gate>) -> Self {
        let l = TcpListener::bind("127.0.0.1:0").expect("bind backend");
        l.set_nonblocking(true).expect("nonblocking");
        let addr = l.local_addr().expect("addr");
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let handle = thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                match l.accept() {
                    Ok((mut s, _)) => {
                        let gate = Arc::clone(&slow_gate);
                        thread::spawn(move || {
                            s.set_nonblocking(false).ok();
                            s.set_read_timeout(Some(Duration::from_secs(3))).ok();
                            let mut buf = [0u8; 4096];
                            let Ok(n) = s.read(&mut buf) else { return };
                            if n == 0 {
                                return;
                            }
                            let req = &buf[..n];
                            if req.windows(5).any(|w| w == b"/slow") {
                                gate.wait(Duration::from_secs(5));
                            }
                            let body = b"OK-BODY-1234567890";
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                body.len()
                            );
                            let _ = s.write_all(resp.as_bytes());
                            let _ = s.write_all(body);
                        });
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });
        Self { addr, stop, handle: Some(handle) }
    }
}

impl Drop for TestBackend {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

struct TestProxy {
    fe_addr: SocketAddr,
    cli_sock: PathBuf,
    _dir: tempfile::TempDir,
    child: Child,
}

impl TestProxy {
    fn start(cfg_body: &str) -> Self {
        let dir = tempfile::tempdir().expect("tempdir");
        let cli_sock = dir.path().join("admin.sock");
        let fe_addr = common::reserve_addr();
        let cfg_path = dir.path().join("alcyon.cfg");
        let cfg = format!(
            "global\n  nbthread 1\n  stats socket {} level admin\n\
             defaults\n  mode http\n  timeout connect 5s\n  timeout client 5s\n  timeout server 5s\n\
             {}\n",
            cli_sock.display(),
            cfg_body.replace("{fe_addr}", &fe_addr.to_string())
        );
        std::fs::write(&cfg_path, cfg).expect("write cfg");
        let child = common::alcyon_command(env!("CARGO_BIN_EXE_alcyon"))
            .arg("-f")
            .arg(&cfg_path)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn alcyon");
        assert!(common::wait_listening(fe_addr), "alcyon did not listen on {fe_addr}");
        let deadline = Instant::now() + Duration::from_secs(3);
        while !cli_sock.exists() && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(10));
        }
        Self { fe_addr, cli_sock, _dir: dir, child }
    }

    fn cli(&self, cmd: &str) -> String {
        cli_cmd(&self.cli_sock, cmd)
    }

    fn stop(mut self) {
        common::stop(&mut self.child);
    }
}

/// Oracle (HAProxy 3.5-dev11-ce79f339c):
/// - Stream 1 (`/slow`, `x-k: k1`) open while Stream 3 (`/fast`, no `x-k`) completes:
///   Stream 3 sees `x-sc0-req: 2`, `x-sc1-req: ""` (stream 1's `sc1` is not visible on stream 3).
///   `tab_sc0`: `conn_cur=1 http_req_cnt=2`; `tab_sc1`: `k1 conn_cur=1 http_req_cnt=1`.
/// - Stream 5 (`POST /slow`, `x-k: k3`) sends partial body then `RST_STREAM(CANCEL)`, then
///   Stream 1 finishes:
///   Stream 1 sees `x-sc0-req: 3`, `x-sc1-req: 1`.
///   `tab_sc0`: `conn_cur=1 http_req_cnt=3 bytes_in_cnt>0 bytes_out_cnt>0`.
///   `tab_sc1`: `k1 conn_cur=0 http_req_cnt=1 bytes_out_cnt>0`, `k3 conn_cur=0 http_req_cnt=1`.
/// - After connection closes: `tab_sc0` `conn_cur=0`.
#[test]
fn h2_concurrent_session_sc0_and_stream_sc1_with_reset() {
    let gate = Gate::new();
    let be = TestBackend::start(Arc::clone(&gate));
    let p = TestProxy::start(&format!(
        "backend tab_sc0\n\
         \x20 stick-table type ip size 100 expire 60s store conn_cur,http_req_cnt,bytes_in_cnt,bytes_out_cnt,gpc0\n\
         backend tab_sc1\n\
         \x20 stick-table type string size 100 expire 60s store conn_cur,http_req_cnt,bytes_in_cnt,bytes_out_cnt,gpc0\n\
         frontend fe\n\
         \x20 bind {{fe_addr}} proto h2\n\
         \x20 tcp-request session track-sc0 src table tab_sc0\n\
         \x20 http-request track-sc1 hdr(x-k) table tab_sc1 if {{ hdr(x-k) -m found }}\n\
         \x20 http-response set-header x-sc0-req %[sc0_http_req_cnt]\n\
         \x20 http-response set-header x-sc1-req %[sc1_http_req_cnt]\n\
         \x20 default_backend be\n\
         backend be\n\
         \x20 server s1 {}\n",
        be.addr
    ));

    let mut s = h2_connect(p.fe_addr);
    let mut dec = alcyon_proto::hpack::HpackDecoder::new();

    // Stream 1: /slow with x-k: k1
    s.write_all(&h2_frame(0x01, 0x05, 1, &hpack_req("GET", "/slow", &[("x-k", "k1")])))
        .expect("stream 1");
    thread::sleep(Duration::from_millis(80));

    // Stream 3: /fast with no x-k (concurrent with stream 1)
    s.write_all(&h2_frame(0x01, 0x05, 3, &hpack_req("GET", "/fast", &[])))
        .expect("stream 3");

    let mut s3_hdrs = Vec::new();
    loop {
        let (ty, flags, sid, pl) = read_h2_frame(&mut s).expect("frame for s3");
        if sid == 3 && ty == 0x01 {
            s3_hdrs = decode_headers(&mut dec, &pl);
        }
        if sid == 3 && (flags & 0x01) != 0 && (ty == 0x00 || ty == 0x01) {
            break;
        }
    }
    assert_eq!(hdr_val(&s3_hdrs, "x-sc0-req"), Some("2"), "stream 3 hdrs: {s3_hdrs:?}");
    assert_eq!(hdr_val(&s3_hdrs, "x-sc1-req"), Some(""), "stream 1's sc1 leaked to stream 3: {s3_hdrs:?}");

    let t0_mid = p.cli("show table tab_sc0");
    let t1_mid = p.cli("show table tab_sc1");
    assert_eq!(table_field(&t0_mid, "127.0.0.1", "conn_cur"), Some(1), "{t0_mid}");
    assert_eq!(table_field(&t0_mid, "127.0.0.1", "http_req_cnt"), Some(2), "{t0_mid}");
    assert_eq!(table_field(&t1_mid, "k1", "conn_cur"), Some(1), "{t1_mid}");
    assert_eq!(table_field(&t1_mid, "k1", "http_req_cnt"), Some(1), "{t1_mid}");

    // Stream 5: POST /slow with x-k: k3, partial body, then RST_STREAM(CANCEL)
    s.write_all(&h2_frame(
        0x01,
        0x04,
        5,
        &hpack_req("POST", "/slow", &[("x-k", "k3"), ("content-length", "100")]),
    ))
    .expect("stream 5 hdrs");
    s.write_all(&h2_frame(0x00, 0x00, 5, b"partial-body-bytes")).expect("stream 5 data");
    thread::sleep(Duration::from_millis(50));
    s.write_all(&h2_frame(0x03, 0x00, 5, &8u32.to_be_bytes())).expect("stream 5 rst");

    // Release slow backend so stream 1 finishes.
    gate.open();
    let mut s1_hdrs = Vec::new();
    loop {
        let (ty, flags, sid, pl) = read_h2_frame(&mut s).expect("frame for s1");
        if sid == 1 && ty == 0x01 {
            s1_hdrs = decode_headers(&mut dec, &pl);
        }
        if sid == 1 && (flags & 0x01) != 0 && (ty == 0x00 || ty == 0x01) {
            break;
        }
    }
    assert_eq!(hdr_val(&s1_hdrs, "x-sc0-req"), Some("3"), "stream 1 hdrs: {s1_hdrs:?}");
    assert_eq!(hdr_val(&s1_hdrs, "x-sc1-req"), Some("1"), "stream 1 hdrs: {s1_hdrs:?}");

    thread::sleep(Duration::from_millis(100));
    let t0_open = p.cli("show table tab_sc0");
    let t1_open = p.cli("show table tab_sc1");
    assert_eq!(table_field(&t0_open, "127.0.0.1", "conn_cur"), Some(1), "{t0_open}");
    assert_eq!(table_field(&t0_open, "127.0.0.1", "http_req_cnt"), Some(3), "{t0_open}");
    assert!(table_field(&t0_open, "127.0.0.1", "bytes_in_cnt").unwrap_or(0) > 0, "{t0_open}");
    assert_eq!(table_field(&t1_open, "k1", "conn_cur"), Some(0), "{t1_open}");
    assert_eq!(table_field(&t1_open, "k1", "http_req_cnt"), Some(1), "{t1_open}");
    assert!(table_field(&t1_open, "k1", "bytes_out_cnt").unwrap_or(0) > 0, "k1 bytes_out missing: {t1_open}");
    assert_eq!(table_field(&t1_open, "k3", "conn_cur"), Some(0), "{t1_open}");
    assert_eq!(table_field(&t1_open, "k3", "http_req_cnt"), Some(1), "{t1_open}");

    drop(s);
    thread::sleep(Duration::from_millis(150));
    let t0_closed = p.cli("show table tab_sc0");
    assert_eq!(table_field(&t0_closed, "127.0.0.1", "conn_cur"), Some(0), "{t0_closed}");
    assert!(table_field(&t0_closed, "127.0.0.1", "bytes_out_cnt").unwrap_or(0) > 0, "{t0_closed}");

    p.stop();
}

/// Oracle (HAProxy 3.5-dev11-ce79f339c):
/// When `tcp-request session track-sc0` already tracks `sc0` on the connection, a stream-level
/// `http-request track-sc0` on an H2 stream is a no-op: `tab_strm` remains `used:0`, and both
/// streams count `http_req_cnt` and `sc-inc-gpc0(0)` against the session's `tab_sess` entry
/// (`gpc0=2`, `http_req_cnt=2`, `conn_cur=1` while open, `0` after close).
#[test]
fn h2_stream_track_sc0_does_not_override_session_sc0() {
    let gate = Gate::new();
    gate.open();
    let be = TestBackend::start(Arc::clone(&gate));
    let p = TestProxy::start(&format!(
        "backend tab_sess\n\
         \x20 stick-table type ip size 100 expire 60s store conn_cur,http_req_cnt,bytes_in_cnt,bytes_out_cnt,gpc0\n\
         backend tab_strm\n\
         \x20 stick-table type string size 100 expire 60s store conn_cur,http_req_cnt,bytes_in_cnt,bytes_out_cnt,gpc0\n\
         frontend fe\n\
         \x20 bind {{fe_addr}} proto h2\n\
         \x20 tcp-request session track-sc0 src table tab_sess\n\
         \x20 http-request track-sc0 hdr(x-k) table tab_strm if {{ hdr(x-k) -m found }}\n\
         \x20 http-request sc-inc-gpc0(0)\n\
         \x20 http-response set-header x-sc0-gpc0 %[sc0_get_gpc0]\n\
         \x20 http-response set-header x-sc0-req %[sc0_http_req_cnt]\n\
         \x20 default_backend be\n\
         backend be\n\
         \x20 server s1 {}\n",
        be.addr
    ));

    let mut s = h2_connect(p.fe_addr);
    let mut dec = alcyon_proto::hpack::HpackDecoder::new();

    // Stream 1 with x-k: sk1 (must NOT override session sc0)
    s.write_all(&h2_frame(0x01, 0x05, 1, &hpack_req("GET", "/a", &[("x-k", "sk1")])))
        .expect("stream 1");
    let mut s1_hdrs = Vec::new();
    loop {
        let (ty, flags, sid, pl) = read_h2_frame(&mut s).expect("frame s1");
        if sid == 1 && ty == 0x01 {
            s1_hdrs = decode_headers(&mut dec, &pl);
        }
        if sid == 1 && (flags & 0x01) != 0 && (ty == 0x00 || ty == 0x01) {
            break;
        }
    }
    assert_eq!(hdr_val(&s1_hdrs, "x-sc0-gpc0"), Some("1"), "stream 1 hdrs: {s1_hdrs:?}");
    assert_eq!(hdr_val(&s1_hdrs, "x-sc0-req"), Some("1"), "stream 1 hdrs: {s1_hdrs:?}");

    // Stream 3 without x-k
    s.write_all(&h2_frame(0x01, 0x05, 3, &hpack_req("GET", "/b", &[]))).expect("stream 3");
    let mut s3_hdrs = Vec::new();
    loop {
        let (ty, flags, sid, pl) = read_h2_frame(&mut s).expect("frame s3");
        if sid == 3 && ty == 0x01 {
            s3_hdrs = decode_headers(&mut dec, &pl);
        }
        if sid == 3 && (flags & 0x01) != 0 && (ty == 0x00 || ty == 0x01) {
            break;
        }
    }
    assert_eq!(hdr_val(&s3_hdrs, "x-sc0-gpc0"), Some("2"), "stream 3 hdrs: {s3_hdrs:?}");
    assert_eq!(hdr_val(&s3_hdrs, "x-sc0-req"), Some("2"), "stream 3 hdrs: {s3_hdrs:?}");

    thread::sleep(Duration::from_millis(80));
    let t_sess = p.cli("show table tab_sess");
    let t_strm = p.cli("show table tab_strm");
    assert_eq!(table_field(&t_sess, "127.0.0.1", "conn_cur"), Some(1), "{t_sess}");
    assert_eq!(table_field(&t_sess, "127.0.0.1", "http_req_cnt"), Some(2), "{t_sess}");
    assert_eq!(table_field(&t_sess, "127.0.0.1", "gpc0"), Some(2), "{t_sess}");
    assert!(
        t_strm.contains("used:0"),
        "stream-level track-sc0 must not override session sc0 (HAProxy: tab_strm used:0), got:\n{t_strm}"
    );

    drop(s);
    thread::sleep(Duration::from_millis(120));
    let t_sess_closed = p.cli("show table tab_sess");
    assert_eq!(table_field(&t_sess_closed, "127.0.0.1", "conn_cur"), Some(0), "{t_sess_closed}");

    p.stop();
}

/// Orphaned H2 child: client closes the H2 connection while stream 1 (`/slow`, `x-k: orphan_k`)
/// is waiting on the backend, and a second H2 connection immediately opens (reusing the freed
/// `SessionArena` slot). When the slow backend finally replies, the orphaned child must untrack
/// its own `sc1` (`conn_cur=0`) without touching or corrupting the recycled owner's `tab_sess`.
#[test]
fn h2_orphaned_child_updates_no_freed_or_recycled_owner() {
    let gate = Gate::new();
    let be = TestBackend::start(Arc::clone(&gate));
    let p = TestProxy::start(&format!(
        "backend tab_sess\n\
         \x20 stick-table type ip size 100 expire 60s store conn_cur,http_req_cnt,bytes_in_cnt,bytes_out_cnt\n\
         backend tab_sc1\n\
         \x20 stick-table type string size 100 expire 60s store conn_cur,http_req_cnt\n\
         frontend fe\n\
         \x20 bind {{fe_addr}} proto h2\n\
         \x20 tcp-request session track-sc0 src table tab_sess\n\
         \x20 http-request track-sc1 hdr(x-k) table tab_sc1 if {{ hdr(x-k) -m found }}\n\
         \x20 default_backend be\n\
         backend be\n\
         \x20 server s1 {}\n",
        be.addr
    ));

    // Connection 1 sends /slow with x-k: orphan_k, then closes abruptly while backend waits.
    let mut s1 = h2_connect(p.fe_addr);
    s1.write_all(&h2_frame(0x01, 0x05, 1, &hpack_req("GET", "/slow", &[("x-k", "orphan_k")])))
        .expect("s1 stream 1");
    thread::sleep(Duration::from_millis(80));
    drop(s1);
    thread::sleep(Duration::from_millis(100));

    // Connection 2 opens immediately (reusing the freed SessionArena slot) and stays open.
    let mut s2 = h2_connect(p.fe_addr);
    s2.write_all(&h2_frame(0x01, 0x05, 1, &hpack_req("GET", "/fast", &[])))
        .expect("s2 stream 1");
    loop {
        let (ty, flags, sid, _) = read_h2_frame(&mut s2).expect("frame s2");
        if sid == 1 && (flags & 0x01) != 0 && (ty == 0x00 || ty == 0x01) {
            break;
        }
    }

    // Release slow backend so orphaned stream 1 completes while connection 2 is alive.
    gate.open();
    thread::sleep(Duration::from_millis(150));

    let t_sess_open = p.cli("show table tab_sess");
    let t_sc1 = p.cli("show table tab_sc1");
    assert_eq!(
        table_field(&t_sess_open, "127.0.0.1", "conn_cur"),
        Some(1),
        "conn 2 is still open; orphaned child must not corrupt conn_cur:\n{t_sess_open}"
    );
    assert_eq!(
        table_field(&t_sc1, "orphan_k", "conn_cur"),
        Some(0),
        "orphaned child must untrack its own sc1 slot:\n{t_sc1}"
    );

    drop(s2);
    thread::sleep(Duration::from_millis(120));
    let t_sess_closed = p.cli("show table tab_sess");
    assert_eq!(table_field(&t_sess_closed, "127.0.0.1", "conn_cur"), Some(0), "{t_sess_closed}");

    p.stop();
}

/// H3 twin: session-level `track-sc0` + stream-level `track-sc1` over HTTP/3 on one QUIC
/// connection (`curl --http3-only --parallel`).
#[test]
fn h3_session_sc0_and_stream_sc1() {
    common::on_h3_path("mux", || {
        let gate = Gate::new();
        gate.open();
        let be = TestBackend::start(Arc::clone(&gate));
        let dir = tempfile::tempdir().expect("tempdir");
        let cli_sock = dir.path().join("admin.sock");
        let tcp = common::reserve_addr();
        let quic = common::reserve_addr();
        let crt = format!("{}/../../examples/certs/localhost.pem", env!("CARGO_MANIFEST_DIR"));
        let cfg_path = dir.path().join("alcyon.cfg");
        let cfg = format!(
            "global\n  nbthread 1\n  stats socket {} level admin\n\
             defaults\n  mode http\n  timeout connect 2s\n  timeout client 5s\n  timeout server 5s\n\
             backend tab_sc0\n  stick-table type ip size 100 expire 60s store conn_cur,http_req_cnt\n\
             backend tab_sc1\n  stick-table type string size 100 expire 60s store conn_cur,http_req_cnt\n\
             frontend fe\n  bind {tcp}\n  bind quic4@{quic} ssl crt {crt} alpn h3\n\
             \x20 tcp-request session track-sc0 src table tab_sc0\n\
             \x20 http-request track-sc1 hdr(x-k) table tab_sc1 if {{ hdr(x-k) -m found }}\n\
             \x20 http-response return status 200 content-type text/plain lf-string \"sc0=%[sc0_http_req_cnt] sc1=%[sc1_http_req_cnt]\"\n\
             \x20 default_backend be\n\
             backend be\n  server s1 {}\n",
            cli_sock.display(),
            be.addr
        );
        std::fs::write(&cfg_path, cfg).expect("write cfg");
        let mut child = common::alcyon_command(env!("CARGO_BIN_EXE_alcyon"))
            .arg("-f")
            .arg(&cfg_path)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn alcyon");
        assert!(common::wait_listening(tcp), "alcyon did not listen on {tcp}");
        let port = quic.port();
        let out = Command::new("curl")
            .args([
                "-sS",
                "--http3-only",
                "-k",
                "--max-time",
                "4",
                "-w",
                " %{num_connects}\n",
                "--resolve",
            ])
            .arg(format!("localhost:{port}:127.0.0.1"))
            .args(["-H", "x-k: h3k1"])
            .arg(format!("https://localhost:{port}/one"))
            .args(["-:", "-sS", "--http3-only", "-k", "--max-time", "4", "-w", " %{num_connects}\n", "--resolve"])
            .arg(format!("localhost:{port}:127.0.0.1"))
            .arg(format!("https://localhost:{port}/two"))
            .output()
            .expect("curl");
        let got = String::from_utf8_lossy(&out.stdout);
        assert!(
            out.status.success(),
            "curl h3 failed: stdout={got:?} stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
        let lines: Vec<&str> = got.lines().collect();
        assert_eq!(lines.len(), 2, "expected 2 responses: {got:?}");
        assert!(lines[0].starts_with("sc0=1 sc1=1"), "first H3 stream: {got:?}");
        assert!(lines[1].starts_with("sc0=2 sc1= "), "second H3 stream must not see first stream's sc1: {got:?}");

        thread::sleep(Duration::from_millis(150));
        let t0 = cli_cmd(&cli_sock, "show table tab_sc0");
        let t1 = cli_cmd(&cli_sock, "show table tab_sc1");
        assert_eq!(table_field(&t0, "127.0.0.1", "http_req_cnt"), Some(2), "{t0}");
        assert_eq!(table_field(&t0, "127.0.0.1", "conn_cur"), Some(0), "{t0}");
        assert_eq!(table_field(&t1, "h3k1", "http_req_cnt"), Some(1), "{t1}");
        assert_eq!(table_field(&t1, "h3k1", "conn_cur"), Some(0), "{t1}");

        common::stop(&mut child);
    });
}

/// The cold `TrackedSc` pool must be registered and visible in `show pools`.
#[test]
fn tracked_sc_pool_is_listed_in_show_pools() {
    let gate = Gate::new();
    gate.open();
    let be = TestBackend::start(Arc::clone(&gate));
    let p = TestProxy::start(&format!(
        "frontend fe\n\
         \x20 bind {{fe_addr}}\n\
         \x20 default_backend be\n\
         backend be\n\
         \x20 server s1 {}\n",
        be.addr
    ));
    let pools = p.cli("show pools");
    assert!(
        pools.contains("tracked_sc"),
        "`show pools` must list the `tracked_sc` pool, got:\n{pools}"
    );
    p.stop();
}

/// An H2 stream on a connection with `tcp-request session track-sc0 src` must credit
/// `http_err_cnt` on 404 and `http_fail_cnt` on 503 via `for_tracked`'s owner fallback.
///
/// Oracle (HAProxy 3.5-dev11, `/200` + `/404` + `/503` on one H2 connection):
/// `conn_cur=0 http_req_cnt=3 http_err_cnt=1 http_fail_cnt=1`.
#[test]
fn h2_session_track_sc0_counts_404_and_503_errors() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind status backend");
    let be_addr = listener.local_addr().unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_c = Arc::clone(&stop);
    let _be = thread::spawn(move || {
        listener.set_nonblocking(true).ok();
        while !stop_c.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut s, _)) => {
                    s.set_nonblocking(false).ok();
                    s.set_read_timeout(Some(Duration::from_secs(2))).ok();
                    let mut buf = [0u8; 4096];
                    let n = s.read(&mut buf).unwrap_or(0);
                    let req = &buf[..n];
                    let resp: &[u8] = if req.windows(4).any(|w| w == b"/404") {
                        b"HTTP/1.1 404 Not Found\r\nContent-Length: 2\r\nConnection: close\r\n\r\nno"
                    } else if req.windows(4).any(|w| w == b"/503") {
                        b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 3\r\nConnection: close\r\n\r\nerr"
                    } else {
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
                    };
                    let _ = s.write_all(resp);
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });

    let p = TestProxy::start(&format!(
        "frontend fe\n\
         \x20 bind {{fe_addr}} proto h2\n\
         \x20 stick-table type ip size 1k expire 60s store http_req_cnt,http_err_cnt,http_fail_cnt,conn_cur\n\
         \x20 tcp-request session track-sc0 src\n\
         \x20 default_backend be\n\
         backend be\n\
         \x20 server s1 {be_addr}\n"
    ));

    let out = Command::new("curl")
        .args(["-sS", "--http2-prior-knowledge", "-w", "%{http_code} "])
        .args(["-o", "/dev/null", &format!("http://{}/200", p.fe_addr)])
        .args(["-o", "/dev/null", &format!("http://{}/404", p.fe_addr)])
        .args(["-o", "/dev/null", &format!("http://{}/503", p.fe_addr)])
        .output()
        .expect("run curl h2");
    assert!(
        out.status.success(),
        "curl h2 failed: stdout={:?} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let codes = String::from_utf8_lossy(&out.stdout);
    assert_eq!(codes.trim(), "200 404 503", "unexpected statuses: {codes:?}");

    thread::sleep(Duration::from_millis(100));
    let tbl = p.cli("show table fe");
    assert_eq!(table_field(&tbl, "127.0.0.1", "http_req_cnt"), Some(3), "{tbl}");
    assert_eq!(table_field(&tbl, "127.0.0.1", "http_err_cnt"), Some(1), "{tbl}");
    assert_eq!(table_field(&tbl, "127.0.0.1", "http_fail_cnt"), Some(1), "{tbl}");
    assert_eq!(table_field(&tbl, "127.0.0.1", "conn_cur"), Some(0), "{tbl}");

    stop.store(true, Ordering::Relaxed);
    p.stop();
}
