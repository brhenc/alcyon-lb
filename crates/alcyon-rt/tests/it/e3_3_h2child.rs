// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! E3-3 tests: slim `H2Child` (`PoolBox<Box<RspHead>>`), lean `StreamLog::init_from_conn`,
//! and live owner-read `proxy_info` (with orphan preservation for access logs).
//!
//! Oracle: HAProxy 3.5-dev11-ce79f339c (`/home/bhenc/reference/haproxy/haproxy`) and
//! `/home/bhenc/reference/haproxy-quic/haproxy`.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use alcyon_proto::HeaderField;
use alcyon_proto::h2::{FrameHeader, FrameType};
use alcyon_proto::hpack::{HpackDecoder, HpackEncoder};

const FLAG_END_STREAM: u8 = 0x1;
const FLAG_END_HEADERS: u8 = 0x4;
const FLAG_ACK: u8 = 0x1;

use crate::common;

const CLIENT_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

struct Gate {
    open: Mutex<bool>,
    cv: Condvar,
    /// A request waits at the gate (or did).
    reached: AtomicBool,
}

impl Gate {
    fn new() -> Arc<Self> {
        Arc::new(Self { open: Mutex::new(false), cv: Condvar::new(), reached: AtomicBool::new(false) })
    }

    fn open(&self) {
        let mut g = self.open.lock().unwrap();
        *g = true;
        self.cv.notify_all();
    }

    fn wait_reached(&self) {
        let deadline = Instant::now() + Duration::from_secs(5);
        while !self.reached.load(Ordering::SeqCst) {
            assert!(Instant::now() < deadline, "no request reached the gate");
            thread::sleep(Duration::from_millis(5));
        }
    }

    fn wait(&self, timeout: Duration) {
        self.reached.store(true, Ordering::SeqCst);
        let g = self.open.lock().unwrap();
        if !*g {
            let _ = self.cv.wait_timeout(g, timeout).unwrap();
        }
    }
}

struct TestBackend {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl TestBackend {
    fn start(slow_gate: Arc<Gate>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind backend");
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_t = Arc::clone(&stop);
        let handle = thread::spawn(move || {
            while !stop_t.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut s, _)) => {
                        let gate = Arc::clone(&slow_gate);
                        thread::spawn(move || {
                            let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
                            let mut buf = [0u8; 4096];
                            loop {
                                let n = match s.read(&mut buf) {
                                    Ok(0) | Err(_) => break,
                                    Ok(n) => n,
                                };
                                let req = String::from_utf8_lossy(&buf[..n]);
                                let path = req
                                    .lines()
                                    .next()
                                    .and_then(|l| l.split_whitespace().nth(1))
                                    .unwrap_or("/")
                                    .to_string();
                                if path.starts_with("/slow") {
                                    gate.wait(Duration::from_secs(4));
                                }
                                let body = format!("ok:{path}");
                                let resp = format!(
                                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nX-Backend-Path: {path}\r\nConnection: keep-alive\r\n\r\n{body}",
                                    body.len()
                                );
                                if s.write_all(resp.as_bytes()).is_err() {
                                    break;
                                }
                            }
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

struct SyslogSink {
    port: u16,
    logs: Arc<Mutex<Vec<String>>>,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl SyslogSink {
    fn start() -> Self {
        let sock = UdpSocket::bind("127.0.0.1:0").expect("bind syslog udp");
        sock.set_read_timeout(Some(Duration::from_millis(50))).unwrap();
        let port = sock.local_addr().unwrap().port();
        let logs = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let logs_t = Arc::clone(&logs);
        let stop_t = Arc::clone(&stop);
        let handle = thread::spawn(move || {
            let mut buf = [0u8; 8192];
            while !stop_t.load(Ordering::Relaxed) {
                if let Ok((n, _)) = sock.recv_from(&mut buf) {
                    let line = String::from_utf8_lossy(&buf[..n]).trim().to_string();
                    logs_t.lock().unwrap().push(line);
                }
            }
        });
        Self { port, logs, stop, handle: Some(handle) }
    }

    fn wait_for_matching(&self, min_count: usize, timeout: Duration, pred: impl Fn(&str) -> bool) -> Vec<String> {
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            let matched: Vec<String> = self.logs.lock().unwrap().iter().filter(|l| pred(l)).cloned().collect();
            if matched.len() >= min_count {
                return matched;
            }
            thread::sleep(Duration::from_millis(20));
        }
        self.logs.lock().unwrap().iter().filter(|l| pred(l)).cloned().collect()
    }
}

impl Drop for SyslogSink {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn make_pp2_v4(src_ip: [u8; 4], src_port: u16, dst_ip: [u8; 4], dst_port: u16, tlvs: &[(u8, &[u8])]) -> Vec<u8> {
    let mut payload = Vec::new();
    payload.extend_from_slice(&src_ip);
    payload.extend_from_slice(&dst_ip);
    payload.extend_from_slice(&src_port.to_be_bytes());
    payload.extend_from_slice(&dst_port.to_be_bytes());
    for &(ty, val) in tlvs {
        payload.push(ty);
        payload.extend_from_slice(&u16::try_from(val.len()).unwrap().to_be_bytes());
        payload.extend_from_slice(val);
    }
    let mut out = Vec::with_capacity(16 + payload.len());
    out.extend_from_slice(b"\x0d\x0a\x0d\x0a\x00\x0d\x0a\x51\x55\x49\x54\x0a");
    out.push(0x21); // v2 PROXY
    out.push(0x11); // AF_INET STREAM
    out.extend_from_slice(&u16::try_from(payload.len()).unwrap().to_be_bytes());
    out.extend_from_slice(&payload);
    out
}

fn frame_bytes(ft: FrameType, fl: u8, sid: u32, payload: &[u8]) -> Vec<u8> {
    let hdr = FrameHeader { length: u32::try_from(payload.len()).unwrap(), frame_type: ft, flags: fl, stream_id: sid };
    let mut out = Vec::with_capacity(9 + payload.len());
    out.extend_from_slice(&hdr.encode());
    out.extend_from_slice(payload);
    out
}

fn h2_headers(path: &str) -> Vec<u8> {
    let mut enc = HpackEncoder::new();
    let fields: Vec<HeaderField> = [(":method", "GET"), (":scheme", "http"), (":authority", "localhost"), (":path", path)]
        .into_iter()
        .map(|(k, v)| HeaderField { name: k.to_string(), value: v.to_string() })
        .collect();
    enc.encode(&fields)
}

fn read_frame(s: &mut TcpStream) -> Option<(FrameHeader, Vec<u8>)> {
    let mut hbuf = [0u8; 9];
    s.read_exact(&mut hbuf).ok()?;
    let hdr = FrameHeader::decode(&hbuf).ok()?;
    let mut payload = vec![0u8; hdr.length as usize];
    if !payload.is_empty() {
        s.read_exact(&mut payload).ok()?;
    }
    Some((hdr, payload))
}

fn cli_cmd(sock: &Path, cmd: &str) -> String {
    let mut s = std::os::unix::net::UnixStream::connect(sock).expect("connect cli sock");
    s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    s.write_all(format!("{cmd}\n").as_bytes()).unwrap();
    let mut out = String::new();
    let _ = s.read_to_string(&mut out);
    out
}

/// The `rsp_head` pool must be registered and visible in `show pools`.
#[test]
fn rsp_head_pool_is_listed_in_show_pools() {
    let gate = Gate::new();
    gate.open();
    let be = TestBackend::start(Arc::clone(&gate));
    let dir = tempfile::tempdir().expect("tempdir");
    let cli_sock = dir.path().join("admin.sock");
    let fe_addr = common::reserve_addr();
    let cfg_path = dir.path().join("alcyon.cfg");
    let cfg = format!(
        "global\n  nbthread 1\n  stats socket {} level admin\n\
         defaults\n  mode http\n  timeout connect 2s\n  timeout client 5s\n  timeout server 5s\n\
         frontend fe\n  bind {fe_addr}\n  default_backend be\n\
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
    assert!(common::wait_listening(fe_addr), "alcyon did not listen on {fe_addr}");
    let pools = cli_cmd(&cli_sock, "show pools");
    common::stop(&mut child);
    assert!(
        pools.contains("rsp_head"),
        "`show pools` must list the `rsp_head` pool, got:\n{pools}"
    );
}

/// H2 frontend with `accept-proxy` (PROXY v2 with `PP2_TYPE_AUTHORITY` + custom TLV 0xe0):
/// two concurrent streams both see `fc_pp_authority` and `fc_pp_tlv(0xe0)` in response
/// headers and in the access log without cloning `proxy_info` onto children.
#[test]
fn h2_accept_proxy_v2_tlvs_on_concurrent_streams() {
    let gate = Gate::new();
    let be = TestBackend::start(Arc::clone(&gate));
    let syslog = SyslogSink::start();
    let dir = tempfile::tempdir().expect("tempdir");
    let fe_addr = common::reserve_addr();
    let cfg_path = dir.path().join("alcyon.cfg");
    let cfg = format!(
        "global\n  nbthread 1\n  log 127.0.0.1:{} local0\n\
         defaults\n  mode http\n  log global\n  timeout connect 2s\n  timeout client 5s\n  timeout server 5s\n\
         frontend fe\n  bind {fe_addr} accept-proxy\n\
         \x20 http-response set-header x-auth %[fc_pp_authority]\n\
         \x20 http-response set-header x-tlv %[fc_pp_tlv(0xe0)]\n\
         \x20 log-format \"path=%HU auth=%[fc_pp_authority] tlv=%[fc_pp_tlv(0xe0)] ci=%ci:%cp fi=%fi Th=%Th Ti=%Ti U=%U st=%ST ts=%ts\"\n\
         \x20 default_backend be\n\
         backend be\n  server s1 {}\n",
        syslog.port, be.addr
    );
    std::fs::write(&cfg_path, cfg).expect("write cfg");
    let mut child = common::alcyon_command(env!("CARGO_BIN_EXE_alcyon"))
        .arg("-f")
        .arg(&cfg_path)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn alcyon");
    assert!(common::wait_listening(fe_addr), "alcyon did not listen on {fe_addr}");

    let mut s = TcpStream::connect(fe_addr).expect("connect h2");
    s.set_nodelay(true).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    let pp2 = make_pp2_v4(
        [198, 51, 100, 7],
        44321,
        [127, 0, 0, 1],
        fe_addr.port(),
        &[(0x02, b"pp2.example.com"), (0xe0, b"tok42")],
    );
    s.write_all(&pp2).unwrap();
    thread::sleep(Duration::from_millis(50));
    s.write_all(CLIENT_PREFACE).unwrap();
    s.write_all(&frame_bytes(FrameType::Settings, 0, 0, &[])).unwrap();
    // Stream 1 (/slow) and Stream 3 (/fast) concurrently.
    s.write_all(&frame_bytes(FrameType::Headers, FLAG_END_HEADERS | FLAG_END_STREAM, 1, &h2_headers("/slow"))).unwrap();
    s.write_all(&frame_bytes(FrameType::Headers, FLAG_END_HEADERS | FLAG_END_STREAM, 3, &h2_headers("/fast"))).unwrap();

    let mut dec = HpackDecoder::new();
    let mut got_hdrs: std::collections::HashMap<u32, Vec<(String, String)>> = std::collections::HashMap::new();
    let mut ended = std::collections::HashSet::new();
    let deadline = Instant::now() + Duration::from_secs(4);
    while ended.len() < 2 && Instant::now() < deadline {
        let Some((hdr, payload)) = read_frame(&mut s) else { break };
        match hdr.frame_type {
            FrameType::Settings if hdr.flags & FLAG_ACK == 0 => {
                let _ = s.write_all(&frame_bytes(FrameType::Settings, FLAG_ACK, 0, &[]));
            }
            FrameType::Headers => {
                let hs = dec.decode(&payload).expect("decode hpack");
                let pairs: Vec<(String, String)> = hs.into_iter().map(|f| (f.name, f.value)).collect();
                got_hdrs.insert(hdr.stream_id, pairs);
                if hdr.flags & FLAG_END_STREAM != 0 {
                    ended.insert(hdr.stream_id);
                }
                if hdr.stream_id == 3 {
                    gate.open();
                }
            }
            FrameType::Data => {
                if hdr.flags & FLAG_END_STREAM != 0 {
                    ended.insert(hdr.stream_id);
                    if hdr.stream_id == 3 {
                        gate.open();
                    }
                }
            }
            _ => {}
        }
    }
    drop(s);

    for sid in [1u32, 3u32] {
        let hs = got_hdrs.get(&sid).unwrap_or_else(|| panic!("missing headers for stream {sid}"));
        let auth = hs.iter().find(|(k, _)| k == "x-auth").map(|(_, v)| v.as_str());
        let tlv = hs.iter().find(|(k, _)| k == "x-tlv").map(|(_, v)| v.as_str());
        assert_eq!(auth, Some("pp2.example.com"), "stream {sid} x-auth: {hs:?}");
        assert_eq!(tlv, Some("tok42"), "stream {sid} x-tlv: {hs:?}");
    }

    let logs = syslog.wait_for_matching(2, Duration::from_secs(2), |l| l.contains("/slow") || l.contains("/fast"));
    common::stop(&mut child);
    assert!(logs.len() >= 2, "expected 2 access logs, got: {logs:?}");
    for line in &logs {
        assert!(line.contains("auth=pp2.example.com"), "log missing auth: {line}");
        assert!(line.contains("tlv=tok42"), "log missing tlv: {line}");
        assert!(line.contains("ci=198.51.100.7:44321"), "log missing ci: {line}");
        assert!(line.contains("fi=127.0.0.1"), "log missing fi: {line}");
    }
}

/// H2 client closes mid-request (orphan): access log must still record `%ci:%cp`, `%fi`,
/// `%Th`, `%Ti`, `%U`, `ts=CD`, and `fc_pp_authority`/`fc_pp_tlv`, matching HAProxy 3.5-dev11.
#[test]
fn h2_orphan_close_logs_addr_timings_and_pp2_tlvs() {
    let gate = Gate::new();
    let be = TestBackend::start(Arc::clone(&gate));
    let syslog = SyslogSink::start();
    let dir = tempfile::tempdir().expect("tempdir");
    let fe_addr = common::reserve_addr();
    let cfg_path = dir.path().join("alcyon.cfg");
    let cfg = format!(
        "global\n  nbthread 1\n  log 127.0.0.1:{} local0\n\
         defaults\n  mode http\n  log global\n  timeout connect 2s\n  timeout client 5s\n  timeout server 5s\n\
         frontend fe\n  bind {fe_addr} accept-proxy\n\
         \x20 log-format \"path=%HU auth=%[fc_pp_authority] tlv=%[fc_pp_tlv(0xe0)] ci=%ci:%cp fi=%fi Th=%Th Ti=%Ti U=%U st=%ST ts=%ts\"\n\
         \x20 default_backend be\n\
         backend be\n  server s1 {}\n",
        syslog.port, be.addr
    );
    std::fs::write(&cfg_path, cfg).expect("write cfg");
    let mut child = common::alcyon_command(env!("CARGO_BIN_EXE_alcyon"))
        .arg("-f")
        .arg(&cfg_path)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn alcyon");
    assert!(common::wait_listening(fe_addr), "alcyon did not listen on {fe_addr}");

    {
        let mut s = TcpStream::connect(fe_addr).expect("connect h2");
        s.set_nodelay(true).unwrap();
        let pp2 = make_pp2_v4(
            [198, 51, 100, 9],
            55111,
            [127, 0, 0, 1],
            fe_addr.port(),
            &[(0x02, b"orphan.example.com"), (0xe0, b"orp99")],
        );
        s.write_all(&pp2).unwrap();
        thread::sleep(Duration::from_millis(50));
        s.write_all(CLIENT_PREFACE).unwrap();
        s.write_all(&frame_bytes(FrameType::Settings, 0, 0, &[])).unwrap();
        s.write_all(&frame_bytes(FrameType::Headers, FLAG_END_HEADERS | FLAG_END_STREAM, 1, &h2_headers("/slow"))).unwrap();
        gate.wait_reached();
        // Drop TCP connection while /slow is blocked at backend.
    }

    let logs = syslog.wait_for_matching(1, Duration::from_secs(3), |l| l.contains("/slow"));
    gate.open();
    common::stop(&mut child);
    assert!(!logs.is_empty(), "expected orphan access log");
    let line = &logs[0];
    assert!(line.contains("auth=orphan.example.com"), "orphan log missing auth: {line}");
    assert!(line.contains("tlv=orp99"), "orphan log missing tlv: {line}");
    assert!(line.contains("ci=198.51.100.9:55111"), "orphan log missing ci: {line}");
    assert!(line.contains("fi=127.0.0.1"), "orphan log missing fi: {line}");
    assert!(line.contains("ts=CD") || line.contains("ts=CH"), "orphan log expected ts=CD or ts=CH: {line}");
    assert!(!line.contains("Th=-1"), "orphan log Th must be >= 0: {line}");
    assert!(!line.contains("Ti=-1"), "orphan log Ti must be >= 0: {line}");
    assert!(!line.contains("U=0 "), "orphan log U must be > 0: {line}");
}

/// H3 client aborts mid-request (orphan): access log must record `%ci:%cp`, `%fi`,
/// `%Th`, `%Ti`, `%U`, and `ts=CH` (`CD` in `HAProxy` 3.5; one rule for every client side in 3.6, T693).
#[test]
fn h3_orphan_close_logs_addr_and_timings() {
    let ok = Command::new("curl")
        .arg("--version")
        .output()
        .is_ok_and(|o| String::from_utf8_lossy(&o.stdout).contains("HTTP3"));
    assert!(ok, "this test needs a curl with HTTP/3; it fails rather than skips");
    {
        let gate = Gate::new();
        let be = TestBackend::start(Arc::clone(&gate));
        let syslog = SyslogSink::start();
        let dir = tempfile::tempdir().expect("tempdir");
        let tcp = common::reserve_addr();
        let quic = common::reserve_addr();
        let crt = format!("{}/../../examples/certs/localhost.pem", env!("CARGO_MANIFEST_DIR"));
        let cfg_path = dir.path().join("alcyon.cfg");
        let cfg = format!(
            "global\n  nbthread 1\n  log 127.0.0.1:{} local0\n\
             defaults\n  mode http\n  log global\n  timeout connect 2s\n  timeout client 5s\n  timeout server 5s\n\
             frontend fe\n  bind {tcp}\n  bind quic4@{quic} ssl crt {crt} alpn h3\n\
             \x20 log-format \"path=%HU ci=%ci:%cp fi=%fi Th=%Th Ti=%Ti U=%U st=%ST ts=%ts\"\n\
             \x20 default_backend be\n\
             backend be\n  server s1 {}\n",
            syslog.port, be.addr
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
        let _ = Command::new("curl")
            .args(["-sS", "--http3-only", "-k", "--max-time", "0.25", "--resolve"])
            .arg(format!("localhost:{port}:127.0.0.1"))
            .arg(format!("https://localhost:{port}/slow"))
            .output();

        let logs = syslog.wait_for_matching(1, Duration::from_secs(3), |l| l.contains("/slow"));
        gate.open();
        common::stop(&mut child);
        assert!(!logs.is_empty(), "expected H3 orphan access log");
        let line = &logs[0];
        assert!(line.contains("ci=127.0.0.1:"), "H3 orphan log missing ci: {line}");
        assert!(line.contains("fi=127.0.0.1"), "H3 orphan log missing fi: {line}");
        assert!(line.contains("ts=CH"), "H3 orphan log expected ts=CH: {line}");
        assert!(!line.contains("Th=-1"), "H3 orphan log Th must be >= 0: {line}");
        assert!(!line.contains("Ti=-1"), "H3 orphan log Ti must be >= 0: {line}");
        assert!(!line.contains("U=0 "), "H3 orphan log U must be > 0: {line}");
    }
}

/// Two sequential requests on one H2 connection exercise `rsp_head` and `StreamLog`
/// across child park and reuse: both responses succeed with distinct backend headers
/// and the second stream logs `Th=0` (handshake already done) without leaking the
/// first stream's request line or response state.
#[test]
fn h2_parked_child_reuse_clears_rsp_head_and_stream_log() {
    let gate = Gate::new();
    gate.open();
    let be = TestBackend::start(Arc::clone(&gate));
    let syslog = SyslogSink::start();
    let dir = tempfile::tempdir().expect("tempdir");
    let fe_addr = common::reserve_addr();
    let cfg_path = dir.path().join("alcyon.cfg");
    let cfg = format!(
        "global\n  nbthread 1\n  log 127.0.0.1:{} local0\n\
         defaults\n  mode http\n  log global\n  timeout connect 2s\n  timeout client 5s\n  timeout server 5s\n\
         frontend fe\n  bind {fe_addr} proto h2\n\
         \x20 http-response set-header x-seen yes\n\
         \x20 log-format \"path=%HU Th=%Th st=%ST ts=%ts\"\n\
         \x20 default_backend be\n\
         backend be\n  server s1 {}\n",
        syslog.port, be.addr
    );
    std::fs::write(&cfg_path, cfg).expect("write cfg");
    let mut child = common::alcyon_command(env!("CARGO_BIN_EXE_alcyon"))
        .arg("-f")
        .arg(&cfg_path)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn alcyon");
    assert!(common::wait_listening(fe_addr), "alcyon did not listen on {fe_addr}");

    let mut s = TcpStream::connect(fe_addr).expect("connect h2");
    s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    s.write_all(CLIENT_PREFACE).unwrap();
    s.write_all(&frame_bytes(FrameType::Settings, 0, 0, &[])).unwrap();

    let mut dec = HpackDecoder::new();
    for (sid, path) in [(1u32, "/first"), (3u32, "/second")] {
        s.write_all(&frame_bytes(FrameType::Headers, FLAG_END_HEADERS | FLAG_END_STREAM, sid, &h2_headers(path))).unwrap();
        let mut saw_hdr = None;
        let mut body = Vec::new();
        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline {
            let Some((hdr, payload)) = read_frame(&mut s) else { break };
            match hdr.frame_type {
                FrameType::Settings if hdr.flags & FLAG_ACK == 0 => {
                    let _ = s.write_all(&frame_bytes(FrameType::Settings, FLAG_ACK, 0, &[]));
                }
                FrameType::Headers if hdr.stream_id == sid => {
                    let hs = dec.decode(&payload).expect("decode hpack");
                    saw_hdr = Some(hs.into_iter().map(|f| (f.name, f.value)).collect::<Vec<_>>());
                    if hdr.flags & FLAG_END_STREAM != 0 {
                        break;
                    }
                }
                FrameType::Data if hdr.stream_id == sid => {
                    body.extend_from_slice(&payload);
                    if hdr.flags & FLAG_END_STREAM != 0 {
                        break;
                    }
                }
                _ => {}
            }
        }
        let hs = saw_hdr.unwrap_or_else(|| panic!("missing headers for {path}"));
        let bp = hs.iter().find(|(k, _)| k == "x-backend-path").map(|(_, v)| v.as_str());
        assert_eq!(bp, Some(path), "stream {sid} headers: {hs:?}");
        assert_eq!(String::from_utf8_lossy(&body), format!("ok:{path}"));
    }
    drop(s);

    let logs = syslog.wait_for_matching(2, Duration::from_secs(2), |l| l.contains("/first") || l.contains("/second"));
    common::stop(&mut child);
    assert_eq!(logs.len(), 2, "expected 2 logs, got: {logs:?}");
    assert!(logs[0].contains("/first"), "log 0: {}", logs[0]);
    assert!(logs[1].contains("/second") && logs[1].contains("Th=0"), "log 1: {}", logs[1]);
}

/// CLI `shutdown session <owner>` frees the H2 owner while its child stream is still waiting on
/// a slow backend, exercising `h2_owner_released`'s `proxy_info` copy so the orphaned child's
/// access log still renders `fc_pp_authority` and `fc_pp_tlv`.
#[test]
fn h2_owner_shutdown_preserves_pp2_tlvs_for_orphaned_child() {
    let gate = Gate::new();
    let be = TestBackend::start(Arc::clone(&gate));
    let syslog = SyslogSink::start();
    let dir = tempfile::tempdir().expect("tempdir");
    let sock = dir.path().join("admin.sock");
    let fe_addr = common::reserve_addr();
    let cfg_path = dir.path().join("alcyon.cfg");
    let cfg = format!(
        "global\n  nbthread 1\n  stats socket {} mode 600 level admin\n  log 127.0.0.1:{} local0\n\
         defaults\n  mode http\n  log global\n  timeout connect 2s\n  timeout client 5s\n  timeout server 5s\n\
         frontend fe\n  bind {fe_addr} accept-proxy\n\
         \x20 log-format \"path=%HU auth=%[fc_pp_authority] tlv=%[fc_pp_tlv(0xe0)] ci=%ci:%cp fi=%fi st=%ST ts=%ts\"\n\
         \x20 default_backend be\n\
         backend be\n  server s1 {}\n",
        sock.display(),
        syslog.port,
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
    assert!(common::wait_listening(fe_addr), "alcyon did not listen on {fe_addr}");

    let mut s = TcpStream::connect(fe_addr).expect("connect h2");
    s.set_nodelay(true).unwrap();
    let pp2 = make_pp2_v4(
        [198, 51, 100, 9],
        55111,
        [127, 0, 0, 1],
        fe_addr.port(),
        &[(0x02, b"orphan.example.com"), (0xe0, b"orp99")],
    );
    s.write_all(&pp2).unwrap();
    thread::sleep(Duration::from_millis(50));
    s.write_all(CLIENT_PREFACE).unwrap();
    s.write_all(&frame_bytes(FrameType::Settings, 0, 0, &[])).unwrap();
    s.write_all(&frame_bytes(FrameType::Headers, FLAG_END_HEADERS | FLAG_END_STREAM, 1, &h2_headers("/slow"))).unwrap();
    gate.wait_reached();

    // `shutdown sessions backend fe` shuts down the H2 owner session (whose `srv_backend_idx`
    // is `fe`) while leaving the child stream (dispatched to `be`) alive in `be`, exercising
    // `h2_owner_released` and its `proxy_info` copy to the orphaned child.
    let _ = cli_cmd(&sock, "shutdown sessions backend fe");

    let logs = syslog.wait_for_matching(1, Duration::from_secs(3), |l| l.contains("/slow"));
    gate.open();
    drop(s);
    common::stop(&mut child);
    assert!(!logs.is_empty(), "expected orphaned child access log after owner shutdown");
    let line = &logs[0];
    assert!(line.contains("auth=orphan.example.com"), "orphan log missing auth: {line}");
    assert!(line.contains("tlv=orp99"), "orphan log missing tlv: {line}");
    assert!(line.contains("ci=198.51.100.9:55111"), "orphan log missing ci: {line}");
}

/// H2 frontend with `accept-proxy` (PROXY v2 authority TLV) forwarding to a backend server
/// with `send-proxy-v2 proxy-v2-options authority`: the backend must receive the client's
/// `PP2_TYPE_AUTHORITY` TLV via `engine.rs`'s live owner-TLS fallback.
///
/// Oracle (HAProxy 3.5-dev11): backend receives PP2 header with TLV `0x02 0x00 0x10 "auth.example.com"`.
#[test]
fn h2_accept_proxy_forwards_authority_via_send_proxy_v2() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind pp2 backend");
    let be_addr = listener.local_addr().unwrap();
    let got_raw: Arc<Mutex<Vec<u8>>> = Arc::new(Mutex::new(Vec::new()));
    let got_raw_c = Arc::clone(&got_raw);
    let _be = thread::spawn(move || {
        if let Ok((mut s, _)) = listener.accept() {
            let _ = s.set_read_timeout(Some(Duration::from_secs(3)));
            let mut buf = [0u8; 4096];
            let n = s.read(&mut buf).unwrap_or(0);
            got_raw_c.lock().unwrap().extend_from_slice(&buf[..n]);
            let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
        }
    });

    let dir = tempfile::tempdir().expect("tempdir");
    let fe_addr = common::reserve_addr();
    let cfg_path = dir.path().join("alcyon.cfg");
    let cfg = format!(
        "global\n  nbthread 1\n\
         defaults\n  mode http\n  timeout connect 2s\n  timeout client 5s\n  timeout server 5s\n\
         frontend fe\n  bind {fe_addr} accept-proxy\n\
         \x20 default_backend be\n\
         backend be\n  server s1 {be_addr} send-proxy-v2 proxy-v2-options authority\n"
    );
    std::fs::write(&cfg_path, cfg).expect("write cfg");
    let mut child = common::alcyon_command(env!("CARGO_BIN_EXE_alcyon"))
        .arg("-f")
        .arg(&cfg_path)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn alcyon");
    assert!(common::wait_listening(fe_addr), "alcyon did not listen on {fe_addr}");

    let mut s = TcpStream::connect(fe_addr).expect("connect h2");
    s.set_nodelay(true).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    let pp2 = make_pp2_v4(
        [198, 51, 100, 8],
        51234,
        [127, 0, 0, 1],
        fe_addr.port(),
        // A TLV before the authority: the owner's TLVs are walked past it.
        &[(0xe0, b"tok42"), (0x02, b"auth.example.com")],
    );
    s.write_all(&pp2).unwrap();
    thread::sleep(Duration::from_millis(50));
    s.write_all(CLIENT_PREFACE).unwrap();
    s.write_all(&frame_bytes(FrameType::Settings, 0, 0, &[])).unwrap();
    s.write_all(&frame_bytes(FrameType::Headers, FLAG_END_HEADERS | FLAG_END_STREAM, 1, &h2_headers("/"))).unwrap();

    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        let Some((hdr, _)) = read_frame(&mut s) else { break };
        if hdr.frame_type == FrameType::Settings && hdr.flags & FLAG_ACK == 0 {
            let _ = s.write_all(&frame_bytes(FrameType::Settings, FLAG_ACK, 0, &[]));
        } else if matches!(hdr.frame_type, FrameType::Headers | FrameType::Data) && hdr.stream_id == 1 && hdr.flags & FLAG_END_STREAM != 0 {
            break;
        }
    }
    drop(s);
    common::stop(&mut child);

    let raw = got_raw.lock().unwrap().clone();
    assert!(raw.len() >= 16, "backend received no PP2 header: {raw:?}");
    assert_eq!(&raw[..12], b"\x0d\x0a\x0d\x0a\x00\x0d\x0a\x51\x55\x49\x54\x0a", "missing PP2 sig");
    let plen = usize::from(u16::from_be_bytes([raw[14], raw[15]]));
    let tlvs = &raw[16 + 12..16 + plen];
    let expected = b"\x02\x00\x10auth.example.com";
    assert!(
        tlvs.windows(expected.len()).any(|w| w == expected),
        "backend PP2 missing authority TLV: tlvs={tlvs:?}"
    );
}

/// Two concurrent H2 streams on one connection must receive distinct `%rt` (`uniq_id`) values.
///
/// Oracle (HAProxy 3.5-dev11, `log-format "rt=%rt r=%r"` on concurrent `/slow` + `/fast`):
/// `rt=0 r=GET http://localhost/slow HTTP/2.0` and `rt=1 r=GET http://localhost/fast HTTP/2.0`.
#[test]
fn h2_concurrent_streams_get_distinct_rt_uniq_ids() {
    let gate = Gate::new();
    let be = TestBackend::start(Arc::clone(&gate));
    let syslog = SyslogSink::start();
    let dir = tempfile::tempdir().expect("tempdir");
    let fe_addr = common::reserve_addr();
    let cfg_path = dir.path().join("alcyon.cfg");
    let cfg = format!(
        "global\n  nbthread 1\n  log 127.0.0.1:{} local0\n\
         defaults\n  mode http\n  log global\n  timeout connect 2s\n  timeout client 5s\n  timeout server 5s\n\
         frontend fe\n  bind {fe_addr} proto h2\n\
         \x20 log-format \"rt=%rt path=%HU\"\n\
         \x20 default_backend be\n\
         backend be\n  server s1 {}\n",
        syslog.port, be.addr
    );
    std::fs::write(&cfg_path, cfg).expect("write cfg");
    let mut child = common::alcyon_command(env!("CARGO_BIN_EXE_alcyon"))
        .arg("-f")
        .arg(&cfg_path)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn alcyon");
    assert!(common::wait_listening(fe_addr), "alcyon did not listen on {fe_addr}");

    let mut s = TcpStream::connect(fe_addr).expect("connect h2");
    s.set_nodelay(true).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    s.write_all(CLIENT_PREFACE).unwrap();
    s.write_all(&frame_bytes(FrameType::Settings, 0, 0, &[])).unwrap();
    s.write_all(&frame_bytes(FrameType::Headers, FLAG_END_HEADERS | FLAG_END_STREAM, 1, &h2_headers("/slow"))).unwrap();
    s.write_all(&frame_bytes(FrameType::Headers, FLAG_END_HEADERS | FLAG_END_STREAM, 3, &h2_headers("/fast"))).unwrap();

    let mut ended = std::collections::HashSet::new();
    let deadline = Instant::now() + Duration::from_secs(3);
    while ended.len() < 2 && Instant::now() < deadline {
        let Some((hdr, _)) = read_frame(&mut s) else { break };
        if hdr.frame_type == FrameType::Settings && hdr.flags & FLAG_ACK == 0 {
            let _ = s.write_all(&frame_bytes(FrameType::Settings, FLAG_ACK, 0, &[]));
        } else if matches!(hdr.frame_type, FrameType::Headers | FrameType::Data) && hdr.flags & FLAG_END_STREAM != 0 {
            ended.insert(hdr.stream_id);
            if hdr.stream_id == 3 {
                gate.open();
            }
        }
    }
    drop(s);

    let logs = syslog.wait_for_matching(2, Duration::from_secs(3), |l| l.contains("/slow") || l.contains("/fast"));
    common::stop(&mut child);
    assert_eq!(logs.len(), 2, "expected 2 logs, got: {logs:?}");
    let rt_of = |l: &str| -> String {
        l.split_whitespace()
            .find_map(|tok| tok.strip_prefix("rt="))
            .unwrap_or_else(|| panic!("missing rt= in {l}"))
            .to_string()
    };
    let rt0 = rt_of(&logs[0]);
    let rt1 = rt_of(&logs[1]);
    assert_ne!(rt0, rt1, "concurrent H2 streams must have distinct %rt ids: {logs:?}");
}
