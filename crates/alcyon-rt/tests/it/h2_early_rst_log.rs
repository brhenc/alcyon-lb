// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
//! HTTP/2 client `RST_STREAM` arriving in the same TCP read as `HEADERS` (before the stream
//! is dispatched): must run the full stream path (frontend/backend `http-request` rules,
//! `set-var`, `capture`, `track-sc`, backend selection, `show stat` counters, all log options),
//! never connect to a backend server (`lbtot=0`, 0 accepted connections), and log `CR--` with
//! status `-1` when `END_STREAM` was set (`hrsp_other`, one more `ereq`) or `400` when the request
//! body was still open (`hrsp_4xx`, no `ereq`), `fs.id`, `fs.aborted=1`, `fs.rst_code=<err>`.
//!
//! Covers the race behind `reg-tests/sample_fetches/h2_stream_state.vtc`.
//! Set `T281_ORACLE=/path/to/haproxy` to run against HAProxy 3.6-dev1: every test passes
//! there too.

use crate::common;

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tempfile::{NamedTempFile, TempDir};

struct ProxyProc {
    child: Child,
    _cfg: NamedTempFile,
    _dir: TempDir,
}

impl Drop for ProxyProc {
    fn drop(&mut self) {
        common::stop(&mut self.child);
    }
}

fn bin() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

fn frame(ftype: u8, flags: u8, sid: u32, payload: &[u8]) -> Vec<u8> {
    let len = payload.len();
    let mut out = Vec::with_capacity(9 + len);
    out.push(((len >> 16) & 0xff) as u8);
    out.push(((len >> 8) & 0xff) as u8);
    out.push((len & 0xff) as u8);
    out.push(ftype);
    out.push(flags);
    out.extend_from_slice(&(sid & 0x7fff_ffff).to_be_bytes());
    out.extend_from_slice(payload);
    out
}

fn hpack_lit(name: &[u8], val: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(3 + name.len() + val.len());
    out.push(0x00);
    out.push(name.len() as u8);
    out.extend_from_slice(name);
    out.push(val.len() as u8);
    out.extend_from_slice(val);
    out
}

fn get_headers(path: &str) -> Vec<u8> {
    let mut b = Vec::new();
    b.extend_from_slice(&hpack_lit(b":method", b"GET"));
    b.extend_from_slice(&hpack_lit(b":scheme", b"http"));
    b.extend_from_slice(&hpack_lit(b":authority", b"h1"));
    b.extend_from_slice(&hpack_lit(b":path", path.as_bytes()));
    b.extend_from_slice(&hpack_lit(b"x-a", b"v"));
    b
}

fn h2_connect(fe: SocketAddr) -> TcpStream {
    let mut c = TcpStream::connect(fe).expect("connect");
    c.set_nodelay(true).ok();
    c.set_read_timeout(Some(Duration::from_secs(2))).ok();
    let mut init = Vec::from(&b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"[..]);
    init.extend_from_slice(&frame(0x4, 0x0, 0, &[])); // client SETTINGS
    c.write_all(&init).expect("write preface");
    // Read server SETTINGS and ACK it so the connection is established.
    let mut hdr = [0u8; 9];
    c.read_exact(&mut hdr).expect("read server settings hdr");
    let len = ((hdr[0] as usize) << 16) | ((hdr[1] as usize) << 8) | (hdr[2] as usize);
    if len > 0 {
        let mut skip = vec![0u8; len];
        c.read_exact(&mut skip).expect("read server settings payload");
    }
    c.write_all(&frame(0x4, 0x1, 0, &[])).expect("write settings ack");
    c
}

fn collect_udp(udp: &UdpSocket, want: usize, quiet_ms: u64) -> Vec<String> {
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        let timeout = if out.len() >= want {
            Duration::from_millis(quiet_ms)
        } else {
            Duration::from_millis(200)
        };
        udp.set_read_timeout(Some(timeout)).ok();
        match udp.recv(&mut buf) {
            // (Not a log line: a datagram for whoever had this port before.)
            Ok(n) if !buf[..n].starts_with(b"<") => {}
            Ok(n) => out.push(String::from_utf8_lossy(&buf[..n]).trim().to_string()),
            Err(_) if out.len() >= want => break,
            Err(_) => {}
        }
    }
    out
}

fn drain_udp(udp: &UdpSocket) {
    let mut buf = [0u8; 4096];
    udp.set_read_timeout(Some(Duration::from_millis(100))).ok();
    while udp.recv(&mut buf).is_ok() {}
}

fn cli_cmd(sock: &Path, cmd: &str) -> String {
    let mut s = UnixStream::connect(sock).expect("connect stats socket");
    s.set_read_timeout(Some(Duration::from_secs(2))).ok();
    s.write_all(cmd.as_bytes()).expect("write cli cmd");
    s.write_all(b"\n").expect("write nl");
    let mut out = String::new();
    s.read_to_string(&mut out).expect("read cli");
    out
}

fn parse_stat(csv: &str) -> HashMap<(String, String), HashMap<String, String>> {
    let mut lines = csv.lines().filter(|l| !l.is_empty());
    let header_line = lines.next().expect("stat header").trim_start_matches("# ");
    let cols: Vec<&str> = header_line.split(',').collect();
    let mut out = HashMap::new();
    for line in lines {
        let vals: Vec<&str> = line.split(',').collect();
        if vals.len() < 2 {
            continue;
        }
        let mut row = HashMap::new();
        for (c, v) in cols.iter().zip(vals.iter()) {
            row.insert((*c).to_string(), (*v).to_string());
        }
        out.insert((vals[0].to_string(), vals[1].to_string()), row);
    }
    out
}

fn start_proxy(log_opt: &str, log_addr: SocketAddr, be_addr: SocketAddr) -> (ProxyProc, SocketAddr, std::path::PathBuf) {
    let dir = TempDir::new().expect("tmpdir");
    let sock = dir.path().join("stats.sock");
    let fe = common::reserve_addr();
    let cfg = format!(
        "global\n\
         \tstats socket {} level admin\n\
         defaults\n\
         \tmode http\n\
         \t{log_opt}\n\
         \ttimeout connect 5s\n\
         \ttimeout client 5s\n\
         \ttimeout server 5s\n\
         frontend fe\n\
         \tbind {fe} proto h2\n\
         \tlog {log_addr} local0\n\
         \tstick-table type ip size 100 store http_req_rate(10s)\n\
         \thttp-request track-sc0 src\n\
         \thttp-request set-var(txn.a) str(ran)\n\
         \thttp-request capture req.hdr(x-a) len 10\n\
         \thttp-request deny if {{ path /denied }}\n\
         \tlog-format \"%b/%s %ST %U %tsc hr=%hr r=%{{+Q}}r HM=%HM HP=%HP HV=%HV var=%[var(txn.a)] id=%[fs.id] fs=%[fs.aborted]/%[fs.rst_code] bs=%[bs.aborted]/%[bs.rst_code]\"\n\
         \tdefault_backend bk\n\
         backend bk\n\
         \tserver s {be_addr} proto h2\n",
        sock.display()
    );
    let mut f = NamedTempFile::new().expect("tmp");
    f.write_all(cfg.as_bytes()).expect("write cfg");
    let child = Command::new(bin())
        .arg("-f")
        .arg(f.path())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn");
    let proc = ProxyProc { child, _cfg: f, _dir: dir };
    assert!(common::wait_listening(fe), "never listened on {fe} with:\n{cfg}");
    (proc, fe, sock)
}

#[test]
fn same_packet_headers_and_rst_stream_runs_full_stream_across_log_options() {
    for log_opt in ["", "option dontlognull", "option logasap", "option dontlog-normal"] {
        let udp = UdpSocket::bind("127.0.0.1:0").expect("bind udp");
        let be = TcpListener::bind("127.0.0.1:0").expect("bind be");
        let be_addr = be.local_addr().unwrap();
        let accepted = Arc::new(AtomicUsize::new(0));
        let accepted_bg = Arc::clone(&accepted);
        be.set_nonblocking(true).ok();
        let stop_bg = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stop_bg2 = Arc::clone(&stop_bg);
        let be_thread = std::thread::spawn(move || {
            while !stop_bg2.load(Ordering::Relaxed) {
                if let Ok((_s, _)) = be.accept() {
                    accepted_bg.fetch_add(1, Ordering::Relaxed);
                }
                std::thread::sleep(Duration::from_millis(5));
            }
        });

        let (_p, fe, sock) = start_proxy(log_opt, udp.local_addr().unwrap(), be_addr);
        // Drain any log from wait_listening's TCP probe.
        std::thread::sleep(Duration::from_millis(150));
        drain_udp(&udp);

        // 1) END_STREAM set (flags=0x5): status -1, CR--, hrsp_other, ereq + 1.
        {
            let mut c = h2_connect(fe);
            let mut burst = frame(0x1, 0x5, 1, &get_headers("/one"));
            burst.extend_from_slice(&frame(0x3, 0x0, 1, &8u32.to_be_bytes()));
            burst.extend_from_slice(&frame(0x1, 0x5, 3, &get_headers("/two")));
            burst.extend_from_slice(&frame(0x3, 0x0, 3, &2u32.to_be_bytes()));
            c.write_all(&burst).expect("write end burst");
            std::thread::sleep(Duration::from_millis(150));
            drop(c);
        }
        let logs_end = collect_udp(&udp, 2, 200);
        assert_eq!(
            logs_end.len(),
            2,
            "log_opt={log_opt:?} END_STREAM: expected 2 log lines, got {logs_end:?}"
        );
        for (idx, (path, id, rst)) in [("/one", 1, 8), ("/two", 3, 2)].iter().enumerate() {
            let want = format!(
                "bk/<NOSRV> -1 55 CR-- hr={{v}} r=\"GET http://h1{path} HTTP/2.0\" HM=GET HP=http://h1{path} HV=HTTP/2.0 var=ran id={id} fs=1/{rst} bs=0/-"
            );
            assert!(
                logs_end[idx].contains(&want),
                "log_opt={log_opt:?} END_STREAM stream {id}: expected substring:\n  {want}\ngot:\n  {}",
                logs_end[idx]
            );
        }

        // 2) No END_STREAM (flags=0x4, open body): status 400, CR--, hrsp_4xx, no ereq.
        {
            let mut c = h2_connect(fe);
            let mut burst = frame(0x1, 0x4, 1, &get_headers("/one"));
            burst.extend_from_slice(&frame(0x3, 0x0, 1, &8u32.to_be_bytes()));
            burst.extend_from_slice(&frame(0x1, 0x4, 3, &get_headers("/two")));
            burst.extend_from_slice(&frame(0x3, 0x0, 3, &2u32.to_be_bytes()));
            c.write_all(&burst).expect("write open burst");
            drop(c);
        }
        let logs_open = collect_udp(&udp, 2, 200);
        assert_eq!(
            logs_open.len(),
            2,
            "log_opt={log_opt:?} open: expected 2 log lines, got {logs_open:?}"
        );
        for (idx, (path, id, rst)) in [("/one", 1, 8), ("/two", 3, 2)].iter().enumerate() {
            let want = format!(
                "bk/<NOSRV> 400 55 CR-- hr={{v}} r=\"GET http://h1{path} HTTP/2.0\" HM=GET HP=http://h1{path} HV=HTTP/2.0 var=ran id={id} fs=1/{rst} bs=0/-"
            );
            assert!(
                logs_open[idx].contains(&want),
                "log_opt={log_opt:?} open stream {id}: expected substring:\n  {want}\ngot:\n  {}",
                logs_open[idx]
            );
        }

        // 3) Check show stat counters: fe & bk counters match HAProxy, lbtot=0, 0 backend connects.
        let stat = parse_stat(&cli_cmd(&sock, "show stat"));
        let fe_row = stat.get(&("fe".into(), "FRONTEND".into())).expect("fe row");
        let bk_row = stat.get(&("bk".into(), "BACKEND".into())).expect("bk row");
        assert_eq!(fe_row.get("req_tot").map(String::as_str), Some("4"), "log_opt={log_opt:?} fe.req_tot: {fe_row:?}");
        assert_eq!(fe_row.get("hrsp_4xx").map(String::as_str), Some("2"), "log_opt={log_opt:?} fe.hrsp_4xx: {fe_row:?}");
        assert_eq!(fe_row.get("hrsp_other").map(String::as_str), Some("2"), "log_opt={log_opt:?} fe.hrsp_other: {fe_row:?}");
        assert_eq!(fe_row.get("ereq").map(String::as_str), Some("2"), "log_opt={log_opt:?} fe.ereq: {fe_row:?}");
        assert_eq!(bk_row.get("stot").map(String::as_str), Some("4"), "log_opt={log_opt:?} bk.stot: {bk_row:?}");
        assert_eq!(bk_row.get("req_tot").map(String::as_str), Some("4"), "log_opt={log_opt:?} bk.req_tot: {bk_row:?}");
        assert_eq!(bk_row.get("hrsp_4xx").map(String::as_str), Some("2"), "log_opt={log_opt:?} bk.hrsp_4xx: {bk_row:?}");
        assert_eq!(bk_row.get("hrsp_other").map(String::as_str), Some("2"), "log_opt={log_opt:?} bk.hrsp_other: {bk_row:?}");
        assert_eq!(bk_row.get("cli_abrt").map(String::as_str), Some("4"), "log_opt={log_opt:?} bk.cli_abrt: {bk_row:?}");
        assert_eq!(bk_row.get("lbtot").map(String::as_str), Some("0"), "log_opt={log_opt:?} bk.lbtot: {bk_row:?}");

        // 4) Check stick-table was populated by `http-request track-sc0 src`.
        let tbl = cli_cmd(&sock, "show table fe");
        assert!(
            tbl.contains("http_req_rate(10000)=4"),
            "log_opt={log_opt:?} expected track-sc0 to count 4 requests in stick-table, got:\n{tbl}"
        );

        // 5) Control: `http-request deny` runs on early-reset stream too (403 PR--).
        {
            let mut c = h2_connect(fe);
            let mut burst = frame(0x1, 0x5, 1, &get_headers("/denied"));
            burst.extend_from_slice(&frame(0x3, 0x0, 1, &8u32.to_be_bytes()));
            c.write_all(&burst).expect("write denied burst");
            std::thread::sleep(Duration::from_millis(100));
            drop(c);
        }
        let logs_deny = collect_udp(&udp, 1, 200);
        assert_eq!(logs_deny.len(), 1, "log_opt={log_opt:?} deny: expected 1 log line, got {logs_deny:?}");
        assert!(
            logs_deny[0].contains("fe/<NOSRV> 403") && logs_deny[0].contains("PR--") && logs_deny[0].contains("var=ran id=1 fs=1/8"),
            "log_opt={log_opt:?} deny: unexpected log line: {:?}",
            logs_deny[0]
        );

        stop_bg.store(true, Ordering::Relaxed);
        be_thread.join().ok();
        assert_eq!(
            accepted.load(Ordering::Relaxed),
            0,
            "log_opt={log_opt:?} backend server must never be connected to for early-reset streams"
        );
    }
}
