// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! The four global `tune.h2.*` knobs that set what an HTTP/2 frontend advertises in its first
//! `SETTINGS` frame (and, for the header table, what its HPACK decoder accepts):
//!
//! - `tune.h2.header-table-size`
//! - `tune.h2.initial-window-size`
//! - `tune.h2.fe.initial-window-size`
//! - `tune.h2.max-frame-size`
//!
//! Alcyon used to refuse all four (`unknown keyword`) and advertise fixed values. Every row
//! below was measured against the `HAProxy` oracle (3.5-dev11), with `tune.bufsize` left at its
//! default (16384) in every row. When `T281_ORACLE` is set the same test drives the oracle.

use crate::common;

use std::io::{Read, Write};
use std::net::TcpStream;
use std::process::{Command, Stdio};
use std::sync::Mutex;
use std::time::{Duration, Instant};

static TEST_MUTEX: Mutex<()> = Mutex::new(());

fn bin() -> std::path::PathBuf {
    std::env::var("T281_ORACLE")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|_| std::path::PathBuf::from(env!("CARGO_BIN_EXE_alcyon")))
}

fn write_cfg(name: &str, body: &str) -> std::path::PathBuf {
    let p = std::env::temp_dir().join(format!("alcyon_h2tune_{}_{}", std::process::id(), name));
    std::fs::write(&p, body).expect("write config");
    p
}

/// The configuration the rows use. `global_lines` are the extra (indented, newline-terminated)
/// lines inside the `global` section; empty for the no-knob rows.
fn cfg_with(global_lines: &str, port: u16) -> String {
    format!(
        "global\n\tthread-groups 1\n{global_lines}\tdefaults\n\tmode http\n\ttimeout client 2s\n\
         \ttimeout server 2s\n\ttimeout connect 1s\n\n\tfrontend f\n\tbind 127.0.0.1:{port} \
         proto h2\n\thttp-request return status 200\n"
    )
}

struct Daemon(std::process::Child);
impl Drop for Daemon {
    fn drop(&mut self) {
        common::stop(&mut self.0);
    }
}

fn start(cfg: &std::path::Path) -> Daemon {
    Daemon(
        Command::new(bin())
            .arg("-f")
            .arg(cfg)
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn proxy"),
    )
}

fn wait_for_port(port: u16) -> bool {
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if TcpStream::connect(("127.0.0.1", port)).is_ok() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    false
}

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

fn read_exact(s: &mut TcpStream, n: usize) -> Option<Vec<u8>> {
    let mut buf = vec![0u8; n];
    let mut total = 0;
    while total < n {
        match s.read(&mut buf[total..]) {
            Ok(0) => return None,
            Ok(m) => total += m,
            Err(_) => return None,
        }
    }
    Some(buf)
}

/// Reads one complete frame: `(type, flags, stream_id, payload)`.
fn read_frame(s: &mut TcpStream) -> Option<(u8, u8, u32, Vec<u8>)> {
    let hdr = read_exact(s, 9)?;
    let len = usize::from(hdr[0]) << 16 | usize::from(hdr[1]) << 8 | usize::from(hdr[2]);
    let payload = read_exact(s, len)?;
    Some((hdr[3], hdr[4], u32::from_be_bytes([hdr[5], hdr[6], hdr[7], hdr[8]]), payload))
}

/// The server's `SETTINGS` payload is a list of 6-byte `(id, value)` pairs: the id is a
/// 2-byte big-endian value and the value is a 4-byte big-endian value (matches HAProxy and
/// this crate's own encoding, see `Frame::Settings` in `h2.rs`).
fn parse_settings(payload: &[u8]) -> Vec<(u8, u32)> {
    let mut out = Vec::new();
    let mut i = 0;
    while i + 6 <= payload.len() {
        let id = u16::from_be_bytes([payload[i], payload[i + 1]]) as u8;
        let val = u32::from_be_bytes([payload[i + 2], payload[i + 3], payload[i + 4], payload[i + 5]]);
        out.push((id, val));
        i += 6;
    }
    out
}

/// Connects, completes the preface exchange, and returns the server's `SETTINGS` pairs.
fn server_settings(port: u16) -> Result<Vec<(u8, u32)>, String> {
    let mut s = TcpStream::connect(("127.0.0.1", port)).map_err(|e| e.to_string())?;
    s.set_read_timeout(Some(Duration::from_secs(5))).ok();
    s.write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n").map_err(|e| e.to_string())?;
    s.write_all(&frame(0x04, 0, 0, &[])).map_err(|e| e.to_string())?;
    let (ftype, _flags, _sid, payload) = read_frame(&mut s).ok_or("no SETTINGS frame from server")?;
    if ftype != 0x04 {
        return Err(format!("expected SETTINGS (0x04), got 0x{ftype:02x}"));
    }
    Ok(parse_settings(&payload))
}

/// Connects, completes the preface, sends one `HEADERS` frame (stream 1, `END_STREAM|END_HEADERS`)
/// whose block is `size_update` followed by the request (`GET`, `http`, `/`, authority `x`), and
/// returns the payload of the first `HEADERS` or `GOAWAY` the server sends (skipping the
/// server's `SETTINGS` and its `ACK`).
fn request_response(port: u16, size_update: &[u8]) -> Result<Vec<u8>, String> {
    let mut s = TcpStream::connect(("127.0.0.1", port)).map_err(|e| e.to_string())?;
    s.set_read_timeout(Some(Duration::from_secs(5))).ok();
    s.write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n").map_err(|e| e.to_string())?;
    s.write_all(&frame(0x04, 0, 0, &[])).map_err(|e| e.to_string())?;
    // `82 86 84 41 01 78` = GET, http, /, authority x.
    let request = [0x82u8, 0x86, 0x84, 0x41, 0x01, 0x78];
    let mut body = Vec::new();
    body.extend_from_slice(size_update);
    body.extend_from_slice(&request);
    s.write_all(&frame(0x01, 0x05, 1, &body)).map_err(|e| e.to_string())?;

    loop {
        let (ftype, _flags, _sid, payload) = read_frame(&mut s).ok_or("no response frame from server")?;
        if ftype == 0x01 || ftype == 0x07 {
            return Ok(payload);
        }
        // SETTINGS (0x04) and its ACK: keep reading.
    }
}

/// Runs `bin -c -f <cfg>`, returns `(exit_code, combined_output)`.
fn check_config(global_lines: &str, port: u16) -> (std::process::ExitStatus, String) {
    let cfg = write_cfg("load.cfg", &cfg_with(global_lines, port));
    let out = Command::new(bin())
        .arg("-c")
        .arg("-f")
        .arg(&cfg)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .expect("run check mode");
    let _ = std::fs::remove_file(&cfg);
    (
        out.status,
        format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr)),
    )
}

/// A row: start the proxy, read the server's `SETTINGS`, compare to `expected`.
fn settings_row(name: &str, global_lines: &str, expected: &[(u8, u32)]) {
    let _lock = TEST_MUTEX.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let port = common::reserve_port();
    let cfg = write_cfg(name, &cfg_with(global_lines, port));
    let _d = start(&cfg);
    assert!(wait_for_port(port), "the daemon never listened on {port} (config was rejected?)");
    let got = server_settings(port).unwrap_or_else(|e| panic!("server_settings: {e}"));
    assert_eq!(got, expected, "SETTINGS for {name}");
    let _ = std::fs::remove_file(&cfg);
}

/// A row: start the proxy, send a `HEADERS` with `size_update`, compare the response.
fn hpack_row(name: &str, global_lines: &str, size_update: &[u8], expect_goaway_error: bool) {
    let _lock = TEST_MUTEX.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let port = common::reserve_port();
    let cfg = write_cfg(name, &cfg_with(global_lines, port));
    let _d = start(&cfg);
    assert!(wait_for_port(port), "the daemon never listened on {port} (config was rejected?)");
    let payload = request_response(port, size_update).unwrap_or_else(|e| panic!("request_response: {e}"));
    if expect_goaway_error {
        assert!(payload.len() >= 8, "expected GOAWAY payload, got {:x?}", payload);
        let err = u32::from_be_bytes([payload[4], payload[5], payload[6], payload[7]]);
        assert_eq!(err, 9, "expected GOAWAY COMPRESSION_ERROR (9), got {err} for {name}");
    } else {
        assert_eq!(payload.first(), Some(&0x88), "expected HEADERS :status 200 (first byte 0x88) for {name}, got {:02x?}", payload.first());
    }
    let _ = std::fs::remove_file(&cfg);
}

/// A row: `bin -c -f` must refuse the config with `expected` in its output.
fn load_row(name: &str, global_lines: &str, expected: &str) {
    let _lock = TEST_MUTEX.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let port = common::reserve_port();
    let (status, out) = check_config(global_lines, port);
    assert!(status.code().map_or(false, |c| c == 1), "check mode should exit 1, got {status:?}");
    assert!(out.contains(expected), "expected '{expected}' in output, got:\n{out}");
}

#[test]
fn s0_no_knobs() {
    settings_row("s0", "", &[(8, 1), (4, 16384), (3, 100)]);
}

#[test]
fn s1_header_table_size_8192() {
    settings_row("s1", "\ttune.h2.header-table-size 8192\n", &[(8, 1), (1, 8192), (4, 16384), (3, 100)]);
}

#[test]
fn s2_header_table_size_4096() {
    settings_row("s2", "\ttune.h2.header-table-size 4096\n", &[(8, 1), (4, 16384), (3, 100)]);
}

#[test]
fn s3_initial_window_size_100000() {
    settings_row("s3", "\ttune.h2.initial-window-size 100000\n", &[(8, 1), (4, 100000), (3, 100)]);
}

#[test]
fn s4_fe_initial_window_size_200000() {
    settings_row("s4", "\ttune.h2.fe.initial-window-size 200000\n", &[(8, 1), (4, 200000), (3, 100)]);
}

#[test]
fn s5_fe_wins_over_common() {
    settings_row("s5", "\ttune.h2.initial-window-size 100000\n\ttune.h2.fe.initial-window-size 200000\n", &[(8, 1), (4, 200000), (3, 100)]);
}

#[test]
fn s6_initial_window_size_protocol_default() {
    settings_row("s6", "\ttune.h2.initial-window-size 65535\n", &[(8, 1), (3, 100)]);
}

#[test]
fn s7_max_frame_size_capped_by_bufsize() {
    settings_row("s7", "\ttune.h2.max-frame-size 32768\n", &[(8, 1), (4, 16384), (3, 100)]);
}

#[test]
fn s8_max_frame_size_sent_when_uncapped() {
    // `tune.bufsize` is raised past the frame size so the configured value survives the cap and
    // is actually sent. `initial-window-size` is pinned to 16384 because HAProxy's default
    // initial window tracks `tune.bufsize` (Alcyon's does not), so pinning it keeps the two
    // `SETTINGS` frames comparable.
    settings_row(
        "s8",
        "\ttune.bufsize 65536\n\ttune.h2.initial-window-size 16384\n\ttune.h2.max-frame-size 32768\n",
        &[(8, 1), (4, 16384), (3, 100), (5, 32768)],
    );
}

#[test]
fn h1_size_update_4096_accepted() {
    hpack_row("h1", "", &[0x3f, 0xe1, 0x1f], false);
}

#[test]
fn h2_size_update_8192_rejected() {
    hpack_row("h2", "", &[0x3f, 0xe1, 0x3f], true);
}

#[test]
fn h3_size_update_8192_accepted_with_table_8192() {
    hpack_row("h3", "\ttune.h2.header-table-size 8192\n", &[0x3f, 0xe1, 0x3f], false);
}

#[test]
fn h4_size_update_8193_rejected_with_table_8192() {
    hpack_row("h4", "\ttune.h2.header-table-size 8192\n", &[0x3f, 0xe2, 0x3f], true);
}

#[test]
fn l1_header_table_size_too_small() {
    load_row("l1", "\ttune.h2.header-table-size 1024\n", "expects a numeric value between 4096 and 65536.");
}

#[test]
fn l2_max_frame_size_too_small() {
    load_row("l2", "\ttune.h2.max-frame-size 1000\n", "expects a numeric value between 16384 and 16777215.");
}

#[test]
fn l3_initial_window_size_negative() {
    load_row("l3", "\ttune.h2.initial-window-size -1\n", "expects a positive numeric value.");
}

#[test]
fn l4_initial_window_size_too_big() {
    load_row("l4", "\ttune.h2.initial-window-size 2147483648\n", "expects a positive numeric value.");
}

/// Literal header field with incremental indexing, new name (RFC 7541 section 6.2.1), with
/// both strings raw (no Huffman).
fn indexed_literal(name: &[u8], value: &[u8]) -> Vec<u8> {
    let mut v = vec![0x40];
    for s in [name, value] {
        let mut n = s.len();
        if n < 127 {
            v.push(n as u8);
        } else {
            v.push(0x7f);
            n -= 127;
            while n >= 128 {
                v.push((n as u8 & 0x7f) | 0x80);
                n >>= 7;
            }
            v.push(n as u8);
        }
        v.extend_from_slice(s);
    }
    v
}

/// Review fix (H2SETTINGS): the advertised `SETTINGS_HEADER_TABLE_SIZE` is the decoder's table
/// size from the start (RFC 7541 section 4.2, HAProxy's `hpack_dht_alloc`). A client may fill
/// the larger table without sending a size update: stream 1 indexes two 2500-byte headers
/// (2535 bytes each in the table: they only fit together in more than 4096 bytes), and
/// stream 3 references the older one (index 63; 62 is the newer one). The oracle answers
/// stream 3; a decoder left at 4096 has evicted it and closes with `COMPRESSION_ERROR`.
#[test]
fn h5_client_fills_an_8192_table_without_a_size_update() {
    let _lock = TEST_MUTEX.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let port = common::reserve_port();
    let cfg = write_cfg("h5", &cfg_with("\ttune.h2.header-table-size 8192\n", port));
    let _d = start(&cfg);
    assert!(wait_for_port(port), "the daemon never listened on {port} (config was rejected?)");
    let mut s = TcpStream::connect(("127.0.0.1", port)).expect("connect");
    s.set_read_timeout(Some(Duration::from_secs(5))).ok();
    s.write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n").expect("preface");
    s.write_all(&frame(0x04, 0, 0, &[])).expect("settings");
    // GET, http, /, then authority x without indexing (`01 01 78`), so the table holds only
    // the two big headers.
    let request = [0x82u8, 0x86, 0x84, 0x01, 0x01, 0x78];
    let mut block1 = request.to_vec();
    block1.extend(indexed_literal(b"x-a", &[b'a'; 2500]));
    block1.extend(indexed_literal(b"x-b", &[b'b'; 2500]));
    s.write_all(&frame(0x01, 0x05, 1, &block1)).expect("stream 1");
    let mut block3 = request.to_vec();
    block3.push(0x80 | 63);
    s.write_all(&frame(0x01, 0x05, 3, &block3)).expect("stream 3");
    let got = loop {
        let Some((ftype, _flags, sid, payload)) = read_frame(&mut s) else {
            break "connection closed".to_string();
        };
        if ftype == 0x07 {
            let err = u32::from_be_bytes([payload[4], payload[5], payload[6], payload[7]]);
            break format!("GOAWAY(err={err})");
        }
        if ftype == 0x01 && sid == 3 {
            break format!("HEADERS(sid=3, first_byte=0x{:02x})", payload[0]);
        }
    };
    assert_eq!(got, "HEADERS(sid=3, first_byte=0x88)");
    let _ = std::fs::remove_file(&cfg);
}
