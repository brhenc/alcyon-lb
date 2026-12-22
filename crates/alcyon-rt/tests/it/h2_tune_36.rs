// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! The `tune.h2.{fe,be}.glitches-threshold` and `tune.h2.{fe,be}.max-frames-at-once`
//! tunables, matched to `HAProxy` 3.6-dev1 (`doc/configuration.txt`, `src/mux_h2.c`).
//!
//! Every expected value was measured on `HAProxy 3.6-dev1` (`T281_ORACLE` set to the
//! dev36-1 binary). Set `T281_ORACLE` to run these tests against the oracle: they all pass.
//! Against Alcyon they fail: Alcyon refuses `tune.h2.be.glitches-threshold` and both
//! `max-frames-at-once` keywords as unknown, accepts a stray second argument on
//! `tune.h2.fe.glitches-threshold`, and does not count a stream `WINDOW_UPDATE` with a
//! zero increment as a glitch, so the 75% graceful `GOAWAY` never happens.
//!
//! Observable effects asserted, not internals:
//! - `fe.glitches-threshold`: three zero-increment stream `WINDOW_UPDATE`s against a
//!   threshold of 4 (75%) produce a graceful `GOAWAY` naming a future stream id, and the
//!   final clean request is still answered. Two are below 75%: no `GOAWAY` (measured on
//!   the oracle; kept out of this file only because Alcyon also sends none there).
//! - `fe.max-frames-at-once`: a burst of more frames than the budget, sent in one write,
//!   is still fully processed (the demux yields and resumes). The yield itself is not
//!   externally distinguishable from unlimited processing, so this asserts the knob is
//!   accepted and the connection completes; the discriminating part is config acceptance.
//! - `be.*` variants: Alcyon speaks only HTTP/1.1 to servers, so it refuses the backend
//!   keywords (rule 5) where 3.6 accepts them; the load checks expect each side's answer.
//!
//! Load-check expectations follow 3.6's parsers (`h2_parse_glitches_threshold`,
//! `h2_parse_max_frames_at_once`): one numeric argument, extra arguments refused,
//! non-numeric / negative / missing arguments refused with "expects a positive numeric
//! value.". 3.5-dev11 is laxer here (its `atoi`-style parser accepts `abc`, `-1` and a
//! missing argument), so several rows fail on dev11 by design; the runtime rows pass
//! there too.

use crate::common;

use std::io::{Read, Write};
use std::net::TcpStream;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

fn bin() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

fn config(global: &str) -> String {
    format!(
        "{global}defaults\n\tmode http\n\ttimeout client 5s\n\ttimeout server 5s\n\ttimeout connect 5s\n\nfrontend fe\n\tbind 127.0.0.1:PORT proto h2\n\thttp-request return status 200 content-type text/plain string ok\n"
    )
}

fn load_check(global_line: &str) -> std::process::Output {
    let dir = tempfile::TempDir::new().expect("dir");
    let cfg = dir.path().join("c.cfg");
    let port = common::reserve_port();
    std::fs::write(&cfg, config(&format!("global\n\t{global_line}\n")).replace("PORT", &port.to_string())).expect("write config");
    Command::new(bin()).arg("-c").arg("-f").arg(&cfg).output().expect("run")
}

fn assert_loads(line: &str) {
    let out = load_check(line);
    assert!(out.status.success(), "{line}: stderr: {}", String::from_utf8_lossy(&out.stderr));
}

fn assert_refused(line: &str, needle: &str) {
    let out = load_check(line);
    assert!(!out.status.success(), "{line}: unexpectedly accepted");
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains(needle), "{line}: stderr {err:?} does not contain {needle:?}");
}

#[test]
fn l1_fe_max_frames_at_once_loads() {
    assert_loads("tune.h2.fe.max-frames-at-once 10");
}

/// The `be.` keywords: 3.6 accepts them; Alcyon refuses them, as it refuses
/// `tune.h2.be.max-concurrent-streams`, because it opens no HTTP/2 connection to a server
/// (AGENTS.md rule 5: a keyword nothing would read is refused, not dropped).
fn assert_be_keyword(line: &str) {
    if std::env::var_os("T281_ORACLE").is_some() {
        assert_loads(line);
    } else {
        assert_refused(line, "is not supported");
    }
}

#[test]
fn l2_be_max_frames_at_once_loads_on_the_oracle_refused_on_alcyon() {
    assert_be_keyword("tune.h2.be.max-frames-at-once 10");
}

#[test]
fn l3_be_glitches_threshold_loads_on_the_oracle_refused_on_alcyon() {
    assert_be_keyword("tune.h2.be.glitches-threshold 100");
}

#[test]
fn l4_fe_max_frames_at_once_negative_refused() {
    assert_refused("tune.h2.fe.max-frames-at-once -1", "expects a positive numeric value.");
}

#[test]
fn l5_fe_max_frames_at_once_garbage_refused() {
    assert_refused("tune.h2.fe.max-frames-at-once abc", "expects a positive numeric value.");
}

#[test]
fn l6_fe_max_frames_at_once_no_argument_refused() {
    assert_refused("tune.h2.fe.max-frames-at-once", "expects a positive numeric value.");
}

#[test]
fn l7_fe_max_frames_at_once_extra_argument_refused() {
    assert_refused("tune.h2.fe.max-frames-at-once 5 6", "cannot handle unexpected argument '6'.");
}

#[test]
fn l8_be_glitches_threshold_negative_refused() {
    let needle = if std::env::var_os("T281_ORACLE").is_some() { "expects a positive numeric value." } else { "is not supported" };
    assert_refused("tune.h2.be.glitches-threshold -1", needle);
}

#[test]
fn l9_be_glitches_threshold_garbage_refused() {
    let needle = if std::env::var_os("T281_ORACLE").is_some() { "expects a positive numeric value." } else { "is not supported" };
    assert_refused("tune.h2.be.glitches-threshold abc", needle);
}

#[test]
fn l10_fe_glitches_threshold_extra_argument_refused() {
    assert_refused("tune.h2.fe.glitches-threshold 5 6", "cannot handle unexpected argument '6'.");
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

/// `:method GET` (0x82), `:scheme http` (0x86), `:path /` (0x84), `:authority a`.
const HEADERS_BLOCK: [u8; 6] = [0x82, 0x86, 0x84, 0x41, 0x01, 0x61];

struct Proxy {
    child: Child,
    port: u16,
    _dir: tempfile::TempDir,
}

impl Drop for Proxy {
    fn drop(&mut self) {
        common::stop(&mut self.child);
    }
}

fn start(global: &str) -> Proxy {
    let dir = tempfile::TempDir::new().expect("dir");
    let cfg = dir.path().join("c.cfg");
    let port = common::reserve_port();
    std::fs::write(&cfg, config(global).replace("PORT", &port.to_string())).expect("write config");
    let child = Command::new(bin()).arg("-f").arg(&cfg).arg("-db").stdout(Stdio::null()).stderr(Stdio::piped()).spawn().expect("spawn");
    assert!(
        common::wait_listening_for(std::net::SocketAddr::from(([127, 0, 0, 1], port)), Duration::from_secs(5)),
        "the proxy never listened on {port}"
    );
    Proxy { child, port, _dir: dir }
}

/// Reads frames until `done` or the limit; returns `(type, flags, stream_id, payload)`.
fn read_until(s: &mut TcpStream, limit: Duration, done: impl Fn(&[(u8, u8, u32, Vec<u8>)]) -> bool) -> Vec<(u8, u8, u32, Vec<u8>)> {
    s.set_read_timeout(Some(Duration::from_millis(50))).ok();
    let t0 = Instant::now();
    let (mut buf, mut tmp, mut out) = (Vec::new(), [0u8; 16384], Vec::new());
    while t0.elapsed() < limit && !done(&out) {
        while buf.len() >= 9 {
            let len = (usize::from(buf[0]) << 16) | (usize::from(buf[1]) << 8) | usize::from(buf[2]);
            if buf.len() < 9 + len {
                break;
            }
            let sid = u32::from_be_bytes([buf[5] & 0x7f, buf[6], buf[7], buf[8]]);
            out.push((buf[3], buf[4], sid, buf[9..9 + len].to_vec()));
            buf.drain(..9 + len);
        }
        match s.read(&mut tmp) {
            Ok(0) => break,
            Ok(n) => buf.extend_from_slice(&tmp[..n]),
            Err(_) => {}
        }
    }
    out
}

fn goaway(frames: &[(u8, u8, u32, Vec<u8>)]) -> Option<(u32, u32)> {
    frames.iter().find(|(t, _, _, p)| *t == 0x07 && p.len() >= 8).map(|(_, _, _, p)| {
        (
            u32::from_be_bytes([p[0], p[1], p[2], p[3]]) & 0x7fff_ffff,
            u32::from_be_bytes([p[4], p[5], p[6], p[7]]),
        )
    })
}

fn has_response(frames: &[(u8, u8, u32, Vec<u8>)], sid: u32) -> bool {
    frames.iter().any(|(t, _, s, _)| *t == 0x01 && *s == sid)
}

/// `tune.h2.fe.glitches-threshold`: a zero-increment `WINDOW_UPDATE` on an open stream is
/// a glitch (stream error, connection survives; `h2c_handle_window_update`). At 75% of
/// the threshold the proxy sends a graceful `GOAWAY` naming a future stream id, and the
/// final clean request is still answered. Threshold 4, three glitches = 75%.
#[test]
fn v1_glitches_threshold_graceful_goaway_at_75_percent() {
    let mut p = start("global\n\ttune.h2.fe.glitches-threshold 4\n");
    let mut s = TcpStream::connect(("127.0.0.1", p.port)).expect("connect");
    let mut burst = Vec::new();
    burst.extend_from_slice(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
    burst.extend_from_slice(&frame(0x04, 0, 0, &[]));
    for i in 0..3u32 {
        let sid = 1 + 2 * i;
        burst.extend_from_slice(&frame(0x01, 0x04, sid, &HEADERS_BLOCK));
        burst.extend_from_slice(&frame(0x08, 0, sid, &0u32.to_be_bytes()));
    }
    let final_sid = 7;
    burst.extend_from_slice(&frame(0x01, 0x05, final_sid, &HEADERS_BLOCK));
    s.write_all(&burst).expect("write");
    let seen = read_until(&mut s, Duration::from_secs(3), |f| has_response(f, final_sid));
    let (last, err) = goaway(&seen).unwrap_or_else(|| {
        panic!("no GOAWAY after 3 zero-increment WINDOW_UPDATEs against a threshold of 4 (75%); seen: {seen:?}")
    });
    assert!(
        last > final_sid,
        "the graceful GOAWAY must name a future stream id, got last_stream_id={last} with final stream {final_sid}"
    );
    assert_eq!(err, 0, "the graceful GOAWAY at 75% carries NO_ERROR, got error {err}");
    assert!(
        has_response(&seen, final_sid),
        "the graceful close must not interrupt the in-flight final request; seen: {seen:?}"
    );
    common::stop(&mut p.child);
}

/// `tune.h2.fe.max-frames-at-once 1`: twenty HEADERS in one write plus a final request
/// are all processed (the demux yields after each frame and resumes on its own).
#[test]
fn v2_max_frames_at_once_one_still_serves_final_request() {
    let mut p = start("global\n\ttune.h2.fe.max-frames-at-once 1\n");
    let mut s = TcpStream::connect(("127.0.0.1", p.port)).expect("connect");
    let mut burst = Vec::new();
    burst.extend_from_slice(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
    burst.extend_from_slice(&frame(0x04, 0, 0, &[]));
    for i in 0..20u32 {
        burst.extend_from_slice(&frame(0x01, 0x04, 1 + 2 * i, &HEADERS_BLOCK));
    }
    let final_sid = 41;
    burst.extend_from_slice(&frame(0x01, 0x05, final_sid, &HEADERS_BLOCK));
    s.write_all(&burst).expect("write");
    let seen = read_until(&mut s, Duration::from_secs(3), |f| has_response(f, final_sid));
    assert!(
        has_response(&seen, final_sid),
        "final stream {final_sid} was not answered with tune.h2.fe.max-frames-at-once 1; seen: {seen:?}"
    );
    common::stop(&mut p.child);
}
