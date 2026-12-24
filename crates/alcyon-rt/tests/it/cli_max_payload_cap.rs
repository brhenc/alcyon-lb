// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! `tune.cli.max-payload-size <size>` caps the payload of a CLI command when it is placed
//! in the dedicated area (larger than the command-line buffer, `tune.bufsize`). Measured on
//! `HAProxy 3.5-dev11` (2026-12-12) with `tune.bufsize 512`:
//!
//! - P1 (1000-byte payload, limit 1024): applied, answered with a bare newline.
//! - P2 (1100-byte payload, limit 1024): answered `The payload is too big. Please change
//!   'tune.cli.max-payload-size' in the configuration to use a bigger payload.`, the
//!   connection is closed and no line is applied.
//! - P3 (1100-byte payload, no limit): applied, answered with a bare newline.

use crate::common;

use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::env;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

struct Alcyon {
    child: Child,
    sock: PathBuf,
    files: Vec<PathBuf>,
    map: String,
}

impl Drop for Alcyon {
    fn drop(&mut self) {
        common::stop(&mut self.child);
        for p in &self.files {
            let _ = std::fs::remove_file(p);
        }
    }
}

fn start(limit: Option<usize>) -> Alcyon {
    start_with(limit, Some(512))
}

/// As [`start`], with `tune.bufsize <bufsize>` (none: the default).
fn start_with(limit: Option<usize>, bufsize: Option<usize>) -> Alcyon {
    static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let tag = format!("alcyon_t251_max_{}_{n}", std::process::id());
    let tmp = std::env::temp_dir();
    let (sock, cfg, map) = (tmp.join(format!("{tag}.sock")), tmp.join(format!("{tag}.cfg")), tmp.join(format!("{tag}.map")));
    std::fs::write(&map, "k0 v0\n").expect("map");
    let fe = common::reserve_addr();
    let limit = limit.map(|n| format!("  tune.cli.max-payload-size {n}\n")).unwrap_or_default();
    let text = format!(
        "global\n  stats socket {} mode 600 level admin\n{}{}\
         defaults\n  mode http\n  timeout connect 1s\n  timeout client 2s\n  timeout server 2s\n\
         frontend f\n  bind {fe}\n  http-request return status 200 hdr x-m %[path,map({},none)]\n",
        sock.display(),
        bufsize.map(|n| format!("  tune.bufsize {n}\n")).unwrap_or_default(),
        limit,
        map.display()
    );
    std::fs::write(&cfg, &text).expect("cfg");
    let bin = env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string());
    let child = Command::new(bin)
        .arg("-f")
        .arg(&cfg)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn alcyon");
    let alcyon = Alcyon { child, sock, files: vec![cfg, map.clone()], map: map.display().to_string() };
    assert!(common::wait_listening(fe), "alcyon never listened with:\n{text}");
    let deadline = Instant::now() + Duration::from_secs(5);
    while !alcyon.sock.exists() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(5));
    }
    alcyon
}

fn cli(alcyon: &Alcyon, input: &[u8]) -> String {
    let mut s = UnixStream::connect(&alcyon.sock).expect("connect to the stats socket");
    s.set_read_timeout(Some(Duration::from_secs(5))).expect("timeout");
    let _ = s.write_all(input);
    let _ = s.shutdown(std::net::Shutdown::Write);
    let mut out = Vec::new();
    let _ = s.read_to_end(&mut out);
    String::from_utf8_lossy(&out).into_owned()
}

/// A payload of exactly `total` bytes: `k<n> vvv...` lines, each ended by a LF.
fn payload(total: usize) -> Vec<u8> {
    let mut out = Vec::new();
    let mut i = 0;
    while total - out.len() > 40 {
        out.extend_from_slice(format!("k{i:07} {}\n", "v".repeat(20)).as_bytes());
        i += 1;
    }
    let rest = total - out.len();
    out.extend_from_slice(format!("z {}\n", "v".repeat(rest - 3)).as_bytes());
    assert_eq!(out.len(), total);
    out
}

fn entries(alcyon: &Alcyon) -> usize {
    cli(alcyon, format!("show map {}\n", alcyon.map).as_bytes()).lines().filter(|l| !l.is_empty()).count()
}

const TOO_BIG: &str = "The payload is too big. Please change 'tune.cli.max-payload-size' in the configuration to use a bigger payload.\n";

#[test]
fn a_dedicated_area_payload_under_the_limit_is_applied() {
    let alcyon = start(Some(1024));
    let body = payload(1000);
    let mut input = format!("add map {} <<\n", alcyon.map).into_bytes();
    input.extend_from_slice(&body);
    input.push(b'\n');
    let out = cli(&alcyon, &input);
    assert!(!out.contains("too big"), "{:?}", &out[..out.len().min(300)]);
    assert!(entries(&alcyon) > 1, "the payload is applied");
}

#[test]
fn a_dedicated_area_payload_over_the_limit_is_refused_whole() {
    let alcyon = start(Some(1024));
    let mut input = format!("add map {} <<\n", alcyon.map).into_bytes();
    input.extend_from_slice(&payload(1100));
    input.push(b'\n');
    let out = cli(&alcyon, &input);
    assert_eq!(out, TOO_BIG, "{:?}", &out[..out.len().min(300)]);
    assert_eq!(entries(&alcyon), 1, "no line of a refused payload is applied");
}

#[test]
fn the_default_limit_applies_to_the_same_payload() {
    let alcyon = start(None);
    let mut input = format!("add map {} <<\n", alcyon.map).into_bytes();
    input.extend_from_slice(&payload(1100));
    input.push(b'\n');
    let out = cli(&alcyon, &input);
    assert!(!out.contains("too big"), "{:?}", &out[..out.len().min(300)]);
    assert!(entries(&alcyon) > 1, "the payload is applied");
}

/// Send `add map <map> <<` with a payload of `total` bytes; whether it was refused, and the
/// map's entry count after.
fn add_payload(alcyon: &Alcyon, total: usize) -> (bool, usize) {
    cli(alcyon, format!("clear map {}\n", alcyon.map).as_bytes());
    let mut input = format!("add map {} <<\n", alcyon.map).into_bytes();
    input.extend_from_slice(&payload(total));
    input.push(b'\n');
    let out = cli(alcyon, &input);
    (out.contains("too big"), entries(alcyon))
}

/// The limit takes two bytes off the configured size (`b_data(inbuf) + b_data(buf) + 1 >
/// max_payload_sz`, `src/cli.c`): measured on HAProxy 3.5-dev11 with `tune.bufsize 512` and
/// `tune.cli.max-payload-size 1024`, 1022 bytes pass and 1023 are refused (and with no
/// limit, 131070 pass and 131071 are refused: 128k less two).
#[test]
fn the_limit_is_two_bytes_under_the_configured_size() {
    let alcyon = start(Some(1024));
    assert_eq!(add_payload(&alcyon, 1022), (false, 34));
    assert_eq!(add_payload(&alcyon, 1023), (true, 0));
}

/// A payload that fits in the command buffer with its command line (`tune.bufsize` less
/// two) never reaches the dedicated area, so the limit does not apply to it: measured on
/// HAProxy 3.5-dev11, a 1100-byte payload passes with `tune.cli.max-payload-size 1024` and
/// the default buffer, and a 100-byte one with `tune.cli.max-payload-size 0` and
/// `tune.bufsize 512` (where 600 bytes are refused).
#[test]
fn a_payload_that_fits_in_the_buffer_is_not_limited() {
    let alcyon = start_with(Some(1024), None);
    assert_eq!(add_payload(&alcyon, 1100), (false, 37));
    let alcyon = start(Some(0));
    assert_eq!(add_payload(&alcyon, 100), (false, 3));
    assert_eq!(add_payload(&alcyon, 600), (true, 0));
}
