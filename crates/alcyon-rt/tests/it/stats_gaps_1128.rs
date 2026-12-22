// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! `show stat` gaps against HAProxy 3.5-dev11: the `addr` column below `operator` level
//! (`STAT_F_SHLGNDS`, `stats.c` `stats_parse_cli_stat`; `stats-proxy.c` `stats_fill_sv_stats`),
//! the frontend counters of a connection refused by `tcp-request connection reject`, and the
//! `hrsp_5xx` of an HTTP backend whose `tcp-request content reject` closes the request.
//! Set `T281_ORACLE=/path/to/haproxy` to run against `HAProxy`.

use crate::common;

use std::io::{Read, Write};
use std::net::TcpStream;
use std::net::Shutdown;
use std::os::unix::net::UnixStream;
use std::process::{Command, Stdio};
use std::time::Duration;

fn bin() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

/// Starts `body` (the proxies; `{fe}` is replaced by the frontend address), sends each of
/// `traffic` on its own connection to the frontend, and returns the rows of `show stat` as
/// `(pxname, svname) -> column -> value`.
fn rows(level: &str, body: &str, traffic: &[&[u8]]) -> Vec<std::collections::HashMap<String, String>> {
    static N: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    let id = format!("{}-{}", std::process::id(), N.fetch_add(1, std::sync::atomic::Ordering::Relaxed));
    let sock = format!("/tmp/alcyon-sg-{id}.sock");
    let cfg = std::env::temp_dir().join(format!("alcyon-sg-{id}.cfg"));
    let fe = common::reserve_addr();
    std::fs::write(
        &cfg,
        format!(
            "global\n  stats socket {sock} level {level}\ndefaults\n  timeout client 1s\n  timeout server 1s\n  timeout connect 1s\n{}",
            body.replace("{fe}", &fe.to_string())
        ),
    )
    .expect("write cfg");
    let mut child = common::Alcyon(Command::new(bin()).arg("-f").arg(&cfg).stdout(Stdio::null()).stderr(Stdio::null()).spawn().expect("spawn"));
    assert!(common::wait_listening(fe), "proxy never listened");
    for t in traffic {
        let mut c = TcpStream::connect(fe).expect("connect");
        c.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let _ = c.write_all(t);
        let mut sink = Vec::new();
        let _ = c.read_to_end(&mut sink);
    }
    std::thread::sleep(Duration::from_millis(300));
    let mut c = UnixStream::connect(&sock).expect("connect cli");
    c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    c.write_all(b"show stat\n").unwrap();
    let mut out = Vec::new();
    let _ = c.read_to_end(&mut out);
    // Close the CLI socket before the soft stop: HAProxy waits for open CLI
    // connections and the 5 s stop deadline would expire with it held.
    let _ = c.shutdown(Shutdown::Both);
    drop(c);
    common::stop(&mut child);
    let _ = std::fs::remove_file(&sock);
    let _ = std::fs::remove_file(&cfg);
    let text = String::from_utf8_lossy(&out).into_owned();
    let mut lines = text.lines();
    let hdr: Vec<String> = lines.next().expect("header").trim_start_matches("# ").split(',').map(str::to_string).collect();
    lines.filter(|l| !l.is_empty()).map(|l| hdr.iter().cloned().zip(l.split(',').map(str::to_string)).collect()).collect()
}

fn col<'a>(rows: &'a [std::collections::HashMap<String, String>], px: &str, sv: &str, c: &str) -> &'a str {
    rows.iter().find(|r| r["pxname"] == px && r["svname"] == sv).unwrap_or_else(|| panic!("no row {px}/{sv}"))[c].as_str()
}

const SRV_CFG: &str = "frontend f\n  mode http\n  bind {fe}\n  default_backend be\nbackend be\n  mode http\n  server s1 127.0.0.1:1\n";

/// Below `operator` the server row's `addr` is empty (`STAT_F_SHLGNDS` unset); at `operator` it shows.
#[test]
fn server_addr_hidden_below_operator() {
    let user = rows("user", SRV_CFG, &[]);
    assert_eq!(col(&user, "be", "s1", "addr"), "");
    let oper = rows("operator", SRV_CFG, &[]);
    assert_eq!(col(&oper, "be", "s1", "addr"), "127.0.0.1:1");
}

const CONN_REJECT: &str = "frontend f\n  mode tcp\n  bind {fe}\n  tcp-request connection reject\n  default_backend be\nbackend be\n  mode tcp\n  server s1 127.0.0.1:1\n";

/// The frontend counts every accepted connection in `conn_tot`, the refused ones included
/// (`session_accept_fd` bumps `cum_conn`/`cum_sess` before the `tcp-request connection` rules
/// run, `session.c`), and `dcon` the refusals. `wait_listening` makes the third connection.
#[test]
fn connection_reject_counts() {
    let r = rows("admin", CONN_REJECT, &[b"x\n", b"x\n"]);
    assert_eq!(col(&r, "f", "FRONTEND", "dcon"), "3");
    assert_eq!(col(&r, "f", "FRONTEND", "conn_tot"), "3");
    assert_eq!(col(&r, "f", "FRONTEND", "stot"), "0");
}

const CONTENT_REJECT: &str = "frontend f\n  mode http\n  bind {fe}\n  default_backend be\nbackend be\n  mode http\n  tcp-request content reject\n  server s1 127.0.0.1:1\n";

/// A backend `tcp-request content reject` closes the request with no HTTP status: HAProxy counts it
/// in `hrsp_other` of the frontend and of the backend, not in `hrsp_5xx`.
#[test]
fn backend_content_reject_hrsp() {
    let r = rows("admin", CONTENT_REJECT, &[b"GET / HTTP/1.1\r\nHost: x\r\n\r\n"]);
    for (px, sv) in [("be", "BACKEND"), ("f", "FRONTEND")] {
        assert_eq!(col(&r, px, sv, "hrsp_5xx"), "0", "{px} hrsp_5xx");
        assert_eq!(col(&r, px, sv, "hrsp_other"), "1", "{px} hrsp_other");
    }
}
