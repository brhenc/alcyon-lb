// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
//! Non-interactive `;`-chained CLI commands: every command on the line runs and its whole
//! output is flushed before the connection closes (T281).
//!
//! Each row opens a fresh non-interactive UNIX connection to the stats socket, sends one
//! line ending in `\n`, and reads until EOF. Set `T281_ORACLE=/path/to/haproxy` to run
//! every row against the HAProxy oracle.

use crate::common;

use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

struct Alcyon {
    child: Child,
    sock: PathBuf,
    cfg: PathBuf,
}

impl Drop for Alcyon {
    fn drop(&mut self) {
        common::stop(&mut self.child);
        let _ = std::fs::remove_file(&self.sock);
        let _ = std::fs::remove_file(&self.cfg);
    }
}

fn bin() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

fn start() -> Alcyon {
    static N: AtomicUsize = AtomicUsize::new(0);
    let n = N.fetch_add(1, Ordering::Relaxed);
    let sock = PathBuf::from(format!("/tmp/alcyon-cli-semicolon-{}-{n}.sock", std::process::id()));
    let cfg = std::env::temp_dir().join(format!("alcyon-cli-semicolon-{}-{n}.cfg", std::process::id()));
    let fe = common::reserve_addr();
    let text = format!(
        "global\n  nbthread 1\n  stats socket {} level admin\n\
         defaults\n  mode http\n  timeout connect 1s\n  timeout client  1s\n  timeout server  1s\n\
         frontend fe\n  bind {fe}\n  default_backend be\n\
         backend be\n  stick-table type ip size 1m expire 1h store gpc0,conn_cnt\n  server s1 127.0.0.1:1 weight 10\n",
        sock.display()
    );
    std::fs::write(&cfg, text).expect("write cfg");
    let child = Command::new(bin()).arg("-f").arg(&cfg).stdout(Stdio::null()).stderr(Stdio::null()).spawn().expect("spawn");
    // No probe connection: the tests read the frontend's connection counters.
    assert!(common::wait_bound(&[fe], &[&sock]), "proxy never listened");
    Alcyon { child, sock, cfg }
}

fn run_line(line: &str) -> String {
    let alcyon = start();
    let mut c = UnixStream::connect(&alcyon.sock).expect("connect cli");
    c.write_all(format!("{line}\n").as_bytes()).expect("send");
    c.set_read_timeout(Some(Duration::from_secs(10))).expect("timeout");
    let mut out = Vec::new();
    let _ = c.read_to_end(&mut out);
    String::from_utf8_lossy(&out).into_owned()
}

fn assert_contains(line: &str, needle: &str) {
    let out = run_line(line);
    assert!(out.contains(needle), "line {line:?}: expected {needle:?} in {out:?}");
}

#[test]
fn v1_set_maxconn_frontend_then_show_stat() {
    assert_contains("set maxconn frontend fe 12; show stat", "\nfe,FRONTEND,,,0,0,12,");
}

#[test]
fn v2_set_maxconn_server_then_show_stat() {
    assert_contains("set maxconn server be/s1 3; show stat", "\nbe,s1,0,0,0,0,3,");
}

#[test]
fn v3_set_weight_then_get_weight() {
    assert_contains("set weight be/s1 5; get weight be/s1", "5 (initial 10)");
}

#[test]
fn v4_set_server_state_drain_then_show_stat() {
    let out = run_line("set server be/s1 state drain; show stat");
    let line = out.lines().find(|l| l.starts_with("be,s1,")).unwrap_or_else(|| panic!("no be,s1 line in {out:?}"));
    assert!(line.contains(",DRAIN,"), "expected DRAIN in {line:?} (full output {out:?})");
}

#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "a BSD cannot pause a TCP listener, nor can HAProxy there; bsd.rs has the tests")]
fn v5_disable_frontend_then_show_stat() {
    let out = run_line("disable frontend fe; show stat");
    let line = out.lines().find(|l| l.starts_with("fe,FRONTEND,")).unwrap_or_else(|| panic!("no fe,FRONTEND line in {out:?}"));
    assert!(line.contains(",PAUSED,"), "expected PAUSED in {line:?} (full output {out:?})");
}

#[test]
fn v6_enable_frontend_then_show_stat() {
    let out = run_line("enable frontend fe; show stat");
    let line = out.lines().find(|l| l.starts_with("fe,FRONTEND,")).unwrap_or_else(|| panic!("no fe,FRONTEND line in {out:?}"));
    assert!(line.contains(",OPEN,"), "expected OPEN in {line:?} (full output {out:?})");
}

#[test]
fn v7_set_table_then_show_table() {
    let out = run_line("set table be key 10.0.0.1 data.gpc0 7; show table be");
    assert!(out.contains("key=10.0.0.1"), "missing key in {out:?}");
    assert!(out.contains("gpc0=7"), "missing gpc0=7 in {out:?}");
}

#[test]
fn v8_set_severity_output_then_show_version() {
    let out = run_line("set severity-output number; show version");
    let pos = out.find("[6]: ").unwrap_or_else(|| panic!("missing [6]: tag in {out:?}"));
    let rest = &out[pos + 5..];
    assert!(!rest.trim().is_empty(), "missing version line after tag in {out:?}");
}

#[test]
fn v9_show_stat_then_show_version() {
    let out = run_line("show stat; show version");
    assert!(out.contains("fe,FRONTEND,"), "missing show stat output in {out:?}");
    let last = out.lines().filter(|l| !l.trim().is_empty()).last().unwrap_or("");
    assert!(last.chars().any(|c| c.is_ascii_digit()), "missing show version output after the dump in {out:?}");
}

#[test]
fn v10_show_stat_then_pending_command() {
    let out = run_line("show stat; disable frontend fe");
    assert!(out.contains("fe,FRONTEND,"), "missing show stat output in {out:?}");
}
