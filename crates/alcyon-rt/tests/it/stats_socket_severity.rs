// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
//! `global` `stats socket ... severity-output none|number|string`: the socket's default
//! severity format for the CLI feedback messages (`[6]: ` / `[info]: ` for `number` /
//! `string`, nothing for `none`), as `bind_parse_severity_output` (src/cli.c) sets it on
//! the bind conf and `cli_init` copies it onto every session.
//!
//! Measured on 3.5-dev11 (`/var/tmp/qwen-next-eval/oracle/haproxy`) on 2026-12-06: the
//! `-c` rows accept all three formats, refuse a bogus or missing argument, and the runtime
//! rows prefix an unknown command's answer with the socket's configured format. Set
//! `T281_ORACLE=/path/to/haproxy` to run these tests against `HAProxy`: they pass.

use crate::common;

use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::Duration;

/// The binary under test: alcyon, or the oracle when `T281_ORACLE` is set.
fn bin() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

fn temp_dir() -> PathBuf {
    let dir = std::env::temp_dir();
    let id = format!(
        "alcyon_stats_socket_severity_{}_{}",
        std::process::id(),
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
    );
    let dir = dir.join(id);
    std::fs::create_dir_all(&dir).expect("temp dir");
    dir
}

struct Proxy {
    child: std::process::Child,
    sock: PathBuf,
    cfg: PathBuf,
}

impl Drop for Proxy {
    fn drop(&mut self) {
        common::stop(&mut self.child);
        let _ = std::fs::remove_file(&self.sock);
        let _ = std::fs::remove_file(&self.cfg);
        let _ = std::fs::remove_dir(self.cfg.parent().unwrap());
    }
}

fn start(mode: &str) -> Proxy {
    let dir = temp_dir();
    let sock = dir.join("cli.sock");
    let cfg = dir.join("c.cfg");
    let fe = common::reserve_port();
    std::fs::write(
        &cfg,
        format!(
            "global\n  stats socket {} mode 600 level admin severity-output {mode}\n\
             defaults\n  mode http\n  timeout connect 1s\n  timeout client 2s\n  timeout server 2s\n\
             frontend f\n  bind 127.0.0.1:{fe}\n",
            sock.display()
        ),
    )
    .expect("write config");
    let child = Command::new(bin())
        .arg("-f")
        .arg(&cfg)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn proxy");
    let p = Proxy { child, sock, cfg };
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while !p.sock.exists() {
        assert!(std::time::Instant::now() < deadline, "the proxy never created the stats socket");
        std::thread::sleep(Duration::from_millis(20));
    }
    p
}

/// One CLI command (a `;`-separated batch on one line), its own connection, read until EOF.
fn cli(p: &Proxy, cmd: &str) -> String {
    let mut c = UnixStream::connect(&p.sock).expect("connect cli");
    c.set_read_timeout(Some(Duration::from_secs(5))).expect("read timeout");
    c.write_all(format!("{cmd}\n").as_bytes()).expect("write");
    let mut out = String::new();
    c.read_to_string(&mut out).expect("read");
    out
}

/// Captures the proxy's stderr for the assertion message.
fn stderr_of(p: &mut Proxy) -> String {
    let mut err = String::new();
    if let Some(mut s) = p.child.stderr.take() {
        let _ = s.read_to_string(&mut err);
    }
    err
}

#[test]
fn severity_output_none_emits_plain_cli_messages() {
    let mut p = start("none");
    let out = cli(&p, "boguscmd");
    assert!(
        out.starts_with("Unknown command: 'boguscmd'"),
        "got {out:?}; stderr: {}",
        stderr_of(&mut p)
    );
}

#[test]
fn severity_output_number_prefixes_syslog_numeric_severity() {
    let mut p = start("number");
    let out = cli(&p, "boguscmd");
    assert!(
        out.starts_with("[6]: Unknown command: 'boguscmd'"),
        "got {out:?}; stderr: {}",
        stderr_of(&mut p)
    );
}

#[test]
fn severity_output_string_prefixes_syslog_string_severity() {
    let mut p = start("string");
    let out = cli(&p, "boguscmd");
    assert!(
        out.starts_with("[info]: Unknown command: 'boguscmd'"),
        "got {out:?}; stderr: {}",
        stderr_of(&mut p)
    );
}

/// The load checks: `-c -f` on a one-line `global` section.
fn load_check(line: &str, dir: &std::path::Path) -> (bool, String) {
    let cfg = dir.join("load.cfg");
    std::fs::write(&cfg, format!("global\n  stats socket {line}\n")).expect("write cfg");
    let out = Command::new(bin())
        .arg("-c")
        .arg("-f")
        .arg(&cfg)
        .output()
        .expect("run binary");
    (out.status.success(), String::from_utf8_lossy(&out.stderr).into_owned())
}

#[test]
fn severity_output_is_valid_on_stats_socket() {
    let dir = temp_dir();
    for mode in ["none", "number", "string"] {
        let sock = dir.join(format!("c-{mode}.sock"));
        let (ok, err) = load_check(&format!("{} mode 600 level admin severity-output {mode}", sock.display()), &dir);
        assert!(ok, "severity-output {mode} must be valid; stderr: {err}");
    }
}

#[test]
fn severity_output_bogus_is_refused() {
    let dir = temp_dir();
    let sock = dir.join("c.sock");
    let (ok, err) = load_check(&format!("{} severity-output bogus", sock.display()), &dir);
    assert!(!ok, "severity-output bogus must be refused; stderr: {err}");
    assert!(
        err.contains("'severity-output' only supports 'none', 'number', and 'string' (got 'bogus')"),
        "stderr: {err}"
    );
}

#[test]
fn severity_output_missing_argument_is_refused() {
    let dir = temp_dir();
    let sock = dir.join("c.sock");
    let (ok, err) = load_check(&format!("{} severity-output", sock.display()), &dir);
    assert!(!ok, "severity-output without an argument must be refused; stderr: {err}");
    assert!(
        err.contains("'severity-output' : missing severity format"),
        "stderr: {err}"
    );
}
