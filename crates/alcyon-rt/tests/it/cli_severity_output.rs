// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
//! `set severity-output [none|number|string]` (reg-test: `cli/severity_output.vtc`): the
//! per-CLI-connection format of the severity tag that prefixes the status/error feedback
//! messages (`[6]:`/`[3]:` for `number`, `[info]:`/`[err]:` for `string`).
//!
//! Every expected value was measured on the 3.5-dev11 oracle
//! (`/var/tmp/qwen-next-eval/oracle/haproxy`) on 2026-11-26: `set severity-output` succeeds
//! silently, an invalid or missing argument leaves the setting unchanged and answers as an
//! error, `show version`/`show cli level` are info messages, the `set maxconn`/`get weight`
//! refusals are errors, and empty successes plus raw data (`get weight`'s value, `show info`,
//! `show stat`) carry no prefix. The setting is per connection: a fresh connection starts at
//! `none`, and `user`/`operator` keep the active format. Set `T281_ORACLE=/path/to/haproxy`
//! to run these tests against `HAProxy`: they pass.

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
    }
}

/// The vtc's configuration: one frontend `f`, one backend `be` with the server `s1`.
fn start() -> Proxy {
    let fe = common::reserve_port();
    let p1 = common::reserve_port();
    let dir = std::env::temp_dir();
    let id = format!(
        "alcyon_severity_output_{}_{}",
        std::process::id(),
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
    );
    let sock = dir.join(format!("{id}.sock"));
    let cfg = dir.join(format!("{id}.cfg"));
    std::fs::write(
        &cfg,
        format!(
            "global\n  nbthread 1\n  stats socket {} level admin\n\
             defaults\n  mode http\n  timeout connect 5s\n  timeout client 5s\n  timeout server 5s\n\
             frontend f\n  bind 127.0.0.1:{fe}\n  default_backend be\n\
             backend be\n  server s1 127.0.0.1:{p1}\n",
            sock.display()
        ),
    )
    .expect("write config");
    let child = Command::new(bin())
        .arg("-f")
        .arg(&cfg)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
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

/// A row of the scenario: the command batch and its exact expected output, as measured on
/// the oracle. The version row is built from the binary's own `show version` answer, since
/// `HAProxy` and `Alcyon` report different versions.
fn rows(p: &Proxy) -> Vec<(&str, String)> {
    let version = cli(p, "show version").trim_end_matches('\n').to_string();
    vec![
        ("set severity-output", "one of 'none', 'number', 'string' is a required argument\n\n".to_string()),
        ("set severity-output bogus", "one of 'none', 'number', 'string' is a required argument\n\n".to_string()),
        ("set severity-output number", "\n".to_string()),
        ("set severity-output number; show version", format!("\n[6]: {version}\n\n")),
        ("set severity-output string; show cli level", "\n[info]: admin\n\n".to_string()),
        ("set severity-output number; set maxconn frontend nope 5", "\n[3]: No such frontend.\n\n".to_string()),
        ("set severity-output string; get weight nope/s1", "\n[err]: No such backend.\n\n".to_string()),
        ("set severity-output number; set maxconn frontend f 5", "\n\n".to_string()),
        ("set severity-output number; user; show cli level; set maxconn frontend f 5", "\n\n[6]: user\n\n[3]: Permission denied\n\n".to_string()),
        ("set severity-output number; show cli level; set severity-output string; show cli level; set severity-output none; set maxconn frontend nope 5", "\n[6]: admin\n\n\n[info]: admin\n\n\nNo such frontend.\n\n".to_string()),
        ("show cli level", "admin\n\n".to_string()),
        ("set severity-output number; get weight be/s1", "\n1 (initial 1)\n\n".to_string()),
        ("set severity-output string; clear counters", "\n\n".to_string()),
    ]
}

#[test]
fn severity_output_rows_match_oracle() {
    let p = start();
    for (i, (cmd, expected)) in rows(&p).into_iter().enumerate() {
        let out = cli(&p, cmd);
        assert_eq!(out, expected, "row {}: got {out:?}, expected {expected:?}", i + 1);
    }
}

/// Grading rows (measured on the 3.5-dev11 oracle on 2026-11-28): an unknown command's
/// answer is an info message (`[6]:`, not `[3]:`), and a `set weight` refusal is an error.
#[test]
fn unknown_command_is_info_and_set_weight_refusal_is_an_error() {
    let p = start();
    let out = cli(&p, "set severity-output number; bogus_cmd");
    assert!(out.starts_with("\n[6]: Unknown command: 'bogus_cmd'"), "{out:?}");
    let out = cli(&p, "set severity-output string; set weight be/s1 x");
    assert_eq!(out, "\n[err]: Empty weight string empty or preceded by garbage\n\n");
}
