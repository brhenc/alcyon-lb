// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and the HAProxy contributors. See LICENSE.

//! `bind ... shards <n>|by-thread|by-group`.
//!
//! Measured on HAProxy 3.5-dev11 (2026-12-12): `bind 127.0.0.1:<p> shards 2`, `shards by-thread`
//! and `shards by-group` all load (`rc=0`); `shards 0` is refused ("invalid value 0, allowed
//! range is 1..1024 or 'by-thread'"); `shards` on a server line is refused ("unknown keyword
//! 'shards'"). Alcyon does not implement sharded listeners and refuses the keyword at load
//! with a message saying so.
//!
//! Every row runs against the binary under test: the built `alcyon` by default, or the
//! reference HAProxy when `T281_ORACLE` is set. The expected outcome is chosen from the
//! same variable, so both runs are meaningful.

use std::io::Write;
use std::process::{Command, Stdio};
use tempfile::NamedTempFile;

const HEAD: &str = "global\n  thread-groups 1\n  nbthread 4\n";
const DEFAULTS: &str = "defaults\n  mode tcp\n";
const BACKEND: &str = "backend be\n  server s1 127.0.0.1:18444 check\n";

fn oracle() -> bool {
    std::env::var("T281_ORACLE").is_ok()
}

fn bin() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

fn cfg_with_bind(bind_line: &str) -> String {
    format!(
        "{HEAD}\n{DEFAULTS}\nfrontend fe\n  {bind_line}\n  default_backend be\n\n{BACKEND}"
    )
}

fn cfg_with_server_line(server_line: &str) -> String {
    format!(
        "{HEAD}\n{DEFAULTS}\nfrontend fe\n  bind 127.0.0.1:18443\n  default_backend be\n\nbackend be\n  {server_line}\n"
    )
}

/// Run `<bin> -c -f <cfg>`; return (exit code, combined output).
fn config_check(cfg: &str) -> (i32, String) {
    let mut f = NamedTempFile::new().expect("tmp");
    f.write_all(cfg.as_bytes()).expect("write");
    let out = Command::new(bin())
        .arg("-c")
        .arg("-f")
        .arg(f.path())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .expect("run");
    let mut text = String::new();
    text.push_str(&String::from_utf8_lossy(&out.stdout));
    text.push_str(&String::from_utf8_lossy(&out.stderr));
    (out.status.code().unwrap_or(-1), text)
}

fn assert_refused(cfg: &str, what: &str) {
    let (rc, out) = config_check(cfg);
    assert_ne!(rc, 0, "{what}: expected refusal, got rc=0\n{out}");
}

#[test]
fn l1_shards_n_loads_on_oracle_refused_on_alcyon() {
    let cfg = cfg_with_bind("bind 127.0.0.1:18443 shards 2");
    let (rc, out) = config_check(&cfg);
    if oracle() {
        assert_eq!(rc, 0, "oracle must accept `shards 2`\n{out}");
    } else {
        assert_ne!(rc, 0, "Alcyon must refuse `shards 2`\n{out}");
        assert!(out.contains("shards"), "message must name shards: {out}");
        assert!(
            out.to_lowercase().contains("shards are not implemented"),
            "message must say shards are not implemented: {out}"
        );
    }
}

#[test]
fn l2_shards_by_thread_loads_on_oracle_refused_on_alcyon() {
    let cfg = cfg_with_bind("bind 127.0.0.1:18443 shards by-thread");
    let (rc, out) = config_check(&cfg);
    if oracle() {
        assert_eq!(rc, 0, "oracle must accept `shards by-thread`\n{out}");
    } else {
        assert_ne!(rc, 0, "Alcyon must refuse `shards by-thread`\n{out}");
        assert!(out.contains("shards"), "message must name shards: {out}");
        assert!(
            out.to_lowercase().contains("shards are not implemented"),
            "message must say shards are not implemented: {out}"
        );
    }
}

#[test]
fn l3_shards_by_group_loads_on_oracle_refused_on_alcyon() {
    let cfg = cfg_with_bind("bind 127.0.0.1:18443 shards by-group");
    let (rc, out) = config_check(&cfg);
    if oracle() {
        assert_eq!(rc, 0, "oracle must accept `shards by-group`\n{out}");
    } else {
        assert_ne!(rc, 0, "Alcyon must refuse `shards by-group`\n{out}");
        assert!(out.contains("shards"), "message must name shards: {out}");
        assert!(
            out.to_lowercase().contains("shards are not implemented"),
            "message must say shards are not implemented: {out}"
        );
    }
}

#[test]
fn l4_shards_zero_refused_on_both() {
    let cfg = cfg_with_bind("bind 127.0.0.1:18443 shards 0");
    assert_refused(&cfg, "shards 0");
}

#[test]
fn r4_shards_on_server_line_refused_on_both() {
    let cfg = cfg_with_server_line("server s1 127.0.0.1:18444 shards 2");
    assert_refused(&cfg, "server line shards");
}
