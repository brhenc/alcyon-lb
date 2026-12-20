// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
//! `server-template ... from be:<backend>` and `from srv:<backend>/<server>` (T???).
//! Every expected value was measured on `HAProxy` 3.5-dev11: set `CHECK_BIN=/path/to/haproxy`
//! to run this file against the oracle (it must pass there too).

use crate::common;

use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

fn bin() -> String {
    std::env::var("CHECK_BIN").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

struct Proxy(Child);

impl Drop for Proxy {
    fn drop(&mut self) {
        common::stop(&mut self.0);
    }
}

fn check_config(cfg: &str) -> (bool, String) {
    let dir = tempfile::TempDir::new().expect("tmp");
    let path = dir.path().join("p.cfg");
    std::fs::write(&path, cfg).expect("write cfg");
    let out = Command::new(bin()).arg("-c").arg("-f").arg(&path).output().expect("run check");
    (out.status.success(), String::from_utf8_lossy(&out.stderr).into_owned())
}

/// Starts the proxy with `backends` as its backends, queries `show stat`, and returns
/// the `weight` and `slim` of each named server.
fn show_stat(backends: &str) -> Vec<(String, String, String)> {
    let dir = tempfile::TempDir::new().expect("tmp");
    let sock = dir.path().join("stats.sock");
    let front = common::reserve_addr();
    let cfg = format!(
        "global\n  stats socket {}\ndefaults\n  mode tcp\n  timeout connect 1s\n  timeout client 2s\n  timeout server 2s\nfrontend f\n  bind {front}\n  default_backend b2\n{backends}\n",
        sock.display()
    );
    let path = dir.path().join("p.cfg");
    std::fs::write(&path, &cfg).expect("write cfg");
    let err_path = dir.path().join("err.log");
    let err_file = std::fs::File::create(&err_path).expect("err file");
    let child = Command::new(bin())
        .arg("-f")
        .arg(&path)
        .stdout(Stdio::null())
        .stderr(Stdio::from(err_file))
        .spawn()
        .expect("spawn");
    let _p = Proxy(child);
    let start = Instant::now();
    while !sock.exists() && start.elapsed() < Duration::from_secs(5) {
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(sock.exists(), "stats socket never appeared:\n{cfg}\n--- stderr ---\n{}", std::fs::read_to_string(&err_path).unwrap_or_default());
    let mut s = UnixStream::connect(&sock).expect("connect stats");
    s.write_all(b"show stat\n").expect("write");
    let mut out = String::new();
    s.read_to_string(&mut out).expect("read");
    let mut lines = out.lines();
    let header: Vec<&str> = lines.next().expect("header").trim_start_matches("# ").split(',').collect();
    let col = |n: &str| header.iter().position(|h| *h == n).unwrap_or_else(|| panic!("no {n} column:\n{out}"));
    let (w, sl) = (col("weight"), col("slim"));
    let mut rows = Vec::new();
    for line in lines {
        let f: Vec<&str> = line.split(',').collect();
        if f.len() > sl && !f[0].is_empty() && f[0] != "BACKEND" && f[1] != "BACKEND" {
            rows.push((f[1].to_string(), f[w].to_string(), f[sl].to_string()));
        }
    }
    rows
}

fn stat_row(rows: &[(String, String, String)], name: &str) -> (String, String) {
    let r = rows.iter().find(|(n, _, _)| n == name)
        .unwrap_or_else(|| panic!("server {name} not in show stat: {rows:?}"));
    (r.1.clone(), r.2.clone())
}

const B1_DEFAULT: &str = "backend b1\n  default-server weight 7 maxconn 12\n";

#[test]
fn f1_template_inherits_backend_default_server() {
    let rows = show_stat(&format!("{B1_DEFAULT}backend b2\n  server-template t 1-2 127.0.0.1:80 from be:b1\n"));
    assert_eq!(stat_row(&rows, "t1"), ("7".to_string(), "12".to_string()));
    assert_eq!(stat_row(&rows, "t2"), ("7".to_string(), "12".to_string()));
}

#[test]
fn f2_template_inherits_server_settings() {
    let rows = show_stat("backend b1\n  server a 127.0.0.1:80 weight 9 maxconn 15\nbackend b2\n  server-template u 1-1 127.0.0.1:80 from srv:b1/a\n");
    assert_eq!(stat_row(&rows, "u1"), ("9".to_string(), "15".to_string()));
}

#[test]
fn f3_inline_override_wins_over_inherited() {
    let rows = show_stat("backend b1\n  server a 127.0.0.1:80 weight 9 maxconn 15\nbackend b2\n  server-template v 1-1 127.0.0.1:80 from srv:b1/a weight 3\n");
    assert_eq!(stat_row(&rows, "v1"), ("3".to_string(), "15".to_string()));
}

#[test]
fn f4_from_be_ignores_own_default_server() {
    let rows = show_stat("backend b1\n  default-server weight 7 maxconn 12\nbackend b2\n  default-server weight 50 maxconn 50\n  server-template t 1-1 127.0.0.1:80 from be:b1\n");
    assert_eq!(stat_row(&rows, "t1"), ("7".to_string(), "12".to_string()));
}

#[test]
fn f5_unknown_backend_be() {
    let (ok, err) = check_config("defaults\n  mode tcp\nbackend b2\n  server-template s 1-2 127.0.0.1:80 from be:nosuch\n");
    assert!(!ok, "expected rc=1: {err}");
    assert!(err.contains("'server-template b2/s' : from: unknown backend instance 'nosuch'."), "{err}");
}

#[test]
fn f6_unknown_server_srv() {
    let (ok, err) = check_config("defaults\n  mode tcp\nbackend b1\n  server a 127.0.0.1:80\nbackend b2\n  server-template s 1-2 127.0.0.1:80 from srv:b1/nosuch\n");
    assert!(!ok, "expected rc=1: {err}");
    assert!(err.contains("'server-template b2/s' : from: unknown server 'nosuch' in backend 'b1'."), "{err}");
}

#[test]
fn f7_unknown_backend_srv() {
    let (ok, err) = check_config("defaults\n  mode tcp\nbackend b2\n  server-template s 1-2 127.0.0.1:80 from srv:nosuch/a\n");
    assert!(!ok, "expected rc=1: {err}");
    assert!(err.contains("'server-template b2/s' : from: unknown backend 'nosuch'."), "{err}");
}

#[test]
fn f8_from_none_and_bogus() {
    let (ok, _) = check_config("defaults\n  mode tcp\nbackend b2\n  default-server weight 50 maxconn 50\n  server-template s 1-2 127.0.0.1:80 from none\n");
    assert!(ok, "from none must be accepted");
    let (ok, err) = check_config("defaults\n  mode tcp\nbackend b2\n  server-template s 1-2 127.0.0.1:80 from bogus\n");
    assert!(!ok, "expected rc=1: {err}");
    assert!(err.contains("invalid 'bogus' value for 'from' keyword."), "{err}");
}
