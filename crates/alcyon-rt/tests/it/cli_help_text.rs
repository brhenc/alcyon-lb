// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
//! `help` and `help <words>` on the stats socket: the oracle's output, byte for byte
//! (T281). Every expected text below was measured on HAProxy 3.6-dev1 (see the fixtures
//! next to this test). Run against HAProxy itself with `T281_ORACLE=<path>`.
//! 3.6 help lines: `kill <target>` (new command), `show events [-0hnrswu]*` (new `u` flag),
//! `wait {-h|[-u] <delay_ms>}` (uninterruptible mode).

use crate::common;

use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const HELP_ADMIN: &str = include_str!("fixtures/help_admin.txt");
const HELP_OPERATOR: &str = include_str!("fixtures/help_operator.txt");
const HELP_USER: &str = include_str!("fixtures/help_user.txt");
const HELP_SHOW_SERVERS_ADMIN: &str = include_str!("fixtures/help_show_servers_admin.txt");
const HELP_SHOW_SERVERS_USER: &str = include_str!("fixtures/help_show_servers_user.txt");
const HELP_NOSUCH_ADMIN: &str = include_str!("fixtures/help_nosuch_admin.txt");
const HELP_SET_SERVER_ADMIN: &str = include_str!("fixtures/help_set_server_admin.txt");
const HELP_SHOW_ADMIN: &str = include_str!("fixtures/help_show_admin.txt");
const HELP_PROMPT_ADMIN: &str = include_str!("fixtures/help_prompt_admin.txt");
const NOSUCH_ADMIN: &str = include_str!("fixtures/nosuch_admin.txt");
const SHOW_NOSUCH_ADMIN: &str = include_str!("fixtures/show_nosuch_admin.txt");

struct Spawned {
    child: common::Alcyon,
    sock: std::path::PathBuf,
    stderr_path: std::path::PathBuf,
    _dir: tempfile::TempDir,
}

fn spawn(level: &str) -> Spawned {
    let dir = tempfile::TempDir::new().expect("tmp");
    let sock = dir.path().join("stats.sock");
    let stderr_path = dir.path().join("stderr.log");
    let port = common::reserve_port();
    let cfg = dir.path().join("alcyon.cfg");
    std::fs::write(
        &cfg,
        format!(
            "global\n  stats socket {sock} level {level}\ndefaults\n  mode http\n  timeout client 5s\nfrontend f\n  bind 127.0.0.1:{port}\n",
            sock = sock.display(),
            level = level,
            port = port,
        ),
    )
    .expect("cfg");
    let stderr_file = std::fs::File::create(&stderr_path).expect("stderr.log");
    let bin = std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string());
    let child = Command::new(bin)
        .arg("-f")
        .arg(&cfg)
        .stdout(Stdio::null())
        .stderr(Stdio::from(stderr_file))
        .spawn()
        .map(common::Alcyon)
        .expect("spawn");
    let start = Instant::now();
    while !sock.exists() && start.elapsed() < Duration::from_secs(5) {
        std::thread::sleep(Duration::from_millis(20));
    }
    if !sock.exists() {
        let stderr = std::fs::read_to_string(&stderr_path).unwrap_or_default();
        panic!("stats socket did not appear; stderr:\n{stderr}");
    }
    Spawned { child, sock, stderr_path, _dir: dir }
}

fn read_all(s: &mut UnixStream) -> String {
    let mut got = String::new();
    let mut buf = [0u8; 4096];
    loop {
        match s.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => got.push_str(&String::from_utf8_lossy(&buf[..n])),
            Err(_) => break,
        }
    }
    got
}

fn help(level: &str, cmd: &str) -> String {
    let mut sp = spawn(level);
    let mut s = UnixStream::connect(&sp.sock).expect("connect");
    s.write_all(format!("{cmd}\n").as_bytes()).expect("write");
    let got = read_all(&mut s);
    drop(s);
    common::stop(&mut sp.child);
    got
}

#[test]
fn help_on_the_admin_socket_is_the_oracle_text() {
    assert_eq!(help("admin", "help"), HELP_ADMIN);
}

#[test]
fn help_on_the_operator_and_user_sockets_is_the_same() {
    assert_eq!(help("operator", "help"), HELP_OPERATOR);
    assert_eq!(help("user", "help"), HELP_USER);
}

#[test]
fn help_show_servers_lists_only_the_matching_commands() {
    assert_eq!(help("admin", "help show servers"), HELP_SHOW_SERVERS_ADMIN);
}

#[test]
fn help_nosuch_lists_the_five_nearest_commands() {
    assert_eq!(help("admin", "help nosuch"), HELP_NOSUCH_ADMIN);
}

#[test]
fn help_show_servers_on_the_user_socket() {
    assert_eq!(help("user", "help show servers"), HELP_SHOW_SERVERS_USER);
}

#[test]
fn help_set_server_and_help_show_list_all_matches() {
    assert_eq!(help("admin", "help set server"), HELP_SET_SERVER_ADMIN);
    assert_eq!(help("admin", "help show"), HELP_SHOW_ADMIN);
}

#[test]
fn help_in_prompt_mode_is_wrapped_in_the_prompt() {
    let mut sp = spawn("admin");
    let mut s = UnixStream::connect(&sp.sock).expect("connect");
    s.set_read_timeout(Some(Duration::from_secs(3))).expect("timeout");
    s.write_all(b"prompt\n").expect("write");
    let mut got = String::new();
    let mut buf = [0u8; 4096];
    loop {
        match s.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                got.push_str(&String::from_utf8_lossy(&buf[..n]));
                if got.ends_with("> ") {
                    break;
                }
            }
            Err(_) => break,
        }
    }
    s.write_all(b"help\n").expect("write");
    loop {
        match s.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                got.push_str(&String::from_utf8_lossy(&buf[..n]));
                if got.ends_with("\n> ") {
                    break;
                }
            }
            Err(_) => break,
        }
    }
    drop(s);
    common::stop(&mut sp.child);
    let stderr = std::fs::read_to_string(&sp.stderr_path).unwrap_or_default();
    assert_eq!(got, HELP_PROMPT_ADMIN, "stderr:\n{stderr}");
}

#[test]
fn nosuch_and_show_nosuch_are_unchanged() {
    assert_eq!(help("admin", "nosuch"), NOSUCH_ADMIN);
    assert_eq!(help("admin", "show nosuch"), SHOW_NOSUCH_ADMIN);
}
