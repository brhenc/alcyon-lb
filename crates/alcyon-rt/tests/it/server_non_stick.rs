// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
//! `non-stick` and `stick` on the `server` line (HAProxy `SRV_F_NON_STICK`).
//!
//! A `non-stick` server is never written to a stick table: a request it serves stores
//! nothing, so the next one is load-balanced again. `stick` turns `non-stick` back off,
//! for a server after a `default-server non-stick`.
//!
//! Every row was measured on HAProxy 3.5-dev11 (`thread-groups 1`, `balance roundrobin`
//! over two servers `s1`/`s2`, `stick-table type ip`, four requests from `127.0.0.1` on a
//! new connection each, the server that answered named, then `show table b`).
//!
//! `T281_ORACLE=/path/to/haproxy` runs these tests against HAProxy: they pass all.

use crate::common;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::unix::net::UnixStream;
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};
use tempfile::NamedTempFile;

/// Two HTTP servers: each answers with `x-srv` set to its name (`s1`/`s2`).
fn http_servers() -> [SocketAddr; 2] {
    ["s1", "s2"].map(|name| {
        let l = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = l.local_addr().expect("addr");
        thread::spawn(move || {
            for s in l.incoming() {
                let Ok(mut s) = s else { continue };
                thread::spawn(move || {
                    let mut buf = [0u8; 4096];
                    while let Ok(n) = s.read(&mut buf) {
                        if n == 0 {
                            break;
                        }
                        let rsp = format!("HTTP/1.1 200 OK\r\nContent-Length: 0\r\nX-Srv: {name}\r\n\r\n");
                        if s.write_all(rsp.as_bytes()).is_err() {
                            break;
                        }
                    }
                });
            }
        });
        addr
    })
}

struct Proc(Child, NamedTempFile, std::path::PathBuf);

impl Drop for Proc {
    fn drop(&mut self) {
        common::stop(&mut self.0);
        let _ = std::fs::remove_dir_all(&self.2);
    }
}

/// The binary under test: HAProxy when `T281_ORACLE` is set, alcyon otherwise.
fn bin() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

fn start(cfg: &str, fe: SocketAddr, sock: std::path::PathBuf) -> Proc {
    let mut f = NamedTempFile::new().expect("tmp");
    f.write_all(cfg.as_bytes()).expect("write cfg");
    let child = Command::new(bin())
        .arg("-f")
        .arg(f.path())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn");
    let deadline = Instant::now() + Duration::from_secs(5);
    while !common::wait_listening(fe) {
        assert!(Instant::now() < deadline, "never started listening on {fe}");
        thread::sleep(Duration::from_millis(20));
    }
    Proc(child, f, sock)
}

/// Run the binary on `cfg` with `-db`; return its non-empty stderr lines. It is for a
/// config that must be refused: the binary exits at parse time.
fn run_on(cfg: &str) -> Vec<String> {
    let mut f = NamedTempFile::new().expect("tmp");
    f.write_all(cfg.as_bytes()).expect("write cfg");
    let mut child = Command::new(bin())
        .arg("-f")
        .arg(f.path())
        .arg("-db")
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn");
    let started = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(_)) => {
                let mut err = String::new();
                child.stderr.take().unwrap().read_to_string(&mut err).ok();
                return err.lines().filter(|l| !l.is_empty()).map(String::from).collect();
            }
            Ok(None) if started.elapsed() < Duration::from_secs(30) => {
                thread::sleep(Duration::from_millis(20));
            }
            Ok(None) => {
                child.kill().ok();
                let _ = child.wait();
                panic!("binary did not exit within 30s");
            }
            Err(e) => panic!("wait: {e}"),
        }
    }
}

/// One request on a new connection; the server that answered (`s1`/`s2`).
fn request(fe: SocketAddr) -> String {
    let mut c = TcpStream::connect(fe).expect("connect");
    c.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    c.write_all(b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n").unwrap();
    let mut resp = Vec::new();
    let mut buf = [0u8; 4096];
    while !resp.windows(4).any(|w| w == b"\r\n\r\n") {
        match c.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => resp.extend_from_slice(&buf[..n]),
        }
    }
    let resp = String::from_utf8_lossy(&resp).to_ascii_lowercase();
    let line = resp.lines().find(|l| l.starts_with("x-srv: "));
    match line {
        Some(l) => l["x-srv: ".len()..].trim().to_string(),
        None => format!("no answer: {resp:?}"),
    }
}

/// A command on the stats socket, answered in full.
fn cli(sock: &std::path::Path, cmd: &str) -> String {
    let mut s = UnixStream::connect(sock).expect("cli");
    s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    s.write_all(format!("{cmd}\n").as_bytes()).unwrap();
    let mut out = String::new();
    let _ = s.read_to_string(&mut out);
    out
}

/// Run one row: the `stick` lines, the `default-server` line, and each server's options.
/// Returns the four servers that answered and the `show table b` output.
fn run(stick_lines: &str, default_server: &str, s1_opts: &str, s2_opts: &str) -> (Vec<String>, String) {
    let s = http_servers();
    let fe = common::reserve_addr();
    let tmp = tempfile::tempdir().expect("tmpdir");
    let sock = tmp.path().join("stats.sock");
    let cfg = format!(
        "global\n\
         thread-groups 1\n\
         stats socket {sock} level admin\n\
defaults\n\
  mode http\n\
  timeout client 3s\n\
  timeout server 3s\n\
  timeout connect 1s\n\
frontend f\n\
  bind {fe}\n\
  default_backend b\n\
backend b\n\
  balance roundrobin\n\
  stick-table type ip size 10 expire 30s\n\
{stick_lines}\
{default_server}\
  server s1 {p1} {s1_opts}\n\
  server s2 {p2} {s2_opts}\n",
        sock = sock.display(),
        fe = fe,
        stick_lines = stick_lines,
        default_server = default_server,
        s1_opts = s1_opts,
        s2_opts = s2_opts,
        p1 = s[0],
        p2 = s[1],
    );
    let proc = start(&cfg, fe, sock.clone());
    let servers = (0..4)
        .map(|_| {
            let srv = request(fe);
            thread::sleep(Duration::from_millis(50));
            srv
        })
        .collect::<Vec<_>>();
    let table = cli(&sock, "show table b");
    (servers, table)
}

/// The `used:` count and `server_id=` of the `show table b` output, as measured.
fn table_info(table: &str) -> (Option<u32>, Option<u32>) {
    let used = table
        .lines()
        .find_map(|l| l.strip_prefix("# table: ").and_then(|l| l.split("used:").nth(1)))
        .and_then(|u| u.trim().split_whitespace().next())
        .and_then(|u| u.parse::<u32>().ok());
    let server_id = table
        .lines()
        .find_map(|l| l.split("server_id=").nth(1))
        .and_then(|s| s.split_whitespace().next())
        .and_then(|s| s.parse::<u32>().ok());
    (used, server_id)
}

#[test]
fn n1_stick_on_src() {
    let (servers, table) = run("  stick on src\n", "", "", "");
    assert_eq!(servers, vec!["s1", "s1", "s1", "s1"]);
    assert_eq!(table_info(&table), (Some(1), Some(1)));
}

#[test]
fn n2_stick_on_src_s1_non_stick() {
    let (servers, table) = run("  stick on src\n", "", "non-stick", "");
    assert_eq!(servers, vec!["s1", "s2", "s2", "s2"]);
    assert_eq!(table_info(&table), (Some(1), Some(2)));
}

#[test]
fn n3_stick_on_src_s2_non_stick() {
    let (servers, table) = run("  stick on src\n", "", "", "non-stick");
    assert_eq!(servers, vec!["s1", "s1", "s1", "s1"]);
    assert_eq!(table_info(&table), (Some(1), Some(1)));
}

#[test]
fn n4_stick_match_and_store_s1_non_stick() {
    let (servers, table) = run("  stick match src\n  stick store-request src\n", "", "non-stick", "");
    assert_eq!(servers, vec!["s1", "s2", "s2", "s2"]);
    assert_eq!(table_info(&table), (Some(1), Some(2)));
}

#[test]
fn n5_stick_on_src_both_non_stick() {
    let (servers, table) = run("  stick on src\n", "", "non-stick", "non-stick");
    assert_eq!(servers, vec!["s1", "s2", "s1", "s2"]);
    assert_eq!(table_info(&table), (Some(0), None));
}

#[test]
fn n6_default_server_non_stick() {
    let (servers, table) = run("  stick on src\n", "  default-server non-stick\n", "", "");
    assert_eq!(servers, vec!["s1", "s2", "s1", "s2"]);
    assert_eq!(table_info(&table), (Some(0), None));
}

#[test]
fn n7_default_server_non_stick_s1_stick() {
    let (servers, table) = run("  stick on src\n", "  default-server non-stick\n", "stick", "");
    assert_eq!(servers, vec!["s1", "s1", "s1", "s1"]);
    assert_eq!(table_info(&table), (Some(1), Some(1)));
}

#[test]
fn l1_non_stick_rejects_the_next_keyword() {
    let fe = common::reserve_addr();
    let cfg = format!(
        "global\n\
         stats socket {sock} level admin\n\
defaults\n\
  mode http\n\
  timeout client 3s\n\
  timeout server 3s\n\
  timeout connect 1s\n\
frontend f\n\
  bind {fe}\n\
  default_backend b\n\
backend b\n\
  balance roundrobin\n\
  stick-table type ip size 10 expire 30s\n\
  stick on src\n\
  server s1 127.0.0.1:1 non-stick x\n\
  server s2 127.0.0.1:2\n",
        sock = "/tmp/nonstick-test.sock",
        fe = fe,
    );
    let lines = run_on(&cfg);
    assert!(
        lines.iter().any(|l| l.contains("unknown keyword 'x'")),
        "stderr:\n{}",
        lines.join("\n")
    );
}
