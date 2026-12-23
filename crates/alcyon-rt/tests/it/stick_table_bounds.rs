// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
//! T250: a stick-table key is at most `len` bytes (32 by default) and an expired entry
//! leaves the table without waiting for it to be full.
//!
//! Measured on HAProxy 3.5-dev8-885761-29: a table `type string len 4` tracking
//! `req.hdr(x-k)` holds `key=abcd` for `abcdefgh` and `key=ab` for `ab`; with `expire 3s`
//! `show table` says `used:2` after the two requests and `used:0` once the time has passed.

use crate::common;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::os::unix::net::UnixStream;
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::Duration;
use tempfile::NamedTempFile;

struct Alcyon(Child, NamedTempFile, std::path::PathBuf);

impl Drop for Alcyon {
    fn drop(&mut self) {
        common::stop(&mut self.0);
        let _ = std::fs::remove_file(&self.2);
    }
}

fn start(table: &str) -> (Alcyon, SocketAddr) {
    let fe = common::reserve_addr();
    let sock = std::env::temp_dir().join(format!("alcyon_t250_{}_{}.sock", std::process::id(), fe.port()));
    let text = format!(
        "global\n  nbthread 1\n  stats socket {sock} mode 600 level admin\ndefaults\n  mode http\n  timeout client 5s\n  timeout connect 2s\n  timeout server 5s\n\
         frontend f\n  bind {fe}\n  http-request track-sc0 req.hdr(x-k) table t\n  http-request return status 200\nbackend t\n  {table}\n",
        sock = sock.display()
    );
    let mut f = NamedTempFile::new().expect("tmp");
    f.write_all(text.as_bytes()).expect("write cfg");
    let child = Command::new(env!("CARGO_BIN_EXE_alcyon")).arg("-f").arg(f.path()).stdout(Stdio::null()).stderr(Stdio::null()).spawn().expect("spawn alcyon");
    let alcyon = Alcyon(child, f, sock);
    assert!(common::wait_listening(fe), "alcyon never listened on {fe} with:\n{text}");
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while !alcyon.2.exists() && std::time::Instant::now() < deadline {
        thread::sleep(Duration::from_millis(5));
    }
    (alcyon, fe)
}

fn request(fe: SocketAddr, key: &str) {
    let mut c = TcpStream::connect(fe).expect("connect");
    c.set_read_timeout(Some(Duration::from_secs(3))).expect("timeout");
    write!(c, "GET / HTTP/1.1\r\nHost: x\r\nx-k: {key}\r\nConnection: close\r\n\r\n").expect("send");
    let mut out = String::new();
    let _ = c.read_to_string(&mut out);
    assert!(out.starts_with("HTTP/1.1 200"), "{out}");
}

fn show_table(alcyon: &Alcyon) -> String {
    let mut s = UnixStream::connect(&alcyon.2).expect("connect to the stats socket");
    s.set_read_timeout(Some(Duration::from_secs(3))).expect("timeout");
    s.write_all(b"show table t\n").expect("send");
    let mut out = String::new();
    let _ = s.read_to_string(&mut out);
    out
}

#[test]
fn a_string_key_is_cut_at_len() {
    let (alcyon, fe) = start("stick-table type string len 4 size 100 expire 3s");
    request(fe, "abcdefgh");
    request(fe, "ab");
    thread::sleep(Duration::from_millis(100));
    let out = show_table(&alcyon);
    assert!(out.contains("used:2"), "{out}");
    assert!(out.contains("key=abcd "), "{out}");
    assert!(out.contains("key=ab "), "{out}");
    assert!(!out.contains("abcde"), "{out}");
}

/// The 32 bytes `HAProxy` keeps include the end mark (T681).
#[test]
fn a_string_key_is_cut_at_31_by_default() {
    let (alcyon, fe) = start("stick-table type string size 100 expire 3s");
    let long = "k".repeat(40);
    request(fe, &long);
    thread::sleep(Duration::from_millis(100));
    let out = show_table(&alcyon);
    assert!(out.contains(&format!("key={} ", "k".repeat(31))), "{out}");
    assert!(!out.contains(&"k".repeat(32)), "{out}");
}

#[test]
fn an_expired_entry_leaves_the_table() {
    let (alcyon, fe) = start("stick-table type string size 100 expire 1s");
    request(fe, "a");
    request(fe, "b");
    thread::sleep(Duration::from_millis(100));
    assert!(show_table(&alcyon).contains("used:2"));
    thread::sleep(Duration::from_millis(2500));
    let out = show_table(&alcyon);
    assert!(out.contains("used:0"), "{out}");
}

/// The end of a connection keeps an entry longer only in a table that stores something it
/// changes. `HAProxy` 3.6-dev1 with `store gpc0`: `exp=7895` 2.1 s after the request (T681).
#[test]
fn the_end_of_a_connection_does_not_renew_an_entry() {
    let (alcyon, fe) = start("stick-table type string size 100 expire 10s store gpc0");
    let mut c = TcpStream::connect(fe).expect("connect");
    write!(c, "GET / HTTP/1.1\r\nHost: x\r\nx-k: a\r\n\r\n").expect("send");
    assert!(c.read(&mut [0; 500]).expect("answer") > 0);
    thread::sleep(Duration::from_secs(1));
    drop(c);
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while !show_table(&alcyon).contains(" use=0 ") && std::time::Instant::now() < deadline {
        thread::sleep(Duration::from_millis(5));
    }
    let out = show_table(&alcyon);
    let exp: u32 = out.split("exp=").nth(1).and_then(|e| e.split(' ').next()?.parse().ok()).expect("exp");
    assert!(out.contains(" use=0 ") && exp <= 9000, "{out}");
}

/// Sends `n` requests, each with its own key of `klen` characters, on one connection.
fn fill(fe: SocketAddr, n: usize, klen: usize) {
    let mut c = TcpStream::connect(fe).expect("connect");
    let mut r = c.try_clone().expect("clone");
    let drain = thread::spawn(move || {
        let mut buf = vec![0u8; 1 << 16];
        let mut total = 0usize;
        while let Ok(k) = r.read(&mut buf) {
            if k == 0 {
                break;
            }
            total += k;
        }
        total
    });
    let mut batch = String::new();
    for i in 0..n {
        let key = format!("{i:0>klen$}");
        batch.push_str(&format!("GET / HTTP/1.1\r\nHost: x\r\nx-k: {key}\r\n\r\n"));
        if batch.len() > 1 << 20 || i + 1 == n {
            c.write_all(batch.as_bytes()).expect("send");
            batch.clear();
        }
    }
    c.write_all(b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n").expect("send");
    let _ = drain.join();
}

fn rss_kb(pid: u32) -> u64 {
    let s = std::fs::read_to_string(format!("/proc/{pid}/status")).expect("status");
    let l = s.lines().find(|l| l.starts_with("VmRSS:")).expect("VmRSS");
    l.split_whitespace().nth(1).expect("kb").parse().expect("number")
}

/// 40000 entries of 450-byte keys make a reply of about 20 MB; read 100 bytes of it and stop
/// reading: the process must not have built the rest in memory (T250, review item 10).
#[test]
fn show_table_is_streamed_not_built() {
    let (alcyon, fe) = start("stick-table type string len 500 size 100000 expire 60s");
    fill(fe, 40_000, 450);
    thread::sleep(Duration::from_millis(300));
    let before = rss_kb(alcyon.0.id());
    let mut s = UnixStream::connect(&alcyon.2).expect("connect");
    s.set_read_timeout(Some(Duration::from_secs(3))).expect("timeout");
    s.write_all(b"show table t\n").expect("send");
    let mut head = [0u8; 100];
    s.read_exact(&mut head).expect("first bytes");
    thread::sleep(Duration::from_millis(800));
    let grown = rss_kb(alcyon.0.id()).saturating_sub(before);
    assert!(grown < 5_000, "RSS grew {grown} KB while one client held a show table");
    // and the whole of it comes out, once the client reads
    let mut rest = Vec::new();
    s.read_to_end(&mut rest).expect("rest");
    let mut whole = head.to_vec();
    whole.extend_from_slice(&rest);
    let all = String::from_utf8_lossy(&whole);
    assert_eq!(all.lines().filter(|l| l.contains("key=")).count(), 40_000, "entries");
}

/// A client that goes away in the middle of a long `show table` ends the dump: the rest has
/// nowhere to go, and the CLI and the table go on serving (the next dump is whole).
#[test]
fn a_client_that_leaves_mid_show_table_ends_the_dump() {
    let (alcyon, fe) = start("stick-table type string len 500 size 100000 expire 60s");
    fill(fe, 20_000, 450);
    thread::sleep(Duration::from_millis(300));
    {
        let mut s = UnixStream::connect(&alcyon.2).expect("connect");
        s.set_read_timeout(Some(Duration::from_secs(3))).expect("timeout");
        s.write_all(b"show table t\n").expect("send");
        let mut head = [0u8; 100];
        s.read_exact(&mut head).expect("first bytes");
    }
    thread::sleep(Duration::from_millis(300));
    let mut s = UnixStream::connect(&alcyon.2).expect("connect");
    s.set_read_timeout(Some(Duration::from_secs(10))).expect("timeout");
    s.write_all(b"show table t\n").expect("send");
    let mut all = Vec::new();
    s.read_to_end(&mut all).expect("whole dump");
    let all = String::from_utf8_lossy(&all);
    assert_eq!(all.lines().filter(|l| l.contains("key=")).count(), 20_000, "entries");
}

/// T342: `expire 0` means the entries never expire (HAProxy 3.5-dev8 shows `exp=0` and keeps
/// the entry), and it must not hang the worker: two requests on one connection, both
/// answered, the tracked entry listed by `show table`.
#[test]
fn expire_0_never_expires_and_does_not_hang() {
    let (alcyon, fe) = start("stick-table type string size 10 expire 0");
    let mut c = TcpStream::connect(fe).expect("connect");
    c.set_read_timeout(Some(Duration::from_secs(3))).expect("timeout");
    for _ in 0..2 {
        write!(c, "GET / HTTP/1.1\r\nHost: x\r\nx-k: kk\r\n\r\n").expect("send");
        let mut buf = [0u8; 1024];
        let n = c.read(&mut buf).expect("a reply within 3s");
        assert!(buf[..n].starts_with(b"HTTP/1.1 200"), "{}", String::from_utf8_lossy(&buf[..n]));
        thread::sleep(Duration::from_millis(600));
    }
    let out = show_table(&alcyon);
    assert!(out.contains("used:1") && out.contains("key=kk "), "{out}");
}
