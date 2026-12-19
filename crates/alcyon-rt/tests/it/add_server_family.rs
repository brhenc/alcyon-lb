// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! `add server <be>/<srv> <addr>:<port>` with a host name or a literal of the other family,
//! without `resolvers` (T281).
//!
//! HAProxy does not resolve the name: when the address is not a literal of the family the
//! prefix names, it keeps the text as the server's FQDN and a *placeholder* address of the
//! named family (`0.0.0.0` for `tcp4@`, `::` for `tcp6@`); with no family at all the server
//! has no address (`-`) and the request fails with a 503.
//!
//! Oracle-switchable via `T281_ORACLE=/path/to/haproxy`. Each row below is a test; the
//! expected `srv_addr`, `srv_fqdn`, status and `d:` header were measured on HAProxy 3.5-dev11.

use crate::common;

use std::fs::File;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::os::unix::net::UnixStream;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

struct Proc(Child, std::path::PathBuf);

impl Drop for Proc {
    fn drop(&mut self) {
        common::stop(&mut self.0);
        let _ = std::fs::remove_dir_all(&self.1);
    }
}

impl Proc {
    fn err(&self) -> String {
        std::fs::read_to_string(self.1.join("proxy.err")).unwrap_or_default()
    }
}

fn binary() -> String {
    std::env::var("T281_ORACLE")
        .unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

/// Whether `[::1]` can be bound, so the `::1` rows can be skipped on IPv6-less hosts.
fn can_bind_v6() -> bool {
    std::net::TcpListener::bind("::1:0").is_ok()
}

/// Start the proxy with the case's configuration. Returns the proc, the stats socket path,
/// and the frontend (`p`) and server (`q`) ports. When `v6` is false the `[::1]:<q>` bind is
/// omitted (needed only by the `::1` rows).
fn start(tag: &str, v6: bool) -> (Proc, String, u16, u16) {
    let dir = std::env::temp_dir().join(format!("addsrvfam-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let sock = dir.join("cli.sock").display().to_string();
    let p = common::reserve_port();
    let q = common::reserve_port();
    let v6_bind = if v6 { format!("\n  bind [::1]:{q}") } else { String::new() };
    let cfg = format!(
        "global\n  stats socket {sock} mode 600 level admin\n\
         defaults\n  mode http\n  timeout client 2s\n  timeout server 2s\n  timeout connect 1s\n\
         frontend f\n  bind 127.0.0.1:{p}\n  default_backend b\nbackend b\n\
         listen up\n  bind 127.0.0.1:{q}{v6_bind}\n  http-request return status 200 hdr d \"%[dst]\"\n"
    );
    let path = dir.join("c.cfg");
    std::fs::write(&path, cfg).unwrap();
    let child = Command::new(binary())
        .arg("-f")
        .arg(&path)
        .stdout(Stdio::null())
        .stderr(Stdio::from(File::create(dir.join("proxy.err")).unwrap()))
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    while !std::path::Path::new(&sock).exists() {
        assert!(Instant::now() < deadline, "no stats socket at {sock}");
        std::thread::sleep(Duration::from_millis(20));
    }
    (Proc(child, dir), sock, p, q)
}

fn cli(sock: &str, cmd: &str) -> String {
    let mut s = UnixStream::connect(sock).expect("cli");
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    s.write_all(format!("{cmd}\n").as_bytes()).unwrap();
    let mut out = String::new();
    let _ = s.read_to_string(&mut out);
    out
}

fn get(p: u16) -> String {
    let addr: SocketAddr = format!("127.0.0.1:{p}").parse().unwrap();
    let mut s = TcpStream::connect_timeout(&addr, Duration::from_secs(5)).expect("connect");
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    s.write_all(b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
        .unwrap();
    let mut out = Vec::new();
    let _ = s.read_to_end(&mut out);
    String::from_utf8_lossy(&out).into_owned()
}

fn status_of(resp: &str) -> String {
    resp.split("\r\n").next().unwrap_or("").to_string()
}

fn d_of(resp: &str) -> String {
    resp.split("\r\n")
        .find(|l| l.to_ascii_lowercase().starts_with("d:"))
        .map(|l| l.trim().trim_start_matches("d:").trim().to_string())
        .unwrap_or_default()
}

/// The `srv_addr` and `srv_fqdn` columns for server `x` of backend `b`.
fn server_state(sock: &str, be: &str) -> (String, String) {
    let out = cli(sock, &format!("show servers state {be}"));
    for line in out.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        // be_id be_name srv_id srv_name srv_addr ... srv_fqdn (index 17)
        if parts.len() > 17 && parts[3] == "x" {
            return (parts[4].to_string(), parts[17].to_string());
        }
    }
    panic!("no server 'x' in show servers state {be}:\n{out}");
}

/// Add server `b/x <addr>:<q>`, enable it, do a `GET /`, and assert the state columns and
/// the response. `expect` is `(srv_addr, srv_fqdn, status, d:)`.
fn check_row(
    proc: &Proc,
    sock: &str,
    q: u16,
    p: u16,
    addr: &str,
    expect: (&str, &str, &str, &str),
) {
    let add = cli(sock, &format!("add server b/x {addr}:{q}"));
    assert_eq!(
        add,
        "New server registered.\n\n",
        "add server {addr}; stderr: {}",
        proc.err()
    );
    let _ = cli(sock, "enable server b/x");
    let resp = get(p);
    let (addr_out, fqdn_out) = server_state(sock, "b");
    let (e_addr, e_fqdn, e_status, e_d) = expect;
    assert_eq!(
        addr_out, e_addr,
        "srv_addr for {addr} (want {e_addr}); stderr: {}",
        proc.err()
    );
    assert_eq!(
        fqdn_out, e_fqdn,
        "srv_fqdn for {addr} (want {e_fqdn}); stderr: {}",
        proc.err()
    );
    assert_eq!(
        status_of(&resp), e_status,
        "status for {addr} (resp: {resp:?}); stderr: {}",
        proc.err()
    );
    assert_eq!(
        d_of(&resp), e_d,
        "d: for {addr} (resp: {resp:?}); stderr: {}",
        proc.err()
    );
}

#[test]
fn a1_tcp4_localhost() {
    let (proc, sock, p, q) = start("a1", can_bind_v6());
    check_row(
        &proc,
        &sock,
        q,
        p,
        "tcp4@localhost",
        ("0.0.0.0", "localhost", "HTTP/1.1 200 OK", "127.0.0.1"),
    );
}

#[test]
fn a2_tcp6_localhost() {
    let (proc, sock, p, q) = start("a2", can_bind_v6());
    check_row(
        &proc,
        &sock,
        q,
        p,
        "tcp6@localhost",
        ("::", "localhost", "HTTP/1.1 200 OK", "127.0.0.1"),
    );
}

#[test]
fn a3_localhost() {
    let (proc, sock, p, q) = start("a3", can_bind_v6());
    check_row(
        &proc,
        &sock,
        q,
        p,
        "localhost",
        ("-", "localhost", "HTTP/1.1 503 Service Unavailable", ""),
    );
}

#[test]
fn a4_tcp4_ipv6_literal() {
    let (proc, sock, p, q) = start("a4", can_bind_v6());
    check_row(
        &proc,
        &sock,
        q,
        p,
        "tcp4@::1",
        ("0.0.0.0", "::1", "HTTP/1.1 200 OK", "127.0.0.1"),
    );
}

#[test]
fn a5_tcp6_ipv4_literal() {
    let (proc, sock, p, q) = start("a5", can_bind_v6());
    check_row(
        &proc,
        &sock,
        q,
        p,
        "tcp6@127.0.0.1",
        ("::", "127.0.0.1", "HTTP/1.1 200 OK", "127.0.0.1"),
    );
}

#[test]
fn a6_ipv4_literal() {
    let (proc, sock, p, q) = start("a6", can_bind_v6());
    check_row(
        &proc,
        &sock,
        q,
        p,
        "127.0.0.1",
        ("127.0.0.1", "-", "HTTP/1.1 200 OK", "127.0.0.1"),
    );
}

#[test]
fn a7_ipv6_literal() {
    if !can_bind_v6() {
        return;
    }
    let (proc, sock, p, q) = start("a7", true);
    check_row(
        &proc,
        &sock,
        q,
        p,
        "::1",
        ("::1", "-", "HTTP/1.1 200 OK", "::1"),
    );
}

#[test]
fn a8_ipv4_localhost() {
    let (proc, sock, p, q) = start("a8", can_bind_v6());
    check_row(
        &proc,
        &sock,
        q,
        p,
        "ipv4@localhost",
        ("0.0.0.0", "localhost", "HTTP/1.1 200 OK", "127.0.0.1"),
    );
}

#[test]
fn a9_ipv6_localhost() {
    let (proc, sock, p, q) = start("a9", can_bind_v6());
    check_row(
        &proc,
        &sock,
        q,
        p,
        "ipv6@localhost",
        ("::", "localhost", "HTTP/1.1 200 OK", "127.0.0.1"),
    );
}

#[test]
fn a10_set_addr_refused() {
    let (proc, sock, p, q) = start("a10", can_bind_v6());
    // A3: no family, host name -> no address, in maintenance.
    let add = cli(&sock, &format!("add server b/x localhost:{q}"));
    assert_eq!(
        add,
        "New server registered.\n\n",
        "add server localhost; stderr: {}",
        proc.err()
    );
    let _ = cli(&sock, "enable server b/x");
    let (addr_out, fqdn_out) = server_state(&sock, "b");
    assert_eq!(addr_out, "-", "srv_addr for localhost; stderr: {}", proc.err());
    assert_eq!(fqdn_out, "localhost", "srv_fqdn for localhost; stderr: {}", proc.err());
    let resp = get(p);
    assert_eq!(
        status_of(&resp),
        "HTTP/1.1 503 Service Unavailable",
        "status (resp: {resp:?}); stderr: {}",
        proc.err()
    );
    // `set server b/x addr 127.0.0.1` is refused: family only through the config file.
    let set = cli(&sock, "set server b/x addr 127.0.0.1");
    assert_eq!(
        set,
        "Update for the current server address family is only supported through configuration file.\n\n",
        "set addr: {set:?}; stderr: {}",
        proc.err()
    );
    // Still no address, still 503.
    let (addr_out, fqdn_out) = server_state(&sock, "b");
    assert_eq!(addr_out, "-", "srv_addr after refused set addr; stderr: {}", proc.err());
    assert_eq!(fqdn_out, "localhost", "srv_fqdn after refused set addr; stderr: {}", proc.err());
    let resp = get(p);
    assert_eq!(
        status_of(&resp),
        "HTTP/1.1 503 Service Unavailable",
        "status after set addr (resp: {resp:?}); stderr: {}",
        proc.err()
    );
}
