// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
//!
//! Every TCP bind is listening before the first one accepts (T281).
//!
//! HAProxy opens every listener (`protocol_bind_all`) before it starts its threads, so
//! once any of its ports accepts a connection, all of them do. Alcyon used to check the
//! TCP binds in the startup path and let each worker open its own sockets later, so the
//! first ports accepted while later ones were not listening yet: a client that saw port 1
//! up and went on to port 20 got "connection refused".
//!
//! One test per row, each starting the binary (the oracle when `T281_ORACLE` is set),
//! connecting to the first port in a tight loop (50 ms connect timeout) until it succeeds,
//! and then trying every port once -- no sleep between the first success and the check.
//!
//! - B1: 20 TCP binds in one frontend.
//! - B3: the same 20 binds spread over 4 frontends (5 each), the first bind in the last
//!   frontend polled.
//! - B4: a mix of IPv4 `127.0.0.1` and IPv6 `[::1]` binds (10 each; skipped when `::1` is
//!   not configured).
//! - B5: `nbthread 4` instead of the default.

use crate::common;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};
use tempfile::NamedTempFile;

/// The binary under test: the oracle when `T281_ORACLE` is set, alcyon otherwise.
fn bin() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

/// A started proxy, stopped in `Drop` so a failing assertion does not leave it running.
struct Proxy {
    child: Child,
    _config: NamedTempFile,
    _stderr: NamedTempFile,
    stderr_path: PathBuf,
}

impl Drop for Proxy {
    fn drop(&mut self) {
        common::stop(&mut self.child);
    }
}

fn start(config: &str) -> Proxy {
    let mut cfg = NamedTempFile::new().expect("tempfile");
    cfg.write_all(config.as_bytes()).expect("write config");
    let stderr = NamedTempFile::new().expect("tempfile");
    let stderr_path = stderr.path().to_path_buf();
    let stderr_file = std::fs::File::options()
        .write(true)
        .append(true)
        .open(stderr.path())
        .expect("open stderr");
    let mut cmd = Command::new(bin());
    cmd.arg("-f")
        .arg(cfg.path())
        .stdin(Stdio::null())
        .stderr(Stdio::from(stderr_file))
        .stdout(Stdio::null());
    let child = cmd.spawn().expect("spawn");
    Proxy {
        child,
        _config: cfg,
        _stderr: stderr,
        stderr_path,
    }
}

fn stderr_of(proxy: &Proxy) -> String {
    std::fs::read_to_string(&proxy.stderr_path).unwrap_or_default()
}

/// The client: connect to `first` in a tight loop until it succeeds, then try every port
/// once. Returns the ports that refused.
fn refused_ports(first: SocketAddr, ports: &[SocketAddr]) -> Vec<SocketAddr> {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if TcpStream::connect_timeout(&first, Duration::from_millis(50)).is_ok() {
            break;
        }
        if Instant::now() >= deadline {
            panic!("first port {first} never accepted");
        }
        std::thread::sleep(Duration::from_micros(200));
    }
    let mut refused = Vec::new();
    for &p in ports.iter() {
        if TcpStream::connect_timeout(&p, Duration::from_millis(50)).is_err() {
            refused.push(p);
        }
    }
    refused
}

fn bind_lines(binds: &[SocketAddr]) -> String {
    binds.iter().map(|a| format!("  bind {a}\n")).collect()
}

fn http_request_return() -> &'static str {
    "  http-request return status 200\n"
}

fn defaults() -> &'static str {
    "defaults\n  mode http\n  timeout client 1s\n  timeout server 1s\n  timeout connect 1s\n"
}

fn check_all_listening(proxy: &Proxy, first: SocketAddr, ports: &[SocketAddr]) {
    let refused = refused_ports(first, ports);
    assert!(
        refused.is_empty(),
        "only {} of {} binds listening when the first one accepted; refused: {refused:?}\nstderr: {}",
        ports.len() - refused.len(),
        ports.len(),
        stderr_of(proxy),
    );
}

/// Row B1: 20 TCP binds in one frontend.
#[test]
fn b1_twenty_binds_one_frontend() {
    let ports: Vec<SocketAddr> = (0..20).map(|_| common::reserve_addr()).collect();
    let config = format!("{}frontend f\n{}{}", defaults(), bind_lines(&ports), http_request_return());
    let proxy = start(&config);
    check_all_listening(&proxy, ports[0], &ports);
}

/// Row B3: the same 20 binds spread over 4 frontends (5 each), the first bind in the
/// last frontend polled.
#[test]
fn b3_binds_spread_over_four_frontends() {
    let ports: Vec<SocketAddr> = (0..20).map(|_| common::reserve_addr()).collect();
    let mut config = defaults().to_string();
    for (i, chunk) in ports.chunks(5).enumerate() {
        config.push_str(&format!("frontend f{i}\n{}{}", bind_lines(chunk), http_request_return()));
    }
    let proxy = start(&config);
    // The first bind of the last frontend is what the client polls.
    let first = ports[15];
    check_all_listening(&proxy, first, &ports);
}

/// Row B4: a mix of IPv4 `127.0.0.1` and IPv6 `[::1]` binds (10 each).
#[test]
fn b4_ipv4_and_ipv6_binds() {
    // `::1` must be configured, or the row cannot run.
    if std::net::TcpListener::bind("[::1]:0").is_err() {
        eprintln!("skipping B4: ::1 is not configured");
        return;
    }
    let mut ports = Vec::new();
    for _ in 0..10 {
        ports.push(common::reserve_addr());
    }
    for _ in 0..10 {
        let port = common::reserve_port();
        ports.push(SocketAddr::new(std::net::IpAddr::V6(std::net::Ipv6Addr::LOCALHOST), port));
    }
    let config = format!("{}frontend f\n{}{}", defaults(), bind_lines(&ports), http_request_return());
    let proxy = start(&config);
    check_all_listening(&proxy, ports[0], &ports);
}

/// Row B5: `nbthread 4` instead of the default.
#[test]
fn b5_nbthread_four() {
    let ports: Vec<SocketAddr> = (0..20).map(|_| common::reserve_addr()).collect();
    let config = format!(
        "global\n  nbthread 4\n{}frontend f\n{}{}",
        defaults(),
        bind_lines(&ports),
        http_request_return(),
    );
    let proxy = start(&config);
    check_all_listening(&proxy, ports[0], &ports);
}
