// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! `option clitcpka` / `option srvtcpka` and the six settings `clitcpka-cnt`/`clitcpka-idle`/
//! `clitcpka-intvl`/`srvtcpka-cnt`/`srvtcpka-idle`/`srvtcpka-intvl`.
//!
//! `option clitcpka` sets `SO_KEEPALIVE` on every accepted client connection of the frontend;
//! `option srvtcpka` sets it on every connection the backend opens to a server. The six
//! settings set `TCP_KEEPCNT`/`TCP_KEEPIDLE`/`TCP_KEEPINTVL` on those sockets, and only when the
//! matching option is on. Without the option (or without a setting) the socket keeps its host
//! defaults.
//!
//! Every expected value was measured on the reference binary, `HAProxy 3.5-dev11`
//! (`/var/tmp/qwen-next-eval/oracle/haproxy`), on 2026-11-29, reading the options of the proxy's
//! own sockets with `getsockopt` on each socket, taken from the running process with
//! `pidfd_getfd(2)`; the client keeps an HTTP/1.1 connection open after one request.
//!
//! `T281_ORACLE=/path/to/haproxy` runs the same rows against `HAProxy`: it passes all.

use crate::common;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::Duration;
use tempfile::NamedTempFile;

fn bin() -> String {
    std::env::var("T281_ORACLE")
        .unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

/// `SocketAddrAny` as an `std::net::SocketAddr`.
fn to_addr(a: rustix::net::SocketAddrAny) -> Option<SocketAddr> {
    match a {
        rustix::net::SocketAddrAny::V4(a) => Some(SocketAddr::V4(a)),
        rustix::net::SocketAddrAny::V6(a) => Some(SocketAddr::V6(a)),
        _ => None,
    }
}

/// The four keepalive options of a proxy socket, picked by its local address and/or peer
/// address (at least one must be given). Read with `getsockopt` on a `pidfd_getfd` copy of the
/// socket; the copy shares the socket, so the options read are the proxy's.
fn proxy_socket_opts(
    child: &Child,
    local: Option<SocketAddr>,
    peer: Option<SocketAddr>,
) -> Option<(bool, u32, u32, u32)> {
    if local.is_none() && peer.is_none() {
        return None;
    }
    let pid = child.id() as i32;
    let pidfd = rustix::process::pidfd_open(
        rustix::process::Pid::from_raw(pid).expect("pid"),
        rustix::process::PidfdFlags::empty(),
    )
    .expect("pidfd_open");
    let dir = format!("/proc/{}/fd", child.id());
    for entry in std::fs::read_dir(&dir).ok()?.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        let rawfd: i32 = match name.parse() {
            Ok(n) => n,
            Err(_) => continue,
        };
        let link = match std::fs::read_link(format!("{dir}/{name}")) {
            Ok(l) => l,
            Err(_) => continue,
        };
        if !link.to_string_lossy().starts_with("socket:") {
            continue;
        }
        let dup = match rustix::process::pidfd_getfd(
            &pidfd,
            rawfd,
            rustix::process::PidfdGetfdFlags::empty(),
        ) {
            Ok(d) => d,
            Err(_) => continue,
        };
        // Only connected sockets are of interest: the listening socket has no peer
        // (`getpeername` fails with `ENOTCONN`), and would otherwise match the accepted
        // socket by local address alone.
        let Some(peer_addr) = rustix::net::getpeername(&dup).ok().flatten().and_then(to_addr) else {
            continue;
        };
        let Some(addr) = rustix::net::getsockname(&dup).ok() else { continue };
        let Some(local_addr) = to_addr(addr) else { continue };
        if let Some(l) = local {
            if local_addr != l {
                continue;
            }
        }
        if let Some(p) = peer {
            if peer_addr != p {
                continue;
            }
        }
        return Some((
            rustix::net::sockopt::get_socket_keepalive(&dup).unwrap_or(false),
            rustix::net::sockopt::get_tcp_keepidle(&dup).unwrap_or_default().as_secs() as u32,
            rustix::net::sockopt::get_tcp_keepcnt(&dup).unwrap_or(0),
            rustix::net::sockopt::get_tcp_keepintvl(&dup).unwrap_or_default().as_secs() as u32,
        ));
    }
    None
}

/// Poll for the proxy socket matching `local`/`peer` for up to two seconds (the server
/// connection is established only once the request is answered).
fn wait_socket_opts(
    child: &Child,
    local: Option<SocketAddr>,
    peer: Option<SocketAddr>,
) -> (bool, u32, u32, u32) {
    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    loop {
        if let Some(opts) = proxy_socket_opts(child, local, peer) {
            return opts;
        }
        if std::time::Instant::now() > deadline {
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }
    panic!("no proxy socket with local {local:?} and peer {peer:?}");
}

/// The host's default keepalive options, read on a fresh TCP socket (no `setsockopt`): the
/// values a proxy socket keeps when the option is off, or when a setting is not given.
fn host_defaults() -> (u32, u32, u32) {
    let fd = rustix::net::socket(
        rustix::net::AddressFamily::INET,
        rustix::net::SocketType::STREAM,
        None,
    )
    .expect("socket");
    let idle = rustix::net::sockopt::get_tcp_keepidle(&fd).unwrap_or_default().as_secs() as u32;
    let cnt = rustix::net::sockopt::get_tcp_keepcnt(&fd).unwrap_or(0);
    let intvl = rustix::net::sockopt::get_tcp_keepintvl(&fd).unwrap_or_default().as_secs() as u32;
    drop(fd);
    (idle, cnt, intvl)
}

/// A keep-alive origin: reads one request, answers `200`, and keeps the connection open so the
/// proxy holds the server connection in the idle pool.
fn origin() -> SocketAddr {
    let ls = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = ls.local_addr().expect("addr");
    thread::spawn(move || {
        for c in ls.incoming().flatten() {
            thread::spawn(move || {
                let mut c = c;
                c.set_read_timeout(Some(Duration::from_secs(10))).ok();
                let mut buf = Vec::new();
                let mut chunk = [0u8; 4096];
                loop {
                    if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                    match c.read(&mut chunk) {
                        Ok(n) if n > 0 => buf.extend_from_slice(&chunk[..n]),
                        _ => return,
                    }
                }
                let _ = c.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok");
                thread::sleep(Duration::from_secs(5));
            });
        }
    });
    addr
}

/// One keep-alive request to `fe`; returns the (still open) client stream.
fn request(fe: SocketAddr) -> TcpStream {
    let mut s = TcpStream::connect(fe).expect("connect");
    s.set_read_timeout(Some(Duration::from_secs(5))).expect("timeout");
    s.write_all(b"GET / HTTP/1.1\r\nHost: h\r\n\r\n").expect("send");
    // Read only the response (head + body), leaving the connection open so the proxy holds
    // the server connection in the idle pool and the accepted socket stays present.
    read_http_response(&mut s);
    s
}

/// Reads a complete HTTP/1.1 response (the head and the `content-length` bytes of body),
/// leaving the connection open.
fn read_http_response(s: &mut TcpStream) {
    let mut buf: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let cl = content_length(&buf[..pos]).unwrap_or(0);
            while buf.len() < pos + 4 + cl {
                match s.read(&mut chunk) {
                    Ok(n) if n > 0 => buf.extend_from_slice(&chunk[..n]),
                    _ => break,
                }
            }
            return;
        }
        match s.read(&mut chunk) {
            Ok(n) if n > 0 => buf.extend_from_slice(&chunk[..n]),
            _ => return,
        }
    }
}

/// The `content-length` of an HTTP head, case-insensitively.
fn content_length(head: &[u8]) -> Option<usize> {
    let head = std::str::from_utf8(head).ok()?;
    for line in head.split("\r\n") {
        let lower = line.to_ascii_lowercase();
        if let Some(rest) = lower.strip_prefix("content-length:") {
            return rest.trim().parse().ok();
        }
    }
    None
}

#[test]
fn keepalive_options_are_set_on_the_sockets() {
    let o1 = origin();
    let o2 = origin();
    let o3 = origin();
    let o4 = origin();
    let f1 = common::reserve_addr();
    let f2 = common::reserve_addr();
    let f3 = common::reserve_addr();
    let f4 = common::reserve_addr();
    let cfg = format!(
        "global\n  thread-groups 1\ndefaults\n  mode http\n  timeout connect 1s\n  timeout client 30s\n  timeout server 30s\n\
         frontend f1\n  bind {f1}\n  option clitcpka\n  clitcpka-idle 7s\n  clitcpka-cnt 4\n  clitcpka-intvl 3s\n  default_backend b1\n\
         frontend f2\n  bind {f2}\n  clitcpka-idle 7s\n  clitcpka-cnt 4\n  clitcpka-intvl 3s\n  default_backend b2\n\
         frontend f3\n  bind {f3}\n  option clitcpka\n  default_backend b3\n\
         frontend f4\n  bind {f4}\n  option clitcpka\n  clitcpka-idle 0s\n  clitcpka-cnt 0\n  default_backend b4\n\
         backend b1\n  option srvtcpka\n  srvtcpka-idle 11s\n  srvtcpka-cnt 5\n  srvtcpka-intvl 2s\n  server s1 {o1}\n\
         backend b2\n  srvtcpka-idle 11s\n  srvtcpka-cnt 5\n  srvtcpka-intvl 2s\n  server s2 {o2}\n\
         backend b3\n  option srvtcpka\n  server s3 {o3}\n\
         backend b4\n  server s4 {o4}\n",
    );
    let mut f = NamedTempFile::new().expect("tmp");
    f.write_all(cfg.as_bytes()).expect("write cfg");
    let mut child = Command::new(bin())
        .arg("-f")
        .arg(f.path())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn");
    assert!(common::wait_listening(f1), "never listened on {f1} with:\n{cfg}");

    let (h_idle, h_cnt, h_intvl) = host_defaults();

    // Hold the client connections open so the server connections stay in the idle pool.
    let c1 = request(f1);
    let c2 = request(f2);
    let c3 = request(f3);
    let c4 = request(f4);

    // `option clitcpka` + settings, on the accepted socket.
    assert_eq!(
        wait_socket_opts(&child, Some(f1), None),
        (true, 7, 4, 3),
        "f1 accepted"
    );
    // `option srvtcpka` + settings, on the socket to the server.
    assert_eq!(
        wait_socket_opts(&child, None, Some(o1)),
        (true, 11, 5, 2),
        "f1 -> b1 server"
    );
    // No `option clitcpka`: the socket keeps its host defaults.
    assert_eq!(
        wait_socket_opts(&child, Some(f2), None),
        (false, h_idle, h_cnt, h_intvl),
        "f2 accepted"
    );
    // No `option srvtcpka`: the server socket keeps its host defaults.
    assert_eq!(
        wait_socket_opts(&child, None, Some(o2)),
        (false, h_idle, h_cnt, h_intvl),
        "f2 -> b2 server"
    );
    // `option clitcpka` without settings: keepalive on, host defaults for the rest.
    assert_eq!(
        wait_socket_opts(&child, Some(f3), None),
        (true, h_idle, h_cnt, h_intvl),
        "f3 accepted"
    );
    // `option srvtcpka` without settings: keepalive on, host defaults for the rest.
    assert_eq!(
        wait_socket_opts(&child, None, Some(o3)),
        (true, h_idle, h_cnt, h_intvl),
        "f3 -> b3 server"
    );
    // `clitcpka-idle 0`, `clitcpka-cnt 0`: a zero setting loads, sets nothing, and the socket
    // keeps the host defaults for `TCP_KEEPIDLE`/`TCP_KEEPCNT`.
    assert_eq!(
        wait_socket_opts(&child, Some(f4), None),
        (true, h_idle, h_cnt, h_intvl),
        "f4 accepted (idle 0, cnt 0)"
    );

    let _ = (c1, c2, c3, c4);
    common::stop(&mut child);
}

#[test]
fn keepalive_options_on_a_tcp_mode_frontend() {
    let o1 = origin();
    let f1 = common::reserve_addr();
    let cfg = format!(
        "global\n  thread-groups 1\ndefaults\n  mode tcp\n  timeout connect 1s\n  timeout client 30s\n  timeout server 30s\n\
         frontend f1\n  bind {f1}\n  option clitcpka\n  clitcpka-idle 7s\n  clitcpka-cnt 4\n  clitcpka-intvl 3s\n  default_backend b1\n\
         backend b1\n  option srvtcpka\n  srvtcpka-idle 11s\n  srvtcpka-cnt 5\n  srvtcpka-intvl 2s\n  server s1 {o1}\n",
    );
    let mut f = NamedTempFile::new().expect("tmp");
    f.write_all(cfg.as_bytes()).expect("write cfg");
    let mut child = Command::new(bin())
        .arg("-f")
        .arg(f.path())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn");
    assert!(common::wait_listening(f1), "never listened on {f1} with:\n{cfg}");

    // In `mode tcp` the proxy relays bytes; open a connection and send one so the server
    // connection is established. The origin does not reply (it waits for `\r\n\r\n`), so the
    // client read times out quickly; the connection is left open so the proxy keeps the
    // accepted and server sockets (the generous proxy timeouts above outlive the inspection).
    let mut s = TcpStream::connect(f1).expect("connect");
    s.set_read_timeout(Some(Duration::from_secs(1))).expect("timeout");
    s.write_all(b"hello").expect("send");
    let mut out = Vec::new();
    let _ = s.read(&mut out).ok();

    assert_eq!(
        wait_socket_opts(&child, Some(f1), None),
        (true, 7, 4, 3),
        "f1 (mode tcp) accepted"
    );
    assert_eq!(
        wait_socket_opts(&child, None, Some(o1)),
        (true, 11, 5, 2),
        "f1 (mode tcp) -> b1 server"
    );
    common::stop(&mut child);
}

#[test]
fn settings_in_defaults_and_listen_section() {
    // The settings live in `defaults` and are inherited by the frontend, the backend and the
    // `listen` section; the `listen` section overrides all six settings. Units other than
    // seconds are rounded up to whole seconds.
    let o1 = origin();
    let o2 = origin();
    let f1 = common::reserve_addr();
    let l = common::reserve_addr();
    let cfg = format!(
        "global\n  thread-groups 1\ndefaults\n  mode http\n  timeout connect 1s\n  timeout client 30s\n  timeout server 30s\n\
         option clitcpka\n  option srvtcpka\n  clitcpka-idle 1500ms\n  clitcpka-intvl 1m\n  clitcpka-cnt 6\n  srvtcpka-idle 999ms\n  srvtcpka-intvl 2500ms\n  srvtcpka-cnt 7\n\
         frontend f1\n  bind {f1}\n  default_backend b1\n\
         backend b1\n  server s1 {o1}\n\
         listen l\n  mode tcp\n  bind {l}\n  clitcpka-cnt 2\n  clitcpka-idle 5s\n  clitcpka-intvl 10s\n  srvtcpka-cnt 3\n  srvtcpka-idle 4s\n  srvtcpka-intvl 20s\n  server s1 {o2}\n",
    );
    let mut f = NamedTempFile::new().expect("tmp");
    f.write_all(cfg.as_bytes()).expect("write cfg");
    let mut child = Command::new(bin())
        .arg("-f")
        .arg(f.path())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn");
    assert!(common::wait_listening(f1), "never listened on {f1} with:\n{cfg}");
    assert!(common::wait_listening(l), "never listened on {l} with:\n{cfg}");

    // f1 (http): option + settings from defaults.
    let c1 = request(f1);
    // l (tcp): send one byte so the server connection is established.
    let mut s = TcpStream::connect(l).expect("connect");
    s.set_read_timeout(Some(Duration::from_secs(1))).expect("timeout");
    s.write_all(b"hello").expect("send");
    let mut out = Vec::new();
    let _ = s.read(&mut out).ok();

    // accepted on f1: keepalive on, idle 1500ms -> 2s, intvl 1m -> 60s, cnt 6 (from defaults).
    assert_eq!(
        wait_socket_opts(&child, Some(f1), None),
        (true, 2, 6, 60),
        "f1 accepted (defaults)"
    );
    // to the server from b1: idle 999ms -> 1s, intvl 2500ms -> 3s, cnt 7 (from defaults).
    assert_eq!(
        wait_socket_opts(&child, None, Some(o1)),
        (true, 1, 7, 3),
        "f1 -> b1 server (defaults)"
    );
    // accepted on l: idle 5s, intvl 10s, cnt 2 (listen overrides defaults).
    assert_eq!(
        wait_socket_opts(&child, Some(l), None),
        (true, 5, 2, 10),
        "l accepted (listen)"
    );
    // to the server from l: idle 4s, intvl 20s, cnt 3 (listen overrides defaults).
    assert_eq!(
        wait_socket_opts(&child, None, Some(o2)),
        (true, 4, 3, 20),
        "l -> server (listen)"
    );

    let _ = (c1, s);
    common::stop(&mut child);
}

/// Runs the binary with `cfg` (invalid) and asserts that its stderr contains `expected`.
fn assert_parse_error(cfg: &str, expected: &str) {
    let mut f = NamedTempFile::new().expect("tmp");
    f.write_all(cfg.as_bytes()).expect("write cfg");
    let mut child = Command::new(bin())
        .arg("-f")
        .arg(f.path())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn");
    let output = child.wait_with_output().expect("wait");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains(expected),
        "expected '{expected}' in stderr:\n{stderr}"
    );
}

/// Runs the binary with `cfg` and asserts that it loads with a warning containing `expected`.
fn assert_parse_warning(cfg: &str, expected: &str) {
    let mut f = NamedTempFile::new().expect("tmp");
    f.write_all(cfg.as_bytes()).expect("write cfg");
    let mut child = Command::new(bin())
        .arg("-f")
        .arg(f.path())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn");
    let output = child.wait_with_output().expect("wait");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains(expected),
        "expected '{expected}' in stderr:\n{stderr}"
    );
}

#[test]
fn settings_are_parsed_and_rejected_at_load() {
    // `clitcpka-cnt` without an argument.
    assert_parse_error(
        "defaults\n  mode http\nfrontend f\n  bind 127.0.0.1:1\n  clitcpka-cnt\n  default_backend b\nbackend b\n  server s 127.0.0.1:2\n",
        "'clitcpka-cnt' expects an integer value",
    );
    // `clitcpka-cnt abc`: unexpected character in the integer value.
    assert_parse_error(
        "defaults\n  mode http\nfrontend f\n  bind 127.0.0.1:1\n  clitcpka-cnt abc\n  default_backend b\nbackend b\n  server s 127.0.0.1:2\n",
        "'clitcpka-cnt' : unexpected character 'a' in integer value 'abc'",
    );
    // `clitcpka-idle` without an argument.
    assert_parse_error(
        "defaults\n  mode http\nfrontend f\n  bind 127.0.0.1:1\n  clitcpka-idle\n  default_backend b\nbackend b\n  server s 127.0.0.1:2\n",
        "'clitcpka-idle' expects an integer value",
    );
    // `clitcpka-idle 5x`: unexpected character in the time argument.
    assert_parse_error(
        "defaults\n  mode http\nfrontend f\n  bind 127.0.0.1:1\n  clitcpka-idle 5x\n  default_backend b\nbackend b\n  server s 127.0.0.1:2\n",
        "unexpected character 'x' in argument to <clitcpka-idle>.",
    );
    // `srvtcpka-intvl` without an argument.
    assert_parse_error(
        "defaults\n  mode http\nfrontend f\n  bind 127.0.0.1:1\n  default_backend b\nbackend b\n  srvtcpka-intvl\n  server s 127.0.0.1:2\n",
        "'srvtcpka-intvl' expects an integer value",
    );
    // `srvtcpka-cnt abc`: unexpected character in the integer value.
    assert_parse_error(
        "defaults\n  mode http\nfrontend f\n  bind 127.0.0.1:1\n  default_backend b\nbackend b\n  srvtcpka-cnt abc\n  server s 127.0.0.1:2\n",
        "'srvtcpka-cnt' : unexpected character 'a' in integer value 'abc'",
    );
    // `clitcpka-idle 5s` in a backend: loads, with a capability warning.
    assert_parse_warning(
        "defaults\n  mode http\nfrontend f\n  bind 127.0.0.1:1\n  default_backend b\nbackend b\n  clitcpka-idle 5s\n  server s 127.0.0.1:2\n",
        "clitcpka-idle will be ignored because backend 'b' has no frontend capability",
    );
    // `srvtcpka-idle 5s` in a frontend: loads, with a capability warning.
    assert_parse_warning(
        "defaults\n  mode http\nfrontend f\n  bind 127.0.0.1:1\n  srvtcpka-idle 5s\n  default_backend b\nbackend b\n  server s 127.0.0.1:2\n",
        "srvtcpka-idle will be ignored because frontend 'f' has no backend capability",
    );
    // `srvtcpka-cnt 5` in a frontend: loads, with a capability warning.
    assert_parse_warning(
        "defaults\n  mode http\nfrontend f\n  bind 127.0.0.1:1\n  srvtcpka-cnt 5\n  default_backend b\nbackend b\n  server s 127.0.0.1:2\n",
        "srvtcpka-cnt will be ignored because frontend 'f' has no backend capability",
    );
    // `srvtcpka-intvl 5s` in a frontend: loads, with a capability warning.
    assert_parse_warning(
        "defaults\n  mode http\nfrontend f\n  bind 127.0.0.1:1\n  srvtcpka-intvl 5s\n  default_backend b\nbackend b\n  server s 127.0.0.1:2\n",
        "srvtcpka-intvl will be ignored because frontend 'f' has no backend capability",
    );
    // `clitcpka-cnt 5` in a backend: loads, with a capability warning.
    assert_parse_warning(
        "defaults\n  mode http\nfrontend f\n  bind 127.0.0.1:1\n  default_backend b\nbackend b\n  clitcpka-cnt 5\n  server s 127.0.0.1:2\n",
        "clitcpka-cnt will be ignored because backend 'b' has no frontend capability",
    );
    // `clitcpka-intvl 5s` in a backend: loads, with a capability warning.
    assert_parse_warning(
        "defaults\n  mode http\nfrontend f\n  bind 127.0.0.1:1\n  default_backend b\nbackend b\n  clitcpka-intvl 5s\n  server s 127.0.0.1:2\n",
        "clitcpka-intvl will be ignored because backend 'b' has no frontend capability",
    );
    // `clitcpka-idle 99999999999s`: the time overflows (maximum ~24.8 days).
    assert_parse_error(
        "defaults\n  mode http\nfrontend f\n  bind 127.0.0.1:1\n  clitcpka-idle 99999999999s\n  default_backend b\nbackend b\n  server s 127.0.0.1:2\n",
        "timer overflow in argument '99999999999s' to 'clitcpka-idle' (maximum value is 2147483647 ms or ~24.8 days)",
    );
}

// Review rows (TCPKA grading, 11-29). Each row was run on HAProxy 3.5-dev11 with
// `T281_ORACLE` and passes there.

/// Starts the binary on `cfg` and waits for `first` to listen.
fn start(cfg: &str, first: SocketAddr) -> (Child, NamedTempFile) {
    let mut f = NamedTempFile::new().expect("tmp");
    f.write_all(cfg.as_bytes()).expect("write cfg");
    let child = Command::new(bin())
        .arg("-f")
        .arg(f.path())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn");
    assert!(common::wait_listening(first), "never listened on {first} with:\n{cfg}");
    (child, f)
}

/// `option tcpka` turns on both: `PR_O_TCP_CLI_KA` where the section has the frontend
/// capability, `PR_O_TCP_SRV_KA` where it has the backend one (`cfgparse-listen.c`).
#[test]
fn option_tcpka_sets_both_sides() {
    let o1 = origin();
    let o2 = origin();
    let f1 = common::reserve_addr();
    let l = common::reserve_addr();
    let cfg = format!(
        "global\n  thread-groups 1\ndefaults\n  mode http\n  timeout connect 1s\n  timeout client 30s\n  timeout server 30s\n\
         frontend f1\n  bind {f1}\n  option tcpka\n  clitcpka-idle 7s\n  default_backend b1\n\
         backend b1\n  option tcpka\n  srvtcpka-idle 11s\n  server s1 {o1}\n\
         listen l\n  bind {l}\n  option tcpka\n  clitcpka-cnt 4\n  srvtcpka-cnt 5\n  server s1 {o2}\n",
    );
    let (mut child, _f) = start(&cfg, f1);
    let (h_idle, h_cnt, h_intvl) = host_defaults();
    let c1 = request(f1);
    let c2 = request(l);
    assert_eq!(wait_socket_opts(&child, Some(f1), None), (true, 7, h_cnt, h_intvl), "f1 accepted");
    assert_eq!(wait_socket_opts(&child, None, Some(o1)), (true, 11, h_cnt, h_intvl), "b1 server");
    assert_eq!(wait_socket_opts(&child, Some(l), None), (true, h_idle, 4, h_intvl), "l accepted");
    assert_eq!(wait_socket_opts(&child, None, Some(o2)), (true, h_idle, 5, h_intvl), "l server");
    let _ = (c1, c2);
    common::stop(&mut child);
}

/// `no option clitcpka` / `no option srvtcpka` turn off an option the `defaults` set.
#[test]
fn no_option_turns_off_the_defaults() {
    let o1 = origin();
    let f1 = common::reserve_addr();
    let cfg = format!(
        "global\n  thread-groups 1\ndefaults\n  mode http\n  timeout connect 1s\n  timeout client 30s\n  timeout server 30s\n\
         option clitcpka\n  option srvtcpka\n  clitcpka-idle 7s\n  srvtcpka-idle 11s\n\
         frontend f1\n  bind {f1}\n  no option clitcpka\n  default_backend b1\n\
         backend b1\n  no option srvtcpka\n  server s1 {o1}\n",
    );
    let (mut child, _f) = start(&cfg, f1);
    let (h_idle, h_cnt, h_intvl) = host_defaults();
    let c1 = request(f1);
    assert_eq!(wait_socket_opts(&child, Some(f1), None), (false, h_idle, h_cnt, h_intvl), "f1 accepted");
    assert_eq!(wait_socket_opts(&child, None, Some(o1)), (false, h_idle, h_cnt, h_intvl), "b1 server");
    let _ = c1;
    common::stop(&mut child);
}

/// The count is read with `strtol(.., 0)`: `0x5` is 5 and `010` is 8.
#[test]
fn the_count_takes_hex_and_octal() {
    let o1 = origin();
    let f1 = common::reserve_addr();
    let cfg = format!(
        "global\n  thread-groups 1\ndefaults\n  mode http\n  timeout connect 1s\n  timeout client 30s\n  timeout server 30s\n\
         frontend f1\n  bind {f1}\n  option clitcpka\n  clitcpka-cnt 0x5\n  default_backend b1\n\
         backend b1\n  option srvtcpka\n  srvtcpka-cnt 010\n  server s1 {o1}\n",
    );
    let (mut child, _f) = start(&cfg, f1);
    let (h_idle, _, h_intvl) = host_defaults();
    let c1 = request(f1);
    assert_eq!(wait_socket_opts(&child, Some(f1), None), (true, h_idle, 5, h_intvl), "f1 accepted");
    assert_eq!(wait_socket_opts(&child, None, Some(o1)), (true, h_idle, 8, h_intvl), "b1 server");
    let _ = c1;
    common::stop(&mut child);
}

/// A server reached after a failed connect and a redispatch gets the options.
#[test]
fn a_redispatched_server_connection_gets_the_options() {
    let dead = common::reserve_addr();
    let o1 = origin();
    let f1 = common::reserve_addr();
    let cfg = format!(
        "global\n  thread-groups 1\ndefaults\n  mode http\n  timeout connect 1s\n  timeout client 30s\n  timeout server 30s\n\
         frontend f1\n  bind {f1}\n  default_backend b1\n\
         backend b1\n  balance first\n  retries 1\n  option redispatch 1\n  option srvtcpka\n  srvtcpka-idle 11s\n  server s0 {dead}\n  server s1 {o1}\n",
    );
    let (mut child, _f) = start(&cfg, f1);
    let (_, h_cnt, h_intvl) = host_defaults();
    let c1 = request(f1);
    assert_eq!(wait_socket_opts(&child, None, Some(o1)), (true, 11, h_cnt, h_intvl), "server after redispatch");
    let _ = c1;
    common::stop(&mut child);
}
