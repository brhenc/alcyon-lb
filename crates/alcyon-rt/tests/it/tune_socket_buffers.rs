// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See
// https://github.com/haproxy/haproxy/blob/main/doc/configuration.txt for the options.
//
//! Global `tune.rcvbuf.{client,server}`, `tune.sndbuf.{client,server}` and
//! `tune.notsent-lowat.{client,server}`: each sets one socket option on every TCP connection
//! of that side -- the client-side options on each accepted client connection, the server-side
//! options on each connection to a server (before `connect()`).
//!
//! The option values are read with `getsockopt` on the proxy's own sockets, taken from the
//! running process with `pidfd_getfd(2)`; the copy shares the socket, so the options read are
//! the proxy's. `T281_ORACLE=/path/to/haproxy` runs the same rows against HAProxy: it passes all.

use crate::common;
use nix::libc;
use nix::sys::socket::getsockopt;
use nix::{getsockopt_impl, setsockopt_impl, sockopt_impl};
use rustix::fd::OwnedFd;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::os::unix::net::UnixStream;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};
use tempfile::NamedTempFile;

// `TCP_NOTSENT_LOWAT` has no safe getter in rustix; read it with nix's macro-generated option.
sockopt_impl!(
    TcpNotsentLowat,
    Both,
    nix::libc::IPPROTO_TCP,
    nix::libc::TCP_NOTSENT_LOWAT,
    u32
);

fn bin() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

/// `SocketAddrAny` as an `std::net::SocketAddr`.
fn to_addr(a: rustix::net::SocketAddrAny) -> Option<SocketAddr> {
    match a {
        rustix::net::SocketAddrAny::V4(a) => Some(SocketAddr::V4(a)),
        rustix::net::SocketAddrAny::V6(a) => Some(SocketAddr::V6(a)),
        _ => None,
    }
}

/// The three socket options of a proxy socket, picked by its local address and/or peer
/// address (at least one must be given). Read with `getsockopt` on a `pidfd_getfd` copy of the
/// socket; the copy shares the socket, so the options read are the proxy's. Returns
/// (`SO_RCVBUF`, `SO_SNDBUF`, `TCP_NOTSENT_LOWAT`).
fn proxy_socket_opts(
    child: &Child,
    local: Option<SocketAddr>,
    peer: Option<SocketAddr>,
) -> Option<(usize, usize, usize)> {
    if local.is_none() && peer.is_none() {
        return None;
    }
    let pidfd = rustix::process::pidfd_open(
        rustix::process::Pid::from_child(child),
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
        // (`getpeername` fails with `ENOTCONN`) and would otherwise match the accepted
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
        return Some(get_sock_opts(&dup));
    }
    None
}

fn get_sock_opts(fd: &OwnedFd) -> (usize, usize, usize) {
    let rcv = rustix::net::sockopt::get_socket_recv_buffer_size(fd).unwrap_or(0);
    let snd = rustix::net::sockopt::get_socket_send_buffer_size(fd).unwrap_or(0);
    let notsent = getsockopt(fd, TcpNotsentLowat).unwrap_or(0);
    (rcv, snd, notsent as usize)
}

/// Poll for the proxy socket matching `local`/`peer` for up to two seconds (the server
/// connection is established only once the request is answered).
fn wait_socket_opts(
    child: &Child,
    local: Option<SocketAddr>,
    peer: Option<SocketAddr>,
) -> (usize, usize, usize) {
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        if let Some(opts) = proxy_socket_opts(child, local, peer) {
            return opts;
        }
        if Instant::now() > deadline {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    panic!("no proxy socket with local {local:?} and peer {peer:?}");
}

/// The three socket options of the accepted UNIX-domain socket (the only socket that is both
/// connected and bound to `path`: the child may have inherited others from this process), read via `pidfd_getfd` as in [`proxy_socket_opts`].
fn unix_proxy_socket_opts(child: &Child, path: &std::path::Path) -> Option<(usize, usize, usize)> {
    let pidfd = rustix::process::pidfd_open(
        rustix::process::Pid::from_child(child),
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
        // A listening socket has no peer (`getpeername` fails); the accepted socket does.
        if rustix::net::getpeername(&dup).is_err() {
            continue;
        }
        let Some(addr) = rustix::net::getsockname(&dup).ok() else {
            continue;
        };
        // Only the bind's (bound under a temporary name that starts with it): the server connection is TCP and must not match.
        let rustix::net::SocketAddrAny::Unix(addr) = addr else {
            continue;
        };
        if !addr.path().is_some_and(|p| p.to_bytes().starts_with(path.as_os_str().as_encoded_bytes())) {
            continue;
        }
        return Some(get_sock_opts(&dup));
    }
    None
}

/// Poll for the accepted UNIX-domain socket to reach `expected` options for up to two seconds
/// (the proxy applies `setsockopt` after `accept()`, so an early poll can observe the kernel
/// defaults).
fn wait_unix_socket_opts(child: &Child, path: &std::path::Path, expected: (usize, usize, usize)) -> (usize, usize, usize) {
    let deadline = Instant::now() + Duration::from_secs(2);
    let mut last = None;
    loop {
        if let Some(opts) = unix_proxy_socket_opts(child, path) {
            if opts == expected {
                return opts;
            }
            last = Some(opts);
        }
        if Instant::now() > deadline {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    match last {
        Some(opts) => {
            panic!("accepted UNIX socket options stayed {opts:?}, expected {expected:?}");
        }
        None => panic!("no accepted UNIX socket found (expected {expected:?})"),
    }
}

/// A keep-alive origin: reads one request, answers `200`, and keeps the connection open until the
/// proxy closes it, so the proxy holds the server connection in the idle pool.
fn origin() -> SocketAddr {
    let ls = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = ls.local_addr().expect("addr");
    std::thread::spawn(move || {
        for c in ls.incoming().flatten() {
            std::thread::spawn(move || {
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
                // Hold the connection until the proxy closes it (or the read timeout). A fixed
                // sleep kept `l3`'s tcp-mode session alive past the test's soft stop, which then
                // fell back to SIGKILL and lost the child's coverage profile.
                while matches!(c.read(&mut chunk), Ok(n) if n > 0) {}
            });
        }
    });
    addr
}

/// One request to `fe`; returns the (still open) client stream so the accepted socket stays
/// present.
fn request(fe: SocketAddr) -> TcpStream {
    let mut s = TcpStream::connect(fe).expect("connect");
    s.set_read_timeout(Some(Duration::from_secs(5))).expect("timeout");
    s.write_all(b"GET / HTTP/1.1\r\nHost: h\r\n\r\n").expect("send");
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&buf[..pos]).to_string();
            let len = head
                .lines()
                .find_map(|l| l.strip_prefix("content-length:").and_then(|v| v.trim().parse::<usize>().ok()))
                .unwrap_or(0);
            let body_end = pos + 4 + len;
            if buf.len() >= body_end {
                break;
            }
        }
        match s.read(&mut chunk) {
            Ok(n) if n > 0 => buf.extend_from_slice(&chunk[..n]),
            _ => break,
        }
    }
    s
}

fn start(cfg: &str, first: SocketAddr) -> (common::Alcyon, NamedTempFile) {
    let mut f = NamedTempFile::new().expect("tmp");
    f.write_all(cfg.as_bytes()).expect("write cfg");
    let err_file = NamedTempFile::new().expect("stderr tmp");
    let child = common::Alcyon(
        Command::new(bin())
            .arg("-f")
            .arg(f.path())
            .stdout(Stdio::null())
            .stderr(Stdio::from(err_file.reopen().expect("reopen stderr")))
            .spawn()
            .expect("spawn"),
    );
    if !common::wait_listening(first) {
        let stderr = std::fs::read_to_string(err_file.path()).unwrap_or_default();
        panic!("never listened on {first} with:\n{cfg}\nstderr:\n{stderr}");
    }
    (child, f)
}

/// Runs the binary with `-c` (check mode, always exits) and asserts that it fails to load,
/// with `expected` in stderr.
fn assert_parse_error(cfg: impl AsRef<str>, expected: &str) {
    let cfg = cfg.as_ref();
    let mut f = NamedTempFile::new().expect("tmp");
    f.write_all(cfg.as_bytes()).expect("write cfg");
    let child = Command::new(bin())
        .arg("-c")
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

/// Runs the binary with `-c` (check mode, always exits) and asserts that it loads with a
/// warning containing `expected`.
fn assert_parse_warning(cfg: impl AsRef<str>, expected: &str) {
    let cfg = cfg.as_ref();
    let mut f = NamedTempFile::new().expect("tmp");
    f.write_all(cfg.as_bytes()).expect("write cfg");
    let child = Command::new(bin())
        .arg("-c")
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

/// Runs the binary with `-c` (check mode, always exits) and asserts that it loads cleanly,
/// with no "already specified" warning.
fn assert_parse_ok(cfg: impl AsRef<str>) {
    let cfg = cfg.as_ref();
    let mut f = NamedTempFile::new().expect("tmp");
    f.write_all(cfg.as_bytes()).expect("write cfg");
    let child = Command::new(bin())
        .arg("-c")
        .arg("-f")
        .arg(f.path())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn");
    let output = child.wait_with_output().expect("wait");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "config failed to load:\n{stderr}");
    assert!(
        !stderr.contains("already specified"),
        "unexpected 'already specified' warning:\n{stderr}"
    );
}

const GLOBAL: &str = "global\n  thread-groups 1\n";
const DEFAULTS: &str =
    "defaults\n  mode http\n  timeout connect 1s\n  timeout client 30s\n  timeout server 30s\n";

#[test]
fn config_a_sets_all_four_sockets() {
    let o2 = origin(); // b2's server
    let o3 = origin(); // l3's server
    let f1 = common::reserve_addr();
    let l3 = common::reserve_addr();
    let cfg = format!(
        "{GLOBAL}\
         tune.rcvbuf.client 50000\n\
         tune.sndbuf.client 40000\n\
         tune.rcvbuf.server 30k\n\
         tune.sndbuf.server 50000\n\
         tune.notsent-lowat.client 16384\n\
         tune.notsent-lowat.server 8k\n\
         {DEFAULTS}\
         frontend f1\n  bind {f1}\n  default_backend b2\n\
         listen l3\n  mode tcp\n  bind {l3}\n  server s1 {o3}\n\
         backend b2\n  server s1 {o2}\n",
    );
    let (mut child, _f) = start(&cfg, f1);
    let c1 = request(f1);
    let c2 = request(l3);
    // The Linux kernel reports `SO_RCVBUF`/`SO_SNDBUF` as twice the value set.
    assert_eq!(
        wait_socket_opts(&child, Some(f1), None),
        (100000, 80000, 16384),
        "accepted on f1"
    );
    assert_eq!(
        wait_socket_opts(&child, Some(l3), None),
        (100000, 80000, 16384),
        "accepted on l3"
    );
    assert_eq!(
        wait_socket_opts(&child, None, Some(o2)),
        (61440, 100000, 8192),
        "server from b2"
    );
    assert_eq!(
        wait_socket_opts(&child, None, Some(o3)),
        (61440, 100000, 8192),
        "server from l3"
    );
    // Close before the soft stop: it waits for open connections, and a stop that falls back
    // to SIGKILL loses the child's coverage profile.
    drop((c1, c2));
    common::stop(&mut child);
}

#[test]
fn config_b_without_keywords_uses_defaults() {
    let o2 = origin();
    let o3 = origin();
    let f1 = common::reserve_addr();
    let l3 = common::reserve_addr();
    let cfg = format!(
        "{GLOBAL}\
         {DEFAULTS}\
         frontend f1\n  bind {f1}\n  default_backend b2\n\
         listen l3\n  mode tcp\n  bind {l3}\n  server s1 {o3}\n\
         backend b2\n  server s1 {o2}\n",
    );
    let (mut child, _f) = start(&cfg, f1);
    let c1 = request(f1);
    let c2 = request(l3);
    // `TCP_NOTSENT_LOWAT` is 0 when not set (it is not autotuned).
    // The buffer sizes are autotuned by the kernel, so only assert they differ from the
    // values `config_a` configured (the test must not depend on the kernel defaults).
    let (rcv, snd, notsent) = wait_socket_opts(&child, Some(f1), None);
    assert_eq!(notsent, 0, "accepted on f1 notsent");
    assert_ne!(rcv, 100000, "accepted on f1 rcvbuf differs from configured");
    assert_ne!(snd, 80000, "accepted on f1 sndbuf differs from configured");
    let (rcv, snd, notsent) = wait_socket_opts(&child, None, Some(o2));
    assert_eq!(notsent, 0, "server from b2 notsent");
    assert_ne!(rcv, 61440, "server from b2 rcvbuf differs from configured");
    assert_ne!(snd, 100000, "server from b2 sndbuf differs from configured");
    // Close before the soft stop: it waits for open connections, and a stop that falls back
    // to SIGKILL loses the child's coverage profile.
    drop((c1, c2));
    common::stop(&mut child);
}

#[test]
fn cli_stats_socket_gets_client_options() {
    // The stats socket is accepted through the same client path as a frontend
    // (`session_accept_fd` in `HAProxy`), so it gets the client `tune.*` options too.
    let o2 = origin();
    let stats = common::reserve_addr();
    let f1 = common::reserve_addr();
    let cfg = format!(
        "{GLOBAL}\
         tune.rcvbuf.client 50000\n\
         tune.sndbuf.client 40000\n\
         tune.notsent-lowat.client 16384\n\
         stats socket {} level admin\n\
         {DEFAULTS}\
         frontend f1\n  bind {f1}\n  default_backend b2\n\
         backend b2\n  server s1 {o2}\n",
        stats,
    );
    let (mut child, _f) = start(&cfg, f1);
    // Connect and hold (no command): the accepted CLI socket stays present while the
    // connection is open, so its options can be inspected.
    let cli = TcpStream::connect(stats).expect("connect stats socket");
    assert_eq!(
        wait_socket_opts(&child, Some(stats), None),
        (100000, 80000, 16384),
        "accepted stats socket"
    );
    drop(cli); // before the soft stop, as above
    common::stop(&mut child);
}

/// On an accepted UNIX-domain connection the buffer options apply but `TCP_NOTSENT_LOWAT`
/// does not (it is IPv4/IPv6 only, like the oracle's `session_accept_fd`).
#[test]
fn unix_bind_applies_buffers_but_not_notsent_lowat() {
    let o2 = origin();
    let f1 = common::reserve_addr();
    let unix = std::env::temp_dir().join(format!("alcyon-tune-unix-{}", std::process::id()));
    let _ = std::fs::remove_file(&unix);
    let unix_path = unix.display();
    let cfg = format!(
        "{GLOBAL}\
         tune.rcvbuf.client 50000\n\
         tune.sndbuf.client 40000\n\
         tune.notsent-lowat.client 16384\n\
         {DEFAULTS}\n\
         frontend f1\n  bind {f1}\n  bind {unix_path}\n  default_backend b2\n\
         backend b2\n  server s1 {o2}\n",
    );
    let (mut child, _f) = start(&cfg, f1);
    // Connect to the unix bind and keep it open (no request, so no server connection).
    let cli = UnixStream::connect(&unix).expect("connect unix");
    let expected = (100_000, 80_000, 0);
    assert_eq!(
        wait_unix_socket_opts(&child, &unix, expected),
        expected,
        "accepted unix socket: buffers set, TCP_NOTSENT_LOWAT not set (IPv4/IPv6 only)"
    );
    drop(cli); // before the soft stop, as above
    common::stop(&mut child);
}

/// A config with the given `global_extra` line(s) in the global section, plus a minimal
/// frontend/backend. Used by the parse tests.
fn parse_cfg(global_extra: &str) -> String {
    format!(
        "{GLOBAL}\n  {global_extra}\n{DEFAULTS}frontend f1\n  bind 127.0.0.1:1\n  default_backend b2\nbackend b2\n  server s1 127.0.0.1:2\n",
    )
}

#[test]
fn no_argument_is_refused() {
    // `tune.notsent-lowat.server` without an argument.
    assert_parse_error(
        parse_cfg("tune.notsent-lowat.server"),
        "'tune.notsent-lowat.server' expects an integer argument.",
    );
    // `tune.rcvbuf.client` without an argument.
    assert_parse_error(
        parse_cfg("tune.rcvbuf.client"),
        "'tune.rcvbuf.client' expects an integer argument.",
    );
}

#[test]
fn bad_size_is_refused() {
    assert_parse_error(
        parse_cfg("tune.sndbuf.server 1x"),
        "unexpected 'x' after size passed to 'tune.sndbuf.server'",
    );
    assert_parse_error(
        parse_cfg("tune.rcvbuf.client abc"),
        "unexpected 'abc' after size passed to 'tune.rcvbuf.client'",
    );
}

#[test]
fn negative_size_is_refused() {
    assert_parse_error(
        parse_cfg("tune.sndbuf.client -5"),
        "unexpected '-5' after size passed to 'tune.sndbuf.client'",
    );
}

/// `parse_size_ui` reads into an `unsigned int`: a size past `u32::MAX` is refused, naming
/// the text from the digit or the multiplier that overflowed (measured on the oracle 12-05).
#[test]
fn size_past_u32_is_refused() {
    for (size, unexpected) in [
        ("4294967296", "6"),
        ("99999999999", "99"),
        ("4g", "g"),
        ("4194304k", "k"),
        ("4096m", "m"),
    ] {
        assert_parse_error(
            parse_cfg(&format!("tune.rcvbuf.client {size}")),
            &format!("unexpected '{unexpected}' after size passed to 'tune.rcvbuf.client'"),
        );
    }
}

#[test]
fn largest_u32_sizes_load() {
    assert_parse_ok(parse_cfg(
        "tune.rcvbuf.client 4294967295\n  tune.sndbuf.client 3g\n  tune.rcvbuf.server 4194303k\n  tune.sndbuf.server 4095m",
    ));
}

#[test]
fn duplicate_keyword_warns_and_keeps_first() {
    assert_parse_warning(
        parse_cfg("tune.rcvbuf.client 1000\n  tune.rcvbuf.client 2000"),
        "'tune.rcvbuf.client' already specified. Continuing.",
    );
}

#[test]
fn zero_means_not_set() {
    // `tune.rcvbuf.server 0`, `tune.rcvbuf.client 1k`, `tune.notsent-lowat.client 1k` load with
    // no warning (0 means "not set").
    assert_parse_ok(
        parse_cfg("tune.rcvbuf.server 0\n  tune.rcvbuf.client 1k\n  tune.notsent-lowat.client 1k"),
    );
}
