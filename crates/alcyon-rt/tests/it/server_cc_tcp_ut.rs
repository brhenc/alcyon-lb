// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! The server keywords `cc <algo>` and `tcp-ut <delay>`.
//!
//! `HAProxy` sets `TCP_CONGESTION` to the algorithm and `TCP_USER_TIMEOUT` to the delay on the
//! socket the proxy opens to that server, before the `connect` (`src/proto_tcp.c`). Without the
//! keyword the socket keeps the host defaults; a refused algorithm (`setsockopt` fails) is
//! ignored and the connection is still made with the host default, with no line logged per
//! connection.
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

/// The server's `cc`/`tcp-ut` on a proxy socket, picked by its local address and/or peer address
/// (at least one must be given). Read with `getsockopt` on a `pidfd_getfd` copy of the socket;
/// the copy shares the socket, so the options read are the proxy's.
fn proxy_socket_cc_tcp_ut(
    child: &Child,
    local: Option<SocketAddr>,
    peer: Option<SocketAddr>,
) -> Option<(String, u32)> {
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
        let Some(addr) = rustix::net::getsockname(&dup).ok() else {
            continue;
        };
        let Some(local_addr) = to_addr(addr) else {
            continue;
        };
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
            rustix::net::sockopt::get_tcp_congestion(&dup).unwrap_or_default(),
            rustix::net::sockopt::get_tcp_user_timeout(&dup).unwrap_or(0),
        ));
    }
    None
}

/// Poll for the proxy socket matching `local`/`peer` for up to two seconds (the server
/// connection is established only once the request is answered).
fn wait_socket_cc_tcp_ut(
    child: &Child,
    local: Option<SocketAddr>,
    peer: Option<SocketAddr>,
) -> (String, u32) {
    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    loop {
        if let Some(opts) = proxy_socket_cc_tcp_ut(child, local, peer) {
            return opts;
        }
        if std::time::Instant::now() > deadline {
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }
    panic!("no proxy socket with local {local:?} and peer {peer:?}");
}

/// The host's default `cc`/`tcp-ut`, read on a fresh TCP socket (no `setsockopt`): the values a
/// proxy socket keeps when the keyword is not given, or when a refused algorithm is ignored.
fn host_defaults() -> (String, u32) {
    let fd = rustix::net::socket(
        rustix::net::AddressFamily::INET,
        rustix::net::SocketType::STREAM,
        None,
    )
    .expect("socket");
    let cc = rustix::net::sockopt::get_tcp_congestion(&fd).unwrap_or_default();
    let tcp_ut = rustix::net::sockopt::get_tcp_user_timeout(&fd).unwrap_or(0);
    drop(fd);
    (cc, tcp_ut)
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
                // Keep the server connection open until the proxy closes it (EOF), so it stays
                // in the idle pool while the test inspects it and the soft stop is not held up.
                while matches!(c.read(&mut chunk), Ok(n) if n > 0) {}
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

/// Starts the binary on `cfg`, waits for `first` to be listening, and returns the child.
fn start(child_cfg: &str, first: SocketAddr) -> Child {
    let mut f = NamedTempFile::new().expect("tmp");
    f.write_all(child_cfg.as_bytes()).expect("write cfg");
    let mut child = Command::new(bin())
        .arg("-f")
        .arg(f.path())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn");
    assert!(common::wait_listening(first), "never listened on {first} with:\n{child_cfg}");
    child
}

#[test]
fn cc_and_tcp_ut_on_server_connections() {
    let (h_cc, h_tcp_ut) = host_defaults();
    // Config A: `nbthread 1`; three backends.
    let o1 = origin();
    let o2 = origin();
    let o3 = origin();
    let f1 = common::reserve_addr();
    let f2 = common::reserve_addr();
    let f3 = common::reserve_addr();
    let cfg = format!(
        "global\n  thread-groups 1\ndefaults\n  mode http\n  timeout connect 1s\n  timeout client 30s\n  timeout server 30s\n\
         frontend f1\n  bind {f1}\n  default_backend b1\n\
         frontend f2\n  bind {f2}\n  default_backend b2\n\
         frontend f3\n  bind {f3}\n  default_backend b3\n\
         backend b1\n  server s1 {o1} cc reno tcp-ut 7s\n\
         backend b2\n  server s1 {o2}\n\
         backend b3\n  server s1 {o3} tcp-ut 1500ms\n",
    );
    let mut child = start(&cfg, f1);

    // Hold the client connections open so the server connections stay in the idle pool.
    let c1 = request(f1);
    let c2 = request(f2);
    let c3 = request(f3);

    // `cc reno tcp-ut 7s` on the socket to the server.
    assert_eq!(
        wait_socket_cc_tcp_ut(&child, None, Some(o1)),
        ("reno".into(), 7000),
        "b1 server"
    );
    // No keyword: the server socket keeps the host defaults.
    assert_eq!(
        wait_socket_cc_tcp_ut(&child, None, Some(o2)),
        (h_cc.clone(), h_tcp_ut),
        "b2 server"
    );
    // Only `tcp-ut 1500ms`: the server socket keeps the host default algorithm, sets the
    // user timeout.
    assert_eq!(
        wait_socket_cc_tcp_ut(&child, None, Some(o3)),
        (h_cc.clone(), 1500),
        "b3 server"
    );
    // The accepted sockets keep the host defaults (the server keywords do not touch the
    // client side).
    assert_eq!(
        wait_socket_cc_tcp_ut(&child, Some(f1), None),
        (h_cc.clone(), h_tcp_ut),
        "f1 accepted"
    );
    assert_eq!(
        wait_socket_cc_tcp_ut(&child, Some(f2), None),
        (h_cc.clone(), h_tcp_ut),
        "f2 accepted"
    );
    assert_eq!(
        wait_socket_cc_tcp_ut(&child, Some(f3), None),
        (h_cc.clone(), h_tcp_ut),
        "f3 accepted"
    );

    // Close the clients before the soft stop (`let _ =` would keep them open).
    drop((c1, c2, c3));
    common::stop(&mut child);
}

#[test]
fn cc_and_tcp_ut_default_server_override() {
    let (h_cc, h_tcp_ut) = host_defaults();
    // Config B: `default-server` overrides, an algorithm the host does not allow, `mode tcp`.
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
         frontend f1\n  bind {f1}\n  default_backend b1\n\
         frontend f2\n  bind {f2}\n  default_backend b2\n\
         frontend f3\n  bind {f3}\n  default_backend b3\n\
         listen l4\n  mode tcp\n  bind {f4}\n  server s1 {o4} cc reno tcp-ut 2s\n\
         backend b1\n  default-server cc reno tcp-ut 3s\n  server s1 {o1}\n\
         backend b2\n  default-server cc reno tcp-ut 3s\n  server s1 {o2} cc cubic tcp-ut 0\n\
         backend b3\n  server s1 {o3} cc bbr tcp-ut 1\n",
    );
    let mut child = start(&cfg, f1);

    // Hold the client connections open so the server connections stay in the idle pool.
    let c1 = request(f1);
    let c2 = request(f2);
    let c3 = request(f3);

    // `default-server cc reno tcp-ut 3s` with a plain server: `cc` is inherited, but `tcp-ut`
    // on `default-server` is accepted and dropped (it has no address), so the user timeout
    // stays at the host default (0). This is the oracle's behaviour, not a typo.
    assert_eq!(
        wait_socket_cc_tcp_ut(&child, None, Some(o1)),
        ("reno".into(), h_tcp_ut),
        "b1 server (default-server cc reno tcp-ut 3s)"
    );
    // The server's own `cc cubic tcp-ut 0` wins over the `default-server` `cc reno tcp-ut 3s`.
    assert_eq!(
        wait_socket_cc_tcp_ut(&child, None, Some(o2)),
        ("cubic".into(), 0),
        "b2 server (server cc cubic tcp-ut 0)"
    );
    // `cc bbr` is refused by the kernel and ignored: the socket keeps the host default
    // algorithm, `tcp-ut 1` is set, and the connection is still made.
    assert_eq!(
        wait_socket_cc_tcp_ut(&child, None, Some(o3)),
        (h_cc.clone(), 1),
        "b3 server (server cc bbr tcp-ut 1)"
    );

    // `mode tcp` on `l4`: the server connection carries the `server`'s `cc`/`tcp-ut`.
    let mut s = TcpStream::connect(f4).expect("connect");
    s.set_read_timeout(Some(Duration::from_secs(1))).expect("timeout");
    s.write_all(b"hello").expect("send");
    let mut out = Vec::new();
    let _ = s.read(&mut out).ok();
    assert_eq!(
        wait_socket_cc_tcp_ut(&child, None, Some(o4)),
        ("reno".into(), 2000),
        "l4 (mode tcp) -> l4 server"
    );

    // Close every client before the soft stop (`let _ =` would keep them open).
    drop(s);
    drop((c1, c2, c3));
    common::stop(&mut child);
}

/// A server marked `check` whose health-check connection is made with the same
/// `cc`/`tcp-ut` as the request connections (HAProxy's `tcpcheck_eval_connect` calls
/// `tcp_connect_server`, which sets the same `TCP_CONGESTION`/`TCP_USER_TIMEOUT`). No
/// frontend sends request traffic to `b1`, so the only connection to `{o1}` is the
/// health-check socket. `tcp-check expect` (with no matching data, since the origin never
/// sends) keeps each check connection open for the connect timeout, so it is catchable.
#[test]
fn health_check_connections_get_cc_and_tcp_ut() {
    let o1 = origin();
    let f1 = common::reserve_addr();
    let cfg = format!(
        "global\n  thread-groups 1\ndefaults\n  mode http\n  timeout connect 5s\n  timeout client 30s\n  timeout server 30s\n\
         option tcp-check\n  tcp-check expect string never-happens\n\
         frontend f1\n  bind {f1}\n  default_backend b1\n\
         backend b1\n  server s1 {o1} check inter 300ms rise 1 fall 1 cc reno tcp-ut 7s\n",
    );
    let mut child = start(&cfg, f1);
    let (cc, ut) = wait_socket_cc_tcp_ut(&child, None, Some(o1));
    assert_eq!(
        (cc, ut),
        ("reno".into(), 7000),
        "health-check connection -> server"
    );
    common::stop(&mut child);
}
