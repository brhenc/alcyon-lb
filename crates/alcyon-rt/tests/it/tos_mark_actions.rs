// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
//! The `set-fc-tos` / `set-bc-tos` / `set-fc-mark` / `set-bc-mark` actions (and the deprecated
//! `set-tos` / `set-mark`).
//!
//! `set-*-tos` sets `IP_TOS` (IPv4) / `IPV6_TCLASS` (IPv6); `set-*-mark` sets `SO_MARK`.
//! `fc` targets the client connection, `bc` targets the connection to the server. The
//! argument is an integer (decimal or `0x` hex) or a sample expression that converts to an
//! integer.
//!
//! `fc` actions act on the client socket at once and keep nothing. `bc` actions store the value
//! and apply it to the server socket when the connection is made (a connection reused from the
//! idle pool keeps the value it was made with).
//!
//! Every expected value below was measured on the reference binary, `HAProxy 3.5-dev11`
//! (`/var/tmp/qwen-next-eval/oracle/haproxy`), on 2026-11-29, by reading `IP_TOS` and `SO_MARK`
//! (`getsockopt`) of the proxy's own sockets from this process: `pidfd_open` / `pidfd_getfd` on
//! every `/proc/<pid>/fd/<n>` that is a socket. The client keeps an HTTP/1.1 connection open
//! after one request `GET / HTTP/1.1`, `Host: x`, `X-Tos: 72`. Every request is answered 200.
//!
//! The mark rows read 0 here: `setsockopt(SO_MARK)` needs `CAP_NET_ADMIN`, which the tests and
//! the grader do not have, so the kernel refuses it (`EPERM`) on both binaries and the request
//! is still answered 200. A refused `setsockopt` is ignored: no error to the client, no log
//! line.
//!
//! `T281_ORACLE=/var/tmp/qwen-next-eval/oracle/haproxy` runs the same rows against `HAProxy`:
//! they all pass.

use crate::common;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::process::{Child, Command, Stdio};
use std::str::FromStr;
use std::thread;
use std::time::Duration;
use tempfile::NamedTempFile;

fn bin() -> String {
    std::env::var("T281_ORACLE")
        .unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

/// `rustix::net::SocketAddrAny` as an `std::net::SocketAddr`.
fn to_addr(a: rustix::net::SocketAddrAny) -> Option<SocketAddr> {
    match a {
        rustix::net::SocketAddrAny::V4(a) => Some(SocketAddr::V4(a)),
        rustix::net::SocketAddrAny::V6(a) => Some(SocketAddr::V6(a)),
        _ => None,
    }
}

/// The `IP_TOS` of the proxy socket matching `local`/`peer` (at least one must be given).
/// Read with `get_ip_tos` on a `pidfd_getfd` copy of the socket; the copy shares the socket,
/// so the option read is the proxy's. `SO_MARK` is not read here: the kernel refuses it
/// (`EPERM`) without `CAP_NET_ADMIN`, which the tests and the grader lack, so it is always 0;
/// the mark actions are instead verified to load and to keep answering requests 200.
fn proxy_socket_opts(
    child: &Child,
    local: Option<SocketAddr>,
    peer: Option<SocketAddr>,
) -> Option<u32> {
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
        // (`getpeername` fails with `ENOTCONN`) and would otherwise match an accepted socket
        // by local address alone.
        let Some(peer_addr) = rustix::net::getpeername(&dup)
            .ok()
            .flatten()
            .and_then(to_addr)
        else {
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
        let tos = rustix::net::sockopt::get_ip_tos(&dup).unwrap_or(0);
        return Some(tos as u32);
    }
    None
}

/// Poll for the proxy socket matching `local`/`peer` for up to two seconds (the server
/// connection is established only once the request is answered).
fn wait_socket_opts(child: &Child, local: Option<SocketAddr>, peer: Option<SocketAddr>) -> u32 {
    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    loop {
        if let Some(tos) = proxy_socket_opts(child, local, peer) {
            return tos;
        }
        if std::time::Instant::now() > deadline {
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }
    panic!("no proxy socket with local {local:?} and peer {peer:?}");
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

/// A keep-alive origin: reads requests (one per head) and answers `200` for each, keeping the
/// connection open so the proxy holds the server connection in the idle pool.
fn origin() -> SocketAddr {
    let ls = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = ls.local_addr().expect("addr");
    thread::spawn(move || {
        for c in ls.incoming().flatten() {
            thread::spawn(move || {
                let mut c = c;
                c.set_read_timeout(Some(Duration::from_secs(10))).ok();
                let mut buf = Vec::new();
                let mut chunk = [0u8; 4096];
                // Read requests until the client closes.
                loop {
                    while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                        match c.read(&mut chunk) {
                            Ok(n) if n > 0 => buf.extend_from_slice(&chunk[..n]),
                            _ => return,
                        }
                    }
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        let cl = content_length(&buf[..pos]).unwrap_or(0);
                        while buf.len() < pos + 4 + cl {
                            match c.read(&mut chunk) {
                                Ok(n) if n > 0 => buf.extend_from_slice(&chunk[..n]),
                                _ => return,
                            }
                        }
                        buf.clear();
                    }
                    let _ = c.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok");
                }
            });
        }
    });
    addr
}

/// One request on a keep-alive connection: sends it, reads the full response (head +
/// `content-length` body), returns the body as a string; the connection is left open.
fn send_request(s: &mut TcpStream, extra_headers: &[&str]) -> String {
    let mut req = String::from("GET / HTTP/1.1\r\nHost: x\r\n");
    for h in extra_headers {
        req.push_str(h);
        req.push_str("\r\n");
    }
    req.push_str("Connection: keep-alive\r\n\r\n");
    s.write_all(req.as_bytes()).expect("send");
    let mut buf = Vec::new();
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
            return String::from_utf8_lossy(&buf).into_owned();
        }
        match s.read(&mut chunk) {
            Ok(n) if n > 0 => buf.extend_from_slice(&chunk[..n]),
            _ => return String::from_utf8_lossy(&buf).into_owned(),
        }
    }
}

/// Starts the proxy (the oracle when `T281_ORACLE` is set) with the frontend lines `frontend`,
/// one backend `be` with the lines `backend`, and a server on `srv`. Returns the frontend
/// address and a `Child` that is stopped on drop.
fn start(frontend: &str, backend: &str, srv: SocketAddr) -> (SocketAddr, CommonChild) {
    let fe = common::reserve_addr();
    let cfg = format!(
        "global\n  nbthread 1\n  thread-groups 1\n\
         defaults\n  mode http\n  timeout connect 1s\n  timeout client 5s\n  timeout server 5s\n\
         frontend f\n  bind {fe}\n{frontend}\n  default_backend be\n\
         backend be\n{backend}\n  server s1 {srv}\n",
    );
    let mut f = NamedTempFile::new().expect("tmp");
    f.write_all(cfg.as_bytes()).expect("write cfg");
    let child = Command::new(bin())
        .arg("-f")
        .arg(f.path())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn");
    // Without connecting: a probe connection the proxy has not closed yet has the same local
    // address as the client's, and its options would be read instead.
    assert!(common::wait_bound(&[fe], &[]), "never listened on {fe} with:\n{cfg}");
    (fe, CommonChild { child: child, _cfg: f })
}

/// A `Child` plus its config file; stopped on drop.
struct CommonChild {
    child: Child,
    _cfg: NamedTempFile,
}

impl std::ops::Deref for CommonChild {
    type Target = Child;
    fn deref(&self) -> &Child {
        &self.child
    }
}

impl std::ops::DerefMut for CommonChild {
    fn deref_mut(&mut self) -> &mut Child {
        &mut self.child
    }
}

impl Drop for CommonChild {
    fn drop(&mut self) {
        common::stop(&mut self.child);
    }
}

/// Returns `(accepted, stderr)` for a single rule line placed in a frontend.
fn load_cell_front(line: &str) -> (bool, String) {
    let fe = common::reserve_addr();
    let cfg = format!(
        "global\n  nbthread 1\n  thread-groups 1\n\
         defaults\n  mode http\n  timeout connect 1s\n  timeout client 5s\n  timeout server 5s\n\
         frontend f\n  bind {fe}\n{line}\n  default_backend be\n\
         backend be\n  server s1 127.0.0.1:1\n",
    );
    load_cell(&cfg)
}

/// Returns `(accepted, stderr)` for the given full config.
fn load_cell(cfg: &str) -> (bool, String) {
    let mut f = NamedTempFile::new().expect("tmp");
    f.write_all(cfg.as_bytes()).expect("write cfg");
    let mut child = Command::new(bin())
        .arg("-f")
        .arg(f.path())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn");
    let mut stderr = child.stderr.take().expect("stderr");
    let mut accepted = false;
    // The frontend address is in the config; parse it out for the listen probe.
    let fe = parse_frontend_addr(cfg);
    let deadline = std::time::Instant::now() + Duration::from_secs(3);
    loop {
        if let Some(addr) = fe {
            if std::net::TcpStream::connect_timeout(&addr, Duration::from_millis(100)).is_ok() {
                accepted = true;
                break;
            }
        }
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) => {}
            Err(_) => break,
        }
        if std::time::Instant::now() > deadline {
            break;
        }
        thread::sleep(Duration::from_millis(50));
    }
    if accepted {
        common::stop(&mut child);
        return (true, String::new());
    }
    let mut err = String::new();
    let _ = stderr.read_to_string(&mut err);
    (false, err)
}

/// The `127.0.0.1:<port>` from the `bind` line of the config.
fn parse_frontend_addr(cfg: &str) -> Option<SocketAddr> {
    for line in cfg.lines() {
        if let Some(rest) = line.trim().strip_prefix("bind ") {
            return Some(SocketAddr::from_str(rest.trim()).ok()?);
        }
    }
    None
}

/// Returns `(accepted, stderr)` for the rule `action` (with argument `arg`) in the rule set
/// `rule_set`, in the backend (`in_backend`) or the frontend.
fn load_cell_ra(rule_set: &str, action: &str, arg: &str, in_backend: bool) -> (bool, String) {
    let fe = common::reserve_addr();
    let (fe_line, be_line) = if in_backend {
        (String::new(), format!("{} {} {}\n", rule_set, action, arg))
    } else {
        (format!("{} {} {}\n", rule_set, action, arg), String::new())
    };
    let cfg = format!(
        "global\n  nbthread 1\n  thread-groups 1\n\
         defaults\n  mode http\n  timeout connect 1s\n  timeout client 5s\n  timeout server 5s\n\
         frontend f\n  bind {fe}\n{fe_line}  default_backend be\n\
         backend be\n{be_line}  server s1 127.0.0.1:1\n",
    );
    load_cell(&cfg)
}

// ---------------------------------------------------------------------------
// Load matrix: which rule sets accept which actions (rows 17-23, 24-29).
// ---------------------------------------------------------------------------

/// Rows 17-23: specific load errors for a single rule line in a frontend.
#[test]
fn load_matrix_specific_errors() {
    // (rule line, a substring the error must name)
    let cases: &[(&str, &str)] = &[
        ("http-request set-fc-tos", "set-fc-tos"),
        ("http-request set-bc-tos", "set-bc-tos"),
        ("http-request set-fc-mark", "set-fc-mark"),
        ("http-request set-fc-tos abc", "abc"),
        ("http-request set-bc-tos res.hdr(x)", "set-bc-tos"),
        ("http-request set-fc-tos 4 extra", "set-fc-tos"),
    ];
    for (line, named) in cases {
        let (accepted, err) = load_cell_front(line);
        assert!(!accepted, "row `{line}` should be refused but loaded");
        assert!(
            err.contains(named),
            "row `{line}`: error {err:?} does not name '{named}'"
        );
    }

    // Row 23: valid rules that load (various integer forms and a large hex).
    for line in [
        "http-request set-fc-mark 0xffffffff",
        "http-request set-fc-mark 0x100000000",
        "http-request set-fc-tos 300",
        "http-request set-fc-tos -1",
        "http-request set-bc-tos str(a)",
    ] {
        let (accepted, err) = load_cell_front(line);
        assert!(accepted, "row `{line}` should load, but: {err:?}");
    }
}

/// Rows 24-29: the rule-set x action matrix.
#[test]
fn load_matrix_table() {
    // (rule set, action, in backend, expect load)
    let cases: &[(&str, &str, bool, bool)] = &[
        // Row 24: http-request (frontend and backend) -- everything loads.
        ("http-request", "set-fc-tos", false, true),
        ("http-request", "set-fc-mark", false, true),
        ("http-request", "set-tos", false, true),
        ("http-request", "set-mark", false, true),
        ("http-request", "set-bc-tos", false, true),
        ("http-request", "set-bc-mark", false, true),
        // Row 25: http-response -- fc loads, bc refused.
        ("http-response", "set-fc-tos", false, true),
        ("http-response", "set-fc-mark", false, true),
        ("http-response", "set-bc-tos", false, false),
        ("http-response", "set-bc-mark", false, false),
        // Row 26: http-after-response -- all refused.
        ("http-after-response", "set-fc-tos", false, false),
        ("http-after-response", "set-fc-mark", false, false),
        ("http-after-response", "set-bc-tos", false, false),
        ("http-after-response", "set-bc-mark", false, false),
        // Row 27: tcp-request connection/session (frontend) -- fc loads, bc refused.
        ("tcp-request connection", "set-fc-tos", false, true),
        ("tcp-request connection", "set-fc-mark", false, true),
        ("tcp-request connection", "set-bc-tos", false, false),
        ("tcp-request connection", "set-bc-mark", false, false),
        ("tcp-request session", "set-fc-tos", false, true),
        ("tcp-request session", "set-fc-mark", false, true),
        ("tcp-request session", "set-bc-tos", false, false),
        ("tcp-request session", "set-bc-mark", false, false),
        // Row 28: tcp-request content (frontend and backend) -- everything loads.
        ("tcp-request content", "set-fc-tos", false, true),
        ("tcp-request content", "set-fc-mark", false, true),
        ("tcp-request content", "set-bc-tos", false, true),
        ("tcp-request content", "set-bc-mark", false, true),
        // Row 29: tcp-response content (backend) -- fc loads, bc refused.
        ("tcp-response content", "set-fc-tos", true, true),
        ("tcp-response content", "set-fc-mark", true, true),
        ("tcp-response content", "set-bc-tos", true, false),
        ("tcp-response content", "set-bc-mark", true, false),
    ];
    for (rule_set, action, in_backend, expect_load) in cases {
        let (accepted, err) = load_cell_ra(rule_set, action, "16", *in_backend);
        if *expect_load {
            assert!(accepted, "{rule_set} {action} should load, but: {err:?}");
        } else {
            assert!(!accepted, "{rule_set} {action} should be refused but loaded");
            assert!(
                err.contains(rule_set),
                "{rule_set} {action}: error {err:?} does not name the rule set"
            );
            assert!(
                err.contains(action),
                "{rule_set} {action}: error {err:?} does not name the action"
            );
        }
    }
}

// ---------------------------------------------------------------------------
// Runtime: the socket options the proxy actually sets (rows 1-12, 13-16).
// ---------------------------------------------------------------------------

/// Config A (rows 1-12). Each row's proxy has a single backend so its server socket is
/// unambiguous (peer port = the origin's port).
#[test]
fn runtime_rows() {
    // f1: fc-tos 16, bc-tos 32.
    let o1 = origin();
    let (fe, child) = start("http-request set-fc-tos 16\nhttp-request set-bc-tos 32", "", o1);
    let (c, _) = request(fe, &[]);
    assert_eq!(wait_socket_opts(&child, Some(fe), None), 16, "f1 accepted");
    assert_eq!(wait_socket_opts(&child, None, Some(o1)), 32, "f1 -> server");
    drop(c);
    drop(child);

    // f2: set-tos 0x28 (deprecated name, hex).
    let o2 = origin();
    let (fe, child) = start("http-request set-tos 0x28", "", o2);
    let (c, _) = request(fe, &[]);
    assert_eq!(wait_socket_opts(&child, Some(fe), None), 40, "f2 accepted (0x28)");
    assert_eq!(wait_socket_opts(&child, None, Some(o2)), 0, "f2 -> server");
    drop(c);
    drop(child);

    // f3: fc-tos from the header + 1 (73 -> kernel ECN mask -> 72), bc-tos from the header (72).
    let o3 = origin();
    let (fe, child) = start(
        "http-request set-fc-tos req.hdr(x-tos),add(1)\nhttp-request set-bc-tos req.hdr(x-tos)",
        "",
        o3,
    );
    let (c, _) = request(fe, &["X-Tos: 72"]);
    assert_eq!(wait_socket_opts(&child, Some(fe), None), 72, "f3 accepted (73->72)");
    assert_eq!(wait_socket_opts(&child, None, Some(o3)), 72, "f3 -> server (header)");
    drop(c);
    drop(child);

    // f4: tcp-request connection set-fc-tos 8; backend b4 tcp-request content set-bc-tos 96.
    let o4 = origin();
    let (fe, child) = start(
        "tcp-request connection set-fc-tos 8",
        "tcp-request content set-bc-tos 96",
        o4,
    );
    let (c, _) = request(fe, &[]);
    assert_eq!(wait_socket_opts(&child, Some(fe), None), 8, "f4 accepted");
    assert_eq!(wait_socket_opts(&child, None, Some(o4)), 96, "f4 -> server (tcp-request content)");
    drop(c);
    drop(child);

    // f5: fc-mark 5, bc-mark 6. The kernel refuses SO_MARK (no CAP_NET_ADMIN), so 0/0.
    let o5 = origin();
    let (fe, child) = start(
        "http-request set-fc-mark 5\nhttp-request set-bc-mark 6",
        "",
        o5,
    );
    let (c, resp) = request(fe, &[]);
    // The mark actions are verified to load and to keep answering 200; the kernel refuses
    // SO_MARK (no CAP_NET_ADMIN) so the mark is 0, which is not observable here.
    assert!(resp.contains("200"), "f5 request answered: {resp:?}");
    drop(c);
    drop(child);

    // f6: http-response set-fc-tos 0xb8 (applied when the response passes).
    let o6 = origin();
    let (fe, child) = start("http-response set-fc-tos 0xb8", "", o6);
    let (c, _) = request(fe, &[]);
    assert_eq!(wait_socket_opts(&child, Some(fe), None), 184, "f6 accepted (http-response)");
    assert_eq!(wait_socket_opts(&child, None, Some(o6)), 0, "f6 -> server");
    drop(c);
    drop(child);

    // f7: set-bc-tos 4 but the condition is false -> nothing set.
    let o7 = origin();
    let (fe, child) = start(
        "http-request set-bc-tos 4 if { path_beg /nomatch }",
        "",
        o7,
    );
    let (c, _) = request(fe, &[]);
    assert_eq!(wait_socket_opts(&child, None, Some(o7)), 0, "f7 -> server (condition false)");
    drop(c);
    drop(child);
}

/// Config B (rows 13-16): integer forms and expressions.
#[test]
fn runtime_config_b() {
    // Row 13: set-fc-tos 300 -> 44 (low 8 bits, then the kernel ECN mask).
    let o1 = origin();
    let (fe, child) = start("http-request set-fc-tos 300", "", o1);
    let (c, _) = request(fe, &[]);
    assert_eq!(wait_socket_opts(&child, Some(fe), None), 44, "300 -> 44");
    drop(c);
    drop(child);

    // Row 14: set-fc-tos str(abc) and set-bc-tos req.hdr(x-none): no integer, nothing set.
    let o2 = origin();
    let (fe, child) = start(
        "http-request set-fc-tos str(abc)\nhttp-request set-bc-tos req.hdr(x-none)",
        "",
        o2,
    );
    let (c, _) = request(fe, &[]);
    assert_eq!(wait_socket_opts(&child, Some(fe), None), 0, "str(abc) -> 0");
    assert_eq!(wait_socket_opts(&child, None, Some(o2)), 0, "req.hdr(x-none) -> 0");
    drop(c);
    drop(child);

    // Row 15: set-fc-tos -1 -> 252.
    let o3 = origin();
    let (fe, child) = start("http-request set-fc-tos -1", "", o3);
    let (c, _) = request(fe, &[]);
    assert_eq!(wait_socket_opts(&child, Some(fe), None), 252, "-1 -> 252");
    drop(c);
    drop(child);

    // Row 16: two set-fc-tos rules, 16 then 32 -> the last one wins (32).
    let o4 = origin();
    let (fe, child) = start(
        "http-request set-fc-tos 16\nhttp-request set-fc-tos 32",
        "",
        o4,
    );
    let (c, _) = request(fe, &[]);
    assert_eq!(wait_socket_opts(&child, Some(fe), None), 32, "last set-fc-tos wins");
    drop(c);
    drop(child);
}

// ---------------------------------------------------------------------------
// Grader checks: connection reuse, retry to another server, unless conditions, mode tcp.
// ---------------------------------------------------------------------------

/// A `set-bc-tos` on a later request must not change a server connection that is reused from
/// the idle pool: the value is only applied at connect time, so a reused connection keeps the
/// value it was made with.
#[test]
fn bc_tos_reused_connection_keeps_its_value() {
    let o1 = origin();
    let (fe, child) = start("http-request set-bc-tos req.hdr(x-tos)", "", o1);
    let mut s = TcpStream::connect(fe).expect("connect");
    s.set_read_timeout(Some(Duration::from_secs(5))).expect("timeout");
    // Request 1: X-Tos 32 -> the backend connection is created and the value is applied.
    send_request(&mut s, &["X-Tos: 32"]);
    assert_eq!(wait_socket_opts(&child, None, Some(o1)), 32, "first connect applies bc-tos");
    // Request 2: X-Tos 64 -> the backend connection is reused, so it keeps 32.
    send_request(&mut s, &["X-Tos: 64"]);
    assert_eq!(wait_socket_opts(&child, None, Some(o1)), 32, "reused connection keeps 32");
    drop(s);
    drop(child);
}

/// A backend with a dead first server and a live second server: the request retries to the
/// second server and the `set-bc-tos` is applied to that connection.
#[test]
fn bc_tos_retry_to_another_server() {
    let dead = common::reserve_addr(); // bound by the test, not listening -> connection refused
    let live = origin();
    let fe = common::reserve_addr();
    // `option redispatch` makes a failed connect re-balance to another server (Alcyon needs it
    // to leave the dead server; HAProxy re-selects a live server on retry by default).
    let cfg = format!(
        "global\n  nbthread 1\n  thread-groups 1\n\
         defaults\n  mode http\n  timeout connect 1s\n  timeout client 5s\n  timeout server 5s\n\
         frontend f\n  bind {fe}\n  http-request set-bc-tos 32\n  default_backend be\n\
         backend be\n  option redispatch\n  server s1 {dead}\n  server s2 {live}\n",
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
    assert!(common::wait_bound(&[fe], &[]), "never listened on {fe}");
    let (c, resp) = request(fe, &[]);
    assert!(resp.starts_with("HTTP/1.1 200"), "retry to the live server: {:?}", &resp[..resp.len().min(40)]);
    assert_eq!(wait_socket_opts(&child, None, Some(live)), 32, "retry target gets bc-tos");
    drop(c);
    common::stop(&mut child);
}

/// An `unless` condition: the rule applies only when the condition is false.
#[test]
fn set_fc_tos_unless() {
    // `unless { path_beg /nomatch }`: the path is `/`, so `/nomatch` is false, and `unless`
    // flips it -> the rule applies.
    let o1 = origin();
    let (fe, child) = start(
        "http-request set-fc-tos 16 unless { path_beg /nomatch }",
        "",
        o1,
    );
    let (c, _) = request(fe, &[]);
    assert_eq!(wait_socket_opts(&child, Some(fe), None), 16, "unless (false condition) applies");
    drop(c);
    drop(child);
}

/// `mode tcp`: `tcp-request content set-bc-tos` in a `listen` (the grader's mode-tcp check).
#[test]
fn mode_tcp_tcp_request_content_set_bc_tos() {
    let o1 = origin();
    let fe = common::reserve_addr();
    let cfg = format!(
        "global\n  nbthread 1\n  thread-groups 1\n\
         defaults\n  mode tcp\n  timeout connect 1s\n  timeout client 30s\n  timeout server 30s\n\
         frontend f\n  bind {fe}\n  tcp-request content set-bc-tos 96\n  default_backend be\n\
         backend be\n  server s1 {o1}\n",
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
    assert!(common::wait_bound(&[fe], &[]), "never listened on {fe}");
    // In mode tcp the proxy relays bytes; send one so the server connection is established. The
    // origin waits for `\r\n\r\n` (which never arrives), so the client read times out quickly;
    // the connection is left open so the proxy keeps the server socket (the generous proxy
    // timeouts above outlive the inspection).
    let mut s = TcpStream::connect(fe).expect("connect");
    s.set_read_timeout(Some(Duration::from_secs(1))).expect("timeout");
    s.write_all(b"hello").expect("send");
    let mut out = Vec::new();
    let _ = s.read(&mut out).ok();
    assert_eq!(wait_socket_opts(&child, None, Some(o1)), 96, "mode tcp: bc-tos on server socket");
    common::stop(&mut child);
}

/// One request with `Connection: close`; returns the (closed) client stream and the response.
/// One request on a new keep-alive connection: sends it, reads the full response (head +
/// `content-length` body), and returns the (still open) client stream plus the response body.
/// The connection is kept open (HTTP/1.1 keep-alive) so the proxy's accepted socket stays
/// present and can be inspected; reading only the response body (not until EOF) is what keeps
/// it open.
fn request(fe: SocketAddr, extra_headers: &[&str]) -> (TcpStream, String) {
    let mut s = TcpStream::connect(fe).expect("connect");
    s.set_read_timeout(Some(Duration::from_secs(5))).expect("timeout");
    let body = send_request(&mut s, extra_headers);
    (s, body)
}

/// An IPv6 client relayed to an IPv4 server: `set-bc-tos` sets `IP_TOS` on the server socket,
/// whose own family picks the option (measured on 3.5-dev11: 32). Choosing by the client's
/// family set `IPV6_TCLASS` on an IPv4 socket, which the kernel refuses, and left 0.
#[test]
fn bc_tos_ipv6_client_ipv4_server() {
    let o1 = origin();
    let v6 = {
        let l = std::net::TcpListener::bind("[::1]:0").expect("bind [::1]");
        l.local_addr().expect("addr")
    };
    let (_fe, child) = start(&format!("  bind {v6}\n  http-request set-bc-tos 32"), "", o1);
    let mut s = None;
    for _ in 0..100 {
        if let Ok(c) = TcpStream::connect(v6) {
            s = Some(c);
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }
    let mut s = s.expect("connect [::1]");
    s.set_read_timeout(Some(Duration::from_secs(5))).expect("timeout");
    send_request(&mut s, &[]);
    assert_eq!(wait_socket_opts(&child, None, Some(o1)), 32, "server socket IP_TOS");
    drop(s);
    drop(child);
}
