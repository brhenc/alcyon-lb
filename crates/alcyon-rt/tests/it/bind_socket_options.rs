// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See
// LICENSE for the full text.
//!
//! The `bind` options `defer-accept`, `tfo`, `transparent` and `interface` (T281).
//!
//! HAProxy sets one socket option per keyword on the listening socket: `defer-accept`
//! sets `TCP_DEFER_ACCEPT` (1) before `listen()`, `tfo` sets `TCP_FASTOPEN` to the bind's
//! effective backlog before `listen()`, `transparent` sets `IP_TRANSPARENT` (falling back
//! to `IP_FREEBIND` when the kernel refuses it) and `interface <name>` sets
//! `SO_BINDTODEVICE` — `transparent` and `interface` are set before `bind()`.
//!
//! This test starts the proxy (the oracle when `T281_ORACLE` is set), then reads the
//! options of its listening sockets from this process: `pidfd_open` + `pidfd_getfd` give
//! a copy of each `/proc/<pid>/fd/<n>` socket, and the options are read with `getsockopt`
//! on the copy. The copy shares the socket, so the options read are the proxy's. Each
//! listening socket is picked by its local port and by having no peer. Alcyon opens one
//! listening socket per thread per `bind` (`SO_REUSEPORT`), so every one of them is
//! checked. One request is made through each bind to show it serves.

use crate::common;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::fd::AsFd;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::Duration;
use tempfile::NamedTempFile;

fn bin() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

fn to_addr(a: rustix::net::SocketAddrAny) -> Option<SocketAddr> {
    match a {
        rustix::net::SocketAddrAny::V4(a) => Some(SocketAddr::V4(a)),
        rustix::net::SocketAddrAny::V6(a) => Some(SocketAddr::V6(a)),
        _ => None,
    }
}

/// The options of one listening socket, as read from the proxy.
#[derive(Debug)]
struct SocketOpts {
    defer_accept: i32,
    tfo: i32,
    transparent: i32,
    freebind: i32,
    bindtodevice: String,
}

/// Result of inspecting all listening sockets on `port` in `child`, plus diagnostic info
/// for any skipped fds and child state if none are found.
struct InspectResult {
    opts: Vec<SocketOpts>,
    seen_ports: Vec<u16>,
    skipped: Vec<String>,
}

/// All listening sockets (one per thread, `SO_REUSEPORT`) on `port`, their options.
fn listening_socket_opts(child: &Child, port: u16) -> InspectResult {
    let mut skipped = Vec::new();
    let mut seen_ports = Vec::new();
    let pid = child.id() as i32;
    let pidfd = match rustix::process::pidfd_open(
        rustix::process::Pid::from_raw(pid).expect("pid"),
        rustix::process::PidfdFlags::empty(),
    ) {
        Ok(fd) => fd,
        Err(e) => {
            skipped.push(format!("pidfd_open({pid}): {e}"));
            return InspectResult { opts: Vec::new(), seen_ports, skipped };
        }
    };
    let dir = format!("/proc/{}/fd", child.id());
    let entries = match std::fs::read_dir(&dir) {
        Ok(e) => e,
        Err(e) => {
            skipped.push(format!("read_dir({dir}): {e}"));
            return InspectResult { opts: Vec::new(), seen_ports, skipped };
        }
    };
    let mut opts = Vec::new();
    for entry in entries {
        let entry = match entry {
            Ok(e) => e,
            Err(e) => {
                skipped.push(format!("read_dir entry: {e}"));
                continue;
            }
        };
        let name = entry.file_name().to_string_lossy().to_string();
        let rawfd: i32 = match name.parse() {
            Ok(n) => n,
            Err(_) => continue,
        };
        let link = match std::fs::read_link(format!("{dir}/{name}")) {
            Ok(l) => l,
            Err(e) => {
                skipped.push(format!("fd {rawfd} read_link: {e}"));
                continue;
            }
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
            Err(e) => {
                skipped.push(format!("fd {rawfd} pidfd_getfd: {e}"));
                continue;
            }
        };
        // The listening socket has no peer (`getpeername` fails with `ENOTCONN`).
        if rustix::net::getpeername(&dup).is_ok() {
            continue;
        }
        let addr = match rustix::net::getsockname(&dup) {
            Ok(a) => a,
            Err(e) => {
                skipped.push(format!("fd {rawfd} getsockname: {e}"));
                continue;
            }
        };
        let Some(local_addr) = to_addr(addr) else {
            continue;
        };
        if !seen_ports.contains(&local_addr.port()) {
            seen_ports.push(local_addr.port());
        }
        if local_addr.port() != port {
            continue;
        }
        let raw = dup.as_fd();
        let transparent = if local_addr.is_ipv4() {
            alcyon_mmsg::get_ip_transparent(raw).unwrap_or(0)
        } else {
            alcyon_mmsg::get_ipv6_transparent(raw).unwrap_or(0)
        };
        let freebind = if local_addr.is_ipv4() {
            rustix::net::sockopt::get_ip_freebind(&dup).unwrap_or(false) as i32
        } else {
            rustix::net::sockopt::get_ipv6_freebind(&dup).unwrap_or(false) as i32
        };
        opts.push(SocketOpts {
            defer_accept: alcyon_mmsg::get_tcp_defer_accept(raw).unwrap_or(0),
            tfo: alcyon_mmsg::get_tcp_fastopen(raw).unwrap_or(0),
            transparent,
            freebind,
            bindtodevice: alcyon_mmsg::get_bindtodevice(raw).unwrap_or_default(),
        });
    }
    seen_ports.sort_unstable();
    InspectResult { opts, seen_ports, skipped }
}

/// A started proxy with the given configuration, keeping its temp files alive.
struct Proxy {
    child: Child,
    _config: NamedTempFile,
    _stderr: NamedTempFile,
    sock: Option<PathBuf>,
}

impl Proxy {
    /// Start the proxy with `config`; keep the child, the config file and the stderr
    /// file (the proxy writes its startup diagnostics there) alive.
    fn start(config: &str) -> Self {
        Self::start_with_socket(config, None)
    }

    /// As [`Self::start`], but with a `stats socket` at `sock` (for the disable/enable test).
    /// The config must contain `stats socket __STATS_SOCKET__ level admin` in the global
    /// section; the placeholder is replaced by `sock`.
    fn start_with_socket(config: &str, sock: Option<PathBuf>) -> Self {
        let config = match &sock {
            Some(s) => config.replace("__STATS_SOCKET__", s.to_str().expect("socket path is UTF-8")),
            None => config.to_string(),
        };
        let mut cfg = NamedTempFile::new().expect("tempfile");
        cfg.write_all(config.as_bytes()).expect("write config");
        let stderr = NamedTempFile::new().expect("tempfile");
        // Open a write handle to the stderr file and move it into the child; the
        // `NamedTempFile` keeps the path (and the file) alive.
        let stderr_file = std::fs::File::options()
            .write(true)
            .append(true)
            .open(stderr.path())
            .expect("open stderr");
        let bin_path = bin();
        let mut cmd = Command::new(bin_path);
        cmd.arg("-f")
            .arg(cfg.path())
            .stdin(Stdio::null())
            .stderr(Stdio::from(stderr_file))
            .stdout(Stdio::null());
        let child = cmd.spawn().expect("spawn");
        Self {
            child,
            _config: cfg,
            _stderr: stderr,
            sock: sock,
        }
    }

    /// Send one command to the stats socket and return the reply.
    fn cli(&self, cmd: &str) -> String {
        use std::io::{Read, Write};
        use std::os::unix::net::UnixStream;
        let sock = &self.sock.as_ref().expect("no stats socket");
        let mut s = UnixStream::connect(sock).expect("connect to the stats socket");
        s.set_read_timeout(Some(Duration::from_secs(3))).expect("timeout");
        s.write_all(format!("{cmd}\n").as_bytes()).expect("send");
        let mut out = String::new();
        let _ = s.read_to_string(&mut out);
        out
    }

    fn stderr(&self) -> String {
        std::fs::read_to_string(self._stderr.path()).unwrap_or_default()
    }

    fn stop(&mut self) {
        common::stop(&mut self.child);
    }
}

impl Drop for Proxy {
    fn drop(&mut self) {
        self.stop();
    }
}

/// A small origin that answers `200 OK` for any request on `port`.
struct Origin {
    port: u16,
    _child: std::thread::JoinHandle<()>,
}

fn origin() -> Origin {
    let addr = common::reserve_addr();
    let port = addr.port();
    let listener = TcpListener::bind(addr).expect("bind origin");
    let child = std::thread::Builder::new()
        .spawn(move || {
            for stream in listener.incoming() {
                if let Ok(mut stream) = stream {
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                    let mut buf = [0u8; 4096];
                    let _ = stream.read(&mut buf);
                    let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
                }
            }
        })
        .expect("spawn origin thread");
    Origin { port, _child: child }
}

/// A single HTTP request to `fe`; returns the response body (the connection stays open).
fn request(fe: SocketAddr) -> String {
    let mut stream = TcpStream::connect(fe).expect("connect");
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream
        .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    let mut buf = Vec::new();
    let _ = stream.read_to_end(&mut buf);
    String::from_utf8(buf).unwrap_or_default()
}

/// Assert every listening socket on `port` carries the expected options.
fn assert_opts(
    proxy: &mut Proxy,
    port: u16,
    defer_accept: i32,
    tfo: i32,
    transparent: i32,
    freebind: i32,
    bindtodevice: &str,
) {
    let res = listening_socket_opts(&proxy.child, port);
    if res.opts.is_empty() {
        let alive = match proxy.child.try_wait() {
            Ok(None) => "alive".to_string(),
            Ok(Some(st)) => format!("exited({st})"),
            Err(e) => format!("try_wait err({e})"),
        };
        panic!(
            "no listening socket on port {port} (child={alive}, seen_ports={:?}, skipped={:?}, stderr={:?})",
            res.seen_ports,
            res.skipped,
            proxy.stderr()
        );
    }
    for o in &res.opts {
        assert_eq!(o.defer_accept, defer_accept, "port {port} TCP_DEFER_ACCEPT");
        assert_eq!(o.tfo, tfo, "port {port} TCP_FASTOPEN");
        assert_eq!(o.transparent, transparent, "port {port} IP_TRANSPARENT");
        assert_eq!(o.freebind, freebind, "port {port} IP_FREEBIND");
        assert_eq!(o.bindtodevice, bindtodevice, "port {port} SO_BINDTODEVICE");
    }
}

#[test]
fn bind_socket_options() {
    let origin_port = origin().port;
    let p1 = common::reserve_port();
    let p2 = common::reserve_port();
    let p3 = common::reserve_port();
    let p4 = common::reserve_port();
    let p5 = common::reserve_port();
    let p6 = common::reserve_port();
    let p7 = common::reserve_port();
    let p8 = common::reserve_port();
    let p9 = common::reserve_port();

    let config = format!(
        "\
global
    thread-groups 1

defaults
    mode http
    timeout connect 1s
    timeout client 5s
    timeout server 5s

frontend f1
    bind 127.0.0.1:{p1} defer-accept
    bind 127.0.0.1:{p2} tfo
    bind 127.0.0.1:{p3}
    bind 127.0.0.1:{p4} interface lo
    bind 127.0.0.1:{p5} tfo backlog 100
    bind 127.0.0.1:{p6} transparent
    bind 127.0.0.1:{p7} defer-accept tfo interface lo
    default_backend b
frontend f2
    bind 127.0.0.1:{p8} tfo
    backlog 50
    default_backend b
listen l3
    mode tcp
    bind 127.0.0.1:{p9} defer-accept
    server s1 127.0.0.1:{origin_port}
backend b
    server s1 127.0.0.1:{origin_port}
"
    );
    let mut proxy = Proxy::start(&config);
    for p in [p1, p2, p3, p4, p5, p6, p7, p8, p9] {
        assert!(
            common::wait_listening(format!("127.0.0.1:{p}").parse().unwrap()),
            "never listened on 127.0.0.1:{p} with:\n{config}"
        );
    }

    // Table of expected options, as measured on the oracle (an ordinary user).
    assert_opts(&mut proxy, p1, 1, 0, 0, 0, "");
    assert_opts(&mut proxy, p2, 0, 4096, 0, 0, "");
    assert_opts(&mut proxy, p3, 0, 0, 0, 0, "");
    assert_opts(&mut proxy, p4, 0, 0, 0, 0, "lo");
    assert_opts(&mut proxy, p5, 0, 100, 0, 0, "");
    assert_opts(&mut proxy, p6, 0, 0, 0, 1, "");
    assert_opts(&mut proxy, p7, 1, 4096, 0, 0, "lo");
    assert_opts(&mut proxy, p8, 0, 50, 0, 0, "");
    assert_opts(&mut proxy, p9, 1, 0, 0, 0, "");

    // Every bind serves: one request through each, expecting a 200.
    for p in [p1, p2, p3, p4, p5, p6, p7, p8, p9] {
        let resp = request(format!("127.0.0.1:{p}").parse().unwrap());
        assert!(resp.contains("200"), "no 200 on port {p}: {resp}");
    }

    proxy.stop();
}

/// Run `bin() -c -f <path>`; returns (exit code, combined stdout+stderr).
fn check_config(config: &str) -> (Option<i32>, String) {
    let mut path = NamedTempFile::new().expect("tempfile");
    path.write_all(config.as_bytes()).expect("write config");
    let out = Command::new(bin())
        .arg("-c")
        .arg("-f")
        .arg(path.path())
        .output()
        .expect("run alcyon -c");
    (
        out.status.code(),
        format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr)),
    )
}

#[test]
fn bind_refused_keywords() {
    // Row 11: `interface` without a name is refused.
    let (code, out) = check_config(
        "global\n thread-groups 1\ndefaults\n mode http\n timeout client 5s\n timeout server 5s\n timeout connect 5s\n\
         frontend f\n bind 127.0.0.1:1 interface\n default_backend b\nbackend b\n server s1 127.0.0.1:1\n",
    );
    assert!(code.is_some_and(|c| c != 0), "interface without a name was accepted: {out}");

    // Row 12: an unknown keyword is refused.
    let (code, out) = check_config(
        "global\n thread-groups 1\ndefaults\n mode http\n timeout client 5s\n timeout server 5s\n timeout connect 5s\n\
         frontend f\n bind 127.0.0.1:1 defer-accept x\n default_backend b\nbackend b\n server s1 127.0.0.1:1\n",
    );
    assert!(code.is_some_and(|c| c != 0), "unknown keyword x was accepted: {out}");

    // Row 13: each keyword loads without a warning.
    for kw in ["defer-accept", "tfo", "transparent", "interface lo"] {
        let (code, out) = check_config(
            &format!(
                "global\n thread-groups 1\ndefaults\n mode http\n timeout client 5s\n timeout server 5s\n timeout connect 5s\n\
                 frontend f\n bind 127.0.0.1:1 {kw}\n default_backend b\nbackend b\n server s1 127.0.0.1:1\n"
            ),
        );
        assert!(code == Some(0), "{kw}: refused: {out}");
    }
}

#[test]
fn bind_interface_missing_device() {
    let origin_port = origin().port;
    let p = common::reserve_port();
    let p2 = common::reserve_port();
    let config = format!(
        "\
global
    thread-groups 1
defaults
    mode http
    timeout connect 1s
    timeout client 5s
    timeout server 5s
frontend f
    bind 127.0.0.1:{p} interface nosuch0
    bind 127.0.0.1:{p2}
    default_backend b
backend b
    server s1 127.0.0.1:{origin_port}
"
    );
    let mut proxy = Proxy::start(&config);
    // The process starts and serves on the other bind.
    assert!(
        common::wait_listening(format!("127.0.0.1:{p2}").parse().unwrap()),
        "proxy did not start"
    );
    // The warning about the missing device is emitted.
    assert!(
        proxy.stderr().contains("cannot bind receiver to device 'nosuch0'"),
        "missing warning; stderr was:\n{}",
        proxy.stderr()
    );
    proxy.stop();
}

/// IPv6 `transparent` and `tfo`: the socket must carry the same options as the oracle. As an
/// ordinary user `IPV6_TRANSPARENT` is refused, so `transparent` reads 0; the `IP_FREEBIND`
/// fallback (set at the `IPPROTO_IP` level, the same fallback `sock_inet6_make_foreign` uses)
/// succeeds on this kernel's IPv6 socket, so `freebind` reads 1; `tfo` still carries the
/// backlog.
#[test]
fn bind_socket_options_ipv6() {
    let origin_port = origin().port;
    let p = common::reserve_port();
    let config = format!(
        "\
global
    thread-groups 1
defaults
    mode http
    timeout connect 1s
    timeout client 5s
    timeout server 5s
frontend f
    bind [::1]:{p} transparent tfo
    default_backend b
backend b
    server s1 127.0.0.1:{origin_port}
"
    );
    let mut proxy = Proxy::start(&config);
    assert!(
        common::wait_listening(format!("[::1]:{p}").parse().unwrap()),
        "never listened on [::1]:{p} with:\n{config}"
    );
    assert_opts(&mut proxy, p, 0, 4096, 0, 1, "");
    let resp = request(format!("[::1]:{p}").parse().unwrap());
    assert!(resp.contains("200"), "no 200 on IPv6 bind: {resp}");
    proxy.stop();
}

/// Reserve two adjacent ports, for a `bind` port range. `reserve_port` hands out ports from a
/// shared counter, so parallel tests can interleave; keep reserving until a consecutive pair is
/// free (the pool is large, so this converges quickly). The unpaired locks are harmless.
fn adjacent_ports() -> (u16, u16) {
    for _ in 0..1000 {
        let lo = common::reserve_port();
        let hi = common::reserve_port();
        if hi == lo + 1 {
            return (lo, hi);
        }
    }
    panic!("could not reserve two adjacent ports");
}

/// Port ranges and address lists: every socket created by a single `bind` line carries the
/// options, because `bind_tuned` runs per address and per port (`parse_bind` clones the socket
/// tuning for each element).
#[test]
fn bind_socket_options_multi() {
    let origin_port = origin().port;
    let p1 = common::reserve_port();
    let p2 = common::reserve_port();
    let (p3, p4) = adjacent_ports();
    let config = format!(
        "\
global
    thread-groups 1
defaults
    mode http
    timeout connect 1s
    timeout client 5s
    timeout server 5s
frontend f
    bind 127.0.0.1:{p1},[::1]:{p2} tfo
    bind 127.0.0.1:{p3}-{p4} transparent
    default_backend b
backend b
    server s1 127.0.0.1:{origin_port}
"
    );
    let mut proxy = Proxy::start(&config);
    for addr in [
        format!("127.0.0.1:{p1}"),
        format!("[::1]:{p2}"),
        format!("127.0.0.1:{p3}"),
        format!("127.0.0.1:{p4}"),
    ] {
        assert!(
            common::wait_listening(addr.parse().unwrap()),
            "never listened on {addr} with:\n{config}"
        );
    }
    // Address list: both the IPv4 and the IPv6 socket carry `tfo` (backlog); no transparent.
    assert_opts(&mut proxy, p1, 0, 4096, 0, 0, "");
    assert_opts(&mut proxy, p2, 0, 4096, 0, 0, "");
    // Port range: every port in the range carries `transparent` (=> freebind as non-root).
    assert_opts(&mut proxy, p3, 0, 0, 0, 1, "");
    assert_opts(&mut proxy, p4, 0, 0, 0, 1, "");
    let resp = request(format!("127.0.0.1:{p1}").parse().unwrap());
    assert!(resp.contains("200"), "no 200: {resp}");
    proxy.stop();
}

#[test]
fn bind_socket_options_survive_disable_enable() {
    let origin_port = origin().port;
    let p1 = common::reserve_port();
    // A fresh name in a private directory: Alcyon refuses to replace a non-socket at a
    // UNIX bind path, `stats socket` included (docs/differences.md), so not a temp file.
    let sock_dir = tempfile::tempdir().expect("tempdir");
    let socket_path = sock_dir.path().join("stats.sock");
    let config = format!(
        "\
global
    thread-groups 1
    stats socket __STATS_SOCKET__ level admin
defaults
    mode http
    timeout connect 1s
    timeout client 5s
    timeout server 5s
frontend f
    bind 127.0.0.1:{p1} tfo
    default_backend b
backend b
    server s1 127.0.0.1:{origin_port}
"
    );
    let mut proxy = Proxy::start_with_socket(&config, Some(socket_path));
    assert!(
        common::wait_listening(format!("127.0.0.1:{p1}").parse().unwrap()),
        "never listened on 127.0.0.1:{p1} with:\n{config}"
    );
    // Baseline: `tfo` with the default backlog.
    assert_opts(&mut proxy, p1, 0, 4096, 0, 0, "");

    // `disable frontend f` pauses the listener; confirm it reports PAUSED.
    let _ = proxy.cli("disable frontend f");
    let stat = proxy.cli("show stat");
    assert!(
        stat.contains("PAUSED"),
        "frontend not paused after 'disable frontend f'; show stat:\n{stat}"
    );

    // `enable frontend f` resumes the same listener (the socket is not rebound), so its
    // options must be unchanged.
    let _ = proxy.cli("enable frontend f");
    let stat = proxy.cli("show stat");
    assert!(
        !stat.contains("PAUSED"),
        "frontend still paused after 'enable frontend f'; show stat:\n{stat}"
    );
    assert_opts(&mut proxy, p1, 0, 4096, 0, 0, "");
    let resp = request(format!("127.0.0.1:{p1}").parse().unwrap());
    assert!(resp.contains("200"), "no 200 after enable: {resp}");
    proxy.stop();
}

#[test]
fn bind_tfo_backlog_inherited_from_defaults() {
    let origin_port = origin().port;
    let p1 = common::reserve_port();
    let config = format!(
        "\
global
    thread-groups 1
defaults
    mode http
    timeout connect 1s
    timeout client 5s
    timeout server 5s
    backlog 500
frontend f1
    bind 127.0.0.1:{p1} tfo
    default_backend b
backend b
    server s1 127.0.0.1:{origin_port}
"
    );
    let mut proxy = Proxy::start(&config);
    assert!(
        common::wait_listening(format!("127.0.0.1:{p1}").parse().unwrap()),
        "never listened on 127.0.0.1:{p1} with:\n{config}"
    );
    // `tfo` uses the effective backlog; with no bind-level backlog it is inherited from
    // `defaults` (`backlog 500`), so `TCP_FASTOPEN` is 500.
    assert_opts(&mut proxy, p1, 0, 500, 0, 0, "");
    let resp = request(format!("127.0.0.1:{p1}").parse().unwrap());
    assert!(resp.contains("200"), "no 200: {resp}");
    proxy.stop();
}