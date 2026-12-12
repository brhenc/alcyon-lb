// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
//! The `source` keyword: the local address (and optionally port) of the connections the proxy
//! opens to its servers. In a `defaults`, `backend` or `listen` section it applies to every
//! server of the proxy; on a `server` line it overrides the proxy's, and it may give a port
//! range the server's connections take their source ports from.
//!
//! The reference is `HAProxy` 3.5-dev11; every expected value below was measured on it
//! (`/var/tmp/qwen-next-eval/oracle/haproxy`, 2026-11-29). Set
//! `T281_ORACLE=/path/to/haproxy` to run these against `HAProxy`: it passes all.

use crate::common;

use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;
use tempfile::NamedTempFile;

fn bin() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

/// What the server saw: the peer address of each accepted connection, in order.
#[derive(Default)]
struct Seen {
    peers: Vec<SocketAddr>,
}

/// The server behind the proxy: it records the peer address of each connection and answers
/// the request with that address, closing after.
fn backend(seen: Arc<Mutex<Seen>>) -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").expect("bind the backend");
    let addr = l.local_addr().unwrap();
    thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { continue };
            let peer = s.peer_addr().ok();
            let seen = Arc::clone(&seen);
            thread::spawn(move || {
                if let Some(p) = peer {
                    seen.lock().unwrap().peers.push(p);
                }
                let mut buf = Vec::new();
                let mut b = [0u8; 65536];
                loop {
                    match s.read(&mut b) {
                        Ok(0) => return,
                        Err(_) => break,
                        Ok(n) => {
                            buf.extend_from_slice(&b[..n]);
                            if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                                break;
                            }
                        }
                    }
                }
                let body = peer.map(|p| p.to_string()).unwrap_or_default();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = s.write_all(resp.as_bytes());
                let _ = s.flush();
            });
        }
    });
    addr
}

struct Proxy {
    child: Child,
    fe: SocketAddr,
    _cfg: NamedTempFile,
}

impl Drop for Proxy {
    fn drop(&mut self) {
        common::stop(&mut self.child);
    }
}

/// Starts the proxy under test (`T281_ORACLE`'s binary when set, alcyon otherwise) with a
/// frontend on `fe`, `backend_line` in the backend, and `server_options` on the server line
/// toward the server on `be`.
fn start(
    defaults_line: &str,
    backend_line: &str,
    server_options: &str,
    be: SocketAddr,
    fe: SocketAddr,
    seen: Arc<Mutex<Seen>>,
) -> Proxy {
    let mut cfg = NamedTempFile::new().expect("tmp");
    let mut text = String::from(
        "global\n  thread-groups 1\ndefaults\n  mode http\n  timeout client 3s\n  timeout server 3s\n  timeout connect 1s\n",
    );
    if !defaults_line.is_empty() {
        text.push_str(&format!("  {defaults_line}\n"));
    }
    text.push_str(&format!("frontend f\n  bind {fe}\n  default_backend b\nbackend b\n"));
    if !backend_line.is_empty() {
        text.push_str(&format!("  {backend_line}\n"));
    }
    text.push_str(&format!(
        "  server s {be}{}\n",
        if server_options.is_empty() { String::new() } else { format!(" {server_options}") }
    ));
    cfg.write_all(text.as_bytes()).expect("write the config");
    let child = Command::new(&bin())
        .arg("-f")
        .arg(cfg.path())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn");
    assert!(common::wait_listening(fe), "the proxy never listened on {fe}");
    Proxy { child, fe, _cfg: cfg }
}

/// Runs `bin -c` on the config and returns whether it loaded and its stderr.
struct ConfigCheck {
    success: bool,
    stderr: String,
}

fn config_check(cfg: &NamedTempFile) -> ConfigCheck {
    let out = Command::new(&bin())
        .arg("-c")
        .arg("-f")
        .arg(cfg.path())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .output()
        .expect("run -c");
    ConfigCheck {
        success: out.status.success(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    }
}

/// Builds a config whose line 12 is `backend b`'s first directive, so the error's line
/// number matches the measured `HAProxy` output.
fn config_with_backend_body(backend_body: &str) -> NamedTempFile {
    let mut cfg = NamedTempFile::new().expect("tmp");
    let text = format!(
        "global\n  thread-groups 1\ndefaults\n  mode http\n  timeout client 3s\n  timeout server 3s\n  timeout connect 1s\nfrontend f\n  bind 127.0.0.1:1\n  default_backend b\nbackend b\n  {backend_body}\n"
    );
    cfg.write_all(text.as_bytes()).expect("write");
    cfg
}

/// One HTTP request through the proxy's frontend, on a new connection.
fn get(fe: SocketAddr) {
    let mut c = TcpStream::connect(fe).expect("connect the frontend");
    let _ = c.set_read_timeout(Some(Duration::from_secs(10)));
    let _ = c.write_all(b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
    let mut got = Vec::new();
    let _ = c.read_to_end(&mut got);
}

/// Waits until `seen` records at least `n` peers (or the deadline), and returns them.
fn wait_peers(seen: &Arc<Mutex<Seen>>, n: usize) -> Vec<SocketAddr> {
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    loop {
        let peers = seen.lock().unwrap().peers.clone();
        if peers.len() >= n {
            return peers;
        }
        if std::time::Instant::now() > deadline {
            return peers;
        }
        thread::sleep(Duration::from_millis(10));
    }
}

/// Three contiguous free ports for the source range (S4).
fn reserve_port_range(n: u16) -> (u16, u16) {
    let mut start = common::reserve_port();
    for _ in 0..1024 {
        let ok = (0..n)
            .all(|i| common::bindable(SocketAddr::V4(std::net::SocketAddrV4::new(Ipv4Addr::LOCALHOST, start.wrapping_add(i)))));
        if ok {
            return (start, start.wrapping_add(n - 1));
        }
        start = start.wrapping_add(1);
    }
    panic!("no free contiguous range of {n} ports");
}

/// S1: a backend `source <addr>` applies to every server; the server sees the source addr.
#[test]
fn s1_backend_source_address() {
    let seen = Arc::new(Mutex::new(Seen::default()));
    let be = backend(seen.clone());
    let fe = common::reserve_addr();
    let _p = start("", "source 127.0.0.2", "", be, fe, seen.clone());
    for _ in 0..2 {
        get(fe);
    }
    let peers = wait_peers(&seen, 2);
    assert_eq!(peers.len(), 2, "the server saw {peers:?}");
    for peer in &peers {
        assert_eq!(peer.ip(), IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)), "source address is 127.0.0.2, saw {peer:?}");
    }
}

/// S2: a server `source <addr>` overrides the backend's.
#[test]
fn s2_server_source_overrides_backend() {
    let seen = Arc::new(Mutex::new(Seen::default()));
    let be = backend(seen.clone());
    let fe = common::reserve_addr();
    let _p = start("", "source 127.0.0.2", "source 127.0.0.3", be, fe, seen.clone());
    for _ in 0..2 {
        get(fe);
    }
    let peers = wait_peers(&seen, 2);
    assert_eq!(peers.len(), 2, "the server saw {peers:?}");
    for peer in &peers {
        assert_eq!(peer.ip(), IpAddr::V4(Ipv4Addr::new(127, 0, 0, 3)), "the server's source wins, saw {peer:?}");
    }
}

/// S3: a defaults `source <addr>` is inherited by the backend's servers.
#[test]
fn s3_defaults_source_inherited() {
    let seen = Arc::new(Mutex::new(Seen::default()));
    let be = backend(seen.clone());
    let fe = common::reserve_addr();
    let _p = start("source 127.0.0.4", "", "", be, fe, seen.clone());
    get(fe);
    let peers = wait_peers(&seen, 1);
    assert_eq!(peers.len(), 1, "the server saw {peers:?}");
    let p0 = &peers[0];
    assert_eq!(p0.ip(), IpAddr::V4(Ipv4Addr::new(127, 0, 0, 4)), "source address is 127.0.0.4, saw {p0:?}");
}

/// S4: a server `source <addr>:<low>-<high>` takes the ports in turn.
#[test]
fn s4_server_source_port_range() {
    let (lo, hi) = reserve_port_range(3);
    let seen = Arc::new(Mutex::new(Seen::default()));
    let be = backend(seen.clone());
    let fe = common::reserve_addr();
    let _p = start("", "", &format!("source 127.0.0.3:{lo}-{hi}"), be, fe, seen.clone());
    for _ in 0..5 {
        get(fe);
    }
    let peers = wait_peers(&seen, 5);
    assert_eq!(peers.len(), 5, "the server saw {peers:?}");
    for peer in &peers {
        assert_eq!(peer.ip(), IpAddr::V4(Ipv4Addr::new(127, 0, 0, 3)), "source address is 127.0.0.3, saw {peer:?}");
        assert!(peer.port() >= lo && peer.port() <= hi, "port in range {lo}-{hi}, saw {peer:?}");
    }
    // The first three are distinct: the range is taken in turn, not reused.
    assert_ne!(peers[0].port(), peers[1].port(), "first two ports differ");
    assert_ne!(peers[0].port(), peers[2].port(), "first and third ports differ");
    assert_ne!(peers[1].port(), peers[2].port(), "second and third ports differ");
}

/// S5: a backend `source <addr>:<port>` reuses the fixed port on the next connection
/// (the socket is bound with SO_REUSEADDR, so a closed connection frees the port).
#[test]
fn s5_backend_source_fixed_port() {
    let port = common::reserve_port();
    let seen = Arc::new(Mutex::new(Seen::default()));
    let be = backend(seen.clone());
    let fe = common::reserve_addr();
    let _p = start("", &format!("source 127.0.0.2:{port}"), "", be, fe, seen.clone());
    for _ in 0..2 {
        get(fe);
    }
    let peers = wait_peers(&seen, 2);
    assert_eq!(peers.len(), 2, "the server saw {peers:?}");
    for peer in &peers {
        assert_eq!(peer.ip(), IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)), "source address is 127.0.0.2, saw {peer:?}");
        assert_eq!(peer.port(), port, "the fixed port {port} is reused, saw {peer:?}");
    }
}

/// S6: without `source` the connections come from 127.0.0.1 (the existing behaviour).
#[test]
fn s6_no_source_defaults_to_localhost() {
    let seen = Arc::new(Mutex::new(Seen::default()));
    let be = backend(seen.clone());
    let fe = common::reserve_addr();
    let _p = start("", "", "", be, fe, seen.clone());
    get(fe);
    let peers = wait_peers(&seen, 1);
    assert_eq!(peers.len(), 1, "the server saw {peers:?}");
    let p0 = &peers[0];
    assert_eq!(p0.ip(), IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), "no source: connect from 127.0.0.1, saw {p0:?}");
}

/// S7: a listen `source <addr>` applies to the listen's inline servers, as on a backend.
#[test]
fn s7_listen_source_applies_to_inline_server() {
    let seen = Arc::new(Mutex::new(Seen::default()));
    let be = backend(seen.clone());
    let fe = common::reserve_addr();
    let mut cfg = NamedTempFile::new().expect("tmp");
    let text = format!(
        "global\n  thread-groups 1\ndefaults\n  mode http\n  timeout client 3s\n  timeout server 3s\n  timeout connect 1s\nlisten l\n  bind {fe}\n  source 127.0.0.2\n  server s {be}\n",
    );
    cfg.write_all(text.as_bytes()).expect("write the config");
    let child = Command::new(&bin())
        .arg("-f")
        .arg(cfg.path())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn");
    assert!(common::wait_listening(fe), "the proxy never listened on {fe}");
    let _p = Proxy { child, fe, _cfg: cfg };
    get(fe);
    let peers = wait_peers(&seen, 1);
    assert_eq!(peers.len(), 1, "the server saw {peers:?}");
    let p0 = &peers[0];
    assert_eq!(p0.ip(), IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)), "listen source address is 127.0.0.2, saw {p0:?}");
}

/// L1: a backend `source` without an address is refused with HAProxy's message.
#[test]
fn l1_backend_source_missing_arg() {
    let cfg = config_with_backend_body("source\n  server s 127.0.0.1:2");
    let out = config_check(&cfg);
    assert!(!out.success, "a backend 'source' without an address must not load");
    assert!(
        out.stderr.contains("'source' expects <addr>[:<port>], and optionally 'usesrc' <addr>, and 'interface' <name>."),
        "stderr: {}",
        out.stderr
    );
}

/// L2: a server `source` without an address is refused with HAProxy's message.
#[test]
fn l2_server_source_missing_arg() {
    let cfg = config_with_backend_body("server s 127.0.0.1:2 source");
    let out = config_check(&cfg);
    assert!(!out.success, "a server 'source' without an address must not load");
    // Alcyon prefixes the server line as `'server s'`, `HAProxy` as `'server b/s'`; compare
    // the text after the server prefix, as the task specifies.
    assert!(
        out.stderr.contains(
            "'source' expects <addr>[:<port>[-<port>]], and optionally 'usesrc' <addr>, and 'interface' <name> as argument.."
        ),
        "stderr: {}",
        out.stderr
    );
}

/// L3: a server `source` with an invalid address is refused with HAProxy's message.
#[test]
fn l3_server_source_invalid_address() {
    let cfg = config_with_backend_body("server s 127.0.0.1:2 source nosuch");
    let out = config_check(&cfg);
    assert!(!out.success, "a server 'source' with a bad address must not load");
    assert!(
        out.stderr.contains("'source nosuch' : invalid address: 'nosuch' in 'nosuch'."),
        "stderr: {}",
        out.stderr
    );
}

/// L4: a server `source` with an invalid port range is refused with HAProxy's message.
#[test]
fn l4_server_source_invalid_port_range() {
    let cfg = config_with_backend_body("server s 127.0.0.1:2 source 127.0.0.3:9-5");
    let out = config_check(&cfg);
    assert!(!out.success, "a server 'source' with a bad port range must not load");
    assert!(
        out.stderr.contains("'source 127.0.0.3:9-5' : invalid port range '9-5'."),
        "stderr: {}",
        out.stderr
    );
}

/// L5: a backend `source` with a port range is refused — ranges are only a `server`-line
/// feature, and the section-level source is a single address/port.
#[test]
fn l5_backend_source_port_range_not_permitted() {
    let cfg = config_with_backend_body("source 127.0.0.1:9-5");
    let out = config_check(&cfg);
    assert!(!out.success, "a backend 'source' with a port range must not load");
    assert!(
        out.stderr.contains("'source 127.0.0.1:9-5' : port range not permitted here in '127.0.0.1:9-5'"),
        "stderr: {}",
        out.stderr
    );
}

/// Starts the proxy on a whole configuration `text` whose frontend listens on `fe`.
fn start_text(text: &str, fe: SocketAddr) -> Proxy {
    let mut cfg = NamedTempFile::new().expect("tmp");
    cfg.write_all(text.as_bytes()).expect("write the config");
    let child = Command::new(&bin()).arg("-f").arg(cfg.path()).stdout(Stdio::null()).stderr(Stdio::null()).spawn().expect("spawn");
    assert!(common::wait_listening(fe), "the proxy never listened on {fe}");
    Proxy { child, fe, _cfg: cfg }
}

/// The configuration of the rows below: `backend` holds the lines of `backend b`.
fn config(global: &str, fe: SocketAddr, backend: &str) -> String {
    format!(
        "global\n  thread-groups 1\n{global}defaults\n  mode http\n  timeout client 3s\n  timeout server 3s\n  timeout connect 1s\n\
         frontend f\n  bind {fe}\n  default_backend b\nbackend b\n{backend}"
    )
}

/// S8: the proxy's `source` applies to the servers whatever the order of the lines
/// (`HAProxy` reads `px->conn_src` at connect time).
#[test]
fn s8_backend_source_after_the_server_line() {
    let seen = Arc::new(Mutex::new(Seen::default()));
    let be = backend(seen.clone());
    let fe = common::reserve_addr();
    let _p = start_text(&config("", fe, &format!("  server s {be}\n  source 127.0.0.2\n")), fe);
    get(fe);
    let peers = wait_peers(&seen, 1);
    assert_eq!(peers.first().map(SocketAddr::ip), Some(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2))), "{peers:?}");
}

/// S9: a `default-server source` is the server's own (`srv->conn_src`), so it wins over the
/// proxy's `source` given after it.
#[test]
fn s9_default_server_source_wins_over_the_backend_source() {
    let seen = Arc::new(Mutex::new(Seen::default()));
    let be = backend(seen.clone());
    let fe = common::reserve_addr();
    let lines = format!("  default-server source 127.0.0.3\n  source 127.0.0.2\n  server s {be}\n");
    let _p = start_text(&config("", fe, &lines), fe);
    get(fe);
    let peers = wait_peers(&seen, 1);
    assert_eq!(peers.first().map(SocketAddr::ip), Some(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 3))), "{peers:?}");
}

fn cli(sock: &std::path::Path, cmd: &str) -> String {
    let mut s = std::os::unix::net::UnixStream::connect(sock).expect("cli");
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    s.write_all(format!("{cmd}\n").as_bytes()).unwrap();
    let mut out = String::new();
    let _ = s.read_to_string(&mut out);
    out
}

/// S10: `add server` takes `source` like a server line; a dynamic server without one takes
/// the proxy's.
#[test]
fn s10_add_server_source_and_the_proxy_source() {
    let seen = Arc::new(Mutex::new(Seen::default()));
    let be = backend(seen.clone());
    let fe = common::reserve_addr();
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("s.sock");
    let global = format!("  stats socket {} mode 600 level admin\n", sock.display());
    let lines = format!("  source 127.0.0.2\n  server s {be} disabled\n");
    let _p = start_text(&config(&global, fe, &lines), fe);
    let out = cli(&sock, &format!("add server b/d1 {be} source 127.0.0.3"));
    assert!(out.contains("New server registered"), "{out}");
    cli(&sock, "enable server b/d1");
    get(fe);
    let out = cli(&sock, "disable server b/d1");
    assert!(out.trim().is_empty(), "{out}");
    let out = cli(&sock, &format!("add server b/d2 {be}"));
    assert!(out.contains("New server registered"), "{out}");
    cli(&sock, "enable server b/d2");
    get(fe);
    let peers = wait_peers(&seen, 2);
    let ips: Vec<IpAddr> = peers.iter().map(SocketAddr::ip).collect();
    assert_eq!(
        ips,
        [IpAddr::V4(Ipv4Addr::new(127, 0, 0, 3)), IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2))],
        "d1 has its own source, d2 takes the proxy's"
    );
}
