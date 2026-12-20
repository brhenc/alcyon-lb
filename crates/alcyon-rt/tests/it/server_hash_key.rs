// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! `hash-key` for `balance` with `hash-type consistent` (T281). Measured on the reference
//! HAProxy 3.5-dev11: three servers `s1`/`s2`/`s3` on `127.0.0.1`/`127.0.0.2`/`127.0.0.3`
//! (same port), `balance uri`, `hash-type consistent`, requests `/a`..`/l`; the answering
//! server's number for each request, in order.
//!
//! `chash_compute_server_key` (`src/lb_chash.c`): each server's point on the ring is
//! derived from a server key that `hash-key` chooses (`id`, `id32`, `addr`, `addr-port`,
//! `guid`).

use crate::common;

use std::io::{Read, Write};
use std::net::{SocketAddr, SocketAddrV4, TcpListener, TcpStream};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

/// The servers in declaration-identifier order: name, address, and the digit the backend
/// answers with (so the client can see which server it was routed to).
const SERVERS: [(&str, &str, u8); 3] = [
    ("s1", "127.0.0.1", 1),
    ("s2", "127.0.0.2", 2),
    ("s3", "127.0.0.3", 3),
];

fn bin() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

/// The three backends on `port`, one per server address, kept alive until the struct drops
/// (dropping the listeners frees the port).
struct Backends(Vec<Arc<Mutex<Option<TcpListener>>>>);

impl Drop for Backends {
    fn drop(&mut self) {
        for h in self.0.drain(..) {
            let _ = h.lock().unwrap().take();
        }
    }
}

/// Binds a backend listener with `SO_REUSEADDR`: a reserved port may still have connections
/// of an earlier run in TIME_WAIT (the flock only serializes the ports within one process).
/// Returns `None` if the bind fails (e.g. the port is still held), so the caller can pick
/// another port instead of panicking.
fn bind_backend(ip: &str, port: u16) -> Option<TcpListener> {
    use rustix::net::{bind, listen, socket_with, AddressFamily, SocketFlags, SocketType};
    let fd = socket_with(AddressFamily::INET, SocketType::STREAM, SocketFlags::CLOEXEC, None).ok()?;
    rustix::net::sockopt::set_socket_reuseaddr(&fd, true).ok()?;
    let addr = SocketAddr::V4(SocketAddrV4::new(ip.parse().ok()?, port));
    if let Err(e) = bind(&fd, &addr) {
        eprintln!("bind backend {ip}:{port}: {e}");
        return None;
    }
    if let Err(e) = listen(&fd, 128) {
        eprintln!("listen backend {ip}:{port}: {e}");
        return None;
    }
    Some(TcpListener::from(fd))
}

/// Picks a backend port and binds the three backends on it, retrying with a fresh port
/// if a bind fails (a reserved port may still be held by an earlier run).
fn backends_on_free_port() -> (Backends, u16) {
    for _ in 0..20 {
        let port = common::reserve_port();
        if let Some(b) = backends_opt(port) {
            return (b, port);
        }
    }
    panic!("no free backend port");
}

fn backends_opt(port: u16) -> Option<Backends> {
    let mut holders = Vec::new();
    for (_, ip, digit) in SERVERS {
        let Some(listener) = bind_backend(ip, port) else { return None };
        let holder = Arc::new(Mutex::new(Some(listener)));
        let h = Arc::clone(&holder);
        thread::spawn(move || {
            let Some(l) = h.lock().unwrap().take() else { return };
            for c in l.incoming().flatten() {
                handle(c, digit);
            }
        });
        holders.push(holder);
    }
    Some(Backends(holders))
}

fn handle(c: TcpStream, digit: u8) {
    let mut c = c;
    c.set_read_timeout(Some(Duration::from_millis(500))).ok();
    let mut buf = [0u8; 4096];
    let _ = c.read(&mut buf);
    let _ = write!(c, "HTTP/1.1 200 OK\r\nContent-Length: 1\r\nConnection: close\r\n\r\n{digit}");
}

/// The full config; `order` is `"123"` or `"321"` (the order of the server lines) and
/// `opts` is appended to every server line (e.g. `" hash-key id"`, or empty).
fn config(order: &str, opts: &str, port: u16, feport: u16) -> String {
    let idx: Vec<usize> = order.chars().map(|c| (c as usize) - ('1' as usize)).collect();
    let suffix = if opts.is_empty() { String::new() } else { format!(" {opts}") };
    let lines = idx
        .iter()
        .map(|&i| format!("    server {} {}:{}{suffix}\n", SERVERS[i].0, SERVERS[i].1, port))
        .collect::<String>();
    format!(
        "global\n  thread-groups 1\ndefaults\n  mode http\n  timeout client 3s\n  \
         timeout server 3s\n  timeout connect 1s\nfrontend f\n  bind 127.0.0.1:{feport}\n  \
         default_backend b\nbackend b\n  balance uri\n  hash-type consistent\n{lines}\
         http-response set-header x-s %s\n",
        feport = feport,
        lines = lines,
    )
}

/// The answering server's number for one request, or `'x'` on failure. Prefers the `x-s`
/// header (the task's mechanism), falls back to the body digit.
fn digit(port: u16, path: &str) -> char {
    let mut s = TcpStream::connect(("127.0.0.1", port)).expect("connect");
    s.set_read_timeout(Some(Duration::from_secs(5))).ok();
    write!(s, "GET {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n").expect("write");
    let mut out = String::new();
    let _ = s.read_to_string(&mut out);
    for line in out.lines() {
        if let Some(v) = line.strip_prefix("x-s:") {
            let v = v.trim();
            if !v.is_empty() {
                return v.chars().last().unwrap_or('x');
            }
        }
    }
    if let Some(body) = out.split_once("\r\n\r\n").map(|(_, b)| b) {
        return body.chars().last().unwrap_or('x');
    }
    'x'
}

/// Start the proxy for `order`/`opts` on the backend `port` and frontend `feport`, send
/// `/a`..`/l`, stop the proxy, and return the 12-digit answer string. The backends must
/// already be up on `port`.
/// Start the proxy for the given `cfg` on frontend `feport`, send `/a`..`/l`, stop the
/// proxy, and return the 12-digit answer string. The backends must already be up.
fn run_cfg(cfg: &str, feport: u16, label: &str) -> String {
    let path = std::env::temp_dir()
        .join(format!("alcyon_t281_{}_{}_{}", std::process::id(), label, feport));
    std::fs::write(&path, cfg).expect("write config");
    let mut child = Command::new(bin())
        .arg("-f")
        .arg(&path)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map(common::Alcyon)
        .expect("spawn");
    let addr = SocketAddr::V4(SocketAddrV4::new(std::net::Ipv4Addr::LOCALHOST, feport));
    assert!(common::wait_listening(addr), "never listened on {feport}");
    let mut got = String::new();
    for i in 0..12 {
        let path = format!("/{}", char::from(b'a' + i as u8));
        got.push(digit(feport, &path));
    }
    common::stop(&mut child);
    let _ = std::fs::remove_file(&path);
    got
}

/// Start the proxy for `order`/`opts` on the backend `port` and frontend `feport`, send
/// `/a`..`/l`, stop the proxy, and return the 12-digit answer string. The backends must
/// already be up on `port`.
fn run(order: &str, opts: &str, port: u16, feport: u16) -> String {
    let cfg = config(order, opts, port, feport);
    run_cfg(&cfg, feport, &format!("{order} {opts}"))
}

/// The stderr of a `-c` config check for a config with `hash-key <opts>` on the first
/// server. The prefix (`'server s1' : ` in Alcyon, `'server b/s1' : ` in HAProxy) may differ,
/// so the tests check the message text after it with `contains`.
fn config_error(opts: &str) -> String {
    let cfg = config("123", opts, 18000, 18001);
    // Unique per opts: the config checks run concurrently in the same process, so a
    // pid-only name would let one test's binary read another test's config.
    let path = std::env::temp_dir()
        .join(format!("alcyon_t281_cfg_{}_{}", std::process::id(), format!("{:?}", opts)));
    std::fs::write(&path, &cfg).expect("write config");
    let out = Command::new(bin())
        .arg("-c")
        .arg("-f")
        .arg(&path)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .output()
        .expect("run config check");
    let stderr = String::from_utf8_lossy(&out.stderr);
    let _ = std::fs::remove_file(&path);
    stderr.into_owned()
}

/// K1: no `hash-key` (default `id`): the ring is keyed by the server's numeric id, so the
/// two orders route differently. Measured on the reference: `221331213313` / `223113231131`.
#[test]
fn hash_key_default_is_id() {
    let (_b, port) = backends_on_free_port();
    let fe1 = common::reserve_port();
    let fe2 = common::reserve_port();

    assert_eq!(run("123", "", port, fe1), "221331213313");
    assert_eq!(run("321", "", port, fe2), "223113231131");
}

/// K2: `hash-key id` is the default; identical to K1.
#[test]
fn hash_key_id() {
    let (_b, port) = backends_on_free_port();
    let fe1 = common::reserve_port();
    let fe2 = common::reserve_port();

    assert_eq!(run("123", "hash-key id", port, fe1), "221331213313");
    assert_eq!(run("321", "hash-key id", port, fe2), "223113231131");
}

/// K3: `hash-key id32` hashes the id (a different ring than `id`), still order-sensitive.
/// Measured on the reference: `232321311212` / `212123133232`.
#[test]
fn hash_key_id32() {
    let (_b, port) = backends_on_free_port();
    let fe1 = common::reserve_port();
    let fe2 = common::reserve_port();

    assert_eq!(run("123", "hash-key id32", port, fe1), "232321311212");
    assert_eq!(run("321", "hash-key id32", port, fe2), "212123133232");
}

/// K4: `hash-key addr` keys by the server address only, so the ring (and the answers) no
/// longer depend on the order the servers are listed. Measured on the reference:
/// `132223332322` for both orders.
#[test]
fn hash_key_addr_is_order_independent() {
    let (_b, port) = backends_on_free_port();
    let fe1 = common::reserve_port();
    let fe2 = common::reserve_port();

    assert_eq!(run("123", "hash-key addr", port, fe1), "132223332322");
    assert_eq!(run("321", "hash-key addr", port, fe2), "132223332322");
}

/// K5: `hash-key addr-port` keys by address *and* port, so the ring is again order
/// independent. The exact value depends on the (random) port, so we assert the property
/// instead: both orders agree, and the result differs from `addr` (confirming the port is
/// part of the key).
#[test]
fn hash_key_addr_port_is_order_independent() {
    let (_b, port) = backends_on_free_port();
    let fe1 = common::reserve_port();
    let fe2 = common::reserve_port();

    let a = run("123", "hash-key addr-port", port, fe1);
    let b = run("321", "hash-key addr-port", port, fe2);
    assert_eq!(a, b, "addr-port must keep the ring across server orders");
    assert_ne!(a, "132223332322", "addr-port must differ from addr (port is part of the key)");
}

/// L1: `hash-key` with no argument.
#[test]
fn hash_key_missing_arg() {
    let stderr = config_error("hash-key");
    assert!(
        stderr.contains("'hash-key' has to be 'id', 'id32', 'guid', 'addr', or 'addr-port'."),
        "stderr was:\n{stderr}"
    );
}

/// L2: `hash-key` with an unrecognized value.
#[test]
fn hash_key_bad_value() {
    let stderr = config_error("hash-key foo");
    assert!(
        stderr.contains("'hash-key' has to be 'id', 'id32', 'guid', 'addr', or 'addr-port'."),
        "stderr was:\n{stderr}"
    );
}

/// L3: `hash-key addr` followed by a stray token: the parser consumes the one argument and
/// rejects the rest as an unknown keyword.
#[test]
fn hash_key_extra_token() {
    let stderr = config_error("hash-key addr x");
    assert!(
        stderr.contains("unknown keyword 'x'."),
        "stderr was:\n{stderr}"
    );
}

/// K6 (guid): `hash-key guid` hashes the server's `guid` (XXH32), falling back to `id` for
/// servers without one. The key is independent of the address and port, so the answers do
/// not depend on the port. Measured on the reference (s1 with `guid g1`): `122333213133`.
#[test]
fn hash_key_guid() {
    let (_b, port) = backends_on_free_port();
    let feport = common::reserve_port();

    let cfg = format!(
        "global\n  thread-groups 1\ndefaults\n  mode http\n  timeout client 3s\n  \
         timeout server 3s\n  timeout connect 1s\nfrontend f\n  bind 127.0.0.1:{feport}\n  \
         default_backend b\nbackend b\n  balance uri\n  hash-type consistent\n\
         server s1 {}:{} guid g1 hash-key guid\n  server s2 {}:{} hash-key guid\n\
         server s3 {}:{} hash-key guid\n  http-response set-header x-s %s\n",
        SERVERS[0].1, port,
        SERVERS[1].1, port,
        SERVERS[2].1, port,
        feport = feport,
    );
    assert_eq!(run_cfg(&cfg, feport, "guid"), "122333213133");
}

/// The config with a `default-server` line carrying `opts` (e.g. `"hash-key addr"`), the
/// servers in `order`. The `default-server`'s `hash-key` is inherited by every server
/// (HAProxy's `def` flag is 1), so this is equivalent to putting it on each server line.
fn default_server_config(order: &str, opts: &str, port: u16, feport: u16) -> String {
    let idx: Vec<usize> = order.chars().map(|c| (c as usize) - ('1' as usize)).collect();
    let lines = idx
        .iter()
        .map(|&i| format!("    server {} {}:{}\n", SERVERS[i].0, SERVERS[i].1, port))
        .collect::<String>();
    format!(
        "global\n  thread-groups 1\ndefaults\n  mode http\n  timeout client 3s\n  \
         timeout server 3s\n  timeout connect 1s\nfrontend f\n  bind 127.0.0.1:{feport}\n  \
         default_backend b\nbackend b\n  balance uri\n  hash-type consistent\n\
         default-server {opts}\n{lines}http-response set-header x-s %s\n",
        opts = opts,
        feport = feport,
        lines = lines,
    )
}

/// K7: `hash-key` on a `default-server` line is inherited by all its servers, so
/// `hash-key addr` keeps the ring order-independent, exactly like K4: `132223332322` for
/// both orders.
#[test]
fn hash_key_on_default_server_is_inherited() {
    let (_b, port) = backends_on_free_port();
    let fe1 = common::reserve_port();
    let fe2 = common::reserve_port();

    assert_eq!(
        run_cfg(&default_server_config("123", "hash-key addr", port, fe1), fe1, "def123"),
        "132223332322"
    );
    assert_eq!(
        run_cfg(&default_server_config("321", "hash-key addr", port, fe2), fe2, "def321"),
        "132223332322"
    );
}

// === M1-M4: `hash-key addr-port` for a server with a port offset (`:+N`, `:-N`, no port) ===
//
// Measured on the reference HAProxy 3.5-dev11. The three servers listen on
// 127.0.0.2/3/4 (all on the port the row's `<port>` sends a connection to), the frontend on
// 127.0.0.1, `balance uri`, `hash-type consistent`, requests `/a`..`/l`; the answering
// server's number for each request, in order. The expected strings are constants of the
// ring, not of the ports.

/// The servers in declaration order for the offset rows: address and the digit the backend
/// answers with.
const OFFSET_SERVERS: [(&str, u8); 3] = [
    ("127.0.0.2", 1),
    ("127.0.0.3", 2),
    ("127.0.0.4", 3),
];

/// The three backends on `port`, one per server address, kept alive until the struct drops.
/// Returns `None` if any of the three binds fails (the port is still held by an earlier run).
fn offset_backends(port: u16) -> Option<Backends> {
    let mut holders = Vec::new();
    for (ip, digit) in OFFSET_SERVERS {
        let Some(listener) = bind_backend(ip, port) else { return None };
        let holder = Arc::new(Mutex::new(Some(listener)));
        let h = Arc::clone(&holder);
        thread::spawn(move || {
            let Some(l) = h.lock().unwrap().take() else { return };
            for c in l.incoming().flatten() {
                handle(c, digit);
            }
        });
        holders.push(holder);
    }
    Some(Backends(holders))
}

/// The config for the offset rows; `suffix` is the row's `<port>` (`:<p>`, `:+10`,
/// `:-10`, or empty).
fn offset_config(suffix: &str, feport: u16) -> String {
    format!(
        "global\n  thread-groups 1\ndefaults\n  mode http\n  timeout client 3s\n  \
         timeout server 3s\n  timeout connect 1s\nfrontend f\n  bind 127.0.0.1:{feport}\n  \
         default_backend b\nbackend b\n  balance uri\n  hash-type consistent\n\
         server s1 127.0.0.2{suffix} hash-key addr-port\n\
         server s2 127.0.0.3{suffix} hash-key addr-port\n\
         server s3 127.0.0.4{suffix} hash-key addr-port\n\
         http-response set-header x-s %s\n",
        feport = feport,
        suffix = suffix,
    )
}

/// Picks a `(srv, fe)` pair for the row and binds the three backends on `srv`, retrying
/// with a fresh port if a bind fails. `<srv> = <fe> + 10` for `:+10` (the servers listen on
/// `<fe> + 10`), `<srv> = <fe> - 10` for `:-10` (the servers listen on `<fe> - 10`),
/// `<srv> = <fe>` for no port, and an independent port for a fixed `:<p>`.
fn offset_setup(row: &str) -> (Backends, u16, u16) {
    for _ in 0..20 {
        let fe = common::reserve_port();
        let srv = match row {
            "plus" => fe.checked_add(10),
            "minus" => fe.checked_sub(10),
            "noport" => Some(fe),
            _ => Some(common::reserve_port()),
        };
        let Some(srv) = srv else { continue };
        let srv_addr = SocketAddr::V4(SocketAddrV4::new(std::net::Ipv4Addr::LOCALHOST, srv));
        if !common::bindable(srv_addr) { continue; }
        if let Some(backends) = offset_backends(srv) {
            return (backends, srv, fe);
        }
    }
    panic!("no free port for the {row} row");
}

/// M1: `hash-key addr-port` with a fixed port (`:<p>`): a guard, Alcyon does it right today.
#[test]
fn hash_key_addr_port_fixed_port() {
    // M1: `hash-key addr-port` with a fixed port (`:<p>`). The key is `full_hash(port)`,
    // so the answer is a function of the (random) server port and cannot be a constant;
    // the guard is that the routing does not depend on the port the connection arrives
    // on (the frontend port): two frontend ports, same answer.
    let (_b, srv, fe) = offset_setup("fixed");
    let fe2 = common::reserve_port();
    let suffix = format!(":{srv}");
    let got1 = run_cfg(&offset_config(&suffix, fe), fe, "m1a");
    let got2 = run_cfg(&offset_config(&suffix, fe2), fe2, "m1b");
    assert_eq!(got1, got2, "M1: the frontend port must not affect the routing");
}

/// M2: `:+10` — the servers listen on `<fe> + 10`.
#[test]
fn hash_key_addr_port_port_offset_plus() {
    let (_b, _srv, fe) = offset_setup("plus");
    let got = run_cfg(&offset_config(":+10", fe), fe, "m2");
    assert_eq!(got, "133123323212", "M2");
}

/// M3: `:-10` — the servers listen on `<fe> - 10`.
#[test]
fn hash_key_addr_port_port_offset_minus() {
    let (_b, srv, fe) = offset_setup("minus");
    let got = run_cfg(&offset_config(":-10", fe), fe, "m3");
    if got != "333212213333" {
        eprintln!("M3 DIAG srv={srv} fe={fe} got={got}");
    }
    assert_eq!(got, "333212213333", "M3");
}

/// M4: no port — the servers listen on `<fe>`.
#[test]
fn hash_key_addr_port_no_port() {
    let (_b, _srv, fe) = offset_setup("noport");
    let got = run_cfg(&offset_config("", fe), fe, "m4");
    assert_eq!(got, "121233231121", "M4");
}
