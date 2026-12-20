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

fn backends(port: u16) -> Backends {
    let mut holders = Vec::new();
    for (_, ip, digit) in SERVERS {
        let listener = TcpListener::bind(format!("{ip}:{port}")).expect("bind backend");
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
    Backends(holders)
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
    let port = common::reserve_port();
    let fe1 = common::reserve_port();
    let fe2 = common::reserve_port();
    let _b = backends(port);
    assert_eq!(run("123", "", port, fe1), "221331213313");
    assert_eq!(run("321", "", port, fe2), "223113231131");
}

/// K2: `hash-key id` is the default; identical to K1.
#[test]
fn hash_key_id() {
    let port = common::reserve_port();
    let fe1 = common::reserve_port();
    let fe2 = common::reserve_port();
    let _b = backends(port);
    assert_eq!(run("123", "hash-key id", port, fe1), "221331213313");
    assert_eq!(run("321", "hash-key id", port, fe2), "223113231131");
}

/// K3: `hash-key id32` hashes the id (a different ring than `id`), still order-sensitive.
/// Measured on the reference: `232321311212` / `212123133232`.
#[test]
fn hash_key_id32() {
    let port = common::reserve_port();
    let fe1 = common::reserve_port();
    let fe2 = common::reserve_port();
    let _b = backends(port);
    assert_eq!(run("123", "hash-key id32", port, fe1), "232321311212");
    assert_eq!(run("321", "hash-key id32", port, fe2), "212123133232");
}

/// K4: `hash-key addr` keys by the server address only, so the ring (and the answers) no
/// longer depend on the order the servers are listed. Measured on the reference:
/// `132223332322` for both orders.
#[test]
fn hash_key_addr_is_order_independent() {
    let port = common::reserve_port();
    let fe1 = common::reserve_port();
    let fe2 = common::reserve_port();
    let _b = backends(port);
    assert_eq!(run("123", "hash-key addr", port, fe1), "132223332322");
    assert_eq!(run("321", "hash-key addr", port, fe2), "132223332322");
}

/// K5: `hash-key addr-port` keys by address *and* port, so the ring is again order
/// independent. The exact value depends on the (random) port, so we assert the property
/// instead: both orders agree, and the result differs from `addr` (confirming the port is
/// part of the key).
#[test]
fn hash_key_addr_port_is_order_independent() {
    let port = common::reserve_port();
    let fe1 = common::reserve_port();
    let fe2 = common::reserve_port();
    let _b = backends(port);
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
    let port = common::reserve_port();
    let feport = common::reserve_port();
    let _b = backends(port);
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
    let port = common::reserve_port();
    let fe1 = common::reserve_port();
    let fe2 = common::reserve_port();
    let _b = backends(port);
    assert_eq!(
        run_cfg(&default_server_config("123", "hash-key addr", port, fe1), fe1, "def123"),
        "132223332322"
    );
    assert_eq!(
        run_cfg(&default_server_config("321", "hash-key addr", port, fe2), fe2, "def321"),
        "132223332322"
    );
}


// --- DNS-moved server (N1-N4): the ring must be rebuilt when a DNS answer moves a server. ---

use crate::fake_dns::{FakeDns, Zone};
use std::net::Ipv4Addr;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::Instant;

/// Backends on `ips` (all on `port`), each answering with the digit for its position.
fn dns_backends(ips: &[&str], port: u16) -> Backends {
    let mut holders = Vec::new();
    for (i, ip) in ips.iter().enumerate() {
        let digit = b'0' + i as u8 + 1;
        let listener = TcpListener::bind(format!("{ip}:{port}")).expect("bind backend");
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
    Backends(holders)
}

/// The DNS configuration: `s1` resolves `a.test`, `s2`/`s3` are static. `opts` is the
/// `hash-key` line appended to every server.
fn dns_config(ns: SocketAddr, port: u16, feport: u16, opts: &str, sock: &Path) -> String {
    format!(
        "global\n  thread-groups 1\n  stats socket {sock} level admin\nresolvers dns\n  nameserver ns {ns}\n  hold valid 1s\n  timeout resolve 200ms\ndefaults\n  mode http\n  timeout client 3s\n  timeout server 3s\n  timeout connect 1s\nfrontend f\n  bind 127.0.0.1:{feport}\n  default_backend b\nbackend b\n  balance uri\n  hash-type consistent\n  server s1 a.test:{port} resolvers dns init-addr none {opts}\n  server s2 127.0.0.3:{port} {opts}\n  server s3 127.0.0.4:{port} {opts}\n  http-response set-header x-s %s\n",
        sock = sock.display(),
        ns = ns,
        opts = opts,
        feport = feport,
        port = port,
    )
}

/// The static configuration: `s1` written with a literal address, no resolver.
fn static_config(ip: Ipv4Addr, port: u16, feport: u16, opts: &str) -> String {
    format!(
        "global\n  thread-groups 1\ndefaults\n  mode http\n  timeout client 3s\n  timeout server 3s\n  timeout connect 1s\nfrontend f\n  bind 127.0.0.1:{feport}\n  default_backend b\nbackend b\n  balance uri\n  hash-type consistent\n  server s1 {ip}:{port} {opts}\n  server s2 127.0.0.3:{port} {opts}\n  server s3 127.0.0.4:{port} {opts}\n  http-response set-header x-s %s\n",
        ip = ip,
        opts = opts,
        feport = feport,
        port = port,
    )
}

/// The `srv_addr` column of `show servers state b` for `srv`, or `None`.
fn state_addr(sock: &Path, srv: &str) -> Option<String> {
    let mut s = UnixStream::connect(sock).expect("connect to the stats socket");
    s.set_read_timeout(Some(Duration::from_secs(3))).expect("timeout");
    write!(s, "show servers state b\n").expect("send");
    let mut out = String::new();
    let _ = s.read_to_string(&mut out);
    for line in out.lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.get(3) == Some(&srv) {
            return f.get(4).map(|s| s.to_string());
        }
    }
    None
}

fn wait_addr(sock: &Path, srv: &str, want: &str, secs: u64) {
    let deadline = Instant::now() + Duration::from_secs(secs);
    loop {
        if state_addr(sock, srv).as_deref() == Some(want) {
            return;
        }
        assert!(Instant::now() < deadline, "{srv} never reached {want}");
        thread::sleep(Duration::from_millis(20));
    }
}

/// Start the proxy for `cfg` on `feport`; the caller stops it with [`common::stop`].
fn start_dns(cfg: &str, feport: u16) -> std::process::Child {
    let path = std::env::temp_dir()
        .join(format!("alcyon_t281_dns_{}_{}", std::process::id(), feport));
    std::fs::write(&path, cfg).expect("write config");
    let child = Command::new(bin())
        .arg("-f")
        .arg(&path)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn");
    let addr = SocketAddr::V4(SocketAddrV4::new(std::net::Ipv4Addr::LOCALHOST, feport));
    assert!(common::wait_listening(addr), "never listened on {feport}");
    child
}

/// Send `/a`..`/l` and return the 12-digit answer string.
fn send_12(feport: u16) -> String {
    let mut got = String::new();
    for i in 0..12 {
        let path = format!("/{}", char::from(b'a' + i as u8));
        got.push(digit(feport, &path));
    }
    got
}

/// The routing before and after a DNS answer moves `s1` from `first` to `second`.
fn dns_routing(opts: &str, first: Ipv4Addr, second: Ipv4Addr, feport: u16, port: u16) -> (String, String) {
    let dns = FakeDns::start();
    dns.set("a.test", Zone::A(vec![first]));
    let sock = std::env::temp_dir().join(format!("alcyon_t281_dns_{}_{}.sock", std::process::id(), feport));
    let cfg = dns_config(dns.addr, port, feport, opts, &sock);
    let mut child = start_dns(&cfg, feport);
    wait_addr(&sock, "s1", &first.to_string(), 10);
    let first_routing = send_12(feport);
    dns.set("a.test", Zone::A(vec![second]));
    wait_addr(&sock, "s1", &second.to_string(), 10);
    let second_routing = send_12(feport);
    common::stop(&mut child);
    let _ = std::fs::remove_file(&sock);
    (first_routing, second_routing)
}

/// The static routing for `ip`: the same configuration with `s1` written as a literal
/// address and no resolver.
fn static_routing(ip: Ipv4Addr, port: u16, feport: u16, opts: &str) -> String {
    let cfg = static_config(ip, port, feport, opts);
    run_cfg(&cfg, feport, &format!("static {ip}"))
}

const DNS_FIRST: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 2);
const DNS_SECOND: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 5);

/// The static routings of `DNS_FIRST` and `DNS_SECOND` must differ, otherwise N2 proves
/// nothing.
fn static_routings_differ(opts: &str, port: u16, fe1: u16, fe2: u16) -> (String, String) {
    let r1 = static_routing(DNS_FIRST, port, fe1, opts);
    let r2 = static_routing(DNS_SECOND, port, fe2, opts);
    assert_ne!(r1, r2, "static routings of {DNS_FIRST} and {DNS_SECOND} are identical");
    (r1, r2)
}

/// N1: the first 12 answers of the DNS configuration route like the static `127.0.0.2`
/// configuration.
#[test]
fn dns_answer_moves_server_ring_rebuilds_n1() {
    let port = common::reserve_port();
    let fe = common::reserve_port();
    let _b = dns_backends(&["127.0.0.2", "127.0.0.3", "127.0.0.4", "127.0.0.5"], port);
    let (first, _second) = dns_routing("hash-key addr", DNS_FIRST, DNS_SECOND, fe, port);
    let (r1, _r2) = static_routings_differ("hash-key addr", port, common::reserve_port(), common::reserve_port());
    assert_eq!(first, r1);
}

/// N2: after the DNS answer moves `s1` to `127.0.0.5`, the routing is the static
/// `127.0.0.5` routing.
#[test]
fn dns_answer_moves_server_ring_rebuilds_n2() {
    let port = common::reserve_port();
    let fe = common::reserve_port();
    let _b = dns_backends(&["127.0.0.2", "127.0.0.3", "127.0.0.4", "127.0.0.5"], port);
    let (_first, second) = dns_routing("hash-key addr", DNS_FIRST, DNS_SECOND, fe, port);
    let (_r1, r2) = static_routings_differ("hash-key addr", port, common::reserve_port(), common::reserve_port());
    assert_eq!(second, r2);
}

/// N3: as N2, with `hash-key addr-port` on all three servers.
#[test]
fn dns_answer_moves_server_ring_rebuilds_n3() {
    let port = common::reserve_port();
    let fe = common::reserve_port();
    let _b = dns_backends(&["127.0.0.2", "127.0.0.3", "127.0.0.4", "127.0.0.5"], port);
    let (_first, second) = dns_routing("hash-key addr-port", DNS_FIRST, DNS_SECOND, fe, port);
    let (_r1, r2) = static_routings_differ("hash-key addr-port", port, common::reserve_port(), common::reserve_port());
    assert_eq!(second, r2);
}

/// N4: as N2, with `hash-key id` on all three servers: the routing is the same before and
/// after the change (`id` does not depend on the address).
#[test]
fn dns_answer_moves_server_ring_rebuilds_n4() {
    let port = common::reserve_port();
    let fe = common::reserve_port();
    let _b = dns_backends(&["127.0.0.2", "127.0.0.3", "127.0.0.4", "127.0.0.5"], port);
    let (first, second) = dns_routing("hash-key id", DNS_FIRST, DNS_SECOND, fe, port);
    assert_eq!(first, second);
}
