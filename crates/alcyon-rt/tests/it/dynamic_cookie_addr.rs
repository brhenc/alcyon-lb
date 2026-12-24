// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
//! `set server <b>/<s> addr` recomputing the dynamic cookie (`cookie SRV insert dynamic`
//! with `dynamic-cookie-key`).
//!
//! Six test servers answer single-byte bodies: `127.0.0.1:18671` -> `1`,
//! `127.0.0.2:18671` -> `2`, `127.0.0.1:18672` -> `3`, `127.0.0.2:18672` -> `4`,
//! `[::1]:18672` -> `5`, `127.0.0.3:18671` -> `6`. The dynamic value depends on the port,
//! so the expected values below were measured on the oracle with ports 18671/18672.
//!
//! Each row starts a fresh process, sends its CLI commands (each on its own connection),
//! pauses briefly for HAProxy's async `server_atomic_sync` task, then sends cookieless
//! requests recording the `Set-Cookie` per body, and verifies persistence (3 requests
//! with `Cookie: SRV=<val>` all hit the expected server).
//!
//! Set `T281_ORACLE=/path/to/haproxy` to run these tests against the HAProxy oracle.

use crate::common;

use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};
use tempfile::NamedTempFile;

const P1: u16 = 18671;
const P2: u16 = 18672;
const S1: &str = "127.0.0.1";
const S2: &str = "127.0.0.3";

fn bin() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

// --- servers ---------------------------------------------------------------

struct TestServer {
    addr: SocketAddr,
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
    listener: TcpListener,
    handle: Option<thread::JoinHandle<()>>,
}

impl Drop for TestServer {
    fn drop(&mut self) {
        self.stop.store(true, std::sync::atomic::Ordering::Relaxed);
        let _ = TcpStream::connect(self.addr);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn server(addr: SocketAddr, body: &'static str) -> TestServer {
    // The port is part of the cookie, so it cannot be another one: a test that was just handed
    // it by the kernel gets the time to finish.
    let listener = (0..200)
        .find_map(|_| TcpListener::bind(addr).map_err(|_| thread::sleep(std::time::Duration::from_millis(50))).ok())
        .expect("bind test server");
    listener.set_nonblocking(true).expect("nonblocking");
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let stop2 = stop.clone();
    let listener2 = listener.try_clone().expect("try_clone");
    let handle = thread::spawn(move || {
        let listener = listener2;
        loop {
            if stop2.load(std::sync::atomic::Ordering::Relaxed) {
                return;
            }
            match listener.accept() {
                Ok((mut c, _)) => {
                    thread::spawn(move || {
                        let mut buf = Vec::new();
                        let mut chunk = [0u8; 4096];
                        loop {
                            while let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                                buf.drain(..end + 4);
                                let resp = format!("HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\n{body}");
                                if c.write_all(resp.as_bytes()).is_err() {
                                    return;
                                }
                            }
                            match c.read(&mut chunk) {
                                Ok(0) | Err(_) => return,
                                Ok(m) => buf.extend_from_slice(&chunk[..m]),
                            }
                        }
                    });
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(2));
                }
                Err(_) => return,
            }
        }
    });
    TestServer { addr, stop, listener, handle: Some(handle) }
}

fn all_servers() -> (TestServer, TestServer, TestServer, TestServer, TestServer, TestServer) {
    (
        server(SocketAddr::new(S1.parse().unwrap(), P1), "1"),
        server(SocketAddr::new("127.0.0.2".parse().unwrap(), P1), "2"),
        server(SocketAddr::new(S1.parse().unwrap(), P2), "3"),
        server(SocketAddr::new("127.0.0.2".parse().unwrap(), P2), "4"),
        server(SocketAddr::new(IpAddr::V6(std::net::Ipv6Addr::LOCALHOST), P2), "5"),
        server(SocketAddr::new(S2.parse().unwrap(), P1), "6"),
    )
}

// --- proxy -----------------------------------------------------------------

struct Proxy {
    child: Child,
    _cfg: NamedTempFile,
    sock: PathBuf,
    fe: SocketAddr,
}

impl Drop for Proxy {
    fn drop(&mut self) {
        common::stop(&mut self.child);
        let _ = std::fs::remove_file(&self.sock);
    }
}

fn cfg(backend_body: &str, extra_global: &str) -> String {
    format!(
        "global\n  thread-groups 1\n{extra_global}  stats socket {{sock}} level admin\ndefaults\n  mode http\n  timeout client 3s\n  timeout server 3s\n  timeout connect 1s\nfrontend f\n  bind {{fe}}\n  default_backend b\nbackend b\n  balance roundrobin\n  {backend_body}\n"
    )
}

fn base_backend(extra_s1: &str) -> String {
    format!("cookie SRV insert dynamic\n  dynamic-cookie-key secret\n  server s1 {S1}:{P1}{extra_s1}\n  server s2 {S2}:{P1}")
}

fn start(backend_lines: &str, extra_global: &str) -> Proxy {
    let fe = common::reserve_addr();
    let sock = std::env::temp_dir().join(format!("alcyon_dyncookie_addr_{}_{}.sock", std::process::id(), unique()));
    let text = cfg(backend_lines, extra_global)
        .replace("{fe}", &fe.to_string())
        .replace("{sock}", &sock.display().to_string());
    let mut f = NamedTempFile::new().expect("tmp");
    f.write_all(text.as_bytes()).expect("write cfg");
    let child = Command::new(bin())
        .arg("-f")
        .arg(f.path())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn");
    let proxy = Proxy { child, _cfg: f, sock, fe };
    assert!(common::wait_listening(fe), "never listened on {fe} with:\n{text}");
    let deadline = Instant::now() + Duration::from_secs(5);
    while !proxy.sock.exists() && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(5));
    }
    proxy
}

fn unique() -> usize {
    static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    N.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
}

fn cli(proxy: &Proxy, cmd: &str) -> String {
    let mut s = UnixStream::connect(&proxy.sock).expect("connect to the stats socket");
    s.set_read_timeout(Some(Duration::from_secs(3))).expect("timeout");
    s.write_all(format!("{cmd}\n").as_bytes()).expect("send");
    let mut out = String::new();
    let _ = s.read_to_string(&mut out);
    out.trim().to_string()
}

// --- client ----------------------------------------------------------------

#[derive(Debug)]
struct Resp {
    body: String,
    set_cookie: Option<String>,
}

fn req(fe: SocketAddr, cookie: Option<&str>) -> Resp {
    let mut c = TcpStream::connect(fe).expect("connect");
    c.set_read_timeout(Some(Duration::from_secs(5))).expect("timeout");
    let mut r = String::from("GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n");
    if let Some(ck) = cookie {
        r.push_str(&format!("Cookie: {ck}\r\n"));
    }
    r.push_str("\r\n");
    c.write_all(r.as_bytes()).expect("send");
    let mut raw = Vec::new();
    let _ = c.read_to_end(&mut raw);
    let text = String::from_utf8_lossy(&raw).into_owned();
    let mut body = String::new();
    let mut set_cookie = None;
    if let Some((head, b)) = text.split_once("\r\n\r\n") {
        body = b.trim().to_string();
        for line in head.split("\r\n").skip(1) {
            if let Some(v) = line.to_ascii_lowercase().strip_prefix("set-cookie:") {
                let rest = line.trim_start();
                let rest = &rest[rest.len() - v.len()..];
                set_cookie = Some(rest.trim().to_string());
            }
        }
    }
    Resp { body, set_cookie }
}

/// The `SRV=...` part of a `Set-Cookie` value.
fn cookie_value(resp: &Resp) -> String {
    let sc = resp.set_cookie.as_deref().expect("a Set-Cookie");
    let first = sc.split(';').next().unwrap_or("").trim();
    first.to_string()
}

// --- rows ------------------------------------------------------------------

static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Every test in this file binds ports 18671/18672, so the tests must not run
/// concurrently — the suite runs each test in its own process, so a file lock is
/// what serializes them (the in-process mutex only serializes within a process).
fn lock_port() -> std::fs::File {
    let dir = std::env::temp_dir().join("alcyon-test-ports");
    std::fs::create_dir_all(&dir).expect("create the lock directory");
    let file = std::fs::File::create(dir.join("dyncookie-addr-18671.lock")).expect("create the lock file");
    rustix::fs::flock(&file, rustix::fs::FlockOperation::LockExclusive).expect("lock the 18671 test");
    file
}

/// Sends the CLI commands, pauses for HAProxy's async `server_atomic_sync` task, then
/// collects each expected server's first cookieless response and its cookie.
fn collect(proxy: &Proxy, cli_cmds: &[&str], expected: &[&str]) -> std::collections::HashMap<String, (Resp, String)> {
    for cmd in cli_cmds {
        let _ = cli(proxy, cmd);
    }
    thread::sleep(Duration::from_millis(50));
    let mut seen: std::collections::HashMap<String, (Resp, String)> = std::collections::HashMap::new();
    for _ in 0..20 {
        if expected.iter().all(|b| seen.contains_key(*b)) {
            break;
        }
        let first = req(proxy.fe, None);
        let ck = cookie_value(&first);
        seen.entry(first.body.clone()).or_insert((first, ck));
    }
    for body in expected {
        assert!(seen.contains_key(*body), "server {body} never answered: {seen:?}");
    }
    seen
}

fn verify_route(proxy: &Proxy, seen: &std::collections::HashMap<String, (Resp, String)>) {
    for (want, (_, ck)) in seen.iter() {
        for _ in 0..3 {
            let r = req(proxy.fe, Some(ck));
            assert_eq!(r.body, *want, "a request carrying the cookie of server {want} went to {:?}", r.body);
        }
    }
}

fn base_lines() -> String { base_backend("") }

#[test]
fn a1_ip_change_recomputes_cookie() {
    let _g = LOCK.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let _lock = lock_port();
    let _servers = all_servers();
    let proxy = start(&base_lines(), "");
    let seen = collect(&proxy, &["set server b/s1 addr 127.0.0.2"], &["2", "6"]);
    assert_eq!(cookie_value(&seen["2"].0), "SRV=7fecdcecdcb71eb1", "s1's Set-Cookie");
    assert_eq!(cookie_value(&seen["6"].0), "SRV=ebabea74c1dfd703", "s2's Set-Cookie");
    verify_route(&proxy, &seen);
}

#[test]
fn a2_port_change_recomputes_cookie() {
    let _g = LOCK.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let _lock = lock_port();
    let _servers = all_servers();
    let proxy = start(&base_lines(), "");
    let seen = collect(&proxy, &["set server b/s1 addr 127.0.0.1 port 18672"], &["3", "6"]);
    assert_eq!(cookie_value(&seen["3"].0), "SRV=b92956f4a4b23e09", "s1's Set-Cookie");
    assert_eq!(cookie_value(&seen["6"].0), "SRV=ebabea74c1dfd703", "s2's Set-Cookie");
    verify_route(&proxy, &seen);
}

#[test]
fn a3_ip_and_port_change_recomputes_cookie() {
    let _g = LOCK.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let _lock = lock_port();
    let _servers = all_servers();
    let proxy = start(&base_lines(), "");
    let seen = collect(&proxy, &["set server b/s1 addr 127.0.0.2 port 18672"], &["4", "6"]);
    assert_eq!(cookie_value(&seen["4"].0), "SRV=c7e4a5a8e985e359", "s1's Set-Cookie");
    assert_eq!(cookie_value(&seen["6"].0), "SRV=ebabea74c1dfd703", "s2's Set-Cookie");
    verify_route(&proxy, &seen);
}

#[test]
fn a4_ipv4_to_ipv6_recomputes_cookie() {
    let _g = LOCK.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let _lock = lock_port();
    let _servers = all_servers();
    let proxy = start(&base_lines(), "");
    let seen = collect(&proxy, &["set server b/s1 addr ::1 port 18672"], &["5", "6"]);
    assert_eq!(cookie_value(&seen["5"].0), "SRV=171d7781e20b6819", "s1's Set-Cookie");
    assert_eq!(cookie_value(&seen["6"].0), "SRV=ebabea74c1dfd703", "s2's Set-Cookie");
    verify_route(&proxy, &seen);
}

#[test]
fn a5_explicit_cookie_is_never_overwritten() {
    let _g = LOCK.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let _lock = lock_port();
    let _servers = all_servers();
    let proxy = start(&base_backend(" cookie OWN"), "");
    let seen = collect(&proxy, &["set server b/s1 addr 127.0.0.2"], &["2", "6"]);
    assert_eq!(cookie_value(&seen["2"].0), "SRV=OWN", "s1's Set-Cookie");
    assert_eq!(cookie_value(&seen["6"].0), "SRV=ebabea74c1dfd703", "s2's Set-Cookie");
    verify_route(&proxy, &seen);
}

#[test]
fn a6_disable_then_addr_change_keeps_dynamic_off() {
    let _g = LOCK.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let _lock = lock_port();
    let _servers = all_servers();
    let proxy = start(&base_lines(), "");
    let seen = collect(&proxy, &["disable dynamic-cookie backend b", "set server b/s1 addr 127.0.0.2"], &["2", "6"]);
    assert_eq!(
        seen["2"].0.set_cookie.as_deref().unwrap_or(""),
        "SRV=; Expires=Thu, 01-Jan-1970 00:00:01 GMT; path=/",
        "s1's Set-Cookie"
    );
    assert_eq!(
        seen["6"].0.set_cookie.as_deref().unwrap_or(""),
        "SRV=; Expires=Thu, 01-Jan-1970 00:00:01 GMT; path=/",
        "s2's Set-Cookie"
    );
    // A following `enable dynamic-cookie` emits the new address's cookie.
    let answer = cli(&proxy, "enable dynamic-cookie backend b");
    assert!(answer.is_empty(), "CLI answered {answer:?}");
    thread::sleep(Duration::from_millis(50));
    let mut seen2: std::collections::HashMap<String, (Resp, String)> = std::collections::HashMap::new();
    for _ in 0..20 {
        if seen2.len() >= 2 {
            break;
        }
        let first = req(proxy.fe, None);
        let ck = cookie_value(&first);
        seen2.entry(first.body.clone()).or_insert((first, ck));
    }
    assert_eq!(cookie_value(&seen2["2"].0), "SRV=7fecdcecdcb71eb1", "s1's Set-Cookie after enable");
    assert_eq!(cookie_value(&seen2["6"].0), "SRV=ebabea74c1dfd703", "s2's Set-Cookie after enable");
}

#[test]
fn a7_key_set_after_addr_change_hashes_new_address() {
    let _g = LOCK.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let _lock = lock_port();
    let _servers = all_servers();
    let proxy = start("cookie SRV insert dynamic\n  server s1 127.0.0.1:18671\n  server s2 127.0.0.3:18671", "");
    let seen = collect(
        &proxy,
        &["set server b/s1 addr 127.0.0.2", "set dynamic-cookie-key backend b secret"],
        &["2", "6"],
    );
    assert_eq!(cookie_value(&seen["2"].0), "SRV=7fecdcecdcb71eb1", "s1's Set-Cookie");
    assert_eq!(cookie_value(&seen["6"].0), "SRV=ebabea74c1dfd703", "s2's Set-Cookie");
    verify_route(&proxy, &seen);
}

#[test]
fn a8_nbthread_4_all_workers_see_new_cookie() {
    let _g = LOCK.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let _lock = lock_port();
    let _servers = all_servers();
    let proxy = start(&base_lines(), "  nbthread 4\n");
    let seen = collect(&proxy, &["set server b/s1 addr 127.0.0.2"], &["2", "6"]);
    assert_eq!(cookie_value(&seen["2"].0), "SRV=7fecdcecdcb71eb1", "s1's Set-Cookie");
    assert_eq!(cookie_value(&seen["6"].0), "SRV=ebabea74c1dfd703", "s2's Set-Cookie");
    verify_route(&proxy, &seen);
}

#[test]
fn a9_added_server_recomputes_on_addr_change() {
    let _g = LOCK.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let _lock = lock_port();
    let _servers = all_servers();
    let proxy = start(&base_lines(), "");
    let seen = collect(
        &proxy,
        &[
            "add server b/s3 127.0.0.1:18672",
            "enable server b/s3",
            "set server b/s3 addr 127.0.0.2 port 18672",
        ],
        &["1", "4"],
    );
    assert_eq!(cookie_value(&seen["4"].0), "SRV=c7e4a5a8e985e359", "s3's Set-Cookie");
    assert_eq!(cookie_value(&seen["1"].0), "SRV=5272870adcd0c9c6", "s1's Set-Cookie");
    verify_route(&proxy, &seen);
}
