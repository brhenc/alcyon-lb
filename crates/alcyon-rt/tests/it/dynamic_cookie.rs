// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
//! `cookie <name> insert dynamic`, `dynamic-cookie-key` and the three CLI commands
//! (`set dynamic-cookie-key backend <bk> <k>`, `enable|disable dynamic-cookie backend <bk>`).
//!
//! Two test servers answer `1` and `2` on `127.0.0.1:18661` and `127.0.0.2:18661` (the same
//! port: the dynamic value depends on it, so the expected values below were measured on the
//! oracle with the port 18661). The client sends requests without a cookie and records, for
//! each server that answers, the `Set-Cookie` it got; then requests with that cookie go to
//! that server (three requests each). CLI commands are sent first, each on its own
//! connection, on a fresh process per row.
//!
//! Set `T281_ORACLE=/path/to/haproxy` to run these tests against the HAProxy oracle.

use crate::common;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};
use tempfile::NamedTempFile;

const PORT: u16 = 18661;
const S1: &str = "127.0.0.1";
const S2: &str = "127.0.0.2";

fn bin() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

// --- servers ---------------------------------------------------------------

/// A server answering every request with body `<n>` (1 or 2). Dropping it shuts the
/// accept loop down and frees the port.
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

fn server(n: &'static str) -> TestServer {
    let addr = SocketAddr::new(
        if n == "1" { S1.parse().unwrap() } else { S2.parse().unwrap() },
        PORT,
    );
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
                                let resp = format!("HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\n{n}");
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

fn cfg(backend_lines: &str) -> String {
    format!(
        "global\n  thread-groups 1\n  stats socket {{sock}} level admin\ndefaults\n  mode http\n  timeout client 3s\n  timeout server 3s\n  timeout connect 1s\nfrontend f\n  bind {{fe}}\n  default_backend b\nbackend b\n  {backend_lines}\n  server s1 {S1}:{PORT}\n  server s2 {S2}:{PORT}\n"
    )
}

fn start(backend_lines: &str) -> Proxy {
    let fe = common::reserve_addr();
    let sock = std::env::temp_dir().join(format!("alcyon_dyncookie_{}_{}.sock", std::process::id(), unique()));
    let text = cfg(backend_lines)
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

/// Every test in this file binds the same port (18661), so the tests must not run
/// concurrently — the suite runs each test in its own process, so a file lock is
/// what serializes them (the in-process mutex only serializes within a process).
fn lock_port() -> std::fs::File {
    let dir = std::env::temp_dir().join("alcyon-test-ports");
    std::fs::create_dir_all(&dir).expect("create the lock directory");
    let file = std::fs::File::create(dir.join("dyncookie-18661.lock")).expect("create the lock file");
    rustix::fs::flock(&file, rustix::fs::FlockOperation::LockExclusive).expect("lock the 18661 test");
    file
}

fn check_row(backend_lines: &str, cli_cmds: &[&str], s1_cookie: &str, s2_cookie: &str, route: bool) {
    let _g = LOCK.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let _lock = lock_port();
    let _servers = (server("1"), server("2"));
    let proxy = start(backend_lines);
    for cmd in cli_cmds {
        let answer = cli(&proxy, cmd);
        assert!(answer.is_empty(), "CLI {cmd:?} answered {answer:?}");
    }
    // Four requests without a cookie: collect each server's first response and its cookie.
    let mut seen: std::collections::HashMap<String, (Resp, String)> = std::collections::HashMap::new();
    for _ in 0..20 {
        if seen.len() == 2 {
            break;
        }
        let first = req(proxy.fe, None);
        let ck = cookie_value(&first);
        seen.entry(first.body.clone()).or_insert((first, ck));
    }
    assert!(seen.contains_key("1"), "s1 never answered: {seen:?}");
    assert!(seen.contains_key("2"), "s2 never answered: {seen:?}");
    assert_eq!(cookie_value(&seen["1"].0), s1_cookie, "s1's Set-Cookie");
    assert_eq!(cookie_value(&seen["2"].0), s2_cookie, "s2's Set-Cookie");
    if route {
        for (want, (_, ck)) in seen.iter() {
            for _ in 0..3 {
                let r = req(proxy.fe, Some(ck));
                assert_eq!(r.body, *want, "a request carrying the cookie of server {want} went to {:?}", r.body);
            }
        }
    }
}

#[test]
fn d1_dynamic_cookie_with_key() {
    check_row("cookie SRV insert dynamic\n  dynamic-cookie-key secret", &[], "SRV=577876c05d8a95e0", "SRV=ee75192a63da3c63", true);
}

#[test]
fn d2_dynamic_cookie_with_other_key() {
    check_row("cookie SRV insert dynamic\n  dynamic-cookie-key other", &[], "SRV=2cf656474d7ad256", "SRV=7ccf5eb9af0b31f1", true);
}

#[test]
fn d3_dynamic_cookie_without_key() {
    check_row("cookie SRV insert dynamic", &[], "SRV=", "SRV=", false);
}

#[test]
fn d4_set_dynamic_cookie_key() {
    check_row(
        "cookie SRV insert dynamic\n  dynamic-cookie-key secret",
        &["set dynamic-cookie-key backend b other"],
        "SRV=2cf656474d7ad256",
        "SRV=7ccf5eb9af0b31f1",
        true,
    );
}

#[test]
fn d5_disable_dynamic_cookie() {
    check_row(
        "cookie SRV insert dynamic\n  dynamic-cookie-key secret",
        &["disable dynamic-cookie backend b"],
        "SRV=",
        "SRV=",
        false,
    );
}

#[test]
fn d6_disable_then_enable_dynamic_cookie() {
    check_row(
        "cookie SRV insert dynamic\n  dynamic-cookie-key secret",
        &["disable dynamic-cookie backend b", "enable dynamic-cookie backend b"],
        "SRV=577876c05d8a95e0",
        "SRV=ee75192a63da3c63",
        true,
    );
}

#[test]
fn d7_cookie_insert_then_enable_dynamic_cookie() {
    check_row(
        "cookie SRV insert\n  dynamic-cookie-key secret",
        &["set dynamic-cookie-key backend b other", "enable dynamic-cookie backend b"],
        "SRV=2cf656474d7ad256",
        "SRV=7ccf5eb9af0b31f1",
        true,
    );
}

// --- CLI errors ------------------------------------------------------------

#[test]
fn e1_set_dynamic_cookie_key_no_such_backend() {
    let _g = LOCK.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let _lock = lock_port();
    let _servers = (server("1"), server("2"));
    let proxy = start("cookie SRV insert dynamic\n  dynamic-cookie-key secret");
    assert_eq!(cli(&proxy, "set dynamic-cookie-key backend nosuch x"), "No such backend.");
}

#[test]
fn e2_set_dynamic_cookie_key_missing_value() {
    let _g = LOCK.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let _lock = lock_port();
    let _servers = (server("1"), server("2"));
    let proxy = start("cookie SRV insert dynamic\n  dynamic-cookie-key secret");
    assert_eq!(cli(&proxy, "set dynamic-cookie-key backend b"), "String value expected.");
}

#[test]
fn e3_enable_dynamic_cookie_no_such_backend() {
    let _g = LOCK.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let _lock = lock_port();
    let _servers = (server("1"), server("2"));
    let proxy = start("cookie SRV insert dynamic\n  dynamic-cookie-key secret");
    assert_eq!(cli(&proxy, "enable dynamic-cookie backend nosuch"), "No such backend.");
}

#[test]
fn e4_set_dynamic_cookie_key_without_backend() {
    // `set dynamic-cookie-key` with no arguments is an unknown command (the `backend`
    // word is required to match the command at all).
    let _g = LOCK.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let _lock = lock_port();
    let _servers = (server("1"), server("2"));
    let proxy = start("cookie SRV insert dynamic\n  dynamic-cookie-key secret");
    let answer = cli(&proxy, "set dynamic-cookie-key");
    assert!(answer.starts_with("Unknown command: 'set'"), "unexpected answer: {answer:?}");
}

#[test]
fn e5_set_dynamic_cookie_key_without_a_backend_name() {
    let _g = LOCK.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let _lock = lock_port();
    let _servers = (server("1"), server("2"));
    let proxy = start("cookie SRV insert dynamic\n  dynamic-cookie-key secret");
    assert_eq!(cli(&proxy, "set dynamic-cookie-key backend"), "A backend name is expected.");
}

#[test]
fn e6_enable_dynamic_cookie_without_arguments() {
    // `enable dynamic-cookie` with no arguments is an unknown command.
    let _g = LOCK.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let _lock = lock_port();
    let _servers = (server("1"), server("2"));
    let proxy = start("cookie SRV insert dynamic\n  dynamic-cookie-key secret");
    let answer = cli(&proxy, "enable dynamic-cookie");
    assert!(answer.starts_with("Unknown command: 'enable'"), "unexpected answer: {answer:?}");
}

#[test]
fn e7_enable_dynamic_cookie_without_a_backend_name() {
    let _g = LOCK.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let _lock = lock_port();
    let _servers = (server("1"), server("2"));
    let proxy = start("cookie SRV insert dynamic\n  dynamic-cookie-key secret");
    assert_eq!(cli(&proxy, "enable dynamic-cookie backend"), "A backend name is expected.");
    assert_eq!(cli(&proxy, "disable dynamic-cookie backend"), "A backend name is expected.");
}

// --- load ------------------------------------------------------------------

#[test]
fn l1_dynamic_cookie_key_without_argument() {
    let fe = common::reserve_addr();
    let text = format!(
        "global\n  thread-groups 1\ndefaults\n  mode http\n  timeout client 1s\n  timeout server 1s\nfrontend f\n  bind {fe}\n  default_backend b\nbackend b\n  dynamic-cookie-key\n  server s1 127.0.0.1:{PORT}\n"
    );
    let mut f = NamedTempFile::new().expect("tmp");
    f.write_all(text.as_bytes()).expect("write cfg");
    let out = Command::new(bin()).arg("-c").arg("-f").arg(f.path()).output().expect("run");
    let text = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    assert!(!out.status.success(), "alcyon accepted the config: {text}");
    assert!(
        text.contains(&format!("parsing [{}:11] : 'dynamic-cookie-key' expects <secret_key> as argument.", f.path().display())),
        "unexpected message: {text}"
    );
}
