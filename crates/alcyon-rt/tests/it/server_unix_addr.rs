// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! `server <name> unix@<path>` and bare `/<path>` UNIX sockets (T281).
//!
//! One test per measured row of the task: V1 `unix@` HTTP backend, V2 bare path HTTP
//! backend, V3 `option httpchk` over a UNIX backend socket, V4 TLS over a UNIX backend
//! socket, V5 `mode tcp` backend over a UNIX socket, V6 a missing socket fails cleanly,
//! L1-L3 the load checks.
//!
//! Every expected value was measured against HAProxy 3.5-dev11. Set
//! `T281_ORACLE=/path/to/haproxy` to run against the oracle.

use crate::common;

use std::io::{Read, Write};
use std::net::{TcpStream, TcpListener};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

fn proxy_bin() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

fn is_oracle() -> bool {
    std::env::var("T281_ORACLE").is_ok()
}

fn cert_pem() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data/ssl_f_common.pem")
}

/// Short fresh temp directory under `/tmp` so socket paths stay well under 97 bytes.
struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        static SEQ: AtomicUsize = AtomicUsize::new(0);
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let p = PathBuf::from(format!("/tmp/su1-{}-{tag}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).expect("create temp dir");
        Self(p)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A mock UNIX HTTP server: replies `200 OK` with body `unix` to any request.
fn start_unix_http(path: &Path) -> (Arc<AtomicBool>, thread::JoinHandle<()>) {
    let _ = std::fs::remove_file(path);
    let listener = UnixListener::bind(path).expect("bind unix http");
    listener.set_nonblocking(true).expect("nonblocking");
    let stop = Arc::new(AtomicBool::new(false));
    let stop_c = Arc::clone(&stop);
    let handle = thread::spawn(move || {
        while !stop_c.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut conn, _)) => {
                    let _ = conn.set_read_timeout(Some(Duration::from_secs(3)));
                    let _ = conn.set_write_timeout(Some(Duration::from_secs(3)));
                    let mut buf = [0u8; 4096];
                    if let Ok(n) = conn.read(&mut buf) {
                        let _ = n;
                        let _ = conn.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 5\r\nConnection: close\r\n\r\nunix");
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => thread::sleep(Duration::from_millis(5)),
                Err(_) => break,
            }
        }
    });
    (stop, handle)
}

/// A mock UNIX TCP echo server.
fn start_unix_tcp_echo(path: &Path) -> (Arc<AtomicBool>, thread::JoinHandle<()>) {
    let _ = std::fs::remove_file(path);
    let listener = UnixListener::bind(path).expect("bind unix tcp");
    listener.set_nonblocking(true).expect("nonblocking");
    let stop = Arc::new(AtomicBool::new(false));
    let stop_c = Arc::clone(&stop);
    let handle = thread::spawn(move || {
        while !stop_c.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut conn, _)) => {
                    let _ = conn.set_read_timeout(Some(Duration::from_secs(3)));
                    let mut buf = [0u8; 256];
                    if let Ok(n) = conn.read(&mut buf) {
                        let _ = conn.write_all(&buf[..n]);
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => thread::sleep(Duration::from_millis(5)),
                Err(_) => break,
            }
        }
    });
    (stop, handle)
}

struct Proxy(Child);

impl Proxy {
    /// What the proxy wrote to stderr, for the assertion message. Best effort: the child may
    /// still be running, in which case the pipe is not at EOF and this returns what it has.
    fn stderr(&mut self) -> String {
        // Only read the pipe once the child is gone: while it runs, the pipe is not at EOF
        // and a read would block.
        if !matches!(self.0.try_wait(), Ok(Some(_))) {
            return String::from("<proxy still running>");
        }
        let mut out = String::new();
        if let Some(mut err) = self.0.stderr.take() {
            let _ = err.read_to_string(&mut out);
        }
        out
    }
}

impl Drop for Proxy {
    fn drop(&mut self) {
        common::stop(&mut self.0);
    }
}

/// Writes `cfg` into `dir` and spawns the proxy on it. The caller owns `dir`.
fn start_proxy(cfg: &str, dir: &TempDir) -> Proxy {
    let cfg_path = dir.path().join("proxy.cfg");
    std::fs::write(&cfg_path, cfg).expect("write cfg");
    let mut cmd = Command::new(proxy_bin());
    cmd.arg("-f").arg(&cfg_path);
    if is_oracle() {
        cmd.arg("-db");
    }
    let child = cmd
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn proxy");
    Proxy(child)
}

fn wait_tcp(addr: std::net::SocketAddr) -> bool {
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if TcpStream::connect_timeout(&addr, Duration::from_millis(200)).is_ok() {
            return true;
        }
        thread::sleep(Duration::from_millis(10));
    }
    false
}

fn http_get(addr: std::net::SocketAddr, path: &str) -> String {
    let mut tcp = TcpStream::connect(addr).expect("connect");
    tcp.set_read_timeout(Some(Duration::from_secs(5))).expect("timeout");
    let req = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    tcp.write_all(req.as_bytes()).expect("write");
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    while let Ok(n) = tcp.read(&mut buf) {
        if n == 0 {
            break;
        }
        out.extend_from_slice(&buf[..n]);
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// The config of the measured task: one frontend with three `use_backend` rules and a
/// default backend, the four backends, the TLS listener and the TCP listener.
fn task_config(sock_http: &Path, sock_tls: &Path, sock_tcp: &Path, fe_port: u16, tcp_port: u16, cert: &Path) -> String {
    format!(
        "global\n  chroot /\ndefaults\n  mode http\n  timeout connect 5s\n  timeout client 5s\n  timeout server 5s\n\
         frontend fe\n    bind 127.0.0.1:{fe_port}\n    use_backend be_bare if {{ path /bare }}\n    use_backend be_chk  if {{ path /chk }}\n    use_backend be_tls  if {{ path /tls }}\n    default_backend be_unix\n\
         backend be_unix\n    server s1 unix@{sock_http}\n\
         backend be_bare\n    server s2 {sock_http}\n\
         backend be_chk\n    option httpchk GET /hc HTTP/1.0\n    server s3 unix@{sock_http} check inter 50ms rise 1 fall 1\n\
         backend be_tls\n    server s4 unix@{sock_tls} ssl verify none\n\
         listen tls_ep\n    bind {sock_tls} ssl crt {cert}\n    http-request return status 200 content-type text/plain string \"unix-tls\"\n\
         listen tcp_fe\n    mode tcp\n    bind 127.0.0.1:{tcp_port}\n    server s5 unix@{sock_tcp}\n",
        sock_http = sock_http.display(),
        sock_tls = sock_tls.display(),
        sock_tcp = sock_tcp.display(),
        cert = cert.display(),
        fe_port = fe_port,
        tcp_port = tcp_port,
    )
}

fn start_task(tag: &str) -> (TempDir, Proxy, std::net::SocketAddr, std::net::SocketAddr, Arc<AtomicBool>, Arc<AtomicBool>) {
    let dir = TempDir::new(tag);
    let sock_http = dir.path().join("http.sock");
    let sock_tls = dir.path().join("tls.sock");
    let sock_tcp = dir.path().join("tcp.sock");
    let (stop_http, _h1) = start_unix_http(&sock_http);
    let (stop_tcp, _h2) = start_unix_tcp_echo(&sock_tcp);
    let fe_port = common::reserve_port();
    let tcp_port = common::reserve_port();
    let cfg = task_config(&sock_http, &sock_tls, &sock_tcp, fe_port, tcp_port, &cert_pem());
    let proxy = start_proxy(&cfg, &dir);
    let fe = std::net::SocketAddr::from(([127, 0, 0, 1], fe_port));
    let tcp_fe = std::net::SocketAddr::from(([127, 0, 0, 1], tcp_port));
    if !wait_tcp(fe) {
        let mut proxy = proxy;
        let stderr = proxy.stderr();
        panic!("frontend never listened on {fe}; proxy stderr: {stderr:?}");
    }
    (dir, proxy, fe, tcp_fe, stop_http, stop_tcp)
}

#[test]
fn v1_unix_at_http_backend() {
    let (_dir, _proxy, fe, _tcp_fe, _stop_http, _stop_tcp) = start_task("v1");
    let resp = http_get(fe, "/u");
    assert!(resp.contains("unix"), "expected body 'unix', got: {resp:?}");
}

#[test]
fn v2_bare_path_http_backend() {
    let (_dir, _proxy, fe, _tcp_fe, _stop_http, _stop_tcp) = start_task("v2");
    let resp = http_get(fe, "/bare");
    assert!(resp.contains("unix"), "expected body 'unix', got: {resp:?}");
}

#[test]
fn v3_httpchk_over_unix_backend() {
    let (_dir, _proxy, fe, _tcp_fe, _stop_http, _stop_tcp) = start_task("v3");
    // The check runs every 50ms with rise 1: poll until the server is UP.
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut resp = String::new();
    loop {
        resp = http_get(fe, "/chk");
        if resp.contains("200") {
            break;
        }
        assert!(Instant::now() < deadline, "health check never marked the server UP: {resp:?}");
        thread::sleep(Duration::from_millis(200));
    }
    assert!(resp.contains("unix"), "expected body 'unix', got: {resp:?}");
}

#[test]
fn v4_tls_over_unix_backend() {
    let (_dir, _proxy, fe, _tcp_fe, _stop_http, _stop_tcp) = start_task("v4");
    let resp = http_get(fe, "/tls");
    assert!(resp.contains("unix-tls"), "expected body 'unix-tls', got: {resp:?}");
}

#[test]
fn v5_tcp_mode_backend_over_unix() {
    let (_dir, _proxy, _fe, tcp_fe, _stop_http, _stop_tcp) = start_task("v5");
    let mut tcp = TcpStream::connect(tcp_fe).expect("connect tcp_fe");
    tcp.set_read_timeout(Some(Duration::from_secs(5))).expect("timeout");
    tcp.write_all(b"ping").expect("write");
    let mut buf = [0u8; 64];
    let n = tcp.read(&mut buf).expect("read");
    assert_eq!(&buf[..n], b"ping", "expected echo 'ping'");
}

#[test]
fn v6_missing_socket_fails_cleanly() {
    let dir = TempDir::new("v6");
    let sock = dir.path().join("nonexistent.sock");
    let fe_port = common::reserve_port();
    let cfg = format!(
        "global\n  chroot /\ndefaults\n  mode http\n  timeout connect 5s\n  timeout client 5s\n  timeout server 5s\n\
         frontend fe\n    bind 127.0.0.1:{fe_port}\n    default_backend be_unix\n\
         backend be_unix\n    server s1 unix@{sock}\n",
        sock = sock.display(),
        fe_port = fe_port,
    );
    let _proxy = start_proxy(&cfg, &dir);
    let fe = std::net::SocketAddr::from(([127, 0, 0, 1], fe_port));
    if !wait_tcp(fe) {
        let mut proxy = _proxy;
        let stderr = proxy.stderr();
        panic!("frontend never listened on {fe}; proxy stderr: {stderr:?}");
    }
    let resp = http_get(fe, "/u");
    assert!(resp.contains("503"), "expected 503, got: {resp:?}");
}

#[test]
fn l1_load_check_unix_at_path() {
    let dir = TempDir::new("l1");
    let cfg = format!(
        "defaults\n  mode http\n  timeout connect 5s\nbackend be\n  server s1 unix@/tmp/example.sock\n"
    );
    let cfg_path = dir.path().join("c.cfg");
    std::fs::write(&cfg_path, cfg).expect("write cfg");
    let out = Command::new(proxy_bin()).arg("-c").arg("-f").arg(&cfg_path).output().expect("run -c");
    assert!(out.status.success(), "expected rc 0, got {:?}: {}", out.status, String::from_utf8_lossy(&out.stderr));
}

#[test]
fn l2_load_check_bare_path() {
    let dir = TempDir::new("l2");
    let cfg = format!(
        "defaults\n  mode http\n  timeout connect 5s\nbackend be\n  server s1 /tmp/example.sock\n"
    );
    let cfg_path = dir.path().join("c.cfg");
    std::fs::write(&cfg_path, cfg).expect("write cfg");
    let out = Command::new(proxy_bin()).arg("-c").arg("-f").arg(&cfg_path).output().expect("run -c");
    assert!(out.status.success(), "expected rc 0, got {:?}: {}", out.status, String::from_utf8_lossy(&out.stderr));
}

#[test]
fn l3_load_check_unix_at_tls() {
    let dir = TempDir::new("l3");
    let cfg = format!(
        "defaults\n  mode http\n  timeout connect 5s\nbackend be\n  server s1 unix@/tmp/example.sock ssl verify none\n"
    );
    let cfg_path = dir.path().join("c.cfg");
    std::fs::write(&cfg_path, cfg).expect("write cfg");
    let out = Command::new(proxy_bin()).arg("-c").arg("-f").arg(&cfg_path).output().expect("run -c");
    assert!(out.status.success(), "expected rc 0, got {:?}: {}", out.status, String::from_utf8_lossy(&out.stderr));
}
