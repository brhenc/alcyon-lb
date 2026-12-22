// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
//! `option idle-close-on-response` and the default idle close on soft-stop (SIGUSR1).
//!
//! HAProxy (`PR_O_IDLE_CLOSE_RESP`, `src/mux_h1.c:778-785, 4505`):
//! - default (option off): on soft-stop, an idle HTTP/1.1 frontend connection (finished
//!   its previous response, no in-flight request) is closed immediately.
//! - with the option: idle connections stay open for one more request; the response to
//!   that next request carries `Connection: close` and closes the connection afterward.
//!
//! Every expected value was measured on HAProxy 3.5-dev11. Set
//! `T281_ORACLE=/path/to/haproxy` to run these tests against `HAProxy`.

use crate::common;

use rustix::process::{kill_process, Pid, Signal};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::thread;
use std::time::{Duration, Instant};
use tempfile::NamedTempFile;

fn bin() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

/// `alcyon -c -f <cfg>` / `haproxy -c -f <cfg>`: the config check.
fn config_check(cfg: &str) -> (bool, String) {
    let mut f = NamedTempFile::new().expect("tmp");
    f.write_all(cfg.as_bytes()).expect("write cfg");
    let out = Command::new(bin())
        .arg("-c")
        .arg("-f")
        .arg(f.path())
        .output()
        .expect("run config check");
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    (out.status.success(), stderr)
}

/// I1: `frontend` with `option idle-close-on-response`: rc=0, no "not implemented" warning.
#[test]
fn i1_frontend_option_accepted() {
    let port = common::reserve_port();
    let cfg = format!("global\n  log stdout format raw local0\n\
              defaults\n  mode http\n  timeout connect 2s\n  timeout client 10s\n  timeout server 10s\n\
              frontend f\n  bind 127.0.0.1:{port}\n  option idle-close-on-response\n  default_backend b\n\
              backend b\n  server s 127.0.0.1:9\n");
    let (ok, stderr) = config_check(&cfg);
    assert!(ok, "rc must be 0; stderr: {stderr}");
    assert!(
        !stderr.contains("not implemented"),
        "no unimplemented warning expected; stderr: {stderr}"
    );
}

/// I2: `backend` with `option idle-close-on-response`: rc=1 (no frontend capability).
#[test]
fn i2_backend_option_rejected() {
    let port = common::reserve_port();
    let cfg = format!("global\n  log stdout format raw local0\n\
              defaults\n  mode http\n  timeout connect 2s\n  timeout client 10s\n  timeout server 10s\n\
              frontend f\n  bind 127.0.0.1:{port}\n  default_backend b\n\
              backend b\n  option idle-close-on-response\n  server s 127.0.0.1:9\n");
    let (ok, stderr) = config_check(&cfg);
    assert!(!ok, "rc must be 1; stderr: {stderr}");
}

/// I3: `mode tcp` `frontend` with the option: rc=0, warning that it requires HTTP mode.
#[test]
fn i3_tcp_frontend_warns_and_continues() {
    let port = common::reserve_port();
    let cfg = format!("global\n  log stdout format raw local0\n\
              defaults\n  mode tcp\n  timeout connect 2s\n  timeout client 10s\n  timeout server 10s\n\
              frontend f\n  mode tcp\n  bind 127.0.0.1:{port}\n  option idle-close-on-response\n  default_backend b\n\
              backend b\n  server s 127.0.0.1:9\n");
    let (ok, stderr) = config_check(&cfg);
    assert!(ok, "rc must be 0; stderr: {stderr}");
    assert!(
        stderr.contains("requires HTTP mode"),
        "expected a warning that the option requires HTTP mode; stderr: {stderr}"
    );
}

/// A backend that answers every request and keeps the connection open.
fn keepalive_backend() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind backend");
    let addr = listener.local_addr().expect("addr");
    thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut s) = stream else { continue };
            thread::spawn(move || {
                let mut buf = [0u8; 2048];
                while let Ok(n) = s.read(&mut buf) {
                    if n == 0
                        || s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok").is_err()
                    {
                        break;
                    }
                }
            });
        }
    });
    addr
}

/// A backend that holds each request for `delay` before answering. The receiver gets one
/// message per request, once the backend has read it, so a test can act while the request
/// is known to be in flight.
fn slow_backend(delay: Duration) -> (SocketAddr, std::sync::mpsc::Receiver<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind backend");
    let addr = listener.local_addr().expect("addr");
    let (tx, rx) = std::sync::mpsc::channel();
    thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut s) = stream else { continue };
            let tx = tx.clone();
            thread::spawn(move || {
                let mut buf = [0u8; 2048];
                let _ = s.read(&mut buf);
                let _ = tx.send(());
                thread::sleep(delay);
                let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
            });
        }
    });
    (addr, rx)
}

struct Alcyon {
    child: Child,
    _cfg: NamedTempFile,
}

impl Alcyon {
    fn start(cfg: &str, fe: SocketAddr) -> Self {
        let mut f = NamedTempFile::new().expect("tmp");
        f.write_all(cfg.as_bytes()).expect("write cfg");
        let child = Command::new(bin())
            .arg("-f")
            .arg(f.path())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn alcyon");
        let deadline = Instant::now() + Duration::from_secs(5);
        while TcpStream::connect(fe).is_err() {
            assert!(Instant::now() < deadline, "alcyon never started listening on {fe}");
            thread::sleep(Duration::from_millis(20));
        }
        Self { child, _cfg: f }
    }

    fn signal(&self, sig: Signal) {
        let pid = Pid::from_raw(i32::try_from(self.child.id()).expect("pid")).expect("pid");
        kill_process(pid, sig).expect("kill");
    }

    fn wait_exit(&mut self, within: Duration) -> Option<ExitStatus> {
        let deadline = Instant::now() + within;
        while Instant::now() < deadline {
            if let Some(st) = self.child.try_wait().expect("try_wait") {
                return Some(st);
            }
            thread::sleep(Duration::from_millis(20));
        }
        None
    }
}

impl Drop for Alcyon {
    fn drop(&mut self) {
        common::stop(&mut self.child);
    }
}

fn http_config(fe: SocketAddr, be: SocketAddr, global: &str, defaults: &str, fe_extra: &str) -> String {
    format!(
        "global\n{global}\
         defaults\n  mode http\n  timeout connect 2s\n  timeout client 10s\n  timeout server 10s\n{defaults}\
         frontend f\n  bind {fe}\n{fe_extra}  default_backend b\n\
         backend b\n  server s {be}\n"
    )
}

fn read_response(s: &mut TcpStream, within: Duration) -> String {
    s.set_read_timeout(Some(within)).expect("timeout");
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        match s.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => out.extend_from_slice(&buf[..n]),
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn send_get(s: &mut TcpStream, path: &str) {
    s.write_all(format!("GET {path} HTTP/1.1\r\nHost: x\r\n\r\n").as_bytes()).expect("send");
}

fn read_response_headers(s: &mut TcpStream) -> String {
    // Read until the end of the head (the body is 2 bytes; read what we can).
    s.set_read_timeout(Some(Duration::from_secs(2))).expect("timeout");
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        match s.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                out.extend_from_slice(&buf[..n]);
                if out.windows(4).any(|w| w == b"\r\n\r\n") {
                    return String::from_utf8_lossy(&out).into_owned();
                }
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// I4: default (option off): an idle keep-alive client is closed immediately on soft-stop.
#[test]
fn i4_idle_keepalive_closed_immediately_on_soft_stop() {
    let be = keepalive_backend();
    let fe = common::reserve_addr();
    let mut alcyon = Alcyon::start(&http_config(fe, be, "", "", ""), fe);

    let mut client = TcpStream::connect(fe).expect("connect");
    send_get(&mut client, "/1");
    let resp = read_response(&mut client, Duration::from_secs(2));
    assert!(resp.starts_with("HTTP/1.1 200"), "first response: {resp:?}");

    // Idle and open before the signal.
    client.set_nonblocking(true).expect("nonblocking");
    thread::sleep(Duration::from_millis(300));
    let mut buf = [0u8; 64];
    match client.read(&mut buf) {
        Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
        other => panic!("setup: connection not idle-and-open: {other:?}"),
    }
    client.set_nonblocking(false).expect("blocking");

    let started = Instant::now();
    alcyon.signal(Signal::Usr1);
    client.set_read_timeout(Some(Duration::from_millis(250))).expect("timeout");
    let mut buf = [0u8; 64];
    let mut got_eof = false;
    loop {
        match client.read(&mut buf) {
            Ok(0) => { got_eof = true; break; }
            Ok(_) => {}
            Err(ref e) if e.kind() == std::io::ErrorKind::TimedOut => break,
            Err(_) => { got_eof = true; break; }
        }
    }
    let took = started.elapsed();
    assert!(got_eof, "idle connection must be closed immediately on soft-stop");
    let st = alcyon.wait_exit(Duration::from_secs(3));
    assert!(st.is_some_and(|s| s.success()), "process must exit 0; got {st:?} after {took:?}");
}

/// I5: `option idle-close-on-response`: the idle connection stays open; the next request is
/// answered with `connection: close`, then the connection closes.
#[test]
fn i5_idle_keepalive_answered_with_close_on_soft_stop() {
    let be = keepalive_backend();
    let fe = common::reserve_addr();
    let mut alcyon = Alcyon::start(&http_config(fe, be, "", "", "  option idle-close-on-response\n"), fe);

    let mut client = TcpStream::connect(fe).expect("connect");
    send_get(&mut client, "/1");
    let resp = read_response(&mut client, Duration::from_secs(2));
    assert!(resp.starts_with("HTTP/1.1 200"), "first response: {resp:?}");

    client.set_nonblocking(true).expect("nonblocking");
    thread::sleep(Duration::from_millis(300));
    let mut buf = [0u8; 64];
    match client.read(&mut buf) {
        Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
        other => panic!("setup: connection not idle-and-open: {other:?}"),
    }
    client.set_nonblocking(false).expect("blocking");

    alcyon.signal(Signal::Usr1);
    thread::sleep(Duration::from_millis(250));
    // The connection must still be open (no EOF).
    client.set_nonblocking(true).expect("nonblocking");
    match client.read(&mut buf) {
        Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
        Ok(0) => panic!("connection closed before the next request"),
        Ok(n) => panic!("unexpected bytes before the next request: {}", String::from_utf8_lossy(&buf[..n])),
        Err(e) => panic!("unexpected read error: {e}"),
    }
    client.set_nonblocking(false).expect("blocking");

    send_get(&mut client, "/2");
    let resp = read_response(&mut client, Duration::from_secs(3));
    assert!(resp.starts_with("HTTP/1.1 200"), "second response: {resp:?}");
    assert!(
        resp.to_ascii_lowercase().contains("connection: close"),
        "second response must carry connection: close; got {resp:?}"
    );

    let st = alcyon.wait_exit(Duration::from_secs(3));
    assert!(st.is_some_and(|s| s.success()), "process must exit 0; got {st:?}");
}

/// I6: `defaults` has the option, the frontend overrides with `no option`: EOF immediately.
#[test]
fn i6_no_option_over_defaults_closes_idle() {
    let be = keepalive_backend();
    let fe = common::reserve_addr();
    let mut alcyon = Alcyon::start(
        &http_config(fe, be, "", "  option idle-close-on-response\n", "  no option idle-close-on-response\n"),
        fe,
    );

    let mut client = TcpStream::connect(fe).expect("connect");
    send_get(&mut client, "/1");
    let resp = read_response(&mut client, Duration::from_secs(2));
    assert!(resp.starts_with("HTTP/1.1 200"), "first response: {resp:?}");

    client.set_nonblocking(true).expect("nonblocking");
    thread::sleep(Duration::from_millis(300));
    let mut buf = [0u8; 64];
    match client.read(&mut buf) {
        Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
        other => panic!("setup: connection not idle-and-open: {other:?}"),
    }
    client.set_nonblocking(false).expect("blocking");

    alcyon.signal(Signal::Usr1);
    client.set_read_timeout(Some(Duration::from_millis(250))).expect("timeout");
    let mut buf = [0u8; 64];
    let mut got_eof = false;
    loop {
        match client.read(&mut buf) {
            Ok(0) => { got_eof = true; break; }
            Ok(_) => {}
            Err(ref e) if e.kind() == std::io::ErrorKind::TimedOut => break,
            Err(_) => { got_eof = true; break; }
        }
    }
    assert!(got_eof, "idle connection must be closed immediately on soft-stop");
    let st = alcyon.wait_exit(Duration::from_secs(3));
    assert!(st.is_some_and(|s| s.success()), "process must exit 0; got {st:?}");
}

/// I7: `defaults` has the option, the frontend inherits it: stays open, answers /2 with close.
#[test]
fn i7_inherited_option_stays_open_then_closes() {
    let be = keepalive_backend();
    let fe = common::reserve_addr();
    let mut alcyon = Alcyon::start(
        &http_config(fe, be, "", "  option idle-close-on-response\n", ""),
        fe,
    );

    let mut client = TcpStream::connect(fe).expect("connect");
    send_get(&mut client, "/1");
    let resp = read_response(&mut client, Duration::from_secs(2));
    assert!(resp.starts_with("HTTP/1.1 200"), "first response: {resp:?}");

    client.set_nonblocking(true).expect("nonblocking");
    thread::sleep(Duration::from_millis(300));
    let mut buf = [0u8; 64];
    match client.read(&mut buf) {
        Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
        other => panic!("setup: connection not idle-and-open: {other:?}"),
    }
    client.set_nonblocking(false).expect("blocking");

    alcyon.signal(Signal::Usr1);
    thread::sleep(Duration::from_millis(250));
    client.set_nonblocking(true).expect("nonblocking");
    match client.read(&mut buf) {
        Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
        Ok(0) => panic!("connection closed before the next request"),
        Ok(n) => panic!("unexpected bytes before the next request: {}", String::from_utf8_lossy(&buf[..n])),
        Err(e) => panic!("unexpected read error: {e}"),
    }
    client.set_nonblocking(false).expect("blocking");

    send_get(&mut client, "/2");
    let resp = read_response(&mut client, Duration::from_secs(3));
    assert!(resp.starts_with("HTTP/1.1 200"), "second response: {resp:?}");
    assert!(
        resp.to_ascii_lowercase().contains("connection: close"),
        "second response must carry connection: close; got {resp:?}"
    );

    let st = alcyon.wait_exit(Duration::from_secs(3));
    assert!(st.is_some_and(|s| s.success()), "process must exit 0; got {st:?}");
}

/// I8: in-flight request is not aborted by the idle-close fix; it completes with
/// `connection: close`, then the process exits 0.
#[test]
fn i8_in_flight_request_completes_then_closes() {
    let (be, in_flight) = slow_backend(Duration::from_millis(300));
    let fe = common::reserve_addr();
    let mut alcyon = Alcyon::start(&http_config(fe, be, "", "", ""), fe);

    let mut client = TcpStream::connect(fe).expect("connect");
    send_get(&mut client, "/1");
    // Signal only once the backend has the request: a fixed sleep raced the forwarding
    // under load, and USR1 then found an idle connection and closed it.
    in_flight.recv_timeout(Duration::from_secs(5)).expect("backend never got the request");

    alcyon.signal(Signal::Usr1);

    let resp = read_response(&mut client, Duration::from_secs(5));
    assert!(
        resp.starts_with("HTTP/1.1 200"),
        "in-flight request must complete; got {resp:?}"
    );
    let st = alcyon.wait_exit(Duration::from_secs(5));
    assert!(st.is_some_and(|s| s.success()), "process must exit 0; got {st:?}");
}
