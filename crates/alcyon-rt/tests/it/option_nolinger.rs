// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
//! `option nolinger` (`PR_O_TCP_NOLING`): closing a socket on the side(s) where the option is
//! set closes it with `SO_LINGER { l_onoff: 1, l_linger: 0 }`, so the kernel sends a TCP RST
//! instead of a FIN.
//!
//! Every expected value was measured on HAProxy 3.5-dev11 (the oracle). Set
//! `T281_ORACLE=/path/to/haproxy` to run these tests against `HAProxy`: it passes all.

use crate::common;

use std::io::{Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::process::{Child, Command, Stdio};
use std::sync::{mpsc, Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};
use tempfile::NamedTempFile;

/// The binary under test: the oracle when `T281_ORACLE` is set.
fn bin() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

struct Proxy {
    child: Child,
    logs: mpsc::Receiver<String>,
    _cfg: NamedTempFile,
}

impl Drop for Proxy {
    fn drop(&mut self) {
        common::stop(&mut self.child);
    }
}

impl Proxy {
    fn output(&mut self) -> String {
        let mut out = String::new();
        while let Ok(line) = self.logs.try_recv() {
            out.push_str(&line);
        }
        out
    }
}


/// Whether something is `LISTEN`ing on `addr`'s port, from `/proc/net/tcp`: no probe
/// connection (an empty one is a session to the proxy, and `mode http` would log it).
fn wait_listened(fe: SocketAddr) -> bool {
    let want = format!(":{:04x}", fe.port());
    if let Ok(s) = std::fs::read_to_string("/proc/net/tcp") {
        for line in s.lines().skip(1) {
            let f: Vec<&str> = line.split_whitespace().collect();
            if f.len() > 3 && f[1].to_ascii_lowercase().ends_with(&want) && f[3] == "0A" {
                return true;
            }
        }
    }
    false
}

/// Spawn the binary with `cfg`; returns the proxy and its captured stderr.
fn spawn_proxy(cfg: &str, fe: SocketAddr) -> Proxy {
    let mut f = NamedTempFile::new().expect("tmp");
    f.write_all(cfg.as_bytes()).expect("cfg");
    let mut child = Command::new(bin())
        .arg("-f")
        .arg(f.path())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn");
    let (tx, rx) = mpsc::channel();
    if let Some(mut se) = child.stderr.take() {
        thread::spawn(move || {
            let mut buf = String::new();
            let mut b = [0u8; 4096];
            loop {
                match se.read(&mut b) {
                    Ok(0) => break,
                    Ok(n) => {
                        buf.push_str(&String::from_utf8_lossy(&b[..n]));
                        let _ = tx.send(buf.clone());
                        buf.clear();
                    }
                    Err(_) => break,
                }
            }
        });
    }
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut listened = false;
    while Instant::now() < deadline {
        if wait_listened(fe) {
            listened = true;
            break;
        }
        if matches!(child.try_wait(), Ok(Some(_))) {
            break;
        }
        thread::sleep(Duration::from_millis(10));
    }
    assert!(listened, "proxy never listened");
    Proxy { child, logs: rx, _cfg: f }
}

/// What the peer saw when the proxy closed its socket: `FIN` or `RST`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Close {
    Fin,
    Rst,
}

/// A `mode tcp` backend: reads `ping`, writes `pong`, then reads once more and records
/// whether the proxy closed the socket with a FIN (`recv` -> 0) or an RST (`ECONNRESET`).
fn spawn_backend(addr: SocketAddr, seen: Arc<Mutex<Option<Close>>>) -> SocketAddr {
    let l = TcpListener::bind(addr).expect("bind");
    thread::spawn(move || {
        let Ok((mut s, _)) = l.accept() else { return };
        let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
        let mut buf = [0u8; 1024];
        let mut got = Vec::new();
        loop {
            match s.read(&mut buf) {
                Ok(0) => {
                    *seen.lock().unwrap() = Some(Close::Fin);
                    return;
                }
                Err(e) => {
                    assert_eq!(
                        e.kind(),
                        std::io::ErrorKind::ConnectionReset,
                        "backend unexpected read error: {e}"
                    );
                    *seen.lock().unwrap() = Some(Close::Rst);
                    return;
                }
                Ok(n) => {
                    got.extend_from_slice(&buf[..n]);
                    if got.windows(4).any(|w| w == b"ping") {
                        let _ = s.write_all(b"pong");
                        break;
                    }
                }
            }
        }
        // After the pong, read until the proxy closes the socket.
        loop {
            match s.read(&mut buf) {
                Ok(0) => {
                    *seen.lock().unwrap() = Some(Close::Fin);
                    return;
                }
                Err(e) => {
                    assert_eq!(
                        e.kind(),
                        std::io::ErrorKind::ConnectionReset,
                        "backend unexpected read error: {e}"
                    );
                    *seen.lock().unwrap() = Some(Close::Rst);
                    return;
                }
                Ok(_) => {}
            }
        }
    });
    addr
}

/// A client: connects, sends `ping`, reads `pong`, half-closes write, then records whether
/// the proxy closed the socket with a FIN or an RST.
fn client_close_observed(fe: SocketAddr) -> Close {
    let mut s = TcpStream::connect(fe).expect("connect");
    s.set_read_timeout(Some(Duration::from_secs(5))).expect("read timeout");
    s.write_all(b"ping").expect("write");
    let mut buf = [0u8; 64];
    let mut got = Vec::new();
    loop {
        match s.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                got.extend_from_slice(&buf[..n]);
                if got.windows(4).any(|w| w == b"pong") {
                    break;
                }
            }
            Err(_) => break,
        }
    }
    let _ = s.shutdown(Shutdown::Write);
    loop {
        match s.read(&mut buf) {
            Ok(0) => return Close::Fin,
            Ok(_) => {}
            Err(e) => {
                assert_eq!(
                    e.kind(),
                    std::io::ErrorKind::ConnectionReset,
                    "client unexpected read error: {e}"
                );
                return Close::Rst;
            }
        }
    }
}

/// A `mode tcp` config with the given `frontend`/`backend`/`listen`/`defaults` option lines.
fn tcp_config(fe_addr: SocketAddr, be_addr: SocketAddr, defaults_extra: &str, fe_extra: &str, be_extra: &str) -> String {
    format!(
        "global\n  nbthread 1\ndefaults\n  mode tcp\n  timeout connect 5s\n  timeout client 5s\n  timeout server 5s\n{defaults_extra}\
         frontend fe\n  bind {fe_addr}\n  default_backend be\n{fe_extra}\
         backend be\n  server srv 127.0.0.1:{}\n{be_extra}",
        be_addr.port()
    )
}

fn listen_config(fe_addr: SocketAddr, be_addr: SocketAddr, listen_extra: &str) -> String {
    format!(
        "global\n  nbthread 1\ndefaults\n  mode tcp\n  timeout connect 5s\n  timeout client 5s\n  timeout server 5s\n\
         listen li\n  bind {fe_addr}\n  default_backend be\n{listen_extra}\
         backend be\n  server srv 127.0.0.1:{}\n",
        be_addr.port()
    )
}

fn defaults_config(fe_addr: SocketAddr, be_addr: SocketAddr, defaults_extra: &str, fe_extra: &str, be_extra: &str) -> String {
    format!(
        "global\n  nbthread 1\ndefaults\n  mode tcp\n  timeout connect 5s\n  timeout client 5s\n  timeout server 5s\n{defaults_extra}\
         frontend fe\n  bind {fe_addr}\n  default_backend be\n{fe_extra}\
         backend be\n  server srv 127.0.0.1:{}\n{be_extra}",
        be_addr.port()
    )
}

/// Rows N2-N7: the client and the backend both observe the close.
fn check_close(cfg: &str, fe: SocketAddr, be: SocketAddr) -> (Close, Close) {
    let seen = Arc::new(Mutex::new(None));
    let be_addr = spawn_backend(be, Arc::clone(&seen));
    assert_eq!(be_addr, be, "backend addr mismatch");
    let mut proxy = spawn_proxy(cfg, fe);
    let client_close = client_close_observed(fe);
    let deadline = Instant::now() + Duration::from_secs(5);
    let backend_close = loop {
        if let Some(c) = *seen.lock().unwrap() {
            break c;
        }
        if Instant::now() >= deadline {
            panic!("backend never observed the close");
        }
        thread::sleep(Duration::from_millis(10));
    };
    let _ = proxy.output();
    (client_close, backend_close)
}

#[test]
fn n2_default_fin_both() {
    let fe = common::reserve_addr();
    let be = common::reserve_addr();
    let cfg = tcp_config(fe, be, "", "", "");
    let (client, backend) = check_close(&cfg, fe, be);
    assert_eq!(client, Close::Fin, "client");
    assert_eq!(backend, Close::Fin, "backend");
}

#[test]
fn n3_frontend_nolinger() {
    let fe = common::reserve_addr();
    let be = common::reserve_addr();
    let cfg = tcp_config(fe, be, "", "  option nolinger\n", "");
    let (client, backend) = check_close(&cfg, fe, be);
    assert_eq!(client, Close::Rst, "client");
    assert_eq!(backend, Close::Fin, "backend");
}

#[test]
fn n4_backend_nolinger() {
    let fe = common::reserve_addr();
    let be = common::reserve_addr();
    let cfg = tcp_config(fe, be, "", "", "  option nolinger\n");
    let (client, backend) = check_close(&cfg, fe, be);
    assert_eq!(client, Close::Fin, "client");
    assert_eq!(backend, Close::Rst, "backend");
}

#[test]
fn n5_both_nolinger() {
    let fe = common::reserve_addr();
    let be = common::reserve_addr();
    let cfg = tcp_config(fe, be, "", "  option nolinger\n", "  option nolinger\n");
    let (client, backend) = check_close(&cfg, fe, be);
    assert_eq!(client, Close::Rst, "client");
    assert_eq!(backend, Close::Rst, "backend");
}

#[test]
fn n5_listen_nolinger() {
    let fe = common::reserve_addr();
    let be = common::reserve_addr();
    let cfg = listen_config(fe, be, "  option nolinger\n");
    let (client, backend) = check_close(&cfg, fe, be);
    // Measured on HAProxy 3.5-dev11: `option nolinger` in a listen section applies to the
    // listen's bind (client) side only; the default_backend is a separate proxy and does not
    // inherit it. The client sees RST, the backend sees FIN.
    assert_eq!(client, Close::Rst, "client");
    assert_eq!(backend, Close::Fin, "backend");
}

#[test]
fn n5_listen_direct_server_nolinger() {
    let fe = common::reserve_addr();
    let be = common::reserve_addr();
    let cfg = format!(
        "global\n  nbthread 1\ndefaults\n  mode tcp\n  timeout connect 5s\n  timeout client 5s\n  timeout server 5s\n\
         listen li\n  bind {fe}\n  option nolinger\n  server srv 127.0.0.1:{}\n",
        be.port()
    );
    let (client, backend) = check_close(&cfg, fe, be);
    assert_eq!(client, Close::Rst, "client");
    assert_eq!(backend, Close::Rst, "backend");
}

#[test]
fn n5_defaults_nolinger() {
    let fe = common::reserve_addr();
    let be = common::reserve_addr();
    let cfg = defaults_config(fe, be, "  option nolinger\n", "", "");
    let (client, backend) = check_close(&cfg, fe, be);
    assert_eq!(client, Close::Rst, "client");
    assert_eq!(backend, Close::Rst, "backend");
}

#[test]
fn n6_backend_overrides_defaults() {
    let fe = common::reserve_addr();
    let be = common::reserve_addr();
    let cfg = defaults_config(fe, be, "  option nolinger\n", "", "  no option nolinger\n");
    let (client, backend) = check_close(&cfg, fe, be);
    assert_eq!(client, Close::Rst, "client");
    assert_eq!(backend, Close::Fin, "backend");
}

#[test]
fn n7_frontend_overrides_defaults() {
    let fe = common::reserve_addr();
    let be = common::reserve_addr();
    let cfg = defaults_config(fe, be, "  option nolinger\n", "  no option nolinger\n", "");
    let (client, backend) = check_close(&cfg, fe, be);
    assert_eq!(client, Close::Fin, "client");
    assert_eq!(backend, Close::Rst, "backend");
}

/// N1: `option nolinger` in `frontend`, `backend`, `listen` or `defaults` is accepted with
/// no warning.
#[test]
fn n1_no_warning() {
    let fe = common::reserve_addr();
    let be = common::reserve_addr();
    let cfg = tcp_config(fe, be, "", "  option nolinger\n", "");
    let mut proxy = spawn_proxy(&cfg, fe);
    let out = proxy.output();
    assert!(!out.contains("nolinger"), "frontend: unexpected warning: {out}");

    let fe = common::reserve_addr();
    let be = common::reserve_addr();
    let cfg = tcp_config(fe, be, "", "", "  option nolinger\n");
    let mut proxy = spawn_proxy(&cfg, fe);
    let out = proxy.output();
    assert!(!out.contains("nolinger"), "backend: unexpected warning: {out}");

    let fe = common::reserve_addr();
    let be = common::reserve_addr();
    let cfg = listen_config(fe, be, "  option nolinger\n");
    let mut proxy = spawn_proxy(&cfg, fe);
    let out = proxy.output();
    assert!(!out.contains("nolinger"), "listen: unexpected warning: {out}");

    let fe = common::reserve_addr();
    let be = common::reserve_addr();
    let cfg = defaults_config(fe, be, "  option nolinger\n", "", "");
    let mut proxy = spawn_proxy(&cfg, fe);
    let out = proxy.output();
    assert!(!out.contains("nolinger"), "defaults: unexpected warning: {out}");
}

/// N8: `mode http` with `option nolinger` in `frontend` and `backend`: a normal HTTP/1.1
/// `Connection: close` request succeeds with the full body before the close.
#[test]
fn n8_http_no_truncation() {
    let fe = common::reserve_addr();
    let be = common::reserve_addr();
    let l = TcpListener::bind(be).expect("bind");
    thread::spawn(move || {
        let Ok((mut s, _)) = l.accept() else { return };
        let mut buf = [0u8; 4096];
        let mut got = Vec::new();
        loop {
            match s.read(&mut buf) {
                Ok(0) => return,
                Ok(n) => {
                    got.extend_from_slice(&buf[..n]);
                    if got.windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                }
                Err(_) => return,
            }
        }
        let resp = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
        let _ = s.write_all(resp);
        let _ = s.shutdown(Shutdown::Both);
        let _ = s.read(&mut buf);
    });
    let cfg = format!(
        "global\n  nbthread 1\ndefaults\n  mode http\n  timeout connect 5s\n  timeout client 5s\n  timeout server 5s\n\
         frontend fe\n  bind {fe}\n  default_backend be\n  option nolinger\n\
         backend be\n  server srv 127.0.0.1:{}\n  option nolinger\n",
        be.port()
    );
    let _proxy = spawn_proxy(&cfg, fe);
    let mut s = TcpStream::connect(fe).expect("connect");
    s.set_read_timeout(Some(Duration::from_secs(5))).expect("read timeout");
    s.write_all(b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n").expect("write");
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        match s.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                out.extend_from_slice(&buf[..n]);
                if out.ends_with(b"\r\n\r\nok") {
                    break;
                }
            }
            Err(e) => panic!("client unexpected read error: {e}"),
        }
    }
    let text = String::from_utf8_lossy(&out);
    assert!(text.contains("200 OK"), "response missing 200 OK: {text}");
    assert!(text.ends_with("ok"), "body truncated: {text}");
}


/// N9: `mode http` with `option nolinger` and `pool-purge-delay 0` in the backend: the
/// reusable server connection is refused by the idle pool (purge delay 0) and closed with
/// RST (`SO_LINGER {1,0}`), not FIN.
#[test]
fn n9_http_keep_fails_closes_with_rst() {
    let fe = common::reserve_addr();
    let be = common::reserve_addr();
    let seen = Arc::new(Mutex::new(None));
    let seen_clone = Arc::clone(&seen);
    let l = TcpListener::bind(be).expect("bind");
    thread::spawn(move || {
        let Ok((mut s, _)) = l.accept() else { return };
        let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
        let mut buf = [0u8; 4096];
        let mut got = Vec::new();
        loop {
            match s.read(&mut buf) {
                Ok(0) => return,
                Ok(n) => {
                    got.extend_from_slice(&buf[..n]);
                    if got.windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                }
                Err(_) => return,
            }
        }
        let resp = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
        let _ = s.write_all(resp);
        // Read until the proxy closes the socket; record FIN or RST.
        loop {
            match s.read(&mut buf) {
                Ok(0) => {
                    *seen_clone.lock().unwrap() = Some(Close::Fin);
                    return;
                }
                Err(e) => {
                    assert_eq!(
                        e.kind(),
                        std::io::ErrorKind::ConnectionReset,
                        "backend unexpected read error: {e}"
                    );
                    *seen_clone.lock().unwrap() = Some(Close::Rst);
                    return;
                }
                Ok(_) => {}
            }
        }
    });
    let cfg = format!(
        "global\n  nbthread 1\ndefaults\n  mode http\n  timeout connect 5s\n  timeout client 5s\n  timeout server 5s\n\
         frontend fe\n  bind {fe}\n  default_backend be\n  option nolinger\n\
         backend be\n  server srv 127.0.0.1:{} pool-purge-delay 0\n  option nolinger\n",
        be.port()
    );
    let _proxy = spawn_proxy(&cfg, fe);
    let mut s = TcpStream::connect(fe).expect("connect");
    s.set_read_timeout(Some(Duration::from_secs(5))).expect("read timeout");
    s.write_all(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n").expect("write");
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        match s.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                out.extend_from_slice(&buf[..n]);
                if out.ends_with(b"\r\n\r\nok") {
                    break;
                }
            }
            Err(e) => panic!("client unexpected read error: {e}"),
        }
    }
    let text = String::from_utf8_lossy(&out);
    assert!(text.contains("200 OK"), "response missing 200 OK: {text}");
    assert!(text.ends_with("ok"), "body truncated: {text}");
    // The client closes; the session ends between requests, the server connection goes back
    // to the pool and is refused (purge delay 0), closing with RST.
    drop(s);
    let deadline = Instant::now() + Duration::from_secs(5);
    let backend_close = loop {
        if let Some(c) = *seen.lock().unwrap() {
            break c;
        }
        if Instant::now() >= deadline {
            panic!("backend never observed the close");
        }
        thread::sleep(Duration::from_millis(10));
    };
    assert_eq!(backend_close, Close::Rst, "backend");
}
