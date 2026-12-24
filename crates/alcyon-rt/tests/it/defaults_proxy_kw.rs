// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! Live rows for C0380, measured on HAProxy 3.6-dev1 with `T281_ORACLE`.
//! M1: `monitor-uri` in `defaults` is inherited by the frontend, which answers the
//! monitor page on that URI while ordinary requests still reach the backend.
//! L1: `log-steps` in `defaults` has no effect, so one request produces exactly one
//! log line (the close step), while `log-steps` on the frontend (L2) produces three.

use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream, UdpSocket};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

fn binary() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_owned())
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

fn backend(port: u16) -> std::thread::JoinHandle<()> {
    std::thread::spawn(move || {
        let listener = TcpListener::bind(("127.0.0.1", port)).unwrap();
        for stream in listener.incoming() {
            let Ok(mut s) = stream else { break };
            let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
            let mut buf = [0u8; 1024];
            let _ = s.read(&mut buf);
            let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\nConnection: close\r\n\r\nbe!\r\n");
            let _ = s.shutdown(Shutdown::Both);
        }
    })
}

struct Proc {
    child: std::process::Child,
}

impl Drop for Proc {
    fn drop(&mut self) {
        crate::common::stop(&mut self.child);
    }
}

/// Start a backend and the proxy with `{fe}`, `{be}`, `{log}` substituted in `cfg`.
fn start(cfg: &str, name: &str) -> (Proc, u16, UdpSocket) {
    let fe = free_port();
    let be = free_port();
    let collector = UdpSocket::bind("127.0.0.1:0").unwrap();
    let log_port = collector.local_addr().unwrap().port();
    let text = cfg
        .replace("{fe}", &fe.to_string())
        .replace("{be}", &be.to_string())
        .replace("{log}", &log_port.to_string());
    let dir = std::env::temp_dir().join(format!("defaults_proxy_kw_{name}_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("cfg");
    std::fs::write(&path, text).unwrap();
    let _backend = backend(be);
    std::mem::forget(_backend);
    let mut child = Command::new(binary())
        .args(["-db", "-f"])
        .arg(&path)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if TcpStream::connect(("127.0.0.1", fe)).is_ok() {
            break;
        }
        assert!(Instant::now() < deadline, "proxy never listened on {fe}");
        if let Some(status) = child.try_wait().unwrap() {
            panic!("proxy exited early: {status}");
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    (Proc { child }, fe, collector)
}

fn http_get(port: u16, target: &str) -> String {
    let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    s.write_all(format!("GET {target} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n").as_bytes()).unwrap();
    let mut out = Vec::new();
    s.read_to_end(&mut out).unwrap();
    String::from_utf8_lossy(&out).into_owned()
}

fn drain_lines(sock: &UdpSocket, wait: Duration) -> Vec<String> {
    sock.set_read_timeout(Some(Duration::from_millis(150))).unwrap();
    let deadline = Instant::now() + wait;
    let mut lines = Vec::new();
    let mut buf = [0u8; 4096];
    while Instant::now() < deadline {
        match sock.recv(&mut buf) {
            Ok(n) => {
                let line = String::from_utf8_lossy(&buf[..n]).into_owned();
                // The readiness probe's (it connects and leaves): on a loaded host it comes late.
                if !line.contains("<BADREQ>") {
                    lines.push(line);
                }
            }
            Err(_) => break,
        }
    }
    lines
}

#[test]
fn m1_monitor_uri_in_defaults_is_served_by_the_frontend() {
    let (_proc, fe, _log) = start(
        "global\n  maxconn 100\ndefaults\n  mode http\n  monitor-uri /healthz\nfrontend fe\n  bind 127.0.0.1:{fe}\n  default_backend be\nbackend be\n  server s1 127.0.0.1:{be}\n",
        "m1",
    );
    let monitor = http_get(fe, "/healthz");
    assert!(monitor.starts_with("HTTP/1.1 200"), "monitor status: {monitor}");
    assert!(monitor.contains("Service ready."), "monitor body: {monitor}");
    let plain = http_get(fe, "/");
    assert!(plain.contains("be!"), "ordinary request: {plain}");
}

const LOG_CFG: &str = "global\n  maxconn 100\ndefaults\n  mode http\n  option httplog\n{steps}\nfrontend fe\n  bind 127.0.0.1:{fe}\n{fe_steps}  log udp@127.0.0.1:{log} local0\n  default_backend be\nbackend be\n  server s1 127.0.0.1:{be}\n";

#[test]
fn l1_log_steps_in_defaults_logs_only_once() {
    let cfg = LOG_CFG.replace("{steps}", "  log-steps request,response,close").replace("{fe_steps}", "");
    let (_proc, fe, collector) = start(&cfg, "l1");
    // Discard the line from the bare-connect readiness probe.
    let _ = drain_lines(&collector, Duration::from_millis(300));
    let resp = http_get(fe, "/");
    assert!(resp.contains("be!"), "request: {resp}");
    let lines = drain_lines(&collector, Duration::from_secs(3));
    assert_eq!(lines.len(), 1, "defaults log-steps must have no effect: {lines:?}");
}

#[test]
fn l2_log_steps_in_frontend_logs_each_step() {
    let cfg = LOG_CFG.replace("{steps}", "").replace("{fe_steps}", "  log-steps request,response,close\n");
    let (_proc, fe, collector) = start(&cfg, "l2");
    // Discard the line from the bare-connect readiness probe.
    let _ = drain_lines(&collector, Duration::from_millis(300));
    let resp = http_get(fe, "/");
    assert!(resp.contains("be!"), "request: {resp}");
    let lines = drain_lines(&collector, Duration::from_secs(3));
    assert_eq!(lines.len(), 3, "frontend log-steps request,response,close: {lines:?}");
}
