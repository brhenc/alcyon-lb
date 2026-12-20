// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors.
//
// The log line of a request refused by a frontend `tcp-request content` rule.
//
// A frontend `tcp-request content reject`/`silent-drop` that matches on the request (e.g.
// `if { path /tc }`) ends the stream before HAProxy's HTTP analysers take the request in:
// `txn->uri` is never set, so `%r`, `%HU`, `%HM`, `%HP`, `%HQ`, `%HV` print `<BADREQ>` and
// `%hr` prints an empty capture block `{}`. This is measured on the oracle (3.5-dev11).
//
// Rows G3-G6 are controls: a request refused later (`http-request` rules, backend rules)
// logs the request as if it had been taken in, and must keep doing so.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use crate::common::{reserve_port, stop, wait_listening};

fn binary() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

fn write_config(path: &std::path::Path, port: u16, sentinel_port: u16, default_format: bool) {
    let log_format = if default_format {
        String::new()
    } else {
        "  log-format \"%ST|%ts|%HU|%HM|%HP|%HQ|%HV|%r|%hr|%U|%{+Q}[capture.req.hdr(0)]\"\n".to_string()
    };
    std::fs::write(
        path,
        format!(
            "global\n  log stdout format raw local0\ndefaults\n  log global\n  mode http\n  option httplog\n{log_format}  timeout client 5s\n  timeout server 5s\n  timeout connect 1s\nfrontend f\n  bind 127.0.0.1:{port}\n  capture request header host len 10\n  tcp-request content silent-drop if {{ path /tc }}\n  tcp-request content reject if {{ path /tr }}\n  http-request silent-drop if {{ path /hr }}\n  use_backend b if {{ path_beg /b }}\n  http-request return status 200 if !{{ path_beg /b }}\nfrontend s\n  bind 127.0.0.1:{sentinel_port}\n  http-request return status 200\nbackend b\n  tcp-request content reject if {{ path /br }}\n  http-request deny if {{ path /bd }}\n  http-request return status 200\n"
        ),
    )
    .unwrap();
}

struct Proxy {
    child: Child,
    log: mpsc::Receiver<String>,
}

fn start(port: u16, sentinel_port: u16, default_format: bool) -> Proxy {
    let dir = std::env::temp_dir().join(format!("tcp_reject_log_{}_{}", port, std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let cfg = dir.join("haproxy.cfg");
    write_config(&cfg, port, sentinel_port, default_format);
    let mut child = Command::new(binary())
        .arg("-f")
        .arg(&cfg)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn proxy");
    let stdout = child.stdout.take().unwrap();
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        for line in BufReader::new(stdout).lines() {
            let Ok(line) = line else { break };
            if tx.send(line).is_err() {
                break;
            }
        }
    });
    let fe_addr = std::net::SocketAddr::from(([127, 0, 0, 1], port));
    assert!(wait_listening(fe_addr), "frontend never listened");
    // The readiness connect logs a `<BADREQ>` line on the frontend; wait for it, then drain
    // anything after it. A 100 ms drain alone let a late readiness line (instrumented build,
    // loaded host) be taken for the request's line.
    let _ = rx.recv_timeout(Duration::from_secs(5));
    while let Ok(line) = rx.recv_timeout(Duration::from_millis(100)) {
        let _ = line;
    }
    Proxy { child, log: rx }
}

fn send_request(port: u16, path: &str) {
    let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let req = format!("GET {path} HTTP/1.1\r\nHost: x\r\n\r\n");
    s.write_all(req.as_bytes()).unwrap();
    let _ = s.shutdown(std::net::Shutdown::Both);
    let mut buf = [0u8; 65536];
    loop {
        match s.read(&mut buf) {
            Ok(0) => break,
            Ok(_) => continue,
            Err(_) => break,
        }
    }
}

fn frontend_line(rx: &mpsc::Receiver<String>, _frontend: &str) -> String {
    rx.recv_timeout(Duration::from_secs(5)).expect("no log line within 5s")
}

fn check_row(path: &str, expected: &str) {
    let port = reserve_port();
    let sentinel_port = reserve_port();
    let mut proxy = start(port, sentinel_port, false);
    send_request(port, path);
    let line = frontend_line(&proxy.log, "f");
    stop(&mut proxy.child);
    let _ = std::fs::remove_dir_all(std::env::temp_dir().join(format!("tcp_reject_log_{}_{}", port, std::process::id())));
    assert_eq!(line, expected, "log line for {path} differs from the oracle");
}

#[test]
fn g1_silent_drop_logs_no_request() {
    check_row(
        "/tc",
        "-1|PR|<BADREQ>|<BADREQ>|<BADREQ>|<BADREQ>|<BADREQ>|<BADREQ>|{}|40|\"\"",
    );
}

#[test]
fn g2_reject_logs_no_request() {
    check_row(
        "/tr",
        "-1|PR|<BADREQ>|<BADREQ>|<BADREQ>|<BADREQ>|<BADREQ>|<BADREQ>|{}|40|\"\"",
    );
}

#[test]
fn g3_http_request_silent_drop_logs_request() {
    check_row("/hr", "-1|PR|/hr|GET|/hr||HTTP/1.1|GET /hr HTTP/1.1|{x}|40|\"x\"");
}

#[test]
fn g4_backend_tcp_request_reject_logs_request() {
    check_row("/br", "-1|PR|/br|GET|/br||HTTP/1.1|GET /br HTTP/1.1|{x}|40|\"x\"");
}

#[test]
fn g5_backend_http_request_deny_logs_request() {
    check_row("/bd", "403|PR|/bd|GET|/bd||HTTP/1.1|GET /bd HTTP/1.1|{x}|40|\"x\"");
}

#[test]
fn g6_ok_logs_request() {
    check_row("/ok", "200|LR|/ok|GET|/ok||HTTP/1.1|GET /ok HTTP/1.1|{x}|40|\"x\"");
}

#[test]
fn default_httplog_line_for_a_refused_request() {
    let port = reserve_port();
    let sentinel_port = reserve_port();
    let mut proxy = start(port, sentinel_port, true);
    send_request(port, "/tc");
    let line = frontend_line(&proxy.log, "f");
    stop(&mut proxy.child);
    let _ = std::fs::remove_dir_all(std::env::temp_dir().join(format!("tcp_reject_log_{}_{}", port, std::process::id())));
    // `%ac` is a global counter; the row compares the rest of the line.
    let after_date = line.split("] ").nth(1).expect("no date in line").to_string();
    let normalized = normalize_actconn(&after_date);
    assert_eq!(
        normalized,
        "f f/<NOSRV> -1/-1/-1/-1/0 -1 0 - - PR-- <AC>/1/0/0/0 0/0 {} \"<BADREQ>\"",
        "default httplog line for /tc differs from the oracle"
    );
}

fn normalize_actconn(line: &str) -> String {
    // `%ac` is a global counter; replace it with a placeholder. The actconn group is the
    // five-number group right after the `%tsc` field (`PR-- `).
    let Some(i) = line.find("PR-- ") else { return line.to_string() };
    let (head, tail) = line.split_at(i + "PR-- ".len());
    let Some(j) = tail.find('/') else { return line.to_string() };
    let num = &tail[..j];
    if !num.chars().all(|c| c.is_ascii_digit()) {
        return line.to_string();
    }
    format!("{head}<AC>{}", &tail[j..])
}
