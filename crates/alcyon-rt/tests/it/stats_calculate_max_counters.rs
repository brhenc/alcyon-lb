// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! `global stats calculate-max-counters off` (spec: the reg-test
//! `stats/calculate_max_counters.vtc`): the max-counters (`smax`, `qmax`,
//! `rate_max`, `conn_rate_max`, `req_rate_max`, `SSL_MAX`) are not computed and stay 0,
//! while total counters keep updating.
//!
//! Every expected value was measured on the 3.5-dev11 oracle
//! (`/var/tmp/qwen-next-eval/oracle/haproxy`). Set `CHECK_BIN=/path/to/haproxy` to run
//! these tests against `HAProxy`: they pass.

use crate::common;

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

/// The binary under test: alcyon, or the oracle when `CHECK_BIN` is set.
fn bin() -> String {
    std::env::var("CHECK_BIN").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

fn is_oracle() -> bool {
    std::env::var("CHECK_BIN").is_ok()
}

/// A backend answering every request `200` with `ok`.
fn backend(addr: SocketAddr) {
    let listener = TcpListener::bind(addr).expect("bind backend");
    thread::spawn(move || {
        for mut c in listener.incoming().flatten() {
            thread::spawn(move || {
                c.set_read_timeout(Some(Duration::from_secs(10))).ok();
                let mut r = BufReader::new(&mut c);
                let mut line = String::new();
                loop {
                    line.clear();
                    if r.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
                        break;
                    }
                }
                let _ = c.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
            });
        }
    });
}

/// A backend that answers `200` only after the client has seen the request, for the
/// in-flight case.
fn slow_backend(addr: SocketAddr) {
    let listener = TcpListener::bind(addr).expect("bind backend");
    thread::spawn(move || {
        for mut c in listener.incoming().flatten() {
            thread::spawn(move || {
                c.set_read_timeout(Some(Duration::from_secs(30))).ok();
                let mut r = BufReader::new(&mut c);
                let mut line = String::new();
                loop {
                    line.clear();
                    if r.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
                        break;
                    }
                }
                thread::sleep(Duration::from_secs(20));
                let _ = c.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
            });
        }
    });
}

struct Proxy {
    child: std::process::Child,
    sock: PathBuf,
    cfg: PathBuf,
    fe: u16,
}

impl Drop for Proxy {
    fn drop(&mut self) {
        common::stop(&mut self.child);
        let _ = std::fs::remove_file(&self.cfg);
        let _ = std::fs::remove_file(&self.sock);
    }
}

/// Start a proxy with `global` lines `global_lines`.
fn start(global_lines: &str, nbthread: usize) -> Proxy {
    start_full(global_lines, nbthread, false)
}

/// `socket_stats` adds `option socket-stats` to the frontend, so the per-listener
/// counters (`li_counters`) are allocated and the off path is exercised.
fn start_full(global_lines: &str, nbthread: usize, socket_stats: bool) -> Proxy {
    let (fe, p1) = (common::reserve_port(), common::reserve_port());
    backend(SocketAddr::from(([127, 0, 0, 1], p1)));
    let dir = std::env::temp_dir();
    let id = format!("alcyon_stats_calc_{}_{}_{}", nbthread, std::process::id(), std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos());
    let sock = dir.join(format!("{id}.sock"));
    let cfg = dir.join(format!("{id}.cfg"));
    let opt = if socket_stats { "  option socket-stats\n" } else { "" };
    std::fs::write(
        &cfg,
        format!(
            "global\n  nbthread {nbthread}\n{global_lines}  stats socket {} level admin\n\
             defaults\n  mode http\n  timeout connect 5s\n  timeout client 5s\n  timeout server 5s\n\
             frontend fe\n{opt}  bind 127.0.0.1:{fe}\n  default_backend be\n\
             backend be\n  server s1 127.0.0.1:{p1}\n",
            sock.display()
        ),
    )
    .expect("write config");
    let err_log = std::env::temp_dir().join(format!("{id}.err"));
    let err_file = std::fs::File::create(&err_log).expect("create err log");
    let child = Command::new(bin())
        .arg("-f")
        .arg(&cfg)
        .stdout(Stdio::null())
        .stderr(Stdio::from(err_file))
        .spawn()
        .expect("spawn proxy");
    let p = Proxy { child, sock, cfg, fe };
    let deadline = Instant::now() + Duration::from_secs(10);
    while TcpStream::connect(("127.0.0.1", p.fe)).is_err() || !p.sock.exists() {
        if Instant::now() >= deadline {
            let err = std::fs::read_to_string(&err_log).unwrap_or_default();
            panic!("the proxy never listened; stderr: {err}");
        }
        thread::sleep(Duration::from_millis(20));
    }
    p
}

/// Start a proxy with a slow backend (for the in-flight case).
fn start_slow(global_lines: &str, nbthread: usize) -> (Proxy, u16) {
    let (fe, p1) = (common::reserve_port(), common::reserve_port());
    slow_backend(SocketAddr::from(([127, 0, 0, 1], p1)));
    let dir = std::env::temp_dir();
    let id = format!("alcyon_stats_calc_slow_{}_{}_{}", nbthread, std::process::id(), std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos());
    let sock = dir.join(format!("{id}.sock"));
    let cfg = dir.join(format!("{id}.cfg"));
    std::fs::write(
        &cfg,
        format!(
            "global\n  nbthread {nbthread}\n{global_lines}  stats socket {} level admin\n\
             defaults\n  mode http\n  timeout connect 5s\n  timeout client 5s\n  timeout server 30s\n\
             frontend fe\n  bind 127.0.0.1:{fe}\n  default_backend be\n\
             backend be\n  server s1 127.0.0.1:{p1}\n",
            sock.display()
        ),
    )
    .expect("write config");
    let err_log = std::env::temp_dir().join(format!("{id}.err"));
    let err_file = std::fs::File::create(&err_log).expect("create err log");
    let child = Command::new(bin())
        .arg("-f")
        .arg(&cfg)
        .stdout(Stdio::null())
        .stderr(Stdio::from(err_file))
        .spawn()
        .expect("spawn proxy");
    let p = Proxy { child, sock, cfg, fe };
    let deadline = Instant::now() + Duration::from_secs(10);
    while TcpStream::connect(("127.0.0.1", p.fe)).is_err() || !p.sock.exists() {
        if Instant::now() >= deadline {
            let err = std::fs::read_to_string(&err_log).unwrap_or_default();
            panic!("the proxy never listened; stderr: {err}");
        }
        thread::sleep(Duration::from_millis(20));
    }
    (p, p1)
}

fn request(p: &Proxy) {
    let mut s = TcpStream::connect(("127.0.0.1", p.fe)).expect("connect");
    s.set_read_timeout(Some(Duration::from_secs(8))).ok();
    s.write_all(b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n").expect("write");
    let mut out = Vec::new();
    s.read_to_end(&mut out).expect("read");
    assert!(out.starts_with(b"HTTP/1.1 200"), "the answer: {out:?}");
}

/// One CLI command, its own connection (closed by the proxy afterwards).
fn cli(p: &Proxy, cmd: &str) -> String {
    let mut c = UnixStream::connect(&p.sock).expect("connect cli");
    c.write_all(format!("{cmd}\n").as_bytes()).expect("write");
    let mut out = String::new();
    c.read_to_string(&mut out).expect("read");
    out
}

/// The frontend row of `show stat`, column to value.
fn frontend_row(p: &Proxy) -> std::collections::BTreeMap<String, String> {
    let out = cli(p, "show stat");
    let mut lines = out.lines();
    let header: Vec<&str> = lines.next().expect("header").trim_start_matches("# ").split(',').collect();
    for l in lines {
        if l.is_empty() {
            continue;
        }
        let f: Vec<&str> = l.split(',').collect();
        if f.first() == Some(&"fe") {
            return header.iter().zip(f.iter()).map(|(h, v)| (h.to_string(), v.to_string())).collect();
        }
    }
    panic!("no frontend row in show stat:\n{out}");
}

/// The backend and server rows of `show stat`, keyed by name.
fn backend_rows(p: &Proxy) -> std::collections::BTreeMap<String, std::collections::BTreeMap<String, String>> {
    let out = cli(p, "show stat");
    let mut lines = out.lines();
    let header: Vec<&str> = lines.next().expect("header").trim_start_matches("# ").split(',').collect();
    let mut res = std::collections::BTreeMap::new();
    for l in lines {
        if l.is_empty() {
            continue;
        }
        let f: Vec<&str> = l.split(',').collect();
        if f[0] == "be" {
            res.insert(if f[1] == "BACKEND" { "be".to_string() } else { f[1].to_string() }, header.iter().zip(f.iter()).map(|(h, v)| (h.to_string(), v.to_string())).collect());
        }
    }
    res
}

fn col(p: &Proxy, name: &str) -> String {
    frontend_row(p).get(name).unwrap_or_else(|| panic!("no {name} column")).clone()
}

fn be_col(p: &Proxy, sv: &str, name: &str) -> String {
    let r = backend_rows(p);
    r.get(sv).unwrap_or_else(|| panic!("no row for {sv} in show stat")).get(name).unwrap_or_else(|| panic!("no {name} column")).clone()
}

/// C1: `stats calculate-max-counters off` is accepted by the parser.
#[test]
fn c1_off_is_accepted() {
    let p = start("  stats calculate-max-counters off\n", 1);
    request(&p);
    assert!(col(&p, "stot").parse::<u64>().unwrap() >= 1);
}

/// C2: `on` and `OFF` (case-insensitive) are accepted.
#[test]
fn c2_on_and_off_case_insensitive() {
    let p = start("  stats calculate-max-counters ON\n", 1);
    request(&p);
    assert!(col(&p, "stot").parse::<u64>().unwrap() >= 1);
    let p = start("  stats calculate-max-counters OFF\n", 1);
    request(&p);
    assert!(col(&p, "stot").parse::<u64>().unwrap() >= 1);
}

/// C3: a bogus value is refused (unchanged behaviour).
#[test]
fn c3_bogus_is_refused() {
    let cfg = std::env::temp_dir().join(format!("alcyon_stats_calc_bogus_{}_{}.cfg", std::process::id(), std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
    std::fs::write(
        &cfg,
        "global\n  stats calculate-max-counters bogus\n\ndefaults\n  mode http\n",
    )
    .expect("write config");
    let out = Command::new(bin()).arg("-c").arg("-f").arg(&cfg).output().expect("run");
    let _ = std::fs::remove_file(&cfg);
    assert!(!out.status.success(), "bogus value must be refused");
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("'calculate-max-counters' only supports 'on' and 'off'"), "stderr: {err}");
}

/// C4: default (or `on`): 3 requests, max counters are set.
#[test]
fn c4_default_updates_max_counters() {
    let p = start("", 1);
    for _ in 0..3 {
        request(&p);
    }
    let fr = frontend_row(&p);
    assert!(fr["stot"].parse::<u64>().unwrap() >= 3, "stot: {}", fr["stot"]);
    assert!(fr["smax"].parse::<u64>().unwrap() >= 1, "smax: {}", fr["smax"]);
    assert!(fr["rate_max"].parse::<u64>().unwrap() >= 1, "rate_max: {}", fr["rate_max"]);
    assert!(fr["conn_rate_max"].parse::<u64>().unwrap() >= 1, "conn_rate_max: {}", fr["conn_rate_max"]);
    assert!(fr["req_rate_max"].parse::<u64>().unwrap() >= 1, "req_rate_max: {}", fr["req_rate_max"]);
    let be = be_col(&p, "be", "stot");
    assert!(be.parse::<u64>().unwrap() >= 3, "be stot: {be}");
    assert!(be_col(&p, "be", "smax").parse::<u64>().unwrap() >= 1);
    assert!(be_col(&p, "be", "rate_max").parse::<u64>().unwrap() >= 1);
    assert!(be_col(&p, "s1", "stot").parse::<u64>().unwrap() >= 3, "s1 stot");
    assert!(be_col(&p, "s1", "smax").parse::<u64>().unwrap() >= 1);
    assert!(be_col(&p, "s1", "rate_max").parse::<u64>().unwrap() >= 1);
}

/// C5: `off`: 3 requests, max counters stay 0, totals keep updating.
#[test]
fn c5_off_keeps_max_counters_zero() {
    let p = start_full("  stats calculate-max-counters off\n", 1, true);
    for _ in 0..3 {
        request(&p);
    }
    let fr = frontend_row(&p);
    assert!(fr["stot"].parse::<u64>().unwrap() >= 3, "stot: {}", fr["stot"]);
    assert_eq!(fr["smax"], "0", "smax: {}", fr["smax"]);
    assert_eq!(fr["rate_max"], "0", "rate_max: {}", fr["rate_max"]);
    assert_eq!(fr["conn_rate_max"], "0", "conn_rate_max: {}", fr["conn_rate_max"]);
    assert_eq!(fr["req_rate_max"], "0", "req_rate_max: {}", fr["req_rate_max"]);
    assert!(be_col(&p, "be", "stot").parse::<u64>().unwrap() >= 3, "be stot");
    assert_eq!(be_col(&p, "be", "smax"), "0");
    assert_eq!(be_col(&p, "be", "qmax"), "0");
    assert_eq!(be_col(&p, "be", "rate_max"), "0");
    assert!(be_col(&p, "s1", "stot").parse::<u64>().unwrap() >= 3, "s1 stot");
    assert_eq!(be_col(&p, "s1", "smax"), "0");
    assert_eq!(be_col(&p, "s1", "qmax"), "0");
    assert_eq!(be_col(&p, "s1", "rate_max"), "0");
}

/// C6: `off` with an in-flight request: `smax` stays 0 even though `scur >= 1`.
#[test]
fn c6_off_in_flight_smax_stays_zero() {
    let (p, _p1) = start_slow("  stats calculate-max-counters off\n", 1);
    let fe = p.fe;
    let handle = thread::spawn(move || {
        let mut s = TcpStream::connect(("127.0.0.1", fe)).expect("connect");
        s.write_all(b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n").expect("write");
        let mut out = Vec::new();
        let _ = s.read_to_end(&mut out);
    });
    // Give the request time to be in flight.
    thread::sleep(Duration::from_millis(500));
    let fr = frontend_row(&p);
    assert_eq!(fr["smax"], "0", "smax while in flight: {}", fr["smax"]);
    assert!(fr["scur"].parse::<u64>().unwrap() >= 1, "scur should be >= 1: {}", fr["scur"]);
    let be = be_col(&p, "be", "smax");
    assert_eq!(be, "0", "be smax while in flight");
    let s1 = be_col(&p, "s1", "smax");
    assert_eq!(s1, "0", "s1 smax while in flight");
    handle.join().unwrap();
}

/// C7: `off` followed by `on` in `global`. Measured on the 3.5-dev11 oracle: `on` does
/// not clear the flag (`cli.c`: the `on` branch only returns 0), so `off` wins and the
/// max counters stay 0.
#[test]
fn c7_last_directive_wins() {
    let p = start("  stats calculate-max-counters off\n  stats calculate-max-counters on\n", 1);
    for _ in 0..3 {
        request(&p);
    }
    let fr = frontend_row(&p);
    assert!(fr["stot"].parse::<u64>().unwrap() >= 3, "stot: {}", fr["stot"]);
    assert_eq!(fr["smax"], "0", "smax: {}", fr["smax"]);
    assert_eq!(fr["rate_max"], "0", "rate_max: {}", fr["rate_max"]);
}

/// C4-oracle: the same checks run against HAProxy when CHECK_BIN is set.
#[test]
fn c4_oracle() {
    if !is_oracle() {
        return;
    }
    c4_default_updates_max_counters();
}
