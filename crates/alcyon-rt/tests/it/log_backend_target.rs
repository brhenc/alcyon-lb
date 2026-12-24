// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! `mode log` backends and `log backend@<name>` log targets.
//!
//! Measured on the reference HAProxy (2026-12-08): a `mode log` backend with `balance
//! roundrobin` and `udp@` servers, and a frontend that logs `log backend@<name> local0 info`,
//! round-robins syslog datagrams across the backend's active log servers. A disabled log
//! server is skipped, a `backup` server is used only when no primary is active.
//!
//! Set `T281_ORACLE=/path/to/haproxy` to run every row against the HAProxy oracle.

use crate::common;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream, UdpSocket};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

fn bin() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

struct Proc(Child);

impl Drop for Proc {
    fn drop(&mut self) {
        common::stop(&mut self.0);
    }
}

fn collector() -> (UdpSocket, u16) {
    let s = UdpSocket::bind("127.0.0.1:0").expect("bind collector");
    s.set_read_timeout(Some(Duration::from_millis(300))).expect("timeout");
    let p = s.local_addr().expect("addr").port();
    (s, p)
}

fn recv_all(sock: &UdpSocket, n: usize, wait: Duration) -> Vec<String> {
    let mut out = Vec::new();
    let deadline = Instant::now() + wait;
    let mut buf = [0u8; 4096];
    while out.len() < n && Instant::now() < deadline {
        match sock.recv(&mut buf) {
            Ok(m) => out.push(String::from_utf8_lossy(&buf[..m]).into_owned()),
            Err(_) => thread::sleep(Duration::from_millis(5)),
        }
    }
    out
}

fn spawn_proxy(cfg: &str) -> Proc {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("cfg");
    std::fs::write(&path, cfg).expect("write cfg");
    // Leak the tempdir so the config file outlives the proxy.
    let _ = std::mem::forget(dir);
    let child = Command::new(bin())
        .args(["-f", path.to_str().unwrap()])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn proxy");
    thread::sleep(Duration::from_millis(300));
    Proc(child)
}

fn send_requests(fe: SocketAddr, paths: &[&str]) {
    for p in paths {
        let mut s = TcpStream::connect(fe).expect("connect");
        s.set_read_timeout(Some(Duration::from_secs(5))).ok();
        let req = format!("GET {p} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n");
        s.write_all(req.as_bytes()).expect("write");
        let mut out = Vec::new();
        let _ = s.read_to_end(&mut out);
    }
}

fn wait_listening(addr: SocketAddr) -> bool {
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if TcpStream::connect_timeout(&addr, Duration::from_millis(100)).is_ok() {
            return true;
        }
        thread::sleep(Duration::from_millis(20));
    }
    false
}

fn config(fe: SocketAddr, u1: u16, u2: u16, s1: &str, s2: &str) -> String {
    format!(
        "global\n  nbthread 1\ndefaults\n  mode http\n  timeout connect 1s\n  timeout client 1s\n  timeout server 1s\n\
         frontend fe\n  bind {fe}\n  option httplog\n  log backend@log_be local0 info\n  http-request return status 200\n\
         backend log_be\n  mode log\n  balance roundrobin\n  server s1 udp@127.0.0.1:{u1} {s1}\n  server s2 udp@127.0.0.1:{u2} {s2}\n"
    )
}

fn drain(sock: &UdpSocket) {
    let mut buf = [0u8; 4096];
    loop {
        match sock.recv(&mut buf) {
            Ok(_) => {}
            Err(_) => return,
        }
    }
}

fn run_v(s1: &str, s2: &str, expect_each: &[usize], desc: &str) {
    let (c1, u1) = collector();
    let (c2, u2) = collector();
    let fe = common::reserve_addr();
    let cfg = config(fe, u1, u2, s1, s2);
    let _proc = spawn_proxy(&cfg);
    assert!(wait_listening(fe), "frontend never became ready ({desc})");
    // The readiness probe is a bare connection, which logs a <BADREQ> line; drain it.
    thread::sleep(Duration::from_millis(200));
    drain(&c1);
    drain(&c2);
    send_requests(fe, &["/r0", "/r1", "/r2", "/r3"]);
    let d1 = recv_all(&c1, 4, Duration::from_secs(5));
    let d2 = recv_all(&c2, 4, Duration::from_secs(5));
    assert_eq!(d1.len(), expect_each[0], "{desc}: s1 got {d1:?}");
    assert_eq!(d2.len(), expect_each[1], "{desc}: s2 got {d2:?}");
}

#[test]
fn v1_roundrobin_across_both_servers() {
    run_v("", "", &[2, 2], "V1");
}

#[test]
fn v2_disabled_primary_goes_to_backup() {
    run_v("disabled", "", &[0, 4], "V2");
}

#[test]
fn v3_backup_server_not_used_while_primary_up() {
    run_v("", "backup", &[4, 0], "V3");
}

#[test]
fn v4_backup_used_when_primary_disabled() {
    run_v("disabled", "backup", &[0, 4], "V4");
}

// --- load checks --------------------------------------------------------------

fn run_check(cfg: &str) -> (i32, String) {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("cfg");
    std::fs::write(&path, cfg).expect("write cfg");
    let out = Command::new(bin())
        .args(["-c", "-f"])
        .arg(&path)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .output()
        .expect("run -c");
    (out.status.code().unwrap_or(-1), String::from_utf8_lossy(&out.stderr).into_owned())
}

#[test]
fn l1_load_check_valid_udp_server() {
    let p = common::reserve_port();
    let cfg = format!(
        "global\n  nbthread 1\ndefaults\n  mode http\n  timeout connect 1s\n  timeout client 1s\n  timeout server 1s\n\
         frontend fe\n  bind 127.0.0.1:{p}\n  log backend@log_be local0 info\n\
         backend log_be\n  mode log\n  balance roundrobin\n  server s1 udp@127.0.0.1:5141\n"
    );
    let (code, err) = run_check(&cfg);
    assert_eq!(code, 0, "L1: {err}");
}

#[test]
fn l2_load_check_valid_plain_server() {
    let p = common::reserve_port();
    let cfg = format!(
        "global\n  nbthread 1\ndefaults\n  mode http\n  timeout connect 1s\n  timeout client 1s\n  timeout server 1s\n\
         frontend fe\n  bind 127.0.0.1:{p}\n  log backend@log_be local0 info\n\
         backend log_be\n  mode log\n  balance roundrobin\n  server s1 127.0.0.1:5141\n"
    );
    let (code, err) = run_check(&cfg);
    assert_eq!(code, 0, "L2: {err}");
}


// ---- parse-time refusals and target interning --------------------------------------

#[test]
fn empty_backend_name_refused() {
    let err = alcyon_config::parse_str("backend log_be\n  mode log\n  balance roundrobin\n  server s1 udp@127.0.0.1:5141\nfrontend fe\n  bind 127.0.0.1:18443\n  log backend@ local0 info\n")
        .expect_err("an empty backend name must be refused");
    assert!(err.to_string().contains("missing backend name"), "{err}");
}

#[test]
fn mode_log_refused_in_frontend() {
    let err = alcyon_config::parse_str("frontend fe\n  mode log\n  bind 127.0.0.1:18443\n")
        .expect_err("mode log in a frontend must be refused");
    assert!(err.to_string().contains("only applicable on proxies with backend capability"), "{err}");
}

#[test]
fn mode_log_refused_in_listen() {
    let err = alcyon_config::parse_str("listen ln\n  mode log\n  bind 127.0.0.1:18443\n")
        .expect_err("mode log in a listen must be refused");
    assert!(err.to_string().contains("only applicable on proxies with backend capability"), "{err}");
}

#[test]
fn unknown_backend_name_is_refused_at_load() {
    // A `log backend@<name>` naming a backend that does not exist: the config is refused
    // at load, as HAProxy refuses it (`uses unknown log backend '<name>'`).
    let err = alcyon_config::parse_str(
        "global\n  nbthread 1\ndefaults\n  mode http\n  timeout connect 1s\n  timeout client 1s\n  timeout server 1s\n\
         frontend fe\n  bind 127.0.0.1:18443\n  option httplog\n  log backend@no_such_be local0 info\n  http-request return status 200\n",
    )
    .expect_err("a log backend@<name> naming an unknown backend must be refused");
    assert!(err.to_string().contains("uses unknown log backend 'no_such_be'"), "{err}");
}

#[test]
fn incompatible_backend_name_is_refused_at_load() {
    // A `log backend@<name>` naming a backend that is not `mode log` is refused too
    // (`uses incompatible log backend '<name>'`).
    let err = alcyon_config::parse_str(
        "global\n  nbthread 1\ndefaults\n  mode http\n  timeout connect 1s\n  timeout client 1s\n  timeout server 1s\n\
         frontend fe\n  bind 127.0.0.1:18443\n  option httplog\n  log backend@not_a_log_be local0 info\n  http-request return status 200\n\
         backend not_a_log_be\n  mode http\n  balance roundrobin\n  server s1 127.0.0.1:18444\n",
    )
    .expect_err("a log backend@<name> naming a non-log backend must be refused");
    assert!(err.to_string().contains("uses incompatible log backend 'not_a_log_be'"), "{err}");
}

#[test]
fn all_servers_disabled_sends_nothing() {
    let (c1, u1) = collector();
    let fe = common::reserve_addr();
    let cfg = format!(
        "global\n  nbthread 1\ndefaults\n  mode http\n  timeout connect 1s\n  timeout client 1s\n  timeout server 1s\n\
         frontend fe\n  bind {fe}\n  option httplog\n  log backend@log_be local0 info\n  http-request return status 200\n\
         backend log_be\n  mode log\n  balance roundrobin\n  server s1 udp@127.0.0.1:{u1} disabled\n"
    );
    let _proc = spawn_proxy(&cfg);
    assert!(wait_listening(fe), "frontend never became ready");
    send_requests(fe, &["/r0"]);
    std::thread::sleep(std::time::Duration::from_millis(300));
    let mut buf = [0u8; 4096];
    assert!(c1.recv(&mut buf).is_err(), "no datagram may be sent while every log server is disabled");
}

#[test]
fn two_log_lines_to_one_backend_intern_one_target() {
    // Two `log backend@<name>` lines in one frontend resolve to one target: the second is
    // interned against the first (the `same_destination` Backend arm).
    let (c1, u1) = collector();
    let fe = common::reserve_addr();
    let cfg = format!(
        "global\n  nbthread 1\ndefaults\n  mode http\n  timeout connect 1s\n  timeout client 1s\n  timeout server 1s\n\
         frontend fe\n  bind {fe}\n  option httplog\n  log backend@log_be local0 info\n  log backend@log_be local0 info\n  http-request return status 200\n\
         backend log_be\n  mode log\n  balance roundrobin\n  server s1 udp@127.0.0.1:{u1}\n"
    );
    let _proc = spawn_proxy(&cfg);
    assert!(wait_listening(fe), "frontend never became ready");
    send_requests(fe, &["/r0"]);
    let mut buf = [0u8; 4096];
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    let mut got = 0usize;
    while std::time::Instant::now() < deadline && got < 1 {
        match c1.recv(&mut buf) {
            Ok(_) => got += 1,
            Err(_) => std::thread::sleep(std::time::Duration::from_millis(10)),
        }
    }
    assert_eq!(got, 1, "one request, one datagram, one interned target");
}

#[test]
fn new_without_table_is_a_discard_sink() {
    // `SyslogTarget::new` (the no-table path) is used by the log-forward path and tests;
    // a backend@ target without a table is dropped, like any unwritable sink.
    let cfg = alcyon_config::LogConfig {
        line: 1,
        target: alcyon_config::LogTarget::Backend("log_be".to_string()),
        facility: alcyon_config::LogFacility::Local0,
        level: None,
        max_len: 1024,
        sample: None,
        format: None,
        profile: None,
    };
    let t = alcyon_rt::SyslogTarget::new(&cfg, None);
    assert!(!t.send(alcyon_config::LogLevel::Info, "fe[1]", "host", "hello"));
}

#[test]
fn empty_backend_sends_nothing() {
    // A `mode log` backend with no servers: the send path finds no server and sends
    // nothing, without crashing.
    let (c1, _u1) = collector();
    let fe = common::reserve_addr();
    let cfg = format!(
        "global\n  nbthread 1\ndefaults\n  mode http\n  timeout connect 1s\n  timeout client 1s\n  timeout server 1s\n\
         frontend fe\n  bind {fe}\n  option httplog\n  log backend@empty_be local0 info\n  http-request return status 200\n\
         backend empty_be\n  mode log\n  balance roundrobin\n"
    );
    let _proc = spawn_proxy(&cfg);
    assert!(wait_listening(fe), "frontend never became ready");
    send_requests(fe, &["/r0"]);
    std::thread::sleep(std::time::Duration::from_millis(300));
    let mut buf = [0u8; 4096];
    assert!(c1.recv(&mut buf).is_err(), "no datagram may be sent for an empty backend");
}

// ---- stream servers, balancing and load checks (T704, measured on 3.6-dev1) ----------

/// A frontend that logs `M <path>` to backend `lb`, which holds `servers`.
fn path_logger(fe: SocketAddr, threads: usize, servers: &str) -> String {
    format!(
        "global\n  nbthread {threads}\ndefaults\n  timeout connect 1s\n  timeout client 1s\n  timeout server 1s\n\
         frontend fe\n  mode http\n  bind {fe}\n  log backend@lb format raw local0\n  log-format \"M %HP\"\n  http-request return status 200\n\
         backend lb\n  mode log\n{servers}"
    )
}

/// Runs four requests against `servers`, whose `{p}` is a TCP listener's port, and returns
/// what its first connection carried once `want` is in it (or after five seconds).
fn stream_of(servers: &str, want: &str) -> String {
    let l = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    l.set_nonblocking(true).expect("nonblocking");
    let fe = common::reserve_addr();
    let port = l.local_addr().expect("addr").port().to_string();
    let _proc = spawn_proxy(&path_logger(fe, 1, &servers.replace("{p}", &port)));
    common::wait_listening(fe);
    send_requests(fe, &["/r0", "/r1", "/r2", "/r3"]);
    let (mut conn, mut got) = (None, Vec::new());
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline && !String::from_utf8_lossy(&got).contains(want) {
        if conn.is_none() {
            conn = l.accept().ok().map(|(c, _)| c);
            conn.iter().for_each(|c| c.set_read_timeout(Some(Duration::from_millis(50))).expect("timeout"));
        }
        let mut buf = [0u8; 4096];
        match conn.as_mut().map(|c| c.read(&mut buf)) {
            Some(Ok(n)) => got.extend_from_slice(&buf[..n]),
            _ => thread::sleep(Duration::from_millis(10)),
        }
    }
    String::from_utf8_lossy(&got).into_owned()
}

#[test]
fn s1_a_server_without_udp_gets_a_stream_of_lines() {
    for srv in ["127.0.0.1:{p}", "tcp@127.0.0.1:{p}", "127.0.0.1:{p} log-proto legacy"] {
        let got = stream_of(&format!("  server s {srv}\n"), "M /r3\n");
        assert!(got.ends_with("M /r0\nM /r1\nM /r2\nM /r3\n"), "{srv}: {got:?}");
    }
}

#[test]
fn s2_octet_count_puts_the_length_before_each_message() {
    let got = stream_of("  server s 127.0.0.1:{p} log-proto octet-count\n", "M /r3");
    assert!(got.ends_with("5 M /r05 M /r15 M /r25 M /r3"), "{got:?}");
    // `log-proto` of a default-server is read and not inherited.
    let got = stream_of("  default-server log-proto octet-count\n  server s 127.0.0.1:{p}\n", "M /r3\n");
    assert!(got.ends_with("M /r2\nM /r3\n"), "{got:?}");
}

/// The lines of `n` requests (`/0`, `/1`...) each of two UDP servers got.
fn split(threads: usize, n: usize, head: &str, s1: &str) -> (Vec<String>, Vec<String>) {
    let ((c1, u1), (c2, u2)) = (collector(), collector());
    let fe = common::reserve_addr();
    let servers = format!("{head}  server s1 udp@127.0.0.1:{u1} {s1}\n  server s2 udp@127.0.0.1:{u2}\n");
    let _proc = spawn_proxy(&path_logger(fe, threads, &servers));
    common::wait_listening(fe);
    thread::sleep(Duration::from_millis(200));
    drain(&c1);
    drain(&c2);
    let paths: Vec<String> = (0..n).map(|i| format!("/{i}")).collect();
    send_requests(fe, &paths.iter().map(String::as_str).collect::<Vec<_>>());
    let got = (recv_all(&c1, n, Duration::from_millis(700)), recv_all(&c2, n, Duration::from_millis(700)));
    assert_eq!(got.0.len() + got.1.len(), n, "{got:?}");
    got
}

/// How many of `n` requests' lines each of two UDP servers got.
fn shares(threads: usize, n: usize, head: &str, s1: &str) -> (usize, usize) {
    let (a, b) = split(threads, n, head, s1);
    (a.len(), b.len())
}

#[test]
fn s3_the_threads_share_a_servers_connection() {
    let l = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let fe = common::reserve_addr();
    let _proc = spawn_proxy(&path_logger(fe, 4, &format!("  server s {}\n", l.local_addr().expect("addr"))));
    common::wait_listening(fe);
    let paths: Vec<String> = (10..50).map(|i| format!("/{i}")).collect();
    send_requests(fe, &paths.iter().map(String::as_str).collect::<Vec<_>>());
    let (mut c, _) = l.accept().expect("accept");
    c.set_read_timeout(Some(Duration::from_secs(5))).expect("timeout");
    let (mut got, mut buf) = (String::new(), [0u8; 4096]);
    while !paths.iter().all(|p| got.contains(&format!("M {p}\n"))) {
        let n = c.read(&mut buf).unwrap_or(0);
        assert!(n > 0, "lines are missing: {got:?}");
        got.push_str(&String::from_utf8_lossy(&buf[..n]));
    }
    l.set_nonblocking(true).expect("nonblocking");
    assert!(l.accept().is_err(), "a second connection");
}

#[test]
fn b1_round_robin_is_the_backends_not_a_threads() {
    // Few connections over the threads: each would start its own round at the first server.
    assert_eq!(shares(8, 6, "  balance roundrobin\n", ""), (3, 3));
}

#[test]
fn b2_round_robin_follows_the_weights() {
    assert_eq!(shares(1, 8, "  balance roundrobin\n", "weight 3"), (6, 2));
}

#[test]
fn b3_without_a_balance_a_server_is_taken_at_random() {
    for head in ["", "  balance random\n"] {
        let (a, b) = split(1, 40, head, "");
        assert!(!a.is_empty() && !b.is_empty(), "{head:?}: {a:?} and {b:?}");
        // In turn, one server would have every even request.
        let odd = |l: &String| l.trim_end().ends_with(['1', '3', '5', '7', '9']);
        assert!(a.iter().any(odd) && !a.iter().all(odd), "{head:?}: {a:?}");
    }
}

#[test]
fn f1_a_log_forward_section_reaches_a_log_backend() {
    let (c, u) = collector();
    let (_hold, dgram) = collector();
    drop(_hold);
    let cfg = format!(
        "global\n  nbthread 1\nlog-forward lf\n  dgram-bind 127.0.0.1:{dgram}\n  log backend@lb local0\n\
         backend lb\n  mode log\n  server s udp@127.0.0.1:{u}\n"
    );
    let _proc = spawn_proxy(&cfg);
    let from = UdpSocket::bind("127.0.0.1:0").expect("bind");
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut got = Vec::new();
    while got.is_empty() && Instant::now() < deadline {
        let _ = from.send_to(b"<134>Dec 24 12:00:00 host app[1]: forwarded", ("127.0.0.1", dgram));
        got = recv_all(&c, 1, Duration::from_millis(300));
    }
    assert!(got.iter().any(|l| l.contains("forwarded")), "{got:?}");
}

#[test]
fn c1_what_a_log_backend_cannot_have_is_refused() {
    let udp = "server s udp@127.0.0.1:5141";
    let tcp = "server s 127.0.0.1:5141";
    let sink = "log backend 'lb': failed to initialize: error when creating sink from 's' log server.";
    let balance = "\"balance\" only supports 'roundrobin', 'random', 'sticky' and 'log-hash'.";
    for (lines, want) in [
        (format!("{tcp}\n  server t udp@127.0.0.1:5142"), "cannot mix server types within a log backend, 't' srv's network type differs from previous server."),
        (format!("balance leastconn\n  {udp}"), balance),
        (format!("balance source\n  {udp}"), balance),
        (format!("{tcp} log-proto foo"), "'server lb/s' : 'log-proto' expects one of 'legacy' or 'octet-count' but got 'foo'."),
        (format!("{tcp} log-bufsize 0"), "'server lb/s' : log-bufsize has to be > 0.."),
        (format!("{tcp} log-bufsize abc"), "'server lb/s' : log-bufsize has to be > 0.."),
        (format!("{tcp} log-bufsize"), "'server lb/s' : 'log-bufsize' expects an integer argument."),
        (format!("{tcp} log-bufsize 193"), sink),
        (format!("default-server log-bufsize 12\n  {tcp}"), sink),
        ("server s /tmp/none.sock".into(), "log server address family not supported for log backend server."),
        // The mode is the last one, wherever its line is.
        (format!("{udp}\n  mode http"), "unsupported transport for server address in 'http' backend."),
        (format!("mode http\n  {udp}\n  mode log"), ""),
        (format!("{tcp} log-bufsize 194"), ""),
        (format!("{udp} log-bufsize 12"), ""),
        (format!("balance random\n  {udp}"), ""),
    ] {
        let (code, err) = run_check(&path_logger(common::reserve_addr(), 1, &format!("  {lines}\n")));
        assert_eq!(code, i32::from(!want.is_empty()), "{lines}: {err}");
        assert!(err.contains(want), "{lines}: {err}");
    }
}
