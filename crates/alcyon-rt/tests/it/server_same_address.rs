// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! Two servers of a backend with one address are two servers: a client's connection to one
//! of them is not used for a request the balancing gave to the other. The pool's key names
//! the server (`conn_calculate_hash` starts from the target, `src/connection.c`), and so
//! must the rule for the connection a session keeps between its requests.
//! (`T281_ORACLE=<haproxy>` runs this file against it.)

use crate::common;

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

struct Proc(Child, PathBuf);

impl Drop for Proc {
    fn drop(&mut self) {
        common::stop(&mut self.0);
        let _ = std::fs::remove_dir_all(&self.1);
    }
}

const REQUESTS: usize = 12;

/// One client's keep-alive requests, balanced over two servers with the same address, whose
/// lines and backend have the given extra words.
fn requests_alternate(name: &str, backend: &str, server: &str, connections: Option<usize>) {
    let fe = common::reserve_addr();
    let origin = std::net::TcpListener::bind("127.0.0.1:0").expect("origin");
    let port = origin.local_addr().expect("origin address").port();
    let opened = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&opened);
    std::thread::spawn(move || {
        for c in origin.incoming() {
            let Ok(mut c) = c else { break };
            count.fetch_add(1, Ordering::SeqCst);
            std::thread::spawn(move || {
                let mut buf = [0u8; 2048];
                while let Ok(1..) = c.read(&mut buf) {
                    if c.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n").is_err() {
                        break;
                    }
                }
            });
        }
    });
    let dir = std::env::temp_dir().join(format!("same-addr-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("directory");
    let sock = dir.join("cli.sock");
    let cfg = format!(
        "global\n  nbthread 1\n  stats socket {} mode 600 level admin\ndefaults\n  mode http\n  timeout connect 2s\n  \
         timeout client 5s\n  timeout server 5s\n  timeout queue 500ms\nfrontend f\n  bind {fe}\n  default_backend b\n\
         backend b\n  balance roundrobin\n  http-response set-header x-server %s\n{backend}  server s1 127.0.0.1:{port} {server}\n  \
         server s2 127.0.0.1:{port} {server}\n",
        sock.display()
    );
    let path = dir.join("c.cfg");
    std::fs::write(&path, cfg).expect("configuration");
    let bin = std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string());
    let child = Command::new(bin).args(["-db", "-f"]).arg(&path).stdout(Stdio::null()).stderr(Stdio::null()).spawn().expect("start");
    let _p = Proc(child, dir);
    assert!(common::wait_bound(&[fe], &[&sock]), "never listened");

    let client = TcpStream::connect(fe).expect("connect");
    client.set_read_timeout(Some(Duration::from_secs(10))).expect("timeout");
    let mut lines = BufReader::new(client.try_clone().expect("clone"));
    let mut seen = Vec::new();
    for i in 0..REQUESTS {
        (&client).write_all(b"GET / HTTP/1.1\r\nHost: h\r\n\r\n").expect("request");
        let mut head = String::new();
        while !head.ends_with("\r\n\r\n") {
            assert_ne!(lines.read_line(&mut head).expect("response"), 0, "request {i}: closed after {head:?}");
        }
        assert!(head.starts_with("HTTP/1.1 200"), "request {i}: {head}");
        seen.push(head.lines().find_map(|l| l.strip_prefix("x-server: ")).unwrap_or("-").to_string());
    }
    let expected: Vec<String> = (0..REQUESTS).map(|i| format!("s{}", i % 2 + 1)).collect();
    assert_eq!(seen, expected, "the server that each request was given to");

    let mut stat = String::new();
    let mut s = UnixStream::connect(&sock).expect("admin socket");
    s.write_all(b"show stat b 4 -1\n").expect("command");
    s.read_to_string(&mut stat).expect("answer");
    let rows: Vec<(&str, &str, &str, &str)> = stat
        .lines()
        .filter(|l| l.starts_with("b,s"))
        .map(|l| l.split(',').collect::<Vec<_>>())
        .map(|f| (f[1], f[4], f[7], f[40]))
        .collect();
    let half = (REQUESTS / 2).to_string();
    assert_eq!(rows, [("s1", "0", &*half, &*half), ("s2", "0", &*half, &*half)], "name, scur, stot, hrsp_2xx");
    if let Some(n) = connections {
        assert_eq!(opened.load(Ordering::SeqCst), n, "server connections");
    }
}

/// With a `maxconn` a place is taken on the chosen server: it goes back to that one.
#[test]
fn a_place_goes_back_to_the_server_it_was_taken_on() {
    requests_alternate("maxconn", "", "maxconn 2", Some(2));
}

/// Without one, the request still counts for the server it was given to.
#[test]
fn a_request_counts_for_the_server_it_was_given_to() {
    requests_alternate("plain", "", "", Some(2));
}

/// A connection that is the session's own (`http-reuse never`) is one server's as well.
/// (`HAProxy` keeps one per server for the session, Alcyon the last one: not counted here.)
#[test]
fn a_private_connection_is_one_servers() {
    requests_alternate("never", "  http-reuse never\n", "maxconn 2", None);
}

/// Four clients, one after the other, over `s1` and `s2 {second}` at one address. What each
/// server connection began with (`-` a request, `P` a PROXY header, `T` a TLS hello, which is
/// closed on), and `econ`, `wretr`, `wredis` of both servers. `refuse`: nothing listens.
fn what_servers_see(name: &str, mode: &str, backend: &str, second: &str, refuse: bool) -> (String, [String; 2]) {
    let fe = common::reserve_addr();
    let to = common::reserve_addr();
    let seen = Arc::new(std::sync::Mutex::new(String::new()));
    if !refuse {
        let origin = std::net::TcpListener::bind(to).expect("origin");
        let seen = Arc::clone(&seen);
        std::thread::spawn(move || {
            for c in origin.incoming() {
                let Ok(mut c) = c else { break };
                let mut buf = [0u8; 2048];
                let n = c.read(&mut buf).unwrap_or(0);
                let kind = match buf.first() {
                    Some(0x16) => 'T',
                    Some(b'P') if buf.starts_with(b"PROXY ") => 'P',
                    _ => '-',
                };
                seen.lock().expect("seen").push(kind);
                if n > 0 && kind != 'T' {
                    let _ = c.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                }
            }
        });
    }
    let dir = std::env::temp_dir().join(format!("same-addr-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("directory");
    let sock = dir.join("cli.sock");
    // `listen` connects as the session is made, a frontend with a backend later.
    let cfg = format!(
        "global\n  nbthread 1\n  stats socket {} mode 600 level admin\ndefaults\n  mode {mode}\n  retries 1\n  timeout connect 100ms\n  \
         timeout client 5s\n  timeout server 5s\nlisten b\n  bind {fe}\n  balance roundrobin\n{backend}  server s1 {to}\n  server s2 {to} {second}\n",
        sock.display()
    );
    let path = dir.join("c.cfg");
    std::fs::write(&path, cfg).expect("configuration");
    let bin = std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string());
    let child = Command::new(bin).args(["-db", "-f"]).arg(&path).stdout(Stdio::null()).stderr(Stdio::null()).spawn().expect("start");
    let _p = Proc(child, dir);
    assert!(common::wait_bound(&[fe], &[&sock]), "never listened");
    for _ in 0..4 {
        let mut c = TcpStream::connect(fe).expect("connect");
        c.set_read_timeout(Some(Duration::from_secs(10))).expect("timeout");
        c.write_all(b"GET / HTTP/1.0\r\n\r\n").expect("request");
        let _ = c.read_to_end(&mut Vec::new());
    }
    let mut stat = String::new();
    let mut s = UnixStream::connect(&sock).expect("admin socket");
    s.write_all(b"show stat b 4 -1\n").expect("command");
    s.read_to_string(&mut stat).expect("answer");
    let row = |srv: &str| {
        let f: Vec<&str> = stat.lines().find(|l| l.starts_with(&format!("b,{srv},"))).expect("row").split(',').collect();
        format!("{} {} {}", f[13], f[15], f[16])
    };
    let seen = seen.lock().expect("seen").clone();
    (seen, [row("s1"), row("s2")])
}

/// The PROXY header is the one of the server picked.
#[test]
fn a_proxy_header_is_the_picked_servers() {
    for mode in ["tcp", "http"] {
        let (seen, _) = what_servers_see(&format!("pp-{mode}"), mode, "", "send-proxy", false);
        assert_eq!(seen, "-P-P", "{mode}");
    }
}

/// A retry goes to the same server: over TLS again, never in clear text to the other one.
#[test]
fn a_retry_keeps_its_servers_tls() {
    for mode in ["tcp", "http"] {
        let (seen, rows) = what_servers_see(&format!("tls-{mode}"), mode, "", "ssl verify none", false);
        assert_eq!(seen, "-TT-TT", "{mode}");
        assert_eq!(rows, ["0 0 0", "2 2 0"], "{mode}: econ wretr wredis");
    }
}

/// Refused connections, retries and redispatches count for the server they were made on.
#[test]
fn failures_count_for_the_server_that_had_them() {
    for mode in ["tcp", "http"] {
        let (_, rows) = what_servers_see(&format!("ref-{mode}"), mode, "", "", true);
        assert_eq!(rows, ["2 2 0", "2 2 0"], "{mode}: econ wretr wredis");
        let (_, rows) = what_servers_see(&format!("red-{mode}"), mode, "  option redispatch\n", "", true);
        assert_eq!(rows, ["0 0 4", "4 0 0"], "{mode}, option redispatch: econ wretr wredis");
    }
}
