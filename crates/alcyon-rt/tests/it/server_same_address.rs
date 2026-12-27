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
