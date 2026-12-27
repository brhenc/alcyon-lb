// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! A client whose requests go to several servers in turn finds the connection it left at each
//! of them again: idle, one opened with a PROXY header is the server's under that header
//! (part of the key in `be_reuse_connection`), and an HTTP/2 one is the server's under
//! `http-reuse safe` too (`h2_may_idle_conn`). Closing them cost one connection a request.
//! (`T281_ORACLE=<haproxy>` runs this file against it.)

use crate::common;

use std::collections::BTreeSet;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

const LONG: Duration = Duration::from_secs(8);

struct Proc(Child, PathBuf);

impl Drop for Proc {
    fn drop(&mut self) {
        common::stop(&mut self.0);
        let _ = std::fs::remove_dir_all(&self.1);
    }
}

/// Reads up to and with `end`; `None` at the end of the connection.
fn until(c: &mut TcpStream, got: &mut Vec<u8>, end: &[u8]) -> Option<String> {
    let mut buf = [0u8; 4096];
    loop {
        if let Some(p) = got.windows(end.len()).position(|w| w == end) {
            return Some(String::from_utf8_lossy(&got.drain(..p + end.len()).collect::<Vec<_>>()).into_owned());
        }
        match c.read(&mut buf) {
            Ok(n @ 1..) => got.extend_from_slice(&buf[..n]),
            _ => return None,
        }
    }
}

/// `n` servers that expect a PROXY v1 line; each answers `<connection> <source port in the
/// line>`, and closes a connection without an answer at the request after `most`.
fn proxy_line_servers(n: usize, most: usize) -> Vec<SocketAddr> {
    let conns = Arc::new(AtomicUsize::new(0));
    (0..n)
        .map(|_| {
            let l = TcpListener::bind("127.0.0.1:0").expect("server");
            let addr = l.local_addr().expect("address");
            let conns = Arc::clone(&conns);
            std::thread::spawn(move || {
                for mut c in l.incoming().flatten() {
                    let id = conns.fetch_add(1, Ordering::SeqCst);
                    std::thread::spawn(move || {
                        let mut got = Vec::new();
                        let Some(line) = until(&mut c, &mut got, b"\r\n") else { return };
                        let port = line.split_whitespace().nth(4).unwrap_or("none").to_string();
                        for _ in 0..most {
                            let Some(h) = until(&mut c, &mut got, b"\r\n\r\n") else { return };
                            // A second line would be taken for a request.
                            let body = if h.starts_with("GET ") { format!("{id} {port}") } else { format!("{id} garbage") };
                            let _ = c.write_all(format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}", body.len()).as_bytes());
                        }
                        let _ = until(&mut c, &mut got, b"\r\n\r\n");
                    });
                }
            });
            addr
        })
        .collect()
}

fn run(name: &str, cfg: &str, wait: &[SocketAddr]) -> Proc {
    let dir = std::env::temp_dir().join(format!("conn-each-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("directory");
    let file = dir.join("cfg");
    std::fs::write(&file, cfg).expect("config");
    let bin = std::env::var_os("T281_ORACLE").unwrap_or_else(|| env!("CARGO_BIN_EXE_alcyon").into());
    let child = common::alcyon_command(bin).args(["-db", "-f"]).arg(&file).stdout(Stdio::null()).stderr(Stdio::null()).spawn().expect("spawn");
    let p = Proc(child, dir);
    assert!(common::wait_bound(wait, &[]), "the proxy listens");
    p
}

const DEFAULTS: &str = "global\n  nbthread 1\ndefaults\n  mode http\n  timeout connect 5s\n  timeout client 9s\n  timeout server 9s\n";

/// A proxy to these servers, each with `options` on its line.
fn start(name: &str, reuse: &str, servers: &[SocketAddr], options: &str) -> (Proc, SocketAddr) {
    let fe = common::reserve_addr();
    let lines: String = servers.iter().enumerate().map(|(i, a)| format!("  server s{i} {a} {options}\n")).collect();
    let cfg = format!("{DEFAULTS}  http-reuse {reuse}\nfrontend f\n  bind {fe}\n  default_backend b\nbackend b\n  balance roundrobin\n{lines}");
    (run(name, &cfg, &[fe]), fe)
}

/// `n` HTTP/2 servers in one process that answer with the source port of the connection.
fn h2_servers(name: &str, n: usize) -> (Proc, Vec<SocketAddr>) {
    let at: Vec<_> = (0..n).map(|_| common::reserve_addr()).collect();
    let binds: String = at.iter().map(|a| format!("  bind {a} proto h2\n")).collect();
    let cfg = format!("{DEFAULTS}frontend o\n{binds}  http-request return status 200 content-type text/plain lf-string \"%cp\"\n");
    (run(&format!("{name}-servers"), &cfg, &at), at)
}

/// A client connection and what it read beyond the last answer.
struct Client(TcpStream, Vec<u8>);

impl Client {
    fn new(fe: SocketAddr) -> Self {
        let c = TcpStream::connect(fe).expect("connect");
        c.set_read_timeout(Some(LONG)).expect("timeout");
        Self(c, Vec::new())
    }

    fn port(&self) -> String {
        self.0.local_addr().expect("address").port().to_string()
    }

    /// The body of the answer to one request.
    fn get(&mut self) -> String {
        self.0.write_all(b"GET / HTTP/1.1\r\nhost: h\r\n\r\n").expect("send");
        let h = until(&mut self.0, &mut self.1, b"\r\n\r\n").expect("an answer").to_ascii_lowercase();
        assert!(h.starts_with("http/1.1 200"), "{h}");
        let n: usize = h.lines().find_map(|l| l.strip_prefix("content-length:")).expect("a length").trim().parse().expect("a number");
        let mut buf = [0u8; 256];
        while self.1.len() < n {
            let r = self.0.read(&mut buf).expect("the body");
            assert_ne!(r, 0, "the body is whole");
            self.1.extend_from_slice(&buf[..r]);
        }
        String::from_utf8(self.1.drain(..n).collect()).expect("text")
    }
}

#[test]
fn servers_with_a_proxy_header_keep_one_connection_each() {
    for reuse in ["safe", "always"] {
        let (_p, fe) = start(&format!("pp-{reuse}"), reuse, &proxy_line_servers(3, usize::MAX), "send-proxy");
        let mut c = Client::new(fe);
        let mut conns = BTreeSet::new();
        for i in 0..12 {
            let a = c.get();
            let (id, port) = a.split_once(' ').expect("two words");
            assert_eq!(port, c.port(), "request {i}: the header names the client");
            conns.insert(id.to_string());
        }
        assert_eq!(conns.len(), 3, "connections for 12 requests to 3 servers, http-reuse {reuse}");
    }
}

/// The connection says whose it is: another client's request never takes it, also when the
/// first client is gone and the mode lets any request take any idle connection.
#[test]
fn a_connection_with_a_proxy_header_carries_its_client_only() {
    let (_p, fe) = start("pp-two", "always", &proxy_line_servers(2, usize::MAX), "send-proxy");
    let (mut a, mut b) = (Client::new(fe), Client::new(fe));
    for i in 0..6 {
        for c in [&mut a, &mut b] {
            let got = c.get();
            assert_eq!(got.split_once(' ').expect("two words").1, c.port(), "round {i}");
        }
    }
    drop(a);
    std::thread::sleep(Duration::from_millis(150));
    let mut c = Client::new(fe);
    for i in 0..4 {
        for c in [&mut b, &mut c] {
            let got = c.get();
            assert_eq!(got.split_once(' ').expect("two words").1, c.port(), "round {i} after one left");
        }
    }
}

#[test]
fn http2_servers_keep_one_connection_each() {
    for reuse in ["safe", "aggressive", "always"] {
        let (_o, servers) = h2_servers(&format!("h2-{reuse}"), 3);
        let (_p, fe) = start(&format!("h2-{reuse}"), reuse, &servers, "proto h2");
        let mut c = Client::new(fe);
        let conns: BTreeSet<_> = (0..12).map(|_| c.get()).collect();
        assert_eq!(conns.len(), 3, "connections for 12 requests to 3 servers, http-reuse {reuse}");
    }
}

/// Under `safe` a client's first request still opens its own connection; the next ones take
/// what is idle.
#[test]
fn a_first_request_under_safe_opens_its_own_http2_connection() {
    let (_o, servers) = h2_servers("h2-first", 1);
    let (_p, fe) = start("h2-first", "safe", &servers, "proto h2");
    let mut seen = BTreeSet::new();
    let mut clients = Vec::new();
    for i in 1..=3 {
        let mut c = Client::new(fe);
        assert!(seen.insert(c.get()), "the first request of client {i} opens a connection");
        assert!(seen.contains(&c.get()), "its second takes one that is there");
        clients.push(c);
    }
}

/// A connection taken again that its server closes on the request: the request goes out once
/// more, on a new connection that opens with the header, also when the one it was sent on did not.
#[test]
fn a_replayed_request_opens_with_the_proxy_header() {
    let (_p, fe) = start("pp-replay", "safe\n  retry-on empty-response conn-failure", &proxy_line_servers(2, 2), "send-proxy");
    let mut c = Client::new(fe);
    let mut conns = BTreeSet::new();
    for i in 0..12 {
        let a = c.get();
        let (id, port) = a.split_once(' ').expect("two words");
        assert_eq!(port, c.port(), "request {i}: the header names the client");
        conns.insert(id.to_string());
    }
    assert_eq!(conns.len(), 6, "two requests on each connection");
}
