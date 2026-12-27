// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and the HAProxy contributors. See LICENSE.

//! A server connection the proxy closes first is reset (`FD_LINGER_RISK`, set by
//! `tcp_connect_server` and cleared once the server's close is read): an ordinary close leaves
//! it in `FIN_WAIT2`, then `TIME_WAIT`, for a minute, and its source port with it (T743).
//!
//! Measured on `HAProxy` 3.6-dev1; `T281_ORACLE=<haproxy>` runs the tests against it.

use crate::common;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const OK: &str = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
const OK_CLOSE: &str = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
const GET: &str = "GET / HTTP/1.1\r\nHost: x\r\n\r\n";

/// How the proxy ended a connection, as its server read it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum End {
    Fin,
    Rst,
}

/// A server that gives `answer` to whatever it reads and never closes: an ordinary close by
/// the proxy stays in `FIN_WAIT2` for as long as the test looks.
struct Server {
    addr: SocketAddr,
    ends: Arc<Mutex<Vec<End>>>,
    taken: Arc<Mutex<Vec<TcpStream>>>,
    /// What an earlier test's server on this port left in `TIME_WAIT`.
    before: Vec<(String, String)>,
}

/// The sockets connected to `addr`: the address of each and its state.
fn connected_to(addr: SocketAddr) -> Vec<(String, String)> {
    let to = format!(":{:04X}", addr.port());
    let table = std::fs::read_to_string("/proc/net/tcp").expect("tcp");
    let rows = table.lines().skip(1).map(|l| l.split_whitespace().collect::<Vec<_>>());
    rows.filter(|w| w[2].ends_with(&to)).map(|w| (w[1].to_string(), w[3].to_string())).collect()
}

fn server(answer: &'static str) -> Server {
    let l = TcpListener::bind("127.0.0.1:0").expect("bind the server");
    let addr = l.local_addr().expect("address");
    let (ends, taken) = (Arc::new(Mutex::new(Vec::new())), Arc::new(Mutex::new(Vec::new())));
    let (e, t) = (Arc::clone(&ends), Arc::clone(&taken));
    std::thread::spawn(move || {
        for mut s in l.incoming().flatten() {
            t.lock().expect("lock").push(s.try_clone().expect("clone"));
            let e = Arc::clone(&e);
            std::thread::spawn(move || {
                let mut buf = [0; 65536];
                let end = loop {
                    match s.read(&mut buf) {
                        Ok(0) => break End::Fin,
                        Ok(_) => drop(s.write_all(answer.as_bytes())),
                        Err(_) => break End::Rst,
                    }
                };
                e.lock().expect("lock").push(end);
            });
        }
    });
    Server { addr, ends, taken, before: connected_to(addr) }
}

impl Server {
    /// The proxy's sockets connected to this server, by their state in `/proc/net/tcp`.
    fn sockets(&self) -> Vec<String> {
        connected_to(self.addr).into_iter().filter(|s| !self.before.contains(s)).map(|(_, state)| state).collect()
    }

    fn wait(&self, what: &str, done: impl Fn(&Self) -> bool) {
        let end = Instant::now() + Duration::from_secs(10);
        while !done(self) {
            assert!(Instant::now() < end, "{what}: sockets {:?}, the server saw {:?}", self.sockets(), self.ends.lock().expect("lock"));
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// The server took a connection, and the proxy keeps nothing of it.
    fn nothing_left(&self, what: &str) {
        self.wait(what, |s| !s.taken.lock().expect("lock").is_empty() && s.sockets().is_empty());
    }

    fn saw(&self, end: End) {
        self.wait(&format!("{end:?}"), |s| s.ends.lock().expect("lock").contains(&end));
    }
}

struct Proxy(Child, SocketAddr, #[allow(dead_code)] tempfile::TempDir);

impl Drop for Proxy {
    fn drop(&mut self) {
        common::stop(&mut self.0);
    }
}

/// A `listen` section with `lines`, its server `to` with `options`.
fn start(mode: &str, lines: &str, to: &Server, options: &str) -> Proxy {
    let fe = common::reserve_addr();
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("c");
    let cfg = format!(
        "global\n  thread-groups 1\n  nbthread 2\ndefaults\n  mode {mode}\n  timeout connect 5s\n  timeout client 5s\n  timeout server 1s\n\
         listen f\n  bind {fe}\n{lines}  server s {} {options}\n",
        to.addr
    );
    std::fs::write(&path, cfg).expect("write the configuration");
    let bin = std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string());
    let child = Command::new(bin).arg("-db").arg("-f").arg(&path).stdout(Stdio::null()).stderr(Stdio::null()).spawn().expect("spawn");
    let proxy = Proxy(child, fe, dir);
    assert!(common::wait_bound(&[fe], &[]), "the proxy never listened");
    proxy
}

impl Proxy {
    /// Sends `request`, and returns the client with the first bytes of the answer.
    fn ask(&self, request: &str) -> (TcpStream, String) {
        let mut c = TcpStream::connect(self.1).expect("connect");
        c.set_read_timeout(Some(Duration::from_secs(10))).expect("timeout");
        c.write_all(request.as_bytes()).expect("send");
        let mut buf = [0; 4096];
        let n = c.read(&mut buf).expect("an answer");
        (c, String::from_utf8_lossy(&buf[..n]).into_owned())
    }
}

/// One request through a proxy with `lines` and server `options`, answered with `status`.
fn after_a_request(answer: &'static str, lines: &str, options: &str, status: &str) {
    let s = server(answer);
    let p = start("http", lines, &s, options);
    let (client, got) = p.ask(GET);
    assert!(got.starts_with(&format!("HTTP/1.1 {status}")), "{lines}{options}: {got}");
    drop(client);
    s.nothing_left(&format!("{lines}{options}"));
    s.saw(End::Rst);
}

#[test]
fn a_connection_that_is_not_reused() {
    after_a_request(OK_CLOSE, "", "", "200");
    after_a_request(OK, "  option httpclose\n", "", "200");
    after_a_request(OK, "  http-reuse never\n", "", "200");
    after_a_request(OK, "", "pool-max-conn 0", "200");
}

#[test]
fn an_idle_connection_purged() {
    after_a_request(OK, "", "pool-purge-delay 200ms", "200");
}

#[test]
fn a_server_that_fails() {
    after_a_request("", "", "", "504");
    after_a_request("BLAH\r\n\r\n", "", "", "502");
}

/// Each request binds the one source port again as soon as the last connection is closed. (The
/// client has its answer a little before that: another thread may take its next request first.)
#[test]
fn the_source_port_is_free_at_once() {
    let s = server(OK_CLOSE);
    let p = start("http", &format!("  source 127.0.0.2:{}\n", common::reserve_port()), &s, "");
    for i in 0..5 {
        let (_, got) = p.ask(GET);
        assert!(got.starts_with("HTTP/1.1 200"), "request {i}: {got}");
        s.wait("the close", |s| s.ends.lock().expect("lock").len() > i);
    }
}

/// (`HAProxy` resets a plain TCP check before the server could accept it.)
#[test]
fn a_check_that_is_over() {
    for (lines, options) in [("", "check inter 100ms"), ("  option httpchk\n", "check inter 100ms")] {
        let s = server(OK);
        let _p = start("http", lines, &s, options);
        for _ in 0..50 {
            let closing: Vec<String> = s.sockets().into_iter().filter(|state| ["04", "05", "06"].contains(&state.as_str())).collect();
            assert_eq!(closing, [""; 0], "{lines}{options}");
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

#[test]
fn an_agent_check_that_is_over() {
    let s = server("up\n");
    let agent = format!("agent-check agent-inter 200ms agent-port {}", s.addr.port());
    let _p = start("http", "", &s, &agent);
    s.saw(End::Rst);
    s.nothing_left("agent");
}

/// `tcp-check connect linger` is for servers that take a reset badly.
#[test]
fn a_check_told_to_linger() {
    let tcp = "  option tcp-check\n  tcp-check connect linger\n  tcp-check send x\n  tcp-check expect string hi\n";
    let http = "  option httpchk\n  http-check connect linger\n  http-check send meth GET uri /\n  http-check expect status 200\n";
    for (answer, rules) in [("hi", tcp), (OK, http)] {
        let s = server(answer);
        let _p = start("http", rules, &s, "check inter 200ms");
        s.saw(End::Fin);
        s.wait("FIN_WAIT2", |s| s.sockets().contains(&"05".to_string()));
        assert!(!s.ends.lock().expect("lock").contains(&End::Rst), "{rules}");
    }
}

/// A tunnel whose client is done: the server is told so, and may still answer.
#[test]
fn a_tunnel_half_closed_is_not_reset() {
    let s = server("hi");
    let p = start("tcp", "", &s, "");
    let (client, got) = p.ask("x");
    assert_eq!(got, "hi");
    client.shutdown(std::net::Shutdown::Write).expect("shutdown");
    s.saw(End::Fin);
    let mut to = s.taken.lock().expect("lock").pop().expect("taken");
    to.write_all(b"later").expect("send");
    to.shutdown(std::net::Shutdown::Both).expect("shutdown");
    let mut rest = String::new();
    (&client).read_to_string(&mut rest).expect("the rest");
    assert_eq!(rest, "later");
}
