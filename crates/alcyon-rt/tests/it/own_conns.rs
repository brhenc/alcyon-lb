// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! The server connections that belong to one client (T764): under `http-reuse never`, or once
//! the server logged the client in, its session keeps one for each server it went to
//! (`session_add_conn`), `max-session-srv-conns` idle ones at most (`session_check_idle_conn`).
//! They end with the client. (`T281_ORACLE=<haproxy>` runs this file against it.)

use crate::common;

use std::io::{Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::process::{Child, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

struct Proxy(Child, PathBuf, SocketAddr);

impl Drop for Proxy {
    fn drop(&mut self) {
        common::stop(&mut self.0);
        let _ = std::fs::remove_dir_all(&self.1);
    }
}

impl Proxy {
    fn cli(&self, cmd: &str) -> String {
        let mut s = UnixStream::connect(self.1.join("cli.sock")).expect("cli");
        s.write_all(format!("{cmd}\n").as_bytes()).expect("command");
        let mut out = String::new();
        s.read_to_string(&mut out).expect("answer");
        out
    }

    /// `priv_idle_cur` of all servers together.
    fn private(&self) -> i64 {
        let out = self.cli("show stat b 4 -1");
        let col = out.lines().next().and_then(|h| h.split(',').position(|c| c == "priv_idle_cur")).expect("the column");
        out.lines().skip(1).filter_map(|l| l.split(',').nth(col)?.parse::<i64>().ok()).sum()
    }
}

/// What the servers saw.
#[derive(Default)]
struct Seen {
    /// Connections made.
    made: AtomicUsize,
    /// Connections there now, by server.
    open: Mutex<Vec<(usize, TcpStream)>>,
}

impl Seen {
    fn made(&self) -> usize {
        self.made.load(Ordering::SeqCst)
    }

    fn open(&self) -> usize {
        self.open.lock().expect("lock").len()
    }

    /// Closes the connections to `server`.
    fn close(&self, server: usize) {
        for (_, c) in self.open.lock().expect("lock").iter().filter(|(s, _)| *s == server) {
            let _ = c.shutdown(Shutdown::Both);
        }
    }
}

fn wait_for(what: &str, mut ok: impl FnMut() -> bool) {
    let end = Instant::now() + Duration::from_secs(5);
    while !ok() {
        assert!(Instant::now() < end, "{what}");
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// Reads one head.
fn head(c: &mut TcpStream) -> Option<String> {
    let (mut got, mut b) = (Vec::new(), [0u8]);
    while !got.ends_with(b"\r\n\r\n") {
        if c.read(&mut b).ok()? == 0 {
            return None;
        }
        got.push(b[0]);
    }
    Some(String::from_utf8_lossy(&got).to_ascii_lowercase())
}

/// `n` servers; an answer names the server, the connection and who logged in on it.
/// With `login`, a connection nobody logged in on answers `401`.
fn servers(n: usize, login: bool) -> (Vec<SocketAddr>, Arc<Seen>) {
    let seen = Arc::new(Seen::default());
    let at = (0..n)
        .map(|server| {
            let l = TcpListener::bind("127.0.0.1:0").expect("server");
            let addr = l.local_addr().expect("address");
            let seen = Arc::clone(&seen);
            std::thread::spawn(move || {
                for mut c in l.incoming().flatten() {
                    let id = seen.made.fetch_add(1, Ordering::SeqCst);
                    let port = c.peer_addr().map_or(0, |a| a.port());
                    seen.open.lock().expect("lock").push((server, c.try_clone().expect("clone")));
                    let seen = Arc::clone(&seen);
                    std::thread::spawn(move || {
                        let mut who = String::from("nobody");
                        while let Some(h) = head(&mut c) {
                            if let Some(name) = h.lines().find_map(|l| l.strip_prefix("authorization: ntlm ")) {
                                who = name.to_string();
                            }
                            let body = format!("{server} {id} {who}");
                            let line = if login && who == "nobody" { "401 Log in\r\nWWW-Authenticate: NTLM" } else { "200 OK" };
                            let _ = c.write_all(format!("HTTP/1.1 {line}\r\nContent-Length: {}\r\n\r\n{body}", body.len()).as_bytes());
                        }
                        seen.open.lock().expect("lock").retain(|(_, o)| o.peer_addr().is_ok_and(|a| a.port() != port));
                    });
                }
            });
            addr
        })
        .collect();
    (at, seen)
}

/// A proxy to these servers in turn: `front` in the frontend, `back` in the backend.
fn start(name: &str, at: &[SocketAddr], front: &str, back: &str) -> Proxy {
    let dir = std::env::temp_dir().join(format!("own-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("directory");
    let (fe, sock) = (common::reserve_addr(), dir.join("cli.sock"));
    let lines: String = at.iter().enumerate().map(|(i, a)| format!("  server s{i} {a} cookie s{i}\n")).collect();
    let cfg = format!(
        "global\n  nbthread 1\n  stats socket {} level admin\ndefaults\n  mode http\n  timeout connect 5s\n  timeout client 9s\n  \
         timeout server 9s\nfrontend f\n  bind {fe}\n{front}  default_backend b\nbackend b\n  balance roundrobin\n{back}{lines}",
        sock.display()
    );
    std::fs::write(dir.join("cfg"), cfg).expect("config");
    let bin = std::env::var_os("T281_ORACLE").unwrap_or_else(|| env!("CARGO_BIN_EXE_alcyon").into());
    let child = common::alcyon_command(bin).args(["-db", "-f"]).arg(dir.join("cfg")).stdout(Stdio::null()).stderr(Stdio::null()).spawn();
    let p = Proxy(child.expect("spawn"), dir, fe);
    assert!(common::wait_bound(&[fe], &[&sock]), "{name}: the proxy listens");
    p
}

const NEVER: &str = "  http-reuse never\n";

struct Client(TcpStream);

impl Client {
    fn new(p: &Proxy) -> Self {
        let c = TcpStream::connect(p.2).expect("connect");
        c.set_read_timeout(Some(Duration::from_secs(5))).expect("timeout");
        Self(c)
    }

    /// The status and the words of the body: server, connection, login.
    fn ask(&mut self, extra: &str) -> (u16, Vec<String>) {
        self.0.write_all(format!("GET / HTTP/1.1\r\nHost: h\r\n{extra}\r\n").as_bytes()).expect("send");
        let h = head(&mut self.0).expect("an answer");
        let n: usize = h.lines().find_map(|l| l.strip_prefix("content-length: ")).expect("a length").parse().expect("a number");
        let mut body = vec![0; n];
        self.0.read_exact(&mut body).expect("the body");
        (h[9..12].parse().expect("status"), String::from_utf8_lossy(&body).split(' ').map(String::from).collect())
    }

    fn rounds(&mut self, n: usize) {
        for i in 0..n {
            assert_eq!(self.ask("").0, 200, "request {i}");
        }
    }
}

/// 42 requests of one client to `n` servers in turn: connections made, and there at the end.
fn made_and_open(name: &str, n: usize, front: &str) -> (usize, usize) {
    let (at, seen) = servers(n, false);
    let p = start(name, &at, front, NEVER);
    let mut c = Client::new(&p);
    c.rounds(42);
    std::thread::sleep(Duration::from_millis(100));
    (seen.made(), seen.open())
}

#[test]
fn a_session_keeps_one_for_each_server() {
    assert_eq!(made_and_open("two", 2, ""), (2, 2));
    assert_eq!(made_and_open("three", 3, ""), (3, 3));
    // Five idle ones at most: the sixth and the seventh server's are closed after each request.
    assert_eq!(made_and_open("seven", 7, ""), (17, 5));
}

#[test]
fn the_limit_is_max_session_srv_conns() {
    assert_eq!(made_and_open("max7", 7, "  max-session-srv-conns 7\n"), (7, 7));
    assert_eq!(made_and_open("max2", 3, "  max-session-srv-conns 2\n"), (16, 2));
    assert_eq!(made_and_open("max1", 1, "  max-session-srv-conns 1\n"), (1, 1));
    assert_eq!(made_and_open("max0", 1, "  max-session-srv-conns 0\n"), (42, 0));
    // Taken from `defaults`, and a `listen`'s own.
    for (name, defaults, section) in [("defaults", "  max-session-srv-conns 2\n", "frontend g\n"), ("listen", "", "listen g\n  max-session-srv-conns 2\n")] {
        let (at, seen) = servers(3, false);
        let bind = common::reserve_addr();
        let front = format!(
            "  default_backend b\ndefaults\n  mode http\n  timeout connect 5s\n  timeout client 9s\n  timeout server 9s\n{defaults}\
             {section}  bind {bind}\n"
        );
        let mut p = start(name, &at, &front, NEVER);
        p.2 = bind;
        let mut c = Client::new(&p);
        c.rounds(42);
        wait_for("two are kept", || seen.open() == 2);
        assert_eq!(seen.made(), 16, "{name}");
    }
}

/// They are its own: another client opens its own, and they go when it goes.
#[test]
fn they_leave_with_their_client() {
    let (at, seen) = servers(3, false);
    let p = start("leave", &at, "", NEVER);
    let (mut a, mut b) = (Client::new(&p), Client::new(&p));
    a.rounds(3);
    b.rounds(3);
    assert_eq!((seen.made(), seen.open()), (6, 6));
    wait_for("six are private", || p.private() == 6);
    drop(a);
    wait_for("those of the first are closed", || seen.open() == 3);
    b.rounds(3);
    assert_eq!(seen.made(), 6, "the second client's are still there");
    drop(b);
    wait_for("all are closed", || seen.open() == 0);
    wait_for("none is private", || p.private() == 0);
}

/// The server closes one while it is idle: the next request to it goes out on a new one.
#[test]
fn one_the_server_closed_is_not_used() {
    let (at, seen) = servers(3, false);
    let p = start("closed", &at, "", NEVER);
    let mut c = Client::new(&p);
    c.rounds(3);
    seen.close(0);
    wait_for("it is gone", || p.private() == 2);
    c.rounds(3);
    assert_eq!(seen.made(), 4);
}

/// Nor is one the server wrote on without a request.
#[test]
fn one_the_server_wrote_on_is_not_used() {
    let (at, seen) = servers(3, false);
    let p = start("wrote", &at, "", NEVER);
    let mut c = Client::new(&p);
    c.rounds(3);
    for (s, conn) in seen.open.lock().expect("lock").iter_mut() {
        if *s == 0 {
            conn.write_all(b"HTTP/1.1 408 Timeout\r\n\r\n").expect("write");
        }
    }
    wait_for("it is gone", || p.private() == 2);
    c.rounds(3);
    assert_eq!(seen.made(), 4);
}

/// A server put in maintenance keeps none, and gets a new one when it is back.
#[test]
fn a_server_in_maintenance_keeps_none() {
    let (at, seen) = servers(2, false);
    let p = start("maint", &at, "", NEVER);
    let mut c = Client::new(&p);
    c.rounds(4);
    p.cli("set server b/s0 state maint");
    wait_for("closed", || seen.open() == 1);
    c.rounds(4);
    p.cli("set server b/s0 state ready");
    c.rounds(4);
    assert_eq!((seen.made(), seen.open()), (3, 2));
}

/// Logged in at two servers, a client is itself at both, whatever the reuse mode.
#[test]
fn a_login_at_each_server_lasts() {
    for reuse in ["never", "safe", "always"] {
        let (at, seen) = servers(2, true);
        let p = start(&format!("login-{reuse}"), &at, "", &format!("  http-reuse {reuse}\n  cookie S insert\n"));
        let mut c = Client::new(&p);
        for server in 0..2 {
            let to = format!("Cookie: S=s{server}\r\n");
            assert_eq!(c.ask(&to).0, 401, "{reuse}: a new connection");
            assert_eq!(c.ask(&format!("{to}Authorization: NTLM alice\r\n")).0, 200, "{reuse}: the login");
        }
        for round in 0..6 {
            let (status, body) = c.ask(&format!("Cookie: S=s{}\r\n", round % 2));
            assert_eq!((status, body[0].as_str(), body[2].as_str()), (200, ["0", "1"][round % 2], "alice"), "{reuse}: round {round}");
        }
        assert_eq!(seen.made(), 2, "{reuse}");
        let mut other = Client::new(&p);
        for server in 0..2 {
            assert_eq!(other.ask(&format!("Cookie: S=s{server}\r\n")).0, 401, "{reuse}: another client is nobody");
        }
    }
}

/// Whatever the reuse mode, a server that goes into maintenance or moves to another address
/// loses its idle connections (`srv_cleanup_connections`); one that drains keeps them.
#[test]
fn a_server_that_leaves_loses_its_idle_connections() {
    for reuse in ["never", "safe", "always"] {
        for (cmd, left) in [
            ("set server b/s0 state maint", 1),
            ("disable server b/s0", 1),
            ("set server b/s0 addr 127.0.0.2", 1),
            ("set server b/s0 state drain", 2),
        ] {
            let (at, seen) = servers(2, false);
            let p = start("gone", &at, "", &format!("  http-reuse {reuse}\n"));
            let (mut a, mut b) = (Client::new(&p), Client::new(&p));
            a.rounds(1);
            b.rounds(1);
            assert_eq!(seen.open(), 2, "{reuse}, {cmd}: one to each");
            p.cli(cmd);
            if left == 2 {
                std::thread::sleep(Duration::from_millis(150));
            }
            wait_for(&format!("{reuse}, {cmd}: {left} left, not {}", seen.open()), || seen.open() == left);
        }
    }
}

/// A server deleted while clients have idle connections to it: none of them holds it back.
#[test]
fn a_server_with_only_idle_connections_can_go() {
    let (at, seen) = servers(2, false);
    let p = start("del", &at, "", "  http-reuse never\n");
    let mut c = Client::new(&p);
    c.rounds(4);
    p.cli("set server b/s0 state maint");
    wait_for("closed", || seen.open() == 1);
    assert!(p.cli("del server b/s0").contains("Server deleted."), "it can be deleted");
    c.rounds(3);
    assert_eq!((seen.made(), seen.open()), (2, 1));
}

/// The messages of `max-session-srv-conns` (`proxy_parse_conn_limits`).
#[test]
fn what_the_keyword_takes() {
    let dir = std::env::temp_dir().join(format!("own-kw-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("directory");
    let check = |front: &str, back: &str| {
        let cfg = format!("defaults\n  mode http\n  timeout connect 1s\n  timeout client 1s\n  timeout server 1s\nfrontend f\n  bind 127.0.0.1:1\n{front}  default_backend b\nbackend b\n{back}");
        std::fs::write(dir.join("cfg"), cfg).expect("config");
        let bin = std::env::var_os("T281_ORACLE").unwrap_or_else(|| env!("CARGO_BIN_EXE_alcyon").into());
        let out = common::alcyon_command(bin).args(["-c", "-f"]).arg(dir.join("cfg")).output().expect("run");
        (out.status.success(), String::from_utf8_lossy(&out.stderr).into_owned())
    };
    for good in ["0", "7", "-1", "abc"] {
        assert_eq!(check(&format!("  max-session-srv-conns {good}\n"), ""), (true, String::new()), "{good}");
    }
    for (bad, why) in [("", "'max-session-srv-conns' expects an integer argument."), (" 1 2", "'max-session-srv-conns' cannot handle unexpected argument '2'.")] {
        let (ok, err) = check(&format!("  max-session-srv-conns{bad}\n"), "");
        assert!(!ok && err.contains(why), "{bad}: {err}");
    }
    let (ok, err) = check("", "  max-session-srv-conns 3\n");
    assert!(ok && err.contains("'max-session-srv-conns' ignored because backend 'b' has no frontend capability."), "{err}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// `n` requests on one connection of curl's, `each(i)` the arguments of request `i` before its URL.
fn curl(url: &str, version: &str, n: usize, each: impl Fn(usize) -> Vec<String>) -> Vec<String> {
    let mut cmd = std::process::Command::new("curl");
    for i in 0..n {
        if i > 0 {
            cmd.arg("--next");
        }
        cmd.args(["-s", "-k", version, "--max-time", "8", "-w", " %{http_code} %{http_version}\n"]).args(each(i)).arg(url);
    }
    let out = cmd.output().expect("curl");
    String::from_utf8_lossy(&out.stdout).lines().map(String::from).collect()
}

/// The streams of an HTTP/2 or HTTP/3 connection are one client: its connections to three
/// servers serve twelve requests, and it stays logged in at each of two servers.
fn multiplexed(version: &str, v: &str, name: &str, front: &str, url: impl Fn(&Proxy) -> String) {
    let (at, seen) = servers(3, false);
    let p = start(&format!("{name}-never"), &at, front, NEVER);
    let got = curl(&url(&p), version, 12, |_| Vec::new());
    assert_eq!(got.iter().filter(|l| l.ends_with(&format!(" 200 {v}"))).count(), 12, "{got:?}");
    assert_eq!(seen.made(), 3, "{got:?}");
    wait_for("they end with the client", || seen.open() == 0);
    drop(p);
    for reuse in ["safe", "always"] {
        let (at, seen) = servers(2, true);
        let p = start(&format!("{name}-{reuse}"), &at, front, &format!("  http-reuse {reuse}\n  cookie S insert\n"));
        let got = curl(&url(&p), version, 8, |i| {
            let mut args = vec!["-H".into(), format!("Cookie: S=s{}", i % 2)];
            if i == 2 || i == 3 {
                args.extend(["-H".into(), "Authorization: NTLM alice".into()]);
            }
            args
        });
        let want: Vec<String> = (0..8).map(|i| if i < 2 { format!("401 {v}") } else { format!("alice 200 {v}") }).collect();
        assert!(got.len() == 8 && got.iter().zip(&want).all(|(g, w)| g.ends_with(w)), "{reuse}: {got:?}");
        assert_eq!(seen.made(), 2, "{reuse}: {got:?}");
    }
}

#[test]
fn an_http2_connection_is_one_client() {
    multiplexed("--http2-prior-knowledge", "2", "h2", "", |p| format!("http://{}/", p.2));
}

/// (Against HAProxy this needs a build with QUIC.)
#[test]
fn an_http3_connection_is_one_client() {
    let dir = std::env::temp_dir().join(format!("own-h3-cert-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("directory");
    let made = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).expect("certificate");
    let pem = dir.join("c.pem");
    std::fs::write(&pem, format!("{}{}", made.cert.pem(), made.key_pair.serialize_pem())).expect("certificate");
    let quic = common::reserve_addr();
    let front = format!("  bind quic4@{quic} ssl crt {} alpn h3\n", pem.display());
    multiplexed("--http3-only", "3", "h3", &front, |_| format!("https://{quic}/"));
    let _ = std::fs::remove_dir_all(&dir);
}
