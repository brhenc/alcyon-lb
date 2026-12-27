// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! A server that answers `401` with `WWW-Authenticate: NTLM` or `Negotiate` authenticates the
//! connection, not the request: from then on that connection speaks for one client, and no
//! other may ever get it, whatever `http-reuse` says (`conn_set_private`, `src/http_ana.c`).
//! (`T281_ORACLE=<haproxy>` runs this file against it.)

use crate::common;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Stdio};
use std::time::Duration;

const LONG: Duration = Duration::from_secs(8);
const ALICE: &str = "authorization: NTLM alice\r\n";

struct Proc(Child, PathBuf);

impl Drop for Proc {
    fn drop(&mut self) {
        common::stop(&mut self.0);
        let _ = std::fs::remove_dir_all(&self.1);
    }
}

/// Reads up to the end of a head; what came, or `None` at the end of the connection.
fn head(c: &mut TcpStream, got: &mut Vec<u8>) -> Option<Vec<u8>> {
    let mut buf = [0u8; 4096];
    loop {
        if let Some(p) = got.windows(4).position(|w| w == b"\r\n\r\n") {
            return Some(got.drain(..p + 4).collect());
        }
        match c.read(&mut buf) {
            Ok(n @ 1..) => got.extend_from_slice(&buf[..n]),
            _ => return None,
        }
    }
}

/// A server whose connections log in once: `401` with this scheme until a request brings
/// `authorization`, then the name it brought, to every request of the connection.
/// Without a scheme it answers `open` to all.
fn server(scheme: Option<&'static str>) -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").expect("server");
    let addr = l.local_addr().expect("address");
    std::thread::spawn(move || {
        for mut c in l.incoming().flatten() {
            std::thread::spawn(move || {
                let (mut got, mut user) = (Vec::new(), None);
                while let Some(h) = head(&mut c, &mut got) {
                    let h = String::from_utf8_lossy(&h).to_ascii_lowercase();
                    if let Some(l) = h.lines().find_map(|l| l.strip_prefix("authorization:")) {
                        user = Some(l.trim().to_string());
                    }
                    let answer = match (scheme, &user) {
                        (Some(s), None) => format!("HTTP/1.1 401 U\r\nWWW-Authenticate: {s}\r\nContent-Length: 4\r\n\r\nnone"),
                        (Some(_), Some(u)) => format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{u}", u.len()),
                        (None, _) => "HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nopen".to_string(),
                    };
                    if c.write_all(answer.as_bytes()).is_err() {
                        return;
                    }
                }
            });
        }
    });
    addr
}

fn start(name: &str, scheme: &'static str, reuse: &str) -> (Proc, SocketAddr) {
    let fe = common::reserve_addr();
    let dir = std::env::temp_dir().join(format!("auth-conn-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("directory");
    let cfg = dir.join("cfg");
    let (auth, open) = (server(Some(scheme)), server(None));
    std::fs::write(
        &cfg,
        format!(
            "global\n  nbthread 1\ndefaults\n  mode http\n  http-reuse {reuse}\n  timeout connect 5s\n  timeout client 9s\n  timeout server 9s\n\
             frontend f\n  bind {fe}\n  use_backend open if {{ path /open }}\n  default_backend auth\n\
             backend auth\n  server s1 {auth}\nbackend open\n  server s2 {open}\n"
        ),
    )
    .expect("config");
    let bin = std::env::var_os("T281_ORACLE").unwrap_or_else(|| env!("CARGO_BIN_EXE_alcyon").into());
    let child = common::alcyon_command(bin).args(["-db", "-f"]).arg(&cfg).stdout(Stdio::null()).stderr(Stdio::null()).spawn().expect("spawn");
    let p = Proc(child, dir);
    assert!(common::wait_bound(&[fe], &[]), "the proxy listens");
    (p, fe)
}

/// One HTTP/1 client connection.
struct H1(TcpStream, Vec<u8>);

impl H1 {
    fn new(fe: SocketAddr) -> Self {
        let c = TcpStream::connect(fe).expect("connect");
        c.set_read_timeout(Some(LONG)).expect("timeout");
        Self(c, Vec::new())
    }

    /// The body of the answer.
    fn get(&mut self, path: &str, header: &str) -> String {
        self.0.write_all(format!("GET {path} HTTP/1.1\r\nhost: h\r\n{header}\r\n").as_bytes()).expect("send");
        let h = String::from_utf8(head(&mut self.0, &mut self.1).expect("an answer")).expect("text").to_ascii_lowercase();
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

/// One HTTP/2 client connection, its requests one after the other.
struct H2(TcpStream, u32);

impl H2 {
    fn frame(&mut self, kind: u8, flags: u8, id: u32, payload: &[u8]) {
        let mut v = u32::try_from(payload.len()).expect("short").to_be_bytes()[1..].to_vec();
        v.extend_from_slice(&[kind, flags]);
        v.extend_from_slice(&id.to_be_bytes());
        v.extend_from_slice(payload);
        self.0.write_all(&v).expect("send");
    }

    fn new(fe: SocketAddr) -> Self {
        let mut c = TcpStream::connect(fe).expect("connect");
        c.set_read_timeout(Some(LONG)).expect("timeout");
        c.write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n").expect("preface");
        let mut s = Self(c, 1);
        s.frame(4, 0, 0, &[]);
        s
    }

    fn get(&mut self, authorization: Option<&str>) -> String {
        // GET, http, /, and `:authority: h`; `authorization` is entry 23 of the static table.
        let mut block = vec![0x82, 0x86, 0x84, 0x01, 1, b'h'];
        if let Some(a) = authorization {
            block.extend_from_slice(&[0x0f, 23 - 15, u8::try_from(a.len()).expect("short")]);
            block.extend_from_slice(a.as_bytes());
        }
        let id = self.1;
        self.1 += 2;
        self.frame(1, 0x5, id, &block);
        let mut body = Vec::new();
        loop {
            let mut h = [0u8; 9];
            self.0.read_exact(&mut h).expect("a frame");
            let mut p = vec![0; u32::from_be_bytes([0, h[0], h[1], h[2]]) as usize];
            self.0.read_exact(&mut p).expect("its payload");
            let of = u32::from_be_bytes([h[5], h[6], h[7], h[8]]);
            if h[3] == 4 && h[4] == 0 {
                self.frame(4, 1, 0, &[]);
            }
            assert!(!matches!(h[3], 3 | 7), "neither reset nor GOAWAY");
            if of == id && h[3] == 0 {
                body.extend_from_slice(&p);
            }
            if of == id && matches!(h[3], 0 | 1) && h[4] & 1 != 0 {
                return String::from_utf8(body).expect("text");
            }
        }
    }
}

/// Alice logs in on her connection, `leave` ends or moves it; then another client asks three
/// times and must be nobody each time.
fn another_client_is_nobody(name: &str, scheme: &'static str, reuse: &str, leave: impl FnOnce(H1) -> Option<H1>) {
    let (_p, fe) = start(name, scheme, reuse);
    let mut a = H1::new(fe);
    assert_eq!(a.get("/", ""), "none", "the first request is asked to log in");
    assert_eq!(a.get("/", ALICE), "ntlm alice");
    assert_eq!(a.get("/", ""), "ntlm alice", "the connection stays hers");
    let kept = leave(a);
    // The proxy sees the end of her connection before the other client's first request, or
    // soon after: the later ones ask again.
    let mut b = H1::new(fe);
    for i in 0..3 {
        assert_eq!(b.get("/", ""), "none", "request {i} of another client ({scheme}, http-reuse {reuse})");
        std::thread::sleep(Duration::from_millis(150));
    }
    drop(kept);
}

#[test]
fn a_client_that_leaves_takes_its_login_along() {
    another_client_is_nobody("leave-safe", "NTLM", "safe", |_| None);
    another_client_is_nobody("leave-always", "Negotiate", "always", |_| None);
}

#[test]
fn a_client_that_goes_to_another_backend_leaves_no_login_behind() {
    let away = |mut a: H1| {
        assert_eq!(a.get("/open", ""), "open");
        Some(a)
    };
    another_client_is_nobody("away-safe", "Negotiate", "safe", away);
    another_client_is_nobody("away-aggr", "NTLM", "aggressive", away);
}

#[test]
fn an_http2_client_takes_its_login_along() {
    let (_p, fe) = start("h2", "NTLM", "safe");
    let mut a = H2::new(fe);
    assert_eq!(a.get(None), "none");
    assert_eq!(a.get(Some("NTLM alice")), "ntlm alice");
    assert_eq!(a.get(None), "ntlm alice", "the connection stays hers");
    let mut c = H2::new(fe);
    assert_eq!(c.get(None), "none", "another client while she is there");
    drop(a);
    std::thread::sleep(Duration::from_millis(150));
    let mut b = H2::new(fe);
    for i in 0..3 {
        assert_eq!(b.get(None), "none", "request {i} of another client");
    }
}

/// The login takes more than one request, on one connection: idle connections other clients
/// left must not take its place.
#[test]
fn a_login_stays_on_its_connection_beside_idle_ones() {
    let (_p, fe) = start("beside", "NTLM", "always");
    let mut a = H1::new(fe);
    assert_eq!(a.get("/", ""), "none");
    assert_eq!(a.get("/", ALICE), "ntlm alice");
    // Leaves an idle connection to another server in the lists.
    let mut o = H1::new(fe);
    assert_eq!(o.get("/open", ""), "open");
    drop(o);
    std::thread::sleep(Duration::from_millis(300));
    for _ in 0..3 {
        assert_eq!(a.get("/", ""), "ntlm alice");
    }
}
