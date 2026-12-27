// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! T687: an HTTP/3 connection survives its client's address changing (RFC 9000 section 9).
//!
//! The client is quinn-proto over a real UDP socket that is really replaced, by one on
//! another port or another loopback address:
//! - `rebind`: the QUIC client does not know (a NAT gave it another address): same
//!   connection IDs, no announcement;
//! - `migrate`: the client knows (wifi to mobile) and goes on under another connection ID.
//!
//! With several threads the kernel hashes the new address to any worker's socket, so each
//! case moves many times: one move that lands on the right worker by luck proves nothing.
//!
//! `ALCYON_TEST_BIN` runs a test against HAProxy; `tasks/T687-quic-migration.md` has what it
//! did (3.5-dev11: every datagram from another address is dropped, both kinds of move).

use crate::common;

use alcyon_quic::quinn_proto::{
    crypto::rustls::QuicClientConfig, ClientConfig, Connection, ConnectionHandle, DatagramEvent, Dir,
    Endpoint, EndpointConfig, Event, StreamEvent, StreamId,
};
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, UdpSocket};
use std::process::{Child, Stdio};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

const T: Duration = Duration::from_secs(8);

struct Server {
    child: Child,
    quic: SocketAddr,
    cli: std::path::PathBuf,
    _dir: tempfile::TempDir,
}

impl Drop for Server {
    fn drop(&mut self) {
        common::stop(&mut self.child);
        // An abort ends it as well, and is no soft stop.
        let status = self.child.try_wait();
        if !std::thread::panicking() {
            assert!(matches!(status, Ok(Some(st)) if st.success()), "alcyon ended with {status:?}");
        }
    }
}

impl Server {
    /// `global` and `fe` are extra lines of the global and frontend sections.
    fn start(threads: usize, global: &str, fe: &str) -> Self {
        let tcp = common::reserve_addr();
        let quic = common::reserve_addr();
        let be = backend();
        let dir = tempfile::tempdir().expect("tmpdir");
        let cli = dir.path().join("cli.sock");
        let crt = format!("{}/../../examples/certs/localhost.pem", env!("CARGO_MANIFEST_DIR"));
        let cfg = dir.path().join("c.cfg");
        std::fs::write(
            &cfg,
            format!(
                "global\n  nbthread {threads}\n  hard-stop-after 2s\n  stats socket {} level admin expose-fd listeners\n{global}\
                 defaults\n  mode http\n  timeout connect 2s\n  timeout client 20s\n  timeout server 20s\n\
                 frontend fe\n  bind {tcp}\n  bind quic4@{quic} ssl crt {crt} alpn h3\n{fe}\
                 \x20 http-request return status 200 content-type text/plain lf-string \"%[src] %[src_port]\" if {{ path /src }}\n\
                 \x20 default_backend be\n\
                 backend be\n  server s1 {be}\n",
                cli.display()
            ),
        )
        .expect("cfg");
        let child = common::alcyon_command(std::env::var("ALCYON_TEST_BIN").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string()))
            .arg("-f")
            .arg(&cfg)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn");
        assert!(common::wait_listening(tcp), "never listened on {tcp}");
        Self { child, quic, cli, _dir: dir }
    }

    fn cli(&self, cmd: &str) -> String {
        let mut s = std::os::unix::net::UnixStream::connect(&self.cli).expect("cli");
        s.set_read_timeout(Some(T)).expect("timeout");
        s.write_all(format!("{cmd}\n").as_bytes()).expect("cli write");
        let mut out = String::new();
        let _ = s.read_to_string(&mut out);
        out
    }
}

/// `/big/<n>`: `n` bytes; `/slow`: answers after 400 ms; a POST: the length of its body;
/// each answer names the `x-src` header it was given.
fn backend() -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").expect("bind backend");
    let addr = l.local_addr().expect("addr");
    thread::spawn(move || {
        for mut c in l.incoming().flatten() {
            thread::spawn(move || {
                let mut r = std::io::BufReader::new(c.try_clone().expect("clone"));
                loop {
                    let (mut head, mut line) = (String::new(), String::new());
                    loop {
                        line.clear();
                        if std::io::BufRead::read_line(&mut r, &mut line).unwrap_or(0) == 0 {
                            return;
                        }
                        if line == "\r\n" {
                            break;
                        }
                        head.push_str(&line);
                    }
                    let len: u64 = head.lines().find_map(|l| l.to_ascii_lowercase().strip_prefix("content-length:").and_then(|v| v.trim().parse().ok())).unwrap_or(0);
                    let got = std::io::copy(&mut Read::by_ref(&mut r).take(len), &mut std::io::sink()).unwrap_or(0);
                    let path = head.split_whitespace().nth(1).unwrap_or("/").to_string();
                    if path == "/slow" {
                        thread::sleep(Duration::from_millis(400));
                    }
                    let body = match path.strip_prefix("/big/") {
                        Some(n) => (0..n.parse::<usize>().unwrap_or(0)).map(|i| (i % 251) as u8).collect(),
                        None if len > 0 => got.to_string().into_bytes(),
                        None => b"ok".to_vec(),
                    };
                    let head = format!("HTTP/1.1 200 OK\r\ncontent-length: {}\r\n\r\n", body.len());
                    if c.write_all(head.as_bytes()).is_err() || c.write_all(&body).is_err() {
                        return;
                    }
                }
            });
        }
    });
    addr
}

fn varint(v: u64, out: &mut Vec<u8>) {
    match v {
        0..=63 => out.push(v as u8),
        64..=16383 => out.extend_from_slice(&((v as u16) | 0x4000).to_be_bytes()),
        _ => out.extend_from_slice(&((v as u32) | 0x8000_0000).to_be_bytes()),
    }
}

fn read_varint(b: &[u8]) -> Option<(u64, usize)> {
    let n = 1usize << (b.first()? >> 6);
    let v = b.get(1..n)?.iter().fold(u64::from(b[0] & 0x3f), |v, &x| (v << 8) | u64::from(x));
    Some((v, n))
}

fn request(path: &str, body: usize) -> Vec<u8> {
    let mut q = vec![0, 0, 0xc0 | if body > 0 { 20 } else { 17 }, 0xc0 | 23, 0x50, 9];
    q.extend_from_slice(b"localhost\x51");
    q.push(path.len() as u8);
    q.extend_from_slice(path.as_bytes());
    if body > 0 {
        let n = body.to_string();
        q.extend_from_slice(&[0x54, n.len() as u8]);
        q.extend_from_slice(n.as_bytes());
    }
    let mut f = vec![1];
    varint(q.len() as u64, &mut f);
    f.extend_from_slice(&q);
    if body > 0 {
        f.push(0);
        varint(body as u64, &mut f);
        f.resize(f.len() + body, b'x');
    }
    f
}

/// The body of a whole response, and whether it began with HEADERS.
fn response(raw: &[u8]) -> (bool, Vec<u8>) {
    let (mut pos, mut head, mut body) = (0, false, Vec::new());
    while let Some((ty, a)) = read_varint(&raw[pos..]) {
        let Some((len, b)) = read_varint(&raw[pos + a..]) else { break };
        let at = pos + a + b;
        let Some(p) = raw.get(at..at + len as usize) else { break };
        match ty {
            0 => body.extend_from_slice(p),
            1 => head = true,
            _ => {}
        }
        pos = at + len as usize;
    }
    (head, body)
}

struct Client {
    sock: UdpSocket,
    /// Sockets left behind, still open: what the server sends to them is counted.
    old: Vec<UdpSocket>,
    ep: Endpoint,
    handle: ConnectionHandle,
    conn: Connection,
    server: SocketAddr,
    raw: HashMap<StreamId, Vec<u8>>,
    done: HashMap<StreamId, bool>,
    /// Datagrams are thrown away instead of sent.
    mute: bool,
    lost: Option<String>,
}

fn socket(ip: &str) -> UdpSocket {
    let s = UdpSocket::bind((ip, 0)).expect("client socket");
    s.set_read_timeout(Some(Duration::from_millis(2))).expect("timeout");
    s
}

impl Client {
    /// A client whose handshake is confirmed: none may move on purpose before (RFC 9000 9).
    fn connect(server: SocketAddr) -> Self {
        let mut c = Self::hasty(server);
        c.get("/src", "the first request");
        c
    }

    /// One that has not sent the end of its handshake yet.
    fn hasty(server: SocketAddr) -> Self {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let mut tls = rustls::ClientConfig::builder().dangerous().with_custom_certificate_verifier(Arc::new(crate::cert_commit_live::Any)).with_no_client_auth();
        tls.alpn_protocols = vec![b"h3".to_vec()];
        let cfg = ClientConfig::new(Arc::new(QuicClientConfig::try_from(tls).expect("client config")));
        let mut ep = Endpoint::new(Arc::new(EndpointConfig::default()), None, true, None);
        let (handle, conn) = ep.connect(Instant::now(), cfg, server, "localhost").expect("connect");
        let mut c = Self {
            sock: socket("127.0.0.1"),
            old: Vec::new(),
            ep,
            handle,
            conn,
            server,
            raw: HashMap::new(),
            done: HashMap::new(),
            mute: false,
            lost: None,
        };
        let end = Instant::now() + T;
        while c.conn.is_handshaking() {
            assert!(Instant::now() < end, "handshake did not complete");
            c.step();
        }
        let ctrl = c.conn.streams().open(Dir::Uni).expect("control stream");
        c.conn.send_stream(ctrl).write(&[0, 4, 0]).expect("settings");
        c
    }

    fn step(&mut self) {
        let now = Instant::now();
        if self.conn.poll_timeout().is_some_and(|t| t <= now) {
            self.conn.handle_timeout(now);
        }
        let mut out = Vec::new();
        while let Some(t) = self.conn.poll_transmit(now, 1, &mut out) {
            if !self.mute {
                let _ = self.sock.send_to(&out[..t.size], self.server);
            }
            out.clear();
        }
        let mut buf = [0u8; 2048];
        for _ in 0..32 {
            let Ok(n) = self.sock.recv(&mut buf) else { break };
            let mut resp = Vec::new();
            if let Some(DatagramEvent::ConnectionEvent(_, e)) = self.ep.handle(Instant::now(), self.server, None, None, buf[..n].into(), &mut resp) {
                self.conn.handle_event(e);
            }
        }
        while let Some(ev) = self.conn.poll_endpoint_events() {
            if let Some(e) = self.ep.handle_event(self.handle, ev) {
                self.conn.handle_event(e);
            }
        }
        while let Some(ev) = self.conn.poll() {
            match ev {
                Event::Stream(StreamEvent::Readable { id }) => self.drain(id),
                Event::ConnectionLost { reason } => self.lost = Some(format!("{reason:?}")),
                _ => {}
            }
        }
        for id in self.raw.keys().copied().collect::<Vec<_>>() {
            self.drain(id);
        }
    }

    fn drain(&mut self, id: StreamId) {
        if self.done.get(&id) != Some(&false) {
            return;
        }
        let mut rs = self.conn.recv_stream(id);
        let Ok(mut chunks) = rs.read(true) else { return };
        loop {
            match chunks.next(usize::MAX) {
                Ok(Some(c)) => self.raw.entry(id).or_default().extend_from_slice(&c.bytes),
                Ok(None) => {
                    self.done.insert(id, true);
                    break;
                }
                Err(_) => break,
            }
        }
        let _ = chunks.finalize();
    }

    fn run(&mut self, d: Duration) {
        let end = Instant::now() + d;
        while Instant::now() < end {
            self.step();
        }
    }

    fn open(&mut self, path: &str, body: usize) -> StreamId {
        let id = self.conn.streams().open(Dir::Bi).expect("open stream");
        self.raw.insert(id, Vec::new());
        self.done.insert(id, false);
        let bytes = request(path, body);
        let (mut off, end) = (0, Instant::now() + T);
        while off < bytes.len() {
            assert!(Instant::now() < end, "request body stuck at {off} ({:?})", self.lost);
            match self.conn.send_stream(id).write(&bytes[off..]) {
                Ok(n) if n > 0 => off += n,
                _ => self.step(),
            }
        }
        self.conn.send_stream(id).finish().expect("finish");
        id
    }

    fn wait(&mut self, id: StreamId, what: &str) -> Vec<u8> {
        let end = Instant::now() + T;
        while self.done.get(&id) != Some(&true) {
            assert!(
                Instant::now() < end && self.lost.is_none(),
                "{what}: no whole response, {} bytes so far, connection lost: {:?}",
                self.raw.get(&id).map_or(0, Vec::len),
                self.lost
            );
            self.step();
        }
        let (head, body) = response(&self.raw.remove(&id).unwrap_or_default());
        assert!(head, "{what}: no HEADERS");
        body
    }

    fn get(&mut self, path: &str, what: &str) -> String {
        let id = self.open(path, 0);
        String::from_utf8_lossy(&self.wait(id, what)).into_owned()
    }

    fn at(&self) -> SocketAddr {
        self.sock.local_addr().expect("addr")
    }

    fn rebind(&mut self, ip: &str) {
        let old = std::mem::replace(&mut self.sock, socket(ip));
        self.old.push(old);
    }

    fn migrate(&mut self, ip: &str) {
        self.rebind(ip);
        self.conn.local_address_changed();
    }

    /// One kind of move or the other, to 127.0.0.2 and back.
    fn hop(&mut self, active: bool, i: usize) {
        let ip = if i % 2 == 0 { "127.0.0.2" } else { "127.0.0.1" };
        if active {
            self.migrate(ip);
        } else {
            self.rebind(ip);
        }
    }
}

const HOPS: usize = 6;

/// New connections are shared among the workers, also where the kernel gives every datagram of
/// an address to one socket (`OpenBSD`).
#[test]
fn connections_are_spread_over_the_threads() {
    let s = Server::start(4, "", "  http-request return status 200 content-type text/plain lf-string \"%[thread]\" if { path /thread }\n");
    let clients: Vec<_> = (0..32)
        .map(|i| {
            let mut c = Client::connect(s.quic);
            let thread = c.get("/thread", &format!("client {i}"));
            (c, thread)
        })
        .collect();
    let threads: std::collections::BTreeSet<&str> = clients.iter().map(|(_, t)| t.as_str()).collect();
    assert!(threads.len() > 2, "32 connections on threads {threads:?}");
}

fn idle(threads: usize, active: bool) {
    let s = Server::start(threads, "", "");
    let mut c = Client::connect(s.quic);
    assert_eq!(c.get("/x", "before"), "ok");
    for i in 0..HOPS {
        // Everything the client had to say about the last request is said.
        c.run(Duration::from_millis(60));
        c.hop(active, i);
        assert_eq!(c.get("/x", &format!("move {i}")), "ok");
    }
}

fn during_a_request(threads: usize, active: bool) {
    let s = Server::start(threads, "", "");
    let mut c = Client::connect(s.quic);
    for i in 0..HOPS {
        let id = c.open("/slow", 0);
        c.run(Duration::from_millis(60));
        c.hop(active, i);
        // The server has nothing from the new address until the client says something.
        c.conn.ping();
        assert_eq!(c.wait(id, &format!("move {i} during a request")), b"ok");
    }
}

fn during_a_large_response(threads: usize, active: bool) {
    const SIZE: usize = 6_000_000;
    let s = Server::start(threads, "", "");
    let mut c = Client::connect(s.quic);
    let id = c.open(&format!("/big/{SIZE}"), 0);
    let (mut i, mut next) = (0, SIZE / 10);
    let end = Instant::now() + 3 * T;
    while c.done.get(&id) != Some(&true) {
        c.step();
        let got = c.raw[&id].len();
        assert!(Instant::now() < end && c.lost.is_none(), "stuck at {got} of {SIZE} after {i} moves, lost: {:?}", c.lost);
        if got > next && i < HOPS {
            c.hop(active, i);
            i += 1;
            next = got + SIZE / 10;
        }
    }
    assert_eq!(i, HOPS, "the response was over before the moves");
    let body = c.wait(id, "large response");
    assert_eq!(body.len(), SIZE);
    assert!(body.iter().enumerate().all(|(i, &b)| b == (i % 251) as u8), "bytes out of place");
}

fn during_an_upload(threads: usize, active: bool) {
    let s = Server::start(threads, "", "");
    let mut c = Client::connect(s.quic);
    for i in 0..HOPS {
        let id = c.open("/up", 300_000);
        c.step();
        c.hop(active, i);
        // The whole upload may have been acknowledged before the move: the client says
        // something, or the server never hears of the new address.
        c.conn.ping();
        assert_eq!(c.wait(id, &format!("move {i} during an upload")), b"300000");
    }
}

/// What the server announced, as quinn read it (`HAProxy`: see the task file).
fn announced(c: &Client) -> String {
    format!("{:?}", c.conn.crypto_session().transport_parameters().expect("parameters"))
}

#[test]
fn active_migration_is_announced() {
    for transport in ["", "  tune.alcyon.quic-transport quinn\n"] {
        for (setting, want) in [("", false), ("  tune.alcyon.quic-migration off\n", true)] {
            let s = Server::start(1, &format!("{transport}{setting}"), "");
            let p = announced(&Client::connect(s.quic));
            assert!(p.contains(&format!("disable_active_migration: {want}")), "{transport}{setting}{p}");
        }
    }
}

/// The address a later request sees after a move, and what the CLI says of the connection.
#[test]
fn src_after_a_move() {
    let syslog = UdpSocket::bind("127.0.0.1:0").expect("syslog");
    syslog.set_read_timeout(Some(T)).expect("timeout");
    let to = syslog.local_addr().expect("addr");
    let s = Server::start(1, "", &format!("  log {to} local0\n  log-format \"path=%HP from=%ci:%cp\"\n"));
    let logged = || loop {
        let mut buf = [0u8; 2048];
        let n = syslog.recv(&mut buf).expect("a log line");
        let line = String::from_utf8_lossy(&buf[..n]).trim_end().to_string();
        // (The probe for the listener is logged as well, and this port may still get the
        // QUIC packets of a test that had it before.)
        if line.contains("path=") && !line.contains("BADREQ") {
            return line;
        }
    };
    let mut c = Client::connect(s.quic);
    let line = logged();
    assert!(line.ends_with(&format!("from={}", c.at())), "{line}");
    assert_eq!(c.get("/src", "before"), format!("127.0.0.1 {}", c.at().port()));
    c.rebind("127.0.0.2");
    assert!(logged().contains("from=127.0.0.1:"));
    assert_eq!(c.get("/src", "after"), format!("127.0.0.2 {}", c.at().port()));
    let line = logged();
    assert!(line.ends_with(&format!("from={}", c.at())), "{line}");
    assert!(s.cli("show quic").contains(&c.at().to_string()));
}

/// Two rules on `src`, one each way: neither lets a client past it by moving, and what a
/// request was judged by is the address it came from.
#[test]
fn a_rule_on_src_sees_where_each_request_comes_from() {
    let s = Server::start(1, "", "  http-request deny deny_status 403 if { path /no2 } { src 127.0.0.2 }\n  http-request deny deny_status 403 if { path /only1 } !{ src 127.0.0.1 }\n");
    let mut c = Client::connect(s.quic);
    for _ in 0..3 {
        assert_eq!((c.get("/no2", "allowed"), c.get("/only1", "allowed")), ("ok".into(), "ok".into()));
        c.migrate("127.0.0.2");
        // Both are sent before the server knows whether the address is the client's own.
        let (a, b) = (c.open("/no2", 0), c.open("/only1", 0));
        for id in [a, b] {
            let body = c.wait(id, "denied");
            assert_ne!(body, b"ok", "served to an address a rule refuses");
        }
        c.migrate("127.0.0.1");
    }
}

/// A request that runs keeps its `src` to the end: its log line says where it came from.
#[test]
fn a_running_request_keeps_its_src() {
    let s = Server::start(1, "", "  http-response return status 200 content-type text/plain lf-string \"%[src] %[src_port]\" if { capture.req.uri /slow }\n");
    let mut c = Client::connect(s.quic);
    let port = c.at().port();
    let id = c.open("/slow", 0);
    c.run(Duration::from_millis(100));
    c.migrate("127.0.0.2");
    assert_eq!(c.wait(id, "slow"), format!("127.0.0.1 {port}").as_bytes());
    assert_eq!(c.get("/src", "after"), format!("127.0.0.2 {}", c.at().port()));
}

/// The connection's own rules run again for another IP address, not for another port.
#[test]
fn the_connection_rules_judge_a_new_address() {
    let table = "  stick-table type ip size 100 expire 1m store conn_cnt,conn_cur\n";
    for rule in ["connection", "session"] {
        let s = Server::start(1, "", &format!("{table}  tcp-request {rule} track-sc0 src\n  tcp-request {rule} reject if {{ src 127.0.0.3 }}\n"));
        let mut c = Client::connect(s.quic);
        c.get("/src", "home");
        let count = |t: &str, key: &str| t.lines().find(|l| l.contains(key)).and_then(|l| l.split("conn_cnt=").nth(1)).map(str::to_string);
        // (The probe for the listener is a connection from here as well.)
        let home = count(&s.cli("show table fe"), "key=127.0.0.1 ");
        c.migrate("127.0.0.1");
        c.get("/src", "another port");
        assert_eq!(count(&s.cli("show table fe"), "key=127.0.0.1 "), home, "{rule}: judged again for a port");
        c.migrate("127.0.0.2");
        c.get("/src", "another address");
        let t = s.cli("show table fe");
        for (key, cur) in [("key=127.0.0.1 ", "conn_cur=0"), ("key=127.0.0.2 ", "conn_cur=1")] {
            assert!(count(&t, key).is_some_and(|c| c.ends_with(cur)), "{rule}: {key} {cur} in\n{t}");
        }
        c.migrate("127.0.0.3");
        let id = c.open("/src", 0);
        let end = Instant::now() + T;
        while c.lost.is_none() && Instant::now() < end {
            c.step();
            assert_ne!(c.done.get(&id), Some(&true), "{rule}: answered an address its rule refuses");
        }
        assert!(c.lost.as_deref().is_some_and(|l| l.contains("ApplicationClosed")), "{rule}: {:?}", c.lost);
        // The session of the connection ends right after it.
        let end = Instant::now() + Duration::from_secs(2);
        while s.cli("show table fe").contains("conn_cur=1") {
            assert!(Instant::now() < end, "{rule}: a slot is still held");
        }
    }
}

/// A session variable a connection rule sets from `src` follows the client.
#[test]
fn a_variable_of_the_connection_rules_is_set_again() {
    let s = Server::start(
        1,
        "",
        "  tcp-request connection set-var(sess.from) src\n  http-request return status 200 content-type text/plain lf-string \"%[var(sess.from)]\" if { path /var }\n",
    );
    let mut c = Client::connect(s.quic);
    assert_eq!(c.get("/var", "home"), "127.0.0.1");
    c.migrate("127.0.0.2");
    c.get("/src", "the move");
    assert_eq!(c.get("/var", "another address"), "127.0.0.2");
}

/// `tune.alcyon.quic-migration off`: a client is told not to move. One moved by a NAT is served.
#[test]
fn switched_off_only_a_nat_is_followed() {
    let s = Server::start(4, "  tune.alcyon.quic-migration off\n", "");
    let mut c = Client::connect(s.quic);
    assert!(announced(&c).contains("disable_active_migration: true"), "{}", announced(&c));
    for ip in ["127.0.0.1", "127.0.0.2"] {
        c.rebind(ip);
        assert_eq!(c.get("/src", "rebound"), format!("{ip} {}", c.at().port()));
    }
}

/// The end of the handshake comes from another address, for a NAT cares little when: it is the
/// owner's as well, whichever worker reads it.
#[test]
fn a_nat_rebinding_during_the_handshake() {
    let s = Server::start(4, "", "");
    for i in 0..12 {
        let mut c = Client::hasty(s.quic);
        c.rebind(if i % 2 == 0 { "127.0.0.1" } else { "127.0.0.2" });
        assert_eq!(c.get("/src", "rebound"), format!("{} {}", c.at().ip(), c.at().port()));
    }
}

/// Somebody else sends a copy of the client's packet from an address of their own, and gets
/// little for it; the client goes on where it is.
#[test]
fn a_copied_packet_does_not_take_the_connection_away() {
    let s = Server::start(4, "", "");
    let mut c = Client::connect(s.quic);
    let thief = socket("127.0.0.2");
    for _ in 0..5 {
        // The packet of a request, which never arrives from the client itself.
        let id = c.open("/big/500000", 0);
        let (mut out, mut sent) = (Vec::new(), 0);
        while let Some(t) = c.conn.poll_transmit(Instant::now(), 1, &mut out) {
            thief.send_to(&out[..t.size], s.quic).expect("copy");
            sent += t.size;
            out.clear();
        }
        let (mut got, mut buf, end) = (0, [0u8; 2048], Instant::now() + Duration::from_millis(100));
        while Instant::now() < end {
            got += thief.recv(&mut buf).unwrap_or(0);
        }
        assert!(got <= 3 * sent, "{got} bytes for {sent}");
        assert_eq!(c.wait(id, "after the copy").len(), 500_000);
    }
    assert!(s.cli("show quic").contains(&c.at().to_string()));
}

/// Clients that are gone in the middle of a download, as after a lost network: the worker
/// probes for them now and then, and serves the others.
#[test]
fn clients_that_vanish_do_not_keep_a_worker_busy() {
    let s = Server::start(1, "", "");
    for _ in 0..3 {
        let mut c = Client::connect(s.quic);
        let id = c.open("/big/40000000", 0);
        while c.raw[&id].len() < 30_000_000 {
            c.step();
        }
    }
    let end = Instant::now() + Duration::from_secs(6);
    while Instant::now() < end {
        let start = Instant::now();
        let mut c = Client::connect(s.quic);
        c.get("/src", "somebody else");
        assert!(start.elapsed() < Duration::from_secs(2), "{:?} for a small request", start.elapsed());
    }
}

/// The process is told to stop while a client's new address is not yet proven: the proof still
/// reaches it, and the client's response the client.
#[test]
fn a_move_that_ends_while_the_process_stops() {
    let s = Server::start(2, "", "");
    let mut c = Client::connect(s.quic);
    let id = c.open("/slow", 0);
    c.run(Duration::from_millis(50));
    c.rebind("127.0.0.2");
    c.conn.ping();
    c.step();
    rustix::process::kill_process(rustix::process::Pid::from_child(&s.child), rustix::process::Signal::Usr1).expect("SIGUSR1");
    thread::sleep(Duration::from_millis(100));
    assert_eq!(c.wait(id, "from the stopping process"), b"ok");
    drop(c);
}

/// The old process of a reload keeps a client that does not move. One that does reaches the
/// new process, which knows nothing of the connection and says nothing: no reset, and the old
/// process ends in its time.
#[test]
fn after_a_reload_a_client_that_moves_gets_no_reset() {
    for handover in [true, false] {
        reload_and_move(handover);
    }
}

fn reload_and_move(handover: bool) {
    let mut s = Server::start(2, "", "");
    let mut c = Client::connect(s.quic);
    let id = c.open("/slow", 0);
    c.run(Duration::from_millis(50));
    let old = s.child.id();
    let mut new = common::alcyon_command(env!("CARGO_BIN_EXE_alcyon"))
        .args(["-f", s._dir.path().join("c.cfg").to_str().expect("path")])
        .args(if handover { vec!["-x", s.cli.to_str().expect("path")] } else { vec![] })
        .args(["-sf", &old.to_string()])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("new process");
    assert_eq!(c.wait(id, "in the old process"), b"ok");
    c.rebind("127.0.0.2");
    c.conn.ping();
    // Quinn reports a stateless reset as `Reset`.
    c.run(Duration::from_secs(1));
    assert!(!c.lost.as_deref().is_some_and(|l| l.contains("Reset")), "{:?}", c.lost);
    let end = Instant::now() + Duration::from_secs(8);
    while s.child.try_wait().expect("wait").is_none() {
        assert!(Instant::now() < end, "the old process is still there");
        thread::sleep(Duration::from_millis(20));
    }
    let mut c = Client::connect(s.quic);
    assert_eq!(c.get("/", "in the new process"), "ok");
    drop(c);
    std::mem::swap(&mut s.child, &mut new);
}

macro_rules! moves {
    ($($name:ident: $case:ident($threads:expr, $active:expr);)*) => { $(
        #[test]
        fn $name() { $case($threads, $active); }
    )* };
}

moves! {
    rebinding_while_idle: idle(1, false);
    rebinding_during_a_request: during_a_request(1, false);
    rebinding_during_a_large_response: during_a_large_response(1, false);
    rebinding_during_an_upload: during_an_upload(1, false);
    rebinding_while_idle_4_threads: idle(4, false);
    rebinding_during_a_request_4_threads: during_a_request(4, false);
    rebinding_during_a_large_response_4_threads: during_a_large_response(4, false);
    rebinding_during_an_upload_4_threads: during_an_upload(4, false);
    migration_while_idle: idle(1, true);
    migration_during_a_request: during_a_request(1, true);
    migration_during_a_large_response: during_a_large_response(1, true);
    migration_during_an_upload: during_an_upload(1, true);
    migration_while_idle_4_threads: idle(4, true);
    migration_during_a_request_4_threads: during_a_request(4, true);
    migration_during_a_large_response_4_threads: during_a_large_response(4, true);
    migration_during_an_upload_4_threads: during_an_upload(4, true);
}
