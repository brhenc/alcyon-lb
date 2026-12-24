// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! TLS 1.3 early data on QUIC (T686): `allow-0rtt` on a `quic4@` bind, with a quinn-proto
//! client that keeps its tickets and address tokens and sends a request in 0-RTT packets.
//!
//! `T281_ORACLE=<haproxy built with QUIC>` runs the file against `HAProxy` (measured on
//! 3.5-dev11). The rows where Alcyon differs on purpose are skipped there and say so: a
//! recorded flight is not served again. See `tasks/T686-quic-0rtt.md`.

use crate::common;

use alcyon_quic::quinn_proto::{
    crypto::rustls::QuicClientConfig, ClientConfig, Connection, ConnectionHandle, DatagramEvent, Dir, Endpoint,
    EndpointConfig, NoneTokenStore, StreamId,
};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tempfile::NamedTempFile;

fn oracle() -> Option<String> {
    std::env::var("T281_ORACLE").ok()
}

fn proxy_bin() -> String {
    oracle().unwrap_or_else(|| env!("CARGO_BIN_EXE_alcyon").to_string())
}

#[derive(Debug)]
struct Any;
impl ServerCertVerifier for Any {
    fn verify_server_cert(&self, _: &CertificateDer<'_>, _: &[CertificateDer<'_>], _: &ServerName<'_>, _: &[u8], _: UnixTime) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(&self, _: &[u8], _: &CertificateDer<'_>, _: &rustls::DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }
    fn verify_tls13_signature(&self, _: &[u8], _: &CertificateDer<'_>, _: &rustls::DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::CryptoProvider::get_default().map(|p| p.signature_verification_algorithms.supported_schemes()).unwrap_or_default()
    }
}

/// An origin that keeps each request (its head in lower case, then `body=<length>`) and
/// answers `200`.
struct Origin {
    addr: SocketAddr,
    seen: Arc<Mutex<Vec<String>>>,
}

impl Origin {
    fn start() -> Self {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let log = Arc::clone(&seen);
        std::thread::spawn(move || {
            for c in l.incoming().map_while(Result::ok) {
                let log = Arc::clone(&log);
                std::thread::spawn(move || serve(c, &log));
            }
        });
        Self { addr, seen }
    }

    fn count(&self) -> usize {
        self.seen.lock().unwrap().len()
    }

    /// The `n`th request, if it arrives within `wait`.
    fn within(&self, n: usize, wait: Duration) -> Option<String> {
        let end = Instant::now() + wait;
        while self.count() <= n {
            if Instant::now() >= end {
                return None;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        Some(self.seen.lock().unwrap()[n].clone())
    }

    fn nth(&self, n: usize) -> String {
        self.within(n, Duration::from_secs(3)).unwrap_or_else(|| panic!("request {n} never reached the origin"))
    }

    /// Nothing past the `n` requests seen so far arrives for a while.
    fn stays_at(&self, n: usize) {
        if let Some(r) = self.within(n, Duration::from_millis(500)) {
            panic!("request {n} reached the origin: {r}");
        }
    }
}

fn serve(mut c: TcpStream, log: &Mutex<Vec<String>>) {
    let mut b = Vec::new();
    let mut tmp = [0u8; 16384];
    loop {
        while let Some(h) = b.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&b[..h]).to_lowercase();
            let want: usize = head.lines().find_map(|l| l.strip_prefix("content-length: ")).map_or(0, |v| v.parse().unwrap());
            while b.len() < h + 4 + want {
                match c.read(&mut tmp) {
                    Ok(n) if n > 0 => b.extend_from_slice(&tmp[..n]),
                    _ => return,
                }
            }
            b.drain(..h + 4 + want);
            log.lock().unwrap().push(format!("{head}\r\nbody={want}"));
            if c.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok").is_err() {
                return;
            }
        }
        match c.read(&mut tmp) {
            Ok(n) if n > 0 => b.extend_from_slice(&tmp[..n]),
            _ => return,
        }
    }
}

struct Proxy {
    child: Child,
    quic: SocketAddr,
    tcp: SocketAddr,
    cfg: NamedTempFile,
}

impl Drop for Proxy {
    fn drop(&mut self) {
        common::stop(&mut self.child);
    }
}

const FACTS: &str = "http-request set-header x-f \"rcvd=%[ssl_fc_early_rcvd] has=%[ssl_fc_has_early] res=%[ssl_fc_is_resumed]\"";

fn config(quic: SocketAddr, tcp: SocketAddr, origin: &Origin, global: &str, opts: &str, rules: &str) -> String {
    let crt = format!("{}/../../examples/certs/localhost.pem", env!("CARGO_MANIFEST_DIR"));
    format!(
        "global\n  hard-stop-after 300ms\n  {global}\n\ndefaults\n  mode http\n  timeout connect 2s\n  timeout client 4s\n  timeout server 4s\n\n\
         listen a\n  bind {tcp}\n  bind quic4@{quic} ssl crt {crt} alpn h3 {opts}\n  {rules}\n  server s {}\n",
        origin.addr
    )
}

fn proxy(origin: &Origin, global: &str, opts: &str, rules: &str) -> Proxy {
    let (quic, tcp) = (common::reserve_addr(), common::reserve_addr());
    let mut cfg = NamedTempFile::new().unwrap();
    cfg.write_all(config(quic, tcp, origin, global, opts, rules).as_bytes()).unwrap();
    let child = Command::new(proxy_bin()).arg("-f").arg(cfg.path()).stdout(Stdio::null()).stderr(Stdio::null()).spawn().unwrap();
    assert!(common::wait_listening(tcp), "proxy never listened");
    Proxy { child, quic, tcp, cfg }
}

impl Proxy {
    /// Stops the proxy and starts another process on the same addresses, whose bind may differ.
    fn restart(&mut self, origin: &Origin, global: &str, opts: &str, rules: &str) {
        common::stop(&mut self.child);
        std::fs::write(self.cfg.path(), config(self.quic, self.tcp, origin, global, opts, rules)).unwrap();
        self.child = Command::new(proxy_bin()).arg("-f").arg(self.cfg.path()).stdout(Stdio::null()).stderr(Stdio::null()).spawn().unwrap();
        assert!(common::wait_listening(self.tcp), "proxy never listened again");
    }
}

/// A client's memory: its tickets, and its address tokens when it keeps them.
#[derive(Clone)]
struct Profile(ClientConfig);

impl Profile {
    fn new() -> Self {
        Self::with_cert(None)
    }

    fn with_cert(cert: Option<(CertificateDer<'static>, PrivateKeyDer<'static>)>) -> Self {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let tls = rustls::ClientConfig::builder().dangerous().with_custom_certificate_verifier(Arc::new(Any));
        let mut tls = match cert {
            Some((c, k)) => tls.with_client_auth_cert(vec![c], k).unwrap(),
            None => tls.with_no_client_auth(),
        };
        tls.alpn_protocols = vec![b"h3".to_vec()];
        tls.enable_early_data = true;
        Self(ClientConfig::new(Arc::new(QuicClientConfig::try_from(tls).unwrap())))
    }

    /// The same tickets, but no address token: a client whose address changed, or that lost it.
    fn without_token(&self) -> Self {
        let mut c = self.0.clone();
        c.token_store(Arc::new(NoneTokenStore));
        Self(c)
    }
}

fn varint(v: usize, out: &mut Vec<u8>) {
    if v < 64 {
        out.push(u8::try_from(v).unwrap());
    } else if v < 16384 {
        out.extend_from_slice(&(u16::try_from(v).unwrap() | 0x4000).to_be_bytes());
    } else {
        out.extend_from_slice(&(u32::try_from(v).unwrap() | 0x8000_0000).to_be_bytes());
    }
}

/// `HEADERS` (and `DATA`) of a request to `path`: a `GET`, or a `POST` with `body` bytes.
fn request(path: &str, body: usize) -> Vec<u8> {
    let mut q = vec![0, 0, if body == 0 { 0xc0 | 17 } else { 0xc0 | 20 }, 0xc0 | 23, 0x50, 9];
    q.extend_from_slice(b"localhost");
    q.extend_from_slice(&[0x51, u8::try_from(path.len()).unwrap()]);
    q.extend_from_slice(path.as_bytes());
    if body > 0 {
        let l = body.to_string();
        q.extend_from_slice(&[0x54, u8::try_from(l.len()).unwrap()]);
        q.extend_from_slice(l.as_bytes());
    }
    let mut f = vec![1];
    varint(q.len(), &mut f);
    f.extend_from_slice(&q);
    if body > 0 {
        f.push(0);
        varint(body, &mut f);
        f.resize(f.len() + body, b'x');
    }
    f
}

fn decode_varint(b: &[u8]) -> Option<(usize, usize)> {
    let n = 1usize << (b.first()? >> 6);
    let mut v = u64::from(b[0] & 0x3f);
    for x in b.get(1..n)? {
        v = v << 8 | u64::from(*x);
    }
    Some((usize::try_from(v).ok()?, n))
}

/// The status of the response in `raw`, once its `HEADERS` are whole.
fn status(raw: &[u8]) -> Option<String> {
    let (ty, a) = decode_varint(raw)?;
    let (len, b) = decode_varint(&raw[a..])?;
    assert_eq!(ty, 1, "the response starts with HEADERS");
    let f = alcyon_proto::qpack::decode_qpack_static(raw.get(a + b..a + b + len)?).expect("qpack");
    f.iter().find(|h| h.name.as_bytes() == b":status").map(|h| String::from_utf8_lossy(h.value.as_bytes()).into_owned())
}

struct Client {
    sock: UdpSocket,
    ep: Endpoint,
    handle: ConnectionHandle,
    conn: Connection,
    server: SocketAddr,
    /// Every datagram of the first flight.
    flight: Vec<Vec<u8>>,
    /// What each request stream sent, to send again on another stream when 0-RTT is refused.
    got: HashMap<StreamId, Vec<u8>>,
    fin: Vec<StreamId>,
}

impl Client {
    fn new(p: &Proxy, prof: &Profile) -> Self {
        let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        sock.set_read_timeout(Some(Duration::from_millis(5))).unwrap();
        let mut ep = Endpoint::new(Arc::new(EndpointConfig::default()), None, true, None);
        let (handle, conn) = ep.connect(Instant::now(), prof.0.clone(), p.quic, "localhost").unwrap();
        Self { sock, ep, handle, conn, server: p.quic, flight: Vec::new(), got: HashMap::new(), fin: Vec::new() }
    }

    /// A new connection whose first flight carries `req` in 0-RTT packets, sent; what the
    /// server answers is left unread until [`Client::finish`], so no Finished goes out.
    fn early(p: &Proxy, prof: &Profile, req: &[u8]) -> (Self, StreamId) {
        let mut c = Self::early_unsent(p, prof);
        let id = c.open(req);
        c.collect();
        for d in &c.flight {
            c.sock.send_to(d, c.server).unwrap();
        }
        (c, id)
    }

    fn early_unsent(p: &Proxy, prof: &Profile) -> Self {
        let mut c = Self::new(p, prof);
        assert!(c.conn.has_0rtt(), "the client has no ticket that offers early data");
        c.control();
        c
    }

    fn control(&mut self) {
        let s = self.conn.streams().open(Dir::Uni).unwrap();
        self.conn.send_stream(s).write(&[0, 4, 0]).unwrap();
    }

    /// Opens a request stream and writes `req` and the end of the stream.
    fn open(&mut self, req: &[u8]) -> StreamId {
        let id = self.conn.streams().open(Dir::Bi).unwrap();
        let n = self.conn.send_stream(id).write(req).unwrap();
        assert_eq!(n, req.len(), "the request does not fit the remembered limits");
        self.conn.send_stream(id).finish().unwrap();
        self.got.insert(id, Vec::new());
        id
    }

    /// Moves what the connection has to send into `flight` instead of the socket.
    fn collect(&mut self) {
        let mut out = Vec::new();
        while let Some(t) = self.conn.poll_transmit(Instant::now(), 1, &mut out) {
            self.flight.push(out[..t.size].to_vec());
            out.clear();
        }
    }

    fn step(&mut self) {
        let now = Instant::now();
        if self.conn.poll_timeout().is_some_and(|t| t <= now) {
            self.conn.handle_timeout(now);
        }
        let mut out = Vec::new();
        while let Some(t) = self.conn.poll_transmit(now, 1, &mut out) {
            self.sock.send_to(&out[..t.size], self.server).unwrap();
            out.clear();
        }
        let mut buf = [0u8; 65536];
        while let Ok(n) = self.sock.recv(&mut buf) {
            let mut resp = Vec::new();
            if let Some(DatagramEvent::ConnectionEvent(_, e)) = self.ep.handle(Instant::now(), self.server, None, None, buf[..n].into(), &mut resp) {
                self.conn.handle_event(e);
            }
        }
        while let Some(e) = self.conn.poll_endpoint_events() {
            if let Some(ce) = self.ep.handle_event(self.handle, e) {
                self.conn.handle_event(ce);
            }
        }
        while self.conn.poll().is_some() {}
        for (id, got) in &mut self.got {
            if self.fin.contains(id) {
                continue;
            }
            let mut rs = self.conn.recv_stream(*id);
            let Ok(mut ch) = rs.read(true) else { continue };
            loop {
                match ch.next(usize::MAX) {
                    Ok(Some(c)) => got.extend_from_slice(&c.bytes),
                    Ok(None) => {
                        self.fin.push(*id);
                        break;
                    }
                    Err(_) => break,
                }
            }
            let _ = ch.finalize();
        }
    }

    /// Completes the handshake: whether the server took the early data.
    fn finish(&mut self) -> bool {
        let end = Instant::now() + Duration::from_secs(4);
        while self.conn.is_handshaking() {
            assert!(Instant::now() < end, "the handshake never ended");
            assert!(!self.conn.is_closed(), "the connection closed during the handshake");
            self.step();
        }
        assert!(!self.conn.is_closed(), "the connection closed during the handshake");
        self.conn.accepted_0rtt()
    }

    /// After a refusal every stream of the early data is gone: opens them again.
    fn again(&mut self, req: &[u8]) -> StreamId {
        self.got.clear();
        self.control();
        self.open(req)
    }

    fn response(&mut self, id: StreamId) -> String {
        let end = Instant::now() + Duration::from_secs(4);
        while !self.fin.contains(&id) {
            assert!(Instant::now() < end, "no whole response, {} bytes, closed: {}", self.got[&id].len(), self.conn.is_closed());
            self.step();
        }
        status(&self.got[&id]).expect("a status")
    }

    /// Steps for a little while: tickets, tokens and acknowledgements of the server arrive.
    fn settle(&mut self) {
        let end = Instant::now() + Duration::from_millis(150);
        while Instant::now() < end {
            self.step();
        }
    }
}

/// A full handshake and a request, which leave tickets (and a token) in `prof`.
fn warm(p: &Proxy, prof: &Profile) {
    let mut c = Client::new(p, prof);
    c.finish();
    c.control();
    let id = c.open(&request("/warm", 0));
    assert_eq!(c.response(id), "200");
    c.settle();
}

fn line<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    head.lines().find(|l| l.starts_with(name))
}

/// A client that shows an address token has its request served before its Finished, marked;
/// the next request of the connection is an ordinary one.
#[test]
fn an_early_request_is_served_before_the_handshake_ends() {
    let o = Origin::start();
    let p = proxy(&o, "nbthread 1", "allow-0rtt", FACTS);
    let prof = Profile::new();
    warm(&p, &prof);
    let first = o.nth(0);
    assert_eq!(line(&first, "x-f:"), Some("x-f: rcvd=0 has=0 res=0"), "{first}");
    assert_eq!(line(&first, "early-data"), None);

    let (mut c, id) = Client::early(&p, &prof, &request("/early", 0));
    let r = o.nth(1);
    assert_eq!(line(&r, "x-f:"), Some("x-f: rcvd=1 has=1 res=1"), "{r}");
    assert_eq!(line(&r, "early-data"), Some("early-data: 1"));
    assert!(c.finish(), "0-RTT accepted");
    assert_eq!(c.response(id), "200");

    let id = c.open(&request("/second", 0));
    assert_eq!(c.response(id), "200");
    let r = o.nth(2);
    assert_eq!(line(&r, "x-f:"), Some("x-f: rcvd=1 has=0 res=1"), "{r}");
    assert_eq!(line(&r, "early-data"), None);
    assert_eq!(o.count(), 3);
}

/// Without a token the address could be anyone's: the early data is taken, and the request
/// runs when the handshake is over, as an ordinary one.
#[test]
fn without_an_address_token_the_request_waits_for_the_handshake() {
    let o = Origin::start();
    let p = proxy(&o, "nbthread 1", "allow-0rtt", FACTS);
    let prof = Profile::new();
    warm(&p, &prof);
    let (mut c, id) = Client::early(&p, &prof.without_token(), &request("/early", 0));
    o.stays_at(1);
    assert!(c.finish(), "0-RTT accepted");
    assert_eq!(c.response(id), "200");
    let r = o.nth(1);
    assert_eq!(line(&r, "early-data"), None, "{r}");
    assert_eq!(line(&r, "x-f:"), Some("x-f: rcvd=0 has=0 res=1"), "{r}");
    assert_eq!(o.count(), 2);
}

/// `http-request wait-for-handshake` holds a request that ran early, and lets it go on as an
/// ordinary one.
#[test]
fn wait_for_handshake_holds_an_early_request() {
    let o = Origin::start();
    let p = proxy(&o, "nbthread 1", "allow-0rtt", &format!("http-request wait-for-handshake\n  {FACTS}"));
    let prof = Profile::new();
    warm(&p, &prof);
    let (mut c, id) = Client::early(&p, &prof, &request("/early", 0));
    o.stays_at(1);
    assert!(c.finish(), "0-RTT accepted");
    assert_eq!(c.response(id), "200");
    let r = o.nth(1);
    assert_eq!(line(&r, "x-f:"), Some("x-f: rcvd=1 has=0 res=1"), "{r}");
    assert_eq!(line(&r, "early-data"), None, "{r}");
}

/// The answer RFC 8470 gives a request that must not run early; the client sends it again.
#[test]
fn an_early_request_can_be_answered_425() {
    let o = Origin::start();
    let p = proxy(&o, "nbthread 1", "allow-0rtt", "http-request deny deny_status 425 if { ssl_fc_has_early }");
    let prof = Profile::new();
    warm(&p, &prof);
    let (mut c, id) = Client::early(&p, &prof, &request("/early", 0));
    std::thread::sleep(Duration::from_millis(100));
    assert!(c.finish(), "0-RTT accepted");
    assert_eq!(c.response(id), "425");
    let id = c.open(&request("/again", 0));
    assert_eq!(c.response(id), "200");
    assert_eq!(o.count(), 2);
}

/// A request body over several 0-RTT packets, which arrive before the `ClientHello` and in
/// reverse order.
#[test]
fn early_packets_that_overtake_the_client_hello_are_kept() {
    let o = Origin::start();
    let p = proxy(&o, "nbthread 1", "allow-0rtt", "");
    let prof = Profile::new();
    warm(&p, &prof);
    let mut c = Client::early_unsent(&p, &prof);
    let id = c.open(&request("/early", 6000));
    c.collect();
    assert!(c.flight.len() > 4, "{} datagrams", c.flight.len());
    for d in c.flight.iter().rev() {
        c.sock.send_to(d, c.server).unwrap();
    }
    // `HAProxy` drops them; its client sends them again after the handshake.
    if oracle().is_none() {
        let r = o.nth(1);
        assert_eq!(line(&r, "early-data"), Some("early-data: 1"));
    }
    assert!(c.finish(), "0-RTT accepted");
    assert_eq!(c.response(id), "200");
    assert!(o.nth(1).ends_with("body=6000"), "{}", o.nth(1));
}

/// A Retry does not cost the early data (RFC 9000 17.2.5.3): the client sends it again with
/// the token, which validates its address.
#[test]
fn early_data_works_after_a_retry() {
    let o = Origin::start();
    let p = proxy(&o, "nbthread 1", "allow-0rtt quic-force-retry", FACTS);
    let prof = Profile::new();
    warm(&p, &prof);
    let (mut c, id) = Client::early(&p, &prof.without_token(), &request("/early", 0));
    o.stays_at(1);
    // Reads the Retry and sends the flight again, then leaves the server's answer unread.
    let mut buf = [0u8; 2048];
    c.sock.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let n = c.sock.recv(&mut buf).unwrap();
    c.sock.set_read_timeout(Some(Duration::from_millis(5))).unwrap();
    assert_eq!(buf[0] >> 4, 0xf, "a Retry");
    let mut resp = Vec::new();
    let Some(DatagramEvent::ConnectionEvent(_, e)) = c.ep.handle(Instant::now(), c.server, None, None, buf[..n].into(), &mut resp) else { panic!("the Retry is not the connection's") };
    c.conn.handle_event(e);
    c.flight.clear();
    c.collect();
    for d in &c.flight {
        c.sock.send_to(d, c.server).unwrap();
    }
    let r = o.nth(1);
    assert_eq!(line(&r, "early-data"), Some("early-data: 1"), "{r}");
    assert!(c.finish(), "0-RTT accepted");
    assert_eq!(c.response(id), "200");
}

/// A bind without the keyword offers no early data.
#[test]
fn without_the_keyword_tickets_offer_no_early_data() {
    let o = Origin::start();
    let p = proxy(&o, "nbthread 1", "", FACTS);
    let prof = Profile::new();
    warm(&p, &prof);
    let mut c = Client::new(&p, &prof);
    assert!(!c.conn.has_0rtt());
    c.finish();
    c.control();
    let id = c.open(&request("/second", 0));
    assert_eq!(c.response(id), "200");
    let r = o.nth(1);
    assert_eq!(line(&r, "early-data"), None);
    // Alcyon's `ssl_fc*` fetches are empty on a QUIC bind without the keyword.
    if oracle().is_some() {
        assert_eq!(line(&r, "x-f:"), Some("x-f: rcvd=0 has=0 res=1"));
    }
}

/// A flight for a process that is gone: the ticket is refused, and the request sent again in
/// 1-RTT packets is served, once. The new process may have smaller limits than the ticket's.
#[test]
fn a_ticket_of_the_process_before_falls_back_to_a_full_handshake() {
    for (global, opts) in [
        ("nbthread 1", "allow-0rtt"),
        ("nbthread 1\n  tune.quic.fe.stream.max-concurrent 1", "allow-0rtt"),
        ("nbthread 1", ""),
    ] {
        let o = Origin::start();
        let mut p = proxy(&o, "nbthread 1", "allow-0rtt", FACTS);
        let prof = Profile::new();
        warm(&p, &prof);
        p.restart(&o, global, opts, FACTS);
        let req = request("/early", 0);
        let (mut c, _) = Client::early(&p, &prof, &req);
        o.stays_at(1);
        assert!(!c.finish(), "0-RTT refused ({global}, {opts})");
        let id = c.again(&req);
        assert_eq!(c.response(id), "200");
        let r = o.nth(1);
        assert_eq!(line(&r, "early-data"), None);
        // As in the test above, without the keyword.
        if oracle().is_some() || !opts.is_empty() {
            assert_eq!(line(&r, "x-f:"), Some("x-f: rcvd=0 has=0 res=0"));
        }
        assert_eq!(o.count(), 2);
    }
}

fn replays(p: &Proxy, flight: &[Vec<u8>]) {
    for _ in 0..8 {
        let s = UdpSocket::bind("127.0.0.1:0").unwrap();
        for d in flight {
            s.send_to(d, p.quic).unwrap();
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// A recorded flight runs once, whatever address (and so whatever thread) it comes from, while
/// the connection lives, after it, and in the next process.
///
/// `HAProxy` turns OpenSSL's replay protection off, so there only the first half holds, and
/// that because the copies carry the connection ID of a connection it still knows.
#[test]
fn a_replayed_flight_is_not_served_again() {
    let o = Origin::start();
    let mut p = proxy(&o, "nbthread 4", "allow-0rtt", FACTS);
    let prof = Profile::new();
    warm(&p, &prof);
    let (mut c, id) = Client::early(&p, &prof, &request("/early", 0));
    o.nth(1);
    replays(&p, &c.flight);
    o.stays_at(2);
    assert!(c.finish(), "0-RTT accepted");
    assert_eq!(c.response(id), "200");
    if oracle().is_some() {
        return;
    }
    let flight = std::mem::take(&mut c.flight);
    c.conn.close(Instant::now(), 0x100u32.into(), Vec::new().into());
    c.settle();
    std::thread::sleep(Duration::from_secs(1));
    replays(&p, &flight);
    // The recorder may also spoof the client's own address, the one its token was given to.
    for d in &flight {
        c.sock.send_to(d, p.quic).unwrap();
    }
    o.stays_at(2);
    p.restart(&o, "nbthread 4", "allow-0rtt", FACTS);
    replays(&p, &flight);
    o.stays_at(2);
}

/// Splits a datagram into its long-header packets and the short-header packet that ends it.
fn packets(d: &[u8]) -> Vec<&[u8]> {
    let mut out = Vec::new();
    let mut rest = d;
    while !rest.is_empty() && rest[0] & 0x80 != 0 {
        let mut at = 6 + usize::from(rest[5]);
        at += 1 + usize::from(rest[at]);
        if rest[0] >> 4 & 3 == 0 {
            let (l, n) = decode_varint(&rest[at..]).unwrap();
            at += l + n;
        }
        let (l, n) = decode_varint(&rest[at..]).unwrap();
        let (a, b) = rest.split_at(at + n + l);
        out.push(a);
        rest = b;
    }
    if !rest.is_empty() {
        out.push(rest);
    }
    out
}

/// RFC 9001 5.7: a server does not process 1-RTT packets before the client's Finished, whose
/// loss (or whose sender's wish) would otherwise let a request in unauthenticated.
#[test]
fn a_1rtt_request_waits_for_the_clients_finished() {
    let o = Origin::start();
    let p = proxy(&o, "nbthread 1", "", FACTS);
    let mut c = Client::new(&p, &Profile::new());
    // Every packet the client sends in the handshake space is kept back.
    let mut kept = Vec::new();
    let mut opened = None;
    let end = Instant::now() + Duration::from_millis(600);
    while Instant::now() < end {
        c.flight.clear();
        c.collect();
        for d in &c.flight {
            let (hold, pass): (Vec<_>, Vec<_>) = packets(d).into_iter().partition(|p| p[0] & 0xb0 == 0xa0);
            kept.extend(hold.into_iter().map(<[u8]>::to_vec));
            if !pass.is_empty() {
                c.sock.send_to(&pass.concat(), c.server).unwrap();
            }
        }
        let mut buf = [0u8; 65536];
        while let Ok(n) = c.sock.recv(&mut buf) {
            let mut resp = Vec::new();
            if let Some(DatagramEvent::ConnectionEvent(_, e)) = c.ep.handle(Instant::now(), c.server, None, None, buf[..n].into(), &mut resp) {
                c.conn.handle_event(e);
            }
        }
        if opened.is_none() && !c.conn.is_handshaking() {
            c.control();
            opened = Some(c.open(&request("/unfinished", 0)));
        }
    }
    let id = opened.expect("the client has its 1-RTT keys");
    assert!(!kept.is_empty(), "the client sent a Finished");
    assert_eq!(o.count(), 0, "a request ran before the client's Finished");
    for k in &kept {
        c.sock.send_to(k, c.server).unwrap();
    }
    assert_eq!(c.response(id), "200");
}

/// `verify required`: the request of a resumed session runs early with the certificate that
/// session was opened with, and a client without one gets nothing.
#[test]
fn an_early_request_keeps_the_certificate_of_its_session() {
    use rcgen::{BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair};
    let mut ca = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca.distinguished_name.push(DnType::CommonName, "Early CA");
    let ca_key = KeyPair::generate().unwrap();
    let ca = ca.self_signed(&ca_key).unwrap();
    let mut leaf = CertificateParams::new(Vec::<String>::new()).unwrap();
    leaf.distinguished_name = rcgen::DistinguishedName::new();
    leaf.distinguished_name.push(DnType::CommonName, "early-client");
    leaf.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    let key = KeyPair::generate().unwrap();
    let leaf = leaf.signed_by(&key, &ca, &ca_key).unwrap();
    let mut ca_file = NamedTempFile::new().unwrap();
    ca_file.write_all(ca.pem().as_bytes()).unwrap();

    let o = Origin::start();
    let opts = format!("allow-0rtt verify required ca-file {}", ca_file.path().display());
    let rule = "http-request set-header x-c \"used=%[ssl_c_used] verify=%[ssl_c_verify] cn=%[ssl_c_s_dn(cn)]\"";
    let p = proxy(&o, "nbthread 1", &opts, rule);
    let prof = Profile::with_cert(Some((leaf.der().clone(), PrivateKeyDer::try_from(key.serialize_der()).unwrap())));
    warm(&p, &prof);
    let full = o.nth(0);
    let full = line(&full, "x-c:").unwrap().to_string();
    let (mut c, id) = Client::early(&p, &prof, &request("/early", 0));
    let r = o.nth(1);
    assert_eq!(line(&r, "early-data"), Some("early-data: 1"), "{r}");
    let early = line(&r, "x-c:").unwrap().to_string();
    println!("full {full} early {early}");
    if oracle().is_none() {
        assert_eq!(full, "x-c: used=1 verify=0 cn=early-client");
        assert_eq!(early, full);
    }
    assert!(c.finish(), "0-RTT accepted");
    assert_eq!(c.response(id), "200");

    let mut none = Client::new(&p, &Profile::new());
    let end = Instant::now() + Duration::from_millis(600);
    let mut sent = false;
    while Instant::now() < end && !none.conn.is_closed() {
        none.step();
        if !sent && !none.conn.is_handshaking() && !none.conn.is_closed() {
            none.control();
            none.open(&request("/anonymous", 0));
            sent = true;
        }
    }
    assert_eq!(o.count(), 2, "a client without a certificate was served");
}

/// A client that never finishes its handshake does not hold its early request for ever.
#[test]
fn a_held_request_ends_with_timeout_client() {
    let o = Origin::start();
    let p = proxy(&o, "nbthread 1", "allow-0rtt", "timeout client 1s\n  http-request wait-for-handshake");
    let prof = Profile::new();
    warm(&p, &prof);
    let (mut c, _) = Client::early(&p, &prof, &request("/early", 0));
    std::thread::sleep(Duration::from_millis(2500));
    // The handshake may end now or the connection be gone: the request must not run.
    let end = Instant::now() + Duration::from_millis(500);
    while Instant::now() < end && !c.conn.is_closed() {
        c.step();
    }
    if oracle().is_none() {
        assert_eq!(o.count(), 1, "the request ran after its timeout");
    }
    println!("closed {} got {:?} count {}", c.conn.is_closed(), c.got.values().map(|g| status(g)).collect::<Vec<_>>(), o.count());
}

/// `[allow-0rtt]` of one certificate of a crt-list works on TCP only, and the load says so.
#[test]
fn a_crt_list_line_cannot_ask_for_early_data() {
    if oracle().is_some() {
        return;
    }
    let mut list = NamedTempFile::new().unwrap();
    writeln!(list, "{}/../../examples/certs/localhost.pem [allow-0rtt]", env!("CARGO_MANIFEST_DIR")).unwrap();
    let mut cfg = NamedTempFile::new().unwrap();
    write!(cfg, "defaults\n  mode http\nfrontend f\n  bind quic4@{} ssl crt-list {} alpn h3\n", common::reserve_addr(), list.path().display()).unwrap();
    let out = Command::new(proxy_bin()).arg("-c").arg("-f").arg(cfg.path()).output().unwrap();
    let text = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success() && text.contains("'allow-0rtt' in a crt-list is not supported on a QUIC bind"), "{text}");
}
