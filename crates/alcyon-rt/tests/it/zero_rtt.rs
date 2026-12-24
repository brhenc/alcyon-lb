// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! TLS 1.3 early data on TCP (C0357): `allow-0rtt` on a `bind`, `ssl_fc_early_rcvd`,
//! `ssl_fc_has_early`, `http-request wait-for-handshake` and the `Early-Data` request header.
//!
//! `T281_ORACLE=<haproxy>` runs the file against HAProxy (measured on 3.6-dev1). The rows where
//! Alcyon differs on purpose say so and are skipped there: a recorded flight is not served
//! again, HTTP/2 and `mode tcp` get early data after the handshake, `wait-for-handshake` goes on
//! when the handshake is over (the oracle's request stalls), and `allow-0rtt` is refused where
//! it could not work. See `tasks/C0357-design-notes.md`.

use crate::common;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rustls::crypto::ring;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, ClientConnection, RootCertStore};
use tempfile::NamedTempFile;

fn oracle() -> Option<String> {
    std::env::var("T281_ORACLE").ok()
}

fn proxy_bin() -> String {
    oracle().unwrap_or_else(|| env!("CARGO_BIN_EXE_alcyon").to_string())
}

fn cert() -> (NamedTempFile, CertificateDer<'static>) {
    let key = rcgen::KeyPair::generate().unwrap();
    let c = rcgen::CertificateParams::new(vec!["localhost".to_string()]).unwrap().self_signed(&key).unwrap();
    let mut f = NamedTempFile::new().unwrap();
    f.write_all(format!("{}{}", c.pem(), key.serialize_pem()).as_bytes()).unwrap();
    (f, c.der().clone())
}

/// An origin that keeps each request (its head in lower case, then `body=<length>`) and
/// answers `200`. It closes a connection when the proxy does.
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

    /// The `n`th request, waiting up to 3 s for it.
    fn nth(&self, n: usize) -> String {
        let end = Instant::now() + Duration::from_secs(3);
        while self.count() <= n {
            assert!(Instant::now() < end, "request {n} never reached the origin");
            std::thread::sleep(Duration::from_millis(5));
        }
        self.seen.lock().unwrap()[n].clone()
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
    addr: SocketAddr,
    cfg: NamedTempFile,
    der: CertificateDer<'static>,
    _crt: NamedTempFile,
}

const FACTS: &str = "http-request set-header x-f \"rcvd=%[ssl_fc_early_rcvd] has=%[ssl_fc_has_early] res=%[ssl_fc_is_resumed] \
                     v=%[ssl_fc_protocol] c=%[ssl_fc_cipher] sni=%[ssl_fc_sni] alpn=%[ssl_fc_alpn] used=%[ssl_c_used] cv=%[ssl_fc_curve] ver=%[ssl_c_verify]\"";

fn spawn(cfg: &NamedTempFile, addr: SocketAddr) -> Child {
    let child = Command::new(proxy_bin()).arg("-f").arg(cfg.path()).stdout(Stdio::null()).stderr(Stdio::null()).spawn().unwrap();
    assert!(common::wait_listening(addr), "proxy never listened on {addr}");
    child
}

/// `listen` with `bind` options after `ssl crt <pem>` and `rules` before the server.
fn proxy(origin: &Origin, opts: &str, rules: &str) -> Proxy {
    proxy_on(1, origin, opts, rules)
}

fn proxy_on(threads: u8, origin: &Origin, opts: &str, rules: &str) -> Proxy {
    let _ = ring::default_provider().install_default();
    let (crt, der) = cert();
    let addr = common::reserve_addr();
    let mut cfg = NamedTempFile::new().unwrap();
    write!(
        cfg,
        "global\n  nbthread {threads}\n\ndefaults\n  mode http\n  timeout connect 2s\n  timeout client 1s\n  timeout server 4s\n\n\
         listen a\n  bind {addr} ssl crt {} {opts}\n  {rules}\n  server s {}\n",
        crt.path().display(),
        origin.addr
    )
    .unwrap();
    Proxy { child: spawn(&cfg, addr), addr, cfg, der, _crt: crt }
}

impl Proxy {
    /// A client that keeps its tickets and sends early data when a ticket allows it.
    fn client(&self, alpn: &str) -> Arc<ClientConfig> {
        let mut roots = RootCertStore::empty();
        roots.add(self.der.clone()).unwrap();
        let mut c = ClientConfig::builder_with_protocol_versions(&[&rustls::version::TLS13]).with_root_certificates(roots).with_no_client_auth();
        c.enable_early_data = true;
        if !alpn.is_empty() {
            c.alpn_protocols = vec![alpn.as_bytes().to_vec()];
        }
        Arc::new(c)
    }

    fn stop(mut self) {
        common::stop(&mut self.child);
    }
}

struct Conn {
    tls: ClientConnection,
    tcp: TcpStream,
    /// What the client sent before the server said anything.
    flight: Vec<u8>,
    /// The bytes of the request the early data had no room for.
    rest: Vec<u8>,
    all: Vec<u8>,
}

fn get(path: &str, more: &str) -> Vec<u8> {
    format!("GET /{path} HTTP/1.1\r\nHost: localhost\r\n{more}\r\n").into_bytes()
}

/// Opens a connection and sends `req` as early data, nothing more: the handshake waits for
/// [`Conn::finish`].
fn early(p: &Proxy, cfg: &Arc<ClientConfig>, req: &[u8]) -> Conn {
    let mut tls = ClientConnection::new(Arc::clone(cfg), ServerName::try_from("localhost").unwrap()).unwrap();
    let n = tls.early_data().expect("the ticket allows no early data").write(req).unwrap();
    let mut flight = Vec::new();
    while tls.wants_write() {
        tls.write_tls(&mut flight).unwrap();
    }
    let mut tcp = TcpStream::connect(p.addr).unwrap();
    tcp.set_read_timeout(Some(Duration::from_secs(4))).unwrap();
    tcp.write_all(&flight).unwrap();
    Conn { tls, tcp, flight, rest: req[n..].to_vec(), all: req.to_vec() }
}

impl Conn {
    /// Completes the handshake and sends what early data did not carry: the rest, or all of the
    /// request when it was refused. Whether it was accepted.
    fn finish(&mut self) -> bool {
        self.tls.complete_io(&mut self.tcp).unwrap();
        let accepted = self.tls.is_early_data_accepted();
        let more = if accepted { self.rest.clone() } else { self.all.clone() };
        self.send(&more);
        accepted
    }

    fn send(&mut self, b: &[u8]) {
        rustls::Stream::new(&mut self.tls, &mut self.tcp).write_all(b).unwrap();
        self.tls.write_tls(&mut self.tcp).unwrap();
    }

    /// One response with a `Content-Length`, in lower case.
    fn response(&mut self) -> String {
        let mut out = Vec::new();
        let mut b = [0u8; 4096];
        loop {
            let s = String::from_utf8_lossy(&out).to_lowercase();
            if let Some(h) = s.find("\r\n\r\n") {
                let n: usize = s.lines().find_map(|l| l.strip_prefix("content-length: ")).map_or(0, |v| v.parse().unwrap());
                if out.len() >= h + 4 + n {
                    return s;
                }
            }
            match rustls::Stream::new(&mut self.tls, &mut self.tcp).read(&mut b) {
                Ok(n) if n > 0 => out.extend_from_slice(&b[..n]),
                e => panic!("no whole response ({e:?}): {s}"),
            }
        }
    }
}

/// A full handshake and a request, which leaves tickets in `cfg`.
fn warm(p: &Proxy, cfg: &Arc<ClientConfig>) {
    let tls = ClientConnection::new(Arc::clone(cfg), ServerName::try_from("localhost").unwrap()).unwrap();
    let mut c = Conn { tls, tcp: TcpStream::connect(p.addr).unwrap(), flight: Vec::new(), rest: Vec::new(), all: Vec::new() };
    c.send(&get("warm", ""));
    assert!(c.response().starts_with("http/1.1 200"));
}

fn line<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    head.lines().find(|l| l.starts_with(name))
}

fn check(cfg: &str) -> (bool, String) {
    let mut f = NamedTempFile::new().unwrap();
    f.write_all(cfg.as_bytes()).unwrap();
    let o = Command::new(proxy_bin()).arg("-c").arg("-f").arg(f.path()).output().unwrap();
    (o.status.success(), String::from_utf8_lossy(&o.stderr).into_owned())
}

fn check_bind(global: &str, bind: &str) -> (bool, String) {
    check(&format!("global\n  {global}\ndefaults\n  mode http\n  timeout connect 1s\n  timeout client 1s\n  timeout server 1s\nfrontend f\n  bind {bind}\n  http-request return status 200\n"))
}

#[test]
fn the_keywords_load() {
    let (crt, _) = cert();
    let crt = crt.path().display();
    let (ok, e) = check_bind("", &format!("127.0.0.1:18443 ssl crt {crt} allow-0rtt"));
    assert!(ok, "{e}");
    let (ok, e) = check_bind("", &format!("127.0.0.1:18443 ssl crt {crt} allow-0rtt no-tls-tickets\n  http-request set-header x \"%[ssl_fc_early_rcvd]\"\n  http-request wait-for-handshake if {{ path / }}"));
    assert!(ok, "{e}");
    let (ok, _) = check_bind("", &format!("127.0.0.1:18443 ssl crt {crt}\n  http-request wait-for-handshake now"));
    assert!(!ok, "an argument of wait-for-handshake must be refused");
}

/// Where early data could never be accepted the keyword is refused, not ignored (HAProxy takes
/// the first three: its stateless tickets carry early data, replayable).
#[test]
fn allow_0rtt_is_refused_where_it_cannot_work() {
    if oracle().is_some() {
        return;
    }
    let (crt, _) = cert();
    let crt = crt.path().display();
    let mut keys = NamedTempFile::new().unwrap();
    for k in ["A", "B", "C"] {
        writeln!(keys, "{}", k.repeat(64)).unwrap();
    }
    for (global, bind, why) in [
        ("", format!("127.0.0.1:18443 ssl crt {crt} allow-0rtt tls-ticket-keys {}", keys.path().display()), "single use"),
        ("", format!("127.0.0.1:18443 ssl crt {crt} allow-0rtt tls-tickets"), "single use"),
        ("tune.ssl.cachesize 0", format!("127.0.0.1:18443 ssl crt {crt} allow-0rtt"), "tune.ssl.cachesize"),
        ("", format!("quic4@127.0.0.1:18443 ssl crt {crt} alpn h3 allow-0rtt tls-tickets"), "single use"),
        ("tune.alcyon.quic-transport quinn", format!("quic4@127.0.0.1:18443 ssl crt {crt} alpn h3 allow-0rtt"), "quic-transport"),
    ] {
        let (ok, e) = check_bind(global, &bind);
        assert!(!ok, "{bind} loaded");
        assert!(e.contains("allow-0rtt") && e.contains(why), "{bind}: {e}");
    }
}

/// The request goes to the server before the client's Finished, marked; the response waits for
/// it; the next request of the connection is an ordinary one.
#[test]
fn an_early_request_is_served_before_the_handshake_ends() {
    let o = Origin::start();
    let p = proxy(&o, "allow-0rtt", FACTS);
    let cfg = p.client("http/1.1");
    warm(&p, &cfg);
    let first = o.nth(0);
    assert!(line(&first, "x-f:").unwrap().starts_with("x-f: rcvd=0 has=0 res=0 "), "{first}");
    assert_eq!(line(&first, "early-data"), None);

    let mut c = early(&p, &cfg, &get("early", ""));
    let r = o.nth(1);
    let f = line(&r, "x-f:").unwrap();
    assert!(f.starts_with("x-f: rcvd=1 has=1 res=1 v=tlsv1.3 c=tls_") && f.ends_with(" sni=localhost alpn=http/1.1 used= cv= ver="), "{f}");
    assert_eq!(line(&r, "early-data"), Some("early-data: 1"));
    assert!(c.finish());
    assert!(c.response().starts_with("http/1.1 200"));

    c.send(&get("second", ""));
    assert!(c.response().starts_with("http/1.1 200"));
    let r = o.nth(2);
    let f = line(&r, "x-f:").unwrap();
    assert!(f.starts_with("x-f: rcvd=1 has=0 res=1 ") && f.contains(" used=0 ") && f.ends_with(" ver=0") && !f.contains("cv= "), "{f}");
    assert_eq!(line(&r, "early-data"), None);
    assert_eq!(o.count(), 3);
    drop(c);
    p.stop();
}

#[test]
fn an_early_data_header_of_the_client_is_left_alone() {
    let o = Origin::start();
    let p = proxy(&o, "allow-0rtt", "");
    let cfg = p.client("http/1.1");
    warm(&p, &cfg);
    let mut c = early(&p, &cfg, &get("own", "Early-Data: 7\r\n"));
    let r = o.nth(1);
    assert_eq!(r.matches("early-data").count(), 1, "{r}");
    assert_eq!(line(&r, "early-data"), Some("early-data: 7"));
    c.finish();
    c.response();
    drop(c);
    p.stop();
}

/// Most of them are the first request of their thread.
#[test]
fn an_early_request_is_marked_without_any_rule() {
    let o = Origin::start();
    let p = proxy_on(8, &o, "allow-0rtt", "");
    let cfg = p.client("http/1.1");
    warm(&p, &cfg);
    for n in 1..9 {
        let mut c = early(&p, &cfg, &get("bare", ""));
        assert!(c.finish());
        let r = c.response();
        assert!(r.starts_with("http/1.1 200"), "request {n}: {r}");
        assert_eq!(line(&o.nth(n), "early-data"), Some("early-data: 1"));
    }
    p.stop();
}

/// Refused as it is parsed: nothing more is read of the client then, but its Finished.
#[test]
fn an_early_request_that_is_refused_is_answered_after_the_handshake() {
    let o = Origin::start();
    let p = proxy(&o, "allow-0rtt", "");
    let cfg = p.client("http/1.1");
    warm(&p, &cfg);
    let large = get("large", &format!("X-Pad: {}\r\n", "p".repeat(15_285)));
    for (req, status) in [(&large[..], "http/1.1 431"), (b"GET /bad HTTP/1.1\r\nHost: a\r\nX Y: 1\r\n\r\n", "http/1.1 400")] {
        for wait in [0, 50] {
            let mut c = early(&p, &p_client_again(&p), req);
            std::thread::sleep(Duration::from_millis(wait));
            assert!(c.finish());
            let r = c.response();
            assert!(r.starts_with(status), "{r}");
        }
        // Without it the connection ends with `timeout client`.
        let mut never = early(&p, &p_client_again(&p), req);
        let (t, before) = (Instant::now(), cpu(p.child.id()));
        never.tcp.read_to_end(&mut Vec::new()).unwrap();
        assert!((800..3000).contains(&t.elapsed().as_millis()), "{:?}", t.elapsed());
        let used = cpu(p.child.id()) - before;
        assert!(used < 20, "{used} ticks of CPU while waiting");
    }
    p.stop();
}

/// A request with no room left for the mark is refused: it never gets to the server without it.
#[test]
fn an_early_request_without_room_for_the_mark_is_refused() {
    if oracle().is_some() {
        return;
    }
    let o = Origin::start();
    let p = proxy(&o, "allow-0rtt", &format!("http-request set-header x-fill {}", "f".repeat(1000)));
    let cfg = p.client("http/1.1");
    warm(&p, &cfg);
    let (mut served, mut refused) = (0, 0);
    for pad in (15_200..15_240).step_by(4) {
        let mut c = early(&p, &cfg, &get("full", &format!("X-Pad: {}\r\n", "p".repeat(pad))));
        assert!(c.finish());
        let r = c.response();
        if r.starts_with("http/1.1 200") {
            served += 1;
        } else {
            // A few bytes more and the head itself is too large.
            assert!(r.starts_with("http/1.1 500") || r.starts_with("http/1.1 431"), "{r}");
            refused += usize::from(r.starts_with("http/1.1 500"));
        }
    }
    assert!(served > 0 && refused > 0, "served {served}, refused {refused}");
    let seen = o.seen.lock().unwrap();
    assert_eq!(seen.len(), 1 + served);
    assert!(seen[1..].iter().all(|r| line(r, "early-data") == Some("early-data: 1")));
    drop(seen);
    p.stop();
}

/// Only the answer of a refused request is still to be written: the write finds the handshake
/// broken, and that is the end of the connection.
#[test]
fn an_answer_after_a_broken_handshake_goes_nowhere() {
    let o = Origin::start();
    let p = proxy(&o, "allow-0rtt", "");
    let cfg = p.client("http/1.1");
    warm(&p, &cfg);
    let mut c = early(&p, &cfg, b"GET /bad HTTP/1.1\r\nHost: a\r\nX Y: 1\r\n\r\n");
    std::thread::sleep(Duration::from_millis(100));
    // A record no key opens.
    c.tcp.write_all(&[&[23, 3, 3, 0, 40][..], &[0; 40]].concat()).unwrap();
    let t = Instant::now();
    let _ = c.tcp.read_to_end(&mut Vec::new());
    assert!(t.elapsed() < Duration::from_millis(700), "{:?}", t.elapsed());
    warm(&p, &cfg);
    p.stop();
}

/// Part of the head in early data, the rest after the handshake: one ordinary request.
#[test]
fn a_head_split_across_the_end_of_early_data_is_one_request() {
    let o = Origin::start();
    let p = proxy(&o, "allow-0rtt", FACTS);
    let cfg = p.client("http/1.1");
    warm(&p, &cfg);
    let mut c = early(&p, &cfg, b"GET /part HTTP/1.1\r\nHost");
    assert!(c.finish());
    c.send(b": a\r\n\r\n");
    assert!(c.response().starts_with("http/1.1 200"));
    let r = o.nth(1);
    assert!(line(&r, "x-f:").unwrap().starts_with("x-f: rcvd=1 has=0 "), "{r}");
    assert_eq!(line(&r, "early-data"), None);
    drop(c);
    p.stop();
}

/// With no ALPN the request waits for the handshake.
#[test]
fn without_alpn_early_data_waits_for_the_handshake() {
    let o = Origin::start();
    let p = proxy(&o, "allow-0rtt", FACTS);
    let cfg = p.client("");
    warm(&p, &cfg);
    let mut c = early(&p, &cfg, &get("held", ""));
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(o.count(), 1, "served before the handshake");
    assert!(c.finish());
    assert!(c.response().starts_with("http/1.1 200"));
    let r = o.nth(1);
    assert!(line(&r, "x-f:").unwrap().starts_with("x-f: rcvd=1 has=0 "), "{r}");
    assert_eq!(line(&r, "early-data"), None);
    assert_eq!(o.count(), 2);
    // The rest of the request in the segment of the client's Finished.
    let req = get("one-segment", "X-Late: 1\r\n");
    let mut c2 = early(&p, &p_client_again_with(&p, ""), &req[..20]);
    while c2.tls.is_handshaking() {
        c2.tls.read_tls(&mut c2.tcp).unwrap();
        c2.tls.process_new_packets().unwrap();
    }
    c2.tls.writer().write_all(&req[20..]).unwrap();
    let mut flight = Vec::new();
    while c2.tls.wants_write() {
        c2.tls.write_tls(&mut flight).unwrap();
    }
    c2.tcp.write_all(&flight).unwrap();
    assert!(c2.response().starts_with("http/1.1 200"));
    let r = o.nth(o.count() - 1);
    assert_eq!(line(&r, "x-late:"), Some("x-late: 1"));
    drop(c2);
    drop(c);
    p.stop();
}

/// Not as HAProxy, which handles both early: HTTP/2 and `mode tcp` wait for the handshake.
#[test]
fn http2_and_tcp_early_data_waits_for_the_handshake() {
    if oracle().is_some() {
        return;
    }
    let mut h2 = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\0\0\0\x04\0\0\0\0\0".to_vec();
    h2.extend_from_slice(b"\0\0\x06\x01\x05\0\0\0\x01\x82\x87\x84\x41\x01a");
    for (alpn, rules, req) in [("h2", FACTS, h2), ("http/1.1", "mode tcp", get("tcp", ""))] {
        let o = Origin::start();
        let p = proxy(&o, "allow-0rtt", rules);
        let cfg = p.client(alpn);
        let mut first = Conn {
            tls: ClientConnection::new(Arc::clone(&cfg), ServerName::try_from("localhost").unwrap()).unwrap(),
            tcp: TcpStream::connect(p.addr).unwrap(),
            flight: Vec::new(),
            rest: Vec::new(),
            all: Vec::new(),
        };
        first.send(&req);
        o.nth(0);
        rustls::Stream::new(&mut first.tls, &mut first.tcp).read(&mut [0; 4096]).unwrap();
        drop(first);
        let mut c = early(&p, &cfg, &req);
        std::thread::sleep(Duration::from_millis(300));
        assert_eq!(o.count(), 1, "{alpn}: served before the handshake");
        assert!(c.finish());
        let r = o.nth(1);
        if alpn == "h2" {
            assert!(line(&r, "x-f:").unwrap().starts_with("x-f: rcvd=1 has=0 "), "{r}");
        }
        assert_eq!(line(&r, "early-data"), None);
        assert_eq!(o.count(), 2);
        drop(c);
        p.stop();
    }
}

/// A recorded first flight does not get the request to the server again. HAProxy serves it at
/// each replay (it turns OpenSSL's anti-replay off).
#[test]
fn a_replayed_flight_is_not_served_again() {
    let o = Origin::start();
    let p = proxy(&o, "allow-0rtt", FACTS);
    let cfg = p.client("http/1.1");
    warm(&p, &cfg);
    let mut c = early(&p, &cfg, &get("once", ""));
    let flight = c.flight.clone();
    assert!(c.finish());
    c.response();
    assert_eq!(o.count(), 2);
    let replays: Vec<_> = (0..2)
        .map(|_| {
            let mut s = TcpStream::connect(p.addr).unwrap();
            s.write_all(&flight).unwrap();
            s
        })
        .collect();
    std::thread::sleep(Duration::from_millis(400));
    assert_eq!(o.count(), if oracle().is_some() { 4 } else { 2 });
    drop((replays, c));
    p.stop();
}

/// A new process does not know the ticket: its early data is refused, the client sends the
/// request again after the handshake, and the server gets it once.
#[test]
fn refused_early_data_is_sent_again_and_served_once() {
    let o = Origin::start();
    let mut p = proxy(&o, "allow-0rtt", FACTS);
    let cfg = p.client("http/1.1");
    warm(&p, &cfg);
    common::stop(&mut p.child);
    p.child = spawn(&p.cfg, p.addr);
    let mut c = early(&p, &cfg, &get("again", ""));
    assert!(!c.finish(), "a ticket of another process was accepted");
    assert!(c.response().starts_with("http/1.1 200"));
    std::thread::sleep(Duration::from_millis(100));
    assert_eq!(o.count(), 2);
    let r = o.nth(1);
    assert!(line(&r, "x-f:").unwrap().starts_with("x-f: rcvd=0 has=0 res=0 "), "{r}");
    assert_eq!(line(&r, "early-data"), None);
    drop(c);
    p.stop();
}

/// The ticket carries the limit (`tune.bufsize - tune.maxrewrite`); the rest of a larger
/// request follows the handshake, and the server gets one request with the whole body.
#[test]
fn a_request_over_the_limit_is_served_once_and_whole() {
    let o = Origin::start();
    let p = proxy(&o, "allow-0rtt", FACTS);
    let cfg = p.client("http/1.1");
    warm(&p, &cfg);
    let mut req = b"POST /big HTTP/1.1\r\nHost: a\r\nContent-Length: 30000\r\n\r\n".to_vec();
    let head = req.len();
    req.resize(head + 30_000, b'x');
    let mut c = early(&p, &cfg, &req);
    if oracle().is_none() {
        assert_eq!(c.all.len() - c.rest.len(), 16_384 - 1024);
    }
    assert!(c.finish());
    assert!(c.response().starts_with("http/1.1 200"));
    assert_eq!(o.count(), 2);
    let r = o.nth(1);
    assert!(r.ends_with("body=30000") && line(&r, "early-data") == Some("early-data: 1"), "{r}");
    drop(c);
    p.stop();
}

#[test]
fn without_allow_0rtt_the_tickets_allow_no_early_data() {
    let o = Origin::start();
    let p = proxy(&o, "", FACTS);
    let cfg = p.client("http/1.1");
    warm(&p, &cfg);
    let mut tls = ClientConnection::new(Arc::clone(&cfg), ServerName::try_from("localhost").unwrap()).unwrap();
    assert!(tls.early_data().is_none());
    let r = o.nth(0);
    assert!(line(&r, "x-f:").unwrap().starts_with("x-f: rcvd=0 has=0 "), "{r}");
    p.stop();
}

/// The CPU time of `pid` in clock ticks (100 a second).
fn cpu(pid: u32) -> u64 {
    let s = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap();
    let f: Vec<&str> = s.rsplit(") ").next().unwrap().split(' ').collect();
    f[11].parse::<u64>().unwrap() + f[12].parse::<u64>().unwrap()
}

/// A client that never sends its Finished: `timeout client` ends the connection, and the
/// response held for it does not keep the thread busy.
#[test]
fn a_client_that_never_finishes_is_timed_out() {
    let o = Origin::start();
    let p = proxy(&o, "allow-0rtt", FACTS);
    let cfg = p.client("http/1.1");
    warm(&p, &cfg);
    let mut c = early(&p, &cfg, &get("never", ""));
    o.nth(1);
    let (t, before) = (Instant::now(), cpu(p.child.id()));
    let mut b = Vec::new();
    c.tcp.read_to_end(&mut b).unwrap();
    assert!((800..3000).contains(&t.elapsed().as_millis()), "{:?}", t.elapsed());
    let used = cpu(p.child.id()) - before;
    assert!(used < 20, "{used} ticks of CPU while waiting");
    // What came is the server's flight; no response is in it.
    let _ = c.tls.read_tls(&mut &b[..]);
    let _ = c.tls.process_new_packets();
    assert!(c.tls.reader().read(&mut [0; 16]).map_or(true, |n| n == 0));
    p.stop();
}

#[test]
fn a_client_that_leaves_before_its_finished_leaves_nothing_behind() {
    let o = Origin::start();
    let p = proxy(&o, "allow-0rtt", FACTS);
    let cfg = p.client("http/1.1");
    warm(&p, &cfg);
    let c = early(&p, &cfg, &get("gone", ""));
    o.nth(1);
    drop(c);
    warm(&p, &cfg);
    assert_eq!(o.count(), 3);
    p.stop();
}

/// The oracle's request stalls when the Finished is not there yet; Alcyon's goes on when the
/// handshake is over, as the manual has it.
#[test]
fn wait_for_handshake_holds_the_request() {
    if oracle().is_some() {
        return;
    }
    let o = Origin::start();
    let rules = format!("http-request set-header x-b \"%[ssl_fc_has_early]\"\n  http-request wait-for-handshake\n  {FACTS}");
    let p = proxy(&o, "allow-0rtt", &rules);
    let cfg = p.client("http/1.1");
    warm(&p, &cfg);
    let mut c = early(&p, &cfg, &get("wait", ""));
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(o.count(), 1, "served before the handshake");
    assert!(c.finish());
    assert!(c.response().starts_with("http/1.1 200"));
    let r = o.nth(1);
    assert_eq!(line(&r, "x-b:"), Some("x-b: 1"));
    assert!(line(&r, "x-f:").unwrap().starts_with("x-f: rcvd=1 has=0 "), "{r}");
    assert_eq!(line(&r, "early-data"), None);

    // No Finished: the client's time runs out and the server never hears of the request.
    let mut never = early(&p, &p_client_again(&p), &get("never", ""));
    let (t, before) = (Instant::now(), cpu(p.child.id()));
    never.tcp.read_to_end(&mut Vec::new()).unwrap();
    assert!((800..3000).contains(&t.elapsed().as_millis()), "{:?}", t.elapsed());
    // Nor does it spin on a socket that is always writable (a tick is 10 ms).
    let spent = cpu(p.child.id()) - before;
    assert!(spent < 30, "{spent} ticks");
    assert!(!o.seen.lock().unwrap().iter().any(|r| r.contains("/never")));
    // A client that leaves instead.
    let gone = early(&p, &p_client_again(&p), &get("gone", ""));
    std::thread::sleep(Duration::from_millis(100));
    drop(gone);
    std::thread::sleep(Duration::from_millis(100));
    assert!(!o.seen.lock().unwrap().iter().any(|r| r.contains("/gone")));
    drop(c);
    p.stop();
}

/// A client with tickets of its own.
fn p_client_again(p: &Proxy) -> Arc<ClientConfig> {
    p_client_again_with(p, "http/1.1")
}

fn p_client_again_with(p: &Proxy, alpn: &str) -> Arc<ClientConfig> {
    let cfg = p.client(alpn);
    warm(p, &cfg);
    cfg
}

#[test]
fn a_rule_can_answer_425_to_an_early_request() {
    let o = Origin::start();
    let p = proxy(&o, "allow-0rtt", "http-request deny deny_status 425 if { ssl_fc_has_early }");
    let cfg = p.client("http/1.1");
    warm(&p, &cfg);
    let mut c = early(&p, &cfg, &get("too-early", ""));
    std::thread::sleep(Duration::from_millis(100));
    assert!(c.finish());
    assert!(c.response().starts_with("http/1.1 425 too early"));
    assert_eq!(o.count(), 1);
    // The answer never goes out without the client's Finished, and does not hold the
    // connection for ever either.
    let mut never = early(&p, &p_client_again(&p), &get("too-early", ""));
    let t = Instant::now();
    never.tcp.read_to_end(&mut Vec::new()).unwrap();
    assert!((800..3000).contains(&t.elapsed().as_millis()), "{:?}", t.elapsed());
    drop(c);
    p.stop();
}

#[test]
fn wait_for_handshake_and_the_fetches_on_a_plaintext_connection() {
    let (a, mut f) = (common::reserve_addr(), NamedTempFile::new().unwrap());
    write!(f, "defaults\n  mode http\n  timeout connect 1s\n  timeout client 1s\n  timeout server 1s\nfrontend f\n  bind {a}\n  http-request wait-for-handshake\n  http-request return status 200 hdr x-f \"rcvd=%[ssl_fc_early_rcvd].\"\n").unwrap();
    let mut child = spawn(&f, a);
    let mut s = TcpStream::connect(a).unwrap();
    s.write_all(b"GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n").unwrap();
    let mut r = String::new();
    s.read_to_string(&mut r).unwrap();
    assert!(r.to_lowercase().contains("x-f: rcvd=.\r\n"), "{r}");
    drop(s);
    common::stop(&mut child);
}
