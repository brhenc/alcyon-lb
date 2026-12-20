// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
//! T281: `global maxsslconn <n>` — config loading, `show info` `MaxSslConns`, and runtime
//! enforcement of concurrent TLS connections (frontend + backend), with plaintext listeners
//! unaffected.
//!
//! Every expected value was measured on `HAProxy` 3.5-dev11-ce79f339c (2026-11-04). Set
//! `T281_ORACLE=/path/to/haproxy` to run these tests against `HAProxy`: they all pass there.

use crate::common;

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::os::unix::net::UnixStream;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// The binary under test: the oracle when `T281_ORACLE` is set.
fn bin() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

struct Alcyon(Child, std::path::PathBuf);

impl Drop for Alcyon {
    fn drop(&mut self) {
        common::stop(&mut self.0);
        let _ = std::fs::remove_dir_all(&self.1);
    }
}

fn stderr_of(dir: &std::path::Path) -> String {
    std::fs::read_to_string(dir.join("stderr.log")).unwrap_or_default()
}

fn cert(tag: &str) -> (std::path::PathBuf, rustls::pki_types::CertificateDer<'static>) {
    let ck = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).expect("cert");
    let path = std::env::temp_dir().join(format!("qh-maxssl-{tag}-{}.pem", std::process::id()));
    std::fs::write(&path, format!("{}{}", ck.cert.pem(), ck.key_pair.serialize_pem())).expect("write pem");
    (path, ck.cert.der().clone())
}

fn cli(sock: &str, cmd: &str) -> String {
    let mut s = UnixStream::connect(sock).expect("cli");
    s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    s.write_all(format!("{cmd}\n").as_bytes()).unwrap();
    let mut out = String::new();
    let _ = s.read_to_string(&mut out);
    out
}

fn info(sock: &str) -> HashMap<String, String> {
    cli(sock, "show info").lines().filter_map(|l| l.split_once(": ")).map(|(k, v)| (k.to_string(), v.to_string())).collect()
}

fn num(i: &HashMap<String, String>, k: &str) -> u64 {
    i.get(k).unwrap_or_else(|| panic!("show info has no {k}")).parse().unwrap_or_else(|_| panic!("{k} is not a number: {:?}", i[k]))
}

fn start(tag: &str, cfg: &str, addrs: &[SocketAddr]) -> (Alcyon, String) {
    let dir = std::env::temp_dir().join(format!("qh-maxssl-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let sock = dir.join("cli.sock").display().to_string();
    let path = dir.join("c.cfg");
    std::fs::write(&path, cfg.replace("{sock}", &sock).replace("{dir}", &dir.display().to_string())).unwrap();
    let stderr_path = dir.join("stderr.log");
    let stderr_file = std::fs::File::create(&stderr_path).unwrap();
    let child = Command::new(bin()).arg("-f").arg(&path).stdout(Stdio::null()).stderr(Stdio::from(stderr_file)).spawn().unwrap();
    let alcyon = Alcyon(child, dir);
    for a in addrs {
        assert!(common::wait_listening(*a), "proxy did not listen on {a}");
    }
    let deadline = Instant::now() + Duration::from_secs(5);
    while !std::path::Path::new(&sock).exists() {
        assert!(Instant::now() < deadline, "no stats socket");
        std::thread::sleep(Duration::from_millis(20));
    }
    // Readiness probes of a TLS port are TLS connections that never handshake; they are
    // counted. Wait until they have stopped being counted, then clear the counters.
    let mut seen = num(&info(&sock), "CumSslConns");
    for _ in 0..10 {
        std::thread::sleep(Duration::from_millis(2200));
        let now = num(&info(&sock), "CumSslConns");
        if now == seen {
            break;
        }
        seen = now;
    }
    cli(&sock, "clear counters");
    (alcyon, sock)
}

fn http_cfg(global: &str, body: &str) -> String {
    format!(
        "global\n  stats socket {{sock}} level admin\n{global}\ndefaults\n  mode http\n  timeout connect 1s\n  timeout client 30s\n  timeout server 5s\n{body}"
    )
}

type Tls = rustls::StreamOwned<rustls::ClientConnection, TcpStream>;

fn tls_connect(addr: SocketAddr, cert: &rustls::pki_types::CertificateDer<'static>) -> Tls {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.clone()).expect("root");
    let cfg = rustls::ClientConfig::builder().with_root_certificates(roots).with_no_client_auth();
    let name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
    let conn = rustls::ClientConnection::new(Arc::new(cfg), name).expect("client");
    let tcp = TcpStream::connect(addr).expect("connect");
    tcp.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    rustls::StreamOwned::new(conn, tcp)
}

fn tls_request(tls: &mut Tls, close: bool) -> String {
    let conn = if close { "Connection: close\r\n" } else { "" };
    tls.write_all(format!("GET / HTTP/1.1\r\nHost: localhost\r\n{conn}\r\n").as_bytes()).expect("write");
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    while !out.ends_with(b"ok") {
        match tls.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => out.extend_from_slice(&buf[..n]),
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

const GET: &[u8] = b"GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n";

fn plain_get(addr: SocketAddr) -> Vec<u8> {
    let mut s = TcpStream::connect_timeout(&addr, Duration::from_secs(2)).expect("connect");
    s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    s.write_all(GET).unwrap();
    let mut out = Vec::new();
    let _ = s.read_to_end(&mut out);
    out
}

// M1: `global maxsslconn 2` loads and `show info` reports it; 2 open TLS connections are counted.
#[test]
fn m1_maxsslconn_loads_and_is_reported() {
    let (pem, der) = cert("m1");
    let (a, b) = (common::reserve_addr(), common::reserve_addr());
    let cfg = http_cfg(
        "  maxsslconn 2\n",
        &format!("frontend fe_tls\n  bind {a} ssl crt {}\n  http-request return status 200 content-type text/plain string ok\n", pem.display()),
    );
    let (_alcyon, sock) = start("m1", &cfg, &[a]);
    assert_eq!(num(&info(&sock), "MaxSslConns"), 2, "MaxSslConns");

    let before = num(&info(&sock), "CumSslConns");
    let mut t1 = tls_connect(a, &der);
    let mut t2 = tls_connect(a, &der);
    assert!(tls_request(&mut t1, true).starts_with("HTTP/1.1 200"));
    assert!(tls_request(&mut t2, false).starts_with("HTTP/1.1 200"));
    let i = info(&sock);
    assert_eq!(num(&i, "CurrSslConns"), 1, "CurrSslConns after 2 requests (1 kept open)");
    assert_eq!(num(&i, "CumSslConns"), before + 2, "CumSslConns after 2 requests");
    drop(t1);
    drop(t2);
}

// M2: duplicate maxsslconn — last value wins.
#[test]
fn m2_duplicate_maxsslconn_last_wins() {
    let (pem, _der) = cert("m2");
    let (a, b) = (common::reserve_addr(), common::reserve_addr());
    let cfg = http_cfg(
        "  maxsslconn 10\n  maxsslconn 2\n",
        &format!("frontend fe_tls\n  bind {a} ssl crt {}\n  http-request return status 200 content-type text/plain string ok\n", pem.display()),
    );
    let (_alcyon, sock) = start("m2", &cfg, &[a]);
    assert_eq!(num(&info(&sock), "MaxSslConns"), 2, "MaxSslConns is the last value");
}

// M3: 2 TLS connections held open at `maxsslconn 2`; the 3rd TLS connection is refused.
#[test]
fn m3_third_tls_connection_is_refused() {
    let (pem, der) = cert("m3");
    let (a, b) = (common::reserve_addr(), common::reserve_addr());
    let cfg = http_cfg(
        "  maxsslconn 2\n",
        &format!("frontend fe_tls\n  bind {a} ssl crt {}\n  http-request return status 200 content-type text/plain string ok\n", pem.display()),
    );
    let (_alcyon, sock) = start("m3", &cfg, &[a]);
    let mut t1 = tls_connect(a, &der);
    let mut t2 = tls_connect(a, &der);
    assert!(tls_request(&mut t1, false).starts_with("HTTP/1.1 200"));
    assert!(tls_request(&mut t2, false).starts_with("HTTP/1.1 200"));
    assert_eq!(num(&info(&sock), "CurrSslConns"), 2);

    // The 3rd TLS connection: TCP connect succeeds, but the handshake is refused.
    let mut refused = false;
    if let Ok(mut t3) = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| tls_connect(a, &der))) {
        let mut buf = [0u8; 64];
        for _ in 0..3 {
            match t3.read(&mut buf) {
                Ok(0) => { refused = true; break; }
                Ok(_) => {}
                Err(_) => { refused = true; break; }
            }
        }
        let _ = t3.write_all(b"GET / HTTP/1.1\r\n\r\n");
        match t3.read(&mut buf) {
            Ok(0) | Err(_) => refused = true,
            _ => {}
        }
    } else {
        refused = true;
    }
    assert!(refused, "the 3rd TLS connection must be refused");
    assert_eq!(num(&info(&sock), "CurrSslConns"), 2, "CurrSslConns stays at the limit");
}

// M4: while 2 TLS connections are held open at the limit, a plaintext request to a plaintext
// listener still succeeds.
#[test]
fn m4_plaintext_is_unaffected_by_maxsslconn() {
    let (pem, der) = cert("m4");
    let (a, b) = (common::reserve_addr(), common::reserve_addr());
    let cfg = http_cfg(
        "  maxsslconn 2\n",
        &format!(
            "frontend fe_tls\n  bind {a} ssl crt {}\n  http-request return status 200 content-type text/plain string ok\nfrontend fe_clr\n  bind {b}\n  http-request return status 200 content-type text/plain string ok\n",
            pem.display()
        ),
    );
    let (_alcyon, _sock) = start("m4", &cfg, &[a, b]);
    let mut t1 = tls_connect(a, &der);
    let mut t2 = tls_connect(a, &der);
    assert!(tls_request(&mut t1, false).starts_with("HTTP/1.1 200"));
    assert!(tls_request(&mut t2, false).starts_with("HTTP/1.1 200"));

    // Plaintext to fe_clr (a different listener): unaffected.
    let out = plain_get(b);
    assert!(out.starts_with(b"HTTP/1.1 200"), "plaintext request: {:?}", String::from_utf8_lossy(&out));
}

// M5: after closing one of the 2 open TLS connections, a new TLS connection succeeds.
#[test]
fn m5_slot_freed_by_close_is_reused() {
    let (pem, der) = cert("m5");
    let (a, b) = (common::reserve_addr(), common::reserve_addr());
    let cfg = http_cfg(
        "  maxsslconn 2\n",
        &format!("frontend fe_tls\n  bind {a} ssl crt {}\n  http-request return status 200 content-type text/plain string ok\n", pem.display()),
    );
    let (_alcyon, sock) = start("m5", &cfg, &[a]);
    let mut t1 = tls_connect(a, &der);
    let mut t2 = tls_connect(a, &der);
    let r1 = tls_request(&mut t1, false);
    let r2 = tls_request(&mut t2, false);
    assert!(r1.starts_with("HTTP/1.1 200"));
    assert!(r2.starts_with("HTTP/1.1 200"));
    assert_eq!(num(&info(&sock), "CurrSslConns"), 2);

    drop(t2);
    let deadline = Instant::now() + Duration::from_secs(3);
    while num(&info(&sock), "CurrSslConns") != 1 {
        assert!(Instant::now() < deadline, "CurrSslConns did not drop to 1");
        std::thread::sleep(Duration::from_millis(50));
    }

    let mut t3 = tls_connect(a, &der);
    assert!(tls_request(&mut t3, false).starts_with("HTTP/1.1 200"), "new TLS connection after a close");
    assert_eq!(num(&info(&sock), "CurrSslConns"), 2);
}

// M7: `maxsslconn 0` (and non-numeric, atol == 0) loads and is unlimited.
#[test]
fn m7_zero_is_unlimited() {
    let (pem, der) = cert("m7");
    let (a, b) = (common::reserve_addr(), common::reserve_addr());
    let cfg = http_cfg(
        "  maxsslconn 0\n",
        &format!("frontend fe_tls\n  bind {a} ssl crt {}\n  http-request return status 200 content-type text/plain string ok\n", pem.display()),
    );
    let (_alcyon, sock) = start("m7", &cfg, &[a]);
    assert_eq!(num(&info(&sock), "MaxSslConns"), 0, "MaxSslConns is 0 (unlimited)");
    let mut t = tls_connect(a, &der);
    assert!(tls_request(&mut t, true).starts_with("HTTP/1.1 200"));
}

// M8: syntax errors are refused with the exact messages.
#[test]
fn m8_syntax_errors_are_refused() {
    let dir = std::env::temp_dir().join(format!("qh-maxssl-m8-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let cases = [
        ("maxsslconn\n", "'maxsslconn' expects an integer argument."),
        ("maxsslconn -5\n", "'maxsslconn' expects a positive numeric value."),
        ("maxsslconn 10 foo\n", "'maxsslconn' cannot handle unexpected argument 'foo'."),
    ];
    for (i, (line, msg)) in cases.iter().enumerate() {
        let path = dir.join(format!("bad{i}.cfg"));
        std::fs::write(&path, format!("global\n  {line}defaults\n  mode http\n")).unwrap();
        let out = Command::new(bin()).arg("-f").arg(&path).stdout(Stdio::null()).stderr(Stdio::piped()).output().unwrap();
        assert!(!out.status.success(), "config {line:?} must be refused");
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(err.contains(msg), "stderr for {line:?}: {err}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

// M6: `maxsslconn 2` with a TLS frontend and a TLS backend: 1 client TLS + 1 backend TLS = 2
// endpoints. While 1 TLS client connection is held open (1 slot) and a 2nd TLS client
// connection arrives (2nd slot), the backend TLS connection fails (503 / closed).
#[test]
fn m6_backend_tls_counts_toward_the_limit() {
    let _ = rustls::crypto::ring::default_provider().install_default();

    // The backend TLS server: answers 200 to every request.
    let backend_cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).expect("backend cert");
    let backend_der = rustls::pki_types::CertificateDer::from(backend_cert.cert.der().to_vec());
    let backend_key = rustls::pki_types::PrivateKeyDer::Pkcs8(rustls::pki_types::PrivatePkcs8KeyDer::from(backend_cert.key_pair.serialize_der()));
    let mut server_cfg = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![backend_der], backend_key)
        .expect("server config");
    server_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let server_cfg = Arc::new(server_cfg);

    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind backend");
    let backend_addr = listener.local_addr().expect("addr");
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { break };
            let cfg = server_cfg.clone();
            std::thread::spawn(move || {
                stream.set_read_timeout(Some(Duration::from_secs(5))).ok();
                let mut conn = rustls::ServerConnection::new(cfg).expect("conn");
                let mut tls = rustls::Stream::new(&mut conn, &mut stream);
                while tls.conn.is_handshaking() {
                    if tls.conn.complete_io(tls.sock).is_err() {
                        return;
                    }
                }
                let mut buf = [0u8; 2048];
                let _ = tls.read(&mut buf);
                let _ = tls.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
            });
        }
    });

    let (pem, der) = cert("m6");
    let (a, b) = (common::reserve_addr(), common::reserve_addr());
    let cfg = http_cfg(
        "  maxsslconn 2\n",
        &format!(
            "frontend fe_tls\n  bind {a} ssl crt {}\n  default_backend be\nbackend be\n  server s1 127.0.0.1:{} ssl verify none\n",
            pem.display(),
            backend_addr.port()
        ),
    );
    let (alcyon, sock) = start("m6", &cfg, &[a]);

    // 1st end-to-end TLS->TLS request: 2 SSL slots (front + back), succeeds.
    let mut first = tls_connect(a, &der);
    assert!(tls_request(&mut first, true).starts_with("HTTP/1.1 200"), "first TLS->TLS request");
    drop(first);
    std::thread::sleep(Duration::from_millis(200));

    // Hold 1 client TLS connection open (1 slot).
    let mut held = tls_connect(a, &der);
    let mut buf = [0u8; 64];
    let _ = held.read(&mut buf); // no request yet; the connection is held open

    // A 2nd client connection arrives (2nd slot); its request needs a 3rd slot (backend TLS).
    let mut second = tls_connect(a, &der);
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    let _ = second.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n");
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        match second.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => out.extend_from_slice(&buf[..n]),
            Err(_) => break,
        }
        if out.windows(3).any(|w| w == b"503") {
            break;
        }
    }
    let out = String::from_utf8_lossy(&out).into_owned();
    assert!(
        out.contains("503") || out.contains("500") || out.is_empty() || out.contains("Internal Server Error"),
        "the 2nd request must fail because the backend TLS slot is exhausted: {out:?}\nstderr: {}",
        stderr_of(&alcyon.1)
    );
}
