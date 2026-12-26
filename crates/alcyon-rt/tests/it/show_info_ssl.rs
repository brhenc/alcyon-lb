// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! T320: show info SSL counters

use crate::common;

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::os::unix::net::UnixStream;
use std::sync::Arc;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

struct Alcyon(Child, std::path::PathBuf);

impl Drop for Alcyon {
    fn drop(&mut self) {
        common::stop(&mut self.0);
        let _ = std::fs::remove_dir_all(&self.1);
    }
}

/// Starts alcyon on `cfg` (`{sock}` is replaced by the stats socket path), waits for `addrs` and the
/// socket, then lets the readiness probes slide out of the one-second windows and clears the maxima.
fn start(tag: &str, cfg: &str, addrs: &[SocketAddr]) -> (Alcyon, String) {
    let dir = std::env::temp_dir().join(format!("qh-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let sock = dir.join("cli.sock").display().to_string();
    let path = dir.join("c.cfg");
    std::fs::write(&path, cfg.replace("{sock}", &sock).replace("{dir}", &dir.display().to_string())).unwrap();
    let child = Command::new(env!("CARGO_BIN_EXE_alcyon")).arg("-f").arg(&path).stdout(Stdio::null()).stderr(Stdio::null()).spawn().unwrap();
    let alcyon = Alcyon(child, dir);
    for a in addrs {
        assert!(common::wait_listening(*a), "alcyon did not listen on {a}");
    }
    let deadline = Instant::now() + Duration::from_secs(5);
    while !std::path::Path::new(&sock).exists() {
        assert!(Instant::now() < deadline, "no stats socket");
        std::thread::sleep(Duration::from_millis(20));
    }
    // The readiness probes of a TLS port are counted when the proxy gets to them, which on a
    // loaded host can be later than any fixed wait: wait until `CumSslConns` has stood still
    // for longer than the rate window (2.2 s), so that no probe is counted after the clear.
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

/// One request on a new connection; the whole raw answer.
fn get(addr: SocketAddr, req: &[u8]) -> Vec<u8> {
    let mut s = TcpStream::connect_timeout(&addr, Duration::from_secs(2)).expect("connect");
    s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    s.write_all(req).unwrap();
    let mut out = Vec::new();
    let _ = s.read_to_end(&mut out);
    out
}

const GET: &[u8] = b"GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n";

fn http_cfg(global: &str, body: &str) -> String {
    format!(
        "global\n  stats socket {{sock}} level admin\n{global}\
         defaults\n  mode http\n  timeout connect 1s\n  timeout client 5s\n  timeout server 5s\n{body}"
    )
}

fn cert(tag: &str) -> (std::path::PathBuf, rustls::pki_types::CertificateDer<'static>) {
    let ck = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).expect("cert");
    let path = std::env::temp_dir().join(format!("qh-ssl-{tag}-{}.pem", std::process::id()));
    std::fs::write(&path, format!("{}{}", ck.cert.pem(), ck.key_pair.serialize_pem())).expect("write pem");
    (path, ck.cert.der().clone())
}

type Tls = rustls::StreamOwned<rustls::ClientConnection, TcpStream>;

fn client_config(cert: &rustls::pki_types::CertificateDer<'static>) -> Arc<rustls::ClientConfig> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.clone()).expect("root");
    Arc::new(rustls::ClientConfig::builder().with_root_certificates(roots).with_no_client_auth())
}

fn tls_connect(addr: SocketAddr, cert: &rustls::pki_types::CertificateDer<'static>) -> Tls {
    tls_connect_with(addr, client_config(cert))
}

fn tls_connect_with(addr: SocketAddr, cfg: Arc<rustls::ClientConfig>) -> Tls {
    let name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
    let conn = rustls::ClientConnection::new(cfg, name).expect("client");
    let tcp = TcpStream::connect(addr).expect("connect");
    tcp.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    rustls::StreamOwned::new(conn, tcp)
}

/// One request; reads until the body `ok` arrived. The connection stays open unless the request closes it.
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

/// `CurrSslConns`, `CumSslConns` less `base`, `SslRate`, `MaxSslRate`.
fn four(sock: &str, base: u64) -> [u64; 4] {
    let i = info(sock);
    let mut f = ["CurrSslConns", "CumSslConns", "SslRate", "MaxSslRate"].map(|k| num(&i, k));
    f[1] -= base;
    f
}

/// `CumSslConns` once `start` is done: its readiness probes of a TLS port are TLS connections
/// that never handshake, which `HAProxy` counts too (`ssl_sock_init`), and `clear counters`
/// leaves the total alone.
fn cum_at_start(sock: &str) -> u64 {
    four(sock, 0)[1]
}

#[test]
fn show_info_ssl_counters() {
    let (pem, der) = cert("counters");
    let (a, b) = (common::reserve_addr(), common::reserve_addr());
    let cfg = http_cfg(
        "  nbthread 4\n",
        &format!("frontend fe\n  bind {a}\n  bind {b} ssl crt {}\n  http-request return status 200 content-type text/plain string ok\n", pem.display()),
    );
    let (_alcyon, sock) = start("ssl", &cfg, &[a, b]);
    let base = cum_at_start(&sock);
    assert_eq!(four(&sock, base), [0, 0, 0, 0], "at start");

    for _ in 0..10 {
        let mut t = tls_connect(b, &der);
        assert!(tls_request(&mut t, true).starts_with("HTTP/1.1 200"));
    }
    let mut kept = tls_connect(b, &der);
    assert!(tls_request(&mut kept, false).starts_with("HTTP/1.1 200"));
    assert_eq!(four(&sock, base), [1, 11, 11, 11], "after 10 TLS requests + 1 kept open");

    for _ in 0..5 {
        assert!(get(a, GET).starts_with(b"HTTP/1.1 200"));
    }
    assert_eq!(four(&sock, base), [1, 11, 11, 11], "plain requests are no TLS connection");

    drop(kept);
    let deadline = Instant::now() + Duration::from_secs(3);
    while four(&sock, base)[0] != 0 {
        assert!(Instant::now() < deadline, "CurrSslConns stays {}", four(&sock, base)[0]);
        std::thread::sleep(Duration::from_millis(50));
    }
    assert_eq!(four(&sock, base)[1], 11, "CumSslConns after close");
    cli(&sock, "clear counters");
    let f = four(&sock, base);
    assert_eq!((f[1], f[3]), (11, 0), "clear counters resets only MaxSslRate");
    let _ = std::fs::remove_file(&pem);
}

/// A handshake that resumes a session makes no key: the key rates count the others, each side
/// its own, and the reuse percentage is what is left of the connection rate
/// (`ssl_sock_update_counters`, `stats_fill_info`).
#[test]
fn key_rates_and_session_reuse() {
    let (pem, der) = cert("keys");
    let (front, back) = (common::reserve_addr(), common::reserve_addr());
    let cfg = http_cfg(
        "  nbthread 1\n",
        &format!(
            "frontend fe\n  bind {front} ssl crt {pem}\n  http-request return status 200 content-type text/plain string ok unless {{ path /s }}\n  default_backend be\n\
             backend be\n  server s {back} ssl verify none no-ssl-reuse\n\
             frontend up\n  bind {back} ssl crt {pem}\n  http-request return status 200 content-type text/plain string ok\n",
            pem = pem.display()
        ),
    );
    let (_alcyon, sock) = start("keys", &cfg, &[front, back]);
    let keys = |k: [&str; 5]| {
        let i = info(&sock);
        k.map(|k| num(&i, k))
    };
    let names = ["SslFrontendKeyRate", "SslFrontendMaxKeyRate", "SslFrontendSessionReuse_pct", "SslBackendKeyRate", "SslBackendMaxKeyRate"];
    assert_eq!(keys(names), [0; 5], "at start");

    let client = client_config(&der);
    for _ in 0..20 {
        let mut t = tls_connect_with(front, Arc::clone(&client));
        assert!(tls_request(&mut t, true).starts_with("HTTP/1.1 200"));
    }
    let i = info(&sock);
    assert_eq!((num(&i, "SslFrontendMaxKeyRate"), num(&i, "SslBackendMaxKeyRate")), (1, 0), "one full handshake, 19 resumed");
    assert_eq!(i["SslFrontendSessionReuse_pct"], "95");

    cli(&sock, "clear counters");
    assert_eq!(num(&info(&sock), "SslFrontendMaxKeyRate"), 0, "clear counters");
    let mut t = tls_connect_with(front, client);
    t.write_all(b"GET /s HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").unwrap();
    let mut out = Vec::new();
    let _ = t.read_to_end(&mut out);
    assert!(out.starts_with(b"HTTP/1.1 200"));
    let i = info(&sock);
    assert_eq!((num(&i, "SslBackendMaxKeyRate"), num(&i, "SslBackendKeyRate") <= 1), (1, true), "the server connection");
    let _ = std::fs::remove_file(&pem);
}

/// Waits up to 3 s for `CurrSslConns` and `CumSslConns` to read `want`; the last reading of
/// those two and `MaxSslRate` (`SslRate` is left out: it decays while this waits).
fn settle(sock: &str, base: u64, want: [u64; 2]) -> [u64; 3] {
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        let f = four(sock, base);
        if [f[0], f[1]] == want || Instant::now() >= deadline {
            return [f[0], f[1], f[3]];
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// `HAProxy` counts a TLS connection in `CumSslConns` when its TLS layer is set up
/// (`ssl_sock_init`), not when the handshake completes: a client that speaks plaintext to a
/// TLS port, or connects and closes, is one (3.5-dev8: 1 then 2).
#[test]
fn cum_ssl_conns_counts_failed_handshakes() {
    let (pem, _der) = cert("fail");
    let b = common::reserve_addr();
    let cfg = http_cfg(
        "",
        &format!("frontend fe\n  bind {b} ssl crt {}\n  http-request return status 200 content-type text/plain string ok\n", pem.display()),
    );
    let (_alcyon, sock) = start("sslfail", &cfg, &[b]);
    let base = cum_at_start(&sock);
    assert_eq!(four(&sock, base), [0, 0, 0, 0], "at start");
    let _ = get(b, GET);
    assert_eq!(settle(&sock, base, [0, 1]), [0, 1, 1], "after a plaintext request to the TLS port");
    drop(TcpStream::connect(b).expect("connect"));
    assert_eq!(settle(&sock, base, [0, 2]), [0, 2, 2], "after a connect and close");
    let _ = std::fs::remove_file(&pem);
}

/// A TLS connection to a server is an SSL connection too (`ssl_sock_init` on the server
/// side): one request from a plaintext frontend to a `server ... ssl` that is a TLS frontend
/// of the same process counts two in `CumSslConns` and one in `MaxSslRate` (3.5-dev8: 0 2 1 1).
#[test]
fn backend_tls_connections_are_ssl_conns() {
    let (pem, _der) = cert("be");
    let (a, inner) = (common::reserve_addr(), common::reserve_addr());
    let cfg = http_cfg(
        "",
        &format!(
            "frontend fe\n  bind {a}\n  default_backend be\n\
             backend be\n  http-reuse never\n  server s {inner} ssl verify none\n\
             frontend inner\n  bind {inner} ssl crt {}\n  http-request return status 200 content-type text/plain string ok\n",
            pem.display()
        ),
    );
    let (_alcyon, sock) = start("sslbe", &cfg, &[a, inner]);
    let base = cum_at_start(&sock);
    assert_eq!(four(&sock, base), [0, 0, 0, 0], "at start");
    assert!(get(a, GET).starts_with(b"HTTP/1.1 200"));
    assert_eq!(settle(&sock, base, [0, 2]), [0, 2, 1], "after one request through a TLS server");
    let _ = std::fs::remove_file(&pem);
}
