// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
//! `timeout client-hs`: the timeout of a connection's *handshake* - the wait for
//! the PROXY header on an `accept-proxy` bind, and the TLS handshake on an `ssl`
//! bind. When it is not set, the handshake runs under `timeout client`; once it
//! is over, `timeout client` applies as usual.
//!
//! A TLS handshake that times out logs the embryonic line
//! `f/1: Timeout during SSL handshake` (Alcyon used to log a 408 request line
//! instead). The PROXY-header case already logged `f/1: Timeout while waiting for
//! PROXY protocol header`.
//!
//! Measured on the oracle (3.5-dev11), `timeout client 3s`:
//! - `accept-proxy`, client-hs 500 ms, no PROXY line: close at 0.5 s, nothing
//!   received, `f/1: Timeout while waiting for PROXY protocol header`;
//! - `ssl`, client-hs 500 ms, no ClientHello: close at 0.5 s, nothing received,
//!   `f/1: Timeout during SSL handshake`;
//! - `ssl`, no client-hs, no ClientHello: close at 3 s, nothing received,
//!   `f/1: Timeout during SSL handshake`;
//! - `accept-proxy` / `ssl` / plain, client-hs 500 ms, handshake then nothing:
//!   close at 3 s, `HTTP/1.1 408 Request Time-out` (over TLS for the `ssl` one).
//!
//! Set `T281_ORACLE=/path/to/haproxy` to run these tests against `HAProxy`.

use crate::common;

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
use std::io::{BufRead, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};
use tempfile::NamedTempFile;

/// The tests run one at a time: under parallel load the proxy's `accept()`
/// lags the client's `connect()` by tens of milliseconds, which the close-time
/// bounds are measured in.
static SERIALIZER: Mutex<()> = Mutex::new(());
static FALLBACK: Mutex<()> = Mutex::new(());

/// Run the test body while serialized (one proxy at a time). The body's panic is
/// caught and re-raised *after* the lock is released, so one failing test does not
/// poison the serializer for the others.
fn run(body: impl FnOnce() + std::panic::UnwindSafe) {
    let g = match SERIALIZER.lock() {
        Ok(g) => g,
        Err(_) => FALLBACK.lock().unwrap(),
    };
    let result = std::panic::catch_unwind(body);
    drop(g);
    result.expect("test body panicked");
}

/// The test certificate's subject alternative name.
const NAME: &str = "www.test1.com";
const CERT: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/ssl_f_common.pem");

struct Proxy {
    child: Child,
    fe: SocketAddr,
    logs: Arc<Mutex<Vec<String>>>,
    stderr: Arc<Mutex<String>>,
    _cfg: NamedTempFile,
}

impl Drop for Proxy {
    fn drop(&mut self) {
        common::stop(&mut self.child);
    }
}

/// The proxy: one bind (its options given by `bind_opts`), the timeout sections
/// to add, answering the backend.
fn start(bind_opts: &str, defaults_extra: &str, fe_extra: &str, be_extra: &str) -> Proxy {
    let fe = common::reserve_addr();
    let be = common::reserve_addr();
    let mut cfg = NamedTempFile::new().expect("tmp");
    write!(
        cfg,
        "global\n  thread-groups 1\n\
         defaults\n  mode http\n  timeout client 3s\n  timeout server 1s\n  timeout connect 1s\n\
         {}\nfrontend f\n  bind {} {}\n  log stdout format raw local0\n  option httplog\n\
         {}\n  default_backend b\nbackend b\n{}\n  server s {}\n",
        if defaults_extra.is_empty() { String::new() } else { format!("  {}\n", defaults_extra) },
        fe,
        if bind_opts.is_empty() { String::new() } else { format!(" {}", bind_opts) },
        if fe_extra.is_empty() { String::new() } else { format!("  {}\n", fe_extra) },
        if be_extra.is_empty() { String::new() } else { format!("  {}\n", be_extra) },
        be
    )
    .expect("write");
    let bin = std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string());
    let mut child = Command::new(bin)
        .arg("-f")
        .arg(cfg.path())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn");
    let out = child.stdout.take().expect("stdout");
    let err = child.stderr.take().expect("stderr");
    let logs: Arc<Mutex<Vec<String>>> = Arc::default();
    let stderr: Arc<Mutex<String>> = Arc::default();
    {
        let sink = Arc::clone(&logs);
        thread::spawn(move || {
            let mut r = std::io::BufReader::new(out);
            let mut line = String::new();
            while r.read_line(&mut line).map_or(0, |n| n) > 0 {
                sink.lock().unwrap().push(std::mem::take(&mut line));
            }
        });
    }
    {
        let sink = Arc::clone(&stderr);
        thread::spawn(move || {
            let mut r = std::io::BufReader::new(err);
            let mut chunk = vec![0u8; 65536];
            loop {
                match r.read(&mut chunk) {
                    Ok(0) => break,
                    Ok(n) => {
                        sink.lock().unwrap().push_str(&String::from_utf8_lossy(&chunk[..n]));
                    }
                    Err(_) => break,
                }
            }
        });
    }
    assert!(common::wait_listening(fe), "proxy never listened: {}", &*stderr.lock().unwrap());
    // Let the proxy settle after its listeners are up.
    thread::sleep(Duration::from_millis(150));
    Proxy { child, fe, logs, stderr, _cfg: cfg }
}

/// Build the config for the load checks (no process is started).
fn config_for(bind_opts: &str, defaults_extra: &str, fe_extra: &str, be_extra: &str) -> String {
    let fe = "127.0.0.1:18991";
    let be = "127.0.0.1:18992";
    format!(
        "global\n  thread-groups 1\n\
         defaults\n  mode http\n  timeout client 3s\n  timeout server 1s\n  timeout connect 1s\n\
         {}\nfrontend f\n  bind {} {}\n  log 127.0.0.1:18993 local0\n  option httplog\n\
         {}\n  default_backend b\nbackend b\n{}\n  server s {}\n",
        if defaults_extra.is_empty() { String::new() } else { format!("  {}\n", defaults_extra) },
        fe,
        if bind_opts.is_empty() { String::new() } else { format!(" {}", bind_opts) },
        if fe_extra.is_empty() { String::new() } else { format!("  {}\n", fe_extra) },
        if be_extra.is_empty() { String::new() } else { format!("  {}\n", be_extra) },
        be
    )
}

/// Run `bin -c -f <cfg>` and return the combined stdout+stderr.
fn load_output(bind_opts: &str, defaults_extra: &str, fe_extra: &str, be_extra: &str) -> (i32, String) {
    let bin = std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string());
    let cfg = config_for(bind_opts, defaults_extra, fe_extra, be_extra);
    let mut tf = NamedTempFile::new().expect("tmp");
    tf.write_all(cfg.as_bytes()).expect("write");
    let out = Command::new(bin).arg("-c").arg("-f").arg(tf.path()).output().expect("alcyon -c");
    let mut combined = String::from_utf8_lossy(&out.stdout).into_owned();
    combined.push_str(&String::from_utf8_lossy(&out.stderr));
    (out.status.code().unwrap_or(-1), combined)
}

/// How long the proxy kept a connection. Its timer started between the two instants these count
/// from: under load it accepts, or reads, later than the client connects or writes (357 ms were
/// seen), and that is no part of the timeout.
struct Held {
    since_connect: Duration,
    since_taken: Duration,
}

/// Connect, send `send` (if any), then read until the proxy closes; return the
/// elapsed time and the bytes received.
fn read_until_close(addr: SocketAddr, send: &[u8]) -> (Held, Vec<u8>) {
    let start = Instant::now();
    let mut c = TcpStream::connect(addr).expect("connect");
    c.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    if !send.is_empty() {
        c.write_all(send).expect("write");
    }
    assert!(common::wait_taken(&c), "the proxy never took the connection");
    let taken = Instant::now();
    let mut received = Vec::new();
    let mut buf = [0u8; 65536];
    loop {
        match c.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => received.extend_from_slice(&buf[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => thread::sleep(Duration::from_millis(10)),
            Err(e) if e.kind() == std::io::ErrorKind::TimedOut => break,
            Err(e) => panic!("read: {e:?}"),
        }
    }
    (Held { since_connect: start.elapsed(), since_taken: taken.elapsed() }, received)
}

/// The test certificate as a root store.
fn roots() -> RootCertStore {
    let pem = std::fs::read(CERT).expect("cert");
    let s = String::from_utf8_lossy(&pem).into_owned();
    let mut roots = RootCertStore::empty();
    for blk in s.split("-----BEGIN CERTIFICATE-----").skip(1) {
        let end = blk.split("-----END CERTIFICATE-----").next().unwrap_or("");
        let one = format!("-----BEGIN CERTIFICATE-----{end}-----END CERTIFICATE-----\n");
        if let Ok(der) = CertificateDer::from_pem_slice(one.as_bytes()) {
            roots.add(der);
        }
    }
    roots
}

/// A TLS client: connects, does the handshake, then sends nothing and reads until
/// the proxy closes; return the elapsed time and the (decrypted) bytes received.
fn tls_handshake_then_wait(addr: SocketAddr) -> (Held, Vec<u8>) {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let mut conf = ClientConfig::builder().with_root_certificates(roots()).with_no_client_auth();
    conf.alpn_protocols = vec![b"http/1.1".to_vec()];
    let conn = ClientConnection::new(Arc::new(conf), ServerName::try_from(NAME).expect("name")).expect("client");
    let start = Instant::now();
    let sock = TcpStream::connect(addr).expect("connect");
    sock.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let mut s = StreamOwned::new(conn, sock);
    while s.conn.is_handshaking() {
        s.conn.complete_io(&mut s.sock).expect("handshake");
    }
    assert!(common::wait_taken(&s.sock), "the proxy never read the end of the handshake");
    let taken = Instant::now();
    let mut received = Vec::new();
    let mut buf = [0u8; 65536];
    loop {
        match s.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => received.extend_from_slice(&buf[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => thread::sleep(Duration::from_millis(10)),
            Err(e) if e.kind() == std::io::ErrorKind::TimedOut => break,
            Err(e) => panic!("read: {e:?}"),
        }
    }
    (Held { since_connect: start.elapsed(), since_taken: taken.elapsed() }, received)
}

/// Poll until a log line containing `needle` appears, or time out.
fn wait_for_log(p: &Proxy, needle: &str) -> Option<String> {
    let start = Instant::now();
    loop {
        if let Some(line) = p.logs.lock().unwrap().iter().find(|l| l.contains(needle)).cloned() {
            return Some(line);
        }
        assert!(
            start.elapsed() < Duration::from_secs(5),
            "no log line containing '{needle}': logs {:?} stderr: {}",
            &*p.logs.lock().unwrap(),
            &*p.stderr.lock().unwrap()
        );
        thread::sleep(Duration::from_millis(20));
    }
}

/// Assert the close time is `want_ms` ± `tol_ms`.
fn assert_close(what: &str, held: Held, want_ms: u64, tol_ms: u64) {
    let (longest, shortest) = (held.since_connect.as_millis() as u64, held.since_taken.as_millis() as u64);
    assert!(
        longest >= want_ms - tol_ms && shortest <= want_ms + tol_ms,
        "{what}: closed {longest} ms after the connect, {shortest} ms after the proxy took it, not {want_ms}±{tol_ms} ms"
    );
}

/// --- load checks (L1-L6) ---

#[test]
fn load_frontend() {
    let (code, out) = load_output("accept-proxy", "", "timeout client-hs 500ms", "");
    assert_eq!(code, 0, "L1: expected to load, got: {out}");
    assert!(!out.contains("parsing"), "L1: unexpected parse output: {out}");
}

#[test]
fn load_defaults() {
    let (code, out) = load_output("", "timeout client-hs 500ms", "", "");
    assert_eq!(code, 0, "L2: expected to load, got: {out}");
    assert!(!out.contains("parsing"), "L2: unexpected parse output: {out}");
}

#[test]
fn load_backend() {
    let (code, out) = load_output("", "", "", "timeout client-hs 500ms");
    assert_eq!(code, 0, "L3: expected to load, got: {out}");
    assert!(
        out.contains("'timeout client-hs' will be ignored because backend 'b' has no frontend capability"),
        "L3: missing backend warning: {out}"
    );
}

#[test]
fn load_missing_value() {
    let (_, out) = load_output("", "", "timeout client-hs", "");
    assert!(
        out.contains("'timeout client-hs' expects an integer value (in milliseconds)"),
        "L4: missing expected-value error: {out}"
    );
}

#[test]
fn load_bad_value() {
    let (_, out) = load_output("", "", "timeout client-hs foo", "");
    assert!(
        out.contains("unexpected character 'f' in 'timeout client-hs'"),
        "L5: missing bad-value error: {out}"
    );
}

#[test]
fn load_extra_arg() {
    let (_, out) = load_output("", "", "timeout client-hs 500ms 2", "");
    assert!(
        out.contains("'timeout client-hs' : unexpected extra argument '2' after value '500ms'.") ,
        "L6: missing extra-arg error: {out}"
    );
}

/// --- runtime checks (R1-R7) ---

#[test]
fn runtime_accept_proxy_no_header() {
    // R1: accept-proxy, client-hs 500 ms in the frontend, the client sends nothing.
    run(|| {
        let p = start("accept-proxy", "", "timeout client-hs 500ms", "");
        let (elapsed, received) = read_until_close(p.fe, b"");
        assert_close("R1", elapsed, 500, 250);
        assert!(received.is_empty(), "R1: expected nothing received, got {:?}", received);
        let line = wait_for_log(&p, "Timeout while waiting for PROXY protocol header").expect("R1: no PROXY timeout log line");
        assert!(line.trim().ends_with("Timeout while waiting for PROXY protocol header"), "R1: bad log line: {line}");
    });
}

#[test]
fn runtime_accept_proxy_no_header_defaults() {
    // R2: accept-proxy, client-hs 500 ms in defaults, the client sends nothing.
    run(|| {
        let p = start("accept-proxy", "timeout client-hs 500ms", "", "");
        let (elapsed, received) = read_until_close(p.fe, b"");
        assert_close("R2", elapsed, 500, 250);
        assert!(received.is_empty(), "R2: expected nothing received, got {:?}", received);
        let line = wait_for_log(&p, "Timeout while waiting for PROXY protocol header").expect("R2: no PROXY timeout log line");
        assert!(line.trim().ends_with("Timeout while waiting for PROXY protocol header"), "R2: bad log line: {line}");
    });
}

#[test]
fn runtime_accept_proxy_then_timeout() {
    // R3: accept-proxy, client-hs 500 ms, the PROXY line is sent (handshake over),
    // then nothing: `timeout client` (3 s) applies, not client-hs.
    run(|| {
        let p = start("accept-proxy", "", "timeout client-hs 500ms", "");
        let (elapsed, received) = read_until_close(p.fe, b"PROXY TCP4 1.2.3.4 5.6.7.8 1 2\r\n");
        assert_close("R3", elapsed, 3000, 250);
        assert!(
            received.starts_with(b"HTTP/1.1 408 Request Time-out"),
            "R3: expected 408, got {:?}",
            String::from_utf8_lossy(&received)
        );
        wait_for_log(&p, "408").expect("R3: no 408 request log line");
    });
}

#[test]
fn runtime_tls_no_handshake() {
    // R4: ssl, client-hs 500 ms, the client sends nothing.
    run(|| {
        let p = start(&format!("ssl crt {CERT}"), "", "timeout client-hs 500ms", "");
        let (elapsed, received) = read_until_close(p.fe, b"");
        assert_close("R4", elapsed, 500, 250);
        assert!(received.is_empty(), "R4: expected nothing received, got {:?}", received);
        let line = wait_for_log(&p, "Timeout during SSL handshake").expect("R4: no SSL timeout log line");
        assert!(line.trim().ends_with("Timeout during SSL handshake"), "R4: bad log line: {line}");
    });
}

#[test]
fn runtime_tls_no_handshake_no_client_hs() {
    // R5: ssl, no client-hs, the client sends nothing: the handshake runs under
    // `timeout client` (3 s), and still logs the embryonic line.
    run(|| {
        let p = start(&format!("ssl crt {CERT}"), "", "", "");
        let (elapsed, received) = read_until_close(p.fe, b"");
        assert_close("R5", elapsed, 3000, 250);
        assert!(received.is_empty(), "R5: expected nothing received, got {:?}", received);
        let line = wait_for_log(&p, "Timeout during SSL handshake").expect("R5: no SSL timeout log line");
        assert!(line.trim().ends_with("Timeout during SSL handshake"), "R5: bad log line: {line}");
    });
}

#[test]
fn runtime_tls_handshake_then_timeout() {
    // R6: ssl, client-hs 500 ms, a full TLS handshake then nothing: the handshake
    // completes under client-hs, then `timeout client` (3 s) applies.
    run(|| {
        let p = start(&format!("ssl crt {CERT}"), "", "timeout client-hs 500ms", "");
        let (elapsed, received) = tls_handshake_then_wait(p.fe);
        assert_close("R6", elapsed, 3000, 250);
        assert!(
            received.starts_with(b"HTTP/1.1 408 Request Time-out"),
            "R6: expected 408 over TLS, got {:?}",
            String::from_utf8_lossy(&received)
        );
        wait_for_log(&p, "408").expect("R6: no 408 request log line");
    });
}

#[test]
fn runtime_plain_no_handshake() {
    // R7: plain bind, client-hs 500 ms, the client sends nothing: no handshake, so
    // `timeout client` (3 s) applies from the start.
    run(|| {
        let p = start("", "", "timeout client-hs 500ms", "");
        let (elapsed, received) = read_until_close(p.fe, b"");
        assert_close("R7", elapsed, 3000, 250);
        assert!(
            received.starts_with(b"HTTP/1.1 408 Request Time-out"),
            "R7: expected 408, got {:?}",
            String::from_utf8_lossy(&received)
        );
        wait_for_log(&p, "408").expect("R7: no 408 request log line");
    });
}
