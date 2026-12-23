// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! `tune.ssl.keylog` and the seven TLS 1.3 key-schedule fetches of the front connection (C0366):
//! `ssl_fc_client_traffic_secret_0`, `ssl_fc_server_traffic_secret_0`,
//! `ssl_fc_client_handshake_traffic_secret`, `ssl_fc_server_handshake_traffic_secret`,
//! `ssl_fc_exporter_secret`, `ssl_fc_client_early_traffic_secret`, `ssl_fc_early_exporter_secret`.
//!
//! Measured on `HAProxy` 3.6-dev1-c28e778eb on 2026-12-23, against `openssl s_client -keylogfile`:
//!
//! | `tune.ssl.keylog` | connection | the five handshake/traffic/exporter secrets | the two early ones |
//! |---|---|---|---|
//! | `on` | TLS 1.3, full or resumed | lower-case hex, equal to the client's key log | no sample (no 0-RTT) |
//! | `on` | TLS 1.2 | no sample | no sample |
//! | `on` | plaintext | no sample | no sample |
//! | `off` or unset | any | no sample | no sample |
//!
//! All seven load whether the key log is on or off. The keyword takes `on` or `off`; anything
//! else, nothing, or a second argument is refused.
//!
//! The assertions compare the secrets and report lengths: no secret is printed.
//! Set `T281_ORACLE=/path/to/haproxy` to run these tests against the `HAProxy` oracle.

use crate::common;

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tempfile::NamedTempFile;

use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, ClientConnection, KeyLog, RootCertStore, Stream};

/// The fetch (without `ssl_fc_`) and its label in the key log.
const LOGGED: [(&str, &str); 5] = [
    ("client_handshake_traffic_secret", "CLIENT_HANDSHAKE_TRAFFIC_SECRET"),
    ("server_handshake_traffic_secret", "SERVER_HANDSHAKE_TRAFFIC_SECRET"),
    ("client_traffic_secret_0", "CLIENT_TRAFFIC_SECRET_0"),
    ("server_traffic_secret_0", "SERVER_TRAFFIC_SECRET_0"),
    ("exporter_secret", "EXPORTER_SECRET"),
];
const EARLY: [&str; 2] = ["client_early_traffic_secret", "early_exporter_secret"];

pub(crate) fn bin() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

fn cert() -> (NamedTempFile, CertificateDer<'static>) {
    let key = rcgen::KeyPair::generate().unwrap();
    let c = rcgen::CertificateParams::new(vec!["localhost".to_string()]).unwrap().self_signed(&key).unwrap();
    let mut f = NamedTempFile::new().unwrap();
    f.write_all(format!("{}{}", c.pem(), key.serialize_pem()).as_bytes()).unwrap();
    (f, CertificateDer::from(c.der().to_vec()))
}

pub(crate) struct Proc {
    child: Child,
    _files: [NamedTempFile; 2],
    tls: SocketAddr,
    pub(crate) plain: SocketAddr,
    cert: CertificateDer<'static>,
}

impl Drop for Proc {
    fn drop(&mut self) {
        common::stop(&mut self.child);
    }
}

/// A one-thread proxy whose answer has one header per fetch that gave a sample.
fn start(global: &str) -> Proc {
    let hdrs: String =
        LOGGED.iter().map(|l| l.0).chain(EARLY).map(|f| format!(" hdr x-{f} \"%[ssl_fc_{f}]\"")).collect();
    start_with(global, "", &hdrs)
}

/// A one-thread proxy with these lines in its frontend, answering 200 with these headers.
pub(crate) fn start_with(global: &str, frontend: &str, hdrs: &str) -> Proc {
    let (pem, der) = cert();
    let (tls, plain) = (common::reserve_addr(), common::reserve_addr());
    let mut f = NamedTempFile::new().unwrap();
    write!(
        f,
        "global\n  nbthread 1\n{global}defaults\n  mode http\n  timeout connect 5s\n  timeout client 5s\n  timeout server 5s\n\
         frontend fe\n  bind {tls} ssl crt {}\n  bind {plain}\n{frontend}  http-request return status 200 content-type text/plain{hdrs} string ok\n",
        pem.path().display()
    )
    .unwrap();
    let child =
        Command::new(bin()).arg("-f").arg(f.path()).stdout(Stdio::null()).stderr(Stdio::null()).spawn().expect("spawn proxy");
    let p = Proc { child, _files: [f, pem], tls, plain, cert: der };
    assert!(common::wait_listening(tls) && common::wait_listening(plain), "the proxy never listened");
    p
}

/// The client's own key log, its random under `random`.
#[derive(Debug, Default)]
pub(crate) struct Log(pub(crate) Mutex<HashMap<String, String>>);

impl KeyLog for Log {
    fn log(&self, label: &str, client_random: &[u8], secret: &[u8]) {
        let hex = |b: &[u8]| b.iter().map(|b| format!("{b:02x}")).collect();
        self.0.lock().unwrap().extend([(label.to_string(), hex(secret)), ("random".to_string(), hex(client_random))]);
    }
}

pub(crate) struct Client {
    pub(crate) conn: ClientConnection,
    tcp: TcpStream,
    pub(crate) log: Arc<Log>,
}

pub(crate) fn client(p: &Proc, version: &'static rustls::SupportedProtocolVersion) -> Client {
    connect(p, &client_config(p, version))
}

pub(crate) fn client_config(p: &Proc, version: &'static rustls::SupportedProtocolVersion) -> ClientConfig {
    let mut roots = RootCertStore::empty();
    roots.add(p.cert.clone()).unwrap();
    ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_protocol_versions(&[version])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth()
}

/// A connection with a key log of its own; those of one `cfg` resume each other's sessions.
pub(crate) fn connect(p: &Proc, cfg: &ClientConfig) -> Client {
    let mut cfg = cfg.clone();
    let log = Arc::new(Log::default());
    cfg.key_log = log.clone();
    let conn = ClientConnection::new(Arc::new(cfg), ServerName::try_from("localhost").unwrap()).unwrap();
    let tcp = TcpStream::connect(p.tls).unwrap();
    tcp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    Client { conn, tcp, log }
}

pub(crate) const GET: &[u8] = b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";

pub(crate) fn read_all(mut r: impl Read) -> String {
    let (mut out, mut buf) = (Vec::new(), [0u8; 4096]);
    while let Ok(n) = r.read(&mut buf) {
        if n == 0 {
            break;
        }
        out.extend_from_slice(&buf[..n]);
    }
    let out = String::from_utf8(out).unwrap();
    assert!(out.starts_with("HTTP/1.1 200"), "no 200 ({} bytes)", out.len());
    out
}

impl Client {
    pub(crate) fn get(&mut self) -> String {
        let mut tls = Stream::new(&mut self.conn, &mut self.tcp);
        tls.write_all(GET).unwrap();
        read_all(tls)
    }
}

pub(crate) fn header(resp: &str, fetch: &str) -> Option<String> {
    let name = format!("x-{fetch}");
    resp.split("\r\n").find_map(|l| {
        let (k, v) = l.split_once(':')?;
        k.eq_ignore_ascii_case(&name).then(|| v.trim().to_string())
    })
}

#[track_caller]
fn no_sample(resp: &str, fetches: impl Iterator<Item = &'static str>) {
    for f in fetches {
        let n = header(resp, f).map(|v| v.len());
        assert_eq!(n, None, "ssl_fc_{f} gave a sample of that many bytes");
    }
}

#[track_caller]
fn same_as_the_clients(resp: &str, log: &Log) {
    let log = log.0.lock().unwrap();
    for (f, label) in LOGGED {
        let (got, want) = (header(resp, f).unwrap_or_default(), &log[label]);
        assert!(got == *want, "ssl_fc_{f}: {} bytes, not the client's {label} ({} bytes)", got.len(), want.len());
    }
}

fn all() -> impl Iterator<Item = &'static str> {
    LOGGED.iter().map(|l| l.0).chain(EARLY)
}

#[test]
fn tls13_gives_the_secrets_of_the_clients_key_log() {
    let p = start("  tune.ssl.keylog on\n");
    let mut c = client(&p, &rustls::version::TLS13);
    let r = c.get();
    same_as_the_clients(&r, &c.log);
    no_sample(&r, EARLY.into_iter());
}

/// One thread runs both handshakes, the second inside the first: each keeps its own secrets.
#[test]
fn interleaved_handshakes_keep_their_own_secrets() {
    let p = start("  tune.ssl.keylog on\n");
    let mut a = client(&p, &rustls::version::TLS13);
    a.conn.write_tls(&mut a.tcp).unwrap();
    a.conn.read_tls(&mut a.tcp).unwrap();
    let mut b = client(&p, &rustls::version::TLS13);
    let rb = b.get();
    a.conn.process_new_packets().unwrap();
    let ra = a.get();
    same_as_the_clients(&rb, &b.log);
    same_as_the_clients(&ra, &a.log);
}

#[test]
fn tls12_and_plaintext_give_no_sample() {
    let p = start("  tune.ssl.keylog on\n");
    no_sample(&client(&p, &rustls::version::TLS12).get(), all());
    let mut tcp = TcpStream::connect(p.plain).unwrap();
    tcp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    tcp.write_all(GET).unwrap();
    no_sample(&read_all(tcp), all());
}

/// The secrets stay closed by default, and the last `tune.ssl.keylog` wins.
#[test]
fn without_the_key_log_there_is_no_sample() {
    for global in ["", "  tune.ssl.keylog off\n", "  tune.ssl.keylog on\n  tune.ssl.keylog off\n"] {
        let p = start(global);
        no_sample(&client(&p, &rustls::version::TLS13).get(), all());
    }
}

pub(crate) fn check(cfg: &str) -> (Option<i32>, String) {
    let mut f = NamedTempFile::new().unwrap();
    f.write_all(cfg.as_bytes()).unwrap();
    let out = Command::new(bin()).arg("-c").arg("-f").arg(f.path()).output().unwrap();
    (out.status.code(), format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr)))
}

#[test]
fn the_keyword_takes_on_or_off() {
    let cfg = |args: &str| {
        format!("global\n  tune.ssl.keylog{args}\ndefaults\n  mode http\n  timeout client 1s\n  timeout connect 1s\n  timeout server 1s\nfrontend f\n  bind 127.0.0.1:1\n")
    };
    for args in [" on", " off"] {
        let (rc, out) = check(&cfg(args));
        assert_eq!(rc, Some(0), "{args}: {out}");
    }
    for (args, msg) in [
        ("", "'tune.ssl.keylog' expects either 'on' or 'off' but got ''."),
        (" yes", "'tune.ssl.keylog' expects either 'on' or 'off' but got 'yes'."),
        (" on x", "'tune.ssl.keylog' cannot handle unexpected argument 'x'."),
    ] {
        let (rc, out) = check(&cfg(args));
        assert_eq!(rc, Some(1), "{args}: {out}");
        assert!(out.contains(msg), "{args}: {out}");
    }
}
