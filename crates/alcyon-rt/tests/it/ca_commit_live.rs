// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! T655 C2: `new/set/add/commit/abort/del ssl ca-file` and `new/set/commit/abort/del ssl
//! crl-file`: the handshakes after a commit verify with the new certificates and lists, those of
//! clients and those of servers.
//!
//! Measured on HAProxy 3.6-dev1; run with `T281_ORACLE=/path/to/haproxy` to check against it.
//! What only Alcyon does is behind `on_haproxy()`.

use crate::cert_commit_live::{on_haproxy, Any, Proxy, OK};
use crate::common;

use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, KeyPair, KeyUsagePurpose, SerialNumber};
use rustls::pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer, ServerName};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// A certificate authority.
struct Ca {
    cert: rcgen::Certificate,
    key: KeyPair,
    pem: String,
}

/// A certificate one issued, and its key.
struct Leaf {
    pem: String,
    key: String,
}

impl Ca {
    fn new(cn: &str) -> Self {
        let mut p = CertificateParams::new(Vec::new()).expect("params");
        p.distinguished_name = rcgen::DistinguishedName::new();
        p.distinguished_name.push(DnType::CommonName, cn);
        p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        p.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let key = KeyPair::generate().expect("key");
        let cert = p.self_signed(&key).expect("CA");
        Self { pem: cert.pem(), cert, key }
    }

    fn issue(&self, cn: &str, serial: u64) -> Leaf {
        let mut p = CertificateParams::new(vec![cn.to_string()]).expect("params");
        p.distinguished_name = rcgen::DistinguishedName::new();
        p.distinguished_name.push(DnType::CommonName, cn);
        p.serial_number = Some(SerialNumber::from(serial));
        let key = KeyPair::generate().expect("key");
        Leaf { pem: p.signed_by(&key, &self.cert, &self.key).expect("leaf").pem(), key: key.serialize_pem() }
    }

    /// Its list of revoked certificates.
    fn crl(&self, serials: &[u64]) -> String {
        let revoked = |s: &u64| rcgen::RevokedCertParams { serial_number: SerialNumber::from(*s), revocation_time: rcgen::date_time_ymd(2026, 1, 1), reason_code: None, invalidity_date: None };
        rcgen::CertificateRevocationListParams {
            this_update: rcgen::date_time_ymd(2026, 1, 1),
            next_update: rcgen::date_time_ymd(2090, 1, 1),
            crl_number: SerialNumber::from(1),
            issuing_distribution_point: None,
            revoked_certs: serials.iter().map(revoked).collect(),
            key_identifier_method: rcgen::KeyIdMethod::Sha256,
        }
        .signed_by(&self.cert, &self.key)
        .expect("CRL")
        .pem()
        .expect("PEM")
    }
}

impl Leaf {
    fn full(&self) -> String {
        format!("{}{}", self.pem, self.key)
    }
}

/// A client: it keeps its sessions from one connection to the next.
struct Client(Arc<rustls::ClientConfig>);

impl Client {
    fn new(cert: Option<&Leaf>, version: &'static rustls::SupportedProtocolVersion) -> Self {
        let b = rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_protocol_versions(&[version])
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(Any));
        Self(Arc::new(match cert {
            Some(l) => {
                let chain = vec![CertificateDer::from_pem_slice(l.pem.as_bytes()).unwrap()];
                b.with_client_auth_cert(chain, PrivateKeyDer::from_pem_slice(l.key.as_bytes()).unwrap()).unwrap()
            }
            None => b.with_no_client_auth(),
        }))
    }

    /// One request on a new connection: whether it resumed a session; `None`: refused.
    fn get(&self, addr: SocketAddr) -> Option<bool> {
        self.answer(addr).map(|(resumed, _)| resumed)
    }

    /// The same, and the answer.
    fn answer(&self, addr: SocketAddr) -> Option<(bool, String)> {
        let conn = rustls::ClientConnection::new(Arc::clone(&self.0), ServerName::try_from("srv.test").unwrap()).unwrap();
        let tcp = TcpStream::connect(addr).expect("connect");
        tcp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut tls = rustls::StreamOwned::new(conn, tcp);
        tls.write_all(b"GET / HTTP/1.1\r\nHost: srv.test\r\nConnection: close\r\n\r\n").ok()?;
        let mut answer = Vec::new();
        let _ = tls.read_to_end(&mut answer);
        assert!(answer.is_empty() || answer.starts_with(b"HTTP/1.1 200"), "{}", String::from_utf8_lossy(&answer));
        let resumed = tls.conn.handshake_kind() == Some(rustls::HandshakeKind::Resumed);
        (!answer.is_empty()).then(|| (resumed, String::from_utf8_lossy(&answer).into_owned()))
    }
}

/// Whether a new client with `cert` is served.
fn accepts(addr: SocketAddr, cert: &Leaf) -> bool {
    Client::new(Some(cert), &rustls::version::TLS13).get(addr).is_some()
}

/// The status a request without TLS gets.
fn status(addr: SocketAddr) -> String {
    let mut s = TcpStream::connect(addr).expect("connect");
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    s.write_all(b"GET / HTTP/1.1\r\nHost: srv.test\r\nConnection: close\r\n\r\n").unwrap();
    let mut out = String::new();
    let _ = s.read_to_string(&mut out);
    out.get(9..12).unwrap_or_default().to_string()
}

fn payload(p: &Proxy, cmd: &str, pem: &str) -> String {
    p.cli(&format!("{cmd} <<\n{}\n", pem.trim_end()))
}

/// `verb` and a commit, which must work and reach `dots` places.
fn change(p: &Proxy, verb: &str, kind: &str, file: &str, pem: &str, dots: usize) {
    let what = if kind == "ca-file" { "CA" } else { "CRL" };
    assert_eq!(payload(p, &format!("{verb} ssl {kind} {file}"), pem), format!("transaction created for {what} {file}!\n\n"));
    assert_eq!(p.cli(&format!("commit ssl {kind} {file}")), format!("Committing {file}{}\nSuccess!\n\n", ".".repeat(dots)));
}

fn write(dir: &Path, files: &[(&str, &str)]) {
    for (name, text) in files {
        std::fs::write(dir.join(name), text).unwrap();
    }
}

/// What the tests start from: two authorities, a client and a server certificate of each.
struct Pki {
    a: Ca,
    b: Ca,
    client_a: Leaf,
    client_b: Leaf,
    srv: Leaf,
}

const CLIENT_A: u64 = 11;
const SRV: u64 = 13;

impl Pki {
    fn new() -> Self {
        let (a, b) = (Ca::new("A"), Ca::new("B"));
        Self { client_a: a.issue("client-a", CLIENT_A), client_b: b.issue("client-b", 12), srv: a.issue("srv.test", SRV), a, b }
    }
}

/// `set`, `add` and `commit` of a CA file, on binds that name it in each way they can.
#[test]
fn t655_a_committed_ca_file_verifies_the_client_certificates() {
    let pki = Pki::new();
    let dir = Proxy::dir();
    write(&dir, &[("s.pem", &pki.srv.full()), ("o.pem", &pki.a.issue("other.test", 14).full()), ("ca", &pki.a.pem), ("own", &pki.a.pem), ("none", &pki.a.pem), ("list", "{d}/o.pem\n{d}/s.pem [ca-file {d}/own verify required] srv.test\n")]);
    let list = std::fs::read_to_string(dir.join("list")).unwrap().replace("{d}", &dir.display().to_string());
    std::fs::write(dir.join("list"), list).unwrap();
    let [plain, line, second, off] = [(); 4].map(|()| common::reserve_addr());
    let p = Proxy::start(
        dir,
        "",
        &format!(
            "frontend f1\n  bind {plain} ssl crt {{d}}/s.pem ca-file {{d}}/ca verify required\n{OK}\
             frontend f2\n  bind {line} ssl crt-list {{d}}/list\n{OK}\
             frontend f3\n  bind {second} ssl crt {{d}}/s.pem ca-file {{d}}/none ca-verify-file {{d}}/ca verify required\n{OK}\
             frontend f4\n  bind {off} ssl crt {{d}}/s.pem ca-file {{d}}/none verify none\n{OK}"
        ),
        off,
    );
    let served = |at| (accepts(at, &pki.client_a), accepts(at, &pki.client_b));
    for at in [plain, line, second] {
        assert_eq!(served(at), (true, false));
    }
    assert_eq!(payload(&p, "set ssl ca-file {d}/ca", &pki.b.pem), "transaction created for CA {d}/ca!\n\n");
    assert_eq!(served(plain), (true, false), "not committed");
    assert_eq!(p.cli("commit ssl ca-file {d}/ca"), "Committing {d}/ca..\nSuccess!\n\n");
    assert_eq!(served(plain), (false, true));
    assert_eq!(served(second), (true, true), "the other file of the line stays");
    assert_eq!(served(line), (true, false), "another file");
    change(&p, "add", "ca-file", "{d}/ca", &pki.a.pem, 2);
    assert_eq!(served(plain), (true, true));
    change(&p, "set", "ca-file", "{d}/own", &pki.b.pem, 1);
    assert_eq!(served(line), (false, true));
    change(&p, "set", "ca-file", "{d}/none", &pki.b.pem, 1);
    assert_eq!(served(off), (true, true));
    // A certificate committed later leaves the authorities alone, and the reverse.
    p.renew("{d}/s.pem", &pki.a.issue("srv.test", 99).full());
    assert_eq!(served(line), (false, true));
    change(&p, "set", "ca-file", "{d}/own", &pki.a.pem, 1);
    assert_eq!(served(line), (true, false));
}

#[test]
fn t655_a_committed_crl_file_revokes_client_certificates() {
    let pki = Pki::new();
    let dir = Proxy::dir();
    write(&dir, &[("s.pem", &pki.srv.full()), ("ca", &pki.a.pem), ("crl", &pki.a.crl(&[]))]);
    let a = common::reserve_addr();
    let p = Proxy::start(dir, "", &format!("frontend f\n  bind {a} ssl crt {{d}}/s.pem ca-file {{d}}/ca crl-file {{d}}/crl verify required\n{OK}"), a);
    let other = pki.a.issue("other", 50);
    assert_eq!((accepts(a, &pki.client_a), accepts(a, &other)), (true, true));
    change(&p, "set", "crl-file", "{d}/crl", &pki.a.crl(&[CLIENT_A]), 1);
    assert_eq!((accepts(a, &pki.client_a), accepts(a, &other)), (false, true));
    change(&p, "set", "crl-file", "{d}/crl", &pki.a.crl(&[50]), 1);
    assert_eq!((accepts(a, &pki.client_a), accepts(a, &other)), (true, false));
    // A second authority without a list: its certificates are refused.
    change(&p, "add", "ca-file", "{d}/ca", &pki.b.pem, 1);
    assert!(!accepts(a, &pki.client_b));
    change(&p, "set", "crl-file", "{d}/crl", &format!("{}{}", pki.a.crl(&[]), pki.b.crl(&[])), 1);
    assert_eq!((accepts(a, &pki.client_a), accepts(a, &pki.client_b)), (true, true));
}

/// A session from before a commit does not get around it, whoever has the ticket keys. (HAProxy
/// resumes those of a certificate that a new list revokes, until they expire.)
#[test]
fn t655_a_session_does_not_outlive_what_it_was_verified_with() {
    let pki = Pki::new();
    let dir = Proxy::dir();
    // Three keys of 48 bytes, in base64.
    let keys: String = ["A", "B", "C"].map(|k| k.repeat(64) + "\n").concat();
    write(&dir, &[("s.pem", &pki.srv.full()), ("ca", &pki.a.pem), ("crl", &pki.a.crl(&[])), ("keys", &keys)]);
    let (a, k) = (common::reserve_addr(), common::reserve_addr());
    let p = Proxy::start(
        dir,
        "",
        &format!(
            "frontend f1\n  bind {a} ssl crt {{d}}/s.pem ca-file {{d}}/ca crl-file {{d}}/crl verify required\n{OK}\
             frontend f2\n  bind {k} ssl crt {{d}}/s.pem ca-file {{d}}/ca crl-file {{d}}/crl verify required tls-ticket-keys {{d}}/keys\n{OK}"
        ),
        k,
    );
    for at in [a, k] {
        for version in [&rustls::version::TLS12, &rustls::version::TLS13] {
            let c = Client::new(Some(&pki.client_a), version);
            assert_eq!((c.get(at), c.get(at)), (Some(false), Some(true)));
            change(&p, "set", "ca-file", "{d}/ca", &pki.b.pem, 2);
            assert_eq!(c.get(at), None, "{version:?}");
            change(&p, "set", "ca-file", "{d}/ca", &pki.a.pem, 2);
            let c = Client::new(Some(&pki.client_a), version);
            assert_eq!((c.get(at), c.get(at)), (Some(false), Some(true)));
            change(&p, "set", "crl-file", "{d}/crl", &pki.a.crl(&[CLIENT_A]), 2);
            assert_eq!(c.get(at), if on_haproxy() { Some(true) } else { None }, "{version:?}");
            change(&p, "set", "crl-file", "{d}/crl", &pki.a.crl(&[]), 2);
        }
    }
}

/// What `crt-ignore-err` let through is still known when the client resumes its session, and it is
/// known by the committed file.
#[test]
fn t655_a_resumed_session_keeps_its_verify_result() {
    let pki = Pki::new();
    let dir = Proxy::dir();
    write(&dir, &[("s.pem", &pki.srv.full()), ("ca", &pki.a.pem)]);
    let a = common::reserve_addr();
    let p = Proxy::start(
        dir,
        "",
        &format!(
            "frontend f\n  bind {a} ssl crt {{d}}/s.pem ca-file {{d}}/ca verify optional crt-ignore-err all ca-ignore-err all\n  \
             http-request return status 200 content-type text/plain lf-string \"verify=%[ssl_c_verify] err=%[ssl_c_err] ca=%[ssl_c_ca_err] used=%[ssl_c_used] root=%[ssl_c_r_dn].\"\n"
        ),
        a,
    );
    let seen = |c: &Client| {
        let (resumed, answer) = c.answer(a).expect("served");
        (resumed, answer.split("\r\n\r\n").nth(1).unwrap_or_default().to_string())
    };
    let (good, bad, none) = ("verify=0 err=0 ca=0 used=1", "verify=21 err=20 ca=0 used=1", "verify=0 err=0 ca=0 used=0 root=.");
    for version in [&rustls::version::TLS12, &rustls::version::TLS13] {
        for (cert, want) in [(Some(&pki.client_a), good), (Some(&pki.client_b), bad), (None, none)] {
            let c = Client::new(cert, version);
            let (first, second) = (seen(&c), seen(&c));
            println!("{version:?} {first:?} {second:?}");
            assert!(!first.0 && first.1.starts_with(want), "{first:?}");
            assert!(second.1.starts_with(want), "{second:?}");
            // HAProxy does not resume the session of a certificate that did not verify.
            assert_eq!(second.0, !(on_haproxy() && want == bad), "{version:?} {want}");
        }
    }
    change(&p, "set", "ca-file", "{d}/ca", &pki.b.pem, 1);
    let c = Client::new(Some(&pki.client_b), &rustls::version::TLS13);
    assert!(seen(&c).1.starts_with(good));
}

/// A request in early data would be judged before the verify result is known: a bind that lets
/// certificates through that do not verify takes none. (HAProxy resumes no session of those.)
#[test]
fn t655_no_early_data_where_verify_errors_are_ignored() {
    if on_haproxy() {
        return;
    }
    let pki = Pki::new();
    let dir = Proxy::dir();
    write(&dir, &[("s.pem", &pki.srv.full()), ("ca", &pki.a.pem)]);
    let [a, b, c] = [(); 3].map(|()| common::reserve_addr());
    let line = "ssl crt {d}/s.pem ca-file {d}/ca verify optional allow-0rtt";
    let _p = Proxy::start(
        dir,
        "",
        &format!("frontend f1\n  bind {a} {line}\n{OK}frontend f2\n  bind {b} {line} crt-ignore-err all\n{OK}frontend f3\n  bind {c} {line} ca-ignore-err all\n{OK}"),
        c,
    );
    for (at, taken) in [(a, true), (b, false), (c, false)] {
        let mut client = Client::new(Some(&pki.client_a), &rustls::version::TLS13);
        Arc::get_mut(&mut client.0).unwrap().enable_early_data = true;
        assert_eq!((client.get(at), client.get(at)), (Some(false), Some(true)));
        let mut next = rustls::ClientConnection::new(Arc::clone(&client.0), ServerName::try_from("srv.test").unwrap()).unwrap();
        assert_eq!(next.early_data().is_some(), taken);
    }
}

/// A TLS server (`tls`), and a frontend for each of the servers `lines`, in a backend of its own
/// (`k0`...); one more backend, `dyn`, without a server.
fn servers(pki: &Pki, files: &[(&str, &str)], lines: &[&str]) -> (Proxy, Vec<SocketAddr>, SocketAddr, SocketAddr) {
    let dir = Proxy::dir();
    write(&dir, &[("s.pem", &pki.srv.full()), ("c.pem", &pki.client_a.full())]);
    write(&dir, files);
    let (tls, dynamic) = (common::reserve_addr(), common::reserve_addr());
    let at: Vec<SocketAddr> = lines.iter().map(|_| common::reserve_addr()).collect();
    let mut body = format!("frontend tls\n  bind {tls} ssl crt {{d}}/s.pem\n{OK}frontend fd\n  bind {dynamic}\n  use_backend dyn\nbackend dyn\n  balance roundrobin\n");
    for (i, (line, at)) in lines.iter().zip(&at).enumerate() {
        body.push_str(&format!("frontend f{i}\n  bind {at}\n  default_backend k{i}\nbackend k{i}\n  server s {tls} {line}\n"));
    }
    let p = Proxy::start(dir, "", &body, tls);
    assert!(common::wait_listening(*at.last().unwrap_or(&dynamic)));
    (p, at, dynamic, tls)
}

#[test]
fn t655_a_commit_reaches_the_servers_that_name_the_file() {
    let pki = Pki::new();
    let (p, at, ..) = servers(
        &pki,
        &[("ca", &pki.a.pem), ("ca2", &pki.a.pem), ("ca3", &pki.a.pem), ("ca4", &pki.a.pem), ("crl", &pki.a.crl(&[])), ("crl2", &pki.a.crl(&[]))],
        &[
            "ssl crt {d}/c.pem ca-file {d}/ca crl-file {d}/crl verify required",
            "ssl ca-file {d}/ca2 crl-file {d}/crl2 verify required",
            "ssl crt {d}/c.pem ca-file {d}/ca3 verify none",
            "ssl verify none check check-ssl inter 50ms fastinter 50ms fall 1 rise 1",
        ],
    );
    assert_eq!(at.iter().map(|a| status(*a)).collect::<Vec<_>>(), ["200"; 4]);
    change(&p, "set", "ca-file", "{d}/ca", &pki.b.pem, 1);
    assert_eq!(status(at[0]), "503");
    change(&p, "add", "ca-file", "{d}/ca", &pki.a.pem, 1);
    assert_eq!(status(at[0]), "200");
    change(&p, "set", "crl-file", "{d}/crl", &pki.a.crl(&[SRV]), 1);
    assert_eq!(status(at[0]), "503");
    change(&p, "set", "crl-file", "{d}/crl", &pki.a.crl(&[]), 1);
    assert_eq!(status(at[0]), "200");
    // HAProxy leaves a server without a certificate of its own as it was, and counts it nowhere.
    let old = if on_haproxy() { "200" } else { "503" };
    change(&p, "set", "ca-file", "{d}/ca2", &pki.b.pem, 0);
    assert_eq!(status(at[1]), old);
    change(&p, "set", "ca-file", "{d}/ca2", &pki.a.pem, 0);
    assert_eq!(status(at[1]), "200");
    change(&p, "set", "crl-file", "{d}/crl2", &pki.a.crl(&[SRV]), 0);
    assert_eq!(status(at[1]), old);
    change(&p, "set", "ca-file", "{d}/ca3", &pki.b.pem, 0);
    assert_eq!(status(at[2]), "200", "verify none");
}

/// Until `show servers state` or `show stat` says so.
fn until(what: &str, mut done: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while !done() {
        assert!(Instant::now() < deadline, "{what}");
        std::thread::sleep(Duration::from_millis(30));
    }
}

/// The checks of a server verify with it too, those of a server that has TLS for them only too.
#[test]
fn t655_a_commit_reaches_the_health_checks() {
    let pki = Pki::new();
    let check = "check check-ssl inter 50ms fastinter 50ms downinter 50ms fall 1 rise 1 crt {d}/c.pem ca-file {d}/ca verify required";
    let (p, ..) = servers(&pki, &[("ca", &pki.a.pem)], &[&format!("ssl {check}"), check]);
    let is = |s: &str| {
        let out = p.cli("show stat");
        ["k0,s,", "k1,s,"].iter().all(|k| out.lines().any(|l| l.starts_with(k) && l.split(',').nth(17).is_some_and(|v| v.starts_with(s))))
    };
    until("up", || is("UP"));
    change(&p, "set", "ca-file", "{d}/ca", &pki.b.pem, 2);
    until("down", || is("DOWN"));
    change(&p, "set", "ca-file", "{d}/ca", &pki.a.pem, 2);
    until("up again", || is("UP"));
}

/// `add server`: only with files the process has, and commits reach it until it is gone.
#[test]
fn t655_a_dynamic_server_gets_the_committed_files() {
    let pki = Pki::new();
    let (p, _, web, tls) = servers(&pki, &[("ca", &pki.a.pem), ("unread", &pki.a.pem)], &["ssl crt {d}/c.pem ca-file {d}/ca verify required"]);
    let add = |name: &str, args: &str| {
        let out = p.cli(&format!("add server dyn/{name} {tls} ssl {args}"));
        p.cli(&format!("enable server dyn/{name}"));
        out
    };
    let del = |name: &str| p.cli(&format!("disable server dyn/{name}; wait 2s srv-removable dyn/{name}; del server dyn/{name}"));
    let (new, no) = ("New server registered.\n\n", |k: &str, f: &str| format!("'{k}' : unable to load {f}.\n\n"));
    assert_eq!(add("d", "ca-file {d}/unread verify required"), no("ca-file", "{d}/unread"));
    assert_eq!(add("d", "ca-file {d}/unread verify none"), no("ca-file", "{d}/unread"));
    assert_eq!(add("d", "crt {d}/c.pem ca-file {d}/ca crl-file {d}/unread verify required"), no("crl-file", "{d}/unread"));
    // One of the CLI's, empty at first.
    assert_eq!(p.cli("new ssl ca-file /x/ca"), "New CA file created '/x/ca'!\n\n");
    assert_eq!(add("d", "ca-file /x/ca verify required"), no("ca-file", "/x/ca"));
    change(&p, "set", "ca-file", "/x/ca", &pki.a.pem, 0);
    assert_eq!(p.cli("new ssl crl-file /x/crl"), "New CRL file created '/x/crl'!\n\n");
    assert_eq!(add("d", "ca-file /x/ca crl-file /x/crl verify required"), no("crl-file", "/x/crl"));
    change(&p, "set", "crl-file", "/x/crl", &pki.a.crl(&[]), 0);
    assert_eq!(add("d", "crt {d}/c.pem ca-file /x/ca crl-file /x/crl verify required"), new);
    assert_eq!(status(web), "200");
    change(&p, "set", "ca-file", "/x/ca", &pki.b.pem, 1);
    assert_eq!(status(web), "503");
    change(&p, "set", "ca-file", "/x/ca", &pki.a.pem, 1);
    change(&p, "set", "crl-file", "/x/crl", &pki.a.crl(&[SRV]), 1);
    assert_eq!(status(web), "503");
    change(&p, "set", "crl-file", "/x/crl", &pki.a.crl(&[]), 1);
    assert_eq!(status(web), "200");
    assert_eq!(p.cli("del ssl ca-file /x/ca"), "Can't remove the CA file: CA file '/x/ca' in use, can't be deleted!\n\n");
    assert_eq!(p.cli("del ssl crl-file /x/crl"), "Can't remove the CRL file: CRL file '/x/crl' in use, can't be deleted!\n\n");
    assert!(p.cli("show ssl ca-file /x/ca").starts_with("Filename: /x/ca\nStatus: Used\n"));
    assert!(del("d").ends_with("Server deleted.\n\n"));
    until("unused", || p.cli("show ssl ca-file /x/ca").starts_with("Filename: /x/ca\nStatus: Unused\n"));
    // One with checks lets go of it too.
    assert_eq!(add("c", "crt {d}/c.pem ca-file /x/ca verify required check"), new);
    assert!(p.cli("show ssl ca-file /x/ca").starts_with("Filename: /x/ca\nStatus: Used\n"));
    assert!(del("c").ends_with("Server deleted.\n\n"));
    until("unused", || p.cli("show ssl ca-file /x/ca").starts_with("Filename: /x/ca\nStatus: Unused\n"));
    // Without a certificate of its own a server does not keep the file, and goes on without it.
    assert_eq!(add("e", "ca-file /x/ca verify required"), new);
    assert_eq!(p.cli("del ssl ca-file /x/ca"), "CA file '/x/ca' deleted!\n\n");
    assert_eq!(status(web), "200");
    assert_eq!(add("f", "ca-file /x/ca verify required"), no("ca-file", "/x/ca"));
    if on_haproxy() {
        return;
    }
    // What it verifies with stays through a provider swap, and one of the same name reaches it.
    assert!(p.cli("set ssl crypto-provider ring-alcyon").contains("is now 'ring-alcyon'"));
    assert_eq!(status(web), "200");
    assert_eq!(p.cli("new ssl ca-file /x/ca"), "New CA file created '/x/ca'!\n\n");
    assert!(p.cli("set ssl crypto-provider ring").contains("is now 'ring'"));
    assert_eq!(status(web), "200");
    change(&p, "set", "ca-file", "/x/ca", &pki.b.pem, 0);
    assert_eq!(status(web), "503");
}

/// A line added to a `crt-list` verifies with the files the CLI made, and only with those.
#[test]
fn t655_a_crt_list_line_takes_a_file_of_the_cli() {
    let pki = Pki::new();
    let dir = Proxy::dir();
    write(&dir, &[("s.pem", &pki.srv.full()), ("o.pem", &pki.a.issue("other.test", 14).full()), ("list", &format!("{0}/o.pem\n{0}/s.pem x.test\n", dir.display()))]);
    let a = common::reserve_addr();
    let p = Proxy::start(dir, "", &format!("frontend f\n  bind {a} ssl crt-list {{d}}/list\n{OK}"), a);
    let add = |options: &str| payload(&p, "add ssl crt-list {d}/list", &format!("{{d}}/s.pem [{options}] srv.test"));
    let no = |k: &str, f: &str| format!("Can't edit the crt-list: '{k}' : unable to load {f}\n\n");
    assert_eq!(add("ca-file /x/ca verify required"), no("ca-file", "/x/ca"));
    p.cli("new ssl ca-file /x/ca");
    assert_eq!(add("ca-file /x/ca verify required"), no("ca-file", "/x/ca"), "empty");
    change(&p, "set", "ca-file", "/x/ca", &pki.a.pem, 0);
    assert_eq!(add("ca-file /x/ca ca-verify-file /x/v verify required"), no("ca-verify-file", "/x/v"));
    p.cli("new ssl crl-file /x/crl");
    assert_eq!(add("ca-file /x/ca crl-file /x/crl verify required"), no("crl-file", "/x/crl"));
    change(&p, "set", "crl-file", "/x/crl", &pki.a.crl(&[]), 0);
    assert_eq!(add("ca-file /x/ca crl-file /x/crl verify required"), "Inserting certificate '{d}/s.pem' in crt-list '{d}/list'.\nSuccess!\n\n");
    assert_eq!((accepts(a, &pki.client_a), accepts(a, &pki.client_b)), (true, false));
    change(&p, "set", "crl-file", "/x/crl", &pki.a.crl(&[CLIENT_A]), 1);
    assert!(!accepts(a, &pki.client_a));
    assert_eq!(p.cli("del ssl crl-file /x/crl"), "Can't remove the CRL file: CRL file '/x/crl' in use, can't be deleted!\n\n");
    assert_eq!(p.cli("del ssl crt-list {d}/list {d}/s.pem:3"), "Entry '{d}/s.pem' deleted in crtlist '{d}/list'!\n\n");
    assert_eq!(p.cli("del ssl crl-file /x/crl"), "CRL file '/x/crl' deleted!\n\n");
}

/// A commit and a provider swap in either order: both hold.
#[test]
fn t655_a_provider_swap_keeps_what_was_committed() {
    if on_haproxy() {
        return;
    }
    let pki = Pki::new();
    let (p, at, _, _) = servers(&pki, &[("ca", &pki.a.pem)], &["ssl ca-file {d}/ca verify required"]);
    let dir = Proxy::dir();
    write(&dir, &[("s.pem", &pki.srv.full()), ("ca", &pki.a.pem)]);
    let a = common::reserve_addr();
    let q = Proxy::start(dir, "", &format!("frontend f\n  bind {a} ssl crt {{d}}/s.pem ca-file {{d}}/ca verify required\n{OK}"), a);
    let served = || (accepts(a, &pki.client_a), accepts(a, &pki.client_b));
    for (i, provider) in ["ring-alcyon", "ring", "ring-alcyon"].into_iter().enumerate() {
        let (ca, dots) = if i % 2 == 0 { (&pki.b.pem, 1) } else { (&pki.a.pem, 1) };
        let want = (i % 2 != 0, i % 2 == 0);
        change(&p, "set", "ca-file", "{d}/ca", ca, 0);
        change(&q, "set", "ca-file", "{d}/ca", ca, dots);
        assert_eq!((status(at[0]) == "200", served()), (want.0, want), "{provider}: before");
        for x in [&p, &q] {
            assert!(x.cli(&format!("set ssl crypto-provider {provider}")).contains(&format!("is now '{provider}'")));
        }
        assert_eq!((status(at[0]) == "200", served()), (want.0, want), "{provider}: after");
    }
}

/// HAProxy takes a payload without what the binds need, and then refuses every client; here the
/// commit fails and what was there goes on.
#[test]
fn t655_a_commit_that_fails_changes_nothing() {
    if on_haproxy() {
        return;
    }
    let pki = Pki::new();
    let dir = Proxy::dir();
    write(&dir, &[("s.pem", &pki.srv.full()), ("ca", &pki.a.pem), ("crl", &pki.a.crl(&[]))]);
    let a = common::reserve_addr();
    let p = Proxy::start(dir, "", &format!("frontend f\n  bind {a} ssl crt {{d}}/s.pem ca-file {{d}}/ca crl-file {{d}}/crl verify required\n{OK}"), a);
    let v1 = std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data/client_auth/crl-v1.pem")).expect("fixture");
    for (kind, pem, why) in [
        ("ca-file", pki.a.crl(&[]), "'ca-file' : unable to load {d}/ca"),
        ("crl-file", pki.a.pem.clone(), "'crl-file' : unable to load {d}/crl"),
        ("crl-file", v1, "'crl-file' : unable to load {d}/crl ("),
    ] {
        let file = if kind == "ca-file" { "{d}/ca" } else { "{d}/crl" };
        assert!(payload(&p, &format!("set ssl {kind} {file}"), &pem).starts_with("transaction created"));
        let out = p.cli(&format!("commit ssl {kind} {file}"));
        assert!(out.starts_with(&format!("Committing {file}\n")) && out.contains(why) && out.ends_with("\nFailed!\n\n"), "{out:?}");
        assert_eq!(p.cli(&format!("abort ssl {kind} {file}")), "No ongoing transaction!\n\n");
        assert_eq!((accepts(a, &pki.client_a), accepts(a, &pki.client_b)), (true, false));
        assert!(p.cli(&format!("show ssl {kind} {file}:1")).contains("#1:\n"), "the old one is shown");
    }
    let (p, at, _, _) = servers(&pki, &[("ca", &pki.a.pem)], &["ssl ca-file {d}/ca verify required"]);
    assert!(payload(&p, "set ssl ca-file {d}/ca", &pki.a.crl(&[])).starts_with("transaction created"));
    let out = p.cli("commit ssl ca-file {d}/ca");
    assert!(out.contains("'server k0/s'") && out.ends_with("\nFailed!\n\n"), "{out:?}");
    assert_eq!(status(at[0]), "200");
}

/// Every answer, with its severity.
#[test]
fn t655_the_answers_are_haproxys() {
    let pki = Pki::new();
    let dir = Proxy::dir();
    write(&dir, &[("s.pem", &pki.srv.full()), ("ca", &pki.a.pem), ("crl", &pki.a.crl(&[]))]);
    let a = common::reserve_addr();
    let global = "  stats socket {d}/oper level operator\n  stats socket {d}/user level user\n";
    let p = Proxy::start(dir.clone(), global, &format!("frontend f\n  bind {a} ssl crt {{d}}/s.pem ca-file {{d}}/ca crl-file {{d}}/crl verify required\n{OK}"), a);
    let tagged = |cmd: &str| p.cli(&format!("set severity-output number;{cmd}")).trim_start().trim_end_matches('\n').to_string();
    let send = |cmd: &str, pem: &str| tagged(&format!("{cmd} <<\n{}\n", pem.trim_end()));
    for (k, n, own, pem) in [("ca-file", "CA", "{d}/ca", pki.b.pem.clone()), ("crl-file", "CRL", "{d}/crl", pki.b.crl(&[]))] {
        for (level, cmd) in ["user", "oper"].iter().flat_map(|l| ["new", "set", "commit", "abort", "del"].map(|c| (l, c))) {
            assert_eq!(at_level(&dir, level, &format!("{cmd} ssl {k} /x/n")), "[3]: Permission denied");
        }
        assert_eq!(at_level(&dir, "user", &format!("show ssl {k}")), "[3]: Can't allocate memory!");
        assert!(at_level(&dir, "oper", &format!("show ssl {k}")).starts_with("# filename\n"));

        let payload_wanted = format!("[3]: 'set ssl {k}' expects a filename and {n}s as a payload");
        assert_eq!(tagged(&format!("new ssl {k}")), format!("[3]: 'new ssl {k}' expects a filename"));
        assert_eq!(tagged(&format!("set ssl {k}")), payload_wanted);
        assert_eq!(tagged(&format!("set ssl {k} /x/n")), payload_wanted);
        assert_eq!(send(&format!("set ssl {k}"), &pem), payload_wanted);
        assert_eq!(tagged(&format!("commit ssl {k}")), "[3]: 'commit ssl ca-file' expects a filename");
        assert_eq!(tagged(&format!("abort ssl {k}")), format!("[3]: 'abort ssl {k}' expects a filename"));
        assert_eq!(tagged(&format!("del ssl {k}")), format!("[3]: 'del ssl {k}' expects a {n} file name"));

        assert_eq!(
            send(&format!("set ssl {k} /x/n"), &pem),
            format!("[3]: Can't replace a {n} file which is not referenced by the configuration!\nCan't update /x/n!")
        );
        assert_eq!(tagged(&format!("commit ssl {k} /x/n")), "[3]: No ongoing transaction! !\nCan't commit /x/n!");
        assert_eq!(tagged(&format!("abort ssl {k} /x/n")), "[3]: No ongoing transaction!");
        assert_eq!(tagged(&format!("del ssl {k} /x/n")), format!("[3]: Can't remove the {n} file: {n} file '/x/n' doesn't exist!"));

        assert_eq!(tagged(&format!("new ssl {k} /x/n")), format!("[5]: New {n} file created '/x/n'!"));
        for taken in ["/x/n", "{d}/ca", "{d}/crl"] {
            assert_eq!(tagged(&format!("new ssl {k} {taken}")), format!("[3]: {n} file '{taken}' already exists!"));
        }
        let bad = "[3]: Invalid payload\nCan't update /x/n!";
        assert_eq!(send(&format!("set ssl {k} /x/n"), "garbage"), bad);
        assert_eq!(tagged(&format!("abort ssl {k} /x/n")), "[3]: No ongoing transaction!");
        assert_eq!(send(&format!("set ssl {k} /x/n"), &pem), format!("[5]: transaction created for {n} /x/n!"));
        assert_eq!(send(&format!("set ssl {k} /x/n"), &pem.replacen("-----\nMI", "-----\nXX", 1)), bad);
        assert_eq!(send(&format!("set ssl {k} /x/n"), &pem), format!("[5]: transaction updated for {n} /x/n!"));
        let other = "The ongoing transaction is about '/x/n' but you are trying to";
        assert_eq!(send(&format!("set ssl {k} {own}"), &pem), format!("[3]: {other} set '{own}'\nCan't update {own}!"));
        assert_eq!(tagged(&format!("commit ssl {k} {own}")), format!("[3]: {other} set '{own}'\nCan't commit {own}!"));
        assert_eq!(tagged(&format!("abort ssl {k} {own}")), format!("[3]: {other} abort a transaction for '{own}'"));
        assert_eq!(tagged(&format!("del ssl {k} /x/n")), format!("[3]: Can't remove the {n} file: ongoing transaction for the {n} file '/x/n'"));
        assert_eq!(tagged(&format!("commit ssl {k} /x/n")), "Committing /x/n\nSuccess!");
        send(&format!("set ssl {k} /x/n"), &pem);
        assert_eq!(tagged(&format!("abort ssl {k} /x/n")), "[5]: Transaction aborted for certificate '/x/n'!");
        assert_eq!(tagged(&format!("del ssl {k} {own}")), format!("[3]: Can't remove the {n} file: {n} file '{own}' in use, can't be deleted!"));
        assert_eq!(tagged(&format!("del ssl {k} /x/n")), format!("[5]: {n} file '/x/n' deleted!"));
    }
    let wanted = "[3]: 'set ssl ca-file' expects a filename and CAs as a payload";
    assert_eq!(tagged("add ssl ca-file"), wanted);
    assert_eq!(tagged("add ssl ca-file /x/n"), wanted);
    assert_eq!(send("add ssl ca-file", &pki.a.pem), wanted);
    assert_eq!(at_level(&dir, "oper", "add ssl ca-file /x/n"), "[3]: Permission denied");
    assert!(send("add ssl crl-file {d}/crl", &pki.a.crl(&[])).starts_with("[6]: Unknown command: 'add'"));
}

/// One command at `level`, with severities.
fn at_level(dir: &Path, level: &str, cmd: &str) -> String {
    let mut s = UnixStream::connect(dir.join(level)).expect("cli");
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    s.write_all(format!("set severity-output number;{cmd}\n").as_bytes()).unwrap();
    let mut out = String::new();
    let _ = s.read_to_string(&mut out);
    out.trim().to_string()
}

/// One name space for both kinds, a transaction for each, and what `show` has of them.
#[test]
fn t655_show_has_the_transactions_and_the_kinds() {
    let pki = Pki::new();
    let dir = Proxy::dir();
    write(&dir, &[("s.pem", &pki.srv.full()), ("ca", &pki.a.pem), ("crl", &pki.a.crl(&[])), ("none", &pki.a.pem), ("none-crl", &pki.a.crl(&[]))]);
    let a = common::reserve_addr();
    let p = Proxy::start(
        dir,
        "",
        &format!("frontend f\n  bind {a} ssl crt {{d}}/s.pem ca-file {{d}}/ca crl-file {{d}}/crl verify required\n  bind {} ssl crt {{d}}/s.pem ca-file {{d}}/none crl-file {{d}}/none-crl verify none\n{OK}", common::reserve_addr()),
        a,
    );
    assert_eq!(p.cli("show ssl ca-file"), "# filename\n{d}/ca - 1 certificate(s)\n{d}/none - 1 certificate(s)\n@system-ca - 0 certificate(s)\n\n");
    assert_eq!(p.cli("show ssl crl-file"), "# filename\n{d}/crl\n{d}/none-crl\n\n");
    let state = |cmd: &str| p.cli(cmd).lines().nth(1).unwrap_or_default().to_string();
    for (cmd, want) in [("ca-file {d}/ca", "Used"), ("ca-file {d}/none", "Unused"), ("crl-file {d}/crl", "Used"), ("crl-file {d}/none-crl", "Unused")] {
        assert_eq!(state(&format!("show ssl {cmd}")), format!("Status: {want}"), "{cmd}");
    }
    let not_found = |k: &str| format!("Can't display the {k} file : Not found!\n\n");
    assert_eq!(p.cli("show ssl ca-file {d}/crl"), not_found("CA"));
    assert_eq!(p.cli("show ssl crl-file {d}/ca"), not_found("CRL"));
    assert_eq!(p.cli("show ssl ca-file *{d}/ca"), not_found("CA"));

    // New ones are empty.
    p.cli("new ssl ca-file /x/ca");
    p.cli("new ssl crl-file /x/crl");
    assert!(p.cli("show ssl ca-file").contains("\n/x/ca - 0 certificate(s)\n"));
    assert_eq!(p.cli("show ssl ca-file /x/ca"), "\n");
    assert_eq!(p.cli("show ssl crl-file /x/crl"), "Filename: /x/crl\nStatus: Empty\n\n");

    // One transaction of each kind; what is in it twice counts once, and a key not at all.
    payload(&p, "set ssl ca-file /x/ca", &format!("{}{}{}", pki.srv.key, pki.a.pem, pki.a.pem));
    payload(&p, "set ssl crl-file /x/crl", &pki.a.crl(&[7]));
    assert!(p.cli("show ssl ca-file").starts_with("# transaction\n*/x/ca - 1 certificate(s)\n# filename\n"));
    payload(&p, "add ssl ca-file /x/ca", &pki.b.pem);
    payload(&p, "add ssl ca-file /x/ca", &pki.b.pem);
    assert!(p.cli("show ssl ca-file").starts_with("# transaction\n*/x/ca - 2 certificate(s)\n# filename\n"));
    assert!(p.cli("show ssl crl-file").starts_with("# transaction\n*/x/crl\n# filename\n"));
    for name in ["*/x/ca", "\\*/x/ca", "*\\/x/ca"] {
        assert!(p.cli(&format!("show ssl ca-file {name}")).starts_with("Filename: */x/ca\nStatus: Uncommitted\n \nCertificate #1:\n"), "{name}");
    }
    assert!(p.cli("show ssl ca-file */x/ca:2").contains("\nCertificate #2:\n"));
    assert_eq!(p.cli("show ssl ca-file */x/ca:3"), "\n");
    assert_eq!(p.cli("show ssl ca-file */x/ca:0"), "wrong CA index after colons in '*/x/ca:0'!\n\n");
    let shown = p.cli("show ssl crl-file \\*/x/crl");
    assert!(shown.starts_with("Filename: */x/crl\nStatus: Uncommitted\n \nCertificate Revocation List #1:\n") && shown.contains("Serial Number: 07\n"), "{shown:?}");
    assert_eq!(p.cli("show ssl crl-file */x/crl:2"), "Filename: */x/crl\nStatus: Uncommitted\n\n");
    p.cli("commit ssl ca-file /x/ca");
    p.cli("commit ssl crl-file /x/crl");
    assert_eq!(state("show ssl ca-file /x/ca"), "Status: Unused");
    assert_eq!(state("show ssl crl-file /x/crl"), "Status: Unused");

    // The kind of a name: `set ssl crl-file` changes it, `set ssl ca-file` does not.
    assert_eq!(p.cli("del ssl crl-file /x/ca"), "Can't remove the CRL file: 'del ssl crl-file' does not work on CA files!\n\n");
    change(&p, "set", "crl-file", "/x/ca", &pki.a.crl(&[]), 0);
    assert!(p.cli("show ssl crl-file").contains("\n/x/ca\n") && !p.cli("show ssl ca-file").contains("/x/ca"));
    change(&p, "set", "ca-file", "/x/ca", &pki.a.pem, 0);
    assert_eq!(p.cli("show ssl crl-file /x/ca"), "Filename: /x/ca\nStatus: Unused\n\n");
    assert_eq!(p.cli("del ssl ca-file /x/crl"), "CA file '/x/crl' deleted!\n\n");
}

/// The system's authorities have a name of their own, which the CLI does not change.
#[test]
fn t655_the_system_authorities_are_not_replaced() {
    let dir = Proxy::dir();
    let a = common::reserve_addr();
    let p = Proxy::start(dir, "", &format!("frontend f\n  bind {a}\n{OK}"), a);
    assert_eq!(p.cli("new ssl ca-file @system-ca"), "CA file '@system-ca' already exists!\n\n");
    if !on_haproxy() {
        let out = payload(&p, "set ssl ca-file @system-ca", &Ca::new("A").pem);
        assert_eq!(out, "Can't replace a CA file which is not referenced by the configuration!\nCan't update @system-ca!\n\n");
    }
}
