// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
//! `proxy-v2-options` and the TLVs the PROXY protocol v2 header sent to the server
//! carries (`make_proxy_line_v2`).
//!
//! The server line asks for a header and, when it can, extra TLVs; only what the server
//! line asks for is built. The client's own PROXY header (the `accept-proxy` frontend)
//! contributes nothing the server line does not ask for: its TLVs are never copied into
//! the header the server receives, but the first `02` (AUTHORITY) TLV it carries is the
//! value of the `authority` option, and the client's TLS SNI is its fallback when the
//! header carried none.
//!
//! Configuration (the measured rows), where `<options>` is the row's server options and
//! the ports are free ones:
//! ```
//! defaults
//!   mode tcp
//!   timeout connect 1s
//!   timeout client 5s
//!   timeout server 5s
//! frontend f
//!   bind 127.0.0.1:<port> accept-proxy
//!   default_backend be
//! backend be
//!   server s1 127.0.0.1:<srv> send-proxy-v2 <options>
//! ```
//! The client connects, sends a PROXY v2 header (`PROXY` command, TCP over IPv4,
//! `10.0.0.1:1111 -> 10.0.0.2:2222`, the row's TLVs), then `x\n`. The test's server
//! reads the header it receives (16 fixed bytes, the TLV count in bytes 14-15), decodes
//! the command, the family, the addresses and the TLVs in order, and checks a CRC32c TLV
//! against the CRC32c of the whole header with its four value bytes zeroed.
//!
//! The TLS rows swap `accept-proxy` for `ssl crt <the test certificate>`; the client then
//! connects over TLS with the row's SNI, offering `http/1.1` as ALPN only where the row
//! says so (row 14, whose bind also advertises it). When the connection negotiated an
//! application protocol, the header carries it as a `01` (ALPN) TLV, after the CRC32c and
//! before the authority. The rows check the TLVs and the length, `127.0.0.1` as the source
//! address and the frontend port as the destination port; the ephemeral client port is not
//! asserted.
//!
//! Measured on 3.5-dev11, the rows are:
//!
//! | # | `<options>` | client's TLVs | TLVs the server receives, in order | header length |
//! |---|---|---|---|---|
//! | 1 | (none) | (none) | (none) | 12 |
//! | 2 | (none) | `02 example.com`, `e0 custom` | (none) | 12 |
//! | 3 | `proxy-v2-options crc32c` | (none) | `03` (CRC valid) | 19 |
//! | 4 | `proxy-v2-options authority` | `02 example.com` | `02 example.com` | 26 |
//! | 5 | `proxy-v2-options authority` | (none) | (none) | 12 |
//! | 6 | `proxy-v2-options authority` | `02` with an empty value | `02` with an empty value | 15 |
//! | 7 | `proxy-v2-options authority` | `02 a.example`, `02 b.example` | `02 a.example` | 24 |
//! | 8 | `proxy-v2-options crc32c,authority` | `02 example.com`, `e0 custom` | `03` (CRC valid), `02 example.com` | 33 |
//! | 9 | `proxy-v2-options unique-id` | `02 example.com` | `05` with an empty value | 15 |
//! | 10 | `set-proxy-v2-tlv-fmt(0xe1) %[str(v1)] proxy-v2-options unique-id,authority,crc32c` | `02 example.com` | `e1 v1`, `03` (CRC valid), `02 example.com`, `05` empty | 41 |
//!
//! and, over TLS:
//!
//! | # | `<options>` | client | TLVs the server receives | header length |
//! |---|---|---|---|---|
//! | 11 | `proxy-v2-options authority` | TLS, SNI `www.example.org` | `02 www.example.org` | 30 |
//! | 12 | `proxy-v2-options authority` | TLS, no SNI | (none) | 12 |
//! | 13 | (none) | TLS, SNI `www.example.org` | (none) | 12 |
//! | 14 | `proxy-v2-options authority` | TLS, SNI `www.example.org`, ALPN `http/1.1` negotiated | `01 http/1.1`, `02 www.example.org` | 41 |
//!
//! In every row the server receives command `0x21` (v2, `PROXY`) and family `0x11`
//! (TCP over IPv4).
//!
//! The load-time rows (`server s1 127.0.0.1:1 proxy-v2-options ...` in a `mode tcp`
//! backend) must fail `bin -c` with the words from the first quote of the option
//! (HAProxy prefixes them with `'server b/s1' : `): `'' : proxy v2 option not
//! implemented` for a missing or empty option and `'<opt>' : proxy v2 option not
//! implemented` for an unknown one (case-sensitive), and `crc32c,crc32c` is valid.
//!
//! Set `T281_ORACLE=/path/to/haproxy` to run these tests against `HAProxy`.

use crate::common;
use rustls::client::danger::{ServerCertVerifier, ServerCertVerified};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, ClientConnection, Error, StreamOwned};
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

const CERT: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/ssl_f_common.pem");
/// The PROXY protocol v2 signature.
const SIG: [u8; 12] = [0x0d, 0x0a, 0x0d, 0x0a, 0x00, 0x0d, 0x0a, 0x51, 0x55, 0x49, 0x54, 0x0a];

fn bin() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

/// CRC32c (Castagnoli), the hash a `crc32c` TLV holds.
fn crc32c(data: &[u8]) -> u32 {
    // The reflected Castagnoli polynomial, as `HAProxy`'s `hash_crc32c` (init and final
    // XOR `0xFFFFFFFF`), which `probe` confirmed against the oracle byte for byte.
    const POLY: u32 = 0x82f6_3b78;
    let mut table = [0u32; 256];
    for (i, cell) in table.iter_mut().enumerate() {
        let mut c = i as u32;
        for _ in 0..8 {
            c = if c & 1 != 0 { POLY ^ (c >> 1) } else { c >> 1 };
        }
        *cell = c;
    }
    let mut c = 0xffff_ffffu32;
    for &b in data {
        c = table[((c ^ u32::from(b)) & 0xff) as usize] ^ (c >> 8);
    }
    c ^ 0xffff_ffff
}

/// A TLV: kind, the 16-bit big-endian length, the value.
fn tlv(kind: u8, value: &[u8]) -> Vec<u8> {
    let mut v = vec![kind];
    v.extend_from_slice(&(value.len() as u16).to_be_bytes());
    v.extend_from_slice(value);
    v
}

/// The PROXY v2 header the test's client sends: `PROXY`, TCP over IPv4,
/// `10.0.0.1:1111 -> 10.0.0.2:2222`, then `tlvs`.
fn client_v2(tlvs: &[u8]) -> Vec<u8> {
    let mut h = Vec::new();
    h.extend_from_slice(&SIG);
    h.push(0x21);
    h.push(0x11);
    let len = 12u16 + tlvs.len() as u16;
    h.extend_from_slice(&len.to_be_bytes());
    // PROXY v2 address block: source IP, destination IP, source port, destination port
    // (proxy-protocol.txt: "The address order is always the same : source layer 3
    // address, destination layer 3 address, source layer 4 address, destination
    // layer 4 address"). Measured on the oracle: it writes the real client and
    // frontend ports at offsets 24 and 26 of the header.
    h.extend_from_slice(&[10, 0, 0, 1, 10, 0, 0, 2, 0x04, 0x57, 0x08, 0xae]);
    h.extend_from_slice(tlvs);
    h
}

/// What the test's server decoded from the header it received.
struct Header {
    cmd: u8,
    fam: u8,
    src: SocketAddr,
    dst: SocketAddr,
    tlvs: Vec<(u8, Vec<u8>)>,
    /// The whole encoded header (signature through the last TLV byte).
    raw: Vec<u8>,
}

fn decode_v2(buf: &[u8]) -> Result<Header, String> {
    if buf.len() < 16 || buf[..12] != SIG {
        return Err("not a PROXY v2 header".into());
    }
    let len = u16::from_be_bytes([buf[14], buf[15]]) as usize;
    if 16 + len > buf.len() || 16 + len < 28 {
        return Err(format!("length {len} out of bounds"));
    }
    let total = 16 + len;
    if buf[13] != 0x11 {
        return Err(format!("family {:#04x} is not TCP over IPv4", buf[13]));
    }
    let ip = |i: usize| -> Ipv4Addr { Ipv4Addr::new(buf[i], buf[i + 1], buf[i + 2], buf[i + 3]) };
    let port = |i: usize| u16::from_be_bytes([buf[i], buf[i + 1]]);
    let mut tlvs = Vec::new();
    let mut i = 28;
    while i < total {
        if i + 3 > total {
            return Err("a TLV header overruns the length".into());
        }
        let kind = buf[i];
        let n = u16::from_be_bytes([buf[i + 1], buf[i + 2]]) as usize;
        if i + 3 + n > total {
            return Err("a TLV value overruns the length".into());
        }
        tlvs.push((kind, buf[i + 3..i + 3 + n].to_vec()));
        i += 3 + n;
    }
    Ok(Header {
        cmd: buf[12],
        fam: buf[13],
        src: SocketAddr::new(IpAddr::V4(ip(16)), port(24)),
        dst: SocketAddr::new(IpAddr::V4(ip(20)), port(26)),
        tlvs,
        raw: buf[..total].to_vec(),
    })
}

/// The test's server: a listener whose port is returned, and a receiver that yields the
/// header it decodes (or what went wrong).
fn test_server() -> (u16, mpsc::Receiver<Result<Header, String>>) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let (mut c, _) = match listener.accept() {
            Ok(x) => x,
            Err(e) => {
                tx.send(Err(format!("accept: {e}"))).ok();
                return;
            }
        };
        c.set_read_timeout(Some(Duration::from_secs(10))).ok();
        let mut buf = Vec::new();
        let mut tmp = [0u8; 512];
        loop {
            let need = if buf.len() >= 16 {
                16 + u16::from_be_bytes([buf[14], buf[15]]) as usize
            } else {
                usize::MAX
            };
            if buf.len() >= need {
                break;
            }
            match c.read(&mut tmp) {
                Ok(0) => {
                    tx.send(Err("the proxy closed before the header completed".into())).ok();
                    return;
                }
                Ok(n) => buf.extend_from_slice(&tmp[..n]),
                Err(_) => {
                    tx.send(Err("reading the header timed out".into())).ok();
                    return;
                }
            }
        }
        // The payload the client sent after the header (`x\n`); not asserted.
        let _ = c.read(&mut tmp);
        let total = 16 + u16::from_be_bytes([buf[14], buf[15]]) as usize;
        tx.send(decode_v2(&buf[..total])).ok();
    });
    (port, rx)
}

/// The proxy, started with the row's server line (`srv` is `s1`'s port) and bind line,
/// waiting for it to listen; returns the child and the frontend port it bound.
fn start_proxy(server_extra: &str, bind_line: &str, srv: u16) -> (common::Alcyon, u16) {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let fe = common::reserve_port();
    let cfg = format!(
        "defaults\n  mode tcp\n  timeout connect 1s\n  timeout client 5s\n  timeout server 5s\n\
         frontend f\n  bind 127.0.0.1:{fe} {bind_line}\n  default_backend be\n\
         backend be\n  server s1 127.0.0.1:{srv} {server_extra}\n"
    );
    let path = std::env::temp_dir().join(format!("alcyon_ppv2opts_{}_{}.cfg", std::process::id(), n));
    std::fs::write(&path, cfg).expect("write config");
    let child = Command::new(bin())
        .args(["-f", &path.to_string_lossy().into_owned()])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map(common::Alcyon)
        .expect("spawn the proxy");
    assert!(
        common::wait_listening(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), fe)),
        "the proxy never listened on {fe} ({server_extra} / {bind_line})"
    );
    (child, fe)
}

/// One row: the server line's options, what the client sends, and what the server must
/// receive. In `want`, a `None` value is a CRC32c TLV, checked against the header.
struct Row {
    name: &'static str,
    server_extra: &'static str,
    client_tlvs: Vec<u8>,
    want: Vec<(u8, Option<Vec<u8>>)>,
    want_len: usize,
}

fn check_row(row: &Row, fe: u16, rx: &mpsc::Receiver<Result<Header, String>>, tls: bool) {
    let hdr = match rx.recv_timeout(Duration::from_secs(10)) {
        Ok(Ok(h)) => h,
        Ok(Err(e)) => panic!("row {}: the test's server saw {e}", row.name),
        Err(_) => panic!("row {}: no header within 10 s", row.name),
    };
    assert_eq!(hdr.cmd, 0x21, "row {}: command {:#04x} is not v2 PROXY", row.name, hdr.cmd);
    assert_eq!(hdr.fam, 0x11, "row {}: family {:#04x} is not TCP over IPv4", row.name, hdr.fam);
    if tls {
        assert_eq!(
            hdr.src.ip(),
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            "row {}: source {} is not 127.0.0.1",
            row.name,
            hdr.src
        );
        assert_eq!(
            hdr.dst.ip(),
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            "row {}: destination {} is not 127.0.0.1",
            row.name,
            hdr.dst
        );
        assert_eq!(hdr.dst.port(), fe, "row {}: destination port is {}, want the frontend's", row.name, hdr.dst.port());
    } else {
        assert_eq!(hdr.src, "10.0.0.1:1111".parse().unwrap(), "row {}: source {}", row.name, hdr.src);
        assert_eq!(hdr.dst, "10.0.0.2:2222".parse().unwrap(), "row {}: destination {}", row.name, hdr.dst);
    }
    assert_eq!(
        hdr.raw.len(),
        16 + row.want_len,
        "row {}: header is {} bytes, want 16 + {}",
        row.name,
        hdr.raw.len(),
        row.want_len
    );
    assert_eq!(hdr.tlvs.len(), row.want.len(), "row {}: TLVs {:#04x?}", row.name, hdr.tlvs);
    for (i, ((got_k, got_v), (want_k, want_v))) in hdr.tlvs.iter().zip(row.want.iter()).enumerate() {
        assert_eq!(got_k, want_k, "row {}: TLV {i} is {got_k:#04x}, want {want_k:#04x}", row.name);
        match want_v {
            Some(v) => assert_eq!(got_v, v.as_slice(), "row {}: TLV {i} value", row.name),
            None => {
                assert_eq!(got_v.len(), 4, "row {}: the CRC32c TLV is not 4 bytes", row.name);
                // The CRC of the whole header with those four bytes zeroed.
                let mut zeroed = hdr.raw.clone();
                let mut i = 28;
                let end = zeroed.len();
                let mut pos = None;
                while i < end {
                    let n = u16::from_be_bytes([zeroed[i + 1], zeroed[i + 2]]) as usize;
                    if zeroed[i] == 0x03 && n == 4 && pos.is_none() {
                        pos = Some(i + 3);
                    }
                    i += 3 + n;
                }
                let p = pos.expect("no CRC32c TLV to zero");
                zeroed[p..p + 4].copy_from_slice(&[0u8; 4]);
                let want = crc32c(&zeroed);
                assert_eq!(
                    u32::from_be_bytes(got_v.clone().try_into().unwrap()),
                    want,
                    "row {}: CRC32c 0x{:08x} is not the header's 0x{want:08x}",
                    row.name,
                    u32::from_be_bytes(got_v.clone().try_into().unwrap())
                );
            }
        }
    }
}

fn run_plain(row: Row) {
    let (srv, rx) = test_server();
    let (_proxy, fe) = start_proxy(row.server_extra, "accept-proxy", srv);
    let mut c = TcpStream::connect(("127.0.0.1", fe)).expect("connect");
    c.set_read_timeout(Some(Duration::from_secs(5))).ok();
    c.write_all(&client_v2(&row.client_tlvs)).expect("write the PROXY header");
    c.write_all(b"x\n").expect("write the payload");
    thread::sleep(Duration::from_millis(300));
    check_row(&row, fe, &rx, false);
}

#[test]
fn proxy_v2_options_rows() {
    let example = b"example.com";
    let rows: Vec<Row> = vec![
        Row { name: "1", server_extra: "send-proxy-v2", client_tlvs: vec![], want: vec![], want_len: 12 },
        Row {
            name: "2",
            server_extra: "send-proxy-v2",
            client_tlvs: tlv(0x02, example)
                .into_iter()
                .chain(tlv(0xe0, b"custom"))
                .collect(),
            want: vec![],
            want_len: 12,
        },
        Row {
            name: "3",
            server_extra: "send-proxy-v2 proxy-v2-options crc32c",
            client_tlvs: vec![],
            want: vec![(0x03, None)],
            want_len: 19,
        },
        Row {
            name: "4",
            server_extra: "send-proxy-v2 proxy-v2-options authority",
            client_tlvs: tlv(0x02, example),
            want: vec![(0x02, Some(example.to_vec()))],
            want_len: 26,
        },
        Row {
            name: "5",
            server_extra: "send-proxy-v2 proxy-v2-options authority",
            client_tlvs: vec![],
            want: vec![],
            want_len: 12,
        },
        Row {
            name: "6",
            server_extra: "send-proxy-v2 proxy-v2-options authority",
            client_tlvs: tlv(0x02, b""),
            want: vec![(0x02, Some(vec![]))],
            want_len: 15,
        },
        Row {
            name: "7",
            server_extra: "send-proxy-v2 proxy-v2-options authority",
            client_tlvs: tlv(0x02, b"a.example")
                .into_iter()
                .chain(tlv(0x02, b"b.example"))
                .collect(),
            want: vec![(0x02, Some(b"a.example".to_vec()))],
            want_len: 24,
        },
        Row {
            name: "8",
            server_extra: "send-proxy-v2 proxy-v2-options crc32c,authority",
            client_tlvs: tlv(0x02, example)
                .into_iter()
                .chain(tlv(0xe0, b"custom"))
                .collect(),
            want: vec![(0x03, None), (0x02, Some(example.to_vec()))],
            want_len: 33,
        },
        Row {
            name: "9",
            server_extra: "send-proxy-v2 proxy-v2-options unique-id",
            client_tlvs: tlv(0x02, example),
            want: vec![(0x05, Some(vec![]))],
            want_len: 15,
        },
        Row {
            name: "10",
            server_extra: "send-proxy-v2 set-proxy-v2-tlv-fmt(0xe1) %[str(v1)] proxy-v2-options unique-id,authority,crc32c",
            client_tlvs: tlv(0x02, example),
            want: vec![
                (0xe1, Some(b"v1".to_vec())),
                (0x03, None),
                (0x02, Some(example.to_vec())),
                (0x05, Some(vec![])),
            ],
            want_len: 41,
        },
    ];
    let handles: Vec<_> = rows
        .into_iter()
        .map(|r| thread::spawn(move || run_plain(r)))
        .collect();
    for h in handles {
        h.join().expect("row thread");
    }
}

/// A TLS client. `sni` `None` connects with the server name `127.0.0.1`, which `rustls`
/// does not put in an SNI extension; `alpn` `None` offers no ALPN extension at all.
fn tls_client(fe: u16, sni: Option<&str>, alpn: Option<&str>) {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let mut conf = ClientConfig::builder()
        .with_root_certificates(rustls::RootCertStore::empty())
        .with_no_client_auth();
    // The test certificate covers none of the names the rows connect with, so the
    // verifier accepts everything (and the empty root store above is not used).
    conf.dangerous().set_certificate_verifier(std::sync::Arc::new(AcceptAll));
    if let Some(a) = alpn {
        conf.alpn_protocols = vec![a.as_bytes().to_vec()];
    }
    let name: ServerName<'static> = match sni {
        Some(s) => ServerName::try_from(s.to_string()).expect("a DNS name"),
        None => ServerName::try_from("127.0.0.1").expect("an IP name"),
    };
    let conn = ClientConnection::new(std::sync::Arc::new(conf), name).expect("a client connection");
    let sock = TcpStream::connect(("127.0.0.1", fe)).expect("connect");
    sock.set_read_timeout(Some(Duration::from_secs(8))).unwrap();
    let mut s = StreamOwned::new(conn, sock);
    let started = Instant::now();
    while s.conn.is_handshaking() {
        s.conn.complete_io(&mut s.sock).expect("handshake");
        assert!(started.elapsed() < Duration::from_secs(8), "the handshake timed out");
        thread::sleep(Duration::from_millis(5));
    }
    s.write_all(b"x\n").expect("write");
    thread::sleep(Duration::from_millis(400));
}

#[derive(Debug)]
struct AcceptAll;

impl ServerCertVerifier for AcceptAll {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }
    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        use rustls::SignatureScheme::*;
        vec![
            ECDSA_NISTP256_SHA256,
            ECDSA_NISTP384_SHA384,
            ECDSA_NISTP521_SHA512,
            RSA_PKCS1_SHA256,
            RSA_PKCS1_SHA384,
            RSA_PKCS1_SHA512,
            RSA_PSS_SHA256,
            RSA_PSS_SHA384,
            RSA_PSS_SHA512,
            ED25519,
        ]
    }
}

#[test]
fn authority_from_sni_rows() {
    let www = b"www.example.org";
    let rows: Vec<Row> = vec![
        Row {
            name: "11",
            server_extra: "send-proxy-v2 proxy-v2-options authority",
            client_tlvs: vec![],
            want: vec![(0x02, Some(www.to_vec()))],
            want_len: 30,
        },
        Row {
            name: "12",
            server_extra: "send-proxy-v2 proxy-v2-options authority",
            client_tlvs: vec![],
            want: vec![],
            want_len: 12,
        },
        Row {
            name: "13",
            server_extra: "send-proxy-v2",
            client_tlvs: vec![],
            want: vec![],
            want_len: 12,
        },
        // The bind advertises `http/1.1` and the client offers it: the connection
        // negotiated an application protocol, and the header carries it as a `01`
        // (ALPN) TLV, before the authority.
        Row {
            name: "14",
            server_extra: "send-proxy-v2 proxy-v2-options authority",
            client_tlvs: vec![],
            want: vec![(0x01, Some(b"http/1.1".to_vec())), (0x02, Some(www.to_vec()))],
            want_len: 41,
        },
    ];
    // Per row: the SNI, the ALPN offered, and the bind's keywords. Row 14's bind
    // advertises `http/1.1`, the only ALPN this build serves besides `h2` and `http/1.0`.
    let tls_bind = format!("ssl crt {CERT}");
    let tls_bind_alpn = format!("ssl crt {CERT} alpn http/1.1");
    let envs: [(Option<&str>, Option<&str>, String); 4] = [
        (Some("www.example.org"), None, tls_bind.clone()),
        (None, None, tls_bind.clone()),
        (Some("www.example.org"), None, tls_bind.clone()),
        (Some("www.example.org"), Some("http/1.1"), tls_bind_alpn),
    ];
    let handles: Vec<_> = rows
        .into_iter()
        .zip(envs)
        .map(|(r, (sni, alpn, bind))| thread::spawn(move || {
            let (srv, rx) = test_server();
            let (_proxy, fe) = start_proxy(r.server_extra, &bind, srv);
            tls_client(fe, sni, alpn);
            check_row(&r, fe, &rx, true);
        }))
        .collect();
    for h in handles {
        h.join().expect("row thread");
    }
}

/// What `bin -c` says about a `mode tcp` backend whose server line is
/// `server s1 127.0.0.1:1 {server_line}`.
fn check_cfg(server_line: &str) -> (Option<i32>, String) {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let fe = common::reserve_port();
    let cfg = format!(
        "defaults\n  mode tcp\nfrontend f\n  bind 127.0.0.1:{fe}\n  default_backend b\n\
         backend b\n  server s1 127.0.0.1:1 {server_line}\n"
    );
    let path = std::env::temp_dir().join(format!("alcyon_ppv2opts_chk_{}_{}.cfg", std::process::id(), n));
    std::fs::write(&path, cfg).expect("write config");
    let out = Command::new(bin())
        .args(["-c", "-f", &path.to_string_lossy().into_owned()])
        .output()
        .expect("run the proxy -c");
    let _ = std::fs::remove_file(&path);
    (
        out.status.code(),
        format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr)),
    )
}

#[test]
fn load_time_refusals() {
    let rows = [
        ("proxy-v2-options", "'' : proxy v2 option not implemented"),
        ("proxy-v2-options foo", "'foo' : proxy v2 option not implemented"),
        ("proxy-v2-options crc32c,foo", "'foo' : proxy v2 option not implemented"),
        ("proxy-v2-options crc32c,", "'' : proxy v2 option not implemented"),
        ("proxy-v2-options CRC32C", "'CRC32C' : proxy v2 option not implemented"),
    ];
    for (opt, want) in rows {
        let (code, text) = check_cfg(opt);
        assert_eq!(code, Some(1), "bin -c accepted `{opt}`: {text}");
        assert!(text.contains(want), "bin -c on `{opt}`: wanted {want:?} in {text}");
    }
    let (code, text) = check_cfg("proxy-v2-options crc32c,crc32c");
    assert_eq!(code, Some(0), "bin -c refused `crc32c,crc32c`: {text}");
}
