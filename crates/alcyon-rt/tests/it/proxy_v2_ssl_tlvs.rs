// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See
// https://www.haproxy.org/LICENSE for details.

//! PROXY v2 SSL TLVs (PP2_TYPE_SSL = 0x20).
//!
//! When the client reached the frontend over TLS, a server with `send-proxy-v2-ssl` /
//! `send-proxy-v2-ssl-cn` (or `proxy-v2-options` with `ssl`, `cert-cn`, `ssl-cipher`,
//! `cert-sig`, `cert-key`) carries a `SSL` TLV in the PROXY v2 header: a client byte
//! (`0x01` TLS, `0x02` client cert on this connection, `0x04` on this session), a 4-byte
//! verify result, then the sub-TLVs, in the order `0x21` version, `0x22` CN, `0x25` key
//! alg, `0x24` sig alg, `0x23` cipher.
//!
//! The client is driven with `openssl s_client`, pinning the protocol and cipher, so the
//! negotiated values are known and identical for Alcyon and the HAProxy oracle. The frontend
//! certificate is `ssl_f_common.pem` (RSA 2048, SHA-256), so `cert-sig`/`cert-key` are
//! `RSA-SHA256` / `RSA2048`.
//!
//! Rows measured on the oracle (3.5-dev11):
//!
//!   P1  `send-proxy-v2` (no cert) -> ALPN only
//!   P2  `send-proxy-v2-ssl` (no cert) -> SSL 0x01 verify 0 [21: TLSv1.2]
//!   P3  `send-proxy-v2-ssl` (with cert) -> SSL 0x07 verify 0 [21: TLSv1.2]
//!   P4  `send-proxy-v2-ssl-cn` (with cert) -> SSL 0x07 verify 0 [21: TLSv1.2, 22: v3-client-valid]
//!   P5  `send-proxy-v2-ssl-cn` (no cert) -> SSL 0x01 verify 0 [21: TLSv1.2]
//!   P6  `send-proxy-v2 proxy-v2-options cert-cn` (with cert) -> as P4
//!   P7  `send-proxy-v2 proxy-v2-options ssl,cert-cn,ssl-cipher,cert-sig,cert-key` (no cert)
//!        -> SSL 0x01 verify 0 [21: TLSv1.2, 25: RSA2048, 24: RSA-SHA256, 23: ECDHE-RSA-AES128-GCM-SHA256]
//!   P8  `send-proxy-v2-ssl-cn proxy-v2-options ssl-cipher,cert-sig,cert-key` (with cert)
//!        -> SSL 0x07 verify 0 [21: TLSv1.2, 22: v3-client-valid, 25: RSA2048, 24: RSA-SHA256, 23: ECDHE-RSA-AES128-GCM-SHA256]
//!   P9  `send-proxy-v2 proxy-v2-options ssl-cipher` (no cert)
//!        -> SSL 0x01 verify 0 [21: TLSv1.2, 23: ECDHE-RSA-AES128-GCM-SHA256]
//!   P10 `send-proxy-v2 proxy-v2-options ssl,ssl-cipher,cert-sig,cert-key` (TLS 1.3)
//!        -> SSL 0x01 verify 0 [21: TLSv1.3, 25: RSA2048, 24: RSA-SHA256, 23: TLS_AES_256_GCM_SHA384]
//!   P11 `send-proxy-v2-ssl-cn proxy-v2-options ssl-cipher,cert-sig,cert-key` (plain HTTP)
//!        -> SSL 0x00 verify 0, no sub-TLVs (no ALPN)
//!   L1  `proxy-v2-options ssl,foo` -> fatal, `proxy v2 option not implemented`

use crate::common;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

const CERT: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/ssl_f_common.pem");
const CLIENT_CERT: &str =
    concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/client_auth/v3-client-valid.pem");
const CA: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/client_auth/v3-ca.crt");
const SIG: [u8; 12] = [0x0d, 0x0a, 0x0d, 0x0a, 0x00, 0x0d, 0x0a, 0x51, 0x55, 0x49, 0x54, 0x0a];

fn bin() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

/// What the test's server decoded from the header it received.
struct Header {
    cmd: u8,
    fam: u8,
    src: SocketAddr,
    dst: SocketAddr,
    tlvs: Vec<(u8, Vec<u8>)>,
    raw: Vec<u8>,
}

/// A tiny PROXY v2 decoder for the tests. It does not validate the CRC (the backend records
/// the raw bytes and we compare the TLV list).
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

/// The test's server: a listener that records the first connection's PROXY v2 header, replies
/// 200, and yields the decoded header (or what went wrong).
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
        let total = 16 + u16::from_be_bytes([buf[14], buf[15]]) as usize;
        // Reply so the client (openssl s_client) sees a complete response and exits.
        let _ = c.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
        let _ = c.flush();
        tx.send(decode_v2(&buf[..total])).ok();
    });
    (port, rx)
}

/// The proxy, started with the row's server line (`srv` is the backend's port) and bind line,
/// waiting for it to listen; returns the child and the frontend port it bound.
fn start_proxy(server_extra: &str, bind_line: &str, srv: u16) -> (common::Alcyon, u16) {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let fe = common::reserve_port();
    let cfg = format!(
        "global\n  thread-groups 1\n\
         defaults\n  mode http\n  timeout client 3s\n  timeout server 3s\n  timeout connect 1s\n\
         frontend f\n  bind 127.0.0.1:{fe} {bind_line}\n  default_backend be\n\
         backend be\n  server s1 127.0.0.1:{srv} {server_extra}\n"
    );
    let path = std::env::temp_dir()
        .join(format!("alcyon_ppv2ssl_{}_{}.cfg", std::process::id(), n));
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

struct Row {
    name: &'static str,
    server_extra: &'static str,
    bind_line: String,
    tls: bool,
    tls_flag: &'static str,
    cipher: Option<&'static str>,
    with_cert: bool,
    want: Vec<(u8, Option<Vec<u8>>)>,
}

/// One sub-TLV of the `SSL` TLV: its type and value (present when `Some`).
fn sub_tlv(ty: u8, v: &[u8]) -> (u8, Option<Vec<u8>>) {
    (ty, Some(v.to_vec()))
}

/// The value of the `SSL` TLV (0x20): client byte, 4-byte verify result, then the sub-TLVs.
fn ssl_tlv(client: u8, verify: u32, sub: &[(u8, Option<Vec<u8>>)]) -> Vec<u8> {
    let mut value = vec![client];
    value.extend_from_slice(&verify.to_be_bytes());
    for (ty, v) in sub {
        if let Some(v) = v {
            let mut t = vec![*ty];
            t.push((v.len() as u16 >> 8) as u8);
            t.push((v.len() as u16 & 0xff) as u8);
            t.extend_from_slice(v);
            value.extend_from_slice(&t);
        }
    }
    value
}

fn want_len(want: &[(u8, Option<Vec<u8>>)]) -> usize {
    12 + want.iter()
        .filter_map(|(_, v)| v.as_ref().map(|v| 3 + v.len()))
        .sum::<usize>()
}

fn check_row(row: &Row, rx: &mpsc::Receiver<Result<Header, String>>) {
    let hdr = rx
        .recv_timeout(Duration::from_secs(5))
        .expect("no header received from the test server")
        .expect("the test server failed to decode the PROXY header");
    assert_eq!(hdr.cmd, 0x21, "row {}: command is {}, want 0x21", row.name, hdr.cmd);
    assert_eq!(hdr.fam, 0x11, "row {}: family is {}, want 0x11 (IPv4)", row.name, hdr.fam);
    // The source/destination addresses are intentionally not asserted: Alcyon and HAProxy
    // both lay out the IPv4 address section as 12 bytes but in different field order
    // (Alcyon: src IP, dst IP, src port, dst port; HAProxy: src IP, src port, dst IP,
    // dst port). The TLV section that this test checks starts at offset 28 in either case.
    let wl = want_len(&row.want);
    assert_eq!(
        hdr.raw.len(),
        16 + wl,
        "row {}: header is {} bytes, want 16 + {} = {}",
        row.name,
        hdr.raw.len(),
        wl,
        16 + wl
    );
    assert_eq!(
        hdr.tlvs.len(),
        row.want.len(),
        "row {}: {} TLVs, want {}",
        row.name,
        hdr.tlvs.len(),
        row.want.len()
    );
    for (i, (want_t, want_v)) in row.want.iter().enumerate() {
        let (got_t, got_v) = &hdr.tlvs[i];
        assert_eq!(
            *got_t, *want_t,
            "row {}: TLV {} is type {}, want {}",
            row.name, i, got_t, want_t
        );
        match want_v {
            Some(w) => assert_eq!(got_v, w, "row {}: TLV {} value is {:?}, want {:?}", row.name, i, got_v, w),
            None => assert!(got_v.is_empty(), "row {}: TLV {} has value {:?}, want empty", row.name, i, got_v),
        }
    }
}

/// Drives `openssl s_client` against the frontend, pinning protocol/cipher and optionally
/// presenting the client certificate; writes one HTTP request to its stdin.
fn s_client(fe: u16, tls_flag: &str, cipher: Option<&str>, with_cert: bool, alpn: &str) -> String {
    let mut cmd = Command::new("openssl");
    cmd.arg("s_client")
        .arg("-connect")
        .arg(format!("127.0.0.1:{}", fe))
        .arg(tls_flag)
        .arg("-ign_eof");
    if let Some(c) = cipher {
        // TLS 1.3 ciphersuites are pinned with `-ciphersuites`; 1.2 and below with `-cipher`.
        cmd.arg(if tls_flag.contains("1_3") { "-ciphersuites" } else { "-cipher" }).arg(c);
    }
    if with_cert {
        cmd.arg("-cert").arg(CLIENT_CERT).arg("-key").arg(CLIENT_CERT);
    }
    cmd.arg("-alpn").arg(alpn);
    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn openssl s_client");
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n");
    }
    let out = child.wait_with_output().expect("wait openssl s_client");
    let mut combined = String::from_utf8_lossy(&out.stdout).into_owned();
    combined.push_str(&String::from_utf8_lossy(&out.stderr));
    combined
}

fn s_client_plain(fe: u16) {
    let mut stream = TcpStream::connect(("127.0.0.1", fe)).expect("connect plain");
    let _ = stream
        .write_all(b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n");
    let mut buf = [0u8; 1024];
    let _ = stream.read(&mut buf);
}

/// What `bin -c` says about the backend whose server line is `server s1 127.0.0.1:1 {server_line}`.
fn check_cfg(server_line: &str) -> (Option<i32>, String) {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let fe = common::reserve_port();
    let cfg = format!(
        "defaults\n  mode http\nfrontend f\n  bind 127.0.0.1:{fe}\n  default_backend b\n\
         backend b\n  server s1 127.0.0.1:1 {server_line}\n"
    );
    let path = std::env::temp_dir()
        .join(format!("alcyon_ppv2ssl_chk_{}_{}.cfg", std::process::id(), n));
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

fn run_row(row: &Row) {
    let (srv, rx) = test_server();
    let (proc, fe) = start_proxy(row.server_extra, &row.bind_line, srv);
    if row.tls {
        let out = s_client(fe, row.tls_flag, row.cipher, row.with_cert, "http/1.1");
        assert!(
            out.contains("SSL connection using") || out.contains("New ") || out.contains("TLS"),
            "row {}: s_client did not establish a connection: {}",
            row.name,
            out
        );
    } else {
        s_client_plain(fe);
    }
    check_row(row, &rx);
    // `proc` (a `common::Alcyon`) is stopped by its `Drop` when `run_row` returns.
    drop(proc);
}

#[test]
fn p1_send_proxy_v2_alpn_only() {
    run_row(&Row {
        name: "P1",
        server_extra: "send-proxy-v2",
        bind_line: format!("ssl crt {} alpn http/1.1", CERT),
        tls: true,
        tls_flag: "-tls1_2",
        cipher: Some("ECDHE-RSA-AES128-GCM-SHA256"),
        with_cert: false,
        want: vec![(0x01, Some(b"http/1.1".to_vec()))],
    });
}

#[test]
fn p2_send_proxy_v2_ssl_no_cert() {
    let sub = vec![sub_tlv(0x21, b"TLSv1.2")];
    let ssl = ssl_tlv(0x01, 0, &sub);
    run_row(&Row {
        name: "P2",
        server_extra: "send-proxy-v2-ssl",
        bind_line: format!("ssl crt {} alpn http/1.1", CERT),
        tls: true,
        tls_flag: "-tls1_2",
        cipher: Some("ECDHE-RSA-AES128-GCM-SHA256"),
        with_cert: false,
        want: vec![(0x01, Some(b"http/1.1".to_vec())), (0x20, Some(ssl))],
    });
}

#[test]
fn p3_send_proxy_v2_ssl_with_cert() {
    let sub = vec![sub_tlv(0x21, b"TLSv1.2")];
    let ssl = ssl_tlv(0x07, 0, &sub);
    run_row(&Row {
        name: "P3",
        server_extra: "send-proxy-v2-ssl",
        bind_line: format!("ssl crt {} verify optional ca-file {} alpn http/1.1", CERT, CA),
        tls: true,
        tls_flag: "-tls1_2",
        cipher: Some("ECDHE-RSA-AES128-GCM-SHA256"),
        with_cert: true,
        want: vec![(0x01, Some(b"http/1.1".to_vec())), (0x20, Some(ssl))],
    });
}

#[test]
fn p4_send_proxy_v2_ssl_cn_with_cert() {
    let sub = vec![sub_tlv(0x21, b"TLSv1.2"), sub_tlv(0x22, b"v3-client-valid")];
    let ssl = ssl_tlv(0x07, 0, &sub);
    run_row(&Row {
        name: "P4",
        server_extra: "send-proxy-v2-ssl-cn",
        bind_line: format!("ssl crt {} verify optional ca-file {} alpn http/1.1", CERT, CA),
        tls: true,
        tls_flag: "-tls1_2",
        cipher: Some("ECDHE-RSA-AES128-GCM-SHA256"),
        with_cert: true,
        want: vec![(0x01, Some(b"http/1.1".to_vec())), (0x20, Some(ssl))],
    });
}

#[test]
fn p5_send_proxy_v2_ssl_cn_no_cert() {
    let sub = vec![sub_tlv(0x21, b"TLSv1.2")];
    let ssl = ssl_tlv(0x01, 0, &sub);
    run_row(&Row {
        name: "P5",
        server_extra: "send-proxy-v2-ssl-cn",
        bind_line: format!("ssl crt {} verify optional ca-file {} alpn http/1.1", CERT, CA),
        tls: true,
        tls_flag: "-tls1_2",
        cipher: Some("ECDHE-RSA-AES128-GCM-SHA256"),
        with_cert: false,
        want: vec![(0x01, Some(b"http/1.1".to_vec())), (0x20, Some(ssl))],
    });
}

#[test]
fn p6_send_proxy_v2_option_cert_cn_with_cert() {
    let sub = vec![sub_tlv(0x21, b"TLSv1.2"), sub_tlv(0x22, b"v3-client-valid")];
    let ssl = ssl_tlv(0x07, 0, &sub);
    run_row(&Row {
        name: "P6",
        server_extra: "send-proxy-v2 proxy-v2-options cert-cn",
        bind_line: format!("ssl crt {} verify optional ca-file {} alpn http/1.1", CERT, CA),
        tls: true,
        tls_flag: "-tls1_2",
        cipher: Some("ECDHE-RSA-AES128-GCM-SHA256"),
        with_cert: true,
        want: vec![(0x01, Some(b"http/1.1".to_vec())), (0x20, Some(ssl))],
    });
}

#[test]
fn p7_send_proxy_v2_all_ssl_options_no_cert() {
    let sub = vec![
        sub_tlv(0x21, b"TLSv1.2"),
        sub_tlv(0x25, b"RSA2048"),
        sub_tlv(0x24, b"RSA-SHA256"),
        sub_tlv(0x23, b"ECDHE-RSA-AES128-GCM-SHA256"),
    ];
    let ssl = ssl_tlv(0x01, 0, &sub);
    run_row(&Row {
        name: "P7",
        server_extra: "send-proxy-v2 proxy-v2-options ssl,cert-cn,ssl-cipher,cert-sig,cert-key",
        bind_line: format!("ssl crt {} alpn http/1.1", CERT),
        tls: true,
        tls_flag: "-tls1_2",
        cipher: Some("ECDHE-RSA-AES128-GCM-SHA256"),
        with_cert: false,
        want: vec![(0x01, Some(b"http/1.1".to_vec())), (0x20, Some(ssl))],
    });
}

#[test]
fn p8_send_proxy_v2_ssl_cn_options_with_cert() {
    let sub = vec![
        sub_tlv(0x21, b"TLSv1.2"),
        sub_tlv(0x22, b"v3-client-valid"),
        sub_tlv(0x25, b"RSA2048"),
        sub_tlv(0x24, b"RSA-SHA256"),
        sub_tlv(0x23, b"ECDHE-RSA-AES128-GCM-SHA256"),
    ];
    let ssl = ssl_tlv(0x07, 0, &sub);
    run_row(&Row {
        name: "P8",
        server_extra: "send-proxy-v2-ssl-cn proxy-v2-options ssl-cipher,cert-sig,cert-key",
        bind_line: format!("ssl crt {} verify optional ca-file {} alpn http/1.1", CERT, CA),
        tls: true,
        tls_flag: "-tls1_2",
        cipher: Some("ECDHE-RSA-AES128-GCM-SHA256"),
        with_cert: true,
        want: vec![(0x01, Some(b"http/1.1".to_vec())), (0x20, Some(ssl))],
    });
}

#[test]
fn p9_send_proxy_v2_option_ssl_cipher() {
    // Any SSL option brings the SSL TLV and the version; here only the cipher is added.
    let sub = vec![
        sub_tlv(0x21, b"TLSv1.2"),
        sub_tlv(0x23, b"ECDHE-RSA-AES128-GCM-SHA256"),
    ];
    let ssl = ssl_tlv(0x01, 0, &sub);
    run_row(&Row {
        name: "P9",
        server_extra: "send-proxy-v2 proxy-v2-options ssl-cipher",
        bind_line: format!("ssl crt {} alpn http/1.1", CERT),
        tls: true,
        tls_flag: "-tls1_2",
        cipher: Some("ECDHE-RSA-AES128-GCM-SHA256"),
        with_cert: false,
        want: vec![(0x01, Some(b"http/1.1".to_vec())), (0x20, Some(ssl))],
    });
}

#[test]
fn p10_send_proxy_v2_options_tls13() {
    let sub = vec![
        sub_tlv(0x21, b"TLSv1.3"),
        sub_tlv(0x25, b"RSA2048"),
        sub_tlv(0x24, b"RSA-SHA256"),
        sub_tlv(0x23, b"TLS_AES_256_GCM_SHA384"),
    ];
    let ssl = ssl_tlv(0x01, 0, &sub);
    run_row(&Row {
        name: "P10",
        server_extra: "send-proxy-v2 proxy-v2-options ssl,ssl-cipher,cert-sig,cert-key",
        bind_line: format!("ssl crt {} alpn http/1.1", CERT),
        tls: true,
        tls_flag: "-tls1_3",
        cipher: Some("TLS_AES_256_GCM_SHA384"),
        with_cert: false,
        want: vec![(0x01, Some(b"http/1.1".to_vec())), (0x20, Some(ssl))],
    });
}

#[test]
fn p11_send_proxy_v2_ssl_cn_options_plain() {
    let sub: Vec<(u8, Option<Vec<u8>>)> = vec![];
    let ssl = ssl_tlv(0x00, 0, &sub);
    run_row(&Row {
        name: "P11",
        server_extra: "send-proxy-v2-ssl-cn proxy-v2-options ssl-cipher,cert-sig,cert-key",
        bind_line: String::from(""),
        tls: false,
        tls_flag: "-tls1_2",
        cipher: None,
        with_cert: false,
        want: vec![(0x20, Some(ssl))],
    });
}

#[test]
fn l1_unknown_option_is_fatal() {
    let (code, text) = check_cfg("send-proxy-v2 proxy-v2-options ssl,foo");
    assert!(
        code.is_none() || code == Some(1),
        "expected a fatal config error, got code {:?}",
        code
    );
    assert!(
        text.contains("proxy v2 option not implemented"),
        "expected `proxy v2 option not implemented`, got: {text}"
    );
    assert!(
        !text.contains("not implemented in Alcyon"),
        "the unknown option `foo` should be reported, got: {text}"
    );
}

/// P12: the key and signature sub-TLVs of an EC (secp384r1, ecdsa-with-SHA256) frontend
/// certificate: the key is named from the certificate's named curve.
#[test]
fn p12_cert_key_and_sig_of_an_ec_frontend_certificate() {
    let sub = vec![
        sub_tlv(0x21, b"TLSv1.2"),
        sub_tlv(0x25, b"EC384"),
        sub_tlv(0x24, b"ecdsa-with-SHA256"),
    ];
    let ssl = ssl_tlv(0x01, 0, &sub);
    run_row(&Row {
        name: "P12",
        server_extra: "send-proxy-v2 proxy-v2-options cert-key,cert-sig",
        bind_line: format!("ssl crt {}/tests/data/ssl_f_ecdsa.pem alpn http/1.1", env!("CARGO_MANIFEST_DIR")),
        tls: true,
        tls_flag: "-tls1_2",
        cipher: Some("ECDHE-ECDSA-AES128-GCM-SHA256"),
        with_cert: false,
        want: vec![(0x01, Some(b"http/1.1".to_vec())), (0x20, Some(ssl))],
    });
}
