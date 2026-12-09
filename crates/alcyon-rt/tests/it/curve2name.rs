// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! `curve2name(<format>)` sample converter: translate TLS elliptic-curve / named-group
//! names or numeric IANA group IDs between IANA, ANSI and NIST naming conventions.
//!
//! Every expected value was measured on the reference binary, `HAProxy 3.5-dev11`
//! (`/var/tmp/qwen-next-eval/oracle/haproxy`, 2026-12-06), from `reg-tests/ssl/curve2name.vtc`.
//! Set `T281_ORACLE=/path/to/haproxy` to run the same rows against `HAProxy` (all rows pass).

use crate::common;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

fn bin() -> String {
    std::env::var("T281_ORACLE")
        .or_else(|_| std::env::var("ALCYON_BIN"))
        .unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

struct Proxy {
    child: Child,
    fe: SocketAddr,
    _cfg: std::path::PathBuf,
}

impl Drop for Proxy {
    fn drop(&mut self) {
        common::stop(&mut self.child);
        let _ = std::fs::remove_file(&self._cfg);
    }
}

fn cfg(fe: SocketAddr) -> String {
    format!(
        "defaults\n  mode http\n  timeout connect 5s\n  timeout client 5s\n  timeout server 5s\n\
         frontend fe\n  bind {fe}\n  http-request return status 200 hdr x-iana %[req.hdr(curve),curve2name(IANA)] hdr x-ansi %[req.hdr(curve),curve2name(ANSI)] hdr x-nist %[req.hdr(curve),curve2name(NiSt)] hdr x-id-iana %[req.hdr(group),add(0),curve2name(IANA)] hdr x-id-ansi %[req.hdr(group),add(0),curve2name(ANSI)] hdr x-id-nist %[req.hdr(group),add(0),curve2name(NiSt)] hdr x-bin %[bin(0017),hex,hex2i,curve2name(iana)]\n"
    )
}

fn start(fe: SocketAddr) -> Proxy {
    let cfg = cfg(fe);
    let path = std::env::temp_dir().join(format!("curve2name_{}_{}.cfg", std::process::id(), fe.port()));
    std::fs::write(&path, &cfg).expect("write cfg");
    let mut child = Command::new(bin())
        .arg("-f")
        .arg(&path)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn");
    if !common::wait_listening(fe) {
        let mut err = String::new();
        if let Some(mut pipe) = child.stderr.take() {
            let _ = pipe.read_to_string(&mut err);
        }
        let _ = child.kill();
        let _ = child.wait();
        panic!("never listened on {fe} with:\n{cfg}\nstderr:\n{err}");
    }
    Proxy { child, fe, _cfg: path }
}

/// One request; the whole raw answer.
fn get(fe: SocketAddr, req: &[u8]) -> Vec<u8> {
    let mut s = TcpStream::connect_timeout(&fe, Duration::from_secs(2)).expect("connect");
    s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    s.write_all(req).unwrap();
    let mut out = Vec::new();
    let _ = s.read_to_end(&mut out);
    out
}

/// The value of response header `name` (case-insensitive), or `None` if absent.
fn header(resp: &[u8], name: &str) -> Option<String> {
    let text = String::from_utf8_lossy(resp).into_owned();
    let head = text.split("\r\n\r\n").next().unwrap_or("");
    for line in head.split("\r\n").skip(1) {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case(name) {
                return Some(v.trim().to_string());
            }
        }
    }
    None
}

fn request(fe: SocketAddr, hdr: &str) -> Vec<u8> {
    let req = format!("GET / HTTP/1.1\r\nHost: h\r\n{hdr}\r\nConnection: close\r\n\r\n");
    get(fe, req.as_bytes())
}

/// One row: the request header, and the expected (x-iana, x-ansi, x-nist) for the `curve:`
/// form (`None` = do not check).
struct Row {
    n: u8,
    hdr: &'static str,
    iana: Option<&'static str>,
    ansi: Option<&'static str>,
    nist: Option<&'static str>,
}

#[test]
fn curve2name_rows() {
    let fe = common::reserve_addr();
    let proxy = start(fe);

    let rows: &[Row] = &[
        // V1: ANSI input translated to all 3 formats.
        Row { n: 1, hdr: "curve: prime256v1", iana: Some("secp256r1"), ansi: Some("prime256v1"), nist: Some("P-256") },
        // V2: case-insensitive NIST input.
        Row { n: 2, hdr: "curve: p-192", iana: Some("secp192r1"), ansi: Some("prime192v1"), nist: Some("P-192") },
        // V3: IANA input.
        Row { n: 3, hdr: "curve: secp384r1", iana: Some("secp384r1"), ansi: Some("secp384r1"), nist: Some("P-384") },
        // V4: curve with no distinct ANSI/NIST name passes the input through.
        Row { n: 4, hdr: "curve: X25519", iana: Some("x25519"), ansi: Some("X25519"), nist: Some("X25519") },
        // V5: alias `ecdh_x448` maps to IANA `x448`.
        Row { n: 5, hdr: "curve: ecdh_x448", iana: Some("x448"), ansi: None, nist: None },
        // V6: post-quantum group name.
        Row { n: 6, hdr: "curve: MLKEM768", iana: Some("MLKEM768"), ansi: None, nist: None },
        // V7: unknown string passes through unchanged.
        Row { n: 7, hdr: "curve: secp256r1-extra", iana: Some("secp256r1-extra"), ansi: Some("secp256r1-extra"), nist: Some("secp256r1-extra") },
    ];

    let mut bad = Vec::new();
    for row in rows {
        let resp = request(proxy.fe, row.hdr);
        for (name, want) in [("x-iana", row.iana), ("x-ansi", row.ansi), ("x-nist", row.nist)] {
            if let Some(want) = want {
                let got = header(&resp, name);
                if got.as_deref() != Some(want) {
                    bad.push(format!("V{} ({}): {name} = {got:?}, want {want:?} (raw: {})", row.n, row.hdr, String::from_utf8_lossy(&resp)));
                }
            }
        }
    }
    assert!(bad.is_empty(), "{}", bad.join("\n"));
}

#[test]
fn curve2name_group_rows() {
    let fe = common::reserve_addr();
    let proxy = start(fe);

    // (hdr, x-id-iana, x-id-ansi, x-id-nist, x-bin): None = do not check.
    let rows: &[(&str, Option<&str>, Option<&str>, Option<&str>, Option<&str>)] = &[
        // V8: integer TLS group ID 23.
        ("group: 23", Some("secp256r1"), Some("prime256v1"), Some("P-256"), Some("secp256r1")),
        // V9: integer ID 29 has an IANA name only.
        ("group: 29", Some("x25519"), Some("29"), Some("29"), None),
        // V10: unknown or out-of-range IDs pass through as decimal string.
        ("group: 65535", Some("65535"), Some("65535"), Some("65535"), None),
        ("group: -1", Some("-1"), None, None, None),
        ("group: 4294967319", Some("4294967319"), None, None, None),
    ];

    let mut bad = Vec::new();
    for (hdr, iana, ansi, nist, bin) in rows {
        let resp = request(proxy.fe, hdr);
        for (name, want) in [("x-id-iana", *iana), ("x-id-ansi", *ansi), ("x-id-nist", *nist), ("x-bin", *bin)] {
            if let Some(want) = want {
                let got = header(&resp, name);
                if got.as_deref() != Some(want) {
                    bad.push(format!("{hdr}: {name} = {got:?}, want {want:?} (raw: {})", String::from_utf8_lossy(&resp)));
                }
            }
        }
    }
    assert!(bad.is_empty(), "{}", bad.join("\n"));
}

// --- load checks (-c -f) ---------------------------------------------------

fn run_check(cfg: &str) -> (i32, String) {
    let path = std::env::temp_dir().join(format!("curve2name_check_{}.cfg", std::process::id()));
    std::fs::write(&path, cfg).expect("write cfg");
    let out = Command::new(bin())
        .args(["-c", "-f"])
        .arg(&path)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .output()
        .expect("run -c");
    let _ = std::fs::remove_file(&path);
    (out.status.code().unwrap_or(-1), String::from_utf8_lossy(&out.stderr).into_owned())
}

fn check_cfg(expr: &str) -> String {
    format!(
        "defaults\n  mode http\n  timeout connect 5s\n  timeout client 5s\n  timeout server 5s\n\
         frontend fe\n  bind 127.0.0.1:1\n  http-request return status 200 hdr x-iana %[{expr}]\n"
    )
}

#[test]
fn curve2name_load_checks() {
    // L1: missing argument.
    let (rc, err) = run_check(&check_cfg("str(prime256v1),curve2name"));
    assert!(rc != 0, "L1: expected refusal, got rc {rc}: {err}");
    assert!(err.contains("invalid args in converter 'curve2name' : expected 'iana', 'ansi' or 'nist'."),
        "L1: stderr: {err}");

    // L2: bogus argument.
    let (rc, err) = run_check(&check_cfg("str(prime256v1),curve2name(BOGUS)"));
    assert!(rc != 0, "L2: expected refusal, got rc {rc}: {err}");
    assert!(err.contains("invalid args in converter 'curve2name' : expected 'iana', 'ansi' or 'nist'."),
        "L2: stderr: {err}");

    // L3: valid argument.
    let (rc, err) = run_check(&check_cfg("str(prime256v1),curve2name(IANA)"));
    assert_eq!(rc, 0, "L3: stderr: {err}");
}

// Keep the helper used: the frontend must listen before the rows run.
#[allow(dead_code)]
fn _unused(proxy: &Proxy) -> Duration {
    let _ = proxy;
    let _ = Instant::now();
    Duration::from_millis(1)
}
