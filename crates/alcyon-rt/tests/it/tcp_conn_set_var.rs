// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
//
//! `set-var`, `set-var-fmt` and `unset-var` in `tcp-request connection`: these were
//! refused by Alcyon with `unknown tcp-request connection action <...>` but are accepted by
//! HAProxy (3.5-dev11), and a `sess.` or `proc.` variable set there is seen by every later
//! rule of the session. The same three actions already work in `tcp-request session`,
//! `tcp-request content` and `http-request`; this test asserts that `tcp-request connection`
//! behaves exactly like the others, so the same parser and the same evaluation serve every
//! rule set (no third copy).
//!
//! One test per row of the case (V1-V8, L1-L3). Each runtime row starts the binary, sends two
//! requests over one keep-alive connection and one request over a second connection, and
//! asserts its header on all three responses (V8: the second request on the first connection
//! repeats every header of the first).
//!
//! With `T281_ORACLE=<haproxy>` the very same rows run against HAProxy itself (the oracle is
//! the judge; a row the oracle does not pass is a wrong row, not a pass).

use crate::common;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::process::{Command, Stdio};
use std::time::Duration;

/// The binary under test: the oracle when `T281_ORACLE` is set, alcyon otherwise.
fn bin() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

/// The ten rules, in the oracle's order.
const RULES: &[&str] = &[
    "tcp-request connection set-var(sess.s) src",
    "tcp-request connection set-var(proc.p) int(7)",
    "tcp-request connection set-var(txn.t) int(3)",
    "tcp-request connection set-var(req.r) int(4)",
    "tcp-request connection set-var-fmt(sess.f) \"x%[dst_port]\"",
    "tcp-request connection set-var(sess.n) int(5)",
    "tcp-request connection set-var(sess.n,ifnotset) int(6)",
    "tcp-request connection set-var(sess.u) int(8)",
    "tcp-request connection unset-var(sess.u)",
    "tcp-request connection set-var(sess.c) int(9) if { src 10.0.0.1 }",
];

const DEFAULTS: &str =
    "global\n    thread-groups 1\ndefaults\n    mode http\n    timeout client 1s\n    timeout server 1s\n    timeout connect 1s\n";

fn runtime_config(port: u16) -> String {
    let mut s = format!("{DEFAULTS}frontend f\n    bind 127.0.0.1:{port}\n");
    for r in RULES {
        s.push_str(&format!("    {r}\n"));
    }
    s.push_str("    http-request return status 200 hdr s \"%[var(sess.s)]\" hdr p \"%[var(proc.p)]\" hdr t \"<%[var(txn.t)]>\" hdr r \"<%[var(req.r)]>\" hdr f \"%[var(sess.f)]\" hdr n \"%[var(sess.n)]\" hdr u \"<%[var(sess.u)]>\" hdr c \"<%[var(sess.c)]>\"\n");
    s
}

/// One parsed response: the status and the headers, names lowercased.
struct Resp {
    status: u16,
    headers: Vec<(String, String)>,
}

impl Resp {
    fn get(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str())
    }
}

/// Send one `GET /` on `stream` and read exactly one response (headers + `content-length`).
fn get(stream: &mut TcpStream) -> Resp {
    stream
        .write_all(b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: keep-alive\r\n\r\n")
        .expect("write request");
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let head_end = loop {
        if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break p + 4;
        }
        let n = stream.read(&mut chunk).unwrap_or(0);
        assert!(n > 0, "connection closed before a full response head: {:?}", String::from_utf8_lossy(&buf));
        buf.extend_from_slice(&chunk[..n]);
    };
    let head = String::from_utf8_lossy(&buf[..head_end]).to_string();
    let mut lines = head.lines();
    let status = lines.next().and_then(|l| l.split_whitespace().nth(1)).and_then(|s| s.parse().ok()).unwrap_or(0);
    let headers: Vec<(String, String)> = lines
        .filter_map(|l| l.split_once(':'))
        .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_string()))
        .collect();
    let len: usize = headers.iter().find(|(k, _)| k == "content-length").and_then(|(_, v)| v.parse().ok()).unwrap_or(0);
    while buf.len() < head_end + len {
        let n = stream.read(&mut chunk).unwrap_or(0);
        assert!(n > 0, "connection closed inside the body");
        buf.extend_from_slice(&chunk[..n]);
    }
    Resp { status, headers }
}

/// The three responses of a runtime row, the bind port and the proxy's stderr.
struct Exchange {
    port: u16,
    /// Connection 1, requests 1 and 2 (keep-alive); connection 2, request 1.
    resps: [Resp; 3],
    stderr: String,
}

fn exchange() -> Exchange {
    let port = common::reserve_port();
    let dir = std::env::temp_dir().join(format!("tcp-conn-set-var-{}-{port}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let cfg = dir.join("cfg.txt");
    std::fs::write(&cfg, runtime_config(port)).unwrap();

    let mut child = Command::new(bin())
        .arg("-f")
        .arg(&cfg)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn");
    let mut err = child.stderr.take().unwrap();
    let stderr_thread = std::thread::spawn(move || {
        let mut s = String::new();
        let _ = err.read_to_string(&mut s);
        s
    });
    let listening = common::wait_listening(std::net::SocketAddr::from(([127, 0, 0, 1], port)));
    let resps = listening.then(|| {
        let conn = || {
            let s = TcpStream::connect(("127.0.0.1", port)).expect("connect");
            s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            s
        };
        let mut c1 = conn();
        let a = get(&mut c1);
        let b = get(&mut c1);
        let mut c2 = conn();
        let c = get(&mut c2);
        [a, b, c]
    });
    common::stop(&mut child);
    let stderr = stderr_thread.join().unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    let resps = resps.unwrap_or_else(|| panic!("proxy did not listen\nstderr: {stderr}"));
    Exchange { port, resps, stderr }
}

const WHICH: [&str; 3] = ["connection 1 request 1", "connection 1 request 2", "connection 2 request 1"];

/// Every response is a `200` whose header `name` is `want`.
fn assert_header(row: &str, name: &str, want: &str) {
    let ex = exchange();
    let want = want.replace("<port>", &ex.port.to_string());
    for (r, which) in ex.resps.iter().zip(WHICH) {
        assert_eq!(r.status, 200, "{row}: {which} status\nstderr: {}", ex.stderr);
        assert_eq!(r.get(name), Some(want.as_str()), "{row}: {which} header {name}\nstderr: {}", ex.stderr);
    }
}

#[test]
fn v1_a_sess_variable_from_a_fetch_reaches_http_request() {
    assert_header("V1", "s", "127.0.0.1");
}

#[test]
fn v2_a_proc_variable() {
    assert_header("V2", "p", "7");
}

#[test]
fn v3_txn_and_req_variables_set_nothing() {
    assert_header("V3", "t", "<>");
    assert_header("V3", "r", "<>");
}

#[test]
fn v4_set_var_fmt() {
    assert_header("V4", "f", "x<port>");
}

#[test]
fn v5_ifnotset_keeps_the_first_value() {
    assert_header("V5", "n", "5");
}

#[test]
fn v6_unset_var() {
    assert_header("V6", "u", "<>");
}

#[test]
fn v7_a_rule_whose_condition_does_not_match_sets_nothing() {
    assert_header("V7", "c", "<>");
}

#[test]
fn v8_the_second_request_on_the_same_connection_sees_the_same_variables() {
    let ex = exchange();
    let [first, second, _] = &ex.resps;
    assert_eq!(second.status, 200, "V8 status\nstderr: {}", ex.stderr);
    for name in ["s", "p", "t", "r", "f", "n", "u", "c"] {
        assert!(first.get(name).is_some(), "V8: header {name} missing on request 1\nstderr: {}", ex.stderr);
        assert_eq!(second.get(name), first.get(name), "V8: header {name}\nstderr: {}", ex.stderr);
    }
}

/// `<bin> -c -f` on a frontend holding `rule` alone: the exit code and stderr.
fn load_check(rule: &str) -> (i32, String) {
    let port = common::reserve_port();
    let dir = std::env::temp_dir().join(format!("tcp-conn-set-var-lc-{}-{port}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let cfg = dir.join("cfg.txt");
    std::fs::write(&cfg, format!("{DEFAULTS}frontend f\n    bind 127.0.0.1:{port}\n    {rule}\n")).unwrap();
    let out = Command::new(bin()).arg("-c").arg("-f").arg(&cfg).output().expect("run");
    let _ = std::fs::remove_dir_all(&dir);
    (out.status.code().unwrap_or(-1), String::from_utf8_lossy(&out.stderr).to_string())
}

fn assert_refused(row: &str, rule: &str, msg: &str) {
    let (code, stderr) = load_check(rule);
    assert_ne!(code, 0, "{row}: {rule:?} should be refused\nstderr: {stderr}");
    assert!(stderr.contains(msg), "{row}: {rule:?} stderr missing {msg:?}\nstderr: {stderr}");
}

#[test]
fn l1_each_rule_loads_alone() {
    for rule in RULES {
        let (code, stderr) = load_check(rule);
        assert_eq!(code, 0, "L1: {rule:?} should load\nstderr: {stderr}");
    }
}

#[test]
fn l2_a_request_header_fetch_is_refused() {
    assert_refused(
        "L2",
        "tcp-request connection set-var(sess.a) req.hdr(host)",
        "fetch method 'set-var(sess.a)' extracts information from 'HTTP request headers', none of which is available here",
    );
}

#[test]
fn l3_a_client_side_connection_fetch_is_refused() {
    assert_refused(
        "L3",
        "tcp-request connection set-var(sess.a) ssl_fc",
        "fetch method 'set-var(sess.a)' extracts information from 'client-side connection', none of which is available here",
    );
}

/// Every client-side connection fetch (`SMP_USE_L5CLI`) Alcyon knows. HAProxy 3.5-dev11
/// refuses each of the 92 such fetches in `tcp-request connection` with "client-side
/// connection" (measured 12-06); `fc_settings_streams_limit` is refused by Alcyon with its
/// own "not implemented" text and is left out.
const CLIENT_SIDE: &[&str] = &[
    "ssl_c_ca_err", "ssl_c_err", "ssl_c_used", "ssl_c_verify", "ssl_fc", "ssl_fc_alpn", "ssl_fc_cipher",
    "ssl_fc_cipherlist_bin", "ssl_fc_cipherlist_hex", "ssl_fc_cipherlist_str", "ssl_fc_cipherlist_xxh",
    "ssl_fc_ecformats_bin", "ssl_fc_eclist_bin", "ssl_fc_err", "ssl_fc_err_str", "ssl_fc_extlist_bin",
    "ssl_fc_is_resumed", "ssl_fc_protocol", "ssl_fc_protocol_hello_id", "ssl_fc_sigalgs_bin", "ssl_fc_sni",
    "ssl_fc_supported_versions_bin", "ssl_f_der", "ssl_f_i_dn", "ssl_f_key_alg", "ssl_f_notafter",
    "ssl_f_notbefore", "ssl_f_s_dn", "ssl_f_serial", "ssl_f_sha1", "ssl_f_sig_alg", "ssl_f_version",
];

#[test]
fn l3_every_client_side_connection_fetch_is_refused() {
    for f in CLIENT_SIDE {
        assert_refused(
            "L3",
            &format!("tcp-request connection set-var(sess.a) {f}"),
            "fetch method 'set-var(sess.a)' extracts information from 'client-side connection', none of which is available here",
        );
    }
}
