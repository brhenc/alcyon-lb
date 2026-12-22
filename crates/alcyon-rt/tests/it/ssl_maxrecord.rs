// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
//! Global `tune.ssl.maxrecord <n>` and `tune.ssl.hard-maxrecord <n>`: cap the size of the TLS
//! records the proxy *sends*, in bytes of plaintext.
//!
//! `tune.ssl.maxrecord` limits every record to `<n>` bytes of plaintext (so a client can start
//! decrypting a page before the whole 16 kB record arrives); `tune.ssl.hard-maxrecord` sets a
//! cap no record ever exceeds. A record carries the plaintext plus a content type and a 16-byte
//! tag (17 bytes of overhead in TLS 1.3), so an `n` limit produces records of `n + 17` on the
//! wire.
//!
//! Measured on the `HAProxy` 3.5-dev11 oracle (TLS 1.3, the client's default suite) with a 12000
//! byte body, so the response (head and body) is 12087 bytes of plaintext. The client sends one
//! `GET` with `connection: close`; the test reads the lengths from the TLS record headers the
//! proxy sends (5 bytes: type, version, 2-byte length; type 23 is application data). Only the
//! records carrying the response are compared; the session tickets the proxy sends before it are
//! smaller than every limit here (except that, when the hard cap is low, one of them is split and
//! contributes a single record at the limit size -- which is why the test counts the *longest
//! contiguous run* of records at the limit size, not the total, so it matches the oracle's
//! response-record count on both implementations).
//!
//! | # | `<global>` | application-data records carrying the response (on-wire lengths) |
//! |---|------------|------------------------------------------------------------------|
//! | R1 | (none) | one record of 12104 |
//! | R2 | `tune.ssl.maxrecord 1400` | eight records of 1417, then one of 904 |
//! | R3 | `tune.ssl.hard-maxrecord 1000` | twelve records of 1017, then one of 104 |
//! | R4 | `maxrecord 5000` + `hard-maxrecord 1000` | as R3 (the hard cap wins) |
//!
//! Set `T281_ORACLE=/path/to/haproxy` to run these tests against `HAProxy`: it passes all.

use std::io::Write;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::path::Path;
use std::process::{Command, Stdio};
use tempfile::NamedTempFile;

use crate::common;

/// The binary under test: `HAProxy` when `T281_ORACLE` is set, Alcyon otherwise.
#[must_use]
fn bin() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

/// Run `bin -c -f <cfg>` and return (exit code, combined stdout+stderr).
fn check(cfg: &str) -> (Option<i32>, String) {
    let mut f = NamedTempFile::new().expect("tmp");
    f.write_all(cfg.as_bytes()).expect("cfg");
    let out = Command::new(bin()).arg("-c").arg("-f").arg(f.path()).output().expect("alcyon -c");
    (out.status.code(), format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr)))
}

/// A self-signed cert for `localhost` as a PEM (cert + key) in a temp dir.
fn certs() -> tempfile::TempDir {
    let dir = tempfile::tempdir().expect("dir");
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).expect("cert");
    std::fs::write(dir.path().join("both.pem"), format!("{}{}", cert.cert.pem(), cert.key_pair.serialize_pem())).expect("both");
    dir
}

/// A 12000 byte body file, matching the oracle measurement (12087 bytes of plaintext response).
/// The content is non-null so neither implementation truncates it.
fn body_file() -> NamedTempFile {
    let mut f = NamedTempFile::new().expect("body");
    f.write_all(&[b'a'; 12000]).expect("write body");
    f
}

/// The config text with `global` holding `global_opts`, a TLS frontend that returns `body`.
fn config_text(global_opts: &str, port: u16, cert: &Path, body: &Path) -> String {
    format!(
        "global\n  thread-groups 1\n  {global_opts}\ndefaults\n  mode http\n  timeout client 3s\n  \
         timeout server 3s\n  timeout connect 1s\nfrontend f\n  bind 127.0.0.1:{port} ssl crt {cert}\n\
         http-request return status 200 content-type text/plain file {body}\n",
        cert = cert.display(), body = body.display()
    )
}

/// The longest run of consecutive records whose wire length is exactly `size`. The response is a
/// contiguous run of full-size records (followed by one short tail record), so this is the
/// response-record count; a session ticket that is split by the limit can only add a single
/// full-size record (never a run longer than the response).
fn longest_run_at(lens: &[usize], size: usize) -> usize {
    let (mut best, mut cur) = (0usize, 0usize);
    for &l in lens {
        if l == size {
            cur += 1;
            if cur > best {
                best = cur;
            }
        } else {
            cur = 0;
        }
    }
    best
}

/// A byte-forwarding tap: it records the raw bytes the proxy sends to the TLS client (so the TLS
/// record headers can be measured) and plays the client to the proxy. Runs as a subprocess; the
/// parent passes the proxy port and reads the app-data record lengths from its stdout.
const PY_HELPER: &str = r#"import socket, ssl, sys, threading

def main():
    port = int(sys.argv[1])
    pin_version = sys.argv[2] if len(sys.argv) > 2 else None
    pin_cipher = sys.argv[3] if len(sys.argv) > 3 else None
    received = []
    tap_port = [0]
    ready = threading.Event()

    def tap():
        l = socket.socket()
        l.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        l.bind(("127.0.0.1", 0))
        tap_port[0] = l.getsockname()[1]
        l.listen(1)
        ready.set()
        client, _ = l.accept()
        server = socket.socket()
        server.connect(("127.0.0.1", port))
        def fwd(src, dst, record):
            try:
                while True:
                    d = src.recv(65536)
                    if not d:
                        break
                    if record:
                        received.append(d)
                    dst.sendall(d)
            except OSError:
                pass
            finally:
                try:
                    dst.shutdown(socket.SHUT_WR)
                except OSError:
                    pass
        t1 = threading.Thread(target=fwd, args=(client, server, False))
        t2 = threading.Thread(target=fwd, args=(server, client, True))
        t1.start()
        t2.start()
        t1.join()
        t2.join()
        for s in (l, client, server):
            try:
                s.close()
            except OSError:
                pass

    tap_thread = threading.Thread(target=tap, daemon=True)
    tap_thread.start()
    ready.wait(10)
    tp = tap_port[0]

    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    if pin_version == "tls12":
        ctx.maximum_version = ssl.TLSVersion.TLSv1_2
    if pin_cipher:
        ctx.set_ciphers(pin_cipher)
    s = socket.create_connection(("127.0.0.1", tp))
    ss = ctx.wrap_socket(s, server_hostname="localhost")
    ss.settimeout(3)
    ss.sendall(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
    while True:
        try:
            d = ss.recv(65536)
        except (socket.timeout, ssl.SSLError, OSError):
            break
        if not d:
            break
    ss.close()
    tap_thread.join(timeout=5)

    data = b"".join(received)
    lens = []
    i = 0
    while i + 5 <= len(data):
        rtype = data[i]
        rlen = int.from_bytes(data[i+3:i+5], "big")
        if rtype == 23:
            lens.append(rlen)
        i += 5 + rlen
    print(" ".join(str(x) for x in lens))

if __name__ == "__main__":
    main()
"#;

/// Starts the proxy with `global_opts`, waits for it to listen, runs the tap exchange, and returns
/// the app-data record lengths the proxy sent.
fn wire_records(global_opts: &str) -> Vec<usize> {
    wire_records_pinned(global_opts, None, None)
}

/// As [`wire_records`], with the client pinned to a version (`"tls12"`) and/or a cipher.
fn wire_records_pinned(global_opts: &str, version: Option<&str>, cipher: Option<&str>) -> Vec<usize> {
    let dir = certs();
    let cert = dir.path().join("both.pem");
    let body = body_file();
    let port = common::reserve_port();
    let mut cfg = NamedTempFile::new().expect("cfg");
    cfg.write_all(config_text(global_opts, port, &cert, body.path()).as_bytes()).expect("cfg");
    let mut child = Command::new(bin())
        .arg("-f")
        .arg(cfg.path())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn");
    if !common::wait_listening(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port))) {
        // The proxy exited before it could listen -- e.g. it rejected the configuration.
        let out = child.wait_with_output().expect("wait");
        panic!("proxy did not listen; stderr: {}", String::from_utf8_lossy(&out.stderr));
    }
    let mut py = NamedTempFile::new().expect("py");
    py.write_all(PY_HELPER.as_bytes()).expect("py");
    let mut py_cmd = Command::new("python3");
    py_cmd.arg(py.path()).arg(port.to_string());
    if let Some(v) = version { py_cmd.arg(v); } else { py_cmd.arg(""); }
    if let Some(c) = cipher { py_cmd.arg(c); } else { py_cmd.arg(""); }
    let out = py_cmd.output().expect("python3");
    common::stop(&mut child);
    if !out.status.success() {
        panic!("python3 tap failed: stdout={} stderr={}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    }
    // The helper parses the record headers and prints the app-data lengths, one per token.
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    stdout
        .split_whitespace()
        .map(|s| s.parse::<usize>().expect("record length"))
        .collect()
}

/// One wire row with a limit: the largest record must be exactly `limit + 17` (the limit applied)
/// and the response must be split into a contiguous run of `expected_run` such records.
fn wire_row(global_opts: &str, limit_wire: usize, expected_run: usize) {
    let lens = wire_records(global_opts);
    let largest = *lens.iter().max().expect("no app-data records");
    assert_eq!(largest, limit_wire, "largest record is {largest}, expected {limit_wire}; all: {lens:?}");
    let run = longest_run_at(&lens, limit_wire);
    assert_eq!(run, expected_run, "longest run of {limit_wire}-byte records is {run}, expected {expected_run}; all: {lens:?}");
}

#[test]
fn r1_no_limit() {
    // No limit: the whole 12087 byte response is one record (12104 on the wire).
    let lens = wire_records("");
    let largest = *lens.iter().max().expect("no app-data records");
    assert!(largest >= 12000, "largest record should be at least 12000, got {largest}; all: {lens:?}");
}

#[test]
fn r2_maxrecord() {
    // Limit of 1400 bytes of plaintext: records of 1417 on the wire; eight of them.
    wire_row("tune.ssl.maxrecord 1400", 1417, 8);
}

#[test]
fn r3_hard_maxrecord() {
    // Hard cap of 1000 bytes of plaintext: records of 1017 on the wire; twelve of them.
    wire_row("tune.ssl.hard-maxrecord 1000", 1017, 12);
}

#[test]
fn r4_hard_wins() {
    // The hard cap wins over the (larger) maxrecord.
    wire_row("tune.ssl.maxrecord 5000\n  tune.ssl.hard-maxrecord 1000", 1017, 12);
}

/// One wire row with a pinned client (version and/or cipher): the largest record must be
/// exactly `limit_wire` and the response must be split into a contiguous run of `expected_run`
/// records at that size.
fn wire_row_pinned(global_opts: &str, version: Option<&str>, cipher: Option<&str>, limit_wire: usize, expected_run: usize) {
    let lens = wire_records_pinned(global_opts, version, cipher);
    let largest = *lens.iter().max().expect("no app-data records");
    assert_eq!(largest, limit_wire, "largest record is {largest}, expected {limit_wire}; all: {lens:?}");
    let run = longest_run_at(&lens, limit_wire);
    assert_eq!(run, expected_run, "longest run of {limit_wire}-byte records is {run}, expected {expected_run}; all: {lens:?}");
}

#[test]
fn t1_tls12_aes128_gcm_hard_maxrecord() {
    // TLS 1.2 AES-GCM: 8-byte explicit nonce + 16-byte tag = 24 bytes of overhead.
    wire_row_pinned("tune.ssl.hard-maxrecord 1000", Some("tls12"), Some("ECDHE-ECDSA-AES128-GCM-SHA256"), 1024, 12);
}

#[test]
fn t2_tls12_chacha20_hard_maxrecord() {
    // TLS 1.2 ChaCha20-Poly1305: 16-byte tag only.
    wire_row_pinned("tune.ssl.hard-maxrecord 1000", Some("tls12"), Some("ECDHE-ECDSA-CHACHA20-POLY1305"), 1016, 12);
}

#[test]
fn t3_tls12_chacha20_maxrecord() {
    wire_row_pinned("tune.ssl.maxrecord 1400", Some("tls12"), Some("ECDHE-ECDSA-CHACHA20-POLY1305"), 1416, 8);
}

#[test]
fn t4_tls13_hard_maxrecord_below_10() {
    // A limit of 5: no application-data record after the handshake may exceed 22 bytes. The
    // session tickets the proxy sends before the response are not split (they are handshake
    // messages), so only the records from the start of the response run onward are checked.
    let lens = wire_records_pinned("tune.ssl.hard-maxrecord 5", None, None);
    assert!(!lens.is_empty(), "no app-data records");
    let mut best_start = 0usize;
    let mut best_len = 0usize;
    let (mut cur_start, mut cur) = (0usize, 0usize);
    for (i, &l) in lens.iter().enumerate() {
        if l == 22 {
            if cur == 0 { cur_start = i; }
            cur += 1;
            if cur > best_len { best_len = cur; best_start = cur_start; }
        } else {
            cur = 0;
        }
    }
    assert!(best_len > 0, "no records at the limit size; all: {lens:?}");
    for &l in &lens[best_start..] {
        assert!(l <= 22, "record of {l} bytes exceeds the limit (22); all: {lens:?}");
    }
}

#[test]
fn l1_maxrecord_no_arg() {
    let dir = certs();
    let body = body_file();
    let cfg = config_text("tune.ssl.maxrecord", 1, &dir.path().join("both.pem"), body.path());
    let (c, o) = check(&cfg);
    assert_ne!(c, Some(0), "{o}");
    assert!(o.contains("'tune.ssl.maxrecord' expects an integer argument."), "{o}");
}

#[test]
fn l2_maxrecord_negative() {
    let dir = certs();
    let body = body_file();
    let cfg = config_text("tune.ssl.maxrecord -1", 1, &dir.path().join("both.pem"), body.path());
    let (c, o) = check(&cfg);
    assert_ne!(c, Some(0), "{o}");
    assert!(o.contains("'tune.ssl.maxrecord' expects a positive numeric value."), "{o}");
}

#[test]
fn l3_maxrecord_extra_arg() {
    let dir = certs();
    let body = body_file();
    let cfg = config_text("tune.ssl.maxrecord 1400 x", 1, &dir.path().join("both.pem"), body.path());
    let (c, o) = check(&cfg);
    assert_ne!(c, Some(0), "{o}");
    assert!(o.contains("'tune.ssl.maxrecord' cannot handle unexpected argument 'x'."), "{o}");
}

#[test]
fn l4_hard_maxrecord_loads() {
    let dir = certs();
    let body = body_file();
    let cfg = config_text("tune.ssl.hard-maxrecord 20000", 1, &dir.path().join("both.pem"), body.path());
    let (c, o) = check(&cfg);
    assert_eq!(c, Some(0), "{o}");
}
