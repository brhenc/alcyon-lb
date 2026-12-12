// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! `no-tls-tickets`, `tls-tickets` and `no-alpn` on a `bind ... ssl` line, and
//! `no-tls-tickets` in `ssl-default-bind-options`.
//!
//! Every row below was measured on `HAProxy` 3.5-dev11 (`/var/tmp/qwen-next-eval/oracle/haproxy`)
//! on 2026-11-29, with
//! `openssl s_client -connect 127.0.0.1:<port> <client options> -sess_out <file>` (stdin empty,
//! `-ign_eof`), and for "resumed" a second run with `-sess_in <file>`:
//!
//! | #  | <global>                                   | <bind options>           | client            | tickets | resumed |
//! |----|--------------------------------------------|--------------------------|-------------------|---------|---------|
//! | K1 |                                            |                          | `-tls1_2`         | 1       | yes     |
//! | K2 |                                            | `no-tls-tickets`         | `-tls1_2`         | 0       | yes (session ID) |
//! | K3 |                                            |                          | `-tls1_3`         | 2       | yes     |
//! | K4 |                                            | `no-tls-tickets`         | `-tls1_3`         | 2       | yes     |
//! | D1 | `ssl-default-bind-options no-tls-tickets`  |                          | `-tls1_2`         | 0       | yes     |
//! | D2 | `ssl-default-bind-options no-tls-tickets`  | `tls-tickets`            | `-tls1_2`         | 1       | yes     |
//! | D3 |                                            | `tls-tickets`            | `-tls1_2`         | 1       | yes     |
//! | D4 |                                            | `no-tls-tickets tls-tickets` | `-tls1_2`     | 1       | yes     |
//! | D5 |                                            | `tls-tickets no-tls-tickets` | `-tls1_2`     | 0       | yes     |
//! | D6 | `ssl-default-bind-options ssl-min-ver TLSv1.2 no-tls-tickets` | | `-tls1_2` | 0       | yes     |
//! | A1 |                                            | `alpn h2,http/1.1`       | `-tls1_2 -alpn h2`| h2      |         |
//! | A2 |                                            | `alpn h2,http/1.1 no-alpn` | `-tls1_2 -alpn h2`| none    |         |
//! | A3 |                                            | `no-alpn`                | `-tls1_2 -alpn http/1.1` | none  |         |
//! | A4 |                                            | `no-alpn alpn h2`        | `-tls1_2 -alpn h2`| h2      |         |
//! | A5 |                                            |                          | `-tls1_2 -alpn h2`| h2      |         |
//!
//! "ticket" means the output has a `TLS session ticket lifetime hint: 7200 (seconds)` line;
//! "resumed" means the second run prints `Reused, TLSv1.x`. A5 is `HAProxy`'s default ALPN
//! list (which includes `h2`).
//!
//! K4: on TLS 1.3 the ticket is the only way to resume, so *both* engines still send two
//! tickets with `no-tls-tickets` — but they are *stateful* (the ticket names a session kept in
//! the server's cache): `HAProxy` does so explicitly, and rustls does it the same way when it
//! has a session cache and no ticketer (it stores the session under a random id and sends the
//! id as the ticket). The test asserts the same count for both engines and that resumption
//! works either way.
//!
//! Set `T281_ORACLE=/path/to/haproxy` to run these tests against `HAProxy`: it passes all.

use crate::common;

use std::io::{Read, Write};
use std::net::SocketAddr;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::Duration;

/// The certificate the binds advertise.
const CERT: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/ssl_f_common.pem");

fn bin() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

fn is_oracle() -> bool {
    std::env::var("T281_ORACLE").is_ok()
}

/// The proxy for one row: `global` is the line after `thread-groups 1` ("" when the row has
/// none), `bind` the options after the certificate on the `bind` line ("" when none).
struct Proxy {
    child: std::process::Child,
    addr: SocketAddr,
    _cfg: tempfile::NamedTempFile,
}

impl Drop for Proxy {
    fn drop(&mut self) {
        common::stop(&mut self.child);
    }
}

fn start(global: &str, bind: &str) -> Proxy {
    let addr = common::reserve_addr();
    let cfg = tempfile::NamedTempFile::new().expect("tmp");
    std::fs::write(
        cfg.path(),
        format!(
            "global\n  thread-groups 1\n  {global}\ndefaults\n  mode http\n  \
             timeout client 2s\n  timeout server 2s\n  timeout connect 1s\n\
             frontend f\n  bind 127.0.0.1:{} ssl crt {CERT} {bind}\n  \
             http-request return status 200\n",
            addr.port()
        ),
    )
    .expect("write config");
    let mut child = Command::new(bin())
        .arg("-f")
        .arg(cfg.path())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn");
    let err = child.stderr.take().expect("stderr");
    let stderr = std::sync::Arc::new(std::sync::Mutex::new(String::new()));
    let sink = std::sync::Arc::clone(&stderr);
    std::thread::spawn(move || {
        let mut r = std::io::BufReader::new(err);
        let mut chunk = vec![0u8; 65536];
        loop {
            match r.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    let mut s = sink.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                    s.push_str(&String::from_utf8_lossy(&chunk[..n]));
                }
                Err(_) => break,
            }
        }
    });
    assert!(
        common::wait_listening(addr),
        "proxy never listened ({}): {}",
        bin(),
        &*stderr.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    );
    thread_sleep(100);
    Proxy { child, addr, _cfg: cfg }
}

fn thread_sleep(ms: u64) {
    std::thread::sleep(Duration::from_millis(ms));
}

/// Runs `openssl s_client` against `addr` with an empty stdin and `-ign_eof`, and returns
/// the combined stdout+stderr (modeled on `bind_client_auth`).
fn s_client(
    addr: SocketAddr,
    tls_flag: &str,
    alpn: Option<&str>,
    sess_out: Option<&Path>,
    sess_in: Option<&Path>,
) -> String {
    let mut cmd = Command::new("openssl");
    cmd.arg("s_client")
        .arg("-connect")
        .arg(addr.to_string())
        .arg(tls_flag)
        .arg("-ign_eof");
    if let Some(a) = alpn {
        cmd.arg("-alpn").arg(a);
    }
    if let Some(f) = sess_out {
        cmd.arg("-sess_out").arg(f);
    }
    if let Some(f) = sess_in {
        cmd.arg("-sess_in").arg(f);
    }
    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn openssl s_client");
    if let Some(mut stdin) = child.stdin.take() {
        // stdin stays empty, as the measured client.
        let _ = stdin.write_all(b"");
    }
    let out = child.wait_with_output().expect("wait openssl s_client");
    let mut combined = String::from_utf8_lossy(&out.stdout).into_owned();
    combined.push_str(&String::from_utf8_lossy(&out.stderr));
    combined
}

/// The number of `TLS session ticket lifetime hint` lines in the output.
fn count_tickets(out: &str) -> usize {
    out.lines().filter(|l| l.contains("TLS session ticket lifetime hint")).count()
}

/// Whether the (resumed) run printed `Reused, TLSv1.x`.
fn was_resumed(out: &str) -> bool {
    out.lines().any(|l| l.contains("Reused, TLSv1"))
}

/// The ALPN the client negotiated: `Some(name)` when the output says `ALPN protocol: name`,
/// `None` when it says `No ALPN negotiated`; `Some("")` when the handshake failed.
fn negotiated_alpn(out: &str) -> Option<String> {
    for line in out.lines() {
        if let Some(rest) = line.strip_prefix("ALPN protocol: ") {
            return Some(rest.trim().to_string());
        }
        if line.contains("No ALPN negotiated") {
            return None;
        }
    }
    Some(String::new())
}

/// A run with `tls_flag`, saving the session, then resuming with it; returns (first output,
/// second output).
fn two_runs(p: &Proxy, tls_flag: &str) -> (String, String) {
    let sess = tempfile::NamedTempFile::new().expect("tmp");
    let out1 = s_client(p.addr, tls_flag, None, Some(sess.path()), None);
    let out2 = s_client(p.addr, tls_flag, None, None, Some(sess.path()));
    (out1, out2)
}

/// A single run with the ALPN client option.
fn one_run(p: &Proxy, tls_flag: &str, alpn: &str) -> String {
    s_client(p.addr, tls_flag, Some(alpn), None, None)
}

fn assert_resumed(label: &str, out: &str) {
    assert!(was_resumed(out), "{label}: session was not resumed:\n{out}");
}

#[test]
fn k1() {
    let p = start("", "");
    let (out1, out2) = two_runs(&p, "-tls1_2");
    assert_eq!(count_tickets(&out1), 1, "k1: ticket count in:\n{out1}");
    assert_resumed("k1", &out2);
}

#[test]
fn k2() {
    let p = start("", "no-tls-tickets");
    let (out1, out2) = two_runs(&p, "-tls1_2");
    assert_eq!(count_tickets(&out1), 0, "k2: ticket count in:\n{out1}");
    assert_resumed("k2", &out2);
}

#[test]
fn k3() {
    let p = start("", "");
    let (out1, out2) = two_runs(&p, "-tls1_3");
    assert_eq!(count_tickets(&out1), 2, "k3: ticket count in:\n{out1}");
    assert_resumed("k3", &out2);
}

#[test]
fn k4() {
    // Both HAProxy and rustls keep the session cache when the ticketer is gone, and on
    // TLS 1.3 (where the ticket is the only way to resume) they each send two tickets —
    // stateful, the ticket names a session kept in the server's cache. Both resume.
    let p = start("", "no-tls-tickets");
    let (out1, out2) = two_runs(&p, "-tls1_3");
    assert_eq!(count_tickets(&out1), 2, "k4: ticket count in:\n{out1}");
    assert_resumed("k4", &out2);
}

#[test]
fn d1() {
    let p = start("ssl-default-bind-options no-tls-tickets", "");
    let (out1, out2) = two_runs(&p, "-tls1_2");
    assert_eq!(count_tickets(&out1), 0, "d1: ticket count in:\n{out1}");
    assert_resumed("d1", &out2);
}

#[test]
fn d2() {
    let p = start("ssl-default-bind-options no-tls-tickets", "tls-tickets");
    let (out1, out2) = two_runs(&p, "-tls1_2");
    assert_eq!(count_tickets(&out1), 1, "d2: ticket count in:\n{out1}");
    assert_resumed("d2", &out2);
}

#[test]
fn d3() {
    let p = start("", "tls-tickets");
    let (out1, out2) = two_runs(&p, "-tls1_2");
    assert_eq!(count_tickets(&out1), 1, "d3: ticket count in:\n{out1}");
    assert_resumed("d3", &out2);
}

#[test]
fn d4() {
    // The last one wins.
    let p = start("", "no-tls-tickets tls-tickets");
    let (out1, out2) = two_runs(&p, "-tls1_2");
    assert_eq!(count_tickets(&out1), 1, "d4: ticket count in:\n{out1}");
    assert_resumed("d4", &out2);
}

#[test]
fn d5() {
    // The last one wins.
    let p = start("", "tls-tickets no-tls-tickets");
    let (out1, out2) = two_runs(&p, "-tls1_2");
    assert_eq!(count_tickets(&out1), 0, "d5: ticket count in:\n{out1}");
    assert_resumed("d5", &out2);
}

#[test]
fn d6() {
    let p = start("ssl-default-bind-options ssl-min-ver TLSv1.2 no-tls-tickets", "");
    let (out1, out2) = two_runs(&p, "-tls1_2");
    assert_eq!(count_tickets(&out1), 0, "d6: ticket count in:\n{out1}");
    assert_resumed("d6", &out2);
}

#[test]
fn a1() {
    let p = start("", "alpn h2,http/1.1");
    let out = one_run(&p, "-tls1_2", "h2");
    assert_eq!(negotiated_alpn(&out).as_deref(), Some("h2"), "a1: ALPN in:\n{out}");
}

#[test]
fn a2() {
    let p = start("", "alpn h2,http/1.1 no-alpn");
    let out = one_run(&p, "-tls1_2", "h2");
    assert_eq!(negotiated_alpn(&out), None, "a2: ALPN in:\n{out}");
}

#[test]
fn a3() {
    let p = start("", "no-alpn");
    let out = one_run(&p, "-tls1_2", "http/1.1");
    assert_eq!(negotiated_alpn(&out), None, "a3: ALPN in:\n{out}");
}

#[test]
fn a4() {
    // The last one wins.
    let p = start("", "no-alpn alpn h2");
    let out = one_run(&p, "-tls1_2", "h2");
    assert_eq!(negotiated_alpn(&out).as_deref(), Some("h2"), "a4: ALPN in:\n{out}");
}

#[test]
fn a5() {
    let p = start("", "");
    let out = one_run(&p, "-tls1_2", "h2");
    assert_eq!(negotiated_alpn(&out).as_deref(), Some("h2"), "a5: ALPN in:\n{out}");
}
