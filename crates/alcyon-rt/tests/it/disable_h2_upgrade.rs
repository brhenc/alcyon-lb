// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
//! `option disable-h2-upgrade` / `no option disable-h2-upgrade`: on a plain HTTP/1 listener
//! (no `proto h2`, no `alpn h2`) the option forbids the implicit HTTP/2 (h2c) upgrade. An
//! incoming HTTP/2 connection preface (`PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n`) is answered with an
//! `HTTP/1.1 405 Method Not Allowed` (the built-in 405 page) and the connection is closed; an
//! `Upgrade: h2c` request is served as plain HTTP/1.1 (200).
//!
//! Explicitly configured H2 (`proto h2` bind, or an `alpn h2` TLS session) still speaks HTTP/2
//! even with the option set: only the implicit upgrade is disabled.
//!
//! Every expected value below was measured on `HAProxy 3.5-dev11`. Run these tests against the
//! oracle with `T281_ORACLE=/path/to/haproxy`; they pass on both the oracle and Alcyon.

use crate::common;

use std::io::{Read, Write};
use std::net::TcpStream;
use std::process::{Command, Stdio};
use std::time::Duration;

/// The HTTP/2 connection preface (and a minimal SETTINGS frame, as in the probe).
const H2_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00\x00\x04\x00\x00\x00\x00\x00";
/// An `Upgrade: h2c` request.
const H2C_UPGRADE: &[u8] = b"GET / HTTP/1.1\r\nHost: h\r\nConnection: Upgrade, HTTP2-Settings\r\n\
                            Upgrade: h2c\r\nHTTP2-Settings: AAMAAABkAAQCAAAAAAIAAAAA\r\n\r\n";
/// The body of the built-in 405 page.
const H2_UPGRADE_405_BODY: &str =
    "<html><body><h1>405 Method Not Allowed</h1>\n\
     A request was made of a resource using a request method not supported by that resource.\n\
     </body></html>\n";

fn bin() -> String {
    std::env::var("T281_ORACLE")
        .unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

/// Starts the proxy with `defaults_opts` in `defaults`, `frontend_opts` in the frontend and
/// `bind_extra` after the address; returns the child and the port. `frontend_opts`/
/// `defaults_opts` are full indented config lines (with a trailing newline), possibly empty.
fn start(defaults_opts: &str, frontend_opts: &str, bind_extra: &str) -> (common::Alcyon, u16) {
    let port = common::reserve_port();
    let dir = std::env::temp_dir().join(format!("alcyon_h2upgrade_{}_{port}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("dir");
    let cfgf = dir.join("c.cfg");
    let cfg = format!(
        "global\n  thread-groups 1\n\
         defaults\n  mode http\n  timeout connect 1s\n  timeout client 2s\n  timeout server 2s\n{defaults_opts}\
         frontend f\n  bind 127.0.0.1:{port}{bind_extra}\n{frontend_opts}\
         http-request return status 200 content-type text/plain string ok\n"
    );
    std::fs::write(&cfgf, cfg).expect("write config");
    let child = Command::new(bin())
        .arg("-f")
        .arg(&cfgf)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map(common::Alcyon)
        .expect("spawn");
    assert!(common::wait_listening(format!("127.0.0.1:{port}").parse().unwrap()), "never listened");
    (child, port)
}

/// Starts the proxy with `defaults_opts` in `defaults` and `listen_opts` in a `listen`
/// section; returns the child and the port. `listen_opts` are full indented config lines
/// (with a trailing newline), possibly empty.
fn start_listen(defaults_opts: &str, listen_opts: &str) -> (common::Alcyon, u16) {
    let port = common::reserve_port();
    let dir = std::env::temp_dir().join(format!("alcyon_h2upgrade_listen_{}_{port}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("dir");
    let cfgf = dir.join("c.cfg");
    let cfg = format!(
        "global\n  thread-groups 1\n\
         defaults\n  mode http\n  timeout connect 1s\n  timeout client 2s\n  timeout server 2s\n{defaults_opts}\
         listen l\n  bind 127.0.0.1:{port}\n{listen_opts}\
         http-request return status 200 content-type text/plain string ok\n  default_backend b\n\
         backend b\n  server s1 127.0.0.1:12345\n"
    );
    std::fs::write(&cfgf, cfg).expect("write config");
    let child = Command::new(bin())
        .arg("-f")
        .arg(&cfgf)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map(common::Alcyon)
        .expect("spawn");
    assert!(common::wait_listening(format!("127.0.0.1:{port}").parse().unwrap()), "never listened");
    (child, port)
}

/// Connects, writes `payload`, and reads until the connection closes or `timeout` expires.
fn exchange(port: u16, payload: &[u8]) -> Vec<u8> {
    let mut s = TcpStream::connect(("127.0.0.1", port)).expect("connect");
    s.set_read_timeout(Some(Duration::from_secs(2))).ok();
    s.write_all(payload).expect("write");
    let mut got = Vec::new();
    let _ = s.read_to_end(&mut got);
    got
}

/// Splits an HTTP response at the first `\r\n\r\n` into (head, body).
fn split_response(got: &[u8]) -> (&[u8], &[u8]) {
    match got.windows(4).position(|w| w == b"\r\n\r\n") {
        Some(i) => (&got[..i], &got[i + 4..]),
        None => (got, &[]),
    }
}

/// True when the reply is an H2 frame (binary), not an HTTP/1.1 response.
fn is_h2(got: &[u8]) -> bool {
    !got.is_empty() && got[0] == 0x00 && !got.starts_with(b"HTTP")
}

fn assert_h2(got: Vec<u8>) {
    assert!(is_h2(&got), "expected an H2 frame, got: {:?}", String::from_utf8_lossy(&got));
}

/// Asserts a 405 reply: the built-in page body and the exact headers (no `Connection`).
fn assert_405(got: Vec<u8>) {
    let (head, body) = split_response(&got);
    let head = String::from_utf8_lossy(head);
    let lower = head.to_lowercase();
    assert!(head.starts_with("HTTP/1.1 405 Method Not Allowed"), "head: {head}");
    assert!(lower.contains("content-length: 147"), "head: {head}");
    assert!(lower.contains("cache-control: no-cache"), "head: {head}");
    assert!(lower.contains("content-type: text/html"), "head: {head}");
    assert!(!lower.contains("connection:"), "no Connection header expected: {head}");
    assert_eq!(body, H2_UPGRADE_405_BODY.as_bytes(), "body: {:?}", String::from_utf8_lossy(body));
}

/// Asserts the h2c request was served as HTTP/1.1 with the `ok` body.
fn assert_h2c_200(got: Vec<u8>) {
    let (head, body) = split_response(&got);
    let head = String::from_utf8_lossy(head);
    let lower = head.to_lowercase();
    assert!(head.starts_with("HTTP/1.1 200 OK"), "head: {head}");
    assert!(lower.contains("content-length: 2"), "head: {head}");
    assert!(lower.contains("content-type: text/plain"), "head: {head}");
    assert_eq!(body, b"ok", "body: {:?}", String::from_utf8_lossy(body));
}

/// Row 1: without the option, an H2 preface upgrades to HTTP/2.
#[test]
fn h2c_upgrade_allowed_by_default() {
    let (mut child, port) = start("", "", "");
    assert_h2(exchange(port, H2_PREFACE));
    common::stop(&mut child);
}

/// Row 2: with the option, an H2 preface gets a 405 and the connection closes.
#[test]
fn h2c_upgrade_disabled_rejects_preface() {
    let (mut child, port) = start("", "  option disable-h2-upgrade\n", "");
    assert_405(exchange(port, H2_PREFACE));
    common::stop(&mut child);
}

/// Row 3: with the option, an `Upgrade: h2c` request is served as HTTP/1.1 (200).
#[test]
fn h2c_upgrade_disabled_serves_h2c_request() {
    let (mut child, port) = start("", "  option disable-h2-upgrade\n", "");
    assert_h2c_200(exchange(port, H2C_UPGRADE));
    common::stop(&mut child);
}

/// Row 4: `no option disable-h2-upgrade` on the frontend re-enables the upgrade.
#[test]
fn no_option_re_enables_upgrade() {
    let (mut child, port) = start("  option disable-h2-upgrade\n", "  no option disable-h2-upgrade\n", "");
    assert_h2(exchange(port, H2_PREFACE));
    common::stop(&mut child);
}

/// Row 5: a `proto h2` bind still speaks HTTP/2 even with the option set.
#[test]
fn explicit_h2_bind_ignores_option() {
    let (mut child, port) = start("", "  option disable-h2-upgrade\n", " proto h2");
    assert_h2(exchange(port, H2_PREFACE));
    common::stop(&mut child);
}

/// Row 6: the option is not accepted in a backend (`-c` must reject it).
#[test]
fn option_in_backend_is_refused() {
    let port = common::reserve_port();
    let dir = std::env::temp_dir().join(format!("alcyon_h2upgrade_cfg_{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("dir");
    let cfgf = dir.join("c6.cfg");
    let cfg = format!(
        "global\n  thread-groups 1\n\
         defaults\n  mode http\n  timeout connect 1s\n\
         frontend f\n  bind 127.0.0.1:{port}\n  default_backend b\n\
         backend b\n  option disable-h2-upgrade\n"
    );
    std::fs::write(&cfgf, cfg).expect("write config");
    let out = Command::new(bin())
        .arg("-c")
        .arg("-f")
        .arg(&cfgf)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .expect("run");
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(!out.status.success(), "expected config check to fail: {combined}");
    assert!(
        combined.contains("has no frontend capability"),
        "missing 'has no frontend capability': {combined}"
    );
    assert!(
        combined.contains("unknown option 'disable-h2-upgrade'"),
        "missing 'unknown option': {combined}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// Listen section: `option disable-h2-upgrade` rejects the H2 preface with a 405.
#[test]
fn listen_option_disables_upgrade() {
    let (mut child, port) = start_listen("", "  option disable-h2-upgrade\n");
    assert_405(exchange(port, H2_PREFACE));
    common::stop(&mut child);
}

/// Listen section: `no option disable-h2-upgrade` re-enables the upgrade over defaults.
#[test]
fn listen_no_option_re_enables_upgrade() {
    let (mut child, port) =
        start_listen("  option disable-h2-upgrade\n", "  no option disable-h2-upgrade\n");
    assert_h2(exchange(port, H2_PREFACE));
    common::stop(&mut child);
}

/// The refused preface is logged as a bad request, as 3.5-dev11 logs it:
/// `f f/<NOSRV> -1/-1/-1/-1/<Ta> 405 0 - - PR-- ... "<BADREQ>"`.
#[test]
fn refused_preface_is_logged_as_badreq() {
    let port = common::reserve_port();
    let dir = std::env::temp_dir().join(format!("alcyon_h2upgrade_log_{}_{port}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("dir");
    let cfgf = dir.join("c.cfg");
    let cfg = format!(
        "global\n  thread-groups 1\n  log stderr format raw local0\n\
         defaults\n  mode http\n  log global\n  option httplog\n  timeout connect 1s\n  timeout client 2s\n  timeout server 2s\n\
         frontend f\n  bind 127.0.0.1:{port}\n  option disable-h2-upgrade\n\
         http-request return status 200 content-type text/plain string ok\n"
    );
    std::fs::write(&cfgf, cfg).expect("write config");
    let mut child = Command::new(bin())
        .arg("-db")
        .arg("-f")
        .arg(&cfgf)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map(common::Alcyon)
        .expect("spawn");
    assert!(common::wait_listening(format!("127.0.0.1:{port}").parse().unwrap()), "never listened");
    assert_405(exchange(port, H2_PREFACE));
    std::thread::sleep(Duration::from_millis(200));
    common::stop(&mut child);
    let mut err = String::new();
    child.0.stderr.take().expect("stderr").read_to_string(&mut err).expect("read stderr");
    // The readiness probe of `wait_listening` may log a line of its own (`400 CR--` on the
    // oracle): the preface's line is the one with the 405.
    let line = err
        .lines()
        .find(|l| l.contains(" f f/<NOSRV> ") && l.contains(" 405 "))
        .unwrap_or_else(|| panic!("no 405 log line: {err}"));
    assert!(line.contains(" -1/-1/-1/-1/"), "timers: {line}");
    assert!(line.contains(" 405 0 - - PR-- "), "status and termination state: {line}");
    assert!(line.ends_with("\"<BADREQ>\""), "request: {line}");
    let _ = std::fs::remove_dir_all(&dir);
}
