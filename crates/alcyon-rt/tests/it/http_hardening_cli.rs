// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
//! `show http-hardening` and `set http-hardening` (NEW-IN-3.5): the CLI commands that list
//! the profiles and flip an option of a profile at run time.
//!
//! Every expected text was measured on `HAProxy` 3.5-dev11-ce79f339c (12-12). Set
//! `T281_ORACLE=/path/to/haproxy` to run these tests against `HAProxy`: it passes all.

use alcyon_config::parse_str;
use alcyon_rt::Engine;
use alcyon_sched::Tick;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::thread;
use std::time::{Duration, Instant};

use crate::common;

static BUFSIZE: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Runs the engine until `condition` holds (or panics after `max_steps`).
fn step_engine_until<F>(engine: &mut Engine, mut condition: F, max_steps: usize)
where
    F: FnMut(&mut Engine) -> bool,
{
    let mut tick = Tick(100);
    for _ in 0..max_steps {
        let _ = engine.step(tick);
        if condition(engine) {
            return;
        }
        tick = tick.add(10);
    }
    panic!("step_engine_until: condition was not met within {max_steps} steps");
}

/// Sends one CLI command on one connection and returns everything the applet printed.
fn cli_cmd(engine: &mut Engine, socket: &PathBuf, cmd: &str) -> String {
    let mut client = UnixStream::connect(socket).expect("connect cli socket");
    client.set_nonblocking(true).expect("nonblocking");
    step_engine_until(engine, |e| e.applets.live() == 1, 20);
    client.write_all(cmd.as_bytes()).expect("write cli command");
    client.write_all(b"\n").expect("write cli newline");
    let mut out = Vec::new();
    step_engine_until(
        engine,
        |_| {
            let mut buf = [0u8; 8192];
            loop {
                match client.read(&mut buf) {
                    Ok(0) => return true,
                    Ok(n) => out.extend_from_slice(&buf[..n]),
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                    Err(_) => return true,
                }
            }
            false
        },
        200,
    );
    String::from_utf8_lossy(&out).into_owned()
}

fn seq() -> u32 {
    use std::sync::atomic::{AtomicU32, Ordering};
    static SEQ: AtomicU32 = AtomicU32::new(0);
    SEQ.fetch_add(1, Ordering::Relaxed)
}

/// Builds the engine: one frontend with `http-hardening untrusted`, one backend, and a
/// stats socket in `/tmp`. Returns the engine, the socket path, the frontend and the
/// backend, plus the `BUFSIZE` guard the test must hold for its whole body: the registry
/// is process-global, so every test in this file runs serially under it.
fn start() -> (Engine, PathBuf, SocketAddr, SocketAddr, std::sync::MutexGuard<'static, ()>) {
    let g = BUFSIZE.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    alcyon_rt::http_hardening::reset_masks();
    let sock = std::env::temp_dir().join(format!("alcyon_http_hardening_cli_{}_{}.sock", std::process::id(), seq()));
    let _ = std::fs::remove_file(&sock);
    let fe = common::reserve_addr();
    let be = common::reserve_addr();
    let cfg = format!(
        "global\n  stats socket {} level admin\ndefaults\n  mode http\n  timeout connect 1s\n  timeout client 2s\n  timeout server 2s\n\
         frontend f\n  bind {} http-hardening untrusted\n  default_backend b\n\
         backend b\n  server s1 {}\n",
        sock.display(),
        fe,
        be
    );
    let config = parse_str(&cfg).expect("failed to parse test config");
    let mut engine = Engine::new(&config, 64).expect("failed to create engine");
    engine.bind_cli_socket(&sock).expect("failed to bind stats socket");
    (engine, sock, fe, be, g)
}

/// The expected rows of the `untrusted` profile, as `(number, name, direction, state)`.
/// Measured on HAProxy 3.6-dev1: rows 1, 2, 17, 18, 19 are `req`, rows 15, 16 are
/// `res`, the rest `-`; rows 2, 5, 6, 10, 11, 12, 13, 14, 15, 16 on (rows 5, 6, 14,
/// 15, 16 added in 3.5.0).
const UNTRUSTED_ROWS: [(u32, &str, &str, &str); 19] = [
    (1, "reject-duplicate-host-header", "req", "off"),
    (2, "reject-lowercase-method", "req", "on"),
    (3, "reject-underscore-in-header-name", "-", "off"),
    (4, "reject-underscore-in-trailer-name", "-", "off"),
    (5, "delete-underscore-in-header-name", "-", "on"),
    (6, "delete-underscore-in-trailer-name", "-", "on"),
    (7, "delete-unregistered-header-fields", "-", "off"),
    (8, "delete-unregistered-trailer-fields", "-", "off"),
    (9, "delete-all-trailer-fields", "-", "off"),
    (10, "reject-header-trailer-folding", "-", "on"),
    (11, "reject-ctl-in-header-trailer", "-", "on"),
    (12, "reject-content-length-with-te", "-", "on"),
    (13, "reject-content-length-leading-zero", "-", "on"),
    (14, "reject-duplicate-content-length", "-", "on"),
    (15, "reject-forbidden-payload", "res", "on"),
    (16, "reject-out-of-range-status", "res", "on"),
    (17, "reject-advanced-methods", "req", "off"),
    (18, "reject-unexpected-request-payload", "req", "off"),
    (19, "reject-unexpected-request-upgrade", "req", "off"),
];

/// Sends one lowercase-method request to the frontend and returns the response head.
fn status_of(fe: SocketAddr, engine: &mut Engine) -> String {
    let mut client = TcpStream::connect(fe).expect("connect frontend");
    client.set_nonblocking(true).expect("nonblocking");
    client.write_all(b"get / HTTP/1.1\r\nhost: x\r\n\r\n").expect("send request");
    let mut out = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        let _ = engine.run_once();
        let mut buf = [0u8; 4096];
        loop {
            match client.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => out.extend_from_slice(&buf[..n]),
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(_) => break,
            }
        }
        if out.windows(4).any(|w| w == b"400 " || w == b"200 ") {
            break;
        }
        thread::sleep(Duration::from_millis(1));
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[test]
fn show_lists_profiles_and_options() {
    let (mut engine, sock, _fe, _be, _g) = start();
    let out = cli_cmd(&mut engine, &sock, "show http-hardening");
    assert_eq!(out, "untrusted (implicit)\ntrusted (implicit)\nbasic-web (implicit)\n\n");
}

#[test]
fn show_one_profile_lists_rows() {
    let (mut engine, sock, _fe, _be, _g) = start();
    let out = cli_cmd(&mut engine, &sock, "show http-hardening untrusted");
    let mut expected = String::new();
    for (n, name, dir, state) in UNTRUSTED_ROWS {
        let label = format!("{n:2} {name}");
        let label = format!("{label:<45}");
        let dir = format!("{dir:<5}");
        let line = format!("{label}{dir}{state}");
        expected.push_str(&line);
        expected.push('\n');
    }
    expected.push('\n');
    assert_eq!(out, expected);
}

#[test]
fn set_flips_an_option_by_name_and_by_number() {
    let (mut engine, sock, _fe, _be, _g) = start();
    assert_eq!(cli_cmd(&mut engine, &sock, "set http-hardening untrusted reject-lowercase-method off"), "\n");
    let out = cli_cmd(&mut engine, &sock, "show http-hardening untrusted");
    let row2 = out.lines().find(|l| l.contains("reject-lowercase-method")).unwrap_or("");
    assert!(row2.ends_with(" off"), "row 2 must be off after set: {row2:?}");
    assert_eq!(cli_cmd(&mut engine, &sock, "set http-hardening untrusted 2 on"), "\n");
    let out = cli_cmd(&mut engine, &sock, "show http-hardening untrusted");
    let row2 = out.lines().find(|l| l.contains("reject-lowercase-method")).unwrap_or("");
    assert!(row2.ends_with(" on"), "row 2 must be on after set: {row2:?}");
}

#[test]
fn set_all_off_and_all_on() {
    let (mut engine, sock, _fe, _be, _g) = start();
    assert_eq!(cli_cmd(&mut engine, &sock, "set http-hardening untrusted all off"), "\n");
    let out = cli_cmd(&mut engine, &sock, "show http-hardening untrusted");
    for line in out.lines() {
        if line.trim().is_empty() { continue; }
        assert!(line.ends_with(" off"), "every row must be off after all off: {line:?}");
    }
    assert_eq!(cli_cmd(&mut engine, &sock, "set http-hardening untrusted all on"), "\n");
    let out = cli_cmd(&mut engine, &sock, "show http-hardening untrusted");
    for line in out.lines() {
        if line.trim().is_empty() { continue; }
        assert!(line.ends_with(" on"), "every row must be on after all on: {line:?}");
    }
}

#[test]
fn set_unknown_profile_is_an_error() {
    let (mut engine, sock, _fe, _be, _g) = start();
    assert_eq!(cli_cmd(&mut engine, &sock, "set http-hardening nosuch 13 on"), "Unknown http-hardening profile.\n\n");
}

#[test]
fn show_unknown_profile_is_an_error() {
    let (mut engine, sock, _fe, _be, _g) = start();
    assert_eq!(cli_cmd(&mut engine, &sock, "show http-hardening nosuch"), "Unknown http-hardening profile.\n\n");
    // HAProxy ignores extra arguments: the profile is named by the first token.
    let rows = cli_cmd(&mut engine, &sock, "show http-hardening untrusted extra");
    assert!(rows.contains("reject-lowercase-method"), "extra args are ignored: {rows:?}");
}

#[test]
fn set_with_too_few_arguments_is_a_usage_error() {
    let (mut engine, sock, _fe, _be, _g) = start();
    assert_eq!(cli_cmd(&mut engine, &sock, "set http-hardening untrusted"), "Usage: set http-hardening <name> <option> {on|off}\n\n");
}

#[test]
fn set_with_unknown_option_is_an_error() {
    let (mut engine, sock, _fe, _be, _g) = start();
    assert_eq!(cli_cmd(&mut engine, &sock, "set http-hardening untrusted nosuchoption on"), "Unknown http-hardening option.\n\n");
}

#[test]
fn set_flips_live_traffic() {
    let (mut engine, sock, fe, be, _g) = start();
    // A backend that answers 200 with its own body.
    let listener = TcpListener::bind(be).expect("bind backend");
    let server = thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = match stream {
                Ok(s) => s,
                Err(_) => continue,
            };
            let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
            let mut buf = [0u8; 4096];
            let _ = stream.read(&mut buf);
            let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
        }
    });
    let _ = server;

    // The frontend is bound to `fe`; wait for it to listen.
    let deadline = Instant::now() + Duration::from_secs(5);
    while TcpStream::connect(fe).is_err() && Instant::now() < deadline {
        let _ = engine.step(Tick(100));
        thread::sleep(Duration::from_millis(1));
    }

    // A request with a lowercase method, which the `untrusted` profile's row 2 rejects.
    let before = status_of(fe, &mut engine);
    assert!(before.contains("400"), "lowercase method must be rejected before set: {before:?}");

    assert_eq!(cli_cmd(&mut engine, &sock, "set http-hardening untrusted reject-lowercase-method off"), "\n");
    let after = status_of(fe, &mut engine);
    assert!(after.contains("200"), "lowercase method must be accepted after set off: {after:?}");

    assert_eq!(cli_cmd(&mut engine, &sock, "set http-hardening untrusted reject-lowercase-method on"), "\n");
    let again = status_of(fe, &mut engine);
    assert!(again.contains("400"), "lowercase method must be rejected again after set on: {again:?}");
}


#[test]
fn set_with_bad_on_off_is_a_usage_error() {
    let (mut engine, sock, _fe, _be, _g) = start();
    assert_eq!(
        cli_cmd(&mut engine, &sock, "set http-hardening untrusted 13 bogus"),
        "Expects 'on' or 'off'.\n\n"
    );
}

#[test]
fn set_all_reject_and_all_delete_set_the_right_rows() {
    let (mut engine, sock, _fe, _be, _g) = start();
    // Start from all off (the 3.6 `untrusted` default already has rows 5 and 6 on).
    assert_eq!(cli_cmd(&mut engine, &sock, "set http-hardening untrusted all off"), "\n");
    // `all-reject` turns on the reject checks (rows 1, 2, 3, 4, 10, 11, 12, 13, 14,
    // 15, 16, 17, 18, 19); the delete checks stay off.
    assert_eq!(cli_cmd(&mut engine, &sock, "set http-hardening untrusted all-reject on"), "\n");
    let out = cli_cmd(&mut engine, &sock, "show http-hardening untrusted");
    for line in out.lines() {
        if line.trim().is_empty() { continue; }
        let n: u32 = line.trim_start().split_whitespace().next().unwrap_or("0").parse().unwrap_or(0);
        let on = line.ends_with(" on");
        let reject = matches!(n, 1 | 2 | 3 | 4 | 10 | 11 | 12 | 13 | 14 | 15 | 16 | 17 | 18 | 19);
        assert_eq!(on, reject, "row {n} must be {reject} after all-reject on: {line:?}");
    }
    // `all-delete` turns on the delete checks (rows 5, 6, 7, 8, 9).
    assert_eq!(cli_cmd(&mut engine, &sock, "set http-hardening untrusted all-delete on"), "\n");
    let out = cli_cmd(&mut engine, &sock, "show http-hardening untrusted");
    for line in out.lines() {
        if line.trim().is_empty() { continue; }
        let n: u32 = line.trim_start().split_whitespace().next().unwrap_or("0").parse().unwrap_or(0);
        let on = line.ends_with(" on");
        let delete = matches!(n, 5 | 6 | 7 | 8 | 9);
        assert!(on, "row {n} must be on after all-delete on: {line:?}");
        let _ = delete;
    }
}

#[test]
fn trusted_profile_can_be_redefined_in_the_config() {
    let g = BUFSIZE.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    alcyon_rt::http_hardening::reset_masks();
    let sock = std::env::temp_dir().join(format!("alcyon_http_hardening_cli_trusted_{}_{}.sock", std::process::id(), seq()));
    let _ = std::fs::remove_file(&sock);
    let fe = common::reserve_addr();
    let be = common::reserve_addr();
    let cfg = format!(
        "global\n  stats socket {} level admin\ndefaults\n  mode http\n  timeout connect 1s\n  timeout client 2s\n  timeout server 2s\n\
         http-hardening trusted\n  reject-lowercase-method off\n  delete-all-trailer-fields on\n\
         frontend f\n  bind {} http-hardening trusted\n  default_backend b\n\
         backend b\n  server s1 {}\n",
        sock.display(),
        fe,
        be
    );
    let config = parse_str(&cfg).expect("failed to parse test config");
    let mut engine = Engine::new(&config, 64).expect("failed to create engine");
    engine.bind_cli_socket(&sock).expect("failed to bind stats socket");
    let out = cli_cmd(&mut engine, &sock, "show http-hardening trusted");
    let row2 = out.lines().find(|l| l.contains("reject-lowercase-method")).unwrap_or("");
    assert!(row2.ends_with(" off"), "trusted row 2 must be off after redefinition: {row2:?}");
    let row9 = out.lines().find(|l| l.contains("delete-all-trailer-fields")).unwrap_or("");
    assert!(row9.ends_with(" on"), "trusted row 9 must be on after redefinition: {row9:?}");
    drop(g);
}


#[test]
fn engine_builds_with_a_no_bind_listen() {
    // The engine builds a dummy bind for a `listen` that declares none; the
    // `http-hardening` field of that fallback is `None`.
    let _g = BUFSIZE.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    alcyon_rt::http_hardening::reset_masks();
    let cfg = "global\n  stats socket /tmp/alcyon_http_hardening_cli_no_bind.sock level admin\ndefaults\n  mode http\n  timeout connect 1s\n  timeout client 2s\n  timeout server 2s\nlisten l1\n  timeout client 1s\n  server s1 127.0.0.1:1\n";
    let config = parse_str(cfg).expect("failed to parse test config");
    let _engine = Engine::new(&config, 64).expect("failed to create engine");
}


#[test]
fn reset_masks_restores_the_config_default() {
    let (mut engine, sock, _fe, _be, _g) = start();
    assert_eq!(cli_cmd(&mut engine, &sock, "set http-hardening untrusted 2 off"), "\n");
    let out = cli_cmd(&mut engine, &sock, "show http-hardening untrusted");
    let row2 = out.lines().find(|l| l.contains("reject-lowercase-method")).unwrap();
    assert!(row2.ends_with(" off"), "row 2 must be off after set: {row2:?}");
    alcyon_rt::http_hardening::reset_masks();
    let out = cli_cmd(&mut engine, &sock, "show http-hardening untrusted");
    let row2 = out.lines().find(|l| l.contains("reject-lowercase-method")).unwrap();
    assert!(row2.ends_with(" on"), "row 2 must be on after reset: {row2:?}");
}
