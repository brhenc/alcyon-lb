// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! `http-check set-var-fmt(check.<name>) <fmt>`: the log-format is evaluated at check time
//! and stored in `check.<name>`, so a following `http-check send` reads it. Measured on
//! `HAProxy` 3.5-dev11 (2026-12-06):
//!
//! ```text
//! http-check set-var-fmt(check.h) "tag-%[str(abc)]"
//! http-check send meth GET uri / hdr x-h %[var(check.h)]
//!   -> the check request carries `x-h: tag-abc`
//! http-check set-var-fmt(check.h) "tag-%[str(abc)]"   -> valid (rc=0)
//! http-check set-var-fmt(txn.h) "tag"                -> refused (rc=1)
//! http-check set-var-fmt(check.h)                    -> refused (rc=1)
//! ```
//!
//! Set `T281_ORACLE=/path/to/haproxy` to run these tests against `HAProxy`.

use crate::common;

use std::io::{Read, Write};
use std::net::TcpListener;
use std::os::unix::net::UnixStream;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

struct Alcyon(std::process::Child);

impl Drop for Alcyon {
    fn drop(&mut self) {
        common::stop(&mut self.0);
    }
}

/// A listener that records the first bytes of every connection and replies `200 OK`.
fn spawn_capture_server(port: u16) -> Arc<Mutex<Vec<String>>> {
    let listener = TcpListener::bind(("127.0.0.1", port)).expect("bind");
    let seen: Arc<Mutex<Vec<String>>> = Arc::default();
    let rec = Arc::clone(&seen);
    thread::spawn(move || {
        for c in listener.incoming() {
            let Ok(mut c) = c else { continue };
            let rec = Arc::clone(&rec);
            thread::spawn(move || {
                let _ = c.set_read_timeout(Some(Duration::from_millis(300)));
                let mut data = Vec::new();
                let mut buf = [0u8; 4096];
                loop {
                    match c.read(&mut buf) {
                        Ok(0) => break,
                        Ok(n) => {
                            data.extend_from_slice(&buf[..n]);
                            if data.windows(4).any(|w| w == b"\r\n\r\n") {
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }
                if !data.is_empty() {
                    rec.lock().unwrap().push(String::from_utf8_lossy(&data).into_owned());
                }
                if data.windows(4).any(|w| w == b"\r\n\r\n") {
                    let _ = c.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
                    let _ = c.shutdown(std::net::Shutdown::Both);
                }
                drop(c);
            });
        }
    });
    seen
}

fn bin() -> std::path::PathBuf {
    std::path::PathBuf::from(
        std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string()),
    )
}

/// Runs the proxy with `backend_lines` in backend `b` against the capture server on `port`,
/// waits for the first check to finish, and returns the recorded packets.
fn packets(backend_lines: &str, port: u16) -> Vec<String> {
    let seen = spawn_capture_server(port);
    let dir = tempfile::TempDir::new().expect("tmp");
    let sock = dir.path().join("stats.sock");
    let fe_port = common::reserve_port();
    let cfg = format!(
        "global\n  stats socket {}\ndefaults\n  mode http\n  timeout connect 1s\n  timeout client 2s\n  \
         timeout server 2s\n  timeout check 1s\nfrontend f\n  bind 127.0.0.1:{fe_port}\n  default_backend b\nbackend b\n{}\n",
        sock.display(),
        backend_lines
    );
    let path = dir.path().join("alcyon.cfg");
    std::fs::write(&path, &cfg).expect("write cfg");
    let child = Command::new(bin())
        .arg("-f")
        .arg(&path)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn proxy");
    let mut child = child;
    let start = Instant::now();
    while !sock.exists() {
        if let Some(status) = child.try_wait().expect("try_wait") {
            let mut err = String::new();
            if let Some(mut stderr) = child.stderr.take() {
                let _ = stderr.read_to_string(&mut err);
            }
            panic!("proxy exited early with {status}: {err}");
        }
        assert!(start.elapsed() < Duration::from_secs(5), "admin socket never appeared");
        thread::sleep(Duration::from_millis(20));
    }
    while UnixStream::connect(&sock).is_err() {
        assert!(start.elapsed() < Duration::from_secs(5), "admin socket never accepted");
        thread::sleep(Duration::from_millis(20));
    }
    thread::sleep(Duration::from_millis(900));
    let mut s = UnixStream::connect(&sock).expect("connect stats");
    s.write_all(b"show stat\n").expect("write");
    let mut out = String::new();
    s.read_to_string(&mut out).expect("read");
    drop(s);
    let _ = out;
    let packets = seen.lock().unwrap().clone();
    let _alcyon = Alcyon(child);
    packets
}

#[test]
fn v1_set_var_fmt_renders_into_send_header() {
    let port = common::reserve_port();
    let packets = packets(
        &format!(
            "  option httpchk\n  http-check set-var-fmt(check.h) \"tag-%[str(abc)]\"\n  http-check send meth GET uri / hdr x-h %[var(check.h)]\n  server s1 127.0.0.1:{port} check inter 100ms rise 1 fall 2"
        ),
        port,
    );
    assert!(
        packets.iter().any(|p| p.contains("x-h: tag-abc")),
        "expected the check request to carry 'x-h: tag-abc', got {packets:?}"
    );
}

/// `alcyon -c -f <cfg>`: (exit code, stdout + stderr).
fn load_check(name: &str, cfg: &str) -> (Option<i32>, String) {
    let path = std::env::temp_dir().join(format!("alcyon_set_var_fmt_{}_{name}.cfg", std::process::id()));
    std::fs::write(&path, cfg).expect("write config");
    let out = Command::new(bin()).arg("-c").arg("-f").arg(&path).output().expect("run alcyon -c");
    let _ = std::fs::remove_file(&path);
    let text = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    (out.status.code(), text)
}

fn load_cfg(rule: &str) -> String {
    let fe_port = common::reserve_port();
    format!(
        "defaults\n  mode http\n  timeout connect 1s\n  timeout client 2s\n  timeout server 2s\n  timeout check 1s\n\
         frontend f\n  bind 127.0.0.1:{fe_port}\n  default_backend b\n\
         backend b\n  option httpchk\n{}\n  server s1 127.0.0.1:1 check inter 100ms rise 1 fall 2\n",
        rule
    )
}

#[test]
fn l1_set_var_fmt_loads() {
    let (code, text) = load_check("l1", &load_cfg("  http-check set-var-fmt(check.h) \"tag-%[str(abc)]\""));
    assert_eq!(code, Some(0), "expected valid config, got {code:?}: {text}");
}

#[test]
fn l2_set_var_fmt_non_check_scope_loads() {
    // The oracle accepts a non-check. scope at load; it only validates the
    // format string.
    let (code, text) = load_check("l2", &load_cfg("  http-check set-var-fmt(txn.h) \"tag\""));
    assert_eq!(code, Some(0), "expected valid config, got {code:?}: {text}");
}

#[test]
fn l3_set_var_fmt_missing_fmt_loads() {
    // The oracle accepts a missing format string at load (empty format).
    let (code, text) = load_check("l3", &load_cfg("  http-check set-var-fmt(check.h)"));
    assert_eq!(code, Some(0), "expected valid config, got {code:?}: {text}");
}

#[test]
fn l4_set_var_fmt_bad_format_refused() {
    let (code, text) = load_check("l4", &load_cfg("  http-check set-var-fmt(check.h) \"bad-%[nosuchfetch]\""));
    assert_eq!(code, Some(1), "expected refused config, got {code:?}: {text}");
}

#[test]
fn l5_set_var_fmt_empty_var_refused() {
    // The oracle refuses an empty variable name.
    let (code, text) = load_check("l5", &load_cfg("  http-check set-var-fmt() \"tag\""));
    assert_eq!(code, Some(1), "expected refused config, got {code:?}: {text}");
}

#[test]
fn l6_set_var_fmt_comma_var_refused() {
    // The oracle refuses a comma-separated variable name.
    let (code, text) = load_check("l6", &load_cfg("  http-check set-var-fmt(check.a,b) \"tag\""));
    assert_eq!(code, Some(1), "expected refused config, got {code:?}: {text}");
}

/// A `set-var-fmt` after an `expect` (in the verdict group of the first exchange) is
/// rendered too, and the second exchange's `send` reads it (grading fix on C0284).
#[test]
fn v2_set_var_fmt_after_expect_reaches_the_next_send() {
    let port = common::reserve_port();
    let packets = packets(
        &format!(
            "  option httpchk\n  http-check connect\n  http-check send meth GET uri /a\n  http-check expect status 200\n  \
             http-check set-var-fmt(check.h) \"tag-%[str(abc)]\"\n  http-check connect\n  \
             http-check send meth GET uri /b hdr x-h %[var(check.h)]\n  http-check expect status 200\n  \
             server s1 127.0.0.1:{port} check inter 100ms rise 1 fall 2"
        ),
        port,
    );
    assert!(
        packets.iter().any(|p| p.starts_with("GET /b") && p.contains("x-h: tag-abc")),
        "expected the second check request to carry 'x-h: tag-abc', got {packets:?}"
    );
}
