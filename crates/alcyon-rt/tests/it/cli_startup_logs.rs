// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! T281: `show startup-logs` in single-process (`-db`) mode.
//!
//! The command must return the messages the process printed at startup (on `stderr` when not
//! quiet), in the same order, and must keep them under `-q` (S2). Each row was measured on
//! HAProxy 3.5-dev11: the startup logs equal the startup `stderr` plus a terminating empty
//! line (S1/S4); they keep the missing-timeout warnings under `-q` (S2); and they carry no
//! `[WARNING]`/`[ALERT]` once the timeouts are set (S3).
//!
//! Note: when the process is stopped with a soft stop (`SIGUSR1`), HAProxy prints
//! `Proxy <n> stopped` lines to `stderr`. Those are not part of the startup logs (the ring
//! is frozen after startup), so the test snapshots `stderr` before the soft stop and compares
//! the startup portion.

use crate::common;

use std::io::{Read, Write};
use std::net::Shutdown;
use std::os::unix::net::UnixStream;
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

fn binary() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

/// The missing-timeout warning body (the part after the PID), as the oracle emits it and as
/// Alcyon does (`crates/alcyon-config/src/ast/mod.rs`); `show startup-logs` must keep it.
fn assert_warning_blocks(logs: &str) {
    assert!(
        logs.contains("missing timeouts for frontend 'f'."),
        "frontend warning block missing from startup-logs:\n{logs}"
    );
    assert!(
        logs.contains("missing timeouts for backend 'b'."),
        "backend warning block missing from startup-logs:\n{logs}"
    );
    assert!(
        logs.contains("timeouts are set to a non-zero value: 'client', 'connect', 'server'."),
        "warning body missing from startup-logs:\n{logs}"
    );
}

/// Starts the binary on `-db` with a generated config, captures what it printed to `stderr`
/// during startup (before the soft stop), runs `cmd` on the admin socket, and returns the
/// captured startup `stderr` and the command's response.
fn run_case(tag: &str, quiet: bool, with_timeouts: bool, cmd: &str) -> (String, String) {
    let port = common::reserve_port();
    let port2 = common::reserve_port();
    let sock = std::env::temp_dir().join(format!("t281_sl_{tag}_{port}.sock"));
    let cfg = std::env::temp_dir().join(format!("t281_sl_{tag}_{port}.cfg"));
    let mut cfg_text = String::new();
    cfg_text.push_str("global\n");
    cfg_text.push_str(&format!(
        "    thread-groups 1\n    stats socket {} level admin\n",
        sock.display()
    ));
    cfg_text.push_str("defaults\n    mode http\n");
    if with_timeouts {
        cfg_text.push_str("    timeout connect 1s\n    timeout client 1s\n    timeout server 1s\n");
    }
    cfg_text.push_str("frontend f\n");
    cfg_text.push_str(&format!("    bind 127.0.0.1:{port}\n    default_backend b\n"));
    cfg_text.push_str("backend b\n");
    cfg_text.push_str(&format!("    server s 127.0.0.1:{port2}\n"));
    std::fs::write(&cfg, &cfg_text).unwrap();

    let mut c = common::alcyon_command(binary());
    c.arg("-db");
    if quiet {
        c.arg("-q");
    }
    c.arg("-f").arg(&cfg);
    c.stdin(Stdio::null());
    c.stdout(Stdio::null());
    c.stderr(Stdio::piped());
    let mut child = c.spawn().unwrap();
    let mut stderr = child.stderr.take().unwrap();

    // Read the child's stderr in a thread so the pipe can never fill. The startup messages
    // are appended to the shared buffer; we snapshot it after startup but before the soft
    // stop, so the "Proxy ... stopped" lines (which the oracle writes on SIGUSR1) are not in
    // the captured startup portion.
    let buf = Arc::new(Mutex::new(Vec::new()));
    let reader_buf = buf.clone();
    let reader = thread::spawn(move || {
        let mut chunk = [0u8; 4096];
        loop {
            match stderr.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    reader_buf.lock().unwrap().extend_from_slice(&chunk[..n]);
                }
                Err(_) => break,
            }
        }
    });

    // Wait for the stats socket, which means startup is complete.
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if UnixStream::connect(&sock).is_ok() {
            break;
        }
        if Instant::now() >= deadline {
            panic!("{tag}: stats socket {} never opened", sock.display());
        }
        thread::sleep(Duration::from_millis(20));
    }
    // Let the reader thread drain the startup messages (all written before the socket binds).
    thread::sleep(Duration::from_millis(500));
    let startup_stderr = String::from_utf8_lossy(&*buf.lock().unwrap()).into_owned();

    // Run the CLI command on the admin socket.
    let mut s = UnixStream::connect(&sock).expect("connect stats socket");
    s.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
    s.write_all(cmd.as_bytes()).unwrap();
    let mut response = String::new();
    let _ = s.read_to_string(&mut response);

    // Close the CLI socket before the soft stop: HAProxy waits for open CLI
    // connections and the 5 s stop deadline would expire with it held.
    let _ = s.shutdown(Shutdown::Both);
    drop(s);

    // Soft-stop the process and join the reader.
    common::stop(&mut child);
    reader.join().unwrap();

    (startup_stderr, response)
}

#[test]
fn s1_nonquiet() {
    let (stderr, logs) = run_case("s1", false, false, "show startup-logs\n");
    let expected = format!("{stderr}\n");
    assert_eq!(
        logs,
        expected,
        "S1: startup-logs must equal the startup stderr plus a terminating empty line.\n--- startup stderr ---\n{stderr}--- startup-logs ---\n{logs}"
    );
    assert_warning_blocks(&logs);
}

#[test]
fn s2_quiet() {
    let (_stderr, logs) = run_case("s2", true, false, "show startup-logs\n");
    // `-q` suppresses the startup stderr (on HAProxy) but the logs must still be kept.
    assert_warning_blocks(&logs);
}

#[test]
fn s3_timeouts_set() {
    let (_stderr, logs) = run_case("s3", false, true, "show startup-logs\n");
    assert!(
        !logs.contains("[WARNING]"),
        "S3: no [WARNING] with the timeouts set, got:\n{logs}"
    );
    assert!(
        !logs.contains("[ALERT]"),
        "S3: no [ALERT] with the timeouts set, got:\n{logs}"
    );
}

#[test]
fn s4_arg_ignored() {
    let (stderr, logs) = run_case("s4", false, false, "show startup-logs x\n");
    let expected = format!("{stderr}\n");
    assert_eq!(
        logs,
        expected,
        "S4: an extra argument is ignored; startup-logs must equal the startup stderr plus a terminating empty line.\n--- startup stderr ---\n{stderr}--- startup-logs ---\n{logs}"
    );
}
