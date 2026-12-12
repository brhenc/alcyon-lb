// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and the HAProxy contributors. See LICENSE.
//! The `zero-warning` and `quiet` global switches (T281).
//!
//! `zero-warning` makes any warning at load fatal: `HAProxy` prints the warnings, then
//! `[ALERT] ... Some warnings were found and 'zero-warning' is set. Aborting.` and exits 1,
//! both under `-c` and at a normal start. `quiet` silences the startup log on stderr (as the
//! `-q` command-line option does); with it set, neither the warnings nor the `zero-warning`
//! alert are printed (measured: `zero-warning` + `quiet` exits 1 with empty stderr).
//!
//! The configuration for every row has `thread-groups 1`, an http `defaults`, a frontend `f`
//! binding `127.0.0.1:<port>`, and a backend `b` with one server; the frontend carries
//! `capture cookie sid len 80` (one load-time warning, `truncating capture length to 63
//! bytes for frontend 'f'.`) for the rows marked `capture`.
//!
//! Only the `[WARNING]` and `[ALERT]` lines (the text after the `(pid) : ` prefix) and the
//! exit code are compared, so the `HAProxy`-only `[NOTICE]` lines (version, path) are ignored.
//! Set `T281_ORACLE=/path/to/haproxy` to run these tests against `HAProxy`: it passes all.

use std::fs;
use std::process::{Command, Stdio};
use std::time::Duration;

use crate::common;

/// The binary under test: the oracle when `T281_ORACLE` is set.
fn binary() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

/// The one load-time warning the `capture cookie sid len 80` line raises.
const CAPTURE_WARN: &str = "truncating capture length to 63 bytes for frontend 'f'.";
/// The `zero-warning` abort alert.
const ZERO_WARNING_ALERT: &str = "Some warnings were found and 'zero-warning' is set. Aborting.";

/// Build the row's configuration. `global`/`fe` are the extra lines in the `global` and
/// `frontend` sections (each indented to four spaces); empty for none.
fn build_config(global: Option<&str>, fe: Option<&str>, port: u16, port2: u16) -> String {
    let global_line = global.map(|g| format!("    {g}\n")).unwrap_or_default();
    let fe_line = fe.map(|f| format!("    {f}\n")).unwrap_or_default();
    format!(
        "global\n    thread-groups 1\n{global_line}defaults\n    mode http\n    timeout client 1s\n    timeout server 1s\n    timeout connect 1s\nfrontend f\n    bind 127.0.0.1:{port}\n{fe_line}    default_backend b\nbackend b\n    server s 127.0.0.1:{port2}\n"
    )
}

/// The `(severity, text)` of every `[WARNING]`/`[ALERT]` line of `stderr`, in order, the text
/// being the part after the `(pid) : ` prefix (so the pid and the leading spacing are ignored).
fn warning_alert_lines(stderr: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for line in stderr.lines() {
        let sev = if line.starts_with("[WARNING]") {
            Some("warning")
        } else if line.starts_with("[ALERT]") {
            Some("alert")
        } else {
            None
        };
        let Some(sev) = sev else { continue };
        let text = match (line.find('('), line.find(')')) {
            (Some(o), Some(c)) if o < c => line[c + 1..].strip_prefix(" : ").map(|t| t.to_string()),
            _ => None,
        };
        if let Some(text) = text {
            out.push((sev.to_string(), text));
        }
    }
    out
}

/// Run `alcyon -c -f <cfg>` (check-only) and return the exit code and its `[WARNING]`/`[ALERT]`
/// lines. The temp config file stays alive for the duration of the call.
fn run_check_only(body: &str) -> (i32, Vec<(String, String)>) {
    let cfg = tempfile::NamedTempFile::new().unwrap();
    fs::write(&cfg, body).unwrap();
    let out = Command::new(binary())
        .arg("-c")
        .arg("-f")
        .arg(cfg.path())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn binary")
        .wait_with_output()
        .expect("wait binary");
    (out.status.code().unwrap_or(-1), warning_alert_lines(&String::from_utf8_lossy(&out.stderr)))
}

/// Run `alcyon -f <cfg>` (a normal start), read its stderr for 1.5 s (a proxy still running
/// then counts as started), and return `(still_running, exit_code, warning_alert_lines)`.
fn run_startup(body: &str) -> (bool, i32, Vec<(String, String)>) {
    let cfg = tempfile::NamedTempFile::new().unwrap();
    fs::write(&cfg, body).unwrap();
    let mut child = Command::new(binary())
        .arg("-f")
        .arg(cfg.path())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn binary");
    std::thread::sleep(Duration::from_millis(1500));
    let still = child.try_wait().map(|s| s.is_none()).unwrap_or(true);
    if still {
        child.kill().ok();
    }
    let out = child.wait_with_output().expect("wait binary");
    (still, out.status.code().unwrap_or(-1), warning_alert_lines(&String::from_utf8_lossy(&out.stderr)))
}

#[test]
fn z1_zero_warning_capture_check() {
    let (port, port2) = (common::reserve_port(), common::reserve_port());
    let body = build_config(Some("zero-warning"), Some("capture cookie sid len 80"), port, port2);
    let (code, lines) = run_check_only(&body);
    assert_eq!(code, 1, "exit code (expected 1)");
    assert_eq!(
        lines,
        vec![
            ("warning".to_string(), CAPTURE_WARN.to_string()),
            ("alert".to_string(), ZERO_WARNING_ALERT.to_string()),
        ],
        "stderr lines"
    );
}

#[test]
fn z2_zero_warning_capture_run() {
    let (port, port2) = (common::reserve_port(), common::reserve_port());
    let body = build_config(Some("zero-warning"), Some("capture cookie sid len 80"), port, port2);
    let (still, code, lines) = run_startup(&body);
    assert!(!still, "proxy must exit at once (it was still running)");
    assert_eq!(code, 1, "exit code (expected 1)");
    assert_eq!(
        lines,
        vec![
            ("warning".to_string(), CAPTURE_WARN.to_string()),
            ("alert".to_string(), ZERO_WARNING_ALERT.to_string()),
        ],
        "stderr lines"
    );
}

#[test]
fn z3_zero_warning_empty_check() {
    let (port, port2) = (common::reserve_port(), common::reserve_port());
    let body = build_config(Some("zero-warning"), None, port, port2);
    let (code, lines) = run_check_only(&body);
    assert_eq!(code, 0, "exit code (expected 0)");
    assert_eq!(lines, Vec::<(String, String)>::new(), "no warning, no alert");
}

#[test]
fn z4_capture_check() {
    let (port, port2) = (common::reserve_port(), common::reserve_port());
    let body = build_config(None, Some("capture cookie sid len 80"), port, port2);
    let (code, lines) = run_check_only(&body);
    assert_eq!(code, 0, "exit code (expected 0)");
    assert_eq!(
        lines,
        vec![("warning".to_string(), CAPTURE_WARN.to_string())],
        "stderr lines"
    );
}

#[test]
fn q1_quiet_capture_check() {
    let (port, port2) = (common::reserve_port(), common::reserve_port());
    let body = build_config(Some("quiet"), Some("capture cookie sid len 80"), port, port2);
    let (code, lines) = run_check_only(&body);
    assert_eq!(code, 0, "exit code (expected 0)");
    assert_eq!(lines, Vec::<(String, String)>::new(), "no [WARNING] line on stderr");
}

#[test]
fn q2_quiet_capture_run() {
    let (port, port2) = (common::reserve_port(), common::reserve_port());
    let body = build_config(Some("quiet"), Some("capture cookie sid len 80"), port, port2);
    let (still, _code, lines) = run_startup(&body);
    assert!(still, "proxy must start (it was not running after 1.5 s)");
    assert_eq!(lines, Vec::<(String, String)>::new(), "stderr empty");
}

#[test]
fn q3_zero_warning_quiet_capture_check() {
    let (port, port2) = (common::reserve_port(), common::reserve_port());
    let body = build_config(Some("zero-warning\n    quiet"), Some("capture cookie sid len 80"), port, port2);
    let (code, lines) = run_check_only(&body);
    assert_eq!(code, 1, "exit code (expected 1)");
    assert_eq!(lines, Vec::<(String, String)>::new(), "stderr empty");
}
