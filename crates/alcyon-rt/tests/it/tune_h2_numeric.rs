// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! Non-numeric and negative values in the `tune.h2.*` global keywords (T281).
//!
//! HAProxy 3.5-dev14 (`BUG/MINOR: mux-h2: reject non-numeric values in the tune.h2 keywords`)
//! refuses a non-numeric or negative argument to `tune.h2.{,fe.}max-concurrent-streams`,
//! `tune.h2.{,fe.}initial-window-size` and `tune.h2.fe.max-total-streams` with
//! `'<kw>' expects a positive numeric value.` (exit 1). Alcyon used to accept `abc`
//! (an atoi-style fallback to 0) and print a different message for `tune.h2.fe.max-total-streams`.
//!
//! Every row was measured on the oracle (2026-12-08). Set `T281_ORACLE=/path/to/haproxy` to
//! run these tests against `HAProxy`: they all pass there.

use std::io::Write;
use std::process::{Command, Stdio};
use tempfile::NamedTempFile;

/// The binary under test: the oracle when `T281_ORACLE` is set, alcyon otherwise.
fn bin() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

fn cfg_file(line: &str) -> NamedTempFile {
    let mut f = NamedTempFile::new().expect("cfg tmp");
    let cfg = format!(
        "global\n    nbthread 1\n    {line}\ndefaults\n    mode http\n    timeout connect 1s\n    timeout client  1s\n    timeout server  1s\nfrontend fe\n    bind 127.0.0.1:18443\n    http-request return status 200\n"
    );
    f.write_all(cfg.as_bytes()).expect("write cfg");
    f
}

/// Run `<bin> -c -f <cfg>`; return the exit code and the captured stderr.
fn run(line: &str) -> (i32, String) {
    let f = cfg_file(line);
    let out = Command::new(bin())
        .arg("-c")
        .arg("-f")
        .arg(f.path())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .output()
        .expect("run -c");
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

/// L1: `tune.h2.fe.max-concurrent-streams abc` is refused.
#[test]
fn l1_fe_max_concurrent_streams_abc_refused() {
    let (code, err) = run("tune.h2.fe.max-concurrent-streams abc");
    assert!(code != 0, "expected refusal, exit {code}: {err}");
    assert!(
        err.contains("'tune.h2.fe.max-concurrent-streams' expects a positive numeric value."),
        "{err}"
    );
}

/// L2: `tune.h2.max-concurrent-streams abc` is refused.
#[test]
fn l2_max_concurrent_streams_abc_refused() {
    let (code, err) = run("tune.h2.max-concurrent-streams abc");
    assert!(code != 0, "expected refusal, exit {code}: {err}");
    assert!(
        err.contains("'tune.h2.max-concurrent-streams' expects a positive numeric value."),
        "{err}"
    );
}

/// L3: `tune.h2.initial-window-size abc` is refused.
#[test]
fn l3_initial_window_size_abc_refused() {
    let (code, err) = run("tune.h2.initial-window-size abc");
    assert!(code != 0, "expected refusal, exit {code}: {err}");
    assert!(
        err.contains("'tune.h2.initial-window-size' expects a positive numeric value."),
        "{err}"
    );
}

/// L4: `tune.h2.fe.initial-window-size abc` is refused.
#[test]
fn l4_fe_initial_window_size_abc_refused() {
    let (code, err) = run("tune.h2.fe.initial-window-size abc");
    assert!(code != 0, "expected refusal, exit {code}: {err}");
    assert!(
        err.contains("'tune.h2.fe.initial-window-size' expects a positive numeric value."),
        "{err}"
    );
}

/// L5: `tune.h2.fe.max-total-streams abc` is refused.
#[test]
fn l5_fe_max_total_streams_abc_refused() {
    let (code, err) = run("tune.h2.fe.max-total-streams abc");
    assert!(code != 0, "expected refusal, exit {code}: {err}");
    assert!(
        err.contains("'tune.h2.fe.max-total-streams' expects a positive numeric value."),
        "{err}"
    );
}

/// L6: `tune.h2.fe.max-concurrent-streams 128` is accepted.
#[test]
fn l6_fe_max_concurrent_streams_128_accepted() {
    let (code, err) = run("tune.h2.fe.max-concurrent-streams 128");
    assert_eq!(code, 0, "expected acceptance, exit {code}: {err}");
}

/// L7: `tune.h2.initial-window-size 65535` is accepted.
#[test]
fn l7_initial_window_size_65535_accepted() {
    let (code, err) = run("tune.h2.initial-window-size 65535");
    assert_eq!(code, 0, "expected acceptance, exit {code}: {err}");
}

/// L8: `tune.h2.fe.max-total-streams 1000` is accepted.
#[test]
fn l8_fe_max_total_streams_1000_accepted() {
    let (code, err) = run("tune.h2.fe.max-total-streams 1000");
    assert_eq!(code, 0, "expected acceptance, exit {code}: {err}");
}

/// `tune.h2.fe.max-total-streams` takes one argument; a second one is refused.
#[test]
fn fe_max_total_streams_takes_one_argument() {
    let (code, err) = run("tune.h2.fe.max-total-streams 1000 extra");
    assert!(code != 0, "expected refusal, exit {code}: {err}");
    assert!(
        err.contains("'tune.h2.fe.max-total-streams' cannot handle unexpected argument 'extra'."),
        "{err}"
    );
}
