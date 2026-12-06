// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and the HAProxy contributors. See LICENSE.

//! The `server` line's `from` keyword errors, and the duplicate-name check that also counts a
//! named `default-server`. Measured on the 3.5-dev11 oracle (`haproxy -c -f`): every row asserts
//! the exit code and the text after `[<file>:<line>] : ` (including the line number). Set
//! `T281_ORACLE=/path/to/haproxy` to run the same rows against `HAProxy`: they pass.
//!
//! This lives in `alcyon-rt` (not `alcyon-config`) because the `alcyon` binary is a binary of
//! this package; `CARGO_BIN_EXE_alcyon` is only set here, and it guarantees the binary is rebuilt
//! from the current source on every test run (an `alcyon-config` test would run a stale binary,
//! since `alcyon-rt` is not a dependency of `alcyon-config`).

use std::path::PathBuf;
use std::process::Command;

/// The binary under test: the oracle when `T281_ORACLE` is set, else the built `alcyon`.
fn bin() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

/// The fixed preamble: `backend be` ends at line 13, so `<lines>` starts at line 14.
const HEADER: &str = "global\n\
    thread-groups 1\n\
defaults\n\
    mode http\n\
    timeout client 1s\n\
    timeout server 1s\n\
    timeout connect 1s\n\
backend tpl\n\
    server t1 127.0.0.1:18531 weight 7\n\
frontend f\n\
    bind 127.0.0.1:18530\n\
    default_backend be\n\
backend be\n";

/// `(id, lines, rc, line, text)`; `line` and `text` are `None` when the row is valid and no
/// `[<file>:<line>] :` line is expected at all.
const ROWS: &[(&str, &str, i32, Option<usize>, Option<&str>)] = &[
    ("F1", "server s1 127.0.0.1:18532 from", 1, Some(14), Some("'server be/s1' : from: missing value.")),
    ("F2", "server s1 127.0.0.1:18532 from srv:tpl/nosuch", 1, Some(14), Some("'server be/s1' : from: unknown server 'nosuch' in backend 'tpl'.")),
    ("F3", "server s1 127.0.0.1:18532 from srv:nosuch/t1", 1, Some(14), Some("'server be/s1' : from: unknown backend 'nosuch'.")),
    ("F4", "server s1 127.0.0.1:18532 from srv:tpl", 1, Some(14), Some("'server be/s1' : from: unknown server 'tpl' in backend 'be'.")),
    ("F5", "server s1 127.0.0.1:18532 from be:nosuch", 1, Some(14), Some("'server be/s1' : from: unknown backend instance 'nosuch'.")),
    ("F6", "server s1 127.0.0.1:18532 from srv:tpl/t1 from be:tpl", 1, Some(14), Some("'server be/s1' : 'from' keyword can only be specified once.")),
    ("F7", "server s1 127.0.0.1:18532 from nosuch/t1", 1, Some(14), Some("'server be/s1' : invalid 'nosuch/t1' value for 'from' keyword.")),
    ("D1", "default-server from be:nosuch", 1, Some(14), Some("from: unknown backend instance 'nosuch'.")),
    ("D2", "default-server from srv:tpl/nosuch", 1, Some(14), Some("from: unknown server 'nosuch' in backend 'tpl'.")),
    ("N1", "default-server name s1\n    server s1 127.0.0.1:18532", 1, Some(15), Some("'server be/s1' : another server named 's1' was already defined at line 14, please use a distinct name.")),
    ("N2", "server s1 127.0.0.1:18532\n    default-server name s1", 0, Some(15), Some("default-server name 's1' conflicts with server defined at line 14.")),
    ("N3", "default-server name s1 from srv:tpl/t1\n    server s1 127.0.0.1:18532", 1, Some(15), Some("'server be/s1' : another server named 's1' was already defined at line 14, please use a distinct name.")),
    ("N4", "default-server name zz\n    server s1 127.0.0.1:18532", 0, None, None),
    ("N5", "server s1 127.0.0.1:18532\n    server s1 127.0.0.1:18533", 1, Some(15), Some("'server be/s1' : another server named 's1' was already defined at line 14, please use a distinct name.")),
    ("V1", "server s1 127.0.0.1:18532 from srv:tpl/t1", 0, None, None),
];

/// The `(line, text)` of every `config : ... [file:line] : text` line in `output`.
fn frame_lines(output: &str) -> Vec<(usize, String)> {
    let mut lines = Vec::new();
    for line in output.lines() {
        let Some(idx) = line.rfind("] : ") else { continue };
        let before = &line[..idx];
        let Some(open) = before.rfind('[') else { continue };
        let inner = &before[open + 1..];
        let Some(num) = inner.rsplit(':').next().and_then(|n| n.parse::<usize>().ok()) else { continue };
        lines.push((num, line[idx + 4..].to_string()));
    }
    lines
}

#[test]
fn server_name_from_errors() {
    let bin = bin();
    let mut wrong = Vec::new();
    for row in ROWS {
        let (id, lines, rc, line, text) = row;
        let (rc, line, text) = (*rc, *line, *text);
        let cfg = format!("{}{}\n", HEADER, lines);
        let cfg_path: PathBuf = std::env::temp_dir().join(format!(
            "alcyon_srvnamefrom_{}_{}.cfg",
            std::process::id(),
            id
        ));
        std::fs::write(&cfg_path, &cfg).expect("write config");
        let out = Command::new(&bin).arg("-c").arg("-f").arg(&cfg_path).output().expect("run -c");
        let _ = std::fs::remove_file(&cfg_path);
        let got_rc = out.status.code();
        let got_text = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let frames = frame_lines(&got_text);
        let ok = match (line, text) {
            (Some(l), Some(t)) => got_rc == Some(rc) && frames.iter().any(|(fl, ft)| *fl == l && *ft == t),
            (None, None) => got_rc == Some(rc) && frames.is_empty(),
            _ => false,
        };
        if !ok {
            wrong.push(format!(
                "{id}: exit {got_rc:?} (wanted {rc}), frames {frames:?}, wanted line={line:?} text={text:?}"
            ));
        }
    }
    assert!(
        wrong.is_empty(),
        "{} of {} rows differ from HAProxy:\n{}",
        wrong.len(),
        ROWS.len(),
        wrong.join("\n")
    );
}
