// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! The keywords after `stats socket <address>`, and `$VAR` in the address. Measured on
//! `HAProxy` 3.5-dev11-ce79f339c with `haproxy -c -f c.cfg`, environment `D=<dir> L=q`,
//! `NOPE` unset, `c.cfg` being `global` / `stats socket <line>` (the `-c` rows; the
//! run-time rows start the binary and check the bound socket).
//!
//! Before: every word after the address was dropped silently, `mode` fell back to decimal
//! (so `mode 8` and `mode 999` were accepted), and the address was not environment-expanded
//! (AGENTS.md section 5: an operator has every reason to believe the line works).
//!
//! `T281_ORACLE=/path/to/haproxy` runs the test against `HAProxy`: rows 17-23 then expect
//! `HAProxy`'s answer (valid, or the row-22/23 message), on Alcyon they expect the
//! "is not supported" refusal; every other row expects the same answer on both binaries.

use crate::common;

use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};
use tempfile::TempDir;

fn bin() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

/// One table row: the `stats socket` line (with `@@DIR@@` standing for the test's temp dir,
/// `${D}`, `${L}` and `${NOPE}` are environment references), and the expected
/// `(exit 0, stderr must contain)` under each binary.
struct Row {
    line: &'static str,
    oracle: (bool, &'static str),
    alcyon: (bool, &'static str),
}

// The "is not supported" refusal Alcyon emits for a HAProxy `bind` keyword it does not
// implement on `stats socket` (row 17-23): it refuses rather than serve the socket as if
// the keyword had taken effect.
const MSG_USER: &str = "'stats socket' : 'user' is not supported: Alcyon does not implement it, and would serve the socket without it.";
const MSG_UID: &str = "'stats socket' : 'uid' is not supported: Alcyon does not implement it, and would serve the socket without it.";
const MSG_MAXCONN: &str = "'stats socket' : 'maxconn' is not supported: Alcyon does not implement it, and would serve the socket without it.";
const MSG_SEVERITY: &str = "'stats socket' : 'severity-output' is not supported: Alcyon does not implement it, and would serve the socket without it.";
const MSG_TFO: &str = "'stats socket' : 'tfo' is not supported: Alcyon does not implement it, and would serve the socket without it.";
const MSG_SSL: &str = "'stats socket' : 'ssl' is not supported: Alcyon does not implement it, and would serve the socket without it.";
const MSG_PROCESS: &str = "'stats socket' : 'process' is not supported: Alcyon does not implement it, and would serve the socket without it.";

const ROWS: &[Row] = &[
    Row { line: "@@DIR@@/c.sock q", oracle: (false, "'stats socket' : unknown keyword 'q'."), alcyon: (false, "'stats socket' : unknown keyword 'q'.") },
    Row { line: "@@DIR@@/c.sock levle admin", oracle: (false, "'stats socket' : unknown keyword 'levle'."), alcyon: (false, "'stats socket' : unknown keyword 'levle'.") },
    Row { line: "@@DIR@@/c.sock level", oracle: (false, "'stats socket' : ''level' : missing level'"), alcyon: (false, "'stats socket' : ''level' : missing level'") },
    Row { line: "@@DIR@@/c.sock level bogus", oracle: (false, "'stats socket' : ''level' only supports 'user', 'operator', and 'admin' (got 'bogus')'"), alcyon: (false, "'stats socket' : ''level' only supports 'user', 'operator', and 'admin' (got 'bogus')'") },
    Row { line: "@@DIR@@/c.sock level admin level user", oracle: (true, ""), alcyon: (true, "") },
    Row { line: "@@DIR@@/c.sock mode", oracle: (false, "'stats socket' : ''mode' : missing or invalid mode '' (octal integer expected)'"), alcyon: (false, "'stats socket' : ''mode' : missing or invalid mode '' (octal integer expected)'") },
    Row { line: "@@DIR@@/c.sock mode 999", oracle: (false, "'stats socket' : ''mode' : missing or invalid mode '999' (octal integer expected)'"), alcyon: (false, "'stats socket' : ''mode' : missing or invalid mode '999' (octal integer expected)'") },
    Row { line: "@@DIR@@/c.sock mode 8", oracle: (false, "'stats socket' : ''mode' : missing or invalid mode '8' (octal integer expected)'"), alcyon: (false, "'stats socket' : ''mode' : missing or invalid mode '8' (octal integer expected)'") },
    Row { line: "@@DIR@@/c.sock mode 66x", oracle: (false, "'stats socket' : ''mode' : missing or invalid mode '66x' (octal integer expected)'"), alcyon: (false, "'stats socket' : ''mode' : missing or invalid mode '66x' (octal integer expected)'") },
    Row { line: "@@DIR@@/c.sock mode 0x7", oracle: (false, "'stats socket' : ''mode' : missing or invalid mode '0x7' (octal integer expected)'"), alcyon: (false, "'stats socket' : ''mode' : missing or invalid mode '0x7' (octal integer expected)'") },
    Row { line: "@@DIR@@/c.sock mode +7", oracle: (true, ""), alcyon: (true, "") },
    Row { line: "@@DIR@@/c.sock mode -1", oracle: (true, ""), alcyon: (true, "") },
    Row { line: "@@DIR@@/c.sock mode \" 7\"", oracle: (true, ""), alcyon: (true, "") },
    Row { line: "@@DIR@@/c.sock mode \"+\"", oracle: (false, "'stats socket' : ''mode' : missing or invalid mode '+' (octal integer expected)'"), alcyon: (false, "'stats socket' : ''mode' : missing or invalid mode '+' (octal integer expected)'") },
    Row { line: "@@DIR@@/c.sock mode 77777777777777777777777777", oracle: (true, ""), alcyon: (true, "") },
    Row { line: "@@DIR@@/c.sock mode -77777777777777777777777777", oracle: (true, ""), alcyon: (true, "") },
    Row { line: "@@DIR@@/c.sock mode 7!", oracle: (false, "'stats socket' : ''mode' : missing or invalid mode '7!' (octal integer expected)'"), alcyon: (false, "'stats socket' : ''mode' : missing or invalid mode '7!' (octal integer expected)'") },
    Row { line: "@@DIR@@/c.sock mode 7-", oracle: (false, "'stats socket' : ''mode' : missing or invalid mode '7-' (octal integer expected)'"), alcyon: (false, "'stats socket' : ''mode' : missing or invalid mode '7-' (octal integer expected)'") },
    Row { line: "@@DIR@@/c.sock mode /", oracle: (false, "'stats socket' : ''mode' : missing or invalid mode '/' (octal integer expected)'"), alcyon: (false, "'stats socket' : ''mode' : missing or invalid mode '/' (octal integer expected)'") },
    Row { line: "@@DIR@@/c.sock expose-fd", oracle: (false, "'stats socket' : ''expose-fd' : missing fd type'"), alcyon: (false, "'stats socket' : ''expose-fd' : missing fd type'") },
    Row { line: "@@DIR@@/c.sock expose-fd bogus", oracle: (false, "'stats socket' : ''expose-fd' only supports 'listeners' (got 'bogus')'"), alcyon: (false, "'stats socket' : ''expose-fd' only supports 'listeners' (got 'bogus')'") },
    Row { line: "@@DIR@@/c.sock mode 0660 level admin expose-fd listeners", oracle: (true, ""), alcyon: (true, "") },
    Row { line: "@@DIR@@/c.sock user root", oracle: (true, ""), alcyon: (false, MSG_USER) },
    Row { line: "@@DIR@@/c.sock uid 0", oracle: (true, ""), alcyon: (false, MSG_UID) },
    Row { line: "@@DIR@@/c.sock maxconn 5", oracle: (true, ""), alcyon: (false, MSG_MAXCONN) },
    Row { line: "@@DIR@@/c.sock severity-output number", oracle: (true, ""), alcyon: (false, MSG_SEVERITY) },
    Row { line: "@@DIR@@/c.sock tfo", oracle: (true, ""), alcyon: (false, MSG_TFO) },
    Row { line: "127.0.0.1:18450 ssl crt /nonexist.pem", oracle: (false, "unable to stat SSL certificate from file '/nonexist.pem' : No such file or directory"), alcyon: (false, MSG_SSL) },
    Row { line: "@@DIR@@/c.sock process 1", oracle: (false, "'stats socket' : ''process 1' on 'bind' lines is not supported anymore, please use 'thread' instead.'"), alcyon: (false, MSG_PROCESS) },
    Row { line: "${D}/c.sock", oracle: (true, ""), alcyon: (true, "") },
    Row { line: "unix@${D}/u.sock", oracle: (true, ""), alcyon: (true, "") },
    Row { line: "${NOPE}", oracle: (false, "'stats socket' : '${NOPE}' resolves to an empty address (environment variable missing?)"), alcyon: (false, "'stats socket' : '${NOPE}' resolves to an empty address (environment variable missing?)") },
    Row { line: "@@DIR@@/c-${L}.sock", oracle: (true, ""), alcyon: (true, "") },
    Row { line: "@@DIR@@/c-${NOPE}.sock", oracle: (true, ""), alcyon: (true, "") },
    Row { line: "\"${D}/q.sock\" level admin", oracle: (true, ""), alcyon: (true, "") },
];

/// Runs every `-c` row against the binary named by `T281_ORACLE` (or Alcyon), each row on
/// its own thread, with `D` = the temp dir, `L=q`, `NOPE` unset.
#[test]
fn check_rows_match_oracle() {
    let dir = TempDir::new().expect("temp dir");
    let dir_str = dir.path().display().to_string();
    let under_oracle = std::env::var("T281_ORACLE").is_ok();
    let bin = bin();
    let handles: Vec<_> = ROWS
        .iter()
        .enumerate()
        .map(|(n, row)| {
            let line = row.line.replace("@@DIR@@", &dir_str);
            let expect = if under_oracle { row.oracle } else { row.alcyon };
            let dir2 = dir.path().to_path_buf();
            let bin2 = bin.clone();
            std::thread::spawn(move || {
                let cfg = dir2.join(format!("row{n:02}.cfg"));
                std::fs::write(&cfg, format!("global\n  stats socket {line}\n")).expect("write cfg");
                let out = Command::new(&bin2)
                    .arg("-c")
                    .arg("-f")
                    .arg(&cfg)
                    .env("D", &dir2)
                    .env("L", "q")
                    .env_remove("NOPE")
                    .output()
                    .expect("run binary");
                let err = String::from_utf8_lossy(&out.stderr).into_owned();
                let what = if under_oracle { "HAProxy" } else { "Alcyon" };
                assert_eq!(
                    out.status.success(),
                    expect.0,
                    "[{what}] row {n}: `stats socket {line}`: expected exit {}",
                    if expect.0 { "0" } else { "!= 0"
                    }
                );
                if !expect.1.is_empty() {
                    let want = expect.1;
                    assert!(
                        err.contains(want),
                        "[{}] row {}: `stats socket {}`: expected {:?} in stderr, got: {}",
                        what, n, line, want, err
                    );
                }
            })
        })
        .collect();
    for h in handles {
        h.join().expect("row thread");
    }
}

/// Starts the binary on a `stats socket` line, waits for the unix socket at the expanded
/// path, and checks that `show info` answers with `Name: `.
fn run_and_query(line: &str, dir: &std::path::Path, sock: &std::path::Path) -> String {
    let bin = bin();
    let cfg = dir.join("c.cfg");
    std::fs::write(&cfg, format!("global\n  stats socket {line}\n")).expect("write cfg");
    let mut child = Command::new(&bin)
        .arg("-f")
        .arg(&cfg)
        .env("D", dir)
        .env("L", "q")
        .env_remove("NOPE")
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map(common::Alcyon)
        .expect("spawn");
    let end = Instant::now() + Duration::from_secs(15);
    while UnixStream::connect(sock).is_err() {
        assert!(Instant::now() < end, "socket {} never accepted", sock.display());
        std::thread::sleep(Duration::from_millis(50));
    }
    let mut s = UnixStream::connect(sock).expect("connect");
    s.write_all(b"show info\n").expect("write");
    let mut out = String::new();
    s.set_read_timeout(Some(Duration::from_secs(5))).ok();
    s.read_to_string(&mut out).expect("read");
    common::stop(&mut child);
    out
}

/// Rows 24, 25 and 27: the address is environment-expanded before it is classified, so the
/// socket is bound at the expanded path and serves the CLI there.
#[test]
fn runtime_expanded_address_serves_the_cli() {
    for (line, sock_name) in [
        ("${D}/c.sock", "c.sock"),
        ("unix@${D}/u.sock", "u.sock"),
        ("@@DIR@@/c-${L}.sock", "c-q.sock"),
    ] {
        let dir = TempDir::new().expect("temp dir");
        let dir_str = dir.path().display().to_string();
        let line = line.replace("@@DIR@@", &dir_str);
        let out = run_and_query(&line, dir.path(), &dir.path().join(sock_name));
        assert!(
            out.contains("Name: "),
            "`stats socket {line}`: `show info` on {} must contain `Name: `, got: {out}",
            dir.path().join(sock_name).display()
        );
    }
}

/// Rows 11 and 16: the parsed `mode` reaches the bound socket's permissions.
#[test]
fn runtime_mode_reaches_the_socket() {
    for (line, want) in [
        ("@@DIR@@/c.sock mode +7", 0o7),
        ("@@DIR@@/c.sock mode 0660 level admin expose-fd listeners", 0o660),
    ] {
        let dir = TempDir::new().expect("temp dir");
        let dir_str = dir.path().display().to_string();
        let line = line.replace("@@DIR@@", &dir_str);
        let sock = dir.path().join("c.sock");
        let bin = bin();
        let cfg = dir.path().join("c.cfg");
        std::fs::write(&cfg, format!("global\n  stats socket {line}\n")).expect("write cfg");
        let mut child = Command::new(&bin)
            .arg("-f")
            .arg(&cfg)
            .env("D", dir.path())
            .env("L", "q")
            .env_remove("NOPE")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map(common::Alcyon)
            .expect("spawn");
        let end = Instant::now() + Duration::from_secs(15);
        while !sock.exists() {
            assert!(Instant::now() < end, "socket {} never appeared", sock.display());
            std::thread::sleep(Duration::from_millis(50));
        }
        let mode = std::fs::metadata(&sock).expect("stat").permissions().mode();
        common::stop(&mut child);
        assert_eq!(
            mode & 0o7777,
            want,
            "`stats socket {line}`: the socket's mode is {:o}, expected {:o}",
            mode & 0o7777,
            want
        );
    }
}
