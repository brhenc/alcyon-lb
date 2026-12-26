// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and the HAProxy contributors. See LICENSE.

//! The `persist rdp-cookie` statement (reg-test `persist/rdp_cookie.vtc`). The load rows
//! were measured on the 3.6-dev1 oracle (`/var/tmp/ibex-oracles/dev36-1/haproxy`), the
//! routing rows on 3.5-dev11 (`/var/tmp/qwen-next-eval/oracle/haproxy`). Set
//! `T281_ORACLE=/path/to/haproxy` to run these tests against `HAProxy`: they pass.

use crate::common;

use std::io::{Read, Write};
use std::net::TcpStream;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

/// The binary under test: alcyon, or the oracle when `T281_ORACLE` is set.
fn bin() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

/// Run the binary on `cfg`; return its exit code and every stderr line.
fn run_on(cfg: &std::path::Path) -> (i32, Vec<String>) {
    let mut child: std::process::Child = Command::new(bin())
        .arg("-c")
        .arg("-f")
        .arg(cfg)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn binary");
    let started = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                let mut err = String::new();
                child.stderr.take().unwrap().read_to_string(&mut err).ok();
                return (
                    status.code().unwrap_or(-1),
                    err.lines().filter(|l| !l.is_empty()).map(String::from).collect(),
                );
            }
            Ok(None) if started.elapsed() < Duration::from_secs(30) => {
                thread::sleep(Duration::from_millis(20));
            }
            Ok(None) => {
                child.kill().ok();
                let _ = child.wait();
                panic!("row binary did not exit within 30s for {}", cfg.display());
            }
            Err(e) => panic!("wait: {e}"),
        }
    }
}

/// The `[ALERT]` lines of `stderr`, in order, with the process id replaced by `(PID)`.
fn alerts(stderr: &[String]) -> Vec<String> {
    stderr
        .iter()
        .filter(|l| l.starts_with("[ALERT]"))
        .map(|l| {
            match (l.find('('), l.find(')')) {
                (Some(o), Some(c)) if o < c => {
                    let mut s = l.clone();
                    s.replace_range(o + 1..c, "PID");
                    s
                }
                _ => l.clone(),
            }
        })
        .collect()
}

/// The `[WARN]` lines of `stderr`, in order.
fn warns(stderr: &[String]) -> Vec<String> {
    stderr
        .iter()
        .filter(|l| l.starts_with("[WARNING]") || l.starts_with("[WARN]"))
        .map(String::from)
        .collect()
}

/// The `[ALERT]` lines of `stderr`, in order, with the process id replaced by `(PID)`.
fn alerts_raw(stderr: &[String]) -> Vec<String> {
    stderr
        .iter()
        .filter(|l| l.starts_with("[ALERT]"))
        .map(String::from)
        .collect()
}

/// The `[WARN]` lines of `stderr`, in order, with the process id replaced by `(PID)`.
fn warns_raw(stderr: &[String]) -> Vec<String> {
    stderr
        .iter()
        .filter(|l| l.starts_with("[WARN]"))
        .map(String::from)
        .collect()
}

/// Write a config with the statement in the given section and run it.
fn load_row(section: &str, statement: &str, expected_err: Option<&str>, expected_warn: Option<&str>) {
    let dir = tempfile::tempdir().unwrap();
    let cfg = dir.path().join("c.cfg");
    let body = match section {
        "backend" => format!(
            "global\n  thread-groups 1\n
             defaults\n  mode http\n  timeout connect 5s\n  timeout client 5s\n  timeout server 5s\n
             frontend fe\n  bind 127.0.0.1:31811\n  use_backend be\n
             backend be\n  server s1 127.0.0.1:31813\n{statement}\n",
            statement = statement
        ),
        "listen" => format!(
            "global\n  thread-groups 1\n
             defaults\n  mode http\n  timeout connect 5s\n  timeout client 5s\n  timeout server 5s\n
             frontend fe\n  bind 127.0.0.1:31811\n  use_backend be\n
             backend be\n  server s1 127.0.0.1:31813\n
             listen ls\n  bind 127.0.0.1:31812\n{statement}\n",
            statement = statement
        ),
        "defaults" => format!(
            "global\n  thread-groups 1\n
             defaults\n  mode http\n  timeout connect 5s\n  timeout client 5s\n  timeout server 5s\n  {statement}\n
             frontend fe\n  bind 127.0.0.1:31811\n  use_backend be\n
             backend be\n  server s1 127.0.0.1:31813\n",
            statement = statement
        ),
        "frontend" => format!(
            "global\n  thread-groups 1\n
             defaults\n  mode http\n  timeout connect 5s\n  timeout client 5s\n  timeout server 5s\n
             frontend fe\n  bind 127.0.0.1:31811\n  {statement}\n
             backend be\n  server s1 127.0.0.1:31813\n",
            statement = statement
        ),
        _ => panic!("unknown section {section}"),
    };
    std::fs::write(&cfg, body).unwrap();
    let (code, lines) = run_on(&cfg);
    let got = alerts(&lines);
    let got_warns = warns(&lines);
    if let Some(expected) = expected_err {
        assert_eq!(code, 1, "exit {code}\n{}", lines.join("\n"));
        assert!(
            got.iter().any(|l| l.contains(expected)),
            "no alert contains '{expected}'; got:\n{}",
            got.join("\n")
        );
    } else {
        assert_eq!(code, 0, "exit {code}\n{}", lines.join("\n"));
        if let Some(expected) = expected_warn {
            assert!(
                got_warns.iter().any(|l| l.contains(expected)),
                "no warn contains '{expected}'; got:\n{}",
                got_warns.join("\n")
            );
        }
    }
}

#[test]
fn persist_rdp_cookie_backend_valid() {
    load_row("backend", "persist rdp-cookie", None, None);
}

#[test]
fn persist_rdp_cookie_listen_valid() {
    load_row("listen", "persist rdp-cookie", None, None);
}

#[test]
fn persist_rdp_cookie_defaults_valid() {
    load_row("defaults", "persist rdp-cookie", None, None);
}

#[test]
fn persist_rdp_cookie_frontend_valid() {
    load_row("frontend", "persist rdp-cookie", None, None);
}

#[test]
fn persist_rdp_cookie_backend_http_valid() {
    load_row("backend", "persist rdp-cookie", None, None);
}

#[test]
fn persist_rdp_cookie_backend_named_valid() {
    load_row("backend", "persist rdp-cookie(foo)", None, None);
}

#[test]
fn persist_rdp_cookie_backend_empty_name_err() {
    load_row("backend", "persist rdp-cookie()", Some("persist rdp-cookie(name)' requires an rdp cookie name."), None);
}

#[test]
fn persist_rdp_cookie_backend_unclosed_paren_err() {
    load_row("backend", "persist rdp-cookie(foo", Some("persist rdp-cookie(name)' requires an rdp cookie name."), None);
}

#[test]
fn persist_rdp_cookie_backend_unknown_method_err() {
    load_row("backend", "persist rdp-cookiex", Some("persist rdp-cookie(name)' requires an rdp cookie name."), None);
}

#[test]
fn persist_rdp_cookie_backend_missing_method_err() {
    load_row("backend", "persist", Some("missing persist method."), None);
}

#[test]
fn persist_rdp_cookie_backend_unknown_method_err2() {
    load_row("backend", "persist foo", Some("unknown persist method."), None);
}

#[test]
fn persist_rdp_cookie_backend_extra_arg_err() {
    load_row("backend", "persist rdp-cookie extra", Some("'persist' cannot handle unexpected argument 'extra'."), None);
}

#[test]
fn persist_rdp_cookie_backend_no_port_warn() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = dir.path().join("c.cfg");
    std::fs::write(
        &cfg,
        "global\n  thread-groups 1\n
             defaults\n  mode http\n  timeout connect 5s\n  timeout client 5s\n  timeout server 5s\n
             frontend fe\n  bind 127.0.0.1:31811\n  use_backend be\n
             backend be\n  persist rdp-cookie\n  server s1 127.0.0.1\n",
    )
    .unwrap();
    let (code, lines) = run_on(&cfg);
    let got_warns = warns(&lines);
    assert_eq!(code, 0, "exit {code}\n{}", lines.join("\n"));
    assert!(
        got_warns.iter().any(|l| l.contains("RDP cookie persistence will not work for server 's1' because it lacks an explicit port number.")),
        "no warn contains 'RDP cookie persistence will not work for server 's1' because it lacks an explicit port number.'; got:\n{}",
        got_warns.join("\n")
    );
}
