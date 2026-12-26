// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and the HAProxy contributors. See LICENSE.

//! Empty `crt-list` on `bind`: match HAProxy's post-parse alert text.
//!
//! Measured on HAProxy 3.6-dev1 (`-c -f` on a config with an empty or comments-only `crt-list`,
//! or a `bind ... ssl` with no `crt`/`crt-list` at all); run with `T281_ORACLE=/path/to/haproxy`
//! to check against it.

use crate::cert_commit_live::Cert;
use crate::common;
use std::fs;
use std::io::Read;
use std::path::Path;
use std::process::{Command, Stdio};

const DEFAULTS: &str = "defaults\n  mode http\n  timeout connect 1s\n  timeout client 1s\n  timeout server 1s\n";

/// The binary under test: `T281_ORACLE` (the reference) or the built `alcyon`.
fn binary() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

/// Run the binary on `cfg`; return its exit code and every stderr line.
fn run_on(cfg: &Path) -> (i32, Vec<String>) {
    run_with("-c", cfg)
}

/// The same with `mode` in place of `-c`.
fn run_with(mode: &str, cfg: &Path) -> (i32, Vec<String>) {
    let mut child = Command::new(binary())
        .arg(mode)
        .arg("-f")
        .arg(cfg)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn binary");
    let started = std::time::Instant::now();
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
            Ok(None) if started.elapsed() < std::time::Duration::from_secs(30) => {
                std::thread::sleep(std::time::Duration::from_millis(20));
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

/// The `[ALERT]` lines of `stderr`, in order, with the pid replaced by `(PID)`.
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

/// The expected alert line for `proxy`/`bind_line`/`line`/`cfg`.
fn want_alert(proxy: &str, bind_line: &str, line: usize, cfg: &Path) -> String {
    format!(
        "[ALERT]    (PID) : Proxy '{proxy}': no SSL certificate specified for bind '{bind_line}' at [{cfg_display}:{line}] (use 'crt').",
        proxy = proxy,
        bind_line = bind_line,
        cfg_display = cfg.display().to_string(),
        line = line
    )
}

fn make_dir() -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("alcyon-empty-crt-list-{}-{}", std::process::id(), std::time::SystemTime::now().duration_since(std::time::SystemTime::UNIX_EPOCH).unwrap().as_nanos()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn c1_frontend_empty_crt_list_refused() {
    let dir = make_dir();
    let list = dir.join("empty.crtlist");
    fs::write(&list, "").unwrap();
    let cfg = dir.join("c.cfg");
    let body = format!(
        "{DEFAULTS}frontend f\n  bind 127.0.0.1:10001 ssl crt-list {list}\n  default_backend b\nbackend b\n  server s 127.0.0.1:1\n",
        list = list.display().to_string()
    );
    fs::write(&cfg, &body).unwrap();
    let (code, lines) = run_on(&cfg);
    let got = alerts(&lines);
    let want = vec![want_alert("f", "127.0.0.1:10001", 7, &cfg)];
    assert_eq!(code, 1, "exit {code}\n{}", lines.join("\n"));
    assert_eq!(got, want, "stderr:\n{}", lines.join("\n"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn c2_frontend_comments_only_crt_list_refused() {
    let dir = make_dir();
    let list = dir.join("comments.crtlist");
    fs::write(&list, "# comment\n\n# another\n").unwrap();
    let cfg = dir.join("c.cfg");
    let body = format!(
        "{DEFAULTS}frontend f\n  bind 127.0.0.1:10001 ssl crt-list {list}\n  default_backend b\nbackend b\n  server s 127.0.0.1:1\n",
        list = list.display().to_string()
    );
    fs::write(&cfg, &body).unwrap();
    let (code, lines) = run_on(&cfg);
    let got = alerts(&lines);
    let want = vec![want_alert("f", "127.0.0.1:10001", 7, &cfg)];
    assert_eq!(code, 1, "exit {code}\n{}", lines.join("\n"));
    assert_eq!(got, want, "stderr:\n{}", lines.join("\n"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn c3a_listen_empty_crt_list_refused() {
    let dir = make_dir();
    let list = dir.join("empty.crtlist");
    fs::write(&list, "").unwrap();
    let cfg = dir.join("c.cfg");
    let body = format!(
        "{DEFAULTS}listen l\n  bind 127.0.0.1:10001 ssl crt-list {list}\n",
        list = list.display().to_string()
    );
    fs::write(&cfg, &body).unwrap();
    let (code, lines) = run_on(&cfg);
    let got = alerts(&lines);
    let want = vec![want_alert("l", "127.0.0.1:10001", 7, &cfg)];
    assert_eq!(code, 1, "exit {code}\n{}", lines.join("\n"));
    assert_eq!(got, want, "stderr:\n{}", lines.join("\n"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn c3b_frontend_no_crt_refused() {
    let dir = make_dir();
    let cfg = dir.join("c.cfg");
    let body = format!(
        "{DEFAULTS}frontend f\n  bind 127.0.0.1:10001 ssl\n  default_backend b\nbackend b\n  server s 127.0.0.1:1\n"
    );
    fs::write(&cfg, &body).unwrap();
    let (code, lines) = run_on(&cfg);
    let got = alerts(&lines);
    let want = vec![want_alert("f", "127.0.0.1:10001", 7, &cfg)];
    assert_eq!(code, 1, "exit {code}\n{}", lines.join("\n"));
    assert_eq!(got, want, "stderr:\n{}", lines.join("\n"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn c4_valid_crt_list_accepted() {
    let dir = make_dir();
    let cert = dir.join("a.pem");
    fs::write(&cert, Cert::new("a.test", &["a.test"]).full()).unwrap();
    let list = dir.join("list");
    fs::write(&list, format!("{cert}\n", cert = cert.display().to_string())).unwrap();
    let cfg = dir.join("c.cfg");
    let body = format!(
        "{DEFAULTS}frontend f\n  bind 127.0.0.1:10001 ssl crt-list {list}\n  default_backend b\nbackend b\n  server s 127.0.0.1:1\n",
        list = list.display().to_string()
    );
    fs::write(&cfg, &body).unwrap();
    let (code, lines) = run_on(&cfg);
    assert!(code == 0, "exit {code}\n{}", lines.join("\n"));
    let _ = std::fs::remove_dir_all(&dir);
}

/// Every such bind is reported, whatever makes it one, by `-c` and by a start alike.
#[test]
fn c5_every_bind_without_a_certificate_is_reported() {
    let dir = make_dir();
    let list = dir.join("empty.list");
    fs::write(&list, "").unwrap();
    let cfg = dir.join("c5.cfg");
    let (a, b, c) = (common::reserve_addr(), common::reserve_addr(), common::reserve_addr());
    let list = list.display();
    fs::write(&cfg, format!("{DEFAULTS}frontend f\n  bind {a} ssl crt-list {list}\n  bind {b} ssl\nfrontend g\n  bind {c} ssl crt-list {list}\n")).unwrap();
    let want = [want_alert("f", &a.to_string(), 7, &cfg), want_alert("f", &b.to_string(), 8, &cfg), want_alert("g", &c.to_string(), 10, &cfg)];
    for mode in ["-c", "-db"] {
        let (code, lines) = run_with(mode, &cfg);
        assert_eq!((code, alerts(&lines)), (1, want.to_vec()), "{mode}:\n{}", lines.join("\n"));
    }
    let _ = fs::remove_dir_all(&dir);
}
