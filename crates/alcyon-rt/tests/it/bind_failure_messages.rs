// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and the HAProxy contributors. See LICENSE.

//! What a failed `bind` at start-up prints, measured on `HAProxy` 3.5-dev11 (started with
//! `-f c.cfg -db`, `thread-groups 1` in `global`, and one of the addresses held by another
//! process). `HAProxy` tries to bind *every* listener, prints one `[ALERT]` line per failed
//! one -- all of them, by protocol first (`tcpv6`, then `tcpv4`, then `unix_stream`) and,
//! within one protocol, in configuration order (`stats socket` lines sit in `global`) --
//! then one last line, and exits with status 1:
//!
//! ```text
//! [ALERT]    (4711) : Binding [c.cfg:9] for frontend g: protocol tcpv4: cannot bind socket (Address already in use) for [127.0.0.1:27611].
//! [ALERT]    (4711) : Binding [c.cfg:12] for proxy l2: protocol tcpv4: cannot bind socket (Permission denied) for [127.0.0.1:80].
//! [ALERT]    (4711) : [haproxy.main()] Some protocols failed to start their listeners! Exiting.
//! ```
//!
//! Every `[ALERT]` line of the run is compared, in order, with the pid replaced by
//! `(PID)`; any extra or missing alert line fails the row. The test honours
//! `T281_ORACLE` (path of a `haproxy` binary) so the same rows are checked against the
//! reference. The rows whose failure depends on the host -- `127.0.0.1:80` for a normal
//! user, `10.9.9.9` not being an address of the host -- are skipped with a printed note
//! when the host does not produce that failure (running as root, or the address being
//! local).

use std::fs;
use std::io::Read;
use std::net::{Ipv4Addr, SocketAddr, TcpListener};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use crate::common;

const HEAD: &str = "global\n  thread-groups 1\n";
const HEAD_STATS: &str = "global\n  thread-groups 1\n  stats socket /nonexistent/s.sock\n";
const DEFAULTS: &str = "defaults\n  mode tcp\n  timeout connect 5s\n  timeout client 5s\n  timeout server 5s\n";
const LAST: &str = "[ALERT]    (PID) : [haproxy.main()] Some protocols failed to start their listeners! Exiting.";

/// Hold `addr` with a socket this test owns (no `SO_REUSEPORT`), so a bind of it by the
/// binary under test fails with `EADDRINUSE`.
fn hold(addr: SocketAddr) -> TcpListener {
    TcpListener::bind(addr).unwrap_or_else(|e| panic!("cannot hold {addr}: {e}"))
}

fn held_v4() -> (TcpListener, u16) {
    let l = hold("127.0.0.1:0".parse().unwrap());
    let p = l.local_addr().unwrap().port();
    (l, p)
}

fn held_v6() -> (TcpListener, u16) {
    let l = hold("[::1]:0".parse().unwrap());
    let p = l.local_addr().unwrap().port();
    (l, p)
}

/// The binary under test: `T281_ORACLE` (the reference) or the built `alcyon`.
fn binary() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

/// Run the binary on `cfg`; return its exit code and every stderr line.
fn run_on(cfg: &Path) -> (i32, Vec<String>) {
    let mut child: Child = Command::new(binary())
        .arg("-f")
        .arg(cfg)
        .arg("-db")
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
            // The first `( <pid> )` of the line is the log prefix: replace its digits.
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

/// Check one row: the config is `body`, the binary must exit 1 and print exactly the
/// expected `[ALERT]` lines, in order (pid replaced).
/// `127.0.0.1:80` must fail with `Permission denied` for the rows using it to hold.
/// `Some(true)` = the bind is denied (rows run); `Some(false)` = it would succeed or is
/// taken (rows depending on it are skipped); `None` = cannot tell (skip).
fn port80_denied() -> Option<bool> {
    match TcpListener::bind("127.0.0.1:80") {
        Ok(_) => Some(false),
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => Some(true),
        Err(_) => Some(false),
    }
}

/// `10.9.9.9` must not be an address of the host. Read from `/proc/net/fib_trie` (every
/// local address is listed there with a `LOCAL` marker); when the file is unreadable,
/// assume it may be local and skip.
fn nonlocal(addr: Ipv4Addr) -> bool {
    let Ok(t) = fs::read_to_string("/proc/net/fib_trie") else {
        return false;
    };
    let lines: Vec<&str> = t.lines().collect();
    for (i, _) in lines.iter().enumerate().filter(|(_, l)| l.trim() == addr.to_string()) {
        let local = lines[i + 1..].iter().take(20).any(|l| l.trim() == "LOCAL");
        if local {
            return false;
        }
    }
    true
}

fn bind_line(cfg: &str, line: usize, proxy_type: &str, proxy: &str, proto: &str, what: &str) -> String {
    format!(
        "[ALERT]    (PID) : Binding [{cfg}:{line}] for {proxy_type} {proxy}: protocol {proto}: {what}."
    )
}

#[test]
fn row1_tcpv4_address_in_use() {
    let (h4, p4) = held_v4();
    let body = format!("{HEAD}{DEFAULTS}frontend g\n  bind 127.0.0.1:{p4}\n");
    let dir = tempfile::tempdir().unwrap();
    let cfg = dir.path().join("c.cfg");
    fs::write(&cfg, &body).unwrap();
    let (code, lines) = run_on(&cfg);
    let want = vec![
        bind_line(
            cfg.to_str().unwrap(),
            9,
            "frontend",
            "g",
            "tcpv4",
            &format!("cannot bind socket (Address already in use) for [127.0.0.1:{p4}]"),
        ),
        LAST.to_string(),
    ];
    let got = alerts(&lines);
    assert_eq!(code, 1, "exit {code}\n{}", lines.join("\n"));
    assert_eq!(got, want, "stderr:\n{}", lines.join("\n"));
    drop(h4);
}

#[test]
fn row2_tcpv6_address_in_use() {
    let (h6, p6) = held_v6();
    let body = format!("{HEAD}{DEFAULTS}frontend g\n  bind [::1]:{p6}\n");
    let dir = tempfile::tempdir().unwrap();
    let cfg = dir.path().join("c.cfg");
    fs::write(&cfg, &body).unwrap();
    let want = vec![
        bind_line(
            cfg.to_str().unwrap(),
            9,
            "frontend",
            "g",
            "tcpv6",
            &format!("cannot bind socket (Address already in use) for [::1:{p6}]"),
        ),
        LAST.to_string(),
    ];
    let (code, lines) = run_on(&cfg);
    let got = alerts(&lines);
    assert_eq!(code, 1, "exit {code}\n{}", lines.join("\n"));
    assert_eq!(got, want, "stderr:\n{}", lines.join("\n"));
    drop(h6);
}

#[test]
fn row3_tcpv4_port80_permission_denied() {
    match port80_denied() {
        Some(true) => {}
        Some(false) => {
            eprintln!("SKIP row3: 127.0.0.1:80 is bindable here (root or port taken)");
            return;
        }
        None => {
            eprintln!("SKIP row3: cannot tell whether 127.0.0.1:80 is bindable here");
            return;
        }
    }
    let body = format!("{HEAD}{DEFAULTS}frontend g\n  bind 127.0.0.1:80\n");
    let dir = tempfile::tempdir().unwrap();
    let cfg = dir.path().join("c.cfg");
    fs::write(&cfg, &body).unwrap();
    let want = vec![
        bind_line(cfg.to_str().unwrap(), 9, "frontend", "g", "tcpv4", "cannot bind socket (Permission denied) for [127.0.0.1:80]"),
        LAST.to_string(),
    ];
    let (code, lines) = run_on(&cfg);
    let got = alerts(&lines);
    assert_eq!(code, 1, "exit {code}\n{}", lines.join("\n"));
    assert_eq!(got, want, "stderr:\n{}", lines.join("\n"));
}

#[test]
fn row4_tcpv4_address_not_local() {
    if !nonlocal(Ipv4Addr::new(10, 9, 9, 9)) {
        eprintln!("SKIP row4: 10.9.9.9 is (or may be) a local address here");
        return;
    }
    let body = format!("{HEAD}{DEFAULTS}frontend g\n  bind 10.9.9.9:27613\n");
    let dir = tempfile::tempdir().unwrap();
    let cfg = dir.path().join("c.cfg");
    fs::write(&cfg, &body).unwrap();
    let want = vec![
        bind_line(cfg.to_str().unwrap(), 9, "frontend", "g", "tcpv4", "cannot bind socket (Cannot assign requested address) for [10.9.9.9:27613]"),
        LAST.to_string(),
    ];
    let (code, lines) = run_on(&cfg);
    let got = alerts(&lines);
    assert_eq!(code, 1, "exit {code}\n{}", lines.join("\n"));
    assert_eq!(got, want, "stderr:\n{}", lines.join("\n"));
}

#[test]
fn row5_listen_section_is_a_proxy() {
    let (h4, p4) = held_v4();
    let f = common::reserve_port();
    let body = format!(
        "{HEAD}{DEFAULTS}frontend g\n  bind 127.0.0.1:{f}\n\nlisten l2\n  bind 127.0.0.1:{p4}\n"
    );
    let dir = tempfile::tempdir().unwrap();
    let cfg = dir.path().join("c.cfg");
    fs::write(&cfg, &body).unwrap();
    let want = vec![
        bind_line(cfg.to_str().unwrap(), 12, "proxy", "l2", "tcpv4", &format!("cannot bind socket (Address already in use) for [127.0.0.1:{p4}]")),
        LAST.to_string(),
    ];
    let (code, lines) = run_on(&cfg);
    let got = alerts(&lines);
    assert_eq!(code, 1, "exit {code}\n{}", lines.join("\n"));
    assert_eq!(got, want, "stderr:\n{}", lines.join("\n"));
    drop(h4);
}

#[test]
fn row6_two_tcp_failures_both_reported() {
    match port80_denied() {
        Some(true) => {}
        Some(false) => {
            eprintln!("SKIP row6: 127.0.0.1:80 is bindable here (root or port taken)");
            return;
        }
        None => {
            eprintln!("SKIP row6: cannot tell whether 127.0.0.1:80 is bindable here");
            return;
        }
    }
    let (h4, p4) = held_v4();
    let body = format!(
        "{HEAD}{DEFAULTS}frontend g\n  bind 127.0.0.1:{p4}\n\nlisten l2\n  bind 127.0.0.1:80\n"
    );
    let dir = tempfile::tempdir().unwrap();
    let cfg = dir.path().join("c.cfg");
    fs::write(&cfg, &body).unwrap();
    let want = vec![
        bind_line(cfg.to_str().unwrap(), 9, "frontend", "g", "tcpv4", &format!("cannot bind socket (Address already in use) for [127.0.0.1:{p4}]")),
        bind_line(cfg.to_str().unwrap(), 12, "proxy", "l2", "tcpv4", "cannot bind socket (Permission denied) for [127.0.0.1:80]"),
        LAST.to_string(),
    ];
    let (code, lines) = run_on(&cfg);
    let got = alerts(&lines);
    assert_eq!(code, 1, "exit {code}\n{}", lines.join("\n"));
    assert_eq!(got, want, "stderr:\n{}", lines.join("\n"));
    drop(h4);
}

#[test]
fn row7_two_frontends_same_address() {
    let (h4, p4) = held_v4();
    let body = format!(
        "{HEAD}{DEFAULTS}frontend g\n  bind 127.0.0.1:{p4}\n\nfrontend g2\n  bind 127.0.0.1:{p4}\n"
    );
    let dir = tempfile::tempdir().unwrap();
    let cfg = dir.path().join("c.cfg");
    fs::write(&cfg, &body).unwrap();
    let want = vec![
        bind_line(cfg.to_str().unwrap(), 9, "frontend", "g", "tcpv4", &format!("cannot bind socket (Address already in use) for [127.0.0.1:{p4}]")),
        bind_line(cfg.to_str().unwrap(), 12, "frontend", "g2", "tcpv4", &format!("cannot bind socket (Address already in use) for [127.0.0.1:{p4}]")),
        LAST.to_string(),
    ];
    let (code, lines) = run_on(&cfg);
    let got = alerts(&lines);
    assert_eq!(code, 1, "exit {code}\n{}", lines.join("\n"));
    assert_eq!(got, want, "stderr:\n{}", lines.join("\n"));
    drop(h4);
}

#[test]
fn row8_unix_socket_missing_directory() {
    let f = common::reserve_port();
    let body = format!(
        "{HEAD}{DEFAULTS}frontend g\n  bind 127.0.0.1:{f}\n\nlisten l2\n  bind unix@/nonexistent/x.sock\n"
    );
    let dir = tempfile::tempdir().unwrap();
    let cfg = dir.path().join("c.cfg");
    fs::write(&cfg, &body).unwrap();
    let want = vec![
        bind_line(cfg.to_str().unwrap(), 12, "proxy", "l2", "unix_stream", "cannot bind UNIX socket (No such file or directory) [/nonexistent/x.sock]"),
        LAST.to_string(),
    ];
    let (code, lines) = run_on(&cfg);
    let got = alerts(&lines);
    assert_eq!(code, 1, "exit {code}\n{}", lines.join("\n"));
    assert_eq!(got, want, "stderr:\n{}", lines.join("\n"));
}

#[test]
fn row9_stats_socket_unix() {
    let (h4, p4) = held_v4();
    let body = format!("{HEAD_STATS}{DEFAULTS}frontend g\n  bind 127.0.0.1:{p4}\n");
    let dir = tempfile::tempdir().unwrap();
    let cfg = dir.path().join("c.cfg");
    fs::write(&cfg, &body).unwrap();
    let want = vec![
        bind_line(cfg.to_str().unwrap(), 10, "frontend", "g", "tcpv4", &format!("cannot bind socket (Address already in use) for [127.0.0.1:{p4}]")),
        bind_line(cfg.to_str().unwrap(), 3, "frontend", "GLOBAL", "unix_stream", "cannot bind UNIX socket (No such file or directory) [/nonexistent/s.sock]"),
        LAST.to_string(),
    ];
    let (code, lines) = run_on(&cfg);
    let got = alerts(&lines);
    assert_eq!(code, 1, "exit {code}\n{}", lines.join("\n"));
    assert_eq!(got, want, "stderr:\n{}", lines.join("\n"));
    drop(h4);
}

#[test]
fn row10_mixed_listen_then_frontend() {
    match port80_denied() {
        Some(true) => {}
        Some(false) => {
            eprintln!("SKIP row10: 127.0.0.1:80 is bindable here (root or port taken)");
            return;
        }
        None => {
            eprintln!("SKIP row10: cannot tell whether 127.0.0.1:80 is bindable here");
            return;
        }
    }
    let (h4, p4) = held_v4();
    let f = common::reserve_port();
    let body = format!(
        "{HEAD}{DEFAULTS}listen l1\n  bind 127.0.0.1:80\n\nfrontend g\n  bind 127.0.0.1:{p4}\n  bind 127.0.0.1:{f}\n  bind unix@/nonexistent/y.sock\n"
    );
    let dir = tempfile::tempdir().unwrap();
    let cfg = dir.path().join("c.cfg");
    fs::write(&cfg, &body).unwrap();
    let want = vec![
        bind_line(cfg.to_str().unwrap(), 9, "proxy", "l1", "tcpv4", "cannot bind socket (Permission denied) for [127.0.0.1:80]"),
        bind_line(cfg.to_str().unwrap(), 12, "frontend", "g", "tcpv4", &format!("cannot bind socket (Address already in use) for [127.0.0.1:{p4}]")),
        bind_line(cfg.to_str().unwrap(), 14, "frontend", "g", "unix_stream", "cannot bind UNIX socket (No such file or directory) [/nonexistent/y.sock]"),
        LAST.to_string(),
    ];
    let (code, lines) = run_on(&cfg);
    let got = alerts(&lines);
    assert_eq!(code, 1, "exit {code}\n{}", lines.join("\n"));
    assert_eq!(got, want, "stderr:\n{}", lines.join("\n"));
    drop(h4);
}

#[test]
fn row11_protocol_order_across_proxies() {
    match port80_denied() {
        Some(true) => {}
        Some(false) => {
            eprintln!("SKIP row11: 127.0.0.1:80 is bindable here (root or port taken)");
            return;
        }
        None => {
            eprintln!("SKIP row11: cannot tell whether 127.0.0.1:80 is bindable here");
            return;
        }
    }
    let (h4, p4) = held_v4();
    let (h6, p6) = held_v6();
    let body = format!(
        "{HEAD}{DEFAULTS}frontend a\n  bind unix@/nonexistent/y.sock\n  bind [::1]:{p6}\n  bind 127.0.0.1:{p4}\n\nfrontend c\n  bind [::1]:{p6}\n  bind 127.0.0.1:80\n"
    );
    let dir = tempfile::tempdir().unwrap();
    let cfg = dir.path().join("c.cfg");
    fs::write(&cfg, &body).unwrap();
    let want = vec![
        bind_line(cfg.to_str().unwrap(), 10, "frontend", "a", "tcpv6", &format!("cannot bind socket (Address already in use) for [::1:{p6}]")),
        bind_line(cfg.to_str().unwrap(), 14, "frontend", "c", "tcpv6", &format!("cannot bind socket (Address already in use) for [::1:{p6}]")),
        bind_line(cfg.to_str().unwrap(), 11, "frontend", "a", "tcpv4", &format!("cannot bind socket (Address already in use) for [127.0.0.1:{p4}]")),
        bind_line(cfg.to_str().unwrap(), 15, "frontend", "c", "tcpv4", "cannot bind socket (Permission denied) for [127.0.0.1:80]"),
        bind_line(cfg.to_str().unwrap(), 9, "frontend", "a", "unix_stream", "cannot bind UNIX socket (No such file or directory) [/nonexistent/y.sock]"),
        LAST.to_string(),
    ];
    let (code, lines) = run_on(&cfg);
    let got = alerts(&lines);
    assert_eq!(code, 1, "exit {code}\n{}", lines.join("\n"));
    assert_eq!(got, want, "stderr:\n{}", lines.join("\n"));
    drop(h4);
    drop(h6);
}

#[test]
fn row12_all_unix() {
    let body = format!(
        "{HEAD_STATS}{DEFAULTS}frontend a\n  bind unix@/nonexistent/y.sock\n  bind unix@/nonexistent/z.sock\n\nlisten l\n  bind unix@/nonexistent/w.sock\n"
    );
    let dir = tempfile::tempdir().unwrap();
    let cfg = dir.path().join("c.cfg");
    fs::write(&cfg, &body).unwrap();
    let want = vec![
        bind_line(cfg.to_str().unwrap(), 3, "frontend", "GLOBAL", "unix_stream", "cannot bind UNIX socket (No such file or directory) [/nonexistent/s.sock]"),
        bind_line(cfg.to_str().unwrap(), 10, "frontend", "a", "unix_stream", "cannot bind UNIX socket (No such file or directory) [/nonexistent/y.sock]"),
        bind_line(cfg.to_str().unwrap(), 11, "frontend", "a", "unix_stream", "cannot bind UNIX socket (No such file or directory) [/nonexistent/z.sock]"),
        bind_line(cfg.to_str().unwrap(), 14, "proxy", "l", "unix_stream", "cannot bind UNIX socket (No such file or directory) [/nonexistent/w.sock]"),
        LAST.to_string(),
    ];
    let (code, lines) = run_on(&cfg);
    let got = alerts(&lines);
    assert_eq!(code, 1, "exit {code}\n{}", lines.join("\n"));
    assert_eq!(got, want, "stderr:\n{}", lines.join("\n"));
}

#[test]
fn row13_unix_success_tcp_failure_unix_file_kept() {
    // One unix bind succeeds, one TCP bind fails: only the TCP failure is reported,
    // and the socket file the successful bind created is left on disk when the start
    // aborts (measured on the oracle: `protocol_unbind_all` closes the sockets, it
    // does not unlink the files).
    let (h4, p4) = held_v4();
    let dir = tempfile::tempdir().unwrap();
    let u = dir.path().join("ok.sock").display().to_string();
    let body = format!("{HEAD}{DEFAULTS}frontend g\n  bind unix@{u}\n  bind 127.0.0.1:{p4}\n");
    let cfg = dir.path().join("c.cfg");
    fs::write(&cfg, &body).unwrap();
    let (code, lines) = run_on(&cfg);
    let want = vec![
        bind_line(
            cfg.to_str().unwrap(),
            10,
            "frontend",
            "g",
            "tcpv4",
            &format!("cannot bind socket (Address already in use) for [127.0.0.1:{p4}]"),
        ),
        LAST.to_string(),
    ];
    let got = alerts(&lines);
    assert_eq!(code, 1, "exit {code}\n{}", lines.join("\n"));
    assert_eq!(got, want, "stderr:\n{}", lines.join("\n"));
    assert!(dir.path().join("ok.sock").exists(), "the unix file must survive the abort");
    drop(h4);
}
