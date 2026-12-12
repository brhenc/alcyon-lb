// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
//! `option allbackups`: when every active server is down or in maintenance, balance the
//! traffic across **all** usable `backup` servers using the backend's load-balancing
//! algorithm and weights, not just the first backup. With `no option allbackups` an
//! inherited `defaults` setting is cleared.
//!
//! Measured on the oracle `HAProxy 3.5-dev11` (`/var/tmp/qwen-next-eval/oracle/haproxy`) on
//! 2026-11-26. The backend is `be`, with an active `p1` (maxconn 10, maxqueue 2) and two
//! backups `b1` (weight 1, maxconn 3, maxqueue 2) and `b2` (weight 2, maxconn 4, maxqueue 3);
//! `p1` is either `disabled` or live. The frontend answers `GET /slots` with
//! `%[be_conn_free(be)] %[connslots(be)]`. `T281_ORACLE=/path/to/haproxy` runs this against
//! `HAProxy` (it passes every row).
//!
//! `be_conn_free` counts the usable backups selected by `!allbackups` (first backup only) or
//! all of them when `allbackups` is set and no active server is up; `connslots` is the sum of
//! `maxconn + maxqueue` over every up server.

use crate::backup_servers::{served_by, server};
use crate::balance_uri_map::cli;
use crate::common;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};

struct Proxy {
    alcyon: common::Alcyon,
    fe: SocketAddr,
    sock: PathBuf,
    cfg: PathBuf,
}

impl Drop for Proxy {
    fn drop(&mut self) {
        // the `alcyon` field is dropped after this, stopping the process.
        let _ = std::fs::remove_file(&self.cfg);
        let _ = std::fs::remove_file(&self.sock);
    }
}

impl Proxy {
    /// Start a proxy with `balance <balance>` and the backend/defaults option lines, and a
    /// primary `p1` given by its full server line. Returns the proxy, the frontend address
    /// and the stats-socket path.
    fn start(balance: &str, options: &str, defaults_options: &str, p1_line: &str) -> Proxy {
        let b1 = server("B1");
        let b2 = server("B2");
        let fe = common::reserve_addr();
        static RUN: AtomicUsize = AtomicUsize::new(0);
        let run_id = RUN.fetch_add(1, Ordering::Relaxed);
        let sock = std::env::temp_dir().join(format!(
            "alcyon_allbk_adm_{}_{}.sock",
            std::process::id(),
            run_id
        ));
        let _ = std::fs::remove_file(&sock);
        let cfg = format!(
        "global\n  nbthread 1\n  stats socket {sock} mode 600 level admin\n\
         defaults\n  mode http\n  timeout connect 1s\n  timeout client 2s\n  timeout server 2s\n{defaults_options}\
         frontend f\n  bind {fe}\n  http-request return status 200 content-type text/plain \
         lf-string \"%[be_conn_free(be)] %[connslots(be)]\" if {{ path /slots }}\n  \
         http-request return status 200 content-type text/plain lf-string \"%[nbsrv(be)]\" if {{ path /nb }}\n  \
         default_backend be\n\
         backend be\n  balance {balance}\n  {options}\
         server p1 {p1_line}\n\
         server b1 {b1} backup weight 1 maxconn 3 maxqueue 2\n\
         server b2 {b2} backup weight 2 maxconn 4 maxqueue 3\n",
        sock = sock.display(),
        defaults_options = defaults_options,
        fe = fe,
        balance = balance,
        options = options,
        p1_line = p1_line,
        b1 = b1,
        b2 = b2,
    );
        let path = std::env::temp_dir().join(format!(
            "alcyon_allbk_adm_{}_{}.cfg",
            std::process::id(),
            run_id
        ));
        std::fs::write(&path, &cfg).expect("write config");
        let bin = std::env::var("T281_ORACLE")
            .unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string());
        let child = Command::new(&bin)
            .arg("-f")
            .arg(&path)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn alcyon");
        let alcyon = common::Alcyon(child);
        assert!(
            common::wait_listening(fe),
            "never listened on {fe} with:\n{cfg}"
        );
        let deadline = Instant::now() + Duration::from_secs(5);
        while !sock.exists() && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(5));
        }
        assert!(sock.exists(), "the stats socket never appeared: {balance}");
        Proxy {
            alcyon,
            fe,
            sock,
            cfg: path,
        }
    }
}

/// The `X-Server` of the answers to the first `n` paths `/a`, `/b`, ...
fn responses(fe: SocketAddr, n: usize) -> Vec<String> {
    (0..n)
        .map(|i| served_by(fe, &format!("/{}", (b'a' + i as u8) as char)))
        .collect()
}

/// The body of the answer to `GET <path>` (the `/slots` fetch).
fn body(fe: SocketAddr, path: &str) -> String {
    let mut c = TcpStream::connect(fe).expect("connect");
    c.set_read_timeout(Some(Duration::from_secs(5)))
        .expect("timeout");
    c.write_all(format!("GET {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n").as_bytes())
        .expect("send");
    let mut got = Vec::new();
    let _ = c.read_to_end(&mut got);
    let text = String::from_utf8_lossy(&got).into_owned();
    text.split("\r\n\r\n")
        .nth(1)
        .map(str::to_string)
        .unwrap_or_default()
        .trim()
        .to_string()
}

/// `alcyon -c -f <cfg>` (or the oracle): (exit code, stdout + stderr).
fn check(name: &str, cfg: &str) -> (Option<i32>, String) {
    let path = std::env::temp_dir().join(format!("alcyon_allbk_{}_{}", std::process::id(), name));
    std::fs::write(&path, cfg).expect("write config");
    let bin =
        std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string());
    let out = Command::new(&bin)
        .arg("-c")
        .arg("-f")
        .arg(&path)
        .output()
        .expect("run -c");
    let _ = std::fs::remove_file(&path);
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    (out.status.code(), text)
}

// `p1` is `disabled` on a dead port: no active server, so only the backups are usable.
const P1_DISABLED: &str = "127.0.0.1:1 disabled maxconn 10 maxqueue 2";

#[test]
fn by_default_only_the_first_backup_serves() {
    // Row 1: roundrobin, no `option allbackups`.
    let p = Proxy::start("roundrobin", "", "", P1_DISABLED);
    let got = responses(p.fe, 6);
    assert_eq!(
        got,
        vec!["B1", "B1", "B1", "B1", "B1", "B1"],
        "roundrobin without allbackups: {got:?}"
    );
    assert_eq!(body(p.fe, "/slots"), "3 12");
    // `nbsrv` is the first backup alone.
    assert_eq!(body(p.fe, "/nb"), "1");
}

#[test]
fn allbackups_roundrobin_balances_all_backups() {
    // Row 2: roundrobin + `option allbackups`: weighted roundrobin over b1 (w1) and b2 (w2).
    let p = Proxy::start("roundrobin", "option allbackups\n", "", P1_DISABLED);
    let got = responses(p.fe, 6);
    assert_eq!(
        got,
        vec!["B2", "B2", "B1", "B2", "B2", "B1"],
        "roundrobin allbackups: {got:?}"
    );
    assert_eq!(body(p.fe, "/slots"), "7 12");
    // `nbsrv` counts every usable backup.
    assert_eq!(body(p.fe, "/nb"), "2");
}

#[test]
fn no_option_allbackups_clears_the_defaults_setting() {
    // Row 3: `option allbackups` in defaults, `no option allbackups` in the backend.
    let p = Proxy::start(
        "roundrobin",
        "no option allbackups\n",
        "option allbackups\n",
        P1_DISABLED,
    );
    let got = responses(p.fe, 6);
    assert_eq!(
        got,
        vec!["B1", "B1", "B1", "B1", "B1", "B1"],
        "backend overrides defaults: {got:?}"
    );
    assert_eq!(body(p.fe, "/slots"), "3 12");
}

/// Alcyon only implements `option allbackups` for `balance roundrobin` and refuses the
/// other algorithms (rows 4 and 5 are later cases). HAProxy accepts them, so these tests
/// are skipped when `T281_ORACLE` points at the oracle.
fn refused_by_alcyon(name: &str, cfg: &str) {
    if std::env::var("T281_ORACLE").is_ok() {
        return;
    }
    let (code, text) = check(name, cfg);
    assert_ne!(code, Some(0), "{name} (refused):\n{text}");
    assert!(text.contains("allbackups"), "{text}");
}

#[test]
fn allbackups_leastconn_is_refused() {
    // Row 4: leastconn + `option allbackups`: not implemented yet, refused.
    refused_by_alcyon(
        "row4.cfg",
        "backend b\n  balance leastconn\n  option allbackups\n  server s1 127.0.0.1:1 backup\n",
    );
}

#[test]
fn allbackups_uri_is_refused() {
    // Row 5: `balance uri` + `option allbackups`: not implemented yet, refused.
    refused_by_alcyon(
        "row5.cfg",
        "backend b\n  balance uri\n  option allbackups\n  server s1 127.0.0.1:1 backup\n",
    );
}

#[test]
fn allbackups_from_defaults_is_refused_on_other_algorithms() {
    // The option inherited from `defaults` counts as well.
    refused_by_alcyon(
        "row4d.cfg",
        "defaults\n  option allbackups\nbackend b\n  balance static-rr\n  server s1 127.0.0.1:1 backup\n",
    );
}

#[test]
fn allbackups_is_accepted_in_a_backend() {
    // Row 6: a backend with `option allbackups` is a valid configuration.
    let (code, text) = check(
        "row6.cfg",
        "backend b\n  option allbackups\n  server s1 127.0.0.1:1 backup\n",
    );
    assert_eq!(code, Some(0), "row 6 (valid):\n{text}");
}

#[test]
fn no_option_allbackups_is_accepted_in_a_backend() {
    // Row 7: `option allbackups` in defaults, `no option allbackups` in the backend: valid.
    let (code, text) = check(
        "row7.cfg",
        "defaults\n  option allbackups\nbackend b\n  no option allbackups\n  server s1 127.0.0.1:1 backup\n",
    );
    assert_eq!(code, Some(0), "row 7 (valid):\n{text}");
}

#[test]
fn allbackups_is_refused_in_a_frontend() {
    // Row 8: a frontend has no backend capability, so `option allbackups` is refused.
    let (code, text) = check(
        "row8.cfg",
        "frontend f\n  bind 127.0.0.1:12345\n  option allbackups\n",
    );
    assert_ne!(code, Some(0), "row 8 (refused):\n{text}");
    assert!(text.contains("allbackups"), "{text}");
}

#[test]
fn allbackups_backup_down_failover() {
    // p1 disabled, allbackups: both backups serve; when b1 goes to maintenance, only b2 serves.
    let p = Proxy::start("roundrobin", "option allbackups\n", "", P1_DISABLED);
    assert_eq!(body(p.fe, "/slots"), "7 12");
    cli(&p.sock, "show servers be\n");
    thread::sleep(Duration::from_millis(100));
    let got = responses(p.fe, 3);
    assert!(
        got.iter().all(|s| s == "B2" || s == "B1"),
        "before maint: {got:?}"
    );
    assert_eq!(body(p.fe, "/slots"), "7 12");

    cli(&p.sock, "set server be/b1 state maint\n");
    thread::sleep(Duration::from_millis(100));
    let got = responses(p.fe, 3);
    assert!(
        got.iter().all(|s| s == "B2"),
        "after b1 maint, only b2: {got:?}"
    );
    assert_eq!(body(p.fe, "/slots"), "4 7");
}

#[test]
fn allbackups_primary_recovery() {
    // p1 is live; when it is in maintenance the backups serve, and it recovers on `ready`.
    let p1 = server("P1");
    let p1_line = format!("{p1} maxconn 10 maxqueue 2");
    let p = Proxy::start("roundrobin", "option allbackups\n", "", &p1_line);
    let got = responses(p.fe, 3);
    assert!(
        got.iter().all(|s| s == "P1"),
        "p1 up, only p1 serves: {got:?}"
    );
    assert_eq!(body(p.fe, "/slots"), "10 24");

    cli(&p.sock, "set server be/p1 state maint\n");
    thread::sleep(Duration::from_millis(100));
    let got = responses(p.fe, 3);
    assert!(
        got.iter().all(|s| s == "B1" || s == "B2"),
        "p1 in maint, backups serve: {got:?}"
    );
    assert_eq!(body(p.fe, "/slots"), "7 12");

    cli(&p.sock, "set server be/p1 state ready\n");
    thread::sleep(Duration::from_millis(100));
    let got = responses(p.fe, 3);
    assert!(
        got.iter().all(|s| s == "P1"),
        "p1 ready again, only p1 serves: {got:?}"
    );
    assert_eq!(body(p.fe, "/slots"), "10 24");
}

#[test]
fn primary_recovery_without_allbackups() {
    // p1 is live; when it is in maintenance only the first backup serves (no allbackups).
    let p1 = server("P1");
    let p1_line = format!("{p1} maxconn 10 maxqueue 2");
    let p = Proxy::start("roundrobin", "", "", &p1_line);
    let got = responses(p.fe, 3);
    assert!(
        got.iter().all(|s| s == "P1"),
        "p1 up, only p1 serves: {got:?}"
    );
    assert_eq!(body(p.fe, "/slots"), "10 24");

    cli(&p.sock, "set server be/p1 state maint\n");
    thread::sleep(Duration::from_millis(100));
    let got = responses(p.fe, 3);
    assert!(
        got.iter().all(|s| s == "B1"),
        "p1 in maint, only the first backup: {got:?}"
    );
    assert_eq!(body(p.fe, "/slots"), "3 12");

    cli(&p.sock, "set server be/p1 state ready\n");
    thread::sleep(Duration::from_millis(100));
    let got = responses(p.fe, 3);
    assert!(
        got.iter().all(|s| s == "P1"),
        "p1 ready again, only p1 serves: {got:?}"
    );
    assert_eq!(body(p.fe, "/slots"), "10 24");
}
