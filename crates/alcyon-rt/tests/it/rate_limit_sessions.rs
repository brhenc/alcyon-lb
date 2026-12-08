// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! Per-frontend `rate-limit sessions <n>` (`frontend`, `listen`, `defaults`): config parsing,
//! `show stat` / Prometheus reporting (`rate_lim`) and listener rate limiting.
//!
//! Rows R1-R9 below were measured on `HAProxy 3.5-dev11` (`/var/tmp/qwen-next-eval/oracle/haproxy`)
//! and verified to fail on the base binary. Run with `T281_ORACLE=<haproxy>` to run the same
//! rows against the oracle: a row the oracle does not pass is a wrong row.

use crate::common;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

fn bin() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

struct App {
    child: Child,
    sock: PathBuf,
    dir: PathBuf,
}

impl Drop for App {
    fn drop(&mut self) {
        common::stop(&mut self.child);
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// A backend that answers every request with a two-byte body, one thread per connection.
fn backend() -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = l.local_addr().expect("addr");
    thread::spawn(move || {
        for c in l.incoming().flatten() {
            thread::spawn(move || {
                let mut c = c;
                let mut buf = [0u8; 4096];
                while let Ok(n) = c.read(&mut buf) {
                    if n == 0 || c.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok").is_err() {
                        return;
                    }
                }
            });
        }
    });
    addr
}

fn cli(sock: &Path, cmd: &str) -> String {
    let mut s = UnixStream::connect(sock).expect("connect");
    s.set_read_timeout(Some(Duration::from_secs(5))).expect("timeout");
    s.write_all(format!("{cmd}\n").as_bytes()).expect("send");
    let mut out = String::new();
    let _ = s.read_to_string(&mut out);
    out
}

/// The `rate_lim` column of the `show stat` CSV for the row whose `pxname` is `px` and whose
/// `svname` is `sv` (a frontend row has `svname` `FRONTEND`; a listen's frontend row has the
/// listen's name).
fn rate_lim_csv(sock: &Path, px: &str, sv: &str) -> Option<String> {
    let out = cli(sock, "show stat");
    let mut lines = out.lines();
    let head: Vec<&str> = lines.next()?.trim_start_matches("# ").split(',').collect();
    let col = head.iter().position(|h| *h == "rate_lim")?;
    for l in lines {
        let v: Vec<&str> = l.split(',').collect();
        if v.len() > col && v[0] == px && v[1] == sv {
            return Some(v[col].to_string());
        }
    }
    None
}

/// The `rate_lim` value of the `show stat typed` lines for the row whose `pxname` is `px`.
fn rate_lim_typed(sock: &Path, px: &str) -> Option<String> {
    let out = cli(sock, "show stat typed");
    let mut cur_px = String::new();
    for l in out.lines() {
        let f: Vec<&str> = l.split('.').collect();
        if f.len() > 4 && f[4] == "pxname" {
            cur_px = f[5].rsplit(':').next().unwrap_or("").to_string();
            continue;
        }
        if f.len() > 4 && f[4] == "rate_lim" && cur_px == px {
            return Some(f[5].rsplit(':').next().unwrap_or("").to_string());
        }
    }
    None
}

fn launch(cfg: String, fe: SocketAddr, dir: PathBuf, sock: PathBuf) -> App {
    std::fs::write(dir.join("cfg"), cfg).expect("cfg");
    let child = Command::new(bin())
        .arg("-f")
        .arg(dir.join("cfg"))
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn");
    let app = App { child, sock, dir };
    assert!(common::wait_listening(fe), "not listening");
    let end = Instant::now() + Duration::from_secs(10);
    while UnixStream::connect(&app.sock).is_err() {
        assert!(Instant::now() < end, "the stats socket never came up");
        thread::sleep(Duration::from_millis(25));
    }
    app
}

fn start_fe(extra: &str) -> (App, SocketAddr) {
    let fe = common::reserve_addr();
    let dir = std::env::temp_dir().join(format!("alcyon_rls_{}_{}", std::process::id(), fe.port()));
    std::fs::create_dir_all(&dir).expect("mkdir");
    let sock = dir.join("s.sock");
    let cfg = format!(
        "global\n  nbthread 1\n  stats socket {} level admin\ndefaults\n  mode http\n  timeout client 15s\n  timeout connect 2s\n  timeout server 15s\nfrontend fe\n  bind {fe}\n{extra}  default_backend be\nbackend be\n  server s {}\n",
        sock.display(),
        backend()
    );
    (launch(cfg, fe, dir.clone(), sock.clone()), fe)
}

/// `<bin> -c -f <file>` and the captured output.
fn check_load(tag: &str, text: &str) -> (i32, String) {
    let dir = std::env::temp_dir().join(format!("alcyon_rls_load_{}_{}", std::process::id(), tag));
    std::fs::create_dir_all(&dir).expect("mkdir");
    let path = dir.join("cfg");
    std::fs::write(&path, text).expect("cfg");
    let p = Command::new(bin()).arg("-c").arg("-f").arg(&path).output().expect("spawn");
    let _ = std::fs::remove_dir_all(&dir);
    (p.status.code().unwrap_or(-1), String::from_utf8_lossy(&p.stderr).to_string())
}

// ---------------------------------------------------------------------------
// R1: `rate-limit sessions 3` in a frontend -> `show stat` `rate_lim` is 3 (CSV and typed);
// a frontend with no limit reports 0.
// ---------------------------------------------------------------------------

#[test]
fn r1_frontend_rate_lim_reported() {
    let (app, _fe) = start_fe("  rate-limit sessions 3\n");
    assert_eq!(rate_lim_csv(&app.sock, "fe", "FRONTEND").as_deref(), Some("3"));
    assert_eq!(rate_lim_typed(&app.sock, "fe").as_deref(), Some("3"));
    drop(app);
}

#[test]
fn r1_frontend_without_limit_reports_zero() {
    let (app, _fe) = start_fe("");
    assert_eq!(rate_lim_csv(&app.sock, "fe", "FRONTEND").as_deref(), Some("0"));
    assert_eq!(rate_lim_typed(&app.sock, "fe").as_deref(), Some("0"));
    drop(app);
}

// ---------------------------------------------------------------------------
// R2: `defaults` with `rate-limit sessions 7` inherited by `frontend fe`; a `listen li`
// with `rate-limit sessions 5`; overriding in the frontend with 10 loads with no warning.
// ---------------------------------------------------------------------------

#[test]
fn r2_defaults_inheritance_and_override() {
    let (rc, err) = check_load(
        "r2",
        "global\n  nbthread 1\ndefaults\n  mode http\n  timeout client 15s\n  timeout connect 2s\n  timeout server 15s\n  rate-limit sessions 7\nfrontend fe\n  bind 127.0.0.1:20101\n  default_backend be\nlisten li\n  bind 127.0.0.1:20102\n  rate-limit sessions 5\nbackend be\n  server s 127.0.0.1:20103\n",
    );
    assert_eq!(rc, 0, "stderr {err}");

    let fe = common::reserve_addr();
    let li = common::reserve_addr();
    let dir = std::env::temp_dir().join(format!("alcyon_rls_r2_{}_{}", std::process::id(), fe.port()));
    std::fs::create_dir_all(&dir).expect("mkdir");
    let sock = dir.join("s.sock");
    let cfg = format!(
        "global\n  nbthread 1\n  stats socket {} level admin\ndefaults\n  mode http\n  timeout client 15s\n  timeout connect 2s\n  timeout server 15s\n  rate-limit sessions 7\nfrontend fe\n  bind {fe}\n  default_backend be\nlisten li\n  bind {li}\n  rate-limit sessions 5\nbackend be\n  server s {}\n",
        sock.display(),
        backend()
    );
    let app = launch(cfg, fe, dir.clone(), sock.clone());
    assert_eq!(rate_lim_csv(&app.sock, "fe", "FRONTEND").as_deref(), Some("7"));
    assert_eq!(rate_lim_csv(&app.sock, "li", "FRONTEND").as_deref(), Some("5"));
    drop(app);

    // The override in the frontend loads with no warning and reports 10.
    let (rc, err) = check_load(
        "r2_override",
        "global\n  nbthread 1\ndefaults\n  mode http\n  timeout client 15s\n  timeout connect 2s\n  timeout server 15s\n  rate-limit sessions 7\nfrontend fe\n  bind 127.0.0.1:20101\n  rate-limit sessions 10\n  default_backend be\nbackend be\n  server s 127.0.0.1:20103\n",
    );
    assert_eq!(rc, 0, "stderr {err}");
    assert!(!err.contains("overwriting"), "stderr {err}");

    let fe2 = common::reserve_addr();
    let dir2 = std::env::temp_dir().join(format!("alcyon_rls_r2o_{}_{}", std::process::id(), fe2.port()));
    std::fs::create_dir_all(&dir2).expect("mkdir");
    let sock2 = dir2.join("s.sock");
    let cfg2 = format!(
        "global\n  nbthread 1\n  stats socket {} level admin\ndefaults\n  mode http\n  timeout client 15s\n  timeout connect 2s\n  timeout server 15s\n  rate-limit sessions 7\nfrontend fe\n  bind {fe2}\n  rate-limit sessions 10\n  default_backend be\nbackend be\n  server s {}\n",
        sock2.display(),
        backend()
    );
    let app2 = launch(cfg2, fe2, dir2.clone(), sock2.clone());
    assert_eq!(rate_lim_csv(&app2.sock, "fe", "FRONTEND").as_deref(), Some("10"));
    drop(app2);
}

// ---------------------------------------------------------------------------
// R3: `rate-limit sessions 0` in a frontend: loads, unlimited.
// ---------------------------------------------------------------------------

#[test]
fn r3_zero_is_unlimited() {
    let (rc, err) = check_load(
        "r3",
        "global\n  nbthread 1\ndefaults\n  mode http\n  timeout client 15s\n  timeout connect 2s\n  timeout server 15s\nfrontend fe\n  bind 127.0.0.1:20101\n  rate-limit sessions 0\n  default_backend be\nbackend be\n  server s 127.0.0.1:20103\n",
    );
    assert_eq!(rc, 0, "stderr {err}");

    let (app, fe) = start_fe("  rate-limit sessions 0\n");
    assert_eq!(rate_lim_csv(&app.sock, "fe", "FRONTEND").as_deref(), Some("0"));
    let t0 = Instant::now();
    for _ in 0..6 {
        let mut c = TcpStream::connect(fe).expect("connect");
        c.write_all(b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n").expect("send");
        let mut buf = [0u8; 256];
        let n = c.read(&mut buf).expect("read");
        assert!(n > 0, "empty answer");
        assert!(buf[..n].starts_with(b"HTTP/1.1 200"), "answer {:?}", &buf[..n]);
    }
    let elapsed = t0.elapsed();
    assert!(elapsed < Duration::from_millis(900), "6 connections took {elapsed:?}");
    drop(app);
}

// ---------------------------------------------------------------------------
// R4: `rate-limit sessions 5` in a backend: loads with a warning, ignored.
// ---------------------------------------------------------------------------

#[test]
fn r4_backend_warns_and_loads() {
    let (rc, err) = check_load(
        "r4",
        "global\n  nbthread 1\nbackend be\n  rate-limit sessions 5\n  server s 127.0.0.1:20103\n",
    );
    assert_eq!(rc, 0, "stderr {err}");
    assert!(
        err.contains("rate-limit sessions will be ignored because backend 'be' has no frontend capability"),
        "stderr {err}"
    );
}

// ---------------------------------------------------------------------------
// R5: duplicate lines in one frontend: warning, effective value is the last.
// ---------------------------------------------------------------------------

#[test]
fn r5_duplicate_warns_and_wins() {
    let (rc, err) = check_load(
        "r5",
        "global\n  nbthread 1\ndefaults\n  mode http\n  timeout client 15s\n  timeout connect 2s\n  timeout server 15s\nfrontend fe\n  bind 127.0.0.1:20101\n  rate-limit sessions 5\n  rate-limit sessions 10\n  default_backend be\nbackend be\n  server s 127.0.0.1:20103\n",
    );
    assert_eq!(rc, 0, "stderr {err}");
    assert!(err.contains("overwriting rate-limit sessions which was already specified"), "stderr {err}");

    let (app, _fe) = start_fe("  rate-limit sessions 5\n  rate-limit sessions 10\n");
    assert_eq!(rate_lim_csv(&app.sock, "fe", "FRONTEND").as_deref(), Some("10"));
    drop(app);
}

// ---------------------------------------------------------------------------
// R6-R8: refused lines.
// ---------------------------------------------------------------------------

#[test]
fn r6_bad_subkeyword_refused() {
    let (rc, err) = check_load(
        "r6",
        "global\n  nbthread 1\nfrontend fe\n  bind 127.0.0.1:20101\n  rate-limit connections 5\n",
    );
    assert_eq!(rc, 1, "stderr {err}");
    assert!(err.contains("'rate-limit' only supports 'sessions' (got 'connections')"), "stderr {err}");
}

#[test]
fn r7_missing_value_refused() {
    let (rc, err) = check_load(
        "r7",
        "global\n  nbthread 1\nfrontend fe\n  bind 127.0.0.1:20101\n  rate-limit sessions\n",
    );
    assert_eq!(rc, 1, "stderr {err}");
    assert!(
        err.contains("'rate-limit sessions' expects expects an integer value (in sessions/second)"),
        "stderr {err}"
    );
}

#[test]
fn r8_bad_integer_refused() {
    let (rc, err) = check_load(
        "r8",
        "global\n  nbthread 1\nfrontend fe\n  bind 127.0.0.1:20101\n  rate-limit sessions 5x\n",
    );
    assert_eq!(rc, 1, "stderr {err}");
    assert!(
        err.contains("'rate-limit sessions' : unexpected character 'x' in integer value '5x'"),
        "stderr {err}"
    );
}

// ---------------------------------------------------------------------------
// R9: runtime enforcement. Six sequential connections to `fe` (limit 3) all return 200
// and take >= 900 ms; the second unlimited frontend stays unthrottled.
// ---------------------------------------------------------------------------

#[test]
fn r9_runtime_enforcement() {
    let fe = common::reserve_addr();
    let fe2 = common::reserve_addr();
    let dir = std::env::temp_dir().join(format!("alcyon_rls_r9_{}_{}", std::process::id(), fe.port()));
    std::fs::create_dir_all(&dir).expect("mkdir");
    let sock = dir.join("s.sock");
    let cfg = format!(
        "global\n  nbthread 1\n  stats socket {} level admin\ndefaults\n  mode http\n  timeout client 15s\n  timeout connect 2s\n  timeout server 15s\nfrontend fe\n  bind {fe}\n  rate-limit sessions 3\n  default_backend be\nfrontend fe2\n  bind {fe2}\n  default_backend be\nbackend be\n  server s {}\n",
        sock.display(),
        backend()
    );
    let app = launch(cfg, fe, dir.clone(), sock.clone());

    // Let the listening probe fall out of the rate window.
    thread::sleep(Duration::from_millis(1200));

    let t0 = Instant::now();
    for _ in 0..6 {
        let mut c = TcpStream::connect(fe).expect("connect");
        c.write_all(b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n").expect("send");
        let mut buf = [0u8; 256];
        let n = c.read(&mut buf).expect("read");
        assert!(n > 0, "empty answer");
        assert!(buf[..n].starts_with(b"HTTP/1.1 200"), "answer {:?}", &buf[..n]);
    }
    let elapsed = t0.elapsed();
    assert!(elapsed >= Duration::from_millis(900), "6 connections took {elapsed:?}");

    // The unlimited frontend answers immediately.
    let t1 = Instant::now();
    let mut c = TcpStream::connect(fe2).expect("connect fe2");
    c.write_all(b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n").expect("send");
    let mut buf = [0u8; 256];
    let n = c.read(&mut buf).expect("read");
    assert!(n > 0, "empty answer on fe2");
    let fe2_elapsed = t1.elapsed();
    assert!(fe2_elapsed < Duration::from_millis(900), "fe2 took {fe2_elapsed:?}");
    drop(app);
}

/// The `strtoul` base handling (`0x` hex, `-`/`+` sign) is covered by the same parser the
/// oracle uses: `0x10` reports `16`, `-3` reports `4294967293`.
#[test]
fn r10_hex_and_sign_values_match_the_oracle() {
    for (value, expected) in [("0x10", "16"), ("-3", "4294967293"), ("+3", "3")] {
        let dir = std::env::temp_dir().join(format!("alcyon_rl10_{}_{}", std::process::id(), value.replace(['x', '-'], "_")));
        std::fs::create_dir_all(&dir).unwrap();
        let sock = dir.join("s.sock");
        let fe = common::reserve_addr();
        let cfg = format!(
            "global\n  nbthread 1\n  stats socket {} level admin\n\
             defaults\n  mode http\n  timeout client 15s\n  timeout connect 2s\n  timeout server 15s\n\
             frontend fe\n  bind {}\n  rate-limit sessions {value}\n  default_backend be\n\
             backend be\n  server s 127.0.0.1:20103\n",
            sock.display(),
            fe
        );
        let app = launch(cfg, fe, dir.clone(), sock.clone());
        assert_eq!(
            rate_lim_csv(&app.sock, "fe", "FRONTEND").as_deref(),
            Some(expected),
        );
        drop(app);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
