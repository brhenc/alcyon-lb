// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! `timeout client-fin` and `timeout server-fin` in `mode tcp`, and which side timed out.
//!
//! Once HAProxy has shut its write direction on a side (sent it a FIN), the rest of that side
//! waits on the `-fin` timeout of the proxy that owns it: `client-fin` from the frontend,
//! `server-fin` from the backend. Without a `-fin` timeout the base `client`/`server`
//! timeout still runs. The side that already received its peer's FIN stops waiting to read,
//! so its own timer does not run. The termination state names the side whose timer expired.
//!
//! `T281_ORACLE=/path/to/haproxy` runs every row against HAProxy instead of Alcyon; the
//! oracle passes all of them, and a row the oracle fails is a wrong row, not a pass. The
//! mode-`http` refusal is Alcyon-specific (HAProxy applies the keywords to its HTTP
//! multiplexers), so that row is skipped when `T281_ORACLE` is set.

use crate::common;
use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream, UdpSocket};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

/// The proxy under test: Alcyon by default, the HAProxy oracle when `T281_ORACLE` is set.
fn bin() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

fn is_oracle() -> bool {
    std::env::var("T281_ORACLE").is_ok()
}

/// Which end sends the FIN (and so sees the real EOF at the timeout, measuring the end).
#[derive(Clone, Copy, PartialEq, Eq)]
enum Side {
    /// The client sends `x\n` + FIN; the server side is the one that stays half-closed.
    Client,
    /// The server sends `hi\n` + FIN; the client side is the one that stays half-closed.
    Server,
}

/// One timing row of the task's table.
struct Row {
    /// The `timeout` lines that follow `timeout connect 1s` in the config.
    timeouts: &'static str,
    /// Which end is the initiator (sends the FIN, measures the end time).
    side: Side,
    /// The expected time the connection ends, in milliseconds (judged within 500 ms).
    end_ms: u64,
    /// The expected `%ts`, judged exactly.
    ts: &'static str,
    /// The expected `%Tt`, in milliseconds (judged within 50 ms).
    tt: u64,
}

const ROWS: &[Row] = &[
    // client side half-closed: the server side's timer runs.
    Row { timeouts: "timeout client 4s\ntimeout server 4s", side: Side::Client, end_ms: 4000, ts: "sD", tt: 4000 },
    Row { timeouts: "timeout client 4s\ntimeout server 4s\ntimeout server-fin 1s", side: Side::Client, end_ms: 1000, ts: "sD", tt: 1000 },
    // `client-fin` is the *other* side's timeout: it changes nothing here.
    Row { timeouts: "timeout client 4s\ntimeout server 4s\ntimeout client-fin 1s", side: Side::Client, end_ms: 4000, ts: "sD", tt: 4000 },
    Row { timeouts: "timeout client 4s\ntimeout server 4s\ntimeout client-fin 2s\ntimeout server-fin 1s", side: Side::Client, end_ms: 1000, ts: "sD", tt: 1000 },
    // server side half-closed: the client side's timer runs.
    Row { timeouts: "timeout client 4s\ntimeout server 4s", side: Side::Server, end_ms: 4000, ts: "cD", tt: 4000 },
    Row { timeouts: "timeout client 4s\ntimeout server 4s\ntimeout client-fin 1s", side: Side::Server, end_ms: 1000, ts: "cD", tt: 1000 },
    // `server-fin` is the *other* side's timeout: it changes nothing here.
    Row { timeouts: "timeout client 4s\ntimeout server 4s\ntimeout server-fin 1s", side: Side::Server, end_ms: 4000, ts: "cD", tt: 4000 },
];

/// Waits up to five seconds for the proxy's admin socket to accept, so the very first
/// connection is a real one (a probe to the frontend would otherwise reach the server).
fn wait_stats(path: &Path) -> bool {
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if path.exists() && UnixStream::connect(path).is_ok() {
            return true;
        }
        thread::sleep(Duration::from_millis(20));
    }
    false
}

/// Reads one datagram carrying a termination log line: the body after `]: ` is exactly
/// `<%ts> <%Tt>` (a two-character state, a millisecond count). `None` on the deadline.
fn recv_term_log(sock: &UdpSocket, lines: &Arc<Mutex<Vec<String>>>, deadline: Duration) -> bool {
    let end = Instant::now() + deadline;
    let mut buf = [0u8; 2048];
    while Instant::now() < end {
        if sock.set_read_timeout(Some(Duration::from_millis(100))).is_err() {
            return false;
        }
        let Ok(n) = sock.recv(&mut buf) else {
            continue;
        };
        let line = String::from_utf8_lossy(&buf[..n]).into_owned();
        let is_term = match line.split_once("]: ") {
            Some((_, body)) => {
                let toks: Vec<&str> = body.trim_end().split_whitespace().collect();
                matches!(toks.len(), 2)
                    && toks[0].len() == 2
                    && !toks[1].is_empty()
                    && toks[1].chars().all(|c| c.is_ascii_digit())
            }
            None => false,
        };
        lines.lock().unwrap_or_else(std::sync::PoisonError::into_inner).push(line);
        if is_term {
            return true;
        }
    }
    false
}

/// Parses the termination log line out of the captured datagrams: the `%ts` and `%Tt`.
fn parse_term_log(lines: &[String]) -> (String, u64) {
    for line in lines {
        let Some((_, body)) = line.split_once("]: ") else {
            continue;
        };
        let mut parts = body.trim_end().split_whitespace();
        let (Some(ts), Some(tt)) = (parts.next(), parts.next()) else {
            continue;
        };
        if ts.len() == 2 && !tt.is_empty() && tt.chars().all(|c| c.is_ascii_digit()) && parts.next().is_none() {
            return (ts.to_string(), tt.parse::<u64>().unwrap_or(0));
        }
    }
    (String::from("--"), 0)
}

/// Runs one timing row against `bin` and returns the measured `(end_ms, %ts, %Tt)`. `Err`
/// when the config was rejected (the stats socket never came up) or the connection did not
/// end in time.
fn run_row(bin: &str, row: &Row) -> Result<(u64, String, u64), String> {
    let fe = common::reserve_addr();
    let srv = common::reserve_addr();
    let tmp = tempfile::TempDir::new().expect("a temp dir");
    let sock_path: PathBuf = tmp.path().join("s");

    // The UDP sink the proxy logs the termination line to.
    let collector = UdpSocket::bind("127.0.0.1:0").expect("bind the syslog sink");
    let udp = collector.local_addr().expect("the sink address").port();
    let lines = Arc::new(Mutex::new(Vec::<String>::new()));

    let cfg = format!(
        "global\n  stats socket {sock} level admin\ndefaults\n  mode tcp\n  timeout connect 1s\n{to}\nfrontend f\n  bind {fe}\n  log 127.0.0.1:{udp} local0 debug\n  log-format \"%ts %Tt\"\n  default_backend be\nbackend be\n  server s1 {srv}\n",
        sock = sock_path.display(),
        to = row.timeouts.split('\n').map(|l| format!("  {l}")).collect::<Vec<_>>().join("\n"),
    );
    let cfg_path = tmp.path().join("cfg");
    std::fs::write(&cfg_path, &cfg).expect("write the config");

    let mut child = Command::new(bin)
        .arg("-f")
        .arg(&cfg_path)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn the proxy");

    if !wait_stats(&sock_path) {
        common::stop(&mut child);
        return Err(format!("the stats socket never came up (config rejected?):\n{cfg}"));
    }

    let backend = TcpListener::bind(srv).expect("bind the backend");
    let end = Arc::new(Mutex::new(None::<f64>));
    // The receiver (the end that already holds the forwarded EOF) must keep its socket open
    // until the proxy is gone; this flag releases it to drop the socket.
    let released = Arc::new(AtomicBool::new(false));

    // The backend (server) end.
    let backend_end = Arc::clone(&end);
    let backend_released = Arc::clone(&released);
    let backend_side = row.side;
    let backend_thread = thread::spawn(move || {
        let Some(mut conn) = common::accept_until_released(&backend, &backend_released) else {
            return;
        };
        if let Err(_) = conn.set_read_timeout(Some(Duration::from_secs(10))) {
            return;
        }
        // Read the first line; both scenarios open with the peer's data.
        let mut data = Vec::new();
        while !data.contains(&b'\n') {
            let mut c = [0u8; 64];
            match conn.read(&mut c) {
                Ok(0) | Err(_) => return,
                Ok(n) => data.extend_from_slice(&c[..n]),
            }
        }
        match backend_side {
            Side::Server => {
                // The server is the initiator: send the FIN, then keep reading; the real EOF
                // arrives when the client side's timer expires.
                let _ = conn.write_all(b"hi\n");
                let _ = conn.flush();
                let _ = conn.shutdown(Shutdown::Write);
                let t0 = Instant::now();
                let mut buf = [0u8; 64];
                loop {
                    match conn.read(&mut buf) {
                        Ok(0) => {
                            *backend_end.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = Some(t0.elapsed().as_secs_f64());
                            break;
                        }
                        Ok(_) => {}
                        Err(_) => break,
                    }
                }
            }
            Side::Client => {
                // The server is the receiver: it already has the forwarded EOF, but its write
                // side is open, so it must hold the socket until the proxy is stopped.
                while !backend_released.load(Ordering::SeqCst) {
                    thread::sleep(Duration::from_millis(10));
                }
                drop(conn);
            }
        }
    });

    // The client end, driven from its own thread so the coordinator below can time it.
    let client_end = Arc::clone(&end);
    let client_released = Arc::clone(&released);
    let client_side = row.side;
    let client_thread = thread::spawn(move || {
        // The stats socket comes up before the frontend listens: a refused connect is retried
        // (a refused one never reaches the proxy, so it cannot be mistaken for the row's).
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut c = loop {
            match TcpStream::connect(fe) {
                Ok(c) => break c,
                Err(_) if Instant::now() < deadline => thread::sleep(Duration::from_millis(10)),
                Err(_) => return,
            }
        };
        let _ = c.write_all(b"x\n");
        let _ = c.flush();
        match client_side {
            Side::Client => {
                // The client is the initiator: send the FIN, keep reading for the real EOF.
                let _ = c.shutdown(Shutdown::Write);
                let _ = c.set_read_timeout(Some(Duration::from_secs(10)));
                let t0 = Instant::now();
                let mut buf = [0u8; 64];
                loop {
                    match c.read(&mut buf) {
                        Ok(0) => {
                            *client_end.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = Some(t0.elapsed().as_secs_f64());
                            break;
                        }
                        Ok(_) => {}
                        Err(_) => break,
                    }
                }
            }
            Side::Server => {
                // The client is the receiver: it reads `hi\n` and the forwarded EOF, then must
                // keep the socket open until the proxy is stopped.
                let _ = c.set_read_timeout(Some(Duration::from_secs(10)));
                let mut data = Vec::new();
                while !data.contains(&b'\n') {
                    let mut b = [0u8; 64];
                    match c.read(&mut b) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => data.extend_from_slice(&b[..n]),
                    }
                }
                while !client_released.load(Ordering::SeqCst) {
                    thread::sleep(Duration::from_millis(10));
                }
                drop(c);
            }
        }
    });

    // The coordinator: waits for the initiator to measure the end, lets the log land, stops
    // the proxy, and releases the receiver to drop its (already closed) socket.
    let deadline = Instant::now() + Duration::from_secs(12);
    let mut end_secs = 0.0_f64;
    loop {
        if let Some(s) = *end.lock().unwrap_or_else(std::sync::PoisonError::into_inner) {
            end_secs = s;
            break;
        }
        if Instant::now() >= deadline {
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }
    let _ = recv_term_log(&collector, &lines, Duration::from_millis(1500));
    common::stop(&mut child);
    released.store(true, Ordering::SeqCst);
    let _ = backend_thread.join();
    let _ = client_thread.join();
    let (ts, tt) = parse_term_log(&lines.lock().unwrap_or_else(std::sync::PoisonError::into_inner));
    if end_secs == 0.0 {
        return Err(format!("the connection never ended in time; log saw: {ts} {tt}"));
    }
    Ok(((end_secs * 1000.0) as u64, ts, tt))
}

/// Every timing row, in parallel: each row has its own ports and its own proxy.
#[test]
fn fin_timeouts() {
    let owned = bin();
    let bin = owned.as_str();
    let results: Vec<(usize, Result<(u64, String, u64), String>)> = std::thread::scope(|s| {
        ROWS.iter()
            .enumerate()
            .map(|(i, row)| s.spawn(move || (i, run_row(bin, row))))
            .collect::<Vec<_>>()
            .into_iter()
            .map(|h| h.join().expect("the row thread"))
            .collect::<Vec<_>>()
    });

    let mut failures: Vec<String> = Vec::new();
    for (i, result) in results {
        let row = &ROWS[i];
        match result {
            Err(e) => failures.push(format!("row {}: {e}", i + 1)),
            Ok((end_ms, ts, tt)) => {
                // The distance either way: one of the two saturating differences is always 0, so
                // their `min` judged nothing.
                let end_ok = end_ms.abs_diff(row.end_ms) <= 500;
                let tt_ok = tt.abs_diff(row.tt) <= 50;
                if !end_ok {
                    failures.push(format!("row {}: connection ended at {end_ms} ms, expected ~{} ms", i + 1, row.end_ms));
                }
                if ts != row.ts {
                    failures.push(format!("row {}: %ts was '{ts}', expected '{}'", i + 1, row.ts));
                }
                if !tt_ok {
                    failures.push(format!("row {}: %Tt was {tt} ms, expected ~{} ms", i + 1, row.tt));
                }
            }
        }
    }
    assert!(failures.is_empty(), "rows failed:\n{}", failures.join("\n"));
}

/// Runs `binary -c -f <cfg>` and returns `(rc, stderr)`.
fn check_config(bin: &str, cfg: &str) -> (i32, String) {
    let tmp = tempfile::TempDir::new().expect("a temp dir");
    let path = tmp.path().join("cfg");
    std::fs::write(&path, cfg).expect("write the config");
    let out = Command::new(bin).arg("-c").arg("-f").arg(&path).stdout(Stdio::null()).stderr(Stdio::piped()).spawn().expect("spawn").wait_with_output().expect("wait");
    (out.status.code().unwrap_or(-1), String::from_utf8_lossy(&out.stderr).into_owned())
}

/// The task's load-time rows, in a `mode tcp` config with the three base timeouts. Each one
/// is the oracle's message, which Alcyon must give in the same words.
#[test]
fn load_rows() {
    let bin = bin();
    let base = "defaults\n  mode tcp\n  timeout connect 1s\n  timeout client 1s\n  timeout server 1s\n";

    // A `timeout client-fin` in a backend has no frontend capability: warned, not fatal.
    let (rc, err) = check_config(&bin, &format!("{base}backend b\n  timeout client-fin 1s\n  server s1 127.0.0.1:1\n"));
    assert_eq!(rc, 0, "client-fin in a backend must load with a warning: {err}");
    assert!(
        err.contains("'timeout client-fin' will be ignored because backend 'b' has no frontend capability"),
        "missing the capability warning: {err}"
    );

    // A `timeout server-fin` in a frontend has no backend capability: warned, not fatal.
    let (rc, err) = check_config(&bin, &format!("{base}frontend f\n  bind 127.0.0.1:2\n  timeout server-fin 1s\n"));
    assert_eq!(rc, 0, "server-fin in a frontend must load with a warning: {err}");
    assert!(
        err.contains("'timeout server-fin' will be ignored because frontend 'f' has no backend capability"),
        "missing the capability warning: {err}"
    );

    // A valueless `timeout client-fin` is a parse error, on the oracle's words.
    let (rc, err) = check_config(&bin, &format!("{base}frontend f\n  bind 127.0.0.1:2\n  timeout client-fin\n"));
    assert_eq!(rc, 1, "a valueless client-fin must not load: {err}");
    assert!(err.contains("'timeout client-fin' expects an integer value (in milliseconds)"), "wrong value error: {err}");

    // A malformed value is a parse error, on the oracle's words.
    let (rc, err) = check_config(&bin, &format!("{base}frontend f\n  bind 127.0.0.1:2\n  timeout client-fin 1x\n"));
    assert_eq!(rc, 1, "a malformed client-fin must not load: {err}");
    assert!(err.contains("unexpected character 'x' in 'timeout client-fin'"), "wrong character error: {err}");
}

/// In a `mode http` proxy HAProxy applies the keywords to its HTTP multiplexers; Alcyon does
/// not, and must refuse them at load -- including a value inherited from `defaults`.
#[test]
fn mode_http_refuses_fin_timeouts() {
    if is_oracle() {
        eprintln!("note: mode-http fin refusal is Alcyon-specific; skipping against the oracle");
        return;
    }
    let bin = bin();

    // Set directly on a mode-http frontend.
    let (rc, err) = check_config(
        &bin,
        "defaults\n  mode http\n  timeout connect 1s\n  timeout client 1s\n  timeout server 1s\nfrontend f\n  bind 127.0.0.1:2\n  timeout client-fin 1s\n  default_backend be\nbackend be\n  server s1 127.0.0.1:1\n",
    );
    assert_eq!(rc, 1, "client-fin in a mode-http frontend must not load: {err}");
    assert!(
        err.contains("'timeout client-fin' is implemented for 'mode tcp' only in Alcyon"),
        "wrong mode-http refusal: {err}"
    );

    // The same, for `server-fin`.
    let (rc, err) = check_config(
        &bin,
        "defaults\n  mode http\n  timeout connect 1s\n  timeout client 1s\n  timeout server 1s\nfrontend f\n  bind 127.0.0.1:2\n  timeout server-fin 1s\n  default_backend be\nbackend be\n  server s1 127.0.0.1:1\n",
    );
    assert_eq!(rc, 1, "server-fin in a mode-http frontend must not load: {err}");
    assert!(
        err.contains("'timeout server-fin' is implemented for 'mode tcp' only in Alcyon"),
        "wrong mode-http refusal: {err}"
    );

    // Inherited from `defaults`: the frontend never names the keyword itself.
    let (rc, err) = check_config(
        &bin,
        "defaults\n  mode http\n  timeout connect 1s\n  timeout client 1s\n  timeout server 1s\n  timeout client-fin 1s\nfrontend f\n  bind 127.0.0.1:2\n  default_backend be\nbackend be\n  server s1 127.0.0.1:1\n",
    );
    assert_eq!(rc, 1, "an inherited client-fin in a mode-http frontend must not load: {err}");
    assert!(
        err.contains("'timeout client-fin' is implemented for 'mode tcp' only in Alcyon"),
        "wrong inherited mode-http refusal: {err}"
    );
}

/// The backend thread of a row whose proxy never connects must still end once the row is
/// released, or `run_row` hangs in its join (T660: a 300 s suite hang).
#[test]
fn an_unconnected_backend_ends_when_released() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let released = Arc::new(AtomicBool::new(false));
    let (tx, rx) = std::sync::mpsc::channel();
    let r = Arc::clone(&released);
    thread::spawn(move || {
        let got = common::accept_until_released(&listener, &r).is_some();
        let _ = tx.send(got);
    });
    thread::sleep(Duration::from_millis(100));
    released.store(true, Ordering::SeqCst);
    match rx.recv_timeout(Duration::from_secs(3)) {
        Ok(got) => assert!(!got, "nothing connected, yet a connection was accepted"),
        Err(_) => panic!("the accept did not end within 3 s of the release"),
    }
}
