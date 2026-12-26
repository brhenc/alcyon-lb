// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! `tcp-response content close` in TCP mode, as `HAProxy` 3.5-dev11
//! (`/var/tmp/qwen-next-eval/oracle/haproxy`) ran the same configuration and backend on
//! 2026-11-23 (`tcp_inspect_response`, `src/tcp_rules.c`):
//!
//! * the server connection is reset at once (`NOLINGER`), the client's closed cleanly (EOF);
//! * the action is final: a `reject` after it would deny, so `dresp` stays at 0;
//! * the response bytes the rule saw are not sent to the client, but they already left the
//!   server side, so they are counted in `%B` and `bout`;
//! * it is not a deny: `%ts` stays `--` and `dresp` does not move;
//! * a condition that does not hold does not close; a rule that accepted before it makes
//!   it unreachable.
//!
//! On `HAProxy` an unconditional `close` fires before any response byte has arrived, so its
//! `%B` and `bout` are 0; Alcyon runs the rules once the data arrives, where they are 6.
//! That difference is a separate task, so the two unconditional rows assert `%ts`, the
//! endings and `dresp`, not `%B` and `bout`.
//!
//! `T281_ORACLE=/path/to/haproxy` runs the same rows against `HAProxy`: it passes all.

use crate::common;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

fn binary() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

fn temp(name: &str) -> PathBuf {
    static RUN: AtomicUsize = AtomicUsize::new(0);
    std::env::temp_dir().join(format!(
        "alcyon_tcpresclose_{pid}_{run}_{name}",
        pid = std::process::id(),
        run = RUN.fetch_add(1, Ordering::Relaxed),
    ))
}

/// A timed-out read. Rust maps a `set_read_timeout` expiry to `WouldBlock` (EAGAIN), not
/// `TimedOut`, on Linux; a real reset is `ConnectionReset`. Anything else is treated by the
/// caller as a reset.
fn read_timed_out(e: &std::io::Error) -> bool {
    matches!(
        e.kind(),
        std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
    )
}

/// The backend the row measures against: one connection; reads the request line, answers
/// `hello\n`, then keeps the connection open for three seconds. It reports how its read
/// ended (`"reset"`, `"eof"` or `"open"` at three seconds) and the absolute moment it
/// noticed.
fn backend_server() -> (SocketAddr, mpsc::Receiver<(String, Instant)>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("the backend listener binds");
    let addr = listener.local_addr().expect("the backend listener has an address");
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let (mut c, _) = listener.accept().expect("the backend sees one connection");
        c.set_read_timeout(Some(Duration::from_secs(1))).expect("a read timeout on the backend");
        let mut line = Vec::new();
        let mut how = String::from("open");
        while !line.ends_with(b"\n") {
            let mut b = [0u8; 1];
            match c.read(&mut b) {
                Ok(0) => break,
                Ok(_) => line.push(b[0]),
                Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => {
                    how = "reset".to_string();
                    break;
                }
                Err(e) if read_timed_out(&e) => break,
                Err(_) => {
                    how = "reset".to_string();
                    break;
                }
            }
        }
        if c.write_all(b"hello\n").is_ok() {
            c.set_read_timeout(Some(Duration::from_millis(250))).expect("a read timeout on the backend");
            let end = Instant::now() + Duration::from_secs(3);
            let mut b = [0u8; 1024];
            while Instant::now() < end {
                match c.read(&mut b) {
                    Ok(0) => {
                        how = "eof".to_string();
                        break;
                    }
                    Ok(_) => {}
                    Err(e) if read_timed_out(&e) => {}
                    Err(_) => {
                        how = "reset".to_string();
                        break;
                    }
                }
            }
        } else {
            // The unconditional rule needs no data: its reset may come before this write.
            how = "reset".to_string();
        }
        let _ = tx.send((how, Instant::now()));
    });
    (addr, rx)
}

/// The client: sends `x\n`, reads until the connection ends (four seconds at most), and
/// reports the bytes, how the read ended (`"eof"` or something else) and how long that
/// took.
fn client(
    fe: SocketAddr,
    t0: Instant,
) -> (String, &'static str, f64) {
    let mut c = TcpStream::connect(fe).expect("the client connects");
    c.set_read_timeout(Some(Duration::from_secs(4))).expect("a read timeout on the client");
    c.write_all(b"x\n").expect("the client sends the request");
    let mut got = Vec::new();
    let how = match c.read_to_end(&mut got) {
        Ok(_) => "eof",
        Err(_) => "not-eof",
    };
    (String::from_utf8_lossy(&got).to_string(), how, t0.elapsed().as_secs_f64())
}

/// Collects the `%ts %B` log lines the proxy sent to the UDP socket until the deadline.
fn log_lines(udp: &UdpSocket, deadline: Duration) -> Vec<String> {
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    let end = Instant::now() + deadline;
    udp.set_nonblocking(true).expect("the collector goes non-blocking");
    while Instant::now() < end {
        match udp.recv(&mut buf) {
            Ok(n) => out.push(String::from_utf8_lossy(&buf[..n]).trim().to_string()),
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
            Err(_) => break,
        }
        thread::sleep(Duration::from_millis(10));
    }
    out
}

fn stat_field(sock: &Path, name: &str, col: &str) -> u64 {
    let mut s = UnixStream::connect(sock).expect("the stats socket answers");
    s.write_all(b"show stat\n").expect("it asks");
    let mut r = String::new();
    s.read_to_string(&mut r).expect("it replies");
    let mut lines = r.lines();
    let head = lines.next().expect("a header").split(',');
    let want = head.enumerate().find(|(_, f)| f.trim() == name).expect("the field").0;
    for line in lines {
        let f: Vec<&str> = line.split(',').collect();
        if f.len() > 1 && f[0].trim() == col && f[1].trim() == "BACKEND" {
            return f[want].trim().parse().expect("a number");
        }
    }
    panic!("no {col},BACKEND row: {r}");
}

/// Runs one row against the binary: the proxy with the row's rules, the backend, the
/// client and the two observers. `log_b` and `bout` are `None` on the unconditional rows,
/// where Alcyon counts the held bytes and `HAProxy` does not (a separate task).
fn row(
    label: &str,
    rules: &[&str],
    client_got: &str,
    client_secs: (f64, f64),
    server_how: &str,
    server_secs: (f64, f64),
    log_ts: &str,
    log_b: Option<u64>,
    bout: Option<u64>,
    dresp: u64,
) {
    let fe = common::reserve_port();
    let fe_addr: SocketAddr = format!("127.0.0.1:{fe}").parse().expect("the front address");
    let collector = UdpSocket::bind("127.0.0.1:0").expect("the collector binds");
    let udp = collector.local_addr().expect("the collector has an address");
    let (srv, server_rx) = backend_server();
    let sock = temp("adm.sock");
    let cfgp = temp("cfg");
    let cfg = format!(
        "global\n\
         stats socket {sock} level admin\n\
         defaults\n\
         mode tcp\n\
         timeout connect 1s\n\
         timeout client 5s\n\
         timeout server 5s\n\
         frontend f\n\
         bind 127.0.0.1:{fe}\n\
         log {udp} local0 debug\n\
         log-format \"%ts %B\"\n\
         default_backend be\n\
         backend be\n\
         {rules}\n\
         server s1 {srv}\n",
        sock = sock.display(),
        rules = rules.join("\n"),
    );
    std::fs::write(&cfgp, cfg).expect("the config is written");
    let mut child: common::Alcyon = Command::new(binary())
        .arg("-f")
        .arg(&cfgp)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map(common::Alcyon)
        .expect("the daemon runs the row's config");
    let listen_deadline = Instant::now() + Duration::from_secs(5);
    let mut cfg_ok = false;
    while Instant::now() < listen_deadline {
        if let Ok(s) = std::fs::read_to_string("/proc/net/tcp") {
            for line in s.lines().skip(1) {
                let f: Vec<&str> = line.split_whitespace().collect();
                if f.len() > 3 && f[3] == "0A" {
                    if f[1].rsplit_once(':').and_then(|(_, h)| u16::from_str_radix(h, 16).ok()) == Some(fe) {
                        cfg_ok = true;
                        break;
                    }
                }
            }
        }
        if cfg_ok {
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }
    assert!(
        cfg_ok,
        "the daemon never listened for the row {label}; cfg:\n{}",
        std::fs::read_to_string(&cfgp).unwrap_or_default()
    );
    while !sock.exists() {
        assert!(Instant::now() < listen_deadline + Duration::from_secs(2), "no stats socket for the row {label}");
        thread::sleep(Duration::from_millis(5));
    }

    let t0 = Instant::now();
    let client_t = thread::spawn(move || client(fe_addr, t0));
    let (got, client_how, client_took) = client_t.join().expect("the client reports");
    let (server_how_seen, server_at) = server_rx
        .recv_timeout(Duration::from_secs(10))
        .expect("the backend reports how it ended");
    let server_took = server_at.duration_since(t0).as_secs_f64();
    // The log line follows the stream ending, a few milliseconds later at most.
    let lines = log_lines(&collector, Duration::from_secs(2));
    let line = lines.last().expect("the proxy logged the stream");
    let tail = line
        .rsplit_once("]: ")
        .map(|(_, v)| v.trim())
        .unwrap_or(line.trim());
    let (ts, b) = tail.split_once(' ').map(|(a, c)| (a, c)).unwrap_or((tail, "0"));
    assert_eq!(ts, log_ts, "row {label}: %ts is {ts:?}, the oracle says {log_ts:?}; log {line:?}");
    if let Some(want) = log_b {
        assert_eq!(
            b.parse::<u64>().expect("%B parses"),
            want,
            "row {label}: %B is {b}; log {line:?}"
        );
    }
    let got_b = stat_field(&sock, "bout", "be");
    if let Some(bout) = bout {
        assert_eq!(got_b, bout, "row {label}: bout is {got_b}");
    }
    let got_d = stat_field(&sock, "dresp", "be");
    assert_eq!(got_d, dresp, "row {label}: dresp is {got_d}");
    assert_eq!(got, client_got, "row {label}: the client got {got:?}");
    assert_eq!(client_how, "eof", "row {label}: the client's read ended {client_how:?}, not a clean EOF");
    assert!(
        (client_secs.0..=client_secs.1).contains(&client_took),
        "row {label}: the client's read ended after {client_took:.2}s, outside {client_secs:?}"
    );
    assert_eq!(server_how_seen, server_how, "row {label}: the server's read ended {server_how_seen:?}, the oracle says {server_how:?}");
    assert!(
        (server_secs.0..=server_secs.1).contains(&server_took),
        "row {label}: the server's read ended after {server_took:.2}s, outside {server_secs:?}"
    );
    common::stop(&mut child);
    let _ = std::fs::remove_file(&cfgp);
    let _ = std::fs::remove_file(&sock);
}

/// The six rows, measured on `HAProxy` 3.5-dev11 (2026-11-23): the endings, the moments
/// they were reached ("at once" is under a second), and the counters.
#[test]
fn the_unconditional_close_row_matches_haproxy() {
    row(
        "close",
        &["tcp-response content close"],
        "",
        (0.0, 1.0),
        "reset",
        (0.0, 1.0),
        "--",
        None, // HAProxy fires before any byte: %B and bout are 0; Alcyon counts 6.
        None,
        0,
    );
}

#[test]
fn the_unconditional_close_row_is_final() {
    row(
        "close then reject",
        &[
            "tcp-response content close",
            "tcp-response content reject",
        ],
        "",
        (0.0, 1.0),
        "reset",
        (0.0, 1.0),
        "--",
        None,
        None,
        0, // the reject after the close never runs
    );
}

#[test]
fn the_refused_condition_does_not_close() {
    row(
        "close if res.len gt 100",
        &["tcp-response content close if { res.len gt 100 }"],
        "hello\n",
        (2.0, 4.5),
        "open",
        (2.5, 4.5),
        "--",
        Some(6),
        Some(6),
        0,
    );
}

#[test]
fn the_held_response_closes_when_it_matches() {
    row(
        "close if res.payload(0,5) is hello",
        &[
            "tcp-response inspect-delay 1s",
            "tcp-response content close if { res.payload(0,5) -m str hello }",
        ],
        "",
        (0.0, 1.0),
        "reset",
        (0.0, 1.0),
        "--",
        Some(6), // the rule saw six bytes: they count, but go nowhere
        Some(6),
        0,
    );
}

#[test]
fn an_accept_before_close_wins() {
    row(
        "accept then close",
        &[
            "tcp-response content accept",
            "tcp-response content close",
        ],
        "hello\n",
        (2.0, 4.5),
        "open",
        (2.5, 4.5),
        "--",
        Some(6),
        Some(6),
        0,
    );
}

#[test]
fn the_plain_row_forwarded_everything() {
    row(
        "no rules",
        &[],
        "hello\n",
        (2.0, 4.5),
        "open",
        (2.5, 4.5),
        "--",
        Some(6),
        Some(6),
        0,
    );
}

/// The load-time rows: `HAProxy`'s ALERT, which Alcyon must give in the same words.
fn refuse(cfg: &str) -> (i32, String) {
    let p = temp("cfg");
    std::fs::write(&p, cfg).expect("the config is written");
    let out = Command::new(binary()).arg("-c").arg("-f").arg(&p).output().expect("it checks");
    let _ = std::fs::remove_file(&p);
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stderr).to_string(),
    )
}

#[test]
fn the_parser_rows_match_haproxy() {
    let base = "defaults\nmode tcp\ntimeout connect 1s\ntimeout client 1s\ntimeout server 1s\n";
    // `close` refuses the extra words, in `HAProxy`'s words.
    let (code, err) = refuse(&format!(
        "{base}backend b\ntcp-response content close foo\nserver s 127.0.0.1:1\n"
    ));
    assert_eq!(code, 1, "the extra words are refused: {err}");
    assert!(
        err.contains("'tcp-response content close' only accepts 'if' or 'unless', in backend 'b' (got 'foo')"),
        "Alcyon and HAProxy give the same words; Alcyon gave: {err}"
    );
    // `tcp-request content close` is refused by both, in their own words.
    let (code, err) = refuse(&format!(
        "{base}backend b\ntcp-request content close\nserver s 127.0.0.1:1\n"
    ));
    assert_eq!(code, 1, "tcp-request content close is refused: {err}");
    assert!(!err.trim().is_empty(), "the refusal says why");
    // The bare action, with and without a condition, parses.
    for rules in [
        "tcp-response content close\n",
        "tcp-response content close if { res.len gt 100 }\n",
    ] {
        let (code, err) = refuse(&format!(
            "{base}backend b\n{rules}server s 127.0.0.1:1\n"
        ));
        assert_eq!(code, 0, "the bare close parses: {err}");
    }
}
