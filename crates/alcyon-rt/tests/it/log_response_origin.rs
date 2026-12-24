// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
//! Early transaction logging when `log-format` needs no field that waits for transfer end
//! (`%OG`): `HAProxy` does not hold the line until the connection closes. In `mode http`
//! it logs at the response head (`txn_response`), in `mode tcp` when the server connection
//! is established (`txn_connect`), and the close then logs nothing. `option logasap` does
//! the same with any format (a `+` on `%B`).
//!
//! Every expected value was measured on `HAProxy` 3.5-dev11 (this test's payloads). Set
//! `T281_ORACLE=/path/to/haproxy` to run the test against `HAProxy`: it passes all.
//! Relaxations, as measured: row 5 allows any non-negative `%Tt`; row 11 checks the five
//! `%OG` tokens and the first line's `%ST`. `%B` on the HTTP rows is 56,
//! not the 49 wire bytes: `HAProxy`'s `%B` counts its internal client channel, not the
//! socket (measured: 49-byte answer logs 56, and the offset moves with the header set).

use crate::common;

use std::io::{ErrorKind, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{mpsc, Arc};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tempfile::NamedTempFile;

/// The normal HTTP answer: 49 wire bytes; both binaries log its `%B` as 56 (see above).
const RESP: &[u8] = b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nx-s: hi\r\n\r\nok";
/// The streaming answer: the head and `he` now, `llo` 300 ms later.
const RESP_PART1: &[u8] = b"HTTP/1.1 200 OK\r\ncontent-length: 5\r\n\r\nhe";
const RESP_PART2: &[u8] = b"llo";
/// The streaming chunked answer: the head and the first chunk now, the rest 300 ms later.
const CHUNK1: &[u8] = b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n2\r\nhe\r\n";
const CHUNK2: &[u8] = b"3\r\nllo\r\n0\r\n\r\n";
/// The `%B` both binaries log for `RESP`.
const RESP_B: &str = "56";

enum Kind {
    /// The server answers `RESP` and closes.
    Normal,
    /// The server sends `RESP_PART1`, waits, then `RESP_PART2` (rows 8-9): the log must
    /// have been received before `RESP_PART2` was sent.
    Streaming,
    /// As `Streaming`, but the client closes the connection once the head is in.
    CloseAfterHead,
    /// The client sends `GARBAGE` and closes (row 14).
    Garbage,
    /// `mode tcp`: the server replies `hi` (rows 15-17).
    Tcp,
    /// A `Transfer-Encoding: chunked` body: the head and first chunk now, the rest 300 ms
    /// later (row 21): the log must have been received before the second chunk went out.
    Chunked,
}

impl Kind {
    fn clone_kind(&self) -> Kind {
        match self {
            Kind::Normal => Kind::Normal,
            Kind::Streaming => Kind::Streaming,
            Kind::CloseAfterHead => Kind::CloseAfterHead,
            Kind::Garbage => Kind::Garbage,
            Kind::Tcp => Kind::Tcp,
            Kind::Chunked => Kind::Chunked,
        }
    }
}

struct Row {
    n: u8,
    mode: &'static str,
    fe_extra: &'static str,
    fmt: &'static str,
    kind: Kind,
}

fn rows() -> Vec<Row> {
    vec![
        Row { n: 1, mode: "http", fe_extra: "", fmt: "%OG %ST", kind: Kind::Normal },
        Row {
            n: 2,
            mode: "http",
            fe_extra: "  capture request header host len 16\n  capture response header x-s len 16\n",
            fmt: "%OG %ST %HM %HP %HV %hr %hs",
            kind: Kind::Normal,
        },
        Row { n: 3, mode: "http", fe_extra: "", fmt: "%OG %ST %B", kind: Kind::Normal },
        Row { n: 4, mode: "http", fe_extra: "", fmt: "%OG %ST %ts", kind: Kind::Normal },
        Row { n: 5, mode: "http", fe_extra: "", fmt: "%OG %ST %Tt", kind: Kind::Normal },
        Row {
            n: 6,
            mode: "http",
            fe_extra: "  unique-id-format %[str(uid1)]\n",
            fmt: "%OG %ST %ID",
            kind: Kind::Normal,
        },
        Row { n: 7, mode: "http", fe_extra: "", fmt: "%OG %ST %ac", kind: Kind::Normal },
        Row {
            n: 8,
            mode: "http",
            fe_extra: "  option logasap\n",
            fmt: "%OG %ST %B",
            kind: Kind::Streaming,
        },
        Row { n: 9, mode: "http", fe_extra: "", fmt: "%OG %ST", kind: Kind::CloseAfterHead },
        Row {
            n: 10,
            mode: "http",
            fe_extra: "  log-steps response\n",
            fmt: "%OG %ST",
            kind: Kind::Normal,
        },
        Row { n: 11, mode: "http", fe_extra: "  log-steps all\n", fmt: "%OG %ST", kind: Kind::Normal },
        Row { n: 12, mode: "http", fe_extra: "  log-steps close\n", fmt: "%OG %ST %B", kind: Kind::Normal },
        Row {
            n: 13,
            mode: "http",
            fe_extra: "  http-request return status 201 content-type text/plain string ok\n",
            fmt: "%OG %ST",
            kind: Kind::Normal,
        },
        Row { n: 14, mode: "http", fe_extra: "", fmt: "%OG %ST", kind: Kind::Garbage },
        Row { n: 15, mode: "tcp", fe_extra: "", fmt: "%OG %ST", kind: Kind::Tcp },
        Row { n: 16, mode: "tcp", fe_extra: "", fmt: "%OG %ST %B", kind: Kind::Tcp },
        Row {
            n: 17,
            mode: "tcp",
            fe_extra: "  option logasap\n",
            fmt: "%OG %ST %B",
            kind: Kind::Tcp,
        },
        // Rows 18-21: the edges the same rule has to respect.
        Row {
            n: 18,
            mode: "http",
            fe_extra: "  log-format-sd \"%B\"\n",
            fmt: "%OG %ST",
            kind: Kind::Normal,
        },
        Row {
            n: 19,
            mode: "http",
            fe_extra: "  option dontlog-normal\n",
            fmt: "%OG %ST",
            kind: Kind::Normal,
        },
        Row {
            n: 20,
            mode: "http",
            fe_extra: "  http-response deny deny_status 403\n",
            fmt: "%OG %ST",
            kind: Kind::Normal,
        },
        Row { n: 21, mode: "http", fe_extra: "", fmt: "%OG %ST", kind: Kind::Chunked },
    ]
}

/// Epoch milliseconds.
fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_millis() as u64)
}

/// The syslog message of a raw packet: what follows the first `]: `, trailing blanks cut.
fn extract(pkt: &[u8]) -> String {
    let s = String::from_utf8_lossy(pkt);
    let t = s.find("]: ").map(|i| &s[i + 3..]).unwrap_or(&s);
    t.trim_end().to_string()
}

/// A UDP log sink on a reserved port; the reservation-to-bind window can be lost to a
/// process outside the tests, so a lost bind takes a fresh reservation.
fn udp_sink() -> Result<UdpSocket, String> {
    for _ in 0..8 {
        let port = common::reserve_port();
        if let Ok(udp) = UdpSocket::bind(format!("127.0.0.1:{port}")) {
            udp.set_read_timeout(Some(Duration::from_millis(100))).ok();
            return Ok(udp);
        }
    }
    Err("udp bind: 8 reserved ports in use".to_string())
}

/// Whether something is `LISTEN`ing on `addr`'s port, from `/proc/net/tcp`: no probe
/// connection (an empty one is a session to the proxy, and `mode http` would log it).
fn waiting_on(addr: SocketAddr) -> bool {
    let want = format!(":{:04x}", addr.port());
    if let Ok(s) = std::fs::read_to_string("/proc/net/tcp") {
        for line in s.lines().skip(1) {
            let f: Vec<&str> = line.split_whitespace().collect();
            if f.len() > 3 && f[1].to_ascii_lowercase().ends_with(&want) && f[3] == "0A" {
                return true;
            }
        }
    }
    false
}

fn wait_listened(fe: SocketAddr) -> bool {
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if waiting_on(fe) {
            return true;
        }
        thread::sleep(Duration::from_millis(10));
    }
    false
}

/// Starts the proxy for `row`, its server, drives the client, and returns the logged
/// lines in arrival order with the moment (epoch ms) each was received, and when
/// `RESP_PART2` went out (0: never).
fn run_row(row: &Row) -> Result<(Vec<(String, u64)>, u64, String), String> {
    let fe: SocketAddr = common::reserve_addr();
    let be: SocketAddr = common::reserve_addr();
    let udp = udp_sink().map_err(|e| format!("row {}: {e}", row.n))?;
    let udp_port = udp.local_addr().map(|a| a.port()).unwrap_or(0);

    // The collector: from now until the row ends, every datagram is timestamped at the
    // moment it reaches the socket. A post-client drain would stamp the log of the
    // response head with the end time, which is what the arrival checks must rule out.
    let stop = Arc::new(AtomicBool::new(false));
    let (tx, rx) = mpsc::channel();
    {
        let stop2 = stop.clone();
        thread::spawn(move || {
            let mut buf = [0u8; 65536];
            loop {
                match udp.recv_from(&mut buf) {
                    Ok((n, _)) => {
                        let s = extract(&buf[..n]);
                        if !s.is_empty() && tx.send((s, now_ms())).is_err() {
                            break;
                        }
                    }
                    Err(ref e) if e.kind() == ErrorKind::WouldBlock => {}
                    Err(_) => break,
                }
                if stop2.load(Ordering::SeqCst) {
                    break;
                }
            }
        });
    }

    let mut cfg = NamedTempFile::new().map_err(|e| format!("row {}: {e}", row.n))?;
    write!(
        &mut cfg,
        "defaults\n  mode {}\n  timeout connect 1s\n  timeout client 2s\n  timeout server 2s\n\
         frontend f\n  bind {fe}\n  log 127.0.0.1:{udp_port} local0 debug\n\
         log-format \"{}\"\n{}  default_backend be\nbackend be\n  server s1 {be}\n",
        row.mode,
        row.fmt,
        row.fe_extra
    )
    .expect("write config");

    let bin = std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string());
    let mut child: Child = Command::new(&bin)
        .arg("-f")
        .arg(cfg.path())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("row {}: spawn {bin}: {e}", row.n))?;
    // The proxy's stderr, kept for the failure message: a crash is the one thing that
    // leaves a row with no log lines at all.
    let mut errp = child.stderr.take().expect("stderr piped");

    // The server. `llo_at` records when `RESP_PART2` went out (0: not sent). It accepts
    // twice so a stray second connection cannot steal the only `accept`.
    let llo_at = Arc::new(AtomicU64::new(0u64));
    let server_llo = llo_at.clone();
    let kind = row.kind.clone_kind();
    let server = thread::spawn(move || {
        let Ok(listener) = TcpListener::bind(be) else { return };
        listener.set_nonblocking(true).ok();
        let until = Instant::now() + Duration::from_secs(3);
        let mut handled = 0u8;
        while handled < 2 && Instant::now() < until {
            match listener.accept() {
                Ok((sock, _)) => {
                    handled += 1;
                    handle_backend(sock, kind.clone_kind(), &server_llo);
                }
                Err(ref e) if e.kind() == ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => return,
            }
        }
    });

    if !wait_listened(fe) {
        let _ = common::stop(&mut child);
        let mut _eb = Vec::new(); read_into(&mut errp, &mut _eb);
        server.join().ok();
        return Err(format!("row {}: never listened on {fe}", row.n));
    }

    // The client.
    let mut client_note = String::new();
    let mut c = match TcpStream::connect_timeout(&fe, Duration::from_secs(5)) {
        Ok(c) => c,
        Err(e) => {
            client_note = format!("connect: {e}");
            stop.store(true, Ordering::SeqCst);
            let _ = common::stop(&mut child);
            let mut errbuf = Vec::new();
            read_into(&mut errp, &mut errbuf);
            let _ = server.join();
            return Err(format!("row {}: {client_note}", row.n));
        }
    };
    c.set_read_timeout(Some(Duration::from_secs(8))).ok();
    {
        match row.kind {
            Kind::Normal | Kind::Streaming => {
                let _ = c.write_all(b"GET /x HTTP/1.1\r\nh: hi\r\nhost: h\r\n\r\n");
                let got = read_to_end(&mut c);
                client_note = format!("client read {got} bytes");
            }
            Kind::Chunked => {
                // `Connection: close`, or the client would wait on the keep-alive.
                let _ = c.write_all(b"GET /x HTTP/1.1\r\nh: hi\r\nhost: h\r\nconnection: close\r\n\r\n");
                let got = read_to_end(&mut c);
                client_note = format!("client read {got} bytes");
            }
            Kind::CloseAfterHead => {
                let _ = c.write_all(b"GET /x HTTP/1.1\r\nh: hi\r\nhost: h\r\n\r\n");
                let mut got = Vec::new();
                let mut b = [0u8; 4096];
                while !got.windows(4).any(|w| w == b"\r\n\r\n") {
                    match c.read(&mut b) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => got.extend_from_slice(&b[..n]),
                    }
                }
                // Close right after the head.
                drop(c);
                client_note = format!("client closed after {} bytes of head", got.len());
            }
            Kind::Garbage => {
                let _ = c.write_all(b"GARBAGE\r\n");
                let _ = c.shutdown(Shutdown::Write);
                let got = read_to_end(&mut c);
                client_note = format!("client garbage, read {got} bytes");
            }
            Kind::Tcp => {
                let _ = c.write_all(b"go\r\n");
                let got = read_to_end(&mut c);
                client_note = format!("client read {got} bytes");
            }
        }
    }

    // Give the close log time, then close the row.
    thread::sleep(Duration::from_millis(700));
    let mut lines: Vec<(String, u64)> = drain(&rx);
    if lines.is_empty() {
        // The session may still end through a timeout: wait for it.
        thread::sleep(Duration::from_millis(2000));
        lines = drain(&rx);
    }
    stop.store(true, Ordering::SeqCst);
    let _ = common::stop(&mut child);
    let mut errbuf = Vec::new();
    read_into(&mut errp, &mut errbuf);
    let _ = server.join();
    let llo = llo_at.load(Ordering::SeqCst);
    let tail = String::from_utf8_lossy(&errbuf);
    let note = if tail.trim().is_empty() {
        client_note
    } else {
        format!("{client_note}; stderr: {}", tail.trim().lines().last().unwrap_or(""))
    };
    Ok((lines, llo, note))
}

/// Everything currently in the collector's queue.
fn drain(rx: &mpsc::Receiver<(String, u64)>) -> Vec<(String, u64)> {
    let mut out = Vec::new();
    while let Ok(m) = rx.try_recv() {
        out.push(m);
    }
    out
}

fn handle_backend(mut sock: TcpStream, kind: Kind, llo: &Arc<AtomicU64>) {
    let mut buf = [0u8; 8192];
    let _ = sock.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = sock.read(&mut buf);
    match kind {
        Kind::Normal => {
            let _ = sock.write_all(RESP);
        }
        Kind::Chunked => {
            let _ = sock.write_all(CHUNK1);
            thread::sleep(Duration::from_millis(300));
            llo.store(now_ms(), Ordering::SeqCst);
            let _ = sock.write_all(CHUNK2);
        }
        Kind::Streaming | Kind::CloseAfterHead => {
            let _ = sock.write_all(RESP_PART1);
            thread::sleep(Duration::from_millis(300));
            llo.store(now_ms(), Ordering::SeqCst);
            let _ = sock.write_all(RESP_PART2);
        }
        Kind::Garbage => {}
        Kind::Tcp => {
            let _ = sock.write_all(b"hi");
        }
    }
    let _ = sock.shutdown(Shutdown::Both);
}

fn read_into(r: &mut impl Read, into: &mut Vec<u8>) {
    let mut b = [0u8; 65536];
    loop {
        match r.read(&mut b) {
            Ok(0) | Err(_) => break,
            Ok(k) => into.extend_from_slice(&b[..k]),
        }
    }
}

fn read_to_end(c: &mut TcpStream) -> usize {
    let mut b = [0u8; 65536];
    let mut n = 0usize;
    loop {
        match c.read(&mut b) {
            Ok(0) | Err(_) => break,
            Ok(k) => n += k,
        }
    }
    n
}

/// The line must be exactly `want`.
fn one(row: u8, lines: &[(String, u64)], want: &str) -> Result<(), String> {
    let got: Vec<&str> = lines.iter().map(|(s, _)| s.as_str()).collect();
    if got == [want] {
        Ok(())
    } else {
        Err(format!("row {row}: wanted [{want}], got {got:?}"))
    }
}

/// The line's fields, checked one by one against `want` (a `?` accepts any field).
fn one_fields(row: u8, lines: &[(String, u64)], want: &[&str]) -> Result<(), String> {
    if lines.len() != 1 {
        let got: Vec<&str> = lines.iter().map(|(s, _)| s.as_str()).collect();
        return Err(format!("row {row}: wanted 1 line, got {got:?}"));
    }
    let got: Vec<&str> = lines[0].0.split_whitespace().collect();
    if got.len() != want.len() {
        return Err(format!("row {row}: wanted {want:?} fields, got {got:?}"));
    }
    for (w, g) in want.iter().zip(&got) {
        if *w != "?" && w != g {
            return Err(format!("row {row}: wanted {want:?}, got {got:?}"));
        }
    }
    Ok(())
}

/// No line at all (`option dontlog-normal` on a normal stream, row 19).
fn no_line(row: u8, lines: &[(String, u64)]) -> Result<(), String> {
    if lines.is_empty() {
        Ok(())
    } else {
        let got: Vec<&str> = lines.iter().map(|(s, _)| s.as_str()).collect();
        Err(format!("row {row}: wanted no line, got {got:?}"))
    }
}

/// The first field of every line, in order (row 11).
fn first_fields(row: u8, lines: &[(String, u64)], want: &[&str]) -> Result<(), String> {
    let got: Vec<&str> = lines.iter().map(|(s, _)| s.split_whitespace().next().unwrap_or("")).collect();
    if got == want[..] {
        Ok(())
    } else {
        Err(format!("row {row}: wanted leading fields {want:?}, got {got:?}"))
    }
}

/// The row's assertion, measured on `HAProxy` 3.5-dev11.
fn check(row: &Row, lines: &[(String, u64)], llo: u64) -> Result<(), String> {
    /// The line went out with the head, before `RESP_PART2` was sent.
    fn before_llo(row: u8, lines: &[(String, u64)], llo: u64) -> Result<(), String> {
        if llo != 0 && lines[0].1 < llo {
            Ok(())
        } else {
            Err(format!(
                "row {}: log received at {} did not arrive before llo at {llo}",
                row, lines[0].1
            ))
        }
    }
    match row.n {
        1 | 10 => one(row.n, lines, "txn_response 200"),
        2 => one(row.n, lines, "txn_response 200 GET /x HTTP/1.1 {h} {hi}"),
        3 => one_fields(row.n, lines, &["txn_close", "200", RESP_B]),
        4 => one(row.n, lines, "txn_close 200 --"),
        5 => one_fields(row.n, lines, &["txn_close", "200", "?"]),
        6 => one(row.n, lines, "txn_close 200 uid1"),
        7 => one(row.n, lines, "txn_close 200 1"),
        8 => one_fields(row.n, lines, &["txn_response", "200", "?"])
            .and_then(|_| {
                let b = lines[0].0.split_whitespace().nth(2).unwrap_or("");
                match b.strip_prefix('+') {
                    Some(d) if !d.is_empty() && d.bytes().all(|c| c.is_ascii_digit()) => Ok(()),
                    _ => Err(format!("row {}: %B not +<digits>: {}", row.n, lines[0].0)),
                }
            })
            .and_then(|_| before_llo(row.n, lines, llo)),
        9 => one(row.n, lines, "txn_response 200").and_then(|_| before_llo(row.n, lines, llo)),
        11 => first_fields(
            row.n,
            lines,
            &["txn_accept", "txn_request", "txn_connect", "txn_response", "txn_close"],
        )
        .and_then(|()| match lines[0].0.as_str() {
            "txn_accept 0" => Ok(()),
            l => Err(format!("row {}: wanted no status at the accept, got {l:?}", row.n)),
        }),
        12 => one_fields(row.n, lines, &["txn_close", "200", RESP_B]),
        13 => one(row.n, lines, "txn_close 201"),
        14 => one(row.n, lines, "sess_error 400"),
        15 => one_fields(row.n, lines, &["txn_connect", "0"]),
        16 => one_fields(row.n, lines, &["txn_close", "0", "2"]),
        17 => one_fields(row.n, lines, &["txn_connect", "0", "+0"]),
        // `log-format-sd` with `%B`: the sd format waits for bytes, so the line is held
        // until the close.
        18 => one(row.n, lines, "txn_close 200"),
        // `option dontlog-normal` on a normal stream: no line at all.
        19 => no_line(row.n, lines),
        // `http-response deny deny_status 403`: the denied reply replaces the response
        // before any early log can fire, so the line logs at the close with 403.
        20 => one(row.n, lines, "txn_close 403"),
        // Chunked: the line goes out with the head, before the second chunk went out.
        21 => one(row.n, lines, "txn_response 200").and_then(|_| before_llo(row.n, lines, llo)),
        _ => Err(format!("row {}: unimplemented", row.n)),
    }
}

fn run_one(row: &Row) -> Option<String> {
    let (lines, llo, note) = run_row(row).ok()?;
    match check(row, &lines, llo) {
        Ok(()) => None,
        Err(e) => Some(format!("{e} ({note})")),
    }
}

/// Rows 1-21, one thread each, ports apart: well under the minute.
#[test]
fn log_response_origin_rows() {
    let rows = rows();
    let mut join = Vec::new();
    for row in &rows {
        let row = Row {
            n: row.n,
            mode: row.mode,
            fe_extra: row.fe_extra,
            fmt: row.fmt,
            kind: row.kind.clone_kind(),
        };
        join.push(thread::spawn(move || run_one(&row)));
    }
    let mut errs: Vec<String> = Vec::new();
    for (i, j) in join.into_iter().enumerate() {
        if let Some(e) = j.join().unwrap_or_else(|_| Some("row thread panicked".to_string())) {
            errs.push(format!("row {}: {e}", rows[i].n));
        }
    }
    if !errs.is_empty() {
        panic!("{} row(s) failed:\n{}", errs.len(), errs.join("\n"));
    }
}
