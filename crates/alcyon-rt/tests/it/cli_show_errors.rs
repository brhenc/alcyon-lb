// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! `show errors`: the last invalid request per proxy, captured when the
//! HTTP/1 parser refuses it (`proxy_capture_error`, `h1_capture_bad_message`
//! in HAProxy). Case C0233, rows E1-E8, measured on the oracle (3.5-dev11,
//! 12-06). Runs against the oracle with `T281_ORACLE=<haproxy>`.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tempfile::NamedTempFile;

use crate::common;

struct Proxy {
    child: Child,
    _cfg: NamedTempFile,
    sock: PathBuf,
    fe: SocketAddr,
    err: Arc<Mutex<Vec<String>>>,
}

impl Drop for Proxy {
    fn drop(&mut self) {
        common::stop(&mut self.child);
        let _ = std::fs::remove_file(&self.sock);
    }
}

fn binary() -> PathBuf {
    std::env::var_os("T281_ORACLE")
        .map(PathBuf::from)
        .unwrap_or_else(|| env!("CARGO_BIN_EXE_alcyon").into())
}

fn collect(r: impl Read + Send + 'static) -> Arc<Mutex<Vec<String>>> {
    let lines = Arc::new(Mutex::new(Vec::new()));
    let l = Arc::clone(&lines);
    thread::spawn(move || {
        for line in BufReader::new(r).lines().map_while(Result::ok) {
            l.lock().expect("lines").push(line);
        }
    });
    lines
}

/// The case's configuration: `frontend f` on `fe`, `default_backend b`, a
/// `listen l` on `be` returning 200.
fn start(fe: SocketAddr, be: SocketAddr) -> Proxy {
    // HAProxy refuses a UNIX path over 97 bytes: keep it short.
    let sock = PathBuf::from(format!("/tmp/c0233_{}_{}.sock", std::process::id(), fe.port()));
    let _ = std::fs::remove_file(&sock);
    let text = format!(
        "global\n  stats socket {} level admin\n\
         defaults\n  mode http\n  timeout client 3s\n  timeout server 3s\n  timeout connect 1s\n\
         frontend f\n  bind {fe}\n  default_backend b\n\
         backend b\n  server s 127.0.0.1:{}\n\
         listen l\n  bind {be}\n  http-request return status 200\n",
        sock.display(),
        be.port()
    );
    let mut f = NamedTempFile::new().expect("tmp");
    f.write_all(text.as_bytes()).expect("write cfg");
    let mut child = Command::new(binary())
        .arg("-f")
        .arg(f.path())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn proxy");
    let _out = collect(child.stdout.take().expect("stdout"));
    let err = collect(child.stderr.take().expect("stderr"));
    let proxy = Proxy { child, _cfg: f, sock, fe, err };
    assert!(common::wait_listening(fe), "proxy never listened on {fe} with:\n{text}\nstderr: {:?}", proxy.err.lock());
    proxy
}

impl Proxy {
    fn cli(&self, cmd: &str) -> String {
        let mut s = UnixStream::connect(&self.sock).expect("connect to the stats socket");
        s.set_read_timeout(Some(Duration::from_secs(3))).expect("timeout");
        s.write_all(format!("{cmd}\n").as_bytes()).expect("send");
        let mut out = String::new();
        let _ = s.read_to_string(&mut out);
        out
    }

    /// Sends `req` on a fresh connection and reads the answer to the end.
    fn send(&self, req: &[u8]) -> String {
        let mut s = TcpStream::connect(self.fe).expect("connect");
        s.set_read_timeout(Some(Duration::from_secs(5))).expect("timeout");
        s.write_all(req).expect("send request");
        let mut out = String::new();
        let _ = s.read_to_string(&mut out);
        out
    }

    fn stderr(&self) -> String {
        self.err.lock().expect("lines").join("\n")
    }
}

const BAD_HEADER: &[u8] = b"GET / HTTP/1.1\r\nHost: x\r\nBad Header\r\n\r\n";
const BAD_URI: &[u8] = b"GET /a b HTTP/1.1\r\nHost: x\r\n\r\n";

/// Both bad requests, each on its own connection, each answered with 400.
fn two_bad_requests(p: &Proxy) {
    for (i, req) in [BAD_HEADER, BAD_URI].iter().enumerate() {
        let resp = p.send(req);
        assert!(resp.starts_with("HTTP/1.1 400"), "request {i} not refused with 400: {resp:?} (stderr: {})", p.stderr());
    }
}

/// Days since 1970-01-01 for a civil date (Howard Hinnant's algorithm).
fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let doy = (153 * i64::from(if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + i64::from(d) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

const MONTHS: [&str; 12] = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];

/// Parses `Total events captured on [<dd>/<Mon>/<yyyy>:<HH>:<MM>:<SS>.<mmm>] : <n>`
/// into (epoch milliseconds of the bracket, count), or `None` when the shape
/// is not exactly that. The bracket is local time; the local UTC offset is
/// taken from `date +%z` (0 when that fails, and then only the shape is
/// checked).
fn header(out: &str) -> Option<(i64, u64)> {
    let first = out.lines().next()?;
    let rest = first.strip_prefix("Total events captured on [")?;
    let (stamp, count) = rest.split_once("] : ")?;
    let count: u64 = count.parse().ok()?;
    let (date, time) = stamp.split_once(':')?;
    let (d, mon, y) = {
        let mut it = date.split('/');
        (it.next()?.parse().ok()?, it.next()?, it.next()?.parse().ok()?)
    };
    let mon = MONTHS.iter().position(|m| *m == mon)? + 1;
    let mut it = time.split(':');
    let (hh, mm, ss_ms) = (it.next()?.parse::<i64>().ok()?, it.next()?.parse::<i64>().ok()?, it.next()?);
    let (ss, mmm) = ss_ms.split_once('.')?;
    let (ss, mmm) = (ss.parse::<i64>().ok()?, mmm.parse::<i64>().ok()?);
    let days = days_from_civil(y, mon as u32, d);
    let offset_ms = local_offset_ms();
    Some(((days * 86_400 + hh * 3600 + mm * 60 + ss) * 1000 + mmm - offset_ms, count))
}

fn local_offset_ms() -> i64 {
    let Ok(out) = Command::new("date").arg("+%z").output() else { return 0 };
    let z = String::from_utf8_lossy(&out.stdout);
    let Some(sign) = z.get(0..1) else { return 0 };
    let Some(hours) = z.get(1..3).and_then(|h| h.parse::<i64>().ok()) else { return 0 };
    let Some(mins) = z.get(3..5).and_then(|m| m.parse::<i64>().ok()) else { return 0 };
    let v = hours * 3600 + mins * 60;
    if sign == "-" { -v * 1000 } else { v * 1000 }
}

fn now_ms() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_millis() as i64)
}

/// The client port of the last bad request, from the entry's `src` line.
fn src_port(out: &str) -> Option<u16> {
    out.lines()
        .find(|l| l.contains(", src "))
        .and_then(|l| l.rsplit_once("src ").map(|(_, rest)| rest.trim_end().rsplit_once(':').and_then(|(_, p)| p.parse().ok())))
        .flatten()
}

#[test]
fn e1_show_errors_before_any_error() {
    let proxy = start(common::reserve_addr(), common::reserve_addr());
    let out = proxy.cli("show errors");
    let (when, count) = header(&out).unwrap_or_else(|| panic!("bad header shape: {out:?} (stderr: {})", proxy.stderr()));
    assert_eq!(count, 0, "{out}");
    assert!((now_ms() - when).abs() <= 2000, "header date {when} not the command's time: {out:?}");
    assert_eq!(out.lines().nth(1), Some(""), "the empty line after the header: {out:?}");
}

#[test]
fn e2_show_errors_keeps_only_the_last_event() {
    let proxy = start(common::reserve_addr(), common::reserve_addr());
    two_bad_requests(&proxy);
    let out = proxy.cli("show errors");
    let (_, count) = header(&out).unwrap_or_else(|| panic!("bad header shape: {out:?} (stderr: {})", proxy.stderr()));
    assert_eq!(count, 2, "all events counted: {out}");
    assert!(out.contains("event #1"), "only the last event is kept: {out}");
    assert!(!out.contains("Bad Header"), "the first event is gone: {out}");
}

#[test]
fn e3_the_entry_header_lines() {
    let proxy = start(common::reserve_addr(), common::reserve_addr());
    two_bad_requests(&proxy);
    let out = proxy.cli("show errors");
    let lines: Vec<&str> = out.lines().collect();
    let entry = lines.iter().position(|l| l.starts_with("[") && l.contains("frontend f (#2): invalid request"))
        .unwrap_or_else(|| panic!("no entry line: {out:?} (stderr: {})", proxy.stderr()));
    assert!(lines[entry].ends_with("frontend f (#2): invalid request"), "{out}");
    let backend = lines.get(entry + 1).copied().unwrap_or("");
    assert!(backend.starts_with("  backend <NONE> (#-1), server <NONE> (#-1), event #1, src 127.0.0.1:"), "{backend} in {out}");
    assert!(src_port(&out).is_some(), "src carries the client port: {backend}");
    let len_line = lines.get(entry + 3).copied().unwrap_or("");
    assert!(len_line.starts_with("  len 30, "), "{len_line} in {out}");
    assert!(len_line.ends_with("error at position 7"), "{len_line} in {out}");
    // The first request's position, measured on the oracle on its own.
    let proxy = start(common::reserve_addr(), common::reserve_addr());
    let resp = proxy.send(BAD_HEADER);
    assert!(resp.starts_with("HTTP/1.1 400"), "{resp:?}");
    let out = proxy.cli("show errors");
    assert!(out.contains("  len 39, "), "first request's len: {out}");
    assert!(out.contains("error at position 28"), "first request's position: {out}");
    assert!(out.contains("event #0"), "{out}");
}

#[test]
fn e4_the_dump_lines() {
    let proxy = start(common::reserve_addr(), common::reserve_addr());
    two_bad_requests(&proxy);
    let out = proxy.cli("show errors");
    let want = [
        "  00000  GET /a b HTTP/1.1\\r\\n",
        "  00019  Host: x\\r\\n",
        "  00028  \\r\\n",
    ];
    for line in want {
        assert!(out.lines().any(|l| l == line), "missing dump line {line:?} in {out:?}");
    }
    // The H1 internals are there with their prefixes (Alcyon's own values).
    for prefix in [
        "  buffer starts at ",
        "  H1 connection flags ",
        "  H1 msg state ",
        "  H1 chunk len ",
    ] {
        assert!(out.lines().any(|l| l.starts_with(prefix)), "missing {prefix:?} line in {out:?}");
    }
}

#[test]
fn e5_show_errors_by_proxy_and_direction() {
    let proxy = start(common::reserve_addr(), common::reserve_addr());
    two_bad_requests(&proxy);
    for cmd in ["show errors f", "show errors f request"] {
        let out = proxy.cli(cmd);
        assert!(out.contains("event #1"), "{cmd}: {out:?} (stderr: {})", proxy.stderr());
        assert!(out.contains("  00000  GET /a b HTTP/1.1\\r\\n"), "{cmd}: {out:?}");
    }
}

#[test]
fn e6_no_entry_when_the_direction_or_proxy_has_none() {
    let proxy = start(common::reserve_addr(), common::reserve_addr());
    two_bad_requests(&proxy);
    for cmd in ["show errors -1 response", "show errors b"] {
        let out = proxy.cli(cmd);
        let (_, count) = header(&out).unwrap_or_else(|| panic!("{cmd}: bad header: {out:?} (stderr: {})", proxy.stderr()));
        assert_eq!(count, 2, "{cmd}: {out}");
        assert!(!out.contains("invalid"), "{cmd}: no entry expected: {out:?}");
    }
}

#[test]
fn e7_an_unknown_proxy_is_an_error() {
    let proxy = start(common::reserve_addr(), common::reserve_addr());
    assert_eq!(proxy.cli("show errors nosuch"), "No such proxy.\n\n");
}

#[test]
fn e8_a_good_request_after_the_errors_changes_nothing() {
    let proxy = start(common::reserve_addr(), common::reserve_addr());
    two_bad_requests(&proxy);
    let before = proxy.cli("show errors");
    let resp = proxy.send(b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
    assert!(resp.starts_with("HTTP/1.1 200"), "good request refused: {resp:?} (stderr: {})", proxy.stderr());
    let after = proxy.cli("show errors");
    let (_, before_count) = header(&before).expect("before header");
    let (_, after_count) = header(&after).expect("after header");
    assert_eq!(after_count, before_count, "a good request captures nothing");
    assert_eq!(
        after.lines().skip(1).collect::<Vec<_>>(),
        before.lines().skip(1).collect::<Vec<_>>(),
        "the entry is unchanged: before {before:?} after {after:?}"
    );
}

/// A raw server answering every request with a bad header line, and a
/// frontend `g` routing to a backend `bad` whose server points at it.
fn start_bad_response() -> Proxy {
    use std::io::Read as _;
    use std::net::TcpListener;
    let fe = common::reserve_addr();
    let raw_addr = common::reserve_addr();
    let listener = TcpListener::bind(raw_addr).expect("bind raw server");
    thread::spawn(move || {
        if let Ok((mut s, _)) = listener.accept() {
            let mut buf = Vec::new();
            let mut chunk = [0u8; 1024];
            while !buf.ends_with(b"\r\n\r\n") {
                match s.read(&mut chunk) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => buf.extend_from_slice(&chunk[..n]),
                }
            }
            let _ = s.write_all(b"HTTP/1.1 200 OK\r\nBad Header\r\n\r\n");
        }
    });
    let sock = PathBuf::from(format!("/tmp/c0233_{}_{}.sock", std::process::id(), fe.port()));
    let _ = std::fs::remove_file(&sock);
    let text = format!(
        "global\n  stats socket {} level admin\n\
         defaults\n  mode http\n  timeout client 3s\n  timeout server 3s\n  timeout connect 1s\n\
         frontend g\n  bind {fe}\n  default_backend bad\n\
         backend bad\n  server s {raw_addr}\n",
        sock.display()
    );
    let mut f = NamedTempFile::new().expect("tmp");
    f.write_all(text.as_bytes()).expect("write cfg");
    let mut child = Command::new(binary())
        .arg("-f")
        .arg(f.path())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn proxy");
    let _out = collect(child.stdout.take().expect("stdout"));
    let err = collect(child.stderr.take().expect("stderr"));
    let proxy = Proxy { child, _cfg: f, sock, fe, err };
    assert!(common::wait_listening(fe), "proxy never listened on {fe} with:\n{text}\nstderr: {:?}", proxy.err.lock());
    proxy
}

#[test]
fn e9_a_bad_response_is_captured_as_an_invalid_response() {
    // Measured on the oracle (3.5-dev11): the server's `Bad Header` line is
    // refused, the backend keeps the snapshot as `invalid response`, and
    // `show errors bad` / `show errors bad response` show it.
    let proxy = start_bad_response();
    let resp = proxy.send(b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
    assert!(resp.starts_with("HTTP/1.1 502"), "bad response not refused with 502: {resp:?} (stderr: {})", proxy.stderr());
    for cmd in ["show errors", "show errors bad", "show errors bad response"] {
        let out = proxy.cli(cmd);
        assert!(out.contains("backend bad (#3): invalid response"), "{cmd}: no entry: {out:?} (stderr: {})", proxy.stderr());
        assert!(out.contains("frontend g (#2), server s (#1), event #0, src 127.0.0.1:"), "{cmd}: bad second line: {out:?}");
        assert!(out.contains("  len 31, "), "{cmd}: len: {out}");
        assert!(out.contains("error at position 20"), "{cmd}: position: {out}");
        assert!(out.contains("H1 msg state MSG_HDR_NAME(17)"), "{cmd}: state: {out}");
        for line in [
            "  00000  HTTP/1.1 200 OK\\r\\n",
            "  00017  Bad Header\\r\\n",
            "  00029  \\r\\n",
        ] {
            assert!(out.lines().any(|l| l == line), "{cmd}: missing dump line {line:?} in {out:?}");
        }
    }
    let out = proxy.cli("show errors bad request");
    assert!(!out.contains("invalid"), "no request snapshot on `bad`: {out:?}");
}
