// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
//! `capture cookie <name> len <length>` in a frontend: the log fields `%CC` (the first
//! client cookie whose name starts with `<name>`) and `%CS` (the first such cookie a
//! server sets in its response).
//!
//! Every expected value was measured on the reference binary, `HAProxy 3.5-dev11`
//! (`/var/tmp/qwen-next-eval/oracle/haproxy`), on 2026-11-23, with the configuration of
//! each row: the client sends `GET /` with one `Cookie:` header per value of its row and
//! `Connection: close`; the server answers `200` with one `Set-Cookie:` header per value
//! of its row, then `ok`. Header names compare case-insensitively (the reference writes
//! them in lower case, Alcyon keeps the case it got); values compare exactly.
//!
//! `T281_ORACLE=/path/to/haproxy` runs the same rows against `HAProxy`: it passes all.

use crate::common;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};
use tempfile::NamedTempFile;

fn bin() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

struct Proxy {
    child: Child,
    fe: SocketAddr,
    _cfg: NamedTempFile,
}

impl Drop for Proxy {
    fn drop(&mut self) {
        common::stop(&mut self.child);
    }
}

/// Starts the proxy (the oracle when `T281_ORACLE` is set) with a frontend on a reserved
/// address logging to `log_port`, the frontend lines `lines`, and one backend server on
/// `srv`.
fn start(lines: &str, log_port: u16, fmt: &str, srv: SocketAddr) -> Proxy {
    let fe = common::reserve_addr();
    let cfg = format!(
        "defaults\n  mode http\n  timeout connect 1s\n  timeout client 5s\n  timeout server 5s\n\
         frontend f\n  bind {fe}\n  log 127.0.0.1:{log_port} local0 debug\n  log-format \"{fmt}\"\n{lines}\
         \n  default_backend be\nbackend be\n  server s1 {srv}\n",
    );
    let mut f = NamedTempFile::new().expect("tmp");
    f.write_all(cfg.as_bytes()).expect("write cfg");
    let child = Command::new(bin())
        .arg("-f")
        .arg(f.path())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn");
    assert!(common::wait_listening(fe), "never listened on {fe} with:\n{cfg}");
    Proxy { child, fe, _cfg: f }
}

/// A server that records each request's `Cookie` header values (in order, exactly as the
/// proxy sent them) and answers `200`, the `sets` as one `Set-Cookie:` header each, then
/// `ok`.
fn cookie_server(sets: Vec<String>, recorded: Arc<Mutex<Vec<String>>>) -> SocketAddr {
    let ls = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = ls.local_addr().expect("addr");
    thread::spawn(move || {
        for c in ls.incoming().flatten() {
            let sets = sets.clone();
            let recorded = Arc::clone(&recorded);
            thread::spawn(move || {
                let mut c = c;
                c.set_read_timeout(Some(Duration::from_secs(3))).ok();
                let mut buf = Vec::new();
                let mut chunk = [0u8; 4096];
                while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    match c.read(&mut chunk) {
                        Ok(n) if n > 0 => buf.extend_from_slice(&chunk[..n]),
                        _ => return,
                    }
                }
                // The lines of the request the proxy sent, split on the `\r\n` pairs.
                let mut beg = 0;
                for (i, w) in buf.windows(2).enumerate() {
                    if w != b"\r\n" {
                        continue;
                    }
                    let line = &buf[beg..i];
                    beg = i + 2;
                    let Some(pos) = line.iter().position(|&b| b == b':') else { continue };
                    let k = &line[..pos];
                    let v = &line[pos + 1..];
                    if k.eq_ignore_ascii_case(b"cookie") {
                        let mut s = String::from_utf8_lossy(&v[1..]).into_owned();
                        if s.starts_with(' ') {
                            s.remove(0);
                        }
                        recorded.lock().unwrap().push(s);
                    }
                }
                let mut resp = b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n".to_vec();
                for s in sets {
                    resp.extend_from_slice(format!("Set-Cookie: {s}\r\n").as_bytes());
                }
                resp.extend_from_slice(b"Connection: close\r\n\r\nok");
                let _ = c.write_all(&resp);
            });
        }
    });
    addr
}

/// A row: the frontend lines, what the client sends and the server sets, what each side
/// must see, and the log line.
struct Row {
    name: &'static str,
    lines: &'static str,
    cookies: &'static [&'static str],
    sets: &'static [&'static str],
    want_recv: &'static [&'static str],
    want_set: &'static [&'static str],
    fmt: &'static str,
    want_log: &'static str,
}

fn run_row(r: &Row) {
    let sets: Vec<String> = r.sets.iter().map(|s| s.to_string()).collect();
    let recorded = Arc::new(Mutex::new(Vec::new()));
    let srv = cookie_server(sets, Arc::clone(&recorded));
    let log = UdpSocket::bind("127.0.0.1:0").expect("log socket");
    let log_port = log.local_addr().expect("addr").port();
    log.set_read_timeout(Some(Duration::from_millis(300))).expect("timeout");
    let proxy = start(r.lines, log_port, r.fmt, srv);

    // The readiness probe's connection (a bare connect) logs its own line on close;
    // drain what it sent before the real request.
    thread::sleep(Duration::from_millis(300));
    let mut buf = [0u8; 4096];
    while log.recv(&mut buf).is_ok() {}

    let mut req = format!("GET / HTTP/1.1\r\nHost: h\r\n");
    for c in r.cookies {
        req.push_str(&format!("Cookie: {c}\r\n"));
    }
    req.push_str("Connection: close\r\n\r\n");
    let mut s = TcpStream::connect(proxy.fe).expect("connect");
    s.set_read_timeout(Some(Duration::from_secs(5))).expect("timeout");
    s.write_all(req.as_bytes()).expect("send");
    let mut out = Vec::new();
    let _ = s.read_to_end(&mut out);

    let all = String::from_utf8_lossy(&out).into_owned();
    let head = all.split("\r\n\r\n").next().unwrap_or("");
    let mut got_set: Vec<String> = Vec::new();
    for l in head.split("\r\n").skip(1) {
        let Some(v) = l
            .strip_prefix("Set-Cookie:")
            .or_else(|| l.strip_prefix("set-cookie:"))
        else {
            continue;
        };
        let mut v = v.to_string();
        if v.starts_with(' ') {
            v.remove(0);
        }
        got_set.push(v);
    }

    let mut logs = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline {
        match log.recv(&mut buf) {
            Ok(n) => {
                let l = String::from_utf8_lossy(&buf[..n]);
                if let Some(body) = l.split_once("]: ") {
                    logs.push(body.1.trim_end().to_string());
                }
            }
            Err(_) => break,
        }
    }

    let want_log = r.want_log.to_string();
    let recv: Vec<String> = recorded.lock().unwrap().iter().map(String::clone).collect();
    assert_eq!(
        recv,
        r.want_recv.iter().map(|s| s.to_string()).collect::<Vec<_>>(),
        "[row {}] the server received {:?}, expected {:?}",
        r.name, recv, r.want_recv
    );
    assert_eq!(
        got_set,
        r.want_set.iter().map(|s| s.to_string()).collect::<Vec<_>>(),
        "[row {}] the client received {:?}, expected {:?} (response: {})",
        r.name, got_set, r.want_set, String::from_utf8_lossy(&out)
    );
    assert_eq!(
        logs,
        vec![want_log],
        "[row {}] the log lines were {:?}, expected one of {:?}",
        r.name, logs, r.want_log
    );
}

const COOKIES_LEN_90: &str = "sid=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const LOG_LEN_63: &str = "sid=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa sid=xyz";

macro_rules! row {
    ($n:ident, $lines:expr, $cookies:expr, $sets:expr, $recv:expr, $set:expr, $fmt:expr, $log:expr) => {
        #[test]
        fn $n() {
            run_row(&Row {
                name: stringify!($n),
                lines: $lines,
                cookies: $cookies,
                sets: $sets,
                want_recv: $recv,
                want_set: $set,
                fmt: $fmt,
                want_log: $log,
            });
        }
    };
}

row!(row01, "", &["sid=abc"], &["sid=xyz; path=/"], &["sid=abc"], &["sid=xyz; path=/"], "%CC %CS", "- -");
row!(row02, "  capture cookie sid len 32\n", &["sid=abc"], &["sid=xyz; path=/"], &["sid=abc"], &["sid=xyz; path=/"], "%CC %CS", "sid=abc sid=xyz");
row!(row03, "  capture cookie sid len 32\n", &["a=1; sid = abc ; b=2"], &["other=1", "sid=xyz; path=/"], &["a=1; sid=abc ; b=2"], &["other=1", "sid=xyz; path=/"], "%CC %CS", "sid=abc sid=xyz");
row!(row04, "  capture cookie s len 4\n", &["x=1; sidlong=abcdef; s=2"], &["sx=1; path=/"], &["x=1; sidlong=abcdef; s=2"], &["sx=1; path=/"], "%CC %CS", "sidl sx=1");
row!(row05, "  capture cookie sid len 0\n", &["sid=abc"], &["sid=xyz"], &["sid=abc"], &["sid=xyz"], "%CC %CS", "- -");
row!(row06, "  capture cookie sid len 32\n", &["a=1"], &["b=2"], &["a=1"], &["b=2"], "%CC %CS", "- -");
row!(row07, "  capture cookie sid len 32\n", &["sid"], &["sid"], &["sid"], &["sid"], "%CC %CS", "- -");
row!(row08, "  capture cookie sid len 32\n", &["sid=one", "sid=two"], &["sid=x", "sid=y"], &["sid=one", "sid=two"], &["sid=x", "sid=y"], "%CC %CS", "sid=one sid=x");
row!(row09, "  capture cookie sid len 32\n", &["a=1, sid=abc"], &["sid = xyz ; path=/"], &["a=1, sid=abc"], &["sid=xyz ; path=/"], "%CC %CS", "sid=abc sid=xyz");
row!(row10, "  capture cookie sid len 32\n", &["$Version=1; sid=abc"], &["sid=xyz"], &["$Version=1; sid=abc"], &["sid=xyz"], "%CC %CS", "sid=abc sid=xyz");
row!(row11, "  capture cookie sid len 32\n  capture cookie a len 5\n", &["a=1; sid=abc"], &["a=2", "sid=x"], &["a=1; sid=abc"], &["a=2", "sid=x"], "%CC %CS", "a=1 a=2");
row!(row12, "", &["sid=abc"], &[], &["sid=abc"], &[], "%CC|%CS|%{+Q}CC|%{+Q}CS", "-|-|\"\"|\"\"");
row!(row13, "  capture cookie sid len 32\n", &["sid=abc"], &[], &["sid=abc"], &[], "%CC|%CS|%{+Q}CC|%{+Q}CS", "sid=abc|-|\"sid=abc\"|\"\"");
row!(row14, "  capture cookie sid len 100\n", &[COOKIES_LEN_90], &["sid=xyz"], &[COOKIES_LEN_90], &["sid=xyz"], "%CC %CS", LOG_LEN_63);

/// A request an `http-request deny` stops is still scanned (`http_process_req_common`, the
/// `deny` label runs `http_manage_client_side_cookies`): the client cookie is captured, the
/// server's `%CS` stays empty. Measured on HAProxy 3.5-dev11, 2026-11-28.
row!(row15_deny, "  capture cookie sid len 32\n  http-request deny\n", &["sid=abc"], &[], &[], &[], "%CC %CS", "sid=abc -");
/// `http-request tarpit` goes through the same `deny` label after the tarpit delay, so the
/// client cookie is captured there too.
row!(row16_tarpit, "  capture cookie sid len 32\n  timeout tarpit 100ms\n  http-request tarpit\n", &["sid=abc"], &[], &[], &[], "%CC %CS", "sid=abc -");

/// `<bin> -c -f` on a configuration with the line in `where`: whether it loaded and the
/// combined output.
fn check_cfg(line: &str, where_: &str) -> (bool, String) {
    let def_line = if where_ == "def" { format!("  {line}\n") } else { String::new() };
    // `tcp` puts the line in the frontend and makes the whole proxy `mode tcp` (via
    // defaults, which is how HAProxy reaches the "requires HTTP mode" warning; a
    // frontend-level `mode tcp` over a `mode http` defaults section does not warn).
    let fe_line = if where_ == "fe" || where_ == "tcp" { format!("  {line}\n") } else { String::new() };
    let be_line = if where_ == "be" { format!("  {line}\n") } else { String::new() };
    let def_mode = if where_ == "tcp" { "mode tcp" } else { "mode http" };
    let cfg = format!(
        "defaults\n  {def_mode}\n  timeout connect 1s\n  timeout client 5s\n  timeout server 5s\n{def_line}\
         frontend f\n  bind 127.0.0.1:12700\n{fe_line}  default_backend be\n\
         backend be\n{be_line}  server s1 127.0.0.1:12701\n",
        def_line = def_line,
        fe_line = fe_line,
        be_line = be_line,
    );
    let mut f = NamedTempFile::new().expect("tmp");
    f.write_all(cfg.as_bytes()).expect("write cfg");
    let out = Command::new(bin()).arg("-c").arg("-f").arg(f.path()).output().expect("run -c");
    (
        out.status.success(),
        format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        ),
    )
}

/// The load-time checks, each as HAProxy gives it: refused lines alert, the others load
/// (with their warning). The line goes in the frontend unless the row says otherwise.
#[test]
fn load_time() {
    let cases: [(&str, &str, &str, &[&str]); 11] = [
        ("capture cookie sid", "fe", "refused", &["'capture' expects 'cookie' <cookie_name> 'len' <len>."]),
        ("capture cookie sid len", "fe", "refused", &["'capture' expects 'cookie' <cookie_name> 'len' <len>."]),
        ("capture cookie sid len -1", "fe", "refused", &["'capture cookie': invalid length '-1'."]),
        ("capture cookie sid len 63", "fe", "clean", &[]),
        ("capture cookie sid len 64", "fe", "warn", &["truncating capture length to 63 bytes for frontend 'f'."]),
        ("capture cookie sid len 1x", "fe", "clean", &[]),
        // `atol` reads a leading `+` and returns 0 for no digits; both load with no warning.
        ("capture cookie sid len +5", "fe", "clean", &[]),
        ("capture cookie sid len x", "fe", "clean", &[]),
        ("capture cookie sid foo 10", "fe", "clean", &[]),
        ("capture cookie sid len 10", "be", "warn", &["'capture' ignored because backend 'be' has no frontend capability."]),
        ("capture cookie sid len 10", "def", "refused", &["'capture cookie' not allowed in 'defaults' section."]),
    ];
    for (line, where_, kind, msgs) in cases {
        let (ok, out) = check_cfg(line, where_);
        let tag = format!("{where_}: {line}");
        if kind == "refused" {
            assert!(!ok, "[{tag}] loaded, expected a refusal:\n{out}");
            for m in msgs {
                assert!(out.contains(m), "[{tag}] missing {m:?} in:\n{out}");
            }
        } else if kind == "clean" {
            assert!(ok, "[{tag}] refused:\n{out}");
            assert!(!out.contains("WARNING"), "[{tag}] warned:\n{out}");
        } else {
            assert!(ok, "[{tag}] refused:\n{out}");
            for m in msgs {
                assert!(out.contains(m), "[{tag}] missing {m:?} in:\n{out}");
            }
        }
    }
    // A `mode tcp` frontend: the line loads, with HAProxy's warning.
    let (ok, out) = check_cfg("capture cookie sid len 10", "tcp");
    assert!(
        ok,
        "mode tcp refused:\n{out}"
    );
    assert!(
        out.contains("'capture' statement ignored for frontend 'f' as it requires HTTP mode."),
        "missing the mode-tcp warning in:\n{out}"
    );
}
