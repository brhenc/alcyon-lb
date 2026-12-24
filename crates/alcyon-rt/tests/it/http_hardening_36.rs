// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
//! `http-hardening` as HAProxy 3.6-dev1 ships it: the six options added in
//! 3.6 (rows 14-19), the new implicit `basic-web` profile, and the widened
//! `untrusted` default (rows 5, 6, 14, 15, 16 on). All expectations below were
//! measured on 3.6-dev1-c28e778eb via `show http-hardening` over the stats
//! socket and live traffic.
//!
//! Every test here passes on Alcyon. Set `T281_ORACLE=/path/to/haproxy` to run
//! these tests against `HAProxy`: it passes all.

use crate::common;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};
use tempfile::NamedTempFile;

fn bin() -> std::path::PathBuf {
    std::env::var("T281_ORACLE")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|_| std::path::PathBuf::from(env!("CARGO_BIN_EXE_alcyon")))
}

/// Echo backend: reads one request head, replies 200 with the head as the body
/// so a test can see exactly which headers the proxy forwarded.
fn echo_head_server(port: u16) -> SocketAddr {
    let listener = TcpListener::bind(("127.0.0.1", port)).expect("bind echo");
    let addr = listener.local_addr().expect("echo addr");
    thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut s) = stream else { continue };
            let mut buf = vec![0u8; 8192];
            let mut total = 0usize;
            loop {
                let n = match s.read(&mut buf[total..]) {
                    Ok(0) => break,
                    Ok(n) => n,
                    Err(_) => break,
                };
                total += n;
                if buf[..total].windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
            }
            let head_end = buf[..total]
                .windows(4)
                .position(|w| w == b"\r\n\r\n")
                .map(|i| i + 4)
                .unwrap_or(total);
            let body = String::from_utf8_lossy(&buf[..head_end]).into_owned();
            let resp = format!("HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}", body.len(), body);
            let _ = s.write_all(resp.as_bytes());
            let _ = s.shutdown(std::net::Shutdown::Both);
        }
    });
    addr
}

/// Backend that answers with a fixed response head chosen by the request path, mirroring the
/// 3.6-dev1 probe of the `res` rows 15/16: `/ok` -> 200, `/oor` -> 999 (out-of-range status,
/// row 16), `/forbid` -> 204 + Content-Length, `/forbid-te` -> 204 + Transfer-Encoding. The 204
/// responses carry no body, exactly like the oracle: a server profile with rows 15/16 on rejects
/// them (502); a server without them forwards the 204 with the body-less headers stripped.
fn path_backend(port: u16) -> SocketAddr {
    let listener = TcpListener::bind(("127.0.0.1", port)).expect("bind path");
    let addr = listener.local_addr().expect("path addr");
    thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut s) = stream else { continue };
            let mut buf = vec![0u8; 8192];
            let mut total = 0usize;
            loop {
                let n = match s.read(&mut buf[total..]) {
                    Ok(0) => break,
                    Ok(n) => n,
                    Err(_) => break,
                };
                total += n;
                if buf[..total].windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
            }
            let path = path_of(&buf[..total]);
            let resp = match path {
                b"/oor" => "HTTP/1.1 999 X\r\nContent-Length: 0\r\n\r\n",
                b"/forbid" => "HTTP/1.1 204 No Content\r\nContent-Length: 3\r\n\r\n",
                b"/forbid-te" => "HTTP/1.1 204 No Content\r\nTransfer-Encoding: chunked\r\n\r\n",
                b"/ok" => "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello",
                _ => "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            };
            let _ = s.write_all(resp.as_bytes());
            let _ = s.shutdown(std::net::Shutdown::Both);
        }
    });
    addr
}

/// The request target of a request head (the path of the request line).
fn path_of(head: &[u8]) -> &[u8] {
    let line_end = head.iter().position(|b| *b == b'\n').unwrap_or(head.len());
    let first = &head[..line_end];
    let sp = first.iter().position(|b| *b == b' ').unwrap_or(first.len());
    if sp == first.len() {
        return &[];
    }
    let rest = &first[sp + 1..];
    let sp = rest.iter().position(|b| *b == b' ').unwrap_or(rest.len());
    &rest[..sp]
}

/// The status code of a response, from its status line (`HTTP/1.1 <code> ...`).
fn status_code(resp: &str) -> u32 {
    resp.split_whitespace().nth(1).and_then(|s| s.parse::<u32>().ok()).unwrap_or(0)
}

/// One `server` line, with an optional per-server option (e.g. `http-hardening untrusted`).
fn server_line(name: &str, be: u16, server_opt: &str) -> String {
    if server_opt.is_empty() {
        format!("    server {name} 127.0.0.1:{be}")
    } else {
        format!("    server {name} 127.0.0.1:{be} {server_opt}")
    }
}

fn build_config(
    sock: &std::path::Path,
    bind_opt: &str,
    fe: u16,
    extra: &str,
    server_block: &str,
) -> String {
    let bind_line = if bind_opt.is_empty() {
        format!("    bind 127.0.0.1:{fe}")
    } else {
        format!("    bind 127.0.0.1:{fe} {bind_opt}")
    };
    format!(
        "global\n    stats socket {s} level admin\n    thread-groups 1\ndefaults\n    mode http\n    timeout client 5s\n    timeout server 5s\n    timeout connect 2s\n{extra}frontend f\n{bind_line}\n    mode http\n    default_backend b\nbackend b\n    mode http\n{server_block}\n",
        s = sock.display(),
        extra = extra,
        bind_line = bind_line,
        server_block = server_block,
    )
}

struct Harness {
    child: std::process::Child,
    sock: std::path::PathBuf,
    fe: SocketAddr,
    _tmp: NamedTempFile,
}

impl Harness {
    fn start(bind_opt: &str, extra: &str) -> Harness {
        Self::start_with(bind_opt, extra, echo_head_server, |be| server_line("s1", be[0], ""), 1)
    }

    /// Like `start`, but with a server-level `http-hardening` profile and a path-based
    /// backend, so the `res` rows 15/16 can be driven by live traffic.
    fn start_path(bind_opt: &str, extra: &str, server_opt: &str) -> Harness {
        Self::start_with(bind_opt, extra, path_backend, |be| server_line("s1", be[0], server_opt), 1)
    }

    /// Like `start_path`, but with two `path_backend` servers behind `balance roundrobin` and
    /// per-server options, so the `http-hardening` profile is proven to be per server.
    fn start_path_rr(bind_opt: &str, extra: &str, server_opts: [&str; 2]) -> Harness {
        Self::start_with(bind_opt, extra, path_backend, |be| {
            format!(
                "    balance roundrobin\n{}\n{}",
                server_line("s1", be[0], server_opts[0]),
                server_line("s2", be[1], server_opts[1])
            )
        }, 2)
    }

    fn start_with(
        bind_opt: &str,
        extra: &str,
        backend: fn(u16) -> SocketAddr,
        build_server_block: impl Fn(&[u16]) -> String,
        num_servers: usize,
    ) -> Harness {
        let _g = BUFSIZE.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let sock = std::env::temp_dir().join(format!("alcyon_hardening36_{}_{}.sock", std::process::id(), seq()));
        let _ = std::fs::remove_file(&sock);
        let fe = common::reserve_port();
        let be_ports: Vec<u16> = (0..num_servers).map(|_| common::reserve_port()).collect();
        for &be in &be_ports {
            let _addr = backend(be);
        }
        let server_block = build_server_block(&be_ports);
        let cfg = build_config(&sock, bind_opt, fe, extra, &server_block);
        let tmp = NamedTempFile::new().expect("temp config");
        {
            use std::io::Write as _;
            tmp.as_file().write_all(cfg.as_bytes()).expect("write config");
        }
        let child = Command::new(bin())
            .arg("-f")
            .arg(tmp.path())
            .arg("-d")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn proxy");
        let deadline = Instant::now() + Duration::from_secs(10);
        while !sock.exists() && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(20));
        }
        assert!(sock.exists(), "stats socket did not appear");
        assert!(common::wait_config(&cfg), "the proxy never listened on all of its sockets");
        Harness {
            child,
            sock,
            fe: SocketAddr::from(([127, 0, 0, 1], fe)),
            _tmp: tmp,
        }
    }

    fn cli(&self, cmd: &str) -> String {
        let mut last = String::new();
        for _ in 0..5 {
            let Ok(mut stream) = std::os::unix::net::UnixStream::connect(&self.sock) else {
                thread::sleep(Duration::from_millis(20));
                continue;
            };
            stream.set_read_timeout(Some(Duration::from_secs(2))).expect("timeout");
            if stream.write_all(format!("{cmd}\n").as_bytes()).is_err() {
                continue;
            }
            let mut out = String::new();
            let _ = stream.read_to_string(&mut out);
            if out.ends_with("\n\n") {
                return out;
            }
            last = out;
            thread::sleep(Duration::from_millis(10));
        }
        last
    }

    fn exchange(&self, req: &[u8]) -> String {
        let mut stream = TcpStream::connect(self.fe).expect("connect frontend");
        stream.set_read_timeout(Some(Duration::from_secs(5))).expect("timeout");
        stream.write_all(req).expect("send request");
        let mut buf = Vec::new();
        let mut chunk = [0u8; 4096];
        loop {
            match stream.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => buf.extend_from_slice(&chunk[..n]),
                Err(_) => break,
            }
        }
        String::from_utf8_lossy(&buf).into_owned()
    }
}

impl Drop for Harness {
    fn drop(&mut self) {
        common::stop(&mut self.child);
        let _ = std::fs::remove_file(&self.sock);
    }
}

static BUFSIZE: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn seq() -> u32 {
    static SEQ: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
}

fn assert_rows(out: &str, expected: &[(u32, &str, &str, &str)]) {
    let lines: Vec<&str> = out.lines().filter(|l| !l.is_empty()).collect();
    assert_eq!(lines.len(), expected.len(), "expected {} rows, got {out:?}", expected.len());
    for (i, (n, name, dir, state)) in expected.iter().enumerate() {
        let label = format!("{n:2} {name}");
        let line = format!("{label:<45}{dir:<5}{state}");
        assert_eq!(lines[i], line, "row {n} mismatch in {out:?}");
    }
}

const NEW_ROWS: &[(u32, &str, &str)] = &[
    (14, "reject-duplicate-content-length", "-"),
    (15, "reject-forbidden-payload", "res"),
    (16, "reject-out-of-range-status", "res"),
    (17, "reject-advanced-methods", "req"),
    (18, "reject-unexpected-request-payload", "req"),
    (19, "reject-unexpected-request-upgrade", "req"),
];

#[test]
fn show_lists_basic_web() {
    let h = Harness::start("http-hardening untrusted", "");
    let _ = h.cli("expert-mode on");
    assert_eq!(
        h.cli("show http-hardening"),
        "untrusted (implicit)\ntrusted (implicit)\nbasic-web (implicit)\n\n"
    );
}

#[test]
fn show_untrusted_3_6_defaults() {
    let h = Harness::start("http-hardening untrusted", "");
    let _ = h.cli("expert-mode on");
    let mut expected: Vec<(u32, &str, &str, &str)> = vec![
        (1, "reject-duplicate-host-header", "req", "off"),
        (2, "reject-lowercase-method", "req", "on"),
        (3, "reject-underscore-in-header-name", "-", "off"),
        (4, "reject-underscore-in-trailer-name", "-", "off"),
        (5, "delete-underscore-in-header-name", "-", "on"),
        (6, "delete-underscore-in-trailer-name", "-", "on"),
        (7, "delete-unregistered-header-fields", "-", "off"),
        (8, "delete-unregistered-trailer-fields", "-", "off"),
        (9, "delete-all-trailer-fields", "-", "off"),
        (10, "reject-header-trailer-folding", "-", "on"),
        (11, "reject-ctl-in-header-trailer", "-", "on"),
        (12, "reject-content-length-with-te", "-", "on"),
        (13, "reject-content-length-leading-zero", "-", "on"),
    ];
    for (n, name, dir) in &NEW_ROWS[..3] {
        expected.push((*n, name, dir, "on"));
    }
    for (n, name, dir) in &NEW_ROWS[3..] {
        expected.push((*n, name, dir, "off"));
    }
    assert_rows(&h.cli("show http-hardening untrusted"), &expected);
}

#[test]
fn show_basic_web_defaults() {
    let h = Harness::start("http-hardening basic-web", "");
    let _ = h.cli("expert-mode on");
    let mut expected: Vec<(u32, &str, &str, &str)> = vec![
        (1, "reject-duplicate-host-header", "req", "off"),
        (2, "reject-lowercase-method", "req", "on"),
        (3, "reject-underscore-in-header-name", "-", "off"),
        (4, "reject-underscore-in-trailer-name", "-", "off"),
        (5, "delete-underscore-in-header-name", "-", "on"),
        (6, "delete-underscore-in-trailer-name", "-", "on"),
        (7, "delete-unregistered-header-fields", "-", "on"),
        (8, "delete-unregistered-trailer-fields", "-", "on"),
        (9, "delete-all-trailer-fields", "-", "on"),
        (10, "reject-header-trailer-folding", "-", "on"),
        (11, "reject-ctl-in-header-trailer", "-", "on"),
        (12, "reject-content-length-with-te", "-", "on"),
        (13, "reject-content-length-leading-zero", "-", "on"),
    ];
    for (n, name, dir) in NEW_ROWS {
        expected.push((*n, name, dir, "on"));
    }
    assert_rows(&h.cli("show http-hardening basic-web"), &expected);
}

#[test]
fn show_trusted_all_off_3_6() {
    let h = Harness::start("http-hardening trusted", "");
    let _ = h.cli("expert-mode on");
    let mut expected: Vec<(u32, &str, &str, &str)> = vec![
        (1, "reject-duplicate-host-header", "req", "off"),
        (2, "reject-lowercase-method", "req", "off"),
        (3, "reject-underscore-in-header-name", "-", "off"),
        (4, "reject-underscore-in-trailer-name", "-", "off"),
        (5, "delete-underscore-in-header-name", "-", "off"),
        (6, "delete-underscore-in-trailer-name", "-", "off"),
        (7, "delete-unregistered-header-fields", "-", "off"),
        (8, "delete-unregistered-trailer-fields", "-", "off"),
        (9, "delete-all-trailer-fields", "-", "off"),
        (10, "reject-header-trailer-folding", "-", "off"),
        (11, "reject-ctl-in-header-trailer", "-", "off"),
        (12, "reject-content-length-with-te", "-", "off"),
        (13, "reject-content-length-leading-zero", "-", "off"),
    ];
    for (n, name, dir) in NEW_ROWS {
        expected.push((*n, name, dir, "off"));
    }
    assert_rows(&h.cli("show http-hardening trusted"), &expected);
}

#[test]
fn set_new_rows_by_name_and_number() {
    let h = Harness::start("http-hardening untrusted", "");
    let _ = h.cli("expert-mode on");
    assert_eq!(h.cli("set http-hardening untrusted reject-duplicate-content-length off"), "\n");
    assert_eq!(h.cli("set http-hardening untrusted reject-advanced-methods off"), "\n");
    assert_eq!(h.cli("set http-hardening untrusted 19 off"), "\n");
    assert_eq!(h.cli("set http-hardening untrusted 18 on"), "\n");
    let rows = h.cli("show http-hardening untrusted");
    assert!(rows.lines().any(|l| l.contains("reject-duplicate-content-length") && l.trim_end().ends_with("off")),
        "row 14 must show off: {rows:?}");
    assert!(rows.lines().any(|l| l.contains("reject-advanced-methods") && l.trim_end().ends_with("off")),
        "row 17 must show off: {rows:?}");
    assert!(rows.lines().any(|l| l.contains("reject-unexpected-request-upgrade") && l.trim_end().ends_with("off")),
        "row 19 must show off: {rows:?}");
    assert!(rows.lines().any(|l| l.contains("reject-unexpected-request-payload") && l.trim_end().ends_with("on")),
        "row 18 must show on: {rows:?}");
    assert_eq!(h.cli("set http-hardening untrusted reject-out-of-range-status on"), "\n");
    assert_eq!(h.cli("set http-hardening untrusted reject-forbidden-payload off"), "\n");
    let rows = h.cli("show http-hardening untrusted");
    assert!(rows.lines().any(|l| l.contains("reject-out-of-range-status") && l.trim_end().ends_with("on")),
        "row 16 must show on: {rows:?}");
    assert!(rows.lines().any(|l| l.contains("reject-forbidden-payload") && l.trim_end().ends_with("off")),
        "row 15 must show off: {rows:?}");
}

#[test]
fn set_all_on_turns_new_rows_on() {
    let h = Harness::start("http-hardening untrusted", "");
    let _ = h.cli("expert-mode on");
    assert_eq!(h.cli("set http-hardening untrusted all off"), "\n");
    assert_eq!(h.cli("set http-hardening untrusted all on"), "\n");
    let rows = h.cli("show http-hardening untrusted");
    let lines: Vec<&str> = rows.lines().filter(|l| !l.is_empty()).collect();
    assert_eq!(lines.len(), 19, "expected 19 rows after `all on`, got {rows:?}");
    for line in &lines {
        assert!(line.trim_end().ends_with("on"), "every row must be on: {line:?}");
    }
}

fn check_config(cfg: &str) -> bool {
    let tmp = NamedTempFile::new().expect("temp config");
    {
        use std::io::Write as _;
        tmp.as_file().write_all(cfg.as_bytes()).expect("write config");
    }
    Command::new(bin())
        .args(["-c", "-f"])
        .arg(tmp.path())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

#[test]
fn config_accepts_new_keywords() {
    let cfg = "global\n    thread-groups 1\nhttp-hardening p\n    reject-duplicate-content-length on\n    reject-forbidden-payload on\n    reject-out-of-range-status off\n    reject-advanced-methods on\n    reject-unexpected-request-payload on\n    reject-unexpected-request-upgrade on\nfrontend f\n    bind 127.0.0.1:18081 http-hardening p\n    default_backend b\nbackend b\n    server s1 127.0.0.1:18082\n";
    assert!(check_config(cfg), "3.6 config with rows 14-19 must load");
}

#[test]
fn config_accepts_basic_web_and_from() {
    let cfg1 = "global\n    thread-groups 1\nfrontend f\n    bind 127.0.0.1:18081 http-hardening basic-web\n    default_backend b\nbackend b\n    server s1 127.0.0.1:18082\n";
    assert!(check_config(cfg1), "bind http-hardening basic-web must load");
    let cfg2 = "global\n    thread-groups 1\nhttp-hardening p from basic-web\n    reject-advanced-methods off\nfrontend f\n    bind 127.0.0.1:18081 http-hardening p\n    default_backend b\nbackend b\n    server s1 127.0.0.1:18082\n";
    assert!(check_config(cfg2), "http-hardening p from basic-web must load");
}

#[test]
fn traffic_untrusted_deletes_underscore_header_by_default() {
    let h = Harness::start("http-hardening untrusted", "");
    let resp = h.exchange(b"GET / HTTP/1.1\r\nhost: x\r\nX_Foo: bar\r\n\r\n");
    assert!(resp.contains("200"), "request must succeed: {resp:?}");
    assert!(!resp.to_lowercase().contains("x_foo"), "untrusted default must delete X_Foo (row 5): {resp:?}");
}

#[test]
fn traffic_basic_web_deletes_unregistered_header() {
    let h = Harness::start("http-hardening basic-web", "");
    let resp = h.exchange(b"GET / HTTP/1.1\r\nhost: x\r\nX-Custom: 1\r\n\r\n");
    assert!(resp.contains("200"), "request must succeed: {resp:?}");
    assert!(!resp.contains("X-Custom"), "basic-web must delete unregistered X-Custom (row 7): {resp:?}");
}

#[test]
fn traffic_auto_from_local_client_keeps_underscore_header() {
    // Measured on 3.6-dev1: `http-hardening auto` from 127.0.0.1 resolves to
    // `trusted` (fs.hdng.found=20, fixed=0) and the header reaches the backend.
    // A non-local source resolves to `untrusted` (fixed=16) and the header is
    // dropped; that side is covered by the classifier unit tests, as a
    // non-local source address needs a host-specific interface.
    let h = Harness::start("http-hardening auto", "");
    let resp = h.exchange(b"GET / HTTP/1.1\r\nhost: x\r\nX_Foo: bar\r\n\r\n");
    assert!(resp.contains("200"), "request must succeed: {resp:?}");
    assert!(resp.to_lowercase().contains("x_foo"),
        "auto from a local client must keep X_Foo (trusted): {resp:?}");
}

#[test]
fn config_accepts_auto_on_bind_server_and_default_server() {
    // Measured on 3.6-dev1: `auto` is accepted on a bind and on a server
    // (and `default-server`); a server `auto` keeps the profile unset, so the
    // backend connection resolves to `trusted`.
    let cfg = "global\n    thread-groups 1\nfrontend f\n    bind 127.0.0.1:18081 http-hardening auto\n    default_backend b\nbackend b\n    default-server http-hardening auto\n    server s1 127.0.0.1:18082 http-hardening auto\n";
    assert!(check_config(cfg), "`http-hardening auto` on bind, server and default-server must load");
}

/// Measured on 3.6-dev1, 2026-12-21: an `http-hardening basic-web` section is not the
/// implicit profile reopened (only `untrusted` and `trusted` are, `cfg_parse_http_hardening`):
/// it is a new profile under that name, with every option off, and the listing drops the
/// implicit `basic-web`. `from basic-web` is then no self-inheritance: it copies the implicit
/// profile, whose 16 `on` rows (2 and 5-19) the new one shows.
#[test]
fn a_basic_web_section_is_a_new_profile_as_haproxy_parses_it() {
    let rows_on = |out: &str| out.lines().filter(|l| l.ends_with(" on")).count();
    let h = Harness::start("http-hardening basic-web", "http-hardening basic-web\n");
    let _ = h.cli("expert-mode on");
    assert_eq!(h.cli("show http-hardening"), "untrusted (implicit)\ntrusted (implicit)\nbasic-web\n\n");
    let shown = h.cli("show http-hardening basic-web");
    assert_eq!(shown.lines().filter(|l| l.ends_with(" off")).count(), 19, "{shown}");
    drop(h);

    let h = Harness::start("http-hardening basic-web", "http-hardening basic-web from basic-web\n");
    let _ = h.cli("expert-mode on");
    let shown = h.cli("show http-hardening basic-web");
    assert_eq!(rows_on(&shown), 16, "{shown}");
}

/// Measured on 3.6-dev1, 2026-12-21: `http-hardening` on a *server* applies the response rows
/// 15/16 to the backend response — a 999 status (row 16) and a 204 with a payload (row 15) are
/// rejected with 502, while a normal 200 passes.
#[test]
fn traffic_server_untrusted_rejects_response_rows() {
    let h = Harness::start_path("", "", "http-hardening untrusted");
    let ok = h.exchange(b"GET /ok HTTP/1.1\r\nhost: x\r\nconnection: close\r\n\r\n");
    assert_eq!(status_code(&ok), 200, "a 200 response must pass a server profile: {ok:?}");
    let oor = h.exchange(b"GET /oor HTTP/1.1\r\nhost: x\r\nconnection: close\r\n\r\n");
    assert_eq!(status_code(&oor), 502, "a 999 status must be rejected as 502 (row 16): {oor:?}");
    let forbid = h.exchange(b"GET /forbid HTTP/1.1\r\nhost: x\r\nconnection: close\r\n\r\n");
    assert_eq!(status_code(&forbid), 502, "a 204+Content-Length must be rejected as 502 (row 15): {forbid:?}");
    let forbid_te = h.exchange(b"GET /forbid-te HTTP/1.1\r\nhost: x\r\nconnection: close\r\n\r\n");
    assert_eq!(status_code(&forbid_te), 502, "a 204+Transfer-Encoding must be rejected as 502 (row 15): {forbid_te:?}");
}

/// Measured on 3.6-dev1, 2026-12-21: a server-level `http-hardening trusted` has rows 15/16 off,
/// so the same backend responses pass through (the 204's body-less headers are stripped).
#[test]
fn traffic_server_trusted_allows_response_rows() {
    let h = Harness::start_path("", "", "http-hardening trusted");
    let oor = h.exchange(b"GET /oor HTTP/1.1\r\nhost: x\r\nconnection: close\r\n\r\n");
    assert_eq!(status_code(&oor), 999, "a 999 status must pass through with rows off: {oor:?}");
    let forbid = h.exchange(b"GET /forbid HTTP/1.1\r\nhost: x\r\nconnection: close\r\n\r\n");
    assert_eq!(status_code(&forbid), 204, "a 204+Content-Length must pass through with rows off: {forbid:?}");
    let forbid_te = h.exchange(b"GET /forbid-te HTTP/1.1\r\nhost: x\r\nconnection: close\r\n\r\n");
    assert_eq!(status_code(&forbid_te), 204, "a 204+Transfer-Encoding must pass through with rows off: {forbid_te:?}");
}

/// Measured on 3.6-dev1, 2026-12-21: `http-hardening` on a *bind* applies only to the request
/// side; rows 15/16 (response checks) are NOT applied to the backend response when the server has
/// no profile of its own, even though the bind is `untrusted`.
#[test]
fn traffic_bind_untrusted_does_not_reject_response_rows() {
    let h = Harness::start_path("http-hardening untrusted", "", "");
    let oor = h.exchange(b"GET /oor HTTP/1.1\r\nhost: x\r\nconnection: close\r\n\r\n");
    assert_eq!(status_code(&oor), 999, "bind hardening must not reject a 999 response (row 16 is server-side): {oor:?}");
    let forbid = h.exchange(b"GET /forbid HTTP/1.1\r\nhost: x\r\nconnection: close\r\n\r\n");
    assert_eq!(status_code(&forbid), 204, "bind hardening must not reject a 204+Content-Length (row 15 is server-side): {forbid:?}");
}

/// Measured on 3.6-dev1, 2026-12-21: `http-hardening` on a *server* is per server, not per
/// backend. With `balance roundrobin` and two `path_backend` servers, only `s1` carries
/// `http-hardening untrusted` (rows 15/16 on) while `s2` has no profile. The `/oor` response
/// (a 999 status, row 16) is rejected as 502 only when round-robin sends it to `s1`; `s2`
/// forwards it as 999. Four requests over four new connections therefore yield exactly two 502s
/// and two 999s — a single backend-wide profile would give four 502s or four 999s.
#[test]
fn traffic_server_hardening_is_per_server() {
    let h = Harness::start_path_rr("", "", ["http-hardening untrusted", ""]);
    let req = b"GET /oor HTTP/1.1\r\nhost: x\r\nconnection: close\r\n\r\n";
    let mut codes: Vec<u32> = Vec::with_capacity(4);
    for _ in 0..4 {
        let resp = h.exchange(req);
        codes.push(status_code(&resp));
    }
    codes.sort_unstable();
    assert_eq!(codes, vec![502, 502, 999, 999], "the profile must be per server (2x502 from s1, 2x999 from s2): {codes:?}");
}

/// The listing order, measured on 3.6-dev1 (`cli_io_handler_show_http_hardening`): the
/// implicit profiles no section redefined come first, in their own order, then the
/// configured ones by name, a redefined implicit profile among them.
#[test]
fn show_lists_implicit_profiles_first_then_the_configured_by_name() {
    let sections = "http-hardening zeta\nhttp-hardening trusted\nhttp-hardening alpha\n";
    let h = Harness::start("http-hardening zeta", sections);
    let _ = h.cli("expert-mode on");
    assert_eq!(h.cli("show http-hardening"), "untrusted (implicit)\nbasic-web (implicit)\nalpha\ntrusted\nzeta\n\n");
}

/// An option name close to a known one is offered back, on the CLI and in the
/// configuration, and the option is judged before `on`/`off` (`find_word_index_in_array`,
/// measured on 3.6-dev1).
#[test]
fn a_misspelt_option_gets_a_hint() {
    let h = Harness::start("", "");
    let _ = h.cli("expert-mode on");
    let hint = "Unknown http-hardening option. Maybe you meant 'reject-lowercase-method' ?\n\n";
    assert_eq!(h.cli("set http-hardening trusted reject-lowercase-meth on"), hint);
    assert_eq!(h.cli("set http-hardening trusted reject-lowercase-meth maybe"), hint);
    assert_eq!(h.cli("set http-hardening trusted zz on"), "Unknown http-hardening option.\n\n");
    assert_eq!(h.cli("set http-hardening trusted all maybe"), "Expects 'on' or 'off'.\n\n");
}
