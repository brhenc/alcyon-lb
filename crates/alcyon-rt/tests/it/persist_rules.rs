// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
//! The backend `force-persist` and `ignore-persist` keywords, as HAProxy runs them
//! (`proxy_parse_persist` in `src/cfgparse-listen.c`, the rules evaluated in
//! `src/stream.c` and the `SF_FORCE_PRST`/`SF_IGNORE_PRST` flags read in `src/http_ana.c`,
//! `src/backend.c` and `src/queue.c`).
//!
//! Every expected value below was measured on the reference binary, `HAProxy 3.5-dev11`
//! (`/var/tmp/qwen-next-eval/oracle/haproxy`), on 2026-11-29. The origins `o1`/`o2`/`o3`
//! answer `200` with `X-Server: <name>` and `X-Got-Cookie: <the Cookie header(s) received,
//! joined by " | ", or "->`; nothing listens on the port named for the "down" server.
//! Each request is a fresh `GET /<path>` with `Connection: close` unless a row says
//! otherwise.
//!
//! `force-persist if <cond>`: a request whose persistence cookie names a server that is
//! down by its health check or in maintenance (`disabled`) still goes to that server, and
//! the final redispatch is disabled even with `option redispatch`.
//! `ignore-persist if <cond>`: the persistence cookie is ignored (the request is
//! load-balanced as if it had no cookie), and the cookie is not inserted in the response.
//!
//! `T281_ORACLE=/path/to/haproxy` runs the same rows against `HAProxy`: it passes all.

use crate::common;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::Duration;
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

/// An origin that answers every request as the module documentation describes.
fn server(name: &'static str) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    thread::spawn(move || {
        for c in listener.incoming().flatten() {
            thread::spawn(move || handle_origin(c, name));
        }
    });
    addr
}

fn handle_origin(mut c: TcpStream, name: &'static str) {
    c.set_read_timeout(Some(Duration::from_secs(3))).ok();
    let mut buf = Vec::new();
    let mut chunk = [0u8; 65536];
    while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
        match c.read(&mut chunk) {
            Ok(n) if n > 0 => buf.extend_from_slice(&chunk[..n]),
            _ => return,
        }
    }
    let head = String::from_utf8_lossy(&buf).into_owned();
    let cookies: Vec<&str> = head
        .lines()
        .skip(1)
        .filter_map(|l| l.split_once(':'))
        .filter(|(k, _)| k.trim().eq_ignore_ascii_case("cookie"))
        .map(|(_, v)| v.trim())
        .collect();
    let got = if cookies.is_empty() { "-".to_string() } else { cookies.join(" | ") };
    let body = "ok";
    let resp = format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nX-Server: {name}\r\nX-Got-Cookie: {got}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = c.write_all(resp.as_bytes());
    let _ = c.flush();
    let _ = c.shutdown(std::net::Shutdown::Both);
}

/// A port nothing listens on (bind, capture, close): the health check's connect fails.
fn closed_port() -> String {
    let l = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = l.local_addr().expect("addr");
    drop(l);
    format!("127.0.0.1:{}", addr.port())
}

/// Starts the proxy (the oracle when `T281_ORACLE` is set) with `cfg`, `{fe}` replaced by the
/// frontend address, `{s1}`/`{s2}` by live origins, and `{s3}` by a port with nothing
/// listening (the "down" server).
fn start(cfg: &str) -> Proxy {
    let fe = common::reserve_addr();
    let mut text = cfg.replace("{fe}", &fe.to_string());
    for (name, origin) in [("s1", "o1"), ("s2", "o2")] {
        let pat = format!("{{{name}}}");
        if text.contains(&pat) {
            text = text.replace(&pat, &server(origin).to_string());
        }
    }
    // `{s3}` always names the down server: a port nothing listens on.
    if text.contains("{s3}") {
        text = text.replace("{s3}", &closed_port());
    }
    let mut f = NamedTempFile::new().expect("tmp");
    f.write_all(text.as_bytes()).expect("write cfg");
    let child = Command::new(bin())
        .arg("-f")
        .arg(f.path())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn");
    let proxy = Proxy { child, fe, _cfg: f };
    assert!(
        common::wait_listening(fe),
        "never listened on {fe} with:\n{text}"
    );
    proxy
}

/// One complete HTTP response, read by its `Content-Length`.
fn read_response(s: &mut TcpStream) -> (String, Vec<(String, String)>, String) {
    let mut buf = Vec::new();
    let mut byte = [0u8; 1];
    while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
        match s.read(&mut byte) {
            Ok(1) => buf.push(byte[0]),
            _ => return (String::new(), Vec::new(), String::new()),
        }
    }
    let pos = buf.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    let head = String::from_utf8_lossy(&buf[..pos]).into_owned();
    let lines: Vec<&str> = head.lines().collect();
    let status = lines.first().copied().unwrap_or("").to_string();
    let mut headers = Vec::new();
    for l in lines.iter().skip(1) {
        if let Some((k, v)) = l.split_once(':') {
            headers.push((k.trim().to_string(), v.trim().to_string()));
        }
    }
    let cl = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
        .and_then(|(_, v)| v.parse::<usize>().ok())
        .unwrap_or(0);
    let mut body = buf[pos + 4..].to_vec();
    while body.len() < cl {
        match s.read(&mut byte) {
            Ok(1) => body.push(byte[0]),
            _ => break,
        }
    }
    let body = String::from_utf8_lossy(&body[..body.len().min(cl)]).into_owned();
    (status, headers, body)
}

/// `GET <path>` with an optional `Cookie:` header and extra request headers, on a fresh
/// connection. Returns the status line, the `X-Server` header and the `Set-Cookie` header
/// values (empty when the proxy sent none).
fn get(
    proxy: &Proxy,
    path: &str,
    cookie: Option<&str>,
    extra: &[(&str, &str)],
) -> (String, String, Vec<String>) {
    let mut s = TcpStream::connect(proxy.fe).expect("connect");
    s.set_read_timeout(Some(Duration::from_secs(5))).expect("timeout");
    let mut req = format!("GET {path} HTTP/1.1\r\nHost: l\r\n");
    if let Some(c) = cookie {
        req.push_str(&format!("Cookie: {c}\r\n"));
    }
    for (k, v) in extra {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("Connection: close\r\n\r\n");
    s.write_all(req.as_bytes()).expect("send");
    let (status, headers, _body) = read_response(&mut s);
    let server = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("x-server"))
        .map(|(_, v)| v.clone())
        .unwrap_or_default();
    let set_cookie = headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("set-cookie"))
        .map(|(_, v)| v.clone())
        .collect();
    (status, server, set_cookie)
}

/// Two requests on one connection (the second reuses the first's). Returns each row's
/// (status, server, set_cookie).
fn get_keepalive(
    proxy: &Proxy,
    reqs: &[(&str, Option<&str>, &[(&str, &str)])],
) -> Vec<(String, String, Vec<String>)> {
    let mut s = TcpStream::connect(proxy.fe).expect("connect");
    s.set_read_timeout(Some(Duration::from_secs(5))).expect("timeout");
    let mut out = Vec::new();
    for (path, cookie, extra) in reqs {
        let mut req = format!("GET {path} HTTP/1.1\r\nHost: l\r\n");
        if let Some(c) = cookie {
            req.push_str(&format!("Cookie: {c}\r\n"));
        }
        for (k, v) in extra.iter() {
            req.push_str(&format!("{k}: {v}\r\n"));
        }
        req.push_str("\r\n");
        s.write_all(req.as_bytes()).expect("send");
        let (status, headers, _body) = read_response(&mut s);
        let server = headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("x-server"))
            .map(|(_, v)| v.clone())
            .unwrap_or_default();
        let set_cookie = headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case("set-cookie"))
            .map(|(_, v)| v.clone())
            .collect();
        out.push((status, server, set_cookie));
    }
    out
}

/// `bin -c -f` on `cfg`: whether it loaded and the combined output.
fn check_cfg(cfg: &str) -> (bool, String) {
    let mut f = NamedTempFile::new().expect("tmp");
    f.write_all(cfg.as_bytes()).expect("write cfg");
    let out = Command::new(bin())
        .arg("-c")
        .arg("-f")
        .arg(f.path())
        .output()
        .expect("run -c");
    (
        out.status.success(),
        format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        ),
    )
}

/// Asserts the combined output contains every string in `want` (and, when `refused`,
/// that the command failed; when `ok`, that it succeeded).
fn check(cfg: &str, ok: bool, want: &[&str]) {
    let (success, text) = check_cfg(cfg);
    assert_eq!(success, ok, "[{cfg}] expected success={ok}, got\n{text}");
    for w in want {
        assert!(
            text.contains(w),
            "[{cfg}] expected output to contain {w:?}, got\n{text}"
        );
    }
}

/// `thread-groups 1` keeps the oracle (HAProxy) on a single thread group so the round-robin
/// ordering is deterministic; Alcyon accepts it as an inert default.
const DEFAULTS: &str = "global\n  thread-groups 1\ndefaults\n  mode http\n  timeout connect 1s\n  timeout client 5s\n  timeout server 5s\n";

/// Config A: `force-persist` in backend `b`, `ignore-persist` in backend `bi`; `s2`
/// disabled. Rows 1-7.
#[test]
fn config_a() {
    let cfg = format!(
        "{DEFAULTS}\nfrontend f\n  bind {{fe}}\n  use_backend bi if {{ path_beg /i }}\n  \
         default_backend b\nbackend b\n  balance roundrobin\n  cookie SRV insert indirect \
         nocache\n  force-persist if {{ req.hdr(x-force) -m found }}\n  server s1 {{s1}} cookie \
         c1\n  server s2 {{s2}} cookie c2 disabled\nbackend bi\n  balance roundrobin\n  cookie \
         SRV insert indirect nocache\n  ignore-persist if {{ path_end .css }}\n  server s1 \
         {{s1}} cookie c1\n  server s2 {{s2}} cookie c2\n",
    );
    let proxy = start(&cfg);

    // Row 1: cookie names a disabled server -> normal persistence skips it -> o1, sets c1.
    let (st, srv, set) = get(&proxy, "/a", Some("SRV=c2"), &[]);
    assert_eq!(st, "HTTP/1.1 200 OK", "[row 1] {st}");
    assert_eq!(srv, "o1", "[row 1] server={srv}");
    assert_eq!(set, vec!["SRV=c1; path=/".to_string()], "[row 1] set={set:?}");

    // Row 2: force-persist -> the disabled server s2 (o2) is used, no cookie inserted.
    let (st, srv, set) = get(&proxy, "/a", Some("SRV=c2"), &[("x-force", "1")]);
    assert_eq!(st, "HTTP/1.1 200 OK", "[row 2] {st}");
    assert_eq!(srv, "o2", "[row 2] server={srv}");
    assert_eq!(set, Vec::<String>::new(), "[row 2] set={set:?}");

    // Row 3: no cookie, force matches -> normal load-balance to o1, cookie set.
    let (st, srv, set) = get(&proxy, "/a", None, &[("x-force", "1")]);
    assert_eq!(st, "HTTP/1.1 200 OK", "[row 3] {st}");
    assert_eq!(srv, "o1", "[row 3] server={srv}");
    assert_eq!(set, vec!["SRV=c1; path=/".to_string()], "[row 3] set={set:?}");

    // Row 4: cookie names the healthy s1 (o1), force matches -> o1, no cookie (already
    // assigned by the cookie, so not re-inserted).
    let (st, srv, set) = get(&proxy, "/a", Some("SRV=c1"), &[("x-force", "1")]);
    assert_eq!(st, "HTTP/1.1 200 OK", "[row 4] {st}");
    assert_eq!(srv, "o1", "[row 4] server={srv}");
    assert_eq!(set, Vec::<String>::new(), "[row 4] set={set:?}");

    // Row 5: four requests on distinct connections, cookie -> o2 each, no cookie.
    for i in 0..4 {
        let (st, srv, set) = get(&proxy, "/i/x", Some("SRV=c2"), &[]);
        assert_eq!(st, "HTTP/1.1 200 OK", "[row 5] req {i} {st}");
        assert_eq!(srv, "o2", "[row 5] req {i} server={srv}");
        assert_eq!(set, Vec::<String>::new(), "[row 5] req {i} set={set:?}");
    }

    // Row 6: cookie ignored for .css -> round-robin o1,o2,o1,o2, no cookie.
    let want = ["o1", "o2", "o1", "o2"];
    for i in 0..4 {
        let (st, srv, set) = get(&proxy, "/i/a.css", Some("SRV=c2"), &[]);
        assert_eq!(st, "HTTP/1.1 200 OK", "[row 6] req {i} {st}");
        assert_eq!(srv, want[i], "[row 6] req {i} server={srv}");
        assert_eq!(set, Vec::<String>::new(), "[row 6] req {i} set={set:?}");
    }

    // Row 7: no cookie, .css -> round-robin (next is o1), no cookie inserted.
    let (st, srv, set) = get(&proxy, "/i/a.css", None, &[]);
    assert_eq!(st, "HTTP/1.1 200 OK", "[row 7] {st}");
    assert_eq!(srv, "o1", "[row 7] server={srv}");
    assert_eq!(set, Vec::<String>::new(), "[row 7] set={set:?}");
}

/// Config B: `force-persist` + `option redispatch` + `retries 1`; `s3` is down by its
/// health check. Rows 8-9.
#[test]
fn config_b() {
    let cfg = format!(
        "{DEFAULTS}\nfrontend f\n  bind {{fe}}\n  default_backend b\nbackend b\n  balance \
         roundrobin\n  option redispatch\n  retries 1\n  cookie SRV insert indirect nocache\n  \
         force-persist if {{ req.hdr(x-force) -m found }}\n  server s1 {{s1}} cookie c1\n  server \
         s3 {{s3}} cookie c3 check inter 200ms\n",
    );
    let proxy = start(&cfg);
    // Wait for the health check to mark s3 down (first check fails at ~200ms).
    thread::sleep(Duration::from_millis(2000));

    // Row 8: cookie names the down server -> skipped -> round-robin -> o1, sets c1.
    let (st, srv, set) = get(&proxy, "/a", Some("SRV=c3"), &[]);
    assert_eq!(st, "HTTP/1.1 200 OK", "[row 8] {st}");
    assert_eq!(srv, "o1", "[row 8] server={srv}");
    assert_eq!(set, vec!["SRV=c1; path=/".to_string()], "[row 8] set={set:?}");

    // Row 9: force-persist -> forced to the down s3, redispatch disabled -> 503.
    let (st, srv, set) = get(&proxy, "/a", Some("SRV=c3"), &[("x-force", "1")]);
    assert_eq!(st, "HTTP/1.1 503 Service Unavailable", "[row 9] {st}");
    assert_eq!(srv, "", "[row 9] server={srv}");
    assert_eq!(set, Vec::<String>::new(), "[row 9] set={set:?}");
}

/// Multiple `force-persist`/`ignore-persist` rules in one backend: the first matching
/// rule wins.
#[test]
fn multiple_rules() {
    let cfg = format!(
        "{DEFAULTS}\nfrontend f\n  bind {{fe}}\n  default_backend b\nbackend b\n  balance \
         roundrobin\n  cookie SRV insert indirect nocache\n  force-persist if \
         {{ req.hdr(x-force) -m found }}\n  ignore-persist if {{ req.hdr(x-ign) -m found }}\n  \
         server s1 {{s1}} cookie c1\n  server s2 {{s2}} cookie c2 disabled\n",
    );
    let proxy = start(&cfg);

    // Both headers: the force-persist rule (listed first) matches -> forced to o2.
    let (st, srv, set) = get(&proxy, "/a", Some("SRV=c2"), &[("x-force", "1"), ("x-ign", "1")]);
    assert_eq!(st, "HTTP/1.1 200 OK", "[multi] both {st}");
    assert_eq!(srv, "o2", "[multi] both server={srv}");
    assert_eq!(set, Vec::<String>::new(), "[multi] both set={set:?}");

    // Only x-ign: ignore-persist matches -> cookie ignored -> o1, no cookie.
    let (st, srv, set) = get(&proxy, "/a", Some("SRV=c2"), &[("x-ign", "1")]);
    assert_eq!(st, "HTTP/1.1 200 OK", "[multi] ign {st}");
    assert_eq!(srv, "o1", "[multi] ign server={srv}");
    assert_eq!(set, Vec::<String>::new(), "[multi] ign set={set:?}");

    // Only x-force: force-persist matches -> o2, no cookie.
    let (st, srv, set) = get(&proxy, "/a", Some("SRV=c2"), &[("x-force", "1")]);
    assert_eq!(st, "HTTP/1.1 200 OK", "[multi] force {st}");
    assert_eq!(srv, "o2", "[multi] force server={srv}");
    assert_eq!(set, Vec::<String>::new(), "[multi] force set={set:?}");

    // No headers: no rule matches -> cookie c2 names disabled s2 -> skipped -> o1, sets c1.
    let (st, srv, set) = get(&proxy, "/a", Some("SRV=c2"), &[]);
    assert_eq!(st, "HTTP/1.1 200 OK", "[multi] none {st}");
    assert_eq!(srv, "o1", "[multi] none server={srv}");
    assert_eq!(set, vec!["SRV=c1; path=/".to_string()], "[multi] none set={set:?}");
}

/// The flags are per-request, not sticky across a keep-alive connection: the first request
/// forces o2, the second (no force) falls back to o1 and sets the cookie.
#[test]
fn flags_not_sticky() {
    let cfg = format!(
        "{DEFAULTS}\nfrontend f\n  bind {{fe}}\n  default_backend b\nbackend b\n  balance \
         roundrobin\n  cookie SRV insert indirect nocache\n  force-persist if \
         {{ req.hdr(x-force) -m found }}\n  server s1 {{s1}} cookie c1\n  server s2 {{s2}} \
         cookie c2 disabled\n",
    );
    let proxy = start(&cfg);

    let rows = get_keepalive(
        &proxy,
        &[
            ("/a", Some("SRV=c2"), &[("x-force", "1")]),
            ("/a", Some("SRV=c2"), &[]),
        ],
    );
    assert_eq!(rows.len(), 2, "[sticky] expected 2 responses");
    // First: forced to o2, no cookie.
    assert_eq!(rows[0].0, "HTTP/1.1 200 OK", "[sticky] req1 {:?}", rows[0].0);
    assert_eq!(rows[0].1, "o2", "[sticky] req1 server={}", rows[0].1);
    assert_eq!(rows[0].2, Vec::<String>::new(), "[sticky] req1 set={:?}", rows[0].2);
    // Second: no force -> not sticky -> o1, sets cookie.
    assert_eq!(rows[1].0, "HTTP/1.1 200 OK", "[sticky] req2 {:?}", rows[1].0);
    assert_eq!(rows[1].1, "o1", "[sticky] req2 server={}", rows[1].1);
    assert_eq!(rows[1].2, vec!["SRV=c1; path=/".to_string()], "[sticky] req2 set={:?}", rows[1].2);
}

/// The load-time behaviour, each as HAProxy gives it.
#[test]
fn load_time() {
    let base = |be: &str| format!(
        "{DEFAULTS}\nfrontend f\n  bind 127.0.0.1:12700\n  default_backend be\nbackend be\n{be}\
          \n  server s1 127.0.0.1:12701\n",
    );
    let def = |line: &str| format!(
        "defaults\n  mode http\n  {line}\nfrontend f\n  bind 127.0.0.1:12700\n  default_backend \
         be\nbackend be\n  server s1 127.0.0.1:12701\n",
    );
    let fe = |line: &str| format!(
        "{DEFAULTS}\nfrontend f\n  bind 127.0.0.1:12700\n  {line}\n  default_backend be\nbackend \
         be\n  server s1 127.0.0.1:12701\n",
    );

    // Row 10: `force-persist` without `if`/`unless` in a backend -> refused.
    check(
        &base("  force-persist\n"),
        false,
        &["'force-persist' requires either 'if' or 'unless' followed by a condition."],
    );
    // Row 11: `ignore-persist` without `if`/`unless` in a backend -> refused.
    check(
        &base("  ignore-persist\n"),
        false,
        &["'ignore-persist' requires either 'if' or 'unless' followed by a condition."],
    );
    // Row 12: `force-persist TRUE` in a backend -> refused (same as row 10).
    check(
        &base("  force-persist TRUE\n"),
        false,
        &["'force-persist' requires either 'if' or 'unless' followed by a condition."],
    );
    // Row 13: `force-persist if TRUE` in defaults -> refused.
    check(
        &def("force-persist if TRUE"),
        false,
        &["'force-persist' not allowed in 'defaults' section."],
    );
    // Row 14: `ignore-persist if TRUE` in defaults -> refused.
    check(
        &def("ignore-persist if TRUE"),
        false,
        &["'ignore-persist' not allowed in 'defaults' section."],
    );
    // Row 15: `force-persist if TRUE` in a frontend -> loads with a warning.
    check(
        &fe("force-persist if TRUE"),
        true,
        &["'force-persist' ignored because frontend 'f' has no backend capability."],
    );
    // `ignore-persist if TRUE` in a frontend -> loads with a warning.
    check(
        &fe("ignore-persist if TRUE"),
        true,
        &["'ignore-persist' ignored because frontend 'f' has no backend capability."],
    );
    // `force-persist unless TRUE` in a backend -> loads cleanly.
    check(
        &base("  force-persist unless TRUE\n"),
        true,
        &[] as &[&str],
    );
}

/// `GET <path>` returning (status, server, cookie the origin saw, set_cookie values).
fn get_all(
    proxy: &Proxy,
    path: &str,
    cookie: Option<&str>,
    extra: &[(&str, &str)],
) -> (String, String, String, Vec<String>) {
    let mut s = TcpStream::connect(proxy.fe).expect("connect");
    s.set_read_timeout(Some(Duration::from_secs(5))).expect("timeout");
    let mut req = format!("GET {path} HTTP/1.1\r\nHost: l\r\n");
    if let Some(c) = cookie {
        req.push_str(&format!("Cookie: {c}\r\n"));
    }
    for (k, v) in extra {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("Connection: close\r\n\r\n");
    s.write_all(req.as_bytes()).expect("send");
    let (status, headers, _body) = read_response(&mut s);
    let server = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("x-server"))
        .map(|(_, v)| v.clone())
        .unwrap_or_default();
    let got = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("x-got-cookie"))
        .map(|(_, v)| v.clone())
        .unwrap_or_default();
    let set_cookie = headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("set-cookie"))
        .map(|(_, v)| v.clone())
        .collect();
    (status, server, got, set_cookie)
}

/// `force-persist` in a `listen` section (which has backend capability), `s2` disabled. The
/// listen section is the backend, so the rules apply there: a cookie naming the disabled
/// server is skipped normally, but forced with `x-force`.
#[test]
fn listen_section() {
    let cfg = format!(
        "{DEFAULTS}\nlisten f\n  bind {{fe}}\n  balance roundrobin\n  cookie SRV insert \
         indirect nocache\n  force-persist if {{ req.hdr(x-force) -m found }}\n  ignore-persist \
         if {{ req.hdr(x-ign) -m found }}\n  server s1 \
         {{s1}} cookie c1\n  server s2 {{s2}} cookie c2 disabled\n",
    );
    let p = start(&cfg);
    // Cookie names the disabled server -> skipped -> o1, sets c1.
    let (st, srv, _got, set) = get_all(&p, "/a", Some("SRV=c2"), &[]);
    assert_eq!(st, "HTTP/1.1 200 OK", "L1 {st}");
    assert_eq!(srv, "o1", "L1 server={srv}");
    assert_eq!(set, vec!["SRV=c1; path=/".to_string()], "L1 set={set:?}");
    // Force-persist -> the disabled server s2 (o2) is used, no cookie.
    let (st, srv, _got, set) = get_all(&p, "/a", Some("SRV=c2"), &[("x-force", "1")]);
    assert_eq!(st, "HTTP/1.1 200 OK", "L2 {st}");
    assert_eq!(srv, "o2", "L2 server={srv}");
    assert_eq!(set, Vec::<String>::new(), "L2 set={set:?}");
    // No cookie, force matches -> normal load-balance (only s1 up) -> o1, sets c1.
    let (st, srv, _got, set) = get_all(&p, "/a", None, &[("x-force", "1")]);
    assert_eq!(st, "HTTP/1.1 200 OK", "L3 {st}");
    assert_eq!(srv, "o1", "L3 server={srv}");
    assert_eq!(set, vec!["SRV=c1; path=/".to_string()], "L3 set={set:?}");
    // Ignore-persist -> cookie not used for load-balancing -> round-robin (only s1) -> o1,
    // no cookie inserted.
    let (st, srv, _got, set) = get_all(&p, "/a", Some("SRV=c2"), &[("x-ign", "1")]);
    assert_eq!(st, "HTTP/1.1 200 OK", "L4 {st}");
    assert_eq!(srv, "o1", "L4 server={srv}");
    assert_eq!(set, Vec::<String>::new(), "L4 set={set:?}");
}

/// `ignore-persist unless <cond>`: the cookie is ignored while the condition is false and
/// honored while it is true (the `unless` inverts it). Both servers are up so the ignored
/// request falls to round-robin and the honored one follows the cookie.
#[test]
fn unless_condition() {
    let cfg = format!(
        "{DEFAULTS}\nfrontend f\n  bind {{fe}}\n  default_backend b\nbackend b\n  balance \
         roundrobin\n  cookie SRV insert indirect nocache\n  ignore-persist unless \
         {{ req.hdr(x-keep) -m found }}\n  server s1 {{s1}} cookie c1\n  server s2 {{s2}} cookie \
         c2\n",
    );
    let p = start(&cfg);
    // No x-keep: unless is true -> ignore -> round-robin (o1 first), no cookie.
    let (st, srv, _got, set) = get_all(&p, "/a", Some("SRV=c2"), &[]);
    assert_eq!(st, "HTTP/1.1 200 OK", "U1 {st}");
    assert_eq!(srv, "o1", "U1 server={srv}");
    assert_eq!(set, Vec::<String>::new(), "U1 set={set:?}");
    // x-keep: unless is false -> honor the cookie -> s2 (o2); the cookie already names o2,
    // so nothing is re-inserted.
    let (st, srv, _got, set) = get_all(&p, "/a", Some("SRV=c2"), &[("x-keep", "1")]);
    assert_eq!(st, "HTTP/1.1 200 OK", "U2 {st}");
    assert_eq!(srv, "o2", "U2 server={srv}");
    assert_eq!(set, Vec::<String>::new(), "U2 set={set:?}");
}

/// `force-persist`/`ignore-persist` with the `prefix` and `rewrite` cookie modes. Those
/// modes do not insert a `Set-Cookie` in the response; the server still sees the cookie
/// (with the prefix stripped in `prefix` mode). `s2` is disabled, so force picks it and
/// ignore falls to round-robin (only `s1` is up).
#[test]
fn cookie_modes_prefix_rewrite() {
    // `prefix`: the server's cookie goes out as `<name>=<srv>~<value>`.
    let cfg = format!(
        "{DEFAULTS}\nfrontend f\n  bind {{fe}}\n  default_backend b\nbackend b\n  balance \
         roundrobin\n  cookie SRV prefix nocache\n  force-persist if \
         {{ req.hdr(x-force) -m found }}\n  ignore-persist if {{ req.hdr(x-ign) -m found }}\n\
         server s1 {{s1}} cookie c1\n  server s2 {{s2}} cookie c2 disabled\n",
    );
    let p = start(&cfg);
    // No cookie -> round-robin (only s1) -> o1, no Set-Cookie (prefix does not insert).
    let (st, srv, _got, set) = get_all(&p, "/a", None, &[]);
    assert_eq!(st, "HTTP/1.1 200 OK", "P1 {st}");
    assert_eq!(srv, "o1", "P1 server={srv}");
    assert_eq!(set, Vec::<String>::new(), "P1 set={set:?}");
    // Cookie names the disabled s2 -> skipped -> o1; the prefix is stripped for the server.
    let (st, srv, got, set) = get_all(&p, "/a", Some("SRV=c2~x"), &[]);
    assert_eq!(st, "HTTP/1.1 200 OK", "P2 {st}");
    assert_eq!(srv, "o1", "P2 server={srv}");
    assert_eq!(got, "SRV=x", "P2 got={got}");
    assert_eq!(set, Vec::<String>::new(), "P2 set={set:?}");
    // Force -> the disabled s2 (o2) is used.
    let (st, srv, got, set) = get_all(&p, "/a", Some("SRV=c2~x"), &[("x-force", "1")]);
    assert_eq!(st, "HTTP/1.1 200 OK", "P3 {st}");
    assert_eq!(srv, "o2", "P3 server={srv}");
    assert_eq!(got, "SRV=x", "P3 got={got}");
    assert_eq!(set, Vec::<String>::new(), "P3 set={set:?}");
    // Ignore -> cookie not used for load-balancing -> round-robin (only s1) -> o1; the
    // cookie header is still forwarded to the server, prefix stripped.
    let (st, srv, got, set) = get_all(&p, "/a", Some("SRV=c2~x"), &[("x-ign", "1")]);
    assert_eq!(st, "HTTP/1.1 200 OK", "P4 {st}");
    assert_eq!(srv, "o1", "P4 server={srv}");
    assert_eq!(got, "SRV=x", "P4 got={got}");
    assert_eq!(set, Vec::<String>::new(), "P4 set={set:?}");

    // `rewrite`: the cookie value is the server's cookie value; it is not inserted either.
    let cfg = format!(
        "{DEFAULTS}\nfrontend f\n  bind {{fe}}\n  default_backend b\nbackend b\n  balance \
         roundrobin\n  cookie SRV rewrite nocache\n  force-persist if \
         {{ req.hdr(x-force) -m found }}\n  ignore-persist if {{ req.hdr(x-ign) -m found }}\n\
         server s1 {{s1}} cookie c1\n  server s2 {{s2}} cookie c2 disabled\n",
    );
    let p = start(&cfg);
    let (st, srv, _got, set) = get_all(&p, "/a", None, &[]);
    assert_eq!(st, "HTTP/1.1 200 OK", "W1 {st}");
    assert_eq!(srv, "o1", "W1 server={srv}");
    assert_eq!(set, Vec::<String>::new(), "W1 set={set:?}");
    // Force -> the disabled s2 (o2) is used.
    let (st, srv, got, set) = get_all(&p, "/a", Some("SRV=c2"), &[("x-force", "1")]);
    assert_eq!(st, "HTTP/1.1 200 OK", "W2 {st}");
    assert_eq!(srv, "o2", "W2 server={srv}");
    assert_eq!(got, "SRV=c2", "W2 got={got}");
    assert_eq!(set, Vec::<String>::new(), "W2 set={set:?}");
    // Ignore -> cookie not used for load-balancing -> round-robin (only s1) -> o1; the
    // cookie header is still forwarded to the server.
    let (st, srv, got, set) = get_all(&p, "/a", Some("SRV=c2"), &[("x-ign", "1")]);
    assert_eq!(st, "HTTP/1.1 200 OK", "W3 {st}");
    assert_eq!(srv, "o1", "W3 server={srv}");
    assert_eq!(got, "SRV=c2", "W3 got={got}");
    assert_eq!(set, Vec::<String>::new(), "W3 set={set:?}");
}

/// `option persist` makes a backend pick a server that is down by its check. With
/// `force-persist` the request is pinned to that server and, with no other redispatch,
/// fails with a 503; without force the down server is picked too (option persist) and
/// fails the same way.
#[test]
fn option_persist_down() {
    let cfg = format!(
        "{DEFAULTS}\nfrontend f\n  bind {{fe}}\n  default_backend b\nbackend b\n  balance \
         roundrobin\n  option persist\n  cookie SRV insert indirect nocache\n  force-persist \
         if {{ req.hdr(x-force) -m found }}\n  server s1 {{s1}} cookie c1\n  server s3 {{s3}} \
         cookie c3 check inter 200ms\n",
    );
    let p = start(&cfg);
    // Wait for the health check to mark s3 down (first check fails at ~200ms).
    thread::sleep(Duration::from_millis(2000));
    // Cookie names the down server, option persist picks it -> 503.
    let (st, srv, _got, set) = get_all(&p, "/a", Some("SRV=c3"), &[]);
    assert_eq!(st, "HTTP/1.1 503 Service Unavailable", "O1 {st}");
    assert_eq!(srv, String::new(), "O1 server={srv}");
    assert_eq!(set, Vec::<String>::new(), "O1 set={set:?}");
    // Force-persist -> still pinned to the down s3 -> 503.
    let (st, srv, _got, set) = get_all(&p, "/a", Some("SRV=c3"), &[("x-force", "1")]);
    assert_eq!(st, "HTTP/1.1 503 Service Unavailable", "O2 {st}");
    assert_eq!(srv, String::new(), "O2 server={srv}");
    assert_eq!(set, Vec::<String>::new(), "O2 set={set:?}");
}

// Review rows (integrator, 11-29). Each one was run on the oracle first.

/// An origin that answers as [`server`] does and also sets the application's own
/// persistence-named cookie, `Set-Cookie: SRV=app; path=/`.
fn server_sc(name: &'static str) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    thread::spawn(move || {
        for mut c in listener.incoming().flatten() {
            thread::spawn(move || {
                c.set_read_timeout(Some(Duration::from_secs(3))).ok();
                let mut buf = Vec::new();
                let mut chunk = [0u8; 4096];
                while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    match c.read(&mut chunk) {
                        Ok(n) if n > 0 => buf.extend_from_slice(&chunk[..n]),
                        _ => return,
                    }
                }
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nX-Server: {name}\r\nSet-Cookie: SRV=app; path=/\r\nConnection: close\r\n\r\nok"
                );
                let _ = c.write_all(resp.as_bytes());
            });
        }
    });
    addr
}

/// `start`, with `{a1}` replaced by an origin `o1` that sets `SRV=app` ([`server_sc`]).
fn start_sc(cfg: &str) -> Proxy {
    start(&cfg.replace("{a1}", &server_sc("o1").to_string()))
}

/// One command on the stats socket at `sock`.
fn cli(sock: &std::path::Path, cmd: &str) -> String {
    let mut s = std::os::unix::net::UnixStream::connect(sock).expect("stats socket");
    s.write_all(format!("{cmd}\n").as_bytes()).expect("send");
    let mut out = String::new();
    let _ = s.read_to_string(&mut out);
    out
}

/// `ignore-persist` also skips the server's own cookie (`http_manage_server_side_cookies`
/// tests `SF_IGNORE_PRST` before it matches the name): in `rewrite`, `prefix` and `insert`
/// modes the server's `Set-Cookie: SRV=app` reaches the client as the server wrote it.
/// Without the rule each mode rewrites, prefixes or replaces it.
#[test]
fn ignore_persist_leaves_the_servers_cookie_alone() {
    for (mode, plain) in [
        ("rewrite", "SRV=c1; path=/"),
        ("prefix", "SRV=c1~app; path=/"),
        ("insert indirect", "SRV=c1; path=/"),
    ] {
        let cfg = format!(
            "{DEFAULTS}\nfrontend f\n  bind {{fe}}\n  default_backend b\nbackend b\n  \
             cookie SRV {mode}\n  ignore-persist if {{ req.hdr(x-ign) -m found }}\n  \
             server s1 {{a1}} cookie c1\n",
        );
        let p = start_sc(&cfg);
        let (st, srv, set) = get(&p, "/a", None, &[]);
        assert_eq!((st.as_str(), srv.as_str()), ("HTTP/1.1 200 OK", "o1"), "{mode}: plain");
        assert_eq!(set, vec![plain.to_string()], "{mode}: plain Set-Cookie");
        let (st, srv, set) = get(&p, "/a", None, &[("x-ign", "1")]);
        assert_eq!((st.as_str(), srv.as_str()), ("HTTP/1.1 200 OK", "o1"), "{mode}: ignored");
        assert_eq!(set, vec!["SRV=app; path=/".to_string()], "{mode}: ignored Set-Cookie");
    }
}

/// `force-persist` also lets a `use-server` rule pick a server in maintenance
/// (`process_server_rules`): without it the rule is skipped and the balancer runs.
#[test]
fn force_persist_applies_to_use_server() {
    let cfg = format!(
        "{DEFAULTS}\nfrontend f\n  bind {{fe}}\n  default_backend b\nbackend b\n  \
         force-persist if {{ req.hdr(x-force) -m found }}\n  \
         use-server s2 if {{ req.hdr(x-use) -m found }}\n  \
         server s1 {{s1}}\n  server s2 {{s2}} disabled\n",
    );
    let p = start(&cfg);
    let (st, srv, _) = get(&p, "/a", None, &[("x-use", "1")]);
    assert_eq!((st.as_str(), srv.as_str()), ("HTTP/1.1 200 OK", "o1"), "use-server alone");
    let (st, srv, _) = get(&p, "/a", None, &[("x-use", "1"), ("x-force", "1")]);
    assert_eq!((st.as_str(), srv.as_str()), ("HTTP/1.1 200 OK", "o2"), "use-server forced");
}

/// `force-persist` also keeps a stick-table match on a server in maintenance
/// (`sticking_rule_find_target`), in `mode http` and in `mode tcp`: the key is stored on
/// `s1`, `s1` is put in maintenance, and the next request with the key goes to `s2`
/// unless forced.
#[test]
fn force_persist_applies_to_a_stick_match() {
    for mode in ["http", "tcp"] {
        let dir = tempfile::tempdir().expect("tmpdir");
        let sock = dir.path().join("s.sock");
        let (key, fetch) = if mode == "http" { ("string len 32", "req.hdr(x-k)") } else { ("ip", "src") };
        let force = if mode == "http" { "req.hdr(x-force) -m found" } else { "dst_port gt 0" };
        let cfg = format!(
            "global\n  thread-groups 1\n  stats socket {} level admin\ndefaults\n  mode {mode}\n  \
             timeout connect 1s\n  timeout client 5s\n  timeout server 5s\n\
             frontend f\n  bind {{fe}}\n  default_backend b\nbackend b\n  balance roundrobin\n  \
             stick-table type {key} size 10\n  stick on {fetch}\n  \
             server s1 {{s1}}\n  server s2 {{s2}}\n\
             backend bf\n  balance roundrobin\n  stick-table type {key} size 10\n  stick on {fetch}\n  \
             force-persist if {{ {force} }}\n  server s1 {{s1}}\n  server s2 {{s2}}\n",
            sock.display(),
        );
        // Two proxies, one per backend, so the forced and the plain backend each see the
        // same history: the first request stores the key on s1.
        // In `mode tcp` the listening probe is a connection too: it takes a round-robin
        // turn and stores `src` like any other, so the first request's server is read, not
        // assumed, and the probe must be gone before that request: otherwise its
        // store can land after the request's and point the key at the other server.
        for (be, forced) in [("b", false), ("bf", true)] {
            let p = start(&cfg.replace("default_backend b\n", &format!("default_backend {be}\n")));
            wait_probe_done(&sock, "f", be);
            let (st, first, _) = get(&p, "/a", None, &[("x-k", "k")]);
            assert_eq!(st, "HTTP/1.1 200 OK", "{mode} {be}: first");
            let (sv, other) = if first == "o1" { ("s1", "o2") } else { ("s2", "o1") };
            let out = cli(&sock, &format!("disable server {be}/{sv}"));
            assert!(out.trim().is_empty(), "{mode} {be}: disable server answered {out:?}");
            let want = if forced { first.as_str() } else { other };
            let (st, srv, _) = get(&p, "/a", None, &[("x-k", "k"), ("x-force", "1")]);
            assert_eq!(
                (st.as_str(), srv.as_str()),
                ("HTTP/1.1 200 OK", want),
                "{mode} {be}: after, first={first}, table: {}",
                cli(&sock, &format!("show table {be}"))
            );
            drop(p);
        }
    }
}

/// Waits until the stats socket `sock` answers and the listening probe has come and gone:
/// frontend `fe` has accepted a session (`stot`) and neither it nor backend `be` holds one
/// (`scur`), at most five seconds. `show sess` is not enough: a connection still in the
/// accept queue is no stream yet. The socket may appear after the frontend listens.
fn wait_probe_done(sock: &std::path::Path, fe: &str, be: &str) {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    let mut idle_since: Option<std::time::Instant> = None;
    loop {
        let out = match std::os::unix::net::UnixStream::connect(sock) {
            Ok(mut s) => {
                s.write_all(b"show stat\n").expect("send");
                let mut out = String::new();
                let _ = s.read_to_string(&mut out);
                out
            }
            Err(e) => format!("stats socket: {e}"),
        };
        // `pxname,svname,qcur,qmax,scur,smax,slim,stot,...`
        let row = |px: &str, sv: &str| {
            out.lines()
                .map(|l| l.split(',').collect::<Vec<_>>())
                .find(|f| f.len() > 7 && f[0] == px && f[1] == sv)
                .map(|f| (f[4].parse::<u64>().unwrap_or(1), f[7].parse::<u64>().unwrap_or(0)))
        };
        match (row(fe, "FRONTEND"), row(be, "BACKEND")) {
            (Some((0, ftot)), Some((0, _))) if ftot >= 1 => return,
            // `alcyon` may count nothing for a connection its client closed at once (HAProxy
            // counts it in `stot`): when nothing shows for half a second, the probe is gone.
            (Some((0, 0)), Some((0, _))) => {
                let idle = *idle_since.get_or_insert_with(std::time::Instant::now);
                if idle.elapsed() >= std::time::Duration::from_millis(500) {
                    return;
                }
            }
            _ => idle_since = None,
        }
        assert!(std::time::Instant::now() < deadline, "the probe never ended:\n{out}");
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
}
