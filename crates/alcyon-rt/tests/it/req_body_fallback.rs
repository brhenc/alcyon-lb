// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! What `req.body` and its relatives read when no rule waited for the body (C0414): the part
//! of the body that came with the head, without the head and without chunk framing, and
//! `req.body_size` what was announced. Every row was measured on HAProxy 3.6-dev1.
//!
//! Set `T281_ORACLE=/path/to/haproxy` to run every row against the oracle.

use crate::common;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

struct Proxy(Child, std::path::PathBuf);

impl Drop for Proxy {
    fn drop(&mut self) {
        common::stop(&mut self.0);
        let _ = std::fs::remove_file(&self.1);
    }
}

fn start(tag: &str, cfg: &str, addrs: &[SocketAddr]) -> Proxy {
    let bin = std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string());
    let path = std::env::temp_dir().join(format!("req-body-fallback-{tag}-{}.cfg", std::process::id()));
    let defaults = "global\n  nbthread 1\ndefaults\n  mode http\n  timeout connect 1s\n  timeout client 3s\n  timeout server 3s\n";
    std::fs::write(&path, format!("{defaults}{cfg}")).expect("cfg");
    let child = Command::new(bin).arg("-f").arg(&path).stdout(Stdio::null()).stderr(Stdio::null()).spawn().expect("spawn");
    let proxy = Proxy(child, path);
    for a in addrs {
        assert!(common::wait_listening(*a), "nothing listens on {a}");
    }
    proxy
}

/// The body of the answer to `req`, sent in one write on a connection of its own that stays
/// open for writing: a body cut short is one that may still arrive.
fn ask(addr: SocketAddr, req: &[u8]) -> String {
    let mut s = TcpStream::connect(addr).expect("connect");
    s.set_read_timeout(Some(Duration::from_secs(5))).expect("timeout");
    s.write_all(req).expect("write");
    let mut raw = Vec::new();
    let mut buf = [0; 4096];
    loop {
        let text = String::from_utf8_lossy(&raw).into_owned();
        if let Some((_, body)) = text.split_once("\r\n\r\n").filter(|(_, b)| b.ends_with('.')) {
            return body.to_string();
        }
        match s.read(&mut buf) {
            Ok(n) if n > 0 => raw.extend_from_slice(&buf[..n]),
            other => panic!("no whole answer ({other:?}): {text:?}"),
        }
    }
}

const HEAD: &str = "POST /x?q=1 HTTP/1.1\r\nHost: a\r\nX-Pad: not-the-body\r\n";

/// `(what follows HEAD, "body|body_len|body_size|body_param(a)")`.
const ROWS: &[(&str, &str)] = &[
    ("Content-Length: 5\r\n\r\nhello", "hello|5|5|"),
    ("Content-Length: 9\r\n\r\na=1&b=2&c", "a=1&b=2&c|9|9|1"),
    // Half of it is here: the length is what came, the size what was announced.
    ("Content-Length: 10\r\n\r\nhello", "hello|5|10|"),
    ("Content-Length: 5\r\n\r\n", "|0|5|"),
    ("\r\n", "|0|0|"),
    ("Transfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n3\r\nabc\r\n0\r\n\r\n", "helloabc|8|8|"),
    // Two bytes of a chunk of three: the size counts the whole chunk.
    ("Transfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n3\r\nab", "helloab|7|8|"),
];

const SHOW: &str = "%[req.body]|%[req.body_len]|%[req.body_size]|%[req.body_param(a)]";

fn check(what: &str, addr: SocketAddr, rows: &[(&str, &str)], end: &str) {
    let wrong: Vec<String> = rows
        .iter()
        .filter_map(|(rest, want)| {
            let got = ask(addr, format!("{HEAD}{rest}").as_bytes());
            (got != format!("{want}{end}.")).then(|| format!("{what}, {rest:?}: {got:?}, not {want:?}"))
        })
        .collect();
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// B1, B3: in a rule's log-format, with nothing that waits.
#[test]
fn the_body_that_came_with_the_head_is_read_without_the_head() {
    let a = common::reserve_addr();
    let _p = start("rule", &format!("frontend f\n  bind {a}\n  http-request return status 200 content-type text/plain lf-string \"{SHOW}.\"\n"), &[a]);
    check("no wait", a, ROWS, "");
    // The next request on the connection is none of this one's body.
    let two = format!("{HEAD}Content-Length: 5\r\n\r\nhelloGET /2 HTTP/1.1\r\nHost: b\r\n\r\n");
    let got = ask(a, two.as_bytes());
    assert!(got.starts_with("hello|5|5|."), "{got:?}");
}

/// B2, a control: with `option http-buffer-request` the whole body is waited for.
#[test]
fn a_buffered_request_gives_the_same_body() {
    let a = common::reserve_addr();
    let _p = start(
        "buffered",
        &format!("frontend f\n  bind {a}\n  option http-buffer-request\n  http-request return status 200 content-type text/plain lf-string \"{SHOW}.\"\n"),
        &[a],
    );
    let whole: Vec<_> = ROWS.iter().copied().filter(|(_, want)| !matches!(*want, "hello|5|10|" | "|0|5|" | "helloab|7|8|")).collect();
    assert_eq!(whole.len(), 4);
    check("buffered", a, &whole, "");
}

/// `tcp-request content` in HTTP mode, and a backend's rules: the same body. `req.payload` has
/// no value on an HTTP stream, and `req.len` counts the head too.
#[test]
fn content_rules_and_backend_rules_read_the_same_body() {
    let (a, b) = (common::reserve_addr(), common::reserve_addr());
    let _p = start(
        "content",
        &format!(
            "frontend f\n  bind {a}\n  tcp-request inspect-delay 100ms\n  \
             tcp-request content set-var(txn.b) req.body\n  tcp-request content set-var(txn.l) req.body_len\n  \
             tcp-request content set-var(txn.s) req.body_size\n  tcp-request content set-var(txn.p) req.body_param(a)\n  \
             tcp-request content set-var(txn.pl) req.payload(0,0)\n  \
             tcp-request content set-var(txn.more) str(more) if {{ req.len gt 40 }}\n  \
             http-request return status 200 content-type text/plain lf-string \"%[var(txn.b)]|%[var(txn.l)]|%[var(txn.s)]|%[var(txn.p)][%[var(txn.pl)]]%[var(txn.more)].\"\n\
             frontend g\n  bind {b}\n  default_backend k\n\
             backend k\n  http-request set-var(txn.more) str(more) if {{ req_len gt 40 }}\n  \
             http-request return status 200 content-type text/plain lf-string \"{SHOW}[%[req.payload(0,0)]]%[var(txn.more)].\"\n"
        ),
        &[a, b],
    );
    check("tcp-request content", a, ROWS, "[]more");
    check("backend", b, ROWS, "[]more");
}

/// HTTP/2, where the head is in its HTX alone when the rules run: no body for a GET, and the
/// length of the head in `req.len`. (Whether a DATA frame is in with its HEADERS when the
/// rules run is a matter of timing in both proxies: the waited case has the body.)
#[test]
fn an_http2_request_has_the_same_fetches() {
    let (a, b) = (common::reserve_addr(), common::reserve_addr());
    let more = "http-request set-var(txn.more) str(more) if { req.len gt 10 }";
    let ret = format!("http-request return status 200 content-type text/plain lf-string \"{SHOW}[%[req.payload(0,0)]]%[var(txn.more)].\"");
    let _p = start(
        "h2",
        &format!(
            "frontend f\n  bind {a} proto h2\n  {more}\n  {ret}\n\
             frontend g\n  bind {b} proto h2\n  option http-buffer-request\n  {more}\n  {ret}\n"
        ),
        &[a, b],
    );
    let curl = |addr: SocketAddr, args: &[&str]| {
        let out = Command::new("curl").args(["-s", "-m", "5", "--http2-prior-knowledge"]).args(args).arg(format!("http://{addr}/x")).output().expect("curl");
        String::from_utf8_lossy(&out.stdout).into_owned()
    };
    assert_eq!(curl(a, &[]), "|0|0|[]more.", "GET");
    assert_eq!(curl(b, &["-d", "a=1&b=2"]), "a=1&b=2|7|7|1[]more.", "POST, waited for");
    let late = curl(a, &["-d", "a=1&b=2"]);
    assert!(["a=1&b=2|7|7|1[]more.", "|0|7|[]more."].contains(&late.as_str()), "POST: {late:?}");
}
