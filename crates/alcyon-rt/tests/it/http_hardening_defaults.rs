// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
//! The `http-hardening` profile of a `bind` or a `server` that names none, the rows a
//! server's profile applies to the head of an HTTP/1 response, and `%` in `Host` (T690).
//!
//! HAProxy gives a `bind` without a profile `untrusted` when the source of the session is not
//! a local address and `trusted` otherwise, and a `server` without one `trusted`. The source is
//! the one a PROXY header or `set-src` left.
//!
//! Set `T690_ORACLE=/path/to/haproxy` to run these tests against `HAProxy` (3.6-dev1): it
//! passes all.

use crate::common;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::process::{Command, Stdio};
use std::time::Duration;
use tempfile::NamedTempFile;

/// The response the server gives for `/<name>`.
const RESPONSES: &[(&str, &str)] = &[
    ("ok", "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"),
    ("us", "HTTP/1.1 200 OK\r\nx_a: 1\r\ny-b: 2\r\nContent-Length: 2\r\n\r\nok"),
    ("xh", "HTTP/1.1 200 OK\r\nX-A: 1\r\ny-b: 2\r\nContent-Length: 2\r\n\r\nok"),
    ("fold", "HTTP/1.1 200 OK\r\ny-b: 2\r\n 3\r\nContent-Length: 2\r\n\r\nok"),
    ("fold0", "HTTP/1.1 200 OK\r\ny-b:\r\n 3\r\nContent-Length: 2\r\n\r\nok"),
    ("ctl", "HTTP/1.1 200 OK\r\ny-b: 2\x01\r\nContent-Length: 2\r\n\r\nok"),
    ("tab", "HTTP/1.1 200 OK\r\ny-b: 2\t3\r\nContent-Length: 2\r\n\r\nok"),
    ("clte", "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n\r\n"),
    ("cl0", "HTTP/1.1 200 OK\r\nContent-Length: 02\r\n\r\nok"),
    ("cl00", "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"),
    ("dup", "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\nok"),
    ("list", "HTTP/1.1 200 OK\r\nContent-Length: 2, 2\r\n\r\nok"),
];

/// Answers `/<name>` as [`RESPONSES`] says; `/head` with the head it received as the body.
fn server() -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = l.local_addr().expect("addr");
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { continue };
            let mut head = Vec::new();
            let mut buf = [0u8; 4096];
            while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                match s.read(&mut buf) {
                    Ok(n) if n > 0 => head.extend_from_slice(&buf[..n]),
                    _ => break,
                }
            }
            let text = String::from_utf8_lossy(&head).into_owned();
            let name = text.split(' ').nth(1).unwrap_or("").trim_start_matches('/');
            let answer = RESPONSES.iter().find(|r| r.0 == name).map_or_else(
                || format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{text}", text.len()),
                |r| r.1.to_string(),
            );
            let _ = s.write_all(answer.as_bytes());
        }
    });
    addr
}

struct Proxy {
    _child: common::Alcyon,
    _cfg: NamedTempFile,
    addr: SocketAddr,
}

/// `sections` before the proxies, one `listen` with `bind_opt`, `rules` and a server with
/// `server_opt`.
fn start(sections: &str, bind_opt: &str, rules: &str, server_opt: &str) -> Proxy {
    let addr = common::reserve_addr();
    let cfg = NamedTempFile::new().expect("config");
    std::fs::write(
        cfg.path(),
        format!(
            "global\n    thread-groups 1\n{sections}defaults\n    mode http\n    http-reuse never\n    timeout client 5s\n    \
             timeout server 5s\n    timeout connect 5s\nlisten l\n    bind {addr} {bind_opt}\n{rules}    server s {} {server_opt}\n",
            server()
        ),
    )
    .expect("write config");
    let bin = std::env::var("T690_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string());
    let child = Command::new(bin).arg("-db").arg("-f").arg(cfg.path()).stdout(Stdio::null()).stderr(Stdio::null()).spawn().expect("spawn");
    let child = common::Alcyon(child);
    assert!(common::wait_listening(addr), "the proxy never listened");
    Proxy { _child: child, _cfg: cfg, addr }
}

/// Sends `bytes` on a new connection; the whole answer, its header names in lower case.
fn ask(p: &Proxy, bytes: &str) -> String {
    let mut c = TcpStream::connect(p.addr).expect("connect");
    c.set_read_timeout(Some(Duration::from_secs(8))).expect("timeout");
    c.write_all(bytes.as_bytes()).expect("send");
    let mut out = Vec::new();
    let _ = c.read_to_end(&mut out);
    String::from_utf8_lossy(&out).to_ascii_lowercase()
}

fn status(answer: &str) -> &str {
    answer.split(' ').nth(1).unwrap_or("none")
}

/// A request the server answers with the head it got: does `x_u` reach it?
const UNDERSCORE: &str = "GET /head HTTP/1.1\r\nHost: a\r\nx_u: 1\r\nConnection: close\r\n\r\n";

/// Whether the underscore header reached the server for a client that says it is `src`.
fn underscore_from(p: &Proxy, src: &str) -> bool {
    let family = if src.contains(':') { "TCP6" } else { "TCP4" };
    let dst = if src.contains(':') { "::1" } else { "127.0.0.1" };
    let a = ask(p, &format!("PROXY {family} {src} {dst} 1000 80\r\n{UNDERSCORE}"));
    assert_eq!(status(&a), "200", "{src}: {a}");
    a.contains("x_u: 1")
}

/// Without a profile the client's address chooses it, and it is the address of the PROXY
/// header, not the one of the proxy in front. `auto` says the same.
#[test]
fn a_bind_without_a_profile_trusts_local_clients_only() {
    for bind_opt in ["accept-proxy", "accept-proxy http-hardening auto"] {
        let p = start("", bind_opt, "", "");
        for (src, kept) in [("8.8.8.8", false), ("127.0.0.1", true), ("192.168.1.1", true), ("2001:db8::1", false), ("fe80::1", true)] {
            assert_eq!(underscore_from(&p, src), kept, "{bind_opt:?}, client {src}");
        }
    }
}

/// `set-src` in the connection and session rules changes the source the profile is chosen by.
#[test]
fn set_src_chooses_the_profile() {
    for (rule, kept) in [
        ("    tcp-request connection set-src ipv4(8.8.8.8)\n", false),
        ("    tcp-request session set-src ipv4(8.8.8.8)\n", false),
        ("    http-request set-src ipv4(8.8.8.8)\n", true),
        ("", true),
    ] {
        let rule = rule.replace("ipv4(8.8.8.8)", "str(8.8.8.8)");
        let p = start("", "", &rule, "");
        let a = ask(&p, UNDERSCORE);
        assert_eq!(status(&a), "200", "{rule}: {a}");
        assert_eq!(a.contains("x_u: 1"), kept, "{rule}: {a}");
    }
}

/// A `trusted` section redefines what a bind and a server without a profile get; a profile on
/// the line replaces it.
#[test]
fn a_redefined_trusted_profile_is_the_default() {
    let trusted = "http-hardening none\n    all off\nhttp-hardening trusted\n    reject-lowercase-method on\n    reject-out-of-range-status on\n    reject-underscore-in-header-name on\n";
    let get = |path: &str, method: &str| format!("{method} /{path} HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n");
    let p = start(trusted, "", "", "");
    assert_eq!(status(&ask(&p, &get("ok", "GET"))), "200");
    assert_eq!(status(&ask(&p, &get("ok", "get"))), "400", "the bind takes `trusted`");
    assert_eq!(status(&ask(&p, &get("us", "GET"))), "502", "the server takes `trusted`");
    let p = start(trusted, "http-hardening none", "", "http-hardening none");
    assert_eq!(status(&ask(&p, &get("ok", "get"))), "200");
    assert_eq!(status(&ask(&p, &get("us", "GET"))), "200");
    let p = start(trusted, "http-hardening none", "", "http-hardening auto");
    assert_eq!(status(&ask(&p, &get("us", "GET"))), "502", "`auto` is `trusted` on a server");
}

/// Each row a server's profile applies to a response head: the refused ones are a 502, the
/// deleted headers do not reach the client, and the others change nothing.
#[test]
fn the_server_profile_checks_the_response_head() {
    let rows: &[(&str, &[&str], &[&str])] = &[
        // (the row, the responses it refuses, those that lose a header)
        ("reject-underscore-in-header-name", &["us"], &[]),
        ("delete-underscore-in-header-name", &[], &["us"]),
        ("delete-unregistered-header-fields", &[], &["xh"]),
        ("reject-header-trailer-folding", &["fold", "fold0"], &[]),
        ("reject-ctl-in-header-trailer", &["ctl"], &[]),
        ("reject-content-length-with-te", &["clte"], &[]),
        ("reject-content-length-leading-zero", &["cl0"], &[]),
        ("reject-duplicate-content-length", &["dup", "list"], &[]),
    ];
    for (row, refused, cut) in rows {
        let p = start(&format!("http-hardening p\n    all off\n    {row} on\n"), "http-hardening trusted", "", "http-hardening p");
        for (name, _) in RESPONSES {
            let a = ask(&p, &format!("GET /{name} HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n"));
            let want = if refused.contains(name) { "502" } else { "200" };
            assert_eq!(status(&a), want, "{row}, {name}: {a}");
            if want == "200" && matches!(*name, "us" | "xh") {
                assert_eq!(a.contains("x_a: 1") || a.contains("x-a: 1"), !cut.contains(name), "{row}, {name}: {a}");
                assert!(a.contains("y-b: 2"), "{row}, {name}: {a}");
            }
            if want == "200" && !matches!(*name, "cl00") {
                assert!(a.contains("ok"), "{row}, {name}: {a}");
            }
        }
    }
}

/// A `%` in `Host` or in the target's authority is refused, as an escaped `@` or `/` could be
/// read differently behind the proxy.
#[test]
fn a_percent_sign_in_the_authority_is_refused() {
    let p = start("", "", "", "");
    for (target, host, want) in [
        ("/ok", "ex%41mple.com", "400"),
        ("http://ex%41mple.com/ok", "ex%41mple.com", "400"),
        ("http://ex%41mple.com/ok", "example.com", "400"),
        ("/ok%20", "example.com", "200"),
        ("http://example.com/ok", "example.com", "200"),
    ] {
        let a = ask(&p, &format!("GET {target} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n"));
        assert_eq!(status(&a), want, "{target}, Host {host}: {a}");
    }
}

/// A bind or a server gets the profile it names when a section redefines an implicit one:
/// the redefined section was counted among the declared profiles, so every name after it
/// meant another profile.
#[test]
fn redefining_an_implicit_profile_does_not_shift_the_others() {
    let implicit = "http-hardening trusted\n    reject-lowercase-method on\nhttp-hardening untrusted\n    reject-duplicate-host-header on\n";
    let own = "http-hardening first\n    reject-underscore-in-header-name on\nhttp-hardening second\n    delete-underscore-in-header-name on\nhttp-hardening third\n    all off\n";
    for sections in [format!("{implicit}{own}"), format!("{own}{implicit}"), own.to_string()] {
        for (name, code, kept) in [("first", "400", false), ("second", "200", false), ("third", "200", true)] {
            let p = start(&sections, &format!("http-hardening {name}"), "", "");
            let a = ask(&p, UNDERSCORE);
            assert_eq!((status(&a), a.contains("x_u: 1")), (code, kept), "bind, {name} of:\n{sections}{a}");
        }
        for (name, code, kept) in [("first", "502", false), ("second", "200", false), ("third", "200", true)] {
            let p = start(&sections, "http-hardening third", "", &format!("http-hardening {name}"));
            let a = ask(&p, "GET /us HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n");
            assert_eq!((status(&a), a.contains("x_a: 1")), (code, kept), "server, {name} of:\n{sections}{a}");
        }
    }
}
