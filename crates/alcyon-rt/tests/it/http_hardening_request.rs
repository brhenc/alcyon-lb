// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
//! HTTP hardening profiles (NEW-IN-3.5), part 1: the `http-hardening` section, the `bind
//! ... http-hardening <name>` keyword, and the nine request-side checks, for HTTP/1
//! requests.
//!
//! A `http-hardening <name>` section turns individual checks on or off; a `bind ...
//! http-hardening <name>` line applies the profile to the requests received on that
//! listener. The profiles `trusted` (everything off) and `untrusted` (five reject checks
//! on) always exist.
//!
//! The test server reads the request head and answers `200` with the head it received as
//! its body, then closes. Each request is sent on a new connection from `127.0.0.1`.
//! Header names are compared case-insensitively (HAProxy lowercases them, Alcyon keeps
//! their case).
//!
//! Every expected value was measured on `HAProxy` 3.5-dev11 (11-30). Set
//! `T281_ORACLE=/path/to/haproxy` to run these tests against `HAProxy`: it passes all.

use crate::common;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::process::{Command, Stdio};
use std::thread;
use std::time::Duration;
use tempfile::NamedTempFile;

/// The eight request fixtures. Each is the raw byte stream to send on a new connection.
fn dup() -> Vec<u8> {
    b"GET / HTTP/1.1\r\nhost: x\r\nhost: x\r\n\r\n".to_vec()
}
fn lc() -> Vec<u8> {
    b"get / HTTP/1.1\r\nhost: x\r\n\r\n".to_vec()
}
fn us() -> Vec<u8> {
    b"GET / HTTP/1.1\r\nhost: x\r\nmy_hdr: 1\r\nok: 2\r\n\r\n".to_vec()
}
fn xh() -> Vec<u8> {
    b"GET / HTTP/1.1\r\nhost: x\r\nX-Foo: 1\r\nx-bar: 2\r\nxy: 3\r\n\r\n".to_vec()
}
fn cl0() -> Vec<u8> {
    b"POST / HTTP/1.1\r\nhost: x\r\ncontent-length: 03\r\n\r\nabc".to_vec()
}
fn clte() -> Vec<u8> {
    b"POST / HTTP/1.1\r\nhost: x\r\ncontent-length: 3\r\ntransfer-encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n"
        .to_vec()
}
fn ctl() -> Vec<u8> {
    b"GET / HTTP/1.1\r\nhost: x\r\na: b\x01c\r\n\r\n".to_vec()
}
fn fold() -> Vec<u8> {
    b"GET / HTTP/1.1\r\nhost: x\r\na: b\r\n c\r\n\r\n".to_vec()
}

/// The expected result for each request in the "no profile / trusted / auto / all off"
/// case: `(request id, status, Option<canonical head>)`. `400` means the client gets
/// `400 Bad request` and the server receives nothing.
const BASE: &[(&str, &str, Option<&str>)] = &[
    ("dup", "200", Some("GET / HTTP/1.1\r\nhost: x")),
    ("lc", "200", Some("get / HTTP/1.1\r\nhost: x")),
    ("us", "200", Some("GET / HTTP/1.1\r\nhost: x\r\nmy_hdr: 1\r\nok: 2")),
    ("xh", "200", Some("GET / HTTP/1.1\r\nhost: x\r\nx-foo: 1\r\nx-bar: 2\r\nxy: 3")),
    ("cl0", "200", Some("POST / HTTP/1.1\r\nhost: x\r\ncontent-length: 3")),
    ("clte", "200", Some("POST / HTTP/1.1\r\nhost: x\r\ntransfer-encoding: chunked")),
    ("ctl", "200", Some("GET / HTTP/1.1\r\nhost: x\r\na: b\x01c")),
    ("fold", "200", Some("GET / HTTP/1.1\r\nhost: x\r\na: b   c")),
];

/// Lowercases every header name (the request line is left as sent) so that header-name
/// comparison is case-insensitive.
fn canon(head: &str) -> String {
    let lines: Vec<&str> = head.split("\r\n").collect();
    let mut out = String::new();
    for (i, line) in lines.iter().enumerate() {
        if i > 0 {
            out.push_str("\r\n");
        }
        if i == 0 {
            out.push_str(line);
        } else if let Some(colon) = line.find(':') {
            out.push_str(&line[..colon].to_ascii_lowercase());
            out.push_str(&line[colon..]);
        } else {
            out.push_str(line);
        }
    }
    out
}

/// The test server: reads the request head, answers `200` with the head as its body, and
/// closes. It listens on the reserved `port` so the config's `server s 127.0.0.1:<port>`
/// reaches it.
fn echo_head_server(port: u16) -> SocketAddr {
    let addr: SocketAddr = format!("127.0.0.1:{}", port).parse().unwrap();
    let l = TcpListener::bind(addr).expect("bind");
    let addr = l.local_addr().unwrap();
    thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else {
                continue;
            };
            thread::spawn(move || {
                let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
                let mut buf = Vec::new();
                loop {
                    if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                    let mut b = [0u8; 65536];
                    match s.read(&mut b) {
                        Ok(0) => return,
                        Err(_) => return,
                        Ok(n) => buf.extend_from_slice(&b[..n]),
                    }
                }
                let head = &buf[..buf.windows(4).position(|w| w == b"\r\n\r\n").unwrap()];
                let body = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    head.len(),
                    std::str::from_utf8(head).unwrap()
                );
                let _ = s.write_all(body.as_bytes());
            });
        }
    });
    addr
}

/// Builds the configuration. `section` is the block of `http-hardening` lines (may be
/// empty); `bind_opt` is the `bind` option (may be empty); `section_at_end` places the
/// section after the backend (so the `bind` precedes the declaration).
fn build_config(section: &str, bind_opt: &str, fe: u16, be: u16, section_at_end: bool) -> String {
    let defaults = "defaults\n    mode http\n    timeout client 2s\n    timeout server 2s\n    timeout connect 1s\n";
    let bind_suffix = if bind_opt.is_empty() {
        String::new()
    } else {
        format!(" {}", bind_opt)
    };
    let frontend = format!(
        "frontend f\n    bind 127.0.0.1:{}{}\n    default_backend b\n",
        fe, bind_suffix
    );
    let backend = format!("backend b\n    server s 127.0.0.1:{}\n", be);
    let section_block = if section.is_empty() {
        String::new()
    } else {
        format!("{}\n", section)
    };
    if section_at_end {
        format!("global\n    thread-groups 1\n{}{}{}{}", defaults, frontend, backend, section_block)
    } else {
        format!("global\n    thread-groups 1\n{}{}{}{}", section_block, defaults, frontend, backend)
    }
}

/// Runs the eight requests against the proxy and checks each against `expected`.
fn run_row(name: &str, section: &str, bind_opt: &str, expected: &[(&str, &str, Option<&str>)]) {
    let fe = common::reserve_port();
    let be = common::reserve_port();
    let _be_addr = echo_head_server(be);
    let fe_addr: SocketAddr = format!("127.0.0.1:{}", fe).parse().unwrap();
    let cfg = build_config(section, bind_opt, fe, be, false);
    let f = NamedTempFile::new().expect("tempfile");
    std::fs::write(f.path(), &cfg).expect("write cfg");

    let bin = std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string());
    let _child = common::Alcyon(Command::new(&bin)
        .arg("-f")
        .arg(f.path())
        .arg("-d")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn"));
    assert!(common::wait_listening(fe_addr), "proxy did not listen");

    for (id, status, body) in expected {
        let id = *id;
        let status = *status;
        let body = *body;
        let raw = match id {
            "dup" => dup(),
            "lc" => lc(),
            "us" => us(),
            "xh" => xh(),
            "cl0" => cl0(),
            "clte" => clte(),
            "ctl" => ctl(),
            "fold" => fold(),
            _ => panic!("unknown request {}", id),
        };
        let mut c = TcpStream::connect(fe_addr).expect("connect");
        let _ = c.set_read_timeout(Some(Duration::from_secs(5)));
        c.write_all(&raw).expect("write");
        let mut out = Vec::new();
        let _ = c.read_to_end(&mut out);
        let text = String::from_utf8_lossy(&out);
        let status_line = text.lines().next().unwrap_or("");
        assert!(
            status_line.contains(status),
            "[{name}] {id}: expected status {} but got status line: {status_line:?} (full response: {text:?})",
            status
        );
        if let Some(exp) = body {
            // The response body is the head the server received; verify it.
            let body = text.split("\r\n\r\n").nth(1).unwrap_or("");
            let got = canon(body);
            assert_eq!(got, exp, "[{name}] {id}: expected head {exp:?} but server got {got:?}");
        }
    }
}

macro_rules! row {
    ($name:ident, $section:expr, $bind:expr, $expected:expr) => {
        #[test]
        fn $name() {
            run_row(&stringify!($name), $section, $bind, $expected);
        }
    };
}

row!(h1_no_profile, "", "", BASE);
row!(h2_trusted, "", "http-hardening trusted", BASE);
row!(h3_untrusted, "", "http-hardening untrusted", &[
    ("dup", "200", Some("GET / HTTP/1.1\r\nhost: x")),
    ("lc", "400", None),
    ("us", "200", Some("GET / HTTP/1.1\r\nhost: x\r\nmy_hdr: 1\r\nok: 2")),
    ("xh", "200", Some("GET / HTTP/1.1\r\nhost: x\r\nx-foo: 1\r\nx-bar: 2\r\nxy: 3")),
    ("cl0", "400", None),
    ("clte", "400", None),
    ("ctl", "400", None),
    ("fold", "400", None),
]);
row!(h4_auto, "", "http-hardening auto", BASE);
row!(h5_all_on, "http-hardening p\n    all on", "http-hardening p", &[
    ("dup", "400", None),
    ("lc", "400", None),
    ("us", "400", None),
    ("xh", "200", Some("GET / HTTP/1.1\r\nhost: x\r\nxy: 3")),
    ("cl0", "400", None),
    ("clte", "400", None),
    ("ctl", "400", None),
    ("fold", "400", None),
]);
row!(h6_rej_dup_host, "http-hardening p\n    reject-duplicate-host-header on", "http-hardening p", &[
    ("dup", "400", None),
    ("lc", "200", Some("get / HTTP/1.1\r\nhost: x")),
    ("us", "200", Some("GET / HTTP/1.1\r\nhost: x\r\nmy_hdr: 1\r\nok: 2")),
    ("xh", "200", Some("GET / HTTP/1.1\r\nhost: x\r\nx-foo: 1\r\nx-bar: 2\r\nxy: 3")),
    ("cl0", "200", Some("POST / HTTP/1.1\r\nhost: x\r\ncontent-length: 3")),
    ("clte", "200", Some("POST / HTTP/1.1\r\nhost: x\r\ntransfer-encoding: chunked")),
    ("ctl", "200", Some("GET / HTTP/1.1\r\nhost: x\r\na: b\x01c")),
    ("fold", "200", Some("GET / HTTP/1.1\r\nhost: x\r\na: b   c")),
]);
row!(h7_rej_lcase_method, "http-hardening p\n    reject-lowercase-method on", "http-hardening p", &[
    ("dup", "200", Some("GET / HTTP/1.1\r\nhost: x")),
    ("lc", "400", None),
    ("us", "200", Some("GET / HTTP/1.1\r\nhost: x\r\nmy_hdr: 1\r\nok: 2")),
    ("xh", "200", Some("GET / HTTP/1.1\r\nhost: x\r\nx-foo: 1\r\nx-bar: 2\r\nxy: 3")),
    ("cl0", "200", Some("POST / HTTP/1.1\r\nhost: x\r\ncontent-length: 3")),
    ("clte", "200", Some("POST / HTTP/1.1\r\nhost: x\r\ntransfer-encoding: chunked")),
    ("ctl", "200", Some("GET / HTTP/1.1\r\nhost: x\r\na: b\x01c")),
    ("fold", "200", Some("GET / HTTP/1.1\r\nhost: x\r\na: b   c")),
]);
row!(h8_rej_underscore_hdr, "http-hardening p\n    reject-underscore-in-header-name on", "http-hardening p", &[
    ("dup", "200", Some("GET / HTTP/1.1\r\nhost: x")),
    ("lc", "200", Some("get / HTTP/1.1\r\nhost: x")),
    ("us", "400", None),
    ("xh", "200", Some("GET / HTTP/1.1\r\nhost: x\r\nx-foo: 1\r\nx-bar: 2\r\nxy: 3")),
    ("cl0", "200", Some("POST / HTTP/1.1\r\nhost: x\r\ncontent-length: 3")),
    ("clte", "200", Some("POST / HTTP/1.1\r\nhost: x\r\ntransfer-encoding: chunked")),
    ("ctl", "200", Some("GET / HTTP/1.1\r\nhost: x\r\na: b\x01c")),
    ("fold", "200", Some("GET / HTTP/1.1\r\nhost: x\r\na: b   c")),
]);
row!(h9_del_underscore_hdr, "http-hardening p\n    delete-underscore-in-header-name on", "http-hardening p", &[
    ("dup", "200", Some("GET / HTTP/1.1\r\nhost: x")),
    ("lc", "200", Some("get / HTTP/1.1\r\nhost: x")),
    ("us", "200", Some("GET / HTTP/1.1\r\nhost: x\r\nok: 2")),
    ("xh", "200", Some("GET / HTTP/1.1\r\nhost: x\r\nx-foo: 1\r\nx-bar: 2\r\nxy: 3")),
    ("cl0", "200", Some("POST / HTTP/1.1\r\nhost: x\r\ncontent-length: 3")),
    ("clte", "200", Some("POST / HTTP/1.1\r\nhost: x\r\ntransfer-encoding: chunked")),
    ("ctl", "200", Some("GET / HTTP/1.1\r\nhost: x\r\na: b\x01c")),
    ("fold", "200", Some("GET / HTTP/1.1\r\nhost: x\r\na: b   c")),
]);
row!(h10_del_and_rej_underscore, "http-hardening p\n    delete-underscore-in-header-name on\n    reject-underscore-in-header-name on", "http-hardening p", &[
    ("dup", "200", Some("GET / HTTP/1.1\r\nhost: x")),
    ("lc", "200", Some("get / HTTP/1.1\r\nhost: x")),
    ("us", "400", None),
    ("xh", "200", Some("GET / HTTP/1.1\r\nhost: x\r\nx-foo: 1\r\nx-bar: 2\r\nxy: 3")),
    ("cl0", "200", Some("POST / HTTP/1.1\r\nhost: x\r\ncontent-length: 3")),
    ("clte", "200", Some("POST / HTTP/1.1\r\nhost: x\r\ntransfer-encoding: chunked")),
    ("ctl", "200", Some("GET / HTTP/1.1\r\nhost: x\r\na: b\x01c")),
    ("fold", "200", Some("GET / HTTP/1.1\r\nhost: x\r\na: b   c")),
]);
row!(h11_del_unregistered, "http-hardening p\n    delete-unregistered-header-fields on", "http-hardening p", &[
    ("dup", "200", Some("GET / HTTP/1.1\r\nhost: x")),
    ("lc", "200", Some("get / HTTP/1.1\r\nhost: x")),
    ("us", "200", Some("GET / HTTP/1.1\r\nhost: x\r\nmy_hdr: 1\r\nok: 2")),
    ("xh", "200", Some("GET / HTTP/1.1\r\nhost: x\r\nxy: 3")),
    ("cl0", "200", Some("POST / HTTP/1.1\r\nhost: x\r\ncontent-length: 3")),
    ("clte", "200", Some("POST / HTTP/1.1\r\nhost: x\r\ntransfer-encoding: chunked")),
    ("ctl", "200", Some("GET / HTTP/1.1\r\nhost: x\r\na: b\x01c")),
    ("fold", "200", Some("GET / HTTP/1.1\r\nhost: x\r\na: b   c")),
]);
row!(h12_rej_cl_lead_zero, "http-hardening p\n    reject-content-length-leading-zero on", "http-hardening p", &[
    ("dup", "200", Some("GET / HTTP/1.1\r\nhost: x")),
    ("lc", "200", Some("get / HTTP/1.1\r\nhost: x")),
    ("us", "200", Some("GET / HTTP/1.1\r\nhost: x\r\nmy_hdr: 1\r\nok: 2")),
    ("xh", "200", Some("GET / HTTP/1.1\r\nhost: x\r\nx-foo: 1\r\nx-bar: 2\r\nxy: 3")),
    ("cl0", "400", None),
    ("clte", "200", Some("POST / HTTP/1.1\r\nhost: x\r\ntransfer-encoding: chunked")),
    ("ctl", "200", Some("GET / HTTP/1.1\r\nhost: x\r\na: b\x01c")),
    ("fold", "200", Some("GET / HTTP/1.1\r\nhost: x\r\na: b   c")),
]);
row!(h13_from_untrusted, "http-hardening p from untrusted\n    reject-lowercase-method off", "http-hardening p", &[
    ("dup", "200", Some("GET / HTTP/1.1\r\nhost: x")),
    ("lc", "200", Some("get / HTTP/1.1\r\nhost: x")),
    ("us", "200", Some("GET / HTTP/1.1\r\nhost: x\r\nmy_hdr: 1\r\nok: 2")),
    ("xh", "200", Some("GET / HTTP/1.1\r\nhost: x\r\nx-foo: 1\r\nx-bar: 2\r\nxy: 3")),
    ("cl0", "400", None),
    ("clte", "400", None),
    ("ctl", "400", None),
    ("fold", "400", None),
]);
row!(h14_all_on_reject_off, "http-hardening p\n    all on\n    all-reject off", "http-hardening p", &[
    ("dup", "200", Some("GET / HTTP/1.1\r\nhost: x")),
    ("lc", "200", Some("get / HTTP/1.1\r\nhost: x")),
    ("us", "200", Some("GET / HTTP/1.1\r\nhost: x\r\nok: 2")),
    ("xh", "200", Some("GET / HTTP/1.1\r\nhost: x\r\nxy: 3")),
    ("cl0", "200", Some("POST / HTTP/1.1\r\nhost: x\r\ncontent-length: 3")),
    ("clte", "200", Some("POST / HTTP/1.1\r\nhost: x\r\ntransfer-encoding: chunked")),
    ("ctl", "200", Some("GET / HTTP/1.1\r\nhost: x\r\na: b\x01c")),
    ("fold", "200", Some("GET / HTTP/1.1\r\nhost: x\r\na: b   c")),
]);
row!(h15_untrusted_dup_host, "http-hardening untrusted\n    reject-duplicate-host-header on", "http-hardening untrusted", &[
    ("dup", "400", None),
    ("lc", "400", None),
    ("us", "200", Some("GET / HTTP/1.1\r\nhost: x\r\nmy_hdr: 1\r\nok: 2")),
    ("xh", "200", Some("GET / HTTP/1.1\r\nhost: x\r\nx-foo: 1\r\nx-bar: 2\r\nxy: 3")),
    ("cl0", "400", None),
    ("clte", "400", None),
    ("ctl", "400", None),
    ("fold", "400", None),
]);

/// Runs `haproxy/alcyon -c` on a config and checks that the stderr contains `want` (or
/// that it loads when `want` is empty).
fn run_load(name: &str, section: &str, bind_opt: &str, section_at_end: bool, want: &str) {
    let fe = common::reserve_port();
    let be = common::reserve_port();
    let cfg = build_config(section, bind_opt, fe, be, section_at_end);
    let f = NamedTempFile::new().expect("tempfile");
    std::fs::write(f.path(), &cfg).expect("write cfg");

    let bin = std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string());
    let out = Command::new(&bin)
        .arg("-c")
        .arg("-f")
        .arg(f.path())
        .output()
        .expect("run -c");
    let stderr = String::from_utf8_lossy(&out.stderr);
    if want.is_empty() {
        assert!(
            out.status.success(),
            "[{name}] expected load to succeed, got exit {:?}, stderr: {stderr:?}",
            out.status.code()
        );
    } else {
        assert!(!out.status.success(), "[{name}] expected load to fail but succeeded; stderr: {stderr:?}");
        assert!(
            stderr.contains(want),
            "[{name}] expected stderr to contain {want:?} but got: {stderr:?}"
        );
    }
}

macro_rules! load {
    ($name:ident, $section:expr, $bind:expr, $want:expr) => {
        #[test]
        fn $name() {
            run_load(&stringify!($name), $section, $bind, false, $want);
        }
    };
}

load!(l1_unknown_kw, "http-hardening p\n    nosuch on", "", "unknown keyword 'nosuch' in http-hardening 'p'.");
load!(l2_expect_on_off, "http-hardening p\n    reject-lowercase-method", "", "'reject-lowercase-method' expects 'on' or 'off'.");
load!(l3_unexpected_arg, "http-hardening p\n    reject-lowercase-method on x", "", "'reject-lowercase-method' cannot handle unexpected argument 'x'.");
load!(l4_reserved_auto, "http-hardening auto", "", "'http-hardening' name 'auto' is reserved.");
load!(l5_inherit_auto, "http-hardening p from auto", "", "'http-hardening p' cannot inherit from 'auto' (not found).");
load!(l6_inherit_q, "http-hardening p from q", "", "'http-hardening p' cannot inherit from 'q' (not found).");
load!(l7_dup_p, "http-hardening p\n    all on\nhttp-hardening p\n    all on", "", "http-hardening 'p' has same name as another one (declared at");
load!(l8_dup_untrusted, "http-hardening untrusted\nhttp-hardening untrusted", "", "http-hardening 'untrusted' has same name as another one (declared at");
load!(l9_no_name, "http-hardening", "", "missing name for http-hardening section.");
load!(l10_extra_arg, "http-hardening p x", "", "'http-hardening p' only supports an optional 'from <name>'.");
load!(l11_undeclared_q, "", "http-hardening q", "unknown http-hardening profile 'q' (it must be declared before)");
load!(l12_no_name, "", "http-hardening", "expects a profile name as argument");
load!(l14_auto_on_off, "http-hardening p\n    all-reject on", "http-hardening auto", "");

#[test]
fn l13_bind_before_section() {
    // The section that declares `p` comes after the frontend, so the bind precedes it.
    run_load("L13", "http-hardening p\n    all on", "http-hardening p", true, "unknown http-hardening profile 'p' (it must be declared before)");
}

/// Listener ids restart at 1 in every proxy and `bind ... id N` is user-set: the profile
/// belongs to the listener, not to a process-wide table indexed by `luid`.
/// `bind_a`/`bind_b` are the bind options of the first and second frontend (both listeners
/// get `luid` 1 unless one sets an `id`); the lower-case-method request must be refused by
/// the hardened frontend only. Returns the two status lines.
fn two_frontends(bind_a: &str, bind_b: &str) -> (String, String) {
    let (fa, fb, be) = (common::reserve_port(), common::reserve_port(), common::reserve_port());
    let _be = echo_head_server(be);
    let cfg = format!(
        "global\n    thread-groups 1\nhttp-hardening p\n    reject-lowercase-method on\n\
         defaults\n    mode http\n    timeout client 2s\n    timeout server 2s\n    timeout connect 1s\n\
         frontend a\n    bind 127.0.0.1:{fa} {bind_a}\n    default_backend b\n\
         frontend c\n    bind 127.0.0.1:{fb} {bind_b}\n    default_backend b\n\
         backend b\n    server s 127.0.0.1:{be}\n"
    );
    let f = NamedTempFile::new().expect("tempfile");
    std::fs::write(f.path(), &cfg).expect("write cfg");
    let _child = common::Alcyon(
        Command::new(env!("CARGO_BIN_EXE_alcyon"))
            .arg("-f")
            .arg(f.path())
            .arg("-d")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn"),
    );
    let (aa, ab): (SocketAddr, SocketAddr) = (format!("127.0.0.1:{fa}").parse().unwrap(), format!("127.0.0.1:{fb}").parse().unwrap());
    assert!(common::wait_listening(aa) && common::wait_listening(ab), "proxy did not listen");
    let ask = |addr: SocketAddr| {
        let mut c = TcpStream::connect(addr).expect("connect");
        let _ = c.set_read_timeout(Some(Duration::from_secs(5)));
        c.write_all(&lc()).expect("write");
        let mut out = Vec::new();
        let _ = c.read_to_end(&mut out);
        String::from_utf8_lossy(&out).lines().next().unwrap_or("").to_string()
    };
    (ask(aa), ask(ab))
}

#[test]
fn p1_profile_on_second_proxy_only() {
    // Both listeners have luid 1; only the second frontend's bind names the profile.
    let (first, second) = two_frontends("", "http-hardening p");
    assert!(first.contains("200"), "unhardened frontend must pass the request: {first:?}");
    assert!(second.contains("400"), "hardened frontend must refuse it: {second:?}");
}

#[test]
fn p2_huge_bind_id_with_profile_serves() {
    // `id 2000000000` used to size a table by the largest luid (~16 GB).
    let (first, second) = two_frontends("", "id 2000000000 http-hardening p");
    assert!(first.contains("200"), "unhardened frontend must pass the request: {first:?}");
    assert!(second.contains("400"), "hardened frontend must refuse it: {second:?}");
}
