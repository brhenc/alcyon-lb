// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
//! A response rule's condition that reads the request's head (`path_beg`, `hdr`, `urlp`...)
//! never matches: in the response direction `HAProxy`'s `smp_prefetch_htx` has no request to
//! read, for a server's response and for its own replies alike. It warns at load, naming the ACL
//! keyword as written (`path_beg`) although the fetch behind it (`path`) is what conflicts.
//! All measured on 3.6-dev1; `T281_ORACLE=/path/to/haproxy` runs these tests against it.

use crate::common;

use std::fmt::Write as _;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};

fn bin() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

/// Conditions on the request's head, every one true of the request [`REQUEST`].
const REQUEST_TERMS: [&str; 16] = [
    "{ path_beg /a }",
    "{ path /ab }",
    "{ path -m beg /a }",
    "{ url_sub q= }",
    "{ urlp(q) 1 }",
    "{ urlp_beg(q) 1 }",
    "{ query -m found }",
    "{ base_sub ab }",
    "{ hdr(host) h }",
    "{ hdr_beg(host) h }",
    "{ hdr_cnt(host) 1 }",
    "{ req.hdr(host) h }",
    "{ cook(c) v }",
    "{ cook_beg(c) v }",
    "{ req.cook_cnt(c) 1 }",
    "{ http_auth_user a }",
];

const REQUEST: &str = "Host: h\r\nCookie: c=v\r\nAuthorization: Basic YTpi\r\nConnection: close\r\n\r\n";

/// Conditions that hold: what of the request outlives its head, a negated miss, and an ACL of
/// several lines one of which reads the response.
const HOLDING: [&str; 7] =
    ["{ method GET }", "{ req.ver 1.1 }", "!{ path_beg /a }", "!is_a", "a_or_ok", "{ status 200 }", "TRUE"];

/// Conditions on a named ACL that only reads the request.
const NAMED: [&str; 2] = ["is_a", "a_or_b"];

const ACLS: &str = "  acl is_a path_beg /a\n  acl a_or_ok path_beg /a\n  acl a_or_ok status 200\n  \
                    acl a_or_ok hdr(host) h\n  acl a_or_b path_beg /a\n  acl a_or_b hdr_beg(host) h\n";

fn all_terms() -> impl Iterator<Item = &'static str> {
    REQUEST_TERMS.into_iter().chain(NAMED).chain(HOLDING)
}

/// One `set-header` per condition, named `<prefix><index>`.
fn rules(directive: &str, prefix: &str) -> String {
    all_terms().enumerate().fold(ACLS.to_string(), |mut out, (i, t)| {
        writeln!(out, "  {directive} set-header {prefix}{i} yes if {t}").unwrap();
        out
    })
}

struct Fixture {
    addr: SocketAddr,
    dir: PathBuf,
    child: Child,
}

impl Fixture {
    fn start(rules_fe: &str, rules_be: &str) -> Fixture {
        let origin = TcpListener::bind("127.0.0.1:0").unwrap();
        let origin_addr = origin.local_addr().unwrap();
        std::thread::spawn(move || {
            for c in origin.incoming() {
                let Ok(mut c) = c else { return };
                let mut buf = [0u8; 4096];
                let _ = c.read(&mut buf);
                let _ = c.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
            }
        });
        let addr = common::reserve_addr();
        let dir = PathBuf::from(format!("/tmp/res-req-acl-{}-{}", std::process::id(), addr.port()));
        std::fs::create_dir_all(&dir).unwrap();
        let cfg = dir.join("c.cfg");
        std::fs::write(
            &cfg,
            format!(
                "defaults\n  mode http\n  timeout connect 2s\n  timeout client 5s\n  timeout server 5s\n\
                 frontend f\n  bind {addr}\n{rules_fe}  http-request return status 200 if {{ path /ab/own }}\n  \
                 default_backend b\nbackend b\n{rules_be}  server s {origin_addr}\n"
            ),
        )
        .unwrap();
        let child = Command::new(bin()).arg("-f").arg(&cfg).stdout(Stdio::null()).stderr(Stdio::null()).spawn().unwrap();
        assert!(common::wait_listening(addr));
        Fixture { addr, dir, child }
    }

    /// The conditions that held for `path`, by the headers `prefix` marks.
    fn held(&self, path: &str, prefix: &str) -> Vec<&'static str> {
        let mut c = TcpStream::connect(self.addr).unwrap();
        c.set_read_timeout(Some(std::time::Duration::from_secs(8))).unwrap();
        c.write_all(format!("GET {path}?q=1 HTTP/1.1\r\n{REQUEST}").as_bytes()).unwrap();
        let mut out = Vec::new();
        let _ = c.read_to_end(&mut out);
        let out = String::from_utf8_lossy(&out).to_ascii_lowercase();
        assert!(out.starts_with("http/1.1 200"), "{out}");
        all_terms().enumerate().filter(|(i, _)| out.contains(&format!("\r\n{prefix}{i}: yes\r\n"))).map(|(_, t)| t).collect()
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        common::stop(&mut self.child);
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

#[test]
fn a_response_rule_never_matches_the_request_head() {
    let f = Fixture::start(&rules("http-response", "f"), &rules("http-response", "b"));
    assert_eq!(f.held("/ab", "f"), HOLDING, "frontend");
    assert_eq!(f.held("/ab", "b"), HOLDING, "backend");
}

#[test]
fn nor_does_an_after_response_rule_even_on_the_proxys_own_reply() {
    let f = Fixture::start(&rules("http-after-response", "a"), "");
    assert_eq!(f.held("/ab", "a"), HOLDING, "a server's response");
    assert_eq!(f.held("/ab/own", "a"), HOLDING, "http-request return");
}

/// `tcp-response content` reads the same nothing. `var` shows what it saw.
#[test]
fn nor_does_a_tcp_response_content_rule() {
    let be = "  tcp-response content set-var(txn.a) str(yes) if { path_beg /a }\n  \
              tcp-response content set-var(txn.b) str(yes) if !{ path_beg /a }\n  \
              http-response set-header b0 yes if { var(txn.a) -m found }\n  \
              http-response set-header b1 yes if { var(txn.b) -m found }\n";
    let f = Fixture::start("", be);
    assert_eq!(f.held("/ab", "b"), [REQUEST_TERMS[1]], "only the negated one");
}

/// The warnings of `section` with `lines`, without their `[file:line]`.
fn warnings(section: &str, lines: &str) -> Vec<String> {
    let addr = common::reserve_addr();
    let cfg = PathBuf::from(format!("/tmp/res-req-acl-w-{}-{}.cfg", std::process::id(), addr.port()));
    std::fs::write(&cfg, format!("defaults\n  mode http\n  timeout connect 2s\n  timeout client 5s\n  timeout server 5s\n{section}\n{lines}")).unwrap();
    let out = Command::new(bin()).arg("-c").arg("-f").arg(&cfg).output().unwrap();
    let _ = std::fs::remove_file(&cfg);
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(!err.contains("[ALERT]"), "{err}");
    err.lines()
        .filter(|l| l.contains("incompatible"))
        .map(|l| l.split_once("] : ").unwrap().1.to_string())
        .collect()
}

#[test]
fn the_warning_names_the_keyword_as_it_is_written() {
    for kw in ["path_beg", "hdr", "hdr_dom", "cook_sub", "urlp_reg", "url_end", "base_dir", "path_len", "payload"] {
        let (args, value) = match kw {
            "path_len" => ("", "3"),
            "hdr" | "hdr_dom" | "cook_sub" | "urlp_reg" => ("(x)", "v"),
            "payload" => ("(0,1)", "61"),
            _ => ("", "v"),
        };
        for directive in ["http-response", "http-after-response"] {
            assert_eq!(
                warnings("backend b", &format!("  {directive} set-header a b if {{ {kw}{args} {value} }}\n")),
                [format!("'anonymous acl will never match because it uses keyword '{kw}' which is incompatible with 'backend http-response header rule''.")],
                "{directive} {kw}"
            );
        }
    }
    assert_eq!(
        warnings("backend b", "  acl a path_beg /a\n  acl a hdr(h) x\n  http-response set-header a b if a\n"),
        ["'acl 'a' will never match because it only involves keywords that are incompatible with 'backend http-response header rule''."]
    );
    assert_eq!(
        warnings("backend b", "  acl a status 200\n  acl a path_beg /a\n  http-response set-header a b if a\n"),
        ["'acl 'a' involves keywords 'path_beg' which is incompatible with 'backend http-response header rule''."]
    );
    assert_eq!(
        warnings("backend b", "  tcp-response content accept if { path_beg /a }\n"),
        ["anonymous acl will never match in 'tcp-response content' because it uses keyword 'path_beg' which is incompatible with 'backend tcp-response content rule'"]
    );
    // The mirror: a request rule that reads the response by an ACL keyword.
    assert_eq!(
        warnings("backend b", "  http-request set-header a b if { shdr_beg(x) v }\n"),
        ["'anonymous acl will never match because it uses keyword 'shdr_beg' which is incompatible with 'backend http-request header rule''."]
    );
}
