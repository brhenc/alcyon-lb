// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! `redirect location|prefix|scheme ...` as a line of a `frontend`, `listen` or `backend`
//! (`proxy_parse_redirect`; T709). The rules are a list of their own that runs once the section's
//! `http-request` rules, header name check and stats page are done with the request
//! (`http_process_req_common`), and their target is a plain string, not a log-format.
//!
//! Set `T281_ORACLE=/path/to/haproxy` to run against the HAProxy oracle.

use crate::common;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::process::{Command, Stdio};

fn bin() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

/// `<status> <location> [<cache-control>] [<set-cookie>] [x-rule]` of the answer to `target`.
fn ask(addr: SocketAddr, target: &str) -> String {
    let mut s = TcpStream::connect(addr).expect("connect");
    write!(s, "GET {target} HTTP/1.1\r\nhost: a.test\r\nbad.name: 1\r\nconnection: close\r\n\r\n").expect("send");
    let mut r = String::new();
    let _ = s.read_to_string(&mut r);
    let head = r.split("\r\n\r\n").next().unwrap_or("");
    let mut got = head.split(' ').nth(1).unwrap_or("none").to_string();
    for name in ["location: ", "cache-control: ", "set-cookie: ", "x-rule: "] {
        if let Some(v) = head.lines().find_map(|l| l.strip_prefix(name)) {
            got = format!("{got} {v}");
        }
    }
    got
}

/// (the section's lines, the backend's lines, the target asked for, the answer)
const ROWS: &[(&str, &str, &str, &str)] = &[
    ("redirect scheme https", "", "/x?q=1", "302 https://a.test/x?q=1 no-cache"),
    ("redirect scheme https code 301 if { hdr(host) -i a.test }", "", "/x", "301 https://a.test/x"),
    ("redirect scheme https unless { hdr(host) -i a.test }", "", "/x", "200"),
    ("redirect location http://b.test/ code 308", "", "/x", "308 http://b.test/"),
    ("redirect prefix http://b.test code 303", "", "/x", "303 http://b.test/x no-cache"),
    ("", "redirect prefix http://b.test code 303", "/x", "303 http://b.test/x no-cache"),
    ("redirect prefix / drop-query append-slash set-cookie seen=1", "", "/x?q=1", "302 /x/ no-cache seen=1; path=/;"),
    ("redirect location /l clear-cookie seen", "", "/x", "302 /l no-cache seen; path=/; Max-Age=0;"),
    ("redirect location /l set-cookie-fmt p=%[path]", "", "/x", "302 /l no-cache p=/x; path=/;"),
    // The first whose condition holds.
    ("redirect location /a if { path /a }\n redirect location /b if { path /x }\n redirect location /c", "", "/x", "302 /b no-cache"),
    // A plain string: nothing of it is a format.
    ("redirect location /%[path]/%ci/%%/100%", "", "/x", "302 /%[path]/%ci/%%/100% no-cache"),
    ("redirect prefix /%[path]", "", "/x", "302 /%[path]/x no-cache"),
    ("redirect scheme %[path]", "", "/x", "302 %[path]://a.test/x no-cache"),
    // After every `http-request` rule, whatever the order of the lines; `allow` only ends those.
    ("redirect location /r\n http-request return status 200 content-type text/plain string ret", "", "/x", "200"),
    ("redirect location /r\n http-request deny", "", "/x", "403 no-cache"),
    ("http-request allow\n redirect location /r", "", "/x", "302 /r no-cache"),
    ("redirect prefix /p\n http-request set-path /changed", "", "/x", "302 /p/changed no-cache"),
    ("redirect location /r\n http-request redirect location /h", "", "/x", "302 /h no-cache"),
    ("option http-buffer-request\n redirect location /r\n http-request allow", "", "/x", "302 /r no-cache"),
    ("", "redirect location /r\n http-request return status 200 content-type text/plain string ret", "/x", "200"),
    ("", "http-request allow\n redirect location /r", "/x", "302 /r no-cache"),
    ("http-request allow", "redirect location /r", "/x", "302 /r no-cache"),
    ("redirect location /f", "redirect location /b", "/x", "302 /f no-cache"),
    // The stats page and the header name check are before them.
    ("stats uri /st\n redirect location /r", "", "/st", "200 no-cache"),
    ("stats uri /st\n redirect location /r", "", "/x", "302 /r no-cache"),
    ("", "stats uri /st\n redirect location /r", "/st", "200 no-cache"),
    ("option http-restrict-req-hdr-names reject\n redirect location /r", "", "/x", "403 no-cache"),
    ("", "option http-restrict-req-hdr-names reject\n redirect location /r", "/x", "403 no-cache"),
    // The last rule is that of the `http-request` list, never the statement.
    ("redirect location /r\n http-after-response set-header x-rule <%[last_rule_line]>", "", "/x", "302 /r no-cache <>"),
];

#[test]
fn the_statement_answers_after_the_http_request_rules() {
    let srv = common::reserve_addr();
    let mut cfg = format!(
        "defaults\n mode http\n timeout connect 5s\n timeout client 5s\n timeout server 5s\n\
         listen srv\n bind {srv}\n http-request return status 200\n"
    );
    let mut rows = Vec::new();
    for (i, (fe, be, target, want)) in ROWS.iter().enumerate() {
        let addr = common::reserve_addr();
        cfg += &format!("frontend f{i}\n bind {addr}\n {fe}\n default_backend b{i}\nbackend b{i}\n {be}\n server s {srv}\n");
        rows.push((addr, *target, *want, *fe, *be));
        // A `listen` is both.
        if be.is_empty() {
            let addr = common::reserve_addr();
            cfg += &format!("listen l{i}\n bind {addr}\n {fe}\n server s {srv}\n");
            rows.push((addr, *target, *want, *fe, "(listen)"));
        }
    }
    let mut file = tempfile::NamedTempFile::new().expect("cfg");
    file.write_all(cfg.as_bytes()).expect("write");
    let mut child = Command::new(bin()).arg("-db").arg("-f").arg(file.path()).stdout(Stdio::null()).stderr(Stdio::null()).spawn().expect("spawn");
    assert!(common::wait_listening(srv), "never listened");
    let mut wrong = Vec::new();
    for (addr, target, want, fe, be) in rows {
        let got = ask(addr, target);
        if got != want {
            wrong.push(format!("{fe:?} {be:?} {target}: got {got:?}, want {want:?}"));
        }
    }
    common::stop(&mut child);
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// The end of a request a statement answered: its state in the log, and who counts it.
#[test]
fn the_statement_is_logged_and_counted_as_a_local_answer() {
    let (f, g, srv) = (common::reserve_addr(), common::reserve_addr(), common::reserve_addr());
    let dir = tempfile::tempdir().expect("dir");
    let (path, sock, err) = (dir.path().join("c.cfg"), dir.path().join("s"), dir.path().join("err"));
    std::fs::write(
        &path,
        format!(
            "global\n stats socket {}\ndefaults\n mode http\n timeout connect 5s\n timeout client 5s\n timeout server 5s\n\
             log stderr format raw local0\n log-format \"LOG %ft %b/%s %ST %tsc %[last_rule_line]\"\n\
             frontend f\n bind {f}\n redirect location /r\n default_backend b\n\
             frontend g\n bind {g}\n default_backend b\n\
             backend b\n http-request set-header a b\n redirect location /r\n server s {srv}\n",
            sock.display()
        ),
    )
    .expect("write");
    let mut child = Command::new(bin())
        .arg("-db")
        .arg("-f")
        .arg(&path)
        .stdout(Stdio::null())
        .stderr(std::fs::File::create(&err).expect("err"))
        .spawn()
        .expect("spawn");
    assert!(common::wait_listening(f) && common::wait_listening(g), "never listened");
    for a in [f, g] {
        assert_eq!(ask(a, "/x"), "302 /r no-cache");
    }
    let mut s = std::os::unix::net::UnixStream::connect(&sock).expect("cli");
    s.write_all(b"show stat\n").expect("send");
    let mut csv = String::new();
    s.read_to_string(&mut csv).expect("read");
    let names: Vec<&str> = csv.lines().next().expect("head").trim_start_matches("# ").split(',').collect();
    let row = |px: &str, sv: &str| {
        let line = csv.lines().find(|l| l.starts_with(&format!("{px},{sv},"))).expect("row");
        let v: Vec<&str> = line.split(',').collect();
        let of = |n: &str| v[names.iter().position(|x| *x == n).expect(n)].to_string();
        format!("{px} hrsp_3xx={} intercepted={} eresp={}", of("hrsp_3xx"), of("intercepted"), of("eresp"))
    };
    let got = [row("f", "FRONTEND"), row("g", "FRONTEND"), row("b", "BACKEND")];
    common::stop(&mut child);
    let log = std::fs::read_to_string(&err).expect("log");
    let lines: Vec<&str> = log.lines().filter_map(|l| l.split("LOG ").nth(1)).filter(|l| !l.contains(" 400 ")).collect();
    println!("{got:?}\n{lines:?}");
    assert_eq!(lines, WANT_LOG);
    assert_eq!(got, WANT_STAT);
}

const WANT_LOG: &[&str] = &["f f/<NOSRV> 302 LR-- -", "g b/<NOSRV> 302 LR-- -"];
const WANT_STAT: [&str; 3] = [
    "f hrsp_3xx=1 intercepted=1 eresp=",
    "g hrsp_3xx=1 intercepted=0 eresp=",
    "b hrsp_3xx=1 intercepted= eresp=0",
];

/// What `-c` says of a configuration: its exit status and the text after each `[file:line] : `.
fn check(body: &str) -> (Option<i32>, Vec<String>) {
    let mut file = tempfile::NamedTempFile::new().expect("cfg");
    write!(file, "defaults\n mode http\n timeout connect 5s\n timeout client 5s\n timeout server 5s\n{body}\n").expect("write");
    let out = Command::new(bin()).arg("-c").arg("-f").arg(file.path()).output().expect("run");
    let at = format!("[{}:", file.path().display());
    let text = String::from_utf8_lossy(&out.stderr).into_owned();
    let said = text
        .lines()
        .filter_map(|l| l.split_once(&at).map(|(_, r)| r.to_string()).or_else(|| l.contains("rules ignored").then(|| l.split_once(": ").map_or(l, |x| x.1).trim().to_string())))
        // HAProxy quotes the cookie with the attributes it adds.
        .map(|l: String| l.replace("; path=/;>", ">"))
        .collect();
    (out.status.code(), said)
}

#[test]
fn the_parser_words_errors_and_misplaced_lines_as_haproxy() {
    let l = " bind 127.0.0.1:18080\n server s 127.0.0.1:1\n";
    let rows: &[(String, Option<i32>, &[&str])] = &[
        (format!("listen l\n{l} redirect location /a"), Some(0), &[]),
        (format!("listen l\n{l} redirect"), Some(1), &["9] : error detected in proxy 'l' while parsing redirect rule : redirection type expected ('prefix', 'location', or 'scheme')."]),
        (format!("listen l\n{l} redirect location"), Some(1), &["9] : error detected in proxy 'l' while parsing redirect rule : missing argument for 'location'."]),
        (format!("listen l\n{l} redirect code 301"), Some(1), &["9] : error detected in proxy 'l' while parsing redirect rule : redirection type expected ('prefix', 'location', or 'scheme')."]),
        (format!("listen l\n{l} redirect location /a code 305"), Some(1), &["9] : error detected in proxy 'l' while parsing redirect rule : 'code': unsupported HTTP code '305' (must be one of 301, 302, 303, 307 or 308)."]),
        (format!("listen l\n{l} redirect location /a nosuch"), Some(1), &["9] : error detected in proxy 'l' while parsing redirect rule : expects 'code', 'prefix', 'location', 'scheme', 'set-cookie', 'set-cookie-fmt', 'clear-cookie', 'drop-query', 'keep-query', 'ignore-empty' or 'append-slash' (was 'nosuch')."]),
        (format!("frontend f\n bind 127.0.0.1:18080\n redirect location /a if nosuch"), Some(1), &["8] : error detected in frontend 'f' while parsing redirect rule : error in condition: no such ACL : 'nosuch'."]),
        (format!("backend b\n redirect location /a if nosuch"), Some(1), &["7] : error detected in backend 'b' while parsing redirect rule : error in condition: no such ACL : 'nosuch'."]),
        (format!("listen l\n{l} redirect location /a set-cookie-fmt %[nosuch]"), Some(1), &["9] : error detected in proxy 'l' while parsing redirect rule : failed to parse sample expression <nosuch]> : unknown fetch method 'nosuch'."]),
        (format!("defaults\n redirect location /a\nlisten l\n{l}"), Some(1), &["7] : 'redirect' not allowed in 'defaults' section."]),
        (format!("listen l\n{l} redirect location /a if TRUE\n http-request deny if TRUE"), Some(0), &["10] : a 'http-request' rule placed after a 'redirect' rule will still be processed before."]),
        (format!("listen l\n{l} use_backend b if TRUE\n redirect location /a\nbackend b"), Some(0), &["10] : a 'redirect' rule placed after a 'use_backend' rule will still be processed before."]),
        (format!("listen l\n{l} use_backend b if TRUE\n http-request deny if TRUE\nbackend b"), Some(0), &["10] : a 'http-request' rule placed after a 'use_backend' rule will still be processed before."]),
        (format!("backend b\n server s 127.0.0.1:1\n use-server s if TRUE\n redirect location /a\nlisten l\n{l}"), Some(0), &["9] : a 'redirect' rule placed after a 'use-server' rule will still be processed before."]),
        (format!("listen l\n{l} mode tcp\n redirect location /a"), Some(0), &["'redirect' rules ignored for proxy 'l' as they require HTTP mode."]),
        (format!("listen l\n{l} redirect location /a if {{ res.hdr(a) b }}"), Some(0), &["9] : 'anonymous acl will never match because it uses keyword 'res.hdr' which is incompatible with 'frontend http-request header rule''."]),
    ];
    let mut wrong = Vec::new();
    for (body, status, want) in rows {
        let (code, said) = check(body);
        if code != *status || said != *want {
            wrong.push(format!("{body:?}\n   got {code:?} {said:?}\n  want {status:?} {want:?}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}
