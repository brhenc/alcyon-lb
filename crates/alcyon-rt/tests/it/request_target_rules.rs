// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! T695: where the path of a request target is. `http://h?q=1` has none, `https://h?x=/a` has
//! none either (the slash is the query's), and neither have `*` and `h:80`; the rules that
//! rewrite a target, the redirects and the fetches must agree on that. And a redirect to the
//! request's own path does not send a browser to another host.
//!
//! The expected answers in `request_target_rules.txt` are `HAProxy 3.6-dev1-c28e778eb`'s,
//! measured on 2026-12-24. `T695_ORACLE=/path/to/haproxy` runs the test on it, and
//! `T695_WRITE=1` with it writes the file again.

use crate::common;

use std::fmt::Write as _;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::process::{Command, Stdio};
use std::time::Duration;

/// What each frontend does with the target before it shows it.
const RULES: &[&str] = &[
    "",
    "http-request replace-path (.*) /x\\1",
    "http-request replace-pathq (.*) /x\\1",
    "http-request replace-uri (.*) \\1/x",
    "http-request set-path /n",
    "http-request set-path %[req.hdr(none)]",
    "http-request set-pathq /n?z",
    "http-request set-query a=1",
    "http-request set-query %[req.hdr(none)]",
    "http-request normalize-uri path-merge-slashes",
    "http-request normalize-uri path-strip-dot",
    "http-request normalize-uri path-strip-dotdot",
    "http-request normalize-uri query-sort-by-name",
    "http-request normalize-uri percent-to-uppercase",
    "http-request normalize-uri percent-decode-unreserved",
    "http-request normalize-uri fragment-strip",
    "http-request normalize-uri fragment-encode",
    "http-request redirect prefix /",
    "http-request redirect prefix %[req.hdr(none)]",
    "http-request redirect prefix / drop-query append-slash",
    "http-request redirect prefix /P",
    "http-request redirect scheme https",
    "http-request redirect scheme https drop-query append-slash",
    "http-request redirect location /l keep-query",
    "http-request redirect location /l?k=1 keep-query",
    "http-request redirect location /l? keep-query",
    "monitor-uri /mon",
];

/// Targets a client sends.
const SENT: &[&str] = &[
    "/",
    "/a//b/./c/../d?z=1&b=2&",
    "/a?",
    "/a??b",
    "//evil.example/a?q=1",
    "/\\evil.example",
    "/%2f%7e%zz?%7e%3f",
    "/mon",
    "/mon?x",
    "http://h",
    "http://h/mon",
    "http://h?q=1",
    "http://h?",
    "https://h?x=/a",
    "http://h//evil.example",
    "HTTP://h/a?b",
    "ws://h",
    "ws://h/a//b?c",
    "ws://h?b=1&a=2",
];

/// Targets only a `set-uri` makes.
const SET: &[&str] = &["http://h", "http://h?q=1", "https://h?x=/a", "*", "*?a=1", "h:80", "ws://h", "ws://h//a", "a/b?c", "/a#f?x", "http://h#f"];

fn ask(to: SocketAddr, target: &str) -> String {
    let mut s = TcpStream::connect(to).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    s.write_all(format!("GET {target} HTTP/1.1\r\nhost: h\r\nconnection: close\r\n\r\n").as_bytes()).unwrap();
    let mut got = Vec::new();
    let _ = s.read_to_end(&mut got);
    let got = String::from_utf8_lossy(&got);
    let shown = got.lines().find_map(|l| l.strip_prefix("x-got: ").or_else(|| l.strip_prefix("location: "))).unwrap_or("");
    format!("{} {shown}", got.get(9..12).unwrap_or("-")).trim_end().to_string()
}

#[test]
fn every_rule_finds_the_path_where_haproxy_does() {
    let show = "http-request return status 200 hdr x-got \"<%[url]> <%[path]> <%[pathq]> <%[query]> <%[base]> %[base32] %[url32] %[query,length] <%[query(with_qm)]>\"";
    let mut cfg = String::from(
        "global\n  expose-experimental-directives\ndefaults\n  mode http\n  option accept-unsafe-violations-in-http-request\n  timeout client 5s\n  timeout connect 5s\n  timeout server 5s\n",
    );
    let fronts: Vec<(&str, SocketAddr, SocketAddr)> =
        RULES.iter().map(|r| (*r, common::reserve_addr(), common::reserve_addr())).collect();
    for (i, (rule, sent, set)) in fronts.iter().enumerate() {
        let _ = write!(cfg, "frontend a{i}\n  bind {sent}\n  {rule}\n  {show}\nfrontend b{i}\n  bind {set}\n");
        for (n, uri) in SET.iter().enumerate() {
            let _ = writeln!(cfg, "  http-request set-uri \"{uri}\" if {{ path /{n} }}", uri = uri.replace('#', "\\#"));
        }
        let _ = write!(cfg, "  {rule}\n  {show}\n");
    }
    let path = std::env::temp_dir().join(format!("t695-{}.cfg", std::process::id()));
    std::fs::write(&path, cfg).unwrap();
    let bin = std::env::var("T695_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").into());
    let mut child = Command::new(bin).arg("-db").arg("-f").arg(&path).stdout(Stdio::null()).stderr(Stdio::null()).spawn().unwrap();
    let up = fronts.iter().all(|(_, a, b)| common::wait_listening(*a) && common::wait_listening(*b));
    let mut got = String::new();
    if up {
        for (rule, sent, set) in &fronts {
            let _ = writeln!(got, "## {rule}");
            for t in SENT {
                let _ = writeln!(got, "{t} -> {}", ask(*sent, t));
            }
            for (n, t) in SET.iter().enumerate() {
                let _ = writeln!(got, "set-uri {t} -> {}", ask(*set, &format!("/{n}")));
            }
        }
    }
    common::stop(&mut child);
    let _ = std::fs::remove_file(&path);
    assert!(up, "the proxy did not start");
    let file = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/it/request_target_rules.txt");
    if std::env::var_os("T695_WRITE").is_some() {
        assert!(std::env::var_os("T695_ORACLE").is_some(), "only HAProxy's answers go into the file");
        std::fs::write(file, &got).unwrap();
        return;
    }
    let want = std::fs::read_to_string(file).unwrap();
    let mut rule = "";
    let mut wrong = String::new();
    let mut count = 0;
    for (g, w) in got.lines().zip(want.lines()) {
        if w.starts_with("## ") {
            rule = w;
        }
        if g != w {
            count += 1;
            let _ = writeln!(wrong, "{rule}\n   got {g}\n  want {w}");
        }
    }
    assert!(wrong.is_empty() && got.lines().count() == want.lines().count(), "{count} differ:\n{wrong}");
}
