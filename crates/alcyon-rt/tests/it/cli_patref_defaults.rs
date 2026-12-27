// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! The reference of an inline ACL belongs to the line it is written on: a rule of a `defaults`
//! section has one, however many proxies inherit it, and `add acl` / `del acl #<id>` change
//! what all of them do (T720.4). Before, every inheriting proxy had its own and only the first
//! one's could be named, so an address blocked at run time was blocked on one frontend alone.
//!
//! Every expectation holds on `HAProxy` 3.6-dev1: `T281_ORACLE=/path/to/haproxy` runs them there.

use crate::common;

use std::io::{Read, Write};
use std::net::TcpStream;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

struct Proxy {
    child: Child,
    dir: PathBuf,
    cfg: String,
}

impl Drop for Proxy {
    fn drop(&mut self) {
        common::stop(&mut self.child);
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

impl Proxy {
    /// Starts `body` and waits until it listens, without making a connection.
    fn new(tag: &str, body: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("prdef-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let cfg = format!("global\n  nbthread 4\n  stats socket {}/s level admin\n{body}", dir.display());
        std::fs::write(dir.join("c.cfg"), &cfg).unwrap();
        let bin = std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string());
        let child = Command::new(bin).arg("-f").arg(dir.join("c.cfg")).stdout(Stdio::null()).stderr(Stdio::null()).spawn().unwrap();
        let mut p = Self { child, dir, cfg };
        assert!(common::wait_config(&p.cfg), "not listening; exited: {:?}", p.child.try_wait());
        p
    }

    fn cli(&self, cmd: &str) -> String {
        let mut s = UnixStream::connect(self.dir.join("s")).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        s.write_all(format!("{cmd}\n").as_bytes()).unwrap();
        let mut out = String::new();
        let _ = s.read_to_string(&mut out);
        out.trim_end().to_string()
    }

    /// `show acl` without the references `HAProxy` makes for its own HTTP client.
    fn listed(&self) -> Vec<String> {
        self.cli("show acl").lines().filter(|l| !l.starts_with('#') && !l.contains("'httpclient'")).map(str::to_string).collect()
    }

    /// The one id listed for the line of the configuration that has `text`.
    fn id(&self, text: &str) -> String {
        let line = 1 + self.cfg.lines().position(|l| l.contains(text)).unwrap_or_else(|| panic!("{text} is in the configuration"));
        let listed = self.listed();
        let of_line: Vec<&String> = listed.iter().filter(|l| l.contains(&format!("line {line}."))).collect();
        assert_eq!(of_line.len(), 1, "one reference for line {line} ({text}): {listed:#?}");
        of_line[0].split(' ').next().unwrap_or("").to_string()
    }

    fn change(&self, cmd: &str, id: &str, pattern: &str) {
        assert_eq!(self.cli(&format!("{cmd} acl #{id} {pattern}")), "", "{cmd} acl #{id} {pattern}");
    }
}

/// The status of a request for `path`, `-` when the connection closes without an answer, and
/// the names of the `x-` headers of the answer.
fn get(port: u16, path: &str) -> String {
    let mut out = String::new();
    if let Ok(mut s) = TcpStream::connect(("127.0.0.1", port)) {
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let _ = s.write_all(format!("GET {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n").as_bytes());
        let _ = s.read_to_string(&mut out);
    }
    let mut got = out.split(' ').nth(1).unwrap_or("-").to_string();
    for l in out.lines().filter(|l| l.starts_with("x-")) {
        got.push(' ');
        got.push_str(l.split(':').next().unwrap_or(l));
    }
    got
}

const TIMEOUTS: &str = "  mode http\n  timeout connect 5s\n  timeout client 5s\n  timeout server 5s\n";

/// What to change and what every proxy that inherits the rule answers before and after.
struct Row {
    rule: &'static str,
    add: &'static str,
    path: &'static str,
    after: &'static str,
}

const RULES: &[Row] = &[
    Row { rule: "tcp-request connection reject if { src 10.0.0.1 }", add: "127.0.0.1", path: "/", after: "-" },
    Row { rule: "tcp-request session reject if { src 10.0.0.1 }", add: "127.0.0.1", path: "/", after: "-" },
    Row { rule: "tcp-request content reject if { src 10.0.0.1 }", add: "127.0.0.1", path: "/", after: "-" },
    Row { rule: "http-request return status 403 if { path /x }", add: "/new", path: "/new", after: "403" },
    // The same condition as the line above it, and a reference of its own.
    Row { rule: "http-request return status 429 if { path /x }", add: "/new", path: "/new", after: "429" },
    Row { rule: "http-response set-header x-res 1 if { status 299 }", add: "200", path: "/", after: "200 x-res" },
    Row { rule: "http-after-response set-header x-after 1 if { status 299 }", add: "200", path: "/", after: "200 x-after" },
];

/// Every kind of rule a `defaults` section can give, on three proxies.
fn all_change_together(p: &Proxy, ports: &[u16], rows: &[&Row]) {
    let each = |path: &str| ports.iter().map(|&port| get(port, path)).collect::<Vec<_>>();
    let all = |what: &str| vec![what.to_string(); ports.len()];
    for r in rows {
        let id = p.id(r.rule);
        assert_eq!(each(r.path), all("200"), "before: {}", r.rule);
        p.change("add", &id, r.add);
        assert_eq!(each(r.path), all(r.after), "added: {}", r.rule);
        p.change("del", &id, r.add);
        assert_eq!(each(r.path), all("200"), "deleted: {}", r.rule);
    }
    assert!(!p.listed().iter().any(|l| l.contains("() .")), "every reference has its place: {:#?}", p.listed());
}

fn rules(rows: &[&Row]) -> String {
    rows.iter().map(|r| format!("  {}\n", r.rule)).collect()
}

#[test]
fn a_rule_of_a_defaults_section_is_one_reference_for_all_frontends() {
    let rows: Vec<&Row> = RULES.iter().collect();
    let ports: Vec<u16> = (0..3).map(|_| common::reserve_port()).collect();
    let origin = common::reserve_port();
    let fronts: String = ports.iter().enumerate().map(|(i, p)| format!("frontend f{i} from d\n  bind 127.0.0.1:{p}\n  default_backend b\n")).collect();
    let body = format!(
        "defaults d\n{TIMEOUTS}{}defaults e\n{TIMEOUTS}{fronts}backend b from e\n  server s 127.0.0.1:{origin}\nfrontend o from e\n  bind 127.0.0.1:{origin}\n  http-request return status 200\n",
        rules(&rows)
    );
    let p = Proxy::new("fe", &body);
    all_change_together(&p, &ports, &rows);
}

#[test]
fn a_rule_of_a_defaults_section_is_one_reference_for_all_backends() {
    // The rules on the connection and the session are for frontends only. A backend has those on
    // the server's answer.
    let response = Row { rule: "tcp-response content reject if { src 10.0.0.1 }", add: "127.0.0.1", path: "/", after: "-" };
    let mut rows: Vec<&Row> = RULES.iter().filter(|r| !r.rule.starts_with("tcp-request")).collect();
    rows.insert(0, &response);
    let ports: Vec<u16> = (0..3).map(|_| common::reserve_port()).collect();
    let origin = common::reserve_port();
    let proxies: String = ports
        .iter()
        .enumerate()
        .map(|(i, p)| format!("frontend f{i} from e\n  bind 127.0.0.1:{p}\n  default_backend b{i}\nbackend b{i} from d\n  server s 127.0.0.1:{origin}\n"))
        .collect();
    let body = format!(
        "defaults d\n{TIMEOUTS}{}defaults e\n{TIMEOUTS}{proxies}frontend o from e\n  bind 127.0.0.1:{origin}\n  http-request return status 200\n",
        rules(&rows)
    );
    let p = Proxy::new("be", &body);
    all_change_together(&p, &ports, &rows);
}

/// `!{ ... }` without a blank, `!!{ ... }`, two conditions on a line and quoted patterns are all
/// numbered in the order written, each with its line.
#[test]
fn every_way_to_write_a_condition_is_listed_with_its_line() {
    let port = common::reserve_port();
    let body = format!(
        "defaults\n{TIMEOUTS}frontend f\n  bind 127.0.0.1:{port}\n\
         \x20 http-request return status 201 if !{{ path_beg /b }} {{ path /neg }}\n\
         \x20 http-request return status 202 if !!{{ path /two }}\n\
         \x20 http-request return status 203 if {{ hdr(host) \"a b\" }} or ! {{ path_beg / }}\n\
         \x20 acl q hdr(host) -m str \"c d\"\n\
         \x20 http-request return status 204 if q\n\
         \x20 http-request return status 200\n"
    );
    let p = Proxy::new("spell", &body);
    let got: Vec<String> = p
        .listed()
        .iter()
        .map(|l| {
            let (id, rest) = l.split_once(" () acl '").unwrap_or((l, ""));
            let name = rest.split('\'').next().unwrap_or("");
            let line = rest.split("line ").nth(1).and_then(|l| l.split('.').next()).unwrap_or("?");
            format!("{id} {name} {line}")
        })
        .filter(|l| !l.ends_with(" 0"))
        .collect();
    let first = 1 + p.cfg.lines().position(|l| l.contains("201")).unwrap();
    let at = |id: usize, name: &str, line: usize| format!("{id} {name} {}", first + line);
    assert_eq!(got, [at(0, "path_beg", 0), at(1, "path", 0), at(2, "path", 1), at(3, "hdr", 2), at(4, "path_beg", 2), at(5, "hdr", 3)]);
    assert_eq!([get(port, "/neg"), get(port, "/two"), get(port, "/x")], ["201", "202", "200"]);
    // The first condition is negated: with `/neg` among the prefixes the rule no longer applies.
    p.change("add", "0", "/neg");
    assert_eq!(get(port, "/neg"), "200");
    p.change("del", "0", "/neg");
    p.change("add", "2", "/x");
    assert_eq!([get(port, "/neg"), get(port, "/x")], ["201", "202"]);
}

/// `monitor fail`, `stats http-request` and `stats admin` conditions: one reference on the four
/// threads, there from the start and not made by the first request.
#[test]
fn a_monitor_or_stats_condition_is_one_reference_for_all_threads() {
    let (mon, st, origin) = (common::reserve_port(), common::reserve_port(), common::reserve_port());
    let body = format!(
        "defaults\n{TIMEOUTS}frontend m\n  bind 127.0.0.1:{mon}\n  monitor-uri /m\n  monitor fail if {{ src 10.0.0.1 }}\n\
         listen st\n  bind 127.0.0.1:{st}\n  stats enable\n  stats uri /s\n  stats http-request deny if {{ src 10.0.0.2 }}\n  stats admin if {{ src 10.0.0.3 }}\n  server s 127.0.0.1:{origin}\n"
    );
    let p = Proxy::new("mon", &body);
    let many = |port: u16, path: &str| {
        let mut got: Vec<String> = (0..16).map(|_| get(port, path)).collect();
        got.dedup();
        got
    };
    for (rule, port, path, after) in [("monitor fail", mon, "/m", "503"), ("stats http-request", st, "/s", "403")] {
        let id = p.id(rule);
        assert_eq!(many(port, path), ["200"], "{rule}");
        p.change("add", &id, "127.0.0.1");
        assert_eq!(many(port, path), [after], "{rule}");
        p.change("del", &id, "127.0.0.1");
        assert_eq!(many(port, path), ["200"], "{rule}");
    }
    // An action on a server is `DONE` for an administrator and `DENY` for anyone else.
    let action = || {
        let mut s = TcpStream::connect(("127.0.0.1", st)).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let body = "s=s&action=ready&b=st";
        let head = format!("POST /s HTTP/1.1\r\nHost: x\r\nConnection: close\r\nContent-Length: {}\r\n\r\n", body.len());
        s.write_all(format!("{head}{body}").as_bytes()).unwrap();
        let mut out = String::new();
        let _ = s.read_to_string(&mut out);
        out.split(";st=").nth(1).map_or(out.clone(), |st| st.chars().take(4).collect())
    };
    assert_eq!(action(), "DENY");
    p.change("add", &p.id("stats admin"), "127.0.0.1");
    for _ in 0..16 {
        assert_eq!(action(), "DONE");
    }
    assert_eq!(p.listed().len(), 3, "{:#?}", p.listed());
}

/// A backend added at run time shares the references of the section it is made from.
#[test]
fn a_backend_added_at_run_time_reads_the_same_reference() {
    let port = common::reserve_port();
    let body = format!(
        "defaults d\n{TIMEOUTS}  http-request return status 403 if {{ path /x }}\n  http-request return status 200\n\
         defaults e\n{TIMEOUTS}frontend f from e\n  bind 127.0.0.1:{port}\n  use_backend %[path,field(2,/)]\nbackend b0 from d\n"
    );
    let p = Proxy::new("dyn", &body);
    let id = p.id("if { path /x }");
    p.change("add", &id, "/b0/new");
    p.change("add", &id, "/b1/new");
    let added = p.cli("experimental-mode on; add backend b1 from d");
    assert!(added.contains("New backend registered"), "{added}");
    p.cli("publish backend b1");
    assert_eq!([get(port, "/b0/new"), get(port, "/b1/new"), get(port, "/b1/")], ["403", "403", "200"]);
    p.change("del", &id, "/b1/new");
    assert_eq!([get(port, "/b0/new"), get(port, "/b1/new")], ["403", "200"]);
    assert_eq!(p.id("if { path /x }"), id);
}
