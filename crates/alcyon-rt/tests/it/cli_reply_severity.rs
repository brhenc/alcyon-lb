// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! The severity `set severity-output number` puts before each reply, command by command. The
//! Data Plane API and the ingress controller take a reply that starts with `[0]` to `[3]` for a
//! failure and anything else for a success, and read the version `prepare map` made from
//! behind its `[6]: `.
//!
//! Oracle-switchable via `T281_ORACLE=/path/to/haproxy`.

use crate::common;
use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};

struct Proc(Child, PathBuf);

impl Drop for Proc {
    fn drop(&mut self) {
        common::stop(&mut self.0);
        let _ = std::fs::remove_dir_all(&self.1);
    }
}

fn start(tag: &str) -> Proc {
    let dir = std::env::temp_dir().join(format!("alcyon-sev-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("m.map"), "k v\n").unwrap();
    std::fs::write(dir.join("i.acl"), "1.2.3.4\n").unwrap();
    let fe = common::reserve_addr();
    let d = dir.display();
    let cfg = format!(
        "global\n  stats socket {d}/s level admin\n  stats socket {d}/u level user\n\
         defaults\n  mode http\n  timeout connect 1s\n  timeout client 5s\n  timeout server 5s\n\
         ring rg\n  format raw\n  size 8192\n\
         peers p\n  peer x {}\n\
         resolvers r\n  nameserver n 127.0.0.1:53\n\
         backend named\n  stick-table type string len 20 size 10 store gpc0\n  server s1 nohost.invalid:80 resolvers r init-addr none\n\
         \x20 server-template t 1 _http._tcp.x.invalid resolvers r init-addr none\n\
         backend b\n  server s1 127.0.0.1:1\n  server s2 127.0.0.1:1 check inter 1h disabled\n\
         listen a\n  bind {fe}\n  stick-table type ip size 10 store gpc0\n  acl q src -f {d}/i.acl\n\
         \x20 http-request set-header x %[path,map({d}/m.map)] if q\n  server s1 127.0.0.1:1\n",
        common::reserve_addr(),
    );
    std::fs::write(dir.join("c.cfg"), cfg).unwrap();
    let bin = std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string());
    let child =
        Command::new(bin).args(["-L", "x", "-db", "-f"]).arg(dir.join("c.cfg")).stdout(Stdio::null()).stderr(Stdio::null()).spawn().unwrap();
    let p = Proc(child, dir);
    assert!(common::wait_listening(fe));
    p
}

/// The reply to `cmd` after `set severity-output number`, without the empty line of that one.
fn tagged(p: &Proc, cmd: &str) -> String {
    let mut s = UnixStream::connect(p.1.join("s")).unwrap();
    s.write_all(format!("set severity-output number;{cmd}\n").as_bytes()).unwrap();
    let mut out = String::new();
    s.read_to_string(&mut out).unwrap();
    out.strip_prefix('\n').unwrap_or(&out).to_string()
}

/// Runs every command and lists the replies that do not start with `want`.
fn check(p: &Proc, want: &str, cmds: &[&str]) -> Vec<String> {
    let d = p.1.display().to_string();
    let bad = |c: &&str| {
        let out = tagged(p, &c.replace("{d}", &d));
        let tag = if out.starts_with('[') { out.get(..5).unwrap_or("") } else { "" };
        (tag != want).then(|| format!("{c}: wanted {want:?}, got {:?}", out.chars().take(80).collect::<String>()))
    };
    cmds.iter().filter_map(bad).collect()
}

#[test]
fn the_version_of_a_map_is_read_from_behind_its_severity() {
    let p = start("map");
    let d = p.1.display().to_string();
    assert_eq!(tagged(&p, &format!("prepare map {d}/m.map")), "[6]: New version created: 1\n\n");
    assert_eq!(tagged(&p, &format!("add map @1 {d}/m.map a b")), "\n");
    assert_eq!(tagged(&p, &format!("commit map @1 {d}/m.map")), "\n");
    assert_eq!(tagged(&p, &format!("prepare acl {d}/i.acl")), "[6]: New version created: 1\n\n");
    // The entries themselves carry none.
    assert!(tagged(&p, &format!("show map {d}/m.map")).starts_with("0x"));
    assert!(tagged(&p, "show map").starts_with("# id (file) description\n"));
    assert!(tagged(&p, &format!("get map {d}/m.map a")).starts_with("type="));
}

#[test]
fn a_refused_command_is_an_error() {
    let p = start("err");
    let bad = check(&p, "[3]: ", &[
        "prepare map", "prepare map /nope", "prepare acl /nope", "commit map", "commit map @9 {d}/m.map", "commit acl @9 {d}/i.acl",
        "add map", "add map /nope a b", "add map @9 {d}/m.map a b", "add acl /nope a", "add acl {d}/i.acl", "add acl {d}/i.acl notanip",
        "set map", "set map /nope a b", "set map {d}/m.map nokey v", "del map", "del map /nope a", "del map {d}/m.map nokey",
        "del acl {d}/i.acl 9.9.9.9", "clear map", "clear map /nope", "clear acl /nope", "show map /nope", "show acl /nope", "get map",
        "get map /nope k", "get acl /nope k", "get var", "get var proc.none", "set var proc.x", "set server", "set server b/s1",
        "set server b/s1 bogus", "set server b/s1 state bogus", "set server b/s1 health bogus", "set server b/s1 fqdn foo",
        "set server b/s1 fqdn", "set server b/s1 name", "enable health b/s1", "enable health b/zz", "enable agent b/s1", "enable server b/zz",
        "disable server x/y", "set rate-limit bogus", "set rate-limit ssl-sessions global -1",
        "set maxconn server b/zz 5", "set table", "set table zz", "set table a", "set table a key", "set table a key 1.2.3.4 data.bogus 1",
        "set table a key 1.2.3.4 data.gpc0 x", "set table a key x data.gpc0 1", "clear table", "clear table zz", "clear table a key",
        "clear table a data.bogus eq 1", "show table zz", "show table a key", "show table a data.bogus gt 1", "show table a bogus",
        "add server", "add server b", "add server b/s1 127.0.0.1:3", "add server zz/s 127.0.0.1:3", "add server b/n1 127.0.0.1:3 bogus",
        "del server b/s1", "del server b/zz", "wait", "publish backend zz", "unpublish backend zz", "del backend a", "del backend zz",
        "shutdown session", "shutdown session bogus", "shutdown session 0x1", "shutdown sessions server b/zz", "show stat zz -1 -1",
        "show stat domain bogus", "show sess bogus", "show env NOPE", "show resolvers zz", "show peers zz", "show errors zz",
        "show servers conn zz", "show servers state zz", "show events zz", "show events rg bogus", "show pools bogus",
    ]);
    assert!(bad.is_empty(), "{}", bad.join("\n"));
}

#[test]
fn a_change_of_address_is_a_warning_a_new_name_a_notice_and_a_done_job_information() {
    let p = start("ok");
    let mut bad = check(&p, "[4]: ", &["set server b/s1 addr 127.0.0.2", "set server b/s1 addr 127.0.0.2", "set server b/s1 addr bogus", "show events"]);
    bad.extend(check(&p, "[5]: ", &["set server b/s2 name s3"]));
    bad.extend(check(&p, "[6]: ", &["show version", "show cli level", "echo hi", "add server b/n 127.0.0.1:3", "wait 1", "publish backend b", "bogus"]));
    bad.extend(check(&p, "", &[
        "show env HOME", "show resolvers", "show resolvers r", "show table a", "get weight b/s1", "show peers", "show servers state", "show stat",
        "show info", "enable server b/s1", "set server b/s1 weight 10", "set table a key 1.2.3.4 data.gpc0 1", "clear table a", "clear counters",
    ]));
    assert!(bad.is_empty(), "{}", bad.join("\n"));
}

/// A server still without an address has no family to keep; one of an SRV record takes no name.
#[test]
fn a_server_without_an_address_says_why_it_cannot_change() {
    let p = start("named");
    assert_eq!(
        tagged(&p, "set server named/s1 addr 1.2.3.4"),
        "[4]: Update for the current server address family is only supported through configuration file.\n\n"
    );
    assert_eq!(tagged(&p, "set server named/t1 fqdn x.y"), "[3]: set server <b>/<s> fqdn failed because SRV resolution is configured.\n\n");
}

#[test]
fn a_maximum_of_something_else_is_an_unknown_command() {
    let p = start("maxconn");
    let out = tagged(&p, "set maxconn bogus 3");
    assert!(out.starts_with("[6]: Unknown command: 'set', but maybe one of the following ones is a better match:\n  set maxconn "), "{out}");
}

#[test]
fn one_entry_of_a_table_is_not_for_a_user() {
    let p = start("entry");
    assert_eq!(tagged(&p, "set table named key abc data.gpc0 1"), "\n");
    assert!(tagged(&p, "show table named key abc").contains("key=abc use=0 exp=0 shard=0 gpc0=1\n"));
    let mut s = UnixStream::connect(p.1.join("u")).unwrap();
    s.write_all(b"show table named key abc\n").unwrap();
    let mut out = String::new();
    s.read_to_string(&mut out).unwrap();
    assert_eq!(out, "Permission denied\n\n");
}
