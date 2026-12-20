// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! `add acl` / `del acl` on an ACL expression's inline patterns (`acl inl path -i /x /y`),
//! and how the flags of such an expression are listed (C0216 review).
//!
//! HAProxy changes the expression's patterns: `add acl #0 /z` makes `/z` match. Alcyon's
//! inline patterns are compiled into the matcher at load, so the CLI must refuse the change
//! rather than answer success and drop it (AGENTS.md rule 5). The tests accept either a
//! refusal or a change that takes effect, so they pass on both binaries; an answer of
//! success with no effect fails them.
//!
//! Oracle-switchable via `T281_ORACLE=/path/to/haproxy`.

use crate::common;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

struct Proxy {
    child: Child,
    dir: PathBuf,
    port: u16,
}

impl Drop for Proxy {
    fn drop(&mut self) {
        common::stop(&mut self.child);
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

impl Proxy {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("prinl-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let port = common::reserve_port();
        let cfg = format!(
            "global\n  stats socket {}/s level admin\n\
             defaults\n  mode http\n  timeout client 2s\n  timeout server 2s\n  timeout connect 1s\n\
             frontend f\n  bind 127.0.0.1:{port}\n  acl inl path -i /x /y\n  http-request deny if inl\n  http-request return status 200\n",
            dir.display()
        );
        std::fs::write(dir.join("c.cfg"), cfg).unwrap();
        let bin = std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string());
        let child = Command::new(bin).arg("-f").arg(dir.join("c.cfg")).stdout(Stdio::null()).stderr(Stdio::null()).spawn().unwrap();
        let p = Self { child, dir, port };
        let deadline = Instant::now() + Duration::from_secs(10);
        while UnixStream::connect(p.dir.join("s")).is_err() {
            assert!(Instant::now() < deadline, "no stats socket");
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(common::wait_listening(SocketAddr::from(([127, 0, 0, 1], port))), "frontend never listened");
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

    fn status(&self, path: &str) -> String {
        let mut s = TcpStream::connect(("127.0.0.1", self.port)).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        s.write_all(format!("GET {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n").as_bytes()).unwrap();
        let mut out = String::new();
        let _ = s.read_to_string(&mut out);
        out.split(' ').nth(1).unwrap_or("").to_string()
    }
}

/// The entries of `show acl #0`, without their `0x...` addresses.
fn entries(p: &Proxy) -> Vec<String> {
    p.cli("show acl #0").lines().filter_map(|l| l.split_once(' ').map(|(_, k)| k.to_string())).collect()
}

#[test]
fn flags_of_an_inline_expression_are_not_patterns() {
    let p = Proxy::new("flags");
    assert_eq!(entries(&p), ["/x", "/y"]);
    let show = p.cli("show acl");
    assert!(show.lines().any(|l| l.starts_with("0 ") && l.ends_with("entry_cnt=2")), "{show}");
}

#[test]
fn add_acl_on_an_inline_expression_is_refused_or_takes_effect() {
    let p = Proxy::new("add");
    assert_eq!(p.status("/z"), "200");
    let answer = p.cli("add acl #0 /z");
    if answer.is_empty() {
        assert_eq!(p.status("/z"), "403", "add acl answered success: the new pattern must match");
    } else {
        assert_eq!(p.status("/z"), "200", "refused, yet the matching changed: {answer}");
        assert_eq!(entries(&p), ["/x", "/y"], "refused, yet listed: {answer}");
    }
}

#[test]
fn del_acl_on_an_inline_expression_is_refused_or_takes_effect() {
    let p = Proxy::new("del");
    assert_eq!(p.status("/x"), "403");
    let answer = p.cli("del acl #0 /x");
    if answer.is_empty() {
        assert_eq!(p.status("/x"), "200", "del acl answered success: the pattern must stop matching");
    } else {
        assert_eq!(p.status("/x"), "403", "refused, yet the matching changed: {answer}");
        assert_eq!(entries(&p), ["/x", "/y"], "refused, yet unlisted: {answer}");
    }
}
