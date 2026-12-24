// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! Which commands a `level user` and a `level operator` socket runs, and the empty line every
//! reply ends with, which tells a client that chains commands where one ends (the ingress
//! controller sends `show servers state <be>;show info`).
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
    let dir = std::env::temp_dir().join(format!("alcyon-levels-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let fe = common::reserve_addr();
    let d = dir.display();
    let cfg = format!(
        "global\n  stats socket {d}/user level user\n  stats socket {d}/operator level operator\n  stats socket {d}/admin level admin\n\
         defaults\n  mode http\n  timeout connect 1s\n  timeout client 5s\n  timeout server 5s\n\
         ring rg\n  format raw\n  size 8192\n\
         listen a\n  bind {fe}\n  stick-table type ip size 10 store gpc0\n  server s1 127.0.0.1:1\n"
    );
    std::fs::write(dir.join("c.cfg"), cfg).unwrap();
    let bin = std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string());
    let child = Command::new(bin).args(["-db", "-f"]).arg(dir.join("c.cfg")).stdout(Stdio::null()).stderr(Stdio::null()).spawn().unwrap();
    let p = Proc(child, dir);
    assert!(common::wait_listening(fe));
    p
}

fn cli(p: &Proc, level: &str, cmd: &str) -> String {
    let mut s = UnixStream::connect(p.1.join(level)).unwrap();
    s.write_all(format!("{cmd}\n").as_bytes()).unwrap();
    let mut out = String::new();
    s.read_to_string(&mut out).unwrap();
    out
}

#[test]
fn each_level_runs_what_haproxy_lets_it_run() {
    let p = start("lv");
    // The command, and the lowest level that may run it.
    for (cmd, lowest) in [
        ("echo hi", 0),
        ("get weight a/s1", 0),
        ("show ssl cert", 0),
        ("show quic", 0),
        ("show table a", 0),
        ("show events", 0),
        ("show table a key 1.2.3.4", 1),
        ("show events rg", 1),
        ("set table a key 1.2.3.4 data.gpc0 1", 1),
        ("clear table a key 1.2.3.4", 1),
        ("show sess", 1),
        ("set weight a/s1 1", 2),
        ("disable server a/s1", 2),
    ] {
        for (n, level) in ["user", "operator", "admin"].into_iter().enumerate() {
            let r = cli(&p, level, cmd);
            assert_eq!(r.contains("Permission denied"), n < lowest, "{level}: {cmd}: {r}");
        }
    }
}

#[test]
fn the_servers_state_ends_with_an_empty_line() {
    let p = start("end");
    for cmd in ["show servers state", "show servers state a", "show servers conn a", "show servers state nope", "show stat"] {
        let r = cli(&p, "user", &format!("{cmd};show info"));
        let (body, _) = r.split_once("\n\nName: ").unwrap_or_else(|| panic!("{cmd}: {r}"));
        assert!(!body.ends_with('\n'), "{cmd}: one empty line: {r}");
    }
}
