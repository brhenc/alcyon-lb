// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! `enable health` and `disable health` on a server that has no check of its own, and on names
//! that do not exist. Every answer was measured on `HAProxy` 3.6-dev1; `T281_ORACLE=<haproxy>`
//! runs this file against it.

use crate::common;

use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

struct Proc(Child, std::path::PathBuf);

impl Drop for Proc {
    fn drop(&mut self) {
        common::stop(&mut self.0);
        let _ = std::fs::remove_dir_all(&self.1);
    }
}

fn cli(sock: &std::path::Path, cmd: &str) -> String {
    let mut s = UnixStream::connect(sock).expect("cli");
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    s.write_all(format!("{cmd}\n").as_bytes()).unwrap();
    let mut out = String::new();
    let _ = s.read_to_string(&mut out);
    out
}

#[test]
fn a_server_without_a_check_exists_all_the_same() {
    let f = common::reserve_addr();
    let od = common::reserve_port();
    let dir = std::env::temp_dir().join(format!("alcyon-cli-health-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let sock = dir.join("s.sock");
    let cfg = format!(
        "global\n  stats socket {} mode 600 level admin\ndefaults\n  mode http\n  timeout client 3s\n  timeout server 3s\n  timeout connect 1s\n\
         frontend f\n  bind {f}\n  default_backend b\nbackend b\n  server none 127.0.0.1:{od}\n  server chk 127.0.0.1:{od} check inter 60s\n  server trk 127.0.0.1:{od} track b/chk\n",
        sock.display()
    );
    let path = dir.join("c.cfg");
    std::fs::write(&path, cfg).unwrap();
    let bin = std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string());
    let _p = Proc(Command::new(bin).arg("-f").arg(&path).stdout(Stdio::null()).stderr(Stdio::null()).spawn().unwrap(), dir);
    assert!(common::wait_listening(f), "no listener on f");
    let unchecked = "Health check was not configured on this server, cannot enable.\n\n";
    let unnamed = "Require 'backend/server'.\n\n";
    let answers = [
        ("disable health b/none", "\n"),
        ("enable health b/none", unchecked),
        ("disable health b/trk", "\n"),
        ("enable health b/trk", unchecked),
        ("disable health b/chk", "\n"),
        ("enable health b/chk", "\n"),
        ("disable health b/none more", "\n"),
        ("enable health b/nosuch", "No such server.\n\n"),
        ("disable health nosuch/none", "No such backend.\n\n"),
        ("enable health none", unnamed),
        ("enable health", unnamed),
        ("disable health", unnamed),
    ];
    let got: Vec<_> = answers.iter().map(|(cmd, _)| (*cmd, cli(&sock, cmd))).collect();
    let want: Vec<_> = answers.iter().map(|(cmd, a)| (*cmd, (*a).to_owned())).collect();
    assert_eq!(got, want);
}
