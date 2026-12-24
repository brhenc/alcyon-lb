// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! `add server <be>/<srv> <addr> from <origin>` and `show default-server` (T641): a server
//! added at run time starts from a `default-server` line when, and only when, it says so.
//!
//! Oracle-switchable via `T281_ORACLE=/path/to/haproxy`.

use crate::common;

use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};

struct Proc(Child, PathBuf);

impl Drop for Proc {
    fn drop(&mut self) {
        common::stop(&mut self.0);
        let _ = std::fs::remove_dir_all(&self.1);
    }
}

fn is_oracle() -> bool {
    std::env::var_os("T281_ORACLE").is_some()
}

const CFG: &str = r"global
  stats socket {sock} mode 600 level admin
defaults
  mode http
  timeout connect 1s
  timeout client 10s
  timeout server 10s
frontend fe
  bind {fe}
  default_backend be
backend be
  default-server weight 10 maxconn 7 inter 5s
  default-server name zed weight 5
  default-server name other weight 6 check
  server s1 127.0.0.1:1 weight 33
backend nodef
  server a 127.0.0.1:1
backend emptied
  default-server check
  default-server from none
backend namedonly
  default-server name q weight 8
backend marked
  default-server on-marked-down shutdown-sessions
";

fn start(name: &str) -> (Proc, PathBuf) {
    let dir = std::env::temp_dir().join(format!("alcyon-addfrom-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let sock = dir.join("cli.sock");
    let fe = common::reserve_addr();
    let cfg = dir.join("h.cfg");
    std::fs::write(&cfg, CFG.replace("{sock}", sock.to_str().unwrap()).replace("{fe}", &fe.to_string())).unwrap();
    let bin = std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string());
    let child = Command::new(bin).args(["-db", "-f"]).arg(&cfg).stdout(Stdio::null()).stderr(Stdio::null()).spawn().unwrap();
    let p = Proc(child, dir);
    common::wait_listening(fe);
    (p, sock)
}

fn cli(sock: &Path, cmd: &str) -> String {
    let mut s = UnixStream::connect(sock).unwrap();
    s.write_all(format!("{cmd}\n").as_bytes()).unwrap();
    let mut out = String::new();
    s.read_to_string(&mut out).unwrap();
    out
}

fn added(sock: &Path, args: &str) {
    let r = cli(sock, &format!("add server {args}"));
    assert_eq!(r.trim_end(), "New server registered.", "{args}");
}

fn weight(sock: &Path, srv: &str) -> String {
    cli(sock, &format!("get weight {srv}")).trim_end().to_string()
}

#[test]
fn an_added_server_starts_from_the_default_server_it_names() {
    let (_p, sock) = start("origin");
    added(&sock, "be/plain 127.0.0.1:1");
    added(&sock, "be/unnamed 127.0.0.1:1 from be:");
    added(&sock, "be/named 127.0.0.1:1 from srv:zed");
    added(&sock, "be/full 127.0.0.1:1 from srv:be/other id 77");
    added(&sock, "be/none 127.0.0.1:1 from none");
    added(&sock, "be/nodef 127.0.0.1:1 from be:nodef");
    added(&sock, "nodef/own 127.0.0.1:1 from be:be weight 2");
    for (srv, w) in [("plain", 1), ("unnamed", 10), ("named", 5), ("full", 6), ("none", 1), ("nodef", 1)] {
        assert_eq!(weight(&sock, &format!("be/{srv}")), format!("{w} (initial {w})"), "{srv}");
    }
    assert_eq!(weight(&sock, "nodef/own"), "2 (initial 2)", "the line's own keyword wins");

    // Another setting than the weight, and whether an `id` was given.
    let state = cli(&sock, "show servers state");
    let row = |srv: &str| -> Vec<String> {
        let l = state.lines().find(|l| l.split(' ').nth(3) == Some(srv)).unwrap_or_else(|| panic!("{srv}: {state}"));
        l.split(' ').map(str::to_string).collect()
    };
    assert_eq!(row("full")[13], "2", "the check is configured, not running");
    assert_eq!(row("plain")[13], "0", "no check");
    assert_eq!((row("full")[2].as_str(), row("full")[16].as_str()), ("77", "1"), "an id of its own");
    assert_eq!(row("plain")[16], "0", "no id given");
    let stat = cli(&sock, "show stat");
    let slim = |srv: &str| {
        let l = stat.lines().find(|l| l.starts_with(&format!("be,{srv},"))).unwrap();
        l.split(',').nth(6).unwrap().to_string()
    };
    assert_eq!((slim("unnamed").as_str(), slim("plain").as_str()), ("7", ""), "maxconn");
}

#[test]
fn a_from_that_names_nothing_is_refused() {
    let (_p, sock) = start("refused");
    for (args, want) in [
        ("from", "from: missing value."),
        ("from be:zz", "from: unknown backend or defaults instance 'zz'."),
        ("from srv:", "from: require <backend>/<server>."),
        ("from srv:be/", "from: require <backend>/<server>."),
        ("from srv:zz", "from: unknown server 'zz' in backend 'be'."),
        ("from srv:zz/a", "from: unknown backend or defaults 'zz'."),
        ("from foo", "invalid 'foo' value for 'from' keyword."),
        ("from be: from be:", "'from' keyword can only be specified once."),
        (
            "weight 2 from be:",
            "'from' is a positional keyword. It must be specified before any other server setting.",
        ),
    ] {
        assert_eq!(cli(&sock, &format!("add server be/e 127.0.0.1:1 {args}")).trim_end(), want, "{args}");
    }
    // Alcyon: a setting an added server cannot have is refused, not dropped, wherever it comes
    // from, and the settings of a `server` line are not kept.
    if !is_oracle() {
        let r = cli(&sock, "add server marked/m 127.0.0.1:1 from be:");
        assert_eq!(r.trim_end(), "from: 'on-marked-down' is not supported for dynamic server");
        let r = cli(&sock, "add server be/e 127.0.0.1:1 from srv:s1");
        assert_eq!(r.trim_end(), "from: 's1' is a server, only a default-server is supported for dynamic server");
    }
    assert!(!cli(&sock, "show servers state be").contains(" e "), "nothing was added");
}

#[test]
fn show_default_server_lists_what_from_can_name() {
    let (_p, sock) = start("show");
    assert_eq!(cli(&sock, "show default-server"), "* be\n  be/other\n  be/zed\n* namedonly/q\n* marked\n\n");
    assert_eq!(cli(&sock, "show default-server be"), "* be\n  be/other\n  be/zed\n\n");
    assert_eq!(cli(&sock, "show default-server nodef"), "\n");
    assert_eq!(cli(&sock, "show default-server zz"), "Can't find backend.\n\n");
}
