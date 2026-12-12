// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and the HAProxy contributors. See LICENSE.

//! The `server ... from` keyword and named `default-server` (reg-test
//! `server/from_keyword.vtc`). The rows were measured on the 3.5-dev11 oracle
//! (`/var/tmp/qwen-next-eval/oracle/haproxy`), both the weights read with `get weight
//! be/<srv>` on the stats socket and the load-time errors. Set
//! `T281_ORACLE=/path/to/haproxy` to run these tests against `HAProxy`: they pass.
//!
//! The oracle prefixes a server's load error with `'server be/s'` (backend and name);
//! Alcyon does the same now (a `default-server` line carries no prefix). The assertions
//! therefore check the part of the message that comes after that prefix, which is identical
//! for both.

use crate::common;

use std::io::{Read, Write};
use std::net::TcpStream;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

/// The binary under test: alcyon, or the oracle when `T281_ORACLE` is set.
fn bin() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

struct Proxy {
    child: std::process::Child,
    sock: PathBuf,
    cfg: PathBuf,
    fe: u16,
}

impl Drop for Proxy {
    fn drop(&mut self) {
        common::stop(&mut self.child);
        let _ = std::fs::remove_file(&self.sock);
        let _ = std::fs::remove_file(&self.cfg);
    }
}

/// Start the proxy on `backend_body` (a `backend be` ... block). One frontend; the servers
/// point at an address that never needs to be reachable (no `check`).
fn start(backend_body: &str) -> Proxy {
    let fe = common::reserve_port();
    let (sock, cfg) = temp_paths();
    std::fs::write(
        &cfg,
        format!(
            "global\n  thread-groups 1\n  stats socket {sock} level admin\n\
             defaults\n  mode http\n  timeout connect 5s\n  timeout client 5s\n  timeout server 5s\n\
             frontend fe\n  bind 127.0.0.1:{fe}\n  use_backend be\n{body}\n",
            sock = sock.display(),
            body = backend_body
        ),
    )
    .expect("write config");
    launch(&cfg, fe, &sock)
}

/// Start the proxy on a `listen ls` block (`listen_body`), with a `backend be` for the frontend.
fn start_listen(listen_body: &str) -> Proxy {
    let fe = common::reserve_port();
    let (sock, cfg) = temp_paths();
    std::fs::write(
        &cfg,
        format!(
            "global\n  thread-groups 1\n  stats socket {sock} level admin\n\
             defaults\n  mode http\n  timeout connect 5s\n  timeout client 5s\n  timeout server 5s\n\
             frontend fe\n  bind 127.0.0.1:{fe}\n  use_backend be\n\
             backend be\n  server so 127.0.0.1:31813\n\
             listen ls\n{body}\n",
            sock = sock.display(),
            body = listen_body
        ),
    )
    .expect("write config");
    launch(&cfg, fe, &sock)
}

/// The `(sock, cfg)` paths under the temp dir.
fn temp_paths() -> (PathBuf, PathBuf) {
    let dir = std::env::temp_dir();
    let id = format!(
        "alcyon_server_from_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    (dir.join(format!("{id}.sock")), dir.join(format!("{id}.cfg")))
}

/// Spawn the proxy on `cfg` and wait for it to listen on `fe`.
fn launch(cfg: &PathBuf, fe: u16, sock: &PathBuf) -> Proxy {
    let child = Command::new(bin())
        .arg("-f")
        .arg(cfg)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn proxy");
    let p = Proxy {
        child,
        sock: sock.clone(),
        cfg: cfg.clone(),
        fe,
    };
    let deadline = Instant::now() + Duration::from_secs(10);
    while TcpStream::connect(("127.0.0.1", p.fe)).is_err() || !p.sock.exists() {
        assert!(Instant::now() < deadline, "the proxy never listened");
        thread::sleep(Duration::from_millis(20));
    }
    p
}

/// The answer of `get weight <section>/<sv>` on the stats socket (one connection per command,
/// as `HAProxy` closes the connection after each one).
fn weight(p: &Proxy, section: &str, sv: &str) -> String {
    let mut c = UnixStream::connect(&p.sock).expect("connect cli");
    c.write_all(format!("get weight {section}/{sv}\n").as_bytes()).expect("write");
    let mut out = String::new();
    c.read_to_string(&mut out).expect("read");
    out.trim_end().to_string()
}

/// One CLI command, its own connection (closed by the proxy afterwards).
fn cli(p: &Proxy, cmd: &str) -> String {
    let mut c = UnixStream::connect(&p.sock).expect("connect cli");
    c.write_all(format!("{cmd}\n").as_bytes()).expect("write");
    let mut out = String::new();
    c.read_to_string(&mut out).expect("read");
    out
}

/// The value of one `show stat` column for a `<section>` server (the column name comes from the
/// header, so it is independent of the column order).
fn col(p: &Proxy, section: &str, sv: &str, name: &str) -> String {
    let out = cli(p, "show stat");
    let mut lines = out.lines();
    let header: Vec<&str> = lines
        .next()
        .expect("header")
        .trim_start_matches("# ")
        .split(',')
        .collect();
    for l in lines {
        if l.is_empty() {
            continue;
        }
        let f: Vec<&str> = l.split(',').collect();
        if f.len() >= 2 && f[0] == section && f[1] == sv {
            let i = header
                .iter()
                .position(|h| *h == name)
                .unwrap_or_else(|| panic!("no {name} column in show stat"));
            return f[i].to_string();
        }
    }
    panic!("no row for {sv} in show stat")
}

/// Run the binary on `cfg`; return its exit code and every stderr line.
fn run_on(cfg: &std::path::Path) -> (i32, Vec<String>) {
    let mut child: std::process::Child = Command::new(bin())
        .arg("-f")
        .arg(cfg)
        .arg("-db")
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn binary");
    let started = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                let mut err = String::new();
                child.stderr.take().unwrap().read_to_string(&mut err).ok();
                return (
                    status.code().unwrap_or(-1),
                    err.lines().filter(|l| !l.is_empty()).map(String::from).collect(),
                );
            }
            Ok(None) if started.elapsed() < Duration::from_secs(30) => {
                thread::sleep(Duration::from_millis(20));
            }
            Ok(None) => {
                child.kill().ok();
                let _ = child.wait();
                panic!("row binary did not exit within 30s for {}", cfg.display());
            }
            Err(e) => panic!("wait: {e}"),
        }
    }
}

/// The `[ALERT]` lines of `stderr`, in order, with the process id replaced by `(PID)`.
fn alerts(stderr: &[String]) -> Vec<String> {
    stderr
        .iter()
        .filter(|l| l.starts_with("[ALERT]"))
        .map(|l| {
            match (l.find('('), l.find(')')) {
                (Some(o), Some(c)) if o < c => {
                    let mut s = l.clone();
                    s.replace_range(o + 1..c, "PID");
                    s
                }
                _ => l.clone(),
            }
        })
        .collect()
}

/// Check one load-time error row: `server line` is appended to a `backend be` (after a
/// `backend other`), the binary must exit 1, and one alert must contain the message after
/// the server prefix (the prefix differs between Alcyon and the oracle).
fn error_row(server_line: &str, expected: &str) {
    let dir = tempfile::tempdir().unwrap();
    let cfg = dir.path().join("c.cfg");
    std::fs::write(
        &cfg,
        format!(
            "global\n  thread-groups 1\n\
             defaults\n  mode http\n  timeout connect 5s\n  timeout client 5s\n  timeout server 5s\n\
             frontend fe\n  bind 127.0.0.1:31811\n  use_backend be\n\
             backend other\n  default-server name o weight 7\n  default-server weight 9\n  server so 127.0.0.1:31813\n\
             backend be\n  default-server weight 4\n  {server_line}\n"
        ),
    )
    .unwrap();
    let (code, lines) = run_on(&cfg);
    let got = alerts(&lines);
    assert_eq!(code, 1, "exit {code}\n{}", lines.join("\n"));
    assert!(
        got.iter().any(|l| l.contains(expected)),
        "no alert contains '{expected}'; got:\n{}",
        got.join("\n")
    );
}

// The reg-test's own `backend be`, copied verbatim (rows 1-7).
const BE_ROWS_1_7: &str = "backend be\n\
  default-server weight 10\n\
  default-server inter 5s\n\
  server srvconf1 127.0.0.1:31813\n\
  server srvconf2 127.0.0.1:31813 from none\n\
  default-server from none\n\
  server srvconf3 127.0.0.1:31813\n\
  default-server weight 10\n\
  default-server name other\n\
  server srvconf4 127.0.0.1:31813 from srv:other\n\
  default-server name other from be:\n\
  server srvconf5 127.0.0.1:31813 from srv:other\n\
  default-server name other from none\n\
  server srvconf6 127.0.0.1:31813 from srv:other\n\
  default-server name other weight 5\n\
  server srvconf7 127.0.0.1:31813 from srv:other\n";

// The cross-backend configuration (rows 8-11).
const BE_ROWS_8_11: &str = "backend other\n\
  default-server name o weight 7\n\
  default-server weight 9\n\
  server so 127.0.0.1:31813\n\
  backend be\n\
  default-server weight 4\n\
  server a 127.0.0.1:31813 from be:other\n\
  server b 127.0.0.1:31813 from srv:other/o\n\
  server c 127.0.0.1:31813 from srv:other/so\n\
  server d 127.0.0.1:31813\n";

#[test]
fn row1_to_7_regtest_backend() {
    let p = start(BE_ROWS_1_7);
    assert_eq!(weight(&p, "be", "srvconf1"), "10 (initial 10)", "srvconf1");
    assert_eq!(weight(&p, "be", "srvconf2"), "1 (initial 1)", "srvconf2");
    assert_eq!(weight(&p, "be", "srvconf3"), "1 (initial 1)", "srvconf3");
    assert_eq!(weight(&p, "be", "srvconf4"), "1 (initial 1)", "srvconf4");
    assert_eq!(weight(&p, "be", "srvconf5"), "10 (initial 10)", "srvconf5");
    assert_eq!(weight(&p, "be", "srvconf6"), "1 (initial 1)", "srvconf6");
    assert_eq!(weight(&p, "be", "srvconf7"), "5 (initial 5)", "srvconf7");
}

#[test]
fn row8_to_11_cross_backend() {
    let p = start(BE_ROWS_8_11);
    assert_eq!(weight(&p, "be", "a"), "9 (initial 9)", "be/a");
    assert_eq!(weight(&p, "be", "b"), "7 (initial 7)", "be/b");
    assert_eq!(weight(&p, "be", "c"), "9 (initial 9)", "be/c");
    assert_eq!(weight(&p, "be", "d"), "4 (initial 4)", "be/d");
}

#[test]
fn row12_unknown_server() {
    error_row("server s 127.0.0.1:31813 from srv:nosuch", "from: unknown server 'nosuch' in backend 'be'.");
}

#[test]
fn row13_invalid_from_value() {
    error_row("server s 127.0.0.1:31813 from bogus", "invalid 'bogus' value for 'from' keyword.");
}

#[test]
fn row14_from_not_first() {
    error_row("server s 127.0.0.1:31813 weight 3 from none", "unknown keyword 'from'.");
}

#[test]
fn row15_unknown_backend() {
    error_row("server s 127.0.0.1:31813 from be:nosuchbe", "from: unknown backend instance 'nosuchbe'.");
}

#[test]
fn row16_unknown_name_keyword() {
    error_row("server s 127.0.0.1:31813 name x", "unknown keyword 'name'");
}

#[test]
fn from_srv_empty() {
    error_row("server s 127.0.0.1:31813 from srv:", "from: require <backend>/<server>.");
}

#[test]
fn from_srv_empty_server() {
    error_row("server s 127.0.0.1:31813 from srv:be/", "from: require <backend>/<server>.");
}

/// `from be:` copies every setting of the default-server, not only the weight: `maxconn`
/// (`slim`) and `backup` (`bck`), read from `show stat`.
#[test]
fn settings_inherited_from_default_server() {
    let p = start("backend be\n  default-server maxconn 3 backup\n  server s1 127.0.0.1:31813 from be:\n");
    assert_eq!(col(&p, "be", "s1", "slim"), "3", "maxconn");
    assert_eq!(col(&p, "be", "s1", "bck"), "1", "backup");
}

/// `from` with no backend (`from be:`, `from be:<current>`) uses the current backend's
/// default-server; `from srv:<current>/<server>` uses a server of the current backend.
#[test]
fn from_own_backend() {
    let p = start(
        "backend be\n\
         default-server weight 4\n\
         server so 127.0.0.1:31813 weight 6\n\
         server a 127.0.0.1:31813 from be:\n\
         server b 127.0.0.1:31813 from be:be\n\
         server c 127.0.0.1:31813 from srv:be/so\n"
    );
    assert_eq!(weight(&p, "be", "a"), "4 (initial 4)", "a (from be:)");
    assert_eq!(weight(&p, "be", "b"), "4 (initial 4)", "b (from be:be)");
    assert_eq!(weight(&p, "be", "c"), "6 (initial 6)", "c (from srv:be/so)");
}

/// `from` with no value is a load error.
#[test]
fn from_missing_value() {
    error_row("server s 127.0.0.1:31813 from", "from: missing value.");
}

/// `from` can only appear once per server.
#[test]
fn from_twice() {
    error_row("server s 127.0.0.1:31813 from none from none", "'from' keyword can only be specified once.");
}

/// `from srv:<backend>/<server>` with an unknown backend is a load error.
#[test]
fn from_unknown_backend_in_srv() {
    error_row("server s 127.0.0.1:31813 from srv:nosuchbe/so", "from: unknown backend 'nosuchbe'.");
}

/// The `from` and `default-server name` keywords work in a `listen` section too, with the same
/// semantics as in a backend (the oracle accepts this; see the weights, which mirror rows 1-7).
#[test]
fn listen_section_from() {
    let p = start_listen(
        "  default-server weight 10\n\
         server s1 127.0.0.1:31813\n\
         server s2 127.0.0.1:31813 from none\n\
         default-server name other\n\
         server s3 127.0.0.1:31813 from srv:other\n\
         default-server name other from be:\n\
         server s4 127.0.0.1:31813 from srv:other\n\
         default-server name other weight 5\n\
         server s5 127.0.0.1:31813 from srv:other\n"
    );
    assert_eq!(weight(&p, "ls", "s1"), "10 (initial 10)", "ls/s1");
    assert_eq!(weight(&p, "ls", "s2"), "1 (initial 1)", "ls/s2");
    assert_eq!(weight(&p, "ls", "s3"), "1 (initial 1)", "ls/s3");
    assert_eq!(weight(&p, "ls", "s4"), "10 (initial 10)", "ls/s4");
    assert_eq!(weight(&p, "ls", "s5"), "5 (initial 5)", "ls/s5");
}

/// `default-server name <n> from` with no value is a load error.
#[test]
fn default_server_from_missing_value() {
    error_row("default-server name other from", "from: missing value.");
}

/// `from` can only appear once per default-server.
#[test]
fn default_server_from_twice() {
    error_row("default-server name other from none from none", "'from' keyword can only be specified once.");
}

/// A real server as the origin (`from srv:<be>/<server>`) hands over every setting
/// `srv_settings_cpy` copies, including the ones Alcyon keeps beside the server (the agent
/// check, `redir`): measured on the oracle, `be/c` runs the agent check of `other/so`
/// (`agent_status` `L4CON`, its agent port is closed) and answers `GET /` with the 302 of
/// its `redir`.
#[test]
fn real_server_origin_copies_agent_and_redir() {
    let closed = common::reserve_port();
    let p = start(&format!(
        "backend other\n  server so 127.0.0.1:{closed} redir http://r.example agent-check agent-port {closed} agent-inter 300ms\n\
         backend be\n  server c 127.0.0.1:{closed} from srv:other/so\n"
    ));
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let st = col(&p, "be", "c", "agent_status");
        if st == "L4CON" {
            break;
        }
        assert!(Instant::now() < deadline, "be/c agent_status is {st:?}, not L4CON: the agent check was not copied");
        thread::sleep(Duration::from_millis(100));
    }
    let mut s = TcpStream::connect(("127.0.0.1", p.fe)).expect("connect frontend");
    s.write_all(b"GET /x HTTP/1.1\r\nHost: h\r\nConnection: close\r\n\r\n").expect("write");
    let mut out = String::new();
    let _ = s.read_to_string(&mut out);
    assert!(out.starts_with("HTTP/1.1 302"), "answer: {out:?}");
    assert!(out.to_ascii_lowercase().contains("location: http://r.example/x"), "answer: {out:?}");
}

/// A `listen` section is a backend for `from` (`proxy_be_by_name` finds it): measured on the
/// oracle, `from be:L` takes its `default-server` weight and `from srv:L/l1` its server's.
#[test]
fn listen_section_is_a_from_origin() {
    let lp = common::reserve_port();
    let p = start(&format!(
        "listen L\n  bind 127.0.0.1:{lp}\n  default-server weight 6\n  server l1 127.0.0.1:31813 weight 3\n\
         backend be\n  server a 127.0.0.1:31813 from be:L\n  server b 127.0.0.1:31813 from srv:L/l1\n"
    ));
    assert_eq!(weight(&p, "be", "a"), "6 (initial 6)", "be/a");
    assert_eq!(weight(&p, "be", "b"), "3 (initial 3)", "be/b");
}
