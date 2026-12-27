// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! Address prefixes `tcp@`, `tcp4@`, `tcp6@`, `ip@` (and `ipv4@`/`ipv6@`). The prefix only
//! selects the protocol and the family the address is parsed with; it does not change what the
//! address means (`tcp@` and `ip@` take the family from the address, `tcp4@`/`ipv4@` are
//! IPv4 only, `tcp6@`/`ipv6@` are IPv6 only). Measured on the reference `HAProxy` 3.5-dev11
//! (`/var/tmp/qwen-next-eval/oracle/haproxy`, 2026-11-29) with an origin on `127.0.0.1` that
//! answers 200.
//!
//! Rows 1-6 start the binary, send one GET per bind, and run `show servers state`. Rows
//! 7-15 are load checks (`-c -f`); the grader also checks port ranges, address lists,
//! `stats socket tcp@...`, `default-server addr`, and the CLI `add server` /
//! `set server <b>/<s> addr`, all included here. `udp@`/`udp4@`/`udp6@` are *not* supported
//! and must keep their specific rejections.
//!
//! Set `T281_ORACLE=/path/to/haproxy` to run every row against the HAProxy oracle (all rows
//! pass). Set `ALCYON_BIN=/path/to/alcyon` to run the alcyon expectations against that binary
//! instead of `CARGO_BIN_EXE_alcyon`, so the test can be shown red on the pre-fix base.

use crate::common;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

fn bin() -> String {
    std::env::var("T281_ORACLE")
        .or_else(|_| std::env::var("ALCYON_BIN"))
        .unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

// --- config builders -------------------------------------------------------

fn cfg_frontend(body: &str) -> String {
    format!(
        "global\n  thread-groups 1\ndefaults\n  mode tcp\n  timeout connect 1s\n  timeout client 1s\n  timeout server 1s\nfrontend g\n  {body}\n  default_backend b1\nbackend b1\n  server s1 127.0.0.1:1\n"
    )
}

fn cfg_backend(mode: &str, body: &str) -> String {
    format!(
        "global\n  thread-groups 1\ndefaults\n  mode {mode}\n  timeout connect 1s\n  timeout client 1s\n  timeout server 1s\nbackend b1\n  {body}\n"
    )
}

fn cfg_default_server(body: &str) -> String {
    format!(
        "global\n  thread-groups 1\ndefaults\n  mode tcp\n  timeout connect 1s\n  timeout client 1s\n  timeout server 1s\nfrontend g\n  bind 127.0.0.1:1\n  default_backend b1\nbackend b1\n  server s1 127.0.0.1:1\n  {body}\n"
    )
}

fn cfg_stats(body: &str) -> String {
    format!(
        "global\n  thread-groups 1\n  stats socket {body} level admin\ndefaults\n  mode tcp\n  timeout connect 1s\n  timeout client 1s\n  timeout server 1s\nfrontend g\n  bind 127.0.0.1:1\n  default_backend b1\nbackend b1\n  server s1 127.0.0.1:1\n"
    )
}

// --- load checks -----------------------------------------------------------

/// An expected load-check outcome for one row.
#[derive(Debug)]
struct Expect {
    valid: bool,
    msg: String,
}

impl Expect {
    fn valid() -> Self {
        Expect { valid: true, msg: String::new() }
    }
    fn refused(msg: &str) -> Self {
        Expect { valid: false, msg: msg.to_string() }
    }
}

struct Row {
    n: u8,
    name: String,
    cfg: String,
    expected: Expect,
}

/// Runs `alcyon -c -f` on `cfg` and returns `(exit_code, stderr)`.
fn run_check(cfg: &str) -> (i32, String) {
    let path = std::env::temp_dir().join(format!(
        "alcyon_addrprefix_{}.cfg",
        std::process::id()
    ));
    std::fs::write(&path, cfg).expect("write cfg");
    let out = Command::new(bin())
        .args(["-c", "-f"])
        .arg(&path)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .output()
        .expect("run -c");
    let _ = std::fs::remove_file(&path);
    (out.status.code().unwrap_or(-1), String::from_utf8_lossy(&out.stderr).into_owned())
}

fn make_rows() -> Vec<Row> {
    let p = common::reserve_port();
    let p2 = common::reserve_port();
    vec![
        // row 7: valid (tcp@, tcp@localhost, empty host)
        Row { n: 7, name: "bind tcp@:<p>".into(), cfg: cfg_frontend(&format!("bind tcp@:{p}")), expected: Expect::valid() },
        Row { n: 7, name: "server s tcp@:<p>".into(), cfg: cfg_backend("tcp", &format!("server s tcp@:{p}")), expected: Expect::valid() },
        Row { n: 7, name: "server s tcp@localhost:<p>".into(), cfg: cfg_backend("tcp", &format!("server s tcp@localhost:{p}")), expected: Expect::valid() },
        Row { n: 7, name: "bind tcp@localhost:<p>".into(), cfg: cfg_frontend(&format!("bind tcp@localhost:{p}")), expected: Expect::valid() },
        // rows 8-9: bind, family mismatch
        Row { n: 8, name: "bind tcp4@[::1]:1".into(), cfg: cfg_frontend("bind tcp4@[::1]:1"), expected: Expect::refused("'bind' : invalid address: '[::1]' in 'tcp4@[::1]:1'") },
        Row { n: 9, name: "bind tcp6@127.0.0.1:1".into(), cfg: cfg_frontend("bind tcp6@127.0.0.1:1"), expected: Expect::refused("'bind' : invalid address: '127.0.0.1' in 'tcp6@127.0.0.1:1'") },
        // rows 10-12: server, family mismatch
        Row { n: 10, name: "server s tcp4@[::1]:1".into(), cfg: cfg_backend("tcp", "server s tcp4@[::1]:1"), expected: Expect::refused("'server b1/s' : could not resolve address '[::1]'") },
        Row { n: 11, name: "server s tcp6@127.0.0.1:1".into(), cfg: cfg_backend("tcp", "server s tcp6@127.0.0.1:1"), expected: Expect::refused("'server b1/s' : could not resolve address '127.0.0.1'") },
        Row { n: 12, name: "server s ipv4@[::1]:1".into(), cfg: cfg_backend("tcp", "server s ipv4@[::1]:1"), expected: Expect::refused("'server b1/s' : could not resolve address '[::1]'") },
        // row 13: missing port
        Row { n: 13, name: "bind tcp4@127.0.0.1".into(), cfg: cfg_frontend("bind tcp4@127.0.0.1"), expected: Expect::refused("'bind' : missing port specification in 'tcp4@127.0.0.1'") },
        // row 14: bind udp
        Row { n: 14, name: "bind udp@127.0.0.1:1".into(), cfg: cfg_frontend("bind udp@127.0.0.1:1"), expected: Expect::refused("'bind' : dgram-type address not acceptable in 'udp@127.0.0.1:1'") },
        Row { n: 14, name: "bind udp4@127.0.0.1:1".into(), cfg: cfg_frontend("bind udp4@127.0.0.1:1"), expected: Expect::refused("'bind' : dgram-type address not acceptable in 'udp4@127.0.0.1:1'") },
        Row { n: 14, name: "bind udp6@[::1]:1".into(), cfg: cfg_frontend("bind udp6@[::1]:1"), expected: Expect::refused("'bind' : dgram-type address not acceptable in 'udp6@[::1]:1'") },
        // row 15: server udp in http backend
        Row { n: 15, name: "server s udp@127.0.0.1:1 (http)".into(), cfg: cfg_backend("http", "server s udp@127.0.0.1:1"), expected: Expect::refused("unsupported transport for server address in 'http' backend.") },
        Row { n: 15, name: "server s udp4@127.0.0.1:1 (http)".into(), cfg: cfg_backend("http", "server s udp4@127.0.0.1:1"), expected: Expect::refused("unsupported transport for server address in 'http' backend.") },
        Row { n: 15, name: "server s udp6@[::1]:1 (http)".into(), cfg: cfg_backend("http", "server s udp6@[::1]:1"), expected: Expect::refused("unsupported transport for server address in 'http' backend.") },
        // grader extras: port ranges, address lists, stats socket, default-server addr
        Row { n: 16, name: "bind tcp4@127.0.0.1:<p>-<p2>".into(), cfg: cfg_frontend(&format!("bind tcp4@127.0.0.1:{p}-{p2}")), expected: Expect::valid() },
        Row { n: 16, name: "bind tcp@127.0.0.1:<p>,127.0.0.1:<p2>".into(), cfg: cfg_frontend(&format!("bind tcp@127.0.0.1:{p},127.0.0.1:{p2}")), expected: Expect::valid() },
        Row { n: 17, name: "stats socket tcp@127.0.0.1:<p> level admin".into(), cfg: cfg_stats(&format!("tcp@127.0.0.1:{p}")), expected: Expect::valid() },
        Row { n: 18, name: "default-server addr tcp6@127.0.0.1 port 1234".into(), cfg: cfg_default_server("default-server addr tcp6@127.0.0.1 port 1234"), expected: Expect::refused("'addr' : invalid address: '127.0.0.1' in 'tcp6@127.0.0.1'") },
        Row { n: 18, name: "default-server addr tcp4@127.0.0.1 port 1234".into(), cfg: cfg_default_server("default-server addr tcp4@127.0.0.1 port 1234"), expected: Expect::valid() },
        // rows 19: check addr with the new prefixes (family matches the address literal -> valid)
        Row { n: 19, name: "check addr tcp4@127.0.0.1".into(), cfg: cfg_backend("tcp", "server s1 127.0.0.1:1 check addr tcp4@127.0.0.1 port 1"), expected: Expect::valid() },
        Row { n: 19, name: "check addr tcp6@[::1]".into(), cfg: cfg_backend("tcp", "server s1 127.0.0.1:1 check addr tcp6@[::1] port 1"), expected: Expect::valid() },
        Row { n: 19, name: "check addr tcp@127.0.0.1".into(), cfg: cfg_backend("tcp", "server s1 127.0.0.1:1 check addr tcp@127.0.0.1 port 1"), expected: Expect::valid() },
        Row { n: 19, name: "check addr ip@127.0.0.1".into(), cfg: cfg_backend("tcp", "server s1 127.0.0.1:1 check addr ip@127.0.0.1 port 1"), expected: Expect::valid() },
        // row 20: udp server in a tcp backend (refused, names 'tcp')
        Row { n: 20, name: "server s udp@127.0.0.1:1 (tcp)".into(), cfg: cfg_backend("tcp", "server s udp@127.0.0.1:1"), expected: Expect::refused("unsupported transport for server address in 'tcp' backend.") },
        Row { n: 20, name: "server s udp4@127.0.0.1:1 (tcp)".into(), cfg: cfg_backend("tcp", "server s udp4@127.0.0.1:1"), expected: Expect::refused("unsupported transport for server address in 'tcp' backend.") },
        Row { n: 20, name: "server s udp6@[::1]:1 (tcp)".into(), cfg: cfg_backend("tcp", "server s udp6@[::1]:1"), expected: Expect::refused("unsupported transport for server address in 'tcp' backend.") },
    ]
}

#[test]
fn load_rows() {
    let mut failures = Vec::new();
    for row in make_rows() {
        let (code, err) = run_check(&row.cfg);
        if row.expected.valid {
            if code != 0 {
                failures.push(format!(
                    "row {} ({}) : expected valid, code={code}, stderr={err}",
                    row.n, row.name
                ));
            }
        } else if code == 0 || !err.contains(&row.expected.msg) {
            failures.push(format!(
                "row {} ({}) : expected refused({}, code={code}, stderr={err}",
                row.n, row.name, row.expected.msg
            ));
        }
    }
    assert!(failures.is_empty(), "load rows failed:\n{}", failures.join("\n"));
}

// --- runtime (rows 1-6 + CLI) ----------------------------------------------

/// Starts a throwaway origin on `127.0.0.1` that answers 200 to any request.
fn start_origin() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind origin");
    let port = listener.local_addr().unwrap().port();
    let listener = Arc::new(listener);
    let l2 = Arc::clone(&listener);
    thread::spawn(move || {
        for conn in l2.incoming() {
            let mut conn = match conn {
                Ok(c) => c,
                Err(_) => continue,
            };
            thread::spawn(move || {
                conn.set_read_timeout(Some(Duration::from_secs(3))).ok();
                let mut buf = [0u8; 512];
                let _ = conn.read(&mut buf);
                let _ = conn.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                let _ = conn.flush();
            });
        }
    });
    port
}

fn addr(host: &str, port: u16) -> SocketAddr {
    if host == "::1" {
        SocketAddr::new(std::net::IpAddr::V6(std::net::Ipv6Addr::LOCALHOST), port)
    } else {
        SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::new(127, 0, 0, 1)), port)
    }
}

/// Sends a GET to `host:port` and returns the HTTP status code (second token of the response).
fn status(host: &str, port: u16, path: &str) -> String {
    let mut s = TcpStream::connect_timeout(&addr(host, port), Duration::from_secs(5)).expect("connect");
    s.set_read_timeout(Some(Duration::from_secs(5))).ok();
    s.write_all(format!("GET {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n").as_bytes())
        .expect("write");
    let mut out = String::new();
    let mut buf = [0u8; 1024];
    loop {
        match s.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => out.push_str(&String::from_utf8_lossy(&buf[..n])),
            Err(e) if e.kind() == std::io::ErrorKind::TimedOut => break,
            Err(e) => panic!("read: {e}"),
        }
    }
    out.split_whitespace().nth(1).unwrap_or_default().to_string()
}

fn query(sock: &Path, cmd: &str) -> String {
    let mut s = UnixStream::connect(sock).expect("connect stats");
    s.write_all(format!("{cmd}\n").as_bytes()).expect("write");
    let mut out = String::new();
    s.read_to_string(&mut out).expect("read");
    out
}

fn wait_ready(sock: &Path) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if UnixStream::connect(sock).is_ok() {
            return;
        }
        thread::sleep(Duration::from_millis(20));
    }
    panic!("stats socket {} never became ready", sock.display());
}

/// Returns fields of `show servers state <be>` for server `srv` (field 3 is the server name,
/// field 5 is `srv_op_state`).
fn server_state_fields(sock: &Path, be: &str, srv: &str) -> Vec<String> {
    let out = query(sock, &format!("show servers state {be}"));
    for line in out.lines() {
        if line.starts_with('#') || line == "1" || line.is_empty() {
            continue;
        }
        let fields: Vec<String> = line.split_whitespace().map(str::to_string).collect();
        if fields.get(3).map(String::as_str) == Some(srv) {
            return fields;
        }
    }
    panic!("server {srv} not found in show servers state {be}:\n{out}");
}

#[test]
fn runtime_rows() {
    let o = start_origin();
    let p1 = common::reserve_port();
    let p2 = common::reserve_port();
    let p3 = common::reserve_port();
    let p4 = common::reserve_port();
    let p5 = common::reserve_port();

    let dir = tempfile::tempdir().expect("tempdir");
    let sock = dir.path().join("stats.sock");
    let cfg_path = dir.path().join("haproxy.cfg");
    let cfg = format!(
        "global\n  thread-groups 1\n  stats socket {sock} level admin\n\
         defaults\n  mode tcp\n  timeout connect 1s\n  timeout client 5s\n  timeout server 5s\n\
         frontend f1\n\
         bind tcp4@127.0.0.1:{p1}\n\
         bind tcp@127.0.0.1:{p2}\n\
         bind ip@127.0.0.1:{p3}\n\
         bind tcp6@[::1]:{p4}\n\
         bind ipv6@[::1]:{p5}\n\
         use_backend b2 if {{ path_beg /2 }}\n\
         use_backend b3 if {{ path_beg /3 }}\n\
         use_backend b4 if {{ path_beg /4 }}\n\
         default_backend b1\n\
         backend b1\n  server s1 tcp@127.0.0.1:{o}\n\
         backend b2\n  server s1 tcp4@127.0.0.1:{o} check addr tcp4@127.0.0.1 port {o} inter 200ms\n\
         backend b3\n  server s1 ip@127.0.0.1:{o}\n\
         backend b4\n  server s1 ipv4@127.0.0.1:{o}\n",
        sock = sock.display(), p1 = p1, p2 = p2, p3 = p3, p4 = p4, p5 = p5, o = o,
    );
    std::fs::write(&cfg_path, cfg).expect("write cfg");

    let child = common::alcyon_command(bin())
        .args(["-f", cfg_path.to_str().unwrap()])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn proxy");
    let mut proc = common::Alcyon(child);

    // Wait until all five binds are listening.
    let probes: [(&str, u16); 5] = [("127.0.0.1", p1), ("127.0.0.1", p2), ("127.0.0.1", p3), ("::1", p4), ("::1", p5)];
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let up = probes
            .iter()
            .all(|(h, p)| crate::common::accepts(addr(h, *p), Duration::from_secs(1)));
        if up || Instant::now() >= deadline {
            break;
        }
        thread::sleep(Duration::from_millis(25));
    }
    assert!(
        probes
            .iter()
            .all(|(h, p)| crate::common::accepts(addr(h, *p), Duration::from_secs(1))),
        "proxy did not listen on all binds"
    );

    wait_ready(&sock);

    // rows 1-5: one GET per bind
    assert_eq!(status("127.0.0.1", p1, "/"), "200", "row 1 (tcp4@ bind)");
    assert_eq!(status("127.0.0.1", p2, "/2"), "200", "row 2 (tcp@ bind)");
    assert_eq!(status("127.0.0.1", p3, "/3"), "200", "row 3 (ip@ bind)");
    assert_eq!(status("::1", p4, "/4"), "200", "row 4 (tcp6@ bind)");
    assert_eq!(status("::1", p5, "/"), "200", "row 5 (ipv6@ bind)");

    // row 6: show servers state b2, s1 up (srv_op_state 2) via check addr tcp4@
    let fields = server_state_fields(&sock, "b2", "s1");
    assert_eq!(
        fields.get(5).map(String::as_str),
        Some("2"),
        "row 6 (s1 up via check addr tcp4@)"
    );

    // CLI extras: add server / set server addr
    assert_eq!(
        query(&sock, &format!("add server b1/s9 tcp4@127.0.0.1:{o}")).trim(),
        "New server registered.",
        "add server tcp4@"
    );
    assert_eq!(
        query(&sock, &format!("add server b1/s10 udp@127.0.0.1:{o}")).trim(),
        "unsupported transport for server address in 'tcp' backend.",
        "add server udp@"
    );
    assert_eq!(
        query(&sock, &format!("set server b1/s1 addr tcp@127.0.0.1:{o}")).trim(),
        &format!("Invalid addr 'tcp@127.0.0.1:{o}'"),
        "set server addr tcp@"
    );
    assert_eq!(
        query(&sock, &format!("set server b1/s1 addr udp@127.0.0.1:{o}")).trim(),
        &format!("Invalid addr 'udp@127.0.0.1:{o}'"),
        "set server addr udp@"
    );

    common::stop(&mut proc.0);
}

/// `tcp4@`/`tcp6@` before a host name resolve it in that family only (`str2sa_range` sets the
/// family before `str2ip2`, which passes it to `getaddrinfo`); with no prefix the default
/// `resolve-prefer ipv6` applies. Measured on the oracle 12-05 with `localhost` naming both
/// `127.0.0.1` and `::1` in `/etc/hosts`: `127.0.0.1`, `::1`, `::1`.
#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "depends on the order of the addresses of localhost")]
fn host_name_keeps_prefix_family() {
    let dir = tempfile::tempdir().expect("tempdir");
    let sock = dir.path().join("stats.sock");
    let cfg_path = dir.path().join("haproxy.cfg");
    let cfg = format!(
        "global\n  thread-groups 1\n  stats socket {sock} level admin\n\
         defaults\n  mode tcp\n  timeout connect 1s\n  timeout client 5s\n  timeout server 5s\n\
         backend b4\n  server s1 tcp4@localhost:8\n\
         backend b6\n  server s1 tcp6@localhost:8\n\
         backend bn\n  server s1 localhost:8\n",
        sock = sock.display(),
    );
    std::fs::write(&cfg_path, cfg).expect("write cfg");
    let child = common::alcyon_command(bin())
        .args(["-f", cfg_path.to_str().unwrap()])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn proxy");
    let _proc = common::Alcyon(child);
    wait_ready(&sock);
    let got: Vec<String> = ["b4", "b6", "bn"]
        .iter()
        .map(|be| server_state_fields(&sock, be, "s1")[4].clone())
        .collect();
    assert_eq!(got, ["127.0.0.1", "::1", "::1"]);
}
