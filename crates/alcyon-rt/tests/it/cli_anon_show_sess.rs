// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
//! `show sess` under `set anon on`, and an IPv6 client's `src=` (T281).
//!
//! Measured on HAProxy 3.5-dev11 (12-06). Configuration:
//!
//! ```text
//! global
//!   stats socket <short path> level admin
//!   <global line>
//! defaults
//!   mode http
//!   timeout client 5s
//!   timeout server 5s
//!   timeout connect 1s
//! frontend f
//!   bind 127.0.0.1:<p>
//!   bind [::1]:<p>
//!   default_backend b
//! backend b
//!   server s1 127.0.0.1:<q>
//! ```
//!
//! `<global line>` is empty unless the row says `anonkey 4242`. `<q>` is a listener that
//! accepts and never answers, so the stream stays open. The client sends `GET /x HTTP/1.1`
//! + `Host: h` and waits; 0.5 s later one CLI connection sends the row's commands
//! (`;`-separated, one line).
//!
//! Every hash below is `debug dev hash <word>` with key 4242: `f` = `988fb2`, `b` = `e3665e`,
//! `s1` = `e97af8`, `GLOBAL` = `074fd8`, `127.0.0.1` = `5c07a8`, `::1` = `a7b9c6`.
//!
//! With `T281_ORACLE=<haproxy>` the very same rows run against the reference binary.

use crate::common;

use std::io::{Read, Write};
use std::net::{Ipv6Addr, SocketAddr, TcpListener, TcpStream};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// The binary under test: the oracle when `T281_ORACLE` is set, alcyon otherwise.
fn bin() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

struct Holding {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Drop for Holding {
    /// Stop accepting: set the flag, then wake the blocked `accept` with one connection.
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        let _ = TcpStream::connect(self.addr);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

impl Holding {
    /// A listener that accepts connections and never answers.
    fn start() -> Holding {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind holding listener");
        let addr = listener.local_addr().expect("addr");
        let stop = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&stop);
        let thread = std::thread::spawn(move || {
            for conn in listener.incoming() {
                if flag.load(Ordering::Relaxed) {
                    break;
                }
                let Ok(mut conn) = conn else { continue };
                std::thread::spawn(move || {
                    let mut buf = [0u8; 1024];
                    while matches!(conn.read(&mut buf), Ok(n) if n > 0) {}
                });
            }
        });
        Holding { addr, stop, thread: Some(thread) }
    }
}

struct Proxy {
    child: Child,
    sock: PathBuf,
    cfg: PathBuf,
    port: u16,
}

impl Drop for Proxy {
    fn drop(&mut self) {
        common::stop(&mut self.child);
        let _ = std::fs::remove_file(&self.sock);
        let _ = std::fs::remove_file(&self.cfg);
    }
}

static TMP_GEN: AtomicUsize = AtomicUsize::new(0);

fn start(global_line: &str, holding: SocketAddr) -> Proxy {
    let tmp = std::env::temp_dir().join(format!(
        "alcyon-t281-{}-{}",
        std::process::id(),
        TMP_GEN.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&tmp).expect("tmp dir");
    let sock = tmp.join("s.sock");
    let cfg = tmp.join("cfg");
    let port = common::reserve_port();
    let global = if global_line.is_empty() {
        String::new()
    } else {
        format!("    {global_line}\n")
    };
    let conf = format!(
        "global\n    stats socket {sock} level admin\n{global}\ndefaults\n    mode http\n    timeout client 5s\n    timeout server 5s\n    timeout connect 1s\nfrontend f\n    bind 127.0.0.1:{port}\n    bind [::1]:{port}\n    default_backend b\nbackend b\n    server s1 {q}\n",
        sock = sock.display(),
        q = holding,
    );
    std::fs::write(&cfg, &conf).expect("cfg");
    let child = Command::new(bin())
        .args(["-f", &cfg.to_string_lossy(), "-db"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn proxy");
    let mut proxy = Proxy { child, sock, cfg, port };
    let deadline = Instant::now() + Duration::from_secs(10);
    while !proxy.sock.exists() && Instant::now() < deadline {
        if let Ok(Some(_)) = proxy.child.try_wait() {
            panic!("proxy exited before the stats socket appeared; config:\n{conf}");
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(proxy.sock.exists(), "stats socket never appeared; config:\n{conf}");
    // The frontends listen after it.
    assert!(common::wait_config(&conf), "never listened; config:\n{conf}");
    proxy
}

/// One non-interactive CLI command line, whole answer.
fn cli(sock: &Path, cmd: &str) -> String {
    let mut stream = UnixStream::connect(sock).expect("connect stats socket");
    stream.set_read_timeout(Some(Duration::from_secs(5))).expect("timeout");
    stream.write_all(cmd.as_bytes()).expect("send");
    stream.write_all(b"\n").expect("send newline");
    let mut out = Vec::new();
    stream.read_to_end(&mut out).expect("read answer");
    String::from_utf8(out).expect("cli answer is ascii")
}

/// The fields a `show sess` line carries, as `proto=<v> src=<v> fe=<v> be=<v> srv=<v>`.
fn fields(line: &str) -> (String, String, String, String, String) {
    let mut proto = String::new();
    let mut src = String::new();
    let mut fe = String::new();
    let mut be = String::new();
    let mut srv = String::new();
    for tok in line.split_whitespace() {
        if let Some(v) = tok.strip_prefix("proto=") {
            proto = v.to_string();
        } else if let Some(v) = tok.strip_prefix("src=") {
            src = v.to_string();
        } else if let Some(v) = tok.strip_prefix("fe=") {
            fe = v.to_string();
        } else if let Some(v) = tok.strip_prefix("be=") {
            be = v.to_string();
        } else if let Some(v) = tok.strip_prefix("srv=") {
            srv = v.to_string();
        }
    }
    (proto, src, fe, be, srv)
}

/// The lines of a `show sess` answer, and the client's (`proto=tcp*`) and the CLI's own
/// (`src=unix:*`) lines within them.
fn sess_lines(out: &str) -> Vec<(String, String, String, String, String)> {
    out.lines()
        .filter(|l| l.starts_with("0x"))
        .map(fields)
        .collect()
}

struct Row {
    name: &'static str,
    ipv6: bool,
    global_line: &'static str,
    commands: &'static str,
    /// The client line's `proto`, `src` (with the port), `fe`, `be`, `srv`.
    client: (&'static str, &'static str, &'static str, &'static str, &'static str),
    /// The CLI's own line, when the row checks it.
    cli_line: Option<(&'static str, &'static str, &'static str)>, // fe, be, srv
}

fn run(row: &Row) {
    if row.ipv6 && !ipv6_bindable() {
        eprintln!("skipping {}: ::1 cannot be bound", row.name);
        return;
    }
    let holding = Holding::start();
    let proxy = start(row.global_line, holding.addr);
    let port = proxy.port;
    let mut client = if row.ipv6 {
        TcpStream::connect((Ipv6Addr::LOCALHOST, port)).expect("connect ::1 client")
    } else {
        TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, port)).expect("connect client")
    };
    client
        .write_all(b"GET /x HTTP/1.1\r\nHost: h\r\n\r\n")
        .expect("send request");
    let cport = client.local_addr().expect("local addr").port();
    std::thread::sleep(Duration::from_millis(500));
    let out = cli(&proxy.sock, row.commands);
    let lines = sess_lines(&out);
    let client_line = lines
        .iter()
        .find(|(proto, ..)| proto.starts_with("tcp"))
        .unwrap_or_else(|| panic!("{}: no client line in:\n{out}", row.name));
    let (exp_proto, exp_src, exp_fe, exp_be, exp_srv) = row.client;
    let exp_src = exp_src.replace("<cport>", &cport.to_string());
    assert_eq!(client_line.0, exp_proto, "{}: proto\n{out}", row.name);
    assert_eq!(client_line.1, exp_src, "{}: src\n{out}", row.name);
    assert_eq!(client_line.2, exp_fe, "{}: fe\n{out}", row.name);
    assert_eq!(client_line.3, exp_be, "{}: be\n{out}", row.name);
    assert_eq!(client_line.4, exp_srv, "{}: srv\n{out}", row.name);
    if let Some((exp_fe, exp_be, exp_srv)) = row.cli_line {
        let cli_line = lines
            .iter()
            .find(|(_, src, ..)| src.starts_with("unix:"))
            .unwrap_or_else(|| panic!("{}: no CLI line in:\n{out}", row.name));
        assert_eq!(cli_line.2, exp_fe, "{}: CLI fe\n{out}", row.name);
        assert_eq!(cli_line.3, exp_be, "{}: CLI be\n{out}", row.name);
        assert_eq!(cli_line.4, exp_srv, "{}: CLI srv\n{out}", row.name);
    }
    drop(client);
}

fn ipv6_bindable() -> bool {
    TcpListener::bind((Ipv6Addr::LOCALHOST, 0)).is_ok()
}

#[test]
fn s1_ipv4_anon() {
    run(&Row {
        name: "S1",
        ipv6: false,
        global_line: "",
        commands: "set anon on 4242; show sess",
        client: ("tcpv4", "5c07a8:<cport>", "988fb2", "e3665e", "e97af8"),
        cli_line: Some(("074fd8", "<NONE>", "<none>")),
    });
}

#[test]
fn s2_ipv4_anon_cli_line() {
    run(&Row {
        name: "S2",
        ipv6: false,
        global_line: "",
        commands: "set anon on 4242; show sess",
        client: ("tcpv4", "5c07a8:<cport>", "988fb2", "e3665e", "e97af8"),
        cli_line: Some(("074fd8", "<NONE>", "<none>")),
    });
}

#[test]
fn s3_ipv6_anon() {
    run(&Row {
        name: "S3",
        ipv6: true,
        global_line: "",
        commands: "set anon on 4242; show sess",
        client: ("tcpv6", "a7b9c6:<cport>", "988fb2", "e3665e", "e97af8"),
        cli_line: Some(("074fd8", "<NONE>", "<none>")),
    });
}

#[test]
fn s4_ipv6_clear() {
    run(&Row {
        name: "S4",
        ipv6: true,
        global_line: "",
        commands: "show sess",
        client: ("tcpv6", "::1:<cport>", "f", "b", "s1"),
        cli_line: None,
    });
}

#[test]
fn s5_ipv4_global_key() {
    run(&Row {
        name: "S5",
        ipv6: false,
        global_line: "anonkey 4242",
        commands: "set anon on; show sess",
        client: ("tcpv4", "5c07a8:<cport>", "988fb2", "e3665e", "e97af8"),
        cli_line: Some(("074fd8", "<NONE>", "<none>")),
    });
}

#[test]
fn s6_ipv4_off() {
    run(&Row {
        name: "S6",
        ipv6: false,
        global_line: "",
        commands: "set anon on 4242; set anon off; show sess",
        client: ("tcpv4", "127.0.0.1:<cport>", "f", "b", "s1"),
        cli_line: Some(("GLOBAL", "<NONE>", "<none>")),
    });
}

#[test]
fn s7_ipv4_clear() {
    run(&Row {
        name: "S7",
        ipv6: false,
        global_line: "",
        commands: "show sess",
        client: ("tcpv4", "127.0.0.1:<cport>", "f", "b", "s1"),
        cli_line: Some(("GLOBAL", "<NONE>", "<none>")),
    });
}
