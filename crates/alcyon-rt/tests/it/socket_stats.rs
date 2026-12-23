// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! `option socket-stats`: one `show stat` row per listener of the proxy, after the
//! `FRONTEND` row, plus the `sock-<id>` name of an unnamed bind (`so_name` too).
//!
//! Every expected value was measured on the 3.5-dev11 oracle
//! (`/var/tmp/qwen-next-eval/oracle/haproxy`) with `thread-groups 1`, on:
//!
//! ```
//! frontend g
//!   option socket-stats
//!   bind 127.0.0.1:<p1> name web
//!   bind 127.0.0.1:<p2>
//!   http-request deny if { path /deny }
//!   http-request return status 200 content-type text/plain string hello
//! ```
//!
//! Traffic, one connection each, in this order: `GET /` and `GET /deny` on `p1`, the
//! bytes `BAD\r\n\r\n` on a raw connection to `p1`, `GET /` on `p2`. Then `show stat`
//! answers (the compared columns):
//!
//! | svname   | stot | bin | dreq | ereq | status | iid | sid | type | addr            | mode | conn_tot | dcon | dses | wrew | eint | proto |
//! |----------|------|-----|------|------|--------|-----|-----|------|-----------------|------|----------|------|------|------|------|-------|
//! | FRONTEND | 4    | 142 | 1    | 1    | OPEN   | 2   | 0   | 0    |                 | http | 4        | 0    | 0    | 0    | 0    |       |
//! | web      | 3    | 96  | 1    | 1    | OPEN   | 2   | 1   | 3    | 127.0.0.1:<p1>  | http | 3        | 0    | 0    | 0    | 0    | tcpv4 |
//! | sock-2   | 1    | 46  | 0    | 0    | OPEN   | 2   | 2   | 3    | 127.0.0.1:<p2>  | http | 1        | 0    | 0    | 0    | 0    | tcpv4 |
//!
//! `smax` is not compared: the oracle fills it from a process-wide count, not a
//! per-listener one. The listener counters are the frontend's split by the listener
//! the connection came in on. `show stat g 1 -1` answers the `FRONTEND` row alone,
//! `show stat g 8 -1` the two listener rows, `show stat g -1 1` the `FRONTEND` and
//! the first listener, `show stat g 2 -1` nothing. `show stat typed` names a
//! listener row `L.<proxy id>.<listener id>...` and `show stat json` gives its fields
//! `"objType": "Listener"`. With the option, `so_name` is `web` on the named bind and
//! `sock-2` on the unnamed one; without it, no listener rows and no automatic name.
//!
//! Set `T281_ORACLE=/path/to/haproxy` to run these tests against `HAProxy`: they pass.

use crate::common;

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::Duration;

/// The binary under test: alcyon, or the oracle when `T281_ORACLE` is set.
fn bin() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

fn is_oracle() -> bool {
    std::env::var("T281_ORACLE").is_ok()
}

struct Proxy {
    child: std::process::Child,
    sock: PathBuf,
    cfg: PathBuf,
    p1: u16,
    p2: u16,
}

impl Drop for Proxy {
    fn drop(&mut self) {
        common::stop(&mut self.child);
        let _ = std::fs::remove_file(&self.sock);
        let _ = std::fs::remove_file(&self.cfg);
    }
}

/// `socket_stats` decides `option socket-stats`, `soname` the `lf-string` rule, and the
/// `bind` lines are the two of the measured configuration.
fn start(socket_stats: bool, soname: bool) -> Proxy {
    let (p1, p2) = (common::reserve_port(), common::reserve_port());
    let dir = std::env::temp_dir();
    let id = format!("alcyon_socket_stats_{}_{}_{}", std::process::id(), socket_stats as u8, std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos());
    let sock = dir.join(format!("{id}.sock"));
    let cfg = dir.join(format!("{id}.cfg"));
    let opt = socket_stats.then_some("  option socket-stats\n").unwrap_or_default();
    let ret = if soname {
        "  http-request return status 200 content-type text/plain lf-string \"%[so_id] %[so_name]\"\n"
    } else {
        "  http-request deny if { path /deny }\n  http-request return status 200 content-type text/plain string hello\n"
    };
    std::fs::write(
        &cfg,
        format!(
            "global\n  thread-groups 1\n  stats socket {} level admin\n\
             defaults\n  mode http\n  timeout connect 1s\n  timeout client 1s\n  timeout server 1s\n\
             frontend g\n{opt}  bind 127.0.0.1:{p1} name web\n  bind 127.0.0.1:{p2}\n{ret}",
            sock.display()
        ),
    )
    .expect("write config");
    let child = Command::new(bin())
        .arg("-f")
        .arg(&cfg)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn proxy");
    let p = Proxy { child, sock, cfg, p1, p2 };
    wait_sock(&p.sock);
    // The stats socket can listen before the frontend's binds do (ECONNREFUSED on `p1`
    // under a parallel run). Wait for both without connecting: a probe connection would
    // count in the very `conn_tot`/`stot` the tests read.
    for port in [p1, p2] {
        wait_bound(SocketAddr::from(([127, 0, 0, 1], port)));
    }
    p
}

/// Waits until something listens on `addr`, without connecting to it: a `SO_REUSEADDR` bind
/// fails only while a socket listens there (`common::bindable`).
fn wait_bound(addr: SocketAddr) {
    let t0 = std::time::Instant::now();
    while common::bindable(addr) {
        assert!(t0.elapsed() < Duration::from_secs(10), "{addr} never listened");
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn wait_sock(sock: &PathBuf) {
    let t0 = std::time::Instant::now();
    while std::time::Instant::now().duration_since(t0) < Duration::from_secs(10) {
        if UnixStream::connect(sock).is_ok() {
            return;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    panic!("the stats socket never listened: {}", sock.display());
}

/// One CLI command, its own connection (closed by the proxy afterwards).
fn cli(p: &Proxy, cmd: &str) -> String {
    cli_sock(&p.sock, cmd)
}

fn cli_sock(sock: &PathBuf, cmd: &str) -> String {
    let mut c = UnixStream::connect(sock).expect("connect cli");
    c.write_all(format!("{cmd}\n").as_bytes()).expect("write");
    let mut out = String::new();
    c.read_to_string(&mut out).expect("read");
    out
}

/// `show stat` rows of proxy `px` over the stats socket `sock`, `svname` to its fields;
/// the row order is kept.
fn rows_sock(sock: &PathBuf, px: &str) -> Vec<(String, std::collections::BTreeMap<String, String>)> {
    let out = cli_sock(sock, &format!("show stat {px} -1 -1"));
    let mut lines = out.lines();
    let header: Vec<&str> = lines.next().expect("header").trim_start_matches("# ").split(',').collect();
    let mut res = Vec::new();
    for l in lines {
        if l.is_empty() {
            continue;
        }
        let f: Vec<&str> = l.split(',').collect();
        if f[0] == px {
            res.push((
                f[1].to_string(),
                header.iter().zip(f.iter()).map(|(h, v)| (h.to_string(), v.to_string())).collect(),
            ));
        }
    }
    res
}

/// `show stat` rows of proxy `px` of proxy `p`.
fn rows_px(p: &Proxy, px: &str) -> Vec<(String, std::collections::BTreeMap<String, String>)> {
    rows_sock(&p.sock, px)
}

/// `show stat` rows of proxy `g`.
fn rows(p: &Proxy) -> Vec<(String, std::collections::BTreeMap<String, String>)> {
    rows_px(p, "g")
}

fn col(p: &Proxy, sv: &str, name: &str) -> String {
    let r = rows(p);
    r.iter()
        .find(|(s, _)| s == sv)
        .unwrap_or_else(|| panic!("no row for {sv} in show stat: {r:?}"))
        .1
        .get(name)
        .unwrap_or_else(|| panic!("no {name} column"))
        .clone()
}

/// One HTTP request on its own connection, the measured traffic's requests.
fn get(port: u16, path: &str) -> String {
    let mut c = TcpStream::connect(SocketAddr::from(([127, 0, 0, 1], port))).expect("connect");
    c.write_all(format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n").as_bytes()).expect("send");
    let mut out = String::new();
    c.set_read_timeout(Some(Duration::from_secs(5))).ok();
    let _ = BufReader::new(&mut c).read_to_string(&mut out);
    out
}

/// The measured traffic: `GET /` and `GET /deny` on the first bind, `BAD\r\n\r\n` raw
/// on it, `GET /` on the second.
fn traffic(p: &Proxy) {
    let ok = get(p.p1, "/");
    assert!(ok.starts_with("HTTP/1.1 200"), "the first request: {ok:?}");
    let deny = get(p.p1, "/deny");
    assert!(deny.starts_with("HTTP/1.1 403"), "the denied request: {deny:?}");
    let mut c = TcpStream::connect(SocketAddr::from(([127, 0, 0, 1], p.p1))).expect("connect");
    c.write_all(b"BAD\r\n\r\n").expect("send");
    let mut buf = [0u8; 4096];
    c.set_read_timeout(Some(Duration::from_secs(2))).ok();
    let _ = c.read(&mut buf);
    let ok = get(p.p2, "/");
    assert!(ok.starts_with("HTTP/1.1 200"), "the second request: {ok:?}");
}

/// The measured rows, the filters and the typed and json fields.
fn scenario() {
    let p = start(true, false);
    traffic(&p);

    // The rows, in order: the FRONTEND, then one row per listener, by bind line.
    let r = rows(&p);
    assert_eq!(r.len(), 3, "the FRONTEND row and two listener rows: {r:?}");
    assert_eq!(r[0].0, "FRONTEND", "the FRONTEND row first");
    assert_eq!(r[1].0, "web", "the named bind's row second");
    assert_eq!(r[2].0, "sock-2", "the unnamed bind's row third, named sock-<id>");

    // The FRONTEND row, as measured.
    for (n, v) in [("stot", "4"), ("bin", "142"), ("bout", "0"), ("dreq", "1"), ("ereq", "1"), ("status", "OPEN"), ("pid", "1"), ("iid", "2"), ("sid", "0"), ("type", "0"), ("mode", "http"), ("conn_tot", "4"), ("dcon", "0"), ("dses", "0"), ("wrew", "0"), ("eint", "0")] {
        assert_eq!(col(&p, "FRONTEND", n), v, "FRONTEND {n}");
    }

    // The first listener's row, as measured.
    for (n, v) in [("scur", "0"), ("slim", "0"), ("stot", "3"), ("bin", "96"), ("bout", "0"), ("dreq", "1"), ("ereq", "1"), ("status", "OPEN"), ("pid", "1"), ("iid", "2"), ("sid", "1"), ("type", "3"), ("addr", &format!("127.0.0.1:{}", p.p1)), ("mode", "http"), ("conn_tot", "3"), ("dcon", "0"), ("dses", "0"), ("wrew", "0"), ("eint", "0"), ("proto", "tcpv4")] {
        assert_eq!(col(&p, "web", n), v, "web {n}");
    }

    // The second listener's row, as measured.
    for (n, v) in [("scur", "0"), ("slim", "0"), ("stot", "1"), ("bin", "46"), ("bout", "0"), ("dreq", "0"), ("ereq", "0"), ("status", "OPEN"), ("pid", "1"), ("iid", "2"), ("sid", "2"), ("type", "3"), ("addr", &format!("127.0.0.1:{}", p.p2)), ("mode", "http"), ("conn_tot", "1"), ("dcon", "0"), ("dses", "0"), ("wrew", "0"), ("eint", "0"), ("proto", "tcpv4")] {
        assert_eq!(col(&p, "sock-2", n), v, "sock-2 {n}");
    }

    // The listeners split the frontend: their counters add up to it.
    let add = |n: &str| {
        let fe: u64 = col(&p, "FRONTEND", n).parse().expect("a number");
        let (a, b): (u64, u64) = (col(&p, "web", n).parse().expect("a number"), col(&p, "sock-2", n).parse().expect("a number"));
        assert_eq!(a + b, fe, "{n} of the listeners adds up to the frontend's");
    };
    for n in ["stot", "bin", "bout", "dreq", "ereq", "conn_tot", "dcon", "dses", "wrew", "eint"] {
        add(n);
    }

    // The byte counters by direction are the listener's own (T664: Alcyon splits them too),
    // so the invariant is checked on both: never the frontend's value (the listener saw
    // fewer bytes than the frontend did). The TLS columns are untracked on Alcyon: empty
    // or 0.
    let r = rows(&p);
    for (sv, row) in r.iter().filter(|(s, _)| s != "FRONTEND") {
        for n in ["reqbin", "reqbout", "resbin", "resbout", "ssl_sess", "ssl_reused_sess", "ssl_failed_handshake"] {
            let v = row.get(n).expect("the column");
            if n == "reqbin" || n == "resbout" {
                let fe = col(&p, "FRONTEND", n);
                assert!(v != &fe, "{sv} {n} is the listener's own, not the frontend's: {v:?} == {fe:?}");
            } else if !is_oracle() && n.starts_with("ssl_") {
                assert!(v.is_empty() || v == "0", "{sv} {n} is empty or 0, got {v:?}");
            }
        }
    }

    // The filters, as measured.
    let named = |cmd: &str| {
        let out = cli(&p, cmd);
        let mut lines = out.lines();
        let _ = lines.next(); // the header
        lines.filter(|l| !l.trim().is_empty()).map(|l| l.split(',').take(2).collect::<Vec<_>>().join(",")).collect::<Vec<_>>()
    };
    assert_eq!(named("show stat g 1 -1"), vec!["g,FRONTEND"], "type 1: the frontend alone");
    assert_eq!(named("show stat g 8 -1"), vec!["g,web", "g,sock-2"], "type 8: the listeners");
    assert_eq!(named("show stat g -1 1"), vec!["g,FRONTEND", "g,web"], "id 1: the first listener");
    assert_eq!(named("show stat g -1 2"), vec!["g,FRONTEND", "g,sock-2"], "id 2: the second listener");
    assert!(named("show stat g 2 -1").is_empty(), "type 2: no backend, nothing");

    // `show stat typed` names the listener row with the object letter `L`,
    // `L.<proxy id>.<listener id>...`.
    let t = cli(&p, "show stat typed g");
    assert!(t.contains("L.2.1.0.pxname.1:KNSV:str:g"), "typed pxname in:\n{t}");
    assert!(t.contains("L.2.1.1.svname.1:KNSV:str:web"), "typed svname in:\n{t}");
    assert!(t.contains("L.2.1.7.stot.1:MCPP:u64:3"), "typed stot in:\n{t}");
    assert!(t.contains("L.2.1.8.bin.1:MCPP:u64:96"), "typed bin in:\n{t}");

    // `show stat json` gives the listener's fields `"objType": "Listener"`.
    let j = cli(&p, "show stat json g");
    for (pos, name, vty, val) in [(0usize, "pxname", "str", "\"g\""), (1, "svname", "str", "\"web\""), (7, "stot", "u64", "3"), (8, "bin", "u64", "96")] {
        let prefix = format!("{{\"objType\":\"Listener\",\"proxyId\":2,\"id\":1,\"field\":{{\"pos\":{pos},\"name\":\"{name}\"}},\"processNum\":1,");
        let idx = j.find(&prefix).unwrap_or_else(|| panic!("json {name} object in:\n{j}"));
        let rest = &j[idx..];
        let end = rest.find("}}").expect("the object end");
        let obj = &rest[..end + 2];
        let needle = "\"value\":{".to_string() + &format!("\"type\":\"{vty}\",\"value\":{val}") + "}}";
        assert!(obj.contains(&needle), "json {name} value in: {obj:?}");
    }
}

#[test]
fn option_socket_stats_rows_filters_and_formats() {
    scenario()
}

/// With the option, `so_name` is the bind's name, and the option's `sock-<id>` for an
/// unnamed bind; without it, the unnamed bind has no name.
#[test]
fn option_socket_stats_names_the_listeners() {
    let p = start(true, true);
    let a = get(p.p1, "/");
    let b = get(p.p2, "/");
    assert_eq!(a.lines().last().expect("a body"), "1 web", "the named bind: {a:?}");
    assert_eq!(b.lines().last().expect("a body"), "2 sock-2", "the unnamed bind is named by the option: {b:?}");
    drop(p);

    let p = start(false, true);
    let a = get(p.p1, "/");
    let b = get(p.p2, "/");
    assert_eq!(a.lines().last().expect("a body"), "1 web", "the bind's own name stays: {a:?}");
    assert_eq!(b.lines().last().expect("a body"), "2 ", "no automatic name without the option: {b:?}");
    let r = rows(&p);
    assert_eq!(r.len(), 1, "without the option there are no listener rows: {r:?}");
    assert_eq!(r[0].0, "FRONTEND");
    // The option costs nothing to a frontend that does not set it: its counters are the
    // frontend's own, as before.
    assert_eq!(col(&p, "FRONTEND", "stot"), "2");
}

/// A backend that reads the request and answers a fixed `200`.
fn answer_backend(port: u16) {
    let l = std::net::TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], port))).expect("bind the backend");
    std::thread::spawn(move || {
        for t in l.incoming() {
            let Ok(mut c) = t else { continue };
            let mut data = Vec::new();
            let mut b = [0u8; 1024];
            loop {
                if data.ends_with(b"\r\n\r\n") {
                    break;
                }
                match c.read(&mut b) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => data.extend_from_slice(&b[..n]),
                }
            }
            let _ = c.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok");
        }
    });
}

/// A backend that reads the request and then holds the connection without replying.
fn hang_backend(port: u16) {
    let l = std::net::TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], port))).expect("bind the hanging backend");
    std::thread::spawn(move || {
        for t in l.incoming() {
            let Ok(mut c) = t else { continue };
            let mut data = Vec::new();
            let mut b = [0u8; 1024];
            loop {
                if data.ends_with(b"\r\n\r\n") {
                    break;
                }
                match c.read(&mut b) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => data.extend_from_slice(&b[..n]),
                }
            }
            std::thread::sleep(Duration::from_secs(30));
        }
    });
}

/// The option in `defaults` and `listen` sections (and its `no option`), on `unix` and
/// `ipv6` binds, and the listener's live-connection counter when a stream is shut down:
///
/// ```
/// defaults
///   option socket-stats
///   no option socket-stats
/// frontend f2
///   no option socket-stats
///   bind 127.0.0.1:<p2>
/// listen l1
///   option socket-stats
///   bind 127.0.0.1:<p1> name web
///   bind [::1]:<p3>
///   bind <unix>
///   server s1 127.0.0.1:<be>
///   use_backend hangbe if { path_beg /hang }
/// backend hangbe
///   server s2 127.0.0.1:<be2>
/// listen l2
///   no option socket-stats
///   bind 127.0.0.1:<p4>
/// ```
///
/// Traffic on `p1`: two `GET /` (the second on a keep-alive connection that stays open)
/// answered by `s1`, one `GET /hang` held by `s2` and killed with `shutdown session`
/// after `show sess`. Then `show stat l1 -1 -1` answers (the compared columns):
/// `FRONTEND` `stot 3 bin 118 bout 102`, `web` `stot 3 bin 118 bout 102
/// addr 127.0.0.1:<p1> proto tcpv4 sid 1`, `sock-2` all zero `addr [::1]:<p3>
/// proto tcpv6 sid 2`, `sock-3` all zero `addr unix proto unix_stream sid 3`; `f2` and
/// `l2` have no listener rows. Measured on the oracle, which answers the same.
#[test]
fn option_socket_stats_listen_sections_and_shutdown() {
    let (p1, p2) = (common::reserve_port(), common::reserve_port());
    let (p3, p4) = (common::reserve_port(), common::reserve_port());
    let (be, be2) = (common::reserve_port(), common::reserve_port());
    let dir = std::env::temp_dir();
    let id = format!("alcyon_socket_stats_ext_{}_{}", std::process::id(), std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos());
    let sock = dir.join(format!("{id}.sock"));
    let cfg = dir.join(format!("{id}.cfg"));
    let lsock = dir.join(format!("{id}.li.sock"));
    let _ = std::fs::remove_file(&lsock);
    answer_backend(be);
    hang_backend(be2);
    std::fs::write(
        &cfg,
        format!(
            "global\n  thread-groups 1\n  stats socket {s} level admin\n\
             defaults\n  mode http\n  timeout connect 1s\n  timeout client 10s\n  timeout server 10s\n\
             option socket-stats\n  no option socket-stats\n\
             frontend f2\n  no option socket-stats\n  bind 127.0.0.1:{p2}\n  http-request return status 200 content-type text/plain string hello\n\
             listen l1\n  option socket-stats\n  bind 127.0.0.1:{p1} name web\n  bind [::1]:{p3}\n  bind {l}\n\
             server s1 127.0.0.1:{be}\n  use_backend hangbe if {{ path_beg /hang }}\n\
             backend hangbe\n  server s2 127.0.0.1:{be2}\n\
             listen l2\n  no option socket-stats\n  bind 127.0.0.1:{p4}\n  http-request return status 200 content-type text/plain string hello\n",
            s = sock.display(),
            l = lsock.display()
        ),
    )
    .expect("write config");
    let mut child = Command::new(bin())
        .arg("-f")
        .arg(&cfg)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn proxy");
    wait_sock(&sock);
    assert!(common::wait_config(&std::fs::read_to_string(&cfg).unwrap()), "the proxy never listened on all of its sockets");

    let get_raw = |port: u16, path: &str| -> String {
        let mut c = TcpStream::connect(SocketAddr::from(([127, 0, 0, 1], port))).expect("connect");
        c.write_all(format!("GET {path} HTTP/1.1\r\nHost: x\r\n\r\n").as_bytes()).expect("send");
        let mut out = String::new();
        c.set_read_timeout(Some(Duration::from_secs(5))).ok();
        let _ = BufReader::new(&mut c).read_to_string(&mut out);
        out
    };

    let a = get_raw(p1, "/");
    assert!(a.starts_with("HTTP/1.1 200"), "proxied by the listen section: {a:?}");

    // A keep-alive connection, one request, stays open.
    let mut c2 = TcpStream::connect(SocketAddr::from(([127, 0, 0, 1], p1))).expect("connect");
    c2.write_all(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n").expect("send");
    let mut head = String::new();
    BufReader::new(&mut c2).read_line(&mut head).expect("read");
    assert!(head.starts_with("HTTP/1.1 200"), "the keep-alive request: {head:?}");

    // An in-flight request the backend holds: it must still be listed and shut down.
    let mut c3 = TcpStream::connect(SocketAddr::from(([127, 0, 0, 1], p1))).expect("connect");
    let port3 = c3.local_addr().expect("local addr").port();
    c3.write_all(b"GET /hang HTTP/1.1\r\nHost: x\r\n\r\n").expect("send");
    c3.set_read_timeout(Some(Duration::from_millis(500))).ok();
    let mut early = [0u8; 256];
    match c3.read(&mut early) {
        Ok(0) => panic!("the held request was answered or closed early"),
        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
        other => panic!("unexpected early read on the held request: {other:?}"),
    }

    let ss = cli_sock(&sock, "show sess");
    let line = ss.lines().find(|l| l.contains(&format!("src=127.0.0.1:{port3}")))
        .unwrap_or_else(|| panic!("the in-flight stream is not in show sess:\n{ss}"));
    assert!(line.contains("fe=l1"), "it is the l1 stream: {line}");
    let id = line.split_whitespace().next().expect("the stream id");
    let _ = cli_sock(&sock, &format!("shutdown session {id}"));
    let t0 = std::time::Instant::now();
    let mut eof = false;
    c3.set_read_timeout(Some(Duration::from_millis(500))).ok();
    while std::time::Instant::now().duration_since(t0) < Duration::from_secs(5) {
        match c3.read(&mut early) {
            Ok(0) => {
                eof = true;
                break;
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
            Err(_) => break,
        }
    }
    assert!(eof, "the shut-down session closed the client side");
    c2.shutdown(std::net::Shutdown::Both).ok();
    std::thread::sleep(Duration::from_millis(500));

    // The listen section's rows, in order: FRONTEND, the three listeners by bind line,
    // then its server and the BACKEND row.
    let r = rows_sock(&sock, "l1");
    let names: Vec<&str> = r.iter().map(|(s, _)| s.as_str()).collect();
    let fe = |n: &str| r.iter().find(|(s, _)| s == "FRONTEND").expect("the FRONTEND row").1.get(n).expect("the column").clone();
    let li = |sv: &str, n: &str| r.iter().find(|(s, _)| s == sv).unwrap_or_else(|| panic!("no {sv} row: {r:?}")).1.get(n).expect("the column").clone();
    assert_eq!(names, vec!["FRONTEND", "web", "sock-2", "sock-3", "s1", "BACKEND"], "the rows of the listen section: {r:?}");

    for (n, v) in [("scur", "0"), ("stot", "3"), ("bin", "118"), ("bout", "102"), ("dreq", "0"), ("ereq", "0"), ("status", "OPEN"), ("pid", "1"), ("sid", "0"), ("type", "0"), ("mode", "http"), ("conn_tot", "3"), ("dcon", "0"), ("dses", "0"), ("wrew", "0"), ("eint", "0")] {
        assert_eq!(fe(n), v, "FRONTEND {n}");
    }
    for (n, v) in [("scur", "0"), ("slim", "0"), ("stot", "3"), ("bin", "118"), ("bout", "102"), ("dreq", "0"), ("dresp", "0"), ("ereq", "0"), ("status", "OPEN"), ("pid", "1"), ("sid", "1"), ("type", "3"), ("addr", &format!("127.0.0.1:{p1}")), ("mode", "http"), ("conn_tot", "3"), ("dcon", "0"), ("dses", "0"), ("wrew", "0"), ("eint", "0"), ("proto", "tcpv4")] {
        assert_eq!(li("web", n), v, "web {n}");
    }
    for (n, v) in [("stot", "0"), ("bin", "0"), ("dreq", "0"), ("ereq", "0"), ("status", "OPEN"), ("sid", "2"), ("type", "3"), ("addr", &format!("[::1]:{p3}")), ("mode", "http"), ("conn_tot", "0"), ("proto", "tcpv6")] {
        assert_eq!(li("sock-2", n), v, "sock-2 {n}");
    }
    for (n, v) in [("stot", "0"), ("bin", "0"), ("dreq", "0"), ("ereq", "0"), ("status", "OPEN"), ("sid", "3"), ("type", "3"), ("addr", "unix"), ("mode", "http"), ("conn_tot", "0"), ("proto", "unix_stream")] {
        assert_eq!(li("sock-3", n), v, "sock-3 {n}");
    }

    // The listeners split the frontend: their counters add up to it.
    for n in ["stot", "bin", "bout", "dreq", "ereq", "conn_tot"] {
        let fe: u64 = fe(n).parse().expect("a number");
        let sum: u64 = ["web", "sock-2", "sock-3"].iter().map(|sv| li(sv, n).parse::<u64>().expect("a number")).sum();
        assert_eq!(sum, fe, "{n} of the listeners adds up to the frontend's");
    }

    // The `no option` sections have no listener rows.
    let f2 = rows_sock(&sock, "f2");
    assert_eq!(f2.len(), 1, "f2 has no listener rows: {f2:?}");
    assert_eq!(f2[0].0, "FRONTEND");
    let l2r = rows_sock(&sock, "l2");
    let l2: Vec<&str> = l2r.iter().map(|(s, _)| s.as_str()).collect();
    assert_eq!(l2, vec!["FRONTEND", "BACKEND"], "l2 has no listener rows: {l2r:?}");

    common::stop(&mut child);
    let _ = std::fs::remove_file(&sock);
    let _ = std::fs::remove_file(&cfg);
    let _ = std::fs::remove_file(&lsock);
}

/// The HTML stats page and its `;csv` / `;json` variants do not show the listener rows
/// yet (out of scope for `option socket-stats`; they keep the rows they showed before the
/// option), while the CLI's `show stat` still lists them:
///
/// ```
/// frontend g
///   option socket-stats
///   bind 127.0.0.1:<p1> name web
///   bind 127.0.0.1:<p2>
///   stats enable
///   stats uri /s
/// ```
///
/// Alcyon's `GET /s;csv` rows of `g`: `FRONTEND` alone. `GET /s;json` names no
/// `"objType": "Listener"`. The `show stat` CLI keeps the `FRONTEND`, `web` and `sock-2`
/// rows. The oracle's page does show the listener rows (its CLI and page share one dump);
/// the page assertions are Alcyon's only, the CLI's on both.
#[test]
fn option_socket_stats_page_keeps_out_the_listeners() {
    let (p1, p2) = (common::reserve_port(), common::reserve_port());
    let dir = std::env::temp_dir();
    let id = format!("alcyon_socket_stats_page_{}_{}", std::process::id(), std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos());
    let sock = dir.join(format!("{id}.sock"));
    let cfg = dir.join(format!("{id}.cfg"));
    std::fs::write(
        &cfg,
        format!(
            "global\n  thread-groups 1\n  stats socket {s} level admin\n\
             defaults\n  mode http\n  timeout client 1s\n  timeout server 1s\n\
             frontend g\n  option socket-stats\n  bind 127.0.0.1:{p1} name web\n  bind 127.0.0.1:{p2}\n\
             stats enable\n  stats uri /s\n\
             http-request return status 200 content-type text/plain string hi if {{ path /hello }}\n",
            s = sock.display()
        ),
    )
    .expect("write config");
    let mut child = Command::new(bin())
        .arg("-f")
        .arg(&cfg)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn proxy");
    wait_sock(&sock);
    assert!(common::wait_config(&std::fs::read_to_string(&cfg).unwrap()), "the proxy never listened on all of its sockets");

    // One request, so the rows carry counters.
    let mut c = TcpStream::connect(SocketAddr::from(([127, 0, 0, 1], p1))).expect("connect");
    c.write_all(b"GET /hello HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n").expect("send");
    let mut buf = [0u8; 4096];
    let mut data = Vec::new();
    c.set_read_timeout(Some(Duration::from_secs(5))).ok();
    while !data.ends_with(b"hi") {
        match c.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => data.extend_from_slice(&buf[..n]),
        }
    }
    assert!(data.ends_with(b"hi"), "the request: {data:?}");

    /// The page body at `uri`, dechunked when the answer is chunked.
    fn page(port: u16, uri: &str) -> String {
        let mut c = TcpStream::connect(SocketAddr::from(([127, 0, 0, 1], port))).expect("connect the page");
        let _ = c.write_all(format!("GET {uri} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n").as_bytes());
        let mut out = Vec::new();
        c.set_read_timeout(Some(Duration::from_secs(5))).ok();
        let _ = c.read_to_end(&mut out);
        let text = String::from_utf8_lossy(&out).into_owned();
        let (head, body) = text.split_once("\r\n\r\n").unwrap_or(("", &text));
        if head.to_ascii_lowercase().contains("transfer-encoding: chunked") {
            let mut rest = body;
            let mut de = String::new();
            loop {
                let Some(j) = rest.find("\r\n") else { return de };
                let size = usize::from_str_radix(rest[..j].split(';').next().unwrap_or("0"), 16).unwrap_or(0);
                rest = &rest[j + 2..];
                if size == 0 || rest.len() < size + 2 {
                    return de;
                }
                de.push_str(&rest[..size]);
                rest = &rest[size + 2..];
            }
        } else {
            body.to_string()
        }
    }

    let csv = page(p1, "/s;csv");
    let svnames: Vec<&str> = csv.lines().filter(|l| l.starts_with("g,")).map(|l| l.split(',').nth(1).unwrap_or("")).collect();
    if !is_oracle() {
        assert_eq!(svnames, vec!["FRONTEND"], "the page's CSV keeps out the listener rows: {csv:?}");
        let json = page(p1, "/s;json");
        assert!(!json.contains("\"objType\":\"Listener\"") && !json.contains("\"objType\": \"Listener\""), "the page's JSON names no listener: {json}");
    }
    // The CLI keeps the rows, on both binaries.
    let r = rows_sock(&sock, "g");
    let names: Vec<&str> = r.iter().map(|(s, _)| s.as_str()).collect();
    assert_eq!(names, vec!["FRONTEND", "web", "sock-2"], "the CLI keeps the listener rows: {r:?}");

    common::stop(&mut child);
    let _ = std::fs::remove_file(&sock);
    let _ = std::fs::remove_file(&cfg);
}

/// The option in a `mode tcp` `listen` section: the listener counters follow the
/// proxied bytes. Two connections on the first bind, one on the second, each carrying
/// the 27 bytes `GET / HTTP/1.1\r\nhost: x\r\n\r\n` and carrying back the 40 bytes
/// `HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok`:
///
/// | svname   | stot | bin | bout | status | sid | type | addr             | mode | conn_tot | proto |
/// |----------|------|-----|------|--------|-----|------|------------------|------|----------|-------|
/// | FRONTEND | 3    | 81  | 120  | OPEN   | 0   | 0    |                  | tcp  | 3        |       |
/// | web      | 2    | 54  | 80   | OPEN   | 1   | 3    | 127.0.0.1:<p1>  | tcp  | 2        | tcpv4 |
/// | sock-2   | 1    | 27  | 40   | OPEN   | 2   | 3    | 127.0.0.1:<p2>  | tcp  | 1        | tcpv4 |
///
/// Measured on the oracle, which answers the same (plus its `s1` and `BACKEND` rows).
#[test]
fn option_socket_stats_tcp_listen() {
    let (p1, p2) = (common::reserve_port(), common::reserve_port());
    let be = common::reserve_port();
    let dir = std::env::temp_dir();
    let id = format!("alcyon_socket_stats_tcp_{}_{}", std::process::id(), std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos());
    let sock = dir.join(format!("{id}.sock"));
    let cfg = dir.join(format!("{id}.cfg"));
    answer_backend(be);
    std::fs::write(
        &cfg,
        format!(
            "global\n  thread-groups 1\n  stats socket {s} level admin\n\
             defaults\n  mode tcp\n  timeout connect 1s\n  timeout client 10s\n  timeout server 10s\n\
             option socket-stats\n\
             listen g\n  bind 127.0.0.1:{p1} name web\n  bind 127.0.0.1:{p2}\n\
             server s1 127.0.0.1:{be}\n",
            s = sock.display()
        ),
    )
    .expect("write config");
    let mut child = Command::new(bin())
        .arg("-f")
        .arg(&cfg)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn proxy");
    wait_sock(&sock);
    assert!(common::wait_config(&std::fs::read_to_string(&cfg).unwrap()), "the proxy never listened on all of its sockets");

    for (port, n) in [(p1, 2), (p2, 1)] {
        for _ in 0..n {
            let mut c = TcpStream::connect(SocketAddr::from(([127, 0, 0, 1], port))).expect("connect");
            c.write_all(b"GET / HTTP/1.1\r\nhost: x\r\n\r\n").expect("send");
            let mut b = [0u8; 1024];
            let mut data = Vec::new();
            while !data.ends_with(b"ok") {
                match c.read(&mut b) {
                    Ok(0) => break,
                    Ok(k) => data.extend_from_slice(&b[..k]),
                    Err(_) => break,
                }
            }
            assert!(data.ends_with(b"\r\nok"), "the proxied answer: {data:?}");
        }
    }
    std::thread::sleep(Duration::from_millis(300));

    let r = rows_sock(&sock, "g");
    let names: Vec<&str> = r.iter().map(|(s, _)| s.as_str()).collect();
    assert_eq!(names, vec!["FRONTEND", "web", "sock-2", "s1", "BACKEND"], "the rows: {r:?}");
    let gcol = |sv: &str, n: &str| r.iter().find(|(s, _)| s == sv).unwrap().1.get(n).expect("the column").clone();
    for (n, v) in [("stot", "3"), ("bin", "81"), ("bout", "120"), ("dreq", "0"), ("ereq", "0"), ("status", "OPEN"), ("sid", "0"), ("type", "0"), ("mode", "tcp"), ("conn_tot", "3")] {
        assert_eq!(gcol("FRONTEND", n), v, "FRONTEND {n}");
    }
    for (n, v) in [("scur", "0"), ("slim", "0"), ("stot", "2"), ("bin", "54"), ("bout", "80"), ("dreq", "0"), ("ereq", "0"), ("status", "OPEN"), ("sid", "1"), ("type", "3"), ("addr", &format!("127.0.0.1:{p1}")), ("mode", "tcp"), ("conn_tot", "2"), ("proto", "tcpv4")] {
        assert_eq!(gcol("web", n), v, "web {n}");
    }
    for (n, v) in [("scur", "0"), ("slim", "0"), ("stot", "1"), ("bin", "27"), ("bout", "40"), ("dreq", "0"), ("ereq", "0"), ("status", "OPEN"), ("sid", "2"), ("type", "3"), ("addr", &format!("127.0.0.1:{p2}")), ("mode", "tcp"), ("conn_tot", "1"), ("proto", "tcpv4")] {
        assert_eq!(gcol("sock-2", n), v, "sock-2 {n}");
    }
    for n in ["stot", "bin", "bout", "dreq", "ereq", "conn_tot"] {
        let fe: u64 = gcol("FRONTEND", n).parse().expect("a number");
        let sum: u64 = ["web", "sock-2"].iter().map(|sv| gcol(sv, n).parse::<u64>().expect("a number")).sum();
        assert_eq!(sum, fe, "{n} of the listeners adds up to the frontend's");
    }

    common::stop(&mut child);
    let _ = std::fs::remove_file(&sock);
    let _ = std::fs::remove_file(&cfg);
}

/// A `level user` stats socket does not show the listeners' `addr` (`STAT_F_SHLGNDS` is set only
/// from `operator` up, `stats_parse_cli_stat`); the other listener columns stay. Measured on the
/// oracle.
#[test]
fn option_socket_stats_user_level_hides_the_address() {
    let (p1, p2) = (common::reserve_port(), common::reserve_port());
    let dir = std::env::temp_dir();
    let id = format!("alcyon_socket_stats_user_{}_{}", std::process::id(), std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos());
    let sock = dir.join(format!("{id}.sock"));
    let cfg = dir.join(format!("{id}.cfg"));
    std::fs::write(
        &cfg,
        format!(
            "global\n  thread-groups 1\n  stats socket {s} level user\n\
             defaults\n  mode http\n  timeout client 1s\n\
             frontend g\n  option socket-stats\n  bind 127.0.0.1:{p1} name web\n  bind 127.0.0.1:{p2}\n\
             \x20 http-request return status 200 content-type text/plain string hello\n",
            s = sock.display()
        ),
    )
    .expect("write config");
    let mut child = Command::new(bin()).arg("-f").arg(&cfg).stdout(Stdio::null()).stderr(Stdio::null()).spawn().expect("spawn proxy");
    wait_sock(&sock);
    assert!(common::wait_config(&std::fs::read_to_string(&cfg).unwrap()), "the proxy never listened on all of its sockets");
    let r = rows_sock(&sock, "g");
    let names: Vec<&str> = r.iter().map(|(s, _)| s.as_str()).collect();
    assert_eq!(names, vec!["FRONTEND", "web", "sock-2"], "the rows: {r:?}");
    for sv in ["web", "sock-2"] {
        let m = &r.iter().find(|(s, _)| s == sv).unwrap().1;
        assert_eq!(m.get("addr").map(String::as_str), Some(""), "{sv} addr at level user");
        assert_eq!(m.get("proto").map(String::as_str), Some("tcpv4"), "{sv} proto");
        assert_eq!(m.get("type").map(String::as_str), Some("3"), "{sv} type");
    }
    common::stop(&mut child);
    let _ = std::fs::remove_file(&sock);
    let _ = std::fs::remove_file(&cfg);
}
