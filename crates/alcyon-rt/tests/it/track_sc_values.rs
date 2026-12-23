// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! What the counters of `http-request track-sc` read, request by request, on one kept-alive
//! connection (T670): the `sc*_` and `table_*` fetches while the request runs, in the rules
//! after the one that tracks and in the response, and `show table` once it is over. The path
//! that updates them was rewritten for speed; every value here was measured on `HAProxy`
//! 3.6-dev1 before.
//!
//! Set `T281_ORACLE=/path/to/haproxy` to run every row against the oracle.

use crate::common;

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

struct Proxy {
    child: Child,
    addr: SocketAddr,
    cfg: PathBuf,
    sock: PathBuf,
}

impl Drop for Proxy {
    fn drop(&mut self) {
        common::stop(&mut self.child);
        let _ = std::fs::remove_file(&self.cfg);
        let _ = std::fs::remove_file(&self.sock);
    }
}

/// Answers every request with a head of 41 bytes and a body of 1500.
fn server() -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = l.local_addr().expect("addr");
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { return };
            std::thread::spawn(move || {
                let mut got = Vec::new();
                let mut buf = [0; 4096];
                while let Ok(n) = s.read(&mut buf) {
                    if n == 0 {
                        return;
                    }
                    got.extend_from_slice(&buf[..n]);
                    while let Some(end) = got.windows(4).position(|w| w == b"\r\n\r\n") {
                        got.drain(..end + 4);
                        let answer = format!("HTTP/1.1 200 OK\r\nContent-Length: 1500\r\n\r\n{}", "x".repeat(1500));
                        if s.write_all(answer.as_bytes()).is_err() {
                            return;
                        }
                    }
                }
            });
        }
    });
    addr
}

/// What `HAProxy` counts more than the wire carries, per message: it counts the blocks of its
/// internal form (HTX), Alcyon the bytes of the message (`docs/differences.md`).
fn extra() -> usize {
    if std::env::var_os("T281_ORACLE").is_some() { 11 } else { 0 }
}

/// `backends` are the tables, `rules` the frontend's.
fn start(tag: &str, global: &str, backends: &str, rules: &str) -> Proxy {
    let bin = std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string());
    let base = std::env::temp_dir().join(format!("track-values-{tag}-{}", std::process::id()));
    let (cfg, sock) = (base.with_extension("cfg"), base.with_extension("sock"));
    let addr = common::reserve_addr();
    let text = format!(
        "global\n  nbthread 1\n  stats socket {} level admin\n{global}\
         defaults\n  mode http\n  timeout connect 5s\n  timeout client 10s\n  timeout server 10s\n\
         {backends}\
         frontend f\n  bind {addr}\n{rules}  default_backend b\n\
         backend b\n  server s {}\n",
        sock.display(),
        server(),
    );
    std::fs::write(&cfg, text).expect("cfg");
    let child = Command::new(bin).arg("-f").arg(&cfg).stdout(Stdio::null()).stderr(Stdio::null()).spawn().expect("spawn");
    let p = Proxy { child, addr, cfg, sock };
    let end = Instant::now() + Duration::from_secs(5);
    while UnixStream::connect(&p.sock).is_err() || TcpStream::connect(p.addr).is_err() {
        assert!(Instant::now() < end, "not up");
        std::thread::sleep(Duration::from_millis(5));
    }
    p
}

/// The rows of `table`, sorted, without the slot's address, the expiry and the shard.
fn table(p: &Proxy, table: &str) -> String {
    let mut s = UnixStream::connect(&p.sock).expect("stats socket");
    s.write_all(format!("show table {table}\n").as_bytes()).expect("write");
    let mut text = String::new();
    s.read_to_string(&mut text).expect("read");
    let mut rows: Vec<String> = text
        .lines()
        .filter(|l| l.contains("key="))
        .map(|l| l.split_whitespace().filter(|w| !w.starts_with("0x") && !w.starts_with("exp=") && !w.starts_with("shard=")).collect::<Vec<_>>().join(" "))
        .collect();
    rows.sort();
    rows.join("; ")
}

/// Waits for `name` to read `want`: a request is settled after its last byte left.
fn expect(p: &Proxy, when: &str, name: &str, want: &str) {
    let end = Instant::now() + Duration::from_secs(3);
    loop {
        let got = table(p, name);
        if got == want {
            return;
        }
        assert!(Instant::now() < end, "{when}, {name}:\n got {got}\nwant {want}");
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// Sends one request and gives the values of the answer's `x-*` headers, in order.
fn ask(s: &mut TcpStream, path: &str, host: &str) -> String {
    s.set_read_timeout(Some(Duration::from_secs(5))).expect("timeout");
    s.write_all(format!("GET {path} HTTP/1.1\r\nHost: {host}\r\n\r\n").as_bytes()).expect("write");
    let mut got = Vec::new();
    let mut buf = [0; 4096];
    loop {
        if let Some(end) = got.windows(4).position(|w| w == b"\r\n\r\n") {
            if got.len() >= end + 4 + 1500 {
                let head = String::from_utf8_lossy(&got[..end]).into_owned();
                return head.lines().filter(|l| l.starts_with("x-")).filter_map(|l| l.split_once(": ")).map(|(_, v)| v.trim()).collect::<Vec<_>>().join(" | ");
            }
        }
        match s.read(&mut buf) {
            Ok(n) if n > 0 => got.extend_from_slice(&buf[..n]),
            other => panic!("no whole answer ({other:?}): {:?}", String::from_utf8_lossy(&got)),
        }
    }
}

const TABLES: &str = "\
backend t_src\n  stick-table type ip size 100 expire 60s store conn_cnt,conn_cur,http_req_cnt,http_req_rate(1h),bytes_in_cnt,bytes_out_cnt\n\
backend t_path\n  stick-table type string len 16 size 100 expire 60s store http_req_cnt,http_req_rate(1h),bytes_in_cnt,bytes_out_cnt,bytes_in_rate(1h),bytes_out_rate(1h)\n\
backend t_host\n  stick-table type string len 100 size 100 expire 60s store gpc0,http_req_cnt,http_req_rate(1h),conn_rate(1h),bytes_in_cnt,bytes_out_cnt\n";

/// The counts of slot `n` and of its key in `t`, as one log-format.
fn values(n: usize, t: &str, key: &str) -> String {
    format!(
        "%[sc{n}_http_req_cnt],%[sc_http_req_rate({n})],%[sc_kbytes_in({n})],%[sc_kbytes_out({n})],%[sc_conn_cur({n})],%[sc_trackers({n})]/\
         %[{key},table_http_req_cnt({t})],%[{key},table_http_req_rate({t})],%[{key},table_kbytes_out({t})],%[{key},table_trackers({t})]"
    )
}

/// Three slots over three tables: the values the rules of the request see right after the
/// tracking, those of the response, and the tables between the requests.
#[test]
fn three_trackers_on_one_connection() {
    let mut rules = String::from("  http-request track-sc0 src table t_src\n  http-request track-sc1 path table t_path\n  http-request track-sc2 req.hdr(host) table t_host\n  http-request sc-inc-gpc0(2)\n");
    for (n, t, key) in [(0, "t_src", "src"), (1, "t_path", "path"), (2, "t_host", "req.hdr(host)")] {
        rules += &format!("  http-request set-var-fmt(txn.v{n}) \"{}\"\n  http-response set-header x-{n} %[var(txn.v{n})]\n", values(n, t, key));
    }
    rules += "  http-response set-header x-3 \"%[sc0_http_req_cnt],%[sc1_kbytes_out],%[sc2_get_gpc0],%[sc2_conn_rate],%[sc0_conn_cnt]\"\n";
    let p = start("three", "", TABLES, &rules);
    let mut s = TcpStream::connect(p.addr).expect("connect");
    let long = "/a-path-longer-than-the-table-keeps";
    let host = "h".repeat(80);
    let steps = [
        ("/a", "one", "1,1,0,0,1,1/1,1,0,1 | 1,1,0,0,,1/1,1,0,1 | 1,1,0,0,,1/1,1,0,1 | 1,0,1,1,1"),
        ("/a", "one", "2,2,0,1,1,1/2,2,1,1 | 2,2,0,1,,1/2,2,1,1 | 2,2,0,1,,1/2,2,1,1 | 2,1,2,2,2"),
        (long, "two", "3,3,0,3,1,1/3,3,3,1 | 1,1,0,0,,1/1,1,0,1 | 1,1,0,0,,1/1,1,0,1 | 3,0,1,1,3"),
        ("/a", &host, "4,4,0,4,1,1/4,4,4,1 | 3,3,0,3,,1/3,3,3,1 | 1,1,0,0,,1/1,1,0,1 | 4,3,1,1,4"),
        (long, &host, "5,5,0,6,1,1/5,5,6,1 | 2,2,0,1,,1/2,2,1,1 | 2,2,0,1,,1/2,2,1,1 | 5,1,2,2,5"),
    ];
    // Per key: its requests, and the bytes the client sent in them.
    let (mut src, mut paths, mut hosts) = ((0, 0), BTreeMap::new(), BTreeMap::new());
    for (i, (path, h, seen)) in steps.iter().enumerate() {
        assert_eq!(ask(&mut s, path, h), *seen, "request {i}");
        let sent = format!("GET {path} HTTP/1.1\r\nHost: {h}\r\n\r\n").len() + extra();
        let add = |e: &mut (usize, usize)| *e = (e.0 + 1, e.1 + sent);
        add(&mut src);
        add(paths.entry(&path[..path.len().min(16)]).or_default());
        add(hosts.entry(*h).or_default());
        let out = |n: usize| n * (1541 + extra());
        let when = format!("request {i}");
        let (n, b) = src;
        expect(&p, &when, "t_src", &format!("key=127.0.0.1 use=0 conn_cnt={n} conn_cur=0 http_req_cnt={n} http_req_rate(3600000)={n} bytes_in_cnt={b} bytes_out_cnt={}", out(n)));
        let rows = paths.iter().map(|(k, (n, b))| format!("key={k} use=0 http_req_cnt={n} http_req_rate(3600000)={n} bytes_in_cnt={b} bytes_in_rate(3600000)={b} bytes_out_cnt={o} bytes_out_rate(3600000)={o}", o = out(*n)));
        expect(&p, &when, "t_path", &rows.collect::<Vec<_>>().join("; "));
        let rows = hosts.iter().map(|(k, (n, b))| format!("key={k} use=0 gpc0={n} conn_rate(3600000)={n} http_req_cnt={n} http_req_rate(3600000)={n} bytes_in_cnt={b} bytes_out_cnt={}", out(*n)));
        expect(&p, &when, "t_host", &rows.collect::<Vec<_>>().join("; "));
    }
}

/// `sc_key` is the key as the table keeps it, cut to its `len`, and an alternate table
/// (`sc_http_req_cnt(<n>,<table>)`) is asked for it only when its type and `len` are the same.
/// A binary key has the `len` of its table, zeros after what the sample gave.
#[test]
fn the_key_of_a_slot() {
    let tables = format!("{TABLES}backend t_same\n  stick-table type string len 16 size 100 store http_req_cnt\nbackend t_bin\n  stick-table type binary len 6 size 100 store http_req_cnt\n");
    let rules = "  http-request track-sc0 path,url_dec table t_path\n  http-request track-sc1 path,url_dec table t_host\n  http-request track-sc2 path table t_bin\n\
                 \x20 http-response set-header x-0 \"%[sc0_key]\"\n  http-response set-header x-1 \"%[sc1_key]\"\n  http-response set-header x-2 \"%[sc2_key,hex]\"\n\
                 \x20 http-response set-header x-3 \"<%[sc_http_req_cnt(0)]> <%[sc_http_req_cnt(0,t_host)]> <%[sc_http_req_cnt(1,t_path)]> <%[sc_http_req_cnt(0,t_same)]> %[sc_tracked(0,t_host)] %[sc_tracked(0,t_same)]\"\n";
    let p = start("key", "", &tables, rules);
    let mut s = TcpStream::connect(p.addr).expect("connect");
    let long = "/a-path-longer-than-the-table-keeps";
    let steps = [
        ("/a", "/a", "/a", "2F6100000000"),
        (long, &long[..16], long, "2F612D706174"),
        ("/caf%C3%A9", "/caf\u{e9}", "/caf\u{e9}", "2F6361662543"),
    ];
    for (path, k0, k1, k2) in steps {
        assert_eq!(ask(&mut s, path, "h"), format!("{k0} | {k1} | {k2} | <1> <> <> <0> 0 1"), "{path}");
    }
}
