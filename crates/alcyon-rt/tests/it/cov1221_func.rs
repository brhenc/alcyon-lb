// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! C0415: the `slowstart` warm-up of a server deleted and added again, the share of `maxconn`
//! a warming server takes, and `observe layer7` on a `1xx` that answers an HTTP/1.0 request.
//! Every row was measured on HAProxy 3.6-dev1.
//!
//! Set `T281_ORACLE=/path/to/haproxy` to run every row against the oracle.

use crate::common;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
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

fn start(tag: &str, backend: &str) -> Proxy {
    let bin = std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string());
    let base = std::env::temp_dir().join(format!("cov1221-func-{tag}-{}", std::process::id()));
    let (cfg, sock) = (base.with_extension("cfg"), base.with_extension("sock"));
    let addr = common::reserve_addr();
    let text = format!(
        "global\n  nbthread 1\n  stats socket {} level admin\n\
         defaults\n  mode http\n  timeout connect 5s\n  timeout client 20s\n  timeout server 20s\n  timeout queue 20s\n\
         frontend f\n  bind {addr}\n  default_backend b\nbackend b\n{backend}",
        sock.display()
    );
    std::fs::write(&cfg, text).expect("cfg");
    let child = Command::new(bin).arg("-f").arg(&cfg).stdout(Stdio::null()).stderr(Stdio::null()).spawn().expect("spawn");
    let p = Proxy { child, addr, cfg, sock };
    assert!(common::wait_listening(addr), "nothing listens on {addr}");
    let end = Instant::now() + Duration::from_secs(5);
    while UnixStream::connect(&p.sock).is_err() {
        assert!(Instant::now() < end, "no stats socket");
        std::thread::sleep(Duration::from_millis(5));
    }
    p
}

fn cli(p: &Proxy, cmd: &str) -> String {
    let mut s = UnixStream::connect(&p.sock).expect("stats socket");
    s.write_all(format!("{cmd}\n").as_bytes()).expect("write");
    let mut out = String::new();
    s.read_to_string(&mut out).expect("read");
    out.trim().to_string()
}

/// The named columns of `server`'s row in `show stat`, joined with `|`.
fn stat(p: &Proxy, server: &str, cols: &[&str]) -> String {
    let csv = cli(p, "show stat");
    let head: Vec<&str> = csv.lines().next().expect("header").trim_start_matches("# ").split(',').collect();
    let row = csv.lines().find(|l| l.starts_with(&format!("b,{server},"))).unwrap_or_else(|| panic!("no {server}: {csv}"));
    let row: Vec<&str> = row.split(',').collect();
    cols.iter().map(|c| row[head.iter().position(|h| h == c).expect("column")]).collect::<Vec<_>>().join("|")
}

/// Answers each connection's request with `reply` once `hold` is over; `.1` is the most it
/// held at a time.
fn server(reply: &'static str, hold: Duration) -> (SocketAddr, Arc<AtomicUsize>) {
    let l = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = l.local_addr().expect("addr");
    let peak = Arc::new(AtomicUsize::new(0));
    let (now, most) = (Arc::new(AtomicUsize::new(0)), peak.clone());
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { return };
            let (now, most) = (now.clone(), most.clone());
            std::thread::spawn(move || {
                let _ = s.read(&mut [0; 4096]);
                most.fetch_max(now.fetch_add(1, Ordering::SeqCst) + 1, Ordering::SeqCst);
                std::thread::sleep(hold);
                now.fetch_sub(1, Ordering::SeqCst);
                let _ = s.write_all(reply.as_bytes());
            });
        }
    });
    (addr, peak)
}

/// The first line of the answer to a request of the given version.
fn get(addr: SocketAddr, version: &str) -> String {
    let mut s = TcpStream::connect(addr).expect("connect");
    s.set_read_timeout(Some(Duration::from_secs(20))).expect("timeout");
    s.write_all(format!("GET / HTTP/{version}\r\nHost: a\r\nConnection: close\r\n\r\n").as_bytes()).expect("write");
    let mut out = Vec::new();
    let _ = s.read_to_end(&mut out);
    String::from_utf8_lossy(&out).lines().next().unwrap_or("").to_string()
}

const OK: &str = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";

/// Ends any warm-up of `server` and starts one, when it has a `slowstart`.
fn bounce(p: &Proxy, server: &str) {
    cli(p, &format!("disable server b/{server}"));
    cli(p, &format!("enable server b/{server}"));
}

/// S1: a server added in the place of one that was warming up has none of its warm-up: no
/// `slowstart` of its own, so the full weight at once.
#[test]
fn a_server_added_again_does_not_inherit_the_warm_up() {
    let (srv, _) = server(OK, Duration::ZERO);
    let p = start("readd", &format!("  balance roundrobin\n  server s1 {srv} weight 100 slowstart 100s\n  server s2 {srv} weight 100\n"));
    bounce(&p, "s1");
    let cols = ["weight", "throttle", "status"];
    let warming = stat(&p, "s1", &cols);
    let weight: u32 = warming.split('|').next().and_then(|w| w.parse().ok()).expect("weight");
    assert!(weight < 20 && !warming.contains("||"), "it warms up: {warming}");
    cli(&p, "disable server b/s1");
    assert!(cli(&p, "wait 5s srv-removable b/s1").contains("Done"), "removable");
    assert!(cli(&p, "del server b/s1").contains("Server deleted"), "deleted");
    assert!(cli(&p, &format!("add server b/s1 {srv} weight 100")).contains("New server registered"), "added");
    assert_eq!(stat(&p, "s1", &cols), "100||MAINT");
    cli(&p, "enable server b/s1");
    assert_eq!(stat(&p, "s1", &cols), "100||no check");
}

/// S2: early in its warm-up a server takes one connection at a time of its `maxconn 10`,
/// the others waiting for it, whatever its `minconn`; before the warm-up it takes them all.
#[test]
fn a_warming_server_takes_a_share_of_its_maxconn() {
    // The idle second server has a `minconn` of its own: the backend then keeps them for all.
    let other = "minconn 1 maxconn 2 disabled";
    for (tag, limits) in [("max", "maxconn 10"), ("minmax", "maxconn 10 minconn 10"), ("min", "maxconn 10 minconn 2")] {
        let (srv, peak) = server(OK, Duration::from_millis(150));
        let p = start(tag, &format!("  fullconn 8\n  server s1 {srv} slowstart 100s {limits}\n  server s2 {srv} {other}\n"));
        let burst = |n: usize| {
            peak.store(0, Ordering::SeqCst);
            let all: Vec<_> = (0..n).map(|_| { let a = p.addr; std::thread::spawn(move || get(a, "1.1")) }).collect();
            for t in all {
                assert_eq!(t.join().expect("client"), "HTTP/1.1 200 OK", "{tag}");
            }
            peak.load(Ordering::SeqCst)
        };
        let before = burst(8);
        assert!((5..=10).contains(&before), "{tag}: {before} at a time without a warm-up");
        bounce(&p, "s1");
        assert_eq!(burst(4), 1, "{tag}: at a time in the warm-up");
    }
}

/// O1: a `103` cannot be sent to an HTTP/1.0 client: a 502, and an error of the server that
/// `observe layer7` sees. An HTTP/1.1 client gets it, and the server stays up.
#[test]
fn an_interim_answer_to_http_1_0_is_an_observed_error() {
    let (srv, _) = server("HTTP/1.1 103 Early Hints\r\nLink: x\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", Duration::ZERO);
    let p = start("observe", &format!("  server s1 {srv} check inter 60s observe layer7 error-limit 1 on-error mark-down\n"));
    assert_eq!(get(p.addr, "1.1"), "HTTP/1.1 103 Early Hints");
    // `UP 0/3` until its first check is over.
    let up = stat(&p, "s1", &["status", "hanafail"]);
    assert!(up.starts_with("UP") && up.ends_with("|0"), "{up}");
    assert_eq!(get(p.addr, "1.0"), "HTTP/1.1 502 Bad Gateway");
    let end = Instant::now() + Duration::from_secs(3);
    while stat(&p, "s1", &["status", "hanafail"]) != "DOWN|1" {
        assert!(Instant::now() < end, "{}", stat(&p, "s1", &["status", "hanafail"]));
        std::thread::sleep(Duration::from_millis(10));
    }
}
