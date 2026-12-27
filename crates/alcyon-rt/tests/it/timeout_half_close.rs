// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! `timeout client` and `timeout server` on a connected tunnel end ONE side (T745).
//!
//! A side that was silent for its timeout is taken as done sending: the other side gets a FIN,
//! what it still sends is delivered, and the connection ends when that side's own timer does.
//! Every side's timer counts from the last byte that went through it, whatever closed since:
//! `client-fin` and `server-fin` too, which only change the length of the wait.
//!
//! All rows were measured on HAProxy 3.6-dev1; `T281_ORACLE=/path/to/haproxy` runs them there.

use crate::common;
use std::fmt::Write as _;
use std::io::{Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

/// What a script step does, and to which end.
#[derive(Clone, Copy)]
enum Do {
    /// The client sends these bytes.
    Cli(&'static str),
    /// The server sends these bytes.
    Srv(&'static str),
    /// The client sends its FIN.
    CliFin,
    /// The server sends its FIN.
    SrvFin,
}
use Do::{Cli, CliFin, Srv, SrvFin};

struct Row {
    name: &'static str,
    timeouts: &'static str,
    /// Steps, each at its time in milliseconds.
    script: &'static [(u64, Do)],
    /// What the client and the server read, each with its time: `x@500 EOF@1500`.
    client: &'static str,
    server: &'static str,
    /// `%ts`, or empty where both sides end at once and either may be named.
    ts: &'static str,
}

const fn row(name: &'static str, timeouts: &'static str, script: &'static [(u64, Do)], client: &'static str, server: &'static str, ts: &'static str) -> Row {
    Row { name, timeouts, script, client, server, ts }
}

/// The rows that hold for `mode tcp` and for an upgraded HTTP/1 connection.
const BOTH: &[Row] = &[
    row("server first", "client 4s|server 1s", &[], "EOF@1000", "EOF@4000", "sD"),
    row("client first", "client 1s|server 4s", &[], "EOF@4000", "EOF@1000", "cD"),
    row("equal", "client 2s|server 2s", &[], "EOF@2000", "EOF@2000", ""),
    row("server over, its data is not read", "client 5s|server 1s", &[(2000, Srv("late"))], "EOF@1000", "EOF@5000", "sD"),
    row("server over, client data goes on", "client 5s|server 1s", &[(2000, Cli("late"))], "EOF@1000", "late@2000 EOF@7000", "sD"),
    row("client over, server data goes on", "client 1s|server 5s", &[(2000, Srv("late"))], "late@2000 EOF@7000", "EOF@1000", "cD"),
    row("client over, its data is not read", "client 1s|server 5s", &[(2000, Cli("late"))], "EOF@5000", "EOF@1000", "cD"),
    row("tunnel ends both", "client 5s|server 5s|tunnel 2s", &[], "EOF@2000", "EOF@2000", ""),
    row("tunnel after a server FIN", "client 1s|server 1s|tunnel 3s", &[(1000, SrvFin)], "EOF@1000", "EOF@3000", "cD"),
    row("tunnel after a client FIN", "client 1s|server 1s|tunnel 3s", &[(1000, CliFin)], "EOF@3000", "EOF@1000", "sD"),
    row("a FIN is not activity, client", "client 3s|server 5s", &[(2000, SrvFin)], "EOF@2000", "EOF@3000", "cD"),
    row("a FIN is not activity, server", "client 5s|server 3s", &[(2000, CliFin)], "EOF@3000", "EOF@2000", "sD"),
];

/// `mode tcp` alone: the `-fin` timeouts, and data in both halves.
const TCP: &[Row] = &[
    row("client data for as long as it comes", "client 3s|server 1s", &[(500, Cli("a")), (2000, Cli("b")), (4000, Cli("c"))], "EOF@1500", "a@500 b@2000 c@4000 EOF@7000", "sD"),
    row("server data for as long as it comes", "client 1s|server 3s", &[(500, Srv("a")), (2000, Srv("b")), (4000, Srv("c"))], "a@500 b@2000 c@4000 EOF@7000", "EOF@1500", "cD"),
    row("client-fin already over", "client 4s|server 1s|client-fin 1s", &[], "EOF@1000", "EOF@1000", "sD"),
    row("server-fin already over", "client 1s|server 4s|server-fin 1s", &[], "EOF@1000", "EOF@1000", "cD"),
    row("server-fin of the side that is over", "client 4s|server 1s|server-fin 1s", &[], "EOF@1000", "EOF@4000", "sD"),
    row("client-fin of the side that is over", "client 1s|server 4s|client-fin 1s", &[], "EOF@4000", "EOF@1000", "cD"),
    row("client-fin after more data", "client 10s|server 1s|client-fin 3s", &[(2000, Cli("x"))], "EOF@1000", "x@2000 EOF@5000", "sD"),
    row("server FIN, client-fin over", "client 10s|server 10s|client-fin 1s", &[(2000, SrvFin)], "EOF@2000", "EOF@2000", "cD"),
    row("client FIN, server-fin over", "client 10s|server 10s|server-fin 1s", &[(2000, CliFin)], "EOF@2000", "EOF@2000", "sD"),
    row("client-fin from the last byte", "client 10s|server 10s|client-fin 3s", &[(1000, Cli("x")), (2000, SrvFin)], "EOF@2000", "x@1000 EOF@4000", "cD"),
    row("server FIN after the client is over", "client 1s|server 4s", &[(2000, SrvFin)], "EOF@2000", "EOF@1000", "cD"),
    row("client FIN after the server is over", "client 4s|server 1s", &[(2000, CliFin)], "EOF@1000", "EOF@2000", "sD"),
    row("tunnel, then client-fin", "client 1s|server 1s|tunnel 3s|client-fin 2s", &[(1000, SrvFin)], "EOF@1000", "EOF@2000", "cD"),
    row("tunnel from the last byte", "client 1s|server 1s|tunnel 2s", &[(1000, SrvFin), (1500, Cli("x"))], "EOF@1000", "x@1500 EOF@3500", "cD"),
    row("client-fin alone", "server 6s|client-fin 1s", &[(1500, SrvFin)], "EOF@1500", "EOF@1500", "cD"),
    row("server-fin alone", "client 6s|server-fin 1s", &[(1500, CliFin)], "EOF@1500", "EOF@1500", "sD"),
];

/// Everything `s` reads until its end, each with its time since `t0`.
fn reads(mut s: TcpStream, t0: Instant) -> Vec<(String, u64)> {
    s.set_read_timeout(Some(Duration::from_secs(12))).expect("set a timeout");
    let (mut out, mut b) = (Vec::new(), [0u8; 256]);
    loop {
        let r = s.read(&mut b);
        let at = u64::try_from(t0.elapsed().as_millis()).expect("a short time");
        match r {
            Ok(0) => {
                out.push(("EOF".to_owned(), at));
                return out;
            }
            Ok(n) => out.push((String::from_utf8_lossy(&b[..n]).into_owned(), at)),
            Err(e) => {
                out.push((format!("{:?}", e.kind()), at));
                return out;
            }
        }
    }
}

/// Reads up to the end of a head.
fn head(s: &mut TcpStream) {
    s.set_read_timeout(Some(Duration::from_secs(5))).expect("set a timeout");
    let (mut got, mut b) = (Vec::new(), [0u8; 1]);
    while !got.ends_with(b"\r\n\r\n") {
        assert_eq!(s.read(&mut b).expect("a head"), 1, "closed in {:?}", String::from_utf8_lossy(&got));
        got.push(b[0]);
    }
}

/// Whether `got` is what `want` says, each time within 450 ms.
fn same(want: &str, got: &[(String, u64)]) -> bool {
    let want: Vec<(&str, u64)> = want.split(' ').map(|w| w.split_once('@').map(|(d, t)| (d, t.parse().expect("a time"))).expect("what@when")).collect();
    want.len() == got.len() && want.iter().zip(got).all(|(w, g)| w.0 == g.0 && w.1.abs_diff(g.1) <= 450)
}

/// An end that takes nothing holds the other's data: its own timer ends both, `ms` after the
/// buffers between them are full. The shorter one of the end that cannot send neither ends it nor starts
/// that wait again. (Alcyon tries one more write when the shorter one is over, and the socket
/// may take some bytes it had not announced room for: then the wait counts from there.)
fn blocked(timeouts: &str, client_sends: bool, ms: u64) {
    let (fe, back) = (common::reserve_addr(), TcpListener::bind("127.0.0.1:0").expect("a server"));
    let cfg = format!(
        "global\n nbthread 1\ndefaults\n mode tcp\n timeout connect 3s\n{}listen f\n bind {fe}\n server s {}\n",
        timeouts.split('|').fold(String::new(), |t, l| t + " timeout " + l + "\n"),
        back.local_addr().expect("an address")
    );
    let dir = tempfile::tempdir().expect("a directory");
    let path = dir.path().join("c.cfg");
    std::fs::write(&path, &cfg).expect("write the configuration");
    let bin = std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_owned());
    let mut p = Command::new(bin).arg("-db").arg("-f").arg(&path).stdout(Stdio::null()).stderr(Stdio::null()).spawn().expect("start the proxy");
    let up = common::wait_config(&cfg);
    let ended = up.then(|| {
        let c = TcpStream::connect(fe).expect("connect to the proxy");
        let (s, _) = back.accept().expect("the server's connection");
        let (mut from, _silent) = if client_sends { (c, s) } else { (s, c) };
        from.set_write_timeout(Some(Duration::from_secs(8))).expect("set a timeout");
        // The buffers on the way are full within milliseconds. (A write that waits for room
        // returns what it wrote before the reset: only the next one tells the end.)
        let (block, t0) = ([b'x'; 65536], Instant::now());
        loop {
            if let Err(e) = from.write(&block) {
                return (e.kind(), u64::try_from(t0.elapsed().as_millis()).expect("a short time"));
            }
        }
    });
    common::stop(&mut p);
    let (kind, at) = ended.expect("the proxy started");
    assert!(
        !matches!(kind, std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) && (ms - 100..ms + 1600).contains(&at),
        "{timeouts}, client sends: {client_sends}: {kind:?} after {at} ms, not {ms}"
    );
}

fn run_row(r: &Row, fe: SocketAddr, back: &TcpListener, http: bool) -> Result<(), String> {
    let mut c = TcpStream::connect(fe).expect("connect to the proxy");
    if http {
        c.write_all(b"GET / HTTP/1.1\r\nHost: x\r\nConnection: Upgrade\r\nUpgrade: foo\r\n\r\n").expect("send the request");
    }
    // The proxy that never connects gives an error here, not a test that never ends.
    let gone = AtomicBool::new(false);
    let mut s = thread::scope(|sc| {
        let s = sc.spawn(|| common::accept_until_released(back, &gone));
        let until = Instant::now() + Duration::from_secs(10);
        while !s.is_finished() && Instant::now() < until {
            thread::sleep(Duration::from_millis(5));
        }
        gone.store(true, Ordering::SeqCst);
        s.join().expect("accept")
    })
    .ok_or_else(|| format!("{} (http: {http}): the server saw no connection", r.name))?;
    if http {
        head(&mut s);
        s.write_all(b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: foo\r\n\r\n").expect("send the answer");
        head(&mut c);
    }
    let t0 = Instant::now();
    let (c2, s2) = (c.try_clone().expect("clone"), s.try_clone().expect("clone"));
    let (rc, rs) = (thread::spawn(move || reads(c2, t0)), thread::spawn(move || reads(s2, t0)));
    for &(at, what) in r.script {
        thread::sleep((t0 + Duration::from_millis(at)).saturating_duration_since(Instant::now()));
        // An end the proxy closed already may refuse it: what was read tells.
        let _ = match what {
            Cli(b) => c.write_all(b.as_bytes()),
            Srv(b) => s.write_all(b.as_bytes()),
            CliFin => c.shutdown(Shutdown::Write),
            SrvFin => s.shutdown(Shutdown::Write),
        };
    }
    let (gc, gs) = (rc.join().expect("the client"), rs.join().expect("the server"));
    if same(r.client, &gc) && same(r.server, &gs) {
        return Ok(());
    }
    Err(format!("{} (http: {http}): client {gc:?}, not {}; server {gs:?}, not {}", r.name, r.client, r.server))
}

/// Runs `rows` through one proxy, all at once.
fn run(rows: &[&Row], http: bool) {
    let log = UdpSocket::bind("127.0.0.1:0").expect("a log socket");
    log.set_read_timeout(Some(Duration::from_secs(3))).expect("set a timeout");
    let mut cfg = format!(
        "global\n log {} local0\n nbthread 1\ndefaults\n mode {}\n timeout connect 3s\n log global\n log-format \"row=%f %ts\"\n",
        log.local_addr().expect("an address"),
        if http { "http" } else { "tcp" }
    );
    let ends: Vec<(SocketAddr, TcpListener)> = rows
        .iter()
        .enumerate()
        .map(|(i, r)| {
            let (fe, back) = (common::reserve_addr(), TcpListener::bind("127.0.0.1:0").expect("a server"));
            let t = r.timeouts.split('|').fold(String::new(), |t, l| t + " timeout " + l + "\n");
            write!(cfg, "listen f{i}\n bind {fe}\n{t} server s {}\n", back.local_addr().expect("an address")).expect("write");
            (fe, back)
        })
        .collect();
    let dir = tempfile::tempdir().expect("a directory");
    let path = dir.path().join("c.cfg");
    std::fs::write(&path, &cfg).expect("write the configuration");
    let bin = std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_owned());
    let mut p = Command::new(bin).arg("-db").arg("-f").arg(&path).stdout(Stdio::null()).stderr(Stdio::null()).spawn().expect("start the proxy");
    let up = common::wait_config(&cfg);
    let mut bad: Vec<String> = Vec::new();
    if up {
        thread::scope(|sc| {
            let runs: Vec<_> = rows.iter().zip(&ends).map(|(r, (fe, back))| sc.spawn(move || run_row(r, *fe, back, http))).collect();
            bad.extend(runs.into_iter().filter_map(|t| t.join().expect("a row").err()));
        });
        let mut ts = vec![String::new(); rows.len()];
        let mut b = [0u8; 2048];
        while ts.iter().any(|t| t.len() < 2 || !t.ends_with('D')) {
            let Ok(n) = log.recv(&mut b) else { break };
            let line = String::from_utf8_lossy(&b[..n]).into_owned();
            let Some((i, t)) = line.split_once("row=f").and_then(|(_, l)| l.trim().split_once(' ')) else { continue };
            ts[i.parse::<usize>().expect("a row number")] = t.chars().take(2).collect();
        }
        for (r, t) in rows.iter().zip(&ts) {
            if !(t == r.ts || r.ts.is_empty() && t.ends_with('D')) {
                bad.push(format!("{} (http: {http}): logged {t:?}, not {:?}", r.name, r.ts));
            }
        }
    }
    common::stop(&mut p);
    assert!(up, "the proxy did not start:\n{cfg}");
    assert!(bad.is_empty(), "{} wrong:\n{}", bad.len(), bad.join("\n"));
}

#[test]
fn a_silent_side_of_a_tcp_connection_ends_alone() {
    run(&BOTH.iter().chain(TCP).collect::<Vec<_>>(), false);
}

#[test]
fn a_silent_side_of_an_http_tunnel_ends_alone() {
    run(&BOTH.iter().collect::<Vec<_>>(), true);
}

#[test]
fn a_server_that_reads_nothing_ends_at_its_own_timeout() {
    blocked("client 1s|server 3s", true, 3000);
}

#[test]
fn a_client_that_reads_nothing_ends_at_its_own_timeout() {
    blocked("client 3s|server 1s", false, 3000);
}
