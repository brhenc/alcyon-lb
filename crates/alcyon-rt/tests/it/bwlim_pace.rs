// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! The pace of `filter bwlim-out` (T701): a limited download does not start with a burst of
//! the whole limit, and `min-size` sets the smallest piece forwarded. Measured on `HAProxy`
//! 3.6-dev1 (`T701_ORACLE=`, 2026-12-24).

use crate::common;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};
use tempfile::NamedTempFile;

const BODY: usize = 400_000;

fn bin() -> String {
    std::env::var("T701_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

/// A server answering each request with [`BODY`] bytes at once.
fn server() -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").expect("server");
    let addr = l.local_addr().expect("addr");
    std::thread::spawn(move || {
        for mut s in l.incoming().flatten() {
            std::thread::spawn(move || {
                let mut buf = [0u8; 4096];
                let _ = s.read(&mut buf);
                let _ = s.write_all(format!("HTTP/1.1 200 OK\r\nContent-Length: {BODY}\r\nConnection: close\r\n\r\n").as_bytes());
                let _ = s.write_all(&vec![b'x'; BODY]);
            });
        }
    });
    addr
}

fn start(filter: &str) -> (Child, SocketAddr) {
    start_with(filter, "http-response set-bandwidth-limit lim", "", server())
}

/// [`start`] with the frontend's rules, what follows its `bind` address, and the server.
fn start_with(filter: &str, rules: &str, bind: &str, be: SocketAddr) -> (Child, SocketAddr) {
    start_in(filter, rules, bind, be, "30s")
}

/// [`start_with`] with another `timeout server`.
fn start_in(filter: &str, rules: &str, bind: &str, be: SocketAddr, server_timeout: &str) -> (Child, SocketAddr) {
    let fe = common::reserve_addr();
    let cfg = format!(
        "global\n  nbthread 1\ndefaults\n  mode http\n  timeout connect 5s\n  timeout client 30s\n  timeout server {server_timeout}\n\
         frontend f\n  bind {fe} {bind}\n  {filter}\n  {rules}\n  default_backend b\nbackend b\n  server s {be}\n"
    );
    let mut f = NamedTempFile::new().expect("tmp");
    f.write_all(cfg.as_bytes()).expect("cfg");
    let child = Command::new(bin()).arg("-db").arg("-f").arg(f.path()).stdout(Stdio::null()).stderr(Stdio::null()).spawn().expect("spawn");
    assert!(common::wait_listening(fe), "the proxy does not listen: {filter}");
    (child, fe)
}

/// What arrives within `window` of the request: `(milliseconds, bytes)` per read.
fn arrivals(fe: SocketAddr, window: Duration) -> Vec<(u128, usize)> {
    arrivals_of(fe, b"GET / HTTP/1.1\r\nHost: x\r\n\r\n", window)
}

fn arrivals_of(fe: SocketAddr, request: &[u8], window: Duration) -> Vec<(u128, usize)> {
    let mut s = TcpStream::connect(fe).expect("connect");
    s.set_read_timeout(Some(Duration::from_millis(20))).expect("timeout");
    let t0 = Instant::now();
    s.write_all(request).expect("send");
    let (mut out, mut buf) = (Vec::new(), vec![0u8; 65536]);
    while t0.elapsed() < window {
        if let Ok(n) = s.read(&mut buf) {
            if n == 0 {
                break;
            }
            out.push((t0.elapsed().as_millis(), n));
        }
    }
    out
}

/// 100 kB per 5 s: the first half second carries one buffer, not the 100 kB.
#[test]
fn a_limited_download_does_not_start_with_the_whole_limit() {
    let (mut child, fe) = start("filter bwlim-out lim default-limit 100k default-period 5s");
    let got = arrivals(fe, Duration::from_millis(3000));
    common::stop(&mut child);
    let early: usize = got.iter().filter(|(ms, _)| *ms < 500).map(|(_, n)| n).sum();
    let all: usize = got.iter().map(|(_, n)| n).sum();
    assert!((1..=17_000).contains(&early), "in the first 500 ms: {early} bytes; {got:?}");
    // About 20 kB/s from there on, and never stopped.
    assert!((40_000..=80_000).contains(&all), "in 3 s: {all} bytes; {got:?}");
}

/// `min-size`: after the first buffer, nothing smaller than 5 kB is sent.
#[test]
fn min_size_is_the_smallest_piece_sent() {
    let (mut child, fe) = start("filter bwlim-out lim default-limit 20k default-period 1s min-size 5k");
    let got = arrivals(fe, Duration::from_millis(3500));
    common::stop(&mut child);
    let later: Vec<_> = got.iter().filter(|(ms, _)| *ms > 300).collect();
    assert!(later.len() >= 4, "too few pieces: {got:?}");
    assert!(later.iter().all(|(_, n)| *n >= 5_000), "a piece under min-size: {got:?}");
}

/// The rate is reached in segments worth sending, not in the 100 bytes each millisecond allows
/// (`MSG_MORE` while a limit holds the rest), down and up.
#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "a BSD has no MSG_MORE, so HAProxy dribbles there too")]
fn a_steady_stream_is_no_dribble() {
    let head = "HTTP/1.1 200 OK\r\nContent-Length: 250000\r\n\r\n".to_string();
    let (mut child, fe) = start_with("filter bwlim-out lim default-limit 100k default-period 1s", "http-response set-bandwidth-limit lim", "", server_with(head, vec![b'x'; 250_000]));
    let got = arrivals(fe, Duration::from_millis(2800));
    common::stop(&mut child);
    assert!(bytes(&got) >= 250_000 && got.len() < 100, "down: {} bytes in {} reads", bytes(&got), got.len());

    let l = TcpListener::bind("127.0.0.1:0").expect("server");
    let (mut child, fe) = start_with("filter bwlim-in lim default-limit 100k default-period 1s", "http-request set-bandwidth-limit lim", "", l.local_addr().expect("addr"));
    let mut c = TcpStream::connect(fe).expect("connect");
    c.write_all(&[b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 250000\r\n\r\n".as_slice(), &vec![b'z'; 250_000]].concat()).expect("send");
    let (mut s, _) = l.accept().expect("accept");
    let (mut got, mut reads, mut buf) = (0, 0, vec![0u8; 65536]);
    while got < 250_000 {
        let n = s.read(&mut buf).expect("read");
        assert!(n > 0, "closed after {got}");
        (got, reads) = (got + n, reads + 1);
    }
    drop((c, s));
    common::stop(&mut child);
    assert!(reads < 100, "up: {got} bytes in {reads} reads");
}

fn count(data: &[u8], byte: u8) -> usize {
    data.iter().map(|b| usize::from(*b == byte)).sum()
}

fn bytes(got: &[(u128, usize)]) -> usize {
    got.iter().map(|(_, n)| n).sum()
}

const FILTER_20K: &str = "filter bwlim-out lim default-limit 20k default-period 1s";

/// About 20 kB/s over 2 s: one buffer at once, then the rate.
fn assert_20k(got: &[(u128, usize)], what: &str) {
    assert!((20_000..=60_000).contains(&bytes(got)), "{what}: {} bytes in 2 s; {got:?}", bytes(got));
}

/// `limit 0` and `period 0` are the filter's defaults, not "no limit" (`bwlim_set_limit`), and
/// so is an expression that gives no integer above 0.
#[test]
fn a_zero_in_the_rule_is_the_filters_default() {
    for args in ["limit 0", "period 0", "limit int(0)", "limit int(5),sub(9)", "period req.hdr(nosuch)"] {
        let (mut child, fe) = start_with(FILTER_20K, &format!("http-request set-bandwidth-limit lim {args}"), "", server());
        let got = arrivals(fe, Duration::from_millis(2000));
        common::stop(&mut child);
        assert_20k(&got, args);
    }
}

/// Sample expressions as `limit` and `period`, in the three rule sets.
#[test]
fn a_limit_and_a_period_may_be_expressions() {
    let filter = "filter bwlim-out lim default-limit 100m default-period 1s";
    for rules in ["http-request", "http-response", "tcp-request content"] {
        let (mut child, fe) = start_with(filter, &format!("{rules} set-bandwidth-limit lim limit int(40000) period int(2000)"), "", server());
        let got = arrivals(fe, Duration::from_millis(2000));
        common::stop(&mut child);
        assert_20k(&got, rules);
    }
}

/// Both filters of one direction hold, whichever comes last.
#[test]
fn two_filters_of_one_direction_both_apply() {
    let filters = "filter bwlim-out lim default-limit 20k default-period 1s\n  filter bwlim-out big default-limit 100m default-period 1s";
    for (a, b) in [("lim", "big"), ("big", "lim")] {
        let (mut child, fe) = start_with(filters, &format!("http-request set-bandwidth-limit {a}\n  http-request set-bandwidth-limit {b}"), "", server());
        let got = arrivals(fe, Duration::from_millis(2000));
        common::stop(&mut child);
        assert_20k(&got, b);
    }
}

/// A server that answers with `head` and then `body` bytes, keeping the connection.
fn server_with(head: String, body: Vec<u8>) -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").expect("server");
    let addr = l.local_addr().expect("addr");
    std::thread::spawn(move || {
        for mut s in l.incoming().flatten() {
            let answer = [head.as_bytes(), &body].concat();
            std::thread::spawn(move || {
                let mut buf = [0u8; 4096];
                while s.read(&mut buf).is_ok_and(|n| n > 0) {
                    if s.write_all(&answer).is_err() {
                        break;
                    }
                }
            });
        }
    });
    addr
}

/// The head is not limited: 3 kB of it arrive at once at 1 kB/s (over H1 and h2).
#[test]
fn a_head_larger_than_the_limit_goes_at_once() {
    let head = format!("HTTP/1.1 200 OK\r\nX-Big: {}\r\nContent-Length: 1000\r\n\r\n", "h".repeat(3000));
    let filter = "filter bwlim-out lim default-limit 1000 default-period 1s";
    for (bind, flag) in [("", "--http1.1"), ("proto h2", "--http2-prior-knowledge")] {
        let (mut child, fe) = start_with(filter, "http-response set-bandwidth-limit lim", bind, server_with(head.clone(), vec![b'x'; 1000]));
        let out = Command::new("curl")
            .args(["-s", flag, "-o", "/dev/null", "-m", "10", "-w", "%{http_code} %{size_download} %{time_starttransfer}", &format!("http://{fe}/")])
            .output()
            .expect("curl");
        common::stop(&mut child);
        let text = String::from_utf8_lossy(&out.stdout).into_owned();
        let v: Vec<f64> = text.split(' ').filter_map(|w| w.parse().ok()).collect();
        assert!(v.len() == 3 && v[..2] == [200.0, 1000.0] && v[2] < 0.9, "{flag}: {text}");
    }
}

/// The h2 bridge: the same pace, and all of the body arrives.
#[test]
fn an_h2_download_keeps_the_pace() {
    let head = "HTTP/1.1 200 OK\r\nContent-Length: 60000\r\n\r\n".to_string();
    let (mut child, fe) = start_with(FILTER_20K, "http-response set-bandwidth-limit lim", "proto h2", server_with(head, vec![b'x'; 60_000]));
    let t0 = Instant::now();
    let out = Command::new("curl")
        .args(["-s", "--http2-prior-knowledge", "-o", "/dev/null", "-m", "20", "-w", "%{size_download}", &format!("http://{fe}/")])
        .output()
        .expect("curl");
    let took = t0.elapsed();
    common::stop(&mut child);
    assert_eq!(String::from_utf8_lossy(&out.stdout), "60000");
    assert!((Duration::from_millis(1700)..Duration::from_secs(6)).contains(&took), "{took:?}");
}

/// The limit is the stream's: the next request of the connection has none unless a rule sets it.
#[test]
fn the_next_request_of_a_connection_is_not_limited() {
    let head = "HTTP/1.1 200 OK\r\nContent-Length: 5000\r\n\r\n".to_string();
    let filter = "filter bwlim-out lim default-limit 5000 default-period 1s";
    let (mut child, fe) = start_with(filter, "http-request set-bandwidth-limit lim limit 2500 if { path /slow }", "", server_with(head, vec![b'x'; 5000]));
    let mut s = TcpStream::connect(fe).expect("connect");
    s.set_read_timeout(Some(Duration::from_secs(10))).expect("timeout");
    let mut fetch = |path: &str| {
        let t0 = Instant::now();
        s.write_all(format!("GET {path} HTTP/1.1\r\nHost: x\r\n\r\n").as_bytes()).expect("send");
        let (mut got, mut buf) = (Vec::new(), [0u8; 8192]);
        while count(&got, b'x') < 5000 {
            let n = s.read(&mut buf).expect("read");
            assert!(n > 0, "closed");
            got.extend_from_slice(&buf[..n]);
        }
        t0.elapsed()
    };
    let slow = fetch("/slow");
    let next = fetch("/");
    drop(fetch);
    drop(s);
    common::stop(&mut child);
    assert!(slow > Duration::from_millis(700), "limited: {slow:?}");
    assert!(next < Duration::from_millis(600), "the next request: {next:?}");
}

/// A server that takes a request of `len` bytes and answers when it has it all, telling how many
/// bytes came in its first 2 s.
fn upload_server(len: usize) -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").expect("server");
    let addr = l.local_addr().expect("addr");
    std::thread::spawn(move || {
        for mut s in l.incoming().flatten() {
            let (mut got, mut early, mut buf) = (0, 0, vec![0u8; 65536]);
            let mut t0 = None;
            while got < len {
                let Ok(n) = s.read(&mut buf) else { break };
                if n == 0 {
                    break;
                }
                got += count(&buf[..n], b'z');
                if t0.get_or_insert_with(Instant::now).elapsed() < Duration::from_secs(2) {
                    early = got;
                }
            }
            let body = format!("{got} {early}");
            let _ = s.write_all(format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).as_bytes());
        }
    });
    addr
}

/// `bwlim-in`: an upload over H1 (with a length, and chunked) and over h2 is held to its rate,
/// and arrives whole, although its client's and server's timeouts are shorter than a wait.
#[test]
fn an_upload_is_held_to_its_rate() {
    let filter = "filter bwlim-in lim default-limit 20k default-period 1s min-size 15k\n  timeout client 600ms";
    let body = tempfile::NamedTempFile::new().expect("tmp");
    std::fs::write(body.path(), vec![b'z'; 60_000]).expect("body");
    for (bind, args) in [("", vec!["--http1.1"]), ("", vec!["--http1.1", "-H", "Transfer-Encoding: chunked"]), ("proto h2", vec!["--http2-prior-knowledge"])] {
        let (mut child, fe) = start_with(filter, "http-request set-bandwidth-limit lim", bind, upload_server(60_000));
        let t0 = Instant::now();
        let out = Command::new("curl")
            .args(["-s", "-m", "20", "-H", "Expect:", "--data-binary", &format!("@{}", body.path().display())])
            .args(&args)
            .arg(format!("http://{fe}/"))
            .output()
            .expect("curl");
        let took = t0.elapsed();
        common::stop(&mut child);
        let text = String::from_utf8_lossy(&out.stdout).into_owned();
        let v: Vec<usize> = text.split(' ').filter_map(|w| w.parse().ok()).collect();
        assert!(v.len() == 2 && v[0] == 60_000 && v[1] < 60_000, "{args:?}: {text:?} in {took:?}");
        assert!((Duration::from_millis(1700)..Duration::from_secs(8)).contains(&took), "{args:?}: {took:?}");
    }
}

/// A chunked download: payload alone is limited, and the trailer goes with the end of the data.
#[test]
fn a_chunked_download_arrives_whole() {
    let mut body = Vec::new();
    for _ in 0..40 {
        body.extend_from_slice(b"3e8\r\n");
        body.extend_from_slice(&[b'x'; 1000]);
        body.extend_from_slice(b"\r\n");
    }
    body.extend_from_slice(b"0\r\nt-end: yes\r\n\r\n");
    let head = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".to_string();
    let (mut child, fe) = start_with(FILTER_20K, "http-response set-bandwidth-limit lim", "", server_with(head, body));
    let mut s = TcpStream::connect(fe).expect("connect");
    s.set_read_timeout(Some(Duration::from_secs(10))).expect("timeout");
    let t0 = Instant::now();
    s.write_all(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n").expect("send");
    let (mut got, mut buf) = (Vec::new(), vec![0u8; 65536]);
    while !got.ends_with(b"0\r\nt-end: yes\r\n\r\n") {
        let n = s.read(&mut buf).expect("read");
        assert!(n > 0, "closed after {}", got.len());
        got.extend_from_slice(&buf[..n]);
    }
    let took = t0.elapsed();
    drop(s);
    common::stop(&mut child);
    assert_eq!(count(&got, b'x'), 40_000);
    assert!((Duration::from_millis(900)..Duration::from_secs(5)).contains(&took), "{took:?}");
}

/// Bytes a limit holds are not the client's silence, nor the server's while it owes nothing: a
/// `timeout client` and `timeout server` shorter than the waits end no transfer.
#[test]
fn a_wait_is_no_timeout() {
    let lim = "lim default-limit 10k default-period 1s min-size 10k\n  timeout client";
    let head = "HTTP/1.1 200 OK\r\nContent-Length: 40000\r\n\r\n".to_string();
    let post = [b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 40000\r\n\r\n".as_slice(), &vec![b'z'; 40_000]].concat();
    let set = "http-request set-bandwidth-limit lim";
    std::thread::scope(|t| {
        for server_ms in ["30s", "500ms"] {
            let (head, post) = (&head, &post);
            t.spawn(move || {
                let be = server_with(head.clone(), vec![b'x'; 40_000]);
                let (mut child, fe) = start_in(&format!("filter bwlim-out {lim} 500ms"), set, "", be, server_ms);
                let got = arrivals(fe, Duration::from_millis(6500));
                common::stop(&mut child);
                assert!(bytes(&got) >= 40_000, "down, server {server_ms}: {got:?}");
            });
            t.spawn(move || {
                let (mut child, fe) = start_in(&format!("filter bwlim-in {lim} 500ms"), set, "", upload_server(40_000), server_ms);
                let mut s = TcpStream::connect(fe).expect("connect");
                s.set_read_timeout(Some(Duration::from_secs(8))).expect("timeout");
                let t0 = Instant::now();
                s.write_all(post).expect("send");
                let mut got = [0u8; 12];
                s.read_exact(&mut got).expect("an answer");
                let took = t0.elapsed();
                drop(s);
                common::stop(&mut child);
                // The server's time runs once the request is all in the proxy.
                let want = if server_ms == "30s" { "HTTP/1.1 200" } else { "HTTP/1.1 504" };
                assert_eq!(String::from_utf8_lossy(&got), want, "up, server {server_ms}");
                assert!(took > Duration::from_secs(2), "{want} after {took:?}");
            });
        }
    });
}

/// The proxy's own replies are past the filters.
#[test]
fn a_reply_of_the_proxy_is_not_limited() {
    let page = tempfile::NamedTempFile::new().expect("tmp");
    std::fs::write(page.path(), vec![b'x'; 9000]).expect("page");
    let rules = format!("http-request set-bandwidth-limit lim limit 1000\n  http-request return status 200 content-type text/plain file {}", page.path().display());
    let (mut child, fe) = start_with(FILTER_20K, &rules, "", server());
    let got = arrivals_of(fe, b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n", Duration::from_millis(1000));
    common::stop(&mut child);
    assert!(bytes(&got) > 9000, "{got:?}");
}

/// `limit` and `period` that are neither a value nor a known fetch are refused at load.
#[test]
fn an_unknown_fetch_is_refused() {
    for args in ["limit abc", "period abc"] {
        let mut f = NamedTempFile::new().expect("tmp");
        write!(f, "defaults\n  mode http\n  timeout connect 5s\n  timeout client 5s\n  timeout server 5s\nfrontend f\n  bind 127.0.0.1:1\n  {FILTER_20K}\n  http-response set-bandwidth-limit lim {args}\n").expect("cfg");
        let out = Command::new(bin()).arg("-c").arg("-f").arg(f.path()).output().expect("run");
        assert!(!out.status.success(), "{args} loads");
    }
}

/// HTTP/3: a head larger than the limit goes at once, and the body at the filter's pace.
/// (`T701_ORACLE` for this one is a build with QUIC.)
#[test]
fn an_h3_download_keeps_the_pace() {
    let quic = common::reserve_addr();
    let crt = format!("{}/../../examples/certs/localhost.pem", env!("CARGO_MANIFEST_DIR"));
    let head = format!("HTTP/1.1 200 OK\r\nX-Big: {}\r\nContent-Length: 6000\r\n\r\n", "h".repeat(3000));
    let bind = format!("\n  bind quic4@{quic} ssl crt {crt} alpn h3");
    let (mut child, _) = start_with("filter bwlim-out lim default-limit 2000 default-period 1s", "http-response set-bandwidth-limit lim", &bind, server_with(head, vec![b'x'; 6000]));
    let out = Command::new("curl")
        .args(["-s", "--http3-only", "-k", "-m", "10", "-o", "/dev/null", "-w", "%{http_code} %{size_download} %{time_starttransfer} %{time_total}", "--resolve"])
        .arg(format!("localhost:{}:127.0.0.1", quic.port()))
        .arg(format!("https://localhost:{}/", quic.port()))
        .output()
        .expect("curl");
    common::stop(&mut child);
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    let v: Vec<f64> = text.split(' ').filter_map(|w| w.parse().ok()).collect();
    assert!(v.len() == 4 && v[..2] == [200.0, 6000.0] && v[2] < 0.9 && (1.5..6.0).contains(&v[3]), "{text}");
}
