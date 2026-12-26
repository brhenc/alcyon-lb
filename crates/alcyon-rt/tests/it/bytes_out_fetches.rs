// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
//! `req.bytes_out` and `res.bytes_out` (HAProxy `smp_fetch_bytes`, `src/sample.c`), read from
//! a custom `log-format`: `"%U %[req.bytes_in] %[req.bytes_out] %B %[res.bytes_in]
//! %[res.bytes_out]"`.
//!
//! `req.bytes_out` counts the request bytes sent to the server as the HTX message rewritten
//! by the `http-request` rules (a header added counts its name and value bytes, a deleted
//! one gives them back), and is `0` for a request the proxy answered itself (`http-request
//! return` / `redirect`). `res.bytes_out` counts the response bytes sent to the client the
//! same way (rewrites included); a reply the proxy made in place of the server's
//! (`http-request return`, `http-request redirect`, `http-response deny`) counts once its
//! HTX size -- 3.5.0 reverted the double counting of haproxy-generated responses
//! (`http_ana: Increment scf bytes_out value if an haproxy error is sent`) -- and `0` before anything was flushed to the client,
//! which is what an `http-after-response` rule sees. In `mode tcp` the two fetches count
//! the relayed bytes to the server and from it.
//!
//! One proxy per row, all rows driven in parallel (`Connection: close`, one log line each).
//! Every expected value was measured on the HAProxy 3.6-dev1 oracle; run with
//! `T281_ORACLE=/var/tmp/ibex-oracles/dev36-1/haproxy` to re-verify. The oracle is the
//! judge: a row it does not pass is a wrong row, not a pass.

use crate::common;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};
use tempfile::NamedTempFile;

/// What the row sends, and whether the response's headers must be read.
#[derive(Clone, Copy, PartialEq)]
enum Kind {
    Get,
    Post,
    Chunked,
    Tcp,
    /// A `get`, keeping the reply so its `x-qo` / `x-ro` headers can be checked (row 11).
    After,
}

struct Row {
    name: &'static str,
    mode: &'static str,
    extra: &'static str,
    kind: Kind,
    /// The six log fields: `%U`, `req.bytes_in`, `req.bytes_out`, `%B`, `res.bytes_in`,
    /// `res.bytes_out`.
    want: (i64, i64, i64, i64, i64, i64),
}

/// The rows measured on the oracle (3.6-dev1), `log-format "%U %[req.bytes_in]
/// %[req.bytes_out] %B %[res.bytes_in] %[res.bytes_out]"`.
const ROWS: &[Row] = &[
    // A plain relay sends the message the proxy parsed: both hops count the same HTX.
    Row { name: "h1 relay get", mode: "http", extra: "", kind: Kind::Get, want: (41, 41, 41, 51, 51, 51) },
    // `x-req: 1234567890` adds `5 + 10` to what the server gets.
    Row { name: "req set-header", mode: "http", extra: "http-request set-header x-req 1234567890", kind: Kind::Get, want: (41, 41, 56, 51, 51, 51) },
    // `x-res: 1234567890` adds `5 + 10` to what the client gets.
    Row { name: "res set-header", mode: "http", extra: "http-response set-header x-res 1234567890", kind: Kind::Get, want: (41, 41, 41, 51, 51, 66) },
    // Deleting `host: h` gives back `4 + 1`; `y: abc` adds `1 + 3`.
    Row { name: "req del-header / res set-header", mode: "http", extra: "http-request del-header host\n  http-response set-header y abc", kind: Kind::Get, want: (41, 41, 36, 51, 51, 55) },
    Row { name: "req set-header on post", mode: "http", extra: "http-request set-header x-p 1", kind: Kind::Post, want: (60, 60, 64, 51, 51, 51) },
    // The chunked framing is decoded: it counts neither in nor out.
    Row { name: "res set-header on chunked", mode: "http", extra: "http-response set-header x-c 1", kind: Kind::Chunked, want: (41, 41, 41, 64, 64, 68) },
    // Answered in place: nothing went to a server, the reply to the client once its size.
    Row { name: "http-request return", mode: "http", extra: "http-request return status 200 content-type text/plain string ok", kind: Kind::Get, want: (41, 41, 0, 0, 0, 73) },
    // The server's reply is counted in; the proxy's own 403 goes out once its size.
    Row { name: "http-response deny", mode: "http", extra: "http-response deny status 403", kind: Kind::Get, want: (41, 41, 41, 51, 51, 56) },
    Row { name: "http-request redirect", mode: "http", extra: "http-request redirect location /go", kind: Kind::Get, want: (41, 41, 0, 0, 0, 84) },
    // `mode tcp`: relayed bytes, to the server and back.
    Row { name: "tcp relay", mode: "tcp", extra: "", kind: Kind::Tcp, want: (6, 6, 6, 7, 7, 7) },
    // Before the flush an `http-after-response` rule sees nothing sent yet (both `0`); the
    // two headers it adds are in the bytes the client gets (`51 + 2 * 5`).
    Row { name: "http-after-response", mode: "http", extra: "http-after-response set-header x-qo \"%[req.bytes_out]\"\n  http-after-response set-header x-ro \"%[res.bytes_out]\"", kind: Kind::After, want: (41, 41, 41, 51, 51, 61) },
];

struct Proxy {
    child: Child,
    _cfg: NamedTempFile,
    fe: SocketAddr,
    logs: mpsc::Receiver<String>,
}

impl Proxy {
    fn start(row: &Row, be: SocketAddr) -> Self {
        let fe = common::reserve_addr();
        let mut cfg = NamedTempFile::new().expect("tmp");
        let _ = write!(
            cfg,
            "global
  log stdout format raw local0
defaults
  mode {mode}
  log global
  timeout connect 1s
  timeout client 2s
  timeout server 2s
frontend f
  bind {fe}
  log-format \"%U %[req.bytes_in] %[req.bytes_out] %B %[res.bytes_in] %[res.bytes_out]\"
  {extra}
  default_backend be
backend be
  server s1 {be}
",
            mode = row.mode,
            fe = fe,
            extra = row.extra,
            be = be,
        );

        let bin = std::env::var("T281_ORACLE")
            .unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string());
        let cfg_path = cfg.path().to_path_buf();
        let mut child = Command::new(&bin)
            .arg("-f")
            .arg(cfg.path())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn proxy");

        let (tx, rx) = mpsc::channel();
        let out = child.stdout.take().expect("stdout piped");
        thread::spawn(move || {
            for line in BufReader::new(out).lines() {
                match line {
                    Ok(l) => {
                        if tx.send(l).is_err() {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
        });

        let p = Proxy { child, _cfg: cfg, fe, logs: rx };
        if !common::wait_listening(p.fe) {
            // Config rejected at load: show the checker's verdict and the config.
            let check = Command::new(&bin).arg("-c").arg("-f").arg(&cfg_path).output();
            panic!(
                "never listened; `{bin} -c` says:\n{}\nconfig:\n{}",
                check
                    .map(|o| String::from_utf8_lossy(&o.stderr).into_owned())
                    .unwrap_or_default(),
                std::fs::read_to_string(&cfg_path).unwrap_or_default()
            );
        }
        p
    }

    /// The six counts of the one stream this row drove: the log line whose last six fields
    /// are all numbers and whose `%U` is not zero. The listen check's connection closes
    /// before a request and logs a null line; the oracle prints its un-parsed byte counts as
    /// dashes (so it is not six numbers), Alcyon's as zeros, and only the row's own request
    /// logs a non-zero `%U`.
    fn counts(&self, name: &str) -> (i64, i64, i64, i64, i64, i64) {
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut recent = Vec::new();
        while Instant::now() < deadline {
            while let Ok(l) = self.logs.try_recv() {
                recent.push(l.clone());
                let toks: Vec<&str> = l.split_whitespace().collect();
                if toks.len() >= 6 {
                    let tail: &[&str] = &toks[toks.len() - 6..];
                    if tail.iter().all(|t| t.parse::<i64>().is_ok()) {
                        let v0: i64 = tail[0].parse().unwrap();
                        if v0 != 0 {
                            let mut v = [0i64; 6];
                            for (i, t) in tail.iter().enumerate() {
                                v[i] = t.parse().unwrap();
                            }
                            return (v[0], v[1], v[2], v[3], v[4], v[5]);
                        }
                    }
                }
            }
            thread::sleep(Duration::from_millis(25));
        }
        panic!(
            "no log line for {name}; recent: {:?}",
            recent.iter().take(20).collect::<Vec<_>>()
        );
    }
}

impl Drop for Proxy {
    fn drop(&mut self) {
        common::stop(&mut self.child);
    }
}

/// One connection per request; the client closes after the response.
fn get(fe: SocketAddr) {
    client(fe, |s| {
        let req = "GET /get HTTP/1.1\r\nHost: h\r\nConnection: close\r\n\r\n";
        s.write_all(req.as_bytes()).unwrap();
        drain(s)
    });
}

fn post(fe: SocketAddr) {
    client(fe, |s| {
        let req = "POST /p HTTP/1.1\r\nHost: h\r\nContent-Length: 5\r\nConnection: close\r\n\r\nworld";
        s.write_all(req.as_bytes()).unwrap();
        drain(s)
    });
}

/// Row 11: a `get`, keeping the reply so its `x-qo` / `x-ro` headers can be checked.
fn after(fe: SocketAddr) -> (String, String) {
    client(fe, |s| {
        let req = "GET /get HTTP/1.1\r\nHost: h\r\nConnection: close\r\n\r\n";
        s.write_all(req.as_bytes()).unwrap();
        let mut all = Vec::new();
        let mut buf = [0u8; 4096];
        loop {
            match s.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => all.extend_from_slice(&buf[..n]),
            }
        }
        let text = String::from_utf8_lossy(&all).into_owned();
        let hdr = |name: &str| {
            for l in text.lines() {
                if let Some(v) = l.strip_prefix(name).map(str::trim) {
                    return v.to_string();
                }
            }
            String::new()
        };
        (hdr("x-qo:"), hdr("x-ro:"))
    })
}

fn tcp_row(fe: SocketAddr) {
    let mut s = TcpStream::connect(fe).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(8))).unwrap();
    s.set_write_timeout(Some(Duration::from_secs(8))).unwrap();
    s.write_all(b"hello!").unwrap();
    // The client half-closes; the server's answer comes back on the same socket.
    let _ = s.shutdown(std::net::Shutdown::Write);
    let mut all = Vec::new();
    let mut buf = [0u8; 1024];
    loop {
        match s.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => all.extend_from_slice(&buf[..n]),
        }
    }
    assert_eq!(all, b"world!!", "tcp row: the client's bytes");
}

fn client<T>(fe: SocketAddr, f: impl FnOnce(&mut TcpStream) -> T) -> T {
    let mut s = TcpStream::connect(fe).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(8))).unwrap();
    s.set_write_timeout(Some(Duration::from_secs(8))).unwrap();
    f(&mut s)
}

fn drain(s: &mut TcpStream) {
    let mut buf = [0u8; 65536];
    loop {
        match s.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(_) => {}
        }
    }
}

// --- The backend: one request per connection, closes after the reply. The row's
// `chunked` flag makes it answer `GET /get` with a chunked body of five bytes; `mode
// tcp` reads the client's six bytes, answers seven, closes. ---

fn backend(be: SocketAddr, mode: &str, chunked: bool) -> (thread::JoinHandle<()>, TcpListener) {
    let listener = TcpListener::bind(be).unwrap();
    let is_tcp = mode == "tcp";
    let keep = listener.try_clone().unwrap();
    let h = thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut s) = stream else { continue };
            let _ = thread::spawn(move || {
                if is_tcp {
                    let mut got = 0usize;
                    let mut one = [0u8; 1];
                    let mut r = BufReader::new(&mut s);
                    while got < 6 {
                        if r.read_exact(&mut one).is_err() {
                            break;
                        }
                        got += 1;
                    }
                    let _ = s.write_all(b"world!!");
                    let _ = s.flush();
                    return;
                }
                let mut r = BufReader::new(&mut s);
                let mut head = String::new();
                let mut line = String::new();
                loop {
                    line.clear();
                    if r.read_line(&mut line).unwrap_or(0) == 0 {
                        return;
                    }
                    head.push_str(&line);
                    if line == "\r\n" {
                        break;
                    }
                }
                let mut cl: u64 = 0;
                for l in head.lines() {
                    let t = l.trim();
                    if let Some(v) = t.strip_prefix("Content-Length:").or_else(|| t.strip_prefix("content-length:")) {
                        cl = v.trim().parse().unwrap_or(0);
                    }
                }
                if cl > 0 {
                    let mut body = vec![0u8; cl.min(65536) as usize];
                    let _ = r.read_exact(&mut body);
                }
                let resp: &[u8] = if chunked {
                    b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n"
                } else {
                    b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok"
                };
                let _ = s.write_all(resp);
                let _ = s.flush();
            });
        }
    });
    (h, keep)
}

fn drive(row: &Row) {
    let be = common::reserve_addr();
    let (bh, listener) = backend(be, row.mode, row.kind == Kind::Chunked);
    let p = Proxy::start(row, be);
    match row.kind {
        Kind::Get | Kind::Chunked => get(p.fe),
        Kind::Post => post(p.fe),
        Kind::After => {
            let (qo, ro) = after(p.fe);
            assert_eq!((qo, ro), ("0".to_string(), "0".to_string()),
                "{}: the headers an `http-after-response` rule can read", row.name);
        }
        Kind::Tcp => tcp_row(p.fe),
    }
    let got = p.counts(row.name);
    assert_eq!(got, row.want, "{}: the six counts", row.name);
    std::mem::drop(p);
    let _ = bh;
    std::mem::drop(listener);
}

/// All rows, one proxy each, in parallel.
#[test]
fn rows_1_through_11() {
    let start = Instant::now();
    let mut hs = Vec::new();
    for row in ROWS {
        hs.push(thread::spawn(move || drive(row)));
    }
    for h in hs {
        h.join().unwrap();
    }
    println!(
        "rows 1-11 done in {:?}",
        start.elapsed()
    );
}
