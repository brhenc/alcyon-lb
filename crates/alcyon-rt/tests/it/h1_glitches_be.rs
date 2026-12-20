// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
//! HTTP/1 glitches on the server connection: count the parsing errors the
//! `option accept-unsafe-violations-in-http-response` lets through in a response head,
//! and let `tune.h1.be.glitches-threshold` close the server connection once the count
//! reaches `(n * 3 + 1) / 4` (close mode) or `n` (killed). The response that crossed the
//! limit is still delivered.
//!
//! A glitch is one parsing error a correct peer seldom causes; with the option set, a `(`
//! in a header name is let through and counted, one glitch per response head. The count
//! carries over the responses of a reused server connection and starts at 0 on a new one.
//!
//! Every expected value was measured on `HAProxy` 3.5-dev11 (the oracle). Set
//! `T281_ORACLE=/path/to/haproxy` to run these tests against `HAProxy`: they all pass.

use crate::common;

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;
use tempfile::NamedTempFile;

/// A plain request: no glitch.
const REQ: &[u8] = b"GET / HTTP/1.1\r\nhost: x\r\n\r\n";

/// The answer to one request: `ok`, no glitch.
const GOOD: &[u8] = b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok";
/// The answer to one request: a header line with a `(` in the name, one glitch the option lets through.
const BAD: &[u8] = b"HTTP/1.1 200 OK\r\nx(y: 1\r\ncontent-length: 2\r\n\r\nok";

const OPT: &str = "option accept-unsafe-violations-in-http-response";

/// The answer to one request on a keep-alive connection, or `Eof` when the proxy closed the
/// connection without (any more) answer.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Answer {
    Res { status: u16, body: String },
    Eof,
}

struct Server {
    addr: SocketAddr,
    /// The accepted connection number of every request the server served, in order.
    conns: Arc<Mutex<Vec<usize>>>,
}

impl Server {
    /// The server answers every request with `bad` (a glitch) or `good` (no glitch), keeping
    /// each accepted connection open for reuse.
    fn start(bad: bool) -> Server {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("local_addr");
        let conns = Arc::new(Mutex::new(Vec::new()));
        let conns_t = Arc::clone(&conns);
        thread::spawn(move || {
            let mut n = 0usize;
            for conn in listener.incoming() {
                let Ok(stream) = conn else { break };
                n += 1;
                let n = n;
                let conns = Arc::clone(&conns_t);
                thread::spawn(move || {
                    let mut stream = stream;
                    let mut reader = BufReader::new(stream.try_clone().expect("clone"));
                    loop {
                        // Read one request head (no body).
                        loop {
                            let mut l = String::new();
                            match reader.read_line(&mut l) {
                                Ok(0) | Err(_) => return,
                                Ok(_) => {
                                    if l == "\r\n" || l == "\n" || l.is_empty() {
                                        break;
                                    }
                                }
                            }
                        }
                        conns.lock().unwrap().push(n);
                        let _ = stream.write_all(if bad { BAD } else { GOOD });
                        let _ = stream.flush();
                    }
                });
            }
        });
        Server { addr, conns }
    }

    fn conns(&self) -> Vec<usize> {
        self.conns.lock().unwrap().clone()
    }
}

struct Proxy {
    child: Child,
    fe: SocketAddr,
    _cfg: NamedTempFile,
}

impl Drop for Proxy {
    fn drop(&mut self) {
        common::stop(&mut self.child);
    }
}

/// The config for one row: `global_extra` is the global section line (a `tune.h1.*.glitches-threshold`)
/// or empty, `be_opts` is a backend option or empty.
fn config(global_extra: &str, be_opts: &str, fe: &SocketAddr, be: &SocketAddr) -> String {
    format!(
        "global\n\
         thread-groups 1\n\
         {global_extra}\n\
         defaults\n\
         mode http\n\
         timeout client 3s\n\
         timeout server 3s\n\
         timeout connect 1s\n\
         frontend f\n\
         bind {fe}\n\
         default_backend b\n\
         backend b\n\
         {be_opts}\n\
         http-reuse always\n\
         server s 127.0.0.1:{be_port}\n",
        be_port = be.port()
    )
}

fn start(global_extra: &str, be_opts: &str, be: &SocketAddr) -> Proxy {
    let fe = common::reserve_addr();
    let mut cfg = NamedTempFile::new().expect("tmp");
    write!(cfg, "{}", config(global_extra, be_opts, &fe, be)).expect("write");
    let bin = std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string());
    let mut child = Command::new(bin)
        .arg("-f")
        .arg(cfg.path())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn");
    let out = child.stdout.take().expect("stdout");
    let (tx, _logs) = mpsc::channel();
    thread::spawn(move || {
        for line in BufReader::new(out).lines().map_while(Result::ok) {
            let _ = tx.send(line);
        }
    });
    assert!(common::wait_listening(fe), "never listened");
    Proxy { child, fe, _cfg: cfg }
}

/// One complete HTTP response from a keep-alive stream, or `Eof` when the connection is closed.
fn read_response(br: &mut BufReader<TcpStream>) -> Answer {
    let mut line = String::new();
    match br.read_line(&mut line) {
        Ok(0) | Err(_) => return Answer::Eof,
        Ok(_) => {}
    }
    let status = line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    let mut body = String::new();
    let mut content_length: Option<usize> = None;
    loop {
        let mut hline = String::new();
        match br.read_line(&mut hline) {
            Ok(0) | Err(_) => break,
            Ok(_) => {
                if hline == "\r\n" || hline == "\n" || hline.is_empty() {
                    break;
                }
                let lower = hline.to_ascii_lowercase();
                if let Some(rest) = lower.strip_prefix("content-length:") {
                    content_length = rest.trim().parse().ok();
                }
            }
        }
    }
    if let Some(n) = content_length {
        let mut b = vec![0u8; n];
        if br.read_exact(&mut b).is_ok() {
            body = String::from_utf8_lossy(&b).into_owned();
        }
    }
    Answer::Res { status, body: body.trim_end().to_string() }
}

/// Send `n` requests on one keep-alive connection and read `n` answers.
fn exchange(p: &Proxy, n: usize) -> Vec<Answer> {
    let mut c = TcpStream::connect(p.fe).expect("connect");
    c.set_read_timeout(Some(Duration::from_secs(8))).unwrap();
    for _ in 0..n {
        c.write_all(REQ).expect("write");
    }
    let mut br = BufReader::new(c);
    let mut answers = Vec::new();
    for _ in 0..n {
        let a = read_response(&mut br);
        if matches!(a, Answer::Eof) {
            answers.push(a);
            while answers.len() < n {
                answers.push(Answer::Eof);
            }
            break;
        }
        answers.push(a);
    }
    answers
}

fn run(global_extra: &str, be_opts: &str, bad: bool, n: usize, expect_status: u16) -> (Vec<Answer>, Vec<usize>) {
    let server = Server::start(bad);
    let p = start(global_extra, be_opts, &server.addr);
    let answers = exchange(&p, n);
    // The last answer may still be in flight; give the server a moment to record it.
    thread::sleep(Duration::from_millis(200));
    let conns = server.conns();
    for (i, a) in answers.iter().enumerate() {
        match a {
            Answer::Res { status, body } => {
                assert_eq!(*status, expect_status, "answer {i}");
                if expect_status == 200 {
                    assert_eq!(body, "ok", "answer {i}");
                }
            }
            Answer::Eof => panic!("answer {i}: connection closed"),
        }
    }
    (answers, conns)
}

#[test]
fn b0_no_limit_bad_responses() {
    // No threshold: the server connection is reused for every request.
    let (_answers, conns) = run("", OPT, true, 4, 200);
    assert_eq!(conns, vec![1, 1, 1, 1]);
}

#[test]
fn b1_threshold_4_bad_responses() {
    // Close mode at (4 * 3 + 1) / 4 = 3 glitches: the 3rd response ends the server connection.
    let (_answers, conns) = run("tune.h1.be.glitches-threshold 4", OPT, true, 5, 200);
    assert_eq!(conns, vec![1, 1, 1, 2, 2]);
}

#[test]
fn b2_threshold_2_bad_responses() {
    // Close mode at (2 * 3 + 1) / 4 = 1 glitch: every request gets its own server connection.
    let (_answers, conns) = run("tune.h1.be.glitches-threshold 2", OPT, true, 4, 200);
    assert_eq!(conns, vec![1, 2, 3, 4]);
}

#[test]
fn b3_threshold_1_bad_responses() {
    // Close mode at (1 * 3 + 1) / 4 = 1 glitch: every request gets its own server connection.
    let (_answers, conns) = run("tune.h1.be.glitches-threshold 1", OPT, true, 3, 200);
    assert_eq!(conns, vec![1, 2, 3]);
}

#[test]
fn b4_threshold_1_good_responses() {
    // No glitches: the server connection is reused.
    let (_answers, conns) = run("tune.h1.be.glitches-threshold 1", OPT, false, 3, 200);
    assert_eq!(conns, vec![1, 1, 1]);
}

#[test]
fn b5_frontend_threshold_bad_responses() {
    // The frontend limit does not touch server connections.
    let (_answers, conns) = run("tune.h1.fe.glitches-threshold 1", OPT, true, 3, 200);
    assert_eq!(conns, vec![1, 1, 1]);
}

#[test]
fn b6_threshold_1_no_option() {
    // Without the option, the bad response is refused: 502.
    let (answers, conns) = run("tune.h1.be.glitches-threshold 1", "", true, 3, 502);
    let _ = conns;
    assert!(answers.iter().all(|a| matches!(a, Answer::Res { status, .. } if *status == 502)));
}
