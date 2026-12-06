// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
//! HTTP/1 glitches: count what `option accept-unsafe-violations-in-http-request` lets through
//! on an HTTP/1 request, let `fc_glitches` read it, and enforce the `tune.h1.fe.glitches-threshold`
//! (client connection) and `tune.h1.be.glitches-threshold` (server connection) limits.
//!
//! A glitch is one parsing error a correct peer seldom causes; with the option set, a `#` or a
//! high byte in the request target is let through and counted. `fc_glitches` returns the count,
//! which carries over the requests of a keep-alive connection. At `n * 3 / 4` (rounded up) of
//! the threshold the connection switches to close mode (the response carries `connection: close`),
//! and at the threshold it is killed (the connection is closed without an answer). A threshold of
//! `0` (unspecified, or a non-numeric value such as `abc`) means no limit.
//!
//! Every expected value was measured on `HAProxy` 3.5-dev11 (the oracle). Set
//! `T281_ORACLE=/path/to/haproxy` to run these tests against `HAProxy`: they all pass.
//! `tune.glitches.kill.cpu-usage` stays refused (not tested here).

use crate::common;

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::Duration;
use tempfile::NamedTempFile;

/// A plain request: no glitch.
const N_REQ: &[u8] = b"GET / HTTP/1.1\r\nhost: x\r\n\r\n";
/// A request with a `#` in the target: one glitch the option lets through.
const H_REQ: &[u8] = b"GET /a#b HTTP/1.1\r\nhost: x\r\n\r\n";
const OPT: &str = "option accept-unsafe-violations-in-http-request";

/// The answer to one request on a keep-alive connection, or `Eof` when the proxy closed the
/// connection without (any more) answer.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Answer {
    Res { status: u16, body: String, close: bool },
    Eof,
}

impl Answer {
    fn res(status: u16, body: &str, close: bool) -> Self {
        Answer::Res { status, body: body.to_string(), close }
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
/// or empty, `fe_opts` is a frontend option or empty.
fn config(global_extra: &str, fe_opts: &str, fe: &SocketAddr) -> String {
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
         {fe_opts}\n\
         http-request return status 200 content-type text/plain lf-string \"g=%[fc_glitches]\\n\"\n\
         backend b\n\
         server s 127.0.0.1:1\n"
    )
}

fn start(global_extra: &str, fe_opts: &str) -> Proxy {
    let fe = common::reserve_addr();
    let mut cfg = NamedTempFile::new().expect("tmp");
    write!(cfg, "{}", config(global_extra, fe_opts, &fe)).expect("write");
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
    let mut close = false;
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
                if lower.starts_with("connection:") && lower.contains("close") {
                    close = true;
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
    Answer::Res { status, body: body.trim_end().to_string(), close }
}

/// Send `requests` on one keep-alive connection and read `n_answers` answers (the connection is
/// closed when the proxy kills it, and the remaining answers are then `Eof`).
fn exchange(p: &Proxy, requests: &[&[u8]], n_answers: usize) -> Vec<Answer> {
    let mut c = TcpStream::connect(p.fe).expect("connect");
    c.set_read_timeout(Some(Duration::from_secs(8))).unwrap();
    for req in requests {
        c.write_all(req).expect("write");
    }
    let mut br = BufReader::new(c);
    let mut answers = Vec::new();
    for _ in 0..n_answers {
        let a = read_response(&mut br);
        if matches!(a, Answer::Eof) {
            answers.push(a);
            while answers.len() < n_answers {
                answers.push(Answer::Eof);
            }
            break;
        }
        answers.push(a);
    }
    answers
}

/// The exit code and output of `<bin> -c -f <config>` for a row's global/frontend options.
fn check_config(global_extra: &str, fe_opts: &str) -> (Option<i32>, String) {
    let fe = common::reserve_addr();
    let text = config(global_extra, fe_opts, &fe);
    let mut tmp = NamedTempFile::new().expect("tmp");
    write!(tmp, "{}", text).expect("write");
    let bin = std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string());
    let out = Command::new(bin).arg("-c").arg("-f").arg(tmp.path()).output().expect("alcyon -c");
    (out.status.code(), format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr)))
}

#[test]
fn g1() {
    // No option, no threshold: two clean requests, no glitches, connection stays open.
    let p = start("", "");
    let answers = exchange(&p, &[N_REQ, N_REQ], 2);
    assert_eq!(
        answers,
        vec![Answer::res(200, "g=0", false), Answer::res(200, "g=0", false)]
    );
}

#[test]
fn g2() {
    // Option set, no threshold: glitches are counted and carry over requests (no limit).
    let p = start("", OPT);
    let answers = exchange(&p, &[N_REQ, H_REQ, H_REQ, N_REQ, H_REQ], 5);
    assert_eq!(
        answers,
        vec![
            Answer::res(200, "g=0", false),
            Answer::res(200, "g=1", false),
            Answer::res(200, "g=2", false),
            Answer::res(200, "g=2", false),
            Answer::res(200, "g=3", false),
        ]
    );
}

#[test]
fn t1() {
    // Threshold 4: close at 3 (75%), kill at 4.
    let p = start("tune.h1.fe.glitches-threshold 4", OPT);
    let answers = exchange(&p, &[H_REQ, H_REQ, H_REQ, H_REQ], 4);
    assert_eq!(
        answers,
        vec![
            Answer::res(200, "g=1", false),
            Answer::res(200, "g=2", false),
            Answer::res(200, "g=3", true),
            Answer::Eof,
        ]
    );
}

#[test]
fn t2() {
    // Threshold 4: two glitches is below 75% (3), so the connection stays open.
    let p = start("tune.h1.fe.glitches-threshold 4", OPT);
    let answers = exchange(&p, &[H_REQ, H_REQ, N_REQ], 3);
    assert_eq!(
        answers,
        vec![
            Answer::res(200, "g=1", false),
            Answer::res(200, "g=2", false),
            Answer::res(200, "g=2", false),
        ]
    );
}

#[test]
fn t3() {
    // Threshold 2: 75% of 2 rounds up to 1, so the first glitch already closes.
    let p = start("tune.h1.fe.glitches-threshold 2", OPT);
    let answers = exchange(&p, &[H_REQ, H_REQ], 2);
    assert_eq!(
        answers,
        vec![Answer::res(200, "g=1", true), Answer::Eof]
    );
}

#[test]
fn t4() {
    // Threshold 1: the limit is reached on the first request, so it is killed, no answer.
    let p = start("tune.h1.fe.glitches-threshold 1", OPT);
    let answers = exchange(&p, &[H_REQ, N_REQ], 2);
    assert_eq!(answers, vec![Answer::Eof, Answer::Eof]);
}

#[test]
fn t5() {
    // The backend threshold does not touch client connections. Alcyon refuses a non-zero
    // backend threshold until server-side glitches are counted (H1GLITCHBE, part 2: `l3`), so
    // this row runs on the oracle only.
    if std::env::var_os("T281_ORACLE").is_none() {
        return;
    }
    let p = start("tune.h1.be.glitches-threshold 1", OPT);
    let answers = exchange(&p, &[H_REQ, H_REQ, N_REQ], 3);
    assert_eq!(
        answers,
        vec![
            Answer::res(200, "g=1", false),
            Answer::res(200, "g=2", false),
            Answer::res(200, "g=2", false),
        ]
    );
}

#[test]
fn t6() {
    // `abc` reads as 0: no limit.
    let p = start("tune.h1.fe.glitches-threshold abc", OPT);
    let answers = exchange(&p, &[H_REQ, H_REQ, N_REQ], 3);
    assert_eq!(
        answers,
        vec![
            Answer::res(200, "g=1", false),
            Answer::res(200, "g=2", false),
            Answer::res(200, "g=2", false),
        ]
    );
}

#[test]
fn l1() {
    // A negative threshold is refused.
    let (code, text) = check_config("tune.h1.fe.glitches-threshold -1", "");
    assert_eq!(code, Some(1), "{text}");
    assert!(text.contains("expects a positive numeric value."), "{text}");
}

#[test]
fn l2() {
    // A second argument is refused.
    let (code, text) = check_config("tune.h1.fe.glitches-threshold 5 6", "");
    assert_eq!(code, Some(1), "{text}");
    assert!(text.contains("cannot handle unexpected argument '6'."), "{text}");
}

#[test]
fn l3() {
    // The backend threshold loads on HAProxy. Alcyon counts no glitches on server connections
    // yet (H1GLITCHBE, part 2), so it refuses a non-zero one rather than ignore it (rule 5).
    let (code, text) = check_config("tune.h1.be.glitches-threshold 5", "");
    if std::env::var_os("T281_ORACLE").is_some() {
        assert_eq!(code, Some(0), "{text}");
    } else {
        assert_eq!(code, Some(1), "{text}");
        assert!(text.contains("'tune.h1.be.glitches-threshold' 5 is not implemented in Alcyon"), "{text}");
    }
}

#[test]
fn l4() {
    // A backend threshold of 0 is no limit: it loads on both.
    let (code, text) = check_config("tune.h1.be.glitches-threshold 0", "");
    assert_eq!(code, Some(0), "{text}");
}
