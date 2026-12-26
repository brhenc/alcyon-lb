// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
//! The same fetch at every place it can be written: what a log line and a
//! `tcp-request content` rule read of the server, the response and the proxies, and the
//! fetches of a buffer that is gone by then, which the parser refuses.
//!
//! Every value was measured on HAProxy 3.6-dev1; `T698_ORACLE=/path/to/haproxy` runs the
//! tests on it.

use crate::common;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::process::{Child, Command, Stdio};
use std::time::Duration;
use tempfile::NamedTempFile;

struct Proxy(Child, NamedTempFile);

impl Drop for Proxy {
    fn drop(&mut self) {
        common::stop(&mut self.0);
    }
}

fn binary() -> Command {
    Command::new(std::env::var("T698_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string()))
}

/// A server that answers one request per connection with `head`.
fn server(head: &'static str) -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = l.local_addr().expect("addr");
    std::thread::spawn(move || {
        for mut c in l.incoming().flatten() {
            let mut buf = Vec::new();
            let mut b = [0u8; 1];
            while !buf.ends_with(b"\r\n\r\n") && matches!(c.read(&mut b), Ok(1)) {
                buf.push(b[0]);
            }
            let _ = c.write_all(head.as_bytes());
        }
    });
    addr
}

/// The log line of one request for `path`, the server answering `head`.
fn log_of(path: &str, head: &'static str) -> String {
    let (front, be) = (common::reserve_addr(), server(head));
    let log = UdpSocket::bind("127.0.0.1:0").expect("udp");
    log.set_read_timeout(Some(Duration::from_secs(5))).expect("timeout");
    let mut cfg = NamedTempFile::new().expect("tmp");
    write!(
        cfg,
        "global\n  nbthread 1\n  log {} format raw local0\n\
         defaults\n  mode http\n  retries 4\n  timeout connect 2500\n  timeout client 5s\n  timeout server 5s\n\
         frontend f\n  id 7\n  bind {front}\n  log global\n\
         \x20 tcp-request inspect-delay 2s\n\
         \x20 tcp-request content set-var-fmt(txn.tc) \"%[fe_name]/%[fe_id]/%[fe_defbe]/%[fs.id]/%[fc_nb_streams]/%[http_first_req]/%[req.timer.tq]\" if HTTP\n  tcp-request content accept if HTTP\n\
         \x20 log-format \"path=%[capture.req.uri] srv=%[srv_name]/%[srv_id] st=%[server_status] ver=%[res.ver]/%[resp_ver]/%[capture.res.ver] \
         retries=%[be_max_retries]/%[cur_max_retries] queue=%[be_queue_timeout]/%[cur_queue_timeout] \
         tarpit=%[be_tarpit_timeout]/%[cur_tarpit_timeout] bs=%[bs.id] used=%[ssl_c_used] nb=%[fc_nb_streams] tc=%[var(txn.tc)]\"\n\
         \x20 use_backend loc if {{ path /loc }}\n  default_backend b\n\
         backend loc\n  http-request return status 200\n\
         backend b\n  server s1 {be} id 11\n",
        log.local_addr().expect("addr")
    )
    .expect("write");
    let child = binary().args(["-db", "-f"]).arg(cfg.path()).stdout(Stdio::null()).stderr(Stdio::null()).spawn().expect("spawn");
    let _p = Proxy(child, cfg);
    common::wait_listening(front);
    let mut c = TcpStream::connect(front).expect("connect");
    write!(c, "GET {path} HTTP/1.1\r\nHost: h\r\nConnection: close\r\n\r\n").expect("send");
    let _ = c.read_to_end(&mut Vec::new());
    let mut buf = [0u8; 2048];
    loop {
        let n = log.recv(&mut buf).expect("a log line");
        let line = String::from_utf8_lossy(&buf[..n]).trim().to_string();
        if let Some(at) = line.find(&format!("path={path} ")) {
            return line[at..].to_string();
        }
    }
}

#[test]
fn a_log_line_reads_the_server_and_the_response() {
    assert_eq!(
        log_of("/b", "HTTP/1.1 201 Created\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"),
        "path=/b srv=s1/11 st=201 ver=1.1/1.1/HTTP/1.1 retries=4/4 queue=2500/2500 tarpit=2500/2500 bs=0 used=- nb=1 tc=f/7/b/0/1/1/-1"
    );
}

#[test]
fn a_log_line_names_the_version_of_an_http_1_0_response() {
    assert_eq!(
        log_of("/b", "HTTP/1.0 200 OK\r\n\r\n"),
        "path=/b srv=s1/11 st=200 ver=1.0/1.0/HTTP/1.0 retries=4/4 queue=2500/2500 tarpit=2500/2500 bs=0 used=- nb=1 tc=f/7/b/0/1/1/-1"
    );
}

#[test]
fn a_log_line_of_a_reply_the_proxy_made() {
    assert_eq!(
        log_of("/loc", ""),
        "path=/loc srv=-/- st=0 ver=1.1/1.1/HTTP/1.1 retries=4/4 queue=2500/2500 tarpit=2500/2500 bs=- used=- nb=1 tc=f/7/b/0/1/1/-1"
    );
}

/// The `http-after-response` rules of a reply the proxy made know its connection and stream.
#[test]
fn the_after_response_rules_of_a_made_reply_read_the_stream() {
    let addr = common::reserve_addr();
    let mut cfg = NamedTempFile::new().expect("tmp");
    write!(
        cfg,
        "defaults\n  mode http\n  timeout connect 5s\n  timeout client 5s\n  timeout server 5s\n\
         frontend f\n  bind {addr}\n  http-request return status 200\n\
         \x20 http-after-response set-header x-s \"%[fs.id]/%[fc_nb_streams]/%[dst_conn]\"\n"
    )
    .expect("write");
    let mut child = binary().args(["-db", "-f"]).arg(cfg.path()).spawn().expect("spawn");
    common::wait_listening(addr);
    let (mut seen, mut out) = (Vec::new(), String::new());
    // The connection of `wait_listening` may still be counted by `dst_conn` at first.
    for _ in 0..50 {
        let mut c = std::net::TcpStream::connect(addr).expect("connect");
        for end in ["keep-alive", "close"] {
            write!(c, "GET / HTTP/1.1\r\nHost: a\r\nConnection: {end}\r\n\r\n").expect("send");
        }
        out.clear();
        std::io::Read::read_to_string(&mut c, &mut out).expect("read");
        seen = out.lines().filter_map(|l| l.strip_prefix("x-s: ")).map(str::to_string).collect();
        if seen.iter().all(|s| s.ends_with("/1")) {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    common::stop(&mut child);
    assert_eq!(seen, ["0/1/1", "1/1/1"], "{out}");
}

/// The buffers are gone when the line is written, and so is the request when the response's
/// rules run: a fetch that parses them never has a value there, and is refused.
#[test]
fn fetches_of_a_buffer_that_is_gone_are_refused() {
    const REQUEST: &[&str] = &[
        "req.len", "req_len", "rdp_cookie", "req.rdp_cookie", "rdp_cookie_cnt", "req.rdp_cookie_cnt", "req.ssl_alpn", "req.ssl_ec_ext",
        "req.ssl_hello_type", "req_ssl_hello_type", "req.ssl_sni", "req_ssl_sni", "req.ssl_st_ext", "req.ssl_ver", "req_ssl_ver",
    ];
    const RESPONSE: &[&str] = &["res.len", "res.ssl_hello_type", "rep_ssl_hello_type"];
    let refusal = |line: &str| {
        let mut cfg = NamedTempFile::new().expect("tmp");
        write!(
            cfg,
            "defaults\n  mode http\n  timeout connect 5s\n  timeout client 5s\n  timeout server 5s\n\
             listen l\n  bind 127.0.0.1:{}\n  {line}\n  server s 127.0.0.1:1\n",
            common::reserve_port()
        )
        .expect("write");
        let out = binary().args(["-c", "-f"]).arg(cfg.path()).output().expect("run");
        (!out.status.success()).then(|| String::from_utf8_lossy(&out.stderr).into_owned())
    };
    let mut wrong = Vec::new();
    for (fetches, part, places) in [
        (REQUEST, "request buffer", &["log-format \"%[F]\"", "http-response set-var-fmt(txn.a) \"%[F]\"", "http-after-response set-var(txn.a) F"][..]),
        (RESPONSE, "response buffer", &["log-format \"%[F]\"", "http-request set-var-fmt(txn.a) \"%[F]\""][..]),
        (&["cookie"], "HTTP request headers,HTTP response headers", &["log-format \"%[F]\""][..]),
        (
            &["bytes_out", "res.bytes_in", "res.bytes_out", "res.timer.data"],
            "response buffer statistics",
            &["http-request set-var(txn.a) F", "http-request set-var-fmt(txn.a) \"%[F]\"", "tcp-request content set-var(txn.a) F"][..],
        ),
    ] {
        for f in fetches {
            for place in places {
                let want = format!("sample fetch <{f}> may not be reliably used here because it needs '{part}' which is not available here");
                let bare = format!("extracts information from '{part}', none of which is available here");
                match refusal(&place.replace('F', f)) {
                    Some(e) if e.contains(&want) || e.contains(&bare) => {}
                    other => wrong.push(format!("{place} {f}: {other:?}")),
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{} wrong:\n{}", wrong.len(), wrong.join("\n"));
    // Where the buffer is there, they are taken.
    assert_eq!(refusal("http-request set-var(txn.a) req.len"), None);
    assert_eq!(refusal("http-response set-var(txn.a) res.len"), None);
    assert_eq!(refusal("log-format \"%[bytes_out] %[res.bytes_in] %[res.bytes_out]\""), None);
    assert_eq!(refusal("http-response set-var(txn.a) bytes_out"), None);
}
