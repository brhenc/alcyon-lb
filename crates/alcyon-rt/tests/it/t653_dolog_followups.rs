// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! T653: `do-log` follow-ups from T644:
//! - Item 2: proxy-built replies (`503` no server, `503` connect refused, `stats` page,
//!   `stats http-request deny` / `stats auth`, `stats` POST redirect, `502` bad/closed backend,
//!   `http-response deny` / `return`, `monitor fail`) run `http-after-response do-log`.
//! - Item 3: `%B` and `%U` at `do-log` execution time log `0` (before counters are final),
//!   while `txn_close` logs the final counts.
//! Set `T281_ORACLE=/var/tmp/qwen-next-eval/oracle/haproxy` to verify against HAProxy 3.5-dev11.

use crate::common;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

fn bin() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

#[derive(Clone, Copy)]
enum BeMode {
    Ok,
    BadResp,
    Close,
    None,
}

fn responder(mode: BeMode) -> SocketAddr {
    if matches!(mode, BeMode::None) {
        return common::reserve_addr();
    }
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind responder");
    let addr = listener.local_addr().expect("addr");
    thread::spawn(move || {
        for mut c in listener.incoming().flatten() {
            let mut buf = Vec::new();
            let mut chunk = [0u8; 4096];
            while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                match c.read(&mut chunk) {
                    Ok(n) if n > 0 => buf.extend_from_slice(&chunk[..n]),
                    _ => break,
                }
            }
            match mode {
                BeMode::Ok => {
                    let _ = c.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello");
                }
                BeMode::BadResp => {
                    let _ = c.write_all(b"NOT_HTTP\r\n\r\n");
                }
                BeMode::Close | BeMode::None => {}
            }
        }
    });
    addr
}

fn send_wait(addr: SocketAddr, req: &[u8]) -> String {
    let deadline = Instant::now() + Duration::from_secs(15);
    let mut s = loop {
        match TcpStream::connect(addr) {
            Ok(s) => break s,
            Err(_) if Instant::now() < deadline => thread::sleep(Duration::from_millis(50)),
            Err(e) => panic!("no listener on {addr}: {e}"),
        }
    };
    s.set_read_timeout(Some(Duration::from_secs(3))).ok();
    s.write_all(req).expect("send");
    let mut resp = Vec::new();
    let mut b = [0u8; 4096];
    while let Ok(n) = s.read(&mut b) {
        if n == 0 {
            break;
        }
        resp.extend_from_slice(&b[..n]);
    }
    String::from_utf8_lossy(&resp).split("\r\n").next().unwrap_or("").to_string()
}

fn drain(sock: UdpSocket, stop: Instant, lines: Arc<Mutex<Vec<String>>>) {
    sock.set_read_timeout(Some(Duration::from_millis(50))).expect("timeout");
    let mut buf = [0u8; 8192];
    loop {
        match sock.recv_from(&mut buf) {
            Ok((n, _)) => lines.lock().unwrap().push(String::from_utf8_lossy(&buf[..n]).into_owned()),
            Err(_) if Instant::now() < stop => {}
            Err(_) => break,
        }
    }
}

fn msgs(raw: &[String]) -> Vec<String> {
    raw.iter().map(|l| l.splitn(8, ' ').nth(7).unwrap_or(l).trim_end().to_string()).collect()
}

fn run_case(cfg: &str, mode: BeMode, req: &[u8]) -> (String, Vec<String>) {
    let be = responder(mode);
    let sock = UdpSocket::bind("127.0.0.1:0").expect("collector");
    let c = sock.local_addr().expect("addr");
    let f = common::reserve_addr();
    let cfg = cfg.replace("{c}", &c.to_string()).replace("{f}", &f.to_string()).replace("{be}", &be.to_string());
    let mut file = tempfile::NamedTempFile::new().expect("tempfile");
    file.write_all(cfg.as_bytes()).expect("write cfg");
    let mut child = common::alcyon_command(bin())
        .arg("-f")
        .arg(file.path())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("spawn");
    let lines = Arc::new(Mutex::new(Vec::new()));
    let (l2, stop) = (lines.clone(), Instant::now() + Duration::from_secs(4));
    thread::spawn(move || drain(sock, stop, l2));
    let status = send_wait(f, req);
    thread::sleep(Duration::from_millis(600));
    let got = msgs(&lines.lock().unwrap());
    common::stop(&mut child);
    (status, got)
}

const HEAD: &str = "defaults\n  mode http\n  timeout connect 1s\n  timeout client 2s\n  timeout server 2s\n\n";
const GET: &[u8] = b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n";

#[test]
fn proxy_503_no_server_and_connect_refused_run_after_response_do_log() {
    let cfg_no_srv = format!(
        "{HEAD}frontend fe\n  bind {{f}}\n  log udp@{{c}} format rfc5424 local0\n  \
         log-format \"st=%ST og=%OG B=%B U=%U ts=%ts\"\n  \
         http-after-response do-log\n  default_backend be\n\nbackend be\n"
    );
    let (st, got) = run_case(&cfg_no_srv, BeMode::None, GET);
    assert_eq!(st, "HTTP/1.1 503 Service Unavailable");
    assert_eq!(got, ["st=503 og=http-after-res B=0 U=0 ts=SC", "st=503 og=txn_close B=0 U=38 ts=SC"]);

    let cfg_refused = format!(
        "{HEAD}frontend fe\n  bind {{f}}\n  log udp@{{c}} format rfc5424 local0\n  \
         log-format \"st=%ST og=%OG B=%B U=%U ts=%ts\"\n  \
         http-after-response do-log\n  default_backend be\n\nbackend be\n  retries 0\n  server s1 {{be}}\n"
    );
    let (st, got) = run_case(&cfg_refused, BeMode::None, GET);
    assert_eq!(st, "HTTP/1.1 503 Service Unavailable");
    assert_eq!(got, ["st=503 og=http-after-res B=0 U=0 ts=SC", "st=503 og=txn_close B=0 U=38 ts=SC"]);
}

#[test]
fn stats_page_rules_and_redirect_run_after_response_do_log() {
    let req_stats = b"GET /stats HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n";
    let cfg_page = format!(
        "{HEAD}frontend fe\n  bind {{f}}\n  log udp@{{c}} format rfc5424 local0\n  \
         log-format \"st=%ST og=%OG B=%B U=%U ts=%ts\"\n  \
         stats enable\n  stats uri /stats\n  http-after-response do-log\n  \
         default_backend be\n\nbackend be\n  server s1 {{be}}\n"
    );
    let (st, got) = run_case(&cfg_page, BeMode::Ok, req_stats);
    assert_eq!(st, "HTTP/1.1 200 OK");
    assert_eq!(got.first().map(String::as_str), Some("st=200 og=http-after-res B=0 U=0 ts=LR"), "{got:?}");
    assert!(got.last().is_some_and(|l| l.starts_with("st=200 og=txn_close ") && l.ends_with(" U=43 ts=LR")), "{got:?}");

    let cfg_auth = format!(
        "{HEAD}frontend fe\n  bind {{f}}\n  log udp@{{c}} format rfc5424 local0\n  \
         log-format \"st=%ST og=%OG B=%B U=%U ts=%ts\"\n  \
         stats enable\n  stats uri /stats\n  stats auth user:pass\n  http-after-response do-log\n  \
         default_backend be\n\nbackend be\n  server s1 {{be}}\n"
    );
    let (st, got) = run_case(&cfg_auth, BeMode::Ok, req_stats);
    assert_eq!(st, "HTTP/1.1 401 Unauthorized");
    assert!(got.iter().any(|l| l == "st=401 og=http-after-res B=0 U=0 ts=--"), "{got:?}");

    let cfg_deny = format!(
        "{HEAD}frontend fe\n  bind {{f}}\n  log udp@{{c}} format rfc5424 local0\n  \
         log-format \"st=%ST og=%OG B=%B U=%U ts=%ts\"\n  \
         stats enable\n  stats uri /stats\n  stats http-request deny\n  http-after-response do-log\n  \
         default_backend be\n\nbackend be\n  server s1 {{be}}\n"
    );
    let (st, got) = run_case(&cfg_deny, BeMode::Ok, req_stats);
    assert_eq!(st, "HTTP/1.1 403 Forbidden");
    assert!(got.iter().any(|l| l == "st=403 og=http-after-res B=0 U=0 ts=PR"), "{got:?}");

    let cfg_post = format!(
        "{HEAD}frontend fe\n  bind {{f}}\n  log udp@{{c}} format rfc5424 local0\n  \
         log-format \"st=%ST og=%OG B=%B U=%U ts=%ts\"\n  \
         stats enable\n  stats uri /stats\n  stats admin if TRUE\n  http-after-response do-log\n  \
         default_backend be\n\nbackend be\n  server s1 {{be}}\n"
    );
    let (st, got) = run_case(&cfg_post, BeMode::Ok, b"POST /stats HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
    assert_eq!(st, "HTTP/1.1 303 See Other");
    assert_eq!(got.first().map(String::as_str), Some("st=303 og=http-after-res B=0 U=0 ts=LR"), "{got:?}");
    assert!(got.last().is_some_and(|l| l.starts_with("st=303 og=txn_close ") && l.ends_with(" U=59 ts=LR")), "{got:?}");
}

#[test]
fn backend_errors_and_response_stop_rules_run_after_response_do_log() {
    let cfg_be_err = format!(
        "{HEAD}frontend fe\n  bind {{f}}\n  log udp@{{c}} format rfc5424 local0\n  \
         log-format \"st=%ST og=%OG B=%B U=%U ts=%ts\"\n  \
         http-after-response do-log\n  default_backend be\n\nbackend be\n  server s1 {{be}}\n"
    );
    let (st, got) = run_case(&cfg_be_err, BeMode::BadResp, GET);
    assert_eq!(st, "HTTP/1.1 502 Bad Gateway");
    assert_eq!(got, ["st=502 og=http-after-res B=0 U=0 ts=PH", "st=502 og=txn_close B=0 U=38 ts=PH"]);

    let (st, got) = run_case(&cfg_be_err, BeMode::Close, GET);
    assert_eq!(st, "HTTP/1.1 502 Bad Gateway");
    assert_eq!(got, ["st=502 og=http-after-res B=0 U=0 ts=SH", "st=502 og=txn_close B=0 U=38 ts=SH"]);

    let cfg_res_deny = format!(
        "{HEAD}frontend fe\n  bind {{f}}\n  log udp@{{c}} format rfc5424 local0\n  \
         log-format \"st=%ST og=%OG B=%B U=%U ts=%ts\"\n  \
         http-response do-log\n  http-response deny deny_status 502\n  \
         http-after-response do-log\n  default_backend be\n\nbackend be\n  server s1 {{be}}\n"
    );
    let (st, got) = run_case(&cfg_res_deny, BeMode::Ok, GET);
    assert_eq!(st, "HTTP/1.1 502 Bad Gateway");
    assert_eq!(
        got,
        [
            "st=200 og=http-res B=0 U=0 ts=--",
            "st=502 og=http-after-res B=0 U=0 ts=PH",
            "st=502 og=txn_close B=54 U=38 ts=PH",
        ]
    );

    let cfg_res_ret = format!(
        "{HEAD}frontend fe\n  bind {{f}}\n  log udp@{{c}} format rfc5424 local0\n  \
         log-format \"st=%ST og=%OG B=%B U=%U ts=%ts\"\n  \
         http-response do-log\n  http-response return status 201\n  \
         http-after-response do-log\n  default_backend be\n\nbackend be\n  server s1 {{be}}\n"
    );
    let (st, got) = run_case(&cfg_res_ret, BeMode::Ok, GET);
    assert_eq!(st, "HTTP/1.1 201 Created");
    assert_eq!(
        got,
        [
            "st=200 og=http-res B=0 U=0 ts=--",
            "st=201 og=http-after-res B=0 U=0 ts=LH",
            "st=201 og=txn_close B=54 U=38 ts=LH",
        ]
    );
}

#[test]
fn monitor_fail_503_runs_after_response_do_log() {
    let cfg = format!(
        "{HEAD}frontend fe\n  bind {{f}}\n  log udp@{{c}} format rfc5424 local0\n  \
         log-format \"st=%ST og=%OG B=%B U=%U\"\n  \
         monitor-uri /mon\n  monitor fail if TRUE\n  \
         http-after-response do-log\n  default_backend be\n\nbackend be\n  server s1 {{be}}\n"
    );
    let (st, got) = run_case(&cfg, BeMode::Ok, b"GET /mon HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
    assert_eq!(st, "HTTP/1.1 503 Service Unavailable");
    assert_eq!(got.first().map(String::as_str), Some("st=503 og=http-after-res B=0 U=0"), "{got:?}");
}

#[test]
fn bytes_counters_are_zero_at_do_log_time_and_final_at_close() {
    let cfg = format!(
        "{HEAD}frontend fe\n  bind {{f}}\n  log udp@{{c}} format rfc5424 local0\n  \
         log-format \"og=%OG st=%ST B=%B U=%U bi=%[bytes_in] bo=%[bytes_out]\"\n  \
         http-request do-log\n  http-response do-log\n  http-after-response do-log\n  \
         default_backend be\n\nbackend be\n  server s1 {{be}}\n"
    );
    let (st, got) = run_case(&cfg, BeMode::Ok, GET);
    assert_eq!(st, "HTTP/1.1 200 OK");
    assert_eq!(
        got,
        [
            "og=http-req st=-1 B=0 U=0 bi=0 bo=0",
            "og=http-res st=200 B=0 U=0 bi=0 bo=0",
            "og=http-after-res st=200 B=0 U=0 bi=0 bo=0",
            "og=txn_close st=200 B=54 U=38 bi=38 bo=54",
        ]
    );

    let post = b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\nConnection: close\r\n\r\n12345";
    let (st, got) = run_case(&cfg, BeMode::Ok, post);
    assert_eq!(st, "HTTP/1.1 200 OK");
    assert_eq!(
        got,
        [
            "og=http-req st=-1 B=0 U=0 bi=0 bo=0",
            "og=http-res st=200 B=0 U=0 bi=0 bo=0",
            "og=http-after-res st=200 B=0 U=0 bi=0 bo=0",
            "og=txn_close st=200 B=54 U=59 bi=59 bo=54",
        ]
    );

    let cfg_tcp = "defaults\n  mode tcp\n  timeout connect 1s\n  timeout client 2s\n  timeout server 2s\n\n\
                   frontend fe\n  bind {f}\n  log udp@{c} format rfc5424 local0\n  \
                   log-format \"og=%OG B=%B U=%U\"\n  \
                   tcp-request inspect-delay 1s\n  tcp-request content do-log if { req.len gt 0 }\n  \
                   default_backend be\n\nbackend be\n  server s1 {be}\n";
    let (_st, got) = run_case(cfg_tcp, BeMode::Ok, GET);
    assert_eq!(got, ["og=tcp-req-cont B=0 U=0", "og=txn_close B=43 U=46"]);
}
