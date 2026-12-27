// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! T713: access log lines for requests answered by the HTTP stats applet.
//!
//! Measured on HAProxy 3.6-dev1 (`~/reference/haproxy/haproxy`):
//! - Server name (`%s`): `<STATS>` for every stats applet response (including 401 from
//!   `stats auth`, 403 from `stats http-request deny`, and 400/408 on an incomplete admin POST).
//! - Timers (`%Tw/%Tc/%Tr`): `0/0/0` (non-negative) once the applet serves a response
//!   (HTML, `;csv`, `;json`, `HEAD`, `303` redirect); `-1/-1/-1` when `stats auth` (401),
//!   `stats http-request deny` (403), or an incomplete POST body (400/408) rejects before
//!   the applet answers.
//! - Byte count (`%B`): HTX response size (head without `Connection` + unchunked body bytes
//!   produced before the stream ended), `0` for 401/403/400/408 rejections, and a partial
//!   count (`0 < B < full`) when the client aborts mid-large-page.
//! - Termination state (`%ts`): `LR` for served pages, redirects, and `stats auth` 401;
//!   `PR` for `stats http-request deny` 403.

use crate::common;

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};
use tempfile::NamedTempFile;

struct Running {
    child: Child,
    _cfg: NamedTempFile,
    logs: UdpSocket,
}

impl Running {
    fn start(cfg_body: &str, listen_addrs: &[SocketAddr]) -> Self {
        let logs = UdpSocket::bind("127.0.0.1:0").expect("bind udp log collector");
        logs.set_read_timeout(Some(Duration::from_millis(250))).expect("udp timeout");
        let log_addr = logs.local_addr().expect("udp addr");
        let full_cfg = cfg_body.replace("LOG_ADDR", &log_addr.to_string());
        let mut cfg = NamedTempFile::new().expect("temp cfg");
        cfg.write_all(full_cfg.as_bytes()).expect("write cfg");
        let child = Command::new(env!("CARGO_BIN_EXE_alcyon"))
            .arg("-f")
            .arg(cfg.path())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn alcyon");
        for &addr in listen_addrs {
            assert!(common::wait_listening(addr), "alcyon never listened on {addr}");
        }
        Self { child, _cfg: cfg, logs }
    }

    /// Reads one syslog payload (the text after the final `]: `).
    fn next_log(&self) -> String {
        let mut buf = [0u8; 8192];
        let deadline = Instant::now() + Duration::from_secs(4);
        while Instant::now() < deadline {
            if let Ok(n) = self.logs.recv(&mut buf) {
                let raw = String::from_utf8_lossy(&buf[..n]);
                let msg = raw.rsplit_once("]: ").map_or(raw.as_ref(), |(_, rest)| rest).trim_end();
                return msg.to_string();
            }
        }
        panic!("timed out waiting for syslog line");
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        common::stop(&mut self.child);
    }
}

/// Sends `req` on a fresh connection, reads until EOF, and returns the raw response bytes.
fn exchange(addr: SocketAddr, req: &[u8]) -> Vec<u8> {
    let mut s = TcpStream::connect(addr).expect("connect");
    s.set_read_timeout(Some(Duration::from_secs(5))).expect("read timeout");
    s.write_all(req).expect("write request");
    let mut out = Vec::new();
    let _ = s.read_to_end(&mut out);
    out
}

/// Decodes an HTTP/1.1 chunked body and returns the unchunked byte length.
fn dechunked_len(mut body: &[u8]) -> u64 {
    let mut total = 0u64;
    loop {
        let crlf = body.windows(2).position(|w| w == b"\r\n").expect("chunk size line");
        let size_str = std::str::from_utf8(&body[..crlf]).expect("chunk size utf8").split(';').next().unwrap().trim();
        let sz = usize::from_str_radix(size_str, 16).expect("chunk hex size");
        body = &body[crlf + 2..];
        if sz == 0 {
            return total;
        }
        assert!(body.len() >= sz + 2, "truncated chunk: need {}, have {}", sz + 2, body.len());
        total += sz as u64;
        body = &body[sz + 2..];
    }
}

/// HAProxy's HTX response size (`%B`) for an HTTP/1.x wire response:
/// `21 + ver + code + reason + sum(name + trimmed_value for header != Connection) + unchunked_body`.
fn expected_htx_bytes(raw: &[u8], is_head: bool) -> u64 {
    let eoh = raw.windows(4).position(|w| w == b"\r\n\r\n").expect("response EOH");
    let head = std::str::from_utf8(&raw[..eoh]).expect("head utf8");
    let mut lines = head.split("\r\n");
    let status_line = lines.next().expect("status line");
    let mut parts = status_line.splitn(3, ' ');
    let ver = parts.next().expect("ver");
    let code = parts.next().expect("code");
    let reason = parts.next().unwrap_or("");
    let mut htx = 21u64 + (ver.len() + code.len() + reason.len()) as u64;
    let mut chunked = false;
    for line in lines {
        let (name, val) = line.split_once(':').expect("header colon");
        let val = val.trim();
        if name.eq_ignore_ascii_case("transfer-encoding") && val.to_ascii_lowercase().contains("chunked") {
            chunked = true;
            // `transfer-encoding: chunked` is H1 mux framing, not part of HAProxy's HTX head.
            continue;
        }
        if name.eq_ignore_ascii_case("connection") {
            continue;
        }
        htx += (name.len() + val.len()) as u64;
    }
    let body = &raw[eoh + 4..];
    let body_len = if is_head {
        assert!(body.is_empty(), "HEAD response must have no body, got {} bytes", body.len());
        0
    } else if chunked {
        dechunked_len(body)
    } else {
        body.len() as u64
    };
    htx + body_len
}

/// Parses `key=val` tokens from our custom `log-format` line (with trailing `r="..."`).
fn parse_kv(line: &str) -> BTreeMap<&str, &str> {
    let prefix = line.split(" r=\"").next().unwrap_or(line);
    prefix.split_whitespace().filter_map(|tok| tok.split_once('=')).collect()
}

/// Parses the 5 `TR/Tw/Tc/Tr/Ta` timers from an `option httplog` line.
fn parse_httplog_fields(line: &str) -> (&str, [i64; 5], i64, u64, &str) {
    // Format: <ci>:<cp> [<tr...>] <ft> <b/s> <TR/Tw/Tc/Tr/Ta> <ST> <B> <CC> <CS> <tsc> ...
    let after_ts = line.split_once("] ").expect("httplog timestamp").1;
    let parts: Vec<&str> = after_ts.split_whitespace().collect();
    assert!(parts.len() >= 9, "short httplog line: {line}");
    let bs = parts[1];
    let timers: Vec<i64> = parts[2].split('/').map(|t| t.parse::<i64>().expect("timer")).collect();
    assert_eq!(timers.len(), 5, "expected 5 timers in {line}");
    let status: i64 = parts[3].parse().expect("status");
    let bytes: u64 = parts[4].parse().expect("bytes");
    let tsc = parts[7];
    (bs, [timers[0], timers[1], timers[2], timers[3], timers[4]], status, bytes, tsc)
}

/// Tiny keep-alive HTTP/1.1 backend that answers `200 OK` with `ok`.
fn start_live_backend() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind backend");
    let port = listener.local_addr().expect("addr").port();
    thread::spawn(move || {
        for mut c in listener.incoming().flatten() {
            thread::spawn(move || {
                let _ = c.set_read_timeout(Some(Duration::from_secs(5)));
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                loop {
                    while let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        let head = String::from_utf8_lossy(&buf[..p]).to_ascii_lowercase();
                        buf.drain(..p + 4);
                        if head.contains("connection: close") {
                            let _ = c.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
                            return;
                        }
                        let _ = c.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
                    }
                    match c.read(&mut tmp) {
                        Ok(0) | Err(_) => return,
                        Ok(n) => buf.extend_from_slice(&tmp[..n]),
                    }
                }
            });
        }
    });
    port
}

#[test]
fn httplog_stats_page_formats_head_and_redirect() {
    let addr = common::reserve_addr();
    let cfg = format!(
        "global\n\
         \tnbthread 1\n\
         defaults\n\
         \tmode http\n\
         \ttimeout connect 2s\n\
         \ttimeout client 3s\n\
         \ttimeout server 3s\n\
         \tlog LOG_ADDR local0\n\
         \toption httplog\n\
         \toption dontlognull\n\
         listen stats\n\
         \tbind {addr}\n\
         \tstats enable\n\
         \tstats uri /stats\n\
         \tstats admin if TRUE\n\
         backend app\n\
         \tserver s1 127.0.0.1:1\n"
    );
    let run = Running::start(&cfg, &[addr]);

    let cases: &[(&str, &[u8], bool, i64, &str)] = &[
        ("GET HTML", b"GET /stats HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n", false, 200, "\"GET /stats HTTP/1.1\""),
        ("GET CSV", b"GET /stats;csv HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n", false, 200, "\"GET /stats;csv HTTP/1.1\""),
        ("GET JSON", b"GET /stats;json HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n", false, 200, "\"GET /stats;json HTTP/1.1\""),
        ("HEAD HTML", b"HEAD /stats HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n", true, 200, "\"HEAD /stats HTTP/1.1\""),
        ("HEAD CSV", b"HEAD /stats;csv HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n", true, 200, "\"HEAD /stats;csv HTTP/1.1\""),
        (
            "POST redirect",
            b"POST /stats HTTP/1.1\r\nHost: x\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 23\r\nConnection: close\r\n\r\ns=s1&action=ready&b=app",
            false,
            303,
            "\"POST /stats HTTP/1.1\"",
        ),
        ("HTTP/1.0 CSV", b"GET /stats;csv HTTP/1.0\r\n\r\n", false, 200, "\"GET /stats;csv HTTP/1.0\""),
    ];

    for &(label, req, is_head, want_st, want_req) in cases {
        let resp = exchange(addr, req);
        assert!(resp.starts_with(format!("HTTP/1.1 {want_st} ").as_bytes()), "{label}: unexpected status in {:?}", String::from_utf8_lossy(&resp[..resp.len().min(80)]));
        let want_b = expected_htx_bytes(&resp, is_head);
        let line = run.next_log();
        let (bs, [tr_req, tw, tc, tr_rsp, ta], st, bytes, tsc) = parse_httplog_fields(&line);
        assert_eq!(bs, "stats/<STATS>", "{label}: wrong %b/%s in {line}");
        assert!(tr_req >= 0 && tw >= 0 && tc >= 0 && tr_rsp >= 0 && ta >= 0, "{label}: negative timer in {line}");
        assert_eq!(st, want_st, "{label}: wrong status in {line}");
        assert_eq!(bytes, want_b, "{label}: wrong %B (got {bytes}, want {want_b}) in {line}");
        assert_eq!(tsc, "LR--", "{label}: wrong %tsc in {line}");
        assert!(line.ends_with(want_req), "{label}: wrong request line in {line}");
    }
}

#[test]
fn log_format_stats_auth_deny_and_mixed_listen() {
    let auth_addr = common::reserve_addr();
    let deny_addr = common::reserve_addr();
    let mixed_addr = common::reserve_addr();
    let srv_port = start_live_backend();
    let cfg = format!(
        "global\n\
         \tnbthread 1\n\
         defaults\n\
         \tmode http\n\
         \ttimeout connect 2s\n\
         \ttimeout client 3s\n\
         \ttimeout server 3s\n\
         \tlog LOG_ADDR local0\n\
         \toption dontlognull\n\
         \tlog-format \"b=%b s=%s Tw=%Tw Tc=%Tc Tr=%Tr Ta=%Ta ST=%ST B=%B ts=%ts r=%{{+Q}}r\"\n\
         listen st_auth\n\
         \tbind {auth_addr}\n\
         \tstats enable\n\
         \tstats uri /stats\n\
         \tstats auth u:p\n\
         listen st_deny\n\
         \tbind {deny_addr}\n\
         \tstats enable\n\
         \tstats uri /stats\n\
         \tstats http-request deny\n\
         listen mixed\n\
         \tbind {mixed_addr}\n\
         \tstats enable\n\
         \tstats uri /stats\n\
         \tserver app1 127.0.0.1:{srv_port}\n"
    );
    let run = Running::start(&cfg, &[auth_addr, deny_addr, mixed_addr]);

    // 1. 401 from stats auth: s=<STATS>, timers -1/-1/-1, B=0, ts=LR.
    let r401 = exchange(auth_addr, b"GET /stats HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
    assert!(r401.starts_with(b"HTTP/1.1 401 "), "expected 401");
    let line = run.next_log();
    let kv = parse_kv(&line);
    assert_eq!(kv.get("b"), Some(&"st_auth"), "{line}");
    assert_eq!(kv.get("s"), Some(&"<STATS>"), "401 must log <STATS>: {line}");
    assert_eq!((kv.get("Tw"), kv.get("Tc"), kv.get("Tr")), (Some(&"-1"), Some(&"-1"), Some(&"-1")), "401 timers: {line}");
    assert_eq!(kv.get("ST"), Some(&"401"), "{line}");
    assert_eq!(kv.get("B"), Some(&"0"), "401 B must be 0: {line}");
    assert_eq!(kv.get("ts"), Some(&"LR"), "401 ts must be LR: {line}");

    // 2. 200 with valid credentials (u:p -> dTpw).
    let r200 = exchange(auth_addr, b"GET /stats;csv HTTP/1.1\r\nHost: x\r\nAuthorization: Basic dTpw\r\nConnection: close\r\n\r\n");
    assert!(r200.starts_with(b"HTTP/1.1 200 "), "expected 200 with auth");
    let want_b = expected_htx_bytes(&r200, false);
    let line = run.next_log();
    let kv = parse_kv(&line);
    assert_eq!(kv.get("s"), Some(&"<STATS>"), "{line}");
    assert!(kv["Tw"].parse::<i64>().unwrap() >= 0 && kv["Tc"].parse::<i64>().unwrap() >= 0 && kv["Tr"].parse::<i64>().unwrap() >= 0, "{line}");
    assert_eq!(kv.get("ST"), Some(&"200"), "{line}");
    assert_eq!(kv["B"].parse::<u64>().unwrap(), want_b, "{line}");
    assert_eq!(kv.get("ts"), Some(&"LR"), "{line}");

    // 3. 403 from stats http-request deny: s=<STATS>, timers -1/-1/-1, B=0, ts=PR.
    let r403 = exchange(deny_addr, b"GET /stats HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
    assert!(r403.starts_with(b"HTTP/1.1 403 "), "expected 403");
    let line = run.next_log();
    let kv = parse_kv(&line);
    assert_eq!(kv.get("b"), Some(&"st_deny"), "{line}");
    assert_eq!(kv.get("s"), Some(&"<STATS>"), "403 must log <STATS>: {line}");
    assert_eq!((kv.get("Tw"), kv.get("Tc"), kv.get("Tr")), (Some(&"-1"), Some(&"-1"), Some(&"-1")), "403 timers: {line}");
    assert_eq!(kv.get("ST"), Some(&"403"), "{line}");
    assert_eq!(kv.get("B"), Some(&"0"), "403 B must be 0: {line}");
    assert_eq!(kv.get("ts"), Some(&"PR"), "403 ts must be PR: {line}");

    // 4. Mixed listen: keep-alive connection sends /stats;csv then /app.
    //    First logs s=<STATS> ts=LR; second logs s=app1 ts=-- (proving reset clears applet).
    let mut c = TcpStream::connect(mixed_addr).expect("connect mixed");
    c.set_read_timeout(Some(Duration::from_secs(5))).expect("timeout");
    c.write_all(b"GET /stats;csv HTTP/1.1\r\nHost: x\r\n\r\n").expect("write stats");
    let mut stats_resp = Vec::new();
    let mut tmp = [0u8; 4096];
    while !stats_resp.ends_with(b"\r\n0\r\n\r\n") {
        let n = c.read(&mut tmp).expect("read stats");
        assert!(n > 0, "eof before end of stats chunk");
        stats_resp.extend_from_slice(&tmp[..n]);
    }
    let want_stats_b = expected_htx_bytes(&stats_resp, false);

    c.write_all(b"GET /app HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n").expect("write app");
    let mut app_resp = Vec::new();
    let _ = c.read_to_end(&mut app_resp);
    drop(c);
    assert!(app_resp.starts_with(b"HTTP/1.1 200 ") && app_resp.ends_with(b"\r\n\r\nok"), "unexpected app resp");
    let want_app_b = expected_htx_bytes(&app_resp, false);

    let l1 = run.next_log();
    let kv1 = parse_kv(&l1);
    assert_eq!(kv1.get("b"), Some(&"mixed"), "{l1}");
    assert_eq!(kv1.get("s"), Some(&"<STATS>"), "{l1}");
    assert!(kv1["Tw"].parse::<i64>().unwrap() >= 0 && kv1["Tc"].parse::<i64>().unwrap() >= 0 && kv1["Tr"].parse::<i64>().unwrap() >= 0, "{l1}");
    assert_eq!(kv1["B"].parse::<u64>().unwrap(), want_stats_b, "{l1}");
    assert_eq!(kv1.get("ts"), Some(&"LR"), "{l1}");

    let l2 = run.next_log();
    let kv2 = parse_kv(&l2);
    assert_eq!(kv2.get("b"), Some(&"mixed"), "{l2}");
    assert_eq!(kv2.get("s"), Some(&"app1"), "normal request after stats on keep-alive must log real server: {l2}");
    assert!(kv2["Tw"].parse::<i64>().unwrap() >= 0 && kv2["Tc"].parse::<i64>().unwrap() >= 0 && kv2["Tr"].parse::<i64>().unwrap() >= 0, "{l2}");
    assert_eq!(kv2["B"].parse::<u64>().unwrap(), want_app_b, "{l2}");
    assert_eq!(kv2.get("ts"), Some(&"--"), "{l2}");
}

#[test]
fn client_abort_mid_large_stats_page_logs_partial_bytes() {
    let addr = common::reserve_addr();
    let mut extra = String::new();
    for i in 0..160 {
        extra.push_str(&format!("backend bk_{i:03}\n\tserver s1 127.0.0.1:1\n\tserver s2 127.0.0.1:1\n"));
    }
    let cfg = format!(
        "global\n\
         \tnbthread 1\n\
         \ttune.sndbuf.client 16384\n\
         defaults\n\
         \tmode http\n\
         \ttimeout connect 2s\n\
         \ttimeout client 3s\n\
         \ttimeout server 3s\n\
         \tlog LOG_ADDR local0\n\
         \toption dontlognull\n\
         \tlog-format \"b=%b s=%s Tw=%Tw Tc=%Tc Tr=%Tr Ta=%Ta ST=%ST B=%B ts=%ts r=%{{+Q}}r\"\n\
         listen stats\n\
         \tbind {addr}\n\
         \tstats enable\n\
         \tstats uri /stats\n\
         {extra}"
    );
    let run = Running::start(&cfg, &[addr]);

    // First fetch the full page to know its exact HTX size.
    let full = exchange(addr, b"GET /stats HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
    let full_b = expected_htx_bytes(&full, false);
    assert!(full_b > 200_000, "page should be large enough to stream across many buffers, got {full_b}");
    let full_line = run.next_log();
    let full_kv = parse_kv(&full_line);
    assert_eq!(full_kv.get("s"), Some(&"<STATS>"), "{full_line}");
    assert_eq!(full_kv["B"].parse::<u64>().unwrap(), full_b, "{full_line}");

    // Now open a connection, read only the first 100 bytes, and close with TCP RST.
    let mut c = TcpStream::connect(addr).expect("connect abort");
    c.set_read_timeout(Some(Duration::from_secs(3))).expect("timeout");
    // Shrink the client's receive buffer (and the send buffer of the proxy, in its config) so the proxy cannot push the entire page into the kernel queue at once.
    let _ = rustix::net::sockopt::set_socket_recv_buffer_size(&c, 4096);
    c.write_all(b"GET /stats HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n").expect("write");
    let mut head = [0u8; 100];
    c.read_exact(&mut head).expect("read first 100 bytes");
    let _ = rustix::net::sockopt::set_socket_linger(&c, Some(Duration::ZERO));
    drop(c);

    let abort_line = run.next_log();
    let kv = parse_kv(&abort_line);
    assert_eq!(kv.get("s"), Some(&"<STATS>"), "aborted page must log <STATS>: {abort_line}");
    assert!(kv["Tw"].parse::<i64>().unwrap() >= 0 && kv["Tc"].parse::<i64>().unwrap() >= 0 && kv["Tr"].parse::<i64>().unwrap() >= 0, "aborted page timers: {abort_line}");
    assert_eq!(kv.get("ST"), Some(&"200"), "{abort_line}");
    assert_eq!(kv.get("ts"), Some(&"LR"), "{abort_line}");
    let abort_b = kv["B"].parse::<u64>().unwrap();
    assert!(abort_b > 0 && abort_b < full_b, "aborted page must log partial bytes (0 < {abort_b} < {full_b}): {abort_line}");
}

#[test]
fn stats_post_incomplete_body_logs_stats_server_with_minus_one_timers_and_zero_bytes() {
    let addr = common::reserve_addr();
    let cfg = format!(
        "global\n\
         \tnbthread 1\n\
         defaults\n\
         \tmode http\n\
         \ttimeout connect 2s\n\
         \ttimeout client 3s\n\
         \ttimeout server 3s\n\
         \tlog LOG_ADDR local0\n\
         \toption dontlognull\n\
         \tlog-format \"b=%b s=%s Tw=%Tw Tc=%Tc Tr=%Tr Ta=%Ta ST=%ST B=%B ts=%ts r=%{{+Q}}r\"\n\
         listen stats\n\
         \tbind {addr}\n\
         \tstats enable\n\
         \tstats uri /stats\n\
         \tstats admin if TRUE\n"
    );
    let run = Running::start(&cfg, &[addr]);

    let mut c = TcpStream::connect(addr).expect("connect");
    c.write_all(b"POST /stats HTTP/1.1\r\nHost: x\r\nContent-Length: 30\r\nConnection: close\r\n\r\ns=s1&ac").expect("write");
    drop(c);

    let line = run.next_log();
    let kv = parse_kv(&line);
    assert_eq!(kv.get("s"), Some(&"<STATS>"), "aborted POST body must log <STATS>: {line}");
    assert_eq!((kv.get("Tw"), kv.get("Tc"), kv.get("Tr")), (Some(&"-1"), Some(&"-1"), Some(&"-1")), "{line}");
    assert_eq!(kv.get("ST"), Some(&"400"), "{line}");
    assert_eq!(kv.get("B"), Some(&"0"), "{line}");
    assert_eq!(kv.get("ts"), Some(&"LR"), "{line}");
}

/// A scrape of the Prometheus exporter is answered by its applet, `<PROMEX>` in `%s`
/// (HAProxy 3.5-dev11 built with the exporter), and `when(forwarded)` is not true of it.
#[test]
fn a_prometheus_scrape_logs_the_exporter_as_its_server() {
    let addr = common::reserve_addr();
    let cfg = format!(
        "global\n\
         \tnbthread 1\n\
         defaults\n\
         \tmode http\n\
         \ttimeout connect 2s\n\
         \ttimeout client 3s\n\
         \ttimeout server 3s\n\
         \tlog LOG_ADDR local0\n\
         \toption dontlognull\n\
         \tlog-format \"b=%b s=%s ST=%ST ts=%ts fwd=%[int(1),when(forwarded)] app=%[int(1),when(toapplet)]\"\n\
         frontend fe\n\
         \tbind {addr}\n\
         \thttp-request use-service prometheus-exporter if {{ path /metrics }}\n"
    );
    let run = Running::start(&cfg, &[addr]);
    let resp = exchange(addr, b"GET /metrics HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
    assert!(resp.starts_with(b"HTTP/1.1 200 "), "{:?}", String::from_utf8_lossy(&resp[..resp.len().min(80)]));
    assert_eq!(run.next_log(), "b=fe s=<PROMEX> ST=200 ts=LR fwd=- app=1");
}
