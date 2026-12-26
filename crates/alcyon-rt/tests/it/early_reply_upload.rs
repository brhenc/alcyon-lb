// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! A reply of the proxy's own to a request whose body has not all come (T704, VV-9): it is
//! logged when it is sent, and the connection then takes and drops the rest of the body until it
//! ends or `timeout client` passes without a byte of it, whether or not the reply says `close`.
//! And `timeout client` during a wait for the body is answered as the wait's own limit is.
//!
//! Set `T281_ORACLE=/path/to/haproxy` to run every row against the HAProxy oracle.

use crate::common;

use std::io::{Read, Write};
use std::net::{Shutdown, SocketAddr, TcpStream, UdpSocket};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

struct Proc(Child, #[allow(dead_code)] tempfile::NamedTempFile);

impl Drop for Proc {
    fn drop(&mut self) {
        common::stop(&mut self.0);
    }
}

/// `timeout client`, in ms.
const T: u128 = 1000;

/// A frontend `f` with `rules`, its address and the socket its log lines come to:
/// `<backend>/<server> <Tt> <status> <termination state> <Tq>`.
fn start(rules: &str) -> (Proc, SocketAddr, UdpSocket) {
    start_with(rules, "127.0.0.1:1")
}

/// The same, with the address of the backend's server.
fn start_with(rules: &str, server: &str) -> (Proc, SocketAddr, UdpSocket) {
    let fe = common::reserve_addr();
    let log = UdpSocket::bind("127.0.0.1:0").expect("log");
    log.set_read_timeout(Some(Duration::from_secs(5))).expect("timeout");
    let cfg = tempfile::NamedTempFile::new().expect("cfg");
    let text = format!(
        "global\n  log {} local0\ndefaults\n  mode http\n  log global\n  log-format \"%b/%s %Tt %ST %ts %Tq\"\n\
         \x20 timeout connect 1s\n  timeout client {T}ms\n  timeout server 5s\n\
         frontend f\n  bind {fe}\n{rules}\n  default_backend b\nbackend b\n  server s {server}\n",
        log.local_addr().expect("addr")
    );
    std::fs::write(cfg.path(), text).expect("write");
    let bin = std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string());
    let child = Command::new(bin).arg("-db").arg("-f").arg(cfg.path()).stdout(Stdio::null()).stderr(Stdio::null()).spawn().expect("spawn");
    common::wait_listening(fe);
    (Proc(child, cfg), fe, log)
}

/// The next log line of a request: name, total time, status and termination state.
fn line(log: &UdpSocket) -> (String, u128, String) {
    let (n, tt, st, _) = line_with_tq(log);
    (n, tt, st)
}

/// The same, and the time the request took to come.
fn line_with_tq(log: &UdpSocket) -> (String, u128, String, i64) {
    let mut b = [0u8; 1024];
    loop {
        let n = log.recv(&mut b).expect("a log line");
        let text = String::from_utf8_lossy(&b[..n]).into_owned();
        let f: Vec<&str> = text.split("]: ").nth(1).expect("a message").split_whitespace().collect();
        // (Not the connection `wait_listening` made.)
        if f[2] != "0" && f[2] != "400" || f[3] == "cR" {
            return (f[0].into(), f[1].parse().expect("Tt"), f[2..4].join(" "), f[4].parse().expect("Tq"));
        }
    }
}

/// Sends the head of an upload of 100 bytes and three of them.
fn upload(fe: SocketAddr, path: &str, extra: &str) -> TcpStream {
    let mut s = TcpStream::connect(fe).expect("connect");
    s.set_read_timeout(Some(Duration::from_secs(5))).expect("timeout");
    s.write_all(format!("POST {path} HTTP/1.1\r\nhost: a\r\n{extra}content-length: 100\r\n\r\nabc").as_bytes()).expect("write");
    s
}

/// What comes until the connection closes.
fn rest(s: &mut TcpStream) -> String {
    let mut b = Vec::new();
    let _ = s.read_to_end(&mut b);
    String::from_utf8_lossy(&b).into_owned()
}

const REPLIES: &str = "  http-request return status 200 content-type text/plain string hello hdr connection close if { path /hdr }\n\
                       \x20 http-request deny if { path /deny }\n  http-request redirect location /x if { path /redir }";

#[test]
fn the_reply_is_logged_when_it_is_sent_and_the_upload_is_taken_until_the_client_timeout() {
    let (_p, fe, log) = start(REPLIES);
    for (path, extra, status) in
        [("/deny", "", "403 PR"), ("/deny", "connection: close\r\n", "403 PR"), ("/hdr", "", "200 LR"), ("/redir", "connection: close\r\n", "302 LR")]
    {
        let t = Instant::now();
        let mut s = upload(fe, path, extra);
        let (_, tt, st) = line(&log);
        assert_eq!(st, status, "{path} {extra:?}");
        assert!(tt < T / 2, "{path} {extra:?}: logged as {tt} ms long");
        // A byte of the body in between is progress: the time starts again.
        std::thread::sleep(Duration::from_millis(500));
        s.write_all(b"d").expect("the upload is taken");
        let got = rest(&mut s);
        assert!(got.starts_with(&format!("HTTP/1.1 {}", &status[..3])), "{path}: {got:?}");
        let ms = t.elapsed().as_millis();
        assert!((500 + T - 100..500 + 2 * T).contains(&ms), "{path} {extra:?}: closed after {ms} ms");
    }
}

#[test]
fn a_connection_that_is_to_close_does_when_the_upload_ends_or_the_client_leaves() {
    let (_p, fe, _log) = start(REPLIES);
    for leaves in [false, true] {
        let t = Instant::now();
        let mut s = upload(fe, "/hdr", "");
        std::thread::sleep(Duration::from_millis(200));
        if leaves {
            s.shutdown(Shutdown::Write).expect("shutdown");
        } else {
            s.write_all(&[b'x'; 97]).expect("write");
        }
        assert!(rest(&mut s).ends_with("hello"));
        let ms = t.elapsed().as_millis();
        assert!((200..T - 100).contains(&ms), "leaves {leaves}: closed after {ms} ms");
    }
}

#[test]
fn a_kept_connection_serves_the_next_request_after_the_upload() {
    let (_p, fe, log) = start(REPLIES);
    let mut s = upload(fe, "/deny", "");
    assert_eq!(line(&log).2, "403 PR");
    s.write_all(&[&[b'x'; 97][..], b"GET /redir HTTP/1.1\r\nhost: a\r\nconnection: close\r\n\r\n"].concat()).expect("write");
    let got = rest(&mut s);
    assert!(got.contains("HTTP/1.1 302"), "{got:?}");
    let (_, tt, st) = line(&log);
    assert_eq!(st, "302 LR");
    assert!(tt < T / 2, "{tt}");
}

#[test]
fn the_client_timeout_ends_a_wait_for_the_body() {
    for (rules, name, status) in [
        ("  option http-buffer-request\n  http-after-response set-header x-after 1", "f/<NOSRV>", "408"),
        ("  http-request wait-for-body time 20s\n  http-after-response set-header x-after 1", "f/<NOSRV>", "408"),
        // The wait is over without an error, and the client's side is still in one.
        ("  http-request wait-for-body time 20s no-fail\n  http-after-response set-header x-after 1", "b/<NOSRV>", "400"),
    ] {
        let (_p, fe, log) = start(rules);
        let t = Instant::now();
        let mut s = upload(fe, "/", "");
        let (n, tt, st, tq) = line_with_tq(&log);
        assert!(if status == "400" { tq >= 800 } else { tq == -1 }, "{rules}: Tq {tq}");
        assert_eq!((n.as_str(), st.as_str()), (name, format!("{status} cR").as_str()), "{rules}");
        assert!((T - 100..2 * T - 200).contains(&tt), "{rules}: {tt}");
        let got = rest(&mut s);
        assert!(got.starts_with(&format!("HTTP/1.1 {status}")) && got.contains("x-after: 1\r\n"), "{rules}: {got:?}");
        let ms = t.elapsed().as_millis();
        assert!((2 * T - 200..3 * T).contains(&ms), "{rules}: closed after {ms} ms");
    }
}

/// The request that was answered 408 is over: what its client does next (it leaves, ends its
/// side, or sends the missing bytes and another request) does not take it to a server (T717,
/// found by HAProxy's `http-messaging/http_request_buffer.vtc`).
#[test]
fn a_request_refused_at_the_client_timeout_never_reaches_a_server() {
    for rule in ["  option http-buffer-request", "  http-request wait-for-body time 5s"] {
        let server = std::net::TcpListener::bind("127.0.0.1:0").expect("server");
        server.set_nonblocking(true).expect("nonblocking");
        let (_p, fe, log) = start_with(rule, &server.local_addr().expect("addr").to_string());
        for what in ["leaves", "ends its side", "sends the rest", "sends the rest and more"] {
            let mut s = upload(fe, "/", "");
            let mut b = [0u8; 1024];
            let n = s.read(&mut b).expect("the 408");
            assert!(b[..n].starts_with(b"HTTP/1.1 408"), "{rule}, {what}: {}", String::from_utf8_lossy(&b[..n]));
            assert_eq!(line(&log).2, "408 cR", "{rule}, {what}");
            let mut more = vec![b'x'; 97];
            // (HAProxy may have closed already: a failed write is fine.)
            match what {
                "leaves" => drop(s),
                "ends its side" => drop(s.shutdown(Shutdown::Write).map(|()| rest(&mut s))),
                _ => {
                    if what.ends_with("more") {
                        more.extend_from_slice(b"GET /2 HTTP/1.1\r\nhost: a\r\n\r\n");
                    }
                    let _ = s.write_all(&more);
                    let _ = s.read(&mut b);
                }
            }
            std::thread::sleep(Duration::from_millis(200));
            assert!(server.accept().is_err(), "{rule}: the client {what}, and a server is connected to");
        }
    }
}

fn frame(kind: u8, flags: u8, sid: u32, payload: &[u8]) -> Vec<u8> {
    let mut f = u32::try_from(payload.len()).expect("length").to_be_bytes()[1..].to_vec();
    f.extend([kind, flags]);
    f.extend(sid.to_be_bytes());
    f.extend(payload);
    f
}

#[test]
fn the_client_timeout_of_an_http2_stream_waiting_for_its_body_is_answered() {
    for (rule, status) in [("", "408"), (" no-fail", "400")] {
        let (_p, fe, log) = start(&format!("  http-request wait-for-body time 20s{rule}"));
        let mut s = TcpStream::connect(fe).expect("connect");
        s.set_read_timeout(Some(Duration::from_secs(5))).expect("timeout");
        let head = frame(1, 4, 1, b"\x83\x86\x84\x41\x01x\x0f\x0d\x03100");
        s.write_all(&[b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec(), frame(4, 0, 0, b""), head, frame(0, 0, 1, b"abc")].concat()).expect("write");
        let mut seen = Vec::new();
        loop {
            let mut h = [0u8; 9];
            s.read_exact(&mut h).expect("a frame");
            let mut p = vec![0; usize::from(h[1]) << 8 | usize::from(h[2])];
            s.read_exact(&mut p).expect("its payload");
            match h[3] {
                // `:status`: indexed (400 is 0x8c), or a literal on the indexed name.
                1 => seen.push(if p[0] == 0x8c { "400".into() } else { String::from_utf8_lossy(&p[2..5]).into_owned() }),
                3 => {
                    seen.push(format!("rst {}", p[3]));
                    break;
                }
                _ => {}
            }
        }
        assert_eq!(seen, [status, "rst 0"], "{rule:?}");
        assert_eq!(line(&log).2, format!("{status} cR"), "{rule:?}");
    }
}
