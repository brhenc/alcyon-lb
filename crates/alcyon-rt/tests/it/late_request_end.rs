// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! How an HTTP/2 upload ends once its response is out whole (T682): its last frame comes late,
//! or never.
//!
//! Measured on `HAProxy 3.6-dev1-c28e778eb` (`T682_ORACLE=/path/to/haproxy` runs these against
//! it), whether or not the request's `content-length` was reached before the response:
//!
//! ```text
//! END_STREAM, with or without DATA before it   200 --, the server hears the whole body
//! the client closes, or resets the stream      200 CL, the server connection is reset
//! nothing                                      200 cL at `timeout client`, the server
//!                                              connection closed
//! DATA, the server gone behind its response    200 SL at the write that fails, RST_STREAM
//!                                              NO_ERROR
//! ```
//!
//! With the length reached, Alcyon did none of the three: the stream and its server connection
//! stayed for as long as the process, and any client could pile them up. With it not reached,
//! what came after the response was dropped, and the stream waited for `timeout client`.

use crate::common;
use crate::h3_mux_trailers::{data_frame, request, Client};

use std::io::{ErrorKind, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{channel, Receiver};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

fn binary() -> String {
    std::env::var("T682_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

/// What the server read of a request's body, and whether its connection ended by a reset.
type Heard = (String, bool);

/// Whether a reader always sees the end alone when a reset follows a FIN at once. Elsewhere the
/// reset is reported if it is there before the read.
const END_HIDES_A_RESET: bool = cfg!(target_os = "linux");

/// A server that answers as soon as it has `abcdef`, reads on to the end of the connection, and
/// tells what it heard; or, if it `leaves`, closes right behind its answer.
fn backend(leaves: bool) -> (u16, Receiver<Heard>) {
    let (tx, rx) = channel();
    let l = TcpListener::bind("127.0.0.1:0").expect("bind backend");
    let port = l.local_addr().expect("addr").port();
    thread::spawn(move || {
        for mut c in l.incoming().flatten() {
            let tx = tx.clone();
            thread::spawn(move || {
                c.set_read_timeout(Some(Duration::from_secs(20))).ok();
                let (mut heard, mut tmp, mut answered) = (Vec::new(), [0u8; 4096], false);
                let reset = loop {
                    match c.read(&mut tmp) {
                        Ok(0) => break false,
                        Ok(n) => heard.extend_from_slice(&tmp[..n]),
                        Err(e) => break e.kind() == ErrorKind::ConnectionReset,
                    }
                    if !answered && heard.windows(6).any(|w| w == b"abcdef") {
                        answered = true;
                        let _ = c.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
                        if leaves {
                            break false;
                        }
                    }
                };
                let text = String::from_utf8_lossy(&heard);
                let _ = tx.send((text.split_once("\r\n\r\n").map_or("", |(_, b)| b).to_string(), reset));
            });
        }
    });
    (port, rx)
}

struct Proxy {
    child: Child,
    port: u16,
    quic: u16,
    heard: Receiver<Heard>,
    log: Arc<Mutex<String>>,
    _dir: tempfile::TempDir,
}

/// The soft stop waits for the streams there are: one left behind fails the test here too.
impl Drop for Proxy {
    fn drop(&mut self) {
        common::stop(&mut self.child);
    }
}

fn start() -> Proxy {
    start_with(false, false)
}

fn start_with(server_leaves: bool, h3: bool) -> Proxy {
    let (be, heard) = backend(server_leaves);
    let dir = tempfile::TempDir::new().expect("dir");
    let cfg = dir.path().join("c.cfg");
    let (port, quic) = (common::reserve_port(), common::reserve_port());
    let crt = format!("{}/../../examples/certs/localhost.pem", env!("CARGO_MANIFEST_DIR"));
    let h3 = if h3 { format!("\tbind quic4@127.0.0.1:{quic} ssl crt {crt} alpn h3\n") } else { String::new() };
    let text = format!(
        "global\n\tnbthread 1\n\
         defaults\n\tmode http\n\tlog stderr format raw local0\n\tlog-format \"end %ST %ts\"\n\
         \ttimeout connect 3s\n\ttimeout client 1s\n\ttimeout server 10s\n\n\
         frontend fe\n\tbind 127.0.0.1:{port} proto h2\n{h3}\tdefault_backend be\n\n\
         backend be\n\tserver s1 127.0.0.1:{be} pool-max-conn 0\n"
    );
    std::fs::write(&cfg, text).expect("write config");
    let mut child = Command::new(binary()).arg("-f").arg(&cfg).arg("-db").stdout(Stdio::null()).stderr(Stdio::piped()).spawn().expect("spawn");
    let log = Arc::new(Mutex::new(String::new()));
    let (mut err, sink) = (child.stderr.take().expect("stderr"), Arc::clone(&log));
    thread::spawn(move || {
        let mut tmp = [0u8; 4096];
        while let Ok(n @ 1..) = err.read(&mut tmp) {
            sink.lock().expect("log").push_str(&String::from_utf8_lossy(&tmp[..n]));
        }
    });
    assert!(common::wait_listening(([127, 0, 0, 1], port).into()), "the proxy never listened on {port}");
    Proxy { child, port, quic, heard, log, _dir: dir }
}

const DATA: u8 = 0;
const HEADERS: u8 = 1;
const RST_STREAM: u8 = 3;
const SETTINGS: u8 = 4;
const END_STREAM: u8 = 1;

fn frame(kind: u8, flags: u8, stream: u32, payload: &[u8]) -> Vec<u8> {
    let mut f = u32::try_from(payload.len()).expect("length").to_be_bytes()[1..].to_vec();
    f.extend([kind, flags]);
    f.extend(stream.to_be_bytes());
    f.extend(payload);
    f
}

/// The request's head and `abcdef`, sent; back once the response is in.
fn upload(p: &Proxy, content_length: Option<&str>) -> TcpStream {
    let mut head = Vec::new();
    for (name, value) in [(":method", "PUT"), (":scheme", "http"), (":path", "/"), (":authority", "x")].into_iter().chain(content_length.map(|v| ("content-length", v))) {
        for s in [name, value] {
            if s == name {
                head.push(0);
            }
            head.push(u8::try_from(s.len()).expect("short"));
            head.extend(s.as_bytes());
        }
    }
    let mut c = TcpStream::connect(("127.0.0.1", p.port)).expect("connect");
    c.set_read_timeout(Some(Duration::from_secs(5))).expect("timeout");
    let hello = [b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec(), frame(SETTINGS, 0, 0, &[]), frame(HEADERS, 4, 1, &head), frame(DATA, 0, 1, b"abcdef")];
    c.write_all(&hello.concat()).expect("send");
    let (mut got, mut tmp) = (Vec::new(), [0u8; 4096]);
    let end = frame(DATA, END_STREAM, 1, b"");
    // `ok`, whose frame ends the stream or is followed by an empty one that does.
    while !(got.windows(11).any(|w| w == frame(DATA, END_STREAM, 1, b"ok")) || got.windows(9).any(|w| w == end)) {
        let n = c.read(&mut tmp).expect("the response");
        assert!(n > 0, "closed after {got:?}");
        got.extend_from_slice(&tmp[..n]);
    }
    c
}

/// The log line that ends the request and what its server heard, and how long that took. The
/// probe that waited for the listener has a line too, `end 0 PR`.
fn ended(p: &Proxy) -> (String, Heard, Duration) {
    let since = Instant::now();
    let line = loop {
        let log = p.log.lock().expect("log").clone();
        if let Some(l) = log.lines().find(|l| l.starts_with("end 200 ")) {
            break l.to_string();
        }
        assert!(since.elapsed() < Duration::from_secs(4), "the stream never ended; log: {log:?}");
        thread::sleep(Duration::from_millis(5));
    };
    let took = since.elapsed();
    (line, p.heard.recv_timeout(Duration::from_secs(4)).expect("the server connection ended"), took)
}

/// The length given is reached before the response, is not, or there is none.
const LENGTHS: [Option<&str>; 3] = [Some("6"), Some("9"), None];

#[test]
fn h2_a_late_end_of_stream_ends_the_stream() {
    for (length, rest, body) in [
        (Some("6"), "", "abcdef"),
        (Some("9"), "ghi", "abcdefghi"),
        (None, "", "6\r\nabcdef\r\n0\r\n\r\n"),
        (None, "ghi", "6\r\nabcdef\r\n3\r\nghi\r\n0\r\n\r\n"),
    ] {
        for delay in [0, 200] {
            let p = start();
            let mut c = upload(&p, length);
            thread::sleep(Duration::from_millis(delay));
            if !rest.is_empty() {
                c.write_all(&frame(DATA, 0, 1, rest.as_bytes())).expect("the rest");
            }
            c.write_all(&frame(DATA, END_STREAM, 1, b"")).expect("the end");
            let (line, heard, took) = ended(&p);
            assert_eq!((line.as_str(), heard.0.as_str()), ("end 200 --", body), "{length:?}, {rest:?}, {delay} ms");
            assert!(took < Duration::from_millis(700), "{length:?}, {rest:?}: {took:?}");
        }
    }
}

#[test]
fn h2_a_client_that_leaves_ends_the_stream() {
    for length in LENGTHS {
        let p = start();
        drop(upload(&p, length));
        let (line, heard, took) = ended(&p);
        assert_eq!((line.as_str(), heard.1), ("end 200 CL", true), "{length:?}");
        assert!(took < Duration::from_millis(700), "{length:?}: {took:?}");
    }
}

#[test]
fn h2_a_reset_ends_the_stream() {
    for length in LENGTHS {
        let p = start();
        let mut c = upload(&p, length);
        c.write_all(&frame(RST_STREAM, 0, 1, &8u32.to_be_bytes())).expect("reset");
        let (line, heard, took) = ended(&p);
        assert_eq!((line.as_str(), heard.1), ("end 200 CL", true), "{length:?}");
        assert!(took < Duration::from_millis(700), "{length:?}: {took:?}");
    }
}

#[test]
fn h2_a_silent_client_is_waited_for_until_timeout_client() {
    for length in LENGTHS {
        let p = start();
        let _c = upload(&p, length);
        let (line, heard, took) = ended(&p);
        assert_eq!((line.as_str(), heard.1 && END_HIDES_A_RESET), ("end 200 cL", false), "{length:?}");
        assert!(took > Duration::from_millis(700), "{length:?}: {took:?}");
    }
}

#[test]
fn h2_a_server_gone_behind_its_response_ends_the_upload() {
    for length in [Some("9000000"), None] {
        let p = start_with(true, false);
        let mut c = upload(&p, length);
        c.set_read_timeout(Some(Duration::from_millis(20))).expect("timeout");
        let (mut got, mut tmp, since) = (Vec::new(), [0u8; 4096], Instant::now());
        let reset = frame(RST_STREAM, 0, 1, &0u32.to_be_bytes());
        while !got.windows(reset.len()).any(|w| w == reset) {
            assert!(since.elapsed() < Duration::from_millis(700), "{length:?}: no RST_STREAM NO_ERROR in {got:?}");
            c.write_all(&frame(DATA, 0, 1, b"ghi")).expect("the connection stays");
            if let Ok(n) = c.read(&mut tmp) {
                got.extend_from_slice(&tmp[..n]);
            }
        }
        assert_eq!(ended(&p).0, "end 200 SL", "{length:?}");
    }
}

/// [`upload`] over HTTP/3.
fn upload_h3(p: &Proxy, content_length: Option<&str>) -> (Client, alcyon_quic::quinn_proto::StreamId) {
    let mut c = Client::connect(([127, 0, 0, 1], p.quic).into());
    let length = content_length.map(|v| (b"content-length".as_slice(), v.as_bytes()));
    let mut head = request(b"PUT", b"/", length.as_slice());
    head.extend(data_frame(b"abcdef"));
    let id = c.open(&head, false);
    assert!(c.response(id, Duration::from_secs(5)).fin, "{content_length:?}: no whole response");
    (c, id)
}

/// [`ended`], the connection driven meanwhile.
fn ended_h3(p: &Proxy, c: &mut Client) -> (String, Heard, Duration) {
    let since = Instant::now();
    while since.elapsed() < Duration::from_secs(4) && !p.log.lock().expect("log").contains("end 200 ") {
        c.step();
    }
    let took = since.elapsed();
    let (line, heard, _) = ended(p);
    (line, heard, took)
}

#[test]
fn h3_a_late_end_of_stream_ends_the_stream() {
    for (length, rest, body) in [(Some("6"), "", "abcdef"), (Some("9"), "ghi", "abcdefghi"), (None, "", "6\r\nabcdef\r\n0\r\n\r\n"), (None, "ghi", "6\r\nabcdef\r\n3\r\nghi\r\n0\r\n\r\n")] {
        let p = start_with(false, true);
        let (mut c, id) = upload_h3(&p, length);
        if !rest.is_empty() {
            c.write(id, &data_frame(rest.as_bytes()));
        }
        c.finish(id);
        let (line, heard, took) = ended_h3(&p, &mut c);
        assert_eq!((line.as_str(), heard.0.as_str()), ("end 200 --", body), "{length:?}, {rest:?}");
        assert!(took < Duration::from_millis(700), "{length:?}, {rest:?}: {took:?}");
    }
}

#[test]
fn h3_a_client_that_leaves_ends_the_stream() {
    for length in LENGTHS {
        let p = start_with(false, true);
        drop(upload_h3(&p, length));
        let (line, heard, took) = ended(&p);
        assert_eq!((line.as_str(), heard.1), ("end 200 CL", true), "{length:?}");
        assert!(took < Duration::from_millis(700), "{length:?}: {took:?}");
    }
}

#[test]
fn h3_a_reset_ends_the_stream() {
    for length in LENGTHS {
        let p = start_with(false, true);
        let (mut c, id) = upload_h3(&p, length);
        c.conn.send_stream(id).reset(0x10c_u32.into()).expect("reset");
        let (line, heard, took) = ended_h3(&p, &mut c);
        assert_eq!((line.as_str(), heard.1), ("end 200 CL", true), "{length:?}");
        assert!(took < Duration::from_millis(700), "{length:?}: {took:?}");
    }
}

#[test]
fn h3_a_silent_client_is_waited_for_until_timeout_client() {
    for length in LENGTHS {
        let p = start_with(false, true);
        let (mut c, _) = upload_h3(&p, length);
        let (line, heard, took) = ended_h3(&p, &mut c);
        assert_eq!((line.as_str(), heard.1 && END_HIDES_A_RESET), ("end 200 cL", false), "{length:?}");
        assert!(took > Duration::from_millis(700), "{length:?}: {took:?}");
    }
}

#[test]
fn h3_a_server_gone_behind_its_response_ends_the_upload() {
    for length in [Some("9000000"), None] {
        let p = start_with(true, true);
        let (mut c, id) = upload_h3(&p, length);
        let since = Instant::now();
        while !p.log.lock().expect("log").contains("end 200 ") && since.elapsed() < Duration::from_millis(700) {
            // Refused once the proxy asks for no more of it (STOP_SENDING).
            let _ = c.conn.send_stream(id).write(&data_frame(b"ghi"));
            c.step();
        }
        assert_eq!(ended(&p).0, "end 200 SL", "{length:?}");
        assert!(since.elapsed() < Duration::from_millis(900), "{length:?}: {:?}", since.elapsed());
    }
}
