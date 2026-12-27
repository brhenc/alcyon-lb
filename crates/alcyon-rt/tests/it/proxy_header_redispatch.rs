// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! `send-proxy` and a connect that is tried again: each connection opens with the header its
//! own server's line asks for, once, whatever the line of the server tried before.
//! (`T281_ORACLE=<haproxy>` runs this file against it.)

use crate::common;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Stdio};
use std::sync::mpsc::{channel, Receiver};
use std::time::Duration;

const LONG: Duration = Duration::from_secs(8);
const V2: &[u8] = b"\r\n\r\n\0\r\nQUIT\n";

struct Proc(Child, PathBuf);

impl Drop for Proc {
    fn drop(&mut self) {
        common::stop(&mut self.0);
        let _ = std::fs::remove_dir_all(&self.1);
    }
}

/// A server that reports the first bytes of each connection. It closes the first `bad` ones
/// without an answer and answers the others.
fn server(bad: usize) -> (SocketAddr, Receiver<Vec<u8>>) {
    let l = TcpListener::bind("127.0.0.1:0").expect("server");
    let addr = l.local_addr().expect("address");
    let (tx, rx) = channel();
    std::thread::spawn(move || {
        for (i, c) in l.incoming().enumerate() {
            let Ok(mut c) = c else { break };
            c.set_read_timeout(Some(LONG)).expect("timeout");
            let mut got = Vec::new();
            let mut buf = [0u8; 4096];
            // The request ends in an empty line (a v2 header holds one too); a TLS hello has none.
            let whole = |got: &[u8]| {
                got.windows(4).position(|w| w == b"GET ").is_some_and(|at| got[at..].windows(4).any(|w| w == b"\r\n\r\n"))
            };
            while !whole(&got) && !(i < bad && got.contains(&0x16)) {
                match c.read(&mut buf) {
                    Ok(n @ 1..) => got.extend_from_slice(&buf[..n]),
                    _ => break,
                }
            }
            if i >= bad {
                let _ = c.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nConnection: close\r\n\r\nx");
            }
            if tx.send(got).is_err() {
                break;
            }
        }
    });
    (addr, rx)
}

/// One request through a backend of these lines; the status of the answer.
fn request(name: &str, mode: &str, backend: &str) -> String {
    let fe = common::reserve_addr();
    let dir = std::env::temp_dir().join(format!("pp-redisp-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("directory");
    let cfg = dir.join("cfg");
    std::fs::write(
        &cfg,
        format!(
            "global\n  nbthread 1\ndefaults\n  mode {mode}\n  timeout connect 200ms\n  timeout client 9s\n  timeout server 9s\n\
             frontend f\n  bind {fe}\n  default_backend b\nbackend b\n  balance roundrobin\n{backend}"
        ),
    )
    .expect("config");
    let bin = std::env::var_os("T281_ORACLE").unwrap_or_else(|| env!("CARGO_BIN_EXE_alcyon").into());
    let child = common::alcyon_command(bin)
        .args(["-db", "-f"])
        .arg(&cfg)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn");
    let _p = Proc(child, dir);
    assert!(common::wait_bound(&[fe], &[]), "the proxy listens");
    let mut c = TcpStream::connect(fe).expect("connect");
    c.set_read_timeout(Some(LONG)).expect("timeout");
    c.write_all(b"GET /k HTTP/1.1\r\nhost: h\r\nconnection: close\r\n\r\n").expect("send");
    let mut all = Vec::new();
    let _ = c.read_to_end(&mut all);
    String::from_utf8_lossy(all.get(9..12).unwrap_or(b"")).into_owned()
}

/// What a connection opened with: its PROXY headers, then the request, or a TLS hello.
fn opening(got: &[u8]) -> String {
    let mut rest = got;
    let mut out = String::new();
    loop {
        if rest.starts_with(b"PROXY TCP4 ") {
            let end = rest.windows(2).position(|w| w == b"\r\n").expect("the header's end");
            rest = &rest[end + 2..];
            out.push_str("v1 ");
        } else if rest.starts_with(V2) {
            rest = &rest[16 + usize::from(u16::from_be_bytes([rest[14], rest[15]]))..];
            out.push_str("v2 ");
        } else {
            break;
        }
    }
    out.push_str(match rest.first() {
        Some(0x16) => "tls",
        Some(_) if rest.starts_with(b"GET /k HTTP/1.1\r\n") => "GET",
        _ => "?",
    });
    out
}

/// The first server refuses; the second gets its own header and the whole request.
#[test]
fn a_redispatched_request_opens_with_the_header_of_its_new_server() {
    let words = [("", ""), ("send-proxy", "v1 "), ("send-proxy-v2", "v2 ")];
    for mode in ["http", "tcp"] {
        for (i, (first, _)) in words.iter().enumerate() {
            for (k, (second, header)) in words.iter().enumerate() {
                let (live, seen) = server(0);
                let dead = common::reserve_addr();
                let status = request(
                    &format!("{mode}{i}{k}"),
                    mode,
                    &format!("  retries 1\n  option redispatch 1\n  server s1 {dead} {first}\n  server s2 {live} {second}\n"),
                );
                let got = seen.recv_timeout(LONG).expect("a connection");
                assert_eq!((opening(&got), status.as_str()), (format!("{header}GET"), "200"), "{mode} {first:?} then {second:?}");
            }
        }
    }
}

/// A TLS server gets the header ahead of the hello each time it is tried.
#[test]
fn a_retried_tls_handshake_opens_with_the_header_again() {
    for mode in ["http", "tcp"] {
        let (tls, seen) = server(9);
        request(&format!("tls{mode}"), mode, &format!("  retries 1\n  server s1 {tls} send-proxy ssl verify none\n"));
        for attempt in ["first", "second"] {
            let got = seen.recv_timeout(LONG).expect(attempt);
            assert_eq!(opening(&got), "v1 tls", "{mode}, {attempt} connection");
        }
    }
}

/// A request sent again (`retry-on`) has the header once.
#[test]
fn a_request_sent_again_has_the_header_once() {
    for (i, word) in ["send-proxy", "send-proxy-v2"].iter().enumerate() {
        let (live, seen) = server(1);
        let status = request(&format!("l7{i}"), "http", &format!("  retries 1\n  retry-on empty-response\n  server s1 {live} {word}\n"));
        let header = ["v1 GET", "v2 GET"][i];
        for attempt in ["first", "second"] {
            let got = seen.recv_timeout(LONG).expect(attempt);
            assert_eq!(opening(&got), header, "{word}, {attempt} connection");
        }
        assert_eq!(status, "200", "{word}");
    }
}
