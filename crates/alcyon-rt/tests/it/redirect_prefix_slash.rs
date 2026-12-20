// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
//! `http-request redirect prefix /` (HAProxy 3.5-dev14, `BUG/MINOR: http-ana: don't emit a
//! network-path Location for a "/" redirect prefix`): a prefix of `/` must not duplicate the
//! leading slash of the request's path, so the `Location` is a path reference, not a
//! network-path reference (`//redir` would be read as host `redir`). Non-`/` prefixes are
//! untouched.
//!
//! Every expected value was measured on the oracle (2026-12-08): a 302 answer is
//! `content-length: 0`, `location: <loc>`, `cache-control: no-cache` (302/303/307 only);
//! a 301 answer has no `cache-control`. Set `T281_ORACLE=/path/to/haproxy` to run these
//! tests against `HAProxy`: they all pass there.

use crate::common;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::process::{Child, Command, Stdio};
use std::time::Duration;
use tempfile::NamedTempFile;

struct Alcyon {
    child: Child,
    _cfg: NamedTempFile,
}

impl Drop for Alcyon {
    fn drop(&mut self) {
        common::stop(&mut self.child);
    }
}

/// The binary under test: the oracle when `T281_ORACLE` is set.
fn bin() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

fn start(rules: &str) -> (Alcyon, SocketAddr) {
    let fe = common::reserve_addr();
    let text = format!(
        "defaults\n  mode http\n  timeout client 5s\n  timeout connect 5s\n  timeout server 5s\n\
         frontend f\n  bind {fe}\n{rules}  default_backend b\nbackend b\n  http-request return status 200\n"
    );
    let mut f = NamedTempFile::new().expect("tmp");
    f.write_all(text.as_bytes()).expect("write cfg");
    let child = Command::new(bin())
        .arg("-f")
        .arg(f.path())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn");
    let alcyon = Alcyon { child, _cfg: f };
    assert!(common::wait_listening(fe), "never listened with:\n{text}");
    (alcyon, fe)
}

/// The head of the answer to `GET <target>` with `Host: <host>`.
fn head(fe: SocketAddr, target: &str, host: &str) -> String {
    let mut c = TcpStream::connect(fe).expect("connect");
    c.set_read_timeout(Some(Duration::from_secs(3))).ok();
    let hdr = if host.is_empty() { String::new() } else { format!("Host: {host}\r\n") };
    c.write_all(format!("GET {target} HTTP/1.1\r\n{hdr}\r\n").as_bytes()).expect("send");
    let mut got = Vec::new();
    let mut chunk = [0u8; 4096];
    while !got.windows(4).any(|w| w == b"\r\n\r\n") {
        match c.read(&mut chunk) {
            Ok(n) if n > 0 => got.extend_from_slice(&chunk[..n]),
            _ => break,
        }
    }
    String::from_utf8_lossy(&got).into_owned()
}

const NC: &str = "cache-control: no-cache\r\n";

fn redirect(status: &str, location: &str, nc: bool) -> String {
    format!("HTTP/1.1 {status}\r\ncontent-length: 0\r\nlocation: {location}\r\n{}\r\n", if nc { NC } else { "" })
}

fn start_prefix_slash() -> (Alcyon, SocketAddr) {
    start("\
  http-request redirect prefix / code 302 if { path_beg /redir }\n\
  http-request redirect prefix /sub code 302 if { path_beg /subtest }\n\
  http-request return status 200\n")
}

#[test]
fn prefix_slash_does_not_duplicate_leading_slash() {
    let (_alcyon, fe) = start_prefix_slash();
    assert_eq!(
        head(fe, "/redir", "h.example"),
        redirect("302 Found", "/redir", true),
    );
}

#[test]
fn prefix_slash_keeps_query_without_double_slash() {
    let (_alcyon, fe) = start_prefix_slash();
    assert_eq!(
        head(fe, "/redir?a=1", "h.example"),
        redirect("302 Found", "/redir?a=1", true),
    );
}

#[test]
fn non_slash_prefix_still_prepends() {
    let (_alcyon, fe) = start_prefix_slash();
    assert_eq!(
        head(fe, "/subtest", "h.example"),
        redirect("302 Found", "/sub/subtest", true),
    );
}

#[test]
fn prefix_slash_root_path_emits_slash() {
    let (_alcyon, fe) = start("\
  http-request redirect prefix / code 301 if { path / }\n\
  http-request return status 200\n");
    assert_eq!(
        head(fe, "/", "h.example"),
        redirect("301 Moved Permanently", "/", false),
    );
}
