// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
//! T702: HTTP/1 differences the reg-tests found. Every expectation was run on `HAProxy`
//! 3.6-dev1 (`ALCYON_IT_ORACLE=/path/to/haproxy` runs this file on it).

use crate::common;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::process::{Command, Stdio};
use std::time::Duration;

fn binary() -> String {
    std::env::var("ALCYON_IT_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

struct Proxy {
    child: common::Alcyon,
    cfg: std::path::PathBuf,
}

impl Drop for Proxy {
    fn drop(&mut self) {
        common::stop(&mut self.child.0);
        let _ = std::fs::remove_file(&self.cfg);
    }
}

/// The proxy running `cfg` after the usual `defaults`; `fe` must be one of its binds.
fn proxy(name: &str, cfg: &str, fe: SocketAddr) -> Proxy {
    let path = std::env::temp_dir().join(format!("t702h-{name}-{}.cfg", std::process::id()));
    let defaults = "defaults\n  mode http\n  timeout connect 2s\n  timeout client 5s\n  timeout server 5s\n";
    std::fs::write(&path, format!("{defaults}{cfg}")).expect("write config");
    let child = common::Alcyon(Command::new(binary()).args(["-db", "-f"]).arg(&path).stdout(Stdio::null()).stderr(Stdio::null()).spawn().expect("spawn"));
    assert!(common::wait_listening(fe), "proxy not listening");
    Proxy { child, cfg: path }
}

/// Writes `request` and reads until the proxy closes, or nothing comes for two seconds.
fn exchange(fe: SocketAddr, request: &[u8]) -> String {
    let mut conn = TcpStream::connect(fe).expect("connect");
    conn.set_read_timeout(Some(Duration::from_secs(2))).expect("timeout");
    conn.write_all(request).expect("write");
    let mut got = Vec::new();
    let mut chunk = [0u8; 8192];
    while let Ok(n @ 1..) = conn.read(&mut chunk) {
        got.extend_from_slice(&chunk[..n]);
    }
    String::from_utf8_lossy(&got).into_owned()
}

/// `map_dom` and `map_dir` cut words where the `dom` and `dir` ACL matches do
/// (`pat_match_dom`, `pat_match_dir`): `:`, `/` and `?` too (`http-rules/map_redirect`).
#[test]
fn map_dom_and_map_dir_use_haproxys_delimiters() {
    let map = std::env::temp_dir().join(format!("t702h-{}.map", std::process::id()));
    std::fs::write(&map, "test1.example.com dom1\nstatic dir1\n").expect("write map");
    let fe = common::reserve_addr();
    let _p = proxy(
        "map",
        &format!(
            "frontend f\n  bind {fe}\n  http-request return status 200 hdr dom \"%[req.hdr(x-v),map_dom({m},none)]\" hdr dir \"%[req.hdr(x-v),map_dir({m},none)]\"\n",
            m = map.display()
        ),
        fe,
    );
    for (value, dom, dir) in [
        ("test1.example.com:1234", "dom1", "none"),
        ("test1.example.com/a", "dom1", "dom1"),
        ("test1.example.com?a", "dom1", "dom1"),
        ("www.test1.example.com", "dom1", "none"),
        ("test1.example.commons", "none", "none"),
        ("/a/static?x=1", "dir1", "dir1"),
        ("/a/static.css", "dir1", "none"),
        ("/a/statics", "none", "none"),
    ] {
        let got = exchange(fe, format!("GET / HTTP/1.1\r\nHost: a\r\nX-V: {value}\r\nConnection: close\r\n\r\n").as_bytes());
        assert!(got.contains(&format!("\r\ndom: {dom}\r\n")) && got.contains(&format!("\r\ndir: {dir}\r\n")), "{value}: {got}");
    }
    let _ = std::fs::remove_file(map);
}
