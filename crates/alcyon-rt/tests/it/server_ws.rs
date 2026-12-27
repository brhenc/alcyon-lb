// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
//! T705: the server keyword `ws { auto | h1 | h2 }`, the protocol a WebSocket goes to the server
//! over, and which connection it may take. Every row was measured on `HAProxy` 3.6-dev1
//! (`T705_ORACLE=/path/to/haproxy` runs this file on it).

use crate::common;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::process::{Command, Stdio};
use std::time::Duration;

/// Any certificate: nothing verifies it.
const CRT: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/ssl_f_common.pem");
const DEFAULTS: &str = "defaults\n  mode http\n  timeout connect 2s\n  timeout client 5s\n  timeout server 5s\n  http-reuse always\n";
const UPGRADE: &str = "Upgrade: websocket\r\n";
const WS: &str = "Connection: upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n";

/// The words of a `server` line (`T`: over TLS), and what each request of a client goes over:
/// ordinary, WebSocket, ordinary, WebSocket, `Upgrade` without `Connection`. `1` and `2` are the
/// protocol, the letter the server connection.
const ROWS: &[(&str, &str)] = &[
    ("", "1a 1a 1a 1a 1a"),
    ("ws auto", "1a 1a 1a 1a 1a"),
    ("ws h1", "1a 1a 1a 1a 1a"),
    ("ws h2", "1a 2b 1a 2c 2d"),
    ("proto h2", "2a 2a 2a 2a 2a"),
    ("proto h2 ws h1", "2a 1b 2a 1c 1d"),
    ("proto h2 ws h2", "2a 2a 2a 2a 2a"),
    ("proto h1 ws h2", "1a 2b 1a 2c 2d"),
    ("T", "1a 1a 1a 1a 1a"),
    ("T ws h2", "1a 2b 1a 2c 2d"),
    ("T ws h1", "1a 1a 1a 1a 1a"),
    ("T proto h2", "2a 2a 2a 2a 2a"),
    ("T alpn h2,http/1.1", "2a 2a 2a 2a 2a"),
    ("T alpn h2,http/1.1 ws h1", "2a 1b 2a 1c 1d"),
    ("T alpn h2,http/1.1 ws h2", "2a 2b 2a 2c 2d"),
    ("T alpn h2", "2a 2a 2a 2a 2a"),
    ("T alpn h2 ws h1", "2a 1b 2a 1c 1d"),
    ("T alpn h2 ws h2", "2a 2a 2a 2a 2a"),
    ("T alpn http/1.1 ws h1", "1a 1a 1a 1a 1a"),
    ("T alpn http/1.1 ws h2", "1a 2b 1a 2c 2d"),
    ("T alpn h2,http/1.1 proto h2 ws h1", "2a 1b 2a 1c 1d"),
];

/// The same when the client's first request is the WebSocket: nothing is there to be taken, and
/// `ws auto` asks for `http/1.1` where `alpn` has it (`http-messaging/srv_ws`).
const FIRST: &[(&str, &str)] = &[
    ("", "1a"),
    ("proto h2", "2a"),
    ("T alpn h2,http/1.1", "1a"),
    ("T alpn h2,http/1.1 ws auto", "1a"),
    ("T alpn h2", "2a"),
    ("T alpn h2,http/1.1 ws h2", "2a"),
    ("T alpn h2,http/1.1 ws h1", "1a"),
];

fn spawn(dir: &std::path::Path, name: &str, cfg: &str) -> common::Alcyon {
    let path = dir.join(name);
    std::fs::write(&path, cfg).expect("cfg");
    let bin = std::env::var("T705_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string());
    Command::new(bin).arg("-db").arg("-f").arg(&path).stdout(Stdio::null()).stderr(Stdio::null()).spawn().map(common::Alcyon).expect("spawn")
}

/// One request; `<version major><connection>` of what the server saw.
fn ask(c: &mut TcpStream, extra: &str, seen: &mut Vec<String>) -> String {
    c.write_all(format!("GET / HTTP/1.1\r\nHost: x\r\n{extra}\r\n").as_bytes()).expect("send");
    let (mut b, mut one) = (Vec::new(), [0u8; 1]);
    while !b.ends_with(b"\r\n\r\n") {
        match c.read(&mut one) {
            Ok(1) => b.push(one[0]),
            _ => break,
        }
    }
    let head = String::from_utf8_lossy(&b).into_owned();
    let Some((ver, port)) = head.lines().find_map(|l| l.strip_prefix("x-seen: ")).and_then(|v| v.split_once(' ')) else {
        return format!("{head:?}");
    };
    let i = seen.iter().position(|p| p == port).unwrap_or_else(|| {
        seen.push(port.to_string());
        seen.len() - 1
    });
    format!("{}{}", &ver[..1], char::from(b'a' + u8::try_from(i).expect("few")))
}

fn check(rows: &[(&str, &str)], requests: &[&str]) {
    let dir = tempfile::tempdir().expect("dir");
    let (plain, tls) = (common::reserve_addr(), common::reserve_addr());
    // The server refuses every upgrade: an ordinary response, and the connection stays.
    let _server = spawn(
        dir.path(),
        "server.cfg",
        &format!(
            "global\n  nbthread 1\n{DEFAULTS}frontend s\n  bind {plain}\n  bind {tls} ssl crt {CRT} alpn h2,http/1.1\n  http-request return status 403 hdr x-seen \"%[req.ver] %[src_port]\"\n"
        ),
    );
    let mut cfg = format!("global\n  nbthread 1\n{DEFAULTS}");
    let binds: Vec<SocketAddr> = rows.iter().map(|_| common::reserve_addr()).collect();
    for (i, ((words, _), bind)) in rows.iter().zip(&binds).enumerate() {
        let (at, words) = words.strip_prefix('T').map_or((plain, (*words).to_string()), |w| (tls, format!("ssl verify none{w}")));
        cfg.push_str(&format!("listen l{i}\n  bind {bind}\n  server s {at} {words}\n"));
    }
    let _proxy = spawn(dir.path(), "proxy.cfg", &cfg);
    for a in [plain, tls].iter().chain(&binds) {
        assert!(common::wait_listening(*a), "never listened");
    }
    let mut wrong = Vec::new();
    for ((words, want), bind) in rows.iter().zip(&binds) {
        let mut c = TcpStream::connect(bind).expect("connect");
        c.set_read_timeout(Some(Duration::from_secs(5))).expect("timeout");
        let mut seen = Vec::new();
        let got: Vec<String> = requests.iter().map(|r| ask(&mut c, r, &mut seen)).collect();
        if got.join(" ") != *want {
            wrong.push(format!("server {words}: {} (want {want})", got.join(" ")));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

#[test]
fn a_websocket_goes_over_the_protocol_ws_asks_for() {
    check(ROWS, &["", WS, "", WS, UPGRADE]);
}

#[test]
fn a_first_websocket_asks_for_http_1_1_where_alpn_has_it() {
    check(FIRST, &[WS]);
}

#[test]
fn a_wrong_value_is_refused_as_haproxy_refuses_it() {
    for (line, who) in [("server s 127.0.0.1:1 ws", "'server l/s' : "), ("server s 127.0.0.1:1 ws H1", "'server l/s' : "), ("default-server ws h3", "")] {
        let e = alcyon_config::parse_str(&format!("{DEFAULTS}listen l\n  bind 127.0.0.1:1\n  {line}\n")).expect_err(line).to_string();
        assert!(e.contains(&format!("{who}'ws' has to be 'auto', 'h1' or 'h2'.")), "{line}: {e}");
    }
    // From `default-server`, and the line's own wins.
    let c = alcyon_config::parse_str(&format!("{DEFAULTS}listen l\n  bind 127.0.0.1:1\n  default-server ws h2\n  server a 127.0.0.1:1\n  server b 127.0.0.1:1 ws h1\n")).expect("parse");
    use alcyon_config::ast::WsProto;
    assert_eq!(c.listens[0].servers.iter().map(alcyon_config::Server::ws).collect::<Vec<_>>(), [WsProto::H2, WsProto::H1]);
    // `add server` too.
    let add = |words: &[&str]| {
        let args = [&["n", "127.0.0.1:1"], words].concat();
        alcyon_config::parse_dynamic_server(&args, &|_| Ok(None)).map(|(s, _)| s.ws())
    };
    assert_eq!(add(&[]), Ok(WsProto::Auto));
    assert_eq!(add(&["ws", "h2"]), Ok(WsProto::H2));
    assert!(add(&["ws"]).is_err_and(|e| e.contains("'ws' has to be 'auto', 'h1' or 'h2'.")));
}
