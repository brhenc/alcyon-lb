// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
//! T702: HTTP/1 differences the reg-tests found. Every expectation was run on `HAProxy`
//! 3.6-dev1 (`ALCYON_IT_ORACLE=/path/to/haproxy` runs this file on it).

use crate::common;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::thread;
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

/// A server that answers each connection with the response its request's path names, after
/// sending what it got down the channel.
fn scripted(answers: Vec<Vec<u8>>) -> (SocketAddr, mpsc::Receiver<String>) {
    let l = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = l.local_addr().expect("addr");
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { continue };
            let (tx, answers) = (tx.clone(), answers.clone());
            thread::spawn(move || {
                let mut got = Vec::new();
                let mut b = [0u8; 4096];
                while !got.windows(4).any(|w| w == b"\r\n\r\n") {
                    let Ok(n @ 1..) = s.read(&mut b) else { return };
                    got.extend_from_slice(&b[..n]);
                }
                let got = String::from_utf8_lossy(&got).into_owned();
                let n: usize = got.split_whitespace().nth(1).and_then(|p| p.get(1..)).and_then(|p| p.parse().ok()).unwrap_or(0);
                let _ = tx.send(got);
                let _ = s.write_all(&answers[n]);
            });
        }
    });
    (addr, rx)
}

/// The `Content-Length` lines of a head, their names in lower case.
fn lengths(head: &str) -> Vec<String> {
    head.split("\r\n\r\n").next().unwrap_or_default().lines().map(str::to_ascii_lowercase).filter(|l| l.starts_with("content-length:")).collect()
}

/// A `Content-Length` is a list of numerically equal values, in one line or several, sent on
/// as one (`http_parse_cont_len_header`, `http-rules/h1or2_to_h1c`); anything else, a byte
/// that is not a space or a tab included, is a 400 from a client and a 502 from a server.
#[test]
fn content_length_is_read_as_haproxy_reads_it() {
    let taken: [(&[&str], &str); 8] = [
        (&["000, 00"], "0"),
        (&["0,0"], "0"),
        (&["00"], "0"),
        (&["5, 05"], "5"),
        (&["5", "005"], "5"),
        (&["005, 5", "5"], "5"),
        (&["5\t,\t5"], "5"),
        (&["5 ,5"], "5"),
    ];
    let refused: [&[&str]; 13] = [
        &["0, 1"],
        &["0,"],
        &[",0"],
        &["0,,0"],
        &["+0"],
        &["-0"],
        &["0 0"],
        &["5", "5,6"],
        &["18446744073709551616"],
        &["\x0b5"],
        &["\x0c5"],
        &["5\x0c"],
        &["5\x0c, 5"],
    ];
    let lines = |v: &[&str]| v.iter().flat_map(|x| ["Content-Length: ", x, "\r\n"]).collect::<String>();
    let all: Vec<&[&str]> = taken.iter().map(|t| t.0).chain(refused).collect();
    let answers = all.iter().map(|v| format!("HTTP/1.1 200 OK\r\n{}Connection: close\r\n\r\nhello", lines(v)).into_bytes()).collect();
    let (srv, seen) = scripted(answers);
    let fe = common::reserve_addr();
    let _p = proxy("clen", &format!("listen f\n  bind {fe}\n  server s1 {srv}\n"), fe);
    for (i, v) in all.iter().enumerate() {
        let want = taken.get(i).map(|t| format!("content-length: {}", t.1));
        let response = exchange(fe, format!("GET /{i} HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n").as_bytes());
        let _ = seen.try_recv();
        match &want {
            Some(w) => assert_eq!(lengths(&response), std::slice::from_ref(w), "response {v:?}: {response}"),
            None => assert!(response.starts_with("HTTP/1.1 502 "), "response {v:?}: {response}"),
        }
        let response = exchange(fe, format!("POST /{i} HTTP/1.1\r\nHost: a\r\n{}Connection: close\r\n\r\nhello", lines(v)).as_bytes());
        match &want {
            Some(w) => assert_eq!(lengths(&seen.recv_timeout(Duration::from_secs(2)).expect("forwarded")), std::slice::from_ref(w), "request {v:?}"),
            None => assert!(response.starts_with("HTTP/1.1 400 ") && seen.try_recv().is_err(), "request {v:?}: {response}"),
        }
    }
}

/// A server whose first check has not ended starts with the health `HAProxy` gives it: the
/// `rise` of a `default-server` before it, else 0 (`UP -2/2`, as measured); `init-state`
/// inherited from `default-server` is not undone by `init-state none` on the line
/// (`server/server_settings`).
#[test]
fn a_server_not_checked_yet_has_haproxys_health() {
    // A server that accepts and never answers: no check ends.
    let sink = TcpListener::bind("127.0.0.1:0").expect("bind");
    let be = sink.local_addr().expect("addr");
    let held: std::sync::Arc<std::sync::Mutex<Vec<TcpStream>>> = std::sync::Arc::default();
    let keep = held.clone();
    thread::spawn(move || sink.incoming().for_each(|c| keep.lock().expect("lock").extend(c.ok())));
    let fe = common::reserve_addr();
    let sock = std::env::temp_dir().join(format!("t702h-{}.sock", std::process::id()));
    let _p = proxy(
        "health",
        &format!(
            "global\n  stats socket {sock}\nlisten s\n  bind {fe}\nbackend be\n  option httpchk GET /\n  timeout check 1h\n  \
             server bare {be} check rise 3\n  default-server check inter 100ms rise 4 fall 5 init-state fully-down\n  \
             server none {be} init-state none\n  server inh {be}\n  server nr {be} init-state none rise 3\n  server up {be} init-state up\n  \
             default-server init-state none\n  server back {be}\n  server again {be} disabled\n  server on {be} disabled enabled rise 6\n\
             backend two\n  option httpchk GET /\n  timeout check 1h\n  default-server check fall 2\n  server dflt {be} maxqueue 11\n",
            sock = sock.display()
        ),
        fe,
    );
    thread::sleep(Duration::from_millis(300));
    let mut cli = std::os::unix::net::UnixStream::connect(&sock).expect("stats socket");
    cli.write_all(b"show stat\n").expect("write");
    let mut page = String::new();
    cli.read_to_string(&mut page).expect("read");
    let states: Vec<(&str, &str)> = page
        .lines()
        .filter(|l| (l.starts_with("be,") || l.starts_with("two,")) && !l.contains(",BACKEND,"))
        .map(|l| (l.split(',').nth(1).unwrap_or(""), l.split(',').nth(17).unwrap_or("")))
        .collect();
    assert_eq!(
        states,
        [("bare", "UP -2/3"), ("none", "DOWN"), ("inh", "DOWN"), ("nr", "DOWN"), ("up", "UP 1/5"), ("back", "UP 1/5"), ("again", "MAINT"), ("on", "UP 1/5"), ("dflt", "UP 1/2")],
        "{page}"
    );
    // `maxqueue` is the row's `qlimit`, empty without one.
    let limits: Vec<&str> = page.lines().filter(|l| l.starts_with("two,dflt,") || l.starts_with("be,up,")).map(|l| l.split(',').nth(25).unwrap_or("?")).collect();
    assert_eq!(limits, ["", "11"], "{page}");
}

/// An origin that keeps the first byte of each connection that sends one (`0x16` is a TLS
/// `ClientHello`).
fn first_bytes() -> (SocketAddr, std::sync::Arc<std::sync::Mutex<Vec<u8>>>) {
    let l = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = l.local_addr().expect("addr");
    let seen: std::sync::Arc<std::sync::Mutex<Vec<u8>>> = std::sync::Arc::default();
    let all = seen.clone();
    thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { continue };
            let all = all.clone();
            thread::spawn(move || {
                let mut b = [0u8; 1];
                let _ = s.set_read_timeout(Some(Duration::from_millis(300)));
                if matches!(s.read(&mut b), Ok(1)) {
                    all.lock().expect("lock").push(b[0]);
                }
            });
        }
    });
    (addr, seen)
}

/// `ssl` on the server line reaches the check only of a configured server without a check
/// `addr` or `port`; `check-ssl` makes it TLS for every one (`init_srv_check`,
/// `server/cli_add_ssl_server`).
#[test]
fn a_check_is_over_tls_where_haproxys_is() {
    let origins: Vec<_> = (0..6).map(|_| first_bytes()).collect();
    let at = |i: usize| origins[i].0;
    let fe = common::reserve_addr();
    let sock = std::env::temp_dir().join(format!("t702h-tls-{}.sock", std::process::id()));
    let _p = proxy(
        "tls",
        &format!(
            "global\n  stats socket {sock} level admin\nlisten s\n  bind {fe}\nbackend be\n  default-server check inter 100ms ssl verify none\n  \
             server plain {}\n  server addr {} addr 127.0.0.1\n  server addrssl {} addr 127.0.0.1 check-ssl\n",
            at(0),
            at(1),
            at(2),
            sock = sock.display()
        ),
        fe,
    );
    let cli = |command: String| {
        let mut c = std::os::unix::net::UnixStream::connect(&sock).expect("stats socket");
        c.write_all(format!("{command}\n").as_bytes()).expect("write");
        let mut out = String::new();
        c.read_to_string(&mut out).expect("read");
        out
    };
    for (name, i, option) in [("added", 3, ""), ("addedaddr", 4, "addr 127.0.0.1"), ("addedssl", 5, "check-ssl")] {
        let said = cli(format!("add server be/{name} {} ssl verify none check inter 100ms {option}", at(i)));
        assert!(said.contains("New server registered."), "{said}");
        cli(format!("enable server be/{name}"));
        cli(format!("enable health be/{name}"));
    }
    let tls = [true, false, true, false, false, true];
    let end = std::time::Instant::now() + Duration::from_secs(5);
    let hellos = |i: usize| origins[i].1.lock().expect("lock").contains(&0x16);
    while std::time::Instant::now() < end && !(0..6).all(|i| !tls[i] || hellos(i)) {
        thread::sleep(Duration::from_millis(20));
    }
    thread::sleep(Duration::from_millis(400));
    for (i, tls) in tls.into_iter().enumerate() {
        assert_eq!(hellos(i), tls, "server {i}");
    }
}

/// `proto h2` on a server of a TCP proxy is refused, at load and by `add server`
/// (`server/cli_add_server`).
#[test]
fn a_tcp_proxy_takes_no_h2_server() {
    let path = std::env::temp_dir().join(format!("t702h-mux-{}.cfg", std::process::id()));
    for section in ["listen p\n  bind 127.0.0.1:1", "backend p"] {
        std::fs::write(&path, format!("defaults\n  mode tcp\n  timeout connect 1s\n  timeout client 1s\n  timeout server 1s\n{section}\n  server s 127.0.0.1:1 proto h2\n")).expect("write");
        let out = Command::new(binary()).arg("-c").arg("-f").arg(&path).output().expect("run");
        let said = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
        assert!(!out.status.success() && said.contains("MUX protocol 'h2' is not usable for server 's'"), "{said}");
    }
    let _ = std::fs::remove_file(&path);
    let fe = common::reserve_addr();
    let sock = std::env::temp_dir().join(format!("t702h-mux-{}.sock", std::process::id()));
    let _p = proxy(
        "mux",
        &format!("global\n  stats socket {} level admin\nlisten h\n  bind {fe}\nbackend t\n  mode tcp\n", sock.display()),
        fe,
    );
    for (backend, said) in [("t", "MUX protocol is not usable for server."), ("h", "New server registered.")] {
        let mut c = std::os::unix::net::UnixStream::connect(&sock).expect("stats socket");
        c.write_all(format!("add server {backend}/a 127.0.0.1:9 proto h2\n").as_bytes()).expect("write");
        let mut out = String::new();
        c.read_to_string(&mut out).expect("read");
        assert!(out.contains(said), "{backend}: {out}");
    }
}

/// `srv_use_ssl` of `show servers state` is -1 where `no-ssl` was written and no later `ssl`
/// undid it, on the line or in `default-server` (`server/cli_set_ssl`).
#[test]
fn srv_use_ssl_tells_no_ssl_from_nothing_said() {
    let fe = common::reserve_addr();
    let sock = std::env::temp_dir().join(format!("t702h-nossl-{}.sock", std::process::id()));
    let _p = proxy(
        "nossl",
        &format!(
            "global\n  stats socket {sock} level admin\n  ssl-server-verify none\nlisten h\n  bind {fe}\nbackend b\n  server bare 127.0.0.1:9\n  \
             server no 127.0.0.1:9 no-ssl\n  server again 127.0.0.1:9 no-ssl ssl\n  default-server ssl\n  server undone 127.0.0.1:9 no-ssl\n  \
             server tls 127.0.0.1:9\n  default-server no-ssl\n  server inherited 127.0.0.1:9\n",
            sock = sock.display()
        ),
        fe,
    );
    let cli = |command: &str| {
        let mut c = std::os::unix::net::UnixStream::connect(&sock).expect("stats socket");
        c.write_all(format!("{command}\n").as_bytes()).expect("write");
        let mut out = String::new();
        c.read_to_string(&mut out).expect("read");
        out
    };
    let state = cli("show servers state b");
    let got: Vec<(&str, &str)> = state
        .lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split(' ').collect();
            (f.len() > 20 && f[1] == "b").then(|| (f[3], f[20]))
        })
        .collect();
    assert_eq!(got, [("bare", "0"), ("no", "-1"), ("again", "1"), ("undone", "-1"), ("tls", "1"), ("inherited", "-1")], "{state}");
}

/// The same over HTTP/1.1, where the request line is not the preface's.
#[test]
fn a_pri_request_line_is_a_400() {
    let (srv, seen) = scripted(vec![b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec()]);
    let fe = common::reserve_addr();
    let _p = proxy("pri", &format!("listen f\n  bind {fe}\n  server s1 {srv}\n"), fe);
    for line in ["PRI / HTTP/1.1", "pri * HTTP/1.1"] {
        let got = exchange(fe, format!("{line}\r\nHost: a\r\nConnection: close\r\n\r\n").as_bytes());
        assert!(got.starts_with("HTTP/1.1 400 "), "{line}: {got}");
    }
    assert!(seen.try_recv().is_err());
}

/// A bind with `proto h1` does not upgrade to h2: the preface is a 405
/// (`http-messaging/h1_to_h2_upgrade`).
#[test]
fn proto_h1_answers_the_h2_preface_405() {
    let fe = common::reserve_addr();
    let _p = proxy("proto-h1", &format!("frontend f\n  bind {fe} proto h1\n  http-request return status 200\n"), fe);
    let got = exchange(fe, b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
    assert!(got.starts_with("HTTP/1.1 405 "), "{got}");
    let got = exchange(fe, b"GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n");
    assert!(got.starts_with("HTTP/1.1 200 "), "{got}");
}

/// `tune.alcyon.reported-name` (Alcyon only) is the `Name` of `show info`; without it the
/// name is `Alcyon`, and what is not one short word is refused at load.
#[test]
fn reported_name_is_the_name_show_info_gives() {
    let fe = common::reserve_addr();
    let sock = std::env::temp_dir().join(format!("t702h-name-{}.sock", std::process::id()));
    for (global, want) in [("", "Alcyon"), ("  tune.alcyon.reported-name HAProxy\n", "HAProxy")] {
        // Alcyon's own keyword: this test does not follow ALCYON_IT_ORACLE.
        let path = std::env::temp_dir().join(format!("t702h-name-{}.cfg", std::process::id()));
        let cfg = format!("global\n  stats socket {}\n{global}defaults\n  mode http\n  timeout client 1s\nfrontend f\n  bind {fe}\n", sock.display());
        std::fs::write(&path, cfg).expect("write");
        let mut child = common::Alcyon(Command::new(env!("CARGO_BIN_EXE_alcyon")).args(["-db", "-f"]).arg(&path).stdout(Stdio::null()).stderr(Stdio::null()).spawn().expect("spawn"));
        assert!(common::wait_listening(fe));
        for command in ["show info", "show info json", "show info typed"] {
            let mut c = std::os::unix::net::UnixStream::connect(&sock).expect("stats socket");
            c.write_all(format!("{command}\n").as_bytes()).expect("write");
            let mut out = String::new();
            c.read_to_string(&mut out).expect("read");
            assert!(out.contains(want), "{command}: {out}");
        }
        common::stop(&mut child.0);
        let _ = std::fs::remove_file(&path);
    }
    let path = std::env::temp_dir().join(format!("t702h-badname-{}.cfg", std::process::id()));
    for bad in ["", " two words", " \"a b\"", " \"a\\x01\"", &format!(" {}", "n".repeat(65))] {
        std::fs::write(&path, format!("global\n  tune.alcyon.reported-name{bad}\n")).expect("write");
        let out = Command::new(env!("CARGO_BIN_EXE_alcyon")).arg("-c").arg("-f").arg(&path).output().expect("run");
        let said = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
        assert!(!out.status.success() && said.contains("tune.alcyon.reported-name"), "{bad:?}: {said}");
    }
    let _ = std::fs::remove_file(path);
}

/// `wait <time> srv-unknown` waits for a server `purge server` has scheduled, until its last
/// request ends (`server/cli_purge_server`).
#[test]
fn wait_srv_unknown_waits_for_a_scheduled_purge() {
    let origin = TcpListener::bind("127.0.0.1:0").expect("bind");
    let srv = origin.local_addr().expect("addr");
    let (release, held) = mpsc::channel::<()>();
    thread::spawn(move || {
        let (mut s, _) = origin.accept().expect("accept");
        let mut b = [0u8; 4096];
        let _ = s.read(&mut b);
        let _ = held.recv();
        let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
    });
    let fe = common::reserve_addr();
    let sock = std::env::temp_dir().join(format!("t702h-purge-{}.sock", std::process::id()));
    let _p = proxy(
        "purge",
        &format!("global\n  stats socket {} level admin\nfrontend f\n  bind {fe}\n  default_backend be\nbackend be\n  server s {srv}\n", sock.display()),
        fe,
    );
    let cli = |command: &str| {
        let mut c = std::os::unix::net::UnixStream::connect(&sock).expect("stats socket");
        c.write_all(format!("{command}\n").as_bytes()).expect("write");
        let mut out = String::new();
        c.read_to_string(&mut out).expect("read");
        out
    };
    let mut client = TcpStream::connect(fe).expect("connect");
    client.write_all(b"GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n").expect("request");
    thread::sleep(Duration::from_millis(300));
    cli("disable server be/s");
    let said = cli("purge server be/s");
    assert!(said.contains("Server scheduled for purge."), "{said}");
    // `disable`, `enable` or `set server state` call the purge off.
    for command in ["disable server be/s", "enable server be/s", "set server be/s state maint"] {
        cli("disable server be/s");
        assert!(cli("purge server be/s").contains("Server scheduled for purge."));
        cli(command);
        let said = cli("wait 300ms srv-unknown be/s");
        assert!(said.contains("Failed. Server not scheduled for purge."), "{command}: {said}");
    }
    assert!(cli("purge server be/s").contains("Server scheduled for purge."));
    let ender = thread::spawn(move || {
        thread::sleep(Duration::from_millis(500));
        release.send(()).expect("release");
        let mut got = Vec::new();
        client.read_to_end(&mut got).expect("response");
    });
    let said = cli("wait 5s srv-unknown be/s");
    assert!(said.contains("Done."), "{said}");
    ender.join().expect("client");
}
