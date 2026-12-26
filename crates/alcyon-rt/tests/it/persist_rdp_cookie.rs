// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and the HAProxy contributors. See LICENSE.

//! The `persist rdp-cookie` statement: the server an RDP client's cookie names is used before the
//! balance algorithm. Every row was measured on `HAProxy` 3.6-dev1. Set
//! `T281_ORACLE=/path/to/haproxy` to run these tests against `HAProxy`: they pass.

use crate::common;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

/// The binary under test: alcyon, or the oracle when `T281_ORACLE` is set.
fn bin() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

const DEFAULTS: &str = "defaults\n  timeout connect 5s\n  timeout client 5s\n  timeout server 5s\n";

/// `-c` on `body` after the common `defaults` lines: the exit code and stderr.
fn check(body: &str) -> (Option<i32>, String) {
    let dir = tempfile::tempdir().unwrap();
    let cfg = dir.path().join("c.cfg");
    std::fs::write(&cfg, format!("{DEFAULTS}{body}")).unwrap();
    let out = Command::new(bin()).arg("-c").arg("-f").arg(&cfg).output().expect("run the binary");
    (out.status.code(), String::from_utf8_lossy(&out.stderr).into_owned())
}

const FRONT: &str = "frontend f\n  bind 127.0.0.1:18080\n  default_backend b\n";
const SERVER: &str = "  server s1 127.0.0.1:80\n";

#[test]
fn the_statement_is_accepted_in_every_section() {
    for mode in ["tcp", "http"] {
        for statement in ["persist rdp-cookie", "persist rdp-cookie(foo)", "persist rdp-cookie(foo)bar"] {
            for body in [
                format!("  mode {mode}\n{FRONT}backend b\n  {statement}\n{SERVER}"),
                format!("  mode {mode}\n  {statement}\n{FRONT}backend b\n{SERVER}"),
                format!("  mode {mode}\n{FRONT}  {statement}\nbackend b\n{SERVER}"),
                format!("  mode {mode}\nlisten b\n  bind 127.0.0.1:18080\n  {statement}\n{SERVER}"),
            ] {
                let (code, err) = check(&body);
                assert_eq!(code, Some(0), "{body}\n{err}");
                assert!(!err.contains("RDP cookie"), "{body}\n{err}");
            }
        }
    }
}

#[test]
fn a_malformed_statement_is_refused_in_every_section() {
    const NAME: &str = "persist rdp-cookie(name)' requires an rdp cookie name.";
    for (statement, message) in [
        ("persist rdp-cookie()", NAME),
        ("persist rdp-cookie(foo", NAME),
        ("persist rdp-cookiex", NAME),
        ("persist", "missing persist method."),
        ("persist foo", "unknown persist method."),
        ("persist rdp-cookie extra", "'persist' cannot handle unexpected argument 'extra'."),
        ("persist foo extra", "'persist' cannot handle unexpected argument 'extra'."),
    ] {
        for body in [
            format!("{FRONT}backend b\n  {statement}\n{SERVER}"),
            format!("  {statement}\n{FRONT}backend b\n{SERVER}"),
            format!("{FRONT}  {statement}\nbackend b\n{SERVER}"),
            format!("listen b\n  bind 127.0.0.1:18080\n  {statement}\n{SERVER}"),
        ] {
            let (code, err) = check(&body);
            assert_eq!(code, Some(1), "{body}\n{err}");
            assert!(err.contains(&format!("] : {message}")), "{body}\n{err}");
        }
    }
}

/// `option persist` is another setting, in `defaults` too.
#[test]
fn option_persist_is_not_the_statement() {
    let (code, err) = check(&format!("  option persist\n{FRONT}backend b\n  server s1 127.0.0.1\n"));
    assert_eq!(code, Some(0), "{err}");
    assert!(!err.contains("RDP cookie"), "{err}");
}

#[test]
fn a_server_without_a_port_of_its_own_is_warned_about() {
    let warning = |kind: &str| format!("{kind} 'b' : RDP cookie persistence will not work for server 's1' because it lacks an explicit port number.");
    for (addr, warned) in [("127.0.0.1", true), ("127.0.0.1:0", true), ("127.0.0.1:+1", true), ("unix@/tmp/x", true), ("127.0.0.1:80", false)] {
        for (kind, head) in [("backend", format!("{FRONT}backend b\n")), ("proxy", "listen b\n  bind 127.0.0.1:18080\n".to_owned())] {
            let (code, err) = check(&format!("{head}  persist rdp-cookie\n  server s1 {addr}\n"));
            assert_eq!(code, Some(0), "{addr}: {err}");
            assert_eq!(err.contains(&warning(kind)), warned, "{addr}: {err}");
        }
    }
}

/// A server that says its name to every client and holds the connection until the client closes.
struct Named {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
}

impl Named {
    fn start(name: u8) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let (addr, stop) = (listener.local_addr().unwrap(), Arc::new(AtomicBool::new(false)));
        let stopped = Arc::clone(&stop);
        std::thread::spawn(move || {
            for c in listener.incoming().map_while(Result::ok) {
                if stopped.load(Ordering::Relaxed) {
                    return;
                }
                std::thread::spawn(move || {
                    let mut c = c;
                    c.set_read_timeout(Some(Duration::from_secs(10))).ok();
                    c.write_all(&[name]).ok();
                    while c.read(&mut [0; 512]).is_ok_and(|n| n > 0) {}
                });
            }
        });
        Self { addr, stop }
    }
}

impl Drop for Named {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        TcpStream::connect(self.addr).ok();
    }
}

/// The two numbers of the cookie that names 127.0.0.1:`port`.
fn numbers(port: u16) -> (u64, u64) {
    (u64::from(u32::from_le_bytes([127, 0, 0, 1])), u64::from(port.swap_bytes()))
}

fn cookie(name: &str, port: u16) -> String {
    let (a, p) = numbers(port);
    format!("{name}={a}.{p}.0000")
}

/// An X.224 connection request with `cookie`, and the name of the server that answers.
fn ask(addr: SocketAddr, cookie: &str) -> char {
    let mut c = TcpStream::connect(addr).unwrap();
    c.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let line = if cookie.is_empty() { String::new() } else { format!("Cookie: {cookie}\r\n") };
    let mut msg = vec![3, 0];
    msg.extend(u16::try_from(11 + line.len()).unwrap().to_be_bytes());
    msg.extend([6, 0xe0, 0, 0, 0, 0, 0]);
    msg.extend(line.as_bytes());
    c.write_all(&msg).unwrap();
    let mut name = *b"-";
    c.read_exact(&mut name).ok();
    char::from(name[0])
}

/// Wait for the cookie before choosing.
const INSPECT: &str = "  tcp-request inspect-delay 300ms\n  tcp-request content accept if RDP_COOKIE\n  tcp-request content accept if WAIT_END\n";

struct Bed {
    one: Named,
    two: Named,
    addr: SocketAddr,
    child: common::Alcyon,
    _dir: tempfile::TempDir,
}

/// The proxy with servers s1 and s2; `config` gets the bind address and the two server addresses.
fn bed(config: impl Fn(SocketAddr, SocketAddr, SocketAddr) -> String) -> Bed {
    let (one, two, addr) = (Named::start(b'1'), Named::start(b'2'), common::reserve_addr());
    let dir = tempfile::tempdir().unwrap();
    let cfg = dir.path().join("c.cfg");
    let text = format!("global\n  nbthread 1\n{}", config(addr, one.addr, two.addr));
    std::fs::write(&cfg, &text).unwrap();
    let child = common::Alcyon(Command::new(bin()).arg("-db").arg("-f").arg(&cfg).stdout(Stdio::null()).stderr(Stdio::null()).spawn().unwrap());
    assert!(common::wait_config(&text), "the proxy did not start:\n{text}");
    Bed { one, two, addr, child, _dir: dir }
}

impl Bed {
    fn six(&self, cookie: &str) -> String {
        (0..6).map(|_| ask(self.addr, cookie)).collect()
    }

    fn stop(mut self) {
        common::stop(&mut self.child.0);
    }
}

/// A backend with `lines` and the two servers, the second with `options`.
fn backend(lines: &str, options: &str) -> Bed {
    bed(|f, one, two| {
        format!("{DEFAULTS}frontend f\n  bind {f}\n  default_backend b\nbackend b\n  balance roundrobin\n{INSPECT}{lines}  server s1 {one}\n  server s2 {two} {options}\n")
    })
}

#[test]
fn the_cookie_names_the_server() {
    let b = backend("  persist rdp-cookie\n", "");
    let (one, two) = (b.one.addr.port(), b.two.addr.port());
    let (a, p) = numbers(two);
    let to_two = [
        cookie("msts", two),
        cookie("MSTS", two),
        // `strtoul`, then the low 32 and 16 bits.
        format!("msts= {a}.+{p}."),
        format!("msts={}.{}.0", a + (1 << 32), p + (1 << 16)),
        format!("msts=-{}.{p}.0", (1 << 32) - a),
    ];
    for c in &to_two {
        assert_eq!(b.six(c), "222222", "{c}");
    }
    assert_eq!(b.six(&cookie("msts", one)), "111111");
    // No server, or no cookie of that name and shape: the balance algorithm.
    let balanced = [
        String::new(),
        cookie("msts", 1),
        cookie("foo", two),
        format!("msts={a}.{p}"),
        format!("msts={a}x.{p}.0"),
        format!("msts={a}"),
        format!("msts=.{p}.0"),
        format!("msts=99999999999999999999999.{p}.0"),
    ];
    for c in &balanced {
        let mut got: Vec<char> = b.six(c).chars().collect();
        got.sort_unstable();
        assert_eq!(got, ['1', '1', '1', '2', '2', '2'], "{c}");
    }
    b.stop();
}

/// A name of its own, the last statement of a section, and a statement in `defaults` only.
#[test]
fn the_cookie_name_and_where_it_comes_from() {
    let b = backend("  persist rdp-cookie\n  persist rdp-cookie(foo)\n", "");
    let two = b.two.addr.port();
    assert_eq!(b.six(&cookie("foo", two)), "222222");
    assert!(b.six(&cookie("msts", two)).contains('1'));
    b.stop();
    for section in ["frontend f\n  bind {f}\n  default_backend b\nbackend b\n", "listen b\n  bind {f}\n"] {
        let b = bed(|f, one, two| {
            let section = section.replace("{f}", &f.to_string());
            format!("{DEFAULTS}  persist rdp-cookie\n{section}  balance roundrobin\n{INSPECT}  server s1 {one}\n  server s2 {two}\n")
        });
        assert_eq!(b.six(&cookie("msts", b.two.addr.port())), "222222", "{section}");
        b.stop();
    }
    // In the frontend it does nothing.
    let b = bed(|f, one, two| {
        format!("{DEFAULTS}frontend f\n  bind {f}\n  persist rdp-cookie\n  default_backend b\nbackend b\n  balance roundrobin\n{INSPECT}  server s1 {one}\n  server s2 {two}\n")
    });
    assert!(b.six(&cookie("msts", b.two.addr.port())).contains('1'));
    b.stop();
}

/// `use-server` comes before the cookie, the cookie before `stick`.
#[test]
fn the_cookie_between_use_server_and_stick() {
    let b = backend("  persist rdp-cookie\n  use-server s1 if TRUE\n", "");
    assert_eq!(b.six(&cookie("msts", b.two.addr.port())), "111111");
    b.stop();
    let b = backend("  persist rdp-cookie\n  stick-table type ip size 1k expire 1m\n  stick on src\n", "");
    assert_eq!(b.six(&cookie("msts", b.one.addr.port())), "111111");
    assert_eq!(b.six(&cookie("msts", b.two.addr.port())), "222222");
    b.stop();
}

/// A server in maintenance is passed over, `option persist` keeps it, `force-persist` does not.
#[test]
fn a_stopped_server_needs_option_persist() {
    for (lines, options, expected) in [
        ("", "disabled", "111111"),
        ("  force-persist if TRUE\n", "disabled", "111111"),
        ("  option persist\n", "disabled", "222222"),
        ("", "weight 0", "222222"),
        ("", "backup", "222222"),
    ] {
        let b = backend(&format!("  persist rdp-cookie\n{lines}"), options);
        assert_eq!(b.six(&cookie("msts", b.two.addr.port())), expected, "{lines}{options}");
        b.stop();
    }
}

/// Without inspection the cookie counts when the client sent it with its connection. The test does
/// not ask for each connection to win that race (`HAProxy` loses some too).
#[test]
fn a_listen_without_inspection_looks_at_what_is_there() {
    let b = bed(|f, one, two| format!("{DEFAULTS}listen b\n  bind {f}\n  persist rdp-cookie\n  balance roundrobin\n  server s1 {one}\n  server s2 {two}\n"));
    let c = cookie("msts", b.two.addr.port());
    let twos = (0..5).map(|_| b.six(&c)).collect::<String>().matches('2').count();
    assert!(twos > 20, "{twos} of 30 reached the server of the cookie");
    b.stop();
}
