// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! The `server ... addr <address>` keyword. `HAProxy` reads the argument with
//! `str2sa_range` (`PA_O_RESOLVE | PA_O_PORT_OK | PA_O_STREAM | PA_O_CONNECT`): a port
//! is kept with the address, an `ipv4@`/`ipv6@` prefix and a bracketed IPv6 are
//! accepted, a host name is resolved at load, and the check connects to the `addr`
//! address and port (the `port` keyword, and a `tcp-check connect port` rule, win
//! over the port kept in `addr`). Without an `agent-addr`, the agent check uses the
//! `addr` IP.
//!
//! The `-c` rows (table 1-27) run on parallel threads; the run-time rows R1-R9 and
//! the two `show servers state` rows start one proxy per row. Set `T281_ORACLE` to
//! run the same expectations against `HAProxy` (rows 19-21 then expect `valid`):
//!
//! ```sh
//! T281_ORACLE=/var/tmp/qwen-next-eval/oracle/haproxy cargo test -p alcyon-rt --test it server_check_addr::
//! ```

use crate::common;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::os::unix::net::UnixStream;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

struct Proc(Child);

impl Drop for Proc {
    fn drop(&mut self) {
        common::stop(&mut self.0);
    }
}

fn bin() -> &'static str {
    static BIN: std::sync::OnceLock<std::borrow::Cow<'static, str>> = std::sync::OnceLock::new();
    BIN.get_or_init(|| {
        std::env::var("T281_ORACLE")
            .or_else(|_| std::env::var("T281_BIN"))
            .map(std::borrow::Cow::Owned)
            .unwrap_or_else(|_| std::borrow::Cow::Borrowed(env!("CARGO_BIN_EXE_alcyon")))
    })
    .as_ref()
}

fn is_oracle() -> bool {
    std::env::var("T281_ORACLE").is_ok()
}

fn query(sock: &std::path::Path, cmd: &str) -> String {
    let mut s = UnixStream::connect(sock).expect("connect to stats socket");
    s.write_all(format!("{cmd}\n").as_bytes()).expect("write query");
    let mut out = String::new();
    s.read_to_string(&mut out).expect("read query");
    out
}

fn wait_ready(sock: &std::path::Path) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if UnixStream::connect(sock).is_ok() {
            return;
        }
        thread::sleep(Duration::from_millis(20));
    }
    panic!("stats socket {} never became ready", sock.display());
}

fn server_state_fields(sock: &std::path::Path, be: &str, srv: &str) -> Vec<String> {
    let out = query(sock, &format!("show servers state {be}"));
    for line in out.lines() {
        if line.starts_with('#') || line.trim().is_empty() || line == "1" {
            continue;
        }
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() > 3 && f[3] == srv {
            return f.iter().map(|s| s.to_string()).collect();
        }
    }
    Vec::new()
}

fn try_stat_col(sock: &std::path::Path, be: &str, col: &str) -> Option<String> {
    // `show stat <be> 4 1 typed` lines read `S.<be_id>.<srv_id>.<col_id>.<col>.1:<type>:<vtype>:<value>`;
    // the column is the second-to-last `.`-separated part of the left side.
    let out = query(sock, &format!("show stat {be} 4 1 typed"));
    for line in out.lines() {
        let mut parts = line.splitn(4, ':');
        let Some(lhs) = parts.next() else { continue };
        let _metrics_type = parts.next();
        let _value_type = parts.next();
        let Some(val) = parts.next() else { continue };
        let field = lhs.rsplit('.').nth(1).unwrap_or("");
        if field == col {
            return Some(val.trim().to_string());
        }
    }
    None
}

fn stat_col(sock: &std::path::Path, be: &str, col: &str) -> String {
    try_stat_col(sock, be, col).unwrap_or_else(|| "-".to_string())
}

fn spawn_proxy(
    cfg: &str,
) -> (Proc, tempfile::TempDir, std::path::PathBuf, std::path::PathBuf) {
    let dir = tempfile::tempdir().expect("tempdir");
    let sock = dir.path().join("stats.sock");
    let cfg_path = dir.path().join("haproxy.cfg");
    let err_path = dir.path().join("stderr.log");
    let full_cfg = cfg.replace("@SOCK@", sock.to_str().unwrap());
    std::fs::write(&cfg_path, &full_cfg).expect("write cfg");
    let err_file = std::fs::File::create(&err_path).expect("create stderr.log");
    let mut cmd = common::alcyon_command(bin());
    cmd.arg("-f")
        .arg(&cfg_path)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::from(err_file));
    let child = cmd.spawn().expect("spawn proxy");
    let p = Proc(child);
    wait_ready(&sock);
    (p, dir, sock, err_path)
}

// A backend listener that accepts and either holds the connection (plain checks) or
// closes it at once (the agent listener that "answered nothing").
fn start_listener(addr: SocketAddr, close_on_accept: bool) {
    thread::spawn(move || {
        let listener = TcpListener::bind(addr).expect("bind test listener");
        loop {
            match listener.accept() {
                Ok((mut conn, _)) => {
                    if close_on_accept {
                        drop(conn);
                    } else {
                        thread::spawn(move || {
                            let mut buf = [0u8; 64];
                            let _ = conn.set_read_timeout(Some(Duration::from_secs(30)));
                            let _ = conn.read(&mut buf);
                            drop(conn);
                        });
                    }
                }
                Err(_) => break,
            }
        }
    });
}

// An HTTP server on `addr` that answers every request with a 200 and closes, so an
// `option httpchk` check reaches `L7OK`. Used by the HTTP-check rows (R11, R12).
fn start_http_listener(addr: SocketAddr) {
    const RESP: &[u8] = b"HTTP/1.0 200 OK\r\nContent-Length: 0\r\n\r\n";
    thread::spawn(move || {
        let listener = TcpListener::bind(addr).expect("bind http test listener");
        loop {
            match listener.accept() {
                Ok((mut conn, _)) => {
                    let _ = conn.set_read_timeout(Some(Duration::from_secs(2)));
                    let mut buf = [0u8; 4096];
                    let _ = conn.read(&mut buf);
                    let _ = conn.write_all(RESP);
                    thread::sleep(Duration::from_millis(50));
                }
                Err(_) => break,
            }
        }
    });
}

// ---------------------------------------------------------------------------
// At load: the 27 rows.
// ---------------------------------------------------------------------------

const CFG_C: &str = "defaults
    mode tcp
    timeout connect 1s
    timeout client 1s
    timeout server 1s
frontend f
    bind 127.0.0.1:27599
    default_backend b
backend b
    server s1 127.0.0.1:27501 {kw}
";

fn run_c(kw: &str, cfg_text: &str) -> (bool, String) {
    let dir = tempfile::tempdir().expect("tempdir");
    let cfg = dir.path().join("c.cfg");
    std::fs::write(&cfg, cfg_text.replace("{kw}", kw)).expect("write cfg");
    let out = Command::new(bin())
        .args(["-c", "-f"])
        .arg(&cfg)
        .env("H", "127.0.0.2")
        .env("P", "27502")
        .output()
        .expect("run -c");
    (out.status.success(), String::from_utf8_lossy(&out.stderr).into_owned())
}

/// The same configuration, but the keywords land on a `default-server` line: that is
/// where `parse_default_server`'s `addr` and `port` arms live (they were forced to read
/// the address with `parse_check_addr` too).
const CFG_DEF: &str = "
defaults
    mode tcp
    timeout connect 1s
    timeout client 1s
    timeout server 1s
frontend f
    bind 127.0.0.1:27599
    default_backend b
backend b
    default-server {kw}
";

/// (kw, expected under the oracle, Alcyon override for rows 19-21).
/// `None` expectation = `-c` exits 0; `Some(m)` = refused, stderr contains `m`.
fn rows() -> Vec<(&'static str, Option<&'static str>, Option<Option<&'static str>>)> {
    vec![
        ("addr", Some("'addr' expects <ipv4|ipv6> as argument."), None),
        ("addr 127.0.0.2:27502 check", None, None),
        ("addr 127.0.0.2:27502", None, None),
        ("addr 127.0.0.2:0 check", None, None),
        ("addr 127.0.0.2: check", None, None),
        (
            "addr 127.0.0.2:abc check",
            Some(
                "'addr' : invalid character 'a' in port number 'abc' in '127.0.0.2:abc'.",
            ),
            None,
        ),
        ("addr 127.0.0.2:70000 check", Some("'addr' : invalid port '70000'."), None),
        (
            "addr 127.0.0.2:27502-27504 check",
            Some(
                "'addr' : port range not permitted here in '127.0.0.2:27502-27504'.",
            ),
            None,
        ),
        (
            "addr 127.0.0.2:+1 check",
            Some(
                "'addr' : port offset not permitted here in '127.0.0.2:+1'.",
            ),
            None,
        ),
        ("addr :27502 check", None, None),
        ("addr [::1]:27502 check", None, None),
        ("addr [::1] check", None, None),
        ("addr ::1 check", Some("'addr' : invalid address: ':' in '::1'."), None),
        (
            "addr 2001:db8::1 check",
            Some("'addr' : invalid address: '2001:db8:' in '2001:db8::1'."),
            None,
        ),
        (
            "addr ::ffff:127.0.0.2 check",
            Some(
                "'addr' : invalid character '.' in port number '127.0.0.2' in '::ffff:127.0.0.2'.",
            ),
            None,
        ),
        ("addr ipv4@127.0.0.2 check", None, None),
        ("addr ipv6@[::1]:27502 check", None, None),
        ("addr ipv6@::1 check", Some("'addr' : invalid address: ':' in 'ipv6@::1'."), None),
        (
            "addr unix@/tmp/sa/x.sock check",
            None,
            Some(Some(
                "'addr' : address prefix 'unix@' is not implemented in Alcyon for 'addr' in 'unix@/tmp/sa/x.sock'.",
            )),
        ),
        (
            "addr /tmp/sa/x.sock check",
            None,
            Some(Some(
                "'addr' : address prefix 'unix@' is not implemented in Alcyon for 'addr' in '/tmp/sa/x.sock'.",
            )),
        ),
        (
            "addr abns@x check",
            None,
            Some(Some(
                "'addr' : address prefix 'abns@' is not implemented in Alcyon for 'addr' in 'abns@x'.",
            )),
        ),
        (
            "addr udp@127.0.0.2:27502 check",
            Some("'addr' : dgram-type address not acceptable in 'udp@127.0.0.2:27502'."),
            None,
        ),
        (
            "addr fd@3 check",
            Some("'addr' : a file descriptor is not acceptable here in 'fd@3'."),
            None,
        ),
        ("addr localhost:27502 check", None, None),
        (
            "addr nosuchhost.invalid:1 check",
            Some(
                "'addr' : invalid address: 'nosuchhost.invalid' in 'nosuchhost.invalid:1'.",
            ),
            None,
        ),
        ("addr ${H}:${P} check", None, None),
        ("addr 127.0.0.2:27502 addr 127.0.0.3 check", None, None),
        // `str2sa_range` port and address edges, measured on the oracle.
        (
            "addr ${__NOPE__} check",
            Some(
                "'addr' : '${__NOPE__}' resolves to an empty address (environment variable missing?)",
            ),
            None,
        ),
        (
            "addr uxdg@/tmp/x.sock check",
            Some("'addr' : dgram-type address not acceptable in 'uxdg@/tmp/x.sock'."),
            None,
        ),
        (
            "addr uxst@/tmp/x.sock check",
            None,
            Some(Some(
                "'addr' : address prefix 'uxst@' is not implemented in Alcyon for 'addr' in 'uxst@/tmp/x.sock'.",
            )),
        ),
        (
            "addr abnsz@x check",
            None,
            Some(Some(
                "'addr' : address prefix 'abnsz@' is not implemented in Alcyon for 'addr' in 'abnsz@x'.",
            )),
        ),
        (
            "addr 127.0.0.2:99999999999999999999 check",
            Some("'addr' : invalid port '99999999999999999999'."),
            None,
        ),
        (
            "addr 127.0.0.2:123abc check",
            Some("'addr' : invalid character 'a' in port number '123abc' in '127.0.0.2:123abc'."),
            None,
        ),
        ("addr [1] check", Some("'addr' : invalid address: '[1]' in '[1]'."), None),
        ("addr [::1 check", Some("'addr' : invalid address: '[:' in '[::1'."), None),
        ("addr :: check", Some("'addr' : invalid address: ':' in '::'."), None),
        ("addr [::] check", None, None),
        ("addr ipv6@ check", None, None),
        ("addr ipv4@::1 check", Some("'addr' : invalid address: ':' in 'ipv4@::1'."), None),
        (
            "addr ipv6@127.0.0.1 check",
            Some("'addr' : invalid address: '127.0.0.1' in 'ipv6@127.0.0.1'."),
            None,
        ),
        ("addr ipv6@localhost check", None, None),
        ("addr * check", None, None),
        // The agent check: `agent-addr` is an IP only (a port in it is refused).
        (
            "agent-addr 127.0.0.2:80 agent-check agent-inter 200",
            Some("parsing agent-addr failed. Check if '127.0.0.2:80' is correct address."),
            None,
        ),
        ("agent-addr [::1] agent-check agent-port 80 agent-inter 200", None, None),
        ("agent-addr 127.0.0.2 agent-check agent-port 80 agent-inter 200", None, None),
        // `str2ip` special forms: `::` is any v6, `*` (and empty) any v4, a resolvable
        // name, and a malformed bracket is refused.
        (
            "agent-addr [1] agent-check agent-port 80 agent-inter 200",
            Some("parsing agent-addr failed. Check if '[1]' is correct address."),
            None,
        ),
        ("agent-addr :: agent-check agent-port 80 agent-inter 200", None, None),
        ("agent-addr * agent-check agent-port 80 agent-inter 200", None, None),
        ("agent-addr localhost agent-check agent-port 80 agent-inter 200", None, None),
        (
            "agent-addr nosuchhost.invalid agent-check agent-port 80 agent-inter 200",
            Some("parsing agent-addr failed. Check if 'nosuchhost.invalid' is correct address."),
            None,
        ),
    ]
}

#[test]
fn addr_load_rows() {
    let rows = rows();
    let oracle = is_oracle();
    let lock = Arc::new(Mutex::new(Vec::new()));
    thread::scope(|s| {
        for (i, (kw, expected, alcyon)) in rows.iter().enumerate() {
            let expected = if oracle {
                *expected
            } else {
                (*alcyon).unwrap_or(*expected)
            };
            let kw = *kw;
            let lock = Arc::clone(&lock);
            s.spawn(move || {
                let (ok, stderr) = run_c(kw, CFG_C);
                let failure = if expected.is_none() {
                    (!ok).then(|| format!("row {kw:?} should be valid, got: {stderr}"))
                } else {
                    let msg = expected.unwrap();
                    (ok || !stderr.contains(msg)).then(|| {
                        format!(
                            "row {kw:?} should be refused with {msg:?}, ok={ok}, stderr: {stderr}"
                        )
                    })
                };
                if let Some(f) = failure {
                    lock.lock().unwrap().push(format!("{}: {f}", i + 1));
                }
            });
        }
    });
    let failures = lock.lock().unwrap().drain(..).collect::<Vec<_>>();
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn addr_default_server_rows() {
    // `default-server` reads `addr` and `port` with the same code as `server`.
    let rows: Vec<(&str, Option<&str>)> = vec![
        ("addr 127.0.0.2:27502 port 27503", None),
        ("addr 127.0.0.2:27502", None),
        ("port 27503", None),
        (
            "agent-addr 127.0.0.2:80",
            Some("parsing agent-addr failed. Check if '127.0.0.2:80' is correct address."),
        ),
    ];
    for (kw, expected) in rows {
        let (ok, stderr) = run_c(kw, CFG_DEF);
        let failure = if expected.is_none() {
            (!ok).then(|| format!("default-server {kw:?} should be valid, got: {stderr}"))
        } else {
            let msg = expected.unwrap();
            (ok || !stderr.contains(msg)).then(|| {
                format!(
                    "default-server {kw:?} should be refused with {msg:?}, ok={ok}, stderr: {stderr}"
                )
            })
        };
        assert!(failure.is_none(), "{}", failure.unwrap());
    }
}

// ---------------------------------------------------------------------------
// At run time: rows R1-R9.
// ---------------------------------------------------------------------------

fn rt_cfg(fport: u16, srv: u16, extra_backend: &str, server_kw: &str) -> String {
    format!(
        "global
    stats socket @SOCK@ level admin
defaults
    mode tcp
    timeout connect 1s
    timeout client 1s
    timeout server 1s
    timeout check 1s
frontend f
    bind 127.0.0.1:{fport}
    default_backend b
backend b
{extra_backend}
    server s1 127.0.0.1:{srv} {server_kw}
"
    )
}

fn run_rt(
    name: &str,
    cfg: String,
    listeners: Vec<(SocketAddr, bool)>,
    col: &str,
    expect: &str,
) {
    let (proc, _dir, sock, err_path) = spawn_proxy(&cfg);
    for (addr, close) in &listeners {
        start_listener(*addr, *close);
    }
    let deadline = Instant::now() + Duration::from_secs(8);
    let mut last = String::new();
    loop {
        last = stat_col(&sock, "b", col);
        if last == expect {
            break;
        }
        if Instant::now() > deadline {
            let err = std::fs::read_to_string(&err_path).unwrap_or_default();
            panic!("{name}: {col} never reached {expect} (last {last:?}); stderr: {err}");
        }
        thread::sleep(Duration::from_millis(100));
    }
    drop(proc);
}

#[test]
fn addr_runtime_rows() {
    // One `addr` port per row: the listener threads outlive their row (they are
    // detached), and a later row's check must not reach an earlier row's listener.
    let a1 = common::reserve_port(); // the port kept in `addr` (R1)
    let a2 = common::reserve_port(); // the port kept in `addr` (R2)
    let a3 = common::reserve_port(); // the port kept in `addr` (R3)
    let a4 = common::reserve_port(); // the port kept in `addr` (R4)
    let a7 = common::reserve_port(); // the port kept in `addr` (R7)
    let p3 = common::reserve_port(); // `port` keyword (R3)
    let p4 = common::reserve_port(); // `port` keyword (R4)
    let a6 = common::reserve_port(); // bracketed IPv6 port (R6)
    let p7 = common::reserve_port(); // `tcp-check connect port` (R7)
    let a8 = common::reserve_port(); // agent-port (R8)
    let a9 = common::reserve_port(); // agent-port (R9)
    let a10 = common::reserve_port(); // agent-port (R10)
    let s1 = common::reserve_port();
    let s2 = common::reserve_port();
    let s3 = common::reserve_port();
    let s4 = common::reserve_port();
    let s5 = common::reserve_port();
    let s6 = common::reserve_port();
    let s7 = common::reserve_port();
    let s8 = common::reserve_port();
    let s9 = common::reserve_port();
    let s10 = common::reserve_port();
    let f1 = common::reserve_port();
    let f2 = common::reserve_port();
    let f3 = common::reserve_port();
    let f4 = common::reserve_port();
    let f5 = common::reserve_port();
    let f6 = common::reserve_port();
    let f7 = common::reserve_port();
    let f8 = common::reserve_port();
    let f9 = common::reserve_port();
    let f10 = common::reserve_port();

    // R1: the check reaches the `addr` address and port.
    run_rt(
        "R1",
        rt_cfg(f1, s1, "", &format!("addr 127.0.0.2:{a1} check inter 200")),
        vec![(SocketAddr::from(([127, 0, 0, 2], a1)), false)],
        "check_status",
        "L4OK",
    );
    // R2: the port is `addr`'s, not the server's: the server-port listener is not hit.
    run_rt(
        "R2",
        rt_cfg(f2, s2, "", &format!("addr 127.0.0.2:{a2} check inter 200")),
        vec![(SocketAddr::from(([127, 0, 0, 2], s2)), false)],
        "check_status",
        "L4CON",
    );
    // R3: `port` wins over `addr`'s port.
    run_rt(
        "R3",
        rt_cfg(
            f3,
            s3,
            "",
            &format!("addr 127.0.0.2:{a3} port {p3} check inter 200"),
        ),
        vec![(SocketAddr::from(([127, 0, 0, 2], p3)), false)],
        "check_status",
        "L4OK",
    );
    // R4: `port` wins whatever the order of the keywords.
    run_rt(
        "R4",
        rt_cfg(
            f4,
            s4,
            "",
            &format!("check inter 200 port {p4} addr 127.0.0.2:{a4}"),
        ),
        vec![(SocketAddr::from(([127, 0, 0, 2], a4)), false)],
        "check_status",
        "L4CON",
    );
    // R5: no port in `addr` (0): the server's port is used.
    run_rt(
        "R5",
        rt_cfg(f5, s5, "", "addr 127.0.0.2:0 check inter 200"),
        vec![(SocketAddr::from(([127, 0, 0, 2], s5)), false)],
        "check_status",
        "L4OK",
    );
    // R6: a bracketed IPv6 address with a port.
    run_rt(
        "R6",
        rt_cfg(f6, s6, "", &format!("addr [::1]:{a6} check inter 200")),
        vec![(SocketAddr::from(([0, 0, 0, 0, 0, 0, 0, 1], a6)), false)],
        "check_status",
        "L4OK",
    );
    // R7: a `tcp-check connect port` rule wins over everything.
    run_rt(
        "R7",
        rt_cfg(
            f7,
            s7,
            &format!("    option tcp-check\n    tcp-check connect port {p7}\n"),
            &format!("addr 127.0.0.2:{a7} check inter 200"),
        ),
        vec![(SocketAddr::from(([127, 0, 0, 2], p7)), false)],
        "check_status",
        "L4OK",
    );
    // R8: the agent check used the `addr` IP (127.0.0.2) and its `agent-port`;
    // the agent listener answered nothing -> L7RSP.
    run_rt(
        "R8",
        rt_cfg(
            f8,
            s8,
            "",
            &format!("addr 127.0.0.2 agent-check agent-port {a8} agent-inter 200"),
        ),
        vec![
            (SocketAddr::from(([127, 0, 0, 2], a8)), true),
            (SocketAddr::from(([127, 0, 0, 1], s8)), false),
        ],
        "agent_status",
        "L7RSP",
    );
    // R9: same, but only the server's IP listens: the agent check must not use it -> L4CON.
    run_rt(
        "R9",
        rt_cfg(
            f9,
            s9,
            "",
            &format!("addr 127.0.0.2 agent-check agent-port {a9} agent-inter 200"),
        ),
        vec![
            (SocketAddr::from(([127, 0, 0, 1], a9)), true),
            (SocketAddr::from(([127, 0, 0, 1], s9)), false),
        ],
        "agent_status",
        "L4CON",
    );
    // R10: no `addr` and no `agent-addr`: the agent check uses the server's own address
    // and its `agent-port`; the agent listener answers nothing -> L7RSP.
    run_rt(
        "R10",
        rt_cfg(f10, s10, "", &format!("agent-check agent-port {a10} agent-inter 200")),
        vec![(SocketAddr::from(([127, 0, 0, 1], a10)), true)],
        "agent_status",
        "L7RSP",
    );
    // R11: an `option httpchk` check with no `http-check connect` rule uses the implicit
    // connect, which must use the `addr` keyword's IP and port (not the server's). The
    // HTTP listener on the `addr` answers 200 -> L7OK. The HTTP listener is started
    // separately (not via `run_rt`, which would bind a plain TCP listener there).
    let f11 = common::reserve_port();
    let s11 = common::reserve_port();
    let p11 = common::reserve_port();
    start_http_listener(SocketAddr::from(([127, 0, 0, 2], p11)));
    run_rt(
        "R11",
        rt_cfg(f11, s11, "option httpchk", &format!("addr 127.0.0.2:{p11} check inter 200")),
        vec![(SocketAddr::from(([127, 0, 0, 1], s11)), false)],
        "check_status",
        "L7OK",
    );
    // R12: an `http-check connect addr` rule overrides the connect target with its own
    // address; the rule's own port wins over everything. The HTTP listener on the rule's
    // address answers 200 -> L7OK.
    let f12 = common::reserve_port();
    let s12 = common::reserve_port();
    let p12 = common::reserve_port();
    start_http_listener(SocketAddr::from(([127, 0, 0, 2], p12)));
    run_rt(
        "R12",
        rt_cfg(
            f12,
            s12,
            &format!("option httpchk\n  http-check connect addr 127.0.0.2:{p12}\n  http-check send meth GET\n  http-check expect status 200"),
            "check inter 200",
        ),
        vec![(SocketAddr::from(([127, 0, 0, 1], s12)), false)],
        "check_status",
        "L7OK",
    );
}

// ---------------------------------------------------------------------------
// `show servers state`: the port kept in `addr` is not the check port.
// ---------------------------------------------------------------------------

#[test]
fn addr_in_servers_state() {
    let a2 = common::reserve_port();
    let p3 = common::reserve_port();

    for (name, server_kw, fport, expect) in [
        (
            "a",
            format!("addr 127.0.0.2:{a2} check inter 200"),
            common::reserve_port(),
            ["0".to_string(), "127.0.0.2".to_string(), "127.0.0.2".to_string(), "0".to_string()],
        ),
        (
            "b",
            format!("addr 127.0.0.2 port {p3} check inter 200"),
            common::reserve_port(),
            [p3.to_string(), "127.0.0.2".to_string(), "127.0.0.2".to_string(), p3.to_string()],
        ),
        (
            // Row 27: the last `addr` wins, port and all.
            "c",
            format!("addr 127.0.0.2:{a2} addr 127.0.0.3 check inter 200"),
            common::reserve_port(),
            ["0".to_string(), "127.0.0.3".to_string(), "127.0.0.3".to_string(), "0".to_string()],
        ),
    ] {
        let (proc, _dir, sock, err_path) =
            spawn_proxy(&rt_cfg(fport, common::reserve_port(), "", &server_kw));
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut fields = Vec::new();
        while Instant::now() < deadline {
            fields = server_state_fields(&sock, "b", "s1");
            if !fields.is_empty() {
                break;
            }
            thread::sleep(Duration::from_millis(50));
        }
        let err = std::fs::read_to_string(&err_path).unwrap_or_default();
        assert!(!fields.is_empty(), "{name}: no state line; stderr: {err}");
        // 21 srv_check_port, 22 srv_check_addr, 23 srv_agent_addr, 24 srv_agent_port.
        let got = [
            fields.get(21).cloned().unwrap_or_default(),
            fields.get(22).cloned().unwrap_or_default(),
            fields.get(23).cloned().unwrap_or_default(),
            fields.get(24).cloned().unwrap_or_default(),
        ];
        assert_eq!(
            got, expect,
            "{name}: servers state row: {fields:?}; stderr: {err}"
        );
        drop(proc);
    }
}
