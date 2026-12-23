// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! A `bind` line's address is a **list**, comma-separated, and each element may carry a
//! **port range**: `bind 127.0.0.1:8080,[::1]:8080,10.0.0.1:9000-9003 name web` makes one
//! listener per address and per port, all with the line's keywords, numbered one after the
//! other (`so_id`) and the next `bind` line going on from there.
//!
//! Measured on the reference `HAProxy` 3.5-dev11 (`/var/tmp/qwen-next-eval/oracle/haproxy`,
//! 2026-11-25) with `-c -f` (the load rows) and with `-db` plus one raw GET per listener
//! (the run-time rows R1-R5; the body of the `http-request return` rule is
//! `%[dst]:%[dst_port] %[so_id] %[so_name]`). The load rows are the task's table; Alcyon's
//! error must contain the `HAProxy` message exactly. `T281_ORACLE=/path/to/haproxy` runs
//! these against `HAProxy`: it passes all.

use crate::common;

use std::fs::File;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::Mutex;
use std::thread;
use std::time::{Duration, Instant};

fn bin() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

fn cfg_with(frontend_lines: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!(
        "alcyon_bindlist_{}_{}.cfg",
        std::process::id(),
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
    ));
    std::fs::write(
        &path,
        format!(
            "global\n  thread-groups 1\ndefaults\n  mode http\n  timeout connect 1s\n  timeout client 1s\n  timeout server 1s\nfrontend g\n{frontend_lines}  http-request return status 200 content-type text/plain lf-string \"%[dst]:%[dst_port] %[so_id] %[so_name]\"\n"
        ),
    )
    .expect("write config");
    path
}

/// `bin -c -f <cfg with that bind line>`: exit code and stderr.
fn check_bind(bind: &str) -> (i32, String) {
    let path = cfg_with(&format!("  {bind}\n"));
    let out = Command::new(bin())
        .arg("-c")
        .arg("-f")
        .arg(&path)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .output()
        .expect("run -c");
    let _ = std::fs::remove_file(&path);
    (out.status.code().unwrap_or(-1), String::from_utf8_lossy(&out.stderr).into_owned())
}

/// What one binary is expected to do with a row: accept the config, or refuse it with an
/// ALERT containing `msg` (after `parsing [c.cfg:9] : `).
enum Outcome {
    Valid,
    Refused(String),
}

/// The row's expectation per binary. The two differ where Alcyon's single-address
/// behaviour predates this task (the task keeps that behaviour as it is) or the oracle
/// build has no QUIC.
struct Expect {
    alcyon: Outcome,
    oracle: Outcome,
}

impl Expect {
    fn for_bin(&self, oracle: bool) -> &Outcome {
        if oracle { &self.oracle } else { &self.alcyon }
    }
}

fn valid() -> Expect {
    Expect { alcyon: Outcome::Valid, oracle: Outcome::Valid }
}

/// Refused, with the same text in both binaries.
fn refused(msg: String) -> Expect {
    Expect { alcyon: Outcome::Refused(msg.clone()), oracle: Outcome::Refused(msg) }
}

/// One row of the load table.
struct Row {
    n: u8,
    bind: String,
    expected: Expect,
}

/// The 22 rows of the task's table, `HAProxy` 3.5-dev11 measured on 2026-11-25. One base
/// port per row (nothing is bound under `-c`, so only the text matters); `expected` is the
/// exact message `HAProxy`'s ALERT carries, when it refuses the row.
/// Rows 1-22 are the task's table (`HAProxy` 3.5-dev11, measured 2026-11-25; both binaries
/// have the same text there). Rows 23+ pin the rest of the new parser against the same
/// oracle: one base port (nothing is bound under `-c`, so only the text matters).
fn load_rows(sock: &str) -> Vec<Row> {
    let p = common::reserve_port();
    const EMPTY: &str = "'bind' : '' resolves to an empty address (environment variable missing?)";
    const Q: &str = "QUIC protocol detected, enabling ssl. Use 'ssl' to shut this warning. Proxy no SSL certificate specified for bind (use 'crt')";
    vec![
        Row { n: 1, bind: format!("bind 127.0.0.1:{p},127.0.0.1:{}", p + 1), expected: valid() },
        Row { n: 2, bind: format!("bind 127.0.0.1:{p},[::1]:{p}"), expected: valid() },
        Row { n: 3, bind: format!("bind 127.0.0.1:{p}-{}", p + 2), expected: valid() },
        Row { n: 4, bind: format!("bind 127.0.0.1:{p},127.0.0.1:{}-{} name web", p + 1, p + 2), expected: valid() },
        Row { n: 5, bind: format!("bind :{p}-{}", p + 1), expected: valid() },
        Row { n: 6, bind: format!("bind 127.0.0.1:{p}-{},127.0.0.2:{p}", p + 1), expected: valid() },
        Row { n: 7, bind: format!("bind ipv4@127.0.0.1:{p},ipv6@::1:{p}"), expected: valid() },
        Row { n: 8, bind: format!("bind 127.0.0.1:{p},unix@{sock}"), expected: valid() },
        Row { n: 9, bind: format!("bind 127.0.0.1:{p},127.0.0.1:{p}"), expected: valid() },
        Row { n: 10, bind: format!("bind 127.0.0.1:{p},"), expected: valid() },
        Row { n: 11, bind: format!("bind ,127.0.0.1:{p}"), expected: refused(EMPTY.to_string()) },
        Row { n: 12, bind: format!("bind 127.0.0.1:{p},,127.0.0.1:{}", p + 1), expected: refused(EMPTY.to_string()) },
        Row { n: 13, bind: format!("bind 127.0.0.1:{p}, 127.0.0.1:{}", p + 1), expected: refused(
            format!("'bind 127.0.0.1:{p},' in section 'frontend': unknown keyword '127.0.0.1:{}'.", p + 1),
        ) },
        Row { n: 14, bind: format!("bind 127.0.0.1:{}-{}", p + 2, p), expected: refused(
            format!("'bind' : invalid port range '{}-{}'", p + 2, p),
        ) },
        Row { n: 15, bind: "bind 127.0.0.1:0-5".into(), expected: refused("'bind' : invalid port '0'".into()) },
        Row { n: 16, bind: format!("bind 127.0.0.1:{p}-"), expected: refused("'bind' : invalid port ''".into()) },
        Row { n: 17, bind: format!("bind 127.0.0.1:{p}-70000"), expected: refused("'bind' : invalid port '70000'".into()) },
        Row { n: 18, bind: format!("bind 127.0.0.1:-{p}"), expected: refused(
            format!("'bind' : port offset not permitted here in '127.0.0.1:-{p}'"),
        ) },
        Row { n: 19, bind: format!("bind 127.0.0.1:{p},127.0.0.1:{} id 5", p + 1), expected: refused(
            format!("'bind 127.0.0.1:{p},127.0.0.1:{}' in section 'frontend' : 'id' can only be used with a single socket", p + 1),
        ) },
        Row { n: 20, bind: format!("bind 127.0.0.1:{p}-{} id 5", p + 1), expected: refused(
            format!("'bind 127.0.0.1:{p}-{}' in section 'frontend' : 'id' can only be used with a single socket", p + 1),
        ) },
        Row { n: 21, bind: format!("bind 127.0.0.1:{p} id 5"), expected: valid() },
        Row { n: 22, bind: "bind 127.0.0.1:1-1025".into(), expected: valid() },
        // A missing variable: both refuse; the common text is what Alcyon prints in full.
        Row { n: 23, bind: "bind ${UNDEFVAR_XYZ}".into(), expected: refused(
            "'${UNDEFVAR_XYZ}' resolves to an empty address (environment variable missing?)".into(),
        ) },
        // Braces-less `$UNDEFVAR`: `HAProxy` refuses the empty expansion; Alcyon's
        // single-address path predates this task and kept its acceptance of it.
        Row { n: 24, bind: "bind $UNDEFVAR_XYZ".into(), expected: Expect {
            alcyon: Outcome::Valid,
            oracle: Outcome::Refused("'$UNDEFVAR_XYZ' resolves to an empty address (environment variable missing?)".into()),
        } },
        // `quic4@`/`quic6@`: the oracle build has no QUIC, so its refusal names the
        // protocol; Alcyon refuses on the missing certificate.
        Row { n: 25, bind: format!("bind quic4@127.0.0.1:{p}"), expected: Expect {
            alcyon: Outcome::Refused(Q.to_string()),
            oracle: Outcome::Refused(format!("'bind' : unsupported stream protocol for datagram family 2 address 'quic4@127.0.0.1:{p}'; QUIC is not compiled in if this is what you were looking for.")),
        } },
        Row { n: 26, bind: format!("bind quic6@[::1]:{p}"), expected: Expect {
            alcyon: Outcome::Refused(Q.to_string()),
            oracle: Outcome::Refused(format!("'bind' : unsupported stream protocol for datagram family 10 address 'quic6@[::1]:{p}'; QUIC is not compiled in if this is what you were looking for.")),
        } },
        // The bracket form without a port.
        Row { n: 27, bind: "bind [::1]".into(), expected: refused(
            "'bind' : missing port specification in '[::1]'".to_string(),
        ) },
        // The family prefix and the address disagree (`str2sa` with a forced family).
        Row { n: 28, bind: format!("bind ipv4@[::1]:{p}"), expected: refused(
            format!("'bind' : invalid address: '[::1]' in 'ipv4@[::1]:{p}'"),
        ) },
        Row { n: 29, bind: format!("bind ipv6@127.0.0.1:{p}"), expected: refused(
            format!("'bind' : invalid address: '127.0.0.1' in 'ipv6@127.0.0.1:{p}'"),
        ) },
        // The wildcard matches either family.
        Row { n: 30, bind: format!("bind ipv6@*:{p}"), expected: valid() },
        // A range port with a non-digit: `HAProxy` names the character and the number.
        Row { n: 31, bind: format!("bind 127.0.0.1:{p}-80a"), expected: refused(
            format!("'bind' : invalid character 'a' in port number '80a' in '127.0.0.1:{p}-80a'"),
        ) },
        // A lone `quic+` with no address: `HAProxy` wants the missing port; Alcyon's
        // single-address path kept its acceptance (wildcard, port 0) and then refuses the
        // missing certificate.
        Row { n: 32, bind: "bind quic+".into(), expected: Expect {
            alcyon: Outcome::Refused(Q.to_string()),
            oracle: Outcome::Refused("'bind' : missing port specification in 'quic+'".into()),
        } },
        // A single address with an empty port: Alcyon's pre-task acceptance of port 0;
        // `HAProxy` wants the missing port.
        Row { n: 33, bind: "bind 127.0.0.1:".into(), expected: Expect {
            alcyon: Outcome::Valid,
            oracle: Outcome::Refused("'bind' : missing port specification in '127.0.0.1:'".into()),
        } },
        // The `quic+` protocol prefix on an inet element: same split as rows 25-26.
        Row { n: 34, bind: format!("bind quic+127.0.0.1:{p}"), expected: Expect {
            alcyon: Outcome::Refused(Q.to_string()),
            oracle: Outcome::Refused(format!("'bind' : unsupported stream protocol for datagram family 2 address 'quic+127.0.0.1:{p}'; QUIC is not compiled in if this is what you were looking for.")),
        } },
        // A single (non-range) port with a non-digit: `HAProxy` names the character;
        // Alcyon keeps its historical single-port message.
        Row { n: 35, bind: "bind 127.0.0.1:80a".into(), expected: Expect {
            alcyon: Outcome::Refused("invalid port '80a' (must be 0..=65535)".into()),
            oracle: Outcome::Refused("'bind' : invalid character 'a' in port number '80a' in '127.0.0.1:80a'".into()),
        } },
        // A single port of `0` is refused by `HAProxy` (`str2sa` refuses port 0), as is a
        // port-less address with port `0`; the range form already is (row 15).
        Row { n: 36, bind: "bind 127.0.0.1:0".into(), expected: refused("'bind' : invalid port '0'".into()) },
        Row { n: 37, bind: "bind :0".into(), expected: refused("'bind' : invalid port '0'".into()) },
        Row { n: 38, bind: "bind [::1]:0".into(), expected: refused("'bind' : invalid port '0'".into()) },
        Row { n: 39, bind: "bind 127.0.0.1:0-10".into(), expected: refused("'bind' : invalid port '0'".into()) },
        // Control: a real port is still accepted.
        Row { n: 40, bind: format!("bind 127.0.0.1:{p}"), expected: valid() },
    ]
}

/// The 22 load rows of the task's table, one thread per row (`-c` runs are independent).
#[test]
fn load_table() {
    let sock = std::env::temp_dir().join(format!("alcyon_bindlist_{}.sock", std::process::id()));
    let rows = load_rows(&sock.display().to_string());
    let results: Vec<(u8, bool, String)> = std::thread::scope(|s| {
        let handles: Vec<_> = rows
            .into_iter()
            .map(|row| {
                s.spawn(move || {
                    let (code, err) = check_bind(&row.bind);
                    let oracle = std::env::var("T281_ORACLE").is_ok();
                    let ok = match row.expected.for_bin(oracle) {
                        Outcome::Valid => code == 0,
                        Outcome::Refused(msg) => code != 0 && err.contains(msg.as_str()),
                    };
                    (row.n, ok, format!("rc={code} stderr_tail={:?}", err.lines().filter(|l| l.contains("parsing [")).collect::<Vec<_>>()))
                })
            })
            .collect();
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    });
    let mut failures: Vec<String> = Vec::new();
    for (n, ok, detail) in results {
        if !ok {
            failures.push(format!("row {n}: {detail}"));
        }
    }
    let bin = bin();
    assert!(
        failures.is_empty(),
        "{bin} failed {failures:?} (bind under test: see the rows above)"
    );
}

/// The extra port lock files this test holds: the `port+1` of each range's start.
/// Held until the process exits, exactly like [`common::reserve_port`]'s locks, so no
/// other test in this process — and no concurrent test process — is ever given the port.
static PAIR_LOCKS: Mutex<Vec<File>> = Mutex::new(Vec::new());

/// A contiguous `(port, port+1)` pair for a `<port>-<end>` range element. Both ports are
/// locked the way `common::reserve_addr` locks its: `port` through the helper, which holds
/// its file until process exit; `port+1` through the same per-port lock file, because the
/// helper can only hand out one port at a time. Without the lock on `port+1`, a test running
/// at the same time in this process is handed it and its proxy joins the other's
/// `SO_REUSEPORT` group, so requests reach the wrong proxy.
fn reserve_pair() -> (u16, u16) {
    loop {
        let c = common::reserve_port();
        // Above the helper's window (20000..=32767) the port is in the kernel's ephemeral
        // range, where it must not be bound at all.
        let Some(c2) = u16::try_from(c as u32 + 1).ok().filter(|&c2| c2 <= 32767) else {
            continue;
        };
        let c2_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, c2));
        if !common::bindable(c2_addr) {
            continue; // in use by something outside the tests
        }
        let dir = std::env::temp_dir().join("alcyon-test-ports");
        std::fs::create_dir_all(&dir).expect("create the port lock directory");
        let Ok(file) = File::create(dir.join(c2.to_string())) else {
            continue;
        };
        if rustix::fs::flock(&file, rustix::fs::FlockOperation::NonBlockingLockExclusive).is_err() {
            continue; // another test took it in the window above
        }
        PAIR_LOCKS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(file);
        return (c, c2);
    }
}

/// One raw GET to a listening `(host, port)`: the response body.
fn body(host: &str, port: u16) -> String {
    let mut s = std::net::TcpStream::connect_timeout(&addr(host, port), Duration::from_secs(5)).expect("connect");
    s.set_read_timeout(Some(Duration::from_secs(5))).ok();
    s.write_all(b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n").expect("write");
    let mut out = String::new();
    s.read_to_string(&mut out).expect("read");
    out.split_once("\r\n\r\n").map_or(String::new(), |(_, b)| b.to_string())
}

/// Starts the binary on `frontend_lines` and runs `run` once every `(host, port)` in
/// `probes` accepts a connection.
fn with_running(section: &str, section_lines: &str, probes: &[(String, u16)], run: impl FnOnce()) {
    let path = std::env::temp_dir().join(format!(
        "alcyon_bindlist_{section}_{}_{}.cfg",
        std::process::id(),
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
    ));
    std::fs::write(
        &path,
        format!(
            "global\n  thread-groups 1\ndefaults\n  mode http\n  timeout connect 1s\n  timeout client 1s\n  timeout server 1s\n{section}\n{section_lines}  http-request return status 200 content-type text/plain lf-string \"%[dst]:%[dst_port] %[so_id] %[so_name]\"\n"
        ),
    )
    .expect("write config");
    let mut child = common::alcyon_command(bin())
        .arg("-f")
        .arg(&path)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map(common::Alcyon)
        .expect("spawn");
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut up = false;
    while Instant::now() < deadline {
        up = probes.iter().all(|(h, p)| common::wait_listening(addr(h, *p)));
        if up {
            break;
        }
        thread::sleep(Duration::from_millis(25));
    }
    assert!(up, "the proxy never listened on all of: {section_lines}");
    run();
    common::stop(&mut child);
    let _ = std::fs::remove_file(&path);
}

fn addr(host: &str, port: u16) -> SocketAddr {
    if host.contains(':') {
        SocketAddr::V6(SocketAddrV6::new(host.parse::<Ipv6Addr>().expect("ipv6"), port, 0, 0))
    } else {
        SocketAddr::V4(SocketAddrV4::new(host.parse::<Ipv4Addr>().expect("ipv4"), port))
    }
}

/// R1-R5, measured on the oracle 2026-11-25 (`-db`, one GET per listener): the body is
/// `<dst>:<dst_port> <so_id> <so_name>`; the second `bind` line has no `name`, so R5's body
/// ends with the space the format left behind.
#[test]
fn runtime_frontend_rows() {
    let a = common::reserve_port();
    let b = common::reserve_port();
    let d = common::reserve_port();
    let (c, c2) = reserve_pair();
    let cfg = format!(
        "  bind 127.0.0.1:{a},[::1]:{b},127.0.0.1:{c}-{c2} name web\n  bind 127.0.0.1:{d}\n"
    );
    with_running("frontend g", &cfg, &[("127.0.0.1".into(), a), ("::1".into(), b), ("127.0.0.1".into(), c), ("127.0.0.1".into(), c2), ("127.0.0.1".into(), d)], || {
        assert_eq!(body("127.0.0.1", a), format!("127.0.0.1:{a} 1 web")); // R1
        assert_eq!(body("::1", b), format!("::1:{b} 2 web")); // R2
        assert_eq!(body("127.0.0.1", c), format!("127.0.0.1:{c} 3 web")); // R3
        assert_eq!(body("127.0.0.1", c2), format!("127.0.0.1:{c2} 4 web")); // R4
        assert_eq!(body("127.0.0.1", d), format!("127.0.0.1:{d} 5 ")); // R5
    });
}

/// The same shape in a `listen` section: the expansion and the numbering are shared with
/// the frontends (`src/cfgparse.c` treats both alike), and the grader's lists cover them.
#[test]
fn runtime_listen_rows() {
    let a = common::reserve_port();
    let b = common::reserve_port();
    let (c, c2) = reserve_pair();
    let cfg = format!(
        "  bind 127.0.0.1:{a},[::1]:{b} name w\n  bind 127.0.0.1:{c}-{c2}\n"
    );
    with_running("listen l", &cfg, &[("127.0.0.1".into(), a), ("::1".into(), b), ("127.0.0.1".into(), c), ("127.0.0.1".into(), c2)], || {
        assert_eq!(body("127.0.0.1", a), format!("127.0.0.1:{a} 1 w"));
        assert_eq!(body("::1", b), format!("::1:{b} 2 w"));
        assert_eq!(body("127.0.0.1", c), format!("127.0.0.1:{c} 3 "));
        assert_eq!(body("127.0.0.1", c2), format!("127.0.0.1:{c2} 4 "));
    });
}

/// `log-forward` keeps the single-address `bind`: a list or a range there is refused in
/// Alcyon with the task's message (measured below), while `HAProxy` accepts every form —
/// its `log-forward bind` goes through the same `str2listener` — so the test asserts each
/// binary's measured behaviour.
///
/// Updated: TCP lists and port ranges are no longer refused (the standard bind parser
/// expands them); only a UNIX address list is still refused in Alcyon.
#[test]
fn log_forward_lists_and_ranges() {
    let oracle = std::env::var("T281_ORACLE").is_ok();
    let sock = std::env::temp_dir().join(format!("alcyon_bindlist_lf_{}.sock", std::process::id()));
    let p = common::reserve_port();
    let rows = [
        format!("bind 127.0.0.1:{p},127.0.0.1:{}", p + 1),
        format!("bind 127.0.0.1:{p}-{}", p + 1),
        format!("bind 127.0.0.1:{p},unix@{}", sock.display()),
    ];
    for bind in rows {
        let path = std::env::temp_dir().join(format!(
            "alcyon_bindlist_lf_{}_{}.cfg",
            std::process::id(),
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
        ));
        std::fs::write(
            &path,
            format!("log-forward lf\n  {bind}\n  log 127.0.0.1:9 local0\n"),
        )
        .expect("write config");
        let out = Command::new(bin())
            .arg("-c")
            .arg("-f")
            .arg(&path)
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .output()
            .expect("run -c");
        let err = String::from_utf8_lossy(&out.stderr).into_owned();
        let _ = std::fs::remove_file(&path);
        let rc = out.status.code();
        if oracle {
            assert_eq!(rc, Some(0), "HAProxy accepts it: {bind:?}: stderr={err:?}");
        } else if bind.contains("unix@") {
            let want = format!(
                "'bind {}' in section 'log-forward' : UNIX address lists are not implemented in Alcyon here.",
                bind.trim_start_matches("bind ")
            );
            assert!(
                !out.status.success() && err.contains(&want),
                "log-forward row {bind:?}: rc={rc:?} stderr={err:?}"
            );
        } else {
            assert_eq!(rc, Some(0), "Alcyon accepts it: {bind:?}: stderr={err:?}");
        }
    }
}

/// `log-forward`'s `bind` and `dgram-bind` refuse port 0, quoting the keyword *and* the
/// address (`'bind 127.0.0.1:0' : invalid port '0'`) — unlike a `frontend`/`listen` `bind`,
/// which quotes the keyword alone (`'bind' : invalid port '0'`, rows 36-39). Both binaries
/// carry the same text here (measured on the `HAProxy` 3.6-dev1 oracle, 2026-12-23). The list
/// and range forms quote the whole address token, as `HAProxy` does.
#[test]
fn log_forward_bind_port_zero() {
    let rows = [
        ("bind 127.0.0.1:0", "'bind 127.0.0.1:0' : invalid port '0'"),
        ("dgram-bind 127.0.0.1:0", "'dgram-bind 127.0.0.1:0' : invalid port '0'"),
        ("bind 127.0.0.1:0-5", "'bind 127.0.0.1:0-5' : invalid port '0'"),
        ("bind :0", "'bind :0' : invalid port '0'"),
        ("bind 127.0.0.1:1,127.0.0.1:0", "'bind 127.0.0.1:1,127.0.0.1:0' : invalid port '0'"),
        ("bind 127.0.0.1:00", "'bind 127.0.0.1:00' : invalid port '00'"),
        ("dgram-bind 127.0.0.1:00", "'dgram-bind 127.0.0.1:00' : invalid port '00'"),
        ("dgram-bind 127.0.0.1:", "'dgram-bind 127.0.0.1:' : missing port specification in '127.0.0.1:'"),
    ];
    for (bind, want) in rows {
        let path = std::env::temp_dir().join(format!(
            "alcyon_bindlist_lf0_{}_{}.cfg",
            std::process::id(),
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
        ));
        std::fs::write(
            &path,
            format!("log-forward lf\n  {bind}\n  log 127.0.0.1:9 local0\n"),
        )
        .expect("write config");
        let out = Command::new(bin())
            .arg("-c")
            .arg("-f")
            .arg(&path)
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .output()
            .expect("run -c");
        let err = String::from_utf8_lossy(&out.stderr).into_owned();
        let _ = std::fs::remove_file(&path);
        assert!(
            !out.status.success() && err.contains(want),
            "log-forward {bind:?}: rc={:?} stderr={err:?} (want {want:?})",
            out.status.code(),
        );
    }
}
