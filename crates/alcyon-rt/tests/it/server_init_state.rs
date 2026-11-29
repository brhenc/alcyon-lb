// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! `server` / `default-server` `init-state <none|fully-up|up|down|fully-down>`: the
//! server's initial health counter and operational state at startup (HAProxy's
//! `srv_parse_init_state` + `srv_set_init_state`).
//!
//! Every expectation is measured on the HAProxy 3.5-dev11 oracle (`rise 2 fall 2
//! inter 500`, `show stat` read after the expected number of checks; the `initstaterun.py`
//! matrix). Set `T281_ORACLE=/var/tmp/qwen-next-eval/oracle/haproxy` to run this file
//! against the oracle: it passes every row.
//!
//! Runtime rows (health range `[0 .. rise+fall-1] = [0..3]` with `rise 2 fall 2`):
//!  1. `init-state up`, closed backend, 1 fail   -> `DOWN`,     `L4CON`, chkfail 1, chkdown 1
//!  2. `init-state fully-up`, closed, 1 fail     -> `UP 1/2`,   `L4CON`, chkfail 1, chkdown 0
//!  3. `init-state fully-up`, closed, 2 fails    -> `DOWN`,     `L4CON`, chkfail 2, chkdown 1
//!  4. `init-state down`, open, 1 ok             -> `UP`,       `L4OK`,  chkfail 0, chkdown 0
//!  5. `init-state fully-down`, open, 1 ok       -> `DOWN 1/2`, `L4OK`,  chkfail 0, chkdown 0
//!  6. `init-state fully-down`, open, 2 oks      -> `UP`,       `L4OK`,  chkfail 0, chkdown 0
//!  7. `init-state none`, closed, 1 fail         -> `DOWN`,     `L4CON`, chkfail 0, chkdown 1
//!  8. `default-server ... init-state fully-down`, open, 1 ok -> `DOWN 1/2`, `L4OK`, 0, 0
//!  9. `init-state fully-up disabled`, open      -> `MAINT`,    `""`,    chkfail 0, chkdown 0
//! 10. `mode http`, `init-state down`, before the first check -> `503` to the client at once
//! 14. `init-state down` without `check`, open   -> `DOWN` (no check ever raises it)
//! 15. `listen` section, `init-state fully-up`, 1 fail -> `UP 1/2`, `L4CON`, 1, 0
//! 16. `init-state down enabled` (enabled after), open, 1 ok -> `UP`, `L4OK`, 0, 0
//! 17. `rise 3 fall 3 init-state fully-up`, closed, 2 fails -> `UP 1/3`, `L4CON`, 2, 0
//!
//! Load-time rows (`-c`):
//!  L1. `init-state badval`    -> refuses, names all five values, `but got 'badval'`
//!  L2. `init-state` (no arg)  -> refuses, names all five values, `but got ''`
//!  L3. `track` + `init-state` -> refuses: `unable to set init-state and tracking at the same time!`

use crate::common;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};

static RUN: AtomicUsize = AtomicUsize::new(0);

fn bin() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

/// A unique tag per test invocation: the rows run in parallel threads, so no shared names.
fn tag() -> String {
    format!("sinitst-{}-{}", std::process::id(), RUN.fetch_add(1, Ordering::Relaxed))
}

fn cfg_dir() -> PathBuf {
    let d = std::env::temp_dir().join(tag());
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// The defaults + frontend + backend frame the measured matrix used.
fn tcp_config(fe: u16, sock: &Path, backend_body: &str) -> String {
    format!(
        "global\n  stats socket {sock} mode 600 level admin\n\
         defaults\n  mode tcp\n  timeout connect 1s\n  timeout client 2s\n  timeout server 2s\n\
         frontend f\n  bind 127.0.0.1:{fe}\n  default_backend be\n\
         backend be\n  {backend_body}\n",
        sock = sock.display(),
    )
}

/// Spawn the binary with `-f cfg`; wait for the stats socket `sock` to appear and, when
/// given, for the frontend port to accept. The caller owns the directory (one per row, so
/// the socket path in the config and the one polled here are the same file).
fn start<'a>(fe: Option<u16>, sock: &'a Path, cfg: &str) -> (Child, &'a Path) {
    let path = sock.parent().unwrap().join("cfg");
    std::fs::write(&path, cfg).unwrap();
    let mut cmd = common::alcyon_command(bin());
    cmd.arg("-f").arg(&path).stdout(Stdio::null()).stderr(Stdio::null());
    let mut child = cmd.spawn().expect("spawn proxy");
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if sock.exists() {
            break;
        }
        if matches!(child.try_wait().expect("wait"), Some(_)) || Instant::now() > deadline {
            common::stop(&mut child);
            panic!("proxy exited before the stats socket appeared");
        }
        thread::sleep(Duration::from_millis(20));
    }
    if let Some(fe) = fe {
        let deadline = Instant::now() + Duration::from_secs(10);
        let ok = loop {
            if TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, fe)).is_ok() {
                break true;
            }
            if Instant::now() > deadline {
                break false;
            }
            thread::sleep(Duration::from_millis(20));
        };
        if !ok {
            common::stop(&mut child);
            panic!("frontend port {fe} never accepted");
        }
    }
    (child, sock)
}

/// A backend that accepts and immediately closes: an L4 (TCP) check sees `L4OK`. The
/// handle is dropped, not joined: the accept loop runs until process exit.
fn open_backend(port: u16) -> std::sync::atomic::AtomicBool {
    let l = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, port)).unwrap();
    thread::spawn(move || {
        for s in l.incoming() {
            let _ = s; // accept + drop: the check connects, the socket closes
        }
    });
    std::sync::atomic::AtomicBool::new(true)
}

struct StatRow {
    status: String,
    check_status: String,
    chkfail: String,
    chkdown: String,
}

/// One `show stat` read; the row for `row_prefix` (e.g. `be,s1,`) or `None` yet. Columns
/// are looked up by name in the CSV header, so both binaries' column orders stay in control.
fn read_stat_row(sock: &Path, row_prefix: &str) -> Option<StatRow> {
    let mut st = std::os::unix::net::UnixStream::connect(sock).ok()?;
    st.set_read_timeout(Some(Duration::from_secs(3))).ok()?;
    let _ = st.write_all(b"show stat\n");
    let mut buf: Vec<u8> = Vec::new();
    let mut tmp = [0u8; 4096];
    loop {
        let n = match st.read(&mut tmp) {
            Ok(n) => n,
            Err(_) => break,
        };
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
        let text = String::from_utf8_lossy(&buf).to_string();
        let mut lines = text.lines();
        let header = match lines.next() {
            Some(h) => h.to_string(),
            None => continue,
        };
        for l in lines {
            if !l.starts_with(row_prefix) {
                continue;
            }
            let f: Vec<&str> = l.split(',').collect();
            let idx = |name: &str| header.split(',').position(|c| c == name).unwrap();
            if f.len() <= idx("chkdown") {
                return None; // the row is only half-read: a later poll gets the whole row
            }
            return Some(StatRow {
                status: f[idx("status")].to_string(),
                check_status: f[idx("check_status")].to_string(),
                chkfail: f[idx("chkfail")].to_string(),
                chkdown: f[idx("chkdown")].to_string(),
            });
        }
        if buf.len() > 1 << 20 {
            break;
        }
    }
    None
}

struct Expect {
    status: &'static str,
    /// `None`: do not assert the column (it is proxy-specific, e.g. no-check servers).
    check_status: Option<&'static str>,
    chkfail: &'static str,
    chkdown: &'static str,
}

impl Expect {
    const fn new(status: &'static str, check_status: &'static str, chkfail: &'static str, chkdown: &'static str) -> Self {
        Self { status, check_status: Some(check_status), chkfail, chkdown }
    }
}

fn matches(r: &StatRow, w: &Expect) -> bool {
    r.status == w.status
        && w.check_status.map_or(true, |c| r.check_status == c)
        && r.chkfail == w.chkfail
        && r.chkdown == w.chkdown
}

fn diff(r: &StatRow, w: &Expect) -> String {
    format!(
        "status={} check_status={} chkfail={} chkdown={} ; want status={} check_status={:?} chkfail={} chkdown={}",
        r.status, r.check_status, r.chkfail, r.chkdown, w.status, w.check_status, w.chkfail, w.chkdown
    )
}

/// Poll `show stat` until the row matches `want` (or the deadline). The matching state is
/// transitory on the way to the next check, so catch it as it passes.
fn wait_row(sock: &Path, row_prefix: &str, want: &Expect) -> Result<(), String> {
    let deadline = Instant::now() + Duration::from_secs(15);
    let mut last = String::from("row never appeared");
    while Instant::now() < deadline {
        if let Some(r) = read_stat_row(sock, row_prefix) {
            if matches(&r, want) {
                return Ok(());
            }
            last = diff(&r, want);
        }
        thread::sleep(Duration::from_millis(30));
    }
    Err(last)
}

/// One TCP-mode row: the `be` backend body, the row to watch, and the state it must show.
/// `open_be` starts an accept-and-close backend (L4OK); otherwise the reserved port stays
/// closed (L4CON).
fn run_row(open_be: bool, backend_body: &str, row_prefix: &str, want: &Expect) {
    let fe = common::reserve_port();
    let be = common::reserve_port();
    let _backend = open_be.then(|| open_backend(be));
    let d = cfg_dir();
    let sock = d.join("s");
    let cfg = tcp_config(fe, &sock, &backend_body.replace("{BE}", &be.to_string()));
    let (mut child, sock) = start(Some(fe), &sock, &cfg);
    let r = wait_row(&sock, row_prefix, want);
    common::stop(&mut child);
    if let Err(why) = r {
        panic!("row '{row_prefix}': {why}");
    }
}

// ---- rows 1-3: starting UP, failing checks --------------------------------

#[test]
fn row01_init_state_up_one_fail_is_down() {
    // health = rise = 2; one failure drops below rise -> DOWN, chkfail 1, chkdown 1.
    run_row(
        false,
        "server s1 127.0.0.1:{BE} check inter 500 rise 2 fall 2 init-state up",
        "be,s1,",
        &Expect::new("DOWN", "L4CON", "1", "1"),
    );
}

#[test]
fn row02_init_state_fully_up_one_fail_still_up() {
    // health = rise+fall-1 = 3; one failure leaves 2, still >= rise -> `UP 1/2`, no down transition.
    run_row(
        false,
        "server s1 127.0.0.1:{BE} check inter 500 rise 2 fall 2 init-state fully-up",
        "be,s1,",
        &Expect::new("UP 1/2", "L4CON", "1", "0"),
    );
}

#[test]
fn row03_init_state_fully_up_two_fails_is_down() {
    run_row(
        false,
        "server s1 127.0.0.1:{BE} check inter 500 rise 2 fall 2 init-state fully-up",
        "be,s1,",
        &Expect::new("DOWN", "L4CON", "2", "1"),
    );
}

// ---- rows 4-6: starting DOWN, succeeding checks ---------------------------

#[test]
fn row04_init_state_down_one_ok_is_up() {
    // health = rise - 1 = 1; one success raises to rise -> UP at once.
    run_row(
        true,
        "server s1 127.0.0.1:{BE} check inter 500 rise 2 fall 2 init-state down",
        "be,s1,",
        &Expect::new("UP", "L4OK", "0", "0"),
    );
}

#[test]
fn row05_init_state_fully_down_one_ok_still_down() {
    // health = 0; one success leaves 1 < rise -> `DOWN 1/2`, still DOWN.
    run_row(
        true,
        "server s1 127.0.0.1:{BE} check inter 500 rise 2 fall 2 init-state fully-down",
        "be,s1,",
        &Expect::new("DOWN 1/2", "L4OK", "0", "0"),
    );
}

#[test]
fn row06_init_state_fully_down_two_oks_is_up() {
    run_row(
        true,
        "server s1 127.0.0.1:{BE} check inter 500 rise 2 fall 2 init-state fully-down",
        "be,s1,",
        &Expect::new("UP", "L4OK", "0", "0"),
    );
}

// ---- row 7: none = the default --------------------------------------------

#[test]
fn row07_init_state_none_one_fail() {
    // Default startup: health 0 from the first failure -> DOWN, but chkfail stays 0 on a
    // server that had no health to lose (HAProxy only counts a failed check with `health > 0`).
    run_row(
        false,
        "server s1 127.0.0.1:{BE} check inter 500 rise 2 fall 2 init-state none",
        "be,s1,",
        &Expect::new("DOWN", "L4CON", "0", "1"),
    );
}

// ---- row 8: default-server inheritance -------------------------------------

#[test]
fn row08_default_server_init_state_fully_down() {
    run_row(
        true,
        "default-server check inter 500 rise 2 fall 2 init-state fully-down\n  server s1 127.0.0.1:{BE}",
        "be,s1,",
        &Expect::new("DOWN 1/2", "L4OK", "0", "0"),
    );
}

// ---- row 9: disabled overrides init-state ----------------------------------

#[test]
fn row09_disabled_overrides_init_state() {
    // Administrative maintenance: the server starts MAINT and its checks stay paused, so
    // check_status is empty and nothing is counted after a full tick.
    let fe = common::reserve_port();
    let be = common::reserve_port();
    let _backend = open_backend(be);
    let d = cfg_dir();
    let sock = d.join("s");
    let cfg = tcp_config(
        fe,
        &sock,
        "server s1 127.0.0.1:{BE} check inter 500 rise 2 fall 2 init-state fully-up disabled",
    )
    .replace("{BE}", &be.to_string());
    let (mut child, sock) = start(Some(fe), &sock, &cfg);
    thread::sleep(Duration::from_millis(700)); // one tick at inter 500: a running check would show by now
    let want = Expect::new("MAINT", "", "0", "0");
    let mut last = String::from("row never appeared");
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if let Some(r) = read_stat_row(&sock, "be,s1,") {
            if matches(&r, &want) {
                common::stop(&mut child);
                return;
            }
            last = diff(&r, &want);
        }
        thread::sleep(Duration::from_millis(30));
    }
    common::stop(&mut child);
    panic!("row 'be,s1,': {last}");
}

// ---- row 10: http mode, init-state down, no check has run yet --------------

#[test]
fn row10_http_init_state_down_refuses_before_first_check() {
    // `inter 5s` and a silent port: had the server started UP, the client would sit through
    // the 1s connect timeout before any 503. It must be refused at once by the initial state.
    let fe = common::reserve_port();
    let be = common::reserve_port(); // reserved, nothing listens: connect would time out at 1s
    let d = cfg_dir();
    let sock = d.join("s");
    let cfg = format!(
        "global\n  stats socket {sock} mode 600 level admin\n\
         defaults\n  mode http\n  timeout connect 1s\n  timeout client 2s\n  timeout server 2s\n\
         frontend f\n  bind 127.0.0.1:{fe}\n  default_backend be\n\
         backend be\n  server s1 127.0.0.1:{be} check inter 5s rise 2 fall 2 init-state down\n",
        sock = sock.display(),
    );
    let (mut child, _sock) = start(Some(fe), &sock, &cfg);
    let mut st = TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, fe)).expect("connect to frontend");
    let began = Instant::now();
    st.write_all(b"GET / HTTP/1.0\r\nHost: x\r\n\r\n").unwrap();
    let mut buf: Vec<u8> = Vec::new();
    let mut tmp = [0u8; 256];
    let deadline = Instant::now() + Duration::from_secs(3);
    while !buf.windows(2).any(|w| w == b"\r\n") && Instant::now() < deadline {
        match st.read(&mut tmp) {
            Ok(0) | Err(_) => break,
            Ok(n) => buf.extend_from_slice(&tmp[..n]),
        }
    }
    let elapsed = began.elapsed();
    let line = String::from_utf8_lossy(&buf).to_string();
    common::stop(&mut child);
    assert!(line.starts_with("HTTP/1.1 503") || line.starts_with("HTTP/1.0 503"), "got {line:?}");
    assert!(elapsed < Duration::from_millis(900), "503 took {elapsed:?}: the server was not initially DOWN");
}

// ---- row 14: init-state without check --------------------------------------

#[test]
fn row14_init_state_down_without_check() {
    // No check to ever raise it: the server simply starts and stays DOWN. Both binaries
    // print empty `check_status`, `chkfail` and `chkdown` for a server without checks.
    let mut want = Expect::new("DOWN", "", "", "");
    want.check_status = None;
    run_row(true, "server s1 127.0.0.1:{BE} init-state down", "be,s1,", &want);
}

// ---- row 15: listen sections -----------------------------------------------

#[test]
fn row15_listen_section_init_state_fully_up() {
    let fe = common::reserve_port();
    let be = common::reserve_port();
    let d = cfg_dir();
    let sock = d.join("s");
    let cfg = format!(
        "global\n  stats socket {sock} mode 600 level admin\n\
         defaults\n  mode tcp\n  timeout connect 1s\n  timeout client 2s\n  timeout server 2s\n\
         listen ls\n  bind 127.0.0.1:{fe}\n\
    server s1 127.0.0.1:{be} check inter 500 rise 2 fall 2 init-state fully-up\n",
        sock = sock.display(),
    );
    let (mut child, sock) = start(Some(fe), &sock, &cfg);
    let r = wait_row(&sock, "ls,s1,", &Expect::new("UP 1/2", "L4CON", "1", "0"));
    common::stop(&mut child);
    if let Err(why) = r {
        panic!("row 'ls,s1,': {why}");
    }
}

// ---- row 16: enabled after init-state down ----------------------------------

#[test]
fn row16_enabled_after_init_state_down() {
    // `enabled` re-applies `init-state`: the server still starts DOWN (health rise-1) and one
    // success raises it to UP.
    run_row(
        true,
        "server s1 127.0.0.1:{BE} check inter 500 rise 2 fall 2 init-state down enabled",
        "be,s1,",
        &Expect::new("UP", "L4OK", "0", "0"),
    );
}

// ---- row 17: rise 3 fall 3 ---------------------------------------------------

#[test]
fn row17_rise_3_fall_3_fully_up_two_fails() {
    // health = 3+3-1 = 5; two failures leave 3 = rise -> `UP 1/3`, still UP, no down yet.
    run_row(
        false,
        "server s1 127.0.0.1:{BE} check inter 500 rise 3 fall 3 init-state fully-up",
        "be,s1,",
        &Expect::new("UP 1/3", "L4CON", "2", "0"),
    );
}

// ---- load-time rows ----------------------------------------------------------

/// `<bin> -c -f cfg` must refuse with the measured message.
fn refuses(cfg: &str, expect: &str) {
    let d = cfg_dir();
    let path = d.join("cfg");
    std::fs::write(&path, cfg).unwrap();
    let out: Output = Command::new(bin())
        .arg("-c")
        .arg("-f")
        .arg(&path)
        .output()
        .expect("spawn");
    let text = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    assert!(!out.status.success(), "configuration was accepted:\n{text}");
    assert!(text.contains(expect), "refusal does not name the cause:\n{text}");
}

fn load_config(backend_body: &str) -> String {
    format!(
        "defaults\n  mode tcp\n  timeout connect 1s\n  timeout client 2s\n  timeout server 2s\n\
         frontend f\n  bind 127.0.0.1:12345\n  default_backend be\n\
         backend be\n  {backend_body}\n",
    )
}

#[test]
fn load_l1_init_state_bad_value_refused() {
    refuses(
        &load_config("server s1 127.0.0.1:8080 init-state badval"),
        "'init-state' expects one of 'none', 'fully-up', 'up', 'down', or 'fully-down' but got 'badval'",
    );
}

#[test]
fn load_l2_init_state_missing_arg_refused() {
    refuses(
        &load_config("server s1 127.0.0.1:8080 init-state"),
        "'init-state' expects one of 'none', 'fully-up', 'up', 'down', or 'fully-down' but got ''",
    );
}

#[test]
fn load_l3_init_state_with_track_refused() {
    refuses(
        &load_config("server s1 127.0.0.1:8080\n  server s2 127.0.0.1:8080 track b/s1 init-state down"),
        "unable to set init-state and tracking at the same time!",
    );
}

// The rows above run the binary in a child; covercheck did not count its `fully-down`
// lines from them (11-28, cause not found: the child is stopped with SIGUSR1, which should
// write its profile). These two check the same rows (5, 6) in process: the parse, and the
// check state the engine builds from it.

/// Row 5's line: `init-state fully-down` parses to `FullyDown`, and its health 0 is not
/// kept (`show servers state` prints 0, as for a server with no `init_health` entry).
#[test]
fn inproc_fully_down_parses_with_zero_health() {
    let cfg = alcyon_config::parse_str(
        "defaults\n  mode tcp\n  timeout connect 1s\n  timeout client 1s\n  timeout server 1s\n\
         backend b\n  server s1 127.0.0.1:8080 check rise 2 fall 2 init-state fully-down\n  \
         server s2 127.0.0.1:8081 check rise 2 fall 2 init-state down\n",
    )
    .expect("parses");
    let b = &cfg.backends[0];
    assert_eq!(b.servers[0].init_state, alcyon_config::InitState::FullyDown);
    assert!(!b.server_extras.init_health.iter().any(|&(i, _)| i == 0), "fully-down keeps health 0");
    // `down` is `rise - 1`.
    assert!(b.server_extras.init_health.contains(&(1, 1)), "{:?}", b.server_extras.init_health);
}

/// Rows 5 and 6: a `fully-down` server starts DOWN at health 0, one good check leaves it
/// DOWN (1/2), the second brings it UP.
#[test]
fn inproc_fully_down_needs_rise_successes() {
    use alcyon_rt::{CheckEvent, ServerCheckConfig, ServerCheckState, ServerStatus};
    let config = ServerCheckConfig {
        inter: Duration::from_millis(500),
        rise: 2,
        fall: 2,
        timeout: Duration::from_millis(1000),
        init_state: alcyon_config::InitState::FullyDown,
        ..Default::default()
    };
    let addr: std::net::SocketAddr = "127.0.0.1:1".parse().expect("addr");
    let mut check = ServerCheckState::new(0, 0, addr, config, alcyon_sched::Tick(0));
    assert_eq!((check.status, check.health), (ServerStatus::Down, 0));
    let first = check.on_success(0);
    assert_eq!((check.status, check.health), (ServerStatus::Down, 1), "after one ok: {first:?}");
    let second = check.on_success(0);
    assert_eq!(check.status, ServerStatus::Up);
    assert!(matches!(second, Some(CheckEvent::WentUp)), "{second:?}");
}
