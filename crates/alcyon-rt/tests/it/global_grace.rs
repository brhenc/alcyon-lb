// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! T281: the global `grace` keyword delays a soft stop.
//!
//! With `global grace <time>`, HAProxy's `soft_stop()` (src/proxy.c) sets `stopping = 1` at
//! once but keeps the listeners open until the delay ends: it prints `Scheduling a soft-stop
//! in <ms> ms.` when the signal arrives and `Grace period expired, proceeding with soft-stop
//! now.` when the delay ends, then closes the listeners and exits 0. A bare number is
//! milliseconds and `grace 0` means no grace. The tests run against the oracle (HAProxy) when
//! `T281_ORACLE` is set.

use crate::common;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

fn bin() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

/// A one-frontend, no-backend proxy whose answer is `stop=<stopping>`; `None` for `grace`
/// omits the keyword entirely.
fn make_cfg(grace: Option<&str>, port: u16) -> String {
    let grace_line = match grace {
        Some(g) => format!("  grace {g}\n"),
        None => String::new(),
    };
    format!(
        "global\n  thread-groups 1\n{grace_line}defaults\n  mode http\n  timeout client 3s\n\
         timeout server 3s\n  timeout connect 1s\nfrontend f\n  bind 127.0.0.1:{port}\n\
         http-request return status 200 content-type text/plain lf-string \"stop=%[stopping]\\n\"\n",
    )
}

/// A spawned alcyon (or oracle) whose stderr is read into a thread, joined after exit.
/// The tests of this module run in parallel in one binary: each needs its own directory, or one
/// test's `remove_dir_all` deletes the configuration another is starting from.
fn next_dir_id() -> usize {
    static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
}

struct Proc {
    child: Child,
    stderr: Option<std::thread::JoinHandle<String>>,
}

fn spawn(cfg: &str) -> Proc {
    let dir = std::env::temp_dir().join(format!("qh-grace-{}-{}", std::process::id(), next_dir_id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("c.cfg");
    std::fs::write(&path, cfg).unwrap();
    let mut child = Command::new(bin())
        .arg("-db")
        .arg("-f")
        .arg(&path)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn alcyon");
    let mut stderr = child.stderr.take().unwrap();
    let handle = thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = std::io::Read::read_to_end(&mut stderr, &mut buf);
        String::from_utf8_lossy(&buf).into_owned()
    });
    Proc { child, stderr: Some(handle) }
}

impl Proc {
    fn stderr(&mut self) -> String {
        std::mem::take(&mut self.stderr)
            .expect("stderr reader thread")
            .join()
            .expect("stderr reader thread")
    }
}

fn send_usr1(proc: &mut Proc) {
    use rustix::process::{kill_process, Pid, Signal};
    if let Some(pid) = i32::try_from(proc.child.id()).ok().and_then(Pid::from_raw) {
        let _ = kill_process(pid, Signal::Usr1);
    }
}

/// One request on a new connection; the whole raw answer, or `None` if the connection was
/// refused (listeners closed).
fn get(addr: SocketAddr) -> Option<String> {
    let mut s = match TcpStream::connect_timeout(&addr, Duration::from_secs(2)) {
        Ok(s) => s,
        Err(_) => return None,
    };
    s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    let _ = s.write_all(b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
    let mut out = Vec::new();
    let _ = s.read_to_end(&mut out);
    Some(String::from_utf8_lossy(&out).into_owned())
}

fn connect_ok(addr: SocketAddr) -> bool {
    TcpStream::connect_timeout(&addr, Duration::from_secs(2)).is_ok()
}

/// Waits for the process to exit with status 0 within three seconds.
fn wait_exit_0(child: &mut Child) {
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        if let Ok(Some(status)) = child.try_wait() {
            assert!(status.code() == Some(0), "exit code: {:?}", status.code());
            return;
        }
        thread::sleep(Duration::from_millis(20));
    }
    let _ = child.kill();
    let _ = child.wait();
    panic!("process did not exit 0 within 3s of the soft stop");
}

/// The graceful-soft-stop flow: `stop=0` before the signal, `stop=1` and still accepting at
/// 0.3s and 1.3s after it, refused by 2.5s, exit 0, and the two notice texts in order.
fn grace_run(grace: &str, expected_ms: &str) {
    let addr = common::reserve_addr();
    let cfg = make_cfg(Some(grace), addr.port());
    let mut proc = spawn(&cfg);
    assert!(common::wait_listening(addr), "alcyon did not listen");

    assert!(
        get(addr).as_ref().map_or(false, |r| r.contains("stop=0")),
        "before the signal the stopping sample must be 0"
    );
    send_usr1(&mut proc);

    thread::sleep(Duration::from_millis(300));
    assert!(
        get(addr).as_ref().map_or(false, |r| r.contains("stop=1")),
        "0.3s after the signal the stopping sample must be 1"
    );
    thread::sleep(Duration::from_millis(1000));
    assert!(
        get(addr).as_ref().map_or(false, |r| r.contains("stop=1")),
        "1.3s after the signal the stopping sample must be 1"
    );
    assert!(
        matches!(proc.child.try_wait(), Ok(None)),
        "the process must still be running at 1.3s"
    );

    thread::sleep(Duration::from_millis(1200));
    assert!(get(addr).is_none(), "2.5s after the signal the listeners must be closed");
    assert!(!connect_ok(addr), "2.5s after the signal the listeners must be closed");
    wait_exit_0(&mut proc.child);

    let err = proc.stderr();
    assert!(
        err.contains(&format!("Scheduling a soft-stop in {expected_ms} ms.")),
        "missing 'Scheduling a soft-stop' notice: {err:?}"
    );
    assert!(
        err.contains("Grace period expired, proceeding with soft-stop now."),
        "missing 'Grace period expired' notice: {err:?}"
    );
    assert!(
        err.find("Scheduling a soft-stop").is_some_and(|a| {
            a < err.find("Grace period expired").unwrap()
        }),
        "notices out of order: {err:?}"
    );
    // Each notice is printed once per process (as in HAProxy), not once per worker.
    assert_eq!(
        err.lines().filter(|l| l.contains("Scheduling a soft-stop")).count(),
        1,
        "'Scheduling a soft-stop' must be printed exactly once: {err:?}"
    );
    assert_eq!(
        err.lines().filter(|l| l.contains("Grace period expired")).count(),
        1,
        "'Grace period expired' must be printed exactly once: {err:?}"
    );
}

#[test]
fn test_grace_2s() {
    grace_run("2s", "2000");
}

#[test]
fn test_grace_1500ms() {
    grace_run("1500", "1500");
}

fn no_grace_run() {
    let addr = common::reserve_addr();
    let cfg = make_cfg(None, addr.port());
    let mut proc = spawn(&cfg);
    assert!(common::wait_listening(addr), "alcyon did not listen");

    assert!(
        get(addr).as_ref().map_or(false, |r| r.contains("stop=0")),
        "before the signal the stopping sample must be 0"
    );
    send_usr1(&mut proc);

    thread::sleep(Duration::from_millis(300));
    assert!(get(addr).is_none(), "without grace the listeners must close at once");
    wait_exit_0(&mut proc.child);
}

#[test]
fn test_no_grace() {
    no_grace_run();
}

#[test]
fn test_grace_zero() {
    let addr = common::reserve_addr();
    let cfg = make_cfg(Some("0"), addr.port());
    let mut proc = spawn(&cfg);
    assert!(common::wait_listening(addr), "alcyon did not listen");

    assert!(
        get(addr).as_ref().map_or(false, |r| r.contains("stop=0")),
        "before the signal the stopping sample must be 0"
    );
    send_usr1(&mut proc);

    thread::sleep(Duration::from_millis(300));
    assert!(get(addr).is_none(), "grace 0 must stop at once");
    wait_exit_0(&mut proc.child);
}

/// Runs `bin -c -f` on a `global` section holding only `global_line` and returns (ok, stderr).
fn load_check(global_line: &str) -> (bool, String) {
    let dir = std::env::temp_dir().join(format!("qh-grace-load-{}-{}", std::process::id(), next_dir_id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("c.cfg");
    std::fs::write(&path, format!("global\n  {global_line}\n")).unwrap();
    let out = Command::new(bin()).arg("-c").arg("-f").arg(&path).output().expect("alcyon -c");
    (out.status.success(), String::from_utf8_lossy(&out.stderr).into_owned())
}

#[test]
fn test_grace_load_missing_arg() {
    let (ok, err) = load_check("grace");
    assert!(!ok, "config with a bare 'grace' must fail");
    assert!(
        err.contains("'grace' expects <time> as argument."),
        "wrong message: {err:?}"
    );
}

#[test]
fn test_grace_load_bad_char() {
    let (ok, err) = load_check("grace abc");
    assert!(!ok, "config with 'grace abc' must fail");
    assert!(
        err.contains("unexpected character 'a' in argument to <grace>."),
        "wrong message: {err:?}"
    );
}

#[test]
fn test_grace_load_overflow() {
    let (ok, err) = load_check("grace 30d");
    assert!(!ok, "config with 'grace 30d' must fail");
    assert!(
        err.contains("timer overflow in argument '30d' to 'grace' (maximum value is 2147483647 ms or ~24.8 days)"),
        "wrong message: {err:?}"
    );
}

#[test]
fn test_grace_load_ok() {
    let (ok, err) = load_check("grace 2s");
    assert!(ok, "config with 'grace 2s' must load, stderr: {err:?}");
}
