// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! `tune.renice.startup` and `tune.renice.runtime` (T281), measured on HAProxy 3.5-dev11.
//!
//! HAProxy accepts two `global` keywords that change the process's nice value via
//! `setpriority(2)`:
//! * `tune.renice.startup <v>` is applied while the configuration is parsed;
//! * `tune.renice.runtime <v>` is applied once, after parsing, before the workers start.
//!
//! Both accept `-20` to `19` inclusive. A failure is only a warning, never fatal: a normal
//! user may raise the nice value but not lower it, so a value below the current nice fails
//! with `EPERM` and the process still starts. `startup` stores the priority read *after*
//! setting it (a `getpriority` right after the `setpriority`), so when only `startup` is
//! given, the runtime value ends up equal to the startup value.
//!
//! Because `setpriority(PRIO_PROCESS, ...)` changes only the calling thread, each row reads
//! the nice of *every* thread of the process; `nbthread 2` yields two threads.
//!
//! The nice the binary starts with is the nice of this test process (it is inherited), which
//! depends on the host (the reference measurements assumed a nice-0 start). So the expected
//! nice and warnings are computed by replicating HAProxy's exact logic against the *actual*
//! starting nice, making the rows correct at any starting nice. `T281_ORACLE` (a `haproxy`
//! binary) makes the same rows run against the reference.

use std::fs;
use std::io::Read;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use crate::common;

const HEAD: &str = "global\n  thread-groups 1\n  nbthread 2\n";
const DEFAULTS: &str = "defaults\n  mode http\n  timeout client 2s\n  timeout server 2s\n  timeout connect 1s\n";

/// The full config text: the global section (with the extra `global` lines inserted after
/// `HEAD`), the defaults, and a minimal frontend bound to `port`.
fn config(global: &str, port: u16) -> String {
    format!("{HEAD}{global}{DEFAULTS}frontend f\n  bind 127.0.0.1:{port}\n  http-request return status 200\n")
}

/// The binary under test: `T281_ORACLE` (the reference) or the built `alcyon`.
fn binary() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

/// The current nice value of this process, from `/proc/self/stat` (field 19).
fn self_nice() -> i32 {
    let stat = fs::read_to_string("/proc/self/stat").expect("read /proc/self/stat");
    let after = &stat[stat.rfind(')').unwrap() + 1..];
    let fields = after.split_whitespace().collect::<Vec<_>>();
    // After the `)` closing the (comm) field, field 1 (ppid) is index 0, so field 19 (nice)
    // is index 16.
    fields[16].parse().expect("parse nice")
}

/// The nice value of every thread of `pid`, from `/proc/<pid>/task/<tid>/stat` (field 19).
fn thread_nices(pid: u32) -> Vec<i32> {
    let dir = format!("/proc/{pid}/task");
    let mut nices = Vec::new();
    for entry in fs::read_dir(&dir).expect("read task dir") {
        let tid = entry.unwrap().file_name();
        let stat = fs::read_to_string(format!("{dir}/{}/stat", tid.to_string_lossy())).expect("read task stat");
        let after = &stat[stat.rfind(')').unwrap() + 1..];
        let fields = after.split_whitespace().collect::<Vec<_>>();
        nices.push(fields[16].parse().expect("parse nice"));
    }
    nices.sort();
    nices
}

/// Whether the current user can lower the nice value: root can, a normal user cannot.
fn can_lower() -> bool {
    let s = match fs::read_to_string("/proc/self/status") {
        Ok(s) => s,
        Err(_) => return false,
    };
    let uid = s
        .lines()
        .find(|l| l.starts_with("Uid:"))
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|u| u.parse::<u32>().ok());
    uid.map(|u| u == 0).unwrap_or(false)
}

/// The exact logic of HAProxy's `cfg_parse_tune_renice` plus the runtime application, given
/// the starting nice and the keyword operations in configuration order. Returns the expected
/// final nice and the warnings it would emit.
fn simulate(start: i32, ops: &[(&str, i32)]) -> (i32, Vec<String>) {
    let mut runtime: Option<i32> = None;
    let mut nice = start;
    let mut warnings: Vec<String> = Vec::new();
    for (kind, val) in ops {
        if *kind == "runtime" {
            runtime = Some(*val);
        } else {
            // startup: setpriority(val)
            if can_lower() || *val >= nice {
                nice = *val;
            } else {
                warnings.push(format!("couldn't set the startup nice value to {val}: Permission denied"));
            }
            // getpriority -> nice; store it as the runtime value if none was set
            if runtime.is_none() {
                runtime = Some(nice);
            }
        }
    }
    if let Some(r) = runtime {
        if can_lower() || r >= nice {
            nice = r;
        } else {
            warnings.push(format!("couldn't set the runtime nice value to {r}: Permission denied"));
        }
    }
    (nice, warnings)
}

/// Wait until the binary listens on `addr`, or it exits (returning false), or five seconds.
fn wait_up(child: &mut Child, addr: SocketAddr) -> bool {
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if crate::common::accepts(addr, Duration::from_millis(200)) {
            return true;
        }
        if matches!(child.try_wait(), Ok(Some(_))) {
            return false; // exited before listening (e.g. config parse failed)
        }
        thread::sleep(Duration::from_millis(10));
    }
    false
}

/// Run the binary with the global-section lines `global` (inserted after `HEAD`) on `port`.
/// Returns the nice of every thread (None if it never came up) and all of stderr.
fn run_global(global: &str, port: u16) -> (Option<Vec<i32>>, String) {
    let cfg = tempfile::Builder::new()
        .prefix("alcyon-renice")
        .suffix(".cfg")
        .tempfile()
        .expect("tempfile");
    let content = config(global, port);
    fs::write(&cfg, content).expect("write cfg");
    let mut child: Child = Command::new(binary())
        .arg("-f")
        .arg(cfg.path())
        .arg("-db")
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn binary");
    let addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port));
    let listening = wait_up(&mut child, addr);
    let nices = listening.then(|| thread_nices(child.id()));
    common::stop(&mut child);
    let mut err = String::new();
    if let Some(mut e) = child.stderr.take() {
        let _ = e.read_to_string(&mut err);
    }
    (nices, err)
}

/// Check one row: the global section is `global` (after `HEAD`), the binary must come up, and
/// the nice of every thread plus the warnings must match the simulated HAProxy behaviour.
fn check_row(name: &str, global: &str, ops: &[(&str, i32)]) {
    let port = common::reserve_port();
    let start = self_nice();
    let (nices, err) = run_global(global, port);
    let (expect_nice, warnings) = simulate(start, ops);
    let nices = nices
        .unwrap_or_else(|| panic!("{name}: binary did not come up\nstderr:\n{err}"));
    assert_eq!(
        nices,
        vec![expect_nice; nices.len()],
        "{name}: expected nice {expect_nice} on every thread, got {nices:?} (start nice {start})"
    );
    for w in &warnings {
        assert!(err.contains(w), "{name}: missing warning '{w}'\nstderr:\n{err}");
    }
    let count = err
        .matches("couldn't set the startup nice value")
        .count()
        + err
            .matches("couldn't set the runtime nice value")
            .count();
    assert_eq!(
        count,
        warnings.len(),
        "{name}: expected {} renice warning(s), got {count}\nstderr:\n{err}",
        warnings.len()
    );
}

/// A startup value below the current nice: an unprivileged user cannot lower it, so the
/// binary warns "couldn't set the startup nice value to -1: Permission denied" (HAProxy
/// 3.4.8 prints the same line) and runs at the nice it read back.
#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "reads the priority of each thread in /proc")]
fn n9() {
    check_row("N9", "  tune.renice.startup -1\n", &[("startup", -1)]);
}

#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "reads the priority of each thread in /proc")]
fn n0() {
    check_row("N0", "", &[]);
}

#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "reads the priority of each thread in /proc")]
fn n1() {
    check_row("N1", "  tune.renice.runtime 5\n", &[("runtime", 5)]);
}

#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "reads the priority of each thread in /proc")]
fn n2() {
    check_row("N2", "  tune.renice.startup 7\n", &[("startup", 7)]);
}

#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "reads the priority of each thread in /proc")]
fn n3() {
    check_row("N3", "  tune.renice.startup 7\n  tune.renice.runtime 9\n", &[("startup", 7), ("runtime", 9)]);
}

#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "reads the priority of each thread in /proc")]
fn n4() {
    check_row("N4", "  tune.renice.startup 7\n  tune.renice.runtime 3\n", &[("startup", 7), ("runtime", 3)]);
}

#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "reads the priority of each thread in /proc")]
fn n5() {
    check_row("N5", "  tune.renice.runtime -1\n", &[("runtime", -1)]);
}

#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "reads the priority of each thread in /proc")]
fn n6() {
    check_row("N6", "  tune.renice.runtime 0\n", &[("runtime", 0)]);
}

#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "reads the priority of each thread in /proc")]
fn n7() {
    check_row("N7", "  tune.renice.runtime 4\n  tune.renice.runtime 6\n", &[("runtime", 4), ("runtime", 6)]);
}

#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "reads the priority of each thread in /proc")]
fn n8() {
    check_row("N8", "  tune.renice.runtime\n", &[("runtime", 0)]);
}

/// Run `haproxy -c` (config check only) on a global section; return the exit code and every
/// non-empty stderr line.
fn check_config(global: &str) -> (i32, Vec<String>) {
    let cfg = tempfile::Builder::new()
        .prefix("alcyon-renice")
        .suffix(".cfg")
        .tempfile()
        .expect("tempfile");
    let content = config(global, common::reserve_port());
    fs::write(&cfg, content).expect("write cfg");
    let out = Command::new(binary())
        .arg("-c")
        .arg("-f")
        .arg(cfg.path())
        .output()
        .expect("run binary");
    let stderr = String::from_utf8_lossy(&out.stderr);
    (
        out.status.code().unwrap_or(-1),
        stderr.lines().filter(|l| !l.is_empty()).map(String::from).collect(),
    )
}

/// L rows: config-check the global section and assert the exit code and the error text.
fn check_load(name: &str, global: &str, expect_rc: i32, expect_text: &str) {
    let (rc, lines) = check_config(global);
    assert_eq!(rc, expect_rc, "{name}: expected exit {expect_rc}, got {rc}\nstderr:\n{}", lines.join("\n"));
    let joined = lines.join("\n");
    assert!(
        joined.contains(expect_text),
        "{name}: expected text '{expect_text}' in stderr:\n{joined}"
    );
}

#[test]
fn l1() {
    check_load("L1", "  tune.renice.runtime 20\n", 1, "only supports values between -20 and 19 inclusive (was given 20)");
}

#[test]
fn l2() {
    check_load("L2", "  tune.renice.runtime -21\n", 1, "only supports values between -20 and 19 inclusive (was given -21)");
}

#[test]
fn l3() {
    check_load("L3", "  tune.renice.runtime abc\n", 1, "only supports values between -20 and 19 inclusive (was given abc)");
}

#[test]
fn l4() {
    check_load("L4", "  tune.renice.startup 19\n", 0, "");
}

#[test]
fn l5() {
    check_load("L5", "  tune.renice.runtime 1 2\n", 1, "cannot handle unexpected argument '2'");
}
