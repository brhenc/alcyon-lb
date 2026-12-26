// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! T342: the command-line and startup diagnostics alcyon prints on stderr.
//!
//! They are written through `stderr_line!` (a full non-blocking stderr drops a message
//! instead of aborting the process), so each one is pinned here: the text and the exit
//! status. The texts are Alcyon's own: `HAProxy` (3.5-dev8-885761-29) words most of these
//! differently (`-f` with no argument is "failed to copy argv.", an unknown option prints
//! the usage on stdout, `-n abc` is accepted), but it too exits 1 for a missing argument,
//! an unknown option and an unreachable `-C` directory.

use crate::common;

use std::io::Read;
use std::process::{Command, Stdio};
use std::time::Duration;

const CFG: &str = "global\n  nbthread 1\ndefaults\n  mode http\n  timeout connect 1s\n  timeout client 1s\n  timeout server 1s\n\
                   frontend fe\n  bind 127.0.0.1:1\n  http-request return status 200\n";

fn run(args: &[&str]) -> (Option<i32>, String) {
    let dir = std::path::PathBuf::from(format!("/tmp/t342b-cli-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let cfg = dir.join("c.cfg");
    std::fs::write(&cfg, CFG).unwrap();
    let args: Vec<String> = args.iter().map(|a| a.replace("CFG", &cfg.display().to_string())).collect();
    let out = Command::new(env!("CARGO_BIN_EXE_alcyon"))
        .args(&args)
        .stdin(Stdio::null())
        .output()
        .expect("run alcyon");
    (out.status.code(), String::from_utf8_lossy(&out.stderr).into_owned())
}

#[test]
fn bad_command_lines_say_why_and_exit_1() {
    let cases: &[(&[&str], &str)] = &[
        (&["-f"], "Option -f expects a configuration file/directory path argument."),
        (&["-cc"], "Option -cc expects a condition expression."),
        (&["-C"], "Option -C expects a directory path argument."),
        (&["-p"], "Option -p expects a pidfile path argument."),
        (&["-x"], "Option -x requires a unix socket path"),
        (&["-S"], "Option -S expects a socket path argument."),
        (&["-n"], "Option -n expects an integer argument (maxconn)."),
        (&["-N"], "Option -N expects an integer argument (maxpconn)."),
        (&["-m"], "Option -m expects an integer argument (megabytes)."),
        (&["-n", "abc", "-f", "CFG", "-c"], "Option -n: invalid integer argument 'abc'"),
        (&["-m", "abc", "-f", "CFG", "-c"], "Option -m: invalid integer argument 'abc'"),
        (&["-Z"], "Unknown option: -Z"),
        (&["-c"], "Error: No configuration file specified. Use -f <path>."),
        (&["-C", "/nonexistent", "-f", "CFG", "-c"], "Cannot change directory to '/nonexistent'"),
        (&["-f", "CFG", "-x", "/nonexistent/sock"], "Failed to get the sockets from the old process!"),
    ];
    for (args, want) in cases {
        let (code, err) = run(args);
        assert!(err.contains(want), "{args:?}: wanted {want:?} in {err:?}");
        assert_eq!(code, Some(1), "{args:?}: {err:?}");
    }
}

#[test]
fn debug_flags_announce_themselves() {
    let (code, err) = run(&["-dr", "-de", "-dp", "-f", "CFG", "-c"]);
    assert_eq!(code, Some(0), "{err}");
    for want in [
        "[DIAG] Flag -dr: ignoring server address resolution failures.",
        "[DIAG] Flag -de: disabling epoll poller (falling back to standard poll).",
        "[DIAG] Flag -dp: disabling poll poller.",
    ] {
        assert!(err.contains(want), "{want:?} missing from {err:?}");
    }
}

/// `-sf` naming a process alcyon may not signal (pid 1) is a warning, the proxy starts anyway;
/// `-m` above the hard address-space limit is not one: `-m` is a `maxconn` budget and sets no
/// rlimit, on HAProxy and on Alcyon (see `memmax.rs`).
///
/// Not as root, who may signal process 1: `SIGUSR1` halts FreeBSD.
#[test]
fn signal_and_memory_limit_failures_warn_and_start() {
    if rustix::process::geteuid().is_root() {
        eprintln!("skipped: root would really send SIGUSR1 to process 1");
        return;
    }
    let dir = std::path::PathBuf::from(format!("/tmp/t342b-cli2-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let cfg = dir.join("c.cfg");
    let addr = common::reserve_addr();
    std::fs::write(&cfg, CFG.replace("127.0.0.1:1", &addr.to_string())).unwrap();
    let script = format!(
        "ulimit -S -H -v 3000000; exec {} -m 4096 -sf 1 -f {}",
        env!("CARGO_BIN_EXE_alcyon"),
        cfg.display()
    );
    let mut cmd = Command::new("sh");
    cmd.arg("-c").arg(script).stderr(Stdio::piped()).stdout(Stdio::null());
    let mut alcyon = common::Alcyon(cmd.spawn().expect("spawn"));
    assert!(common::wait_listening(addr), "alcyon did not start");
    let mut err = alcyon.stderr.take().unwrap();
    common::stop(&mut alcyon);
    let mut text = String::new();
    err.read_to_string(&mut text).unwrap();
    assert!(!text.contains("memory limit"), "{text:?}");
    assert!(text.contains("[WARNING] Failed to send signal Usr1 to PID 1:"), "{text:?}");
}

fn write_cfg(tag: &str, addr: std::net::SocketAddr) -> std::path::PathBuf {
    let dir = std::path::PathBuf::from(format!("/tmp/t342b-{tag}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let cfg = dir.join("c.cfg");
    std::fs::write(&cfg, CFG.replace("127.0.0.1:1", &addr.to_string())).unwrap();
    cfg
}

/// `-D` whose pidfile cannot be written, and a `-D` that cannot start the daemon.
#[test]
fn daemon_mode_failures_are_reported() {
    // Written once everything is bound, as HAProxy does.
    let cfg = write_cfg("daemonpid", common::reserve_addr());
    for mode in [&["-D"][..], &["-D", "-W"][..], &["-D", "-W", "-S", "/tmp/t342b-daemonpid.sock"][..]] {
        let out = Command::new(env!("CARGO_BIN_EXE_alcyon"))
            .args(mode)
            .args(["-p", "/nonexistent/d/pid", "-f"])
            .arg(&cfg)
            .stdin(Stdio::null())
            .output()
            .expect("alcyon");
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(err.contains("Cannot create pidfile '/nonexistent/d/pid'"), "{mode:?}: {err:?}");
        assert_eq!(out.status.code(), Some(1), "{mode:?}");
    }
    // A process limit of 1 (the user already runs more) makes the daemon's fork fail.
    let cfg = write_cfg("daemon", common::reserve_addr());
    // Not `sh`: OpenBSD's `ulimit` has no `-u`.
    let out = Command::new("bash")
        .arg("-c")
        .arg(format!("ulimit -S -u 1; exec {} -D -f {}", env!("CARGO_BIN_EXE_alcyon"), cfg.display()))
        .stdin(Stdio::null())
        .output()
        .expect("sh");
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("Failed to daemonize:"), "{err:?}");
    assert_eq!(out.status.code(), Some(1));
}

fn start_w(args: &[&str], envs: &[(&str, &str)], exe: &std::path::Path, addr: std::net::SocketAddr) -> (common::Alcyon, std::process::ChildStderr) {
    let mut cmd = Command::new(exe);
    cmd.args(args).stderr(Stdio::piped()).stdout(Stdio::null());
    for (k, v) in envs {
        cmd.env(k, v);
    }
    let mut alcyon = common::Alcyon(cmd.spawn().expect("spawn"));
    assert!(common::wait_listening(addr), "alcyon did not start");
    let err = alcyon.stderr.take().unwrap();
    (alcyon, err)
}

#[test]
fn a_systemd_notify_failure_warns_and_serves() {
    let addr = common::reserve_addr();
    let cfg = write_cfg("notify", addr);
    let exe = std::path::Path::new(env!("CARGO_BIN_EXE_alcyon"));
    let (mut alcyon, mut err) =
        start_w(&["-Ws", "-f", &cfg.display().to_string()], &[("NOTIFY_SOCKET", "/nonexistent/notify")], exe, addr);
    common::stop(&mut alcyon);
    let mut text = String::new();
    err.read_to_string(&mut text).unwrap();
    assert!(text.contains("[WARNING] systemd notify failed:"), "{text:?}");
}

/// A reload that cannot start its new process (the binary is gone) says so and the old
/// process keeps serving.
#[test]
fn a_reload_that_cannot_start_a_process_is_reported() {
    let addr = common::reserve_addr();
    let cfg = write_cfg("rlfail", addr);
    let exe = std::path::PathBuf::from(format!("{}-t342b-{}", env!("CARGO_BIN_EXE_alcyon"), std::process::id()));
    std::fs::hard_link(env!("CARGO_BIN_EXE_alcyon"), &exe).expect("hard link the binary");
    let (mut alcyon, mut err) = start_w(&["-W", "-f", &cfg.display().to_string()], &[], &exe, addr);
    std::fs::remove_file(&exe).unwrap();
    let pid = rustix::process::Pid::from_raw(i32::try_from(alcyon.id()).unwrap()).unwrap();
    rustix::process::kill_process(pid, rustix::process::Signal::Usr2).unwrap();
    std::thread::sleep(Duration::from_millis(800));
    assert!(alcyon.try_wait().unwrap().is_none(), "the old process must keep running");
    assert!(common::wait_listening(addr));
    common::stop(&mut alcyon);
    let mut text = String::new();
    err.read_to_string(&mut text).unwrap();
    assert!(text.contains("[ALERT] reload failed to start a new process:"), "{text:?}");
}

/// A client of the reload's private socket that asks for the sockets and leaves: the old
/// process reports that it could not hand them over, and keeps serving.
#[test]
fn a_failed_socket_handover_is_reported() {
    use std::io::Write;
    let addr = common::reserve_addr();
    let cfg = write_cfg("handover", addr);
    let exe = std::path::Path::new(env!("CARGO_BIN_EXE_alcyon"));
    let (mut alcyon, mut err) = start_w(&["-W", "-f", &cfg.display().to_string()], &[], exe, addr);
    let sock = std::env::temp_dir().join(format!("alcyon-reload-{}-0", alcyon.id())).join("s");
    let pid = rustix::process::Pid::from_raw(i32::try_from(alcyon.id()).unwrap()).unwrap();
    rustix::process::kill_process(pid, rustix::process::Signal::Usr2).unwrap();
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    loop {
        if let Ok(mut s) = std::os::unix::net::UnixStream::connect(&sock) {
            s.write_all(b"_getsocks\n").unwrap();
            break;
        }
        assert!(std::time::Instant::now() < deadline, "the reload socket never appeared");
        std::thread::sleep(Duration::from_millis(1));
    }
    std::thread::sleep(Duration::from_secs(2));
    common::stop(&mut alcyon);
    let mut text = String::new();
    err.read_to_string(&mut text).unwrap();
    assert!(text.contains("[ALERT] could not hand the listening sockets over:"), "{text:?}");
}

/// T351: `-dM` (HAProxy: poison pool memory) has no Alcyon equivalent, so every form is refused
/// with a message naming the option instead of printing a banner and doing nothing. Except
/// `-dMfail` / `-dMno-fail` alone (S5, `tests/it/fail_alloc.rs`): a list with any other feature
/// is still refused.
#[test]
fn dm_is_refused_in_every_form() {
    for flag in ["-dM", "-dMhelp", "-dM0x55", "-dMfail,poison", "-dMno-cache"] {
        let (code, err) = run(&[flag, "-f", "CFG", "-c"]);
        assert_eq!(code, Some(1), "{flag}: {err:?}");
        assert!(err.contains("-dM") && err.contains("not supported"), "{flag}: {err:?}");
    }
}
