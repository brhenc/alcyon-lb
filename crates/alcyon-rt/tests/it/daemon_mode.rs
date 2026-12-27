// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! `daemon` in `global` and `-D`: the command returns once the proxy serves, or with its exit
//! code when it could not start; `pidfile` and `-p` name the process that stays.
//!
//! Oracle-switchable via `T281_ORACLE=/path/to/haproxy`.

use crate::common;
use std::io::Read;
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

fn bin() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

/// A directory with `c.cfg`; the processes its pidfiles name are stopped at the end.
struct Lab {
    dir: PathBuf,
    port: u16,
}

impl Lab {
    /// `global` holds the lines of the `global` section; `DIR` in it is the directory.
    fn new(tag: &str, global: &str, addr: Option<&str>) -> Self {
        let dir = std::env::temp_dir().join(format!("alcyon-daemon-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let port = common::reserve_port();
        let addr = addr.map_or(format!("127.0.0.1:{port}"), str::to_string);
        let global = global.replace("DIR", dir.to_str().unwrap());
        std::fs::write(
            dir.join("c.cfg"),
            format!(
                "global\n{global}\ndefaults\n  mode http\n  timeout connect 1s\n  timeout client 1s\n  timeout server 1s\n\
                 frontend f\n  bind {addr}\n  http-request return status 200\n"
            ),
        )
        .unwrap();
        Self { dir, port }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.join(name)
    }

    fn command(&self, args: &[&str]) -> Command {
        // Bounded: a proxy that stays in the foreground must fail the test, not hang it.
        let mut c = Command::new("timeout");
        if cfg!(not(target_os = "linux")) {
            c.arg("--foreground"); // a BSD's waits for the daemon too without it
        }
        c.arg("8").arg(bin());
        c.args(args.iter().map(|a| a.replace("DIR", self.dir.to_str().unwrap()))).arg("-f").arg(self.path("c.cfg"));
        c.stdin(Stdio::null());
        c
    }

    /// Runs the command until it returns and both its output pipes are closed.
    fn run(&self, args: &[&str]) -> Output {
        self.command(args).output().unwrap()
    }

    fn pid(&self, name: &str) -> Option<i32> {
        std::fs::read_to_string(self.path(name)).ok()?.trim().parse().ok()
    }

    fn serves(&self) -> bool {
        TcpStream::connect(("127.0.0.1", self.port)).is_ok()
    }
}

impl Drop for Lab {
    fn drop(&mut self) {
        let mine = self.dir.to_string_lossy().into_owned();
        for f in ["pid", "other"] {
            let Some(pid) = self.pid(f) else { continue };
            // Only a process started on this directory's configuration.
            let args = common::args_of(u32::try_from(pid).unwrap());
            if args.iter().any(|a| a.contains(&mine)) {
                let _ = rustix::process::kill_process(rustix::process::Pid::from_raw(pid).unwrap(), rustix::process::Signal::Term);
            }
        }
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn text(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

/// `getsid` of a process of another session is refused on OpenBSD, and its `ps` marks no
/// session leader: a group of its own and no terminal say the same.
#[cfg(not(target_os = "linux"))]
fn is_background(pid: i32) {
    let out = Command::new("ps").args(["-o", "pgid=", "-o", "tpgid=", "-p", &pid.to_string()]).output().unwrap().stdout;
    let out = String::from_utf8(out).unwrap();
    let ids: Vec<i32> = out.split_whitespace().map(|n| n.parse().unwrap()).collect();
    // No terminal is -1 on OpenBSD, 0 on FreeBSD.
    assert!(ids[0] == pid && ids[1] <= 0, "not in a session of its own: {out}");
}

#[cfg(target_os = "linux")]
fn is_background(pid: i32) {
    let p = rustix::process::Pid::from_raw(pid);
    assert_eq!(rustix::process::getsid(p).ok(), p, "not in a session of its own");
    for fd in 0..3 {
        let to = std::fs::read_link(format!("/proc/{pid}/fd/{fd}")).unwrap();
        assert_eq!(to, Path::new("/dev/null"), "fd {fd}");
    }
}

fn daemonizes(tag: &str, global: &str, args: &[&str]) {
    let lab = Lab::new(tag, global, None);
    let out = lab.run(args);
    // Before anything else: it serves when the command returns, not some time later.
    let serves = lab.serves();
    assert_eq!(out.status.code(), Some(0), "{}", text(&out));
    assert!(serves, "not serving yet when the command returned: {}", text(&out));
    is_background(lab.pid("pid").expect("a pid in the pidfile"));
}

#[test]
fn the_daemon_keyword_goes_to_the_background() {
    daemonizes("kw", "  daemon\n  pidfile DIR/pid", &[]);
}

#[test]
fn the_daemon_keyword_puts_a_master_in_the_background() {
    daemonizes("mw", "  daemon", &["-W", "-S", "DIR/m.sock,level,admin", "-p", "DIR/pid"]);
    daemonizes("mw1", "  daemon\n  pidfile DIR/pid", &["-W"]);
}

#[test]
fn the_command_line_flag_goes_to_the_background() {
    daemonizes("flag", "  pidfile DIR/pid", &["-D"]);
    // `-D` beats the options that keep it in the foreground.
    daemonizes("flagdb", "  pidfile DIR/pid", &["-D", "-db"]);
}

fn wait_for(what: impl Fn() -> bool) -> bool {
    let end = Instant::now() + Duration::from_secs(6);
    while Instant::now() < end {
        if what() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    false
}

/// Starts it, waits until it serves; it must still be the process that was started.
fn foreground(lab: &Lab, args: &[&str]) -> (String, bool) {
    let mut c: Child = lab.command(args).stdout(Stdio::null()).stderr(Stdio::piped()).spawn().unwrap();
    let up = wait_for(|| lab.serves());
    std::thread::sleep(Duration::from_millis(100));
    let still = c.try_wait().unwrap().is_none();
    // The master writes it after its workers serve: on a busy machine more than a moment later.
    let pidfile = if args.contains(&"-Ws") { wait_for(|| lab.path("pid").exists()) } else { lab.path("pid").exists() };
    // `timeout` passes the signal on.
    let _ = rustix::process::kill_process(rustix::process::Pid::from_child(&c), rustix::process::Signal::Term);
    let mut err = String::new();
    let _ = c.stderr.take().unwrap().read_to_string(&mut err);
    let _ = c.wait();
    assert!(up, "never served: {err}");
    assert!(still, "went to the background: {err}");
    (err, pidfile)
}

#[test]
fn foreground_options_beat_the_daemon_keyword() {
    let lab = Lab::new("db", "  daemon\n  pidfile DIR/pid", None);
    let (_, pidfile) = foreground(&lab, &["-db"]);
    assert!(!pidfile, "a pidfile outside daemon and master-worker mode");

    let lab = Lab::new("ws", "  daemon\n  pidfile DIR/pid", None);
    let (err, pidfile) = foreground(&lab, &["-Ws"]);
    assert!(err.contains("'daemon' is not compatible with -Ws (master-worker mode for systemd), ignoring."), "{err}");
    assert!(pidfile, "a master writes its pidfile");
}

/// A start that fails says why, returns the code, and leaves the pidfile of the running one.
#[test]
fn a_daemon_that_cannot_start_is_reported() {
    for (tag, args) in [("bad", &[][..]), ("badm", &["-W"][..]), ("bads", &["-W", "-S", "DIR/m.sock"][..])] {
        let lab = Lab::new(tag, "  daemon\n  pidfile DIR/pid", Some("192.0.2.9:80"));
        std::fs::write(lab.path("pid"), "999999999\n").unwrap();
        let out = lab.run(args);
        let err = text(&out);
        assert_eq!(out.status.code(), Some(1), "{tag}: {err}");
        assert!(err.contains(if cfg!(target_os = "linux") { "Cannot assign requested address" } else { "Can't assign requested address" }), "{tag}: {err}");
        assert!(err.contains("exited with code 1 (Exit)"), "{tag}: {err}");
        assert_eq!(std::fs::read_to_string(lab.path("pid")).unwrap(), "999999999\n", "{tag}");
    }
}

#[test]
fn a_check_neither_detaches_nor_writes_a_pidfile() {
    let lab = Lab::new("check", "  daemon\n  pidfile DIR/pid", None);
    for args in [&["-c"][..], &["-c", "-D"][..], &["-c", "-p", "DIR/other"][..]] {
        let out = lab.run(args);
        assert_eq!(out.status.code(), Some(0), "{}", text(&out));
        assert!(!lab.path("pid").exists() && !lab.path("other").exists(), "{args:?}");
    }
    // What is wrong is still reported through `-c -D`.
    let bad = Lab::new("checkbad", "  daemon\n  nosuchword", None);
    assert_eq!(bad.run(&["-c", "-D"]).status.code(), Some(1));
}

#[test]
fn the_command_line_pidfile_wins() {
    let lab = Lab::new("two", "  daemon\n  pidfile DIR/pid", None);
    let out = lab.run(&["-p", "DIR/other"]);
    let err = text(&out);
    assert_eq!(out.status.code(), Some(0), "{err}");
    assert!(err.contains("'pidfile' already specified. Continuing."), "{err}");
    assert_eq!(err.matches("already specified").count(), 1, "{err}");
    assert!(!lab.path("pid").exists());
    is_background(lab.pid("other").expect("a pid"));
}

/// No process left for the user: the start fails and says so. (Root has no such limit.)
#[test]
fn a_fork_that_fails_is_reported() {
    if rustix::process::getuid().is_root() {
        return;
    }
    let lab = Lab::new("nofork", "  pidfile DIR/pid", None);
    let out = Command::new("bash")
        .args(["-c", "ulimit -u 1; exec \"$0\" -D -f \"$1\""])
        .arg(bin())
        .arg(lab.path("c.cfg"))
        .stdin(Stdio::null())
        .output()
        .unwrap();
    let err = text(&out);
    assert_eq!(out.status.code(), Some(1), "{err}");
    assert!(err.contains("Cannot fork") || err.contains("Failed to daemonize"), "{err}");
    assert!(!lab.serves());
}

/// The process that is to stay has no descriptor left for the terminal it lets go of. (What the
/// launcher tells it with is Alcyon's own, so this one is not run on HAProxy.)
#[test]
fn a_child_that_cannot_detach_is_reported() {
    let out = Command::new("bash")
        .args(["-c", "ulimit -n 4; exec \"$0\" -D -f /dev/null"])
        .arg(env!("CARGO_BIN_EXE_alcyon"))
        .env("ALCYON_DAEMON_CHILD", "1")
        .stdin(Stdio::null())
        .output()
        .unwrap();
    let err = text(&out);
    assert_eq!(out.status.code(), Some(1), "{err}");
    assert!(err.contains("Failed to daemonize: "), "{err}");
}
