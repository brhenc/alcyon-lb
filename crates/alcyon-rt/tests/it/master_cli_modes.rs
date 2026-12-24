// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
//
// The master CLI's `-S ...,level,<admin|operator|user>` option, plus the session
// commands `set severity-output`, `expert-mode`, `experimental-mode` and the bare
// `@<target>` target switches. All rows (M1-M8) were measured on the oracle
// (HAProxy 3.5-dev11) with `-W -S <sock>[,opts] -f <cfg>`; run with
// `T281_ORACLE=/var/tmp/qwen-next-eval/oracle/haproxy` to check against HAProxy.

use crate::common;

use std::io::{Read, Write};
use std::net::Shutdown;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

/// Each master gets its own directory: tests run in parallel threads of one process, so a
/// fixed name would make them collide on the socket path.
static COUNTER: AtomicUsize = AtomicUsize::new(0);
fn unique_dir() -> PathBuf {
    let id = COUNTER.fetch_add(1, Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!(
        "alcyon-master-cli-modes-{}-{}",
        std::process::id(),
        id
    ));
    let _ = std::fs::create_dir_all(&dir);
    dir
}

fn write_config(dir: &Path) -> PathBuf {
    let cfg = dir.join("c.cfg");
    std::fs::write(
        &cfg,
        format!(
            "global\n  nbthread 1\n  maxconn 100\ndefaults\n  mode http\n  timeout connect 10\n  timeout client 10\n  timeout server 10\nfrontend f\n  bind {}/fe.sock\n",
            dir.display()
        ),
    )
    .unwrap();
    cfg
}

/// Connect to the master socket, send `cmd`, close the write half (so the master
/// closes once it has answered), and read everything back.
fn master_cmd(sock: &Path, cmd: &str) -> String {
    let mut s = UnixStream::connect(sock).expect("connect master socket");
    // The oracle can be slow to answer under parallel test load; allow a generous timeout.
    s.set_read_timeout(Some(Duration::from_secs(60))).unwrap();
    s.write_all(cmd.as_bytes()).expect("write to master socket");
    s.write_all(b"\n").expect("write newline");
    s.shutdown(Shutdown::Write).expect("shutdown write");
    let mut buf = String::new();
    s.read_to_string(&mut buf).expect("read master reply");
    buf
}

/// The worker PID from `show proc`, retrying until a worker row is present.
fn worker_pid(sock: &Path) -> u32 {
    let deadline = std::time::Instant::now() + Duration::from_secs(60);
    loop {
        let text = master_cmd(sock, "show proc");
        for line in text.lines() {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() >= 2 && parts[1] == "worker" {
                return parts[0].parse().expect("worker pid");
            }
        }
        assert!(std::time::Instant::now() < deadline, "no worker in show proc: {text:?}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Wait until the worker's CLI socket accepts forwards. The oracle's worker shows up in
/// `show proc` before it can be forwarded to (notably under parallel load), so retry `@1`.
fn wait_worker_ready(sock: &Path) {
    let deadline = std::time::Instant::now() + Duration::from_secs(60);
    loop {
        let out = master_cmd(sock, "@1 show cli level");
        if !out.starts_with("Can't find the target PID matching the prefix '@1'") {
            return;
        }
        assert!(std::time::Instant::now() < deadline, "worker never became reachable");
        std::thread::sleep(Duration::from_millis(50));
    }
}

struct Master {
    child: Child,
    dir: PathBuf,
    sock: PathBuf,
}

impl Drop for Master {
    fn drop(&mut self) {
        // SIGUSR1 soft-stops the master and its workers (see common::stop); nothing outlives
        // the test.
        common::stop(&mut self.child);
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

impl Master {
    fn start(sargs: &str) -> Self {
        let dir = unique_dir();
        let sock = dir.join("m.sock");
        let cfg = write_config(&dir);
        let bin = std::env::var("T281_ORACLE")
            .unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string());
        let child = Command::new(&bin)
            .arg("-W")
            .arg("-S")
            .arg(format!("{}{}", sock.display(), sargs))
            .arg("-f")
            .arg(&cfg)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn master");
        let deadline = std::time::Instant::now() + Duration::from_secs(30);
        while !sock.exists() {
            assert!(
                std::time::Instant::now() < deadline,
                "socket {} did not appear",
                sock.display()
            );
            std::thread::sleep(Duration::from_millis(50));
        }
        wait_worker_ready(&sock);
        Self { child, dir, sock }
    }
}

// M1: level option - admin/operator/user
#[test]
fn m1_level_admin_operator_user() {
    {
        let m = Master::start(",level,admin");
        assert_eq!(master_cmd(&m.sock, "show cli level"), "admin\n\n");
        assert_eq!(master_cmd(&m.sock, "@1 show cli level"), "admin\n\n");
    }
    {
        let m = Master::start(",mode,600,level,operator");
        assert_eq!(master_cmd(&m.sock, "show cli level"), "operator\n\n");
        assert_eq!(master_cmd(&m.sock, "@1 show cli level"), "operator\n\n");
    }
    {
        let m = Master::start(",level,user");
        assert_eq!(master_cmd(&m.sock, "show cli level"), "user\n\n");
        assert_eq!(master_cmd(&m.sock, "reload"), "Permission denied\n\n");
        assert_eq!(master_cmd(&m.sock, "@1 set maxconn global 50"), "Permission denied\n\n");
    }
}

// M2: missing/invalid level -> startup error
#[test]
fn m2_level_missing_bogus() {
    for (sargs, expected) in [
        (",level", "missing level"),
        (",level,bogus", "'level' only supports 'user', 'operator', and 'admin' (got 'bogus')"),
    ] {
        let dir = unique_dir();
        let sock = dir.join("m.sock");
        let cfg = write_config(&dir);
        let bin = std::env::var("T281_ORACLE")
            .unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string());
        let out = Command::new(&bin)
            .arg("-W")
            .arg("-S")
            .arg(format!("{}{}", sock.display(), sargs))
            .arg("-f")
            .arg(&cfg)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn")
            .wait_with_output()
            .expect("wait");
        assert_eq!(out.status.code(), Some(1), "exit code for {sargs:?}, stderr: {:?}", out.stderr);
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(err.contains(expected), "expected {expected:?} in stderr: {err:?}");
        assert!(err.contains("Can't create the master's CLI."), "stderr: {err:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

// M3: set severity-output number; worker commands at admin and user level
#[test]
fn m3_severity_number() {
    {
        let m = Master::start(",level,admin");
        assert_eq!(master_cmd(&m.sock, "set severity-output number;@1 show cli level"), "[6]: admin\n\n");
        assert_eq!(master_cmd(&m.sock, "set severity-output number;@1 set server nosuch/s state ready"), "[3]: No such backend.\n\n");
    }
    {
        let m = Master::start(",level,user");
        assert_eq!(master_cmd(&m.sock, "set severity-output number;@1 set maxconn global 50"), "[3]: Permission denied\n\n");
    }
}

// M4: set severity-output string / number / none
#[test]
fn m4_severity_string() {
    let m = Master::start(",level,admin");
    assert_eq!(master_cmd(&m.sock, "set severity-output string;@1 show cli level"), "[info]: admin\n\n");
    assert_eq!(master_cmd(&m.sock, "set severity-output string;@1 set server nosuch/s state ready"), "[err]: No such backend.\n\n");
    assert_eq!(master_cmd(&m.sock, "set severity-output number;set severity-output string;@1 show cli level"), "[info]: admin\n\n");
    assert_eq!(master_cmd(&m.sock, "set severity-output number;set severity-output none;@1 show cli level"), "admin\n\n");
}

// M5: set severity-output without arg -> error, rest of line not run
#[test]
fn m5_severity_missing_arg() {
    let m = Master::start(",level,admin");
    assert_eq!(master_cmd(&m.sock, "set severity-output;@1 show cli level"), "one of 'none', 'number', 'string' is a required argument\n");
    assert_eq!(master_cmd(&m.sock, "set severity-output bogus;@1 show cli level"), "one of 'none', 'number', 'string' is a required argument\n");
}

// M6: target switches @1, @master, @0, @, @99
#[test]
fn m6_target_switches() {
    let m = Master::start(",level,admin");
    let w1 = worker_pid(&m.sock);
    let version = master_cmd(&m.sock, "show version");
    // @1;show info;@master;show version
    let out = master_cmd(&m.sock, "@1;show info;@master;show version");
    assert!(out.contains(&format!("\nPid: {w1}\n")), "show info on worker: {out:?}");
    assert!(out.ends_with(&version), "show version on master: {out:?}");
    // @0 show version
    assert_eq!(master_cmd(&m.sock, "@0 show version"), version, "at @0: {version:?}");
    // @ show version
    assert_eq!(master_cmd(&m.sock, "@ show version"), version, "at @: {version:?}");
    // @99;show cli level
    assert_eq!(master_cmd(&m.sock, "@99;show cli level"), "Can't find the target PID matching the prefix '@99'\n");
    // @!<pid> targets a specific worker
    assert_eq!(master_cmd(&m.sock, &format!("@!{w1} show cli level")), "admin\n\n");
    assert_eq!(
        master_cmd(&m.sock, "@!4194304 show cli level"),
        "Can't find the target PID matching the prefix '@!4194304'\n"
    );
}

// M7: prompt + expert-mode/experimental-mode
#[test]
fn m7_prompt_modes() {
    let m = Master::start(",level,admin");
    let w1 = worker_pid(&m.sock);
    // Each command ends with `\n`; `master_cmd` appends the final one.
    let out = master_cmd(&m.sock, "prompt\n@1\nshow cli level\n@master");
    assert_eq!(out, format!("master> {w1}> admin\n\n{w1}> master> "));

    let out = master_cmd(
        &m.sock,
        "prompt\nexpert-mode on\nexperimental-mode on\n@1\nexpert-mode off\nexperimental-mode off\n@master",
    );
    assert_eq!(out, format!("master> master(e)> master(xe)> {w1}(xe)> {w1}(x)> {w1}> master> "));
}

// M8: expert-mode / experimental-mode permission and forwarding
#[test]
fn m8_expert_experimental() {
    {
        let m = Master::start(",level,admin");
        assert_eq!(master_cmd(&m.sock, "expert-mode on;@1 debug dev loop 1"), "\n");
        assert_eq!(master_cmd(&m.sock, "experimental-mode on;@1 show cli level"), "admin\n\n");
    }
    {
        let m = Master::start(",level,operator");
        assert_eq!(master_cmd(&m.sock, "expert-mode on;@1 show cli level"), "Permission denied!\n");
        assert_eq!(master_cmd(&m.sock, "experimental-mode on;@1 show cli level"), "Permission denied!\n");
    }
    {
        let m = Master::start(",level,user");
        assert_eq!(master_cmd(&m.sock, "expert-mode on;@1 show cli level"), "Permission denied!\n");
        assert_eq!(master_cmd(&m.sock, "experimental-mode on;@1 show cli level"), "Permission denied!\n");
    }
}

/// Send `chunks` one at a time without closing the write half, reading an answer after each;
/// then what comes until the connection ends (`None`: it was still open after a second).
fn exchange(sock: &Path, chunks: &[&str]) -> (String, bool) {
    let mut s = UnixStream::connect(sock).expect("connect master socket");
    s.set_read_timeout(Some(Duration::from_millis(1000))).unwrap();
    let mut out = Vec::new();
    let mut buf = [0u8; 16384];
    for c in chunks {
        s.write_all(c.as_bytes()).expect("write");
        match s.read(&mut buf) {
            Ok(n) => out.extend_from_slice(&buf[..n]),
            Err(_) => {}
        }
    }
    loop {
        match s.read(&mut buf) {
            Ok(0) => return (String::from_utf8(out).unwrap(), true),
            Ok(n) => out.extend_from_slice(&buf[..n]),
            Err(_) => return (String::from_utf8(out).unwrap(), false),
        }
    }
}

/// T685: the connection stays open after a command, prompt or not, until `quit` or the
/// client's end: what dataplaneapi and the ingress controller count on when they put `;quit`
/// behind a command.
#[test]
fn t685_a_session_lasts_until_quit() {
    let m = Master::start("");
    assert_eq!(exchange(&m.sock, &["show cli level\n"]), ("admin\n\n".into(), false));
    assert_eq!(exchange(&m.sock, &["show cli level\n@1 show cli level\n"]), ("admin\n\nadmin\n\n".into(), false));
    assert_eq!(exchange(&m.sock, &["show cli level;quit\nshow cli level\n"]), ("admin\n\n".into(), true));
}

/// T685: a command with a payload goes to the worker with its payload, whatever follows it.
#[test]
fn t685_a_payload_is_forwarded_to_the_worker() {
    let m = Master::start("");
    let cert = |c: &str| format!("@1 new ssl cert /x/{c}.pem;");
    // The way the client-native library writes it.
    let (out, eof) = exchange(
        &m.sock,
        &[&format!("set severity-output number;{}@1 set ssl cert /x/a.pem <<\nnot a certificate\n\n;quit\n", cert("a"))],
    );
    assert!(out.contains("Can't update /x/a.pem!"), "{out:?}");
    assert!(out.contains("[3]:"), "{out:?}");
    assert!(eof, "quit after the payload closes the session: {out:?}");
    // A pattern of its own: an empty line belongs to the payload.
    let (out, eof) = exchange(&m.sock, &["@1 set ssl cert /x/a.pem <<%E%\nnot a\n\ncertificate\n%E%\n@1 show cli level\n"]);
    assert!(out.contains("Can't update /x/a.pem!"), "{out:?}");
    assert!(out.ends_with("admin\n\n"), "the next line is a command again: {out:?}");
    assert!(!eof);
    // The master's own command swallows a payload.
    assert_eq!(exchange(&m.sock, &["show cli level <<\nshow proc\n\n"]), ("admin\n\n".into(), false));
}

/// T685: with the prompt on, a payload's lines are asked for with `+ `.
#[test]
fn t685_a_payload_has_a_prompt_of_its_own() {
    let m = Master::start("");
    let (out, eof) = exchange(
        &m.sock,
        &["prompt\n", "@1 set ssl cert /x/none.pem <<\n", "not a certificate\n", "\n", "quit\n"],
    );
    assert!(out.starts_with("master> + + "), "{out:?}");
    assert!(out.contains("Can't update /x/none.pem!"), "{out:?}");
    assert!(out.contains("\n\nmaster> "), "{out:?}");
    assert!(eof);
}

/// T685: a client that leaves in the middle of a payload takes only its own session along.
#[test]
fn t685_a_client_that_leaves_inside_a_payload_is_forgotten() {
    let m = Master::start("");
    for sent in ["@1 set ssl cert /x/a.pem <<\n", "@1 set ssl cert /x/a.pem <<\nhalf a line"] {
        let mut s = UnixStream::connect(&m.sock).expect("connect");
        s.write_all(sent.as_bytes()).expect("write");
        s.shutdown(std::net::Shutdown::Write).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut out = String::new();
        s.read_to_string(&mut out).expect("the session ends");
        assert!(!out.contains("/x/a.pem"), "the command was run: {out:?}");
    }
    assert_eq!(exchange(&m.sock, &["show cli level\n"]).0, "admin\n\n");
}
