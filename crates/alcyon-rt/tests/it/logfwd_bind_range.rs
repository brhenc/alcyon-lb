// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! `log-forward` `bind` address lists and port ranges (T281).
//!
//! Measured on the reference `HAProxy` 3.5-dev11 (`/var/tmp/qwen-next-eval/oracle/haproxy`,
//! 2026-12-06): a `log-forward` `bind` goes through the same `str2listener` as a frontend's,
//! so a comma list and a `<port>-<end>` range both bind and forward every listener, and a
//! UNIX path with `-` and `:` in it stays a single UNIX bind. One test per row of the
//! task's table. `T281_ORACLE=/path/to/haproxy` runs these against `HAProxy`: it passes all.

use crate::common;

use std::fs::File;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpStream};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// A port pair `(c, c + 1)`, both locked: the range bind `c-(c+1)` makes two listeners and
/// the second port must not be handed out to another test (the helper can only hand out one
/// port at a time).
fn reserve_pair() -> (u16, u16) {
    use std::sync::Mutex;
    static PAIR_LOCKS: Mutex<Vec<File>> = Mutex::new(Vec::new());
    loop {
        let c = common::reserve_port();
        let Some(c2) = u16::try_from(c as u32 + 1).ok().filter(|&c2| c2 <= 32767) else {
            continue;
        };
        let c2_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, c2));
        if !common::bindable(c2_addr) {
            continue;
        }
        let dir = std::env::temp_dir().join("alcyon-test-ports");
        std::fs::create_dir_all(&dir).expect("create the port lock directory");
        let Ok(file) = File::create(dir.join(c2.to_string())) else {
            continue;
        };
        if rustix::fs::flock(&file, rustix::fs::FlockOperation::NonBlockingLockExclusive).is_err() {
            continue;
        }
        PAIR_LOCKS.lock().unwrap_or_else(std::sync::PoisonError::into_inner).push(file);
        return (c, c2);
    }
}

fn bin() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

fn temp_cfg(tag: &str, body: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!(
        "alcyon_logfwd_range_{tag}_{}_{}.cfg",
        std::process::id(),
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
    ));
    std::fs::write(&path, body).expect("write config");
    path
}

/// `bin -c -f <cfg>`: exit code and stderr.
fn load_check(cfg: &str) -> (i32, String) {
    let path = temp_cfg("load", cfg);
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

/// The `show events r1` output of the running proxy, read on the stats socket.
fn events(sock: &PathBuf) -> String {
    let mut c = UnixStream::connect(sock).expect("stats socket");
    c.write_all(b"show events r1\n").expect("ask");
    let mut text = String::new();
    c.set_read_timeout(Some(Duration::from_secs(5))).expect("timeout");
    let _ = c.read_to_string(&mut text);
    text
}

fn send(port: u16, msg: &str) {
    let mut c = TcpStream::connect(SocketAddr::from(([127, 0, 0, 1], port))).expect("connect");
    c.write_all(msg.as_bytes()).expect("write");
}

/// Starts the binary on `cfg`, waits for every `port` to accept a connection, and returns
/// the child (stderr captured, read by the caller after `common::stop`) and the config path.
fn start(cfg: &str, sock: &PathBuf, ports: &[u16]) -> (common::Alcyon, PathBuf) {
    let path = temp_cfg("run", cfg);
    let mut child = common::alcyon_command(bin())
        .arg("-f")
        .arg(&path)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map(common::Alcyon)
        .expect("spawn");
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut up = false;
    while Instant::now() < deadline {
        up = ports.iter().all(|p| common::wait_listening(SocketAddr::from(([127, 0, 0, 1], *p))));
        if up {
            break;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    assert!(up, "the proxy never listened on all of {ports:?}");
    assert!(common::wait_config(&std::fs::read_to_string(&path).unwrap()), "the proxy never listened on all of its sockets");
    (child, path)
}

/// Stops the proxy and returns its stderr.
fn stop_and_stderr(child: &mut common::Alcyon) -> String {
    common::stop(&mut child.0);
    let mut stderr = String::new();
    if let Some(mut e) = child.stderr.take() {
        let _ = e.read_to_string(&mut stderr);
    }
    stderr
}

/// The V1-V2 config of the task's table.
fn runtime_config(sock: &PathBuf, p1: u16, p2: u16, r1: u16, r2: u16) -> String {
    format!(
        "global\n  stats socket {} mode 600 level admin\ndefaults\n  timeout client 2s\nring r1\n  size 4096\nlog-forward lf1\n  bind 127.0.0.1:{p1},127.0.0.1:{p2}\n  bind 127.0.0.1:{r1}-{r2}\n  log ring@r1 local0\n",
        sock.display()
    )
}

/// The `show events r1` output, polling until `want` holds or the deadline passes.
fn events_until(sock: &PathBuf, want: impl Fn(&str) -> bool) -> String {
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut text = String::new();
    while Instant::now() < deadline {
        text = events(sock);
        if want(&text) {
            return text;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    text
}

/// V1: a comma-separated bind list binds and forwards both listeners.
#[test]
fn v1_list_bind_forwards_both_listeners() {
    let sock = std::env::temp_dir().join(format!("alcyon_logfwd_range_v1_{}.sock", std::process::id()));
    let p1 = common::reserve_port();
    let p2 = common::reserve_port();
    let (r1, r2) = reserve_pair();
    let cfg = runtime_config(&sock, p1, p2, r1, r2);
    let (mut child, path) = start(&cfg, &sock, &[p1, p2, r1, r2]);
    send(p1, "<134>Jan  1 00:00:00 host app: msg-list1\n");
    send(p2, "<134>Jan  1 00:00:00 host app: msg-list2\n");
    let text = events_until(&sock, |t| t.contains("msg-list1") && t.contains("msg-list2"));
    let stderr = stop_and_stderr(&mut child);
    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_file(&sock);
    assert!(
        text.contains("msg-list1") && text.contains("msg-list2"),
        "show events r1: {text:?}\nstderr={stderr:?}"
    );
}

/// V2: a port range binds and forwards every port in the range.
#[test]
fn v2_port_range_bind_forwards_every_port() {
    let sock = std::env::temp_dir().join(format!("alcyon_logfwd_range_v2_{}.sock", std::process::id()));
    let p1 = common::reserve_port();
    let p2 = common::reserve_port();
    let (r1, r2) = reserve_pair();
    let cfg = runtime_config(&sock, p1, p2, r1, r2);
    let (mut child, path) = start(&cfg, &sock, &[p1, p2, r1, r2]);
    send(r1, "<134>Jan  1 00:00:00 host app: msg-rng1\n");
    send(r2, "<134>Jan  1 00:00:00 host app: msg-rng2\n");
    let text = events_until(&sock, |t| t.contains("msg-rng1") && t.contains("msg-rng2"));
    let stderr = stop_and_stderr(&mut child);
    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_file(&sock);
    assert!(
        text.contains("msg-rng1") && text.contains("msg-rng2"),
        "show events r1: {text:?}\nstderr={stderr:?}"
    );
}

/// L1: a comma-separated bind list is valid.
#[test]
fn l1_list_bind_loads() {
    let p1 = common::reserve_port();
    let p2 = common::reserve_port();
    let cfg = format!("log-forward lf1\n  bind 127.0.0.1:{p1},127.0.0.1:{p2}\n  log 127.0.0.1:9 local0\n");
    let (rc, err) = load_check(&cfg);
    assert_eq!(rc, 0, "stderr={err:?}");
}

/// L2: a port range bind is valid.
#[test]
fn l2_port_range_bind_loads() {
    let (r1, r2) = reserve_pair();
    let cfg = format!("log-forward lf1\n  bind 127.0.0.1:{r1}-{r2}\n  log 127.0.0.1:9 local0\n");
    let (rc, err) = load_check(&cfg);
    assert_eq!(rc, 0, "stderr={err:?}");
}

/// L3: a UNIX path with `-` and `:` stays a single UNIX bind.
#[test]
fn l3_unix_path_with_dash_and_colon_loads() {
    let cfg = "log-forward lf1\n  bind unix@/tmp/my-log:1.sock\n  log 127.0.0.1:9 local0\n".to_string();
    let (rc, err) = load_check(&cfg);
    assert_eq!(rc, 0, "stderr={err:?}");
}
