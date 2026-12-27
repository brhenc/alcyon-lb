// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
//! Server `agent-check` (`agent-port`, `agent-addr`, `agent-inter`, `agent-send`) — one test
//! per row measured on the oracle (3.5-dev11, 2026-12-08).
//! Set `T281_ORACLE=/path/to/haproxy` to run against the HAProxy oracle.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::os::unix::net::UnixStream;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use crate::common;

fn bin() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

struct Proc(Child);

impl Drop for Proc {
    fn drop(&mut self) {
        common::stop(&mut self.0);
    }
}

fn query(sock: &std::path::Path, cmd: &str) -> String {
    let mut s = UnixStream::connect(sock).expect("connect stats");
    s.write_all(format!("{cmd}\n").as_bytes()).expect("write");
    let mut out = String::new();
    s.read_to_string(&mut out).expect("read");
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

fn wait_until(desc: &str, timeout: Duration, mut pred: impl FnMut() -> bool) {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if pred() {
            return;
        }
        thread::sleep(Duration::from_millis(20));
    }
    panic!("timed out waiting for: {desc}");
}

fn stat_col(sock: &std::path::Path, be: &str, col: &str) -> String {
    let out = query(sock, &format!("show stat {be} 4 1 typed"));
    for line in out.lines() {
        let mut parts = line.splitn(4, ':');
        let Some(lhs) = parts.next() else { continue };
        let _metrics_type = parts.next();
        let _value_type = parts.next();
        let Some(val) = parts.next() else { continue };
        let field = lhs.rsplit('.').nth(1).unwrap_or("");
        if field == col {
            return val.to_string();
        }
    }
    panic!("column {col} not found in show stat {be} 4 1 typed")
}

fn spawn_proxy(cfg: &str) -> (Proc, tempfile::TempDir, std::path::PathBuf) {
    let dir = tempfile::tempdir().expect("tempdir");
    let sock = dir.path().join("stats.sock");
    let cfg_path = dir.path().join("haproxy.cfg");
    let full_cfg = cfg.replace("@SOCK@", sock.to_str().unwrap());
    std::fs::write(&cfg_path, &full_cfg).expect("write cfg");

    let mut cmd = Command::new(bin());
    cmd.args(["-f", cfg_path.to_str().unwrap()])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let child = cmd.spawn().expect("spawn proxy");
    let proc = Proc(child);
    wait_ready(&sock);
    (proc, dir, sock)
}

/// Spawns a proxy whose agent replies `reply` (one line) to each connection, returning the
/// proxy, its stats socket, and the collected send bytes.
fn spawn_with_agent(
    srv_addr: &str,
    agent_port_override: Option<u16>,
    reply: &'static [u8],
    extra_server_opts: &str,
    send_bytes: &'static [u8],
    seen_send: Arc<Mutex<Vec<u8>>>,
) -> (Proc, tempfile::TempDir, std::path::PathBuf) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind agent");
    let agent_addr: SocketAddr = listener.local_addr().unwrap();
    let seen_bg = Arc::clone(&seen_send);
    thread::spawn(move || {
        for mut stream in listener.incoming().flatten() {
            if !send_bytes.is_empty() {
                let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                let mut buf = [0u8; 256];
                let n = stream.read(&mut buf).unwrap_or(0);
                if n > 0 {
                    *seen_bg.lock().unwrap() = buf[..n].to_vec();
                }
            }
            let _ = stream.write_all(reply);
            let _ = stream.flush();
        }
    });

    let agent_port = agent_port_override.unwrap_or(agent_addr.port());
    let cfg = format!(
        "global
    stats socket @SOCK@ level admin
defaults
    mode tcp
    timeout connect 5s
    timeout client 5s
    timeout server 5s
backend be1
    server srv {srv_addr} weight 10 agent-check agent-port {agent_port} agent-inter 100ms {extra_server_opts}
",
        srv_addr = srv_addr,
        agent_port = agent_port,
        extra_server_opts = extra_server_opts,
    );
    spawn_proxy(&cfg)
}

#[test]
fn v1_percentage_scales_weight() {
    // V1: "50% ready\n" -> weight=5, status=no check, agent_status=CHECKED
    let seen = Arc::new(Mutex::new(Vec::new()));
    let (_proc, _dir, sock) = spawn_with_agent(
        "127.0.0.1:21051",
        None,
        b"50% ready\n",
        "",
        b"",
        seen,
    );
    wait_until("weight scaled to 5", Duration::from_secs(5), || {
        stat_col(&sock, "be1", "weight") == "5"
    });
    assert_eq!(stat_col(&sock, "be1", "status"), "no check");
    assert_eq!(stat_col(&sock, "be1", "agent_status"), "CHECKED");
}

#[test]
fn v2_drain_puts_server_into_agent_drain() {
    // V2: "drain\n" -> status=DRAIN (agent), agent_status=CHECKED
    let seen = Arc::new(Mutex::new(Vec::new()));
    let (_proc, _dir, sock) = spawn_with_agent(
        "127.0.0.1:21051",
        None,
        b"drain\n",
        "",
        b"",
        seen,
    );
    wait_until("status=DRAIN (agent)", Duration::from_secs(5), || {
        stat_col(&sock, "be1", "status").starts_with("DRAIN")
    });
    assert_eq!(stat_col(&sock, "be1", "status"), "DRAIN (agent)");
    assert_eq!(stat_col(&sock, "be1", "agent_status"), "CHECKED");
}

#[test]
fn v3_maint_puts_server_into_maintenance() {
    // V3: "maint\n" -> status=MAINT, agent_status=CHECKED
    let seen = Arc::new(Mutex::new(Vec::new()));
    let (_proc, _dir, sock) = spawn_with_agent(
        "127.0.0.1:21051",
        None,
        b"maint\n",
        "",
        b"",
        seen,
    );
    wait_until("status=MAINT", Duration::from_secs(5), || {
        stat_col(&sock, "be1", "status") == "MAINT"
    });
    // "* " while the next check runs.
    assert_eq!(stat_col(&sock, "be1", "agent_status").trim_start_matches("* "), "CHECKED");
}

#[test]
fn v4_down_marks_server_down_via_agent() {
    // V4: "down\n" -> status=DOWN (agent) (and agent_status contains L7STS)
    let seen = Arc::new(Mutex::new(Vec::new()));
    let (_proc, _dir, sock) = spawn_with_agent(
        "127.0.0.1:21051",
        None,
        b"down\n",
        "",
        b"",
        seen,
    );
    wait_until("status=DOWN (agent)", Duration::from_secs(5), || {
        stat_col(&sock, "be1", "status").starts_with("DOWN")
    });
    assert_eq!(stat_col(&sock, "be1", "status"), "DOWN (agent)");
    assert!(
        stat_col(&sock, "be1", "agent_status").contains("L7STS"),
        "agent_status should contain L7STS"
    );
}

#[test]
fn v5_agent_send_writes_before_reading() {
    // V5: agent-send "ping\n"; agent verifies it received "ping\n" then replies "20% ready\n"
    let seen = Arc::new(Mutex::new(Vec::new()));
    let seen_bg = Arc::clone(&seen);
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind agent");
    let agent_port = listener.local_addr().unwrap().port();
    thread::spawn(move || {
        for mut stream in listener.incoming().flatten() {
            let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
            let mut buf = [0u8; 256];
            let n = stream.read(&mut buf).unwrap_or(0);
            *seen_bg.lock().unwrap() = buf[..n].to_vec();
            let _ = stream.write_all(b"20% ready\n");
            let _ = stream.flush();
        }
    });

    let cfg = format!(
        "global
    stats socket @SOCK@ level admin
defaults
    mode tcp
    timeout connect 5s
    timeout client 5s
    timeout server 5s
backend be1
    server srv 127.0.0.1:21051 weight 10 agent-check agent-port {agent_port} agent-inter 100ms agent-send \"ping\\n\"
"
    );
    let (_proc, _dir, sock) = spawn_proxy(&cfg);

    wait_until("weight scaled to 2", Duration::from_secs(5), || {
        stat_col(&sock, "be1", "weight") == "2"
    });
    assert_eq!(seen.lock().unwrap().as_slice(), b"ping\n");
}

#[test]
fn v6_agent_addr_overrides_target_ip() {
    // V6: agent-addr 127.0.0.1 with server address 127.0.0.2:<srv>; the agent on 127.0.0.1
    // receives the connection, and "50% ready" sets weight=5.
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind agent");
    let agent_port = listener.local_addr().unwrap().port();
    thread::spawn(move || {
        for mut stream in listener.incoming().flatten() {
            let _ = stream.write_all(b"50% ready\n");
            let _ = stream.flush();
        }
    });

    let cfg = format!(
        "global
    stats socket @SOCK@ level admin
defaults
    mode tcp
    timeout connect 5s
    timeout client 5s
    timeout server 5s
backend be1
    server srv 127.0.0.2:21051 weight 10 agent-check agent-addr 127.0.0.1 agent-port {agent_port} agent-inter 100ms
"
    );
    let (_proc, _dir, sock) = spawn_proxy(&cfg);

    wait_until("weight scaled to 5", Duration::from_secs(5), || {
        stat_col(&sock, "be1", "weight") == "5"
    });
}

#[test]
fn l1_agent_check_with_port_is_valid() {
    // L1: `server s1 127.0.0.1:21051 agent-check agent-port 21052 agent-inter 100ms` is valid.
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("cfg");
    let cfg = "global\n\
              defaults\n\
              \tmode http\n\
              \ttimeout connect 1s\n\
              \ttimeout client 1s\n\
              \ttimeout server 1s\n\
              frontend fe\n\
              \tbind 127.0.0.1:21051\n\
              \tdefault_backend be\n\
              backend be\n\
              \tserver s1 127.0.0.1:21051 agent-check agent-port 21052 agent-inter 100ms\n";
    std::fs::write(&path, cfg).expect("write cfg");
    let out = Command::new(bin())
        .arg("-c")
        .arg("-f")
        .arg(&path)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .expect("spawn the binary with -c");
    let mut combined = String::from_utf8_lossy(&out.stdout).into_owned();
    combined.push_str(&String::from_utf8_lossy(&out.stderr));
    assert_eq!(
        out.status.code(),
        Some(0),
        "expected exit 0, got: {combined}"
    );
}

#[test]
fn l2_agent_check_without_port_is_refused() {
    // L2: `server s1 127.0.0.1:21051 agent-check` (no agent-port) is refused.
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("cfg");
    let cfg = "global\n\
              defaults\n\
              \tmode http\n\
              \ttimeout connect 1s\n\
              \ttimeout client 1s\n\
              \ttimeout server 1s\n\
              frontend fe\n\
              \tbind 127.0.0.1:21051\n\
              \tdefault_backend be\n\
              backend be\n\
              \tserver s1 127.0.0.1:21051 agent-check\n";
    std::fs::write(&path, cfg).expect("write cfg");
    let out = Command::new(bin())
        .arg("-c")
        .arg("-f")
        .arg(&path)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .expect("spawn the binary with -c");
    let mut combined = String::from_utf8_lossy(&out.stdout).into_owned();
    combined.push_str(&String::from_utf8_lossy(&out.stderr));
    assert_eq!(
        out.status.code(),
        Some(1),
        "expected exit 1, got: {combined}"
    );
    assert!(
        combined.contains("agent port"),
        "expected 'agent port' in refusal text, got: {combined}"
    );
}
