// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! T722: server state-change log lines must leave in `seq` order on both log targets
//! (UDP syslog) and `stderr`, even with many worker threads draining concurrently.
//!
//! Run with `T281_ORACLE=/path/to/haproxy` to verify the same order against HAProxy 3.6-dev1.

use crate::common;

use std::fmt::Write as _;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream, UdpSocket};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

struct ProxyGuard {
    child: Child,
    dir: PathBuf,
}

impl Drop for ProxyGuard {
    fn drop(&mut self) {
        common::stop(&mut self.child);
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn cli(sock: &std::path::Path, cmd: &str) -> String {
    let mut s = UnixStream::connect(sock).expect("connect stats socket");
    s.set_read_timeout(Some(Duration::from_secs(5))).ok();
    s.write_all(cmd.as_bytes()).expect("write cmd");
    s.write_all(b"\n").expect("write nl");
    let mut out = Vec::new();
    let _ = s.read_to_end(&mut out);
    String::from_utf8_lossy(&out).into_owned()
}

fn drain_udp(udp: &UdpSocket, need: usize) -> Vec<String> {
    let mut lines = Vec::with_capacity(need);
    let mut buf = [0u8; 4096];
    let deadline = Instant::now() + Duration::from_secs(5);
    while lines.len() < need && Instant::now() < deadline {
        match udp.recv(&mut buf) {
            Ok(n) => {
                let s = String::from_utf8_lossy(&buf[..n]).into_owned();
                if s.contains("Server be1/") || s.contains("backend be1 has no server available!") {
                    lines.push(s);
                }
            }
            Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => {}
            Err(e) => panic!("udp recv error: {e}"),
        }
    }
    lines
}

#[test]
fn server_state_logs_stay_in_order_across_workers() {
    // Keep a listening origin so `server srv ... check` stays UP throughout.
    let origin = TcpListener::bind("127.0.0.1:0").expect("bind origin");
    let origin_port = origin.local_addr().unwrap().port();
    let _accept_handle = thread::spawn(move || {
        for s in origin.incoming() {
            let Ok(s) = s else { break };
            drop(s);
        }
    });

    let udp = UdpSocket::bind("127.0.0.1:0").expect("bind udp");
    let udp_port = udp.local_addr().unwrap().port();
    udp.set_read_timeout(Some(Duration::from_millis(50))).unwrap();

    let dir = std::env::temp_dir().join(format!("t722-srvlog-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let sock = dir.join("cli.sock");

    const TRACKERS: usize = 16;
    const ROUNDS: usize = 30;
    let fe = common::reserve_addr();

    let mut cfg = format!(
        "global\n  nbthread 8\n  stats socket {} mode 600 level admin\n\
         defaults\n  mode http\n  timeout connect 1s\n  timeout client 5s\n  timeout server 5s\n\
         frontend fe\n  bind {fe}\n  http-request return status 200\n\
         backend be1\n  log 127.0.0.1:{udp_port} daemon\n  server srv 127.0.0.1:{origin_port} check inter 60s\n",
        sock.display()
    );
    for i in 1..=TRACKERS {
        let _ = writeln!(cfg, "  server s{i} 127.0.0.1:{origin_port} track be1/srv");
    }

    let cfg_path = dir.join("t.cfg");
    std::fs::write(&cfg_path, &cfg).unwrap();

    let bin = std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string());
    let mut child = Command::new(&bin)
        .arg("-f")
        .arg(&cfg_path)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn proxy");
    let err_pipe = child.stderr.take().expect("stderr pipe");
    let stderr_buf = Arc::new(Mutex::new(String::new()));
    let err_clone = Arc::clone(&stderr_buf);
    let err_thread = thread::spawn(move || {
        let mut s = String::new();
        let mut r = std::io::BufReader::new(err_pipe);
        let _ = r.read_to_string(&mut s);
        *err_clone.lock().unwrap() = s;
    });
    let mut guard = ProxyGuard { child, dir };

    // Wait for both stats socket and frontend to listen.
    let deadline = Instant::now() + Duration::from_secs(10);
    while UnixStream::connect(&sock).is_err() {
        assert!(Instant::now() < deadline, "stats socket never came up");
        thread::sleep(Duration::from_millis(20));
    }
    assert!(common::wait_listening(fe), "frontend never listened");

    // Keep all 8 workers awake and running scheduler passes while state changes are queued,
    // without needing external load generators.
    let stop_traffic = Arc::new(AtomicBool::new(false));
    let mut traffic_threads = Vec::new();
    for _ in 0..8 {
        let stop = Arc::clone(&stop_traffic);
        traffic_threads.push(thread::spawn(move || {
            let Ok(mut c) = TcpStream::connect(fe) else { return };
            let _ = c.set_read_timeout(Some(Duration::from_secs(2)));
            let mut buf = [0u8; 512];
            while !stop.load(Ordering::Relaxed) {
                if c.write_all(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n").is_err() {
                    break;
                }
                if c.read(&mut buf).unwrap_or(0) == 0 {
                    break;
                }
            }
        }));
    }

    // Build expected order for one disable + enable round.
    // HAProxy walks trackers newest-first (s16 .. s1) after the tracked server `srv`.
    let mut want_down = Vec::with_capacity(TRACKERS + 2);
    want_down.push("Server be1/srv is going DOWN for maintenance.".to_string());
    for i in (1..=TRACKERS).rev() {
        want_down.push(format!("Server be1/s{i} is going DOWN for maintenance via be1/srv."));
    }
    want_down.push("backend be1 has no server available!".to_string());

    let mut want_up = Vec::with_capacity(TRACKERS + 1);
    want_up.push("Server be1/srv is UP/READY (leaving forced maintenance).".to_string());
    for i in (1..=TRACKERS).rev() {
        want_up.push(format!("Server be1/s{i} is UP/READY (leaving maintenance)."));
    }

    let mut all_expected_stderr = Vec::with_capacity(ROUNDS * (want_down.len() + want_up.len()));

    for round in 0..ROUNDS {
        assert_eq!(cli(&sock, "disable server be1/srv"), "\n");
        let got_down = drain_udp(&udp, want_down.len());
        assert_eq!(
            got_down.len(),
            want_down.len(),
            "round {round} down UDP count mismatch: got {} want {}\n{got_down:#?}",
            got_down.len(),
            want_down.len()
        );
        for (idx, (got, want)) in got_down.iter().zip(want_down.iter()).enumerate() {
            assert!(
                got.contains(want.as_str()),
                "round {round} down UDP line {idx} out of order:\n  got:  {got:?}\n  want: {want:?}\n  all:  {got_down:#?}"
            );
        }

        assert_eq!(cli(&sock, "enable server be1/srv"), "\n");
        let got_up = drain_udp(&udp, want_up.len());
        assert_eq!(
            got_up.len(),
            want_up.len(),
            "round {round} up UDP count mismatch: got {} want {}\n{got_up:#?}",
            got_up.len(),
            want_up.len()
        );
        for (idx, (got, want)) in got_up.iter().zip(want_up.iter()).enumerate() {
            assert!(
                got.contains(want.as_str()),
                "round {round} up UDP line {idx} out of order:\n  got:  {got:?}\n  want: {want:?}\n  all:  {got_up:#?}"
            );
        }

        for w in &want_down {
            all_expected_stderr.push(w.replace("backend be1 ", "backend 'be1' "));
        }
        all_expected_stderr.extend(want_up.iter().cloned());
    }

    // Stop traffic and the proxy, then verify stderr lines arrived in the exact same order.
    stop_traffic.store(true, Ordering::Relaxed);
    for h in traffic_threads {
        let _ = h.join();
    }
    common::stop(&mut guard.child);
    let _ = err_thread.join();
    let stderr_text = stderr_buf.lock().unwrap().clone();
    let got_stderr: Vec<&str> = stderr_text
        .lines()
        .filter(|l| l.contains("Server be1/") || l.contains("backend 'be1' has no server available!"))
        .collect();
    assert_eq!(
        got_stderr.len(),
        all_expected_stderr.len(),
        "stderr line count mismatch: got {} want {}",
        got_stderr.len(),
        all_expected_stderr.len()
    );
    for (idx, (got, want)) in got_stderr.iter().zip(all_expected_stderr.iter()).enumerate() {
        assert!(
            got.contains(want.as_str()),
            "stderr line {idx} out of order:\n  got:  {got:?}\n  want: {want:?}"
        );
    }
}
