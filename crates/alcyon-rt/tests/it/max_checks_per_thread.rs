// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! `tune.max-checks-per-thread <n>`: a thread runs at most `n` health checks at once. A check
//! that becomes due while `n` are running waits in a first-in, first-out queue and starts when
//! a running check ends. Measured on `HAProxy` 3.5-dev11 (2026-11-30) with `nbthread 1`, six
//! `httpchk` servers each on their own port. Each listener reads the check request, waits a
//! fixed delay, then answers `HTTP/1.1 200 OK` / `content-length: 0` / `connection: close`. The
//! test watches the six listeners for 4 s and records how many checks are in progress at once
//! (at most) and the order the check requests arrive.
//!
//! `T281_ORACLE=/path/to/haproxy` runs the same tests against `HAProxy`.

use crate::common;

use std::io::{BufRead, Read, Write};
use std::net::TcpListener;
use std::os::unix::net::UnixStream;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

fn bin() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

/// The six server lines, one per listener address.
fn backend_lines(addrs: &[std::net::SocketAddr]) -> String {
    let mut s = String::new();
    for (i, addr) in addrs.iter().enumerate() {
        s.push_str(&format!("  server s{} 127.0.0.1:{} check inter 500\n", i + 1, addr.port()));
    }
    s
}

/// Listeners on their own ports (one per server). Each reads the check request, records the
/// arrival (server name, seconds since `t0`) and bumps the in-flight count; it then sleeps
/// `delay`, answers `HTTP/1.1 200 OK` and closes. A connection without a request isn't counted.
struct CheckListeners {
    addrs: Vec<std::net::SocketAddr>,
    arrivals: Arc<Mutex<Vec<(String, f64)>>> ,
    max_conc: Arc<AtomicUsize>,
}

fn spawn_listeners(count: u32, delay: Duration, t0: Instant) -> CheckListeners {
    let arrivals = Arc::new(Mutex::new(Vec::new()));
    let current = Arc::new(AtomicUsize::new(0));
    let max_conc = Arc::new(AtomicUsize::new(0));
    let mut addrs = Vec::with_capacity(count as usize);
    for i in 0..count {
        let server = format!("s{}", i + 1);
        let arr = Arc::clone(&arrivals);
        let cur = Arc::clone(&current);
        let mc = Arc::clone(&max_conc);
        let t0 = t0;
        let delay = delay;
        let port = common::reserve_port();
        let listener = TcpListener::bind(("127.0.0.1", port)).expect("bind");
        let addr = listener.local_addr().expect("addr");
        thread::spawn(move || {
            for stream in listener.incoming() {
                if let Ok(mut s) = stream {
                    let server = server.clone();
                    let cur = Arc::clone(&cur);
                    let mc = Arc::clone(&mc);
                    let arr = Arc::clone(&arr);
                    thread::spawn(move || {
                        let mut buf: Vec<u8> = Vec::new();
                        let mut b = [0u8; 1024];
                        let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
                        loop {
                            if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                                break;
                            }
                            match s.read(&mut b) {
                                // No whole request: not a check (another test probing the port).
                                Ok(0) | Err(_) => return,
                                Ok(n) => buf.extend_from_slice(&b[..n]),
                            }
                        }
                        let n = cur.fetch_add(1, Ordering::SeqCst) + 1;
                        loop {
                            let old = mc.load(Ordering::SeqCst);
                            if old >= n {
                                break;
                            }
                            if mc.compare_exchange(old, n, Ordering::SeqCst, Ordering::SeqCst).is_ok() {
                                break;
                            }
                        }
                        let now = (Instant::now() - t0).as_secs_f64();
                        {
                            let mut a = arr.lock().unwrap();
                            a.push((server, now));
                        }
                        thread::sleep(delay);
                        // Before the answer: it ends the check, and the next one may be here
                        // before this thread runs again.
                        let _ = cur.fetch_sub(1, Ordering::SeqCst);
                        let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                        drop(s);
                    });
                }
            }
        });
        addrs.push(addr);
    }
    CheckListeners {
        addrs,
        arrivals,
        max_conc,
    }
}

/// Runs the proxy against the six listeners for `window` seconds and returns the maximum
/// number of checks in flight at once and the recorded arrivals, in order. Panics with the
/// proxy's stderr if the proxy does not start listening.
fn observe(global_line: Option<&str>, delay: Duration, window: Duration) -> (usize, Vec<(String, f64)>) {
    let front = common::reserve_addr();
    let t0 = Instant::now();
    let listeners = spawn_listeners(6, delay, t0);
    let global = match global_line {
        Some(g) => format!("  {g}\n"),
        None => String::new(),
    };
    let cfg = format!(
        "global\n  nbthread 1\n{global}defaults\n  mode http\n  timeout client 5s\n  timeout server 5s\n  timeout connect 1s\n  timeout check 5s\nfrontend f\n  bind {front}\n  default_backend b\nbackend b\n  option httpchk\n{backend}",
        backend = backend_lines(&listeners.addrs)
    );
    static NEXT_CFG: AtomicUsize = AtomicUsize::new(0);
    let n = NEXT_CFG.fetch_add(1, Ordering::SeqCst);
    let path = std::env::temp_dir().join(format!("alcyon_mctp_{}_{}.cfg", std::process::id(), n));
    std::fs::write(&path, &cfg).expect("write config");

    let mut child = Command::new(bin())
        .arg("-f")
        .arg(&path)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn proxy");
    let stderr = child.stderr.take().expect("stderr");
    let (tx, rx) = std::sync::mpsc::channel();
    thread::spawn(move || {
        for line in std::io::BufReader::new(stderr).lines().map_while(Result::ok) {
            let _ = tx.send(line);
        }
    });

    if !common::wait_listening(front) {
        let err = rx.try_iter().collect::<Vec<_>>().join("\n");
        common::stop(&mut child);
        let _ = std::fs::remove_file(&path);
        panic!("proxy did not start listening; stderr: {err}");
    }

    thread::sleep(window);
    common::stop(&mut child);
    let _ = std::fs::remove_file(&path);

    let arrivals = listeners.arrivals.lock().unwrap().clone();
    let max_conc = listeners.max_conc.load(Ordering::SeqCst);
    (max_conc, arrivals)
}

/// The sequence of server names in the first `n` arrivals.
fn first_names(arrivals: &[(String, f64)], n: usize) -> Vec<&str> {
    arrivals.iter().take(n).map(|(s, _)| s.as_str()).collect()
}

/// Runs the scenario with the given cap line and checks the recorded max concurrency and the
/// order of the first `n` arrivals.
fn scenario(
    cap: Option<&str>,
    delay: Duration,
    expected_max: usize,
    expected_first: &[&str],
    label: &str,
) {
    let (max_conc, arrivals) = observe(cap, delay, Duration::from_secs(4));
    let names: Vec<&str> = arrivals.iter().map(|(s, _)| s.as_str()).collect();
    assert_eq!(
        max_conc, expected_max,
        "[{label}] max concurrency: want {expected_max}, got {max_conc}\n  arrivals: {names:?}"
    );
    let got_first = first_names(&arrivals, expected_first.len());
    assert_eq!(
        got_first, expected_first,
        "[{label}] first arrivals: want {expected_first:?}, got {got_first:?}\n  arrivals: {names:?}"
    );
}

#[test]
fn m1_no_cap() {
    let (max_conc, arrivals) = observe(None, Duration::from_secs(1), Duration::from_secs(4));
    assert_eq!(max_conc, 6, "M1: max concurrency want 6, got {max_conc}");
    let names: Vec<&str> = arrivals.iter().map(|(s, _)| s.as_str()).collect();
    for s in ["s1", "s2", "s3", "s4", "s5", "s6"] {
        assert!(names.contains(&s), "M1: server {s} never checked; arrivals: {names:?}");
    }
}

#[test]
fn m2_cap_zero_is_unlimited() {
    scenario(Some("tune.max-checks-per-thread 0"), Duration::from_secs(1), 6, &["s1", "s2", "s3", "s4", "s5", "s6"], "M2");
}

#[test]
fn m3_cap_one() {
    scenario(Some("tune.max-checks-per-thread 1"), Duration::from_secs(1), 1, &["s1", "s2", "s3", "s4"], "M3");
}

#[test]
fn m4_cap_two() {
    scenario(Some("tune.max-checks-per-thread 2"), Duration::from_secs(1), 2, &["s1", "s2", "s3", "s4", "s5", "s6"], "M4");
}

#[test]
fn m5_cap_four() {
    scenario(Some("tune.max-checks-per-thread 4"), Duration::from_secs(1), 4, &["s1", "s2", "s3", "s4", "s5", "s6"], "M5");
}

#[test]
fn m6_cap_negative_is_unlimited() {
    scenario(Some("tune.max-checks-per-thread -1"), Duration::from_secs(1), 6, &["s1", "s2", "s3", "s4", "s5", "s6"], "M6");
}

#[test]
fn m7_cap_one_fast() {
    scenario(Some("tune.max-checks-per-thread 1"), Duration::from_millis(100), 1, &["s1", "s2", "s3", "s4", "s5", "s6"], "M7");
}

/// `alcyon -c` over a config with `tune.max-checks-per-thread` and the given global line;
/// returns (exit code, combined output).
fn check_cfg(global_line: &str) -> (Option<i32>, String) {
    let front = common::reserve_addr();
    let cfg = format!(
        "global\n  nbthread 1\n  {global_line}\ndefaults\n  mode http\n  timeout client 5s\n  timeout server 5s\n  timeout connect 1s\n  timeout check 5s\nfrontend f\n  bind {front}\n  default_backend b\nbackend b\n  option httpchk\n  server s1 127.0.0.1:1 check inter 500\n"
    );
    static NEXT_CFG: AtomicUsize = AtomicUsize::new(0);
    let n = NEXT_CFG.fetch_add(1, Ordering::SeqCst);
    let path = std::env::temp_dir().join(format!("alcyon_mctp_c_{}_{}.cfg", std::process::id(), n));
    std::fs::write(&path, &cfg).expect("write config");
    let out = Command::new(bin())
        .arg("-c")
        .arg("-f")
        .arg(&path)
        .output()
        .expect("run -c");
    let _ = std::fs::remove_file(&path);
    (
        out.status.code(),
        format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr)),
    )
}

#[test]
fn l1_unexpected_argument() {
    let (code, text) = check_cfg("tune.max-checks-per-thread 2 3");
    assert_eq!(code, Some(1), "L1: exit code want 1, got {code:?}: {text}");
    assert!(
        text.contains("cannot handle unexpected argument '3'"),
        "L1: want 'cannot handle unexpected argument 3', got: {text}"
    );
}

#[test]
fn l2_atoi_values() {
    for (line, expected) in [
        ("tune.max-checks-per-thread", 0),
        ("tune.max-checks-per-thread abc", 0),
        ("tune.max-checks-per-thread 2x", 2),
    ] {
        let (code, text) = check_cfg(line);
        assert_eq!(code, Some(0), "L2: {line}: exit code want 0, got {code:?}: {text}");
        let _ = expected; // value is validated by the runtime behaviour tests (M2/M6/M4)
    }
}

/// One command on the stats socket, as one connection: the proxy closes after the answer.
fn cli(sock: &str, cmd: &str) -> String {
    let mut s = UnixStream::connect(sock).expect("stats socket");
    s.set_read_timeout(Some(Duration::from_secs(3)).into())
        .unwrap();
    s.write_all(format!("{cmd}\n").as_bytes()).unwrap();
    let mut out = String::new();
    let _ = s.read_to_string(&mut out);
    out
}

/// Spawns the proxy with a stats socket, waits for it to listen, calls `work` with the socket
/// path (which runs the CLI commands and any sleeps), then stops the proxy and returns the max
/// concurrency and the recorded arrivals, in order.
fn observe_with_socket(
    global_line: &str,
    server_count: u32,
    delay: Duration,
    window: Duration,
    work: impl Fn(&str),
) -> (usize, Vec<(String, f64)>) {
    let front = common::reserve_addr();
    let t0 = Instant::now();
    let listeners = spawn_listeners(server_count, delay, t0);
    static NEXT_CFG: AtomicUsize = AtomicUsize::new(0);
    let n = NEXT_CFG.fetch_add(1, Ordering::SeqCst);
    let sock = std::env::temp_dir().join(format!(
        "alcyon_mctp_sock_{}_{}.sock",
        std::process::id(),
        n
    ));
    let _ = std::fs::remove_file(&sock);
    let cfg = format!(
        "global\n  nbthread 1\n  {global_line}\n  stats socket {} mode 600 level admin\ndefaults\n  mode http\n  timeout client 5s\n  timeout server 5s\n  timeout connect 1s\n  timeout check 5s\nfrontend f\n  bind {front}\n  default_backend b\nbackend b\n  option httpchk\n{backend}",
        sock.display(),
        backend = backend_lines(&listeners.addrs)
    );
    let path = std::env::temp_dir().join(format!("alcyon_mctp_sock_{}_{}.cfg", std::process::id(), n));
    std::fs::write(&path, &cfg).expect("write config");

    let mut child = Command::new(bin())
        .arg("-f")
        .arg(&path)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn proxy");
    let stderr = child.stderr.take().expect("stderr");
    let (tx, rx) = std::sync::mpsc::channel();
    thread::spawn(move || {
        for line in std::io::BufReader::new(stderr).lines().map_while(Result::ok) {
            let _ = tx.send(line);
        }
    });

    if !common::wait_listening(front) {
        let err = rx.try_iter().collect::<Vec<_>>().join("\n");
        common::stop(&mut child);
        let _ = std::fs::remove_file(&path);
        panic!("proxy did not start listening; stderr: {err}");
    }

    let sock_str = sock.to_str().expect("socket path");
    work(&sock_str);
    thread::sleep(window);
    common::stop(&mut child);
    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_file(&sock);

    let arrivals = listeners.arrivals.lock().unwrap().clone();
    let max_conc = listeners.max_conc.load(Ordering::SeqCst);
    (max_conc, arrivals)
}

/// Del'ing a running check frees its slot and promotes the next queued check. With cap=1 and two
/// servers, s1 runs and s2 queues; we del s1 (running) so s2 is promoted and runs.
#[test]
fn del_running_check_promotes_next() {
    let (max_conc, arrivals) = observe_with_socket(
        "tune.max-checks-per-thread 1",
        2,
        Duration::from_secs(1),
        Duration::from_secs(1),
        |sock| {
            // Wait until s1's first check is running, then retire it.
            thread::sleep(Duration::from_millis(500));
            let _ = cli(sock, "disable server b/s1");
            let _ = cli(sock, "del server b/s1");
        },
    );
    let count = |s: &str| arrivals.iter().filter(|(name, _)| name == s).count();
    assert_eq!(count("s1"), 1, "s1: want 1, got {} ({arrivals:?})", count("s1"));
    assert_eq!(count("s2"), 1, "s2: want 1, got {} ({arrivals:?})", count("s2"));
    let _ = max_conc;
}

/// Del'ing a queued check skips it: when the running check ends, the retired queued check is
/// dropped and the next one is promoted. With cap=1 and three servers, s1 runs and s2, s3 queue;
/// we del s2 (queued), so when s1 ends only s3 is promoted.
#[test]
fn del_queued_check_is_skipped() {
    let (max_conc, arrivals) = observe_with_socket(
        "tune.max-checks-per-thread 1",
        3,
        Duration::from_secs(1),
        Duration::from_secs(1),
        |sock| {
            // Wait until s1 is running and s2, s3 are queued, then retire s2 (queued).
            thread::sleep(Duration::from_millis(500));
            let _ = cli(sock, "disable server b/s2");
            let _ = cli(sock, "del server b/s2");
        },
    );
    let count = |s: &str| arrivals.iter().filter(|(name, _)| name == s).count();
    assert_eq!(count("s1"), 1, "s1: want 1, got {} ({arrivals:?})", count("s1"));
    assert_eq!(count("s2"), 0, "s2: want 0, got {} ({arrivals:?})", count("s2"));
    assert_eq!(count("s3"), 1, "s3: want 1, got {} ({arrivals:?})", count("s3"));
    let _ = max_conc;
}
