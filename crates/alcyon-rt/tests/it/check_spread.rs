// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! `spread-checks` / `max-spread-checks` at run time (`start_checks` /
//! `start_check_task`, `src/check.c`): first-run checks are staggered by
//! `mininter * srvpos / nbcheck` over one sequence of health and agent checks,
//! jittered by `spread-checks` percent, capped by `max-spread-checks`; every
//! later reschedule is jittered by `spread-checks` percent.
//!
//! Each test binds a recording listener per server and times the first (and,
//! for K6, subsequent) accepts against the process spawn instant.

use std::io::Read;
use std::net::{SocketAddr, TcpListener};
use std::os::unix::net::UnixStream;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

struct Proc(Child);

impl Drop for Proc {
    fn drop(&mut self) {
        crate::common::stop(&mut self.0);
    }
}

/// A listener that records every accept, as milliseconds since `t0`.
struct Recorder {
    addr: SocketAddr,
    accepts: Arc<Mutex<Vec<u128>>>,
}

impl Recorder {
    fn bind(t0: Instant) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind recorder");
        let addr = listener.local_addr().expect("local addr");
        let accepts = Arc::new(Mutex::new(Vec::new()));
        let accepts_bg = Arc::clone(&accepts);
        thread::spawn(move || {
            for conn in listener.incoming().flatten() {
                accepts_bg.lock().unwrap().push(t0.elapsed().as_millis());
                // Read-and-close: a health check only needs the connect, but
                // draining keeps the accept loop prompt.
                let _ = conn.set_read_timeout(Some(Duration::from_millis(50)));
                let mut sink = [0u8; 64];
                let mut c = conn;
                let _ = c.read(&mut sink);
            }
        });
        Self { addr, accepts }
    }

    fn first_ms(&self) -> Option<u128> {
        self.accepts.lock().unwrap().first().copied()
    }

    fn all_ms(&self) -> Vec<u128> {
        self.accepts.lock().unwrap().clone()
    }
}

fn spawn(cfg: &str) -> (Proc, tempfile::TempDir) {
    let dir = tempfile::tempdir().expect("tempdir");
    let sock = dir.path().join("stats.sock");
    let cfg_path = dir.path().join("haproxy.cfg");
    let full = cfg.replace("@SOCK@", sock.to_str().unwrap());
    std::fs::write(&cfg_path, &full).expect("write cfg");
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_alcyon"));
    cmd.args(["-f", cfg_path.to_str().unwrap()])
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let child = cmd.spawn().expect("spawn alcyon");
    // Wait for the stats socket so start-up is past listener setup.
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if UnixStream::connect(&sock).is_ok() {
            return (Proc(child), dir);
        }
        thread::sleep(Duration::from_millis(20));
    }
    panic!("stats socket never became ready");
}

fn wait_for_first(recorders: &[&Recorder], timeout: Duration) {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if recorders.iter().all(|r| r.first_ms().is_some()) {
            return;
        }
        thread::sleep(Duration::from_millis(20));
    }
    panic!("timed out waiting for first checks: {:?}", recorders.iter().map(|r| r.first_ms()).collect::<Vec<_>>());
}

fn assert_in(name: &str, value: u128, lo: u128, hi: u128) {
    assert!((lo..=hi).contains(&value), "{name}: {value} ms not in [{lo}, {hi}]");
}

fn be_cfg(recorders: &[Recorder], inter: &str) -> String {
    let servers: Vec<String> = recorders
        .iter()
        .enumerate()
        .map(|(i, r)| format!("    server s{i} 127.0.0.1:{} check inter {inter} rise 1 fall 3", r.addr.port()))
        .collect();
    format!(
        "global\n    nbthread 1\n    stats socket @SOCK@ level admin\ndefaults\n    mode tcp\n    timeout connect 2s\n    timeout client 2s\n    timeout server 2s\nbackend be\n{}\n",
        servers.join("\n")
    )
}

/// K1: no spread keywords: `inter 10s` × 4 staggers at 0 / 2500 / 5000 / 7500 ms.
#[test]
fn k1_first_runs_stagger_by_mininter_times_position_over_count() {
    let t0 = Instant::now();
    let recs: Vec<Recorder> = (0..4).map(|_| Recorder::bind(t0)).collect();
    let cfg = be_cfg(&recs, "10s");
    let _p = spawn(&cfg);
    wait_for_first(&recs.iter().collect::<Vec<_>>(), Duration::from_secs(12));
    let got: Vec<u128> = recs.iter().filter_map(|r| r.first_ms()).collect();
    assert_eq!(got.len(), 4);
    // Measure stagger relative to `s0` (srvpos 0, immediate) so spawn latency under load does
    // not shift the whole schedule past the window.
    assert_in("s0", got[0], 0, 1500);
    assert_in("s1 - s0", got[1] - got[0], 2250, 2750);
    assert_in("s2 - s0", got[2] - got[0], 4750, 5250);
    assert_in("s3 - s0", got[3] - got[0], 7250, 7750);
    assert!(got.windows(2).all(|w| w[0] < w[1]), "order: {got:?}");
}

/// K2: `spread-checks 50` jitters the stagger base by ±50% (range from the own
/// interval); position 0 is always immediate.
#[test]
fn k2_spread_checks_jitters_first_runs() {
    let t0 = Instant::now();
    let recs: Vec<Recorder> = (0..4).map(|_| Recorder::bind(t0)).collect();
    let cfg = format!("global\n    nbthread 1\n    spread-checks 50\n    stats socket @SOCK@ level admin\ndefaults\n    mode tcp\n    timeout connect 2s\n    timeout client 2s\n    timeout server 2s\nbackend be\n{}\n",
        recs.iter().enumerate().map(|(i, r)| format!("    server s{i} 127.0.0.1:{} check inter 10s rise 1 fall 3", r.addr.port())).collect::<Vec<_>>().join("\n"));
    let _p = spawn(&cfg);
    wait_for_first(&recs.iter().collect::<Vec<_>>(), Duration::from_secs(16));
    let got: Vec<u128> = recs.iter().filter_map(|r| r.first_ms()).collect();
    assert_eq!(got.len(), 4);
    assert_in("s0", got[0], 0, 1500);
    // srvpos 1: base in [5000, 15000] × 1/4 -> [1250, 3750].
    assert_in("s1 - s0", got[1] - got[0], 1000, 4000);
    // srvpos 3: base × 3/4 -> [3750, 11250].
    assert_in("s3 - s0", got[3] - got[0], 3500, 11500);
}

/// K3: `max-spread-checks 1s` caps the stagger base: delays 0 / 250 / 500 / 750 ms.
#[test]
fn k3_max_spread_checks_caps_the_stagger() {
    let t0 = Instant::now();
    let recs: Vec<Recorder> = (0..4).map(|_| Recorder::bind(t0)).collect();
    let cfg = format!("global\n    nbthread 1\n    max-spread-checks 1s\n    stats socket @SOCK@ level admin\ndefaults\n    mode tcp\n    timeout connect 2s\n    timeout client 2s\n    timeout server 2s\nbackend be\n{}\n",
        recs.iter().enumerate().map(|(i, r)| format!("    server s{i} 127.0.0.1:{} check inter 10s rise 1 fall 3", r.addr.port())).collect::<Vec<_>>().join("\n"));
    let _p = spawn(&cfg);
    wait_for_first(&recs.iter().collect::<Vec<_>>(), Duration::from_secs(4));
    let got: Vec<u128> = recs.iter().filter_map(|r| r.first_ms()).collect();
    assert_eq!(got.len(), 4);
    assert_in("s0", got[0], 0, 1500);
    assert_in("s1 - s0", got[1] - got[0], 100, 400);
    assert_in("s2 - s0", got[2] - got[0], 350, 650);
    assert_in("s3 - s0", got[3] - got[0], 600, 900);
}

/// K4: mixed intervals: `mininter` is the smallest interval >= 1 s; a check's
/// own longer interval raises its own base. 2 s, 2 s, 10 s, 10 s -> 0 / 500 / 5000 / 7500 ms.
#[test]
fn k4_mixed_intervals_use_mininter_and_own_intervals() {
    let t0 = Instant::now();
    let recs: Vec<Recorder> = (0..4).map(|_| Recorder::bind(t0)).collect();
    let cfg = format!(
        "global\n    nbthread 1\n    stats socket @SOCK@ level admin\ndefaults\n    mode tcp\n    timeout connect 2s\n    timeout client 2s\n    timeout server 2s\nbackend be\n    server s0 127.0.0.1:{} check inter 2s rise 1 fall 3\n    server s1 127.0.0.1:{} check inter 2s rise 1 fall 3\n    server s2 127.0.0.1:{} check inter 10s rise 1 fall 3\n    server s3 127.0.0.1:{} check inter 10s rise 1 fall 3\n",
        recs[0].addr.port(), recs[1].addr.port(), recs[2].addr.port(), recs[3].addr.port()
    );
    let _p = spawn(&cfg);
    wait_for_first(&recs.iter().collect::<Vec<_>>(), Duration::from_secs(12));
    let got: Vec<u128> = recs.iter().filter_map(|r| r.first_ms()).collect();
    assert_eq!(got.len(), 4);
    assert_in("s0", got[0], 0, 1500);
    assert_in("s1 - s0", got[1] - got[0], 300, 700);
    assert_in("s2 - s0", got[2] - got[0], 4750, 5250);
    assert_in("s3 - s0", got[3] - got[0], 7250, 7750);
}

/// K5: every interval below the 1000 ms threshold: `mininter` is 0, so each
/// check staggers by its own interval: 800 ms × 4 -> 0 / 200 / 400 / 600 ms.
#[test]
fn k5_sub_threshold_intervals_stagger_by_own_interval() {
    let t0 = Instant::now();
    let recs: Vec<Recorder> = (0..4).map(|_| Recorder::bind(t0)).collect();
    let cfg = be_cfg(&recs, "800ms");
    let _p = spawn(&cfg);
    wait_for_first(&recs.iter().collect::<Vec<_>>(), Duration::from_secs(4));
    let got: Vec<u128> = recs.iter().filter_map(|r| r.first_ms()).collect();
    assert_eq!(got.len(), 4);
    assert_in("s0", got[0], 0, 1500);
    assert_in("s1 - s0", got[1] - got[0], 100, 350);
    assert_in("s2 - s0", got[2] - got[0], 300, 550);
    assert_in("s3 - s0", got[3] - got[0], 450, 900);
}

/// K6: per-run spread: `inter 1s` with `spread-checks 50` gives gaps in
/// [500, 1500] ms, and not every gap near 1000 ms.
#[test]
fn k6_reschedules_are_jittered() {
    let t0 = Instant::now();
    let rec = Recorder::bind(t0);
    let cfg = format!(
        "global\n    nbthread 1\n    spread-checks 50\n    stats socket @SOCK@ level admin\ndefaults\n    mode tcp\n    timeout connect 2s\n    timeout client 2s\n    timeout server 2s\nbackend be\n    server s0 127.0.0.1:{} check inter 1s rise 1 fall 3\n",
        rec.addr.port()
    );
    let _p = spawn(&cfg);
    let deadline = Instant::now() + Duration::from_secs(15);
    while rec.all_ms().len() < 7 && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(20));
    }
    let got = rec.all_ms();
    assert!(got.len() >= 7, "only {got:?} in 15 s");
    let gaps: Vec<u128> = got.windows(2).map(|w| w[1] - w[0]).collect();
    for (i, g) in gaps.iter().enumerate() {
        assert!((450..=1700).contains(g), "gap {i}: {g} ms, all: {got:?}");
    }
    assert!(
        gaps.iter().any(|g| *g < 900 || *g > 1100),
        "all gaps near 1000 ms (no jitter?): {gaps:?}"
    );
}

/// K7: health and agent checks share one `srvpos` sequence: a health check
/// first, then an agent check, both `inter 10s`, gives first runs at 0 and
/// 5000 ms.
#[test]
fn k7_health_and_agent_checks_share_the_stagger_sequence() {
    let t0 = Instant::now();
    let health = Recorder::bind(t0);
    let agent = Recorder::bind(t0);
    let cfg = format!(
        "global\n    nbthread 1\n    stats socket @SOCK@ level admin\ndefaults\n    mode tcp\n    timeout connect 2s\n    timeout client 2s\n    timeout server 2s\nbackend be\n    server s0 127.0.0.1:{} check inter 10s rise 1 fall 3\n    server s1 127.0.0.1:{} agent-check agent-addr 127.0.0.1 agent-port {} agent-inter 10s\n",
        health.addr.port(), health.addr.port(), agent.addr.port()
    );
    let _p = spawn(&cfg);
    wait_for_first(&[&health, &agent], Duration::from_secs(12));
    let h = health.first_ms().unwrap();
    let a = agent.first_ms().unwrap();
    assert_in("health", h, 0, 1500);
    assert_in("agent - health", a - h, 4750, 5250);
}
