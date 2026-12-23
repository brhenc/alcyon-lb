// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
// Own binary (T260): counts the test process's allocations (#[global_allocator]) and RSS

//! What a backend costs in memory at startup (T175).
//!
//! Milestone M1: "RSS at startup, 10 / 1k / 10k backends <= 1.5x `HAProxy`". `HAProxy`
//! 3.5-dev8 (`nbthread 1`, `global maxconn 1000`, N backends of one server each,
//! `tools/measure/startup_rss.py`): 21.6 MB at 10 backends, 106.5 MB at 10,000, so about
//! 8.7 KB per backend; 1.5x that is 13 KB. Alcyon took 257.6 MB at 10,000, about 25 KB per
//! backend, of which the heap held 24 KB.

use std::fmt::Write as _;

use alcyon_alloc::CountingAllocator;
use alcyon_rt::engine::Engine;

#[global_allocator]
static ALLOC: CountingAllocator = CountingAllocator::new();

static TEST_MUTEX: std::sync::Mutex<()> = std::sync::Mutex::new(());

const BACKENDS: usize = 10_000;

fn config_text(backends: usize) -> String {
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .expect("bind free port")
        .local_addr()
        .expect("local addr")
        .port();
    let mut cfg = format!(
        "global\n    maxconn 1000\ndefaults\n    mode http\n    timeout connect 5s\n    timeout client 5s\n    timeout server 5s\n\
         frontend fe\n    bind 127.0.0.1:{port}\n    default_backend b0\n",
    );
    for i in 0..backends {
        let _ = write!(cfg, "backend b{i}\n    server s{i} 127.0.0.1:{}\n", 20_000 + i % 1_000);
    }
    cfg
}

fn live() -> usize {
    alcyon_alloc::alloc_counters().bytes_live()
}

/// The heap a backend holds once the configuration is parsed and one worker's engine is
/// built, everything a running process keeps. 1.5x `HAProxy`'s 8.7 KB per backend of RSS
/// leaves 13 KB; the heap gets 10 KB of it, the rest is for allocator overhead and
/// fragmentation. Measured: 25,607 bytes before T175 (21,699 of them the proxies, the
/// predefined ACLs compiled into each), 6,446 after (config 3,891, proxies 2,539).
#[test]
fn a_backend_holds_at_most_10_kb_at_startup() {
    let _lock = TEST_MUTEX.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let text = config_text(BACKENDS);
    let base = live();
    let config = alcyon_config::parse_str(&text).expect("parse");
    let parsed = live();
    let shared = Engine::build_shared_state(&config).expect("build_shared_state");
    let built = live();
    let engine = Engine::new_worker(&config, 64, 0, shared).expect("worker");
    let worker = live();
    let per = |a: usize, b: usize| b.saturating_sub(a) / BACKENDS;
    println!(
        "[MEASUREMENT] {BACKENDS} backends, bytes per backend: config {}, proxies {}, worker {}, total {}",
        per(base, parsed),
        per(parsed, built),
        per(built, worker),
        per(base, worker)
    );
    let total = per(base, worker);
    assert!(
        total <= 10 * 1024,
        "a backend holds {total} bytes of heap at startup (bound 10 KB, from 1.5x HAProxy's 8.7 KB of RSS)"
    );
    drop(engine);
    drop(config);
}

fn peak_rss_kb() -> usize {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            s.lines()
                .find(|l| l.starts_with("VmHWM:"))
                .and_then(|l| l.split_whitespace().nth(1))
                .and_then(|v| v.parse().ok())
        })
        .unwrap_or(0)
}

/// T637 S6b: 10,000 sequential `add backend` calls on top of 10,000 configured backends
/// stay fast and memory-bounded (sharded `Table::by_name`).
#[test]
fn ten_thousand_sequential_add_backend_on_ten_thousand() {
    let _lock = TEST_MUTEX.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    use std::io::{Read, Write};
    use std::os::unix::net::UnixStream;
    use std::time::{Duration, Instant};

    let mut cfg = config_text(BACKENDS);
    cfg.push_str("defaults dflt\n    mode http\n    timeout connect 5s\n    timeout client 5s\n    timeout server 5s\n");
    let config = alcyon_config::parse_str(&cfg).expect("parse");
    let dir = std::env::temp_dir().join(format!("be-mem-add10k-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let sock = dir.join("cli.sock");
    let mut engine = Engine::new(&config, 64).expect("worker");
    engine.bind_cli_socket(&sock).expect("bind cli socket");

    let send_cli = |engine: &mut Engine, cmd: &str| -> String {
        let mut s = UnixStream::connect(&sock).expect("cli connect");
        s.set_nonblocking(true).unwrap();
        s.write_all(format!("{cmd}\n").as_bytes()).unwrap();
        let mut out = Vec::new();
        let mut buf = [0u8; 256];
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            let _ = engine.run_once();
            let mut eof = false;
            loop {
                match s.read(&mut buf) {
                    Ok(0) => {
                        eof = true;
                        break;
                    }
                    Ok(n) => out.extend_from_slice(&buf[..n]),
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                    Err(_) => {
                        eof = true;
                        break;
                    }
                }
            }
            if eof {
                break;
            }
        }
        String::from_utf8_lossy(&out).into_owned()
    };

    let rss_before_kb = peak_rss_kb();
    let live_before = live();
    let t0 = Instant::now();
    for i in 0..BACKENDS {
        let r = send_cli(&mut engine, &format!("add backend dyn_{i} from dflt"));
        assert_eq!(r, "New backend registered.\n\n", "add dyn_{i} failed: {r:?}");
    }
    let elapsed = t0.elapsed();
    let live_after = live();
    let rss_after_kb = peak_rss_kb();

    println!(
        "[MEASUREMENT T637 S6b] 10,000 sequential add backend on top of 10,000: {:.3}s, heap delta {} bytes/backend, peak RSS before {} KB -> after {} KB ({:.2} MB)",
        elapsed.as_secs_f64(),
        live_after.saturating_sub(live_before) / BACKENDS,
        rss_before_kb,
        rss_after_kb,
        rss_after_kb as f64 / 1024.0
    );
    assert_eq!(engine.proxies.len(), 1 + BACKENDS + BACKENDS, "expected 20,001 proxies");
    assert!(elapsed < Duration::from_secs(15), "10,000 sequential add backend took too long: {elapsed:?}");

    drop(engine);
    drop(config);
    let _ = std::fs::remove_dir_all(&dir);
}
