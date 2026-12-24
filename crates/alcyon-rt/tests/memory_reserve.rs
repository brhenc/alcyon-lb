// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
// Own binary (T704): lowers the test process's RLIMIT_DATA and installs the binary's allocator

//! While memory is short on a worker (VV-37), a connection that turns out to be HTTP/2 is
//! closed before its mux costs any; once there is room the reserve is taken again and the next
//! one is served.

mod common;

use alcyon_alloc::reserve;
use alcyon_rt::engine::Engine;
use rustix::process::{getrlimit, setrlimit, Resource, Rlimit};
use std::io::{ErrorKind, Read, Write};
use std::net::TcpStream;
use std::time::{Duration, Instant};

#[global_allocator]
static ALLOCATOR: alcyon_alloc::AlcyonAllocator = alcyon_alloc::AlcyonAllocator;

/// The reserve's blocks, and their size.
const BLOCKS: usize = 64;
const BLOCK: usize = 16 * 1024;
const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00\x00\x04\x00\x00\x00\x00\x00";

/// Runs the engine until `sock` has something to read; how much, 0 when it was closed.
fn answer(engine: &mut Engine, sock: &mut TcpStream) -> usize {
    let (start, mut buf) = (Instant::now(), [0u8; 1024]);
    while start.elapsed() < Duration::from_secs(5) {
        let _ = engine.run_once();
        match sock.read(&mut buf) {
            Ok(n) => return n,
            Err(e) if e.kind() == ErrorKind::WouldBlock => {}
            Err(_) => return 0,
        }
    }
    panic!("no answer");
}

#[test]
fn an_h2_connection_is_closed_while_memory_is_short() {
    let addr = common::reserve_addr();
    let cfg = format!("defaults\n  mode http\n  timeout client 9s\nfrontend f\n  bind {addr}\n  http-request return status 200\n");
    let mut engine = Engine::new(&alcyon_config::parse_str(&cfg).expect("parse"), 64).expect("engine");
    let connect = || {
        let s = TcpStream::connect(addr).expect("connect");
        s.set_nonblocking(true).expect("nonblocking");
        s
    };
    // Accepted, and its first bytes read, before memory is short.
    let mut early = connect();
    early.write_all(&PREFACE[..10]).expect("send");
    for _ in 0..20 {
        let _ = engine.run_once();
    }
    assert!(reserve::arm(BLOCKS));

    // Nothing more from the system (a limit of 0 is none to Linux), and what the reserve gives back is taken but for a few blocks.
    let saved = getrlimit(Resource::Data);
    let mut hold: Vec<Vec<u8>> = Vec::with_capacity(1 << 14);
    setrlimit(Resource::Data, Rlimit { current: Some(4096), maximum: saved.maximum }).expect("setrlimit");
    while hold.len() < hold.capacity() {
        let mut v = Vec::new();
        if v.try_reserve_exact(BLOCK).is_err() {
            break;
        }
        hold.push(v);
    }
    hold.truncate(hold.len().saturating_sub(BLOCKS / 4));
    let (low, back) = (reserve::is_low(), reserve::recover());
    early.write_all(&PREFACE[10..]).expect("send");
    let short = answer(&mut engine, &mut early);
    let still = reserve::is_low();
    drop(hold);
    setrlimit(Resource::Data, saved).expect("restore");

    assert!(low && !back && still, "low {low}, taken again {back}, still low {still}");
    assert_eq!(short, 0, "closed without an answer");
    assert!(answer(&mut engine, &mut { let mut s = connect(); s.write_all(PREFACE).expect("send"); s }) > 0, "served once there is room");
    assert!(!reserve::is_low());
}
