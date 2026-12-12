// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
// Own binary (T260): installs a counting #[global_allocator] and asserts on this thread's allocations

//! Allocation oracle for HTX request parsing (nudge-agy-htx.md Stage 0).

use alcyon_alloc::CountingAllocator;
use alcyon_proto::h1::H1Parser;
use alcyon_proto::htx::HtxSlice;

#[global_allocator]
static ALLOC: CountingAllocator = CountingAllocator::new();

#[test]
fn parsing_a_request_into_htx_allocates_nothing() {
    let mut parser = H1Parser::new(false);
    let req = b"GET /index.html?query=test HTTP/1.1\r\nHost: example.com\r\nUser-Agent: curl/8.0\r\nAccept: */*\r\nContent-Length: 11\r\n\r\nhello world";

    let mut buf = [0u8; 8192];
    let mut htx = HtxSlice::new(&mut buf);

    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let st = stop.clone();
    let noise = std::thread::spawn(move || { while !st.load(std::sync::atomic::Ordering::Relaxed) { drop(std::hint::black_box(vec![1u8; 10])); } });
    let before = alcyon_alloc::thread_alloc_counters();
    let consumed = parser.parse(req, &mut htx).expect("parse request");
    let after = alcyon_alloc::thread_alloc_counters();
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    noise.join().unwrap();

    let diff = before.diff(&after);
    assert_eq!(consumed, req.len());
    assert_eq!(
        diff.alloc_count, 0,
        "parsing a request into HTX must not allocate on the heap, got: {diff:?}"
    );
    assert_eq!(
        diff.bytes_allocated, 0,
        "parsing a request into HTX must not allocate bytes, got: {diff:?}"
    );
}
