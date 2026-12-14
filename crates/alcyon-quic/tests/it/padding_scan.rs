// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! PADDING runs (T674): the zero-run scan must report the same `len` and leave the iterator
//! at the same position as a bytewise count, for every run length and start offset.

use alcyon_quic::fused::frame::{Frame, FrameIter};

fn check(prefix: usize, run: usize, tail: Option<u8>) {
    // `prefix` PING frames, then `run` zero bytes (the first is the frame type), then the tail.
    let mut buf = vec![0x01u8; prefix];
    buf.extend(std::iter::repeat(0u8).take(run));
    if let Some(t) = tail {
        buf.push(t);
    }
    let mut it = FrameIter::new(&buf);
    for _ in 0..prefix {
        assert!(matches!(it.next(), Some(Ok(Frame::Ping))));
    }
    match it.next() {
        Some(Ok(Frame::Padding { len })) => assert_eq!(len, run, "prefix {prefix} run {run}"),
        other => panic!("prefix {prefix} run {run}: {other:?}"),
    }
    assert_eq!(it.remaining().len(), usize::from(tail.is_some()), "prefix {prefix} run {run}");
    match tail {
        Some(_) => assert!(matches!(it.next(), Some(Ok(Frame::Ping)))),
        None => assert!(it.next().is_none()),
    }
    assert!(it.next().is_none());
}

#[test]
fn padding_runs_of_every_length_at_every_offset() {
    for prefix in 0..=16 {
        for run in 1..=70 {
            check(prefix, run, None);
            check(prefix, run, Some(0x01));
        }
    }
}

#[test]
fn long_padding_run() {
    for run in [499, 500, 501, 1200, 1252] {
        check(3, run, None);
        check(3, run, Some(0x01));
    }
}
