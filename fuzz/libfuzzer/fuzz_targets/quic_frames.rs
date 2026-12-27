// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

#![no_main]
//! Fuzz QUIC v1 frame decoding and feed decoded frames into `StreamTable` and `AckTracker`.

use std::time::{Duration, Instant};

use alcyon_quic::fused::frame::{Frame, FrameIter};
use alcyon_quic::fused::params::TransportParams;
use alcyon_quic::fused::recovery::AckTracker;
use alcyon_quic::fused::streams::StreamTable;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if data.is_empty() {
        return;
    }

    let local = TransportParams::default();
    let mut table = StreamTable::new(&local);
    table.apply_peer_params(&local);
    let mut acks = AckTracker::default();
    let now = Instant::now();

    let mut pn = 0u64;
    for item in FrameIter::new(data).take(256) {
        let Ok(frame) = item else {
            break;
        };
        pn += 1;

        match frame {
            Frame::Stream(sf) => {
                let _ = table.on_stream(sf);
            }
            Frame::ResetStream {
                stream_id,
                error_code,
                final_size,
            } => {
                let _ = table.on_reset_stream(stream_id, error_code, final_size);
            }
            Frame::StopSending {
                stream_id,
                error_code,
            } => {
                let _ = table.on_stop_sending(stream_id, error_code);
            }
            Frame::MaxData(v) => {
                let _ = table.on_max_data(v);
            }
            Frame::MaxStreamData {
                stream_id,
                max_data,
            } => {
                let _ = table.on_max_stream_data(stream_id, max_data);
            }
            Frame::MaxStreams { bidi, max_streams } => {
                table.on_max_streams(bidi, max_streams);
            }
            Frame::Ack(_) => {
                let _ = acks.record(pn, now);
                acks.on_ack_eliciting(false, now, 2, Duration::from_millis(25));
            }
            _ => {}
        }
    }

    let mut out = [0u8; 1200];
    let _ = table.encode_frames_tracked(&mut out);
    let _ = acks.encode(now, 3, true, &mut out);
});
