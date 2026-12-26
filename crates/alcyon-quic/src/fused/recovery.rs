// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! RFC 9002 loss detection, PTO timers, RTT estimation, zero-alloc ACK tracking,
//! and Cubic congestion control for [`crate::fused::FusedEndpoint`] (Q-4).

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use crate::fused::frame::{encode_ack, AckFrame};

/// RFC 9002 §6.1.2 timer granularity (`kGranularity = 1ms`).
pub const TIMER_GRANULARITY: Duration = Duration::from_millis(1);

/// Default RFC 9002 §6.1.1 packet reordering threshold (`kPacketThreshold = 3`).
pub const DEFAULT_PACKET_THRESHOLD: u64 = 3;

/// RFC 9002 §6.1.2 time threshold numerator/denominator (`9/8`).
const TIME_THRESHOLD_NUM: u32 = 9;
const TIME_THRESHOLD_DEN: u32 = 8;

/// Maximum PTO backoff exponent before relying on idle timeout.
const MAX_PTO_EXPONENT: u32 = 8;

/// Maximum number of distinct `STREAM` frames tracked inline per 1-RTT packet.
pub const MAX_STREAM_FRAMES_PER_PKT: usize = 4;

/// Maximum number of ACK ranges tracked inline in [`AckTracker`].
const MAX_ACK_RANGES: usize = 32;

/// Floor for the maximum number of tracked packets retained in a [`SentSpace`] queue.
///
/// The actual per-connection cap is `max(2048, 2 * send_window / 1200)`, computed once
/// at connection setup by [`sent_space_cap`] so high-BDP configurations do not trigger
/// spurious eviction losses while still preventing unbounded growth without ACKs.
pub const MAX_SENT_SPACE_ENTRIES: usize = 2048;

/// Computes the per-connection [`SentSpace`] entry cap from `QuicConfig::send_window`.
#[must_use]
pub fn sent_space_cap(send_window: u64) -> usize {
    let from_window = usize::try_from(send_window.saturating_mul(2) / 1200).unwrap_or(usize::MAX);
    from_window.max(MAX_SENT_SPACE_ENTRIES)
}

/// Bitflags for control frames carried in a sent packet, used for retransmission on loss.
pub const CTRL_HANDSHAKE_DONE: u16 = 1 << 0;
pub const CTRL_MAX_DATA: u16 = 1 << 1;
pub const CTRL_MAX_STREAMS_BIDI: u16 = 1 << 2;
pub const CTRL_MAX_STREAMS_UNI: u16 = 1 << 3;
pub const CTRL_ACK_FREQUENCY: u16 = 1 << 4;
pub const CTRL_PING: u16 = 1 << 5;
/// `NEW_TOKEN` (`early.rs`).
pub const CTRL_NEW_TOKEN: u16 = 1 << 6;
/// `NEW_CONNECTION_ID` or `RETIRE_CONNECTION_ID` frames: `PathState` knows which (T687).
pub const CTRL_PATH: u16 = 1 << 8;

/// Inline record of one `STREAM` frame transmitted in a 1-RTT packet.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SentStreamFrame {
    pub stream_id: u64,
    pub offset: u64,
    pub len: u32,
    pub fin: bool,
}

/// Metadata for one transmitted packet in a packet number space.
#[derive(Debug, Clone, Copy)]
pub struct SentPacket {
    pub pn: u64,
    pub time_sent: Instant,
    pub size: u16,
    pub ack_eliciting: bool,
    pub in_flight: bool,
    pub acked: bool,
    pub declared_lost: bool,
    /// `(offset, len)` of a `CRYPTO` frame carried in this packet, if any.
    pub crypto_range: Option<(u32, u32)>,
    /// Inline `STREAM` frames carried in this 1-RTT packet.
    pub stream_frames: [SentStreamFrame; MAX_STREAM_FRAMES_PER_PKT],
    pub stream_frame_count: u8,
    /// Bitmask of `CTRL_*` flags carried in this packet.
    pub ctrl_flags: u16,
    /// `MAX_STREAM_DATA` stream ID if carried in this packet.
    pub max_stream_data_id: Option<u64>,
    /// `RESET_STREAM` `(stream_id, error_code, final_size)` if carried.
    pub reset_stream: Option<(u64, u64, u64)>,
    /// `STOP_SENDING` `(stream_id, error_code)` if carried.
    pub stop_sending: Option<(u64, u64)>,
}

impl SentPacket {
    #[must_use]
    pub fn new(pn: u64, time_sent: Instant, size: u16, ack_eliciting: bool, in_flight: bool) -> Self {
        Self {
            pn,
            time_sent,
            size,
            ack_eliciting,
            in_flight,
            acked: false,
            declared_lost: false,
            crypto_range: None,
            stream_frames: [SentStreamFrame::default(); MAX_STREAM_FRAMES_PER_PKT],
            stream_frame_count: 0,
            ctrl_flags: 0,
            max_stream_data_id: None,
            reset_stream: None,
            stop_sending: None,
        }
    }

    #[inline]
    pub fn stream_slice(&self) -> &[SentStreamFrame] {
        &self.stream_frames[..usize::from(self.stream_frame_count)]
    }
}

/// Zero-allocation received packet number tracker for generating `ACK` frames.
///
/// Uses a fixed inline array of 32 sorted, non-overlapping inclusive `(start, end)`
/// ranges with an O(1) fast path for in-order packet numbers.
pub struct AckTracker {
    ranges: [(u64, u64); MAX_ACK_RANGES],
    len: usize,
    pub largest: Option<u64>,
    largest_rx_time: Option<Instant>,
    pub ack_needed: bool,
    ack_eliciting_since_ack: u32,
    last_reordered: bool,
    pub ack_deadline: Option<Instant>,
}

impl Default for AckTracker {
    fn default() -> Self {
        Self {
            ranges: [(0, 0); MAX_ACK_RANGES],
            len: 0,
            largest: None,
            largest_rx_time: None,
            ack_needed: false,
            ack_eliciting_since_ack: 0,
            last_reordered: false,
            ack_deadline: None,
        }
    }
}

impl AckTracker {
    /// Records `pn` received at `now`. Returns `true` if `pn` is new, `false` if duplicate.
    pub fn record(&mut self, pn: u64, now: Instant) -> bool {
        // O(1) in-order fast path (99%+ of 1-RTT packets).
        if self.len > 0 {
            let last = &mut self.ranges[self.len - 1];
            if pn == last.1.saturating_add(1) {
                last.1 = pn;
                self.largest = Some(pn);
                self.largest_rx_time = Some(now);
                self.last_reordered = false;
                return true;
            }
            if pn > last.1 {
                if self.len == MAX_ACK_RANGES {
                    // Drop the oldest range to keep the highest 32 ranges.
                    self.ranges.copy_within(1..MAX_ACK_RANGES, 0);
                    self.len -= 1;
                }
                self.ranges[self.len] = (pn, pn);
                self.len += 1;
                self.largest = Some(pn);
                self.largest_rx_time = Some(now);
                self.last_reordered = true;
                return true;
            }
        } else {
            self.ranges[0] = (pn, pn);
            self.len = 1;
            self.largest = Some(pn);
            self.largest_rx_time = Some(now);
            self.last_reordered = false;
            return true;
        }

        // Slow path: out-of-order or duplicate packet (pn <= self.ranges[self.len - 1].1).
        let mut i = 0;
        loop {
            debug_assert!(i < self.len);
            let (s, e) = self.ranges[i];
            if pn >= s && pn <= e {
                return false;
            }
            if pn < s {
                let merge_prev = i > 0 && self.ranges[i - 1].1.saturating_add(1) == pn;
                let merge_next = pn.saturating_add(1) == s;
                if merge_prev && merge_next {
                    self.ranges[i - 1].1 = e;
                    self.ranges.copy_within(i + 1..self.len, i);
                    self.len -= 1;
                } else if merge_prev {
                    self.ranges[i - 1].1 = pn;
                } else if merge_next {
                    self.ranges[i].0 = pn;
                } else if self.len < MAX_ACK_RANGES {
                    self.ranges.copy_within(i..self.len, i + 1);
                    self.ranges[i] = (pn, pn);
                    self.len += 1;
                } else if i > 0 {
                    // Evict oldest (index 0) and insert at i - 1.
                    self.ranges.copy_within(1..i, 0);
                    self.ranges[i - 1] = (pn, pn);
                }
                self.last_reordered = true;
                return true;
            }
            i += 1;
        }
    }

    /// Takes back `pn`: its data was dropped, so the peer must send it again.
    pub fn forget(&mut self, pn: u64) {
        let Some(i) = self.ranges[..self.len].iter().position(|&(s, e)| s <= pn && pn <= e) else {
            return;
        };
        let (s, e) = self.ranges[i];
        if s == e {
            self.ranges.copy_within(i + 1..self.len, i);
            self.len -= 1;
        } else if pn == s {
            self.ranges[i].0 = pn + 1;
        } else if pn == e {
            self.ranges[i].1 = pn - 1;
        } else if self.len < MAX_ACK_RANGES {
            self.ranges.copy_within(i + 1..self.len, i + 2);
            self.ranges[i] = (s, pn - 1);
            self.ranges[i + 1] = (pn + 1, e);
            self.len += 1;
        } else {
            // No range to spare: the packets below are sent again too.
            self.ranges[i].0 = pn + 1;
        }
    }

    /// Marks an ack-eliciting packet received and updates `ack_needed` / `ack_deadline`.
    pub fn on_ack_eliciting(
        &mut self,
        immediate: bool,
        now: Instant,
        threshold: u32,
        max_ack_delay: Duration,
    ) {
        let reordered = std::mem::take(&mut self.last_reordered);
        self.ack_eliciting_since_ack = self.ack_eliciting_since_ack.saturating_add(1);
        if immediate || reordered || self.ack_eliciting_since_ack >= threshold.max(1) {
            self.ack_needed = true;
            self.ack_deadline = None;
        } else if self.ack_deadline.is_none() {
            self.ack_deadline = Some(now + max_ack_delay);
        }
    }

    /// Called when `now >= ack_deadline`.
    pub fn on_timeout(&mut self, now: Instant) {
        if self.ack_deadline.is_some_and(|d| now >= d) {
            self.ack_deadline = None;
            if self.len > 0 {
                self.ack_needed = true;
            }
        }
    }

    /// Whether an ACK frame should be piggybacked on an outgoing 1-RTT packet.
    #[must_use]
    pub const fn has_pending_ack(&self) -> bool {
        self.ack_needed || self.ack_eliciting_since_ack > 0
    }

    /// Clears pending ACK state after an ACK frame has been emitted.
    pub fn on_ack_sent(&mut self) {
        self.ack_needed = false;
        self.ack_eliciting_since_ack = 0;
        self.ack_deadline = None;
    }

    /// Clears all recorded ranges (used in unit tests).
    #[cfg(test)]
    pub fn clear(&mut self) {
        self.len = 0;
        self.largest = None;
        self.largest_rx_time = None;
        self.ack_needed = false;
        self.ack_eliciting_since_ack = 0;
        self.ack_deadline = None;
    }

    #[cfg(test)]
    #[must_use]
    pub const fn range_count(&self) -> usize {
        self.len
    }

    /// Encodes an `ACK` frame into `out` without heap allocation, returning bytes written.
    pub fn encode(&self, now: Instant, ack_delay_exp: u8, is_app: bool, out: &mut [u8]) -> Option<usize> {
        if self.len == 0 {
            return None;
        }
        let (hi_start, hi_end) = self.ranges[self.len - 1];
        let first_range = hi_end - hi_start;
        let ack_delay = if is_app {
            let us = self
                .largest_rx_time
                .map_or(0u64, |t| u64::try_from(now.saturating_duration_since(t).as_micros()).unwrap_or(u64::MAX));
            us >> ack_delay_exp.min(20)
        } else {
            0
        };
        let mut additional = [(0u64, 0u64); MAX_ACK_RANGES];
        let mut add_len = 0usize;
        let mut prev_start = hi_start;
        for i in (0..self.len - 1).rev() {
            let (s, e) = self.ranges[i];
            let gap = prev_start.checked_sub(e)?.checked_sub(2)?;
            let range_len = e - s;
            additional[add_len] = (gap, range_len);
            add_len += 1;
            prev_start = s;
        }
        encode_ack(hi_end, ack_delay, first_range, &additional[..add_len], None, out).ok()
    }
}

/// Per-space sent-packet deque indexed densely from `base_pn`.
#[derive(Default)]
pub struct SentSpace {
    queue: VecDeque<SentPacket>,
    base_pn: u64,
    pub largest_acked: Option<u64>,
    pub loss_time: Option<Instant>,
    pub time_of_last_ack_eliciting: Option<Instant>,
    pub in_flight_ack_eliciting: u32,
    pub discarded: bool,
}

impl SentSpace {
    pub fn on_sent(&mut self, pkt: SentPacket) {
        if self.queue.is_empty() {
            self.base_pn = pkt.pn;
        } else {
            debug_assert_eq!(pkt.pn, self.base_pn + self.queue.len() as u64);
        }
        if pkt.ack_eliciting && pkt.in_flight {
            self.in_flight_ack_eliciting = self.in_flight_ack_eliciting.saturating_add(1);
            self.time_of_last_ack_eliciting = Some(pkt.time_sent);
        }
        self.queue.push_back(pkt);
    }

    pub fn discard(&mut self, cc: &mut CongestionController) {
        for pkt in self.queue.drain(..) {
            if pkt.in_flight && !pkt.acked && !pkt.declared_lost {
                cc.remove_in_flight(u64::from(pkt.size));
            }
        }
        self.in_flight_ack_eliciting = 0;
        self.loss_time = None;
        self.time_of_last_ack_eliciting = None;
        self.discarded = true;
    }

    #[inline]
    pub fn evict_oldest_if_full(
        &mut self,
        max_entries: usize,
        cc: &mut CongestionController,
    ) -> Option<SentPacket> {
        self.trim_front();
        if self.queue.len() < max_entries {
            return None;
        }
        self.evict_oldest(cc)
    }

    /// Out of line: this is per packet sent, and the table is hardly ever full.
    #[cold]
    fn evict_oldest(&mut self, cc: &mut CongestionController) -> Option<SentPacket> {
        let mut evicted = self.queue.pop_front()?;
        self.base_pn = self.base_pn.saturating_add(1);
        self.trim_front();
        debug_assert!(!evicted.acked && !evicted.declared_lost);
        evicted.declared_lost = true;
        if evicted.in_flight {
            if evicted.ack_eliciting {
                self.in_flight_ack_eliciting = self.in_flight_ack_eliciting.saturating_sub(1);
            }
            cc.remove_in_flight(u64::from(evicted.size));
        }
        // One of a path the connection has left is not in flight, and yet may carry data (T687).
        (evicted.in_flight || evicted.ack_eliciting).then_some(evicted)
    }

    fn trim_front(&mut self) {
        while let Some(front) = self.queue.front() {
            if front.acked || front.declared_lost {
                self.queue.pop_front();
                self.base_pn = self.base_pn.saturating_add(1);
            } else {
                break;
            }
        }
    }

    #[must_use]
    pub fn has_unacked_in_flight(&self) -> bool {
        !self.discarded && self.in_flight_ack_eliciting > 0
    }
}

/// RFC 9002 §5 RTT estimator.
pub struct RttEstimator {
    pub smoothed_rtt: Duration,
    pub rttvar: Duration,
    pub min_rtt: Duration,
    pub latest_rtt: Duration,
    first_sample: bool,
}

impl RttEstimator {
    #[must_use]
    pub fn new(initial_rtt: Duration) -> Self {
        Self {
            smoothed_rtt: initial_rtt,
            rttvar: initial_rtt / 2,
            min_rtt: initial_rtt,
            latest_rtt: initial_rtt,
            first_sample: true,
        }
    }

    pub fn update(
        &mut self,
        latest_rtt: Duration,
        ack_delay: Duration,
        max_ack_delay: Duration,
        handshake_confirmed: bool,
    ) {
        self.latest_rtt = latest_rtt;
        if self.first_sample {
            self.first_sample = false;
            self.min_rtt = latest_rtt;
            self.smoothed_rtt = latest_rtt;
            self.rttvar = latest_rtt / 2;
            return;
        }
        if latest_rtt < self.min_rtt {
            self.min_rtt = latest_rtt;
        }
        let capped_delay = if handshake_confirmed {
            ack_delay.min(max_ack_delay)
        } else {
            ack_delay
        };
        let adjusted = if latest_rtt >= self.min_rtt + capped_delay {
            latest_rtt - capped_delay
        } else {
            latest_rtt
        };
        let diff = self.smoothed_rtt.abs_diff(adjusted);
        self.rttvar = (self.rttvar * 3 + diff) / 4;
        self.smoothed_rtt = (self.smoothed_rtt * 7 + adjusted) / 8;
    }

    #[must_use]
    pub fn loss_delay(&self) -> Duration {
        let rtt = self.latest_rtt.max(self.smoothed_rtt);
        ((rtt * TIME_THRESHOLD_NUM) / TIME_THRESHOLD_DEN).max(TIMER_GRANULARITY)
    }

    #[must_use]
    pub fn pto_base(&self, max_ack_delay: Duration, include_max_ack_delay: bool) -> Duration {
        let base = self.smoothed_rtt + (self.rttvar * 4).max(TIMER_GRANULARITY);
        if include_max_ack_delay {
            base + max_ack_delay
        } else {
            base
        }
    }
}

/// RFC 9002 §7 + RFC 9438 Cubic congestion controller.
pub struct CongestionController {
    max_datagram_size: u64,
    pub cwnd: u64,
    pub ssthresh: u64,
    pub bytes_in_flight: u64,
    recovery_start: Option<Instant>,
    // Cubic parameters (RFC 9438).
    w_max: f64,
    k: f64,
    epoch_start: Option<Instant>,
    w_est: f64,
}

impl CongestionController {
    const BETA: f64 = 0.7;
    const C: f64 = 0.4;

    #[must_use]
    pub fn new(max_datagram_size: usize) -> Self {
        let mss = (max_datagram_size as u64).max(1200);
        let initial = (10 * mss).min((2 * mss).max(14_720));
        Self {
            max_datagram_size: mss,
            cwnd: initial,
            ssthresh: u64::MAX,
            bytes_in_flight: 0,
            recovery_start: None,
            w_max: initial as f64,
            k: 0.0,
            epoch_start: None,
            w_est: initial as f64,
        }
    }

    #[inline]
    pub fn set_max_datagram_size(&mut self, mtu: usize) {
        self.max_datagram_size = (mtu as u64).max(1200);
    }

    #[inline]
    #[must_use]
    pub const fn min_window(&self) -> u64 {
        2 * self.max_datagram_size
    }

    #[inline]
    #[must_use]
    pub fn available_window(&self) -> usize {
        usize::try_from(self.cwnd.saturating_sub(self.bytes_in_flight)).unwrap_or(usize::MAX)
    }

    #[inline]
    pub fn on_packet_sent(&mut self, bytes: u64) {
        self.bytes_in_flight = self.bytes_in_flight.saturating_add(bytes);
    }

    #[inline]
    pub fn remove_in_flight(&mut self, bytes: u64) {
        self.bytes_in_flight = self.bytes_in_flight.saturating_sub(bytes);
    }

    pub fn on_packet_acked(&mut self, bytes: u64, sent_time: Instant, now: Instant, rtt: Duration) {
        self.bytes_in_flight = self.bytes_in_flight.saturating_sub(bytes);
        if self.recovery_start.is_some_and(|rs| sent_time <= rs) {
            return;
        }
        if self.cwnd < self.ssthresh {
            // Slow start.
            self.cwnd = self.cwnd.saturating_add(bytes);
            return;
        }
        // Congestion avoidance (Cubic, RFC 9438 §4.2).
        let epoch = *self.epoch_start.get_or_insert_with(|| {
            if (self.cwnd as f64) < self.w_max {
                let diff = (self.w_max - self.cwnd as f64) / (self.max_datagram_size as f64);
                self.k = (diff / Self::C).cbrt();
            } else {
                self.k = 0.0;
                self.w_max = self.cwnd as f64;
            }
            self.w_est = self.cwnd as f64;
            now
        });
        let t = now.saturating_duration_since(epoch).as_secs_f64() + rtt.as_secs_f64();
        let dt = t - self.k;
        let w_cubic = Self::C * dt * dt * dt * (self.max_datagram_size as f64) + self.w_max;
        let alpha = 3.0 * (1.0 - Self::BETA) / (1.0 + Self::BETA);
        self.w_est += alpha * (bytes as f64) * (self.max_datagram_size as f64) / (self.cwnd.max(1) as f64);
        let target = w_cubic.max(self.w_est);
        if target > self.cwnd as f64 {
            let inc = ((target - self.cwnd as f64) / (self.cwnd.max(1) as f64) * (bytes as f64))
                .max(1.0) as u64;
            self.cwnd = self.cwnd.saturating_add(inc);
        }
    }

    pub fn on_congestion_event(&mut self, sent_time: Instant, now: Instant) {
        if self.recovery_start.is_some_and(|rs| sent_time <= rs) {
            return;
        }
        self.recovery_start = Some(now);
        self.epoch_start = None;
        self.w_max = self.cwnd as f64;
        self.ssthresh = ((self.cwnd as f64) * Self::BETA) as u64;
        self.ssthresh = self.ssthresh.max(self.min_window());
        self.cwnd = self.ssthresh;
    }

    pub fn on_persistent_congestion(&mut self) {
        self.cwnd = self.min_window();
        self.ssthresh = self.cwnd;
        self.recovery_start = None;
        self.epoch_start = None;
    }
}

/// Result of processing an incoming `ACK` frame.
#[derive(Debug, Default, Clone, Copy)]
pub struct AckOutcome {
    pub newly_acked_count: u32,
    pub newly_acked_ack_eliciting: u32,
    pub lost_count: u32,
    pub ack_frequency_excess: bool,
}

/// Per-connection RFC 9002 recovery + congestion control + `ACK_FREQUENCY` compliance state.
pub struct RecoveryState {
    pub spaces: [SentSpace; 3],
    pub rtt: RttEstimator,
    pub cc: CongestionController,
    pub packet_threshold: u64,
    pub pto_count: u32,
    /// Remaining PTO probe packets to transmit per space.
    pub loss_probes: [u8; 3],
    /// Cumulative lost packets for `show quic`.
    pub lost_packets: u64,
    /// Per-connection ACK compliance counters (`alcyon_fc_quic_ack_*`).
    pub ack_stats: quinn_proto::AckStats,
    /// Packet number carrying our `ACK_FREQUENCY` frame, if sent.
    pub ack_freq_sent_pn: Option<u64>,
    /// Requested `ack_eliciting_threshold` in the `ACK_FREQUENCY` frame.
    pub ack_freq_requested_threshold: Option<u64>,
    /// Requested `max_ack_delay` in the `ACK_FREQUENCY` frame.
    pub ack_freq_requested_delay: Duration,
    /// Highest 1-RTT packet number previously acknowledged by an ACK-only packet.
    last_app_largest_acked: Option<u64>,
    /// First 1-RTT packet of the current path: earlier ones say nothing of its RTT (T687).
    path_first_pn: u64,
    /// Per-connection cap on tracked entries per [`SentSpace`], computed once from `send_window`.
    max_sent_space_entries: usize,
}

impl RecoveryState {
    #[must_use]
    pub fn new(
        initial_rtt: Duration,
        max_datagram_size: usize,
        packet_threshold: u32,
        send_window: u64,
    ) -> Self {
        Self {
            spaces: [SentSpace::default(), SentSpace::default(), SentSpace::default()],
            rtt: RttEstimator::new(initial_rtt),
            cc: CongestionController::new(max_datagram_size),
            packet_threshold: u64::from(packet_threshold.max(1)),
            pto_count: 0,
            loss_probes: [0; 3],
            lost_packets: 0,
            ack_stats: quinn_proto::AckStats::default(),
            ack_freq_sent_pn: None,
            ack_freq_requested_threshold: None,
            ack_freq_requested_delay: Duration::from_millis(25),
            last_app_largest_acked: None,
            path_first_pn: 0,
            max_sent_space_entries: sent_space_cap(send_window),
        }
    }

    pub fn on_packet_sent(&mut self, level: usize, pkt: SentPacket) -> Option<SentPacket> {
        let evicted = self.spaces[level].evict_oldest_if_full(self.max_sent_space_entries, &mut self.cc);
        if evicted.is_some() {
            self.lost_packets = self.lost_packets.saturating_add(1);
        }
        if pkt.in_flight {
            self.cc.on_packet_sent(u64::from(pkt.size));
        }
        if level == 2 && pkt.ack_eliciting {
            self.ack_stats.ack_eliciting_sent = self.ack_stats.ack_eliciting_sent.saturating_add(1);
        }
        self.spaces[level].on_sent(pkt);
        evicted
    }

    /// Whether 1-RTT data may be sent, a probe aside: the window has room, and so has the table
    /// of sent packets. A full one gives the oldest up for each new one, whose room in the
    /// window and data then make the next: without a client that acknowledges, for ever (T687).
    #[inline]
    #[must_use]
    pub fn may_send(&self) -> bool {
        let sp = &self.spaces[2];
        self.cc.available_window() >= 64 && (sp.queue.len() < self.max_sent_space_entries || sp.in_flight_ack_eliciting == 0)
    }

    /// Goes on with the RTT and the congestion control of another path, from packet `first_pn`
    /// on, and returns those of the path left (RFC 9000 9.4). What is in flight there counts
    /// for neither: it may still be acknowledged, or be found lost once a packet of the new
    /// path is, which the probe asked for here makes sure of.
    pub fn change_path(&mut self, rtt: RttEstimator, mut cc: CongestionController, first_pn: u64) -> (RttEstimator, CongestionController) {
        cc.remove_in_flight(u64::MAX);
        for sp in &mut self.spaces {
            for pkt in &mut sp.queue {
                pkt.in_flight = false;
            }
            sp.in_flight_ack_eliciting = 0;
            sp.loss_time = None;
        }
        self.path_first_pn = first_pn;
        self.pto_count = 0;
        self.loss_probes[2] = 1;
        (std::mem::replace(&mut self.rtt, rtt), std::mem::replace(&mut self.cc, cc))
    }

    pub fn discard_space(&mut self, level: usize) {
        self.spaces[level].discard(&mut self.cc);
        self.loss_probes[level] = 0;
    }

    /// Processes an incoming `ACK` frame in `level` (0=Initial, 1=Handshake, 2=App).
    ///
    /// Populates `acked_out` and `lost_out` (clearing them first; caller owns their capacity).
    #[allow(clippy::too_many_arguments)]
    pub fn on_ack_received(
        &mut self,
        level: usize,
        ack: &AckFrame<'_>,
        now: Instant,
        handshake_confirmed: bool,
        peer_max_ack_delay: Duration,
        peer_ack_delay_exp: u8,
        is_ack_only: bool,
        acked_out: &mut Vec<SentPacket>,
        lost_out: &mut Vec<SentPacket>,
    ) -> AckOutcome {
        acked_out.clear();
        lost_out.clear();
        let mut outcome = AckOutcome::default();
        if self.spaces[level].discarded {
            return outcome;
        }

        let prev_largest = self.spaces[level].largest_acked;
        let new_largest = prev_largest.map_or(ack.largest_acked, |l| l.max(ack.largest_acked));
        self.spaces[level].largest_acked = Some(new_largest);

        let mut largest_newly_acked_sent: Option<Instant> = None;
        let mut earliest_newly_acked_ae_sent: Option<Instant> = None;
        let mut any_newly_acked_ae = false;
        let mut had_gap = false;

        {
            let sp = &mut self.spaces[level];
            for (start, end) in ack.ranges() {
                if sp.queue.is_empty() {
                    break;
                }
                let q_end = sp.base_pn + sp.queue.len() as u64 - 1;
                if end < sp.base_pn || start > q_end {
                    continue;
                }
                let lo = start.max(sp.base_pn);
                let hi = end.min(q_end);
                for pn in lo..=hi {
                    let idx = (pn - sp.base_pn) as usize;
                    let pkt = &mut sp.queue[idx];
                    if pkt.acked {
                        continue;
                    }
                    pkt.acked = true;
                    if !pkt.declared_lost && pkt.in_flight {
                        if pkt.ack_eliciting {
                            sp.in_flight_ack_eliciting = sp.in_flight_ack_eliciting.saturating_sub(1);
                        }
                        self.cc.on_packet_acked(u64::from(pkt.size), pkt.time_sent, now, self.rtt.smoothed_rtt);
                    }
                    if pn == ack.largest_acked {
                        largest_newly_acked_sent = Some(pkt.time_sent);
                    }
                    if pkt.ack_eliciting {
                        any_newly_acked_ae = true;
                        outcome.newly_acked_ack_eliciting += 1;
                        earliest_newly_acked_ae_sent = Some(
                            earliest_newly_acked_ae_sent
                                .map_or(pkt.time_sent, |e| e.min(pkt.time_sent)),
                        );
                    }
                    outcome.newly_acked_count += 1;
                    acked_out.push(*pkt);
                }
            }
            if ack.range_count > 0 {
                had_gap = true;
            }
            sp.trim_front();
        }

        // Update RTT if largest_acked was newly acknowledged and at least one ack-eliciting packet was acked.
        if let Some(sent_time) = largest_newly_acked_sent {
            if any_newly_acked_ae && ack.largest_acked >= self.path_first_pn {
                let latest_rtt = now.saturating_duration_since(sent_time);
                let ack_delay_us = ack.ack_delay.checked_shl(u32::from(peer_ack_delay_exp.min(20))).unwrap_or(u64::MAX);
                let ack_delay = if level == 2 {
                    Duration::from_micros(ack_delay_us)
                } else {
                    Duration::ZERO
                };
                self.rtt.update(latest_rtt, ack_delay, peer_max_ack_delay, handshake_confirmed);
            }
        }

        if outcome.newly_acked_count > 0 {
            self.pto_count = 0;
        }

        // Check if ACK_FREQUENCY frame was just acknowledged.
        if level == 2 {
            if let Some(af_pn) = self.ack_freq_sent_pn {
                if self.ack_stats.ack_frequency_threshold.is_none()
                    && acked_out.iter().any(|p| p.pn == af_pn)
                {
                    self.ack_stats.ack_frequency_threshold = self.ack_freq_requested_threshold;
                }
            }
            if is_ack_only {
                self.ack_stats.ack_only_received = self.ack_stats.ack_only_received.saturating_add(1);
                // Excess ACK check (T569): after peer acked ACK_FREQUENCY, an ACK-only packet
                // acknowledging packets sent after ACK_FREQUENCY with <= threshold ack-eliciting
                // packets, sooner than requested max_ack_delay, and with no gap/reorder.
                if let (Some(thresh), Some(af_pn)) =
                    (self.ack_stats.ack_frequency_threshold, self.ack_freq_sent_pn)
                {
                    let strictly_after = ack.largest_acked > af_pn
                        && self.last_app_largest_acked.is_none_or(|prev| ack.largest_acked > prev);
                    let within_thresh = u64::from(outcome.newly_acked_ack_eliciting) <= thresh;
                    let too_soon = earliest_newly_acked_ae_sent.is_some_and(|t| {
                        now.saturating_duration_since(t) < self.ack_freq_requested_delay
                    });
                    if strictly_after && !had_gap && outcome.newly_acked_ack_eliciting > 0 && within_thresh && too_soon {
                        self.ack_stats.ack_frequency_excess =
                            self.ack_stats.ack_frequency_excess.saturating_add(1);
                        outcome.ack_frequency_excess = true;
                    }
                }
                self.last_app_largest_acked = Some(
                    self.last_app_largest_acked
                        .map_or(ack.largest_acked, |p| p.max(ack.largest_acked)),
                );
            }
        }

        // Detect lost packets in this space (RFC 9002 §6.1).
        self.detect_lost_packets(level, now, lost_out);
        outcome.lost_count = u32::try_from(lost_out.len()).unwrap_or(u32::MAX);
        outcome
    }

    /// Detects lost packets in `level` by packet threshold and time threshold (RFC 9002 §6.1).
    pub fn detect_lost_packets(&mut self, level: usize, now: Instant, lost_out: &mut Vec<SentPacket>) {
        let sp = &mut self.spaces[level];
        if sp.discarded {
            sp.loss_time = None;
            return;
        }
        let Some(largest_acked) = sp.largest_acked else {
            sp.loss_time = None;
            return;
        };

        let loss_delay = self.rtt.loss_delay();
        let lost_send_time = now.checked_sub(loss_delay);
        let mut earliest_loss_time: Option<Instant> = None;
        let mut largest_lost_sent: Option<Instant> = None;

        for pkt in &mut sp.queue {
            if pkt.pn > largest_acked {
                break;
            }
            if pkt.acked || pkt.declared_lost {
                continue;
            }
            let by_packet = largest_acked >= pkt.pn.saturating_add(self.packet_threshold);
            let by_time = lost_send_time.is_some_and(|cutoff| pkt.time_sent <= cutoff);
            if by_packet || by_time {
                pkt.declared_lost = true;
                if pkt.in_flight {
                    if pkt.ack_eliciting {
                        sp.in_flight_ack_eliciting = sp.in_flight_ack_eliciting.saturating_sub(1);
                    }
                    self.cc.remove_in_flight(u64::from(pkt.size));
                    largest_lost_sent = Some(largest_lost_sent.map_or(pkt.time_sent, |l| l.max(pkt.time_sent)));
                }
                self.lost_packets = self.lost_packets.saturating_add(1);
                lost_out.push(*pkt);
            } else {
                let lt = pkt.time_sent + loss_delay;
                earliest_loss_time = Some(earliest_loss_time.map_or(lt, |e| e.min(lt)));
            }
        }

        sp.loss_time = earliest_loss_time;
        sp.trim_front();

        if let Some(sent_time) = largest_lost_sent {
            self.cc.on_congestion_event(sent_time, now);
        }
    }

    /// Computes the earliest loss-detection or PTO timer across all spaces (RFC 9002 §6.2.1).
    #[must_use]
    pub fn loss_detection_timeout(
        &self,
        handshake_confirmed: bool,
        peer_max_ack_delay: Duration,
    ) -> Option<Instant> {
        // 1. Earliest loss_time across all spaces.
        let mut earliest_loss: Option<Instant> = None;
        for sp in &self.spaces {
            if let Some(lt) = sp.loss_time {
                earliest_loss = Some(earliest_loss.map_or(lt, |e| e.min(lt)));
            }
        }
        if earliest_loss.is_some() {
            return earliest_loss;
        }

        // 2. PTO timer if any space has unacked ack-eliciting packets in flight.
        let shift = self.pto_count.min(MAX_PTO_EXPONENT);
        let mult = 1u32 << shift;
        let mut earliest_pto: Option<Instant> = None;
        for (level, sp) in self.spaces.iter().enumerate() {
            if !sp.has_unacked_in_flight() || (level == 2 && !handshake_confirmed) {
                continue;
            }
            if let Some(last_sent) = sp.time_of_last_ack_eliciting {
                let dur = self.rtt.pto_base(peer_max_ack_delay, level == 2) * mult;
                let t = last_sent + dur;
                earliest_pto = Some(earliest_pto.map_or(t, |e| e.min(t)));
            }
        }
        earliest_pto
    }

    /// Handles expiry of the loss detection / PTO timer (RFC 9002 §6.2.4).
    ///
    /// Populates `lost_out` if a time-threshold loss timer fired; otherwise arms PTO probes
    /// in `self.loss_probes[level]` and returns `Some(level)`.
    pub fn on_timeout(
        &mut self,
        now: Instant,
        handshake_confirmed: bool,
        peer_max_ack_delay: Duration,
        lost_out: &mut Vec<SentPacket>,
    ) -> Option<usize> {
        lost_out.clear();

        // Check if a loss_time timer expired first.
        let mut loss_space: Option<(usize, Instant)> = None;
        for (level, sp) in self.spaces.iter().enumerate() {
            if let Some(lt) = sp.loss_time {
                if lt <= now && loss_space.is_none_or(|(_, best)| lt < best) {
                    loss_space = Some((level, lt));
                }
            }
        }
        if let Some((level, _)) = loss_space {
            self.detect_lost_packets(level, now, lost_out);
            return None;
        }

        // Otherwise check if PTO expired.
        let pto_at = self.loss_detection_timeout(handshake_confirmed, peer_max_ack_delay)?;
        if now < pto_at {
            return None;
        }

        // Pick the earliest space with unacked ack-eliciting packets in flight.
        let mut probe_level = None;
        for (level, sp) in self.spaces.iter().enumerate() {
            if sp.has_unacked_in_flight() && (level < 2 || handshake_confirmed) {
                probe_level = Some(level);
                break;
            }
        }
        let level = probe_level?;
        self.pto_count = self.pto_count.saturating_add(1);
        self.loss_probes[level] = self.loss_probes[level].max(2);
        // Update time_of_last_ack_eliciting so the PTO timer backs off from `now`.
        self.spaces[level].time_of_last_ack_eliciting = Some(now);
        Some(level)
    }

    /// The oldest unacknowledged 1-RTT packets, as many as a PTO sends probes: their frames go
    /// again (RFC 9002 6.2.4). The rest is found lost when a probe is acknowledged. All of them
    /// here doubled what was in flight at each PTO (T687).
    pub fn probed_packets(&self, out: &mut Vec<SentPacket>) {
        out.clear();
        out.extend(self.spaces[2].queue.iter().filter(|p| !p.acked && !p.declared_lost && p.ack_eliciting).take(2));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A forgotten packet number is new again, and the numbers next to it stay acknowledged.
    #[test]
    fn ack_tracker_forgets_a_packet() {
        let now = Instant::now();
        let mut at = AckTracker::default();
        for pn in 0..10 {
            assert!(at.record(pn, now));
        }
        for (pn, ranges) in [(0, 1), (9, 1), (5, 2), (5, 2), (77, 2)] {
            at.forget(pn);
            assert_eq!(at.range_count(), ranges, "after {pn}");
        }
        assert_eq!(at.ranges[..2], [(1, 4), (6, 8)]);
        assert!(at.record(5, now), "5 is new again");
        assert_eq!(at.ranges[..1], [(1, 8)]);
        assert!(at.record(20, now));
        at.forget(20);
        assert_eq!(at.ranges[..at.len], [(1, 8)]);

        // No range to spare for a split: what is below is sent again as well.
        let mut full = AckTracker::default();
        for i in 0..MAX_ACK_RANGES as u64 {
            for pn in 0..3 {
                assert!(full.record(i * 10 + pn, now));
            }
        }
        full.forget(11);
        assert_eq!(full.range_count(), MAX_ACK_RANGES);
        assert_eq!(full.ranges[1], (12, 12));
    }

    #[test]
    fn ack_tracker_in_order_ooo_dedup_and_encode() {
        let now = Instant::now();
        let mut at = AckTracker::default();
        assert!(at.record(0, now));
        assert!(!at.record(0, now));
        assert!(at.record(1, now));
        assert!(at.record(2, now));
        assert_eq!(at.range_count(), 1);
        // Gap at 3, then 4, then fill 3 (reordered -> immediate ACK).
        assert!(at.record(4, now));
        assert_eq!(at.range_count(), 2);
        assert!(at.record(3, now));
        assert_eq!(at.range_count(), 1);
        at.on_ack_eliciting(false, now, 2, Duration::from_millis(25));
        assert!(at.ack_needed);
        at.on_ack_sent();
        // Next in-order packet: delayed ACK threshold + timeout.
        assert!(at.record(5, now));
        at.on_ack_eliciting(false, now, 2, Duration::from_millis(25));
        assert!(!at.ack_needed);
        assert!(at.ack_deadline.is_some());
        at.on_timeout(now + Duration::from_millis(25));
        assert!(at.ack_needed);
        let mut buf = [0u8; 64];
        assert!(at.encode(now + Duration::from_millis(25), 3, true, &mut buf).is_some());
        at.on_ack_sent();
        assert!(!at.ack_needed);
    }

    #[test]
    fn rtt_and_cubic_cc_basics() {
        let now = Instant::now();
        let mut rtt = RttEstimator::new(Duration::from_millis(333));
        rtt.update(Duration::from_millis(20), Duration::from_millis(2), Duration::from_millis(25), true);
        assert_eq!(rtt.min_rtt, Duration::from_millis(20));
        rtt.update(Duration::from_millis(24), Duration::from_millis(2), Duration::from_millis(25), true);
        assert!(rtt.smoothed_rtt < Duration::from_millis(25));

        let mut cc = CongestionController::new(1200);
        let init_cwnd = cc.cwnd;
        cc.on_packet_sent(1200);
        assert_eq!(cc.bytes_in_flight, 1200);
        cc.on_packet_acked(1200, now, now + Duration::from_millis(20), Duration::from_millis(20));
        assert_eq!(cc.bytes_in_flight, 0);
        assert_eq!(cc.cwnd, init_cwnd + 1200);

        cc.on_congestion_event(now + Duration::from_millis(10), now + Duration::from_millis(30));
        assert!(cc.cwnd < init_cwnd);
        // Congestion avoidance growth after recovery.
        let post_loss = cc.cwnd;
        cc.on_packet_sent(1200);
        cc.on_packet_acked(1200, now + Duration::from_millis(40), now + Duration::from_millis(80), Duration::from_millis(20));
        assert!(cc.cwnd > post_loss);

        cc.on_persistent_congestion();
        assert_eq!(cc.cwnd, cc.min_window());
    }

    #[test]
    fn recovery_packet_threshold_time_threshold_pto_and_excess_acks() {
        let t0 = Instant::now();
        let mut rec = RecoveryState::new(Duration::from_millis(20), 1200, 3, 1024 * 1024);
        let mut acked = Vec::new();
        let mut lost = Vec::new();

        // Send 5 app packets (pn 0..5); pn 0 carries ACK_FREQUENCY.
        let mut p0 = SentPacket::new(0, t0, 1200, true, true);
        p0.ctrl_flags = CTRL_ACK_FREQUENCY;
        rec.ack_freq_sent_pn = Some(0);
        rec.ack_freq_requested_threshold = Some(2);
        rec.ack_freq_requested_delay = Duration::from_millis(25);
        rec.on_packet_sent(2, p0);
        for pn in 1..5 {
            rec.on_packet_sent(2, SentPacket::new(pn, t0 + Duration::from_millis(pn), 1200, true, true));
        }

        // ACK pn 0 -> activates ack_frequency_threshold = Some(2).
        let ack0 = AckFrame {
            largest_acked: 0,
            ack_delay: 0,
            first_ack_range: 0,
            range_count: 0,
            ranges_bytes: &[],
            ecn: None,
        };
        let o0 = rec.on_ack_received(
            2,
            &ack0,
            t0 + Duration::from_millis(10),
            true,
            Duration::from_millis(25),
            3,
            false,
            &mut acked,
            &mut lost,
        );
        assert_eq!(o0.newly_acked_count, 1);
        assert_eq!(rec.ack_stats.ack_frequency_threshold, Some(2));
        assert!(lost.is_empty());

        // ACK pn 4 only (gap over 1, 2, 3) -> packet threshold (3) declares pn 1 lost (4 >= 1 + 3),
        // while pn 2 and 3 wait for time threshold!
        let ack4 = AckFrame {
            largest_acked: 4,
            ack_delay: 0,
            first_ack_range: 0,
            range_count: 0,
            ranges_bytes: &[],
            ecn: None,
        };
        let o4 = rec.on_ack_received(
            2,
            &ack4,
            t0 + Duration::from_millis(12),
            true,
            Duration::from_millis(25),
            3,
            false,
            &mut acked,
            &mut lost,
        );
        assert_eq!(o4.lost_count, 1);
        assert_eq!(lost[0].pn, 1);
        assert!(rec.spaces[2].loss_time.is_some());

        // Time-threshold loss timer fires for pn 2 at `lt`, then pn 3 1ms later.
        let lt = rec
            .loss_detection_timeout(true, Duration::from_millis(25))
            .expect("loss_time");
        let probe = rec.on_timeout(lt, true, Duration::from_millis(25), &mut lost);
        assert_eq!(probe, None);
        assert_eq!(lost.len(), 1);
        assert_eq!(lost[0].pn, 2);
        let lt2 = rec
            .loss_detection_timeout(true, Duration::from_millis(25))
            .expect("loss_time pn 3");
        let probe2 = rec.on_timeout(lt2, true, Duration::from_millis(25), &mut lost);
        assert_eq!(probe2, None);
        assert_eq!(lost.len(), 1);
        assert_eq!(lost[0].pn, 3);
        assert_eq!(rec.lost_packets, 3);

        // Send pn 5; peer sends an ACK-only packet 5ms later (sooner than 25ms, <= threshold 2, no gap) -> excess!
        let t1 = lt + Duration::from_millis(5);
        rec.on_packet_sent(2, SentPacket::new(5, t1, 1200, true, true));
        let ack5 = AckFrame {
            largest_acked: 5,
            ack_delay: 0,
            first_ack_range: 0,
            range_count: 0,
            ranges_bytes: &[],
            ecn: None,
        };
        let o5 = rec.on_ack_received(
            2,
            &ack5,
            t1 + Duration::from_millis(5),
            true,
            Duration::from_millis(25),
            3,
            true,
            &mut acked,
            &mut lost,
        );
        assert!(o5.ack_frequency_excess);
        assert_eq!(rec.ack_stats.ack_only_received, 1);
        assert_eq!(rec.ack_stats.ack_frequency_excess, 1);

        // Send pn 6 and let PTO expire -> arms 2 probes in space 2.
        let t2 = t1 + Duration::from_millis(10);
        rec.on_packet_sent(2, SentPacket::new(6, t2, 1200, true, true));
        let pto_at = rec
            .loss_detection_timeout(true, Duration::from_millis(25))
            .expect("pto");
        let probe_lvl = rec.on_timeout(pto_at, true, Duration::from_millis(25), &mut lost);
        assert_eq!(probe_lvl, Some(2));
        assert_eq!(rec.loss_probes[2], 2);
        rec.probed_packets(&mut lost);
        assert_eq!(lost.len(), 1);
        assert_eq!(lost[0].pn, 6);

        // Discard space clears in-flight bytes and probes.
        rec.discard_space(2);
        assert_eq!(rec.cc.bytes_in_flight, 0);
        assert_eq!(rec.loss_probes[2], 0);
    }

    #[test]
    fn q4_sent_space_queue_is_capped_without_acks() {
        let t0 = Instant::now();
        let mut rec = RecoveryState::new(Duration::from_millis(50), 1200, 3, 1024 * 1024);
        // Send one in-flight ack-eliciting packet followed by 3000 ACK-only packets
        // with no incoming ACKs from the peer.
        assert!(rec.on_packet_sent(2, SentPacket::new(0, t0, 1200, true, true)).is_none());
        let mut evicted_in_flight = Vec::new();
        for pn in 1..=3000u64 {
            if let Some(ev) = rec.on_packet_sent(
                2,
                SentPacket::new(pn, t0 + Duration::from_millis(pn), 64, false, false),
            ) {
                evicted_in_flight.push(ev.pn);
            }
        }
        assert!(
            rec.spaces[2].queue.len() <= MAX_SENT_SPACE_ENTRIES,
            "SentSpace.queue must stay bounded without ACKs, got {}",
            rec.spaces[2].queue.len()
        );
        assert_eq!(
            evicted_in_flight,
            vec![0],
            "only the evicted in-flight packet should be returned for requeue"
        );
        assert_eq!(
            rec.cc.bytes_in_flight, 0,
            "evicted in-flight packet must be removed from bytes_in_flight"
        );
        assert_eq!(
            rec.spaces[2].in_flight_ack_eliciting, 0,
            "evicted in-flight ack-eliciting packet must decrement in_flight_ack_eliciting"
        );
    }

    #[test]
    fn q4_recovery_and_ack_tracker_edge_branches() {
        let t0 = Instant::now();
        // AckTracker OOO merge_prev, merge_next, middle insert, and eviction at i > 0 when full.
        let mut at = AckTracker::default();
        assert!(at.record(100, t0));
        assert!(at.record(10, t0)); // insert before 100
        assert!(at.record(11, t0)); // merge_prev with (10, 10)
        assert!(at.record(99, t0)); // merge_next with (100, 100)
        assert!(at.record(50, t0)); // insert in middle
        // Fill to MAX_ACK_RANGES (32) with spaced ranges above 200, then insert OOO in middle.
        let mut at2 = AckTracker::default();
        for k in 0..MAX_ACK_RANGES as u64 {
            assert!(at2.record(10 + k * 4, t0));
        }
        assert_eq!(at2.range_count(), MAX_ACK_RANGES);
        assert!(at2.record(20, t0)); // hits `else if i > 0` eviction path

        // Cubic CC: ack during recovery (sent_time <= recovery_start) and cwnd >= w_max branch.
        let mut cc = CongestionController::new(1200);
        cc.on_packet_sent(1200);
        cc.on_congestion_event(t0, t0 + Duration::from_millis(10));
        // Ack packet sent before recovery_start -> early return.
        cc.on_packet_acked(1200, t0, t0 + Duration::from_millis(20), Duration::from_millis(10));
        // Force congestion avoidance with cwnd >= w_max to cover the k = 0.0 branch.
        cc.w_max = cc.cwnd as f64;
        cc.ssthresh = cc.cwnd;
        cc.epoch_start = None;
        cc.on_packet_sent(1200);
        cc.on_packet_acked(
            1200,
            t0 + Duration::from_millis(30),
            t0 + Duration::from_millis(40),
            Duration::from_millis(10),
        );

        // RecoveryState: detect_lost_packets before largest_acked, duplicate ACK, discarded space ops.
        let mut rec = RecoveryState::new(Duration::from_millis(50), 1200, 3, 1024 * 1024);
        let mut acked = Vec::new();
        let mut lost = Vec::new();
        rec.detect_lost_packets(2, t0, &mut lost); // no largest_acked yet
        rec.on_packet_sent(2, SentPacket::new(0, t0, 1200, true, true));
        let mut abuf = [0u8; 64];
        let n = encode_ack(0, 0, 0, &[], None, &mut abuf).expect("enc ack");
        let frame = crate::fused::frame::FrameIter::new(&abuf[..n])
            .next()
            .expect("frame")
            .expect("dec ack");
        let crate::fused::frame::Frame::Ack(ack) = frame else { unreachable!() };
        rec.on_ack_received(2, &ack, t0 + Duration::from_millis(5), true, Duration::from_millis(25), 3, false, &mut acked, &mut lost);
        // Send pn 1 so queue is non-empty, then re-ACK pn 0 to hit `if pkt.acked { continue; }`.
        rec.on_packet_sent(2, SentPacket::new(1, t0 + Duration::from_millis(6), 1200, true, true));
        rec.spaces[2].queue.push_front(SentPacket { acked: true, ..SentPacket::new(0, t0, 1200, true, true) });
        rec.spaces[2].base_pn = 0;
        rec.on_ack_received(2, &ack, t0 + Duration::from_millis(10), true, Duration::from_millis(25), 3, false, &mut acked, &mut lost);

        // Discarded space early returns in on_ack_received, detect_lost_packets, probed_packets.
        rec.discard_space(2);
        let out = rec.on_ack_received(2, &ack, t0 + Duration::from_millis(15), true, Duration::from_millis(25), 3, false, &mut acked, &mut lost);
        assert_eq!(out.newly_acked_count, 0);
        rec.detect_lost_packets(2, t0 + Duration::from_millis(15), &mut lost);
        rec.probed_packets(&mut lost);
        assert!(lost.is_empty());
    }
}
