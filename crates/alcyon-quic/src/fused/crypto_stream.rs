// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! CRYPTO frame reassembly, send buffer, and `rustls24::quic::ServerHandshake` driver.
//!
//! Early data is the bind's to allow (`allow-0rtt`); its keys are read by `early.rs`.

use std::sync::Arc;

use alcyon_config::TlsCryptoProvider;
use alcyon_tls::provider;
use alcyon_tls::quic_facts::QuicFacts;
use alcyon_tls::tcp::BindTls;
use rustls24::error::AlertDescription;
use rustls24::quic::{self as rq, KeyChange, QuicEvent, Secrets, ServerHandshake, Version};
use rustls24::server::ServerSide;
use rustls24::{Connection, ServerConfig, TlsInputBuffer};
use zeroize::Zeroize;

/// Maximum out-of-order CRYPTO bytes buffered per encryption level (DoS cap).
const MAX_CRYPTO_OOO_BYTES: usize = 64 * 1024;

/// Reassembles incoming `CRYPTO` frames at arbitrary offsets into a contiguous byte stream.
#[derive(Default)]
pub struct CryptoRecvBuf {
    next_offset: u64,
    ready: Vec<u8>,
    ooo: Vec<(u64, Vec<u8>)>,
    ooo_bytes: usize,
}

impl CryptoRecvBuf {
    /// Inserts a `CRYPTO` frame slice at `offset`.
    ///
    /// Returns `false` if the out-of-order buffer cap would be exceeded.
    pub fn push(&mut self, offset: u64, data: &[u8]) -> bool {
        if data.is_empty() {
            return true;
        }
        let end = offset.saturating_add(data.len() as u64);
        if end <= self.next_offset {
            return true;
        }
        if offset <= self.next_offset {
            let skip = usize::try_from(self.next_offset - offset).unwrap_or(data.len());
            self.ready.extend_from_slice(&data[skip..]);
            self.next_offset = end;
            self.drain_ooo();
            return true;
        }
        // Out of order: cap buffered bytes to avoid handshake memory DoS.
        if self.ooo_bytes.saturating_add(data.len()) > MAX_CRYPTO_OOO_BYTES {
            return false;
        }
        self.ooo_bytes += data.len();
        self.ooo.push((offset, data.to_vec()));
        self.ooo.sort_by_key(|(off, _)| *off);
        true
    }

    fn drain_ooo(&mut self) {
        let mut i = 0;
        while i < self.ooo.len() {
            let (off, ref seg) = self.ooo[i];
            if off > self.next_offset {
                break;
            }
            let end = off.saturating_add(seg.len() as u64);
            if end > self.next_offset {
                let skip = usize::try_from(self.next_offset - off).unwrap_or(seg.len());
                self.ready.extend_from_slice(&seg[skip..]);
                self.next_offset = end;
            }
            self.ooo_bytes = self.ooo_bytes.saturating_sub(seg.len());
            i += 1;
        }
        if i > 0 {
            self.ooo.drain(..i);
        }
    }

    /// Takes any contiguous bytes ready to feed into TLS.
    pub fn take_ready(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.ready)
    }
}

impl Drop for CryptoRecvBuf {
    fn drop(&mut self) {
        self.ready.zeroize();
        for (_, seg) in &mut self.ooo {
            seg.zeroize();
        }
    }
}

/// Outbound `CRYPTO` byte stream for one encryption level (Initial or Handshake).
#[derive(Default)]
pub struct CryptoSendBuf {
    data: Vec<u8>,
    cursor: usize,
    /// Sorted, merged half-open byte ranges `[start, end)` acknowledged by the peer.
    acked_ranges: Vec<(usize, usize)>,
    /// Half-open byte ranges `[start, end)` queued for retransmission on loss/PTO.
    retransmit: Vec<(usize, usize)>,
}

impl CryptoSendBuf {
    /// Appends TLS handshake bytes produced by rustls.
    pub fn push(&mut self, bytes: &[u8]) {
        if !bytes.is_empty() {
            self.data.extend_from_slice(bytes);
        }
    }

    /// Whether there are unsent or retransmit-queued bytes remaining.
    #[must_use]
    pub fn has_unsent(&self) -> bool {
        !self.retransmit.is_empty() || self.cursor < self.data.len()
    }

    /// Whether any data has been written and not yet acknowledged.
    #[must_use]
    pub fn has_unacked(&self) -> bool {
        if self.data.is_empty() {
            return false;
        }
        !(self.acked_ranges.len() == 1
            && self.acked_ranges[0].0 == 0
            && self.acked_ranges[0].1 >= self.data.len())
    }

    /// Returns `(offset, slice)` of up to `max_len` bytes to send (retransmits first),
    /// advancing the cursor or retransmit queue.
    pub fn next_chunk(&mut self, max_len: usize) -> Option<(u64, &[u8])> {
        if max_len == 0 {
            return None;
        }
        if let Some((start, end)) = self.retransmit.pop() {
            let start = start.min(self.data.len());
            let end = end.min(self.data.len());
            if start < end {
                let take_end = (start + max_len).min(end);
                if take_end < end {
                    self.retransmit.push((take_end, end));
                }
                return Some((start as u64, &self.data[start..take_end]));
            }
        }
        if self.cursor >= self.data.len() {
            return None;
        }
        let off = self.cursor;
        let end = (off + max_len).min(self.data.len());
        self.cursor = end;
        Some((off as u64, &self.data[off..end]))
    }

    /// Queues a specific lost `[offset, offset + len)` range for retransmission.
    pub fn queue_retransmit(&mut self, offset: u32, len: u32) {
        let start = (offset as usize).min(self.data.len());
        let end = start.saturating_add(len as usize).min(self.data.len());
        if start < end && !self.is_range_acked(start, end) {
            self.retransmit.push((start, end));
        }
    }

    /// Marks all unacked bytes in `0..cursor` for retransmission on PTO.
    pub fn mark_retransmit(&mut self) {
        if self.data.is_empty() || !self.has_unacked() {
            return;
        }
        let limit = self.cursor.min(self.data.len());
        let mut pos = 0usize;
        for &(a_start, a_end) in &self.acked_ranges {
            if a_start > pos && pos < limit {
                self.retransmit.push((pos, a_start.min(limit)));
            }
            pos = pos.max(a_end);
        }
        if pos < limit {
            self.retransmit.push((pos, limit));
        }
    }

    /// Marks `[offset, offset + len)` as acknowledged (per-range, fixes N3).
    pub fn mark_range_acked(&mut self, offset: u32, len: u32) {
        let start = (offset as usize).min(self.data.len());
        let end = start.saturating_add(len as usize).min(self.data.len());
        if start >= end {
            return;
        }
        self.acked_ranges.push((start, end));
        self.acked_ranges.sort_unstable_by_key(|r| r.0);
        let mut write = 0usize;
        for i in 0..self.acked_ranges.len() {
            let (s, e) = self.acked_ranges[i];
            if write > 0 && s <= self.acked_ranges[write - 1].1 {
                self.acked_ranges[write - 1].1 = self.acked_ranges[write - 1].1.max(e);
            } else {
                self.acked_ranges[write] = (s, e);
                write += 1;
            }
        }
        self.acked_ranges.truncate(write);
        let acked = &self.acked_ranges;
        self.retransmit
            .retain(|&(rs, re)| !acked.iter().any(|&(s, e)| s <= rs && e >= re));
    }

    fn is_range_acked(&self, start: usize, end: usize) -> bool {
        self.acked_ranges.iter().any(|&(s, e)| s <= start && e >= end)
    }

    /// Marks all currently queued bytes as acknowledged (used in tests / discard).
    #[cfg(test)]
    pub fn mark_acked(&mut self) {
        if self.cursor >= self.data.len() && !self.data.is_empty() {
            self.acked_ranges.clear();
            self.acked_ranges.push((0, self.data.len()));
            self.retransmit.clear();
        }
    }
}

/// Encryption level for outbound TLS handshake flights.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Level {
    Initial,
    Handshake,
    OneRtt,
}

/// Output produced by one TLS handshake step.
pub struct TlsStepOut {
    pub initial_crypto: Vec<u8>,
    pub handshake_crypto: Vec<u8>,
    pub one_rtt_crypto: Vec<u8>,
    pub handshake_keys: Option<rq::Keys>,
    pub one_rtt_keys: Option<rq::Keys>,
    pub one_rtt_next: Option<Secrets>,
    pub completed: bool,
}

impl Default for TlsStepOut {
    fn default() -> Self {
        Self {
            initial_crypto: Vec::new(),
            handshake_crypto: Vec::new(),
            one_rtt_crypto: Vec::new(),
            handshake_keys: None,
            one_rtt_keys: None,
            one_rtt_next: None,
            completed: false,
        }
    }
}

/// TLS handshake error mapped to a QUIC transport error code (RFC 9001 §4.8).
#[derive(Debug)]
pub struct TlsFailure {
    /// QUIC error code (`0x100 + alert` or `PROTOCOL_VIOLATION` `0x0a`).
    pub code: u64,
    pub reason: String,
}

/// Input adapter for `rustls24::TlsInputBuffer` (wiped on drop).
#[derive(Default)]
struct TlsInput {
    buf: Vec<u8>,
    start: usize,
}

impl TlsInput {
    fn push(&mut self, data: &[u8]) {
        if self.start == self.buf.len() {
            self.buf.clear();
            self.start = 0;
        }
        self.buf.extend_from_slice(data);
    }
}

impl TlsInputBuffer for TlsInput {
    fn slice_mut(&mut self) -> &mut [u8] {
        &mut self.buf[self.start..]
    }

    fn discard(&mut self, n: usize) {
        self.start = (self.start + n).min(self.buf.len());
    }

    fn received_close_notify(&mut self) {}

    fn has_seen_eof(&self) -> bool {
        false
    }
}

impl Drop for TlsInput {
    fn drop(&mut self) {
        self.buf.zeroize();
    }
}

enum HsState {
    Hs(rq::NeedsInput<ServerSide>),
    Done(Connection<ServerSide, rq::Quic>),
    Failed,
}

/// Direct `rustls24::quic::ServerHandshake` driver for [`crate::fused::FusedEndpoint`].
pub struct FusedTls {
    state: HsState,
    config: Arc<ServerConfig>,
    provider: TlsCryptoProvider,
    local_params: Vec<u8>,
    tx_level: Level,
    input: TlsInput,
    server_name: Option<String>,
    /// For the `ssl_fc*` fetches; `None` once they were read after the handshake.
    facts: Option<Box<QuicFacts>>,
}

impl FusedTls {
    /// Starts a new QUIC v1 TLS 1.3 server handshake on the bind's active provider.
    #[must_use]
    pub fn new(bind: &Arc<BindTls>, local_params: Vec<u8>, capture: (usize, bool)) -> Self {
        let cur = Arc::clone(bind).into_current();
        Self {
            state: HsState::Hs(ServerHandshake::start(Version::V1)),
            config: Arc::clone(&cur.config),
            provider: cur.provider,
            local_params,
            tx_level: Level::Initial,
            input: TlsInput::default(),
            server_name: None,
            facts: Some(QuicFacts::new(cur, capture)),
        }
    }

    /// Whether the TLS handshake is complete.
    #[must_use]
    pub const fn is_complete(&self) -> bool {
        matches!(self.state, HsState::Done(_))
    }

    /// What the handshake settled so far.
    fn outputs(&self) -> Option<&rustls24::ConnectionOutputs> {
        match &self.state {
            HsState::Hs(n) => Some(n),
            HsState::Done(c) => Some(c),
            HsState::Failed => None,
        }
    }

    /// The keys of the client's 0-RTT packets, once its `ClientHello` is read and only if its
    /// early data was accepted. Asked once, before the client's `Finished` can be in.
    pub(super) fn zero_rtt_keys(&self) -> Option<rq::DirectionalKeys> {
        let HsState::Hs(n) = &self.state else { return None };
        n.zero_rtt_keys()
    }

    /// The session as the `ssl_fc*` fetches read it. Given once after the handshake: nothing of
    /// it changes any more, and the reader keeps it.
    pub(super) fn facts(&mut self) -> Option<alcyon_tls::RustlsTlsInfo> {
        let done = self.is_complete().then(|| self.facts.take()).flatten();
        let (outputs, sni) = (self.outputs()?, self.server_name.clone());
        match done {
            Some(f) => Some(f.finish(outputs, sni)),
            None => self.facts.as_ref().map(|f| f.info(outputs, sni)),
        }
    }

    /// Whether the handshake resumed a session.
    pub(super) fn resumed(&self) -> bool {
        self.outputs().is_some_and(alcyon_tls::conn::is_resumed)
    }

    /// Negotiated ALPN protocol, if any.
    #[must_use]
    pub fn alpn(&self) -> Option<Vec<u8>> {
        let outputs = self.outputs()?;
        outputs.alpn_protocol().map(|p| p.as_ref().to_vec())
    }

    /// Client SNI, if provided.
    #[must_use]
    pub fn server_name(&self) -> Option<String> {
        self.server_name.clone()
    }

    /// Raw peer transport parameters received in ClientHello, if available.
    #[must_use]
    pub fn peer_transport_params(&self) -> Option<&[u8]> {
        match &self.state {
            HsState::Hs(n) => n.quic_transport_parameters(),
            HsState::Done(c) => c.quic_transport_parameters(),
            HsState::Failed => None,
        }
    }

    /// Feeds contiguous `CRYPTO` bytes into `rustls24` and drains produced messages and keys.
    ///
    /// Runs `alcyon_alloc::scrub_stack()` on exit while handshaking (T480 / T534).
    #[inline(never)]
    pub fn read_crypto(&mut self, data: &[u8]) -> Result<TlsStepOut, TlsFailure> {
        let was_handshaking = !self.is_complete();
        // Taken out for the step, which needs `self` too.
        let res = match if was_handshaking { self.facts.take() } else { None } {
            Some(mut f) => {
                let r = f.step(data, |f| self.read_crypto_inner(data, Some(f)));
                self.facts = Some(f);
                r
            }
            None => self.read_crypto_inner(data, None),
        };
        if was_handshaking {
            alcyon_alloc::scrub_stack();
        }
        res
    }

    fn read_crypto_inner(&mut self, data: &[u8], mut facts: Option<&mut QuicFacts>) -> Result<TlsStepOut, TlsFailure> {
        self.input.push(data);
        let mut events = Vec::new();
        let mut step = TlsStepOut::default();

        let res = match std::mem::replace(&mut self.state, HsState::Failed) {
            HsState::Hs(n) => {
                let mut next = n.process(&mut self.input, &mut events).map_err(tls_failure)?;
                // `rustls24::quic::ServerHandshake` is `#[non_exhaustive]`; only
                // `NeedsInput`, `Accepted`, and `Complete` exist for QUIC v1 servers.
                while let ServerHandshake::Accepted(a) = next {
                    let hello = a.client_hello();
                    self.server_name = hello.server_name().map(|d| d.as_ref().to_owned());
                    if let Some(f) = facts.as_deref_mut() {
                        f.hello(&hello);
                    }
                    next = a
                        .choose_config(Arc::clone(&self.config), self.local_params.clone(), &mut events)
                        .map_err(tls_failure)?;
                    if let ServerHandshake::NeedsInput(n) = next {
                        next = n.process(&mut self.input, &mut events).map_err(tls_failure)?;
                    }
                }
                if let ServerHandshake::NeedsInput(n) = next {
                    if self.server_name.is_none() {
                        self.server_name = n.side().server_name().map(|d| d.as_ref().to_owned());
                    }
                    self.state = HsState::Hs(n);
                    Ok(())
                } else if let ServerHandshake::Complete(mut c) = next {
                    events.extend(c.events());
                    provider::count_handshake(self.provider);
                    self.state = HsState::Done(c);
                    step.completed = true;
                    Ok(())
                } else {
                    // Uncoverable against current rustls24: `ServerHandshake` is
                    // `#[non_exhaustive]` and all currently defined variants
                    // (`Accepted`, `NeedsInput`, `Complete`) are handled above.
                    self.state = HsState::Failed;
                    Err(TlsFailure {
                        code: 0x0100 + u64::from(u8::from(AlertDescription::InternalError)),
                        reason: "unexpected ServerHandshake variant".into(),
                    })
                }
            }
            HsState::Done(mut c) => {
                let r = c.read_hs(&mut self.input).map_err(tls_failure);
                events.extend(c.events());
                self.state = HsState::Done(c);
                r
            }
            HsState::Failed => Err(TlsFailure { code: 0x0a, reason: "TLS handshake already failed".into() }),
        };

        for ev in events {
            if let QuicEvent::Message(m) = ev {
                match self.tx_level {
                    Level::Initial => step.initial_crypto.extend_from_slice(&m),
                    Level::Handshake => step.handshake_crypto.extend_from_slice(&m),
                    Level::OneRtt => step.one_rtt_crypto.extend_from_slice(&m),
                }
            } else if let QuicEvent::KeyChange(KeyChange::Handshake { keys }) = ev {
                self.tx_level = Level::Handshake;
                step.handshake_keys = Some(keys);
            } else if let QuicEvent::KeyChange(KeyChange::OneRtt { keys, next }) = ev {
                self.tx_level = Level::OneRtt;
                step.one_rtt_keys = Some(keys);
                step.one_rtt_next = Some(next);
            }
        }

        res?;
        Ok(step)
    }
}

fn tls_failure(e: rustls24::Error) -> TlsFailure {
    let code = match AlertDescription::try_from(&e) {
        Ok(alert) => 0x100 + u64::from(u8::from(alert)),
        Err(()) => 0x0a,
    };
    TlsFailure { code, reason: e.to_string() }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crypto_recv_reassembles_out_of_order_and_overlaps() {
        let mut buf = CryptoRecvBuf::default();
        assert!(buf.push(5, b"world"));
        assert!(buf.take_ready().is_empty());
        assert!(buf.push(0, b"hello"));
        assert_eq!(buf.take_ready(), b"helloworld");
        // Duplicate/overlap ignored.
        assert!(buf.push(3, b"lo"));
        assert!(buf.take_ready().is_empty());
        assert!(buf.push(8, b"ld!"));
        assert_eq!(buf.take_ready(), b"!");

        // Empty push returns true; overflow beyond MAX_CRYPTO_OOO_BYTES returns false; OOO segment dropped.
        assert!(buf.push(11, &[]));
        assert!(buf.push(20, b"ooo"));
        assert!(!buf.push(200, &vec![0u8; MAX_CRYPTO_OOO_BYTES + 1]));
        // Push an earlier OOO segment so drain_ooo hits the break arm on gap.
        assert!(buf.push(15, b"mid"));
        assert!(buf.push(11, b"abcd"));
        assert_eq!(buf.take_ready(), b"abcdmid");
        // Leave an OOO segment in `buf` so Drop wipes it.
        assert!(buf.push(100, b"wipe-me"));
    }

    #[test]
    fn crypto_send_buf_and_tls_input_and_failure_paths() {
        let mut s = CryptoSendBuf::default();
        assert_eq!(s.next_chunk(16), None);
        s.push(b"hello");
        assert_eq!(s.next_chunk(5), Some((0, &b"hello"[..])));
        assert_eq!(s.next_chunk(5), None);
        s.mark_retransmit();
        assert_eq!(s.next_chunk(5), Some((0, &b"hello"[..])));
        s.mark_acked();
        assert!(!s.has_unacked());

        let mut inp = TlsInput::default();
        inp.received_close_notify();
        assert!(!inp.has_seen_eof());

        // tls_failure maps alert-bearing errors to 0x100 + alert and non-alert errors to 0x0a.
        let alert_err = tls_failure(rustls24::Error::InvalidMessage(
            rustls24::error::InvalidMessage::InvalidContentType,
        ));
        assert!(alert_err.code >= 0x100);
        let generic_err = tls_failure(rustls24::Error::FailedToGetCurrentTime);
        assert_eq!(generic_err.code, 0x0a);

        // Exercise FusedTls partial input -> NeedsInput, invalid ClientHello -> Failed state.
        let crt = format!("{}/../../examples/certs/localhost.pem", env!("CARGO_MANIFEST_DIR"));
        let cfg = alcyon_config::parse_config(&format!(
            "frontend f\n  mode http\n  bind quic4@127.0.0.1:4433 ssl crt {crt} alpn h3\n"
        ))
        .expect("parse bind");
        let bind = alcyon_tls::tcp::from_bind_config(&cfg.frontends[0].binds[0]).expect("bind tls");
        let mut tls = FusedTls::new(&bind, vec![], (0, false));
        assert_eq!(tls.alpn(), None);
        // 2-byte partial handshake header triggers NeedsInput.
        let step = tls.read_crypto(&[0x01, 0x00]).expect("partial");
        assert!(!step.completed);
        // Garbage handshake message triggers TLS alert failure and moves to HsState::Failed.
        assert!(tls.read_crypto(&[0x00, 0x04, 0xff, 0xff, 0xff, 0xff]).is_err());
        assert_eq!(tls.alpn(), None);
        assert_eq!(tls.peer_transport_params(), None);
        assert!(matches!(tls.read_crypto(&[0x00]), Err(TlsFailure { code: 0x0a, .. })));

        // Cover CryptoSendBuf empty/zero-len/gap-retransmit/ack-prune branches.
        let mut sb = CryptoSendBuf::default();
        assert!(!sb.has_unacked());
        sb.mark_retransmit();
        sb.push(b"abcdefghij");
        assert!(sb.next_chunk(0).is_none());
        let (o1, c1) = sb.next_chunk(10).expect("chunk");
        assert_eq!((o1, c1), (0, b"abcdefghij".as_slice()));
        sb.mark_range_acked(0, 0); // start >= end no-op
        sb.mark_range_acked(5, 5); // ack tail [5..10), leaving [0..5) unacked
        sb.mark_retransmit(); // pushes gap (0, 5)
        sb.mark_range_acked(0, 5); // retains only unacked retransmits (drops (0, 5))
        assert!(!sb.has_unacked());
        sb.mark_retransmit(); // no-op when fully acked
    }
}
