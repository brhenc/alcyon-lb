// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! In-place QUIC header protection and AEAD open/seal over `rustls24::quic` keys (RFC 9001 §5).

use rustls24::crypto::cipher::{AeadKey, Iv};
use rustls24::quic as rq;

use super::header::{MAX_CID_LEN, RETRY_TAG_LEN};
use super::WireError;

/// RFC 9001 §5.8 Retry Integrity Tag key (QUIC v1).
const RETRY_INTEGRITY_KEY_V1: [u8; 16] = [
    0xbe, 0x0c, 0x69, 0x0b, 0x9f, 0x66, 0x57, 0x5a, 0x1d, 0x76, 0x6b, 0x54, 0xe3, 0x68, 0xc8, 0x4e,
];

/// RFC 9001 §5.8 Retry Integrity Tag nonce (QUIC v1).
const RETRY_INTEGRITY_NONCE_V1: [u8; 12] =
    [0x46, 0x15, 0x99, 0xd3, 0x5d, 0x63, 0x2b, 0xf2, 0x23, 0x98, 0x25, 0xbb];

/// Stack buffer capacity for the Retry pseudo-packet (fits any standard QUIC Retry datagram).
const MAX_RETRY_PSEUDO_LEN: usize = 2048;

/// Result of opening a QUIC packet in place.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OpenedPacket {
    /// Reconstructed full packet number (RFC 9000 Appendix A.3).
    pub pn: u64,
    /// Encoded packet number length (`1..=4`).
    pub pn_len: usize,
    /// Total unprotected header length (`pn_offset + pn_len`).
    pub header_len: usize,
    /// Decrypted payload length (located at `packet[header_len..header_len + payload_len]`).
    pub payload_len: usize,
    /// Key Phase bit for short-header packets (`false` for long headers).
    pub key_phase: bool,
}

/// Reconstructs a full packet number from `truncated_pn` of `pn_len` bytes (RFC 9000 Appendix A.3).
#[must_use]
pub fn decode_pn(largest_pn: Option<u64>, truncated_pn: u32, pn_len: usize) -> u64 {
    let expected_pn = largest_pn.map_or(0, |n| n.saturating_add(1));
    let pn_nbits = u32::try_from(pn_len.clamp(1, 4) * 8).unwrap_or(32);
    let pn_win = 1u64 << pn_nbits;
    let pn_hwin = pn_win / 2;
    let pn_mask = pn_win - 1;
    let candidate_pn = (expected_pn & !pn_mask) | (u64::from(truncated_pn) & pn_mask);
    if candidate_pn.saturating_add(pn_hwin) <= expected_pn
        && candidate_pn < (1u64 << 62) - pn_win
    {
        candidate_pn + pn_win
    } else if candidate_pn > expected_pn.saturating_add(pn_hwin) && candidate_pn >= pn_win {
        candidate_pn - pn_win
    } else {
        candidate_pn
    }
}

/// Minimum packet number length (`1..=4`) needed to encode `full_pn` given `largest_acked`
/// (RFC 9000 Appendix A.2).
#[must_use]
pub fn encode_pn_len(full_pn: u64, largest_acked: Option<u64>) -> usize {
    let num_unacked = match largest_acked {
        None => full_pn.saturating_add(1),
        Some(acked) => full_pn.saturating_sub(acked),
    };
    let min_bits = 64 - num_unacked.leading_zeros() + 1;
    (min_bits.div_ceil(8) as usize).clamp(1, 4)
}

/// Removes header protection in place, returning `pn_len` (`1..=4`).
///
/// Reserved bits are NOT checked here: per RFC 9001 §5.4.1, reserved bits must only be
/// checked after AEAD packet protection is also removed (done in [`open_in_place`]).
///
/// # Errors
/// Returns [`WireError::Truncated`] or [`WireError::CryptoFailed`].
pub fn remove_header_protection(
    hp_key: &dyn rq::HeaderProtectionKey,
    packet: &mut [u8],
    pn_offset: usize,
) -> Result<usize, WireError> {
    if pn_offset < 1 {
        return Err(WireError::Truncated);
    }
    let sample_offset = pn_offset.checked_add(4).ok_or(WireError::Truncated)?;
    let sample_end = sample_offset
        .checked_add(hp_key.sample_len())
        .ok_or(WireError::Truncated)?;
    if packet.len() < sample_end {
        return Err(WireError::Truncated);
    }

    let (header, rest_after_pn) = packet.split_at_mut(sample_offset);
    let sample = &rest_after_pn[..hp_key.sample_len()];
    let (first_slice, after_first) = header.split_at_mut(1);
    let pn_slice = &mut after_first[pn_offset - 1..];

    hp_key.decrypt_in_place(sample, &mut first_slice[0], pn_slice).map_err(|_| WireError::CryptoFailed)?;

    Ok(usize::from(first_slice[0] & 0x03) + 1)
}

/// Applies header protection in place to a packet whose header and AEAD ciphertext+tag are written.
///
/// # Errors
/// Returns [`WireError::InvalidPacketNumberLen`], [`WireError::Truncated`], or [`WireError::CryptoFailed`].
pub fn apply_header_protection(
    hp_key: &dyn rq::HeaderProtectionKey,
    packet: &mut [u8],
    pn_offset: usize,
    pn_len: usize,
) -> Result<(), WireError> {
    if !(1..=4).contains(&pn_len) {
        return Err(WireError::InvalidPacketNumberLen);
    }
    if pn_offset < 1 {
        return Err(WireError::Truncated);
    }
    let sample_offset = pn_offset.checked_add(4).ok_or(WireError::Truncated)?;
    let sample_end = sample_offset
        .checked_add(hp_key.sample_len())
        .ok_or(WireError::Truncated)?;
    if packet.len() < sample_end {
        return Err(WireError::Truncated);
    }

    let (header, rest_after_pn) = packet.split_at_mut(sample_offset);
    let sample = &rest_after_pn[..hp_key.sample_len()];
    let (first_slice, after_first) = header.split_at_mut(1);
    let pn_slice = &mut after_first[pn_offset - 1..pn_offset - 1 + pn_len];

    hp_key
        .encrypt_in_place(sample, &mut first_slice[0], pn_slice)
        .map_err(|_| WireError::CryptoFailed)
}

/// Removes header protection and decrypts the payload in place.
///
/// On success, the decrypted payload resides in `&packet[opened.header_len..opened.header_len + opened.payload_len]`.
///
/// # Errors
/// Returns [`WireError`] on truncation, reserved-bit violation, or AEAD authentication failure.
pub fn open_in_place(
    hp_key: &dyn rq::HeaderProtectionKey,
    pkt_key: &dyn rq::PacketKey,
    packet: &mut [u8],
    pn_offset: usize,
    largest_pn: Option<u64>,
) -> Result<OpenedPacket, WireError> {
    let pn_len = remove_header_protection(hp_key, packet, pn_offset)?;
    let first = packet[0];
    let key_phase = (first & 0x80 == 0) && (first & 0x04 != 0);

    let header_len = pn_offset.checked_add(pn_len).ok_or(WireError::Truncated)?;
    // `remove_header_protection` already verified `packet.len() >= pn_offset + 4 + sample_len`,
    // and for QUIC v1 ciphersuites `sample_len == tag_len == 16` with `pn_len <= 4`.
    debug_assert!(packet.len() >= header_len + pkt_key.tag_len());

    let mut truncated_pn = 0u32;
    for &b in &packet[pn_offset..header_len] {
        truncated_pn = (truncated_pn << 8) | u32::from(b);
    }
    let pn = decode_pn(largest_pn, truncated_pn, pn_len);

    let (header, payload_and_tag) = packet.split_at_mut(header_len);
    let plain = pkt_key
        .decrypt_in_place(pn, header, payload_and_tag, None)
        .map_err(|_| WireError::CryptoFailed)?;
    let payload_len = plain.len();

    // RFC 9001 §5.4.1: check reserved bits only after both header and packet protection are removed.
    let reserved_mask = if first & 0x80 != 0 { 0x0c } else { 0x18 };
    if first & reserved_mask != 0 {
        return Err(WireError::ReservedBitsNonZero);
    }

    Ok(OpenedPacket {
        pn,
        pn_len,
        header_len,
        payload_len,
        key_phase,
    })
}

/// Decrypts a 1-RTT packet payload in place after header protection has already been removed.
///
/// Used for RFC 9001 §6 key-phase updates where the caller inspects the unprotected key phase bit
/// to select the current, previous, or next [`rq::PacketKey`].
///
/// # Errors
/// Returns [`WireError`] on truncation, reserved-bit violation, or AEAD authentication failure.
pub fn decrypt_after_hp(
    pkt_key: &dyn rq::PacketKey,
    packet: &mut [u8],
    pn_offset: usize,
    pn_len: usize,
    largest_pn: Option<u64>,
) -> Result<OpenedPacket, WireError> {
    let first = *packet.first().ok_or(WireError::Truncated)?;
    let key_phase = (first & 0x80 == 0) && (first & 0x04 != 0);
    let header_len = pn_offset.checked_add(pn_len).ok_or(WireError::Truncated)?;
    if packet.len() < header_len.saturating_add(pkt_key.tag_len()) {
        return Err(WireError::Truncated);
    }
    let mut truncated_pn = 0u32;
    for &b in &packet[pn_offset..header_len] {
        truncated_pn = (truncated_pn << 8) | u32::from(b);
    }
    let pn = decode_pn(largest_pn, truncated_pn, pn_len);
    let (header, payload_and_tag) = packet.split_at_mut(header_len);
    let plain = pkt_key
        .decrypt_in_place(pn, header, payload_and_tag, None)
        .map_err(|_| WireError::CryptoFailed)?;
    let payload_len = plain.len();
    let reserved_mask = if first & 0x80 != 0 { 0x0c } else { 0x18 };
    if first & reserved_mask != 0 {
        return Err(WireError::ReservedBitsNonZero);
    }
    Ok(OpenedPacket { pn, pn_len, header_len, payload_len, key_phase })
}

/// Encrypts the payload in place, appends the AEAD tag, and applies header protection.
///
/// `packet` must contain the unprotected header in `..pn_offset + pn_len` and plaintext payload
/// in `pn_offset + pn_len..pn_offset + pn_len + payload_len`, with at least `pkt_key.tag_len()`
/// trailing bytes available for the tag. Returns the total protected packet length.
///
/// # Errors
/// Returns [`WireError`] on invalid lengths or encryption failure.
pub fn seal_in_place(
    hp_key: &dyn rq::HeaderProtectionKey,
    pkt_key: &dyn rq::PacketKey,
    packet: &mut [u8],
    pn_offset: usize,
    pn_len: usize,
    pn: u64,
    payload_len: usize,
) -> Result<usize, WireError> {
    if !(1..=4).contains(&pn_len) {
        return Err(WireError::InvalidPacketNumberLen);
    }
    let header_len = pn_offset.checked_add(pn_len).ok_or(WireError::BufferTooShort)?;
    let tag_len = pkt_key.tag_len();
    let payload_end = header_len.checked_add(payload_len).ok_or(WireError::BufferTooShort)?;
    let total_len = payload_end.checked_add(tag_len).ok_or(WireError::BufferTooShort)?;
    if packet.len() < total_len {
        return Err(WireError::BufferTooShort);
    }
    let min_sample_end = pn_offset
        .checked_add(4)
        .and_then(|o| o.checked_add(hp_key.sample_len()))
        .ok_or(WireError::BufferTooShort)?;
    if total_len < min_sample_end {
        return Err(WireError::BufferTooShort);
    }

    {
        let (header, rest) = packet[..total_len].split_at_mut(header_len);
        let (payload, tag_slot) = rest.split_at_mut(payload_len);
        let tag = pkt_key.encrypt_in_place(pn, header, payload, None).map_err(|_| WireError::CryptoFailed)?;
        tag_slot.copy_from_slice(tag.as_ref());
    }

    apply_header_protection(hp_key, &mut packet[..total_len], pn_offset, pn_len)?;
    Ok(total_len)
}

/// Derives QUIC v1 Initial keys for `dcid` and `side` using `suite`.
#[must_use]
pub fn initial_keys_v1(suite: &rq::Suite, dcid: &[u8], side: rq::Side) -> rq::Keys {
    suite.keys(dcid, side, rq::Version::V1)
}

/// Computes the QUIC v1 Retry Integrity Tag (RFC 9001 §5.8) without heap allocation.
///
/// # Errors
/// Returns [`WireError::InvalidCidLen`] or [`WireError::BufferTooShort`] if inputs exceed stack capacity.
pub fn retry_integrity_tag_v1(
    suite: &rq::Suite,
    odcid: &[u8],
    retry_without_tag: &[u8],
) -> Result<[u8; RETRY_TAG_LEN], WireError> {
    if odcid.len() > MAX_CID_LEN {
        return Err(WireError::InvalidCidLen);
    }
    let pseudo_len = 1usize
        .checked_add(odcid.len())
        .and_then(|n| n.checked_add(retry_without_tag.len()))
        .ok_or(WireError::BufferTooShort)?;
    if pseudo_len > MAX_RETRY_PSEUDO_LEN {
        return Err(WireError::BufferTooShort);
    }

    let mut pseudo = [0u8; MAX_RETRY_PSEUDO_LEN];
    pseudo[0] = u8::try_from(odcid.len()).map_err(|_| WireError::InvalidCidLen)?;
    pseudo[1..=odcid.len()].copy_from_slice(odcid);
    pseudo[1 + odcid.len()..pseudo_len].copy_from_slice(retry_without_tag);

    let key = suite.quic.packet_key(
        AeadKey::from(RETRY_INTEGRITY_KEY_V1),
        Iv::from(RETRY_INTEGRITY_NONCE_V1),
    );
    let tag = key.encrypt_in_place(0, &pseudo[..pseudo_len], &mut [], None).map_err(|_| WireError::CryptoFailed)?;
    let mut out = [0u8; RETRY_TAG_LEN];
    out.copy_from_slice(tag.as_ref());
    Ok(out)
}
