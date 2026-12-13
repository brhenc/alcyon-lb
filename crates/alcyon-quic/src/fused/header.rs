// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! QUIC v1 long and short packet header parse/encode (RFC 9000 §17).

use super::varint;
use super::WireError;

/// QUIC version 1 (RFC 9000).
pub const QUIC_VERSION_1: u32 = 0x0000_0001;

/// Maximum Connection ID length in QUIC v1 (RFC 9000 §17.2).
pub const MAX_CID_LEN: usize = 20;

/// Retry integrity tag length in bytes (RFC 9001 §5.8).
pub const RETRY_TAG_LEN: usize = 16;

/// Long header packet types (RFC 9000 §17.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LongPacketType {
    Initial,
    ZeroRtt,
    Handshake,
    Retry,
}

impl LongPacketType {
    const fn to_bits(self) -> u8 {
        match self {
            Self::Initial => 0x00,
            Self::ZeroRtt => 0x10,
            Self::Handshake => 0x20,
            Self::Retry => 0x30,
        }
    }

    const fn from_bits(first_byte: u8) -> Self {
        match (first_byte & 0x30) >> 4 {
            0 => Self::Initial,
            1 => Self::ZeroRtt,
            2 => Self::Handshake,
            _ => Self::Retry,
        }
    }
}

/// Parsed QUIC long header with borrowed slices into the datagram.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LongHeader<'a> {
    pub first_byte: u8,
    pub packet_type: LongPacketType,
    pub version: u32,
    pub dcid: &'a [u8],
    pub scid: &'a [u8],
    pub token: &'a [u8],
    /// Offset of the packet number field (0 for Retry).
    pub pn_offset: usize,
    /// Value of the `Length` field (PN + ciphertext + tag; 0 for Retry).
    pub payload_len: usize,
    /// End offset of this packet within the input buffer (supports coalesced packets).
    pub packet_end: usize,
    /// Integrity tag for Retry packets (`None` for non-Retry).
    pub retry_tag: Option<[u8; RETRY_TAG_LEN]>,
}

/// Parsed QUIC short (1-RTT) header with borrowed DCID.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShortHeader<'a> {
    pub first_byte: u8,
    pub dcid: &'a [u8],
    pub pn_offset: usize,
    pub packet_end: usize,
}

/// Parsed QUIC packet header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PacketHeader<'a> {
    Long(LongHeader<'a>),
    Short(ShortHeader<'a>),
}

/// Parses a QUIC long or short header from `buf`.
///
/// `local_cid_len` is used only for short headers (RFC 9000 §17.3.1).
///
/// # Errors
/// Returns a [`WireError`] on truncation, invalid fixed bit, or invalid CID length.
pub fn parse_header(buf: &[u8], local_cid_len: usize) -> Result<PacketHeader<'_>, WireError> {
    let first = *buf.first().ok_or(WireError::Truncated)?;
    if first & 0x80 != 0 {
        parse_long_header(buf, first).map(PacketHeader::Long)
    } else {
        parse_short_header(buf, first, local_cid_len).map(PacketHeader::Short)
    }
}

fn parse_long_header(buf: &[u8], first: u8) -> Result<LongHeader<'_>, WireError> {
    if buf.len() < 6 {
        return Err(WireError::Truncated);
    }
    let version = u32::from_be_bytes([buf[1], buf[2], buf[3], buf[4]]);
    if version != 0 && (first & 0x40) == 0 {
        return Err(WireError::InvalidFixedBit);
    }

    let mut pos = 5usize;
    let dcid_len = usize::from(*buf.get(pos).ok_or(WireError::Truncated)?);
    pos += 1;
    if version == QUIC_VERSION_1 && dcid_len > MAX_CID_LEN {
        return Err(WireError::InvalidCidLen);
    }
    let dcid_end = pos.checked_add(dcid_len).ok_or(WireError::Truncated)?;
    let dcid = buf.get(pos..dcid_end).ok_or(WireError::Truncated)?;
    pos = dcid_end;

    let scid_len = usize::from(*buf.get(pos).ok_or(WireError::Truncated)?);
    pos += 1;
    if version == QUIC_VERSION_1 && scid_len > MAX_CID_LEN {
        return Err(WireError::InvalidCidLen);
    }
    let scid_end = pos.checked_add(scid_len).ok_or(WireError::Truncated)?;
    let scid = buf.get(pos..scid_end).ok_or(WireError::Truncated)?;
    pos = scid_end;

    let packet_type = LongPacketType::from_bits(first);
    if packet_type == LongPacketType::Retry {
        let tag_start = buf.len().checked_sub(RETRY_TAG_LEN).ok_or(WireError::Truncated)?;
        if tag_start < pos {
            return Err(WireError::Truncated);
        }
        let token = &buf[pos..tag_start];
        let mut retry_tag = [0u8; RETRY_TAG_LEN];
        retry_tag.copy_from_slice(&buf[tag_start..]);
        return Ok(LongHeader {
            first_byte: first,
            packet_type,
            version,
            dcid,
            scid,
            token,
            pn_offset: 0,
            payload_len: 0,
            packet_end: buf.len(),
            retry_tag: Some(retry_tag),
        });
    }

    let token = if packet_type == LongPacketType::Initial {
        let (tok_len_u64, consumed) = varint::decode(buf.get(pos..).ok_or(WireError::Truncated)?)?;
        pos += consumed;
        let tok_len = usize::try_from(tok_len_u64).map_err(|_| WireError::Truncated)?;
        let tok_end = pos.checked_add(tok_len).ok_or(WireError::Truncated)?;
        let tok = buf.get(pos..tok_end).ok_or(WireError::Truncated)?;
        pos = tok_end;
        tok
    } else {
        &[]
    };

    let (len_u64, consumed) = varint::decode(buf.get(pos..).ok_or(WireError::Truncated)?)?;
    pos += consumed;
    let payload_len = usize::try_from(len_u64).map_err(|_| WireError::Truncated)?;
    let pn_offset = pos;
    let packet_end = pn_offset.checked_add(payload_len).ok_or(WireError::Truncated)?;
    if packet_end > buf.len() {
        return Err(WireError::Truncated);
    }

    Ok(LongHeader {
        first_byte: first,
        packet_type,
        version,
        dcid,
        scid,
        token,
        pn_offset,
        payload_len,
        packet_end,
        retry_tag: None,
    })
}

fn parse_short_header(
    buf: &[u8],
    first: u8,
    local_cid_len: usize,
) -> Result<ShortHeader<'_>, WireError> {
    if (first & 0x40) == 0 {
        return Err(WireError::InvalidFixedBit);
    }
    if local_cid_len > MAX_CID_LEN {
        return Err(WireError::InvalidCidLen);
    }
    let pn_offset = 1usize.checked_add(local_cid_len).ok_or(WireError::Truncated)?;
    let dcid = buf.get(1..pn_offset).ok_or(WireError::Truncated)?;
    Ok(ShortHeader {
        first_byte: first,
        dcid,
        pn_offset,
        packet_end: buf.len(),
    })
}

/// Writes the least-significant `pn_len` bytes of `pn` in big-endian order into `out[..pn_len]`.
fn write_pn(pn: u64, pn_len: usize, out: &mut [u8]) -> Result<(), WireError> {
    if !(1..=4).contains(&pn_len) {
        return Err(WireError::InvalidPacketNumberLen);
    }
    if out.len() < pn_len {
        return Err(WireError::BufferTooShort);
    }
    let be = pn.to_be_bytes();
    out[..pn_len].copy_from_slice(&be[8 - pn_len..]);
    Ok(())
}

/// Encodes an unprotected QUIC long header (Initial, 0-RTT, or Handshake) into `out`.
///
/// Returns `(header_len, pn_offset)`.
///
/// # Errors
/// Returns a [`WireError`] on invalid arguments or insufficient output space.
#[allow(clippy::too_many_arguments)]
pub fn encode_long_header(
    packet_type: LongPacketType,
    version: u32,
    dcid: &[u8],
    scid: &[u8],
    token: &[u8],
    pn: u64,
    pn_len: usize,
    payload_and_tag_len: usize,
    out: &mut [u8],
) -> Result<(usize, usize), WireError> {
    if packet_type == LongPacketType::Retry {
        return Err(WireError::ProtocolViolation);
    }
    if !(1..=4).contains(&pn_len) {
        return Err(WireError::InvalidPacketNumberLen);
    }
    if dcid.len() > MAX_CID_LEN || scid.len() > MAX_CID_LEN {
        return Err(WireError::InvalidCidLen);
    }
    if packet_type != LongPacketType::Initial && !token.is_empty() {
        return Err(WireError::ProtocolViolation);
    }

    let length_val = u64::try_from(
        pn_len.checked_add(payload_and_tag_len).ok_or(WireError::VarIntOverflow)?,
    )
    .map_err(|_| WireError::VarIntOverflow)?;
    let length_varint_len = varint::encoded_len(length_val).ok_or(WireError::VarIntOverflow)?;

    let token_varint_len = if packet_type == LongPacketType::Initial {
        let tok_u64 = u64::try_from(token.len()).map_err(|_| WireError::VarIntOverflow)?;
        varint::encoded_len(tok_u64).ok_or(WireError::VarIntOverflow)?
    } else {
        0
    };

    let fixed_len = 1 + 4 + 1 + dcid.len() + 1 + scid.len();
    let pn_offset = fixed_len
        + token_varint_len
        + if packet_type == LongPacketType::Initial { token.len() } else { 0 }
        + length_varint_len;
    let header_len = pn_offset + pn_len;
    if out.len() < header_len {
        return Err(WireError::BufferTooShort);
    }

    let pn_bits = u8::try_from(pn_len - 1).map_err(|_| WireError::InvalidPacketNumberLen)?;
    let dcid_len_u8 = u8::try_from(dcid.len()).map_err(|_| WireError::InvalidCidLen)?;
    let scid_len_u8 = u8::try_from(scid.len()).map_err(|_| WireError::InvalidCidLen)?;

    out[0] = 0xc0 | packet_type.to_bits() | pn_bits;
    out[1..5].copy_from_slice(&version.to_be_bytes());
    let mut pos = 5;
    out[pos] = dcid_len_u8;
    pos += 1;
    out[pos..pos + dcid.len()].copy_from_slice(dcid);
    pos += dcid.len();

    out[pos] = scid_len_u8;
    pos += 1;
    out[pos..pos + scid.len()].copy_from_slice(scid);
    pos += scid.len();

    if packet_type == LongPacketType::Initial {
        let n = varint::encode(token.len() as u64, &mut out[pos..])?;
        pos += n;
        out[pos..pos + token.len()].copy_from_slice(token);
        pos += token.len();
    }

    let n = varint::encode(length_val, &mut out[pos..])?;
    pos += n;
    debug_assert_eq!(pos, pn_offset);

    write_pn(pn, pn_len, &mut out[pos..pos + pn_len])?;
    Ok((header_len, pn_offset))
}

/// Encodes an unprotected QUIC short (1-RTT) header into `out`.
///
/// Returns `(header_len, pn_offset)`.
///
/// # Errors
/// Returns a [`WireError`] on invalid arguments or insufficient output space.
pub fn encode_short_header(
    spin: bool,
    key_phase: bool,
    dcid: &[u8],
    pn: u64,
    pn_len: usize,
    out: &mut [u8],
) -> Result<(usize, usize), WireError> {
    if !(1..=4).contains(&pn_len) {
        return Err(WireError::InvalidPacketNumberLen);
    }
    if dcid.len() > MAX_CID_LEN {
        return Err(WireError::InvalidCidLen);
    }
    let pn_offset = 1 + dcid.len();
    let header_len = pn_offset + pn_len;
    if out.len() < header_len {
        return Err(WireError::BufferTooShort);
    }

    let pn_bits = u8::try_from(pn_len - 1).map_err(|_| WireError::InvalidPacketNumberLen)?;
    let mut first = 0x40 | pn_bits;
    if spin {
        first |= 0x20;
    }
    if key_phase {
        first |= 0x04;
    }
    out[0] = first;
    out[1..pn_offset].copy_from_slice(dcid);
    write_pn(pn, pn_len, &mut out[pn_offset..header_len])?;
    Ok((header_len, pn_offset))
}

/// Encodes a QUIC Retry packet header + token (without the 16-byte integrity tag) into `out`.
///
/// Returns the number of bytes written.
///
/// # Errors
/// Returns a [`WireError`] on invalid CID lengths or insufficient output space.
pub fn encode_retry_without_tag(
    version: u32,
    dcid: &[u8],
    scid: &[u8],
    token: &[u8],
    out: &mut [u8],
) -> Result<usize, WireError> {
    if dcid.len() > MAX_CID_LEN || scid.len() > MAX_CID_LEN {
        return Err(WireError::InvalidCidLen);
    }
    let total = 1 + 4 + 1 + dcid.len() + 1 + scid.len() + token.len();
    if out.len() < total {
        return Err(WireError::BufferTooShort);
    }

    let dcid_len_u8 = u8::try_from(dcid.len()).map_err(|_| WireError::InvalidCidLen)?;
    let scid_len_u8 = u8::try_from(scid.len()).map_err(|_| WireError::InvalidCidLen)?;

    out[0] = 0xc0 | LongPacketType::Retry.to_bits();
    out[1..5].copy_from_slice(&version.to_be_bytes());
    let mut pos = 5;
    out[pos] = dcid_len_u8;
    pos += 1;
    out[pos..pos + dcid.len()].copy_from_slice(dcid);
    pos += dcid.len();
    out[pos] = scid_len_u8;
    pos += 1;
    out[pos..pos + scid.len()].copy_from_slice(scid);
    pos += scid.len();
    out[pos..pos + token.len()].copy_from_slice(token);
    Ok(total)
}
