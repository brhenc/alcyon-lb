// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! QUIC variable-length integer codec (RFC 9000 §16).

use super::WireError;

/// Maximum value representable in a QUIC variable-length integer (`2^62 - 1`).
pub const MAX_VARINT: u64 = (1u64 << 62) - 1;

/// Encoded byte length (`1`, `2`, `4`, or `8`) for `v`, or `None` if `v > MAX_VARINT`.
#[must_use]
pub const fn encoded_len(v: u64) -> Option<usize> {
    if v < (1u64 << 6) {
        Some(1)
    } else if v < (1u64 << 14) {
        Some(2)
    } else if v < (1u64 << 30) {
        Some(4)
    } else if v <= MAX_VARINT {
        Some(8)
    } else {
        None
    }
}

/// Decodes a QUIC variable-length integer from `buf`, returning `(value, bytes_consumed)`.
///
/// # Errors
/// Returns [`WireError::Truncated`] if `buf` is shorter than the encoded integer.
pub fn decode(buf: &[u8]) -> Result<(u64, usize), WireError> {
    let first = *buf.first().ok_or(WireError::Truncated)?;
    let prefix = first >> 6;
    let len = 1usize << prefix;
    if buf.len() < len {
        return Err(WireError::Truncated);
    }
    let val = match len {
        1 => u64::from(first & 0x3f),
        2 => u64::from(u16::from_be_bytes([first & 0x3f, buf[1]])),
        4 => u64::from(u32::from_be_bytes([first & 0x3f, buf[1], buf[2], buf[3]])),
        8 => u64::from_be_bytes([
            first & 0x3f,
            buf[1],
            buf[2],
            buf[3],
            buf[4],
            buf[5],
            buf[6],
            buf[7],
        ]),
        _ => return Err(WireError::Truncated),
    };
    Ok((val, len))
}

/// Encodes `v` in minimal form into `out`, returning the number of bytes written.
///
/// # Errors
/// Returns [`WireError::VarIntOverflow`] if `v > MAX_VARINT`, or [`WireError::BufferTooShort`]
/// if `out` is too small.
pub fn encode(v: u64, out: &mut [u8]) -> Result<usize, WireError> {
    let len = encoded_len(v).ok_or(WireError::VarIntOverflow)?;
    encode_with_len(v, len, out)
}

/// Encodes `v` using an explicit varint width (`1`, `2`, `4`, or `8` bytes).
///
/// # Errors
/// Returns [`WireError::VarIntOverflow`] if `v` does not fit in `len` bytes or `len` is invalid,
/// or [`WireError::BufferTooShort`] if `out.len() < len`.
#[allow(clippy::cast_possible_truncation)]
pub fn encode_with_len(v: u64, len: usize, out: &mut [u8]) -> Result<usize, WireError> {
    let fits = match len {
        1 => v < (1u64 << 6),
        2 => v < (1u64 << 14),
        4 => v < (1u64 << 30),
        8 => v <= MAX_VARINT,
        _ => false,
    };
    if !fits {
        return Err(WireError::VarIntOverflow);
    }
    if out.len() < len {
        return Err(WireError::BufferTooShort);
    }
    match len {
        1 => {
            out[0] = v as u8;
        }
        2 => {
            let bytes = ((v as u16) | 0x4000).to_be_bytes();
            out[..2].copy_from_slice(&bytes);
        }
        4 => {
            let bytes = ((v as u32) | 0x8000_0000).to_be_bytes();
            out[..4].copy_from_slice(&bytes);
        }
        8 => {
            let bytes = (v | 0xc000_0000_0000_0000).to_be_bytes();
            out[..8].copy_from_slice(&bytes);
        }
        _ => return Err(WireError::VarIntOverflow),
    }
    Ok(len)
}
