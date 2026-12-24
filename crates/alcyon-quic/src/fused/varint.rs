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
#[inline]
pub fn decode(buf: &[u8]) -> Result<(u64, usize), WireError> {
    // One and two bytes, nearly every integer of a frame, without a call (T672).
    match *buf {
        [a, ..] if a < 0x40 => Ok((u64::from(a), 1)),
        [a, b, ..] if a < 0x80 => Ok((u64::from(u16::from_be_bytes([a & 0x3f, b])), 2)),
        _ => decode_any(buf),
    }
}

/// [`decode`] for every width.
fn decode_any(buf: &[u8]) -> Result<(u64, usize), WireError> {
    let first = *buf.first().ok_or(WireError::Truncated)?;
    let prefix = first >> 6;
    let len = 1usize << prefix;
    if buf.len() < len {
        return Err(WireError::Truncated);
    }
    let val = match first >> 6 {
        0 => u64::from(first & 0x3f),
        1 => u64::from(u16::from_be_bytes([first & 0x3f, buf[1]])),
        2 => u64::from(u32::from_be_bytes([first & 0x3f, buf[1], buf[2], buf[3]])),
        _ => u64::from_be_bytes([
            first & 0x3f,
            buf[1],
            buf[2],
            buf[3],
            buf[4],
            buf[5],
            buf[6],
            buf[7],
        ]),
    };
    Ok((val, len))
}

/// Encodes `v` in minimal form into `out`, returning the number of bytes written.
///
/// # Errors
/// Returns [`WireError::VarIntOverflow`] if `v > MAX_VARINT`, or [`WireError::BufferTooShort`]
/// if `out` is too small.
#[inline]
pub fn encode(v: u64, out: &mut [u8]) -> Result<usize, WireError> {
    // As in `decode`: the short forms in the caller (T672).
    match out {
        [a, ..] if v < (1 << 6) => {
            *a = v.to_le_bytes()[0];
            Ok(1)
        }
        [a, b, ..] if v < (1 << 14) => {
            let [lo, hi, ..] = v.to_le_bytes();
            (*a, *b) = (hi | 0x40, lo);
            Ok(2)
        }
        _ => encode_any(v, out),
    }
}

/// [`encode`] for every width.
fn encode_any(v: u64, out: &mut [u8]) -> Result<usize, WireError> {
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
    match len {
        1 if v < (1u64 << 6) => {
            if out.is_empty() {
                return Err(WireError::BufferTooShort);
            }
            out[0] = v as u8;
        }
        2 if v < (1u64 << 14) => {
            if out.len() < 2 {
                return Err(WireError::BufferTooShort);
            }
            out[..2].copy_from_slice(&((v as u16) | 0x4000).to_be_bytes());
        }
        4 if v < (1u64 << 30) => {
            if out.len() < 4 {
                return Err(WireError::BufferTooShort);
            }
            out[..4].copy_from_slice(&((v as u32) | 0x8000_0000).to_be_bytes());
        }
        8 if v <= MAX_VARINT => {
            if out.len() < 8 {
                return Err(WireError::BufferTooShort);
            }
            out[..8].copy_from_slice(&(v | 0xc000_0000_0000_0000).to_be_bytes());
        }
        _ => return Err(WireError::VarIntOverflow),
    }
    Ok(len)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The short forms answer as the general code does: value, length and error, at every
    /// width's edges and in every buffer too short for them.
    #[test]
    fn the_short_forms_answer_as_the_general_code() {
        for v in [0, 1, 0x3e, 0x3f, 0x40, 0x41, 0xff, 0x100, 0x3ffe, 0x3fff, 0x4000, (1 << 30) - 1, 1 << 30, MAX_VARINT, MAX_VARINT + 1, u64::MAX] {
            for room in 0..=9 {
                let (mut a, mut b) = ([0xaau8; 9], [0xaau8; 9]);
                let n = encode(v, &mut a[..room]);
                assert_eq!(n, encode_any(v, &mut b[..room]), "{v:#x} in {room}");
                assert_eq!(a, b, "{v:#x} in {room}");
                if let Ok(n) = n {
                    assert_eq!(decode(&a[..n]), Ok((v, n)));
                }
            }
        }
        for first in 0..=255u8 {
            let b = [first, 0x81, 0x02, 0x83, 0x04, 0x85, 0x06, 0x87, 0x08];
            for len in 0..=9 {
                assert_eq!(decode(&b[..len]), decode_any(&b[..len]), "{first:#x} in {len}");
            }
        }
    }
}
