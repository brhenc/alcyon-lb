// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! Integers on the wire, and the cursor pair every message goes through.

/// The message ended inside a value, or the value is not a valid encoding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Malformed;

/// Reads the values of one message, front to back.
#[derive(Debug, Clone)]
pub struct Reader<'a> {
    rest: &'a [u8],
}

impl<'a> Reader<'a> {
    #[must_use]
    pub fn new(data: &'a [u8]) -> Self {
        Self { rest: data }
    }

    /// What has not been read yet.
    #[must_use]
    pub fn rest(&self) -> &'a [u8] {
        self.rest
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.rest.is_empty()
    }

    /// The next `n` bytes.
    ///
    /// # Errors
    /// Fewer are left.
    pub fn bytes(&mut self, n: usize) -> Result<&'a [u8], Malformed> {
        let (head, rest) = self.rest.split_at_checked(n).ok_or(Malformed)?;
        self.rest = rest;
        Ok(head)
    }

    /// Moves forward by `n` bytes, or to the end when fewer are left.
    pub fn skip(&mut self, n: usize) {
        self.rest = self.rest.get(n..).unwrap_or(&[]);
    }

    /// A 32-bit integer in network order (update identifiers, expiry delays, integer keys).
    ///
    /// # Errors
    /// Fewer than four bytes are left.
    pub fn u32be(&mut self) -> Result<u32, Malformed> {
        let b = self.bytes(4)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    /// A variable-length integer (`intdecode`). A sum over 64 bits wraps, as there.
    ///
    /// # Errors
    /// The message ends before the integer does, or it has more than ten bytes.
    pub fn varint(&mut self) -> Result<u64, Malformed> {
        let (&first, mut rest) = self.rest.split_first().ok_or(Malformed)?;
        let mut value = u64::from(first);
        if first >= 0xf0 {
            let mut shift = 4;
            loop {
                let (&b, r) = rest.split_first().ok_or(Malformed)?;
                if shift >= 64 {
                    return Err(Malformed);
                }
                rest = r;
                value = value.wrapping_add(u64::from(b) << shift);
                shift += 7;
                if b < 0x80 {
                    break;
                }
            }
        }
        self.rest = rest;
        Ok(value)
    }
}

/// Room kept in front of a message's data for its class, its type and its length, which is
/// only known, and only then encoded, once the data is written.
const HEADER_ROOM: usize = 2 + 5;

/// Appends messages to a buffer. A message is written whole or not at all.
#[derive(Debug)]
pub struct Writer<'b> {
    buf: &'b mut [u8],
    len: usize,
}

impl<'b> Writer<'b> {
    /// Writes from the start of `buf`.
    #[must_use]
    pub fn new(buf: &'b mut [u8]) -> Self {
        Self { buf, len: 0 }
    }

    /// Bytes written so far, all of them whole messages.
    #[must_use]
    pub fn len(&self) -> usize {
        self.len
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    #[must_use]
    pub fn written(&self) -> &[u8] {
        &self.buf[..self.len]
    }

    /// Appends `bytes`, or returns `false` when they do not fit.
    #[must_use]
    pub fn raw(&mut self, bytes: &[u8]) -> bool {
        let mut body = Body { buf: self.buf, at: self.len };
        let fits = body.bytes(bytes).is_some();
        if fits {
            self.len = body.at;
        }
        fits
    }

    /// Appends a message of `class` and `kind` with a length and the data `fill` writes.
    /// Returns `false`, with nothing appended, when it does not fit: like `HAProxy`, this asks
    /// for the longest possible header even when the message ends up with a shorter one.
    #[must_use]
    pub fn message(&mut self, class: u8, kind: u8, fill: impl FnOnce(&mut Body<'_>) -> Option<()>) -> bool {
        let start = self.len;
        let data = start + HEADER_ROOM;
        if data > self.buf.len() {
            return false;
        }
        let mut body = Body { buf: self.buf, at: data };
        if fill(&mut body).is_none() {
            return false;
        }
        let end = body.at;
        let mut head = Body { buf: &mut self.buf[..data], at: start };
        let fits = head.bytes(&[class, kind]).is_some() && head.varint((end - data) as u64).is_some();
        if fits {
            let head_end = head.at;
            self.buf.copy_within(data..end, head_end);
            self.len = head_end + (end - data);
        }
        fits
    }
}

/// The data of a message being written. Every method returns `None` when there is no room.
#[derive(Debug)]
pub struct Body<'b> {
    buf: &'b mut [u8],
    at: usize,
}

impl Body<'_> {
    #[must_use]
    pub fn bytes(&mut self, bytes: &[u8]) -> Option<()> {
        self.buf.get_mut(self.at..)?.get_mut(..bytes.len())?.copy_from_slice(bytes);
        self.at += bytes.len();
        Some(())
    }

    #[must_use]
    pub fn u32be(&mut self, v: u32) -> Option<()> {
        self.bytes(&v.to_be_bytes())
    }

    /// `encode_varint`: one byte under 240, otherwise four bits then seven bits at a time.
    #[must_use]
    #[allow(clippy::cast_possible_truncation)] // the low bits are what each byte carries
    pub fn varint(&mut self, v: u64) -> Option<()> {
        let mut out = [0u8; 10];
        let mut n = 1;
        if v < 0xf0 {
            out[0] = v as u8;
        } else {
            out[0] = v as u8 | 0xf0;
            let mut v = (v - 0xf0) >> 4;
            while v >= 0x80 {
                out[n] = v as u8 | 0x80;
                n += 1;
                v = (v - 0x80) >> 7;
            }
            out[n] = v as u8;
            n += 1;
        }
        self.bytes(&out[..n])
    }
}

/// How many bytes [`Body::varint`] takes for `v`.
#[must_use]
pub fn varint_len(v: u64) -> usize {
    let mut n = 1;
    if v >= 0xf0 {
        n += 1;
        let mut v = (v - 0xf0) >> 4;
        while v >= 0x80 {
            n += 1;
            v = (v - 0x80) >> 7;
        }
    }
    n
}
