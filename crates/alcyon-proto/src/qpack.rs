// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

use crate::h3::H3Error;
use crate::hpack::{decode_huffman_into, decode_integer, DecodedFields};
use crate::htx::HeaderField;

pub const STATIC_TABLE: [(&str, &str); 99] = [
    (":authority", ""),
    (":path", "/"),
    ("age", "0"),
    ("content-disposition", ""),
    ("content-length", "0"),
    ("cookie", ""),
    ("date", ""),
    ("etag", ""),
    ("if-modified-since", ""),
    ("if-none-match", ""),
    ("last-modified", ""),
    ("link", ""),
    ("location", ""),
    ("referer", ""),
    ("set-cookie", ""),
    (":method", "CONNECT"),
    (":method", "DELETE"),
    (":method", "GET"),
    (":method", "HEAD"),
    (":method", "OPTIONS"),
    (":method", "POST"),
    (":method", "PUT"),
    (":scheme", "http"),
    (":scheme", "https"),
    (":status", "103"),
    (":status", "200"),
    (":status", "304"),
    (":status", "404"),
    (":status", "503"),
    ("accept", "*/*"),
    ("accept", "application/dns-message"),
    ("accept-encoding", "gzip, deflate, br"),
    ("accept-ranges", "bytes"),
    ("access-control-allow-headers", "cache-control"),
    ("access-control-allow-headers", "content-type"),
    ("access-control-allow-origin", "*"),
    ("cache-control", "max-age=0"),
    ("cache-control", "max-age=2592000"),
    ("cache-control", "max-age=604800"),
    ("cache-control", "no-cache"),
    ("cache-control", "no-store"),
    ("cache-control", "public, max-age=31536000"),
    ("content-encoding", "br"),
    ("content-encoding", "gzip"),
    ("content-type", "application/dns-message"),
    ("content-type", "application/javascript"),
    ("content-type", "application/json"),
    ("content-type", "application/x-www-form-urlencoded"),
    ("content-type", "image/gif"),
    ("content-type", "image/jpeg"),
    ("content-type", "image/png"),
    ("content-type", "text/css"),
    ("content-type", "text/html; charset=utf-8"),
    ("content-type", "text/plain"),
    ("content-type", "text/plain;charset=utf-8"),
    ("range", "bytes=0-"),
    ("strict-transport-security", "max-age=31536000"),
    ("strict-transport-security", "max-age=31536000; includesubdomains"),
    ("strict-transport-security", "max-age=31536000; includesubdomains; preload"),
    ("vary", "accept-encoding"),
    ("vary", "origin"),
    ("x-content-type-options", "nosniff"),
    ("x-xss-protection", "1; mode=block"),
    (":status", "100"),
    (":status", "204"),
    (":status", "206"),
    (":status", "302"),
    (":status", "400"),
    (":status", "403"),
    (":status", "421"),
    (":status", "425"),
    (":status", "500"),
    ("accept-language", ""),
    ("access-control-allow-credentials", "FALSE"),
    ("access-control-allow-credentials", "TRUE"),
    ("access-control-allow-headers", "*"),
    ("access-control-allow-methods", "get"),
    ("access-control-allow-methods", "get, post, options"),
    ("access-control-allow-methods", "options"),
    ("access-control-expose-headers", "content-length"),
    ("access-control-request-headers", "content-type"),
    ("access-control-request-method", "get"),
    ("access-control-request-method", "post"),
    ("alt-svc", "clear"),
    ("authorization", ""),
    ("content-security-policy", "script-src 'none'; object-src 'none'; base-uri 'none'"),
    ("early-data", "1"),
    ("expect-ct", ""),
    ("forwarded", ""),
    ("if-range", ""),
    ("origin", ""),
    ("purpose", "prefetch"),
    ("server", ""),
    ("timing-allow-origin", "*"),
    ("upgrade-insecure-requests", "1"),
    ("user-agent", ""),
    ("x-forwarded-for", ""),
    ("x-frame-options", "deny"),
    ("x-frame-options", "sameorigin"),
];

/// Decodes a field section with the static table and literals only (Alcyon advertises a
/// dynamic table capacity of 0, as `HAProxy` does), into fields it allocates.
///
/// # Errors
/// [`H3Error::QpackDecompressionFailed`] as [`decode_qpack_static_into`].
pub fn decode_qpack_static(block: &[u8]) -> Result<Vec<HeaderField>, H3Error> {
    let mut out = DecodedFields::default();
    decode_qpack_static_into(block, &mut out)?;
    Ok(out.to_fields())
}

/// Decodes a field section into `out` (memory the caller keeps from one section to the
/// next, T437; cleared first): static references and literals only. A Required Insert Count
/// that is not 0, any dynamic or post-base reference, a static index past the table, a
/// truncated or bad Huffman string, or more than [`crate::hpack::MAX_DECODED_FIELDS`] fields
/// is `QPACK_DECOMPRESSION_FAILED`, as `HAProxy`'s `qpack_decode_fs` (`qpack-dec.c:302-466`).
/// The strings are kept as the octets they stand for (E1): the field checks read bytes, a
/// name that is not a token (one with a byte that is not UTF-8, T454) is a message error on
/// its stream, not a connection error.
///
/// # Errors
/// [`H3Error::QpackDecompressionFailed`].
pub fn decode_qpack_static_into(block: &[u8], out: &mut DecodedFields) -> Result<(), H3Error> {
    const FAIL: H3Error = H3Error::QpackDecompressionFailed;
    out.clear();
    if block.is_empty() {
        return Ok(());
    }
    let mut offset = 0;
    // Required Insert Count (8+): not 0 is a connection error (RFC 9204 section 2.2.3).
    if decode_integer(8, block, &mut offset).map_err(|_| FAIL)? != 0 {
        return Err(FAIL);
    }
    // Delta Base (7+), of no use without a dynamic table.
    decode_integer(7, block, &mut offset).map_err(|_| FAIL)?;
    let mut count = 0usize;
    while offset < block.len() {
        // T358 #5: at most 201 field lines, as HAProxy's decoder (src/qpack-dec.c:316-320: a
        // list of `tune.max_http_hdr * 2` = 202 entries, the last one kept for the end marker)
        // and Alcyon's HPACK.
        if count >= crate::hpack::MAX_DECODED_FIELDS {
            return Err(FAIL);
        }
        count += 1;
        let b = block[offset];
        let (start, text, huff) = out.begin_field();
        let mid = if (b & 0xc0) == 0xc0 {
            // Indexed Field Line, static (1 T=1 index(6+)).
            let (name, value) = static_entry(decode_integer(6, block, &mut offset).map_err(|_| FAIL)?)?;
            text.extend_from_slice(name.as_bytes());
            let mid = pos(text);
            text.extend_from_slice(value.as_bytes());
            mid
        } else if (b & 0xd0) == 0x50 {
            // Literal Field Line with Name Reference, static (0 1 N T=1 index(4+)), N either way.
            let (name, _) = static_entry(decode_integer(4, block, &mut offset).map_err(|_| FAIL)?)?;
            text.extend_from_slice(name.as_bytes());
            let mid = pos(text);
            push_string(block, &mut offset, 7, text, huff)?;
            mid
        } else if (b & 0xe0) == 0x20 {
            // Literal Field Line with Literal Name (0 0 1 N H len(3+)).
            push_string(block, &mut offset, 3, text, huff)?;
            let mid = pos(text);
            push_string(block, &mut offset, 7, text, huff)?;
            mid
        } else {
            // Dynamic references (indexed, name reference with T=0) and post-base ones.
            return Err(FAIL);
        };
        out.end_field(start, mid);
    }
    Ok(())
}

fn pos(text: &[u8]) -> u32 {
    u32::try_from(text.len()).unwrap_or(u32::MAX)
}

/// The static table's entry `idx`.
fn static_entry(idx: usize) -> Result<(&'static str, &'static str), H3Error> {
    STATIC_TABLE.get(idx).copied().ok_or(H3Error::QpackDecompressionFailed)
}

/// Appends the string literal at `*offset` (its length an integer of `prefix` bits, the bit
/// above them the Huffman flag, RFC 9204 section 4.1.2) to `text`, as octets.
fn push_string(block: &[u8], offset: &mut usize, prefix: u8, text: &mut Vec<u8>, huff: &mut Vec<u8>) -> Result<(), H3Error> {
    const FAIL: H3Error = H3Error::QpackDecompressionFailed;
    let first = *block.get(*offset).ok_or(FAIL)?;
    let is_huffman = first & (1 << prefix) != 0;
    let len = decode_integer(prefix, block, offset).map_err(|_| FAIL)?;
    let raw = block.get(*offset..offset.saturating_add(len)).ok_or(FAIL)?;
    *offset += len;
    if is_huffman {
        huff.clear();
        decode_huffman_into(raw, huff).map_err(|_| FAIL)?;
        text.extend_from_slice(huff);
    } else {
        text.extend_from_slice(raw);
    }
    Ok(())
}

/// A QPACK prefixed integer at the start of `buf` (RFC 9204 section 4.1.1): its value and
/// its length, `Ok(None)` when it has not fully arrived.
///
/// # Errors
/// An integer past 62 bits.
fn prefixed_int(buf: &[u8], prefix: u8) -> Result<Option<(u64, usize)>, ()> {
    let Some(&first) = buf.first() else { return Ok(None) };
    let max = (1u64 << prefix) - 1;
    let v = u64::from(first) & max;
    if v < max {
        return Ok(Some((v, 1)));
    }
    let mut v = max;
    for (i, &b) in buf[1..].iter().enumerate() {
        // Nine continuation bytes carry 63 bits: the most a 62-bit value needs.
        if i >= 9 {
            return Err(());
        }
        v += u64::from(b & 0x7f) << (7 * i);
        if b & 0x80 == 0 {
            return Ok(Some((v, i + 2)));
        }
    }
    Ok(None)
}

/// What the client's encoder stream may carry to a decoder whose dynamic table capacity is
/// 0 (RFC 9204 section 4.3): `Set Dynamic Table Capacity` to 0, nothing else. Consumes the
/// complete instructions at the start of `buf` and returns how many bytes they took.
///
/// # Errors
/// `QPACK_ENCODER_STREAM_ERROR` for a capacity that is not 0 or any insertion or duplicate,
/// as `HAProxy`'s `qpack_decode_enc` (`qpack-dec.c:155-177`; measured on 3.5-dev7: capacity 5
/// and an insertion with a literal name both close the connection with 0x201).
pub fn decode_encoder_stream(buf: &[u8]) -> Result<usize, H3Error> {
    let mut used = 0;
    while used < buf.len() {
        if buf[used] & 0xe0 != 0x20 {
            return Err(H3Error::QpackEncoderStreamError);
        }
        match prefixed_int(&buf[used..], 5) {
            Ok(Some((0, n))) => used += n,
            Ok(None) => break,
            Ok(Some(_)) | Err(()) => return Err(H3Error::QpackEncoderStreamError),
        }
    }
    Ok(used)
}

/// What the client's decoder stream may carry to an encoder that never inserts (RFC 9204
/// section 4.4): `Section Acknowledgment` and `Stream Cancellation`, skipped as `HAProxy`'s
/// `qpack_decode_dec` skips them (measured: the connection goes on). Returns the bytes the
/// complete instructions at the start of `buf` took.
///
/// # Errors
/// `QPACK_DECODER_STREAM_ERROR` for an `Insert Count Increment` (measured on 3.5-dev7: 0x202)
/// or an integer past 62 bits.
pub fn decode_decoder_stream(buf: &[u8]) -> Result<usize, H3Error> {
    let mut used = 0;
    while used < buf.len() {
        let b = buf[used];
        let prefix = if b & 0x80 != 0 {
            7
        } else if b & 0x40 != 0 {
            6
        } else {
            return Err(H3Error::QpackDecoderStreamError);
        };
        match prefixed_int(&buf[used..], prefix) {
            Ok(Some((_, n))) => used += n,
            Ok(None) => break,
            Err(()) => return Err(H3Error::QpackDecoderStreamError),
        }
    }
    Ok(used)
}

/// How the static encoder writes one field: the static entry matching both name and value,
/// the first entry with the name, or neither.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StaticRef {
    Full(usize),
    Name(usize),
    None,
}

/// The static reference for `name` (lowercase) and `value`: the lowest index matching both,
/// else the lowest matching the name (what a linear scan of the table finds).
#[must_use]
pub fn static_ref(name: &str, value: &str) -> StaticRef {
    static_ref_octets(name, value.as_bytes())
}

/// [`static_ref`] of a value that is octets (a response field as the server sent it, E2).
#[must_use]
pub fn static_ref_octets(name: &str, value: &[u8]) -> StaticRef {
    static_ref_bytes(name.as_bytes(), value)
}

/// [`static_ref_octets`] of a name that is bytes (a token: what a response head holds, T581).
#[must_use]
pub fn static_ref_bytes(name: &[u8], value: &[u8]) -> StaticRef {
    static_match(name, value)
}

/// [`static_ref_bytes`]: a `match` on the name's length and first byte, one comparison of
/// constant length per name of that pair, then the run's values compared in table order, each
/// a comparison of constant length too: no `memcmp` call, where the binary search over a
/// sorted copy of the table made one per probe (H3-D1; HPACK's `static_name_run`, T550 Q3).
/// Generated from `STATIC_TABLE`; `tests::the_static_match_is_the_table_scan` holds it to the
/// table.
#[rustfmt::skip]
fn static_match(name: &[u8], value: &[u8]) -> StaticRef {
    let Some(&first) = name.first() else { return StaticRef::None };
    match (name.len(), first) {
        (3, b'a') if name == b"age" => if value == b"0" { StaticRef::Full(2) } else { StaticRef::Name(2) },
        (4, b'd') if name == b"date" => if value == b"" { StaticRef::Full(6) } else { StaticRef::Name(6) },
        (4, b'e') if name == b"etag" => if value == b"" { StaticRef::Full(7) } else { StaticRef::Name(7) },
        (4, b'l') if name == b"link" => if value == b"" { StaticRef::Full(11) } else { StaticRef::Name(11) },
        (4, b'v') if name == b"vary" => {
            if value == b"accept-encoding" {
                StaticRef::Full(59)
            } else if value == b"origin" {
                StaticRef::Full(60)
            } else {
                StaticRef::Name(59)
            }
        }
        (5, b':') if name == b":path" => if value == b"/" { StaticRef::Full(1) } else { StaticRef::Name(1) },
        (5, b'r') if name == b"range" => if value == b"bytes=0-" { StaticRef::Full(55) } else { StaticRef::Name(55) },
        (6, b'a') if name == b"accept" => {
            if value == b"*/*" {
                StaticRef::Full(29)
            } else if value == b"application/dns-message" {
                StaticRef::Full(30)
            } else {
                StaticRef::Name(29)
            }
        }
        (6, b'c') if name == b"cookie" => if value == b"" { StaticRef::Full(5) } else { StaticRef::Name(5) },
        (6, b'o') if name == b"origin" => if value == b"" { StaticRef::Full(90) } else { StaticRef::Name(90) },
        (6, b's') if name == b"server" => if value == b"" { StaticRef::Full(92) } else { StaticRef::Name(92) },
        (7, b':') if name == b":method" => {
            if value == b"CONNECT" {
                StaticRef::Full(15)
            } else if value == b"DELETE" {
                StaticRef::Full(16)
            } else if value == b"GET" {
                StaticRef::Full(17)
            } else if value == b"HEAD" {
                StaticRef::Full(18)
            } else if value == b"OPTIONS" {
                StaticRef::Full(19)
            } else if value == b"POST" {
                StaticRef::Full(20)
            } else if value == b"PUT" {
                StaticRef::Full(21)
            } else {
                StaticRef::Name(15)
            }
        }
        (7, b':') if name == b":scheme" => {
            if value == b"http" {
                StaticRef::Full(22)
            } else if value == b"https" {
                StaticRef::Full(23)
            } else {
                StaticRef::Name(22)
            }
        }
        (7, b':') if name == b":status" => {
            if value == b"103" {
                StaticRef::Full(24)
            } else if value == b"200" {
                StaticRef::Full(25)
            } else if value == b"304" {
                StaticRef::Full(26)
            } else if value == b"404" {
                StaticRef::Full(27)
            } else if value == b"503" {
                StaticRef::Full(28)
            } else if value == b"100" {
                StaticRef::Full(63)
            } else if value == b"204" {
                StaticRef::Full(64)
            } else if value == b"206" {
                StaticRef::Full(65)
            } else if value == b"302" {
                StaticRef::Full(66)
            } else if value == b"400" {
                StaticRef::Full(67)
            } else if value == b"403" {
                StaticRef::Full(68)
            } else if value == b"421" {
                StaticRef::Full(69)
            } else if value == b"425" {
                StaticRef::Full(70)
            } else if value == b"500" {
                StaticRef::Full(71)
            } else {
                StaticRef::Name(24)
            }
        }
        (7, b'a') if name == b"alt-svc" => if value == b"clear" { StaticRef::Full(83) } else { StaticRef::Name(83) },
        (7, b'p') if name == b"purpose" => if value == b"prefetch" { StaticRef::Full(91) } else { StaticRef::Name(91) },
        (7, b'r') if name == b"referer" => if value == b"" { StaticRef::Full(13) } else { StaticRef::Name(13) },
        (8, b'i') if name == b"if-range" => if value == b"" { StaticRef::Full(89) } else { StaticRef::Name(89) },
        (8, b'l') if name == b"location" => if value == b"" { StaticRef::Full(12) } else { StaticRef::Name(12) },
        (9, b'e') if name == b"expect-ct" => if value == b"" { StaticRef::Full(87) } else { StaticRef::Name(87) },
        (9, b'f') if name == b"forwarded" => if value == b"" { StaticRef::Full(88) } else { StaticRef::Name(88) },
        (10, b':') if name == b":authority" => if value == b"" { StaticRef::Full(0) } else { StaticRef::Name(0) },
        (10, b'e') if name == b"early-data" => if value == b"1" { StaticRef::Full(86) } else { StaticRef::Name(86) },
        (10, b's') if name == b"set-cookie" => if value == b"" { StaticRef::Full(14) } else { StaticRef::Name(14) },
        (10, b'u') if name == b"user-agent" => if value == b"" { StaticRef::Full(95) } else { StaticRef::Name(95) },
        (12, b'c') if name == b"content-type" => {
            if value == b"application/dns-message" {
                StaticRef::Full(44)
            } else if value == b"application/javascript" {
                StaticRef::Full(45)
            } else if value == b"application/json" {
                StaticRef::Full(46)
            } else if value == b"application/x-www-form-urlencoded" {
                StaticRef::Full(47)
            } else if value == b"image/gif" {
                StaticRef::Full(48)
            } else if value == b"image/jpeg" {
                StaticRef::Full(49)
            } else if value == b"image/png" {
                StaticRef::Full(50)
            } else if value == b"text/css" {
                StaticRef::Full(51)
            } else if value == b"text/html; charset=utf-8" {
                StaticRef::Full(52)
            } else if value == b"text/plain" {
                StaticRef::Full(53)
            } else if value == b"text/plain;charset=utf-8" {
                StaticRef::Full(54)
            } else {
                StaticRef::Name(44)
            }
        }
        (13, b'a') if name == b"accept-ranges" => if value == b"bytes" { StaticRef::Full(32) } else { StaticRef::Name(32) },
        (13, b'a') if name == b"authorization" => if value == b"" { StaticRef::Full(84) } else { StaticRef::Name(84) },
        (13, b'c') if name == b"cache-control" => {
            if value == b"max-age=0" {
                StaticRef::Full(36)
            } else if value == b"max-age=2592000" {
                StaticRef::Full(37)
            } else if value == b"max-age=604800" {
                StaticRef::Full(38)
            } else if value == b"no-cache" {
                StaticRef::Full(39)
            } else if value == b"no-store" {
                StaticRef::Full(40)
            } else if value == b"public, max-age=31536000" {
                StaticRef::Full(41)
            } else {
                StaticRef::Name(36)
            }
        }
        (13, b'i') if name == b"if-none-match" => if value == b"" { StaticRef::Full(9) } else { StaticRef::Name(9) },
        (13, b'l') if name == b"last-modified" => if value == b"" { StaticRef::Full(10) } else { StaticRef::Name(10) },
        (14, b'c') if name == b"content-length" => if value == b"0" { StaticRef::Full(4) } else { StaticRef::Name(4) },
        (15, b'a') if name == b"accept-encoding" => if value == b"gzip, deflate, br" { StaticRef::Full(31) } else { StaticRef::Name(31) },
        (15, b'a') if name == b"accept-language" => if value == b"" { StaticRef::Full(72) } else { StaticRef::Name(72) },
        (15, b'x') if name == b"x-forwarded-for" => if value == b"" { StaticRef::Full(96) } else { StaticRef::Name(96) },
        (15, b'x') if name == b"x-frame-options" => {
            if value == b"deny" {
                StaticRef::Full(97)
            } else if value == b"sameorigin" {
                StaticRef::Full(98)
            } else {
                StaticRef::Name(97)
            }
        }
        (16, b'c') if name == b"content-encoding" => {
            if value == b"br" {
                StaticRef::Full(42)
            } else if value == b"gzip" {
                StaticRef::Full(43)
            } else {
                StaticRef::Name(42)
            }
        }
        (16, b'x') if name == b"x-xss-protection" => if value == b"1; mode=block" { StaticRef::Full(62) } else { StaticRef::Name(62) },
        (17, b'i') if name == b"if-modified-since" => if value == b"" { StaticRef::Full(8) } else { StaticRef::Name(8) },
        (19, b'c') if name == b"content-disposition" => if value == b"" { StaticRef::Full(3) } else { StaticRef::Name(3) },
        (19, b't') if name == b"timing-allow-origin" => if value == b"*" { StaticRef::Full(93) } else { StaticRef::Name(93) },
        (22, b'x') if name == b"x-content-type-options" => if value == b"nosniff" { StaticRef::Full(61) } else { StaticRef::Name(61) },
        (23, b'c') if name == b"content-security-policy" => if value == b"script-src 'none'; object-src 'none'; base-uri 'none'" { StaticRef::Full(85) } else { StaticRef::Name(85) },
        (25, b's') if name == b"strict-transport-security" => {
            if value == b"max-age=31536000" {
                StaticRef::Full(56)
            } else if value == b"max-age=31536000; includesubdomains" {
                StaticRef::Full(57)
            } else if value == b"max-age=31536000; includesubdomains; preload" {
                StaticRef::Full(58)
            } else {
                StaticRef::Name(56)
            }
        }
        (25, b'u') if name == b"upgrade-insecure-requests" => if value == b"1" { StaticRef::Full(94) } else { StaticRef::Name(94) },
        (27, b'a') if name == b"access-control-allow-origin" => if value == b"*" { StaticRef::Full(35) } else { StaticRef::Name(35) },
        (28, b'a') if name == b"access-control-allow-headers" => {
            if value == b"cache-control" {
                StaticRef::Full(33)
            } else if value == b"content-type" {
                StaticRef::Full(34)
            } else if value == b"*" {
                StaticRef::Full(75)
            } else {
                StaticRef::Name(33)
            }
        }
        (28, b'a') if name == b"access-control-allow-methods" => {
            if value == b"get" {
                StaticRef::Full(76)
            } else if value == b"get, post, options" {
                StaticRef::Full(77)
            } else if value == b"options" {
                StaticRef::Full(78)
            } else {
                StaticRef::Name(76)
            }
        }
        (29, b'a') if name == b"access-control-expose-headers" => if value == b"content-length" { StaticRef::Full(79) } else { StaticRef::Name(79) },
        (29, b'a') if name == b"access-control-request-method" => {
            if value == b"get" {
                StaticRef::Full(81)
            } else if value == b"post" {
                StaticRef::Full(82)
            } else {
                StaticRef::Name(81)
            }
        }
        (30, b'a') if name == b"access-control-request-headers" => if value == b"content-type" { StaticRef::Full(80) } else { StaticRef::Name(80) },
        (32, b'a') if name == b"access-control-allow-credentials" => {
            if value == b"FALSE" {
                StaticRef::Full(73)
            } else if value == b"TRUE" {
                StaticRef::Full(74)
            } else {
                StaticRef::Name(73)
            }
        }
        _ => StaticRef::None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What a linear scan of the table finds: the lowest index with both, else the lowest
    /// with the name, else nothing; names compared byte for byte (the table is lowercase).
    fn scan(name: &[u8], value: &[u8]) -> StaticRef {
        let full = STATIC_TABLE.iter().position(|&(n, v)| n.as_bytes() == name && v.as_bytes() == value);
        let named = STATIC_TABLE.iter().position(|&(n, _)| n.as_bytes() == name);
        full.map_or(named.map_or(StaticRef::None, StaticRef::Name), StaticRef::Full)
    }

    #[test]
    fn the_static_match_is_the_table_scan() {
        // Every name with every value of the table, so each name meets values of its own and
        // of others, and a value that differs from its own only in the last byte.
        for &(n, _) in &STATIC_TABLE {
            for &(_, v) in &STATIC_TABLE {
                let (n, v) = (n.as_bytes(), v.as_bytes());
                assert_eq!(static_match(n, v), scan(n, v), "{:?} {:?}", n, v);
                if let Some((&last, head)) = v.split_last() {
                    let mut near = head.to_vec();
                    near.push(last ^ 1);
                    assert_eq!(static_match(n, &near), scan(n, &near), "{:?} {:?}", n, near);
                }
                let mut longer = v.to_vec();
                longer.push(b'x');
                assert_eq!(static_match(n, &longer), scan(n, &longer), "{:?} {:?}", n, longer);
            }
        }
        // Names near the table's: one byte short or long, the last byte changed, uppercase.
        for &(n, v) in &STATIC_TABLE {
            let (n, v) = (n.as_bytes(), v.as_bytes());
            let mut near: Vec<Vec<u8>> = vec![n[..n.len() - 1].to_vec(), [n, b"s"].concat(), n.to_ascii_uppercase()];
            let mut last = n.to_vec();
            *last.last_mut().unwrap() ^= 1;
            near.push(last);
            let mut first = n.to_vec();
            first[0] ^= 1;
            near.push(first);
            for m in near {
                assert_eq!(static_match(&m, v), StaticRef::None, "{:?}", m);
            }
        }
        for (n, v) in [(&b"content-lengt"[..], &b"0"[..]), (b":statuss", b"200"), (b"Content-Length", b"0"), (b"", b""), (b"x-alcyon", b"1")] {
            assert_eq!(static_match(n, v), scan(n, v), "{:?}", n);
            assert_eq!(static_match(n, v), StaticRef::None, "{:?}", n);
        }
        assert_eq!(static_match(b":status", b"200"), StaticRef::Full(25));
        assert_eq!(static_match(b":status", b"201"), StaticRef::Name(24));
        assert_eq!(static_match(b"content-length", b"0"), StaticRef::Full(4));
    }

}
