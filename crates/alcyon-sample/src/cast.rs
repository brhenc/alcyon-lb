// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from HAProxy src/sample.c (sample_casts table).
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! The fallible 7×7 implicit sample cast matrix.
//!
//! See `design/007-sample-lattice.md` §3.

#![allow(clippy::needless_pass_by_value)]

use crate::sample::{Sample, SampleType, Smp, SAMPLE_TYPES_COUNT};
use std::borrow::Cow;
use alcyon_proto::htx::HttpMethod;
use std::net::{Ipv4Addr, Ipv6Addr};

type CastFn = fn(Sample) -> Option<Sample>;

/// Performs an implicit cast from `smp` to `target_type`.
#[must_use]
pub fn cast(smp: Sample, target_type: SampleType) -> Option<Sample> {
    let src_idx = smp.sample_type() as usize;
    let dst_idx = target_type as usize;

    if src_idx == dst_idx {
        return Some(smp);
    }

    let f = CAST_MATRIX[src_idx][dst_idx]?;
    f(smp)
}

/// [`cast`] of a sample in its bytes form (R2): between text and binary the bytes are moved
/// (borrowed ones stay borrowed); `bin` to `str` stops at the first NUL as `c_bin2str` does.
/// String-to-integer/address casts borrow the bytes without copying into a spare string.
#[must_use]
pub fn cast_smp(smp: Smp<'_>, target_type: SampleType) -> Option<Smp<'_>> {
    match (smp, target_type) {
        (Smp::Str(b), SampleType::Bin) => Some(Smp::Bin(b)),
        (Smp::Bin(b), SampleType::Str) => Some(Smp::Str(match b.iter().position(|&c| c == 0) {
            Some(nul) => match b {
                Cow::Borrowed(b) => Cow::Borrowed(&b[..nul]),
                Cow::Owned(mut v) => {
                    v.truncate(nul);
                    Cow::Owned(v)
                }
            },
            None => b,
        })),
        (Smp::Str(b), SampleType::Sint) => {
            let res = (!b.is_empty()).then(|| Smp::Sint(read_int64(&b)));
            crate::spare::give_smp(Smp::Str(b));
            res
        }
        (Smp::Str(b), SampleType::Ipv4) => {
            let res = std::str::from_utf8(&b).ok().and_then(|s| s.trim().parse::<Ipv4Addr>().ok()).map(Smp::Ipv4);
            crate::spare::give_smp(Smp::Str(b));
            res
        }
        (Smp::Str(b), SampleType::Ipv6) => {
            let res = std::str::from_utf8(&b).ok().and_then(|s| s.trim().parse::<Ipv6Addr>().ok()).map(Smp::Ipv6);
            crate::spare::give_smp(Smp::Str(b));
            res
        }
        (smp, t) => cast(smp.into_sample(), t).map(Smp::from_sample),
    }
}

/// Casts `smp` to an address (`Ipv4` preferred, else `Ipv6`) without cloning an owned text buffer.
pub(crate) fn cast_addr_smp(smp: Smp<'_>) -> Option<Smp<'_>> {
    if let Smp::Str(b) = smp {
        let res = std::str::from_utf8(&b).ok().and_then(|s| {
            let s = s.trim();
            s.parse::<Ipv4Addr>().map(Smp::Ipv4).or_else(|_| s.parse::<Ipv6Addr>().map(Smp::Ipv6)).ok()
        });
        crate::spare::give_smp(Smp::Str(b));
        return res;
    }
    match cast_smp(smp.clone(), SampleType::Ipv4) {
        Some(v4) => Some(v4),
        None => cast_smp(smp, SampleType::Ipv6),
    }
}

/// Checks whether an implicit cast from `src` to `dst` is available.
#[must_use]
pub const fn can_cast(src: SampleType, dst: SampleType) -> bool {
    let src_idx = src as usize;
    let dst_idx = dst as usize;
    if src_idx == dst_idx {
        true
    } else {
        CAST_MATRIX[src_idx][dst_idx].is_some()
    }
}

const CAST_MATRIX: [[Option<CastFn>; SAMPLE_TYPES_COUNT]; SAMPLE_TYPES_COUNT] = [
    // BOOL (0)
    [
        Some(c_none),      // -> BOOL
        Some(c_bool2sint), // -> SINT
        None,              // -> IPV4
        None,              // -> IPV6
        Some(c_bool2str),  // -> STR
        Some(c_bool2bin),  // -> BIN
        None,              // -> METH
    ],
    // SINT (1)
    [
        Some(c_sint2bool), // -> BOOL
        Some(c_none),      // -> SINT
        Some(c_sint2ip),   // -> IPV4
        Some(c_sint2ipv6), // -> IPV6
        Some(c_sint2str),  // -> STR
        Some(c_sint2bin),  // -> BIN
        None,              // -> METH
    ],
    // IPV4 (2)
    [
        None,            // -> BOOL
        Some(c_ip2int),  // -> SINT
        Some(c_none),    // -> IPV4
        Some(c_ip2ipv6), // -> IPV6
        Some(c_ip2str),  // -> STR
        Some(c_ip2bin),  // -> BIN
        None,            // -> METH
    ],
    // IPV6 (3)
    [
        None,             // -> BOOL
        None,             // -> SINT
        Some(c_ipv62ip),  // -> IPV4
        Some(c_none),     // -> IPV6
        Some(c_ipv62str), // -> STR
        Some(c_ipv62bin), // -> BIN
        None,             // -> METH
    ],
    // STR (4)
    [
        Some(c_str2bool), // -> BOOL
        Some(c_str2sint), // -> SINT
        Some(c_str2ip),   // -> IPV4
        Some(c_str2ipv6), // -> IPV6
        Some(c_none),     // -> STR
        Some(c_str2bin),  // -> BIN
        Some(c_str2meth), // -> METH
    ],
    // BIN (5)
    [
        None,             // -> BOOL
        None,             // -> SINT
        None,             // -> IPV4
        None,             // -> IPV6
        Some(c_bin2str),  // -> STR
        Some(c_none),     // -> BIN
        Some(c_bin2meth), // -> METH
    ],
    // METH (6)
    [
        None,             // -> BOOL
        None,             // -> SINT
        None,             // -> IPV4
        None,             // -> IPV6
        Some(c_meth2str), // -> STR
        Some(c_meth2bin), // -> BIN
        Some(c_none),     // -> METH
    ],
];

#[allow(clippy::unnecessary_wraps)]
fn c_none(smp: Sample) -> Option<Sample> {
    Some(smp)
}

fn c_bool2sint(smp: Sample) -> Option<Sample> {
    match smp {
        Sample::Bool(b) => Some(Sample::Sint(i64::from(b))),
        _ => None,
    }
}

fn c_bool2str(smp: Sample) -> Option<Sample> {
    match smp {
        Sample::Bool(b) => Some(Sample::Str(if b { "1".into() } else { "0".into() })),
        _ => None,
    }
}

fn c_bool2bin(smp: Sample) -> Option<Sample> {
    match smp {
        // c_bool2bin: 8 bytes, big endian.
        Sample::Bool(b) => Some(Sample::Bin(i64::from(b).to_be_bytes().to_vec())),
        _ => None,
    }
}

fn c_sint2bool(smp: Sample) -> Option<Sample> {
    match smp {
        Sample::Sint(i) => Some(Sample::Bool(i != 0)),
        _ => None,
    }
}

fn c_sint2ip(smp: Sample) -> Option<Sample> {
    match smp {
        Sample::Sint(i) => {
            let bytes = i.to_be_bytes();
            let u = u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
            Some(Sample::Ipv4(Ipv4Addr::from(u)))
        }
        _ => None,
    }
}

fn c_sint2ipv6(smp: Sample) -> Option<Sample> {
    match smp {
        Sample::Sint(i) => {
            let bytes = i.to_be_bytes();
            let u = u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
            Some(Sample::Ipv6(Ipv4Addr::from(u).to_ipv6_mapped()))
        }
        _ => None,
    }
}

fn c_sint2str(smp: Sample) -> Option<Sample> {
    match smp {
        Sample::Sint(i) => Some(Sample::Str(i.to_string())),
        _ => None,
    }
}

fn c_sint2bin(smp: Sample) -> Option<Sample> {
    match smp {
        Sample::Sint(i) => Some(Sample::Bin(i.to_be_bytes().to_vec())),
        _ => None,
    }
}

fn c_ip2int(smp: Sample) -> Option<Sample> {
    match smp {
        Sample::Ipv4(ip) => Some(Sample::Sint(i64::from(u32::from(ip)))),
        _ => None,
    }
}

fn c_ip2ipv6(smp: Sample) -> Option<Sample> {
    match smp {
        Sample::Ipv4(ip) => Some(Sample::Ipv6(ip.to_ipv6_mapped())),
        _ => None,
    }
}

fn c_ip2str(smp: Sample) -> Option<Sample> {
    match smp {
        Sample::Ipv4(ip) => Some(Sample::Str(ip.to_string())),
        _ => None,
    }
}

fn c_ip2bin(smp: Sample) -> Option<Sample> {
    match smp {
        Sample::Ipv4(ip) => Some(Sample::Bin(ip.octets().to_vec())),
        _ => None,
    }
}

/// The IPv4 address an IPv6 one carries (`v6tov4`): `::ffff:a.b.c.d`, `::a.b.c.d`, or the
/// 6to4 `2002:abcd:efgh::/48`.
#[must_use]
pub fn v6tov4(ip: Ipv6Addr) -> Option<Ipv4Addr> {
    let v = u128::from(ip);
    // The high 96 bits of a mapped address, and of a compatible one.
    if matches!(v >> 32, 0xffff | 0) {
        return Some(Ipv4Addr::from(v as u32));
    }
    (v >> 112 == 0x2002).then(|| Ipv4Addr::from((v >> 80) as u32))
}

fn c_ipv62ip(smp: Sample) -> Option<Sample> {
    match smp {
        Sample::Ipv6(ip) => v6tov4(ip).map(Sample::Ipv4),
        _ => None,
    }
}

fn c_ipv62str(smp: Sample) -> Option<Sample> {
    match smp {
        Sample::Ipv6(ip) => Some(Sample::Str(ip.to_string())),
        _ => None,
    }
}

fn c_ipv62bin(smp: Sample) -> Option<Sample> {
    match smp {
        Sample::Ipv6(ip) => Some(Sample::Bin(ip.octets().to_vec())),
        _ => None,
    }
}

fn c_str2bool(smp: Sample) -> Option<Sample> {
    match smp {
        Sample::Str(s) => match s.trim() {
            "1" | "true" | "TRUE" | "yes" | "YES" => Some(Sample::Bool(true)),
            "0" | "false" | "FALSE" | "no" | "NO" => Some(Sample::Bool(false)),
            _ => None,
        },
        _ => None,
    }
}

/// `c_str2int` (`src/sample.c`): only an empty string fails; otherwise `read_int64`.
fn c_str2sint(smp: Sample) -> Option<Sample> {
    match smp {
        Sample::Str(s) if s.is_empty() => None,
        Sample::Str(s) => Some(Sample::Sint(read_int64(s.as_bytes()))),
        _ => None,
    }
}

/// A `SINT` argument of a sample keyword (`make_arg_list`, `src/arg.c`): `read_int64` must
/// consume the whole text (an optional sign and decimal digits, saturating), or the
/// configuration is refused. `"-"` alone is 0, as in `HAProxy`.
#[must_use]
pub fn parse_sint_arg(s: &str) -> Option<i64> {
    let b = s.as_bytes();
    let digits = b.strip_prefix(b"-").or_else(|| b.strip_prefix(b"+")).unwrap_or(b);
    digits.iter().all(u8::is_ascii_digit).then(|| read_int64(b))
}

/// `read_int64` (`src/tools.c`): an optional `-` or `+`, then the leading decimal digits.
/// Whatever follows them is ignored, nothing is skipped before them (so `"abc"` and
/// `" 12"` are 0, `"12abc"` is 12), and a value out of range saturates at `i64::MAX` /
/// `i64::MIN`.
fn read_int64(s: &[u8]) -> i64 {
    let (neg, digits) = match s.first() {
        Some(b'-') => (true, &s[1..]),
        Some(b'+') => (false, &s[1..]),
        _ => (false, s),
    };
    // `read_uint64`: saturates at u64::MAX on overflow.
    let mut n: u64 = 0;
    for &c in digits.iter().take_while(|c| c.is_ascii_digit()) {
        n = n.checked_mul(10).and_then(|v| v.checked_add(u64::from(c - b'0'))).unwrap_or(u64::MAX);
    }
    if neg {
        // `-i` in two's complement; anything past 2^63 is LLONG_MIN.
        if n > 1u64 << 63 {
            i64::MIN
        } else {
            0i64.wrapping_sub_unsigned(n)
        }
    } else {
        i64::try_from(n).unwrap_or(i64::MAX)
    }
}

fn c_str2ip(smp: Sample) -> Option<Sample> {
    match smp {
        Sample::Str(s) => s.trim().parse::<Ipv4Addr>().ok().map(Sample::Ipv4),
        _ => None,
    }
}

fn c_str2ipv6(smp: Sample) -> Option<Sample> {
    match smp {
        Sample::Str(s) => s.trim().parse::<Ipv6Addr>().ok().map(Sample::Ipv6),
        _ => None,
    }
}

fn c_str2bin(smp: Sample) -> Option<Sample> {
    match smp {
        Sample::Str(s) => Some(Sample::Bin(alcyon_regex::bytetext::text_to_bytes(&s).into_owned())),
        _ => None,
    }
}

fn c_str2meth(smp: Sample) -> Option<Sample> {
    match smp {
        Sample::Str(s) => Some(Sample::Meth(HttpMethod::from_bytes(s.as_bytes()))),
        _ => None,
    }
}

fn c_bin2str(smp: Sample) -> Option<Sample> {
    match smp {
        // `c_bin2str` stops at the first NUL byte: what follows it is not part of the string.
        Sample::Bin(mut b) => {
            if let Some(nul) = b.iter().position(|&c| c == 0) {
                b.truncate(nul);
            }
            Some(Sample::Str(alcyon_regex::bytetext::bytes_to_text(&b)))
        }
        _ => None,
    }
}

fn c_bin2meth(smp: Sample) -> Option<Sample> {
    match smp {
        Sample::Bin(b) => Some(Sample::Meth(HttpMethod::from_bytes(&b))),
        _ => None,
    }
}

fn c_meth2str(smp: Sample) -> Option<Sample> {
    match smp {
        Sample::Meth(m) => Some(Sample::Str(m.as_str().to_string())),
        _ => None,
    }
}

fn c_meth2bin(smp: Sample) -> Option<Sample> {
    match smp {
        Sample::Meth(m) => Some(Sample::Bin(m.as_str().as_bytes().to_vec())),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sample_casts() {
        assert_eq!(
            cast(Sample::Bool(true), SampleType::Sint),
            Some(Sample::Sint(1))
        );
        assert_eq!(
            cast(Sample::Sint(42), SampleType::Str),
            Some(Sample::Str("42".into()))
        );
        assert_eq!(
            cast(Sample::Str("127.0.0.1".into()), SampleType::Ipv4),
            Some(Sample::Ipv4(Ipv4Addr::LOCALHOST))
        );
        assert_eq!(cast(Sample::Str("invalid".into()), SampleType::Ipv4), None);
        assert_eq!(
            cast_smp(Smp::str(b"::1"), SampleType::Ipv6),
            Some(Smp::Ipv6(Ipv6Addr::LOCALHOST))
        );
        assert_eq!(cast_addr_smp(Smp::Bool(true)), None);
    }
}
