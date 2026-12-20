// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from HAProxy src/ssl_utils.c (`curves_list`, `sample_conv_curve2name`).
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! `curve2name(<format>)`: translate TLS elliptic-curve / named-group names or numeric
//! IANA group IDs between IANA, ANSI and NIST naming conventions.
//!
//! The table is `HAProxy`'s `curves_list` (src/ssl_utils.c), entry for entry, minus the
//! NID columns (Alcyon does not need them). Entries with the same `curve_id` are aliases
//! of the first one; `canonical` resolves an alias to that first entry.

/// One `curves_list` entry: the TLS group identifier and its three names. `ansi`/`nist`
/// are `None` when the group has no name in that convention (the input string passes
/// through unchanged).
#[derive(Clone, Copy)]
pub struct CurveEntry {
    pub id: u32,
    pub ansi: Option<&'static str>,
    pub iana: &'static str,
    pub nist: Option<&'static str>,
}

pub static CURVES: &[CurveEntry] = &[
    CurveEntry { id: 1, ansi: None, iana: "sect163k1", nist: Some("K-163") },
    CurveEntry { id: 2, ansi: None, iana: "sect163r1", nist: None },
    CurveEntry { id: 3, ansi: None, iana: "sect163r2", nist: Some("B-163") },
    CurveEntry { id: 4, ansi: None, iana: "sect193r1", nist: None },
    CurveEntry { id: 5, ansi: None, iana: "sect193r2", nist: None },
    CurveEntry { id: 6, ansi: None, iana: "sect233k1", nist: Some("K-233") },
    CurveEntry { id: 7, ansi: None, iana: "sect233r1", nist: Some("B-233") },
    CurveEntry { id: 8, ansi: None, iana: "sect239k1", nist: None },
    CurveEntry { id: 9, ansi: None, iana: "sect283k1", nist: Some("K-283") },
    CurveEntry { id: 10, ansi: None, iana: "sect283r1", nist: Some("B-283") },
    CurveEntry { id: 11, ansi: None, iana: "sect409k1", nist: Some("K-409") },
    CurveEntry { id: 12, ansi: None, iana: "sect409r1", nist: Some("B-409") },
    CurveEntry { id: 13, ansi: None, iana: "sect571k1", nist: Some("K-571") },
    CurveEntry { id: 14, ansi: None, iana: "sect571r1", nist: Some("B-571") },
    CurveEntry { id: 15, ansi: None, iana: "secp160k1", nist: None },
    CurveEntry { id: 16, ansi: None, iana: "secp160r1", nist: None },
    CurveEntry { id: 17, ansi: None, iana: "secp160r2", nist: None },
    CurveEntry { id: 18, ansi: None, iana: "secp192k1", nist: None },
    CurveEntry { id: 19, ansi: Some("prime192v1"), iana: "secp192r1", nist: Some("P-192") },
    CurveEntry { id: 20, ansi: None, iana: "secp224k1", nist: None },
    CurveEntry { id: 21, ansi: None, iana: "secp224r1", nist: Some("P-224") },
    CurveEntry { id: 22, ansi: None, iana: "secp256k1", nist: None },
    CurveEntry { id: 23, ansi: Some("prime256v1"), iana: "secp256r1", nist: Some("P-256") },
    CurveEntry { id: 24, ansi: None, iana: "secp384r1", nist: Some("P-384") },
    CurveEntry { id: 25, ansi: None, iana: "secp521r1", nist: Some("P-521") },
    CurveEntry { id: 26, ansi: None, iana: "brainpoolP256r1", nist: None },
    CurveEntry { id: 27, ansi: None, iana: "brainpoolP384r1", nist: None },
    CurveEntry { id: 28, ansi: None, iana: "brainpoolP512r1", nist: None },
    CurveEntry { id: 29, ansi: None, iana: "x25519", nist: None },
    CurveEntry { id: 30, ansi: None, iana: "x448", nist: None },
    CurveEntry { id: 31, ansi: None, iana: "brainpoolP256r1tls13", nist: None },
    CurveEntry { id: 32, ansi: None, iana: "brainpoolP384r1tls13", nist: None },
    CurveEntry { id: 33, ansi: None, iana: "brainpoolP512r1tls13", nist: None },
    CurveEntry { id: 34, ansi: None, iana: "GC256A", nist: None },
    CurveEntry { id: 35, ansi: None, iana: "GC256B", nist: None },
    CurveEntry { id: 36, ansi: None, iana: "GC256C", nist: None },
    CurveEntry { id: 37, ansi: None, iana: "GC256D", nist: None },
    CurveEntry { id: 38, ansi: None, iana: "GC512A", nist: None },
    CurveEntry { id: 39, ansi: None, iana: "GC512B", nist: None },
    CurveEntry { id: 40, ansi: None, iana: "GC512C", nist: None },
    CurveEntry { id: 41, ansi: None, iana: "curveSM2", nist: None },
    CurveEntry { id: 256, ansi: None, iana: "ffdhe2048", nist: None },
    CurveEntry { id: 257, ansi: None, iana: "ffdhe3072", nist: None },
    CurveEntry { id: 258, ansi: None, iana: "ffdhe4096", nist: None },
    CurveEntry { id: 259, ansi: None, iana: "ffdhe6144", nist: None },
    CurveEntry { id: 260, ansi: None, iana: "ffdhe8192", nist: None },
    CurveEntry { id: 512, ansi: None, iana: "MLKEM512", nist: None },
    CurveEntry { id: 513, ansi: None, iana: "MLKEM768", nist: None },
    CurveEntry { id: 514, ansi: None, iana: "MLKEM1024", nist: None },
    CurveEntry { id: 4585, ansi: None, iana: "SecP256r1MLKEM512", nist: None },
    CurveEntry { id: 4586, ansi: None, iana: "MLKEM512X25519", nist: None },
    CurveEntry { id: 4587, ansi: None, iana: "SecP256r1MLKEM768", nist: None },
    CurveEntry { id: 4588, ansi: None, iana: "X25519MLKEM768", nist: None },
    CurveEntry { id: 4589, ansi: None, iana: "SecP384r1MLKEM1024", nist: None },
    CurveEntry { id: 4590, ansi: None, iana: "curveSM2MLKEM768", nist: None },
    CurveEntry { id: 25497, ansi: None, iana: "X25519Kyber768Draft00", nist: None },
    CurveEntry { id: 25498, ansi: None, iana: "SecP256r1Kyber768Draft00", nist: None },
    CurveEntry { id: 0xFF01, ansi: None, iana: "arbitrary_explicit_prime_curves", nist: None },
    CurveEntry { id: 0xFF02, ansi: None, iana: "arbitrary_explicit_char2_curves", nist: None },
    // Compatibility aliases for name-to-NID lookup, after the standard names.
    CurveEntry { id: 29, ansi: None, iana: "ecdh_x25519", nist: None },
    CurveEntry { id: 30, ansi: None, iana: "ecdh_x448", nist: None },
];

/// Case-insensitive whole-string match.
fn name_matches(input: &str, name: Option<&'static str>) -> bool {
    match name {
        Some(n) => input.len() == n.len() && input.eq_ignore_ascii_case(n),
        None => false,
    }
}

/// The first entry whose name (in any convention) matches `input`, as HAProxy's string
/// loop does.
fn find_by_name(input: &str) -> Option<&'static CurveEntry> {
    CURVES.iter().find(|e| {
        name_matches(input, e.ansi) || name_matches(input, Some(e.iana)) || name_matches(input, e.nist)
    })
}

/// The first entry with `id`, the canonical one an alias resolves to.
fn canonical(id: u32) -> Option<&'static CurveEntry> {
    CURVES.iter().find(|e| e.id == id)
}

/// The `curve2name` translation of a group ID, in `format` (`"iana"`, `"ansi"` or `"nist"`,
/// case-insensitive). Returns `None` when the ID is out of range or unknown, or when the
/// group has no name in `format`; the caller then passes the input through unchanged.
pub fn curve2name_by_id(n: i64, format: &str) -> Option<&'static str> {
    if n < 0 || n > u32::MAX as i64 {
        return None;
    }
    let entry = CURVES.iter().find(|e| e.id == n as u32)?;
    let canon = canonical(entry.id)?;
    if format.eq_ignore_ascii_case("iana") {
        Some(canon.iana)
    } else if format.eq_ignore_ascii_case("ansi") {
        canon.ansi
    } else {
        canon.nist
    }
}

/// The `curve2name` translation of a name, in `format` (see [`curve2name_by_id`]).
pub fn curve2name_by_name(name: &str, format: &str) -> Option<&'static str> {
    let entry = find_by_name(name)?;
    let canon = canonical(entry.id)?;
    if format.eq_ignore_ascii_case("iana") {
        Some(canon.iana)
    } else if format.eq_ignore_ascii_case("ansi") {
        canon.ansi
    } else {
        canon.nist
    }
}

/// The canonical IANA name of `name` (case-insensitive, any convention), or `None` when
/// the name is unknown.
pub fn iana_name_by_name(name: &str) -> Option<&'static str> {
    let entry = find_by_name(name)?;
    let canon = canonical(entry.id)?;
    Some(canon.iana)
}

/// Splits a HAProxy curves list (`"secp384r1:P-256"`) into its canonical IANA names,
/// refusing an empty one or an unknown name. Entries are trimmed of surrounding
/// whitespace.
pub fn parse_curves_list(input: &str) -> Result<Vec<&'static str>, String> {
    let mut out = Vec::new();
    for entry in input.split(':') {
        let e = entry.trim();
        if e.is_empty() {
            return Err(format!("unable to set SSL curves list to '{input}'"));
        }
        let Some(name) = iana_name_by_name(e) else {
            return Err(format!("unable to set SSL curves list to '{input}'"));
        };
        out.push(name);
    }
    Ok(out)
}

/// The IANA ID of a canonical IANA name (`"secp256r1"`), or `None` when the name is unknown.
pub fn iana_id_by_name(name: &str) -> Option<u32> {
    CURVES.iter().find(|e| e.iana == name).map(|e| e.id)
}
