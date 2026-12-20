// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors.

//! The `tls-ticket-keys <file>` bind keyword: the file format and its validation, as
//! `bind_parse_tls_ticket_keys` (src/cfgparse-ssl.c) does it in HAProxy. This is the only
//! reader of the file: `alcyon-tls` builds the ring from [`load`], and `set ssl tls-key`
//! decodes its argument with [`base64dec`].

use zeroize::{Zeroize, Zeroizing};

use super::super::ConfigError;

/// The number of keys in the ring (`TLS_TICKETS_NO`).
pub const TLS_TICKETS_NO: usize = 3;

/// A file key of AES-128 tickets: name (16), AES key (16), HMAC key (16).
pub const KEY_128: usize = 48;
/// A file key of AES-256 tickets: name (16), AES key (32), HMAC key (32).
pub const KEY_256: usize = 80;

/// HAProxy's `base64dec` (src/base64.c): standard alphabet, length a multiple of 4, padding
/// only at the end ("XX==" or "XXX="), no whitespace. `None` when the text is not base64 or
/// decodes to more than `max` bytes (the caller's buffer, `-2` in HAProxy).
pub fn base64dec(text: &[u8], max: usize) -> Option<Zeroizing<Vec<u8>>> {
    fn val(b: u8) -> Option<u8> {
        match b {
            b'A'..=b'Z' => Some(b - b'A'),
            b'a'..=b'z' => Some(b - b'a' + 26),
            b'0'..=b'9' => Some(b - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    if text.len() % 4 != 0 {
        return None;
    }
    let pad = text.iter().rev().take(2).take_while(|&&b| b == b'=').count();
    if text.len() / 4 * 3 - pad > max {
        return None;
    }
    let quads = text.len() / 4;
    let mut out = Zeroizing::new(Vec::with_capacity(quads * 3));
    for (q, quad) in text.chunks_exact(4).enumerate() {
        let mut v = [0u8; 4];
        let mut n = 4;
        for (i, &b) in quad.iter().enumerate() {
            if b == b'=' {
                // Padding only in the last quad, after at least two characters, continuous.
                if q + 1 != quads || i < 2 || quad[i..].iter().any(|&c| c != b'=') {
                    return None;
                }
                n = i;
                break;
            }
            v[i] = val(b)?;
        }
        let mut w = (u32::from(v[0]) << 18) | (u32::from(v[1]) << 12) | (u32::from(v[2]) << 6) | u32::from(v[3]);
        let mut bytes = w.to_be_bytes();
        out.extend_from_slice(&bytes[1..n]);
        v.zeroize();
        w.zeroize();
        bytes.zeroize();
    }
    Some(out)
}

/// Why a key file was refused, worded as HAProxy words it after `'<file>' : `.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyFileError {
    Open,
    Base64 { line: usize },
    Size { line: usize },
    TooFew,
}

impl std::fmt::Display for KeyFileError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Open => f.write_str("unable to load ssl tickets keys file"),
            Self::Base64 { line } => write!(f, "unable to decode base64 key on line {line}"),
            Self::Size { line } => write!(f, "wrong sized key on line {line}"),
            Self::TooFew => write!(f, "please supply at least {TLS_TICKETS_NO} keys in the tls-tickets-file"),
        }
    }
}

/// The keys of a key file's text, in file order. Every line is a key: a trailing "\n" and
/// then a trailing "\r" are stripped, nothing else (a blank line decodes to 0 bytes, a
/// wrong size). The first key's size (48 or 80 bytes) is the size of every key.
pub fn parse(text: &[u8]) -> Result<Vec<Zeroizing<Vec<u8>>>, KeyFileError> {
    let mut keys: Vec<Zeroizing<Vec<u8>>> = Vec::new();
    let mut size = 0;
    if !text.is_empty() {
        for (n, raw) in text.strip_suffix(b"\n").unwrap_or(text).split(|&b| b == b'\n').enumerate() {
            let line = n + 1;
            let raw = raw.strip_suffix(b"\r").unwrap_or(raw);
            let key = base64dec(raw, KEY_256).ok_or(KeyFileError::Base64 { line })?;
            match (size, key.len()) {
                (0, KEY_128 | KEY_256) => size = key.len(),
                (s, k) if s != 0 && s == k => {}
                _ => return Err(KeyFileError::Size { line }),
            }
            keys.push(key);
        }
    }
    if keys.len() < TLS_TICKETS_NO {
        return Err(KeyFileError::TooFew);
    }
    Ok(keys)
}

/// Reads and parses the key file at `path`.
pub fn load(path: &std::path::Path) -> Result<Vec<Zeroizing<Vec<u8>>>, KeyFileError> {
    let text = Zeroizing::new(std::fs::read(path).map_err(|_| KeyFileError::Open)?);
    parse(&text)
}

/// Validates the file at parse time, as HAProxy does (the caller stores the path; the ring
/// is built from the same file by `alcyon-tls` at bind build).
pub fn validate_ticket_key_file(path: &str, prefix: &str, line: usize, col: usize) -> Result<(), ConfigError> {
    load(std::path::Path::new(path))
        .map(|_| ())
        .map_err(|e| ConfigError::new(line, col, format!("{prefix} : '{path}' : {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dec(s: &[u8], max: usize) -> Option<Vec<u8>> {
        base64dec(s, max).map(|z| z.to_vec())
    }

    #[test]
    fn base64dec_is_strict() {
        assert_eq!(dec(b"", 80), Some(vec![]));
        assert_eq!(dec(b"YWJj", 80), Some(b"abc".to_vec()));
        assert_eq!(dec(b"YWI=", 80), Some(b"ab".to_vec()));
        assert_eq!(dec(b"YQ==", 80), Some(b"a".to_vec()));
        for bad in [&b"YWJ"[..], b"YWJj ", b" YWJj", b"Y===", b"====", b"YQ=a", b"YQ==YWJj", b"YW-j"] {
            assert!(dec(bad, 80).is_none(), "{:?}", String::from_utf8_lossy(bad));
        }
        assert!(dec(b"YWJj", 2).is_none(), "larger than the buffer");
    }

    #[test]
    fn crlf_and_a_missing_final_newline_are_accepted() {
        let k = "A".repeat(64);
        assert_eq!(parse(format!("{k}\r\n{k}\r\n{k}\r\n").as_bytes()).map(|v| v.len()), Ok(3));
        assert_eq!(parse(format!("{k}\n{k}\n{k}").as_bytes()).map(|v| v.len()), Ok(3));
    }

    #[test]
    fn a_line_longer_than_80_bytes_is_a_base64_error() {
        let k = "A".repeat(64);
        let big = "A".repeat(112);
        assert_eq!(parse(format!("{k}\n{big}\n{k}\n").as_bytes()).err(), Some(KeyFileError::Base64 { line: 2 }));
    }

    #[test]
    fn a_first_key_of_the_wrong_size_is_refused() {
        let k = "A".repeat(64);
        assert_eq!(parse(format!("YWJj\n{k}\n{k}\n").as_bytes()).err(), Some(KeyFileError::Size { line: 1 }));
    }
}
