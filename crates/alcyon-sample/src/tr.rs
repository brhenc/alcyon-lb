// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
//! The `tr` converter (`sample_conv_tr`, `sample_conv_tr_check` and `tr_set_next` in
//! `src/sample.c`): each byte replaced, or dropped, by a table made from the sets.

/// The bytes of a set in the order they are written, ranges and classes in ascending order;
/// `Err` once for a range in reverse order or an unknown class.
struct Set<'a> {
    rest: &'a [u8],
    /// What is left of a range or class.
    run: std::ops::RangeInclusive<u8>,
    class: Option<fn(&u8) -> bool>,
}

const NO_RUN: std::ops::RangeInclusive<u8> = std::ops::RangeInclusive::new(1, 0);

fn class(name: &[u8]) -> Option<fn(&u8) -> bool> {
    Some(match name {
        b"alnum" => u8::is_ascii_alphanumeric,
        b"alpha" => u8::is_ascii_alphabetic,
        b"blank" => |c| matches!(c, b' ' | b'\t'),
        b"cntrl" => u8::is_ascii_control,
        b"digit" => u8::is_ascii_digit,
        b"graph" => u8::is_ascii_graphic,
        b"lower" => u8::is_ascii_lowercase,
        b"print" => |c| matches!(c, b' '..=b'~'),
        b"punct" => u8::is_ascii_punctuation,
        // `isspace` has the vertical tab, `is_ascii_whitespace` has not.
        b"space" => |c| matches!(c, b' ' | b'\t'..=b'\r'),
        b"upper" => u8::is_ascii_uppercase,
        b"xdigit" => u8::is_ascii_hexdigit,
        _ => return None,
    })
}

impl<'a> Set<'a> {
    fn new(set: &'a str) -> Self {
        Self { rest: set.as_bytes(), run: NO_RUN, class: None }
    }

    /// One byte, escaped or not (`tr_read_char`).
    fn byte(&mut self) -> Option<u8> {
        let (&c, rest) = self.rest.split_first()?;
        self.rest = rest;
        let (b'\\', Some((&c, rest))) = (c, rest.split_first()) else { return Some(c) };
        self.rest = rest;
        Some(match c {
            b'0'..=b'7' => {
                let mut v = c - b'0';
                for _ in 1..3 {
                    let Some((&d @ b'0'..=b'7', rest)) = self.rest.split_first() else { break };
                    // The third digit is not read when the value would not fit a byte.
                    let Some(more) = v.checked_mul(8).and_then(|v| v.checked_add(d - b'0')) else { break };
                    v = more;
                    self.rest = rest;
                }
                v
            }
            b'a' => 7,
            b'b' => 8,
            b'f' => 12,
            b'n' => b'\n',
            b'r' => b'\r',
            b't' => b'\t',
            b'v' => 11,
            other => other,
        })
    }
}

impl Iterator for Set<'_> {
    type Item = Result<u8, String>;

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            for c in self.run.by_ref() {
                if self.class.is_none_or(|is| is(&c)) {
                    return Some(Ok(c));
                }
            }
            if let Some(end) = self.rest.strip_prefix(b"[:").and_then(|r| r.windows(2).position(|w| w == b":]")) {
                let (whole, rest) = self.rest.split_at(end + 4);
                self.rest = rest;
                self.class = class(&whole[2..end + 2]);
                if self.class.is_none() {
                    return Some(Err(format!("unknown character class '{}'", String::from_utf8_lossy(whole))));
                }
                self.run = 0..=0x7f;
                continue;
            }
            let from = self.rest;
            let first = self.byte()?;
            // A `-` that is not the last of the set makes a range.
            if let [b'-', _, ..] = self.rest {
                self.rest = &self.rest[1..];
                let last = self.byte()?;
                if last < first {
                    let text = &from[..from.len() - self.rest.len()];
                    return Some(Err(format!("range '{}' is in reverse order", String::from_utf8_lossy(text))));
                }
                self.class = None;
                self.run = first..=last;
                self.run.next();
            }
            return Some(Ok(first));
        }
    }
}

/// What the converter does with a byte.
pub(crate) enum Table {
    /// The byte it becomes.
    Map([u8; 256]),
    /// Whether it stays.
    Keep([bool; 256]),
}

impl Table {
    /// The table for the arguments of a `tr`, or why `HAProxy` refuses them.
    pub(crate) fn new(args: &[String]) -> Result<Self, String> {
        let arg = |i: usize| args.get(i).map(String::as_str);
        let first = arg(0).unwrap_or_default();
        let (mut delete, mut complement) = (false, false);
        let (set1, set2) = if first.len() > 1 && first.starts_with('-') {
            for c in first[1..].chars() {
                match c {
                    'd' => delete = true,
                    'c' => complement = true,
                    _ => {
                        return Err(format!(
                            "invalid flag '{c}' in '{first}', only 'c' and 'd' are supported (a set starting with '-' must be written '\\-...')"
                        ))
                    }
                }
            }
            (arg(1).unwrap_or_default(), arg(2))
        } else if args.len() > 2 {
            return Err("too many sets, flags must start with '-' (e.g. '-d')".to_string());
        } else {
            (first, arg(1))
        };
        let set2 = set2.filter(|s| !s.is_empty());
        if delete && set2.is_some() {
            return Err("a replacement set is not supported with flag 'd'".to_string());
        }
        if !delete && set2.is_none() {
            return Err("a non-empty replacement set is required without flag 'd'".to_string());
        }
        let mut named = [false; 256];
        for c in Set::new(set1) {
            named[usize::from(c?)] = true;
        }
        let Some(set2) = set2 else {
            return Ok(Self::Keep(named.map(|n| n == complement)));
        };
        // Each byte of the first set becomes the one at its place in the second, whose last
        // one is repeated.
        let mut map = [0u8; 256];
        for (c, to) in (0..=255u8).zip(&mut map) {
            *to = c;
        }
        let mut to = Set::new(set2);
        let mut last = 0;
        let mut put = |c: u8| -> Result<(), String> {
            if let Some(next) = to.next() {
                last = next?;
            }
            map[usize::from(c)] = last;
            Ok(())
        };
        if complement {
            (0..=255u8).filter(|&c| !named[usize::from(c)]).try_for_each(&mut put)?;
        } else {
            Set::new(set1).try_for_each(|c| put(c?))?;
        }
        // The rest of the second set is only checked.
        to.try_for_each(|c| c.map(drop))?;
        Ok(Self::Map(map))
    }

    pub(crate) fn apply(&self, bytes: &mut Vec<u8>) {
        match self {
            Self::Map(map) => bytes.iter_mut().for_each(|b| *b = map[usize::from(*b)]),
            Self::Keep(keep) => bytes.retain(|&b| keep[usize::from(b)]),
        }
    }
}
