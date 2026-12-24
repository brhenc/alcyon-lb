// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! Where the values of a comma-separated header end.

/// Finds the ends of the values of one header line, from the first to the last, as
/// `http_find_hdr_value_end` (`src/http.c`) does: a comma ends a value unless it is in a quoted
/// string, where a backslash escapes the next byte. A quote that nothing closes is a plain
/// character, and the commas after it end values (T694): a client's `X-Forwarded-For: "` does not
/// swallow the address a proxy adds behind it.
///
/// `HAProxy` looks for the closing quote again for every value and every quote, a time in the
/// square of the line's length. Here one failed search is enough: what closes a quoted string is
/// a quote behind an even number of backslashes, wherever the string began, so once there is none
/// left no later quote is closed either.
#[derive(Debug, Default, Clone, Copy)]
pub struct ValueEnds {
    /// No quote is closed any more.
    plain: bool,
}

impl ValueEnds {
    /// The end of the value of `v` that starts at `from`: the comma, or the end of `v`. The calls
    /// on one line go forward.
    pub fn end(&mut self, v: &[u8], from: usize) -> usize {
        let mut at = from;
        while at < v.len() {
            match v[at] {
                b',' => return at,
                b'"' if !self.plain => match closing_quote(v, at + 1) {
                    Some(close) => at = close,
                    None => self.plain = true,
                },
                _ => {}
            }
            at += 1;
        }
        v.len()
    }
}

/// The quote that closes the string starting at `at`.
fn closing_quote(v: &[u8], mut at: usize) -> Option<usize> {
    while at < v.len() {
        match v[at] {
            b'"' => return Some(at),
            b'\\' => at += 2,
            _ => at += 1,
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::ValueEnds;

    /// `http_find_hdr_value_end` as it is written.
    fn oracle(v: &[u8], mut s: usize) -> usize {
        loop {
            let (mut quoted, mut pair) = (None, false);
            while s < v.len() {
                if pair {
                    pair = false;
                } else if quoted.is_some() {
                    match v[s] {
                        b'\\' => pair = true,
                        b'"' => quoted = None,
                        _ => {}
                    }
                } else if v[s] == b'"' {
                    quoted = Some(s);
                } else if v[s] == b',' {
                    return s;
                }
                s += 1;
            }
            match quoted {
                Some(q) => s = q + 1,
                None => return s,
            }
        }
    }

    /// Every line of up to eight bytes out of the four that matter.
    #[test]
    fn the_ends_are_haproxys() {
        for len in 0..=8u32 {
            for n in 0..4u32.pow(len) {
                let v: Vec<u8> = (0..len).map(|i| b"a,\"\\"[(n >> (2 * i) & 3) as usize]).collect();
                let (mut ends, mut at) = (ValueEnds::default(), 0);
                loop {
                    let end = ends.end(&v, at);
                    assert_eq!(end, oracle(&v, at), "{:?} from {at}", String::from_utf8_lossy(&v));
                    if end >= v.len() {
                        break;
                    }
                    at = end + 1;
                }
            }
        }
    }

    /// A line of values that each open a quote nothing closes takes a time in its length, not in
    /// its square.
    #[test]
    fn unclosed_quotes_are_searched_once() {
        let v = b"\\\",".repeat(400_000);
        let (mut ends, mut at, mut values) = (ValueEnds::default(), 0, 0);
        let start = std::time::Instant::now();
        while at < v.len() {
            at = ends.end(&v, at) + 1;
            values += 1;
        }
        assert_eq!(values, 400_000);
        assert!(start.elapsed() < std::time::Duration::from_secs(5), "{:?}", start.elapsed());
    }
}
