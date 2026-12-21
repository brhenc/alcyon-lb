// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See
// https://github.com/cyberia/haproxy for the original. This is a memory-safe
// reimplementation; the license text of the original applies to the parts
// derived from it.

//! Word fingerprints (`update_word_fingerprint` in `src/tools.c`) and the
//! closeness test of `find_word_index_in_array`, shared by the stats-socket
//! unknown-command answer (`alcyon-rt` `cli_unknown`) and the config
//! parser's reply keywords (`alcyon-config`). Parse-time only; the
//! fingerprint buffers stay stack arrays.
//!
//! `find_word_index_in_array` returns 2 for an exact match, 1 for a close
//! one and 0 for none. [`closest_keyword`] is the 1 case only: the exact
//! case is handled by the caller's own match, and no close keyword is
//! reported for a word that is one of the candidates. The closeness rule
//! is the oracle's: the nearest candidate wins (the first one, in list
//! order, on a tie), and it counts only when its distance is at most
//! twice the length of the word and at most twice the length of the
//! candidate.

/// `update_word_fingerprint`: counts the transitions between characters,
/// indexed `32 * from + to` (letters 1..=26, digits 27, anything else,
/// begin and end 28).
pub fn add_fingerprint(fp: &mut [u8; 1024], word: &str) {
    let mut from = 28usize;
    for c in word.bytes() {
        let c = c.to_ascii_lowercase();
        let to = match c {
            b'a'..=b'z' => usize::from(c - b'a') + 1,
            b'0'..=b'9' => 27,
            _ => 28,
        };
        fp[to] = 1;
        fp[32 * from + to] = fp[32 * from + to].wrapping_add(1);
        from = to;
    }
    fp[32 * from + 28] = fp[32 * from + 28].wrapping_add(1);
}

/// `word_fingerprint_distance`: the sum of the absolute differences over
/// the two fingerprints.
pub fn distance(a: &[u8; 1024], b: &[u8; 1024]) -> usize {
    a.iter().zip(b).map(|(&x, &y)| usize::from(x.abs_diff(y))).sum()
}

/// The candidate in `keywords` closest to `word` by fingerprint distance,
/// when `find_word_index_in_array` would call it a close match (its
/// return value 1); `None` when the word is itself a candidate or no
/// candidate is close enough.
#[must_use]
pub fn closest_keyword<'a>(keywords: &[&'a str], word: &str) -> Option<&'a str> {
    let mut word_sig = [0u8; 1024];
    add_fingerprint(&mut word_sig, word);
    let mut best: Option<(&'a str, usize)> = None;
    for &kw in keywords {
        if kw == word {
            return None;
        }
        let mut list_sig = [0u8; 1024];
        add_fingerprint(&mut list_sig, kw);
        let dist = distance(&word_sig, &list_sig);
        if best.is_none_or(|(_, best_dist)| dist < best_dist) {
            best = Some((kw, dist));
        }
    }
    let (kw, dist) = best?;
    if dist <= 2 * word.len() && dist <= 2 * kw.len() {
        Some(kw)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::{add_fingerprint, closest_keyword, distance};

    const RETURN_KWS: &[&str] = &[
        "status",
        "content-type",
        "errorfiles",
        "default-errorfiles",
        "errorfile",
        "file",
        "string",
        "lf-file",
        "lf-string",
        "hdr",
    ];

    #[test]
    fn fingerprint_distance_is_zero_for_equal_words() {
        let (mut a, mut b) = ([0u8; 1024], [0u8; 1024]);
        add_fingerprint(&mut a, "Content-Type");
        add_fingerprint(&mut b, "content-type");
        assert_eq!(distance(&a, &b), 0);
    }

    #[test]
    fn close_keywords_are_suggested_in_list_order() {
        assert_eq!(closest_keyword(RETURN_KWS, "deny_status"), Some("status"));
        assert_eq!(closest_keyword(RETURN_KWS, "strng"), Some("string"));
        assert_eq!(closest_keyword(RETURN_KWS, "stats"), Some("status"));
        assert_eq!(closest_keyword(RETURN_KWS, "hdrs"), Some("hdr"));
    }

    #[test]
    fn far_or_exact_words_get_no_suggestion() {
        assert_eq!(closest_keyword(RETURN_KWS, "foo"), None);
        assert_eq!(closest_keyword(RETURN_KWS, "bogus-word"), None);
        assert_eq!(closest_keyword(RETURN_KWS, "status"), None);
        assert_eq!(closest_keyword(RETURN_KWS, "hdr"), None);
    }
}
