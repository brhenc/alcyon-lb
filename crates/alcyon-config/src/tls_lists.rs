// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! The lists a `bind`, a `server` or a `crt-list` line chooses its cipher suites and
//! key-exchange groups with: `ciphers` (an OpenSSL cipher string), `ciphersuites`, `curves` and
//! `ecdhe`. A list chooses among what the TLS library has. What it names besides is handed back
//! for a warning, and one that leaves nothing is refused, as is anything whose effect cannot be
//! told exactly: a list never offers more than it says.

/// What a list chooses.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Choice<T> {
    /// In the order of preference the list gives them.
    pub chosen: Vec<T>,
    /// What the list names and Alcyon does not have, as written.
    pub missing: Vec<String>,
}

impl<T> Choice<T> {
    /// The warning about what is missing, for the list of `keyword`.
    #[must_use]
    pub fn warning(&self, keyword: &str) -> Option<String> {
        (!self.missing.is_empty()).then(|| format!("'{keyword}': Alcyon does not have '{}', the rest of the list is used.", self.missing.join("', '")))
    }
}

/// A TLS 1.2 suite Alcyon has: its number, its OpenSSL name and its strength in bits.
struct Suite(u16, &'static str, u16);

/// In OpenSSL's order of preference, which a cipher string starts from. Bit `i` of a [`Set`]
/// is suite `i`.
const TLS12: [Suite; 6] = [
    Suite(0xc02c, "ECDHE-ECDSA-AES256-GCM-SHA384", 256),
    Suite(0xc030, "ECDHE-RSA-AES256-GCM-SHA384", 256),
    Suite(0xcca9, "ECDHE-ECDSA-CHACHA20-POLY1305", 256),
    Suite(0xcca8, "ECDHE-RSA-CHACHA20-POLY1305", 256),
    Suite(0xc02b, "ECDHE-ECDSA-AES128-GCM-SHA256", 128),
    Suite(0xc02f, "ECDHE-RSA-AES128-GCM-SHA256", 128),
];
const ALL: Set = 0b11_1111;

type Set = u8;

/// OpenSSL's aliases and which of [`TLS12`] each stands for (OpenSSL 4.0.4,
/// `openssl ciphers -s -tls1_2 <alias>:@SECLEVEL=0`).
const ALIASES: &[(&[&str], Set)] = &[
    (&["ALL", "HIGH", "kEECDH", "kECDHE", "ECDH", "EECDH", "ECDHE", "TLSv1.2"], ALL),
    (&["aRSA"], 0b10_1010),
    (&["aECDSA", "ECDSA"], 0b01_0101),
    (&["AES128"], 0b11_0000),
    (&["AES256"], 0b00_0011),
    (&["AES", "AESGCM"], 0b11_0011),
    (&["CHACHA20"], 0b00_1100),
    (
        &[
            "COMPLEMENTOFALL", "COMPLEMENTOFDEFAULT", "MEDIUM", "LOW", "FIPS", "aNULL", "eNULL", "NULL", "kRSA", "RSA", "kEDH", "kDHE", "DH",
            "EDH", "DHE", "ADH", "AECDH", "aDSS", "DSS", "TLSv1.0", "TLSv1", "SSLv3", "AESCCM", "AESCCM8", "ARIA128", "ARIA256", "ARIA",
            "ARIAGCM", "CAMELLIA128", "CAMELLIA256", "CAMELLIA", "CBC", "3DES", "DES", "RC4", "RC2", "IDEA", "SEED", "MD5", "SHA1", "SHA",
            "SHA256", "SHA384", "aGOST", "aGOST01", "kGOST", "GOST94", "GOST89MAC", "PSK", "kPSK", "aPSK", "kRSAPSK", "kECDHEPSK", "kDHEPSK",
            "SRP", "kSRP", "aSRP", "EXP", "EXPORT", "EXPORT40", "EXPORT56",
        ],
        0,
    ),
];

/// The suites `word` stands for, in any case; `None`: OpenSSL's aliases and Alcyon's suites have no such name.
fn suites_of(word: &str) -> Option<Set> {
    TLS12
        .iter()
        .position(|s| s.1.eq_ignore_ascii_case(word))
        .map(|i| 1 << i)
        .or_else(|| ALIASES.iter().find(|(names, _)| names.iter().any(|n| n.eq_ignore_ascii_case(word))).map(|&(_, set)| set))
}

/// The suites in the order the rules so far give them, each with whether it is chosen: OpenSSL's
/// `ssl_cipher_apply_rule`. One a `!` took out is not in it any more.
struct Rules(Vec<(usize, bool)>);

impl Rules {
    fn apply(&mut self, op: u8, set: Set) {
        let (hit, mut rest): (Vec<_>, Vec<_>) = self.0.iter().partition(|&&(i, on)| {
            set & (1 << i) != 0
                && match op {
                    b'-' | b'+' => on,
                    b'!' => true,
                    _ => !on,
                }
        });
        match op {
            b'!' => {}
            // Those taken out go to the front: added again, they keep their order.
            b'-' => {
                rest.splice(0..0, hit.into_iter().map(|(i, _)| (i, false)));
            }
            _ => rest.extend(hit.into_iter().map(|(i, _)| (i, true))),
        }
        self.0 = rest;
    }
}

const fn separates(c: u8) -> bool {
    matches!(c, b':' | b' ' | b';' | b',')
}

/// The TLS 1.2 suites the OpenSSL cipher string `text` (`ciphers`) chooses, by number.
///
/// # Errors
/// Why the string is refused.
pub fn ciphers(text: &str) -> Result<Choice<u16>, String> {
    let refused = |why: &str| {
        let why = if why.is_empty() { String::new() } else { format!(" ({why})") };
        format!("unable to set SSL cipher list to '{text}'{why}")
    };
    let mut rules = Rules((0..TLS12.len()).map(|i| (i, false)).collect());
    let mut missing: Vec<String> = Vec::new();
    let mut left = text;
    if text.get(..7).is_some_and(|t| t.eq_ignore_ascii_case("DEFAULT")) {
        let rest = &text[7..];
        if rest.bytes().next().is_some_and(|c| !separates(c)) {
            return Err(refused("'DEFAULT' must be a word of its own"));
        }
        rules.apply(b' ', ALL);
        left = rest;
    }
    while let Some(&first) = left.as_bytes().first() {
        if separates(first) {
            left = &left[1..];
            continue;
        }
        let op = if matches!(first, b'-' | b'+' | b'!' | b'@') { first } else { b' ' };
        let rule = if op == b' ' { left } else { &left[1..] };
        // One rule, up to where OpenSSL ends it: words joined by `+`.
        let mut set = ALL;
        let mut known = true;
        let mut at = 0;
        loop {
            let len = rule[at..].bytes().take_while(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'.' | b'=' | b'_')).count();
            if len == 0 {
                return Err(refused(""));
            }
            let word = &rule[at..at + len];
            at += len;
            if op == b'@' {
                match word.to_ascii_uppercase().as_str() {
                    "STRENGTH" => rules.apply(b'+', strength(128)),
                    // What these levels ask for, Alcyon's suites, groups and keys always have.
                    "SECLEVEL=0" | "SECLEVEL=1" | "SECLEVEL=2" => {}
                    "SECLEVEL=3" | "SECLEVEL=4" | "SECLEVEL=5" => {
                        return Err(refused(&format!("Alcyon does not enforce '@{word}', only levels 0 to 2, which it always meets")));
                    }
                    _ => return Err(refused("")),
                }
                break;
            }
            if ["SUITEB", "PROFILE="].iter().any(|p| word.get(..p.len()).is_some_and(|w| w.eq_ignore_ascii_case(p))) {
                return Err(refused(&format!("Alcyon does not implement '{word}'")));
            }
            match suites_of(word) {
                Some(s) => set &= s,
                None => known = false,
            }
            if !known || rule.as_bytes().get(at) != Some(&b'+') {
                break;
            }
            at += 1;
        }
        // OpenSSL passes over the rest of a rule with a word it does not know, and of an `@` one.
        if !known || op == b'@' {
            at += rule[at..].bytes().take_while(|&c| !separates(c)).count();
        }
        if op != b'@' {
            if known {
                rules.apply(op, set);
            }
            // An exclusion of what Alcyon knows it never offers is kept without a word.
            if !known || (set == 0 && op == b' ') {
                let word = &rule[..at];
                if !missing.iter().any(|m| m == word) {
                    missing.push(word.to_string());
                }
            }
        }
        left = &rule[at..];
    }
    let chosen: Vec<u16> = rules.0.iter().filter(|r| r.1).map(|r| TLS12[r.0].0).collect();
    if chosen.is_empty() {
        return Err(refused(if missing.is_empty() { "" } else { "Alcyon has none of these suites" }));
    }
    Ok(Choice { chosen, missing })
}

/// The suites of `bits` bits: `@STRENGTH` puts the 256-bit ones first and keeps the order of
/// each strength, which is moving the 128-bit ones to the end.
fn strength(bits: u16) -> Set {
    TLS12.iter().enumerate().filter(|(_, s)| s.2 == bits).fold(0, |set, (i, _)| set | (1 << i))
}

/// The TLS 1.3 suites of the list `text` (`ciphersuites`), by number, in its order.
///
/// # Errors
/// Why the list is refused.
pub fn ciphersuites(text: &str) -> Result<Choice<u16>, String> {
    let mut c = Choice { chosen: Vec::new(), missing: Vec::new() };
    for name in text.split(':').map(str::trim).filter(|n| !n.is_empty()) {
        let id = match name.to_ascii_uppercase().as_str() {
            "TLS_AES_128_GCM_SHA256" => 0x1301,
            "TLS_AES_256_GCM_SHA384" => 0x1302,
            "TLS_CHACHA20_POLY1305_SHA256" => 0x1303,
            _ => {
                c.missing.push(name.to_string());
                continue;
            }
        };
        if !c.chosen.contains(&id) {
            c.chosen.push(id);
        }
    }
    if c.chosen.is_empty() {
        let why = if c.missing.is_empty() { "" } else { " (Alcyon has none of these suites)" };
        return Err(format!("unable to set TLS 1.3 cipher suites to '{text}'{why}"));
    }
    Ok(c)
}

/// The key-exchange groups of the list `text` (`curves`, `ecdhe`), by IANA name, in its order.
///
/// # Errors
/// Why the list is refused, without the `unable to set ... to '<list>'` around it.
pub fn groups(text: &str) -> Result<Choice<&'static str>, String> {
    let mut c = Choice { chosen: Vec::new(), missing: Vec::new() };
    for entry in text.split(':').map(str::trim) {
        if entry.starts_with(['*', '-']) || entry.contains('/') || entry.eq_ignore_ascii_case("DEFAULT") {
            return Err(format!(" (Alcyon takes group names only, and '{entry}' is none)"));
        }
        let name = entry.strip_prefix('?').unwrap_or(entry);
        match crate::curve::iana_name_by_name(name) {
            Some(g @ ("x25519" | "secp256r1" | "secp384r1")) => {
                if !c.chosen.contains(&g) {
                    c.chosen.push(g);
                }
            }
            // `?`: the list says itself that the group may be missing.
            _ if name.len() < entry.len() && !name.is_empty() => {}
            None if !is_ml_kem(name) => return Err(String::new()),
            _ => c.missing.push(name.to_string()),
        }
    }
    if c.chosen.is_empty() {
        return Err(" (Alcyon has none of these groups)".to_string());
    }
    Ok(c)
}

/// The groups OpenSSL has and `HAProxy`'s table of names does not.
fn is_ml_kem(name: &str) -> bool {
    ["X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024", "curveSM2MLKEM768", "MLKEM512", "MLKEM768", "MLKEM1024"]
        .iter()
        .any(|n| n.eq_ignore_ascii_case(name))
}

#[cfg(test)]
#[path = "tls_lists_tests.rs"]
mod tests;
