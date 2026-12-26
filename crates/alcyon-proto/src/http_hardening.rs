// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See
// https://github.com/cyberia/haproxy for the original. This is a memory-safe
// reimplementation; the license text of the original applies to the parts
// derived from it.

//! The `http-hardening` profile masks (NEW-IN-3.5, rows 14-19 and the `basic-web`
//! profile added in 3.5.0).
//!
//! The checks a profile can turn on, matching `HAProxy`'s `HTTP_HRD_*` bit values
//! (`include/haproxy/http-t.h`). The request-side checks the H1 parser applies are:
//! `REJ_DUP_HOST_HDR`, `REJ_LCASE_METHOD`, `REJ_USCORE_HDR_NAM`, `REJ_HDR_FOLD`,
//! `REJ_CTL_IN_HDR`, `DEL_USCORE_HDR_NAM`, `DEL_UNREG_HDR`, `REJ_CL_TE` and
//! `REJ_CL_LEAD_ZERO`. The trailer checks (marked with `TLR`) and the later 3.5.0 rows
//! (`REJ_CL_DUP`, `REJ_FORB_PAYLOAD`, `REJ_OOR_STATUS`, `REJ_ADV_METH`,
//! `REJ_UNEXP_REQ_PLD`, `REJ_UNEXP_REQ_UPG`) are parsed and reported by the CLI
//! but not yet enforced.

/// Reject duplicate `Host` headers (one `Host` is kept, a second identical or different one is
/// rejected).
pub const HTTP_HRD_REJ_DUP_HOST_HDR: u32 = 0x0000_0001;

/// Reject a request method containing lowercase characters.
pub const HTTP_HRD_REJ_LCASE_METHOD: u32 = 0x0000_0002;

/// Reject a header name containing an underscore.
pub const HTTP_HRD_REJ_USCORE_HDR_NAM: u32 = 0x0000_0004;

/// Reject a trailer name containing an underscore.
pub const HTTP_HRD_REJ_USCORE_TLR_NAM: u32 = 0x0000_0008;

/// Delete a header whose name contains an underscore.
pub const HTTP_HRD_DEL_USCORE_HDR_NAM: u32 = 0x0000_0010;

/// Delete a trailer whose name contains an underscore.
pub const HTTP_HRD_DEL_USCORE_TLR_NAM: u32 = 0x0000_0020;

/// Delete a "unregistered" header (one starting with `x-` or `X-`).
pub const HTTP_HRD_DEL_UNREG_HDR: u32 = 0x0000_0040;

/// Delete a "unregistered" trailer.
pub const HTTP_HRD_DEL_UNREG_TLR: u32 = 0x0000_0080;

/// Delete all trailers.
pub const HTTP_HRD_DEL_ALL_TLR: u32 = 0x0000_0100;

/// Reject a header continuation (obs-fold) line.
pub const HTTP_HRD_REJ_HDR_FOLD: u32 = 0x0000_0200;

/// Reject a control character in a header value.
pub const HTTP_HRD_REJ_CTL_IN_HDR: u32 = 0x0000_0400;

/// Reject a request that carries both `Content-Length` and `Transfer-Encoding`.
pub const HTTP_HRD_REJ_CL_TE: u32 = 0x0000_0800;

/// Reject a `Content-Length` with a leading zero.
pub const HTTP_HRD_REJ_CL_LEAD_ZERO: u32 = 0x0000_1000;

/// Reject a duplicate `Content-Length` header.
pub const HTTP_HRD_REJ_CL_DUP: u32 = 0x0000_2000;

/// Reject a response carrying a body a status code forbids (new in 3.5.0).
pub const HTTP_HRD_REJ_FORB_PAYLOAD: u32 = 0x0000_4000;

/// Reject a response status outside the valid range (new in 3.5.0).
pub const HTTP_HRD_REJ_OOR_STATUS: u32 = 0x0000_8000;

/// Reject a method outside the registered set (new in 3.5.0).
pub const HTTP_HRD_REJ_ADV_METH: u32 = 0x0001_0000;

/// Reject a request payload where none is expected (new in 3.5.0).
pub const HTTP_HRD_REJ_UNEXP_REQ_PLD: u32 = 0x0002_0000;

/// Reject a request `Upgrade` header the proxy cannot honour (new in 3.5.0).
pub const HTTP_HRD_REJ_UNEXP_REQ_UPG: u32 = 0x0004_0000;

/// The reject checks (`all-reject`), per `HAProxy`'s `HTTP_HRD_ALL_REJECT`.
pub const HTTP_HRD_ALL_REJECT: u32 = HTTP_HRD_REJ_DUP_HOST_HDR
    | HTTP_HRD_REJ_LCASE_METHOD
    | HTTP_HRD_REJ_USCORE_HDR_NAM
    | HTTP_HRD_REJ_USCORE_TLR_NAM
    | HTTP_HRD_REJ_HDR_FOLD
    | HTTP_HRD_REJ_CTL_IN_HDR
    | HTTP_HRD_REJ_CL_TE
    | HTTP_HRD_REJ_CL_LEAD_ZERO
    | HTTP_HRD_REJ_CL_DUP
    | HTTP_HRD_REJ_FORB_PAYLOAD
    | HTTP_HRD_REJ_OOR_STATUS
    | HTTP_HRD_REJ_ADV_METH
    | HTTP_HRD_REJ_UNEXP_REQ_PLD
    | HTTP_HRD_REJ_UNEXP_REQ_UPG;

/// The delete checks (`all-delete`), per `HAProxy`'s `HTTP_HRD_ALL_DELETE`.
pub const HTTP_HRD_ALL_DELETE: u32 = HTTP_HRD_DEL_USCORE_HDR_NAM
    | HTTP_HRD_DEL_USCORE_TLR_NAM
    | HTTP_HRD_DEL_UNREG_HDR
    | HTTP_HRD_DEL_UNREG_TLR
    | HTTP_HRD_DEL_ALL_TLR;

/// `all`: every check.
pub const HTTP_HRD_ALL: u32 = 0xFFFF_FFFF;

/// The default policy for a newly declared profile: permissive (nothing on).
pub const HTTP_HRD_DEFAULT: u32 = 0;

/// The default contents of the implicit `basic-web` profile (new in 3.5.0), per
/// `HAProxy`'s `HTTP_HRD_BASIC_WEB_DEFAULT`: every check except the three
/// duplicate/underscore rejects (rows 1, 3, 4).
pub const HTTP_HRD_BASIC_WEB_DEFAULT: u32 = HTTP_HRD_REJ_LCASE_METHOD
    | HTTP_HRD_REJ_HDR_FOLD
    | HTTP_HRD_REJ_CTL_IN_HDR
    | HTTP_HRD_DEL_USCORE_HDR_NAM
    | HTTP_HRD_DEL_USCORE_TLR_NAM
    | HTTP_HRD_DEL_UNREG_HDR
    | HTTP_HRD_DEL_UNREG_TLR
    | HTTP_HRD_DEL_ALL_TLR
    | HTTP_HRD_REJ_CL_TE
    | HTTP_HRD_REJ_CL_LEAD_ZERO
    | HTTP_HRD_REJ_CL_DUP
    | HTTP_HRD_REJ_FORB_PAYLOAD
    | HTTP_HRD_REJ_OOR_STATUS
    | HTTP_HRD_REJ_ADV_METH
    | HTTP_HRD_REJ_UNEXP_REQ_PLD
    | HTTP_HRD_REJ_UNEXP_REQ_UPG;

/// The default contents of the implicit `untrusted` profile, per `HAProxy`'s
/// `HTTP_HRD_UNTRUSTED_DEFAULT`: ten checks, rows 5, 6, 14, 15 and 16 added in
/// 3.5.0 (five before).
pub const HTTP_HRD_UNTRUSTED_DEFAULT: u32 = HTTP_HRD_REJ_LCASE_METHOD
    | HTTP_HRD_REJ_HDR_FOLD
    | HTTP_HRD_REJ_CTL_IN_HDR
    | HTTP_HRD_DEL_USCORE_HDR_NAM
    | HTTP_HRD_DEL_USCORE_TLR_NAM
    | HTTP_HRD_REJ_CL_TE
    | HTTP_HRD_REJ_CL_LEAD_ZERO
    | HTTP_HRD_REJ_CL_DUP
    | HTTP_HRD_REJ_FORB_PAYLOAD
    | HTTP_HRD_REJ_OOR_STATUS;

/// The implicit `trusted` profile: everything off.
pub const HTTP_HRD_TRUSTED_DEFAULT: u32 = HTTP_HRD_DEFAULT;

/// The profile index stored on a bind whose `http-hardening auto` was written: the
/// profile is kept unset (`NULL` in `HAProxy`, where `bind_parse_http_hardening` and
/// `srv_parse_http_hardening` leave `hdng_prf` alone) and resolved once, at
/// connection setup, from the source address -- `trusted` for a local client,
/// `untrusted` for any other. It is a sentinel, never a registry index, and is
/// distinct from `NO_PROFILE` (`u32::MAX`, no profile written at all).
pub const AUTO_PROFILE: u32 = u32::MAX - 1;

/// One hardening option, in the order `show http-hardening` lists them (row 1 is
/// `reject-duplicate-host-header`, row 19 is `reject-unexpected-request-upgrade`).
/// `dir` is the direction `show` prints: `req` for request-only checks, `res` for
/// response-only ones, `-` for both.
pub struct HttpHardeningOption {
    pub number: u32,
    pub name: &'static str,
    pub dir: &'static str,
    pub bit: u32,
}

/// The 19 options, in `show http-hardening` row order.
pub const HTTP_HARDENING_OPTIONS: [HttpHardeningOption; 19] = [
    HttpHardeningOption { number: 1, name: "reject-duplicate-host-header", dir: "req", bit: HTTP_HRD_REJ_DUP_HOST_HDR },
    HttpHardeningOption { number: 2, name: "reject-lowercase-method", dir: "req", bit: HTTP_HRD_REJ_LCASE_METHOD },
    HttpHardeningOption { number: 3, name: "reject-underscore-in-header-name", dir: "-", bit: HTTP_HRD_REJ_USCORE_HDR_NAM },
    HttpHardeningOption { number: 4, name: "reject-underscore-in-trailer-name", dir: "-", bit: HTTP_HRD_REJ_USCORE_TLR_NAM },
    HttpHardeningOption { number: 5, name: "delete-underscore-in-header-name", dir: "-", bit: HTTP_HRD_DEL_USCORE_HDR_NAM },
    HttpHardeningOption { number: 6, name: "delete-underscore-in-trailer-name", dir: "-", bit: HTTP_HRD_DEL_USCORE_TLR_NAM },
    HttpHardeningOption { number: 7, name: "delete-unregistered-header-fields", dir: "-", bit: HTTP_HRD_DEL_UNREG_HDR },
    HttpHardeningOption { number: 8, name: "delete-unregistered-trailer-fields", dir: "-", bit: HTTP_HRD_DEL_UNREG_TLR },
    HttpHardeningOption { number: 9, name: "delete-all-trailer-fields", dir: "-", bit: HTTP_HRD_DEL_ALL_TLR },
    HttpHardeningOption { number: 10, name: "reject-header-trailer-folding", dir: "-", bit: HTTP_HRD_REJ_HDR_FOLD },
    HttpHardeningOption { number: 11, name: "reject-ctl-in-header-trailer", dir: "-", bit: HTTP_HRD_REJ_CTL_IN_HDR },
    HttpHardeningOption { number: 12, name: "reject-content-length-with-te", dir: "-", bit: HTTP_HRD_REJ_CL_TE },
    HttpHardeningOption { number: 13, name: "reject-content-length-leading-zero", dir: "-", bit: HTTP_HRD_REJ_CL_LEAD_ZERO },
    HttpHardeningOption { number: 14, name: "reject-duplicate-content-length", dir: "-", bit: HTTP_HRD_REJ_CL_DUP },
    HttpHardeningOption { number: 15, name: "reject-forbidden-payload", dir: "res", bit: HTTP_HRD_REJ_FORB_PAYLOAD },
    HttpHardeningOption { number: 16, name: "reject-out-of-range-status", dir: "res", bit: HTTP_HRD_REJ_OOR_STATUS },
    HttpHardeningOption { number: 17, name: "reject-advanced-methods", dir: "req", bit: HTTP_HRD_REJ_ADV_METH },
    HttpHardeningOption { number: 18, name: "reject-unexpected-request-payload", dir: "req", bit: HTTP_HRD_REJ_UNEXP_REQ_PLD },
    HttpHardeningOption { number: 19, name: "reject-unexpected-request-upgrade", dir: "req", bit: HTTP_HRD_REJ_UNEXP_REQ_UPG },
];

/// The option named `name`, if any.
pub fn option_by_name(name: &str) -> Option<&'static HttpHardeningOption> {
    HTTP_HARDENING_OPTIONS.iter().find(|o| o.name == name)
}

/// ` Maybe you meant '<name>' ?` when an option (or one of the `all` shorthands) is close
/// to `word`, an unknown one; empty when none is.
#[must_use]
pub fn option_hint(word: &str) -> String {
    let mut names: Vec<&str> = HTTP_HARDENING_OPTIONS.iter().map(|o| o.name).collect();
    names.extend(["all-reject", "all-delete", "all"]);
    crate::fuzzy::closest_keyword(&names, word).map_or(String::new(), |n| format!(" Maybe you meant '{n}' ?"))
}

/// The option with the given 1-based row number, if any.
pub fn option_by_number(number: u32) -> Option<&'static HttpHardeningOption> {
    HTTP_HARDENING_OPTIONS.iter().find(|o| o.number == number)
}

/// One message's `http-hardening` accounting (`struct http_hdng_chk`,
/// `include/haproxy/http-t.h`): `rules` is the profile's mask, `found` the bits
/// whose condition was met while parsing, `fixed` the bits the profile enforced
/// (the check that returns `true` and changes or refuses the message). Behind
/// `fs.hdng.found`/`fs.hdng.fixed` and `bs.hdng.found`/`bs.hdng.fixed`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct HdngChk {
    pub rules: u32,
    pub found: u32,
    pub fixed: u32,
}

impl HdngChk {
    /// The `http_harden` macro (`include/haproxy/http.h`): record `flag` in
    /// `found`, and in `fixed` too (returning `true`, enforce) when the
    /// profile carries it. Callers note a flag exactly when its condition is
    /// met, even when the profile does not enforce it.
    pub fn note(&mut self, flag: u32) -> bool {
        self.found |= flag;
        if self.rules & flag != 0 {
            self.fixed |= flag;
            true
        } else {
            false
        }
    }
}

/// The keyword of the lowest reject bit of `mask` (`sample_conv_hdng_rej_name`,
/// `src/http_conv.c`): `None` when the mask has no reject bit (a delete-only
/// mask, or zero). The converter behind `%[fs.hdng.fixed,hdng_rej_name]`.
#[must_use]
pub fn hdng_rej_name(mask: u32) -> Option<&'static str> {
    let mut mask = mask & HTTP_HRD_ALL_REJECT;
    if mask == 0 {
        return None;
    }
    mask &= mask.wrapping_neg();
    HTTP_HARDENING_OPTIONS.iter().find(|o| o.bit == mask).map(|o| o.name)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `HdngChk::note` is the `http_harden` macro (`include/haproxy/http.h`): the
    /// condition records in `found` every time, and in `fixed` (returning `true`,
    /// enforce) only when the profile carries the bit.
    #[test]
    fn note_records_found_always_fixed_when_enforced() {
        let mut h = HdngChk { rules: HTTP_HRD_DEL_USCORE_HDR_NAM, ..HdngChk::default() };
        assert!(!h.note(HTTP_HRD_REJ_USCORE_HDR_NAM));
        assert_eq!(h.found, HTTP_HRD_REJ_USCORE_HDR_NAM);
        assert_eq!(h.fixed, 0);
        assert!(h.note(HTTP_HRD_DEL_USCORE_HDR_NAM));
        assert_eq!(h.found, HTTP_HRD_REJ_USCORE_HDR_NAM | HTTP_HRD_DEL_USCORE_HDR_NAM);
        assert_eq!(h.fixed, HTTP_HRD_DEL_USCORE_HDR_NAM);
    }

    /// `hdng_rej_name` (`sample_conv_hdng_rej_name`): the lowest reject bit of the
    /// mask's keyword, `None` when the mask has no reject bit.
    #[test]
    fn rej_name_picks_the_lowest_reject_bit() {
        assert_eq!(hdng_rej_name(0), None);
        assert_eq!(hdng_rej_name(HTTP_HRD_DEL_USCORE_HDR_NAM), None);
        assert_eq!(hdng_rej_name(HTTP_HRD_REJ_FORB_PAYLOAD), Some("reject-forbidden-payload"));
        assert_eq!(hdng_rej_name(HTTP_HRD_REJ_OOR_STATUS | HTTP_HRD_REJ_FORB_PAYLOAD), Some("reject-forbidden-payload"));
        assert_eq!(hdng_rej_name(HTTP_HRD_ALL_REJECT), Some("reject-duplicate-host-header"));
        assert_eq!(hdng_rej_name(HTTP_HRD_REJ_LCASE_METHOD | HTTP_HRD_DEL_ALL_TLR), Some("reject-lowercase-method"));
    }
}