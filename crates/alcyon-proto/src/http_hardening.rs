// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See
// https://github.com/cyberia/haproxy for the original. This is a memory-safe
// reimplementation; the license text of the original applies to the parts
// derived from it.

//! The `http-hardening` profile masks (NEW-IN-3.5).
//!
//! The checks a profile can turn on, matching `HAProxy`'s `HTTP_HRD_*` bit values
//! (`include/haproxy/http-t.h`). The request-side checks the H1 parser applies (this part of the
//! feature) are: `REJ_DUP_HOST_HDR`, `REJ_LCASE_METHOD`, `REJ_USCORE_HDR_NAM`,
//! `REJ_HDR_FOLD`, `REJ_CTL_IN_HDR`, `DEL_USCORE_HDR_NAM`, `DEL_UNREG_HDR`, `REJ_CL_TE` and
//! `REJ_CL_LEAD_ZERO`. The trailer/response-side checks (marked with `TLR`, and the response
//! `block-outgoing-*`/`delete-outgoing-*`/`adjust-*` ones) are not implemented in this part.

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

/// The reject checks (`all-reject`), per `HAProxy`'s `HTTP_HRD_ALL_REJECT`.
pub const HTTP_HRD_ALL_REJECT: u32 = HTTP_HRD_REJ_DUP_HOST_HDR
    | HTTP_HRD_REJ_LCASE_METHOD
    | HTTP_HRD_REJ_USCORE_HDR_NAM
    | HTTP_HRD_REJ_USCORE_TLR_NAM
    | HTTP_HRD_REJ_HDR_FOLD
    | HTTP_HRD_REJ_CTL_IN_HDR
    | HTTP_HRD_REJ_CL_TE
    | HTTP_HRD_REJ_CL_LEAD_ZERO;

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

/// The default contents of the implicit `untrusted` profile, per `HAProxy`'s
/// `HTTP_HRD_UNTRUSTED_DEFAULT`: five reject checks.
pub const HTTP_HRD_UNTRUSTED_DEFAULT: u32 = HTTP_HRD_REJ_LCASE_METHOD
    | HTTP_HRD_REJ_HDR_FOLD
    | HTTP_HRD_REJ_CTL_IN_HDR
    | HTTP_HRD_REJ_CL_TE
    | HTTP_HRD_REJ_CL_LEAD_ZERO;

/// The implicit `trusted` profile: everything off.
pub const HTTP_HRD_TRUSTED_DEFAULT: u32 = HTTP_HRD_DEFAULT;

/// One hardening option, in the order `show http-hardening` lists them (row 1 is
/// `reject-duplicate-host-header`, row 13 is `reject-content-length-leading-zero`).
pub struct HttpHardeningOption {
    pub number: u32,
    pub name: &'static str,
    pub bit: u32,
}

/// The 13 options, in `show http-hardening` row order.
pub const HTTP_HARDENING_OPTIONS: [HttpHardeningOption; 13] = [
    HttpHardeningOption { number: 1, name: "reject-duplicate-host-header", bit: HTTP_HRD_REJ_DUP_HOST_HDR },
    HttpHardeningOption { number: 2, name: "reject-lowercase-method", bit: HTTP_HRD_REJ_LCASE_METHOD },
    HttpHardeningOption { number: 3, name: "reject-underscore-in-header-name", bit: HTTP_HRD_REJ_USCORE_HDR_NAM },
    HttpHardeningOption { number: 4, name: "reject-underscore-in-trailer-name", bit: HTTP_HRD_REJ_USCORE_TLR_NAM },
    HttpHardeningOption { number: 5, name: "delete-underscore-in-header-name", bit: HTTP_HRD_DEL_USCORE_HDR_NAM },
    HttpHardeningOption { number: 6, name: "delete-underscore-in-trailer-name", bit: HTTP_HRD_DEL_USCORE_TLR_NAM },
    HttpHardeningOption { number: 7, name: "delete-unregistered-header-fields", bit: HTTP_HRD_DEL_UNREG_HDR },
    HttpHardeningOption { number: 8, name: "delete-unregistered-trailer-fields", bit: HTTP_HRD_DEL_UNREG_TLR },
    HttpHardeningOption { number: 9, name: "delete-all-trailer-fields", bit: HTTP_HRD_DEL_ALL_TLR },
    HttpHardeningOption { number: 10, name: "reject-header-trailer-folding", bit: HTTP_HRD_REJ_HDR_FOLD },
    HttpHardeningOption { number: 11, name: "reject-ctl-in-header-trailer", bit: HTTP_HRD_REJ_CTL_IN_HDR },
    HttpHardeningOption { number: 12, name: "reject-content-length-with-te", bit: HTTP_HRD_REJ_CL_TE },
    HttpHardeningOption { number: 13, name: "reject-content-length-leading-zero", bit: HTTP_HRD_REJ_CL_LEAD_ZERO },
];

/// The option named `name`, if any.
pub fn option_by_name(name: &str) -> Option<&'static HttpHardeningOption> {
    HTTP_HARDENING_OPTIONS.iter().find(|o| o.name == name)
}

/// The option with the given 1-based row number, if any.
pub fn option_by_number(number: u32) -> Option<&'static HttpHardeningOption> {
    HTTP_HARDENING_OPTIONS.iter().find(|o| o.number == number)
}