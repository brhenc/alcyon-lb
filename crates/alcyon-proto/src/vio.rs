// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
//! The HTTP/1 violations `global.acc_hreq_vio` / `global.acc_hres_vio` gate
//! (`acceptable-http-request-violations` / `acceptable-http-response-violations`,
//! `http_violations[]` in `src/http.c`, bit positions from `HTTP_VIO_*` in
//! `include/haproxy/http-t.h`).
//!
//! Each constant is the bit of one violation in the mask. A violation is let through
//! only when the matching `option accept-unsafe-violations-in-http-request` /
//! `option accept-unsafe-violations-in-http-response` is set **and** its bit is in
//! the mask; both masks start at `u32::MAX` (`all`), so an `accept-unsafe` option
//! alone relaxes every violation, exactly as `haproxy.c` initialises them.

/// The violations let through: those of the directive's `mask`, none without the proxy's
/// `accept-unsafe` option. The parsers test this one word, once per check.
#[inline(always)]
#[allow(clippy::inline_always)] // two instructions
#[must_use]
pub const fn accepted(option: bool, mask: u32) -> u32 {
    if option { mask } else { 0 }
}

/// Fragment (`#`) in the request target.
pub const VIO_URL_FRAG: u32 = 1 << 0;
/// A non-ASCII (`>= 128`) byte in the request target.
pub const VIO_URL_NON_ASCII: u32 = 1 << 1;
/// A response status code longer than three digits.
pub const VIO_STATUS_LONG: u32 = 1 << 2;
/// A response status code shorter than three digits.
pub const VIO_STATUS_SHORT: u32 = 1 << 3;
/// A non-token character in a header name.
pub const VIO_HDR_NAME_NON_TOK: u32 = 1 << 4;
/// A NUL byte in a header value.
pub const VIO_HDR_VALUE_NUL: u32 = 1 << 5;
/// An inconsistent `Transfer-Encoding` (empty, repeated `chunked`, ...).
pub const VIO_TE_BAD: u32 = 1 << 6;
/// An authority that does not parse (`http://a,b/`).
pub const VIO_AUTH_UNPARSABLE: u32 = 1 << 7;
/// A `CONNECT` authority that is not `host:port`.
pub const VIO_AUTH_CONNECT_INV: u32 = 1 << 8;
/// An authority with an empty host component (`http:///path`).
pub const VIO_AUTH_EMPTY_HOST: u32 = 1 << 9;
/// The authority host differs from the `Host` header.
pub const VIO_AUTH_HOST_DIFF: u32 = 1 << 10;
/// A version string other than `HTTP/<digit>.<digit>`.
pub const VIO_VERSION_STRING: u32 = 1 << 11;
/// A missing or invalid websocket key (`Sec-WebSocket-Key` / `Sec-WebSocket-Accept`).
pub const VIO_WEBSOCKET_KEY: u32 = 1 << 12;
/// A `1xx` response to an HTTP/1.0 request.
pub const VIO_1XX_HTTP_1_0: u32 = 1 << 13;
/// A `TRACE` request carrying a body.
pub const VIO_TRACE_CONTENT: u32 = 1 << 14;

/// Which directive a violation may be named by.
pub const DIR_REQ: u8 = 1;
pub const DIR_RES: u8 = 2;
pub const DIR_BOTH: u8 = DIR_REQ | DIR_RES;

/// What a violation name in a directive means, in the order of `http_violations[]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ViolationValue {
    /// One violation bit.
    Bits(u32),
    /// `none`: the segment contributes no bits.
    None,
    /// `all`: the segment contributes every bit.
    All,
}

/// One row of `http_violations[]`: the name as written, what it means, and the
/// direction(s) it may be named by.
pub struct ViolationDef {
    pub name: &'static str,
    pub value: ViolationValue,
    pub dir: u8,
}

pub const VIOLATION_DEFS: &[ViolationDef] = &[
    ViolationDef { name: "none", value: ViolationValue::None, dir: DIR_BOTH },
    ViolationDef { name: "fragment-in-url", value: ViolationValue::Bits(VIO_URL_FRAG), dir: DIR_REQ },
    ViolationDef { name: "non-ascii-in-url", value: ViolationValue::Bits(VIO_URL_NON_ASCII), dir: DIR_REQ },
    ViolationDef { name: "long-status-code", value: ViolationValue::Bits(VIO_STATUS_LONG), dir: DIR_RES },
    ViolationDef { name: "short-status-code", value: ViolationValue::Bits(VIO_STATUS_SHORT), dir: DIR_RES },
    ViolationDef { name: "non-token-in-header-name", value: ViolationValue::Bits(VIO_HDR_NAME_NON_TOK), dir: DIR_BOTH },
    ViolationDef { name: "nul-in-header-value", value: ViolationValue::Bits(VIO_HDR_VALUE_NUL), dir: DIR_BOTH },
    ViolationDef { name: "inconsistent-transfer-encoding", value: ViolationValue::Bits(VIO_TE_BAD), dir: DIR_RES },
    ViolationDef { name: "unparsable-authority", value: ViolationValue::Bits(VIO_AUTH_UNPARSABLE), dir: DIR_REQ },
    ViolationDef { name: "invalid-connect-authority", value: ViolationValue::Bits(VIO_AUTH_CONNECT_INV), dir: DIR_REQ },
    ViolationDef { name: "empty-authority-host", value: ViolationValue::Bits(VIO_AUTH_EMPTY_HOST), dir: DIR_REQ },
    ViolationDef { name: "mismatch-authority-host", value: ViolationValue::Bits(VIO_AUTH_HOST_DIFF), dir: DIR_REQ },
    ViolationDef { name: "invalid-version-string", value: ViolationValue::Bits(VIO_VERSION_STRING), dir: DIR_BOTH },
    ViolationDef { name: "invalid-websocket-key", value: ViolationValue::Bits(VIO_WEBSOCKET_KEY), dir: DIR_BOTH },
    ViolationDef { name: "http-1.0-status-1xx", value: ViolationValue::Bits(VIO_1XX_HTTP_1_0), dir: DIR_RES },
    ViolationDef { name: "trace-with-content", value: ViolationValue::Bits(VIO_TRACE_CONTENT), dir: DIR_REQ },
    ViolationDef { name: "all", value: ViolationValue::All, dir: DIR_BOTH },
];

/// The definition of a violation name, or `None` when it is not one.
#[must_use]
pub fn lookup(name: &str) -> Option<&'static ViolationDef> {
    VIOLATION_DEFS.iter().find(|d| d.name == name)
}
