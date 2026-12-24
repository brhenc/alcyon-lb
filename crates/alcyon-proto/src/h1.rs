// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from HAProxy src/h1.c, src/mux_h1.c and include/haproxy/h1.h.
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! HTTP/1.1 Wire Parser and Framing.
//!
//! Converts raw HTTP/1.1 and HTTP/1.0 wire streams into [`Htx`] blocks.

use crate::htx::{HtxBlockType, HtxSlice};
use crate::http_hardening::{
    HTTP_HRD_DEL_UNREG_HDR, HTTP_HRD_DEL_USCORE_HDR_NAM, HTTP_HRD_REJ_CTL_IN_HDR,
    HTTP_HRD_REJ_DUP_HOST_HDR, HTTP_HRD_REJ_HDR_FOLD, HTTP_HRD_REJ_CL_DUP,
    HTTP_HRD_REJ_CL_LEAD_ZERO, HTTP_HRD_REJ_CL_TE, HTTP_HRD_REJ_LCASE_METHOD,
    HTTP_HRD_REJ_ADV_METH, HTTP_HRD_REJ_FORB_PAYLOAD, HTTP_HRD_REJ_OOR_STATUS,
    HTTP_HRD_REJ_UNEXP_REQ_PLD, HTTP_HRD_REJ_UNEXP_REQ_UPG, HTTP_HRD_REJ_USCORE_HDR_NAM,
    HTTP_HRD_DEL_ALL_TLR, HTTP_HRD_DEL_UNREG_TLR, HTTP_HRD_DEL_USCORE_TLR_NAM,
    HTTP_HRD_REJ_USCORE_TLR_NAM,
};
use std::io;
use std::sync::atomic::{AtomicU16, AtomicUsize, Ordering};

/// Current parser phase.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum H1Phase {
    StartLine,
    Headers,
    BodyFixed {
        remaining: usize,
    },
    BodyChunked {
        chunk_rem: usize,
        waiting_crlf: bool,
    },
    Trailers,
    Done,
    Error,
}

/// An HTTP/1 message refused with a status other than 400, carried inside the
/// `io::Error` of a parse: `HAProxy` answers 413 and 422 to some requests its parser
/// accepts (`h1_process_input` in mux_h1.c).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Refusal(pub u16);

/// A [`Refusal`] with what caused it, as the payload of an `io::Error`.
#[derive(Debug)]
struct RefusalWhy(u16, &'static str);

impl std::fmt::Display for RefusalWhy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} (refused with {})", self.1, self.0)
    }
}

impl std::error::Error for RefusalWhy {}

impl Refusal {
    #[must_use]
    pub fn error(status: u16, why: &'static str) -> io::Error {
        io::Error::new(io::ErrorKind::InvalidData, RefusalWhy(status, why))
    }

    /// The status an error from a parse asks for: its own, or 400.
    #[must_use]
    pub fn status_of(e: &io::Error) -> u16 {
        e.get_ref().and_then(|e| e.downcast_ref::<RefusalWhy>()).map_or(400, |r| r.0)
    }
}

/// The `Transfer-Encoding` lines of a head, read as one list in order, by the rules of
/// `HAProxy`'s `h1_parse_xfer_enc_header` (src/h1.c).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools)]
pub struct TransferCodings {
    /// At least one `Transfer-Encoding` line.
    pub present: bool,
    /// The last coding of the list is `chunked`: the message is chunked.
    pub chunked_last: bool,
    /// A coding other than `chunked` (`H1_MF_TE_OTHER`).
    pub other: bool,
    /// An empty line or element, a trailing comma, `chunked` twice, or (in a request) a
    /// coding after `chunked`.
    pub invalid: bool,
}

/// A header name or value as the framing readings take it: its bytes, whatever holds them
/// (T581: the framing of a message is read as bytes, as `HAProxy` reads it, not as UTF-8).
pub trait FieldBytes {
    fn field_bytes(&self) -> &[u8];
}

impl FieldBytes for [u8] {
    fn field_bytes(&self) -> &[u8] {
        self
    }
}

impl FieldBytes for str {
    fn field_bytes(&self) -> &[u8] {
        self.as_bytes()
    }
}

impl FieldBytes for String {
    fn field_bytes(&self) -> &[u8] {
        self.as_bytes()
    }
}

impl FieldBytes for std::borrow::Cow<'_, str> {
    fn field_bytes(&self) -> &[u8] {
        self.as_bytes()
    }
}

impl<T: FieldBytes + ?Sized> FieldBytes for &T {
    fn field_bytes(&self) -> &[u8] {
        (**self).field_bytes()
    }
}

/// `s` without the blanks (`SP`, `HTAB`) at either end.
fn trim_lws(s: &[u8]) -> &[u8] {
    let start = s.iter().position(|&c| c != b' ' && c != b'\t').unwrap_or(s.len());
    let end = s.iter().rposition(|&c| c != b' ' && c != b'\t').map_or(start, |e| e + 1);
    &s[start..end.max(start)]
}

impl TransferCodings {
    pub fn of<N: FieldBytes, V: FieldBytes>(headers: impl Iterator<Item = (N, V)>, is_response: bool) -> Self {
        let mut t = TransferCodings::default();
        let mut chunked_seen = false;
        for (_, value) in headers.filter(|(n, _)| n.field_bytes().eq_ignore_ascii_case(b"transfer-encoding")) {
            t.present = true;
            let v = trim_lws(value.field_bytes());
            if v.is_empty() || v.ends_with(b",") {
                t.invalid = true;
            }
            for word in v.split(|&c| c == b',').map(trim_lws) {
                t.chunked_last = false;
                if word.is_empty() {
                    t.invalid = true;
                } else if word.eq_ignore_ascii_case(b"chunked") {
                    t.invalid |= chunked_seen;
                    chunked_seen = true;
                    t.chunked_last = true;
                } else {
                    t.invalid |= chunked_seen && !is_response;
                    t.other = true;
                }
            }
        }
        t
    }
}

/// HTTP/1.1 Parser state.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone)]
pub struct H1Parser {
    pub is_response: bool,
    pub phase: H1Phase,
    pub content_length: Option<usize>,
    pub is_chunked: bool,
    pub is_upgrade: bool,
    pub connection_close: bool,
    /// Set when the message carried both `Content-Length` and `Transfer-Encoding`.
    /// The Content-Length was dropped per RFC 7230 §3.3.3 and the connection must not
    /// be reused.
    pub framing_conflict: bool,
    pub saw_bare_cr: bool,
    pub prev_delim_len: usize,
    /// Set when the request head was rewritten while parsing it -- a repeated `Host`
    /// dropped, or the authority and `Host` normalised (`crate::authority`) -- so the
    /// head must be forwarded from the HTX, not as received.
    pub head_rewritten: bool,
    /// `option accept-unsafe-violations-in-http-request`: a `#` in the request target, and
    /// a forbidden character in an authority, are let through. Kept across `reset`.
    pub accept_unsafe_request: bool,
    /// `global acceptable-http-request-violations` (`crate::vio`): the violations
    /// `accept_unsafe_request` may relax. `u32::MAX` (`all`) when unset. Kept across `reset`.
    pub acc_hreq_vio: u32,
    /// The parser reads wire bytes (as opposed to a head written from decoded fields by
    /// `finish_request_head`): the `TRACE`-with-a-body check runs only then.
    pub wire: bool,
    /// Global `h1-accept-payload-with-any-method`: let a HTTP/1.0 `GET`/`HEAD`/`DELETE` request
    /// that carries a body through instead of refusing it with `413 Payload Too Large`.
    /// Kept across `reset`.
    pub h1_accept_payload_with_any_method: bool,
    /// Global `h1-do-not-close-on-insecure-transfer-encoding`: a request with both
    /// `Transfer-Encoding` and `Content-Length` is sanitized (the CL is dropped) but the
    /// connection is not forced to close. Kept across `reset`.
    pub h1_do_not_close_on_insecure_t_e: bool,
    /// The request line just indexed carried a glitch let through under
    /// `accept-unsafe-violations-in-http-request` (a `#` or a forbidden byte in the target).
    /// Set by [`Self::index_request_line`], read by the connection to count it.
    pub glitch: bool,
    /// NEW-IN-3.5: the `http-hardening` profile of the listener this connection came in
    /// on, with its found/fixed accounting (behind `fs.hdng.*` / `bs.hdng.*`). `None`
    /// when the listener has no profile: no check runs and nothing is recorded. A
    /// profile with mask 0 (`trusted`) still records `found`. The parser carries it
    /// so the checks can be applied while the head is parsed; the listener is the
    /// authoritative store.
    pub hdng: Option<crate::http_hardening::HdngChk>,
    /// Header lines of the request head so far, against [`MAX_REQUEST_HEADERS`].
    pub header_lines: u16,
    /// The effective header-line limit for this head (`tune.http.maxhdr` minus one): the
    /// number of header lines the head may carry. Read once at parser creation.
    pub max_headers: u16,
    /// The last header line was a `TE` that is not sent on (its continuation lines are not).
    last_dropped: bool,
    /// The headers of the head so far that the end of the head reads again ([`SEEN_CL`] and
    /// the others), noted as each line is parsed (T436), as `HAProxy` sets `h1m->flags` in
    /// `h1_headers_to_hdr_list`: what the head lacks is not looked for in the HTX.
    seen: u8,
    /// `Host` lines of the head so far (counted to 2), and the block of the first.
    hosts: u8,
    host_at: usize,
    /// What the end of the head reads of the request line, read as it was parsed.
    line: Option<ParsedLine>,
}

/// What a request line said, kept by the parser for the end of the head (T436).
#[derive(Debug, Clone, Copy)]
#[allow(clippy::struct_excessive_bools)]
struct ParsedLine {
    target: crate::authority::Target,
    http11: bool,
    http10: bool,
    /// `GET`, `HEAD` or `DELETE`.
    bodiless: bool,
    /// A method with no defined payload semantics for a request (`reject-unexpected-request-payload`):
    /// `GET`, `HEAD`, `DELETE`, `OPTIONS` or `TRACE`, as `HAProxy` matches them, case-sensitively.
    payloadless: bool,
    connect: bool,
    /// `TRACE`: a body is the `trace-with-content` violation.
    trace: bool,
}

/// What the head's framing rules ask of the method, read in one comparison for the usual ones.
#[derive(Clone, Copy, Default)]
struct MethodFacts {
    bodiless: bool,
    payloadless: bool,
    connect: bool,
    trace: bool,
}

impl MethodFacts {
    #[inline]
    fn of(method: &[u8]) -> Self {
        match method {
            b"GET" | b"HEAD" | b"DELETE" => MethodFacts { bodiless: true, payloadless: true, ..Self::default() },
            b"POST" | b"PUT" | b"PATCH" => Self::default(),
            _ => MethodFacts {
                bodiless: false,
                payloadless: matches!(method, b"OPTIONS" | b"TRACE"),
                connect: method.eq_ignore_ascii_case(b"CONNECT"),
                trace: method.eq_ignore_ascii_case(b"TRACE"),
            },
        }
    }
}

impl ParsedLine {
    fn of(method: &[u8], uri: &[u8], version: &[u8], acc: u32) -> Self {
        let m = MethodFacts::of(method);
        ParsedLine {
            target: crate::authority::Target::of(uri),
            http11: version_is_11(version),
            // An unknown version (`HTTP/1.10`, `FOO`) is HTTP/1.0, but only with the option
            // and the `invalid-version-string` bit; without it the parser refused it, so
            // the check is free on the common path.
            http10: version == b"HTTP/1.0" || (acc & crate::vio::VIO_VERSION_STRING != 0 && !is_http_version_bytes(version)),
            bodiless: m.bodiless,
            payloadless: m.payloadless,
            connect: m.connect,
            trace: m.trace,
        }
    }

    /// The line `method <target> HTTP/1.1` of an HTTP/2 or HTTP/3 request, whose target the
    /// writer of the head already read.
    fn of_h11(method: &[u8], target: crate::authority::Target) -> Self {
        let m = MethodFacts::of(method);
        ParsedLine { target, http11: true, http10: false, bodiless: m.bodiless, payloadless: m.payloadless, connect: m.connect, trace: m.trace }
    }
}

/// What the writer of a request head from decoded fields (`h2::write_request_htx`) learned of
/// the headers it wrote, one by one ([`Self::add`]), so that [`finish_request_head`] does not
/// read the blocks again: the lines the limit counts, which of `Content-Length`, `Upgrade` and
/// `Connection` there are, where the one `Host` is, and the one canonical length when there is
/// exactly one such field (CP2a-b).
#[derive(Debug, Clone, Copy)]
pub struct HeadScan {
    header_lines: u16,
    seen: u8,
    hosts: u8,
    host_at: usize,
    cl_fields: u8,
    cl: Option<usize>,
    target: crate::authority::Target,
}

impl HeadScan {
    /// A head whose request target is `target`.
    #[must_use]
    pub fn new(target: crate::authority::Target) -> Self {
        HeadScan { header_lines: 0, seen: 0, hosts: 0, host_at: 0, cl_fields: 0, cl: None, target }
    }

    /// The header written as block `at`.
    pub fn add(&mut self, at: usize, name: &[u8], value: &[u8]) {
        self.header_lines += u16::from(!uncounted(name, value));
        let bit = seen_bit(name);
        self.seen |= bit;
        if bit == SEEN_CL {
            self.cl_fields = self.cl_fields.saturating_add(1);
            self.cl = canonical_length(value);
        } else if name.len() == 4 && name.eq_ignore_ascii_case(b"host") {
            if self.hosts == 0 {
                self.host_at = at;
            }
            self.hosts = self.hosts.saturating_add(1).min(2);
        }
    }
}

/// A `Content-Length` value that is one length in canonical digits: no sign, no blank, no list,
/// no leading zero, and in range. Any other is read (and refused or rewritten) from the head.
fn canonical_length(v: &[u8]) -> Option<usize> {
    if v.is_empty() || !v.iter().all(u8::is_ascii_digit) || (v.len() > 1 && v[0] == b'0') {
        return None;
    }
    std::str::from_utf8(v).ok()?.parse().ok()
}

#[cfg(debug_assertions)]
thread_local! {
    static REQUEST_PARSES: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
    static REQUEST_COPIES: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
    static HEAD_WALKS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// Walks over the blocks of a request head that [`finish_request_head`] made, or the end of the
/// head ([`H1Parser`]) made of a `Content-Length` (debug builds; 0 in release): a pin that an
/// HTTP/2 or HTTP/3 request head written by `write_request_htx` is not read again when its
/// fields prove the head has one host, at most one canonical length and no `Upgrade` (CP2a-b).
#[must_use]
pub fn head_walks() -> u64 {
    #[cfg(debug_assertions)]
    return HEAD_WALKS.with(std::cell::Cell::get);
    #[cfg(not(debug_assertions))]
    0
}

#[cfg(debug_assertions)]
fn count_head_walk() {
    HEAD_WALKS.with(|c| c.set(c.get() + 1));
}

/// Of [`request_parses`], those [`H1Parser::parse`] made, copying the head's fields into the
/// HTX, rather than [`H1Parser::index_head_in_place`] (debug builds; 0 in release): X2 pins that
/// an HTTP/1 request head on the proxy's path is indexed where it is.
#[must_use]
pub fn copied_request_parses() -> u64 {
    #[cfg(debug_assertions)]
    return REQUEST_COPIES.with(std::cell::Cell::get);
    #[cfg(not(debug_assertions))]
    0
}

/// Request heads [`H1Parser::parse`] has started on this thread (debug builds; 0 in release):
/// a test pins that an HTTP/2 or HTTP/3 request head, written as HTX from its decoded fields,
/// is never parsed as HTTP/1 text (E1).
#[must_use]
pub fn request_parses() -> u64 {
    #[cfg(debug_assertions)]
    return REQUEST_PARSES.with(std::cell::Cell::get);
    #[cfg(not(debug_assertions))]
    0
}

/// A `Content-Length` header was parsed ([`H1Parser`]'s `seen`).
const SEEN_CL: u8 = 1;
/// A `Transfer-Encoding` header.
const SEEN_TE: u8 = 2;
/// A `Connection` header.
const SEEN_CONN: u8 = 4;
/// An `Upgrade` header.
const SEEN_UPGRADE: u8 = 8;

/// The [`H1Parser`] `seen` bit of a header name.
fn seen_bit(name: &[u8]) -> u8 {
    match name.len() {
        7 if name.eq_ignore_ascii_case(b"upgrade") => SEEN_UPGRADE,
        10 if name.eq_ignore_ascii_case(b"connection") => SEEN_CONN,
        14 if name.eq_ignore_ascii_case(b"content-length") => SEEN_CL,
        17 if name.eq_ignore_ascii_case(b"transfer-encoding") => SEEN_TE,
        _ => 0,
    }
}

/// Header lines a request or response head may carry: `HAProxy`'s `tune.http.maxhdr` (101)
/// less one. Measured on 3.5-dev8: 100 lines pass, 101 are a 400 logged `PR--` for a
/// request and a 502 logged `PH--` for a response (T285). Lines [`uncounted`] are not counted.
pub const MAX_REQUEST_HEADERS: u16 = 100;

/// The `tune.http.maxhdr` value carried by the running process, set once when the engine
/// loads its configuration (the keyword's value, or `0` if it is unset). The parsers read
/// it write-free once per head and keep the derived limit in their own fields, so the
/// request path never touches the atomic after that.
pub static MAX_HTTP_HDR: AtomicU16 = AtomicU16::new(0);

/// The effective number of header lines a head may carry: `MAX_HTTP_HDR - 1` when set,
/// [`MAX_REQUEST_HEADERS`] otherwise (`tune.http.maxhdr` counts the head plus one end
/// marker, so a head of the default `101` carries `100` lines).
#[must_use]
pub fn max_headers() -> u16 {
    let v = MAX_HTTP_HDR.load(Ordering::Acquire);
    if v == 0 {
        MAX_REQUEST_HEADERS
    } else {
        v.saturating_sub(1)
    }
}

/// Set the `tune.http.maxhdr` value, once when the engine loads its configuration.
pub fn set_max_headers(v: u16) {
    MAX_HTTP_HDR.store(v, Ordering::Release);
}

/// `tune.bufsize` and `tune.bufsize - tune.maxrewrite`, set as [`MAX_HTTP_HDR`] is.
static BUFSIZE: AtomicUsize = AtomicUsize::new(16384);
static MAX_HEAD: AtomicUsize = AtomicUsize::new(16384 - 1024);

/// Set `tune.bufsize` and `tune.maxrewrite`, once when the engine loads its configuration.
pub fn set_head_room(bufsize: usize, maxrewrite: usize) {
    BUFSIZE.store(bufsize, Ordering::Release);
    MAX_HEAD.store(bufsize.saturating_sub(maxrewrite), Ordering::Release);
}

/// `tune.bufsize`.
#[must_use]
pub fn bufsize() -> usize {
    BUFSIZE.load(Ordering::Acquire)
}

/// Bytes of decoded names and values an HTTP/2 or HTTP/3 request head may carry: `tune.bufsize`
/// less `tune.maxrewrite`, the room `HAProxy`'s request buffer gives a head (T242, T626).
#[must_use]
pub fn max_head() -> usize {
    MAX_HEAD.load(Ordering::Acquire)
}

/// The most an HPACK block may grow to over HEADERS and CONTINUATION frames before its
/// connection fails: 64 KiB, more when a buffer holds more. What the decoded head may weigh is
/// checked after.
#[must_use]
pub fn max_header_block() -> usize {
    bufsize().max(65_536)
}

/// A `Connection` line holding only `close` and `keep-alive` tokens, or none (an empty
/// value, T286): `HAProxy` empties and
/// drops it while parsing (`h1_parse_connection_header`), so it does not count against
/// [`MAX_REQUEST_HEADERS`]. Measured: 100 lines and `Connection: close` pass, 100 and
/// `Connection: foo` or `Connection: close, foo` do not.
#[must_use]
pub fn uncounted(name: &[u8], value: &[u8]) -> bool {
    name.eq_ignore_ascii_case(b"connection") && {
        let mut tokens = value.split(|&b| b == b',').map(<[u8]>::trim_ascii).filter(|t| !t.is_empty());
        tokens.all(|t| t.eq_ignore_ascii_case(b"close") || t.eq_ignore_ascii_case(b"keep-alive"))
    }
}

impl H1Parser {
    #[must_use]
    pub fn new(is_response: bool) -> Self {
        H1Parser {
            is_response,
            phase: H1Phase::StartLine,
            content_length: None,
            is_chunked: false,
            is_upgrade: false,
            connection_close: false,
            framing_conflict: false,
            saw_bare_cr: false,
            prev_delim_len: 2,
            head_rewritten: false,
            accept_unsafe_request: false,
            acc_hreq_vio: u32::MAX,
            wire: false,
            h1_accept_payload_with_any_method: false,
            h1_do_not_close_on_insecure_t_e: false,
            glitch: false,
            hdng: None,
            header_lines: 0,
            max_headers: max_headers(),
            last_dropped: false,
            seen: 0,
            hosts: 0,
            host_at: 0,
            line: None,
        }
    }

    /// Set the `http-hardening` profile mask (NEW-IN-3.5). The mask belongs to the listener; the
    /// parser holds a copy, fresh for each head (`reset` clears the accounting). `None` means
    /// no profile: no check runs and nothing is recorded.
    pub fn set_hardening(&mut self, mask: Option<u32>) {
        self.hdng = mask.map(|rules| crate::http_hardening::HdngChk { rules, ..Default::default() });
    }

    /// A hardening check whose condition is met: record the flag in `found`, and in
    /// `fixed` too (returning `true`, enforce) when the profile carries it. `false`
    /// when there is no profile.
    fn harden(&mut self, flag: u32) -> bool {
        self.hdng.as_mut().is_some_and(|h| h.note(flag))
    }

    /// Resets the parser for the next HTTP request/response on a reused/keep-alive connection.
    pub fn reset(&mut self, is_response: bool) {
        self.is_response = is_response;
        self.phase = H1Phase::StartLine;
        self.content_length = None;
        self.is_chunked = false;
        self.is_upgrade = false;
        self.connection_close = false;
        self.saw_bare_cr = false;
        self.prev_delim_len = 2;
        self.head_rewritten = false;
        self.glitch = false;
        if let Some(h) = self.hdng.as_mut() {
            h.found = 0;
            h.fixed = 0;
        }
        self.header_lines = 0;
        self.max_headers = max_headers();
        self.last_dropped = false;
        self.seen = 0;
        self.hosts = 0;
        self.line = None;
    }

    /// Whether the head had an `Upgrade` header (the parser may have taken it out since).
    #[must_use]
    pub fn saw_upgrade(&self) -> bool {
        self.seen & SEEN_UPGRADE != 0
    }

    /// Finalizes parsing on connection close / EOF (for HTTP/1.0 close delimiter fallback).
    pub fn finish(&mut self, htx: &mut HtxSlice<'_>) {
        if matches!(
            self.phase,
            H1Phase::BodyFixed {
                remaining: usize::MAX
            }
        ) {
            let _ = htx.push_eom();
            self.phase = H1Phase::Done;
        }
    }

    /// The `Upgrade` side of a request head, as `HAProxy` reads it (`h1_parse_upgrade_header`,
    /// `h1_postparse_req_hdrs` in src/h1_htx.c, `h1_search_websocket_key` in src/mux_h1.c):
    /// `h2c` and `h2` are taken out of every `Upgrade` line and a line left empty goes; every
    /// `Upgrade` line goes when no `Connection` line carries `upgrade` (the token goes from
    /// `Connection` in the other case, on the way out). A websocket handshake (`upgrade` in
    /// `Connection`, `websocket` in `Upgrade`) without a `Sec-WebSocket-Key` of 24 characters
    /// is refused with 400, but with `option accept-unsafe-violations-in-http-request`.
    fn check_upgrade(&mut self, htx: &mut HtxSlice<'_>) -> io::Result<()> {
        let mut conn_upg = false;
        let (mut websocket, mut key) = (false, false);
        // Each `Upgrade` line's index and, when it changes, what it becomes (empty: it goes).
        let mut edits: Vec<(usize, Option<String>)> = Vec::new();
        let named = |n: &[u8]| n.eq_ignore_ascii_case(b"connection") || n.eq_ignore_ascii_case(b"upgrade") || n.eq_ignore_ascii_case(b"sec-websocket-key");
        for (i, name, value) in htx.as_ref().header_blocks_where(named) {
            if name.eq_ignore_ascii_case("connection") {
                conn_upg |= crate::upgrade::tokens(value).any(|t| t.eq_ignore_ascii_case("upgrade"));
            } else if name.eq_ignore_ascii_case("upgrade") {
                // NEW-IN-3.5: `reject-unexpected-request-upgrade` takes out every token but
                // `websocket`, `h2c`, `h2` and `webtransport` as well. An unexpected token
                // records `found` either way (`http_harden` on the token); only the
                // enforced row takes the tokens out.
                let unexpected = crate::upgrade::tokens(value).any(|t| {
                    !t.eq_ignore_ascii_case("websocket") && !t.eq_ignore_ascii_case("webtransport")
                        && !t.eq_ignore_ascii_case("h2c") && !t.eq_ignore_ascii_case("h2")
                });
                let clean = if unexpected && self.harden(HTTP_HRD_REJ_UNEXP_REQ_UPG) {
                    crate::upgrade::clean_value_reject_unexpected(value)
                } else {
                    crate::upgrade::clean_value(value)
                };
                let v = clean.as_deref().unwrap_or(value);
                websocket |= crate::upgrade::tokens(v).any(|t| t.eq_ignore_ascii_case("websocket"));
                edits.push((i, clean));
            } else if name.eq_ignore_ascii_case("sec-websocket-key") {
                key |= value.len() == 24;
            }
        }
        if conn_upg && websocket && !key
            && self.acc() & crate::vio::VIO_WEBSOCKET_KEY == 0
        {
            self.phase = H1Phase::Error;
            return Err(io::Error::new(io::ErrorKind::InvalidData, "websocket handshake without a valid Sec-WebSocket-Key"));
        }
        for (i, clean) in edits.into_iter().rev() {
            if !conn_upg || clean.as_deref() == Some("") {
                htx.remove_block(i);
            } else if let Some(v) = clean {
                htx.replace_block_value(i, v.as_bytes()).map_err(|e| io::Error::new(io::ErrorKind::OutOfMemory, e))?;
            } else {
                continue;
            }
            self.head_rewritten = true;
        }
        Ok(())
    }

    /// Parses wire bytes into an [`HtxSlice`] transaction.
    /// Returns the number of consumed bytes.
    ///
    /// # Errors
    /// Returns an error if the HTTP stream contains framing syntax violations.
    pub fn parse(&mut self, input: &[u8], htx: &mut HtxSlice<'_>) -> io::Result<usize> {
        #[cfg(debug_assertions)]
        if !self.is_response && self.phase == H1Phase::StartLine {
            REQUEST_PARSES.with(|c| c.set(c.get() + 1));
            REQUEST_COPIES.with(|c| c.set(c.get() + 1));
        }
        let mut cursor = 0;

        while cursor < input.len() && self.phase != H1Phase::Done && self.phase != H1Phase::Error {
            match self.phase {
                H1Phase::StartLine => {
                    let consumed = self.parse_start_line(&input[cursor..], htx)?;
                    if consumed == 0 {
                        break;
                    }
                    cursor += consumed;
                }
                H1Phase::Headers => {
                    let consumed = self.parse_headers(&input[cursor..], htx)?;
                    if consumed == 0 {
                        break;
                    }
                    cursor += consumed;
                }
                H1Phase::BodyFixed { ref mut remaining } => {
                    let consumed = Self::parse_body_fixed(&input[cursor..], htx, remaining)?;
                    if consumed == 0 {
                        break;
                    }
                    cursor += consumed;
                    if *remaining == 0 {
                        htx.push_eom()
                            .map_err(|e| io::Error::new(io::ErrorKind::OutOfMemory, e))?;
                        self.phase = H1Phase::Done;
                    }
                }
                H1Phase::BodyChunked { .. } => {
                    let (consumed, reached_last_chunk) =
                        self.parse_body_chunked(&input[cursor..], htx)?;
                    cursor += consumed;
                    if reached_last_chunk {
                        self.phase = H1Phase::Trailers;
                    }
                    if consumed == 0 {
                        break;
                    }
                }
                H1Phase::Trailers => {
                    let (consumed, is_done) = self.parse_trailers(&input[cursor..], htx)?;
                    cursor += consumed;
                    if is_done {
                        htx.push_eom()
                            .map_err(|e| io::Error::new(io::ErrorKind::OutOfMemory, e))?;
                        self.phase = H1Phase::Done;
                        break;
                    }
                    if consumed == 0 {
                        break;
                    }
                }
                H1Phase::Done | H1Phase::Error => break,
            }
        }

        Ok(cursor)
    }

    fn find_line_end(&mut self, buf: &[u8]) -> Option<(usize, usize)> {
        // The first CR or LF decides (T433: found with `memchr2`, not a byte at a time).
        if let Some(i) = memchr::memchr2(b'\r', b'\n', buf) {
            if buf[i] == b'\r' {
                if i + 1 < buf.len() {
                    if buf[i + 1] == b'\n' {
                        return Some((i, 2));
                    }
                    // A CR not followed by LF is not a line terminator. Recognising it
                    // as one lets `GET / HTTP/1.1\rHost: h\r\r` parse, which HAProxy 3.5
                    // answers 400 to -- and a hop that disagrees about where lines end
                    // disagrees about where the message ends.
                    self.saw_bare_cr = true;
                    return Some((i, 1));
                }
                if self.saw_bare_cr {
                    return Some((i, 1));
                }
                // Single trailing \r might be part of CRLF across chunks
                return None;
            }
            if buf[i] == b'\n' {
                return Some((i, 1));
            }
        }
        None
    }

    fn parse_start_line(&mut self, input: &[u8], htx: &mut HtxSlice<'_>) -> io::Result<usize> {
        if !self.is_response {
            return self.parse_request_line(input, htx);
        }
        let Some((line_end, delim_len)) = self.find_line_end(input) else {
            return Ok(0);
        };
        // Read as bytes (T581): the status line of a response is not text to HAProxy.
        let (version, status, reason) = parse_response_line_bytes(&input[..line_end])?;
        htx.push_res_line_bytes(version, status, reason)
            .map_err(|e| io::Error::new(io::ErrorKind::OutOfMemory, e))?;

        self.prev_delim_len = delim_len;
        // A line ended by LF alone goes to the server ended by CRLF, as HAProxy writes the
        // head again from HTX: a hop that requires CRLF would otherwise see another message
        // (T285, V&V VV-8).
        self.head_rewritten |= delim_len == 1;
        self.phase = H1Phase::Headers;
        Ok(line_end + delim_len)
    }

    /// The violations this proxy lets a request through with ([`crate::vio::accepted`]).
    #[inline]
    fn acc(&self) -> u32 {
        crate::vio::accepted(self.accept_unsafe_request, self.acc_hreq_vio)
    }

    /// NEW-IN-3.5: what `http-hardening` says of the method: one that is not all uppercase is
    /// refused, and `reject-advanced-methods` allows only
    /// HEAD/GET/POST/PUT/OPTIONS/DELETE/PATCH/QUERY. Called only with a profile.
    #[cold]
    #[inline(never)]
    fn harden_method(&mut self, method: &[u8]) -> io::Result<()> {
        if method.iter().any(|&b| b.is_ascii_lowercase()) && self.harden(HTTP_HRD_REJ_LCASE_METHOD) {
            self.phase = H1Phase::Error;
            return Err(Refusal::error(400, "lowercase in the request method"));
        }
        if !matches!(method, b"HEAD" | b"GET" | b"POST" | b"PUT" | b"OPTIONS" | b"DELETE" | b"PATCH" | b"QUERY")
            && self.harden(HTTP_HRD_REJ_ADV_METH)
        {
            self.phase = H1Phase::Error;
            return Err(Refusal::error(405, "advanced method"));
        }
        Ok(())
    }

    /// A request line, read byte by byte as `HAProxy` reads it ([`scan_request_line`]).
    /// The HTX keeps the parts as received, the version too; a line that is not written to
    /// the server as it came (blanks, a version from 1.1 up but `HTTP/1.1`, a bare LF) has
    /// the head forwarded from the HTX.
    fn parse_request_line(&mut self, input: &[u8], htx: &mut HtxSlice<'_>) -> io::Result<usize> {
        let span = match scan_request_line(input, self.accept_unsafe_request, self.acc_hreq_vio) {
            ReqLineScan::Incomplete => return Ok(0),
            ReqLineScan::Invalid => {
                self.phase = H1Phase::Error;
                return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid request line"));
            }
            ReqLineScan::Complete(span) => span,
        };
        let (method, uri, version) = (&input[span.method], &input[span.uri], &input[span.version]);
        // A bare HTTP/0.9 line has no version: it is written as HTTP/1.0.
        let version = if version.is_empty() { &b"HTTP/1.0"[..] } else { version };
        if self.hdng.is_some() {
            self.harden_method(method)?;
        }
        if method.is_ascii() && uri.is_ascii() && version.is_ascii() {
            // The usual line: kept as bytes, nothing read as text.
            check_request_target_bytes(method, uri, self.acc())?;
            htx.push_req_line_ascii(method, uri, version)
                .map_err(|e| io::Error::new(io::ErrorKind::OutOfMemory, e))?;
        } else {
            // A target past ASCII: `scan_request_line` lets one through only with the option
            // (`accept-unsafe-violations-in-http-request`). Kept as its bytes, as it came; a
            // line that is not valid UTF-8 is forwarded unmodified (it cannot be read as text).
            check_request_target_bytes(method, uri, self.acc())?;
            let r = htx.push_req_line_bytes(method, uri, version);
            r.map_err(|e| io::Error::new(io::ErrorKind::OutOfMemory, e))?;
        }
        self.line = Some(ParsedLine::of(method, uri, version, self.acc()));
        self.prev_delim_len = span.eol_len;
        self.head_rewritten |= span.eol_len == 1 || !span.canonical;
        self.phase = H1Phase::Headers;
        Ok(span.eol + span.eol_len)
    }

    fn parse_headers(&mut self, input: &[u8], htx: &mut HtxSlice<'_>) -> io::Result<usize> {
        let Some((line_end, delim_len)) = self.find_line_end(input) else {
            return Ok(0);
        };

        if self.saw_bare_cr {
            self.phase = H1Phase::Error;
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "bare CR is not a line terminator",
            ));
        }

        if line_end == 0 {
            htx.finalize_last_header();
            // Empty line -> End of headers
            htx.push_eoh()
                .map_err(|e| io::Error::new(io::ErrorKind::OutOfMemory, e))?;
            self.on_headers_finished(htx)?;
            self.prev_delim_len = delim_len;
            self.head_rewritten |= delim_len == 1;
            Ok(delim_len)
        } else {
            let header_bytes = &input[..line_end];
            if header_bytes.starts_with(b" ") || header_bytes.starts_with(b"\t") {
                // Multiline header (obs-fold): append to previous header.
                // RFC 9112 §5.2 / HAProxy replaces preceding CRLF with 2 SP (or LF with 1 SP)
                // and preserves the continuation line's leading whitespace run.
                let prefix = if self.prev_delim_len == 2 { "  " } else { " " };
                let folded = header_bytes;
                if folded.iter().any(|&b| b == 0 || b == b'\r') {
                    self.phase = H1Phase::Error;
                    return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid character in header field value"));
                }
                // NEW-IN-3.5: `http-hardening` rejects obs-fold continuation lines (as the
                // in-place path does); a fold after a dropped header goes with it, unchecked.
                if !self.last_dropped && self.harden(HTTP_HRD_REJ_HDR_FOLD) {
                    self.phase = H1Phase::Error;
                    return Err(Refusal::error(400, "header folding is not accepted"));
                }
                if self.last_dropped {
                    // The continuation of a header that is not sent on.
                    self.head_rewritten = true;
                    self.prev_delim_len = delim_len;
                    return Ok(line_end + delim_len);
                }
                append_fold(htx, prefix, folded).map_err(|_| {
                    self.phase = H1Phase::Error;
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        "obs-fold continuation with no preceding header",
                    )
                })?;
                // Forwarded unfolded, from the HTX, as HAProxy does (tasks/T276).
                self.head_rewritten = true;
                self.prev_delim_len = delim_len;
                return Ok(line_end + delim_len);
            }

            // With the option and the `non-token-in-header-name` bit, a header whose name
            // carries a non-token character is dropped (T281), not refused: it is not added
            // to the HTX, and the head is rewritten.
            let (name, value) = if self.accept_unsafe_request && !self.is_response {
                let name_ok = self.acc_hreq_vio & crate::vio::VIO_HDR_NAME_NON_TOK != 0;
                let nul_ok = self.acc_hreq_vio & crate::vio::VIO_HDR_VALUE_NUL != 0;
                match parse_header_field_relaxed(header_bytes, name_ok, nul_ok)? {
                    None => {
                        // A dropped header: a following obs-fold is skipped with it, as with any header that is not sent.
                        self.head_rewritten = true;
                        self.last_dropped = true;
                        self.prev_delim_len = delim_len;
                        return Ok(line_end + delim_len);
                    }
                    Some((n, v)) => (n, v),
                }
            } else {
                parse_header_field(header_bytes)?
            };
            self.header_lines += u16::from(!uncounted(name, value));
            if !self.is_response && self.header_lines > self.max_headers {
                self.phase = H1Phase::Error;
                return Err(io::Error::new(io::ErrorKind::InvalidData, "too many header lines"));
            }
            htx.finalize_last_header();
            self.seen |= seen_bit(name);
            // `TE` is hop-by-hop: `HAProxy` sends on `te: trailers` when a token of it is
            // exactly `trailers`, and nothing otherwise, so that a server that honours `TE`
            // does not compress or chunk for a client that never asked (T286).
            self.last_dropped = false;
            if !self.is_response && name.eq_ignore_ascii_case(b"te") {
                if value.split(|&b| b == b',').any(|t| t.trim_ascii() == b"trailers") {
                    htx.push_header("te", "trailers").map_err(|e| io::Error::new(io::ErrorKind::OutOfMemory, e))?;
                } else {
                    self.last_dropped = true;
                }
                self.head_rewritten = true;
                self.prev_delim_len = delim_len;
                return Ok(line_end + delim_len);
            }
            // NEW-IN-3.5: `http-hardening` checks on the header name and value, as the
            // in-place path does; a profile with mask 0 still records `found`.
            if self.hdng.is_some() && self.harden_header_field(name, value, delim_len)? {
                return Ok(line_end + delim_len);
            }
            // ASCII goes in as it is; obs-text (RFC 9110 section 5.5) that is not UTF-8 is Latin-1
            // from an old client, which HAProxy forwards as received (T285, V&V VV-8).
            htx.push_header_bytes(name, value).map_err(|e| io::Error::new(io::ErrorKind::OutOfMemory, e))?;
            if name.len() == 4 && name.eq_ignore_ascii_case(b"host") {
                if self.hosts == 0 {
                    self.host_at = htx.num_blocks() - 1;
                }
                self.hosts = self.hosts.saturating_add(1).min(2);
            }
            // Anything but `name: value` and CRLF is written again from the HTX, as
            // HAProxy writes it: one space after the colon, the value's blanks trimmed.
            // (`finalize_last_header` trims the value's trailing blanks in the HTX.)
            self.head_rewritten |= delim_len == 1
                || header_bytes.len() != name.len() + 2 + value.len()
                || header_bytes[name.len() + 1] != b' '
                || value.last().is_some_and(|&b| b == b' ' || b == b'\t');
            self.prev_delim_len = delim_len;
            Ok(line_end + delim_len)
        }
    }

    /// X1 (`docs/design/htx-engine-2026-11-01.md` section 2.1): the request head that lies
    /// in `htx`'s received head ([`HtxSlice::over_received`]) parsed as [`Self::parse`]
    /// parses it, with the same checks, refusals and rewrites, but its blocks written over the
    /// bytes where they are: the request line and every ASCII field are descriptors into the
    /// head, names in the case they came in, and only what the parser changes (a folded value,
    /// `te: trailers`, a value past ASCII, an `Upgrade` cleaned, a `Content-Length` made one)
    /// goes to the reserve. Stops at the end of the head, as [`Self::parse`] given the head
    /// alone does: the body stays where it is. Returns the bytes of the head read: fewer than
    /// the head when it is not whole, and then the parser does not go on from there (the
    /// caller gives it the whole head, as `find_eoh` finds it, to a parser just reset).
    ///
    /// # Errors
    /// What [`Self::parse`] refuses the head with; `Unsupported` for a response (X3) and for a
    /// parser that is not at a request's start.
    pub fn index_head_in_place(&mut self, htx: &mut HtxSlice<'_>) -> io::Result<usize> {
        if self.is_response || self.phase != H1Phase::StartLine {
            return Err(io::Error::new(io::ErrorKind::Unsupported, "only a request head from its start is indexed in place"));
        }
        #[cfg(debug_assertions)]
        REQUEST_PARSES.with(|c| c.set(c.get() + 1));
        let start = htx.region().head_start;
        let mut at = start + self.index_request_line(htx, start)?;
        while at > start && self.phase == H1Phase::Headers {
            let n = self.index_header_line(htx, at)?;
            if n == 0 {
                break;
            }
            at += n;
        }
        Ok(at - start)
    }

    /// [`Self::parse_request_line`] of the line at `at` in the received head, in place.
    fn index_request_line(&mut self, htx: &mut HtxSlice<'_>, at: usize) -> io::Result<usize> {
        let end = htx.region().head_end;
        let (span, in_place) = {
            let input = &htx.as_ref().buf()[at..end];
            let span = match scan_request_line(input, self.accept_unsafe_request, self.acc_hreq_vio) {
                ReqLineScan::Incomplete => return Ok(0),
                ReqLineScan::Invalid => {
                    self.phase = H1Phase::Error;
                    return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid request line"));
                }
                ReqLineScan::Complete(span) => span,
            };
            let (method, uri, version) = (&input[span.method.clone()], &input[span.uri.clone()], &input[span.version.clone()]);
            if self.hdng.is_some() {
                self.harden_method(method)?;
            }
            // A target past ASCII (`accept-unsafe-violations-in-http-request`) is kept byte for
            // byte, which need not be valid UTF-8: it is indexed in place and checked on its
            // bytes. Without the option a non-ASCII target is checked as text (and refused if
            // it is not UTF-8).
            // A bare HTTP/0.9 line has no version to keep in place: it is
            // copied with `HTTP/1.0` written in its place.
            let in_place = !version.is_empty()
                && (method.is_ascii() && uri.is_ascii() && version.is_ascii() || self.accept_unsafe_request);
            if in_place {
                check_request_target_bytes(method, uri, self.acc())?;
            } else {
                check_request_target(line_text(method)?, line_text(uri)?, self.acc())?;
                line_text(version)?;
            }
            self.line = Some(ParsedLine::of(method, uri, version, self.acc()));
            (span, in_place)
        };
        let r = if in_place {
            // The words are read from the line as it is (blanks and all), so they are not
            // copied; a target past ASCII is kept byte for byte, which need not be valid UTF-8.
            htx.push_req_line_in_place(at..at + span.eol, span.method.len(), span.uri.len())
        } else {
            // A target past ASCII, without the option: copied as text (the parser refused it
            // already if it was not valid UTF-8). A bare HTTP/0.9 line gets `HTTP/1.0`.
            let line = &htx.as_ref().buf()[at..end];
            let (m, u, v) = (
                line[span.method.clone()].to_vec(),
                line[span.uri.clone()].to_vec(),
                if span.version.is_empty() { b"HTTP/1.0".to_vec() } else { line[span.version.clone()].to_vec() },
            );
            htx.push_req_line(line_text(&m)?, line_text(&u)?, line_text(&v)?)
        };
        r.map_err(|e| io::Error::new(io::ErrorKind::OutOfMemory, e))?;
        self.prev_delim_len = span.eol_len;
        self.head_rewritten |= span.eol_len == 1 || !span.canonical;
        self.glitch = span.glitch;
        self.phase = H1Phase::Headers;
        Ok(span.eol + span.eol_len)
    }

    /// NEW-IN-3.5: apply the header-name/value `http-hardening` checks (reject underscore,
    /// reject control character, delete underscore, delete unregistered field). Returns
    /// `Ok(true)` when the header must be dropped (the caller then skips it), `Ok(false)` to
    /// keep it, and `Err` (a 400) when a reject check fires. Cold: with no profile the
    /// caller never calls it, so the per-header hot path pays only the `is_some` test.
    #[cold]
    #[inline(never)]
    fn harden_header_field(
        &mut self,
        name_bytes: &[u8],
        value_bytes: &[u8],
        delim_len: usize,
    ) -> io::Result<bool> {
        // Each check records `found` when its condition is met; only the
        // unregistered check is rules-gated before the call (`h1.c` tests
        // `rules & DEL_UNREG_HDR` first, so no `found` without the row).
        let underscore = name_bytes.iter().any(|&b| b == b'_');
        if underscore && self.harden(HTTP_HRD_REJ_USCORE_HDR_NAM) {
            self.phase = H1Phase::Error;
            return Err(Refusal::error(400, "underscore in header field name"));
        }
        if value_bytes.iter().any(|&b| (b < 0x20 && b != 9) || b == 0x7f) && self.harden(HTTP_HRD_REJ_CTL_IN_HDR) {
            self.phase = H1Phase::Error;
            return Err(Refusal::error(400, "control character in header field value"));
        }
        if underscore && self.harden(HTTP_HRD_DEL_USCORE_HDR_NAM) {
            self.last_dropped = true;
            self.head_rewritten = true;
            self.prev_delim_len = delim_len;
            return Ok(true);
        }
        if self.hdng.as_ref().is_some_and(|h| h.rules & HTTP_HRD_DEL_UNREG_HDR != 0)
            && name_bytes.len() > 1 && name_bytes[1] == b'-' && (name_bytes[0] == b'x' || name_bytes[0] == b'X')
            && self.harden(HTTP_HRD_DEL_UNREG_HDR)
        {
            self.last_dropped = true;
            self.head_rewritten = true;
            self.prev_delim_len = delim_len;
            return Ok(true);
        }
        Ok(false)
    }

    /// [`Self::parse_headers`] of the line at `at` in the received head, in place.
    fn index_header_line(&mut self, htx: &mut HtxSlice<'_>, at: usize) -> io::Result<usize> {
        /// What a line asks of the HTX, read while the head is borrowed.
        enum Line {
            Eoh,
            Fold(Vec<u8>),
            DroppedFold,
            Dropped,
            Te(bool),
            Field { name: std::ops::Range<usize>, value: std::ops::Range<usize>, ascii: bool, rewritten: bool },
        }
        let end = htx.region().head_end;
        let (line, line_end, delim_len) = {
            let input = &htx.as_ref().buf()[at..end];
            let Some((line_end, delim_len)) = self.find_line_end(input) else {
                return Ok(0);
            };
            if self.saw_bare_cr {
                self.phase = H1Phase::Error;
                return Err(io::Error::new(io::ErrorKind::InvalidData, "bare CR is not a line terminator"));
            }
            let header_bytes = &input[..line_end];
            let line = if line_end == 0 {
                Line::Eoh
            } else if header_bytes.starts_with(b" ") || header_bytes.starts_with(b"\t") {
                if header_bytes.iter().any(|&b| b == 0 || b == b'\r') {
                    self.phase = H1Phase::Error;
                    return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid character in header field value"));
                }
                if self.last_dropped { Line::DroppedFold } else { Line::Fold(header_bytes.to_vec()) }
            } else {
                // The in-place path only parses request heads; with the option and the
                // `non-token-in-header-name` bit a non-token name is dropped (`None`) rather
                // than rejected, otherwise it is strict.
                let field = if self.accept_unsafe_request {
                    let name_ok = self.acc_hreq_vio & crate::vio::VIO_HDR_NAME_NON_TOK != 0;
                    let nul_ok = self.acc_hreq_vio & crate::vio::VIO_HDR_VALUE_NUL != 0;
                    parse_header_field_relaxed(header_bytes, name_ok, nul_ok)?
                } else {
                    Some(parse_header_field(header_bytes)?)
                };
                match field {
                    // A header whose name carries a non-token character is dropped (`accept-unsafe-violations-in-http-request`); a
                    // following obs-fold is skipped with it, as with any header that is not sent.
                    None => {
                        self.last_dropped = true;
                        Line::Dropped
                    }
                    Some((name, value)) => {
                        self.header_lines += u16::from(!uncounted(name, value));
                        if self.header_lines > self.max_headers {
                            self.phase = H1Phase::Error;
                            return Err(io::Error::new(io::ErrorKind::InvalidData, "too many header lines"));
                        }
                        self.seen |= seen_bit(name);
                        self.last_dropped = false;
                        if name.eq_ignore_ascii_case(b"te") {
                            let keep = value.split(|&b| b == b',').any(|t| t.trim_ascii() == b"trailers");
                            self.last_dropped = !keep;
                            Line::Te(keep)
                        } else {
                            // `value` is the line's end: `parse_header_field` takes the blanks off its front.
                            let rewritten = delim_len == 1
                                || header_bytes.len() != name.len() + 2 + value.len()
                                || header_bytes[name.len() + 1] != b' '
                                || value.last().is_some_and(|&b| b == b' ' || b == b'\t');
                            Line::Field { name: at..at + name.len(), value: at + line_end - value.len()..at + line_end, ascii: value.is_ascii(), rewritten }
                        }
                    }
                }
            };
            (line, line_end, delim_len)
        };
        let oom = |e| io::Error::new(io::ErrorKind::OutOfMemory, e);
        match line {
            Line::Eoh => {
                htx.finalize_last_header();
                htx.push_eoh().map_err(oom)?;
                self.on_headers_finished(htx)?;
                self.prev_delim_len = delim_len;
                self.head_rewritten |= delim_len == 1;
                return Ok(delim_len);
            }
            Line::Fold(folded) => {
                // NEW-IN-3.5: `http-hardening` rejects obs-fold continuation lines.
                if self.harden(HTTP_HRD_REJ_HDR_FOLD) {
                    self.phase = H1Phase::Error;
                    return Err(Refusal::error(400, "header folding is not accepted"));
                }
                let prefix = if self.prev_delim_len == 2 { "  " } else { " " };
                append_fold(htx, prefix, &folded).map_err(|e| {
                    if e == crate::htx::HtxError::OutOfMemory {
                        // The reserve is full, not the head wrong: the caller parses it by copying.
                        return oom(e);
                    }
                    self.phase = H1Phase::Error;
                    io::Error::new(io::ErrorKind::InvalidData, "obs-fold continuation with no preceding header")
                })?;
                self.head_rewritten = true;
            }
            Line::DroppedFold => self.head_rewritten = true,
            Line::Dropped => self.head_rewritten = true,
            Line::Te(keep) => {
                htx.finalize_last_header();
                if keep {
                    htx.push_header("te", "trailers").map_err(oom)?;
                }
                self.head_rewritten = true;
            }
            Line::Field { name, value, ascii, rewritten } => {
                htx.finalize_last_header();
                // NEW-IN-3.5: `http-hardening` checks on the header name and value. With no
                // profile (`hdng` is `None`) this is a not-taken branch, so the hot path pays
                // only the test; the checks themselves live in a cold, out-of-line function
                // (`harden_header_field`) so they do not bloat the hot path. A profile with
                // mask 0 (`trusted`) still runs them: `found` records the condition.
                if self.hdng.is_some() {
                    let htx = htx.as_ref();
                    let b = htx.buf();
                    if self.harden_header_field(&b[name.clone()], &b[value.clone()], delim_len)? {
                        return Ok(line_end + delim_len);
                    }
                }
                let host = name.len() == 4 && htx.as_ref().buf()[name.clone()].eq_ignore_ascii_case(b"host");
                if ascii {
                    htx.push_header_in_place(name, value).map_err(oom)?;
                } else {
                    // obs-text: UTF-8 or Latin-1 as the copying parse holds it (T285), copied.
                    let b = htx.as_ref().buf();
                    let (n, v) = (b[name].to_vec(), b[value].to_vec());
                    htx.push_header_bytes(&n, &v).map_err(oom)?;
                }
                if host {
                    if self.hosts == 0 {
                        self.host_at = htx.num_blocks() - 1;
                    }
                    self.hosts = self.hosts.saturating_add(1).min(2);
                }
                self.head_rewritten |= rewritten;
            }
        }
        self.prev_delim_len = delim_len;
        Ok(line_end + delim_len)
    }

    fn parse_trailers(&mut self, input: &[u8], htx: &mut HtxSlice<'_>) -> io::Result<(usize, bool)> {
        let mut cursor = 0;
        // Whether the last trailer was dropped by a delete check: a fold after it goes with
        // it, not onto the trailer before it.
        let mut last_dropped = false;
        while cursor < input.len() {
            let Some((line_end, delim_len)) = self.find_line_end(&input[cursor..]) else {
                return Ok((cursor, false));
            };

            if line_end == 0 {
                htx.finalize_last_trailer();
                // Empty line -> End of trailers
                htx.push_eot()
                    .map_err(|e| io::Error::new(io::ErrorKind::OutOfMemory, e))?;
                self.prev_delim_len = delim_len;
                return Ok((cursor + delim_len, true));
            }

            let trailer_bytes = &input[cursor..cursor + line_end];
            if trailer_bytes.starts_with(b" ") || trailer_bytes.starts_with(b"\t") {
                // Multiline trailer (obs-fold)
                if !last_dropped {
                    let prefix = if self.prev_delim_len == 2 { "  " } else { " " };
                    let folded_val = std::str::from_utf8(trailer_bytes)
                        .map_err(|_| {
                            io::Error::new(io::ErrorKind::InvalidData, "Invalid folded trailer")
                        })?;
                    let mut combined = String::with_capacity(prefix.len() + folded_val.len());
                    combined.push_str(prefix);
                    combined.push_str(folded_val);
                    let _ = htx.append_to_last_trailer(&combined);
                }
            } else {
                let trailer_str = std::str::from_utf8(trailer_bytes).map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidData, "Invalid trailer string")
                })?;
                let (name, value) = parse_header_field_borrowed(trailer_str)?;
                // NEW-IN-3.5: the trailer rows of `http-hardening` (`http_htx.c`'s
                // trailer pass): an underscore in the name is refused, then the deletes
                // skip the trailer. Both directions, as for the header rows. `DEL_ALL_TLR`
                // is noted for every trailer; the underscore delete only when the
                // delete-all did not take it; `DEL_UNREG_TLR` is rules-gated first.
                let underscore = name.contains('_');
                let mut dropped = self.harden(HTTP_HRD_DEL_ALL_TLR);
                if underscore {
                    if self.harden(HTTP_HRD_REJ_USCORE_TLR_NAM) {
                        self.phase = H1Phase::Error;
                        return Err(io::Error::new(io::ErrorKind::InvalidData, "underscore in trailer name"));
                    }
                    if !dropped && self.harden(HTTP_HRD_DEL_USCORE_TLR_NAM) {
                        dropped = true;
                    }
                }
                if !dropped
                    && self.hdng.as_ref().is_some_and(|h| h.rules & HTTP_HRD_DEL_UNREG_TLR != 0)
                    && name.len() > 1 && name.as_bytes()[1] == b'-' && matches!(name.as_bytes()[0], b'x' | b'X')
                    && self.harden(HTTP_HRD_DEL_UNREG_TLR)
                {
                    dropped = true;
                }
                htx.finalize_last_trailer();
                last_dropped = dropped;
                if !dropped {
                    htx.push_trailer(name, value)
                        .map_err(|e| io::Error::new(io::ErrorKind::OutOfMemory, e))?;
                }
            }

            self.prev_delim_len = delim_len;
            cursor += line_end + delim_len;
        }
        Ok((cursor, false))
    }


    fn on_headers_finished(&mut self, htx: &mut HtxSlice<'_>) -> io::Result<()> {
        if !self.is_response {
            // NEW-IN-3.5: `http-hardening` rejects a request with more than one `Host` header.
            if self.hosts > 1 && self.harden(HTTP_HRD_REJ_DUP_HOST_HDR) {
                self.phase = H1Phase::Error;
                return Err(Refusal::error(400, "duplicate Host header"));
            }
            // The authority against `Host`, as HAProxy checks it at the end of the head
            // (`h1_parse_msg_hdrs`) and normalises it (`http_scheme_based_normalize`).
            // Where the one `Host` is, when there is at most one: not looked for again.
            let one_host = (self.hosts <= 1).then(|| (self.hosts == 1).then_some(self.host_at));
            let known = crate::authority::Known { one_host, target: self.line.map(|l| l.target) };
            match crate::authority::check_and_normalize_with(htx, self.accept_unsafe_request, self.acc_hreq_vio, known) {
                Ok(rewritten) => self.head_rewritten |= rewritten,
                Err(e) => {
                    self.phase = H1Phase::Error;
                    return Err(e);
                }
            }
        }
        // Without a `Content-Length` line the loop below has nothing to read.
        let last_start_line = if self.seen & SEEN_CL == 0 {
            htx.num_blocks()
        } else {
            (0..htx.num_blocks())
                .rev()
                .find(|&i| matches!(htx.block_type(i), Some(HtxBlockType::ReqLine | HtxBlockType::ResLine)))
                .map_or(0, |i| i + 1)
        };

        // (Set by `finish_request_head` when the writer saw the one canonical length.)
        let mut seen_cl: Option<usize> = self.content_length;
        let mut first_cl_idx: Option<usize> = None;
        let mut duplicate_cl = false;
        let mut comma_cl = false;
        // `0005`: forwarded as `5` (T285).
        let mut padded_cl = false;
        // A `Content-Length` value already read, in any field or list (row 14).
        let mut seen_value = false;

        #[cfg(debug_assertions)]
        if last_start_line < htx.num_blocks() {
            count_head_walk();
        }
        let sref = htx.as_ref();
        for i in last_start_line..sref.num_blocks() {
            if sref.block_type(i) != Some(HtxBlockType::Header) {
                continue;
            }
            let desc = sref.read_desc(i);
            let Ok(h_name) = std::str::from_utf8(&sref.buf()[desc.name_range()]) else { continue };
            if !h_name.eq_ignore_ascii_case("content-length") {
                continue;
            }
            if first_cl_idx.is_none() {
                first_cl_idx = Some(i);
            } else {
                duplicate_cl = true;
            }
            
            let Ok(h_val) = std::str::from_utf8(&sref.buf()[desc.value_range()]) else { continue };
            let raw = h_val.trim();

            let mut parts = raw.split(',').map(str::trim);
            let Some(first) = parts.next() else {
                self.phase = H1Phase::Error;
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "empty Content-Length",
                ));
            };
            if first.is_empty() || !first.bytes().all(|b| b.is_ascii_digit()) {
                self.phase = H1Phase::Error;
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid Content-Length value",
                ));
            }
            // NEW-IN-3.5: `http-hardening` rejects a `Content-Length` with a leading zero.
            if first.len() > 1 && first.starts_with('0') && self.harden(HTTP_HRD_REJ_CL_LEAD_ZERO) {
                self.phase = H1Phase::Error;
                return Err(Refusal::error(400, "Content-Length with a leading zero"));
            }
            // NEW-IN-3.5: `reject-duplicate-content-length` refuses any value seen twice,
            // in a second field or in this field's list, equal or not.
            if seen_value && self.harden(HTTP_HRD_REJ_CL_DUP) {
                self.phase = H1Phase::Error;
                return Err(Refusal::error(400, "duplicate Content-Length"));
            }
            seen_value = true;
            padded_cl |= first.len() > 1 && first.starts_with('0');
            for p in parts {
                if p != first {
                    self.phase = H1Phase::Error;
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "conflicting Content-Length list values",
                    ));
                }
                if self.harden(HTTP_HRD_REJ_CL_DUP) {
                    self.phase = H1Phase::Error;
                    return Err(Refusal::error(400, "duplicate Content-Length"));
                }
                comma_cl = true;
            }
            let Ok(len) = first.parse::<usize>() else {
                self.phase = H1Phase::Error;
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "Content-Length out of range",
                ));
            };
            if seen_cl.is_some_and(|prev| prev != len) {
                self.phase = H1Phase::Error;
                return Err(io::Error::new(io::ErrorKind::InvalidData, "conflicting Content-Length values"));
            }
            seen_cl = Some(len);
        }
        self.content_length = seen_cl;



        // Every flag is set along with a first header and a parsed value (a value that is not
        // UTF-8 is refused before the head gets here), so the pair is there whenever one is.
        let to_rewrite = if duplicate_cl || comma_cl || padded_cl { first_cl_idx.zip(seen_cl) } else { None };
        if let Some((first_idx, cl)) = to_rewrite {
            // Forwarded as the one value it stands for (tasks/T276), in canonical digits.
            self.head_rewritten = true;
            // Canonical decimal digits of `cl`, formatted by hand (usize is at most 20 digits).
            let mut val_buf = [0u8; 20];
            let mut start = val_buf.len();
            let mut n = cl;
            loop {
                start -= 1;
                val_buf[start] = b'0' + (n % 10) as u8;
                n /= 10;
                if n == 0 {
                    break;
                }
            }
            let val_bytes = &val_buf[start..];

            htx.replace_block_value(first_idx, val_bytes)
                .map_err(|e| io::Error::new(io::ErrorKind::OutOfMemory, e))?;
            
            let num_blocks = htx.as_ref().num_blocks();
            for i in (first_idx + 1..num_blocks).rev() {
                if htx.as_ref().block_type(i) == Some(HtxBlockType::Header) {
                    let desc = htx.as_ref().read_desc(i);
                    if let Ok(name) = std::str::from_utf8(&htx.as_ref().buf()[desc.name_range()]) {
                        if name.eq_ignore_ascii_case("content-length") {
                            htx.remove_block(i);
                        }
                    }
                }
            }
        }

        // `Transfer-Encoding` on every line, in order, as one list (RFC 9110 section 5.3),
        // read the way HAProxy's `h1_parse_xfer_enc_header` reads it: reading only the
        // first line framed `gzip` + `chunked` on two lines as a request without a body,
        // while the next hop read a chunked one (tasks/T276, V&V VV-1).
        let te = if self.seen & SEEN_TE == 0 {
            TransferCodings::default()
        } else {
            TransferCodings::of(
                htx.as_ref().header_blocks_where(|n| n.eq_ignore_ascii_case(b"transfer-encoding")).map(|(_, n, v)| (n, v)),
                self.is_response,
            )
        };
        if te.invalid {
            self.phase = H1Phase::Error;
            return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid Transfer-Encoding"));
        }
        self.is_chunked = te.chunked_last;
        if !self.is_response && te.chunked_last {
            // A request's only coding is `chunked`, which goes to the server in lower case.
            let odd: Vec<usize> = htx
                .as_ref()
                .header_blocks_where(|n| n.eq_ignore_ascii_case(b"transfer-encoding"))
                .filter(|(_, _, v)| *v != "chunked" && v.eq_ignore_ascii_case("chunked"))
                .map(|(i, _, _)| i)
                .collect();
            for i in odd {
                htx.replace_block_value(i, b"chunked").map_err(|e| io::Error::new(io::ErrorKind::OutOfMemory, e))?;
                self.head_rewritten = true;
            }
        }
        // NEW-IN-3.5: `http-hardening` rejects a request with both `Content-Length` and
        // `Transfer-Encoding` (instead of dropping the length).
        if te.present && self.content_length.is_some() && self.harden(HTTP_HRD_REJ_CL_TE) {
            self.phase = H1Phase::Error;
            return Err(Refusal::error(400, "Content-Length with Transfer-Encoding"));
        }
        // NEW-IN-3.5: `reject-unexpected-request-payload` refuses a chunked body on any
        // method but CONNECT, and a non-zero length on a method with no payload semantics,
        // before the length is dropped below.
        if !self.is_response
            && self.line.is_some_and(|l| !l.connect)
            && (self.is_chunked || self.line.is_some_and(|l| l.payloadless) && self.content_length.is_some_and(|n| n > 0))
            && self.harden(HTTP_HRD_REJ_UNEXP_REQ_PLD)
        {
            self.phase = H1Phase::Error;
            return Err(Refusal::error(400, "unexpected request payload"));
        }
        if te.present && self.content_length.is_some() {
            // T-E + C-L: the length goes and the connection closes (`h1_parse_msg_hdrs`). The
            // `h1-do-not-close-on-insecure-transfer-encoding` global drops the length but keeps
            // the connection open; the T-E + HTTP/1.0 close below is not affected by it.
            self.content_length = None;
            htx.remove_header("content-length");
            self.framing_conflict = true;
            if !self.h1_do_not_close_on_insecure_t_e {
                self.connection_close = true;
            }
        }
        // The start line, read once: what follows edits headers only.
        // As bytes (T436): nothing here needs it as text.
        // As the parser read it (T436); what follows the start line does not change it.
        // (A request head's headers come after its line: `parse_request_line` set it.)
        let req_line = if self.is_response { None } else { self.line };
        debug_assert!(
            req_line.is_none_or(|l| htx.as_ref().req_line_bytes().map(|r| ParsedLine::of(r.method, r.uri, r.version, self.acc())).is_some_and(|h| (h.http11, h.http10, h.bodiless, h.connect) == (l.http11, l.http10, l.bodiless, l.connect))),
            "the parser's request line"
        );
        let res_version = if self.is_response { htx.res_line().map(|r| r.version) } else { None };
        let is_http11 = req_line.map_or(res_version == Some("HTTP/1.1"), |l| l.http11);
        let is_http10 = req_line.is_some_and(|l| l.http10) || res_version == Some("HTTP/1.0");
        let (bodiless_method, is_connect) = req_line.map_or((false, false), |l| (l.bodiless, l.connect));
        if te.present && !is_http11 {
            // T-E in HTTP/1.0: the connection closes after this message.
            self.connection_close = true;
        }
        if !self.is_response {
            // A request whose last coding is not chunked has no length (RFC 9112 section
            // 6.3): 400, as `h1_parse_msg_hdrs` refuses it.
            if te.present && !te.chunked_last {
                self.phase = H1Phase::Error;
                return Err(io::Error::new(io::ErrorKind::InvalidData, "request Transfer-Encoding without final chunked"));
            }
            // `h1_process_input` in mux_h1.c, in this order: an HTTP/1.0 GET, HEAD or
            // DELETE with a body is 413 (unless the global `h1-accept-payload-with-any-method`
            // is set), then any coding but chunked is 422.
            let body = self.is_chunked || self.content_length.is_some_and(|n| n > 0);
            if self.wire && body && req_line.is_some_and(|l| l.trace)
                && self.acc() & crate::vio::VIO_TRACE_CONTENT == 0
            {
                // A `TRACE` carrying a body is the `trace-with-content` violation
                // (`http_ana.c`, `HTTP_VIO_TRACE_CONTENT`): 400 unless the option and
                // the bit let it through. Only a wire head is checked here; a head
                // written from decoded fields keeps the behaviour it had.
                self.phase = H1Phase::Error;
                return Err(io::Error::new(io::ErrorKind::InvalidData, "TRACE request with a body"));
            }
            if !self.h1_accept_payload_with_any_method && !is_http11 && body && bodiless_method {
                self.phase = H1Phase::Error;
                return Err(Refusal::error(413, "HTTP/1.0 GET/HEAD/DELETE with a body"));
            }
            if te.other {
                // 422, `gzip`, `deflate` and `compress` too: a coding the proxy does not
                // decode is not forwarded (`H1_MF_TE_OTHER` in `h1_process_input`).
                self.phase = H1Phase::Error;
                return Err(Refusal::error(422, "transfer coding other than chunked"));
            }
        }
        if self.is_response {
            // NEW-IN-3.6: the server's `http-hardening` mask refuses a status outside
            // 100-599, and a 1xx or 204 carrying a `Transfer-Encoding` or a non-zero
            // `Content-Length` (`h1_postparse_res_hdrs`).
            if let Some(status) = htx.res_line().map(|r| r.status) {
                if !(100..=599).contains(&status) && self.harden(HTTP_HRD_REJ_OOR_STATUS) {
                    self.phase = H1Phase::Error;
                    return Err(io::Error::new(io::ErrorKind::InvalidData, "status out of range"));
                }
                if ((100..200).contains(&status) || status == 204)
                    && (te.present || self.content_length.is_some_and(|n| n > 0))
                    && self.harden(HTTP_HRD_REJ_FORB_PAYLOAD)
                {
                    self.phase = H1Phase::Error;
                    return Err(io::Error::new(io::ErrorKind::InvalidData, "forbidden payload"));
                }
            }
        }

        // Without an `Upgrade` line there is nothing to check or clean.
        if !self.is_response && self.seen & SEEN_UPGRADE != 0 {
            #[cfg(debug_assertions)]
            count_head_walk();
            self.check_upgrade(htx)?;
        }

        if let Some(conn) = (self.seen & SEEN_CONN != 0).then(|| htx.as_ref().get_header_bytes(b"connection")).flatten() {
            if conn.eq_ignore_ascii_case(b"close") {
                self.connection_close = true;
            } else if conn.eq_ignore_ascii_case(b"keep-alive") {
                self.connection_close = false;
            }
        } else if is_http10 {
            self.connection_close = true;
        }

        if is_connect {
            self.is_upgrade = true;
        }
        if self.seen & SEEN_UPGRADE != 0 && htx.as_ref().get_header_bytes(b"upgrade").is_some() {
            self.is_upgrade = true;
        }

        if self.is_chunked {
            self.phase = H1Phase::BodyChunked {
                chunk_rem: 0,
                waiting_crlf: false,
            };
        } else if let Some(len) = self.content_length {
            if len == 0 {
                htx.push_eom()
                    .map_err(|e| io::Error::new(io::ErrorKind::OutOfMemory, e))?;
                self.phase = H1Phase::Done;
            } else {
                self.phase = H1Phase::BodyFixed { remaining: len };
            }
        } else if self.is_response && !self.is_upgrade {
            self.phase = H1Phase::BodyFixed {
                remaining: usize::MAX,
            };
        } else {
            htx.push_eom()
                .map_err(|e| io::Error::new(io::ErrorKind::OutOfMemory, e))?;
            self.phase = H1Phase::Done;
        }

        Ok(())
    }

    fn parse_body_fixed(
        input: &[u8],
        htx: &mut HtxSlice<'_>,
        remaining: &mut usize,
    ) -> io::Result<usize> {
        let available = input.len();
        if available == 0 {
            return Ok(0);
        }

        let take = if *remaining == usize::MAX {
            available
        } else {
            available.min(*remaining)
        };

        htx.push_data(&input[..take])
            .map_err(|e| io::Error::new(io::ErrorKind::OutOfMemory, e))?;
        if *remaining != usize::MAX {
            *remaining -= take;
        }
        Ok(take)
    }

    fn parse_body_chunked(
        &mut self,
        input: &[u8],
        htx: &mut HtxSlice<'_>,
    ) -> io::Result<(usize, bool)> {
        let (mut chunk_rem, mut waiting_crlf) = match self.phase {
            H1Phase::BodyChunked {
                chunk_rem,
                waiting_crlf,
            } => (chunk_rem, waiting_crlf),
            _ => return Ok((0, false)),
        };

        let mut cursor = 0;

        if waiting_crlf {
            if cursor >= input.len() {
                self.phase = H1Phase::BodyChunked {
                    chunk_rem,
                    waiting_crlf,
                };
                return Ok((cursor, false));
            }
            // Only CRLF ends chunk data: HAProxy 3.5 answers 400 to a bare CR or a bare LF
            // here, and a hop that takes either as the end disagrees about the chunk's end.
            if input[cursor..].starts_with(b"\r\n") {
                cursor += 2;
                waiting_crlf = false;
            } else if &input[cursor..] == b"\r" {
                // The LF may come with the next read.
                self.phase = H1Phase::BodyChunked {
                    chunk_rem,
                    waiting_crlf,
                };
                return Ok((cursor, false));
            } else {
                self.phase = H1Phase::Error;
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "Malformed chunk boundary",
                ));
            }
        }

        if chunk_rem == 0 && !waiting_crlf {
            let Some((line_end, delim_len)) = self.find_line_end(&input[cursor..]) else {
                self.phase = H1Phase::BodyChunked {
                    chunk_rem,
                    waiting_crlf,
                };
                return Ok((cursor, false));
            };
            if delim_len != 2 {
                // A chunk-size line ends in CRLF (HAProxy 3.5: 400 for a bare CR or LF).
                self.phase = H1Phase::Error;
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "chunk size line not ended by CRLF",
                ));
            }
            let len_str = std::str::from_utf8(&input[cursor..cursor + line_end])
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "Invalid chunk len"))?;
            // No trimming: RFC 9112 7.1 allows no whitespace around a chunk size, and
            // ` 5 ` is read as 5 by a lenient hop and rejected by a strict one.
            // HAProxy 3.5 answers 400.
            let len_part = len_str.split(';').next().unwrap_or("");
            // Hex digits only. `from_str_radix` accepts a leading '+' or '-', so
            // `+5\r\n` would parse as chunk size 5 -- HAProxy 3.5 answers 400 to that,
            // and a size a peer reads differently is a desync primitive.
            if len_part.is_empty() || !len_part.bytes().all(|b| b.is_ascii_hexdigit()) {
                self.phase = H1Phase::Error;
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid chunk size",
                ));
            }
            let chunk_size = usize::from_str_radix(len_part, 16).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "Invalid hex chunk size")
            })?;

            cursor += line_end + delim_len;

            if chunk_size == 0 {
                return Ok((cursor, true));
            }

            chunk_rem = chunk_size;
        }

        if chunk_rem > 0 {
            let available = input.len() - cursor;
            if available > 0 {
                let take = available.min(chunk_rem);
                htx.push_data(&input[cursor..cursor + take])
                    .map_err(|e| io::Error::new(io::ErrorKind::OutOfMemory, e))?;
                cursor += take;
                chunk_rem -= take;
                if chunk_rem == 0 {
                    waiting_crlf = true;
                }
            }
        }

        self.phase = H1Phase::BodyChunked {
            chunk_rem,
            waiting_crlf,
        };
        Ok((cursor, false))
    }
}

/// `HTTP/<digit>.<digit>`, the whole of a request line's version.
#[must_use]
pub fn is_http_version(v: &str) -> bool {
    matches!(v.as_bytes(), [b'H', b'T', b'T', b'P', b'/', a, b'.', b] if a.is_ascii_digit() && b.is_ascii_digit())
}

/// [`is_http_version`] of the version's bytes.
pub fn is_http_version_bytes(v: &[u8]) -> bool {
    matches!(v, [b'H', b'T', b'T', b'P', b'/', a, b'.', b] if a.is_ascii_digit() && b.is_ascii_digit())
}

/// Whether a request's `HTTP/<digit>.<digit>` version is 1.1 or later, as `HAProxy` sets
/// `H1_MF_VER_11`: such a request is forwarded as `HTTP/1.1` and keeps its connection
/// without `Connection: keep-alive`.
#[must_use]
pub fn version_is_11(v: &[u8]) -> bool {
    v.len() == 8 && (v[5] > b'1' || (v[5] == b'1' && v[7] >= b'1'))
}

/// A request line read by [`scan_request_line`]: where its parts are in the buffer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReqLineSpan {
    pub method: std::ops::Range<usize>,
    pub uri: std::ops::Range<usize>,
    pub version: std::ops::Range<usize>,
    /// Where the line's terminator (CRLF or LF) starts, and its length.
    pub eol: usize,
    pub eol_len: usize,
    /// The line is `method SP uri SP version` as `HAProxy` writes it to the server: one
    /// space between the parts and a version below 1.1 or exactly `HTTP/1.1`.
    pub canonical: bool,
    /// `option accept-unsafe-violations-in-http-request` let a `#` or a forbidden byte
    /// through in the target: one glitch, counted on the connection by the caller.
    pub glitch: bool,
}

/// The outcome of [`scan_request_line`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReqLineScan {
    /// No refused byte yet, and no end of line.
    Incomplete,
    /// A byte `HAProxy` refuses: the request is a 400.
    Invalid,
    Complete(ReqLineSpan),
}

/// Reads the request line at the start of `buf` as `HAProxy`'s parser does
/// (`h1_headers_to_hdr_list` from `H1_MSG_RQMETH`, then `h1_process_req_vsn`): a method of
/// token bytes, spaces or tabs, a target of the bytes 0x21 to 0x7e (`#` and bytes from 0x80
/// on only with `accept_unsafe` and the matching bit of `acc_vio`), spaces or tabs, and
/// a version ended by CRLF or LF. A refused byte is found before the line is
/// whole, as `HAProxy` answers it at once. Only `HTTP/1.0` and `HTTP/1.1` are
/// valid; with the option and the `invalid-version-string` bit, any non-empty
/// version token is accepted and handled as HTTP/1.0, as is a bare `GET` line
/// with no version at all (HTTP/0.9). One pass, no allocation.
#[must_use]
pub fn scan_request_line(buf: &[u8], accept_unsafe: bool, acc_vio: u32) -> ReqLineScan {
    let acc = crate::vio::accepted(accept_unsafe, acc_vio);
    use ReqLineScan::{Complete, Incomplete, Invalid};
    let len = buf.len();
    let spht = |b: u8| b == b' ' || b == b'\t';
    let mut i = buf.iter().position(|&b| !tchar(b)).unwrap_or(len);
    if i == len {
        return Incomplete;
    }
    let method = 0..i;
    if i == 0 || !spht(buf[i]) {
        return Invalid;
    }
    let mut canonical = buf[i] == b' ';
    i += 1;
    while i < len && spht(buf[i]) {
        canonical = false;
        i += 1;
    }
    let start = i;
    let mut glitch = false;
    while i < len {
        match buf[i] {
            b'#' if acc & crate::vio::VIO_URL_FRAG == 0 => return Invalid,
            b'#' => glitch = true,
            0x80.. if acc & crate::vio::VIO_URL_NON_ASCII != 0 => glitch = true,
            0x21..=0x7e => {}
            _ => break,
        }
        i += 1;
    }
    if i == len {
        return Incomplete;
    }
    if i == start {
        return Invalid; // an empty target (the first byte was not 0x21..0x7e)
    }
    if buf[i] == b'\n' || buf[i] == b'\r' {
        // A bare HTTP/0.9 line, `GET /` with no version: accepted only with
        // the option and the `invalid-version-string` bit, and only for
        // `GET` (`h1_process_req_vsn` converts it to HTTP/1.0).
        if acc & crate::vio::VIO_VERSION_STRING == 0
            || &buf[method.clone()] != b"GET"
        {
            return Invalid;
        }
        let eol_len = match buf[i] {
            b'\n' => 1,
            b'\r' if i + 1 == len => return Incomplete,
            b'\r' if buf[i + 1] == b'\n' => 2,
            _ => return Invalid,
        };
        return Complete(ReqLineSpan {
            method,
            uri: start..i,
            version: i..i,
            eol: i,
            eol_len,
            canonical: false,
            glitch,
        });
    }
    // A target ended by anything but a blank (a control byte, or the line's end: no
    // version) is refused.
    if !spht(buf[i]) {
        return Invalid;
    }
    let uri = start..i;
    canonical &= buf[i] == b' ';
    i += 1;
    while i < len && spht(buf[i]) {
        canonical = false;
        i += 1;
    }
    let start = i;
    i = version_end(buf, i);
    if i == len {
        return Incomplete;
    }
    let eol_len = match buf[i] {
        b'\n' => 1,
        b'\r' if i + 1 == len => return Incomplete,
        b'\r' if buf[i + 1] == b'\n' => 2,
        _ => return Invalid,
    };
    let v = &buf[start..i];
    // Only `HTTP/1.0` and `HTTP/1.1` are valid (`h1_process_req_vsn`'s
    // strict branch). With the option and the `invalid-version-string`
    // bit, any non-empty version token is accepted and handled as HTTP/1.0
    // (a bare HTTP/0.9 line reaches here only through the `GET` branch
    // above, whose empty version is the same).
    if acc & crate::vio::VIO_VERSION_STRING == 0
        && v != b"HTTP/1.0" && v != b"HTTP/1.1"
    {
        return Invalid;
    }
    canonical &= !version_is_11(v) || v == b"HTTP/1.1";
    Complete(ReqLineSpan { method, uri, version: start..i, eol: i, eol_len, canonical, glitch })
}

/// Whether the header lines of a request head not yet whole, from `at` in `buf`, already
/// hold a byte `HAProxy`'s parser refuses (`H1_MSG_HDR_FIRST` to `H1_MSG_HDR_L2_LWS`): a
/// first line that starts with a blank, a name byte that is not a token or an empty name, a
/// NUL in a value, a CR not followed by LF. It answers 400 at that byte; waiting for the
/// rest of the head would be a 408. Only `accept_unsafe` with the matching bit of `acc_vio`
/// lets the name and NUL bytes through. One pass, no allocation.
#[must_use]
pub fn header_lines_invalid(buf: &[u8], mut at: usize, accept_unsafe: bool, acc_vio: u32) -> bool {
    let acc = crate::vio::accepted(accept_unsafe, acc_vio);
    let len = buf.len();
    let mut first = true;
    // After a CR: the LF, or nothing yet.
    let cr_ok = |i: usize| i + 1 >= len || buf[i + 1] == b'\n';
    while at < len {
        match buf[at] {
            // The blank line: the end of the head.
            b'\r' => return !cr_ok(at),
            b'\n' => return false,
            b' ' | b'\t' if first => return !accept_unsafe,
            b' ' | b'\t' => {}
            _ => {
                let name = buf[at..].iter().position(|&b| !tchar(b)).map_or(len, |p| at + p);
                if name == len {
                    return false;
                }
                if (name == at || buf[name] != b':')
                    && acc & crate::vio::VIO_HDR_NAME_NON_TOK == 0
                {
                    return true;
                }
                at = name;
            }
        }
        // The value (or what follows a name with unsafe bytes), to its line's end.
        let Some(p) = buf[at..].iter().position(|&b| {
            b == b'\r' || b == b'\n' || (b == 0 && acc & crate::vio::VIO_HDR_VALUE_NUL == 0)
        }) else {
            return false;
        };
        at += p;
        match buf[at] {
            0 => return true,
            b'\r' if !cr_ok(at) => return true,
            b'\r' => at += 2,
            _ => at += 1,
        }
        first = false;
    }
    false
}

/// What the `Content-Length` lines of a head not yet whole already settle
/// ([`content_length_early`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClEarly {
    /// Nothing wrong yet: wait for the rest of the head.
    Fine,
    /// A value that is not a number, a list of different values in the first line, or a value
    /// that differs from an earlier line's: 400 (dev8 closed with nothing written on the last).
    Bad,
}

/// The `Content-Length` lines of a request head not yet whole, from `at` in `buf`, read as
/// `HAProxy` reads them as each line completes (`h1_headers_to_hdr_list`,
/// `h1_parse_cont_len_header`, T315). A line counts once it ends with LF and a byte of the
/// next is in. A value is a list of decimal numbers that fit 64 bits; the list of the first
/// line holds one number; a number that differs from an earlier line's is [`ClEarly::Bad`] too.
/// It stops at the end of the head, which the full parse judges. One pass, no allocation.
#[must_use]
pub fn content_length_early(buf: &[u8], mut at: usize) -> ClEarly {
    let mut seen: Option<u64> = None;
    while at < buf.len() {
        let Some(nl) = buf[at..].iter().position(|&b| b == b'\n') else { break };
        let end = at + nl;
        // The next line's first byte decides nothing but whether this one is folded; a line
        // is judged once it is there.
        if end + 1 >= buf.len() {
            break;
        }
        let line = &buf[at..end];
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        at = end + 1;
        if line.is_empty() {
            break;
        }
        let Some(colon) = line.iter().position(|&b| b == b':') else { continue };
        if !line[..colon].eq_ignore_ascii_case(b"content-length") {
            continue;
        }
        let value = line[colon + 1..].trim_ascii();
        for item in value.split(|&b| b == b',') {
            let item = item.trim_ascii();
            if item.is_empty() || !item.iter().all(u8::is_ascii_digit) {
                return ClEarly::Bad;
            }
            let Some(n) = std::str::from_utf8(item).ok().and_then(|s| s.parse::<u64>().ok()) else { return ClEarly::Bad };
            match seen {
                Some(prev) if prev != n => return ClEarly::Bad,
                _ => seen = Some(n),
            }
        }
    }
    ClEarly::Fine
}

/// The first byte `HAProxy` refuses in a message head, and the H1 state it
/// refuses it in (`MSG_*` names and numbers from `h1.h`), for `show errors`.
/// Cold and capture-only: the scanners above decide acceptance, this one
/// re-reads a head already refused to say where, and never feeds back into
/// the parse. `None` when no refused byte is in `buf` yet (the head is not
/// whole, or it was refused for a reason no byte carries, such as a head
/// that does not fit): the caller falls back to the end of the buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvalidByte {
    pub pos: usize,
    pub state_name: &'static str,
    pub state_num: u8,
}

const fn inv(pos: usize, state_name: &'static str, state_num: u8) -> InvalidByte {
    InvalidByte { pos, state_name, state_num }
}

/// [`first_invalid_byte`], for a request head: the request line as
/// [`scan_request_line`] reads it, then the header lines as
/// [`header_lines_invalid`] reads them.
#[cold]
#[inline(never)]
#[must_use]
pub fn first_invalid_byte(buf: &[u8], accept_unsafe: bool) -> Option<InvalidByte> {
    let len = buf.len();
    let spht = |b: u8| b == b' ' || b == b'\t';
    let mut i = buf.iter().position(|&b| !tchar(b)).unwrap_or(len);
    if i == len {
        return None;
    }
    if i == 0 || !spht(buf[i]) {
        return Some(inv(i, "MSG_RQMETH", 2));
    }
    i += 1;
    while i < len && spht(buf[i]) {
        i += 1;
    }
    let start = i;
    while i < len {
        match buf[i] {
            b'#' if !accept_unsafe => return Some(inv(i, "MSG_RQURI", 4)),
            b'#' => {}
            0x80.. if accept_unsafe => {}
            0x21..=0x7e => {}
            _ => break,
        }
        i += 1;
    }
    if i == len {
        return None;
    }
    if i == start || !spht(buf[i]) {
        return Some(inv(i, "MSG_RQURI", 4));
    }
    i += 1;
    while i < len && spht(buf[i]) {
        i += 1;
    }
    let start = i;
    while i < len && matches!(buf[i], b'A'..=b'Z' | b'0'..=b'9' | b'.' | b'/') {
        i += 1;
    }
    if i == len {
        return None;
    }
    let eol_len = match buf[i] {
        b'\n' => 1,
        b'\r' if i + 1 == len => return None,
        b'\r' if buf[i + 1] == b'\n' => 2,
        _ => return Some(inv(i, "MSG_RQVER", 6)),
    };
    let v = &buf[start..i];
    if !matches!(v, [b'H', b'T', b'T', b'P', b'/', a, b'.', b] if a.is_ascii_digit() && b.is_ascii_digit()) && (!accept_unsafe || v.is_empty()) {
        return Some(inv(i, "MSG_RQVER", 6));
    }
    first_invalid_header_byte(buf, i + eol_len, accept_unsafe)
}

/// [`first_invalid_byte`], for a response head: the status line, then the
/// header lines as [`header_lines_invalid`] reads them.
#[cold]
#[inline(never)]
#[must_use]
pub fn first_invalid_byte_response(buf: &[u8], accept_unsafe: bool) -> Option<InvalidByte> {
    let len = buf.len();
    let spht = |b: u8| b == b' ' || b == b'\t';
    let mut i = 0;
    // Leading blank lines (`H1_MSG_RPBEFORE` / `RPBEFORE_CR`).
    while i < len {
        match buf[i] {
            b'\n' => i += 1,
            b'\r' => {
                if i + 1 >= len {
                    return None;
                }
                if buf[i + 1] != b'\n' {
                    return Some(inv(i, "MSG_RPBEFORE_CR", 9));
                }
                i += 2;
            }
            _ => break,
        }
    }
    if i == len {
        return None;
    }
    // The version (`H1_MSG_RPVER`).
    let start = i;
    while i < len && matches!(buf[i], b'A'..=b'Z' | b'0'..=b'9' | b'.' | b'/') {
        i += 1;
    }
    if i == len {
        return None;
    }
    if !spht(buf[i]) {
        return Some(inv(i, "MSG_RPVER", 10));
    }
    let v = &buf[start..i];
    if !matches!(v, [b'H', b'T', b'T', b'P', b'/', a, b'.', b] if a.is_ascii_digit() && b.is_ascii_digit()) && !accept_unsafe {
        return Some(inv(i, "MSG_RPVER", 10));
    }
    while i < len && spht(buf[i]) {
        i += 1;
    }
    if i == len {
        return None;
    }
    if !buf[i].is_ascii_digit() {
        return Some(inv(i, "MSG_RPVER_SP", 11));
    }
    // The code (`H1_MSG_RPCODE`): three digits.
    let mut digits = 0;
    while i < len && buf[i].is_ascii_digit() {
        i += 1;
        digits += 1;
        if digits == 3 {
            break;
        }
    }
    if i == len {
        return None;
    }
    if digits < 3 {
        return Some(inv(i, "MSG_RPCODE", 12));
    }
    // A fourth digit, or anything but a blank after the code.
    if buf[i].is_ascii_digit() {
        return Some(inv(i, "MSG_RPCODE_SP", 13));
    }
    if !spht(buf[i]) {
        return Some(inv(i, "MSG_RPCODE_SP", 13));
    }
    while i < len && spht(buf[i]) {
        i += 1;
    }
    // The reason (`H1_MSG_RPREASON`), to its line's end.
    while i < len {
        match buf[i] {
            b'\n' => return first_invalid_header_byte(buf, i + 1, accept_unsafe),
            b'\r' => {
                if i + 1 >= len {
                    return None;
                }
                if buf[i + 1] != b'\n' {
                    return Some(inv(i, "MSG_RPLINE_END", 15));
                }
                return first_invalid_header_byte(buf, i + 2, accept_unsafe);
            }
            b'\t' | 0x20..=0x7e | 0x80.. => i += 1,
            _ => return Some(inv(i, "MSG_RPREASON", 14)),
        }
    }
    None
}

/// The first refused byte in the header lines from `at` in `buf`, mirroring
/// [`header_lines_invalid`]'s refusals with their H1 states. `None` when no
/// refused byte is in yet, or at the end of the head.
#[cold]
#[inline(never)]
fn first_invalid_header_byte(buf: &[u8], mut at: usize, accept_unsafe: bool) -> Option<InvalidByte> {
    let len = buf.len();
    let mut first = true;
    let cr_ok = |i: usize| i + 1 >= len || buf[i + 1] == b'\n';
    while at < len {
        match buf[at] {
            // The blank line: the end of the head.
            b'\r' if !cr_ok(at) => return Some(inv(at, if first { "MSG_HDR_L1_LF" } else { "MSG_HDR_L2_LF" }, if first { 20 } else { 23 })),
            b'\r' | b'\n' => return None,
            b' ' | b'\t' if first => {
                if !accept_unsafe {
                    return Some(inv(at, "MSG_HDR_FIRST", 16));
                }
            }
            b' ' | b'\t' => {}
            _ => {
                let name = buf[at..].iter().position(|&b| !tchar(b)).map_or(len, |p| at + p);
                if name == len {
                    return None;
                }
                if (name == at || buf[name] != b':') && !accept_unsafe {
                    return Some(inv(name, "MSG_HDR_NAME", 17));
                }
                at = name;
            }
        }
        // The value (or what follows a name with unsafe bytes), to its line's end.
        let Some(p) = buf[at..].iter().position(|&b| b == b'\r' || b == b'\n' || (b == 0 && !accept_unsafe)) else {
            return None;
        };
        at += p;
        match buf[at] {
            0 => return Some(inv(at, "MSG_HDR_VAL", 22)),
            b'\r' if !cr_ok(at) => return Some(inv(at, if first { "MSG_HDR_L1_LF" } else { "MSG_HDR_L2_LF" }, if first { 20 } else { 23 })),
            b'\r' => at += 2,
            _ => at += 1,
        }
        first = false;
    }
    None
}

#[cfg(test)]
fn parse_request_line_borrowed(line: &str) -> io::Result<(&str, &str, &str)> {
    let mut parts = line.split_whitespace();
    let method_str = parts
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "Missing HTTP method"))?;
    let uri = parts
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "Missing HTTP URI"))?;
    // `method target HTTP/<digit>.<digit>`, and no blank after the version: anything else
    // is a 400 (measured on 3.5-dev8-885761-29, T286).
    let version_str = parts.next().filter(|v| is_http_version(v) && line.ends_with(v)).ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "Invalid HTTP version"))?;
    // (A fourth token is refused above: the version is the last token of the line.)
    check_request_target(method_str, uri, 0)?;
    Ok((method_str, uri, version_str))
}

/// The request line of a head written as HTX blocks from decoded fields (an HTTP/2 or
/// HTTP/3 request, E1), checked as [`H1Parser::parse`] checks the line it reads
/// ([`scan_request_line`] without `accept_unsafe`, then the target's form): a method of
/// tokens, a target of `!`..`~` without `#`.
///
/// # Errors
/// `InvalidData` where the parser refuses the line.
pub fn check_request_line(method: &str, uri: &str) -> io::Result<()> {
    let target_ok = |b: &u8| (0x21..=0x7e).contains(b) && *b != b'#';
    if method.is_empty() || !method.bytes().all(tchar) || uri.is_empty() || !uri.as_bytes().iter().all(target_ok) {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid request line"));
    }
    check_request_target(method, uri, 0)
}

/// The end of a request head written as HTX blocks from decoded fields (E1), its line
/// `method uri HTTP/1.1` checked by [`check_request_line`]: what [`H1Parser::parse`] does
/// once it has read the blank line (the header count, `Host` against the authority, the
/// `Content-Length` lines as one canonical value, `Upgrade`), so that the HTX is the one the
/// parser made of the same head as HTTP/1.1 text.
///
/// # Errors
/// As the parser refuses the head.
pub fn finish_request_head(htx: &mut HtxSlice<'_>, method: &str, uri: &str, scan: Option<&HeadScan>) -> io::Result<()> {
    let mut p = H1Parser::new(false);
    if let Some(s) = scan {
        // The writer saw each header as it wrote it: no second pass over the blocks.
        p.line = Some(ParsedLine::of_h11(method.as_bytes(), s.target));
        p.header_lines = s.header_lines;
        p.seen = s.seen;
        p.hosts = s.hosts;
        p.host_at = s.host_at;
        if s.cl_fields == 1 && s.cl.is_some() {
            // One field and one canonical value: the length the end of the head would read.
            p.content_length = s.cl;
            p.seen &= !SEEN_CL;
        }
    } else {
        p.line = Some(ParsedLine::of(method.as_bytes(), uri.as_bytes(), b"HTTP/1.1", 0));
        #[cfg(debug_assertions)]
        count_head_walk();
        let sref = htx.as_ref();
        for i in 0..sref.num_blocks() {
            if sref.block_type(i) != Some(HtxBlockType::Header) {
                continue;
            }
            let d = sref.read_desc(i);
            let (name, value) = (&sref.buf()[d.name_range()], &sref.buf()[d.value_range()]);
            p.header_lines += u16::from(!uncounted(name, value));
            p.seen |= seen_bit(name);
            if name.len() == 4 && name.eq_ignore_ascii_case(b"host") {
                if p.hosts == 0 {
                    p.host_at = i;
                }
                p.hosts = p.hosts.saturating_add(1).min(2);
            }
        }
    }
    if p.header_lines > p.max_headers {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "too many header lines"));
    }
    p.phase = H1Phase::Headers;
    p.on_headers_finished(htx)
}

/// A part of a request line past ASCII, as text: one that is not UTF-8 is refused.
fn line_text(b: &[u8]) -> io::Result<&str> {
    std::str::from_utf8(b).map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "Invalid UTF-8 in start line"))
}

/// An obs-fold continuation `folded` appended to the last header after `prefix` (the spaces
/// the line end becomes): as text when it and the value are UTF-8 without escapes, as
/// Latin-1 otherwise (T285).
fn append_fold(htx: &mut HtxSlice<'_>, prefix: &str, folded: &[u8]) -> Result<(), crate::htx::HtxError> {
    match std::str::from_utf8(folded) {
        Ok(folded_val) if !htx.last_header_is_latin1() && !alcyon_regex::bytetext::has_escapes(folded_val) => {
            let mut combined = String::with_capacity(prefix.len() + folded_val.len());
            combined.push_str(prefix);
            combined.push_str(folded_val);
            htx.append_to_last_header(&combined)
        }
        _ => htx.append_latin1_to_last_header(prefix, folded),
    }
}

fn check_request_target(method_str: &str, uri: &str, acc: u32) -> io::Result<()> {
    check_request_target_bytes(method_str.as_bytes(), uri.as_bytes(), acc)
}

/// [`check_request_target`] on the bytes of the line.
fn check_request_target_bytes(method: &[u8], uri: &[u8], acc: u32) -> io::Result<()> {
    // Request-target forms (RFC 9112 section 3.2), as HAProxy's H1 parser enforces them
    // (`reg-tests/http-messaging/h1_request_target_validation.vtc`): origin-form `/...`,
    // absolute-form `scheme://authority...` with any scheme, asterisk-form only for
    // OPTIONS, authority-form `host:port` only for CONNECT. The port of a CONNECT
    // authority is part of the `invalid-connect-authority` violation (`h1_validate_connect_authority`):
    // HAProxy checks it with the authority, not the request line, so with the option set a
    // port-less authority is let through here and validated (and let through) there.
    let find = |u: &[u8]| u.windows(3).position(|w| w == b"://");
    let absolute_form = |u: &[u8]| {
        find(u).is_some_and(|p| {
            let (scheme, rest) = (&u[..p], &u[p + 3..]);
            scheme.first().is_some_and(u8::is_ascii_alphabetic)
                && scheme.iter().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'+' | b'-' | b'.'))
                && !rest.is_empty()
        })
    };
    let is_valid = match method {
        b"CONNECT" => !uri.starts_with(b"/") && find(uri).is_none() && (uri.contains(&b':') || acc & crate::vio::VIO_AUTH_CONNECT_INV != 0),
        b"OPTIONS" => uri == b"*" || uri.starts_with(b"/") || absolute_form(uri),
        _ => uri.starts_with(b"/") || absolute_form(uri),
    };

    if !is_valid {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "Invalid request target"));
    }
    Ok(())
}

/// The version, status and reason of a status line, on its bytes: the words split at the first
/// two spaces, the reason trimmed (ASCII blanks), the status `u16`'s decimal reading.
fn parse_response_line_bytes(line: &[u8]) -> io::Result<(&[u8], u16, &[u8])> {
    let mut parts = line.splitn(3, |&b| b == b' ');
    let version = parts.next().ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "Missing HTTP version"))?;
    let code = parts.next().ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "Missing HTTP status"))?;
    let reason = parts.next().unwrap_or_default().trim_ascii();
    let digits = code.strip_prefix(b"+").unwrap_or(code);
    let status = (!digits.is_empty() && digits.iter().all(u8::is_ascii_digit))
        .then(|| digits.iter().try_fold(0u16, |n, &d| n.checked_mul(10)?.checked_add(u16::from(d - b'0'))))
        .flatten()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "Invalid HTTP status code"))?;
    Ok((version, status, reason))
}

/// True for RFC 9110 `tchar`, the only octets allowed in a header field name.
pub(crate) const fn is_tchar(b: u8) -> bool {
    matches!(b,
        b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.'
        | b'^' | b'_' | b'`' | b'|' | b'~'
        | b'0'..=b'9' | b'a'..=b'z' | b'A'..=b'Z')
}

/// [`is_tchar`] of every byte: the name loops ask it once per byte.
static TCHAR: [bool; 256] = {
    let mut t = [false; 256];
    let mut b = 0;
    while b < 256 {
        t[b] = is_tchar(b as u8);
        b += 1;
    }
    t
};

/// [`is_tchar`], read from its table.
#[inline]
pub(crate) fn tchar(b: u8) -> bool {
    TCHAR[usize::from(b)]
}

/// `HTTP_IS_VER_TOKEN`: upper-case letters, digits, `.` and `/`.
const fn is_ver(c: u8) -> bool {
    matches!(c, b'A'..=b'Z' | b'0'..=b'9' | b'.' | b'/')
}

/// Where the version token that starts at `at` ends. The usual one is passed in one
/// comparison (every byte of it is a token byte); the loop reads what follows, or another.
#[inline]
pub(crate) fn version_end(buf: &[u8], at: usize) -> usize {
    let mut i = at;
    if buf[at..].starts_with(b"HTTP/1.1") {
        i += 8;
    }
    while i < buf.len() && is_ver(buf[i]) {
        i += 1;
    }
    i
}

/// [`parse_header_field`] of a line that is text.
fn parse_header_field_borrowed(line: &str) -> io::Result<(&str, &str)> {
    // A strict header field is never dropped (the option does not apply to trailers).
    let (name, value) = parse_header_field(line.as_bytes())?;
    let name = std::str::from_utf8(name).map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid header field name"))?;
    // The value starts after an ASCII byte of `line`, so on a character boundary.
    Ok((name, &line[line.len() - value.len()..]))
}

/// The name and the value of a header line, the value without its leading blanks. The name
/// is a token (ASCII); the value is bytes, any but NUL, CR and LF. A violation is an error.
fn parse_header_field(line: &[u8]) -> io::Result<(&[u8], &[u8])> {
    let (name, val) = header_field_parts(line)?;
    if !name.iter().copied().all(tchar) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid character in header field name",
        ));
    }
    // Field values may not carry a NUL, CR or LF.
    if memchr::memchr3(0, b'\r', b'\n', val).is_some() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid character in header field value",
        ));
    }
    Ok((name, header_field_value(val)))
}

/// [`parse_header_field`], but with `accept-unsafe-violations-in-http-request`: with
/// `name_ok` a name with a non-token character is dropped (`None`) rather than rejected,
/// and with `nul_ok` a NUL in the value is kept. Each flag is the option together with
/// its violation's bit of `global acceptable-http-request-violations`.
fn parse_header_field_relaxed(line: &[u8], name_ok: bool, nul_ok: bool) -> io::Result<Option<(&[u8], &[u8])>> {
    let (name, val) = header_field_parts(line)?;
    if !name.iter().copied().all(tchar) {
        if name_ok {
            return Ok(None);
        }
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid character in header field name",
        ));
    }
    if !nul_ok && val.contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid character in header field value",
        ));
    }
    Ok(Some((name, header_field_value(val))))
}

/// The name and the value of a header line, split at the colon; the value still carries its
/// leading blanks (and, before the value, the name must be non-empty).
fn header_field_parts(line: &[u8]) -> io::Result<(&[u8], &[u8])> {
    let colon = memchr::memchr(b':', line)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "Header missing colon"))?;
    let (name, val) = (&line[..colon], &line[colon + 1..]);
    // RFC 9112 5.1 is unusually blunt here: a server MUST reject, with 400, any
    // request containing whitespace between the field name and the colon.
    if name.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "empty header field name",
        ));
    }
    Ok((name, val))
}

/// The value without its leading blanks (whitespace is stripped, not removed, by `HAProxy`).
fn header_field_value(val: &[u8]) -> &[u8] {
    let start = val.iter().position(|&b| b != b' ' && b != b'\t').unwrap_or(val.len());
    &val[start..]
}

#[cfg(test)]
mod tests {
    /// The table answers as the RFC 9110 list does, for every byte.
    #[test]
    fn the_tchar_table_is_the_rfc_list() {
        let list = b"!#$%&'*+-.^_`|~0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";
        for b in 0..=u8::MAX {
            assert_eq!(tchar(b), list.contains(&b), "byte {b:#x}");
        }
    }

    /// The usual version passed in one comparison ends where a walk over its bytes does.
    #[test]
    fn version_end_is_the_first_byte_past_the_token() {
        for (buf, end) in [
            (&b"HTTP/1.1\r\n"[..], 8), (b"HTTP/1.1", 8), (b"HTTP/1.10 200", 9), (b"HTTP/1.1A/", 10),
            (b"HTTP/1.0 200", 8), (b"HTTP/1.", 7), (b"HTTp/1.1", 3), (b"FOO\r\n", 3), (b" HTTP/1.1", 0), (b"", 0),
        ] {
            assert_eq!(version_end(buf, 0), end, "{}", buf.escape_ascii());
            assert_eq!(version_end(&[b" ", buf].concat(), 1), end + 1, "{}", buf.escape_ascii());
        }
    }

    /// CP2a-b: the writer's scan keeps a length only when it is one field in canonical digits.
    #[test]
    fn a_scan_keeps_only_a_canonical_length() {
        let mut s = super::HeadScan::new(crate::authority::Target { fragment: false, origin: true });
        for (v, want) in [(&b"5"[..], Some(5)), (b"0", Some(0)), (b"", None), (b"05", None), (b"5, 5", None), (b"+5", None), (b"99999999999999999999999", None), (b"\xff", None)] {
            s.add(1, b"content-length", v);
            assert_eq!(s.cl, want, "{v:?}");
        }
    }

    /// T433: `find_line_end` with `memchr2` ends a line where the byte-at-a-time loop did,
    /// with the same bare-CR state, on short strings of `a`, CR and LF and on long lines.
    #[test]
    fn find_line_end_ends_where_the_bytewise_loop_did() {
        fn bytewise(saw_bare_cr: &mut bool, buf: &[u8]) -> Option<(usize, usize)> {
            for i in 0..buf.len() {
                if buf[i] == b'\r' {
                    if i + 1 < buf.len() {
                        if buf[i + 1] == b'\n' {
                            return Some((i, 2));
                        }
                        *saw_bare_cr = true;
                        return Some((i, 1));
                    }
                    if *saw_bare_cr {
                        return Some((i, 1));
                    }
                    return None;
                }
                if buf[i] == b'\n' {
                    return Some((i, 1));
                }
            }
            None
        }
        let mut bufs: Vec<Vec<u8>> = Vec::new();
        for len in 0..=6u32 {
            for mut code in 0..3usize.pow(len) {
                let mut b = Vec::new();
                for _ in 0..len {
                    b.push(b"a\r\n"[code % 3]);
                    code /= 3;
                }
                bufs.push(b);
            }
        }
        for n in [15, 16, 17, 31, 32, 33, 64, 100] {
            for tail in [&b""[..], b"\r", b"\n", b"\r\n", b"\ra", b"\na"] {
                let mut b = vec![b'x'; n];
                b.extend_from_slice(tail);
                bufs.push(b);
            }
        }
        for b in &bufs {
            for bare in [false, true] {
                let mut p = H1Parser::new(false);
                p.saw_bare_cr = bare;
                let mut want_bare = bare;
                assert_eq!(p.find_line_end(b), bytewise(&mut want_bare, b), "{b:?} {bare}");
                assert_eq!(p.saw_bare_cr, want_bare, "{b:?} {bare}");
            }
        }
    }

    /// A continuation line of a `TE` that is not sent on goes with it, not to the header
    /// before (T286).
    #[test]
    fn a_fold_after_a_dropped_te_is_dropped() {
        let mut buf = [0u8; 4096];
        let mut htx = HtxSlice::new(&mut buf);
        let mut p = H1Parser::new(false);
        p.parse(b"GET / HTTP/1.1\r\nHost: x\r\nX-A: 1\r\nTE: gzip\r\n , deflate\r\nX-B: 2\r\n\r\n", &mut htx).unwrap();
        let hs: Vec<(String, String)> = htx.as_ref().headers().map(|(k, v)| (k.to_string(), v.to_string())).collect();
        assert_eq!(hs, [("Host".into(), "x".into()), ("X-A".into(), "1".into()), ("X-B".into(), "2".into())]);
    }

    use super::*;

    /// `finish_request_head` can finalize a head written as blocks, without the scan the parser
    /// used while reading it: it then walks the blocks and checks the head as if it had read it.
    #[test]
    fn finish_request_head_without_a_scan_walks_the_blocks() {
        let mut buf = [0u8; 4096];
        let mut htx = HtxSlice::new(&mut buf);
        htx.push_req_line("GET", "/", "HTTP/1.1").unwrap();
        htx.push_header("host", "x").unwrap();
        htx.push_eoh().unwrap();
        finish_request_head(&mut htx, "GET", "/", None).unwrap();
    }

    /// A refusal reads as its cause and status, and its status is what `status_of` returns;
    /// any other error is a 400.
    #[test]
    fn a_refusal_names_its_cause_and_status() {
        let e = Refusal::error(413, "HTTP/1.0 GET/HEAD/DELETE with a body");
        assert_eq!(e.to_string(), "HTTP/1.0 GET/HEAD/DELETE with a body (refused with 413)");
        assert_eq!(Refusal::status_of(&e), 413);
        assert_eq!(Refusal::status_of(&io::Error::new(io::ErrorKind::InvalidData, "x")), 400);
    }

    /// A header value that is not UTF-8 -- Latin-1 -- is taken as `HAProxy` takes it (T285):
    /// a 400 in `Host`, `Content-Length` and `Transfer-Encoding`, whose values it parses, and
    /// passed in any other header, held as text so that rules and ACLs read it (T158), and
    /// written back to the server as the bytes received.
    #[test]
    fn a_latin1_header_value_is_refused_only_where_it_frames_or_routes() {
        let parse = |name: &str| {
            let mut raw = b"POST / HTTP/1.1\r\n".to_vec();
            if name != "Host" {
                raw.extend_from_slice(b"Host: h\r\n");
            }
            raw.extend_from_slice(name.as_bytes());
            raw.extend_from_slice(b": 5\xff\r\nContent-Length: 0\r\n\r\n");
            let mut buf = [0u8; 4096];
            let mut htx = HtxSlice::new(&mut buf);
            let mut p = H1Parser::new(false);
            p.parse(&raw, &mut htx).map(|_| (htx.as_ref().headers().find(|(n, _)| n.eq_ignore_ascii_case(name)).map(|(_, v)| v.to_string()), htx.as_ref().to_h1_wire()))
        };
        for name in ["Content-Length", "transfer-encoding", "Host"] {
            assert!(parse(name).is_err(), "{name}");
        }
        for name in ["x-admin", "Connection", "PROXY-CONNECTION", "keep-alive", "Expect", "User-Agent", "Trailer", "Cookie", "Forwarded"] {
            let (text, wire) = parse(name).unwrap_or_else(|e| panic!("{name}: {e}"));
            assert_eq!(text.as_deref(), Some("5\u{f7ff}"), "{name}");
            let line = format!("{name}: 5").into_bytes().into_iter().chain([0xff, b'\r', b'\n']).collect::<Vec<u8>>();
            assert!(wire.windows(line.len()).any(|w| w == line), "{name}: {}", wire.escape_ascii());
        }
    }

    #[test]
    fn parse_http_get_request() {
        let req =
            b"GET /index.html HTTP/1.1\r\nHost: example.com\r\nUser-Agent: curl/7.68.0\r\n\r\n";
        let mut parser = H1Parser::new(false);
        let mut buf = [0u8; 4096];
        let mut htx = HtxSlice::new(&mut buf);

        let consumed = parser.parse(req, &mut htx).expect("parse");
        assert_eq!(consumed, req.len());
        assert_eq!(parser.phase, H1Phase::Done);

        let sref = htx.as_ref();
        assert_eq!(sref.req_line().unwrap().method, "GET");
        assert_eq!(sref.req_line().unwrap().uri, "/index.html");
        assert_eq!(sref.get_header("host"), Some("example.com"));
        assert!(sref.is_eom());
    }

    #[test]
    fn parse_http_post_with_content_length() {
        let req =
            b"POST /submit HTTP/1.1\r\nHost: example.com\r\nContent-Length: 11\r\n\r\nhello world";
        let mut parser = H1Parser::new(false);
        let mut buf = [0u8; 4096];
        let mut htx = HtxSlice::new(&mut buf);

        let consumed = parser.parse(req, &mut htx).expect("parse");
        assert_eq!(consumed, req.len());
        assert_eq!(parser.phase, H1Phase::Done);
        assert_eq!(htx.as_ref().body_bytes(), b"hello world");
        assert!(htx.as_ref().is_eom());
    }

    #[test]
    fn parse_http_chunked_response() {
        let res = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
        let mut parser = H1Parser::new(true);
        let mut buf = [0u8; 4096];
        let mut htx = HtxSlice::new(&mut buf);

        let consumed = parser.parse(res, &mut htx).expect("parse");
        assert_eq!(consumed, res.len());
        assert_eq!(parser.phase, H1Phase::Done);
        assert_eq!(htx.as_ref().res_line().unwrap().status, 200);
        assert_eq!(htx.as_ref().body_bytes(), b"hello world");
        assert!(htx.as_ref().is_eom());
    }

    #[test]
    fn parse_http_post_with_duplicate_cl_agreeing() {
        let req =
            b"POST /submit HTTP/1.1\r\nHost: example.com\r\nContent-Length: 11\r\nContent-Length: 11\r\n\r\nhello worldExtra";
        let mut parser = H1Parser::new(false);
        let mut buf = [0u8; 4096];
        let mut htx = HtxSlice::new(&mut buf);

        let consumed = parser.parse(req, &mut htx).expect("parse");
        // We should consume exactly up to the end of "hello world", leaving "Extra"
        assert_eq!(consumed, req.len() - 5);
        assert_eq!(parser.phase, H1Phase::Done);
        assert_eq!(htx.as_ref().body_bytes(), b"hello world");
        assert!(htx.as_ref().is_eom());
        // Verify headers are collapsed
        let hdrs: Vec<_> = htx.as_ref().headers().filter(|(k, _)| k.eq_ignore_ascii_case("content-length")).collect();
        assert_eq!(hdrs.len(), 1);
        assert_eq!(hdrs[0].1, "11");
    }

    #[test]
    fn parse_http_post_with_comma_cl_agreeing() {
        let req =
            b"POST /submit HTTP/1.1\r\nHost: example.com\r\nContent-Length: 11, 11\r\n\r\nhello worldExtra";
        let mut parser = H1Parser::new(false);
        let mut buf = [0u8; 4096];
        let mut htx = HtxSlice::new(&mut buf);

        let consumed = parser.parse(req, &mut htx).expect("parse");
        assert_eq!(consumed, req.len() - 5);
        assert_eq!(parser.phase, H1Phase::Done);
        assert_eq!(htx.as_ref().body_bytes(), b"hello world");
        assert!(htx.as_ref().is_eom());
        let hdrs: Vec<_> = htx.as_ref().headers().filter(|(k, _)| k.eq_ignore_ascii_case("content-length")).collect();
        assert_eq!(hdrs.len(), 1);
        assert_eq!(hdrs[0].1, "11");
    }
}

#[cfg(test)]
mod request_target_tests {
    use super::{parse_request_line_borrowed, Refusal};

    #[test]
    fn test_request_target_validation() {
        // Valid
        assert!(parse_request_line_borrowed("OPTIONS * HTTP/1.1").is_ok());
        assert!(parse_request_line_borrowed("GET / HTTP/1.1").is_ok());
        assert!(parse_request_line_borrowed("GET http://haproxy.org/ HTTP/1.1").is_ok());
        assert!(parse_request_line_borrowed("CONNECT haproxy.org:80 HTTP/1.1").is_ok());
        // HAProxy accepts any scheme, in any case, in absolute-form.
        assert!(parse_request_line_borrowed("GET ftp://h/x HTTP/1.1").is_ok());
        assert!(parse_request_line_borrowed("GET HTTP://h/x HTTP/1.1").is_ok());
        assert!(parse_request_line_borrowed("GET http:// HTTP/1.1").is_err());

        // Invalid
        assert!(parse_request_line_borrowed("OPTIONS */test HTTP/1.1").is_err());
        assert!(parse_request_line_borrowed("GET * HTTP/1.1").is_err());
        assert!(parse_request_line_borrowed("CONNECT haproxy.org HTTP/1.1").is_err());
        assert!(parse_request_line_borrowed("CONNECT / HTTP/1.1").is_err());
        assert!(parse_request_line_borrowed("CONNECT http://haproxy.org:80 HTTP/1.1").is_err());
        assert!(parse_request_line_borrowed("GET haproxy.org:80 HTTP/1.1").is_err());
        assert!(parse_request_line_borrowed("GET admin HTTP/1.1").is_err());
        assert!(parse_request_line_borrowed("GET admin/a/b HTTP/1.1").is_err());
    }

    /// A valid head arriving a byte at a time is never refused early (T291): every prefix
    /// of it is incomplete or, once the line is in, complete.
    #[test]
    fn no_prefix_of_a_valid_head_is_refused() {
        use super::{header_lines_invalid, scan_request_line, ReqLineScan};
        let heads: [&[u8]; 4] = [
            b"GET /a?b=c HTTP/1.1\r\nHost: a\r\nX-Y: v:w\r\n folded\r\n\r\n",
            b"POST\t/x  HTTP/1.0\nHost: a\nContent-Length: 0\n\n",
            b"OPTIONS * HTTP/1.1\r\nHost: a\n\r\n",
            b"GET http://h/p HTTP/1.1\r\nA:\r\nB: \t\x80\xff\r\n\r\n",
        ];
        for head in heads {
            for n in 1..=head.len() {
                let p = &head[..n];
                let scan = scan_request_line(p, false, 0);
                assert_ne!(scan, ReqLineScan::Invalid, "{p:?} refused");
                if let ReqLineScan::Complete(l) = scan {
                    assert!(!header_lines_invalid(p, l.eol + l.eol_len, false, 0), "{p:?} refused");
                }
            }
        }
        let refused: [&[u8]; 5] = [b"GET /\0", b"GE(", b"GET / HTTP/1.1 ", b"GET / HTTP/1.1\r\r", b"GET  \x80"];
        for p in refused {
            assert_eq!(scan_request_line(p, false, 0), ReqLineScan::Invalid, "{p:?}");
        }
        assert!(matches!(scan_request_line(b"GET /\x80# HTTP/1.1\r\n", true, u32::MAX), ReqLineScan::Complete(_)));
        assert!(header_lines_invalid(b"GET / HTTP/1.1\r\n\tX: y\r\n", 16, false, 0));
        assert!(!header_lines_invalid(b"GET / HTTP/1.1\r\nX\0: y\0\r\n", 16, true, u32::MAX));
    }

    /// Where `show errors` points at a refused request head (measured on
    /// the oracle): the byte and the H1 state, nothing more.
    #[test]
    fn first_invalid_byte_reports_the_refused_byte() {
        use super::{first_invalid_byte, first_invalid_byte_response, inv, InvalidByte};
        let cases: [(&[u8], Option<InvalidByte>); 8] = [
            (b"GET /a b HTTP/1.1\r\nHost: x\r\n\r\n", Some(inv(7, "MSG_RQVER", 6))),
            (b"GET / HTTP/1.1\r\nHost: x\r\nBad Header\r\n\r\n", Some(inv(28, "MSG_HDR_NAME", 17))),
            (b"\x01GET / HTTP/1.1\r\n\r\n", Some(inv(0, "MSG_RQMETH", 2))),
            (b"GET # HTTP/1.1\r\n\r\n", Some(inv(4, "MSG_RQURI", 4))),
            (b"GET / HTTP/1.1\r\nHost: a\0b\r\n\r\n", Some(inv(23, "MSG_HDR_VAL", 22))),
            (b"GET / HTTP/1.1\r\nHost: x\r\n\r\n", None),
            (b"GET / HT", None),
            (b"GET / HTTP/1.1\r\nHost: x", None),
        ];
        for (buf, want) in cases {
            assert_eq!(first_invalid_byte(buf, false), want, "{buf:?}");
        }
        assert_eq!(first_invalid_byte(b"GET # HTTP/1.1\r\n\r\n", true), None);
        let rcases: [(&[u8], Option<InvalidByte>); 5] = [
            (b"HTTP/1.1 200 OK\r\nBad Header\r\n\r\n", Some(inv(20, "MSG_HDR_NAME", 17))),
            (b"HTTP/1.1 20 OK\r\n\r\n", Some(inv(11, "MSG_RPCODE", 12))),
            (b"HTTP/1.1 2000 OK\r\n\r\n", Some(inv(12, "MSG_RPCODE_SP", 13))),
            (b"HTTP/1.1 200 OK\r\nHost: x\r\n\r\n", None),
            (b"HTTP/1.1 200 OK\r\n\r\n", None),
        ];
        for (buf, want) in rcases {
            assert_eq!(first_invalid_byte_response(buf, false), want, "{buf:?}");
        }
    }

    /// Hostile bytes never panic the `show errors` scanners, and a refused
    /// byte they report is inside the buffer: every prefix of a few heads,
    /// and every head with each byte replaced by each of a set of hostile
    /// values, under both `accept-unsafe` settings.
    #[test]
    fn first_invalid_byte_survives_hostile_heads() {
        use super::{first_invalid_byte, first_invalid_byte_response};
        let heads: [&[u8]; 4] = [
            b"GET /a?b=c HTTP/1.1\r\nHost: x\r\n X: folded\r\nY:\r\n\r\n",
            b"\r\n\nHTTP/1.1 404 Not Found\r\nA: b\r\n\tc\r\n\r\n",
            b"M / X\n\n",
            b"HTTP/1.0 200\n\n",
        ];
        let hostile = [0u8, b'\r', b'\n', b' ', b'\t', b'#', b':', 0x7f, 0x80, 0xff];
        let check = |buf: &[u8]| {
            for unsafe_ok in [false, true] {
                for got in [first_invalid_byte(buf, unsafe_ok), first_invalid_byte_response(buf, unsafe_ok)] {
                    if let Some(inv) = got {
                        assert!(inv.pos < buf.len(), "{buf:?}: pos {} past the end", inv.pos);
                    }
                }
            }
        };
        for head in heads {
            for end in 0..=head.len() {
                check(&head[..end]);
            }
            let mut buf = head.to_vec();
            for i in 0..buf.len() {
                let keep = buf[i];
                for &b in &hostile {
                    buf[i] = b;
                    for end in [i + 1, i + 2, buf.len()] {
                        check(&buf[..end.min(buf.len())]);
                    }
                }
                buf[i] = keep;
            }
        }
    }

    /// No prefix of a valid head, repeated equal `Content-Length` lines included, is settled
    /// early; a bad value or a list of different values is a 400, a later different value
    /// too (a quiet close before dev11, T315).
    #[test]
    fn content_length_early_settles_only_bad_lines() {
        use super::{content_length_early, ClEarly};
        let heads: [&[u8]; 3] = [
            b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\nContent-Length: 5, 5\r\nX: y\r\n\r\nhello",
            b"POST / HTTP/1.1\nContent-Length: 0\nnocolon\n\n",
            b"GET / HTTP/1.1\r\n\r\nContent-Length: x\r\n\r\n",
        ];
        for head in heads {
            for n in 1..=head.len() {
                assert_eq!(content_length_early(&head[..n], 0), ClEarly::Fine, "{:?}", &head[..n]);
            }
        }
        let cases: [(&[u8], ClEarly); 6] = [
            (b"P / HTTP/1.1\r\nContent-Length: +5\r\nX", ClEarly::Bad),
            (b"P / HTTP/1.1\r\nContent-Length: 5,\r\nX", ClEarly::Bad),
            (b"P / HTTP/1.1\r\nContent-Length: 5, 6\r\nX", ClEarly::Bad),
            (b"P / HTTP/1.1\r\nContent-Length: 99999999999999999999\r\nX", ClEarly::Bad),
            (b"P / HTTP/1.1\r\nContent-Length: 5\r\ncontent-length: 10\r\nX", ClEarly::Bad),
            (b"P / HTTP/1.1\r\nContent-Length: 5\r\nContent-Length: 5, 6\r\nX", ClEarly::Bad),
        ];
        for (buf, want) in cases {
            assert_eq!(content_length_early(buf, 0), want, "{buf:?}");
            assert_eq!(content_length_early(&buf[..buf.len() - 1], 0), ClEarly::Fine, "{buf:?} without the next line's byte");
        }
    }

    /// A request line not yet whole is waited on: nothing is consumed, nothing refused (T291).
    #[test]
    fn a_partial_request_line_is_waited_on() {
        use super::{H1Parser, H1Phase, HtxSlice};
        let mut buf = vec![0u8; 4096];
        let mut htx = HtxSlice::new(&mut buf);
        let mut p = H1Parser::new(false);
        assert_eq!(p.parse(b"GET /a HTTP/1.", &mut htx).expect("not refused"), 0);
        assert_eq!(p.phase, H1Phase::StartLine);
        assert_eq!(p.parse(b"GET /a HTTP/1.1\r\nHost: a\r\n\r\n", &mut htx).expect("parsed"), 28);
        assert_eq!(p.phase, H1Phase::Done);
    }

    /// Parse `bytes` on a request parser carrying `mask`; the result and the headers read back.
    fn parse_hardened(mask: u32, bytes: &[u8]) -> (std::io::Result<usize>, Vec<(String, String)>) {
        use super::{H1Parser, HtxSlice};
        let mut buf = vec![0u8; 4096];
        let mut htx = HtxSlice::new(&mut buf);
        let mut p = H1Parser::new(false);
        p.set_hardening(Some(mask));
        let r = p.parse(bytes, &mut htx);
        let hs: Vec<(String, String)> = htx.as_ref().headers().map(|(k, v)| (k.to_string(), v.to_string())).collect();
        (r, hs)
    }

    /// `reject-duplicate-content-length` (row 14): a `Content-Length` value seen twice is a 400,
    /// whether in a second field or in one field's list, and whether equal or not; without the
    /// bit the duplicates collapse to the one value as before.
    #[test]
    fn reject_duplicate_content_length() {
        use super::HTTP_HRD_REJ_CL_DUP;
        let two_fields = b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\nContent-Length: 5\r\n\r\nabcde";
        assert_eq!(Refusal::status_of(&parse_hardened(HTTP_HRD_REJ_CL_DUP, two_fields).0.unwrap_err()), 400);
        assert!(parse_hardened(0, two_fields).0.is_ok());
        let list = b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 5, 5\r\n\r\nabcde";
        assert_eq!(Refusal::status_of(&parse_hardened(HTTP_HRD_REJ_CL_DUP, list).0.unwrap_err()), 400);
        assert!(parse_hardened(0, list).0.is_ok());
        let one = b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\n\r\nabcde";
        assert!(parse_hardened(HTTP_HRD_REJ_CL_DUP, one).0.is_ok());
    }

    /// `reject-advanced-methods` (row 17): only HEAD/GET/POST/PUT/OPTIONS/DELETE/PATCH/QUERY
    /// go through; CONNECT and TRACE are 405, and so is any other method, however spelled.
    #[test]
    fn reject_advanced_methods() {
        use super::HTTP_HRD_REJ_ADV_METH;
        for m in [&b"BREW"[..], b"TRACE", b"brew", b"Patch"] {
            let mut req = m.to_vec();
            req.extend_from_slice(b" / HTTP/1.1\r\nHost: x\r\n\r\n");
            assert_eq!(Refusal::status_of(&parse_hardened(HTTP_HRD_REJ_ADV_METH, &req).0.unwrap_err()), 405, "{m:?}");
            assert!(parse_hardened(0, &req).0.is_ok(), "{m:?}");
        }
        // CONNECT takes an authority-form target.
        let req = b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n";
        assert_eq!(Refusal::status_of(&parse_hardened(HTTP_HRD_REJ_ADV_METH, req).0.unwrap_err()), 405);
        assert!(parse_hardened(0, req).0.is_ok());
        for m in [&b"GET"[..], b"HEAD", b"POST", b"PUT", b"OPTIONS", b"DELETE", b"PATCH", b"QUERY"] {
            let mut req = m.to_vec();
            req.extend_from_slice(b" / HTTP/1.1\r\nHost: x\r\n\r\n");
            assert!(parse_hardened(HTTP_HRD_REJ_ADV_METH, &req).0.is_ok(), "{m:?}");
        }
    }

    /// `reject-unexpected-request-payload` (row 18): a chunked body on any method but CONNECT,
    /// and a non-zero `Content-Length` on GET/HEAD/DELETE/OPTIONS/TRACE, is a 400.
    #[test]
    fn reject_unexpected_request_payload() {
        use super::HTTP_HRD_REJ_UNEXP_REQ_PLD;
        let cases: Vec<(&[u8], bool)> = vec![
            (b"GET / HTTP/1.1\r\nHost: x\r\nContent-Length: 3\r\n\r\nabc", false),
            (b"GET / HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\n\r\n", true),
            (b"HEAD / HTTP/1.1\r\nHost: x\r\nContent-Length: 3\r\n\r\nabc", false),
            (b"DELETE / HTTP/1.1\r\nHost: x\r\nContent-Length: 3\r\n\r\nabc", false),
            (b"OPTIONS / HTTP/1.1\r\nHost: x\r\nContent-Length: 3\r\n\r\nabc", false),
            (b"TRACE / HTTP/1.1\r\nHost: x\r\nContent-Length: 3\r\n\r\nabc", false),
            (b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 3\r\n\r\nabc", true),
            (b"PUT / HTTP/1.1\r\nHost: x\r\nContent-Length: 3\r\n\r\nabc", true),
            (b"GET / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n", false),
            (b"POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n", false),
            (b"HEAD / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n", false),
            // CONNECT is exempt: its framing is cleared before the check.
            (b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\nContent-Length: 3\r\n\r\nabc", true),
            (b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n", true),
        ];
        for (req, ok) in cases {
            let (r, _) = parse_hardened(HTTP_HRD_REJ_UNEXP_REQ_PLD, req);
            if ok {
                r.unwrap();
            } else {
                assert_eq!(Refusal::status_of(&r.unwrap_err()), 400, "{req:?}");
            }
            assert!(parse_hardened(0, req).0.is_ok(), "{req:?} without the bit");
        }
    }

    /// Rows 15/16 on a response head: `reject-forbidden-payload` refuses a 1xx or 204 with
    /// a `Transfer-Encoding` or a non-zero `Content-Length`, and `reject-out-of-range-status`
    /// refuses a status outside 100-599; without the bits the head parses as before.
    #[test]
    fn reject_forbidden_payload_and_out_of_range_status() {
        use super::{HTTP_HRD_REJ_FORB_PAYLOAD, HTTP_HRD_REJ_OOR_STATUS, H1Parser, HtxSlice};
        let parse_resp = |mask: u32, bytes: &[u8]| {
            let mut buf = vec![0u8; 4096];
            let mut htx = HtxSlice::new(&mut buf);
            let mut p = H1Parser::new(true);
            p.set_hardening(Some(mask));
            p.parse(bytes, &mut htx)
        };
        for (head, mask) in [
            (&b"HTTP/1.1 204 No Content\r\nContent-Length: 3\r\n\r\n"[..], HTTP_HRD_REJ_FORB_PAYLOAD),
            (b"HTTP/1.1 204 No Content\r\nTransfer-Encoding: chunked\r\n\r\n", HTTP_HRD_REJ_FORB_PAYLOAD),
            (b"HTTP/1.1 100 Continue\r\nContent-Length: 3\r\n\r\n", HTTP_HRD_REJ_FORB_PAYLOAD),
            (b"HTTP/1.1 99 X\r\nContent-Length: 0\r\n\r\n", HTTP_HRD_REJ_OOR_STATUS),
            (b"HTTP/1.1 600 X\r\nContent-Length: 0\r\n\r\n", HTTP_HRD_REJ_OOR_STATUS),
        ] {
            assert!(parse_resp(mask, head).is_err(), "{head:?}");
            assert!(parse_resp(0, head).is_ok(), "{head:?} without the bit");
        }
        // A zero length, a 304 and a 200 carry no forbidden payload.
        for head in [&b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n"[..],
                     b"HTTP/1.1 304 Not Modified\r\nContent-Length: 3\r\n\r\n",
                     b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\n"] {
            assert!(parse_resp(HTTP_HRD_REJ_FORB_PAYLOAD, head).is_ok(), "{head:?}");
        }
    }

    fn parse_trailers_hardened(mask: u32, bytes: &[u8]) -> (std::io::Result<usize>, Vec<(String, String)>) {
        use super::{H1Parser, HtxSlice};
        let mut buf = vec![0u8; 4096];
        let mut htx = HtxSlice::new(&mut buf);
        let mut p = H1Parser::new(false);
        p.set_hardening(Some(mask));
        let r = p.parse(bytes, &mut htx);
        let ts: Vec<(String, String)> = htx.as_ref().trailers().map(|(k, v)| (k.to_string(), v.to_string())).collect();
        (r, ts)
    }

    fn chunked_trailers(trailers: &[u8]) -> Vec<u8> {
        let mut req = b"POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n".to_vec();
        req.extend_from_slice(trailers);
        req.extend_from_slice(b"\r\n");
        req
    }

    /// Trailer rows 4/6/8/9: an underscore in a trailer name is refused with
    /// `reject-underscore-in-trailer-name` and deleted with
    /// `delete-underscore-in-trailer-name`; `X-` names are deleted with
    /// `delete-unregistered-trailer-fields`; all trailers are deleted with
    /// `delete-all-trailer-fields`. Without the bit the trailers pass as before.
    #[test]
    fn trailer_hardening_rows() {
        use super::{HTTP_HRD_DEL_ALL_TLR, HTTP_HRD_DEL_UNREG_TLR, HTTP_HRD_DEL_USCORE_TLR_NAM, HTTP_HRD_REJ_USCORE_TLR_NAM};
        let under = chunked_trailers(b"X_Sum: 42\r\nX-Sum: 7\r\n");
        assert!(parse_trailers_hardened(HTTP_HRD_REJ_USCORE_TLR_NAM, &under).0.is_err());
        assert_eq!(
            parse_trailers_hardened(HTTP_HRD_DEL_USCORE_TLR_NAM, &under).1,
            [("X-Sum".to_string(), "7".to_string())]
        );
        assert_eq!(
            parse_trailers_hardened(0, &under).1,
            [("X_Sum".to_string(), "42".to_string()), ("X-Sum".to_string(), "7".to_string())]
        );
        let unreg = chunked_trailers(b"X-Custom: 1\r\nSum: 2\r\n");
        assert_eq!(
            parse_trailers_hardened(HTTP_HRD_DEL_UNREG_TLR, &unreg).1,
            [("Sum".to_string(), "2".to_string())]
        );
        assert_eq!(
            parse_trailers_hardened(0, &unreg).1,
            [("X-Custom".to_string(), "1".to_string()), ("Sum".to_string(), "2".to_string())]
        );
        assert!(parse_trailers_hardened(HTTP_HRD_DEL_ALL_TLR, &unreg).1.is_empty());
        // A fold after a deleted trailer is dropped with it, not appended to the next one.
        let folded = chunked_trailers(b"X_Sum: 1\r\n continued\r\nX-Sum: 2\r\n");
        assert_eq!(
            parse_trailers_hardened(HTTP_HRD_DEL_USCORE_TLR_NAM, &folded).1,
            [("X-Sum".to_string(), "2".to_string())]
        );
    }

    /// `reject-unexpected-request-upgrade` (row 19): `Upgrade` tokens other than
    /// `websocket`, `h2c`, `h2` and `webtransport` are taken out of the forwarded value.
    #[test]
    fn reject_unexpected_request_upgrade() {
        use super::HTTP_HRD_REJ_UNEXP_REQ_UPG;
        let req = b"GET / HTTP/1.1\r\nHost: x\r\nConnection: Upgrade\r\nUpgrade: foo, websocket\r\nSec-WebSocket-Key: 123456789012345678901234\r\n\r\n";
        let (_, hs) = parse_hardened(HTTP_HRD_REJ_UNEXP_REQ_UPG, req);
        assert_eq!(hs.iter().find(|(k, _)| k.eq_ignore_ascii_case("upgrade")).map(|(_, v)| v.as_str()), Some("websocket"));
        let (_, hs) = parse_hardened(0, req);
        assert_eq!(hs.iter().find(|(k, _)| k.eq_ignore_ascii_case("upgrade")).map(|(_, v)| v.as_str()), Some("foo, websocket"));
        // A value left with nothing but an unexpected token goes.
        let req = b"GET / HTTP/1.1\r\nHost: x\r\nConnection: Upgrade\r\nUpgrade: h2c, foo\r\n\r\n";
        let (_, hs) = parse_hardened(HTTP_HRD_REJ_UNEXP_REQ_UPG, req);
        assert!(hs.iter().all(|(k, _)| !k.eq_ignore_ascii_case("upgrade")));
        let (_, hs) = parse_hardened(0, req);
        assert_eq!(hs.iter().find(|(k, _)| k.eq_ignore_ascii_case("upgrade")).map(|(_, v)| v.as_str()), Some("foo"));
    }

    /// Parse `bytes` on a request parser carrying `mask` (`None`: no profile), returning the
    /// result and the parser's `http-hardening` accumulator.
    fn parse_hardened_hdng(mask: Option<u32>, bytes: &[u8]) -> (std::io::Result<usize>, crate::http_hardening::HdngChk) {
        use super::{H1Parser, HtxSlice};
        let mut buf = vec![0u8; 4096];
        let mut htx = HtxSlice::new(&mut buf);
        let mut p = H1Parser::new(false);
        p.set_hardening(mask);
        let r = p.parse(bytes, &mut htx);
        (r, p.hdng.unwrap_or_default())
    }

    /// Parse `bytes` on a response parser carrying `mask`, returning the result and the
    /// accumulator.
    fn parse_response_hdng(mask: Option<u32>, bytes: &[u8]) -> (std::io::Result<usize>, crate::http_hardening::HdngChk) {
        use super::{H1Parser, HtxSlice};
        let mut buf = vec![0u8; 4096];
        let mut htx = HtxSlice::new(&mut buf);
        let mut p = H1Parser::new(true);
        p.set_hardening(mask);
        let r = p.parse(bytes, &mut htx);
        (r, p.hdng.unwrap_or_default())
    }

    /// Coverage probes (batch-1221), kept as tests: an obs-fold under a profile that rejects
    /// folding is a 400; `reset` clears the accounting of the head before; a bare HTTP/0.9
    /// `GET /` ends at an LF or a CRLF, and a CR followed by anything else is refused.
    #[test]
    fn fold_reset_and_http09_line_ends() {
        use super::{scan_request_line, H1Parser, HtxSlice, ReqLineScan, HTTP_HRD_REJ_HDR_FOLD};
        let (r, h) = parse_hardened_hdng(Some(HTTP_HRD_REJ_HDR_FOLD), b"GET / HTTP/1.1\r\nHost: x\r\nX-A: 1\r\n 2\r\n\r\n");
        assert!(r.is_err(), "{r:?}");
        assert_ne!(h.fixed & HTTP_HRD_REJ_HDR_FOLD, 0);

        let mut buf = vec![0u8; 4096];
        let mut htx = HtxSlice::new(&mut buf);
        let mut p = H1Parser::new(false);
        p.set_hardening(Some(HTTP_HRD_REJ_HDR_FOLD));
        let _ = p.parse(b"GET / HTTP/1.1\r\nHost: x\r\nX-A: 1\r\n 2\r\n\r\n", &mut htx);
        assert_ne!(p.hdng.as_ref().map_or(0, |h| h.found), 0);
        p.reset(false);
        let h = p.hdng.as_ref().expect("profile kept across reset");
        assert_eq!((h.found, h.fixed), (0, 0));

        let vio = crate::vio::VIO_VERSION_STRING;
        match scan_request_line(b"GET /\n", true, vio) {
            ReqLineScan::Complete(s) => assert_eq!((s.eol, s.eol_len, s.version.len()), (5, 1, 0)),
            _ => panic!("GET / LF"),  // covercheck: waived C-BATCH1221-challenge-defensive-residue
        }
        assert!(matches!(scan_request_line(b"GET /\rX", true, vio), ReqLineScan::Invalid));
        assert!(matches!(scan_request_line(b"GET /\r", true, vio), ReqLineScan::Incomplete));
    }

    /// The `http-hardening` accumulator behind `fs.hdng.found`/`fs.hdng.fixed`: every check
    /// records the condition in `found`, and in `fixed` only when the profile enforces it.
    /// Measured on 3.6-dev1: `X_Bad` under `untrusted` logs `20 16` (found 0x04|0x10,
    /// fixed 0x10), `X-Custom` under `untrusted` logs `0 0` (the unregistered check is
    /// rules-gated), a rejected response under a server profile logs its reject bit in both.
    #[test]
    fn hdng_found_fixed_header_rows() {
        use super::{HTTP_HRD_DEL_USCORE_HDR_NAM, HTTP_HRD_DEL_UNREG_HDR, HTTP_HRD_REJ_USCORE_HDR_NAM};
        let req = b"GET / HTTP/1.1\r\nHost: x\r\nX_Bad: 1\r\n\r\n";
        let (r, h) = parse_hardened_hdng(Some(crate::http_hardening::HTTP_HRD_UNTRUSTED_DEFAULT), req);
        assert!(r.is_ok());
        assert_eq!(h.found, HTTP_HRD_REJ_USCORE_HDR_NAM | HTTP_HRD_DEL_USCORE_HDR_NAM);
        assert_eq!(h.fixed, HTTP_HRD_DEL_USCORE_HDR_NAM);
        // `trusted` (mask 0, profile present): found recorded, nothing fixed.
        let (r, h) = parse_hardened_hdng(Some(0), req);
        assert!(r.is_ok());
        assert_eq!(h.found, HTTP_HRD_REJ_USCORE_HDR_NAM | HTTP_HRD_DEL_USCORE_HDR_NAM);
        assert_eq!(h.fixed, 0);
        // No profile: nothing recorded, the header passes.
        let (r, h) = parse_hardened_hdng(None, req);
        assert!(r.is_ok());
        assert_eq!(h, crate::http_hardening::HdngChk::default());
        // `X-Custom` under `untrusted`: the unregistered check is rules-gated, so no found.
        let (_, h) = parse_hardened_hdng(
            Some(crate::http_hardening::HTTP_HRD_UNTRUSTED_DEFAULT),
            b"GET / HTTP/1.1\r\nHost: x\r\nX-Custom: 1\r\n\r\n",
        );
        assert_eq!(h.found, 0);
        assert_eq!(h.fixed, 0);
        // `basic-web` (row 7 on) records both.
        let (_, h) = parse_hardened_hdng(
            Some(crate::http_hardening::HTTP_HRD_BASIC_WEB_DEFAULT),
            b"GET / HTTP/1.1\r\nHost: x\r\nX-Custom: 1\r\n\r\n",
        );
        assert_eq!(h.found, HTTP_HRD_DEL_UNREG_HDR);
        assert_eq!(h.fixed, HTTP_HRD_DEL_UNREG_HDR);
    }

    /// Rejected requests still carry the reject bit in `fixed` (and `found`) on the
    /// accumulator; a trusted profile records the condition in `found` only.
    #[test]
    fn hdng_fixed_on_reject_rows() {
        use super::{HTTP_HRD_REJ_ADV_METH, HTTP_HRD_REJ_CL_DUP, HTTP_HRD_REJ_FORB_PAYLOAD, HTTP_HRD_REJ_LCASE_METHOD, HTTP_HRD_REJ_OOR_STATUS};
        let (r, h) = parse_hardened_hdng(
            Some(crate::http_hardening::HTTP_HRD_UNTRUSTED_DEFAULT),
            b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\nContent-Length: 5\r\n\r\nabcde",
        );
        assert!(r.is_err());
        assert_eq!(h.found & HTTP_HRD_REJ_CL_DUP, HTTP_HRD_REJ_CL_DUP);
        assert_eq!(h.fixed & HTTP_HRD_REJ_CL_DUP, HTTP_HRD_REJ_CL_DUP);
        let (r, h) = parse_hardened_hdng(Some(crate::http_hardening::HTTP_HRD_UNTRUSTED_DEFAULT), b"get / HTTP/1.1\r\nHost: x\r\n\r\n");
        assert!(r.is_err());
        assert_eq!(h.fixed & HTTP_HRD_REJ_LCASE_METHOD, HTTP_HRD_REJ_LCASE_METHOD);
        let (r, h) = parse_hardened_hdng(Some(HTTP_HRD_REJ_ADV_METH), b"BREW / HTTP/1.1\r\nHost: x\r\n\r\n");
        assert!(r.is_err());
        assert_eq!(h.fixed, HTTP_HRD_REJ_ADV_METH);
        let (r, h) = parse_response_hdng(
            Some(crate::http_hardening::HTTP_HRD_UNTRUSTED_DEFAULT),
            b"HTTP/1.1 204 No Content\r\nContent-Length: 3\r\n\r\n",
        );
        assert!(r.is_err());
        assert_eq!(h.found & HTTP_HRD_REJ_FORB_PAYLOAD, HTTP_HRD_REJ_FORB_PAYLOAD);
        assert_eq!(h.fixed & HTTP_HRD_REJ_FORB_PAYLOAD, HTTP_HRD_REJ_FORB_PAYLOAD);
        let (r, h) = parse_response_hdng(Some(crate::http_hardening::HTTP_HRD_UNTRUSTED_DEFAULT), b"HTTP/1.1 600 X\r\nContent-Length: 0\r\n\r\n");
        assert!(r.is_err());
        assert_eq!(h.fixed & HTTP_HRD_REJ_OOR_STATUS, HTTP_HRD_REJ_OOR_STATUS);
        // `trusted`: the forbidden payload parses, `found` only.
        let (r, h) = parse_response_hdng(Some(0), b"HTTP/1.1 204 No Content\r\nContent-Length: 3\r\n\r\n");
        assert!(r.is_ok());
        assert_eq!(h.found & HTTP_HRD_REJ_FORB_PAYLOAD, HTTP_HRD_REJ_FORB_PAYLOAD);
        assert_eq!(h.fixed, 0);
    }

    /// Row 19 records `found` on an unexpected `Upgrade` token even when the profile does
    /// not enforce the row (HAProxy calls `http_harden` on the token either way).
    #[test]
    fn hdng_upgrade_found_without_enforcement() {
        use super::HTTP_HRD_REJ_UNEXP_REQ_UPG;
        let req = b"GET / HTTP/1.1\r\nHost: x\r\nConnection: Upgrade\r\nUpgrade: foo, websocket\r\nSec-WebSocket-Key: 123456789012345678901234\r\n\r\n";
        let (r, h) = parse_hardened_hdng(Some(0), req);
        assert!(r.is_ok());
        assert_eq!(h.found & HTTP_HRD_REJ_UNEXP_REQ_UPG, HTTP_HRD_REJ_UNEXP_REQ_UPG);
        assert_eq!(h.fixed, 0);
        let (_, h) = parse_hardened_hdng(Some(HTTP_HRD_REJ_UNEXP_REQ_UPG), req);
        assert_eq!(h.fixed & HTTP_HRD_REJ_UNEXP_REQ_UPG, HTTP_HRD_REJ_UNEXP_REQ_UPG);
    }

    /// Trailer rows in `parse_trailers`: `DEL_ALL_TLR` records for every trailer, the
    /// underscore delete only through the reject note, `DEL_UNREG_TLR` only when the
    /// profile carries it.
    #[test]
    fn hdng_trailer_rows() {
        use super::{HTTP_HRD_DEL_ALL_TLR, HTTP_HRD_DEL_UNREG_TLR, HTTP_HRD_DEL_USCORE_TLR_NAM, HTTP_HRD_REJ_USCORE_TLR_NAM};
        let parse = |mask: Option<u32>, trailers: &[u8]| {
            use super::{H1Parser, HtxSlice};
            let mut buf = vec![0u8; 4096];
            let mut htx = HtxSlice::new(&mut buf);
            let mut p = H1Parser::new(false);
            p.set_hardening(mask);
            let r = p.parse(&chunked_trailers(trailers), &mut htx);
            (r, p.hdng.unwrap_or_default())
        };
        // The chunked `POST` head itself records `REJ_UNEXP_REQ_PLD` in `found` (a chunked
        // body on a method that takes one is still the row's condition, recorded whether or
        // not the profile carries it), so the assertions mask to the trailer rows only.
        const TLR_ROWS: u32 = HTTP_HRD_REJ_USCORE_TLR_NAM | HTTP_HRD_DEL_USCORE_TLR_NAM
            | HTTP_HRD_DEL_UNREG_TLR | HTTP_HRD_DEL_ALL_TLR;
        let (r, h) = parse(Some(HTTP_HRD_DEL_USCORE_TLR_NAM), b"X_Sum: 42\r\n");
        assert!(r.is_ok());
        // `DEL_ALL_TLR` is noted for every trailer (`http_harden` unconditionally), the
        // underscore delete only through the reject note.
        assert_eq!(h.found & TLR_ROWS, HTTP_HRD_REJ_USCORE_TLR_NAM | HTTP_HRD_DEL_USCORE_TLR_NAM | HTTP_HRD_DEL_ALL_TLR);
        assert_eq!(h.fixed & TLR_ROWS, HTTP_HRD_DEL_USCORE_TLR_NAM);
        let (_, h) = parse(Some(HTTP_HRD_DEL_ALL_TLR), b"X_Sum: 42\r\nSum: 2\r\n");
        assert_eq!(h.found & TLR_ROWS, HTTP_HRD_DEL_ALL_TLR | HTTP_HRD_REJ_USCORE_TLR_NAM);
        assert_eq!(h.fixed & TLR_ROWS, HTTP_HRD_DEL_ALL_TLR);
        let (_, h) = parse(Some(0), b"X-Custom: 1\r\n");
        assert_eq!(h.found & TLR_ROWS, HTTP_HRD_DEL_ALL_TLR, "only the unconditional delete-all note");
        assert_eq!(h.fixed & TLR_ROWS, 0);
        let (_, h) = parse(Some(HTTP_HRD_DEL_UNREG_TLR), b"X-Custom: 1\r\n");
        assert_eq!(h.found & TLR_ROWS, HTTP_HRD_DEL_ALL_TLR | HTTP_HRD_DEL_UNREG_TLR);
        assert_eq!(h.fixed & TLR_ROWS, HTTP_HRD_DEL_UNREG_TLR);
    }
}
