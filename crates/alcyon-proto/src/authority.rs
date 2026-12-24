// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! The request authority against `Host`, checked and normalised as HAProxy's H1 parser
//! does it (tasks/T93).
//!
//! Three steps, each from HAProxy 3.5 unless it says otherwise:
//!
//! 1. A repeated `Host` with the same value (compared without case) is dropped; with a
//!    different value the request is invalid (`src/h1.c`, `h1_parse_msg_hdrs`).
//! 2. An authority-form or absolute-form target is checked against `Host`
//!    (`h1_validate_connect_authority`, `h1_validate_mismatch_authority`). A CONNECT
//!    `Host` carrying a default port has it removed.
//! 3. An absolute-form target is normalised by its scheme (`src/http_htx.c`,
//!    `http_scheme_based_normalize`, RFC 3986 section 6.3.2): a default or empty port is
//!    dropped from the authority and every `Host` is set to the authority's host, and an
//!    empty path becomes `/` (except for OPTIONS). A `Host` that alone carries such a port
//!    loses it too (3.6, T693).
//!
//! The helpers are transcriptions of `http_get_host_port`, `http_is_default_port`,
//! `http_parse_scheme` and `http_parse_authority` in `src/http.c`.

use crate::htx::{HtxBlockType, HtxSlice, HtxSliceRef};
use std::io;

fn invalid(what: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, what)
}

/// `http_authority_has_forbidden_char` (`include/haproxy/http.h`): a byte outside `!`..`~`,
/// or one of `, # % / ? @ \`, or a bracket that is not the delimiter of an IP literal (`[`
/// first, `]` last or before a colon), or a bracket left open.
pub(crate) fn has_forbidden_char(v: &[u8]) -> bool {
    let mut brackets = false;
    for (i, &c) in v.iter().enumerate() {
        if c < 0x21 || c > 0x7e || matches!(c, b',' | b'#' | b'%' | b'/' | b'?' | b'@' | b'[' | b'\\' | b']') {
            if (c == b'[' && i == 0) || (c == b']' && (i == v.len() - 1 || v[i + 1] == b':')) {
                brackets = !brackets;
            } else {
                return true;
            }
        }
    }
    brackets
}

/// `http_get_host_port`: the port after the last `:` when only digits follow it. `None`
/// when there is no such `:`, `Some("")` when the `:` ends the value.
fn host_port(host: &str) -> Option<&str> {
    let b = host.as_bytes();
    if b.is_empty() {
        return None;
    }
    let digits = b.iter().rev().take_while(|c| c.is_ascii_digit()).count();
    let colon = b.len().checked_sub(digits + 1)?;
    (b[colon] == b':').then(|| &host[colon + 1..])
}

/// `host` without its `:port`, when [`host_port`] found one.
fn strip_port<'a>(host: &'a str, port: Option<&str>) -> &'a str {
    port.map_or(host, |p| &host[..host.len() - p.len() - 1])
}

/// `http_is_default_port`. An empty port is a default one. Without a scheme (CONNECT)
/// both 80 and 443 are; with one (with or without `://`), 80 for `http` and 443 for `https`.
fn is_default_port(scheme: Option<&str>, port: &str) -> bool {
    if port.is_empty() {
        return true;
    }
    match scheme.map(|s| s.strip_suffix("://").unwrap_or(s)) {
        None => port == "443" || port == "80",
        Some(s) => {
            (port == "443" && s.eq_ignore_ascii_case("https"))
                || (port == "80" && s.eq_ignore_ascii_case("http"))
        }
    }
}

/// Drops `:port` when `port` is empty or the default port for `scheme` (with or without `://`).
pub(crate) fn strip_default_port<'a>(scheme: &str, authority: &'a str) -> &'a str {
    // Every HTTP/2 request comes here, and few name a default port.
    let b = authority.as_bytes();
    if !(b.ends_with(b":443") || b.ends_with(b":80") || b.ends_with(b":")) {
        return authority;
    }
    let port = host_port(authority);
    if port.is_some_and(|p| is_default_port(Some(scheme), p)) {
        strip_port(authority, port)
    } else {
        authority
    }
}

/// `http_parse_scheme`: the scheme with its `://`, if the target starts with one.
fn parse_scheme(uri: &str) -> Option<&str> {
    let b = uri.as_bytes();
    if !b.first()?.is_ascii_alphabetic() {
        return None;
    }
    let n = 1 + b[1..]
        .iter()
        .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, b'+' | b'-' | b'.'))
        .count();
    b[n..].starts_with(b"://").then(|| &uri[..n + 3])
}

/// `http_parse_authority` with `no_userinfo`: the authority (from after the last `@`) and
/// where it starts, and the rest of the target (the path, possibly empty).
fn parse_authority(rest: &str) -> (usize, &str, &str) {
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let start = rest[..end].rfind('@').map_or(0, |at| at + 1);
    (start, &rest[start..end], &rest[end..])
}

/// `h1_validate_connect_authority`: the authority-form of a CONNECT must be exactly
/// `host:port`. On success, the value `Host` must be given, when it is to be normalised.
/// Its failures are the `invalid-connect-authority` violation (`HTTP_VIO_AUTH_CONNECT_INV`):
/// refused, unless the option and the bit in `acc_vio` accept the violation, in which case
/// the request is let through as received (no `Host` normalisation).
fn validate_connect(authority: &str, host: Option<&str>, accept_unsafe: bool, acc_vio: u32) -> io::Result<Option<String>> {
    let accepted = accept_unsafe && acc_vio & crate::vio::VIO_AUTH_CONNECT_INV != 0;
    let uri_port = match host_port(authority).filter(|p| !p.is_empty()) {
        Some(p) => p,
        None => return if accepted { Ok(None) } else { Err(invalid("CONNECT authority without a port")) },
    };
    let uri_host = strip_port(authority, Some(uri_port));
    if uri_host.is_empty() {
        // Refused, unless the violation is accepted: then it is let through as received.
        return if accepted { Ok(None) } else { Err(invalid("CONNECT authority without a host")) };
    }
    let Some(host_hdr) = host else { return Ok(None) };
    let hport = host_port(host_hdr);
    let h = strip_port(host_hdr, hport);
    match hport {
        Some(p) if !p.is_empty() => {
            if !h.eq_ignore_ascii_case(uri_host) || p != uri_port {
                // Refused, unless the violation is accepted: then let through as received.
                return if accepted { Ok(None) } else { Err(invalid("Host does not match the CONNECT authority")) };
            }
            Ok(is_default_port(None, uri_port).then(|| h.to_string()))
        }
        _ => {
            if !is_default_port(None, uri_port) || !h.eq_ignore_ascii_case(uri_host) {
                // Refused, unless the violation is accepted: then let through as received.
                return if accepted { Ok(None) } else { Err(invalid("Host does not match the CONNECT authority")) };
            }
            Ok(None)
        }
    }
}

/// `h1_validate_mismatch_authority`: whether an authority and a `Host` that differ as text
/// still name the same thing, one carrying the scheme's default port and the other none.
fn mismatch_is_equivalent(scheme: &str, authority: &str, host_hdr: &str) -> bool {
    let uport = host_port(authority);
    let uhost = strip_port(authority, uport);
    let hport = host_port(host_hdr);
    let h = strip_port(host_hdr, hport);
    if uport.is_none() && hport.is_none() {
        return false;
    }
    if uport.is_some_and(|p| !is_default_port(Some(scheme), p)) || hport.is_some_and(|p| !is_default_port(Some(scheme), p)) {
        return false;
    }
    uhost.eq_ignore_ascii_case(h)
}

/// The value of block `i` when it is a `Host` header.
fn host_value<'a>(view: &HtxSliceRef<'a>, i: usize) -> Option<&'a [u8]> {
    if view.block_type(i) != Some(HtxBlockType::Header) {
        return None;
    }
    let desc = view.read_desc(i);
    let buf = view.buf();
    buf[desc.name_range()].eq_ignore_ascii_case(b"host").then(|| &buf[desc.value_range()])
}

/// Applies the three steps to a parsed request head. Returns whether it was rewritten,
/// so the caller forwards the head from the HTX rather than the bytes received.
///
/// # Errors
/// The request is invalid (HAProxy answers 400): two `Host` values that differ, a CONNECT
/// target without a port, or an authority that does not match `Host`.
pub fn check_and_normalize(htx: &mut HtxSlice<'_>, accept_unsafe: bool, acc_vio: u32) -> io::Result<bool> {
    check_and_normalize_with(htx, accept_unsafe, acc_vio, Known::default())
}

/// What the parser already knows of the head it hands to [`check_and_normalize_with`]
/// (T436), so that it is not read from the HTX again.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Known {
    /// Where the one `Host` header is (`Some(None)`: there is none), when there is at most one.
    pub one_host: Option<Option<usize>>,
    /// The request target, when the parser read it.
    pub target: Option<Target>,
}

/// What [`check_and_normalize_with`] asks of a request target.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Target {
    /// It holds a `#`.
    pub fragment: bool,
    /// It is in origin form (or `*`, or empty), or the authority of an HTTP/2 CONNECT, which was
    /// checked with the fields and is the `host` (T692): no authority to check.
    pub origin: bool,
}

impl Target {
    /// What a target is.
    #[must_use]
    pub fn of(uri: &[u8]) -> Self {
        Target { fragment: memchr::memchr(b'#', uri).is_some(), origin: matches!(uri.first(), None | Some(b'/' | b'*')) }
    }
}

/// [`check_and_normalize`], with what the parser [`Known`]s of the head.
///
/// # Errors
/// As [`check_and_normalize`].
pub fn check_and_normalize_with(htx: &mut HtxSlice<'_>, accept_unsafe: bool, acc_vio: u32, known: Known) -> io::Result<bool> {
    let one_host = known.one_host;
    let mut rewritten = false;

    // 1. Host headers of this message: the first is kept, a repeat of it dropped. Read in
    // place, so a request in origin-form -- nearly all of them -- allocates nothing here
    // (`tests/htx_allocation.rs`).
    let first = if one_host.is_some() {
        htx.num_blocks()
    } else {
        (0..htx.num_blocks()).rev().find(|&i| htx.block_type(i) == Some(HtxBlockType::ReqLine)).map_or(0, |i| i + 1)
    };
    let mut host_at: Option<usize> = one_host.flatten();
    debug_assert!(host_at.is_none_or(|i| host_value(&htx.as_ref(), i).is_some()), "the parser's Host is not at {host_at:?}");
    for i in first..htx.num_blocks() {
        let view = htx.as_ref();
        let Some(value) = host_value(&view, i) else { continue };
        match host_at {
            None => host_at = Some(i),
            Some(h) => {
                if !host_value(&view, h).is_some_and(|kept| kept.eq_ignore_ascii_case(value)) {
                    return Err(invalid("two Host headers that differ"));
                }
                htx.remove_block(i);
                rewritten = true;
            }
        }
    }

    // A `#` anywhere in the target is an invalid request line (`h1_headers_to_hdr_list`,
    // `http_msg_rquri2`); it is checked first so that no form of target escapes it.
    let target = known.target.or_else(|| htx.as_ref().req_line_bytes().map(|r| Target::of(r.uri)));
    debug_assert!(
        known.target.is_none_or(|k| htx.as_ref().req_line_bytes().is_some_and(|r| {
            let t = Target::of(r.uri);
            t == k || (r.method == b"CONNECT" && k == Target { origin: true, ..t })
        })),
        "the parser's target"
    );
    if !(accept_unsafe && acc_vio & crate::vio::VIO_URL_FRAG != 0) && target.is_some_and(|t| t.fragment) {
        return Err(invalid("a fragment in the request target"));
    }
    // The first `Host` of any request (`h1_parse_msg_hdrs`).
    if let Some(i) = host_at {
        if has_forbidden_char(host_value(&htx.as_ref(), i).unwrap_or_default()) {
            return Err(invalid("a forbidden character in Host"));
        }
    }

    // Origin-form (nearly every request) is done here, read as bytes.
    // (A head whose request line is not UTF-8 is refused by the parser before this, and
    // `req_line` is `None` only for such a line.)
    let Some((method, uri)) = target.filter(|t| !t.origin).and_then(|_| htx.req_line()).map(|r| (r.method.to_string(), r.uri.to_string())) else {
        return Ok(rewritten);
    };
    let host: Option<String> = match host_at {
        Some(i) => Some(
            std::str::from_utf8(host_value(&htx.as_ref(), i).unwrap_or_default())
                .map_err(|_| invalid("Host is not UTF-8"))?
                .to_string(),
        ),
        None => None,
    };
    let host_idx: Vec<usize> = host_at.into_iter().collect();
    let connect = method.eq_ignore_ascii_case("CONNECT");

    // 2. The authority against Host.
    let Some(scheme) = parse_scheme(&uri) else {
        if !connect {
            return Err(invalid("a target without a scheme on a method other than CONNECT"));
        }
        let (start, authority, path) = parse_authority(&uri);
        if !(accept_unsafe && acc_vio & crate::vio::VIO_AUTH_UNPARSABLE != 0) && has_forbidden_char(authority.as_bytes()) {
            return Err(invalid("a forbidden character in the CONNECT authority"));
        }
        // RFC9112#3.2.3: the authority-form is `uri-host:port` and only that. The
        // authority above is what a next hop would read of the target, so a userinfo
        // before it (`a@host:port`), or a path, query or fragment after it, would make
        // it differ from the target the rules see: refused (`h1_headers_to_hdr_list`
        // checks the authority against the whole target, `HTTP_VIO_AUTH_CONNECT_INV`).
        if !(accept_unsafe && acc_vio & crate::vio::VIO_AUTH_CONNECT_INV != 0) && (start != 0 || !path.is_empty()) {
            return Err(invalid("a CONNECT target that is not exactly host:port"));
        }
        if let Some(h) = validate_connect(authority, host.as_deref(), accept_unsafe, acc_vio)? {
            for &i in &host_idx {
                htx.replace_block_value(i, h.as_bytes()).map_err(|e| io::Error::new(io::ErrorKind::OutOfMemory, e))?;
            }
            rewritten = true;
        }
        // No `Host`: the authority is the host, a default port removed (dev11, `h1_parse_msg_hdrs`).
        if host.is_none() && !has_forbidden_char(authority.as_bytes()) && !strip_port(authority, host_port(authority)).is_empty() {
            let port = host_port(authority);
            let h = if port.is_some_and(|p| is_default_port(None, p)) { strip_port(authority, port) } else { authority };
            htx.add_header("host", h).map_err(|e| io::Error::new(io::ErrorKind::OutOfMemory, e))?;
            rewritten = true;
        }
        return Ok(rewritten);
    };
    if connect {
        return Err(invalid("CONNECT with an absolute-form target"));
    }
    let rest = &uri[scheme.len()..];
    let (auth_at, authority, path) = parse_authority(rest);
    if !(accept_unsafe && acc_vio & crate::vio::VIO_AUTH_UNPARSABLE != 0) && has_forbidden_char(authority.as_bytes()) {
        return Err(invalid("a forbidden character in the request authority"));
    }
    // RFC 9110 4.2.1/4.2.2: an http(s) URI with an empty host is invalid, whatever its port or
    // userinfo (dev11, `4aa4c3d27`): the target the rules see (no host) would differ from the
    // one some servers read in the URI.
    if !(accept_unsafe && acc_vio & crate::vio::VIO_AUTH_EMPTY_HOST != 0)
        && strip_port(authority, host_port(authority)).is_empty()
        && (scheme.eq_ignore_ascii_case("http://") || scheme.eq_ignore_ascii_case("https://"))
    {
        return Err(invalid("an http(s) target with an empty host"));
    }
    // `mismatch-authority-host` (`HTTP_VIO_AUTH_HOST_DIFF`): a `Host` that differs from the
    // authority and is not equivalent to it. Refused, unless the option and the bit accept it.
    // An empty authority host is the `empty-authority-host` violation (checked above), so it is
    // not flagged here: each violation is caught by its own check.
    if let Some(h) = host.as_deref() {
        if !strip_port(authority, host_port(authority)).is_empty()
            && !authority.eq_ignore_ascii_case(h)
            && !mismatch_is_equivalent(scheme, authority, h)
            && !(accept_unsafe && acc_vio & crate::vio::VIO_AUTH_HOST_DIFF != 0)
        {
            return Err(invalid("Host does not match the request authority"));
        }
    }

    // 3. Scheme-based normalisation.
    let norm_host = strip_default_port(scheme, authority);
    let mut normalize = norm_host.len() != authority.len();
    let path = if path.is_empty() && !method.eq_ignore_ascii_case("OPTIONS") {
        normalize = true;
        "/"
    } else {
        path
    };
    // The port may be on the `Host` alone (T693).
    normalize |= host.as_deref().is_some_and(|h| h.len() != norm_host.len() && strip_default_port(scheme, h).eq_ignore_ascii_case(norm_host));
    // No `Host`: the authority of the target is the host, a default port removed (dev11).
    // `authority` is empty for a non-http(s) scheme such as `ftp:///x`: nothing to add then.
    if host.is_none() && !authority.is_empty() && !has_forbidden_char(authority.as_bytes()) {
        htx.add_header("host", norm_host).map_err(|e| io::Error::new(io::ErrorKind::OutOfMemory, e))?;
        rewritten = true;
    }
    if normalize {
        let prefix = &uri[..scheme.len() + auth_at];
        let new_uri = format!("{prefix}{norm_host}{path}");
        let norm_host = norm_host.to_string();
        htx.set_uri(&new_uri).map_err(|e| io::Error::new(io::ErrorKind::OutOfMemory, e))?;
        for &i in &host_idx {
            htx.replace_block_value(i, norm_host.as_bytes()).map_err(|e| io::Error::new(io::ErrorKind::OutOfMemory, e))?;
        }
        rewritten = true;
    }
    Ok(rewritten)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_port_matches_http_get_host_port() {
        assert_eq!(host_port("hostname"), None);
        assert_eq!(host_port("hostname:"), Some(""));
        assert_eq!(host_port("hostname:80"), Some("80"));
        assert_eq!(host_port(":80"), Some("80"));
        assert_eq!(host_port("80"), None);
        assert_eq!(host_port("[::1]"), None);
        assert_eq!(host_port("[::1]:443"), Some("443"));
        assert_eq!(host_port(""), None);
    }

    #[test]
    fn scheme_and_authority_split_as_haproxy_does() {
        assert_eq!(parse_scheme("http://a/b"), Some("http://"));
        assert_eq!(parse_scheme("hostname:80"), None);
        assert_eq!(parse_authority("toto:poue@hostname:80/c1"), (10, "hostname:80", "/c1"));
        assert_eq!(parse_authority("hostname?a=b"), (0, "hostname", "?a=b"));
        assert_eq!(parse_authority(":"), (0, ":", ""));
        assert_eq!(parse_scheme("127.0.0.1:443"), None, "a target starting with a digit has no scheme");
        assert_eq!(parse_scheme("[::1]:443"), None);
    }

    fn check(method: &str, uri: &str) -> io::Result<bool> {
        let mut buf = [0u8; 1024];
        let mut htx = HtxSlice::new(&mut buf);
        htx.push_req_line(method, uri, "HTTP/1.1").unwrap();
        htx.push_header("host", "h:80").unwrap();
        htx.push_eoh().unwrap();
        check_and_normalize(&mut htx, false, 0)
    }

    /// The H1 request-line parser refuses these two before this runs; `HAProxy`'s
    /// `h1_parse_msg_hdrs` refuses them here too, and so does this, for a caller that
    /// builds the HTX some other way.
    #[test]
    fn a_target_whose_form_does_not_fit_the_method_is_refused() {
        assert!(check("GET", "h:80").is_err(), "authority-form is for CONNECT only");
        assert!(check("CONNECT", "http://h:80/").is_err(), "CONNECT takes no scheme");
        assert!(matches!(check("CONNECT", "h:80"), Ok(true)), "control: Host loses the default port");
        assert!(matches!(check("GET", "/"), Ok(false)), "control: origin-form is left alone");
    }
}
