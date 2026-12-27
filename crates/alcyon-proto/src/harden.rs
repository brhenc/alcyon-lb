// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
//! The `http-hardening` rows on the decoded fields of an HTTP/2 or HTTP/3 message (T691):
//! what `h2_make_htx_request`, `h2_make_htx_response`, `h3_headers_to_htx` and
//! `http_trailers_to_htx` ask `http_harden` of. HTTP/1 heads have theirs in
//! `h1` and `response_head`.
//!
//! Run on the fields before the head is written from them, and only when the profile has an
//! option on: a deleted field leaves the list, so that nothing after sees it.

use crate::h2::{name_ok, value_ok};
use crate::hpack::DecodedFields;
use crate::http_hardening::{
    HTTP_HRD_DEL_ALL_TLR, HTTP_HRD_DEL_UNREG_HDR, HTTP_HRD_DEL_UNREG_TLR, HTTP_HRD_DEL_USCORE_HDR_NAM,
    HTTP_HRD_DEL_USCORE_TLR_NAM, HTTP_HRD_REJ_ADV_METH, HTTP_HRD_REJ_CL_DUP, HTTP_HRD_REJ_CL_LEAD_ZERO, HTTP_HRD_REJ_CTL_IN_HDR,
    HTTP_HRD_REJ_DUP_HOST_HDR, HTTP_HRD_REJ_FORB_PAYLOAD, HTTP_HRD_REJ_LCASE_METHOD, HTTP_HRD_REJ_OOR_STATUS,
    HTTP_HRD_REJ_UNEXP_REQ_PLD, HTTP_HRD_REJ_UNEXP_REQ_UPG, HTTP_HRD_REJ_USCORE_HDR_NAM, HTTP_HRD_REJ_USCORE_TLR_NAM,
};

/// Why a message is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Refusal {
    /// A malformed message: PROTOCOL_ERROR on HTTP/2, H3_MESSAGE_ERROR on HTTP/3.
    Malformed,
    /// A method, or a payload the method has no use for: H3_REQUEST_REJECTED on HTTP/3.
    Rejected,
}

/// A control character other than TAB, or DEL (`ist_find_ctl_del`).
pub(crate) fn has_ctl(v: &[u8]) -> bool {
    v.iter().fold(false, |bad, &b| bad | ((b < b' ') & (b != b'\t')) | (b == 0x7f))
}

/// `x-...`, what HAProxy calls unregistered.
fn unregistered(name: &[u8]) -> bool {
    matches!(name, [b'x' | b'X', b'-', ..])
}

/// The two `content-length` rows on one field; `seen`: there was a value before.
fn check_length(value: &[u8], mask: u32, seen: &mut bool) -> Result<(), Refusal> {
    for word in value.split(|&b| b == b',').map(<[u8]>::trim_ascii) {
        if (word.len() > 1 && word[0] == b'0' && mask & HTTP_HRD_REJ_CL_LEAD_ZERO != 0) || (*seen && mask & HTTP_HRD_REJ_CL_DUP != 0) {
            return Err(Refusal::Malformed);
        }
        *seen = true;
    }
    Ok(())
}

/// The rows on the fields of a request or a response head, which are the same: checks each,
/// then takes out those `mask` deletes. A deleted field must be valid all the same: nothing
/// checks it later.
fn harden_fields(fields: &mut DecodedFields, mask: u32) -> Result<(), Refusal> {
    let (mut hosts, mut length) = (0u32, false);
    let mut delete = false;
    let deleted = |n: &[u8]| {
        (mask & HTTP_HRD_DEL_USCORE_HDR_NAM != 0 && n.contains(&b'_')) || (mask & HTTP_HRD_DEL_UNREG_HDR != 0 && unregistered(n))
    };
    for (n, v) in fields.iter() {
        if (mask & HTTP_HRD_REJ_USCORE_HDR_NAM != 0 && n.contains(&b'_'))
            // `:path` has a check of its own, stricter.
            || (mask & HTTP_HRD_REJ_CTL_IN_HDR != 0 && n != b":path" && has_ctl(v))
        {
            return Err(Refusal::Malformed);
        }
        match n {
            b"host" => {
                hosts += 1;
                if hosts > 1 && mask & HTTP_HRD_REJ_DUP_HOST_HDR != 0 {
                    return Err(Refusal::Malformed);
                }
            }
            b"content-length" => check_length(v, mask, &mut length)?,
            _ if !n.starts_with(b":") && deleted(n) => {
                if !name_ok(n) || !value_ok(v) {
                    return Err(Refusal::Malformed);
                }
                delete = true;
            }
            _ => {}
        }
    }
    if delete {
        fields.retain(|n| n.starts_with(b":") || !deleted(n));
    }
    Ok(())
}

/// The rows on a request head. `body`: more than the head is to come. `Ok(true)` is a request
/// answered 400 by HTTP/2 (a lower case letter in the method).
pub(crate) fn harden_request(fields: &mut DecodedFields, mask: u32, body: bool) -> Result<bool, Refusal> {
    let protocol = fields.get(b":protocol");
    // An extended CONNECT is a GET without a payload.
    let method = if protocol.is_some() { b"GET" } else { fields.get(b":method").unwrap_or(b"") };
    if mask & HTTP_HRD_REJ_ADV_METH != 0
        && !matches!(method, b"GET" | b"HEAD" | b"POST" | b"PUT" | b"OPTIONS" | b"DELETE" | b"PATCH" | b"QUERY")
    {
        return Err(Refusal::Rejected);
    }
    if mask & HTTP_HRD_REJ_UNEXP_REQ_PLD != 0
        && body
        && protocol.is_none()
        && matches!(method, b"GET" | b"HEAD" | b"DELETE" | b"OPTIONS" | b"CONNECT" | b"TRACE")
    {
        return Err(Refusal::Rejected);
    }
    if mask & HTTP_HRD_REJ_UNEXP_REQ_UPG != 0
        && protocol.is_some_and(|p| !p.eq_ignore_ascii_case(b"websocket") && !p.eq_ignore_ascii_case(b"webtransport"))
    {
        return Err(Refusal::Malformed);
    }
    let bad = mask & HTTP_HRD_REJ_LCASE_METHOD != 0 && method.iter().any(u8::is_ascii_lowercase);
    harden_fields(fields, mask)?;
    Ok(bad)
}

/// The rows on a response head.
pub(crate) fn harden_response(fields: &mut DecodedFields, mask: u32) -> Result<(), Refusal> {
    let status = fields.get(b":status").and_then(|s| std::str::from_utf8(s).ok()).and_then(|s| s.parse::<u16>().ok());
    // No status is refused by the checks of any response.
    let status = status.unwrap_or(200);
    if mask & HTTP_HRD_REJ_OOR_STATUS != 0 && !(100..=599).contains(&status) {
        return Err(Refusal::Malformed);
    }
    if mask & HTTP_HRD_REJ_FORB_PAYLOAD != 0
        && (status < 200 || status == 204)
        && fields.get(b"content-length").is_some_and(|v| v.iter().any(|b| (b'1'..=b'9').contains(b)))
    {
        return Err(Refusal::Malformed);
    }
    harden_fields(fields, mask)
}

/// The rows on trailers, which `check_trailer_fields` took.
pub(crate) fn harden_trailers(fields: &mut DecodedFields, mask: u32) -> Result<(), Refusal> {
    let refused = |(n, v): (&[u8], &[u8])| {
        (mask & HTTP_HRD_REJ_USCORE_TLR_NAM != 0 && n.contains(&b'_')) || (mask & HTTP_HRD_REJ_CTL_IN_HDR != 0 && has_ctl(v))
    };
    if fields.iter().any(refused) {
        return Err(Refusal::Malformed);
    }
    fields.retain(|n| {
        mask & HTTP_HRD_DEL_ALL_TLR == 0
            && !(mask & HTTP_HRD_DEL_USCORE_TLR_NAM != 0 && n.contains(&b'_'))
            && !(mask & HTTP_HRD_DEL_UNREG_TLR != 0 && unregistered(n))
    });
    Ok(())
}
