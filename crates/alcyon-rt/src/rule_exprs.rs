// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from HAProxy src/sample.c (sample_parse_expr) and src/stick_table.c
// (parse_set_gpt). Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors.
// See LICENSE.

//! Load-time check of the sample expressions in rule actions against the fetch and
//! converter registry.
//!
//! `alcyon-config` parses an action's expression as text, because the registry lives in
//! `alcyon-sample` and the configuration crate cannot see it; the runtime evaluates it per
//! request, where an unknown name yields nothing. Without this check a typo in
//! `http-request set-var(txn.x) hdr(x-foo),lowr` loads and the action silently does
//! nothing on every request. `HAProxy` refuses it at load ("unknown fetch method '%s'",
//! "unknown converter '%s'", `sample_parse_expr`), and so does this, from
//! [`crate::engine::Engine::build_shared_state`] and from the binary before `-c` reports
//! a configuration valid.
//!
//! Action expressions, `stick on/match/store` and the `%[...]` of rule arguments are checked
//! here; ACLs and the log-format family in [`crate::proxy_state::check_sample_refs`] (T343).

use alcyon_config::{
    Config, AclCondition, AclRule, AclTerm, HttpAfterResAction, HttpAfterResRule, HttpReqAction, HttpReqRule, HttpResAction,
    HttpResRule, Located, RetriesValue, BwlimValue, TcpReqConnAction, TcpReqConnRule, TcpReqContentAction,
    TcpReqContentRule, TcpReqSessionAction, TcpReqSessionRule, TcpResAction, TcpResContentRule,
};
use std::cell::Cell;
use std::num::NonZeroU32;
use crate::proxy_state::{check_expr, Where};
use alcyon_config::ast::global::WarnStyle;
use alcyon_config::SectionKind;
use alcyon_sample::{Expr, Registry};

/// `is_idchar` (`include/haproxy/tools.h`): the characters of a fetch or converter name.
fn is_idchar(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '+' | ':')
}

/// Splits `s` at every `sep` outside parentheses and quotes.
fn split_top_level(s: &str, sep: impl Fn(char) -> bool) -> Vec<&str> {
    let mut out = Vec::new();
    let (mut depth, mut quote, mut start) = (0usize, None, 0);
    for (i, c) in s.char_indices() {
        match (quote, c) {
            (Some(q), c) if c == q => quote = None,
            (None, '"' | '\'') => quote = Some(c),
            (None, '(') => depth += 1,
            (None, ')') => depth = depth.saturating_sub(1),
            (None, c) if depth == 0 && sep(c) => {
                out.push(&s[start..i]);
                start = i + c.len_utf8();
            }
            _ => {}
        }
    }
    out.push(&s[start..]);
    out
}

fn leading_name(s: &str) -> &str {
    let s = s.trim_start();
    let end = s.find(|c: char| !is_idchar(c)).unwrap_or(s.len());
    &s[..end]
}

/// Rule 5: the client connection view (`FrontConnState`) reaches only `http-request` and
/// `http-response` rules, so `fc_glitches` and `fc_settings_streams_limit` are refused under
/// any other `directive` (`tcp-request`, `use_backend`, a log format, `http-after-response`),
/// where they would answer nothing. `fc_glitches` is answered on every protocol (HTTP/1, HTTP/2
/// and HTTP/3), so the HTTP/1 part of the old refusal is gone.
pub fn check_fc_glitches(_config: &Config, _section: SectionKind, _proxy: Option<&str>, directive: &str, fetch: &str) -> Result<(), String> {
    if !matches!(fetch, "fc_glitches" | "fc_settings_streams_limit") {
        return Ok(());
    }
    if !matches!(directive, "http-request" | "http-response") {
        return Err(format!("'{fetch}' : not implemented in Alcyon (Alcyon reads the client connection only in 'http-request' and 'http-response' rules)"));
    }
    Ok(())
}

/// The fetches that read the key log ([`alcyon_sample::needs_keylog`]) without
/// `tune.ssl.keylog on`: refused, where they would answer nothing.
pub fn check_keylog(config: &Config, fetch: &str) -> Result<(), String> {
    match alcyon_sample::needs_keylog(fetch) {
        Some(why) if !config.global.as_ref().is_some_and(|g| g.tune_ssl_keylog) => {
            Err(format!("'{fetch}' : needs 'tune.ssl.keylog on' in the global section in Alcyon ({why})"))
        }
        _ => Ok(()),
    }
}

/// The `fc_*` TCP_INFO fetches on a QUIC frontend. `HAProxy` answers `fc_rtt`,
/// `fc_rttvar`, `fc_lost` and `fc_reordering` from the QUIC connection's own statistics
/// there (`quic_get_info`, `src/proto_quic.c`: `srtt`, `rtt_var`, `nb_lost_pkt`,
/// `nb_reordered_pkt`), which Alcyon does not read. On a frontend or `listen` section
/// with a QUIC bind those four fetches are refused at load, rather than answered from a
/// socket that is not the client's (or left empty where `HAProxy` would give a value).
/// The `fc_*` counters `HAProxy` never answers on QUIC (`quic_get_info` has no value for
/// them) stay accepted: they give no sample there, as here, where the client socket has
/// no TCP fd. `bc_*` are answered from the server connection's TCP socket in both, and
/// stay accepted.
pub fn check_tcp_info_quic(config: &Config, section: SectionKind, proxy: Option<&str>, fetch: &str) -> Result<(), String> {
    if !matches!(fetch, "fc_rtt" | "fc_rttvar" | "fc_lost" | "fc_reordering") {
        return Ok(());
    }
    let quic = match (section, proxy) {
        (SectionKind::Frontend, Some(name)) => config
            .frontends
            .iter()
            .find(|f| f.name == name)
            .is_some_and(|f| f.binds.iter().any(|b| b.quic)),
        (SectionKind::Listen, Some(name)) => config
            .listens
            .iter()
            .find(|l| l.name == name)
            .is_some_and(|l| l.binds.iter().any(|b| b.quic)),
        _ => false,
    };
    if quic {
        Err(format!(
            "'{fetch}' : not implemented in Alcyon (Alcyon reads no QUIC RTT; on a QUIC bind HAProxy answers it from the QUIC connection's own statistics, and Alcyon would answer from a socket that is not the client's)"
        ))
    } else {
        Ok(())
    }
}

/// Checks the fetch and every converter `expr` names, as `sample_parse_expr` resolves
/// them: the fetch is the leading run of name characters, exactly as written (`hdr_beg`
/// and `path_beg` are ACL keywords, not fetches, and names are case-sensitive), and
/// converters follow it after commas (empty ones, as in `src,,lower`, are skipped).
///
/// # Errors
/// `HAProxy`'s message: "missing fetch method", "unknown fetch method '<name>'" or
/// "unknown converter '<name>'".
pub fn check_sample_expr(expr: &str, registry: &Registry) -> Result<(), String> {
    // The expression is the first word; the action parsers hand over at most that and
    // what Alcyon does not yet refuse after it.
    let word = split_top_level(expr.trim(), char::is_whitespace).into_iter().next().unwrap_or("");
    let mut terms = split_top_level(word, |c| c == ',').into_iter();
    let fetch = leading_name(terms.next().unwrap_or(""));
    if fetch.is_empty() {
        return Err("missing fetch method".to_string());
    }
    if let Some(msg) = alcyon_sample::not_implemented_message(fetch) {
        return Err(msg);
    }
    if !registry.has_fetch(fetch) {
        return Err(format!("unknown fetch method '{fetch}'"));
    }
    for term in terms.filter(|t| !t.trim().is_empty()) {
        let conv = leading_name(term);
        if let Some(msg) = alcyon_sample::not_implemented_message(conv) {
            return Err(msg);
        }
        if !registry.has_converter(conv) {
            return Err(format!("unknown converter '{conv}'"));
        }
    }
    // T343: every argument against the type `HAProxy` declares for it, each converter's input
    // type, and the `val_args` checks (`sample_parse_expr`): a typed argument that does not
    // parse would give no sample on every request.
    alcyon_sample::check_typed_expr(word, false).map_err(|e| format!("{e}."))?;
    // An expression that does not parse would answer nothing on every request (T341:
    // `hmac(sha256,var(txn.k))`, an unclosed argument, text after one).
    let parsed = alcyon_sample::Expr::parse_syntax(word)?;
    if let Some(msg) = registry.check_converters(&parsed.converters) {
        return Err(msg);
    }
    Ok(())
}

/// What a fetch that reads only the HTTP response needs of it, in `HAProxy`'s words:
/// "HTTP response" for its persistent facts (`SMP_USE_HRSHP`: the status, the version),
/// "HTTP response headers" for what is gone once they are forwarded (`SMP_USE_HRSHV`).
/// `None` for any other fetch, `hdr` and `cookie` among them: they read the request in a
/// request rule.
#[must_use]
pub fn response_part(fetch: &str) -> Option<&'static str> {
    match fetch {
        "status" | "txn.status" | "res.ver" | "resp_ver" | "server_status" | "res.comp" | "res.comp_algo"
        | "res.cache_hit" | "res.cache_name" | "capture.res.hdr" => Some("HTTP response"),
        "res.hdr" | "res.hdr_cnt" | "res.hdr_ip" | "res.hdr_val" | "res.hdr_names" | "res.hdrs" | "res.hdrs_bin"
        | "res.fhdr" | "res.fhdr_cnt" | "res.cook" | "res.cook_cnt" | "res.cook_val" | "res.cook_names"
        | "res.body" | "res.body_len" | "res.body_size" | "res.timer.hdr" | "shdr" | "shdr_cnt" | "shdr_ip"
        | "shdr_val" | "scook" | "scook_cnt" | "scook_val" => Some("HTTP response headers"),
        // `SMP_USE_L6RES` (`src/payload.c`): the raw response, which a request rule or a
        // `tcp-request` has not got.
        "res.len" | "res.payload" | "res.payload_lv" | "res.ssl_hello_type" | "rep_ssl_hello_type" => Some("response buffer"),
        // `SMP_USE_RSFIN`: the response's final statistics, stamped when its stream is
        // logged -- a request rule or a `tcp-request` has not got them either.
        "res.timer.data" | "bytes_out" | "res.bytes_in" | "res.bytes_out" => Some("response buffer statistics"),
        _ => None,
    }
}

/// The part of the stream a rule's expression needs but cannot have at its checkpoint `kw`
/// (`http-request`, `http-response`, `http-after-response`, `tcp-request content`/`session`/
/// `connection`, `tcp-response content`), or `None`. `action` matters only for `set-src`/`set-dst`;
/// `has_backend` is the section's backend capability. The one matrix for both the rules' bare
/// expressions (`Section::check`) and the `%[...]` of a `set-var-fmt` format (`check_sample_refs`
/// in `proxy_state.rs`): `HAProxy` compiles both against the same checkpoint flags.
#[must_use]
pub fn checkpoint_part(kw: &str, action: &str, fetch: &str, has_backend: bool) -> Option<&'static str> {
    match kw {
        "http-request" | "tcp-request content" => {
            // `http-request capture` is frontend-only (`SMP_VAL_FE_HRQ_HDR`), even in `defaults`.
            let has_be = has_backend && !(kw == "http-request" && action == "capture");
            response_part(fetch)
                .or_else(|| server_part(fetch))
                .or_else(|| if has_be { None } else { backend_part(fetch) })
        }
        // The `content` checkpoint runs once the request's first bytes are in,
        // which is the head in `mode http`: `req.timer.tq` and the `txn.timer.*`
        // fetches are admitted there (measured on the oracle). `session` and
        // `connection` have none of it yet. `set-src`/`set-dst` are the only
        // session/connection actions that parse their expression with the request
        // available (see `tcp_parse_set_src_dst` in `HAProxy`'s `tcp_act.c`), so
        // every other action (`track-sc`, `sc-*`, `set-var`) refuses request
        // fetches there.
        "tcp-request session" | "tcp-request connection" => {
            let request = if action == "set-src" || action == "set-dst" {
                None
            } else {
                request_part(fetch, true)
            };
            // The connection checkpoint runs before the session exists and
            // before any request: client-side connection fetches are refused
            // there (measured on the oracle). `session` accepts them.
            let client_side = if kw == "tcp-request connection" {
                client_side_connection_part(fetch)
            } else {
                None
            };
            response_part(fetch)
                .or_else(|| server_part(fetch))
                .or_else(|| tcp_request_part(fetch))
                .or_else(|| backend_part(fetch))
                .or(request)
                .or(client_side)
        }
        _ => request_part(fetch, true), // a response's: `http-response`, `http-after-response`, `tcp-response content`
    }
}

/// What a `tcp-request session`/`connection` rule's expression cannot read beyond the
/// response and the server (`response_part`, `server_part`): the request's timer
/// (`SMP_USE_HRQHV`, the head is not in yet) and the transaction's statistics
/// (`SMP_USE_TXFIN`). The `tcp-request content` checkpoint runs once the first bytes are
/// in -- the head in `mode http` -- and admits them both, as does an `http-request` rule.
#[must_use]
pub fn tcp_request_part(fetch: &str) -> Option<&'static str> {
    match fetch {
        "req.timer.tq" => Some("HTTP request headers"),
        "txn.timer.total" | "txn.timer.user" => Some("transaction statistics"),
        _ => None,
    }
}

/// T326, T341: what a request-side rule cannot read of the server, which is not chosen yet,
/// in `HAProxy`'s words (`fetch_src_names`, `src/sample.c`): the server itself
/// (`SMP_USE_SERVR`), its address (`SMP_USE_L4SRV`) and its connection (`SMP_USE_L5SRV`), from
/// the keyword lists of `backend.c`, `connection.c`, `sample.c`, `stream.c`, `tcp_sample.c`,
/// `ssl_sample.c` and `stconn.c`. A response rule and a log line may read them.
#[must_use]
pub fn server_part(fetch: &str) -> Option<&'static str> {
    match fetch {
        "srv_id" | "srv_name" => Some("server"),
        "bc_err" | "bc_err_name" | "bc_err_str" | "bc_glitches" | "bc_http_major" | "bc_be_queue" | "bc_srv_queue"
        | "bc.timer.connect" | "req.timer.queue" | "txn.conn_retries" | "txn.redispatched" | "bc_dst" | "bc_dst_port"
        | "bc_reused" | "bc_src" | "bc_src_port" => Some("server address"),
        // Not the `ssl_bc_*_secret` keylog fetches: `HAProxy` files those under `SMP_USE_L5CLI`.
        "bc_nb_streams" | "bc_settings_streams_limit" | "bs.aborted" | "bs.debug_str" | "bs.id" | "bs.rst_code"
        | "ssl_bc" | "ssl_bc_alg_keysize" | "ssl_bc_alpn" | "ssl_bc_cipher" | "ssl_bc_client_random" | "ssl_bc_curve"
        | "ssl_bc_err" | "ssl_bc_err_str" | "ssl_bc_is_resumed" | "ssl_bc_npn" | "ssl_bc_protocol"
        | "ssl_bc_server_random" | "ssl_bc_session_id" | "ssl_bc_session_key" | "ssl_bc_sni" | "ssl_bc_unique_id"
        | "ssl_bc_use_keysize" | "ssl_s_der" | "ssl_s_sha1" | "ssl_s_serial" | "ssl_s_version"
        | "ssl_s_notbefore" | "ssl_s_notafter" | "ssl_s_key_alg" | "ssl_s_sig_alg" | "ssl_s_s_dn"
        | "ssl_s_i_dn" => Some("server-side connection"),
        _ => None,
    }
}

/// What a request rule in a section without backend capability (a frontend) cannot read: the
/// backend itself (`SMP_USE_BKEND`), in `HAProxy`'s words: "backend". A backend and a listen are
/// backends, so their request rules may read these; a frontend's may not ("fetch method ...
/// extracts information from 'backend', none of which is available here"). A response rule may
/// read them even in a frontend, because the response comes from a backend. [`Section::check`]
/// only asks this of a section without backend capability.
#[must_use]
pub fn backend_part(fetch: &str) -> Option<&'static str> {
    match fetch {
        // `SMP_USE_BKEND` in `src/backend.c`: the backend itself and its timeouts and retry
        // limit.
        "be_id" | "be_name" | "be_connect_timeout" | "be_max_retries" | "be_queue_timeout"
        | "be_server_timeout" | "be_tarpit_timeout" | "be_tunnel_timeout" => Some("backend"),
        // `SMP_USE_BKEND` in `src/stream.c`: the current backend's timeouts and retry limit.
        // `cur_tarpit_timeout` is `SMP_USE_FTEND | SMP_USE_BKEND` and so loads in a frontend,
        // as does `cur_client_timeout` (`SMP_USE_FTEND`): neither is here.
        "cur_connect_timeout" | "cur_max_retries" | "cur_queue_timeout" | "cur_server_timeout"
        | "cur_tunnel_timeout" => Some("backend"),
        _ => None,
    }
}

/// What a `set-proxy-v2-tlv-fmt(<id>) <fmt>` format cannot read, in `HAProxy`'s words: it is
/// rendered when the server connection opens, before any response, and `HAProxy` compiles it
/// against that location (`parse_logformat_string(..., SMP_VAL_BE_SRV_CON, ...)` in
/// `src/server.c`), which refuses a fetch whose sources are not in the location's
/// capabilities (`fetch_cap`, `src/sample.c`): the response's sources (`SMP_USE_HRSHV` =
/// "HTTP response headers", `SMP_USE_HRSHP` = "HTTP response", `SMP_USE_L6RES` = "response
/// buffer", `SMP_USE_HRSBO` = "HTTP response body") and the server's own address and
/// connection (`SMP_USE_L4SRV`, `SMP_USE_L5SRV`) are not in. The request's sources, the
/// server itself (`SMP_USE_SERVR` = "server") and the final statistics (`SMP_USE_RSFIN`,
/// `SMP_USE_RQFIN`, ...) are. Measured on 3.5-dev11: `%[status]` refuses "HTTP response",
/// `%[res.hdr(y)]` "HTTP response headers", `%[res.len]` "response buffer",
/// `%[bc.timer.connect]` "server address", `%[ssl_bc_sni]` "server-side connection", while
/// `%[req.hdr(host)]`, `%[srv_name]` and `%[res.timer.data]` load.
#[must_use]
pub fn srv_connect_part(fetch: &str) -> Option<&'static str> {
    // `SMP_USE_L4SRV` and `SMP_USE_L5SRV` are `server_part`'s "server address" and
    // "server-side connection"; its "server" (`SMP_USE_SERVR`) is in.
    server_part(fetch)
        .filter(|part| *part != "server")
        // The response's sources, minus `SMP_USE_RSFIN` (`res.timer.data`), which is in.
        .or_else(|| response_part(fetch).filter(|part| *part != "response buffer statistics"))
}

const REQUEST_HEADER_FETCHES: &[&str] = &[
    "base",
    "base32",
    "base32+src",
    "baseq",
    "cook",
    "cook_cnt",
    "cook_val",
    "hdr_cnt",
    "hdr_ip",
    "hdr_val",
    "http_auth_type",
    "http_auth_user",
    "http_auth_pass",
    "http_auth_bearer",
    "http_auth",
    "http_auth_group",
    "path",
    "pathq",
    "query",
    "req.body",
    "req.body_len",
    "req.body_size",
    "req.body_param",
    "req.hdrs",
    "req.hdrs_bin",
    "req.cook",
    "req.cook_cnt",
    "req.cook_val",
    "req.cook_names",
    "req.fhdr",
    "req.fhdr_cnt",
    "req.hdr",
    "req.hdr_cnt",
    "req.hdr_ip",
    "req.hdr_names",
    "req.hdr_val",
    "url",
    "url32",
    "url32+src",
    "url_ip",
    "url_port",
    "url_param",
    "urlp",
    "urlp_val",
    "req.timer.idle",
    "req.timer.tq",
    "req.timer.hdr",
    "fcgi.docroot",
    "fcgi.index",
];


const REQUEST_BUFFER_FETCHES: &[&str] = &[
    "req.len",
    "req_len",
    "req.payload",
    "req.payload_lv",
    "req.ssl_hello_type",
    "req_ssl_hello_type",
    "req.ssl_sni",
    "req_ssl_sni",
    "req.ssl_ver",
    "req_ssl_ver",
    "req.rdp_cookie",
    "rdp_cookie",
    "req.rdp_cookie_cnt",
    "rdp_cookie_cnt",
    "req.ssl_alpn",
    "req.ssl_ec_ext",
    "req.ssl_st_ext",
];

/// What a fetch that reads only the request needs of it, which a response rule no longer
/// has (`SMP_USE_HRQHV` without `SMP_USE_HRSHV`, `src/http_fetch.c`): "HTTP request
/// headers" -- and, with `raw`, for a `tcp-response` rule, the raw request (`SMP_USE_L6REQ`,
/// `src/payload.c`) too. `hdr`, `cookie` and `internal.htx*` read either side and are not
/// here; the request line's persistent facts (`method`, `req.ver`) are still there.
#[must_use]
pub fn request_part(fetch: &str, raw: bool) -> Option<&'static str> {
    if REQUEST_HEADER_FETCHES.contains(&fetch) {
        Some("HTTP request headers")
    } else if raw && REQUEST_BUFFER_FETCHES.contains(&fetch) {
        Some("request buffer")
    } else {
        None
    }
}

/// The fetch `expr` starts with.
#[must_use]
pub fn leading_fetch(expr: &str) -> &str {
    let word = split_top_level(expr.trim(), char::is_whitespace).into_iter().next().unwrap_or("");
    leading_name(split_top_level(word, |c| c == ',').into_iter().next().unwrap_or(""))
}

/// `sc-set-gpt0`'s value: a plain integer as `strtol(.., 10)` reads all of it, else an
/// expression (`parse_set_gpt`, `src/stick_table.c`). `0x10` is an expression there.
fn check_int_or_expr(value: &str, registry: &Registry) -> Result<(), String> {
    let v = value.trim();
    let digits = v.strip_prefix(['-', '+']).unwrap_or(v);
    if !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()) {
        return Ok(());
    }
    check_sample_expr(v, registry)
}

/// A base-0 integer (decimal, `0x` hex, `0b` binary, or leading-`0` octal) that consumes the
/// whole trimmed string. `HAProxy` reads the `set-fc-tos`/`set-bc-tos`/`set-fc-mark`/`set-bc-mark`
/// value with `strtol(arg, base 0)` (`tcp_parse_set_tos`/`tcp_parse_set_mark`), so `0xffffffff`
/// and `0x100000000` load even though they are not decimal (row 23 of the oracle).
pub(crate) fn parse_int_const(s: &str) -> Option<i64> {
    let s = s.trim();
    let (neg, digits) = match s.as_bytes().first() {
        Some(b'-') => (true, &s[1..]),
        Some(b'+') => (false, &s[1..]),
        _ => (false, s),
    };
    if digits.is_empty() {
        return None;
    }
    let n = if let Some(hex) = digits.strip_prefix("0x").or_else(|| digits.strip_prefix("0X")) {
        i64::from_str_radix(hex, 16).ok()?
    } else if let Some(bin) = digits.strip_prefix("0b").or_else(|| digits.strip_prefix("0B")) {
        i64::from_str_radix(bin, 2).ok()?
    } else if digits.len() > 1 && digits.starts_with('0') {
        i64::from_str_radix(&digits[1..], 8).ok()?
    } else {
        digits.parse::<i64>().ok()?
    };
    Some(if neg { -n } else { n })
}

/// The actions whose value is an integer or expression read with `strtol(base 0)`; `HAProxy`
/// reports the action name, not the expression, as the "fetch method" in their scope errors.
fn is_tos_mark_action(action: &str) -> bool {
    matches!(action, "set-fc-tos" | "set-bc-tos" | "set-fc-mark" | "set-bc-mark" | "set-tos" | "set-mark")
}

/// The expressions one rule carries, with the action keyword `HAProxy` names in its error.
type Exprs<'a> = Vec<(String, &'a str, bool)>;

/// One rule's expressions together with the 1-based configuration line the rule was written on.
type LocatedExprs<'a> = (Exprs<'a>, NonZeroU32);

/// How a refusal is printed: a rule's (`config : parsing [<file>:<line>] : <text>`) or a
/// log-format/unique-id's (`Parsing [<file>:<line>]: <text>`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuleErrorKind {
    /// A rule's refusal: the caller prints `config : parsing [<file>:<line>] : <text>`.
    Rule,
    /// A `log-format`/`unique-id-format` refusal: the caller prints `Parsing [<file>:<line>]: <text>`.
    Format,
}

/// A refusal of a rule, with the line it is about. `HAProxy` prefixes its alert with
/// `parsing [<file>:<line>] : `; the file is resolved by the caller, which knows the
/// configuration's line-to-file map.
#[derive(Debug, Clone)]
pub struct RuleError {
    /// The 1-based line of the joined configuration, or `None` for checks that have no rule line.
    pub line: Option<NonZeroU32>,
    /// The sentence that follows the `parsing [<file>:<line>] : ` prefix.
    pub text: String,
    /// Which of the two alert styles prints this refusal.
    pub kind: RuleErrorKind,
}

fn track(n: u8, expr: &str) -> (String, &str, bool) {
    (format!("track-sc{n}"), expr, false)
}

fn http_req(a: &HttpReqAction) -> Exprs<'_> {
    match a {
        HttpReqAction::TrackSc { slot, expr, .. } => vec![track(*slot, expr)],
        HttpReqAction::SetSrc { expr } => vec![("set-src".into(), expr, false)],
        HttpReqAction::SetDst { expr } => vec![("set-dst".into(), expr, false)],
        HttpReqAction::SetDstPort { expr } => vec![("set-dst-port".into(), expr, false)],
        HttpReqAction::SetPriorityClass { expr } => vec![("set-priority-class".into(), expr, false)],
        HttpReqAction::SetPriorityOffset { expr } => vec![("set-priority-offset".into(), expr, false)],
        HttpReqAction::SetBandwidthLimit { limit, period, .. } => bwlim_exprs(limit.as_ref(), period.as_ref()),
        HttpReqAction::SetRetries { value: RetriesValue::Expr(expr) } => {
            vec![("set-retries".into(), expr, false)]
        }
        HttpReqAction::SetVar { var_name, expr } => vec![(format!("set-var({var_name})"), expr, false)],
        HttpReqAction::DoResolve(d) => vec![("do-resolve".into(), &d.expr, false)],
        HttpReqAction::Capture { expr, .. } => vec![("capture".into(), expr, false)],
        HttpReqAction::Pause { expr: Some(expr), .. } => vec![("pause".into(), expr, false)],
        HttpReqAction::HeadersBin { op, expr, .. } => vec![(op.keyword().into(), expr, false)],
        HttpReqAction::ScSetGpt0 { sc, expr } => vec![(format!("sc-set-gpt0({sc})"), expr, true)],
        HttpReqAction::ScAddGpc { idx, sc, expr } => vec![(format!("sc-add-gpc({idx},{sc})"), expr, true)],
        HttpReqAction::ScSetGpt { idx, sc, expr } => vec![(format!("sc-set-gpt({idx},{sc})"), expr, true)],
        HttpReqAction::SetFcTos { expr } => vec![("set-fc-tos".into(), expr, true)],
        HttpReqAction::SetBcTos { expr } => vec![("set-bc-tos".into(), expr, true)],
        HttpReqAction::SetFcMark { expr } => vec![("set-fc-mark".into(), expr, true)],
        HttpReqAction::SetBcMark { expr } => vec![("set-bc-mark".into(), expr, true)],
        HttpReqAction::SetTos { expr } => vec![("set-tos".into(), expr, true)],
        HttpReqAction::SetMark { expr } => vec![("set-mark".into(), expr, true)],
        _ => Vec::new(),
    }
}

/// `http-response` and `http-after-response` encode `set-var` as a header action named
/// `"\0set-var:<var>"` (`set-var-fmt`, a log format, is `"\0set-var-fmt:<var>"`).
fn res_set_var<'a>(name: &str, fmt: &'a str) -> Exprs<'a> {
    if let Some((op, _)) = alcyon_config::HeadersBinOp::decode_name(name) {
        // `add-headers-bin`, `set-headers-bin` and `del-headers-bin` (T382) carry their list's
        // sample the same way.
        return vec![(op.keyword().into(), fmt, false)];
    }
    name.strip_prefix("\0set-var:")
        .map(|v| vec![(format!("set-var({v})"), fmt, false)])
        .unwrap_or_default()
}

fn http_res(a: &HttpResAction) -> Exprs<'_> {
    match a {
        HttpResAction::SetHeader { name, fmt } => res_set_var(name, fmt),
        HttpResAction::TrackSc { slot, expr, .. } => vec![track(*slot, expr)],
        HttpResAction::Capture { expr, .. } => vec![("capture".into(), expr, false)],
        HttpResAction::SetBandwidthLimit { limit, period, .. } => bwlim_exprs(limit.as_ref(), period.as_ref()),
        HttpResAction::Pause { expr: Some(expr), .. } => vec![("pause".into(), expr, false)],
        HttpResAction::ScSetGpt0 { sc, expr } => vec![(format!("sc-set-gpt0({sc})"), expr, true)],
        HttpResAction::ScAddGpc { idx, sc, expr } => vec![(format!("sc-add-gpc({idx},{sc})"), expr, true)],
        HttpResAction::ScSetGpt { idx, sc, expr } => vec![(format!("sc-set-gpt({idx},{sc})"), expr, true)],
        HttpResAction::SetFcTos { expr } => vec![("set-fc-tos".into(), expr, true)],
        HttpResAction::SetFcMark { expr } => vec![("set-fc-mark".into(), expr, true)],
        _ => Vec::new(),
    }
}

/// The expressions of a `set-bandwidth-limit`.
fn bwlim_exprs<'a>(limit: Option<&'a BwlimValue>, period: Option<&'a BwlimValue>) -> Exprs<'a> {
    [("limit", limit), ("period", period)].into_iter().filter_map(|(k, v)| Some((format!("set-bandwidth-limit {k}"), v?.expr()?, false))).collect()
}

fn http_after_res(a: &HttpAfterResAction) -> Exprs<'_> {
    match a {
        HttpAfterResAction::SetHeader { name, fmt } => res_set_var(name, fmt),
        HttpAfterResAction::Capture { expr, .. } => vec![("capture".into(), expr, false)],
        _ => Vec::new(),
    }
}

fn tcp_conn(a: &TcpReqConnAction) -> Exprs<'_> {
    match a {
        TcpReqConnAction::TrackSc { slot, expr, .. } => vec![track(*slot, expr)],
        TcpReqConnAction::SetSrc { expr } => vec![("set-src".into(), expr, false)],
        TcpReqConnAction::SetDst { expr } => vec![("set-dst".into(), expr, false)],
        TcpReqConnAction::SetFcTos { expr } => vec![("set-fc-tos".into(), expr, true)],
        TcpReqConnAction::SetFcMark { expr } => vec![("set-fc-mark".into(), expr, true)],
        TcpReqConnAction::ScSetGpt0 { sc, expr } => vec![(format!("sc-set-gpt0({sc})"), expr, true)],
        TcpReqConnAction::ScAddGpc { idx, sc, expr } => vec![(format!("sc-add-gpc({idx},{sc})"), expr, true)],
        TcpReqConnAction::ScSetGpt { idx, sc, expr } => vec![(format!("sc-set-gpt({idx},{sc})"), expr, true)],
        TcpReqConnAction::SetVar { var_name, expr } => vec![(format!("set-var({var_name})"), expr, false)],
        TcpReqConnAction::SetVarFmt { .. } => Vec::new(),
        _ => Vec::new(),
    }
}

fn tcp_session(a: &TcpReqSessionAction) -> Exprs<'_> {
    match a {
        TcpReqSessionAction::TrackSc { slot, expr, .. } => vec![track(*slot, expr)],
        TcpReqSessionAction::SetVar { var_name, expr } => vec![(format!("set-var({var_name})"), expr, false)],
        TcpReqSessionAction::SetSrc { expr } => vec![("set-src".into(), expr, false)],
        TcpReqSessionAction::SetDst { expr } => vec![("set-dst".into(), expr, false)],
        TcpReqSessionAction::ScSetGpt0 { sc, expr } => vec![(format!("sc-set-gpt0({sc})"), expr, true)],
        TcpReqSessionAction::ScAddGpc { idx, sc, expr } => vec![(format!("sc-add-gpc({idx},{sc})"), expr, true)],
        TcpReqSessionAction::ScSetGpt { idx, sc, expr } => vec![(format!("sc-set-gpt({idx},{sc})"), expr, true)],
        TcpReqSessionAction::SetFcTos { expr } => vec![("set-fc-tos".into(), expr, true)],
        TcpReqSessionAction::SetFcMark { expr } => vec![("set-fc-mark".into(), expr, true)],
        _ => Vec::new(),
    }
}

fn tcp_content(a: &TcpReqContentAction) -> Exprs<'_> {
    match a {
        TcpReqContentAction::TrackSc { slot, expr, .. } => vec![track(*slot, expr)],
        TcpReqContentAction::SetVar { var_name, expr } => vec![(format!("set-var({var_name})"), expr, false)],
        TcpReqContentAction::DoResolve(d) => vec![("do-resolve".into(), &d.expr, false)],
        TcpReqContentAction::SetSrc { expr } => vec![("set-src".into(), expr, false)],
        TcpReqContentAction::SetDst { expr } => vec![("set-dst".into(), expr, false)],
        TcpReqContentAction::Capture { expr, .. } => vec![("capture".into(), expr, false)],
        TcpReqContentAction::ScSetGpt0 { sc, expr } => vec![(format!("sc-set-gpt0({sc})"), expr, true)],
        TcpReqContentAction::ScAddGpc { idx, sc, expr } => vec![(format!("sc-add-gpc({idx},{sc})"), expr, true)],
        TcpReqContentAction::ScSetGpt { idx, sc, expr } => vec![(format!("sc-set-gpt({idx},{sc})"), expr, true)],
        TcpReqContentAction::SetFcTos { expr } => vec![("set-fc-tos".into(), expr, true)],
        TcpReqContentAction::SetBcTos { expr } => vec![("set-bc-tos".into(), expr, true)],
        TcpReqContentAction::SetFcMark { expr } => vec![("set-fc-mark".into(), expr, true)],
        TcpReqContentAction::SetBcMark { expr } => vec![("set-bc-mark".into(), expr, true)],
        TcpReqContentAction::SetTos { expr } => vec![("set-fc-tos".into(), expr, true)],
        TcpReqContentAction::SetMark { expr } => vec![("set-fc-mark".into(), expr, true)],
        TcpReqContentAction::SetPriorityClass { expr } => vec![("set-priority-class".into(), expr, false)],
        TcpReqContentAction::SetPriorityOffset { expr } => vec![("set-priority-offset".into(), expr, false)],
        TcpReqContentAction::SetBandwidthLimit { limit, period, .. } => bwlim_exprs(limit.as_ref(), period.as_ref()),
        TcpReqContentAction::SetRetries { value: alcyon_config::RetriesValue::Expr(expr) } => {
            vec![("set-retries".into(), expr, false)]
        }
        _ => Vec::new(),
    }
}

fn tcp_res(a: &TcpResAction) -> Exprs<'_> {
    match a {
        TcpResAction::SetVar { var_name, expr } => vec![(format!("set-var({var_name})"), expr, false)],
        // The value is an integer, `SMP_T_SINT` like the request side (`action_set_gpt`).
        TcpResAction::ScSetGpt0 { sc, expr } => vec![(format!("sc-set-gpt0({sc})"), expr, true)],
        TcpResAction::ScAddGpc { idx, sc, expr } => vec![(format!("sc-add-gpc({idx},{sc})"), expr, true)],
        TcpResAction::ScSetGpt { idx, sc, expr } => vec![(format!("sc-set-gpt({idx},{sc})"), expr, true)],
        TcpResAction::SetFcTos { expr } => vec![("set-fc-tos".into(), expr, true)],
        TcpResAction::SetFcMark { expr } => vec![("set-fc-mark".into(), expr, true)],
        TcpResAction::SetTos { expr } => vec![("set-fc-tos".into(), expr, true)],
        TcpResAction::SetMark { expr } => vec![("set-fc-mark".into(), expr, true)],
        TcpResAction::Accept
        | TcpResAction::Reject
        | TcpResAction::SilentDrop
        | TcpResAction::SilentDropTtl(_)
        | TcpResAction::Close
        | TcpResAction::SetVarFmt { .. }
        | TcpResAction::UnsetVar { .. }
        | TcpResAction::SetLogLevel(_)
        | TcpResAction::DoLog
        | TcpResAction::SetNice(_)
        | TcpResAction::SetVarsFromMap { .. }
        | TcpResAction::ScIncGpc0 { .. }
        | TcpResAction::ScIncGpc1 { .. }
        | TcpResAction::ScIncGpc { .. } => Vec::new(),
    }
}

/// One section's rule lists. A section without a list passes an empty slice.
struct Section<'a> {
    what: String,
    at: Where<'a>,
    http_req: &'a [Located<HttpReqRule>],
    http_res: &'a [Located<HttpResRule>],
    http_after_res: &'a [Located<HttpAfterResRule>],
    tcp_conn: &'a [Located<TcpReqConnRule>],
    tcp_session: &'a [Located<TcpReqSessionRule>],
    tcp_content: &'a [Located<TcpReqContentRule>],
    tcp_res_content: &'a [Located<TcpResContentRule>],
}

impl Section<'_> {
    fn check(&self, config: &Config, registry: &Registry, line: &Cell<Option<NonZeroU32>>) -> Result<(), String> {
        let lists: [(&str, Vec<LocatedExprs<'_>>); 7] = [
            ("http-request", self.http_req.iter().map(|r| (http_req(&r.action), r.line)).collect()),
            (
                "http-response",
                self.http_res.iter().map(|r| (http_res(&r.action), r.line)).collect(),
            ),
            (
                "http-after-response",
                self.http_after_res.iter().map(|r| (http_after_res(&r.action), r.line)).collect(),
            ),
            (
                "tcp-request connection",
                self.tcp_conn
                    .iter()
                    .map(|r| (tcp_conn(&r.action), r.line))
                    .collect(),
            ),
            (
                "tcp-request session",
                self.tcp_session
                    .iter()
                    .map(|r| (tcp_session(&r.action), r.line))
                    .collect(),
            ),
            (
                "tcp-request content",
                self.tcp_content
                    .iter()
                    .map(|r| (tcp_content(&r.action), r.line))
                    .collect(),
            ),
            (
                "tcp-response content",
                self.tcp_res_content
                    .iter()
                    .map(|r| (tcp_res(&r.action), r.line))
                    .collect(),
            ),
        ];
        for (kw, rules) in &lists {
            for (exprs, rule_line) in rules {
                for (action, expr, int_ok) in exprs {
                    // The `set-fc-tos`/`set-bc-tos`/`set-fc-mark`/`set-bc-mark` value (and the
                    // deprecated `set-tos`/`set-mark`) is an integer read in base 0 or an
                    // expression; the other integer-able actions read a decimal integer only.
                    let is_int = if *int_ok {
                        if is_tos_mark_action(action) {
                            parse_int_const(expr).is_some()
                        } else {
                            let digits = expr.trim().strip_prefix(['-', '+']).unwrap_or(expr.trim());
                            !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit())
                        }
                    } else {
                        false
                    };

                    // How this rule's refusal reads. An `http-*` rule is reported as
                    // `error detected in <where> while parsing '<keyword> <action>' rule :
                    // <text>.`. A `tcp-*` rule is reported without that wrapper: `HAProxy`
                    // names the file and the line in front of it instead
                    // (`parsing [t.cfg:10] : `, added by the caller from `rule_line`, which is
                    // what it is set to here), and names the rule itself only for `track-sc`
                    // (`tcp_parse_request_rule`, `tcp_parse_response_rule`).
                    let wrap = |e: String| -> String {
                        line.set(Some(*rule_line));
                        if kw.starts_with("http-") {
                            let stop = if e.ends_with('.') { "" } else { "." };
                            format!("error detected in {} while parsing '{kw} {action}' rule : {e}{stop}", self.what)
                        } else {
                            tcp_named(kw, action, &e)
                        }
                    };
                    let res = if is_int {
                        Ok(())
                    } else {
                        (if *int_ok {
                            check_int_or_expr(expr, registry)
                        } else {
                            check_sample_expr(expr, registry)
                        })
                        .and_then(|()| check_expr(config, registry, self.at, expr, false))
                    };
                    res.map_err(|e| {
                        // `parse_http_pause` reports any expression it cannot parse by its first
                        // character.
                        let e = if action == "pause" {
                            format!("unexpected character '{}' in rule 'pause'.", expr.chars().next().unwrap_or('\0'))
                        } else {
                            e
                        };
                        // The `http-*` parsers end the text with a full stop and name the rule
                        // (`memprintf("%s.")`); a `tcp-*` rule gets `wrap` instead.
                        wrap(e)
                    })?;
                    // A request rule has no response to read: its fetches would read the one of
                    // whatever stream ran last on the thread (T156); a response rule has no
                    // request headers left, and a `tcp-response` no request at all. `HAProxy`
                    // names the action for `set-var`, the expression for the others.
                    let fetch = leading_fetch(expr);
                    check_fc_glitches(config, self.at.section, self.at.proxy, kw, fetch).map_err(|e| {
                        wrap(e)
                    })?;
                    // A section without backend capability (a frontend) cannot read the backend's
                    // data in a request rule: "fetch method ... extracts information from 'backend',
                    // none of which is available here". A response rule may read it even in a
                    // frontend, because the response comes from a backend.
                    let part = checkpoint_part(kw, action, fetch, self.at.section.has_backend());
                    if let Some(part) = part {
                        // `set-var` names itself, and so do `set-fc-tos`/`set-bc-tos`/`set-fc-mark`/
                        // `set-bc-mark` (and their deprecated `set-tos`/`set-mark`): the value is an
                        // integer or expression, and `HAProxy` reports the action, not the
                        // expression, as the "fetch method" (`tcp_parse_set_tos`/`set_mark`).
                        let name = if action.starts_with("set-var(")
                            || action == "set-fc-tos"
                            || action == "set-bc-tos"
                            || action == "set-fc-mark"
                            || action == "set-bc-mark"
                            || action == "set-tos"
                            || action == "set-mark"
                        {
                            action.as_str()
                        } else {
                            split_top_level(expr.trim(), char::is_whitespace).into_iter().next().unwrap_or("")
                        };
                        let msg = format!("fetch method '{name}' extracts information from '{part}', none of which is available here");
                        return Err(wrap(msg));
                    }
                }
            }
        }
        Ok(())
    }
}

/// How `HAProxy` reports a refusal of a `tcp-*` rule: the rule's own name in front for a
/// `track-sc*` (`"'tcp-request connection track-sc0' : unknown fetch method 'nosuchfetch'"`) and
/// the sentence alone for every other action.
fn tcp_named(kw: &str, action: &str, text: &str) -> String {
    if action.starts_with("track-sc") {
        format!("'{kw} {action}' : {text}")
    } else {
        text.to_string()
    }
}

/// Checks every rule action's sample expression in `config` against `registry`.
///
/// Disabled sections are checked too: `HAProxy` parses them, and refuses them the same.
///
/// # Errors
/// The first unknown fetch or converter, with the section and the rule named as
/// `HAProxy` names them: "error detected in backend 'be' while parsing 'http-request
/// set-retries' rule : unknown fetch method 'nosuch'".
pub fn validate_rule_exprs(config: &Config, registry: &Registry) -> Result<(), String> {
    validate_rule_exprs_line(config, registry, &Cell::new(None))
}

/// As [`validate_rule_exprs`], but also reports the line the first refusal is about.
fn validate_rule_exprs_line(
    config: &Config,
    registry: &Registry,
    line: &Cell<Option<NonZeroU32>>,
) -> Result<(), String> {
    let mut sections = Vec::new();
    let mut defaults_req_lines = std::collections::HashSet::new();
    let mut defaults_tcp_lines = std::collections::HashSet::new();
    for d in config.defaults_sections.iter().chain(config.defaults.iter().filter(|d| d.name.is_none())) {
        for r in &d.http_req_rules {
            defaults_req_lines.insert(r.line);
        }
        for r in &d.tcp_req_content_rules {
            defaults_tcp_lines.insert(r.line);
        }
        let what = d.name.as_deref().map_or_else(|| "defaults section".to_string(), |n| format!("defaults '{n}'"));
        sections.push(Section {
            what,
            at: Where { section: SectionKind::Defaults, proxy: d.name.as_deref() },
            http_req: &d.http_req_rules,
            http_res: &d.http_res_rules,
            http_after_res: &d.http_after_res_rules,
            tcp_conn: &d.tcp_req_conn_rules,
            tcp_session: &d.tcp_req_session_rules,
            tcp_content: &d.tcp_req_content_rules,
            tcp_res_content: &d.tcp_res_content_rules,
        });
    }
    for l in &config.listens {
        sections.push(Section {
            what: format!("proxy '{}'", l.name),
            at: Where { section: SectionKind::Listen, proxy: Some(&l.name) },
            http_req: &l.http_req_rules,
            http_res: &l.http_res_rules,
            http_after_res: &l.http_after_res_rules,
            tcp_conn: &l.tcp_req_conn_rules,
            tcp_session: &l.tcp_req_session_rules,
            tcp_content: &l.tcp_req_content_rules,
            tcp_res_content: &l.tcp_res_content_rules,
        });
    }
    for f in &config.frontends {
        // Rules inherited from a `defaults` section were validated with that `defaults` section's
        // capabilities (`PR_CAP_DEF | PR_CAP_LISTEN`), matching HAProxy (`src/cfgparse-listen.c`).
        let http_req_own = f
            .http_req_rules
            .iter()
            .position(|r| !defaults_req_lines.contains(&r.line))
            .unwrap_or(f.http_req_rules.len());
        let tcp_content_own = f
            .tcp_req_content_rules
            .iter()
            .position(|r| !defaults_tcp_lines.contains(&r.line))
            .unwrap_or(f.tcp_req_content_rules.len());
        sections.push(Section {
            what: format!("frontend '{}'", f.name),
            at: Where { section: SectionKind::Frontend, proxy: Some(&f.name) },
            http_req: &f.http_req_rules[http_req_own..],
            http_res: &f.http_res_rules,
            http_after_res: &f.http_after_res_rules,
            tcp_conn: &f.tcp_req_conn_rules,
            tcp_session: &f.tcp_req_session_rules,
            tcp_content: &f.tcp_req_content_rules[tcp_content_own..],
            tcp_res_content: &[],
        });
    }
    for b in &config.backends {
        sections.push(Section {
            what: format!("backend '{}'", b.name),
            at: Where { section: SectionKind::Backend, proxy: Some(&b.name) },
            http_req: &b.http_req_rules,
            http_res: &b.http_res_rules,
            http_after_res: &b.http_after_res_rules,
            tcp_conn: &[],
            tcp_session: &[],
            tcp_content: &b.tcp_req_content_rules,
            tcp_res_content: &b.tcp_res_content_rules,
        });
    }
    // `option forwarded ... for-expr <expr>` and the other `-expr` parameters; a `defaults`
    // option is checked in each proxy that inherited it.
    let proxies = config
        .listens
        .iter()
        .map(|l| (format!("proxy '{}'", l.name), SectionKind::Listen, &l.name, &l.forwarded))
        .chain(config.backends.iter().map(|b| (format!("backend '{}'", b.name), SectionKind::Backend, &b.name, &b.forwarded)));
    for (what, section, name, forwarded) in proxies {
        for (_, expr) in forwarded.iter().flat_map(|f| f.exprs()) {
            check_sample_expr(expr, registry)
                .and_then(|()| check_expr(config, registry, Where { section, proxy: Some(name) }, expr, false))
                .map_err(|e| format!("{what}: failed to parse 'option forwarded' expression '{expr}' in : {e}"))?;
        }
    }
    sections.iter().try_for_each(|s| s.check(config, registry, line))
}

/// The client-side connection fetches (`SMP_USE_L5CLI`, `src/ssl_sample.c`, `src/connection.c`,
/// `src/mux_*.c`): every one of the 92 is refused with "client-side connection" by
/// `tcp-request connection` (`SMP_VAL_FE_CON_ACC` carries none of them) and by `tcp-check
/// expect status-code` (measured on 3.5-dev11, 12-06). Names Alcyon does not implement yet are
/// listed too, so a fetch added later is refused where `HAProxy` refuses it.
#[must_use]
pub fn client_side_connection_part(fetch: &str) -> Option<&'static str> {
    match fetch {
        "fc_pp_tlv" | "fc_settings_streams_limit" | "fs.aborted" | "fs.debug_str" | "fs.id"
        | "fs.rst_code" | "ssl_bc_client_early_traffic_secret"
        | "ssl_bc_client_handshake_traffic_secret" | "ssl_bc_client_traffic_secret_0"
        | "ssl_bc_early_exporter_secret" | "ssl_bc_exporter_secret"
        | "ssl_bc_server_handshake_traffic_secret" | "ssl_bc_server_traffic_secret_0"
        | "ssl_c_ca_err" | "ssl_c_ca_err_depth" | "ssl_c_chain_der" | "ssl_c_der" | "ssl_c_err"
        | "ssl_c_i_dn" | "ssl_c_key_alg" | "ssl_c_notafter" | "ssl_c_notbefore" | "ssl_c_policies"
        | "ssl_c_r_dn" | "ssl_c_san" | "ssl_c_s_dn" | "ssl_c_serial" | "ssl_c_sha1"
        | "ssl_c_sig_alg" | "ssl_c_used" | "ssl_c_verify" | "ssl_c_version" | "ssl_fc"
        | "ssl_fc_alg_keysize" | "ssl_fc_alpn" | "ssl_fc_cipher" | "ssl_fc_cipherlist_bin"
        | "ssl_fc_cipherlist_hex" | "ssl_fc_cipherlist_str" | "ssl_fc_cipherlist_xxh"
        | "ssl_fc_client_early_traffic_secret" | "ssl_fc_client_handshake_traffic_secret"
        | "ssl_fc_client_random" | "ssl_fc_client_traffic_secret_0" | "ssl_fc_crtname"
        | "ssl_fc_curve" | "ssl_fc_early_exporter_secret" | "ssl_fc_early_rcvd"
        | "ssl_fc_ecformats_bin" | "ssl_fc_eclist_bin" | "ssl_fc_err" | "ssl_fc_err_str"
        | "ssl_fc_exporter_secret" | "ssl_fc_extlist_bin" | "ssl_fc_has_crt" | "ssl_fc_has_early"
        | "ssl_fc_has_sni" | "ssl_fc_is_resumed" | "ssl_fc_npn" | "ssl_fc_protocol"
        | "ssl_fc_protocol_hello_id" | "ssl_fc_server_handshake_traffic_secret"
        | "ssl_fc_server_random" | "ssl_fc_server_traffic_secret_0" | "ssl_fc_session_id"
        | "ssl_fc_session_key" | "ssl_fc_sigalgs_bin" | "ssl_fc_sni"
        | "ssl_fc_supported_versions_bin" | "ssl_fc_unique_id" | "ssl_fc_use_keysize"
        | "ssl_f_der" | "ssl_f_i_dn" | "ssl_f_key_alg" | "ssl_f_notafter" | "ssl_f_notbefore"
        | "ssl_f_s_dn" | "ssl_f_serial" | "ssl_f_sha1" | "ssl_f_sig_alg" | "ssl_f_version"
        | "ssl_s_chain_der" | "ssl_s_der" | "ssl_s_i_dn" | "ssl_s_key_alg" | "ssl_s_notafter"
        | "ssl_s_notbefore" | "ssl_s_s_dn" | "ssl_s_serial" | "ssl_s_sha1" | "ssl_s_sig_alg"
        | "ssl_s_version" => Some("client-side connection"),
        _ => None,
    }
}

/// What a `tcp-check expect status-code` expression cannot read: `parse_tcpcheck_expect`
/// refuses a fetch whose sources do not carry `SMP_VAL_BE_CHK_RUL`, which (`fetch_cap`,
/// `src/sample.c`) the backend, the constants, the internal samples, the response (a
/// check's own), the client and server addresses, the server-side connection and the
/// server do carry, and the request side and the client-side connection do not. Measured
/// on 3.5-dev11: `req.hdr(host)` "HTTP request headers", `req.len` and `req.payload`
/// "request buffer", `method`, `req.ver` and `req.proto_http` "HTTP request",
/// `req.bytes_in()` "request buffer statistics", `fe_name` "frontend", `ssl_fc_cipher`
/// "client-side connection"; `env(X)`, `be_name`, `srv_name`, `src` and
/// `req.timer.queue` load.
#[must_use]
pub fn tcp_check_unavailable(fetch: &str) -> Option<&'static str> {
    if let Some(part) = request_part(fetch, true)
        .or_else(|| tcp_request_part(fetch))
        .or_else(|| client_side_connection_part(fetch))
    {
        return Some(part);
    }
    match fetch {
        // The request line's persistent facts (`SMP_USE_HRQHP`).
        "method" | "req.ver" | "req.proto_http" => Some("HTTP request"),
        // `SMP_USE_RQFIN`.
        "req.bytes_in" | "req.bytes_out" => Some("request buffer statistics"),
        // `SMP_USE_FTEND`.
        "fe_name" | "fe_id" | "fe_conn" | "fe_sess_rate" => Some("frontend"),
        _ => None,
    }
}

/// The `on-success` / `on-error` log-format of a `tcp-check expect` / `http-check expect`
/// rule: `parse_tcpcheck_expect` compiles it with `SMP_VAL_BE_CHK_RUL` and refuses a fetch
/// the check rule cannot read (`add_sample_to_logformat_list`).
///
/// # Errors
/// `'<directive>' : '<fmt>' invalid log-format string (<inner>).`, the outer text of
/// `parse_tcpcheck_expect`'s refusal.
fn check_expect_fmt(directive: &str, fmt: &str, registry: &Registry) -> Result<(), String> {
    crate::logfmt::LogFormat::check_check_rule(fmt, registry, tcp_check_unavailable).map_err(|e| {
        let inner = e
            .strip_prefix("failed to parse sample expression <")
            .and_then(|rest| rest.split_once("> :"))
            .map(|(sample, tail)| format!("failed to parse sample expression <{sample}]> :{tail}"))
            .unwrap_or(e);
        format!("'{directive}' : '{fmt}' invalid log-format string ({inner}).")
    })
}

/// The `status-code` expression of every `tcp-check expect` rule: `parse_tcpcheck_expect`
/// refuses an unknown fetch or converter, an expression that does not parse, and a fetch
/// whose sources do not carry `SMP_VAL_BE_CHK_RUL`.
///
/// # Errors
/// The first refused expression, in `HAProxy`'s text ("error detected while parsing
/// status-code expression : unknown fetch method 'bogus'."), with the line of the
/// `tcp-check expect` directive.
pub fn validate_tcp_check_status_codes(config: &Config, registry: &Registry) -> Result<(), String> {
    use alcyon_config::ast::checks::TcpCheckAction;
    let rules = config
        .defaults
        .iter()
        .map(|d| &d.tcp_checks)
        .chain(config.listens.iter().map(|l| &l.tcp_checks))
        .chain(config.backends.iter().map(|b| &b.tcp_checks));
    for rules in rules {
        for rule in rules {
            let (line, expr, pattern, on_success, on_error) = match rule {
                TcpCheckAction::Expect { pattern, status_code, line, on_success, on_error, .. } => {
                    (*line, status_code.as_ref().map(|(e, _)| e.as_str()), pattern, on_success.as_deref(), on_error.as_deref())
                }
                _ => continue,
            };
            if let Some(expr) = expr {
                let e = match check_sample_expr(expr, registry) {
                    Err(e) => e,
                    Ok(_) => match tcp_check_unavailable(leading_fetch(expr)) {
                        Some(part) => format!(
                            " fetch method '{expr}' extracts information from '{part}', none of \
                             which is available here."
                        ),
                        None => {
                            if pattern.is_none() {
                                return Err(format!(
                                    "parsing [line {line}]: 'tcp-check expect' : pattern not found."
                                ));
                            }
                            continue;
                        }
                    },
                };
                let mut e = e;
                if !e.ends_with('.') {
                    e.push_str(".");
                }
                return Err(format!(
                    "parsing [line {line}]: 'tcp-check expect' : error detected while parsing \
                     status-code expression : {e}"
                ));
            }
            for fmt in [on_success, on_error].into_iter().flatten() {
                check_expect_fmt("tcp-check expect", fmt, registry)
                    .map_err(|e| format!("parsing [line {line}]: {e}"))?;
            }
            if pattern.is_none() {
                return Err(format!(
                    "parsing [line {line}]: 'tcp-check expect' : pattern not found."
                ));
            }
        }
    }
    Ok(())
}

/// Checks the pattern of every `stick on|match|store-request|store-response` rule: the fetch
/// and converters exist ("'stick': unknown fetch method 'nosuch'", `parse_stick`).
///
/// # Errors
/// The first unknown fetch or converter, with the section and the rule named.
pub fn validate_stick_rules(config: &Config, registry: &Registry) -> Result<(), String> {
    use alcyon_config::StickRuleType;
    let sections = config
        .listens
        .iter()
        .map(|p| (format!("proxy '{}'", p.name), Where { section: SectionKind::Listen, proxy: Some(&p.name) }, &p.stick_rules))
        .chain(config.backends.iter().map(|p| (format!("backend '{}'", p.name), Where { section: SectionKind::Backend, proxy: Some(&p.name) }, &p.stick_rules)));
    for (what, at, rules) in sections {
        for r in rules {
            let kw = match r.rule_type {
                StickRuleType::StickOn => "stick on",
                StickRuleType::StickMatch => "stick match",
                StickRuleType::StickStoreRequest => "stick store-request",
                StickRuleType::StickStoreResponse => "stick store-response",
                _ => continue,
            };
            check_sample_expr(&r.expr, registry)
                .and_then(|()| check_expr(config, registry, at, &r.expr, false))
                .map_err(|e| format!("error detected in {what} while parsing '{kw}' rule : {e}"))?;
        }
    }
    Ok(())
}

/// [`validate_rule_exprs`] against the registry the engine evaluates with.
///
/// # Errors
/// As [`validate_rule_exprs`].
pub fn validate_config(config: &Config) -> Result<(), String> {
    validate_config_line(config).map_err(|e| e.text)
}

/// As [`validate_config`], but a refusal of a `tcp-*` rule also carries the line the rule is on.
///
/// # Errors
/// The first refusal, with its line (`0` when it is about a rule that carries none).
pub fn validate_config_line(config: &Config) -> Result<(), RuleError> {
    let line = Cell::new(None);
    let kind = Cell::new(RuleErrorKind::Rule);
    let registry = crate::engine::sample_registry();
    let run = || -> Result<(), String> {
        publish_jwt_certs(config)?;
        alcyon_sample::set_jwe_allowed(config.global.as_ref().map(|g| g.jwe_allowed).unwrap_or_default());
        crate::proxy_state::check_sample_refs(config, registry, &line)?;
        validate_acls(config)?;
        validate_rule_exprs_line(config, registry, &line)?;
        validate_tcp_check_status_codes(config, registry)?;
        validate_stick_rules(config, registry)?;
        validate_pool_conn_name(config, registry)?;
        validate_spoe_args(config, registry)?;
        validate_formats(config, registry, &line, &kind)
    };
    run().map_err(|text| RuleError { line: line.get(), text, kind: kind.get() })
}

/// Gives `jwt_decrypt_cert` the certificates it can name, before any expression is checked: the
/// `crt-store` entries, and the `crt` of the binds, which it knows but cannot use (`jwt` is an
/// option of a `crt-store`).
fn publish_jwt_certs(config: &Config) -> Result<(), String> {
    use alcyon_tls::jwe::JwtCert;
    let mut certs = alcyon_tls::config::jwt_certs(&config.crt_stores, &config.global)?;
    let binds = config.listens.iter().flat_map(|l| &l.binds).chain(config.frontends.iter().flat_map(|f| &f.binds));
    for crt in binds.flat_map(|b| &b.crt) {
        certs.entry(crt.clone()).or_insert_with(|| std::sync::Arc::new(JwtCert::Unavailable));
    }
    alcyon_sample::set_jwt_certs(certs);
    Ok(())
}

/// `filter spoe` message `args` fetch expressions (C0388): the fetch must
/// parse and name a fetch the registry knows, as HAProxy's
/// `cfg_parse_spoe_message` refuses an unknown fetch method at load.
fn validate_spoe_args(config: &Config, registry: &Registry) -> Result<(), String> {
    for fe in &config.frontends {
        for filter in &fe.spoe_filters {
            for message in &filter.messages {
                for arg in &message.args {
                    let head = arg.fetch.split(['(', ' ', '\t']).next().unwrap_or("");
                    if Expr::parse_syntax(&arg.fetch).is_err() || !registry.has_fetch(head) {
                        return Err(format!(
                            "'args': unknown fetch method '{head}'."
                        ));
                    }
                }
            }
        }
    }
    // `send-spoe-group` (C0389, `check_send_spoe_group` in flt_spoe.c): an
    // arg of a message in the group must be readable where the rule runs,
    // e.g. `req.len` is not available in `http-response`.
    let mut check_group = |engine: &str, group: &str, part: &dyn Fn(&str) -> Option<&'static str>| -> Result<(), String> {
        let Some(filter) = config.frontends.iter().flat_map(|f| &f.spoe_filters).find(|filter| {
            filter.engine.as_deref().unwrap_or(&filter.agent.id) == engine
        }) else {
            return Ok(());  // covercheck: waived C-BATCH1221-challenge-defensive-residue
        };
        let Some(grp) = filter.groups.iter().find(|g| g.name == group) else {
            return Ok(());  // covercheck: waived C-BATCH1221-challenge-defensive-residue
        };
        for message_name in &grp.messages {
            let Some(message) = filter.messages.iter().find(|m| &m.name == message_name) else { continue };
            for arg in &message.args {
                if let Some(fetch) = expr_fetch(&arg.fetch).filter(|f| part(f).is_some()) {
                    return Err(format!(
                        "Invalid SPOE message '{}' used by SPOE group '{}': some args extract information from '{}', none of which is available here ('{fetch}')",
                        message.name, grp.name, part(fetch).unwrap_or_default()
                    ));
                }
            }
        }
        Ok(())
    };
    for (req, res, tcp, has_backend) in config
        .frontends
        .iter()
        .map(|f| (&f.http_req_rules, &f.http_res_rules, &f.tcp_req_content_rules, false))
        .chain(config.backends.iter().map(|b| (&b.http_req_rules, &b.http_res_rules, &b.tcp_req_content_rules, true)))
        .chain(config.listens.iter().map(|l| (&l.http_req_rules, &l.http_res_rules, &l.tcp_req_content_rules, true)))
    {
        for rule in req.iter().filter_map(|r| match &r.action {
            alcyon_config::HttpReqAction::SendSpoeGroup { engine, group } => Some((engine, group)),
            _ => None,
        }) {
            check_group(rule.0, rule.1, &|fetch| {
                response_part(fetch)
                    .or_else(|| server_part(fetch))
                    .or_else(|| (!has_backend).then(|| backend_part(fetch)).flatten())
            })?;
        }
        for rule in res.iter().filter_map(|r| match &r.action {
            alcyon_config::HttpResAction::SendSpoeGroup { engine, group } => Some((engine, group)),
            _ => None,
        }) {
            check_group(rule.0, rule.1, &|fetch| request_part(fetch, true))?;
        }
        for rule in tcp.iter().filter_map(|r| match &r.action {
            alcyon_config::TcpReqContentAction::SendSpoeGroup { engine, group } => Some((engine, group)),
            _ => None,
        }) {
            check_group(rule.0, rule.1, &response_part)?;
        }
    }
    Ok(())
}

/// Where a `tcp-request`/`tcp-response` condition is evaluated, which is what
/// `acl_cond_kw_conflicts` is given in `HAProxy`: the rule set's `SMP_VAL_*`.
#[derive(Copy, Clone, PartialEq, Eq)]
enum CondWhere {
    /// `tcp-request connection`: only the L4 connection is known.
    ConnAcc,
    /// `tcp-request session`: the request head is still on its way.
    SesAcc,
    /// `tcp-request content`: the request head is in, none of the response's.
    ReqCnt,
    /// `tcp-response content`: the response's headers are in, the request is gone.
    ResCnt,
}

/// The fetch an ACL reads by `keyword`: the one behind an ACL keyword (`path_beg` is `path`,
/// `hdr` is `req.hdr`), or the fetch `keyword` itself. `HAProxy` tests that fetch and prints the
/// keyword.
fn keyword_fetch(keyword: &str) -> &str {
    alcyon_sample::argspec::acl_keyword_fetch(keyword).unwrap_or(keyword)
}

/// Whether this fetch conflicts with `where`, i.e. whether `!(fetch->val & where)` in
/// `acl_cond_kw_conflicts`. Measured on the oracle, one fetch per rule set.
fn cond_fetch_conflicts(keyword: &str, where_: CondWhere) -> bool {
    let fetch = keyword_fetch(keyword);
    match where_ {
        // `SMP_VAL_FE_CON_ACC`/`SMP_VAL_FE_SES_ACC` carry neither the request's headers nor the
        // response's, so anything but the connection and the request line's facts conflicts.
        // `req.ver` is deliberately outside [`request_part`] -- a response rule still has it --
        // and a `tcp-request connection` rule has it not either.
        CondWhere::ConnAcc | CondWhere::SesAcc => {
            matches!(fetch, "method" | "req.ver" | "req.proto_http")
                || request_part(fetch, true).is_some()
                || response_part(fetch).is_some()
                || backend_part(fetch).is_some()
        }
        // `SMP_VAL_FE_REQ_CNT` carries `SMP_USE_HRQHV`: only the response's samples conflict.
        CondWhere::ReqCnt => response_part(fetch).is_some(),
        // `SMP_VAL_BE_RES_CNT` carries the response headers only. The request's are gone -- and
        // the request line's facts survive, as they do in a response rule, so `method` and
        // `req.ver` are the two that stay.
        CondWhere::ResCnt => {
            !matches!(fetch, "method" | "req.ver" | "req.proto_http")
                && request_part(fetch, true).is_some()
        }
    }
}

/// Whether this fetch conflicts with an `http-request`/`http-response`/`http-after-response`
/// rule's place, in `HAProxy`'s words: `!(fetch->val & where)` in `acl_cond_kw_conflicts`,
/// where `where` is `SMP_VAL_FE_HRQ_HDR`/`SMP_VAL_BE_HRQ_HDR` for `http-request` and
/// `SMP_VAL_FE_HRS_HDR`/`SMP_VAL_BE_HRS_HDR` for `http-response`/`http-after-response`.
/// `has_backend` is the section's backend capability: a frontend has none, a backend and a
/// listen do.
fn http_cond_fetch_conflicts(keyword: &str, directive: &str, has_backend: bool) -> bool {
    let fetch = keyword_fetch(keyword);
    match directive {
        // `SMP_VAL_FE_HRQ_HDR`/`SMP_VAL_BE_HRQ_HDR` carry the request's headers and buffer:
        // the response's samples and the server's own facts conflict, and a frontend's rule
        // also cannot read the backend itself (`SMP_USE_BKEND`).
        "http-request" => {
            response_part(fetch).is_some()
                || server_part(fetch).is_some()
                || (!has_backend && backend_part(fetch).is_some())
        }
        // `SMP_VAL_FE_HRS_HDR`/`SMP_VAL_BE_HRS_HDR` carry the response's headers: the request's
        // samples conflict (measured on the oracle), the server's own facts do not.
        _ => request_part(fetch, true).is_some(),
    }
}

/// The fetch of an expression, for [`cond_fetch_conflicts`]: the sample fetch it starts with.
fn expr_fetch(expr: &str) -> Option<&str> {
    let word = split_top_level(expr.trim(), char::is_whitespace)
        .into_iter()
        .next()
        .unwrap_or("");
    let fetch = leading_name(
        split_top_level(word, |c| c == ',').into_iter().next().unwrap_or(""),
    );
    // An empty fetch is not a fetch: a term that holds no sample expression at all
    // (`-m found` with nothing to test) cannot conflict with anything.
    (!fetch.is_empty()).then_some(fetch)
}

/// The fetches of every expression in a term, in order: an inline `{ ... }` term's own, or the
/// named ACL's -- a name declared by several `acl` lines carries one entry per line, as in
/// `HAProxy` (`acl->expr` is the list of every expression of the ACL).
fn term_fetches<'a>(term: &'a AclTerm, acls: &'a [AclRule]) -> Vec<&'a str> {
    if term.name.starts_with('{') {
        let expr = term.name.trim().trim_start_matches('{').trim_end_matches('}');
        return expr_fetch(expr).into_iter().collect();
    }
    let mut out = Vec::new();
    for rule in acls.iter().filter(|a| a.name == term.name) {
        out.extend(expr_fetch(&rule.expr));
    }
    out
}

/// One section's condition warnings, as `(line, text)`: a condition that can never match in
/// the rule set, which `HAProxy` warns about from `tcp_parse_tcp_req`/`tcp_parse_tcp_rep` and
/// `warnif_misplaced_{conn,ses,req}_cond`.
fn section_cond_warnings(
    kind: &str,
    res_kind: &str,
    acls: &[AclRule],
    conn: &[Located<TcpReqConnRule>],
    session: &[Located<TcpReqSessionRule>],
    content: &[Located<TcpReqContentRule>],
    rep_content: &[Located<TcpResContentRule>],
) -> Vec<(u32, String, WarnStyle)> {
    let mut out = Vec::new();
    let rules: Vec<(&str, &str, u32, Option<&AclCondition>)> = conn
        .iter()
        .map(|r| ("tcp-request", "connection", r.line.get(), r.cond.as_ref()))
        .chain(session.iter().map(|r| ("tcp-request", "session", r.line.get(), r.cond.as_ref())))
        .chain(content.iter().map(|r| ("tcp-request", "content", r.line.get(), r.cond.as_ref())))
        .chain(rep_content.iter().map(|r| ("tcp-response", "content", r.line.get(), r.cond.as_ref())))
        .collect();
    for (directive, action, line, cond) in rules {
        let cond = match cond {
            Some(c) => c,
            None => continue,
        };
        let where_ = match (directive, action) {
            ("tcp-request", "connection") => CondWhere::ConnAcc,
            ("tcp-request", "session") => CondWhere::SesAcc,
            ("tcp-request", "content") => CondWhere::ReqCnt,
            _ => CondWhere::ResCnt,
        };
        // A `listen` section is both a frontend and a backend: its request rules are checked
        // as frontend rules, its response rules as backend rules (`HAProxy`: `PR_CAP_FE` and
        // `PR_CAP_BE` together, `sample_ckp_names(where)`).
        let kind = if directive == "tcp-response" { res_kind } else { kind };
        // `HAProxy`'s `acl_cond_conflicts`: the first term (in the first suite) whose ACL does
        // not intersect the rule's place -- every expression of the term is incompatible.
        let mut all_incompatible: Option<(&str, &str)> = None;
        for suite in cond.suites() {
            for term in suite {
                let fetches = term_fetches(term, acls);
                if fetches.is_empty() {
                    continue;
                }
                if fetches.iter().all(|f| cond_fetch_conflicts(f, where_)) {
                    all_incompatible = Some((term.name.as_str(), fetches[0]));
                    break;
                }
            }
            if all_incompatible.is_some() {
                break;
            }
        }
        if let Some((name, fetch)) = all_incompatible {
            out.push((
                line,
                if name.starts_with('{') {
                    format!(
                        "anonymous acl will never match in '{directive} {action}' because it uses \
                         keyword '{fetch}' which is incompatible with '{kind} {directive} {action} rule'"
                    )
                } else {
                    format!(
                        "acl '{name}' will never match in '{directive} {action}' because it only \
                         involves keywords that are incompatible with '{kind} {directive} {action} rule'"
                    )
                },
                WarnStyle::Spaced,
            ));
            continue;
        }
        // `HAProxy`'s `acl_cond_kw_conflicts`: the first expression (in the first suite) that
        // conflicts with the rule's place.
        let mut partial: Option<(&str, &str)> = None;
        for suite in cond.suites() {
            for term in suite {
                for fetch in term_fetches(term, acls) {
                    if cond_fetch_conflicts(fetch, where_) {
                        partial = Some((term.name.as_str(), fetch));
                        break;
                    }
                }
                if partial.is_some() {
                    break;
                }
            }
            if partial.is_some() {
                break;
            }
        }
        // An anonymous term is one expression and is already all-incompatible when it
        // conflicts, so a partial conflict is only ever a named ACL.
        if let Some((name, fetch)) = partial {
            out.push((
                line,
                format!(
                    "acl '{name}' involves keyword '{fetch}' which is incompatible with \
                     '{kind} {directive} {action} rule'"
                ),
                WarnStyle::Spaced,
            ));
        }
    }
    out
}

/// The HTTP-rule counterpart of [`section_cond_warnings`]: the same first-term/first-expression
/// scan, but with the fetch-conflict check and wording `HAProxy` uses for `http-request`,
/// `http-response` and `http-after-response` rules (`http_rules.c`'s `warnif_cond_conflicts`).
/// The warning text differs from the TCP one in three ways: it omits `in '<directive> <action>'`,
/// it uses the plural `keywords` in the partial case, and it names the rule set's place as
/// `<kind> http-request header rule` / `<kind> http-response header rule`.
fn http_section_cond_warnings(
    kind: &str,
    acls: &[AclRule],
    has_backend: bool,
    req: &[Located<HttpReqRule>],
    res: &[Located<HttpResRule>],
    after_res: &[Located<HttpAfterResRule>],
) -> Vec<(u32, String, WarnStyle)> {
    let mut out = Vec::new();
    let rules: Vec<(&str, u32, Option<&AclCondition>)> = req
        .iter()
        .map(|r| ("http-request", r.line.get(), r.cond.as_ref()))
        .chain(res.iter().map(|r| ("http-response", r.line.get(), r.cond.as_ref())))
        .chain(after_res.iter().map(|r| ("http-after-response", r.line.get(), r.cond.as_ref())))
        .collect();
    for (directive, line, cond) in rules {
        let cond = match cond {
            Some(c) => c,
            None => continue,
        };
        // `HAProxy`'s `sample_ckp_names(where)`: the first bit set in `where`, where a listen
        // section carries both `SMP_VAL_FE_*` and `SMP_VAL_BE_*` for the rule set. For
        // `http-request` the first bit is the frontend's (`SMP_CKP_FE_HRQ_HDR`); for
        // `http-response`/`http-after-response` it is the backend's (`SMP_CKP_BE_HRS_HDR`).
        let kind = match directive {
            "http-request" => match kind {
                "backend" => "backend",
                _ => "frontend",
            },
            _ => match kind {
                "frontend" => "frontend",
                _ => "backend",
            },
        };
        let directive = match directive {
            "http-request" => "http-request",
            _ => "http-response",
        };
        // `HAProxy`'s `acl_cond_conflicts`: the first term (in the first suite) whose ACL does
        // not intersect the rule's place -- every expression of the term is incompatible.
        let mut all_incompatible: Option<(&str, &str)> = None;
        for suite in cond.suites() {
            for term in suite {
                let fetches = term_fetches(term, acls);
                if fetches.is_empty() {
                    continue;
                }
                if fetches.iter().all(|f| http_cond_fetch_conflicts(f, directive, has_backend)) {
                    all_incompatible = Some((term.name.as_str(), fetches[0]));
                    break;
                }
            }
            if all_incompatible.is_some() {
                break;
            }
        }
        if let Some((name, fetch)) = all_incompatible {
            out.push((
                line,
                if name.starts_with('{') {
                    format!(
                        "anonymous acl will never match because it uses keyword '{fetch}' which is incompatible with '{kind} {directive} header rule'"
                    )
                } else {
                    format!(
                        "acl '{name}' will never match because it only involves keywords that are incompatible with '{kind} {directive} header rule'"
                    )
                },
                WarnStyle::SpacedQuote,
            ));
            continue;
        }
        // `HAProxy`'s `acl_cond_kw_conflicts`: the first expression (in the first suite) that
        // conflicts with the rule's place.
        let mut partial: Option<(&str, &str)> = None;
        for suite in cond.suites() {
            for term in suite {
                for fetch in term_fetches(term, acls) {
                    if http_cond_fetch_conflicts(fetch, directive, has_backend) {
                        partial = Some((term.name.as_str(), fetch));
                        break;
                    }
                }
                if partial.is_some() {
                    break;
                }
            }
            if partial.is_some() {
                break;
            }
        }
        // An anonymous term is one expression and is already all-incompatible when it
        // conflicts, so a partial conflict is only ever a named ACL.
        if let Some((name, fetch)) = partial {
            out.push((
                line,
                format!(
                    "acl '{name}' involves keywords '{fetch}' which is incompatible with '{kind} {directive} header rule'"
                ),
                WarnStyle::SpacedQuote,
            ));
        }
    }
    out
}

/// Every proxy's [`section_cond_warnings`], in configuration order: the warnings `HAProxy`
/// prints while it reads the file, so that they come before the errors and `zero-warning`
/// refuses a configuration that carries one.
#[must_use]
pub fn cond_warnings(config: &Config) -> Vec<(u32, String, WarnStyle)> {
    let mut out = Vec::new();
    let mut def_conn = std::collections::HashSet::new();
    let mut def_sess = std::collections::HashSet::new();
    let mut def_treq = std::collections::HashSet::new();
    let mut def_tres = std::collections::HashSet::new();
    let mut def_hreq = std::collections::HashSet::new();
    let mut def_hres = std::collections::HashSet::new();
    let mut def_hafter = std::collections::HashSet::new();
    for d in &config.defaults_sections {
        for r in &d.tcp_req_conn_rules { def_conn.insert(r.line); }
        for r in &d.tcp_req_session_rules { def_sess.insert(r.line); }
        for r in &d.tcp_req_content_rules { def_treq.insert(r.line); }
        for r in &d.tcp_res_content_rules { def_tres.insert(r.line); }
        for r in &d.http_req_rules { def_hreq.insert(r.line); }
        for r in &d.http_res_rules { def_hres.insert(r.line); }
        for r in &d.http_after_res_rules { def_hafter.insert(r.line); }
        out.extend(section_cond_warnings(
            "frontend",
            "backend",
            &[],
            &d.tcp_req_conn_rules,
            &d.tcp_req_session_rules,
            &d.tcp_req_content_rules,
            &d.tcp_res_content_rules,
        ));
        out.extend(http_section_cond_warnings(
            "defaults",
            &[],
            true,
            &d.http_req_rules,
            &d.http_res_rules,
            &d.http_after_res_rules,
        ));
    }
    for f in &config.frontends {
        let c0 = f.tcp_req_conn_rules.iter().position(|r| !def_conn.contains(&r.line)).unwrap_or(f.tcp_req_conn_rules.len());
        let s0 = f.tcp_req_session_rules.iter().position(|r| !def_sess.contains(&r.line)).unwrap_or(f.tcp_req_session_rules.len());
        let t0 = f.tcp_req_content_rules.iter().position(|r| !def_treq.contains(&r.line)).unwrap_or(f.tcp_req_content_rules.len());
        let hr0 = f.http_req_rules.iter().position(|r| !def_hreq.contains(&r.line)).unwrap_or(f.http_req_rules.len());
        let hs0 = f.http_res_rules.iter().position(|r| !def_hres.contains(&r.line)).unwrap_or(f.http_res_rules.len());
        let ha0 = f.http_after_res_rules.iter().position(|r| !def_hafter.contains(&r.line)).unwrap_or(f.http_after_res_rules.len());
        out.extend(section_cond_warnings(
            "frontend",
            "frontend",
            &f.acls,
            &f.tcp_req_conn_rules[c0..],
            &f.tcp_req_session_rules[s0..],
            &f.tcp_req_content_rules[t0..],
            &[],
        ));
        out.extend(http_section_cond_warnings(
            "frontend",
            &f.acls,
            false,
            &f.http_req_rules[hr0..],
            &f.http_res_rules[hs0..],
            &f.http_after_res_rules[ha0..],
        ));
    }
    for b in &config.backends {
        let t0 = b.tcp_req_content_rules.iter().position(|r| !def_treq.contains(&r.line)).unwrap_or(b.tcp_req_content_rules.len());
        let tr0 = b.tcp_res_content_rules.iter().position(|r| !def_tres.contains(&r.line)).unwrap_or(b.tcp_res_content_rules.len());
        let hr0 = b.http_req_rules.iter().position(|r| !def_hreq.contains(&r.line)).unwrap_or(b.http_req_rules.len());
        let hs0 = b.http_res_rules.iter().position(|r| !def_hres.contains(&r.line)).unwrap_or(b.http_res_rules.len());
        let ha0 = b.http_after_res_rules.iter().position(|r| !def_hafter.contains(&r.line)).unwrap_or(b.http_after_res_rules.len());
        out.extend(section_cond_warnings(
            "backend",
            "backend",
            &b.acls,
            &[],
            &[],
            &b.tcp_req_content_rules[t0..],
            &b.tcp_res_content_rules[tr0..],
        ));
        out.extend(http_section_cond_warnings(
            "backend",
            &b.acls,
            true,
            &b.http_req_rules[hr0..],
            &b.http_res_rules[hs0..],
            &b.http_after_res_rules[ha0..],
        ));
    }
    for l in &config.listens {
        let c0 = l.tcp_req_conn_rules.iter().position(|r| !def_conn.contains(&r.line)).unwrap_or(l.tcp_req_conn_rules.len());
        let s0 = l.tcp_req_session_rules.iter().position(|r| !def_sess.contains(&r.line)).unwrap_or(l.tcp_req_session_rules.len());
        let t0 = l.tcp_req_content_rules.iter().position(|r| !def_treq.contains(&r.line)).unwrap_or(l.tcp_req_content_rules.len());
        let tr0 = l.tcp_res_content_rules.iter().position(|r| !def_tres.contains(&r.line)).unwrap_or(l.tcp_res_content_rules.len());
        let hr0 = l.http_req_rules.iter().position(|r| !def_hreq.contains(&r.line)).unwrap_or(l.http_req_rules.len());
        let hs0 = l.http_res_rules.iter().position(|r| !def_hres.contains(&r.line)).unwrap_or(l.http_res_rules.len());
        let ha0 = l.http_after_res_rules.iter().position(|r| !def_hafter.contains(&r.line)).unwrap_or(l.http_after_res_rules.len());
        out.extend(section_cond_warnings(
            "frontend",
            "backend",
            &l.acls,
            &l.tcp_req_conn_rules[c0..],
            &l.tcp_req_session_rules[s0..],
            &l.tcp_req_content_rules[t0..],
            &l.tcp_res_content_rules[tr0..],
        ));
        out.extend(http_section_cond_warnings(
            "listen",
            &l.acls,
            true,
            &l.http_req_rules[hr0..],
            &l.http_res_rules[hs0..],
            &l.http_after_res_rules[ha0..],
        ));
    }
    out
}

/// Compiles every server's `pool-conn-name` expression (`server ... pool-conn-name <expr>`, or
/// `default-server pool-conn-name <expr>` inherited by its servers), as `HAProxy` does in
/// `srv_parse_pool_conn_name`: the expression is parsed and its fetches and converters checked
/// at load, so a bad one refuses the configuration (`unknown fetch method '...'`) instead of
/// answering nothing on every request.
///
/// # Errors
/// The first `pool-conn-name` that does not compile, with its proxy and server named.
pub fn validate_pool_conn_name(config: &Config, registry: &Registry) -> Result<(), String> {
    let sections = config
        .listens
        .iter()
        .map(|l| (&l.name, &l.servers, &l.server_extras))
        .chain(config.backends.iter().map(|b| (&b.name, &b.servers, &b.server_extras)));
    for (name, servers, extras) in sections {
        for (idx, expr) in &extras.pool_conn_name {
            let srv = servers.get(*idx as usize).map(|s| s.id.as_str()).unwrap_or("");
            check_sample_expr(expr.as_ref(), registry).map_err(|e| format!("'server {srv}' (proxy '{name}'): pool-conn-name: {e}"))?;
        }
    }
    Ok(())
}

/// Compiles every `acl` line. An ACL that does not compile is left out when its proxy is
/// built, and a rule that names it then never matches -- a deny list that silently allows
/// everything -- so it is refused here, as `HAProxy` does ("error detected while parsing
/// ACL 'bad' : '-z' is not a valid ACL option").
///
/// # Errors
/// The first `acl` line that does not compile, with its proxy and ACL named.
pub fn validate_acls(config: &Config) -> Result<(), String> {
    let mut seen_ids: std::collections::HashSet<i32> = std::collections::HashSet::new();
    let mut has_unassigned = false;
    let mut check_uid = |uid: Option<i32>| -> Result<(), &'static str> {
        match uid {
            Some(-1) => {
                if has_unassigned || !seen_ids.insert(-1) {
                    return Err("the id is already used");
                }
            }
            Some(id) => {
                if !seen_ids.insert(id) {
                    return Err("the id is already used");
                }
            }
            None => has_unassigned = true,
        }
        Ok(())
    };
    let listens = config.listens.iter().map(|l| ("proxy", &l.name, &l.acls));
    let frontends = config.frontends.iter().map(|f| ("frontend", &f.name, &f.acls));
    let backends = config.backends.iter().map(|b| ("backend", &b.name, &b.acls));
    for (kind, name, acls) in listens.chain(frontends).chain(backends) {
        for rule in acls {
            let expr = alcyon_sample::Expr::parse_syntax(&rule.expr).map_err(|e| {
                format!("error detected in {kind} '{name}' while parsing ACL '{}' : {e}", rule.name)
            })?;
            check_uid(expr.unique_id).map_err(|e| {
                format!("error detected in {kind} '{name}' while parsing ACL '{}' : {e}", rule.name)
            })?;
        }
    }
    for r in &config.sample_refs {
        if let (true, Some(full)) = (r.acl, r.full.as_deref()) {
            let expr = alcyon_sample::Expr::parse_syntax(full).map_err(|e| {
                format!("error detected while parsing an '{}' condition : {e}", r.directive)
            })?;
            check_uid(expr.unique_id).map_err(|e| {
                format!("error detected while parsing an '{}' condition : {e}", r.directive)
            })?;
        }
    }
    Ok(())
}

/// Compiles every `log-format` and `unique-id-format` (`HAProxy`: "failed to parse
/// log-format : ..."). A frontend's log format is compiled whether or not it has somewhere
/// to log: `HAProxy` parses it on the `log-format` line and only warns "log format
/// ignored for frontend ... since it has no log address" afterwards (measured with
/// `haproxy -c`: a bad format is fatal without a `log` line too).
///
/// # Errors
/// The first format that does not compile.
pub fn validate_formats(
    config: &Config,
    registry: &Registry,
    line: &std::cell::Cell<Option<std::num::NonZeroU32>>,
    kind_cell: &std::cell::Cell<RuleErrorKind>,
) -> Result<(), String> {
    use crate::logfmt::{format_string, LogFormat};
    // `HAProxy` reports a bad `log-format`/`unique-id-format` as
    // `Parsing [<file>:<line>]: failed to parse <kind> : <text>.`, with the line of the
    // directive that wrote it and no proxy name.
    // `at` is the directive's line; a built-in format (`option httplog`) has none and
    // always compiles.
    let check_fmt = |kind: &str, at: Option<NonZeroU32>, e: String| {
        line.set(at);
        kind_cell.set(RuleErrorKind::Format);
        let e = crate::proxy_state::close_failed_expr(e);
        let stop = if e.ends_with('.') { "" } else { "." };
        format!("failed to parse {kind} : {e}{stop}")
    };
    let check = |what: &str, name: &str, kind: &str, fmt: &str| {
        LogFormat::check(fmt, registry).map_err(|e| format!("{what} '{name}': failed to parse {kind} : {e}"))
    };
    let sections = config
        .frontends
        .iter()
        .map(|f| (f.mode, &f.log_format, &f.unique_id_format, &f.error_log_format, &f.log_format_sd))
        .chain(config.listens.iter().map(|l| (l.mode, &l.log_format, &l.unique_id_format, &l.error_log_format, &l.log_format_sd)));
    for (mode, log_format, unique_id_format, error_log_format, log_format_sd) in sections {
        for (kind, fmt) in [("error-log-format", error_log_format), ("log-format-sd", log_format_sd)] {
            if let Some(f) = fmt {
                LogFormat::check(f, registry).map_err(|e| check_fmt(kind, Some(f.line), e))?;
            }
        }
        if let Some(spec) = log_format {
            let (fmt, at) = match spec {
                alcyon_config::LogFormatSpec::Custom(f) => (f.as_str(), Some(f.line)),
                _ => (format_string(spec, mode == alcyon_config::Mode::Http), None),
            };
            LogFormat::check(fmt, registry).map_err(|e| check_fmt("log-format", at, e))?;
        }
        if let Some(f) = unique_id_format {
            LogFormat::check(f, registry).map_err(|e| check_fmt("unique-id", Some(f.line), e))?;
        }
    }
    for b in &config.backends {
        if let Some(f) = &b.unique_id_format {
            LogFormat::check(f, registry).map_err(|e| check_fmt("unique-id", Some(f.line), e))?;
        }
    }
    for lp in &config.log_profiles {
        for (line, fmt) in &lp.format_strings {
            LogFormat::check(fmt, registry).map_err(|e| {
                format!("parsing [line {line}]: log-profile '{}': failed to parse logformat: {e}", lp.name)
            })?;
        }
    }
    // `set-proxy-v2-tlv-fmt`: each server's TLV formats are compiled when the server is
    // finalised, inherited `default-server` formats included: a bad one is fatal,
    // `'server <proxy>/<srv>' : <error>`. A section's `default-server` alone is never
    // compiled (no server to finalise), matching HAProxy.
    let tlv_sections = config
        .listens
        .iter()
        .map(|l| (&l.name, &l.servers, &l.server_extras))
        .chain(config.backends.iter().map(|b| (&b.name, &b.servers, &b.server_extras)));
    for (name, servers, extras) in tlv_sections {
        for (idx, tlvs) in &extras.ppv2_tlvs {
            let srv = &servers[*idx as usize].id;
            for tlv in tlvs {
                if tlv.fmt.is_empty() {
                    continue;
                }
                LogFormat::check_tlv(&tlv.fmt, registry)
                    .map_err(|e| format!("'server {name}/{srv}' : {e}"))?;
            }
        }
    }
    // `http-request capture ... id <n>` fills an existing request slot: a `declare
    // capture`, a `capture request header`, or another rule's (`check_http_req_capture`).
    let sections = config
        .frontends
        .iter()
        .map(|f| (&f.name, &f.http_req_rules, &f.req_header_captures))
        .chain(config.listens.iter().map(|l| (&l.name, &l.http_req_rules, &l.req_header_captures)));
    // Without `id` a rule takes a slot of its own, which only a proxy that receives
    // requests has (`parse_http_req_capture`).
    for b in &config.backends {
        if b.http_req_rules.iter().any(|r| matches!(r.action, alcyon_config::HttpReqAction::Capture { id: None, .. })) {
            return Err(format!(
                "error detected in backend '{0}' while parsing 'http-request capture' rule : proxy '{0}' has no frontend capability.",
                b.name
            ));
        }
    }
    // The same for `tcp-request content capture`, which has no `id` form.
    for b in &config.backends {
        if b.tcp_req_content_rules.iter().any(|r| matches!(r.action, alcyon_config::TcpReqContentAction::Capture { .. })) {
            return Err(format!("'tcp-request content capture' : proxy '{}' has no frontend capability", b.name));
        }
    }
    for (name, rules, caps) in sections {
        for r in rules {
            if let alcyon_config::HttpReqAction::Capture { id: Some(id), .. } = r.action {
                let slots = caps.len() + rules.iter().filter(|r| matches!(r.action, alcyon_config::HttpReqAction::Capture { id: None, .. })).count();
                if id >= slots {
                    return Err(format!("Proxy '{name}': unable to find capture id '{id}' referenced by http-request capture rule."));
                }
            }
        }
    }
    // `http-response capture ... id <n>` fills a response slot of the proxy that receives the
    // requests: a `declare capture response` or a `capture response header`. A backend's
    // rule names one of its frontend's, found only when a response comes back.
    let sections = config
        .frontends
        .iter()
        .map(|f| (&f.name, &f.http_res_rules, &f.http_after_res_rules, f.res_header_captures.len()))
        .chain(config.listens.iter().map(|l| (&l.name, &l.http_res_rules, &l.http_after_res_rules, l.res_header_captures.len())));
    for (name, rules, after, slots) in sections {
        // `http-after-response capture` is checked the same way and worded as `http-response`.
        let ids = rules
            .iter()
            .filter_map(|r| if let HttpResAction::Capture { id, .. } = r.action { Some(id) } else { None })
            .chain(after.iter().filter_map(|r| if let HttpAfterResAction::Capture { id, .. } = r.action { Some(id) } else { None }));
        for id in ids {
            if id >= slots {
                return Err(format!("Proxy '{name}': unable to find capture id '{id}' referenced by http-response capture rule."));
            }
        }
    }
    // `http-check send`: the `hdr` values, `uri-lf` and `body-lf` are log-formats
    // (`parse_tcpcheck_send_http`, "'%s' invalid log-format string").
    let checks = config
        .backends
        .iter()
        .map(|b| ("backend", &b.name, &b.http_checks))
        .chain(config.listens.iter().map(|l| ("proxy", &l.name, &l.http_checks)));
    for (what, name, actions) in checks {
        for act in actions {
            if let alcyon_config::ast::HttpCheckAction::SetVar { var_name, expr } = act {
                check_sample_expr(expr, registry)
                    .map_err(|e| format!("{what} '{name}': error detected while parsing http-check set-var({var_name}) : {e}"))?;
            }
            if let alcyon_config::ast::HttpCheckAction::Expect { pattern, status_code, on_success, on_error, .. } = act {
                // `HAProxy` parses the `status-code` expression at load (`sample_parse_expr`):
                // `'http-check expect' : error detected while parsing status-code expression : unknown fetch method 'bogus'.`
                if let Some(expr) = status_code {
                    let e = match check_sample_expr(expr, registry) {
                        Err(e) => e,
                        Ok(_) => match tcp_check_unavailable(leading_fetch(expr)) {
                            Some(part) => format!(
                                " fetch method '{expr}' extracts information from '{part}', none of \
                                 which is available here."
                            ),
                            None => String::new(),
                        },
                    };
                    if !e.is_empty() {
                        let mut e = e;
                        if !e.ends_with('.') {
                            e.push_str(".");
                        }
                        return Err(format!(
                            "{what} '{name}': error detected while parsing status-code expression : {e}"
                        ));
                    }
                }
                // `on-success` / `on-error` log-formats, after the token loop, before the
                // `pattern not found` refusal.
                for fmt in [on_success.as_deref(), on_error.as_deref()].into_iter().flatten() {
                    check_expect_fmt("http-check expect", fmt, registry)
                        .map_err(|e| format!("{what} '{name}': {e}"))?;
                }
                if pattern.is_none() {
                    return Err(format!("{what} '{name}': 'http-check expect' : pattern not found."));
                }
                use alcyon_config::ast::HttpCheckExpectPattern as P;
                let lfs: Vec<&str> = match pattern.as_ref().unwrap() {
                    P::StringLf(t) => vec![t.as_str()],
                    P::Hdr { name, value, .. } => [Some(name), value.as_ref()]
                        .into_iter()
                        .flatten()
                        .filter(|p| p.lf)
                        .map(|p| p.text.as_str())
                        .collect(),
                    _ => Vec::new(),
                };
                for f in lfs {
                    check(what, name, "http-check expect", f)?;
                }
            }
            if let alcyon_config::ast::HttpCheckAction::Send { uri, uri_lf, headers, body, body_lf, .. } = act {
                for (_, v) in headers {
                    check(what, name, "http-check send hdr", v)?;
                }
                if let (Some(u), true) = (uri, *uri_lf) {
                    check(what, name, "http-check send uri-lf", u)?;
                }
                if let (Some(b), true) = (body, *body_lf) {
                    check(what, name, "http-check send body-lf", b)?;
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Each case measured with `haproxy -c` as `http-request set-var(txn.x) <expr>` (or
    /// `sc-set-gpt0(0) <value>`), `HAProxy` 3.5-dev8-885761-29, 2026-10-03.
    #[test]
    fn names_are_resolved_as_haproxy_resolves_them() {
        let reg = Registry::new();
        assert_eq!(check_sample_expr("src", &reg), Ok(()));
        assert_eq!(check_sample_expr("req.hdr(x-a,1),lower", &reg), Ok(()));
        assert_eq!(check_sample_expr("str(a),,lower", &reg), Ok(()));
        assert_eq!(check_sample_expr("nosuch", &reg), Err("unknown fetch method 'nosuch'".into()));
        assert_eq!(check_sample_expr("hdr_beg(host)", &reg), Err("unknown fetch method 'hdr_beg'".into()));
        assert_eq!(check_sample_expr("src,lowr", &reg), Err("unknown converter 'lowr'".into()));
        // As the text reaches here when the quotes survive tokenizing: the quoted space and
        // comma are inside the argument (`haproxy -c` on `str('a b'),lowr`: unknown converter).
        assert_eq!(check_sample_expr("str('a b'),lowr", &reg), Err("unknown converter 'lowr'".into()));
        assert_eq!(check_sample_expr("%[src]", &reg), Err("missing fetch method".into()));
        assert_eq!(check_int_or_expr("-1", &reg), Ok(()));
        assert_eq!(check_int_or_expr("0x10", &reg), Err("unknown fetch method '0x10'".into()));
    }

    /// The `on-success` / `on-error` refusal text: `parse_tcpcheck_expect` wraps the
    /// log-format error in `'<directive>' : '<fmt>' invalid log-format string (<inner>).`,
    /// and the sample-expression error is rewritten to HAProxy's `<sample]>` form.
    #[test]
    fn expect_log_format_refusal_text_matches_haproxy() {
        let reg = Registry::new();
        assert_eq!(
            check_expect_fmt("tcp-check expect", "%[bogus]", &reg),
            Err("'tcp-check expect' : '%[bogus]' invalid log-format string (failed to parse sample expression <bogus]> : unknown fetch method 'bogus').".into())
        );
        assert_eq!(
            check_expect_fmt("http-check expect", "%[ssl_fc]", &reg),
            Err("'http-check expect' : '%[ssl_fc]' invalid log-format string (sample fetch <ssl_fc> may not be reliably used here because it needs 'client-side connection' which is not available here).".into())
        );
        assert_eq!(check_expect_fmt("tcp-check expect", "ok", &reg), Ok(()));
    }
}
