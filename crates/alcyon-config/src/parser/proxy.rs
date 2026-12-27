// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

use std::collections::HashMap;

use super::*;
use crate::ast::{HttpMode, HttpRestrictReqHdrNames};
use crate::ast::global::WarnStyle;

// `http-send-name-header <header>`: the request header in which the target server's name is
// sent to the server. The name is stored as written (Alcyon keeps header case as configured,
// unlike HAProxy which lowercases it); the forbidden-name check below is case-insensitive,
// matching HAProxy's `strcasecmp`.
pub(crate) fn parse_send_name_header(tokens: &[Token], kw: &Token) -> Result<String, ConfigError> {
    let name = tokens
        .get(1)
        .map(|t| t.text.as_str())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ConfigError::new(kw.line, kw.col, "'http-send-name-header' requires a header string."))?;
    if name.eq_ignore_ascii_case("host")
        || name.eq_ignore_ascii_case("content-length")
        || name.eq_ignore_ascii_case("transfer-encoding")
        || name.eq_ignore_ascii_case("connection")
    {
        return Err(ConfigError::new(
            kw.line,
            kw.col,
            format!("'{}' cannot be used as header name for 'http-send-name-header' directive.", name),
        ));
    }
    Ok(name.to_string())
}

/// `filter bwlim-in|bwlim-out <name> default-limit <size> default-period <time> [min-size <size>]`:
/// the per-stream bandwidth filter (C0383). Only the per-stream mode is taken; the
/// shared mode (`key`/`table`) and every other filter type are refused by name.
fn parse_filter(filters: &mut Vec<BwlimFilter>, proxy_name: &str, tokens: &[Token], kw: &Token) -> Result<(), ConfigError> {
    let Some(kind) = tokens.get(1) else {
        return Err(ConfigError::new(kw.line, kw.col, "'filter' expects a filter type."));
    };
    let direction = match kind.text.as_str() {
        "bwlim-in" => BwlimDirection::In,
        "bwlim-out" => BwlimDirection::Out,
        other => {
            return Err(ConfigError::new(
                kind.line,
                kind.col,
                format!("'filter {other}' is not supported by Alcyon (only spoe in frontends, and bwlim-in and bwlim-out in per-stream mode)"),
            ))
        }
    };
    let Some(name) = tokens.get(2) else {
        return Err(ConfigError::new(kind.line, kind.col, format!("'filter {}' expects a filter name.", kind.text)));
    };
    if filters.iter().any(|f| f.name == name.text) {
        return Err(ConfigError::new(
            name.line,
            name.col,
            format!("'filter' : bwlim filter '{}' already declared for proxy '{proxy_name}'", name.text),
        ));
    }
    let fail = |at: &Token, msg: String| ConfigError::new(at.line, at.col, msg);
    let mut default_limit = None;
    let mut default_period_ms = None;
    let mut min_size = 0;
    let mut i = 3;
    while let Some(t) = tokens.get(i) {
        let Some(value) = tokens.get(i + 1) else {
            return Err(fail(t, format!("'filter {}' : <{}> option expects a value.", kind.text, t.text)));
        };
        match t.text.as_str() {
            "default-limit" => {
                default_limit = Some(super::rules_http::parse_size_u32(&value.text).map_err(|m| {
                    fail(
                        value,
                        format!(
                            "'filter' : '{}' : <default-limit> : invalid size value or unknown fetch method '{}'. {m}",
                            kind.text, value.text
                        ),
                    )
                })?);
            }
            "default-period" => {
                default_period_ms = Some(super::rules_http::parse_time_ms(&value.text).map_err(|m| {
                    fail(value, format!("'filter' : '{}' : <default-period> : {m}", kind.text))
                })?);
            }
            "min-size" => {
                min_size = super::rules_http::parse_size_u32(&value.text)
                    .map_err(|m| fail(value, format!("'{}' : invalid value for option 'min-size' ({})", kind.text, m.trim_end_matches('.'))))?;
            }
            "key" | "table" | "limit" | "period" => {
                return Err(fail(
                    t,
                    format!(
                        "'filter {}' : the shared mode (key/table) is not supported by Alcyon (per-stream mode only)",
                        kind.text
                    ),
                ))
            }
            other => {
                return Err(fail(t, format!("'filter {}' : unknown keyword '{other}'.", kind.text)))
            }
        }
        i += 2;
    }
    // `HAProxy` reads a 0 as an option that was not given at all, and names the period
    // first when both are missing.
    let Some(default_period_ms) = default_period_ms.filter(|v| *v > 0) else {
        return Err(ConfigError::new(kw.line, kw.col, format!("'filter' : '{}' : <default-period> option is missing", kind.text)));
    };
    let Some(default_limit) = default_limit.filter(|v| *v > 0) else {
        return Err(ConfigError::new(kw.line, kw.col, format!("'filter' : '{}' : <default-limit> option is missing", kind.text)));
    };
    filters.push(BwlimFilter { direction, name: name.text.clone(), default_limit, default_period_ms, min_size });
    Ok(())
}

pub(crate) fn parse_listen_header(
    tokens: &[Token],
    kw: &Token,
    named_defaults: &HashMap<String, DefaultsSection>,
    current_defaults: Option<&DefaultsSection>,
    current_email_alert: &EmailAlert,
    named_email_alerts: &HashMap<String, EmailAlert>,
) -> Result<ListenSection, ConfigError> {
    if tokens.len() < 2 || tokens[1].text.is_empty() {
        return Err(ConfigError::new(
            kw.line,
            kw.col,
            "<listen> expects <id> as argument.",
        ));
    }

    let id = tokens[1].text.clone();
    let (defaults, email_alert, rest_idx) = if tokens.len() >= 3 && tokens[2].text == "from" {
        if tokens.len() < 4 || tokens[3].text.is_empty() {
            return Err(ConfigError::new(tokens[2].line, tokens[2].col, "'from' expects a defaults section name".to_string()));
        }
        let def_name = &tokens[3].text;
        let def = named_defaults.get(def_name).ok_or_else(|| {
            ConfigError::new(tokens[3].line, tokens[3].col, format!("defaults section '{def_name}' not found for listen '{id}'."))
        })?;
        (Some(def), named_email_alerts.get(def_name).cloned().unwrap_or_default(), 4)
    } else {
        (current_defaults, current_email_alert.clone(), 2)
    };

    if tokens.len() > rest_idx && !tokens[rest_idx].text.is_empty() {
        return Err(ConfigError::new(
            tokens[rest_idx].line,
            tokens[rest_idx].col,
            "please use the 'bind' keyword for listening addresses.",
        ));
    }
    let addr = SocketAddr::from(([0, 0, 0, 0], 0));
    let mut accept_proxy = false;
    let mut accept_proxy_v2 = false;

    if let Some(extra_tokens) = tokens.get(rest_idx + 1..) {
        for tok in extra_tokens {
            if tok.text == "accept-proxy" {
                accept_proxy = true;
            } else if tok.text == "accept-proxy-v2" {
                accept_proxy = true;
                accept_proxy_v2 = true;
            }
        }
    }

    let mode = defaults.and_then(|d| d.mode).unwrap_or(Mode::Tcp);
    let timeouts = defaults.map_or_else(TimeoutConfig::default, |d| d.timeouts);

    Ok(ListenSection {
        email_alert,
        httpchk: defaults.and_then(|d| d.httpchk.clone()),
        httpchk_own: false,
        clitcpka: defaults.is_some_and(|d| d.clitcpka),
        clitcpka_cnt: defaults.map_or(0, |d| d.clitcpka_cnt),
        clitcpka_idle: defaults.map_or(0, |d| d.clitcpka_idle),
        clitcpka_intvl: defaults.map_or(0, |d| d.clitcpka_intvl),
        srvtcpka: defaults.is_some_and(|d| d.srvtcpka),
        srvtcpka_cnt: defaults.map_or(0, |d| d.srvtcpka_cnt),
        srvtcpka_idle: defaults.map_or(0, |d| d.srvtcpka_idle),
        srvtcpka_intvl: defaults.map_or(0, |d| d.srvtcpka_intvl),
        proto_check: defaults.and_then(|d| d.proto_check.clone()),
        http_checks: defaults.map_or_else(Vec::new, |d| d.http_checks.clone()),
        http_check_own: false,
        tcp_checks: defaults.map_or_else(Vec::new, |d| d.tcp_checks.clone()),
        tcp_check: defaults.is_some_and(|d| d.tcp_check),
        name: id,
        addr,
        binds: Vec::new(),
        mode,
        disabled: defaults.is_some_and(|d| d.disabled),
        be_unpublished: false,
        id: None,
        guid: None,
        description: None,
        cookie: defaults.and_then(|d| d.cookie.clone()),
        persist_rules: Vec::new(),
        rdp_cookie_name: defaults.and_then(|d| d.rdp_cookie_name.clone()),
        contimeout: timeouts.connect,
        clitimeout: timeouts.client,
        srvtimeout: timeouts.server,
        timeouts,
        retries: defaults.and_then(|d| d.retries).unwrap_or(3),
        load_server_state: defaults.and_then(|d| d.load_server_state).unwrap_or_default(),
        server_state_file_name: None,
        dynamic_cookie_key: None,
        retry_on: defaults.and_then(|d| d.retry_on).unwrap_or(crate::ast::RE_CONN_FAILED),
        redisp: defaults.map_or(false, |d| d.redisp),
        redisp_after: defaults.map_or(-1, |d| if d.redisp { d.redisp_after } else { -1 }),
        maxconn: defaults.and_then(|d| d.maxconn).unwrap_or(0),
        fullconn: defaults.and_then(|d| d.fullconn),
        max_session_srv_conns: defaults.and_then(|d| d.max_session_srv_conns),
        backlog: defaults.and_then(|d| d.backlog).unwrap_or(0),
        dispatch: None,
        default_server: defaults.and_then(|d| d.default_server.clone()),
        use_servers: Vec::new(),
        servers: Vec::new(),
        server_extras: ServerExtras { proxy_source: defaults.and_then(|d| d.source), ..ServerExtras::default() },
        named_default_servers: std::collections::HashMap::new(),
        logs: defaults.map_or_else(Vec::new, |d| d.logs.clone()),
        log_tag: defaults.and_then(|d| d.log_tag.clone()),
        log_global: defaults.map_or(false, |d| d.log_global),
        log_format: defaults.and_then(|d| d.log_format.clone()),
        unique_id_format: defaults.and_then(|d| d.unique_id_format.clone()),
        error_log_format: defaults.and_then(|d| d.error_log_format.clone()),
        log_format_sd: defaults.and_then(|d| d.log_format_sd.clone()),
        log_steps: None,
        unique_id_header: defaults.and_then(|d| d.unique_id_header.clone()),
        send_name_header: defaults.and_then(|d| d.send_name_header.clone()),
        req_header_captures: Vec::new(),
        res_header_captures: Vec::new(),
        cookie_capture: None,
        log_health_checks: defaults.map_or(false, |d| d.log_health_checks),
        buffer_request: defaults.is_some_and(|d| d.buffer_request),
        use_proxy_header: defaults.is_some_and(|d| d.use_proxy_header),
        abortonclose: defaults.and_then(|d| d.abortonclose),
        idle_close_on_response: defaults.and_then(|d| d.idle_close_on_response),
        nolinger: defaults.and_then(|d| d.nolinger),
        http_pretend_keepalive: defaults.and_then(|d| d.http_pretend_keepalive),
        h1_adjust: defaults.map_or(0, |d| d.h1_adjust),
        http_mode: defaults.map_or(HttpMode::KeepAlive, |d| d.http_mode),
        restrict_req_hdr_names: defaults.map_or(HttpRestrictReqHdrNames::Preserve, |d| d.restrict_req_hdr_names),
        persist: defaults.is_some_and(|d| d.persist),
        checkcache: defaults.is_some_and(|d| d.checkcache),
        prefer_last_server: defaults.is_some_and(|d| d.prefer_last_server),
        max_keep_alive_queue: defaults.and_then(|d| d.max_keep_alive_queue),
        rate_limit_sessions: defaults.and_then(|d| d.rate_limit_sessions),
        inherited_rate_limit_sessions: defaults.and_then(|d| d.rate_limit_sessions),
        dontlognull: defaults.is_some_and(|d| d.dontlognull),
        socket_stats: defaults.is_some_and(|d| d.socket_stats),
        http_ignore_probes: defaults.is_some_and(|d| d.http_ignore_probes),
        disable_h2_upgrade: defaults.is_some_and(|d| d.disable_h2_upgrade),
        log_opts: defaults.map_or(0, |d| d.log_opts),
        cliexp: Vec::new(),
        srvexp: Vec::new(),
        acls: Vec::new(),
        use_backends: Vec::new(),
        force_be_switch: Vec::new(),
        monitor_fail: Vec::new(),
        monitor_uri: defaults.and_then(|d| d.monitor_uri.clone()),
        default_backend: defaults.and_then(|d| d.default_backend.clone()),
        balance: defaults.and_then(|d| d.balance).unwrap_or_default(),
        balance_uri: defaults.map(|d| d.balance_uri).unwrap_or_default(),
        allbackups: defaults.is_some_and(|d| d.allbackups),
        stick_table: None,
        bwlim_filters: Vec::new(),
        stick_rules: Vec::new(),
        tcp_req_inspect_delay: defaults.and_then(|d| d.tcp_req_inspect_delay),
        tcp_req_conn_rules: defaults.map_or_else(Vec::new, |d| d.tcp_req_conn_rules.clone()),
        tcp_req_session_rules: defaults.map_or_else(Vec::new, |d| d.tcp_req_session_rules.clone()),
        tcp_req_content_rules: defaults.map_or_else(Vec::new, |d| d.tcp_req_content_rules.clone()),
        tcp_res_inspect_delay: defaults.and_then(|d| d.tcp_res_inspect_delay),
        tcp_res_content_rules: defaults.map_or_else(Vec::new, |d| d.tcp_res_content_rules.clone()),
        http_req_rules: defaults.map_or_else(Vec::new, |d| d.http_req_rules.clone()),
        http_res_rules: defaults.map_or_else(Vec::new, |d| d.http_res_rules.clone()),
        http_after_res_rules: defaults.map_or_else(Vec::new, |d| d.http_after_res_rules.clone()),
        accept_proxy,
        accept_proxy_v2,
        http_reuse: defaults.and_then(|d| d.http_reuse),
        hash_type: defaults.and_then(|d| d.hash_type),
        hash_preserve_affinity: None,
        hash_balance_factor: defaults.map_or(0, |d| d.hash_balance_factor),
        forwardfor: defaults.and_then(|d| d.forwardfor.clone()),
        forwardfor_if_none: defaults.is_some_and(|d| d.forwardfor_if_none),
        forwardfor_header_name: defaults.and_then(|d| d.forwardfor_header_name.clone()),
        forwarded: defaults.and_then(|d| d.forwarded.clone()),
        originalto: defaults.and_then(|d| d.originalto.clone()),
        originalto_header_name: defaults.and_then(|d| d.originalto_header_name.clone()),
        stats: defaults.map_or_else(StatsConfig::default, |d| d.stats.inherited()),
        error_files: defaults.map_or_else(HashMap::new, |d| d.error_files.clone()),
        error_replies: defaults.map_or_else(HashMap::new, |d| d.error_replies.clone()),
    })
}

pub(crate) fn parse_frontend_header(
    tokens: &[Token],
    kw: &Token,
    named_defaults: &HashMap<String, DefaultsSection>,
    current_defaults: Option<&DefaultsSection>,
    current_email_alert: &EmailAlert,
    named_email_alerts: &HashMap<String, EmailAlert>,
) -> Result<FrontendSection, ConfigError> {
    if tokens.len() < 2 || tokens[1].text.is_empty() {
        return Err(ConfigError::new(
            kw.line,
            kw.col,
            "<frontend> expects <id> as argument.",
        ));
    }

    let id = tokens[1].text.clone();
    let (defaults, email_alert, rest_idx) = if tokens.len() >= 3 && tokens[2].text == "from" {
        if tokens.len() < 4 || tokens[3].text.is_empty() {
            return Err(ConfigError::new(tokens[2].line, tokens[2].col, "'from' expects a defaults section name".to_string()));
        }
        let def_name = &tokens[3].text;
        let def = named_defaults.get(def_name).ok_or_else(|| {
            ConfigError::new(tokens[3].line, tokens[3].col, format!("defaults section '{def_name}' not found for frontend '{id}'."))
        })?;
        (Some(def), named_email_alerts.get(def_name).cloned().unwrap_or_default(), 4)
    } else {
        (current_defaults, current_email_alert.clone(), 2)
    };

    if tokens.len() > rest_idx && !tokens[rest_idx].text.is_empty() {
        return Err(ConfigError::new(tokens[rest_idx].line, tokens[rest_idx].col, "please use the 'bind' keyword for listening addresses.".to_string()));
    }

    let mode = defaults.and_then(|d| d.mode).unwrap_or(Mode::Tcp);
    let timeouts = defaults.map_or_else(TimeoutConfig::default, |d| d.timeouts);

    Ok(FrontendSection {
        email_alert,
        name: id,
        clitcpka: defaults.is_some_and(|d| d.clitcpka),
        clitcpka_cnt: defaults.map_or(0, |d| d.clitcpka_cnt),
        clitcpka_idle: defaults.map_or(0, |d| d.clitcpka_idle),
        clitcpka_intvl: defaults.map_or(0, |d| d.clitcpka_intvl),
        bind: None,
        binds: Vec::new(),
        mode,
        disabled: defaults.is_some_and(|d| d.disabled),
        id: None,
        guid: None,
        description: None,
        clitimeout: timeouts.client,
        timeouts,
        maxconn: defaults.and_then(|d| d.maxconn).unwrap_or(0),
        rate_limit_sessions: defaults.and_then(|d| d.rate_limit_sessions),
        inherited_rate_limit_sessions: defaults.and_then(|d| d.rate_limit_sessions),
        spoe_filters: Vec::new(),
        max_session_srv_conns: defaults.and_then(|d| d.max_session_srv_conns),
        backlog: defaults.and_then(|d| d.backlog).unwrap_or(0),
        default_backend: defaults.and_then(|d| d.default_backend.clone()),
        use_backends: Vec::new(),
        force_be_switch: Vec::new(),
        monitor_fail: Vec::new(),
        monitor_uri: defaults.and_then(|d| d.monitor_uri.clone()),
        acls: Vec::new(),
        cliexp: Vec::new(),
        logs: defaults.map_or_else(Vec::new, |d| d.logs.clone()),
        log_tag: defaults.and_then(|d| d.log_tag.clone()),
        log_global: defaults.map_or(false, |d| d.log_global),
        log_format: defaults.and_then(|d| d.log_format.clone()),
        unique_id_format: defaults.and_then(|d| d.unique_id_format.clone()),
        error_log_format: defaults.and_then(|d| d.error_log_format.clone()),
        log_format_sd: defaults.and_then(|d| d.log_format_sd.clone()),
        log_steps: None,
        unique_id_header: defaults.and_then(|d| d.unique_id_header.clone()),
        send_name_header: defaults.and_then(|d| d.send_name_header.clone()),
        req_header_captures: Vec::new(),
        res_header_captures: Vec::new(),
        cookie_capture: None,
        log_health_checks: defaults.map_or(false, |d| d.log_health_checks),
        buffer_request: defaults.is_some_and(|d| d.buffer_request),
        use_proxy_header: defaults.is_some_and(|d| d.use_proxy_header),
        http_mode: defaults.map_or(HttpMode::KeepAlive, |d| d.http_mode),
        restrict_req_hdr_names: defaults.map_or(HttpRestrictReqHdrNames::Preserve, |d| d.restrict_req_hdr_names),
        idle_close_on_response: defaults.and_then(|d| d.idle_close_on_response),
        dontlognull: defaults.is_some_and(|d| d.dontlognull),
        socket_stats: defaults.is_some_and(|d| d.socket_stats),
        http_ignore_probes: defaults.is_some_and(|d| d.http_ignore_probes),
        disable_h2_upgrade: defaults.is_some_and(|d| d.disable_h2_upgrade),
        h1_adjust: defaults.map_or(0, |d| d.h1_adjust & (crate::ast::H1_ADJ_CLIENT | crate::ast::H1_DROP_RES_TRAILERS)),
        abortonclose: defaults.and_then(|d| d.abortonclose),
        nolinger: defaults.and_then(|d| d.nolinger),
        http_pretend_keepalive: defaults.and_then(|d| d.http_pretend_keepalive),
        log_opts: defaults.map_or(0, |d| d.log_opts),
        stick_table: None,
        bwlim_filters: Vec::new(),
        stick_rules: Vec::new(),
        tcp_req_inspect_delay: defaults.and_then(|d| d.tcp_req_inspect_delay),
        tcp_req_conn_rules: defaults.map_or_else(Vec::new, |d| d.tcp_req_conn_rules.clone()),
        tcp_req_session_rules: defaults.map_or_else(Vec::new, |d| d.tcp_req_session_rules.clone()),
        tcp_req_content_rules: defaults.map_or_else(Vec::new, |d| d.tcp_req_content_rules.clone()),
        http_req_rules: defaults.map_or_else(Vec::new, |d| d.http_req_rules.clone()),
        http_res_rules: defaults.map_or_else(Vec::new, |d| d.http_res_rules.clone()),
        http_after_res_rules: defaults.map_or_else(Vec::new, |d| d.http_after_res_rules.clone()),
        accept_proxy: false,
        accept_proxy_v2: false,
        forwardfor: defaults.and_then(|d| d.forwardfor.clone()),
        forwardfor_if_none: defaults.is_some_and(|d| d.forwardfor_if_none),
        forwardfor_header_name: defaults.and_then(|d| d.forwardfor_header_name.clone()),
        originalto: defaults.and_then(|d| d.originalto.clone()),
        originalto_header_name: defaults.and_then(|d| d.originalto_header_name.clone()),
        stats: defaults.map_or_else(StatsConfig::default, |d| d.stats.inherited()),
        error_files: defaults.map_or_else(HashMap::new, |d| d.error_files.clone()),
        error_replies: defaults.map_or_else(HashMap::new, |d| d.error_replies.clone()),
    })
}

pub(crate) fn parse_backend_header(
    tokens: &[Token],
    kw: &Token,
    named_defaults: &HashMap<String, DefaultsSection>,
    current_defaults: Option<&DefaultsSection>,
    current_email_alert: &EmailAlert,
    named_email_alerts: &HashMap<String, EmailAlert>,
) -> Result<BackendSection, ConfigError> {
    if tokens.len() < 2 || tokens[1].text.is_empty() {
        return Err(ConfigError::new(
            kw.line,
            kw.col,
            "<backend> expects <id> as argument.",
        ));
    }

    let id = tokens[1].text.clone();
    let (defaults, email_alert, rest_idx) = if tokens.len() >= 3 && tokens[2].text == "from" {
        if tokens.len() < 4 || tokens[3].text.is_empty() {
            return Err(ConfigError::new(tokens[2].line, tokens[2].col, "'from' expects a defaults section name".to_string()));
        }
        let def_name = &tokens[3].text;
        let def = named_defaults.get(def_name).ok_or_else(|| {
            ConfigError::new(tokens[3].line, tokens[3].col, format!("defaults section '{def_name}' not found for backend '{id}'."))
        })?;
        (Some(def), named_email_alerts.get(def_name).cloned().unwrap_or_default(), 4)
    } else {
        (current_defaults, current_email_alert.clone(), 2)
    };

    if tokens.len() > rest_idx && !tokens[rest_idx].text.is_empty() {
        return Err(ConfigError::new(tokens[rest_idx].line, tokens[rest_idx].col, format!("'backend' cannot handle unexpected argument '{}'.", tokens[rest_idx].text)));
    }
    let mut backend = backend_from_parts(id, defaults, None, None);
    backend.email_alert = email_alert;
    Ok(backend)
}

/// Builds a [`BackendSection`] inheriting from `defaults`, optionally overriding `mode` and
/// setting `guid`, reusing the same inheritance rules as [`parse_backend_header`].
#[must_use]
pub fn backend_from_defaults(
    name: &str,
    defaults: &DefaultsSection,
    mode: Option<Mode>,
    guid: Option<&str>,
) -> BackendSection {
    backend_from_parts(
        name.to_string(),
        Some(defaults),
        mode,
        guid.map(Box::<str>::from),
    )
}

fn backend_from_parts(
    name: String,
    defaults: Option<&DefaultsSection>,
    mode_override: Option<Mode>,
    guid: Option<Box<str>>,
) -> BackendSection {
    let mode = mode_override.or_else(|| defaults.and_then(|d| d.mode)).unwrap_or(Mode::Tcp);
    let timeouts = defaults.map_or_else(TimeoutConfig::default, |d| d.timeouts);
    // `DefaultsSection` does not carry `email_alert`; the effective value is supplied by the
    // caller that knows which defaults section applies (see `parse_backend_header`).
    let email_alert = EmailAlert::default();

    BackendSection {
        email_alert,
        httpchk: defaults.and_then(|d| d.httpchk.clone()),
        httpchk_own: false,
        srvtcpka: defaults.is_some_and(|d| d.srvtcpka),
        srvtcpka_cnt: defaults.map_or(0, |d| d.srvtcpka_cnt),
        srvtcpka_idle: defaults.map_or(0, |d| d.srvtcpka_idle),
        srvtcpka_intvl: defaults.map_or(0, |d| d.srvtcpka_intvl),
        proto_check: defaults.and_then(|d| d.proto_check.clone()),
        http_checks: defaults.map_or_else(Vec::new, |d| d.http_checks.clone()),
        http_check_own: false,
        tcp_checks: defaults.map_or_else(Vec::new, |d| d.tcp_checks.clone()),
        tcp_check: defaults.is_some_and(|d| d.tcp_check),
        name,
        logs: defaults.map_or_else(Vec::new, |d| d.logs.clone()),
        log_tag: defaults.and_then(|d| d.log_tag.clone()),
        log_global: defaults.map_or(false, |d| d.log_global),
        log_format: defaults.and_then(|d| d.log_format.clone()),
        log_steps: None,
        unique_id_format: defaults.and_then(|d| d.unique_id_format.clone()),
        unique_id_header: defaults.and_then(|d| d.unique_id_header.clone()),
        send_name_header: defaults.and_then(|d| d.send_name_header.clone()),
        log_health_checks: defaults.map_or(false, |d| d.log_health_checks),
        buffer_request: defaults.is_some_and(|d| d.buffer_request),
        abortonclose: defaults.and_then(|d| d.abortonclose),
        nolinger: defaults.and_then(|d| d.nolinger),
        http_pretend_keepalive: defaults.and_then(|d| d.http_pretend_keepalive),
        h1_adjust: defaults.map_or(0, |d| d.h1_adjust & (crate::ast::H1_ADJ_SERVER | crate::ast::H1_DROP_REQ_TRAILERS)),
        http_mode: defaults.map_or(HttpMode::KeepAlive, |d| d.http_mode),
        restrict_req_hdr_names: defaults.map_or(HttpRestrictReqHdrNames::Preserve, |d| d.restrict_req_hdr_names),
        persist: defaults.is_some_and(|d| d.persist),
        checkcache: defaults.is_some_and(|d| d.checkcache),
        mode,
        disabled: defaults.is_some_and(|d| d.disabled),
        be_unpublished: false,
        id: None,
        guid,
        description: None,
        balance: defaults.and_then(|d| d.balance).unwrap_or_default(),
        balance_uri: defaults.map(|d| d.balance_uri).unwrap_or_default(),
        allbackups: defaults.is_some_and(|d| d.allbackups),
        fullconn: defaults.and_then(|d| d.fullconn),
        cookie: defaults.and_then(|d| d.cookie.clone()),
        persist_rules: Vec::new(),
        rdp_cookie_name: defaults.and_then(|d| d.rdp_cookie_name.clone()),
        contimeout: timeouts.connect,
        srvtimeout: timeouts.server,
        timeouts,
        retries: defaults.and_then(|d| d.retries).unwrap_or(3),
        load_server_state: defaults.and_then(|d| d.load_server_state).unwrap_or_default(),
        server_state_file_name: None,
        dynamic_cookie_key: None,
        retry_on: defaults.and_then(|d| d.retry_on).unwrap_or(crate::ast::RE_CONN_FAILED),
        redisp: defaults.map_or(false, |d| d.redisp),
        redisp_after: defaults.map_or(-1, |d| if d.redisp { d.redisp_after } else { -1 }),
        dispatch: None,
        default_server: defaults.and_then(|d| d.default_server.clone().map(Box::new)),
        use_servers: Vec::new(),
        servers: Vec::new(),
        server_extras: ServerExtras { proxy_source: defaults.and_then(|d| d.source), ..ServerExtras::default() },
        named_default_servers: std::collections::HashMap::new(),
        srvexp: Vec::new(),
        acls: Vec::new(),
        stick_table: None,
        bwlim_filters: Vec::new(),
        stick_rules: Vec::new(),
        tcp_req_inspect_delay: defaults.and_then(|d| d.tcp_req_inspect_delay),
        tcp_req_content_rules: defaults.map_or_else(Vec::new, |d| d.tcp_req_content_rules.clone()),
        tcp_res_inspect_delay: defaults.and_then(|d| d.tcp_res_inspect_delay),
        tcp_res_content_rules: defaults.map_or_else(Vec::new, |d| d.tcp_res_content_rules.clone()),
        http_req_rules: defaults.map_or_else(Vec::new, |d| d.http_req_rules.clone()),
        http_res_rules: defaults.map_or_else(Vec::new, |d| d.http_res_rules.clone()),
        http_after_res_rules: defaults.map_or_else(Vec::new, |d| d.http_after_res_rules.clone()),
        http_reuse: defaults.and_then(|d| d.http_reuse),
        prefer_last_server: defaults.is_some_and(|d| d.prefer_last_server),
        max_keep_alive_queue: defaults.and_then(|d| d.max_keep_alive_queue),
        rate_limit_sessions: defaults.and_then(|d| d.rate_limit_sessions),
        inherited_rate_limit_sessions: defaults.and_then(|d| d.rate_limit_sessions),
        hash_type: defaults.and_then(|d| d.hash_type),
        hash_preserve_affinity: None,
        hash_balance_factor: defaults.map_or(0, |d| d.hash_balance_factor),
        forwardfor: defaults.and_then(|d| d.forwardfor.clone()),
        forwardfor_if_none: defaults.is_some_and(|d| d.forwardfor_if_none),
        forwardfor_header_name: defaults.and_then(|d| d.forwardfor_header_name.clone()),
        forwarded: defaults.and_then(|d| d.forwarded.clone()),
        originalto: defaults.and_then(|d| d.originalto.clone()),
        originalto_header_name: defaults.and_then(|d| d.originalto_header_name.clone()),
        stats: defaults.map_or_else(StatsConfig::default, |d| d.stats.inherited()),
        error_files: defaults.map_or_else(HashMap::new, |d| d.error_files.clone()),
        error_replies: defaults.map_or_else(HashMap::new, |d| d.error_replies.clone()),
    }
}

/// First invalid character in a proxy/GUID identifier (`HAProxy` `invalid_char`: only ASCII
/// alphanumeric, `.`, `:`, `_`, `-` are allowed).
#[must_use]
pub fn invalid_name_char(name: &str) -> Option<char> {
    name.bytes()
        .find(|&b| !b.is_ascii_alphanumeric() && !matches!(b, b'.' | b':' | b'_' | b'-'))
        .map(char::from)
}

/// Validates a GUID string (`guid_is_valid_fmt` in `src/guid.c`: 1..=127 valid name characters).
///
/// # Errors
/// Returns `HAProxy`'s `"invalid length"` or `"invalid character '<c>'"` description.
pub fn validate_guid_fmt(uid: &str) -> Result<(), String> {
    if uid.is_empty() || uid.len() > 127 {
        return Err("invalid length".to_string());
    }
    if let Some(c) = invalid_name_char(uid) {
        return Err(format!("invalid character '{c}'"));
    }
    Ok(())
}

fn parse_proxy_guid(guid: &mut Option<Box<str>>, tokens: &[Token], kw: &Token) -> Result<(), ConfigError> {
    let Some(arg) = tokens.get(1).filter(|t| !t.text.is_empty()) else {
        return Err(ConfigError::new(kw.line, kw.col, "'guid' : expects an argument"));
    };
    validate_guid_fmt(&arg.text).map_err(|e| ConfigError::new(arg.line, arg.col, format!("'guid': {e}")))?;
    *guid = Some(arg.text.as_str().into());
    Ok(())
}

/// `id <n>` in a proxy section (`cfg_parse_listen`, `src/cfgparse-listen.c`). `HAProxy`
/// reads it with `atol` into an `int`, so anything that does not come out above zero,
/// words and values past `i32::MAX` included, is "custom id has to be > 0".
fn parse_proxy_id(id: &mut Option<u32>, tokens: &[Token], kw: &Token) -> Result<(), ConfigError> {
    let Some(arg) = tokens.get(1).filter(|t| !t.text.is_empty()) else {
        return Err(ConfigError::new(kw.line, kw.col, "'id' expects an integer argument."));
    };
    let digits: String = arg.text.trim_start().chars().take_while(char::is_ascii_digit).collect();
    // `atol`, then the `int` it is stored in.
    let value = digits.parse::<i64>().map_or(0, |v| i64::from(v as i32));
    if value <= 0 {
        return Err(ConfigError::new(arg.line, arg.col, "custom id has to be > 0."));
    }
    *id = u32::try_from(value).ok();
    Ok(())
}

#[allow(clippy::too_many_lines)]
pub(crate) fn parse_listen_directive(
    proxy: &mut ListenSection,
    tokens: &[Token],
    kw: &Token,
    others: (&[BackendSection], &[ListenSection]),
    cookie_len: usize,
    prefix: &str,
) -> Result<(), ConfigError> {
    match kw.text.as_str() {
        "filter" if tokens.get(1).is_some_and(|t| t.text == "spoe") => refuse_filter(kw, "listen"),
        "mode" => parse_mode(&mut proxy.mode, tokens, kw).and_then(|()| {
            if proxy.mode == Mode::Log {
                Err(ConfigError::new(kw.line, kw.col, "mode syslog is only applicable on proxies with backend capability.".to_string()))
            } else {
                Ok(())
            }
        }),
        "description" => {
            proxy.description = Some(super::global::parse_description(tokens, kw)?);
            Ok(())
        }
        "disabled" => {
            if let Some(extra) = tokens.get(1) {
                return Err(ConfigError::new(kw.line, kw.col, format!("'disabled' cannot handle unexpected argument '{}'.", extra.text)));
            }
            proxy.disabled = true;
            Ok(())
        }
        "enabled" => {
            if let Some(extra) = tokens.get(1) {
                return Err(ConfigError::new(kw.line, kw.col, format!("'enabled' cannot handle unexpected argument '{}'.", extra.text)));
            }
            proxy.disabled = false;
            Ok(())
        }
        "be-unpublished" => {
            proxy.be_unpublished = true;
            Ok(())
        }
        "id" => parse_proxy_id(&mut proxy.id, tokens, kw),
        "guid" => parse_proxy_guid(&mut proxy.guid, tokens, kw),
        "cookie" => parse_cookie(&mut proxy.cookie, tokens, kw),
        "force-persist" => parse_persist_rule(&mut proxy.persist_rules, true, tokens, kw),
        "ignore-persist" => parse_persist_rule(&mut proxy.persist_rules, false, tokens, kw),
        "persist" => {
            proxy.rdp_cookie_name = Some(parse_persist_rdp_cookie(tokens, kw)?);
            Ok(())
        }
        "contimeout" => parse_contimeout(kw),
        "clitimeout" => parse_clitimeout(kw),
        "srvtimeout" => parse_srvtimeout(kw),
        "timeout" => parse_timeout_directive(&mut proxy.timeouts, tokens, kw, &TimeoutCap::Both),
        "retries" => parse_retries(&mut proxy.retries, tokens, kw),
        "max-keep-alive-queue" => parse_max_keep_alive_queue(&mut proxy.max_keep_alive_queue, tokens, kw),
        "rate-limit" => {
            let inherited = proxy.inherited_rate_limit_sessions;
            parse_rate_limit(&mut proxy.rate_limit_sessions, inherited, true, &proxy.name, tokens, kw)
        }
        "load-server-state-from-file" => {
            proxy.load_server_state = super::server_state::parse_load(tokens, kw)?;
            Ok(())
        }
        "server-state-file-name" => {
            proxy.server_state_file_name = Some(super::server_state::parse_file_name(tokens, &proxy.name)?);
            Ok(())
        }
        "dynamic-cookie-key" => {
            let Some(v) = tokens.get(1) else {
                return Err(ConfigError::new(kw.line, kw.col, format!("'dynamic-cookie-key' expects <secret_key> as argument.")));
            };
            proxy.dynamic_cookie_key = Some(v.text.clone().into_boxed_str());
            Ok(())
        }
        "retry-on" => super::parse_retry_on(&mut proxy.retry_on, tokens, kw),
        "redisp" => parse_redisp(kw),
        "maxconn" => parse_maxconn(&mut proxy.maxconn, tokens, kw),
        "backlog" => super::parse_backlog(&mut proxy.backlog, tokens, kw),
        "max-session-srv-conns" => super::parse_max_session_srv_conns(&mut proxy.max_session_srv_conns, tokens, kw),
        // `fullconn` is the dynamic connection limit of the listen's own servers.
        "fullconn" => {
            let mut fc = 0;
            super::parse_fullconn(&mut fc, tokens, kw)?;
            proxy.fullconn = Some(fc);
            Ok(())
        }
        "grace" => parse_grace(kw),
        "dispatch" => parse_dispatch(kw),
        "default-server" => parse_default_server_in_section(
            &proxy.name,
            &mut proxy.default_server,
            &mut proxy.named_default_servers,
            &proxy.servers,
            &mut proxy.server_extras,
            others,
            tokens,
            kw,
        ),
        // The listen's `source` applies to every server of the proxy; single address/port, no range.
        "source" => {
            proxy.server_extras.proxy_source = Some(server::parse_source_arg(&tokens[..], None, false)?);
            Ok(())
        }
        "server" => {
            let scope = FromScope {
                name: &proxy.name,
                servers: &proxy.servers,
                extras: &proxy.server_extras,
                named: &proxy.named_default_servers,
                default_server: proxy.default_server.as_ref(),
                backends: others.0,
                listens: others.1,
            };
            let from = parse_server_from(&scope, tokens, kw)?;
            parse_server(
                &mut proxy.servers,
                &mut proxy.server_extras,
                proxy.default_server.as_ref(),
                &from,
                &proxy.name,
                proxy.mode,
                tokens,
                kw,
            )
        },
        "server-template" => parse_server_template(
            &mut proxy.servers,
            &mut proxy.server_extras,
            proxy.default_server.as_ref(),
            &proxy.named_default_servers,
            others.0,
            others.1,
            &proxy.name,
            proxy.mode,
            tokens,
            kw,
        ),
        "log" => parse_log(&mut proxy.logs, tokens, kw).map(|g| proxy.log_global |= g),
        "log-tag" => parse_log_tag(tokens, kw).map(|t| proxy.log_tag = Some(t)),
        "log-steps" => parse_log_steps(&mut proxy.log_steps, tokens, kw),
        "cliexp" => parse_cliexp(kw),
        "srvexp" => parse_srvexp(kw),
        "balance" => parse_balance(&mut proxy.balance, &mut proxy.balance_uri, tokens, kw),
        "http-reuse" => parse_http_reuse(&mut proxy.http_reuse, tokens, kw),
        "hash-type" => {
            let mut ht = proxy.hash_type.unwrap_or_default();
            parse_hash_type(&mut ht, tokens, kw)?;
            proxy.hash_type = Some(ht);
            Ok(())
        }
        "hash-preserve-affinity" => {
            let mut a = proxy.hash_preserve_affinity.unwrap_or_default();
            parse_hash_preserve_affinity(&mut a, tokens, kw)?;
            proxy.hash_preserve_affinity = Some(a);
            Ok(())
        }
        "acl" => parse_acl(&mut proxy.acls, tokens, kw),
        "use_backend" => parse_use_backend(&mut proxy.use_backends, tokens, kw),
        "use-server" => parse_use_server(&mut proxy.use_servers, tokens, kw),
        "force-be-switch" => parse_force_be_switch(&mut proxy.force_be_switch, tokens, kw),
        "monitor-uri" => parse_monitor_uri(&mut proxy.monitor_uri, tokens, kw),
        "monitor" => parse_monitor(&mut proxy.monitor_fail, tokens, kw),
        "default_backend" => parse_default_backend(&mut proxy.default_backend, tokens, kw),
        "option" => parse_option_listen(proxy, tokens, kw),
        "no" => parse_no_listen(proxy, tokens, kw),
        "declare" if tokens.get(1).is_some_and(|t| t.text == "capture") => {
            let rule_slots = rule_capture_slots(&proxy.http_req_rules);
            parse_declare_capture(&mut proxy.req_header_captures, &mut proxy.res_header_captures, rule_slots, tokens, kw)
        }
        "declare" => parse_declare(tokens, kw),
        "bind" => parse_listen_bind(proxy, tokens, kw, prefix),
        "stick-table" => parse_stick_table(&mut proxy.stick_table, tokens, kw),
        "filter" => parse_filter(&mut proxy.bwlim_filters, &proxy.name, tokens, kw),
        "stick" => parse_stick_rule(&mut proxy.stick_rules, tokens, kw),
        _ if kw.text.starts_with("track-sc") => {
            parse_track_rule(&mut proxy.stick_rules, tokens, kw)
        }
        "tcp-request" => parse_listen_tcp_request(proxy, tokens, kw),
        "http-request" => {
            warn_misplaced(kw, crate::redirects_at(&proxy.http_req_rules) < proxy.http_req_rules.len(), !proxy.use_backends.is_empty(), !proxy.use_servers.is_empty());
            in_section(parse_http_req_rule(&mut proxy.http_req_rules, tokens, kw), "proxy", &proxy.name)
        }
        "hash-balance-factor" => parse_hash_balance_factor(&mut proxy.hash_balance_factor, tokens, kw),
        "redirect" => {
            warn_misplaced(kw, false, !proxy.use_backends.is_empty(), !proxy.use_servers.is_empty());
            parse_redirect_statement(&mut proxy.http_req_rules, tokens, kw, "proxy", &proxy.name)
        }
        "http-response" => in_section(parse_http_res_rule(&mut proxy.http_res_rules, tokens, kw), "proxy", &proxy.name),
        "http-after-response" => {
            in_section(parse_http_after_res_rule(&mut proxy.http_after_res_rules, tokens, kw), "proxy", &proxy.name)
        }
        "stats" => parse_stats_directive(&mut proxy.stats, tokens, kw, false),
        "http-check" => {
            take_own_http_check(&mut proxy.http_check_own, &mut proxy.httpchk, &mut proxy.http_checks);
            parse_http_check_directive(&mut proxy.http_checks, tokens, kw, proxy.httpchk.is_some(), proxy.httpchk_own)?;
            Ok(())
        }
        "tcp-response" => {
            if tokens.len() < 2 {
                return Err(ConfigError::new(
                    kw.line,
                    kw.col,
                    "missing argument for 'tcp-response'",
                ));
            }
            match tokens[1].text.as_str() {
                "inspect-delay" => {
                    if tokens.len() < 3 {
                        return Err(ConfigError::new(
                            kw.line,
                            kw.col,
                            "<tcp-response inspect-delay> expects delay timeout",
                        ));
                    }
                    proxy.tcp_res_inspect_delay = Some(parse_inspect_delay(&tokens[2], "response", "proxy", &proxy.name)?);
                    Ok(())
                }
                "content" => in_proxy(parse_tcp_res_content(&mut proxy.tcp_res_content_rules, tokens, kw), "proxy", &proxy.name),
                other => Err(ConfigError::new(
                    tokens[1].line,
                    tokens[1].col,
                    format!("unknown tcp-response subcommand <{other}>, expects 'inspect-delay' or 'content'"),
                )),
            }
        }
        "tcp-check" => {
            parse_tcp_check_directive(&mut proxy.tcp_checks, tokens, kw)?;
            Ok(())
        }
        "errorfile" | "errorfiles" | "http-error" | "errorloc" | "errorloc302" | "errorloc303" => {
            parse_proxy_error_page(&mut proxy.error_files, &mut proxy.error_replies, tokens, kw)
        }
        "log-format" => {
            proxy.log_format = Some(LogFormatSpec::Custom(Located::at(kw.line, parse_format_arg(tokens, kw)?)?));
            Ok(())
        }
        "log-format-sd" => {
            proxy.log_format_sd = Some(Located::at(kw.line, parse_format_arg(tokens, kw)?)?);
            Ok(())
        }
        "error-log-format" => {
            proxy.error_log_format = Some(Located::at(kw.line, parse_format_arg(tokens, kw)?)?);
            Ok(())
        }
        "unique-id-format" => {
            proxy.unique_id_format = Some(Located::at(kw.line, parse_format_arg(tokens, kw)?)?);
            Ok(())
        }
        "unique-id-header" => match tokens.get(1) {
            Some(t) => {
                proxy.unique_id_header = Some(t.text.clone());
                Ok(())
            }
            None => Err(ConfigError::new(kw.line, kw.col, "unique-id-header expects an argument.".to_string())),
        },
        "http-send-name-header" => {
            proxy.send_name_header = Some(parse_send_name_header(tokens, kw)?);
            Ok(())
        }
        "capture" => {
            let rule_slots = rule_capture_slots(&proxy.http_req_rules);
            parse_capture(&mut proxy.req_header_captures, &mut proxy.res_header_captures, &mut proxy.cookie_capture, rule_slots, tokens, kw, "proxy", cookie_len)
        }
        // A `listen` section has both capabilities, so all six settings are stored as-is.
        "clitcpka-cnt" => parse_tcpka_cnt(Some(&mut proxy.clitcpka_cnt), tokens, kw, SectionCap::Both, TcpkaCap::Frontend, &proxy.name),
        "clitcpka-idle" => parse_tcpka_time(Some(&mut proxy.clitcpka_idle), tokens, kw, SectionCap::Both, TcpkaCap::Frontend, &proxy.name),
        "clitcpka-intvl" => parse_tcpka_time(Some(&mut proxy.clitcpka_intvl), tokens, kw, SectionCap::Both, TcpkaCap::Frontend, &proxy.name),
        "srvtcpka-cnt" => parse_tcpka_cnt(Some(&mut proxy.srvtcpka_cnt), tokens, kw, SectionCap::Both, TcpkaCap::Backend, &proxy.name),
        "srvtcpka-idle" => parse_tcpka_time(Some(&mut proxy.srvtcpka_idle), tokens, kw, SectionCap::Both, TcpkaCap::Backend, &proxy.name),
        "srvtcpka-intvl" => parse_tcpka_time(Some(&mut proxy.srvtcpka_intvl), tokens, kw, SectionCap::Both, TcpkaCap::Backend, &proxy.name),
        // `email-alert` is accepted in every proxy section (it is only used when Lua mailers
        // are loaded); the section's own checks happen in [`check_warnings`].
        "email-alert" => super::mailers::parse_email_alert(&mut proxy.email_alert, tokens, kw),
        other => Err(ConfigError::new(
            kw.line,
            kw.col,
            format!("unknown keyword '{other}' in 'listen' section"),
        )),
    }
}

pub(crate) fn parse_frontend_directive(
    fe: &mut FrontendSection,
    tokens: &[Token],
    kw: &Token,
    cookie_len: usize,
    prefix: &str,
) -> Result<(), ConfigError> {
    match kw.text.as_str() {
        "filter" if tokens.get(1).is_some_and(|t| t.text == "spoe") => parse_spoe_filter(&mut fe.spoe_filters, tokens, kw),
        "bind" => parse_frontend_bind(fe, tokens, kw, prefix),
        "rate-limit" => {
            let inherited = fe.inherited_rate_limit_sessions;
            parse_rate_limit(&mut fe.rate_limit_sessions, inherited, true, &fe.name, tokens, kw)
        }
        // `HAProxy` checks the line, warns, and runs without it: persistence is the
        // backend's (`warnifnotcap(curproxy, PR_CAP_BE, ...)`).
        "cookie" => {
            parse_cookie(&mut None, tokens, kw)?;
            warn::push(kw.line, WarnStyle::Spaced, &format!("'cookie' ignored because frontend '{}' has no backend capability.", fe.name));
            Ok(())
        }
        // `HAProxy` checks the line, warns, and runs without it (`warnifnotcap(curpx, PR_CAP_BE, ...)`).
        "dynamic-cookie-key" => {
            let Some(v) = tokens.get(1) else {
                return Err(ConfigError::new(kw.line, kw.col, format!("'dynamic-cookie-key' expects <secret_key> as argument.")));
            };
            let _ = v;
            warn::push(kw.line, WarnStyle::Spaced, &format!("'dynamic-cookie-key' ignored because frontend '{}' has no backend capability.", fe.name));
            Ok(())
        }
        // `HAProxy` checks the line, warns, and runs without it: persistence is the
        // backend's (`warnifnotcap(curproxy, PR_CAP_BE, ...)`).
        "force-persist" | "ignore-persist" => {
            parse_persist_rule(&mut Vec::new(), kw.text == "force-persist", tokens, kw)?;
            warn::push(kw.line, WarnStyle::Spaced, &format!("'{}' ignored because frontend '{}' has no backend capability.", kw.text, fe.name));
            Ok(())
        }
        // `HAProxy` checks the line, warns, and runs without it: the queue limit is the
        // backend's (`warnifnotcap(curproxy, PR_CAP_BE, ...)`).
        "max-keep-alive-queue" => {
            let mut v = None;
            parse_max_keep_alive_queue(&mut v, tokens, kw)?;
            warn::push(kw.line, WarnStyle::Spaced, &format!("max-keep-alive-queue will be ignored because frontend '{}' has no backend capability", fe.name));
            Ok(())
        }
        // `HAProxy` checks the line, warns, and runs without it: balancing is the
        // backend's (`warnifnotcap(curproxy, PR_CAP_BE, ...)`).
        "hash-balance-factor" => {
            let mut _factor = 0u32;
            parse_hash_balance_factor(&mut _factor, tokens, kw)?;
            warn::push(kw.line, WarnStyle::Spaced, &format!("'hash-balance-factor' ignored because frontend '{}' has no backend capability.", fe.name));
            Ok(())
        }
        // `stream_parse_set_retries`: as the `http-request` twin below.
        "tcp-request" if tokens.get(1).is_some_and(|t| t.text == "content") && tokens.get(2).is_some_and(|t| t.text == "set-retries") => {
            Err(ConfigError::new(kw.line, kw.col, "'tcp-request' only available in backend or listen section"))
        }
        "tcp-request" => parse_frontend_tcp_request(fe, tokens, kw),
        "load-server-state-from-file" | "server-state-file-name" => super::server_state::in_frontend(tokens, kw, &fe.name),
        // `stream_parse_set_retries`: a retry budget belongs to a backend.
        "http-request" if tokens.get(1).is_some_and(|t| t.text == "set-retries") => Err(ConfigError::new(
            tokens[1].line,
            tokens[1].col,
            "'set-retries' only available in backend or listen section",
        )),
        "http-request" => {
            warn_misplaced(kw, crate::redirects_at(&fe.http_req_rules) < fe.http_req_rules.len(), !fe.use_backends.is_empty(), false);
            in_section(
                parse_http_req_rule(&mut fe.http_req_rules, tokens, kw)
                    .and_then(|()| set_timeout_sides(&fe.http_req_rules, kw, &fe.name, true, false)),
                "frontend",
                &fe.name,
            )
        }
        "redirect" => {
            warn_misplaced(kw, false, !fe.use_backends.is_empty(), false);
            parse_redirect_statement(&mut fe.http_req_rules, tokens, kw, "frontend", &fe.name)
        }
        "http-response" => in_section(
            parse_http_res_rule(&mut fe.http_res_rules, tokens, kw)
                .and_then(|()| set_timeout_sides_res(&fe.http_res_rules, kw, &fe.name, true, false)),
            "frontend",
            &fe.name,
        ),
        "http-after-response" => {
            in_section(parse_http_after_res_rule(&mut fe.http_after_res_rules, tokens, kw), "frontend", &fe.name)
        }
        "mode" => parse_mode(&mut fe.mode, tokens, kw).and_then(|()| {
            if fe.mode == Mode::Log {
                Err(ConfigError::new(kw.line, kw.col, "mode syslog is only applicable on proxies with backend capability.".to_string()))
            } else {
                Ok(())
            }
        }),
        "description" => {
            fe.description = Some(super::global::parse_description(tokens, kw)?);
            Ok(())
        }
        "id" => parse_proxy_id(&mut fe.id, tokens, kw),
        "guid" => parse_proxy_guid(&mut fe.guid, tokens, kw),
        "disabled" => {
            if let Some(extra) = tokens.get(1) {
                return Err(ConfigError::new(kw.line, kw.col, format!("'disabled' cannot handle unexpected argument '{}'.", extra.text)));
            }
            fe.disabled = true;
            Ok(())
        }
        "enabled" => {
            if let Some(extra) = tokens.get(1) {
                return Err(ConfigError::new(kw.line, kw.col, format!("'enabled' cannot handle unexpected argument '{}'.", extra.text)));
            }
            fe.disabled = false;
            Ok(())
        }
        "be-unpublished" => Err(ConfigError::new(
            kw.line,
            kw.col,
            "'be-unpublished' only available in backend or listen section.",
        )),
        "option" => parse_option_frontend(fe, tokens, kw),
        "no" => parse_no_frontend(fe, tokens, kw),
        "declare" if tokens.get(1).is_some_and(|t| t.text == "capture") => {
            let rule_slots = rule_capture_slots(&fe.http_req_rules);
            parse_declare_capture(&mut fe.req_header_captures, &mut fe.res_header_captures, rule_slots, tokens, kw)
        }
        "declare" => parse_declare(tokens, kw),
        "clitimeout" => parse_clitimeout(kw),
        "contimeout" => parse_contimeout(kw),
        "srvtimeout" => parse_srvtimeout(kw),
        "dispatch" => parse_dispatch(kw),
        "grace" => parse_grace(kw),
        "cliexp" => parse_cliexp(kw),
        "srvexp" => parse_srvexp(kw),
        "timeout" => parse_timeout_directive(&mut fe.timeouts, tokens, kw, &TimeoutCap::Frontend(&fe.name)),
        "maxconn" => parse_maxconn(&mut fe.maxconn, tokens, kw),
        // `fullconn` is a backend keyword; a pure frontend only warns.
        "fullconn" => {
            warn::push(
                kw.line,
                WarnStyle::Spaced,
                &format!(
                    "'fullconn' ignored because frontend '{}' has no backend capability. Maybe you want 'maxconn' instead ?",
                    fe.name
                ),
            );
            Ok(())
        }
        "backlog" => super::parse_backlog(&mut fe.backlog, tokens, kw),
        "max-session-srv-conns" => super::parse_max_session_srv_conns(&mut fe.max_session_srv_conns, tokens, kw),
        "log" => parse_log(&mut fe.logs, tokens, kw).map(|g| fe.log_global |= g),
        "log-tag" => parse_log_tag(tokens, kw).map(|t| fe.log_tag = Some(t)),
        "log-steps" => parse_log_steps(&mut fe.log_steps, tokens, kw),
        "acl" => parse_acl(&mut fe.acls, tokens, kw),
        "use_backend" => parse_use_backend(&mut fe.use_backends, tokens, kw),
        "force-be-switch" => parse_force_be_switch(&mut fe.force_be_switch, tokens, kw),
        // `HAProxy` warns that a frontend has no backend capability and keeps the rule,
        // then fails the load because the frontend has no server by that name.
        "use-server" => Err(ConfigError::new(
            kw.line,
            kw.col,
            format!(
                "frontend '{}' : unable to find server '{}' referenced in a 'use-server' rule.",
                fe.name,
                tokens.get(1).map_or("", |t| t.text.as_str())
            ),
        )),
        "monitor-uri" => parse_monitor_uri(&mut fe.monitor_uri, tokens, kw),
        "monitor" => parse_monitor(&mut fe.monitor_fail, tokens, kw),
        "default_backend" => parse_default_backend(&mut fe.default_backend, tokens, kw),
        "stick-table" => parse_stick_table(&mut fe.stick_table, tokens, kw),
        "filter" => parse_filter(&mut fe.bwlim_filters, &fe.name, tokens, kw),
        // A frontend has no backend capability: `HAProxy` warns and ignores the line.
        "stick" => {
            warn::push(kw.line, WarnStyle::Spaced, &format!("'stick' ignored because frontend '{}' has no backend capability.", fe.name));
            Ok(())
        }
        // Checked and without effect: a frontend has no server to choose (`HAProxy` says nothing).
        "persist" => parse_persist_rdp_cookie(tokens, kw).map(|_| ()),
        _ if kw.text.starts_with("track-sc") => {
            parse_track_rule(&mut fe.stick_rules, tokens, kw)
        }
        "stats" => parse_stats_directive(&mut fe.stats, tokens, kw, false),
        "http-check" => {
            Err(ConfigError::new(
                kw.line,
                kw.col,
                "'http-check' is not supported in frontend",
            ))
        }
        "errorfile" | "errorfiles" | "http-error" | "errorloc" | "errorloc302" | "errorloc303" => {
            parse_proxy_error_page(&mut fe.error_files, &mut fe.error_replies, tokens, kw)
        }
        "log-format" => {
            fe.log_format = Some(LogFormatSpec::Custom(Located::at(kw.line, parse_format_arg(tokens, kw)?)?));
            Ok(())
        }
        "log-format-sd" => {
            fe.log_format_sd = Some(Located::at(kw.line, parse_format_arg(tokens, kw)?)?);
            Ok(())
        }
        "error-log-format" => {
            fe.error_log_format = Some(Located::at(kw.line, parse_format_arg(tokens, kw)?)?);
            Ok(())
        }
        "unique-id-format" => {
            fe.unique_id_format = Some(Located::at(kw.line, parse_format_arg(tokens, kw)?)?);
            Ok(())
        }
        "unique-id-header" => match tokens.get(1) {
            Some(t) => {
                fe.unique_id_header = Some(t.text.clone());
                Ok(())
            }
            None => Err(ConfigError::new(kw.line, kw.col, "unique-id-header expects an argument.".to_string())),
        },
        // A frontend has no backend capability: `HAProxy` warns and ignores the header, but
        // still validates the line (an invalid name is an ALERT).
        "http-send-name-header" => {
            warn::push(kw.line, WarnStyle::Spaced, &format!("'http-send-name-header' ignored because frontend '{}' has no backend capability.", fe.name));
            fe.send_name_header = Some(parse_send_name_header(tokens, kw)?);
            Ok(())
        }
        "capture" => {
            let rule_slots = rule_capture_slots(&fe.http_req_rules);
            parse_capture(&mut fe.req_header_captures, &mut fe.res_header_captures, &mut fe.cookie_capture, rule_slots, tokens, kw, "frontend", cookie_len)
        }
        "retry-on" => Err(ConfigError::new(kw.line, kw.col, "'retry-on' only available in backend or listen section")),
        // `option clitcpka` applies to the accepted client connection (frontend capability); the
        // `srvtcpka-*` settings need the backend capability, so in a frontend they are parsed but
        // warned as ignored (same as `timeout client-fin`/`server-fin`).
        "clitcpka-cnt" => parse_tcpka_cnt(Some(&mut fe.clitcpka_cnt), tokens, kw, SectionCap::Frontend, TcpkaCap::Frontend, &fe.name),
        "clitcpka-idle" => parse_tcpka_time(Some(&mut fe.clitcpka_idle), tokens, kw, SectionCap::Frontend, TcpkaCap::Frontend, &fe.name),
        "clitcpka-intvl" => parse_tcpka_time(Some(&mut fe.clitcpka_intvl), tokens, kw, SectionCap::Frontend, TcpkaCap::Frontend, &fe.name),
        "srvtcpka-cnt" => parse_tcpka_cnt(None, tokens, kw, SectionCap::Frontend, TcpkaCap::Backend, &fe.name),
        "srvtcpka-idle" => parse_tcpka_time(None, tokens, kw, SectionCap::Frontend, TcpkaCap::Backend, &fe.name),
        "srvtcpka-intvl" => parse_tcpka_time(None, tokens, kw, SectionCap::Frontend, TcpkaCap::Backend, &fe.name),
        // `email-alert` is accepted in every proxy section (it is only used when Lua mailers
        // are loaded); the section's own checks happen in [`check_warnings`].
        "email-alert" => super::mailers::parse_email_alert(&mut fe.email_alert, tokens, kw),
        other => Err(ConfigError::new(
            kw.line,
            kw.col,
            format!("unknown keyword '{other}' in 'frontend' section"),
        )),
    }
}

pub(crate) fn parse_backend_directive(
    be: &mut BackendSection,
    tokens: &[Token],
    kw: &Token,
    others: (&[BackendSection], &[ListenSection]),
    cookie_len: usize,
) -> Result<(), ConfigError> {
    match kw.text.as_str() {
        "filter" if tokens.get(1).is_some_and(|t| t.text == "spoe") => refuse_filter(kw, "backend"),
        "mode" => parse_mode(&mut be.mode, tokens, kw),
        "fullconn" => {
            let mut fc = be.fullconn.unwrap_or(0);
            super::parse_fullconn(&mut fc, tokens, kw)?;
            be.fullconn = Some(fc);
            Ok(())
        }
        "description" => {
            be.description = Some(super::global::parse_description(tokens, kw)?);
            Ok(())
        }
        "id" => parse_proxy_id(&mut be.id, tokens, kw),
        "guid" => parse_proxy_guid(&mut be.guid, tokens, kw),
        "disabled" => {
            if let Some(extra) = tokens.get(1) {
                return Err(ConfigError::new(kw.line, kw.col, format!("'disabled' cannot handle unexpected argument '{}'.", extra.text)));
            }
            be.disabled = true;
            Ok(())
        }
        "enabled" => {
            if let Some(extra) = tokens.get(1) {
                return Err(ConfigError::new(kw.line, kw.col, format!("'enabled' cannot handle unexpected argument '{}'.", extra.text)));
            }
            be.disabled = false;
            Ok(())
        }
        "be-unpublished" => {
            be.be_unpublished = true;
            Ok(())
        }
        "use-server" => parse_use_server(&mut be.use_servers, tokens, kw),
        "balance" => parse_balance(&mut be.balance, &mut be.balance_uri, tokens, kw),
        "http-reuse" => parse_http_reuse(&mut be.http_reuse, tokens, kw),
        "hash-type" => {
            let mut ht = be.hash_type.unwrap_or_default();
            parse_hash_type(&mut ht, tokens, kw)?;
            be.hash_type = Some(ht);
            Ok(())
        }
        "hash-preserve-affinity" => {
            let mut a = be.hash_preserve_affinity.unwrap_or_default();
            parse_hash_preserve_affinity(&mut a, tokens, kw)?;
            be.hash_preserve_affinity = Some(a);
            Ok(())
        }
        "hash-balance-factor" => parse_hash_balance_factor(&mut be.hash_balance_factor, tokens, kw),
        "cookie" => parse_cookie(&mut be.cookie, tokens, kw),
        "force-persist" => parse_persist_rule(&mut be.persist_rules, true, tokens, kw),
        "ignore-persist" => parse_persist_rule(&mut be.persist_rules, false, tokens, kw),
        "persist" => {
            be.rdp_cookie_name = Some(parse_persist_rdp_cookie(tokens, kw)?);
            Ok(())
        }
        "contimeout" => parse_contimeout(kw),
        "clitimeout" => parse_clitimeout(kw),
        "srvtimeout" => parse_srvtimeout(kw),
        "timeout" => parse_timeout_directive(&mut be.timeouts, tokens, kw, &TimeoutCap::Backend(&be.name)),
        "retries" => parse_retries(&mut be.retries, tokens, kw),
        "max-keep-alive-queue" => parse_max_keep_alive_queue(&mut be.max_keep_alive_queue, tokens, kw),
        "rate-limit" => {
            let inherited = be.inherited_rate_limit_sessions;
            parse_rate_limit(&mut be.rate_limit_sessions, inherited, false, &be.name, tokens, kw)
        }
        "load-server-state-from-file" => {
            be.load_server_state = super::server_state::parse_load(tokens, kw)?;
            Ok(())
        }
        "server-state-file-name" => {
            be.server_state_file_name = Some(super::server_state::parse_file_name(tokens, &be.name)?);
            Ok(())
        }
        "dynamic-cookie-key" => {
            let Some(v) = tokens.get(1) else {
                return Err(ConfigError::new(kw.line, kw.col, format!("'dynamic-cookie-key' expects <secret_key> as argument.")));
            };
            be.dynamic_cookie_key = Some(v.text.clone().into_boxed_str());
            Ok(())
        }
        "retry-on" => super::parse_retry_on(&mut be.retry_on, tokens, kw),
        "redisp" => parse_redisp(kw),
        "dispatch" => parse_dispatch(kw),
        "default-server" => {
            // The backend keeps its `default-server` boxed (most backends have none, and
            // the section is paid for once per backend); the shared parser takes it unboxed.
            let mut ds = be.default_server.take().map(|b| *b);
            let r = parse_default_server_in_section(
                &be.name,
                &mut ds,
                &mut be.named_default_servers,
                &be.servers,
                &mut be.server_extras,
                others,
                tokens,
                kw,
            );
            be.default_server = ds.map(Box::new);
            r
        }
        "server" => {
            let scope = FromScope {
                name: &be.name,
                servers: &be.servers,
                extras: &be.server_extras,
                named: &be.named_default_servers,
                default_server: be.default_server.as_deref(),
                backends: others.0,
                listens: others.1,
            };
            let from = parse_server_from(&scope, tokens, kw)?;
            parse_server(&mut be.servers, &mut be.server_extras, be.default_server.as_deref(), &from, &be.name, be.mode, tokens, kw)
        },
        // The backend's `source` applies to every server of the proxy and is inherited by
        // them; it is a single address/port (no range) on this line.
        "source" => {
            be.server_extras.proxy_source = Some(server::parse_source_arg(&tokens[..], None, false)?);
            Ok(())
        }
        "server-template" => parse_server_template(&mut be.servers, &mut be.server_extras, be.default_server.as_deref(), &be.named_default_servers, others.0, others.1, &be.name, be.mode, tokens, kw),
        "tcp-request" => parse_backend_tcp_request(be, tokens, kw),
        "http-request" => {
            warn_misplaced(kw, crate::redirects_at(&be.http_req_rules) < be.http_req_rules.len(), false, !be.use_servers.is_empty());
            in_section(
                parse_http_req_rule(&mut be.http_req_rules, tokens, kw)
                    .and_then(|()| set_timeout_sides(&be.http_req_rules, kw, &be.name, false, true)),
                "backend",
                &be.name,
            )
        }
        "redirect" => {
            warn_misplaced(kw, false, false, !be.use_servers.is_empty());
            parse_redirect_statement(&mut be.http_req_rules, tokens, kw, "backend", &be.name)
        }
        "http-response" => in_section(
            parse_http_res_rule(&mut be.http_res_rules, tokens, kw)
                .and_then(|()| set_timeout_sides_res(&be.http_res_rules, kw, &be.name, false, true)),
            "backend",
            &be.name,
        ),
        "http-after-response" => {
            in_section(parse_http_after_res_rule(&mut be.http_after_res_rules, tokens, kw), "backend", &be.name)
        }
        "option" => parse_option_backend(be, tokens, kw),
        "no" => parse_no_backend(be, tokens, kw),
        "declare" => refuse_declare(DeclareIn::Backend, kw),
        "grace" => parse_grace(kw),
        "cliexp" => parse_cliexp(kw),
        "srvexp" => parse_srvexp(kw),
        "acl" => parse_acl(&mut be.acls, tokens, kw),
        "stick-table" => parse_stick_table(&mut be.stick_table, tokens, kw),
        "filter" => parse_filter(&mut be.bwlim_filters, &be.name, tokens, kw),
        "stick" => parse_stick_rule(&mut be.stick_rules, tokens, kw),
        _ if kw.text.starts_with("track-sc") => {
            parse_track_rule(&mut be.stick_rules, tokens, kw)
        }
        "stats" => parse_stats_directive(&mut be.stats, tokens, kw, false),
        // `log` is valid in every proxy section, backends included. It was wired for
        // global, listen and frontend but not here, which alone blocked 19 reg-tests
        // -- the health-check suites all declare their syslog target on the backend.
        "log" => parse_log(&mut be.logs, tokens, kw).map(|g| be.log_global |= g),
        "log-tag" => parse_log_tag(tokens, kw).map(|t| be.log_tag = Some(t)),
        "log-steps" => parse_log_steps(&mut be.log_steps, tokens, kw),
        "http-check" => {
            take_own_http_check(&mut be.http_check_own, &mut be.httpchk, &mut be.http_checks);
            parse_http_check_directive(&mut be.http_checks, tokens, kw, be.httpchk.is_some(), be.httpchk_own)?;
            Ok(())
        }
        "tcp-response" => {
            if tokens.len() < 2 {
                return Err(ConfigError::new(
                    kw.line,
                    kw.col,
                    "missing argument for 'tcp-response'",
                ));
            }
            match tokens[1].text.as_str() {
                "inspect-delay" => {
                    if tokens.len() < 3 {
                        return Err(ConfigError::new(
                            kw.line,
                            kw.col,
                            "<tcp-response inspect-delay> expects delay timeout",
                        ));
                    }
                    be.tcp_res_inspect_delay = Some(parse_inspect_delay(&tokens[2], "response", "proxy", &be.name)?);
                    Ok(())
                }
                "content" => in_proxy(parse_tcp_res_content(&mut be.tcp_res_content_rules, tokens, kw), "backend", &be.name),
                other => Err(ConfigError::new(
                    tokens[1].line,
                    tokens[1].col,
                    format!("unknown tcp-response subcommand <{other}>, expects 'inspect-delay' or 'content'"),
                )),
            }
        }
        "tcp-check" => {
            parse_tcp_check_directive(&mut be.tcp_checks, tokens, kw)?;
            Ok(())
        }
        "errorfile" | "errorfiles" | "http-error" | "errorloc" | "errorloc302" | "errorloc303" => {
            parse_proxy_error_page(&mut be.error_files, &mut be.error_replies, tokens, kw)
        }
        // Ignored in backends, as `HAProxy` ignores it ("'log-format' directive is ignored
        // in backends"): a backend's transactions log through their frontend.
        "log-format" | "error-log-format" | "log-format-sd" => parse_format_arg(tokens, kw).map(|_| ()),
        "unique-id-format" => {
            be.unique_id_format = Some(Located::at(kw.line, parse_format_arg(tokens, kw)?)?);
            Ok(())
        }
        "unique-id-header" => match tokens.get(1) {
            Some(t) => {
                be.unique_id_header = Some(t.text.clone());
                Ok(())
            }
            None => Err(ConfigError::new(kw.line, kw.col, "unique-id-header expects an argument.".to_string())),
        },
        "http-send-name-header" => {
            be.send_name_header = Some(parse_send_name_header(tokens, kw)?);
            Ok(())
        }
        // `HAProxy`: "'capture' ignored because backend has no frontend capability"; the line
        // is still checked (a `capture cookie` whose length is too long warns of the
        // truncation), then dropped.
        "capture" => {
            warn::push(kw.line, WarnStyle::Spaced, &format!("'{}' ignored because backend '{}' has no frontend capability.", kw.text, be.name));
            let mut cookie = None;
            parse_capture(&mut Vec::new(), &mut Vec::new(), &mut cookie, 0, tokens, kw, "backend", cookie_len)
        }
        "max-session-srv-conns" => {
            super::parse_max_session_srv_conns(&mut None, tokens, kw)?;
            warn::push(kw.line, WarnStyle::Spaced, &format!("'{}' ignored because backend '{}' has no frontend capability.", kw.text, be.name));
            Ok(())
        }
        // `HAProxy`: "'monitor' ignored because backend has no frontend capability" (a warning);
        // the line is checked, then dropped.
        "monitor" | "monitor-uri" => {
            warn::push(kw.line, WarnStyle::Spaced, &format!("'{}' ignored because backend '{}' has no frontend capability.", kw.text, be.name));
            if kw.text == "monitor" {
                parse_monitor(&mut Vec::new(), tokens, kw)
            } else {
                parse_monitor_uri(&mut None, tokens, kw)
            }
        }
        // `option srvtcpka` applies to the connection to the server (backend capability); the
        // `clitcpka-*` settings need the frontend capability, so in a backend they are parsed but
        // warned as ignored (same as `timeout client-fin`/`server-fin`).
        "srvtcpka-cnt" => parse_tcpka_cnt(Some(&mut be.srvtcpka_cnt), tokens, kw, SectionCap::Backend, TcpkaCap::Backend, &be.name),
        "srvtcpka-idle" => parse_tcpka_time(Some(&mut be.srvtcpka_idle), tokens, kw, SectionCap::Backend, TcpkaCap::Backend, &be.name),
        "srvtcpka-intvl" => parse_tcpka_time(Some(&mut be.srvtcpka_intvl), tokens, kw, SectionCap::Backend, TcpkaCap::Backend, &be.name),
        "clitcpka-cnt" => parse_tcpka_cnt(None, tokens, kw, SectionCap::Backend, TcpkaCap::Frontend, &be.name),
        "clitcpka-idle" => parse_tcpka_time(None, tokens, kw, SectionCap::Backend, TcpkaCap::Frontend, &be.name),
        "clitcpka-intvl" => parse_tcpka_time(None, tokens, kw, SectionCap::Backend, TcpkaCap::Frontend, &be.name),
        // `email-alert` is accepted in every proxy section (it is only used when Lua mailers
        // are loaded); the section's own checks happen in [`check_warnings`].
        "email-alert" => super::mailers::parse_email_alert(&mut be.email_alert, tokens, kw),
        other => Err(ConfigError::new(
            kw.line,
            kw.col,
            format!("unknown keyword '{other}' in 'backend' section"),
        )),
    }
}

/// Parses `all` or a comma-separated list of numeric IDs (`1..=94`) and `X509_V_ERR_*` names
/// (`bind_parse_ignore_err` in `HAProxy` `src/cfgparse-ssl.c`).
fn parse_ignore_err_list(
    kw_name: &str,
    tok: &Token,
    prefix: &str,
) -> Result<crate::ast::X509ErrMask, ConfigError> {
    if tok.text == "all" {
        return Ok(crate::ast::X509ErrMask::ALL);
    }
    let mut mask = crate::ast::X509ErrMask::EMPTY;
    for item in tok.text.split(',').filter(|s| !s.is_empty()) {
        if item.as_bytes()[0].is_ascii_digit() {
            let end = item.bytes().position(|b| !b.is_ascii_digit()).unwrap_or(item.len());
            let code = item[..end].parse::<i32>().unwrap_or(i32::MAX);
            if !(1..=crate::ast::X509_V_ERR_MAX).contains(&code) {
                return Err(ConfigError::new(
                    tok.line,
                    tok.col,
                    format!(
                        "{prefix} : '{kw_name}' : ID '{code}' out of range (1..{}) in error IDs list '{}'",
                        crate::ast::X509_V_ERR_MAX,
                        tok.text
                    ),
                ));
            }
            if let Ok(c) = u8::try_from(code) {
                mask.insert(c);
            }
        } else {
            let Some(code) = crate::ast::x509_v_err_code(item) else {
                return Err(ConfigError::new(
                    tok.line,
                    tok.col,
                    format!(
                        "{prefix} : '{kw_name}' : error constant '{item}' unknown in error IDs list '{}'",
                        tok.text
                    ),
                ));
            };
            if let Ok(c) = u8::try_from(code) {
                mask.insert(c);
            }
        }
    }
    Ok(mask)
}

fn client_auth_mut<'a>(bind: &'a mut BindConfig, bind_arg: &str) -> &'a mut crate::ast::BindClientAuth {
    bind.client_auth.get_or_insert_with(|| {
        Box::new(crate::ast::BindClientAuth {
            bind_arg: bind_arg.to_string(),
            ..Default::default()
        })
    })
}

/// Parses one `bind` line of a `listen` or a `frontend` (`section` names which, for the
/// messages): the address, then the keywords. Both sections share this, so a keyword is
/// honoured or refused the same way in either (T110).
///
/// A keyword Alcyon handles is read here; every other one goes to
/// `bind_keywords::unimplemented_bind_keyword`, which refuses it (or an unknown one, as
/// `HAProxy` does): a keyword that is accepted must reach the data path.
///
/// The address may be a comma **list** with `<port>-<end>` ranges (`str2listener`): the
/// result is one `BindConfig` per listener — per element of the list, per port of a range in
/// increasing order — in the order they must be numbered, all carrying the line's keywords.
/// Each listener then behaves exactly as if the line had been written as several `bind`
/// lines with one address each.
/// Look up a user name to its numeric uid (`None` if the name does not resolve).
pub(crate) fn lookup_user_uid(name: &str) -> Option<u32> {
    nix::unistd::User::from_name(name).ok().flatten().map(|u| u.uid.as_raw())
}

/// Look up a group name to its numeric gid (`None` if the name does not resolve).
pub(crate) fn lookup_group_gid(name: &str) -> Option<u32> {
    nix::unistd::Group::from_name(name).ok().flatten().map(|g| g.gid.as_raw())
}

pub(crate) fn parse_bind(tokens: &[Token], kw: &Token, section: &str, prefix: &str) -> Result<Vec<BindConfig>, ConfigError> {
    if tokens.len() < 2 || tokens[1].text.is_empty() {
        return Err(ConfigError::new(
            kw.line,
            kw.col,
            "<bind> expects <addr:port> as argument.",
        ));
    }
    // The text quoted in a port-0 refusal: `frontend`/`listen` quote the keyword alone, but
    // `log-forward` quotes the keyword and the whole address token (`'bind 127.0.0.1:0'`),
    // matching the `HAProxy` oracle.
    let label = if section == "log-forward" {
        format!("bind {}", tokens[1].text)
    } else {
        "bind".to_string()
    };
    let elements = parse_bind_addr(&tokens[1], prefix, &label)?;
    // The listeners this line makes: `bind_parse_id` refuses `id` on more than one
    // (`conf->listeners.n != conf->listeners.p`).
    let listeners = elements.iter().map(bind_listener_count).sum::<usize>();
    let first = &elements[0];
    let mut bind = BindConfig {
        sock: None,
        client_auth: None,
        line: kw.line,
        addr: first.addr,
        unix: first.unix.as_ref().map(|p| Box::new(p.clone())),
        abstract_bind: first.abstract_bind.as_ref().map(|a| Box::new(a.clone())),
        quic: first.quic,
        ssl: false,
        crt: Vec::new(),
        strict_sni: None,
        crt_lists: None,
        default_crt: None,
        default_crt_pos: 0,
        issuers_chain_path: None,
        skip_self_issued_ca: false,
        alpn: Vec::new(),
        proto: None,
        accept_proxy: false,
        accept_proxy_v2: false,
        accept_netscaler_cip: None,
        name: None,
        id: None,
        min_ver: None,
        max_ver: None,
        tls_tickets: None,
        allow_0rtt: None,
        tls_ticket_keys: None,
        no_alpn: false,
        ssl_maxrecord: 0,
        ssl_keylog: false,
        unix_mode: None,
        unix_uid: None,
        unix_gid: None,
        ssl_load_extra_files: None,
        ssl_load_extra_del_ext: None,
        nice: 0,
        guid: None,
        http_hardening: None,
        ciphers: None,
        ciphersuites: None,
        curves: None,
        ecdhe: None,
        prefer_client_ciphers: false,
    };
    let mut guid_prefix: Option<String> = None;
    let prefix = format!("'bind {}' in section '{section}'", tokens[1].text);
    let arg = |i: usize, what: &str| -> Result<&Token, ConfigError> {
        tokens.get(i + 1).filter(|t| !t.text.is_empty()).ok_or_else(|| {
            ConfigError::new(tokens[i].line, tokens[i].col, format!("{prefix} : '{}' : {what}", tokens[i].text))
        })
    };

    let mut versions = super::tls_versions::TlsRange::default();
    let mut i = 2;
    while i < tokens.len() {
        if let Some(last) = super::tls_versions::version_keyword(&mut versions, tokens, i, &prefix)? {
            i = last + 1;
            continue;
        }
        super::platform::bind_keyword(&tokens[i])?;
        match tokens[i].text.as_str() {
            "ssl" => {
                bind.ssl = true;
                // `HAProxy` adds the global defaults here: a word before `ssl` that takes one
                // away has no effect.
                bind.strict_sni = bind.strict_sni.filter(|on| *on);
                bind.tls_tickets = bind.tls_tickets.filter(|on| !*on);
            }
            "crt" => {
                bind.crt.push(arg(i, "missing certificate location")?.text.clone());
                i += 1;
            }
            "crt-list" => {
                let file = arg(i, "missing certificate location")?.text.clone();
                bind.crt_lists.get_or_insert_default().files.push((bind.crt.len(), file));
                i += 1;
            }
            // `default-crt` loads the certificate as the fallback for SNI that does not
            // match (`bind_parse_crt` with `CKCH_INST_EXPL_DEFAULT`). The certificate is
            // also registered in the SNI tree, like a `crt` one; the TLS build makes it the
            // default. The first `default-crt` on the line wins (the oracle loads the
            // first and ignores the rest).
            "default-crt" => {
                let path = arg(i, "missing certificate location")?.text.clone();
                if bind.default_crt.is_none() {
                    bind.default_crt = Some(path);
                    bind.default_crt_pos = bind.crt.len();
                }
                i += 1;
            }
            "strict-sni" => bind.strict_sni = Some(true),
            "no-strict-sni" => bind.strict_sni = Some(false),
            "verify" => {
                let a = arg(i, "missing verify method")?;
                let mode = match a.text.as_str() {
                    "none" => crate::ast::BindVerify::None,
                    "optional" => crate::ast::BindVerify::Optional,
                    "required" => crate::ast::BindVerify::Required,
                    other => {
                        return Err(ConfigError::new(
                            a.line,
                            a.col,
                            format!(
                                "{prefix} : 'verify' : unknown verify method '{other}', only 'none', 'optional', and 'required' are supported"
                            ),
                        ));
                    }
                };
                client_auth_mut(&mut bind, &tokens[1].text).verify = mode;
                i += 1;
            }
            "ca-file" => {
                let a = arg(i, "missing CAfile path")?;
                client_auth_mut(&mut bind, &tokens[1].text).ca_file = Some(a.text.clone());
                i += 1;
            }
            "ca-verify-file" => {
                let a = arg(i, "missing CAfile path")?;
                client_auth_mut(&mut bind, &tokens[1].text).ca_verify_file = Some(a.text.clone());
                i += 1;
            }
            "crl-file" => {
                let a = arg(i, "missing CRLfile path")?;
                client_auth_mut(&mut bind, &tokens[1].text).crl_file = Some(a.text.clone());
                i += 1;
            }
            "crt-ignore-err" => {
                let a = arg(i, "missing error IDs list")?;
                let mask = parse_ignore_err_list("crt-ignore-err", a, &prefix)?;
                client_auth_mut(&mut bind, &tokens[1].text).crt_ignore_err.union_with(mask);
                i += 1;
            }
            "ca-ignore-err" => {
                let a = arg(i, "missing error IDs list")?;
                let mask = parse_ignore_err_list("ca-ignore-err", a, &prefix)?;
                client_auth_mut(&mut bind, &tokens[1].text).ca_ignore_err.union_with(mask);
                i += 1;
            }
            "no-ca-names" => {
                client_auth_mut(&mut bind, &tokens[1].text).no_ca_names = true;
            }
            "alpn" => {
                bind.alpn = arg(i, "missing ALPN protocol list")?
                    .text
                    .split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect();
                // `no-alpn` was seen earlier on the line; the last one wins.
                bind.no_alpn = false;
                i += 1;
            }
            "no-alpn" => {
                bind.no_alpn = true;
            }
            "allow-0rtt" => {
                bind.allow_0rtt = Some(super::EARLY_DATA_DEFAULT);
            }
            "no-tls-tickets" => {
                bind.tls_tickets = Some(false);
            }
            "tls-tickets" => {
                bind.tls_tickets = Some(true);
            }
            "tls-ticket-keys" => {
                let a = arg(i, "missing ticket key file")?;
                super::ticket_keys::validate_ticket_key_file(a.text.as_str(), &prefix, a.line, a.col)?;
                bind.tls_ticket_keys = Some(std::path::PathBuf::from(a.text.as_str()));
                i += 1;
            }
            "proto" => {
                bind.proto = Some(arg(i, "missing protocol name")?.text.clone());
                i += 1;
            }
            "name" => {
                bind.name = Some(arg(i, "missing name")?.text.clone());
                i += 1;
            }
            // `bind_parse_guid_prefix`: the keyword takes the prefix as its argument and
            // stores it; the per-listener GUID is generated once the listeners are known
            // (`bind_generate_guid`), and its format is checked then, on the generated
            // `<prefix>-<n>`, exactly as `HAProxy` does.
            "guid-prefix" => {
                let a = arg(i, "expects an argument")?;
                guid_prefix = Some(a.text.clone());
                i += 1;
            }
            "id" => {
                let a = arg(i, "expects an integer argument")?;
                let value = a.text.parse::<i64>().map_err(|_| {
                    ConfigError::new(a.line, a.col, format!("{prefix} : 'id' : expects an integer argument, found '{}'", a.text))
                })?;
                if value <= 0 || value > i64::from(i32::MAX) {
                    return Err(ConfigError::new(a.line, a.col, format!("{prefix} : 'id' : custom id has to be > 0")));
                }
                bind.id = u32::try_from(value).ok();
                if listeners > 1 {
                    return Err(ConfigError::new(a.line, a.col, format!("{prefix} : 'id' can only be used with a single socket")));
                }
                i += 1;
            }
            "accept-proxy" => bind.accept_proxy = true,
            "accept-proxy-v2" => {
                bind.accept_proxy = true;
                bind.accept_proxy_v2 = true;
            }
            // `bind_parse_accept_netscaler_cip`: `uint32_t val = atol(arg)`, and
            // `val <= 0` on the unsigned is `val == 0` -- so "abc" (atol 0) and
            // "-4294967296" (wrapping to 0) are refused, "-1" is kept as 0xFFFFFFFF and
            // "123abc" as 123 (measured). The refusal always prints 0, the val it holds.
            "accept-netscaler-cip" => {
                let a = arg(i, "missing value")?;
                let t = a.text.trim();
                let sign = usize::from(t.starts_with(['+', '-']));
                let digits = t.get(sign..).map_or("", |s| s.split(|c: char| !c.is_ascii_digit()).next().unwrap_or(""));
                // `atol` (glibc) clamps an overflow to `LLONG_MAX`/`LLONG_MIN`, not 0:
                // `99999999999999999999` is 0x7FFFFFFFFFFFFFFF, and its low 32 bits are
                // the magic 0xFFFFFFFF the oracle keeps (measured).
                let value = if digits.is_empty() {
                    0
                } else {
                    t[..sign + digits.len()].parse::<i64>().unwrap_or(if t.starts_with('-') { i64::MIN } else { i64::MAX })
                };
                let magic = value as u32;
                if magic == 0 {
                    return Err(ConfigError::new(a.line, a.col, format!("{prefix} : 'accept-netscaler-cip' : invalid value 0, must be >= 0")));
                }
                bind.accept_netscaler_cip = Some(magic);
                i += 1;
            }
            // Socket options: `Listener::bind_tuned` applies them to the listening socket.
            "backlog" => {
                let a = arg(i, "expects an integer argument")?;
                bind.sock.get_or_insert_with(Default::default).backlog = Some(a.text.parse::<u32>().map_err(|_| {
                    ConfigError::new(a.line, a.col, format!("{prefix} : 'backlog' : expects an integer argument, found '{}'", a.text))
                })?);
                i += 1;
            }
            // `bind_parse_maxconn`: `int val = atol(...)`; a negative value is refused. `0`
            // (and "abc", which `atol` reads as 0) is unlimited. The value is stored on the
            // socket tuning; the runtime enforces it per listener and uses it in
            // `listener_backlog`.
            "maxconn" => {
                let a = arg(i, "missing value")?;
                let val = super::server_keywords::atol(&a.text) as i32;
                if val < 0 {
                    return Err(ConfigError::new(
                        a.line,
                        a.col,
                        format!("{prefix} : 'maxconn' : invalid value {val}, must be >= 0"),
                    ));
                }
                bind.sock.get_or_insert_with(Default::default).maxconn = Some(val as u32);
                i += 1;
            }
            // `bind_parse_nice`: `atoi`, then the -1024..=1024 range check. The accepted
            // session's task nice is initialized from the listener's `nice` at accept time.
            "nice" => {
                let a = arg(i, "missing value")?;
                let val = super::server_keywords::atol(&a.text);
                if !(-1024..=1024).contains(&val) {
                    return Err(ConfigError::new(
                        a.line,
                        a.col,
                        format!("{prefix} : 'nice' : invalid value {val}, allowed range is -1024..1024"),
                    ));
                }
                bind.nice = val as i16;
                i += 1;
            }
            // `bind_parse_quic_force_retry`: a flag, on any bind; the QUIC listener reads it.
            "quic-force-retry" => bind.sock.get_or_insert_with(Default::default).quic_force_retry = true,
            "v6only" => bind.sock.get_or_insert_with(Default::default).v6only = Some(true),
            "v4v6" => bind.sock.get_or_insert_with(Default::default).v6only = Some(false),
            "tcp-ut" => {
                let a = arg(i, "expects a delay as argument")?;
                bind.sock.get_or_insert_with(Default::default).tcp_user_timeout = Some(parse_timeout(a, "tcp-ut")?);
                i += 1;
            }
            // `bind_parse_tcp_ss`: 0 = off, 1 = save the SYN, 2 = with the MAC header.
            // `HAProxy` `atoi`s the argument behind an `isdigit` gate, so a leading
            // integer with trailing text is what it takes (`1.5` is 1); a longer digit
            // run overflows `atoi` into out-of-range, as the oracle refuses.
            "tcp-ss" => {
                let a = arg(i, "a 0 to 2 value (0: off, 1: save the SYN, 2: save with the MAC header)")?;
                let v = a.text.bytes().position(|b| !b.is_ascii_digit()).unwrap_or(a.text.len());
                let v = a.text[..v].parse::<i32>().unwrap_or(i32::MAX);
                if !(0..=2).contains(&v) {
                    return Err(ConfigError::new(
                        a.line,
                        a.col,
                        format!("{prefix} : 'tcp-ss' : TCP Save SYN option expects an integer argument from 0 to 2"),
                    ));
                }
                bind.sock.get_or_insert_with(Default::default).tcp_save_syn = u8::try_from(v).unwrap();
                i += 1;
            }
            "mss" => {
                let a = arg(i, "missing MSS value")?;
                let v = a.text.parse::<i64>().unwrap_or(0).unsigned_abs();
                if !(1..=65535).contains(&v) {
                    return Err(ConfigError::new(
                        a.line,
                        a.col,
                        format!("{prefix} : 'mss' : expects an MSS with and absolute value between 1 and 65535"),
                    ));
                }
                bind.sock.get_or_insert_with(Default::default).mss = u32::try_from(v).ok();
                i += 1;
            }
            "cc" => {
                bind.sock.get_or_insert_with(Default::default).congestion = Some(arg(i, "expects a congestion control algorithm")?.text.clone());
                i += 1;
            }
            // Socket options applied by `Listener::bind_tuned`: `defer-accept` sets
            // `TCP_DEFER_ACCEPT` before `listen()`, `tfo` sets `TCP_FASTOPEN` to the
            // effective backlog before `listen()`, `transparent` sets `IP_TRANSPARENT`
            // (falling back to `IP_FREEBIND`) before `bind()`, and `interface` sets
            // `SO_BINDTODEVICE` before `bind()`.
            "defer-accept" => {
                bind.sock.get_or_insert_with(Default::default).defer_accept = true;
            }
            "tfo" => {
                bind.sock.get_or_insert_with(Default::default).tfo = true;
            }
            "transparent" => {
                bind.sock.get_or_insert_with(Default::default).transparent = true;
            }
            "interface" => {
                let a = arg(i, "missing interface name")?;
                bind.sock.get_or_insert_with(Default::default).interface = Some(a.text.clone());
                i += 1;
            }
            // RFC 2385 signatures for the listening socket (`bind_parse_md5sig`): the key
            // is stored on the socket tuning and `Listener::bind_tuned` sets it. A key
            // longer than 80 characters is an alert, not an error: `HAProxy` keeps
            // parsing, the socket listens without a signature.
            "tcp-md5sig" => {
                let a = arg(i, "missing TCP MD5 signature password")?;
                if a.text.len() > alcyon_mmsg::TCP_MD5SIG_MAXKEYLEN {
                    warn::push_alert(
                        tokens[i].line,
                        WarnStyle::Spaced,
                        &format!("{prefix} : 'tcp-md5sig' : password too long (at most 80 characters expected)"),
                    );
                } else {
                    bind.sock.get_or_insert_with(Default::default).md5sig = Some(a.text.clone());
                }
                i += 1;
            }
            // T736. Nothing after `thread` restricts nothing, and `thread` may come again.
            "thread" => {
                let set = tokens.get(i + 1).map_or("", |t| t.text.as_str());
                let threads = bind.sock.get_or_insert_with(Default::default).threads.get_or_insert_with(Default::default);
                threads.arg.clone_from(&tokens[1].text);
                threads.set.add(set).map_err(|e| ConfigError::new(tokens[i].line, tokens[i].col, format!("{prefix} : {e}")))?;
                i += 1;
            }
            "shards" => {
                let shards = super::threads::shards(tokens.get(i + 1).map_or("", |t| t.text.as_str()))
                    .map_err(|e| ConfigError::new(tokens[i].line, tokens[i].col, format!("{prefix} : 'shards' : {e}")))?;
                bind.sock.get_or_insert_with(Default::default).threads.get_or_insert_with(Default::default).shards = Some(shards);
                i += 1;
            }
            // UNIX-socket permissions and ownership (`bind_parse_mode`/`_uid`/`_gid`/`_user`/
            // `_group`, src/cfgparse-unix.c): `HAProxy` accepts them on every bind and applies
            // them only to the UNIX socket. They are stored on the bind and applied at bind
            // time in `Listener::bind_unix`.
            "mode" => {
                // `bind_parse_mode` (`strtol` on the value): a missing or non-octal value is an
                // error naming the value as written (`''` when the value is missing).
                let value = tokens.get(i + 1).map_or("", |t| t.text.as_str());
                let Some(mode) = super::global::mode_from_stroct(value) else {
                    return Err(ConfigError::new(
                        tokens[i].line,
                        tokens[i].col,
                        format!("{prefix} : 'mode' : missing or invalid mode '{value}' (octal integer expected)"),
                    ));
                };
                bind.unix_mode = Some(mode);
                i += 1;
            }
            "uid" => {
                let a = arg(i, "missing value")?;
                bind.unix_uid = Some(super::server_keywords::atol(&a.text) as i32);
                i += 1;
            }
            "gid" => {
                let a = arg(i, "missing value")?;
                bind.unix_gid = Some(super::server_keywords::atol(&a.text) as i32);
                i += 1;
            }
            "user" => {
                let a = arg(i, "missing user name")?;
                let found = nix::unistd::User::from_name(&a.text).map(|u| u.map(|u| u.uid.as_raw()));
                if let Ok(Some(uid)) = found {
                    bind.unix_uid = Some(uid as i32);
                } else {
                    return Err(ConfigError::new(a.line, a.col, format!("{prefix} : 'user' : unknown user name '{}'", a.text)));
                }
                i += 1;
            }
            "group" => {
                let a = arg(i, "missing group name")?;
                let found = nix::unistd::Group::from_name(&a.text).map(|g| g.map(|g| g.gid.as_raw()));
                if let Ok(Some(gid)) = found {
                    bind.unix_gid = Some(gid as i32);
                } else {
                    return Err(ConfigError::new(a.line, a.col, format!("{prefix} : 'group' : unknown group name '{}'", a.text)));
                }
                i += 1;
            }
            // NEW-IN-3.5: apply an `http-hardening` profile to the requests received on this
            // listener. The profile is resolved against the registry of declared sections
            // (the implicit `trusted`/`untrusted`); `auto` is kept unset (`AUTO_PROFILE`)
            // and resolved per connection from the source address. A profile that is not
            // yet declared is refused (`L11`).
            "http-hardening" => {
                let a = arg(i, "expects a profile name as argument")?;
                let idx = crate::ast::http_hardening::profile_index(&a.text).ok_or_else(|| {
                    ConfigError::new(a.line, a.col, format!("{prefix} : 'http-hardening' : unknown http-hardening profile '{}' (it must be declared before)", a.text))
                })?;
                bind.http_hardening = Some(idx);
                i += 1;
            }
            "ciphers" => {
                let a = arg(i, "expects a cipher list as argument")?;
                bind.ciphers = Some(a.text.clone());
                i += 1;
            }
            "ciphersuites" => {
                let a = arg(i, "expects a cipher suite list as argument")?;
                bind.ciphersuites = Some(a.text.clone());
                i += 1;
            }
            "curves" => {
                bind.curves = Some(arg(i, "missing curve suite")?.text.clone());
                i += 1;
            }
            "ecdhe" => {
                bind.ecdhe = Some(arg(i, "missing named curve")?.text.clone());
                i += 1;
            }
            "prefer-client-ciphers" => {
                bind.prefer_client_ciphers = true;
            }
            _ => return Err(super::bind_keywords::unimplemented_bind_keyword(tokens, i, section)),
        }
        i += 1;
    }
    if versions.is_empty() {
        return Err(ConfigError::new(kw.line, kw.col, format!("all SSL/TLS versions are disabled for bind '{}'.", tokens[1].text)));
    }
    bind.min_ver = versions.min;
    bind.max_ver = versions.max;
    // `str2listener`'s one listener per address and per port, in the order of the list: one
    // `BindConfig` per element, a range's ports in increasing order. They are pushed onto the
    // proxy's `binds` by the caller, so `listener_ids` (`alcyon_config::ast`) numbers them one
    // after the other and the next `bind` line goes on from the last of these.
    if bind.ssl {
        super::default_bind_lists(&mut bind);
    }
    let mut binds = Vec::new();
    let mut idx = 0usize;
    for el in &elements {
        let mut b = bind.clone();
        b.addr = el.addr;
        b.quic = el.quic;
        b.unix = el.unix.as_ref().map(|p| Box::new(p.clone()));
        b.abstract_bind = el.abstract_bind.as_ref().map(|a| Box::new(a.clone()));
        match el.port_end {
            None => {
                assign_guid(&mut b, guid_prefix.as_deref(), idx, kw)?;
                binds.push(b);
                idx += 1;
            }
            Some(end) => {
                let start = el.addr.port();
                assign_guid(&mut b, guid_prefix.as_deref(), idx, kw)?;
                binds.push(b);
                idx += 1;
                let first = binds.len() - 1;
                for port in (start + 1)..=end {
                    let mut one = binds[first].clone();
                    one.addr.set_port(port);
                    assign_guid(&mut one, guid_prefix.as_deref(), idx, kw)?;
                    binds.push(one);
                    idx += 1;
                }
            }
        }
    }
    Ok(binds)
}

/// `bind_generate_guid`: `<prefix>-<idx>`, checked for format exactly as `HAProxy` checks
/// the generated GUID (`guid_is_valid_fmt`), and stored on the listener.
fn assign_guid(bind: &mut BindConfig, prefix: Option<&str>, idx: usize, kw: &Token) -> Result<(), ConfigError> {
    let Some(prefix) = prefix else { return Ok(()) };
    let uid = format!("{prefix}-{idx}");
    validate_guid_fmt(&uid).map_err(|e| {
        ConfigError::new(
            kw.line,
            kw.col,
            format!("error on GUID generation : {e}. You may fix it by adjusting guid-prefix."),
        )
    })?;
    bind.guid = Some(uid.into_boxed_str());
    Ok(())
}

/// `bind_parse_id`: a listener id may be given once in a proxy.
fn check_bind_id(binds: &[BindConfig], bind: &BindConfig, kw: &Token, section: &str) -> Result<(), ConfigError> {
    let Some(id) = bind.id else { return Ok(()) };
    if let Some(other) = binds.iter().find(|b| b.id == Some(id)) {
        return Err(ConfigError::new(
            kw.line,
            kw.col,
            format!(
                "'bind {}' in section '{section}' : 'id' : custom id {id} already used by 'bind {}'",
                bind.display_addr(),
                other.display_addr()
            ),
        ));
    }
    Ok(())
}

pub(crate) fn parse_listen_bind(
    proxy: &mut ListenSection,
    tokens: &[Token],
    kw: &Token,
    prefix: &str,
) -> Result<(), ConfigError> {
    let binds = parse_bind(tokens, kw, "listen", prefix)?;
    for mut bind in binds {
        // As a frontend's (`parse_frontend_bind`): `src/cfgparse.c` treats both alike.
        if bind.quic && !bind.ssl {
            return Err(ConfigError::new(kw.line, kw.col, "QUIC protocol detected, enabling ssl. Use 'ssl' to shut this warning. Proxy no SSL certificate specified for bind (use 'crt')".to_string()));
        }
        if bind.quic && bind.alpn.is_empty() {
            bind.alpn.push("h3".to_string());
        }
        if !bind.is_unix() && proxy.binds.iter().all(BindConfig::is_unix) {
            proxy.addr = bind.addr;
        }
        check_bind_id(&proxy.binds, &bind, kw, "listen")?;
        proxy.accept_proxy |= bind.accept_proxy;
        proxy.accept_proxy_v2 |= bind.accept_proxy_v2;
        proxy.binds.push(bind);
    }
    Ok(())
}

pub(crate) fn parse_frontend_bind(
    fe: &mut FrontendSection,
    tokens: &[Token],
    kw: &Token,
    prefix: &str,
) -> Result<(), ConfigError> {
    let binds = parse_bind(tokens, kw, "frontend", prefix)?;
    for mut bind in binds {
        if !bind.is_unix() && fe.bind.is_none() {
            fe.bind = Some(bind.addr);
        }
        fe.accept_proxy |= bind.accept_proxy;
        fe.accept_proxy_v2 |= bind.accept_proxy_v2;

        if bind.quic && !bind.ssl {
            return Err(ConfigError::new(kw.line, kw.col, "QUIC protocol detected, enabling ssl. Use 'ssl' to shut this warning. Proxy no SSL certificate specified for bind (use 'crt')".to_string()));
        }
        if bind.quic && bind.alpn.is_empty() {
            bind.alpn.push("h3".to_string());
        }
        check_bind_id(&fe.binds, &bind, kw, "frontend")?;
        fe.binds.push(bind);
    }
    Ok(())
}

pub(crate) fn parse_option_listen(
    proxy: &mut ListenSection,
    tokens: &[Token],
    kw: &Token,
) -> Result<(), ConfigError> {
    if let Some(renamed) = rename_deprecated_option(OptSection::Listen, tokens, kw)? {
        return parse_option_listen(proxy, &renamed, kw);
    }
    // `option httplog`/`tcplog` (and `clf`) are the log format (T53), ahead of the option
    // table: the table would otherwise warn and drop them.
    if let Some(spec) = parse_log_option(tokens, kw) {
        proxy.log_format = Some(spec?);
        return Ok(());
    }
    if !check_option(OptSection::Listen, tokens, kw)? {
        return Ok(());
    }
    match tokens[1].text.as_str() {
        "forwardfor" => {
            let (except, if_none, header) = parse_forward_option(tokens, kw)?;
            proxy.forwardfor = Some(except);
            proxy.forwardfor_if_none = if_none;
            proxy.forwardfor_header_name = header;
        }
        "originalto" => {
            let (except, _, header) = parse_forward_option(tokens, kw)?;
            proxy.originalto = Some(except);
            proxy.originalto_header_name = header;
        }
        "forwarded" => proxy.forwarded = Some(Box::new(parse_forwarded_option(tokens)?)),
        "redispatch" => set_redispatch(&mut proxy.redisp, &mut proxy.redisp_after, tokens),
        "http-buffer-request" => proxy.buffer_request = true,
        "http-use-proxy-header" => proxy.use_proxy_header = true,
        "abortonclose" => proxy.abortonclose = Some(true),
        "idle-close-on-response" => proxy.idle_close_on_response = Some(true),
        "nolinger" => proxy.nolinger = Some(true),
        "http-pretend-keepalive" => proxy.http_pretend_keepalive = Some(true),
        "http-server-close" => proxy.http_mode = HttpMode::ServerClose,
        "httpclose" => proxy.http_mode = HttpMode::Close,
        "persist" => proxy.persist = true,
        "checkcache" => proxy.checkcache = true,
        "allbackups" => proxy.allbackups = true,
        "prefer-last-server" => proxy.prefer_last_server = true,
        "http-keep-alive" => proxy.http_mode = HttpMode::KeepAlive,
        "dontlognull" => proxy.dontlognull = true,
        "socket-stats" => proxy.socket_stats = true,
        "http-ignore-probes" => proxy.http_ignore_probes = true,
        "disable-h2-upgrade" => proxy.disable_h2_upgrade = true,
        "h1-case-adjust-bogus-client" => proxy.h1_adjust |= crate::ast::H1_ADJ_CLIENT,
        "h1-case-adjust-bogus-server" => proxy.h1_adjust |= crate::ast::H1_ADJ_SERVER,
        "http-drop-request-trailers" => proxy.h1_adjust |= crate::ast::H1_DROP_REQ_TRAILERS,
        "http-drop-response-trailers" => proxy.h1_adjust |= crate::ast::H1_DROP_RES_TRAILERS,
        "dontlog-normal" | "log-separate-errors" | "logasap" => proxy.log_opts |= crate::ast::log_opt_bit(&tokens[1].text),
        "accept-unsafe-violations-in-http-request" => proxy.stats.accept_unsafe_request = true,
        "accept-unsafe-violations-in-http-response" | "accept-invalid-http-response" => {
            proxy.stats.accept_unsafe_response = true;
        }
        "log-health-checks" => proxy.log_health_checks = true,
        "httpchk" => {
            take_own_http_check(&mut proxy.http_check_own, &mut proxy.httpchk, &mut proxy.http_checks);
            parse_httpchk_option(&mut proxy.httpchk, tokens, kw)?;
            proxy.httpchk_own = true;
        }
        "tcp-check" => proxy.tcp_check = true,
        "clitcpka" => proxy.clitcpka = true,
        "srvtcpka" => proxy.srvtcpka = true,
        // `option tcpka`: both sides, as this section has both capabilities.
        "tcpka" => (proxy.clitcpka, proxy.srvtcpka) = (true, true),
        "http-restrict-req-hdr-names" => proxy.restrict_req_hdr_names = http_restrict_req_hdr_names(tokens, kw)?,
        _ => {
            parse_proto_check_option(&mut proxy.proto_check, tokens, kw)?;
        }
    }
    Ok(())
}

pub(crate) fn parse_option_frontend(
    fe: &mut FrontendSection,
    tokens: &[Token],
    kw: &Token,
) -> Result<(), ConfigError> {
    if let Some(renamed) = rename_deprecated_option(OptSection::Frontend, tokens, kw)? {
        return parse_option_frontend(fe, &renamed, kw);
    }
    // `option httplog`/`tcplog` (and `clf`) are the log format (T53), ahead of the option
    // table: the table would otherwise warn and drop them.
    if let Some(spec) = parse_log_option(tokens, kw) {
        fe.log_format = Some(spec?);
        return Ok(());
    }
    if !check_option(OptSection::Frontend, tokens, kw)? {
        return Ok(());
    }
    // `option tcpka` in a frontend: the client side only (`PR_CAP_FE`).
    if tokens[1].text == "clitcpka" || tokens[1].text == "tcpka" {
        fe.clitcpka = true;
        return Ok(());
    }
    // The options a frontend implements are `forwardfor`, `originalto` and
    // `accept-unsafe-violations-in-http-request`; every other one `check_option` lets
    // through needs a backend, and was warned about there.
    if tokens[1].text == "accept-unsafe-violations-in-http-request" {
        fe.stats.accept_unsafe_request = true;
        return Ok(());
    }
    if tokens[1].text == "http-buffer-request" {
        fe.buffer_request = true;
        return Ok(());
    }
    if tokens[1].text == "http-use-proxy-header" {
        fe.use_proxy_header = true;
        return Ok(());
    }
    if tokens[1].text == "nolinger" {
        fe.nolinger = Some(true);
        return Ok(());
    }
    if tokens[1].text == "idle-close-on-response" {
        fe.idle_close_on_response = Some(true);
        return Ok(());
    }
    if tokens[1].text == "abortonclose" {
        fe.abortonclose = Some(true);
        return Ok(());
    }
    if matches!(tokens[1].text.as_str(), "http-server-close" | "http-keep-alive" | "httpclose") {
        fe.http_mode = match tokens[1].text.as_str() {
            "http-server-close" => HttpMode::ServerClose,
            "httpclose" => HttpMode::Close,
            _ => HttpMode::KeepAlive,
        };
        return Ok(());
    }
    if tokens[1].text == "dontlognull" {
        fe.dontlognull = true;
        return Ok(());
    }
    if tokens[1].text == "socket-stats" {
        fe.socket_stats = true;
        return Ok(());
    }
    if tokens[1].text == "http-ignore-probes" {
        fe.http_ignore_probes = true;
        return Ok(());
    }
    if tokens[1].text == "disable-h2-upgrade" {
        fe.disable_h2_upgrade = true;
        return Ok(());
    }
    if tokens[1].text == "http-restrict-req-hdr-names" {
        fe.restrict_req_hdr_names = http_restrict_req_hdr_names(tokens, kw)?;
        return Ok(());
    }
    if tokens[1].text == "h1-case-adjust-bogus-client" {
        fe.h1_adjust |= crate::ast::H1_ADJ_CLIENT;
        return Ok(());
    }
    if tokens[1].text == "http-drop-response-trailers" {
        fe.h1_adjust |= crate::ast::H1_DROP_RES_TRAILERS;
        return Ok(());
    }
    if matches!(tokens[1].text.as_str(), "dontlog-normal" | "log-separate-errors" | "logasap") {
        fe.log_opts |= crate::ast::log_opt_bit(&tokens[1].text);
        return Ok(());
    }
    let (except, if_none, header) = parse_forward_option(tokens, kw)?;
    if tokens[1].text == "forwardfor" {
        fe.forwardfor = Some(except);
        fe.forwardfor_if_none = if_none;
        fe.forwardfor_header_name = header;
    } else {
        fe.originalto = Some(except);
        fe.originalto_header_name = header;
    }
    Ok(())
}

pub(crate) fn parse_option_backend(
    be: &mut BackendSection,
    tokens: &[Token],
    kw: &Token,
) -> Result<(), ConfigError> {
    if let Some(renamed) = rename_deprecated_option(OptSection::Backend, tokens, kw)? {
        return parse_option_backend(be, &renamed, kw);
    }
    // Parsed (an error in it is still an error) and ignored in backends, as `HAProxy`
    // ignores it ("'option httplog' directive is ignored in backends").
    if let Some(spec) = parse_log_option(tokens, kw) {
        // `httpslog` too: refused where it would take effect, ignored here like the rest.
        return if tokens[1].text == "httpslog" { Ok(()) } else { spec.map(|_| ()) };
    }
    if !check_option(OptSection::Backend, tokens, kw)? {
        return Ok(());
    }
    match tokens[1].text.as_str() {
        "forwardfor" => {
            let (except, if_none, header) = parse_forward_option(tokens, kw)?;
            be.forwardfor = Some(except);
            be.forwardfor_if_none = if_none;
            be.forwardfor_header_name = header;
        }
        "originalto" => {
            let (except, _, header) = parse_forward_option(tokens, kw)?;
            be.originalto = Some(except);
            be.originalto_header_name = header;
        }
        "forwarded" => be.forwarded = Some(Box::new(parse_forwarded_option(tokens)?)),
        "redispatch" => set_redispatch(&mut be.redisp, &mut be.redisp_after, tokens),
        "http-buffer-request" => be.buffer_request = true,
        "abortonclose" => be.abortonclose = Some(true),
        "nolinger" => be.nolinger = Some(true),
        "http-pretend-keepalive" => be.http_pretend_keepalive = Some(true),
        "http-server-close" => be.http_mode = HttpMode::ServerClose,
        "httpclose" => be.http_mode = HttpMode::Close,
        "persist" => be.persist = true,
        "checkcache" => be.checkcache = true,
        "allbackups" => be.allbackups = true,
        "prefer-last-server" => be.prefer_last_server = true,
        "h1-case-adjust-bogus-server" => be.h1_adjust |= crate::ast::H1_ADJ_SERVER,
        "http-drop-request-trailers" => be.h1_adjust |= crate::ast::H1_DROP_REQ_TRAILERS,
        "http-keep-alive" => be.http_mode = HttpMode::KeepAlive,
        "accept-unsafe-violations-in-http-response" | "accept-invalid-http-response" => {
            be.stats.accept_unsafe_response = true;
        }
        "log-health-checks" => be.log_health_checks = true,
        "httpchk" => {
            take_own_http_check(&mut be.http_check_own, &mut be.httpchk, &mut be.http_checks);
            parse_httpchk_option(&mut be.httpchk, tokens, kw)?;
            be.httpchk_own = true;
        }
        "tcp-check" => be.tcp_check = true,
        "srvtcpka" => be.srvtcpka = true,
        // `option tcpka` in a backend: the server side only (`PR_CAP_BE`).
        "tcpka" => be.srvtcpka = true,
        "http-restrict-req-hdr-names" => be.restrict_req_hdr_names = http_restrict_req_hdr_names(tokens, kw)?,
        _ => {
            parse_proto_check_option(&mut be.proto_check, tokens, kw)?;
        }
    }
    Ok(())
}

/// `no option <name>` in a proxy section: turns off an option this section inherited.
pub(crate) fn parse_no_listen(proxy: &mut ListenSection, tokens: &[Token], kw: &Token) -> Result<(), ConfigError> {
    if tokens.get(1).is_some_and(|t| t.text == "log") {
        proxy.logs.clear();
        proxy.log_global = false;
        return Ok(());
    }
    if tokens.get(1).is_none_or(|t| t.text != "option") {
        return parse_no_directive(tokens, kw);
    }
    match check_no_option(OptSection::Listen, tokens, kw)? {
        Some("redispatch") => (proxy.redisp, proxy.redisp_after) = (false, -1),
        Some("http-buffer-request") => proxy.buffer_request = false,
        Some("http-use-proxy-header") => proxy.use_proxy_header = false,
        Some("abortonclose") => proxy.abortonclose = Some(false),
        Some("idle-close-on-response") => proxy.idle_close_on_response = Some(false),
        Some("nolinger") => proxy.nolinger = Some(false),
        Some("http-pretend-keepalive") => proxy.http_pretend_keepalive = Some(false),
        Some("http-server-close") if proxy.http_mode == HttpMode::ServerClose => proxy.http_mode = HttpMode::KeepAlive,
        Some("httpclose") if proxy.http_mode == HttpMode::Close => proxy.http_mode = HttpMode::KeepAlive,
        Some("persist") => proxy.persist = false,
        Some("checkcache") => proxy.checkcache = false,
        Some("allbackups") => proxy.allbackups = false,
        Some("prefer-last-server") => proxy.prefer_last_server = false,
        Some("dontlognull") => proxy.dontlognull = false,
        Some("socket-stats") => proxy.socket_stats = false,
        Some("http-ignore-probes") => proxy.http_ignore_probes = false,
        Some("disable-h2-upgrade") => proxy.disable_h2_upgrade = false,
        Some("h1-case-adjust-bogus-client") => proxy.h1_adjust &= !crate::ast::H1_ADJ_CLIENT,
        Some("h1-case-adjust-bogus-server") => proxy.h1_adjust &= !crate::ast::H1_ADJ_SERVER,
        Some("http-drop-request-trailers") => proxy.h1_adjust &= !crate::ast::H1_DROP_REQ_TRAILERS,
        Some("http-drop-response-trailers") => proxy.h1_adjust &= !crate::ast::H1_DROP_RES_TRAILERS,
        Some(n @ ("dontlog-normal" | "log-separate-errors" | "logasap")) => proxy.log_opts &= !crate::ast::log_opt_bit(n),
        Some("accept-unsafe-violations-in-http-request") => proxy.stats.accept_unsafe_request = false,
        Some("accept-unsafe-violations-in-http-response") => proxy.stats.accept_unsafe_response = false,
        Some("log-health-checks") => proxy.log_health_checks = false,
        Some("forwarded") => proxy.forwarded = None,
        Some("clitcpka") => proxy.clitcpka = false,
        Some("srvtcpka") => proxy.srvtcpka = false,
        _ => {}
    }
    Ok(())
}

pub(crate) fn parse_no_frontend(fe: &mut FrontendSection, tokens: &[Token], kw: &Token) -> Result<(), ConfigError> {
    if tokens.get(1).is_some_and(|t| t.text == "log") {
        fe.logs.clear();
        fe.log_global = false;
        return Ok(());
    }
    if tokens.get(1).is_none_or(|t| t.text != "option") {
        return parse_no_directive(tokens, kw);
    }
    match check_no_option(OptSection::Frontend, tokens, kw)? {
        Some("accept-unsafe-violations-in-http-request") => fe.stats.accept_unsafe_request = false,
        Some("http-buffer-request") => fe.buffer_request = false,
        Some("http-use-proxy-header") => fe.use_proxy_header = false,
        Some("nolinger") => fe.nolinger = Some(false),
        Some("abortonclose") => fe.abortonclose = Some(false),
        Some("idle-close-on-response") => fe.idle_close_on_response = Some(false),
        Some("http-server-close") if fe.http_mode == HttpMode::ServerClose => fe.http_mode = HttpMode::KeepAlive,
        Some("httpclose") if fe.http_mode == HttpMode::Close => fe.http_mode = HttpMode::KeepAlive,
        Some("dontlognull") => fe.dontlognull = false,
        Some("socket-stats") => fe.socket_stats = false,
        Some("http-ignore-probes") => fe.http_ignore_probes = false,
        Some("disable-h2-upgrade") => fe.disable_h2_upgrade = false,
        Some("h1-case-adjust-bogus-client") => fe.h1_adjust &= !crate::ast::H1_ADJ_CLIENT,
        Some("http-drop-response-trailers") => fe.h1_adjust &= !crate::ast::H1_DROP_RES_TRAILERS,
        Some(n @ ("dontlog-normal" | "log-separate-errors" | "logasap")) => fe.log_opts &= !crate::ast::log_opt_bit(n),
        Some("clitcpka") => fe.clitcpka = false,
        _ => {}
    }
    Ok(())
}

pub(crate) fn parse_no_backend(be: &mut BackendSection, tokens: &[Token], kw: &Token) -> Result<(), ConfigError> {
    if tokens.get(1).is_some_and(|t| t.text == "log") {
        be.logs.clear();
        be.log_global = false;
        return Ok(());
    }
    if tokens.get(1).is_none_or(|t| t.text != "option") {
        return parse_no_directive(tokens, kw);
    }
    match check_no_option(OptSection::Backend, tokens, kw)? {
        Some("redispatch") => (be.redisp, be.redisp_after) = (false, -1),
        Some("http-buffer-request") => be.buffer_request = false,
        Some("abortonclose") => be.abortonclose = Some(false),
        Some("nolinger") => be.nolinger = Some(false),
        Some("http-pretend-keepalive") => be.http_pretend_keepalive = Some(false),
        Some("http-server-close") if be.http_mode == HttpMode::ServerClose => be.http_mode = HttpMode::KeepAlive,
        Some("httpclose") if be.http_mode == HttpMode::Close => be.http_mode = HttpMode::KeepAlive,
        Some("persist") => be.persist = false,
        Some("checkcache") => be.checkcache = false,
        Some("allbackups") => be.allbackups = false,
        Some("prefer-last-server") => be.prefer_last_server = false,
        Some("h1-case-adjust-bogus-server") => be.h1_adjust &= !crate::ast::H1_ADJ_SERVER,
        Some("http-drop-request-trailers") => be.h1_adjust &= !crate::ast::H1_DROP_REQ_TRAILERS,
        Some("log-health-checks") => be.log_health_checks = false,
        Some("forwarded") => be.forwarded = None,
        Some("accept-unsafe-violations-in-http-response") => be.stats.accept_unsafe_response = false,
        Some("srvtcpka") => be.srvtcpka = false,
        _ => {}
    }
    Ok(())
}

/// `monitor fail if|unless <cond>` (frontend and listen sections): `src/cfgparse-listen.c`.
fn parse_monitor(
    monitor_fail: &mut Vec<crate::ast::AclCondition>,
    tokens: &[Token],
    kw: &Token,
) -> Result<(), ConfigError> {
    if tokens.get(1).map(|t| t.text.as_str()) != Some("fail") {
        return Err(ConfigError::new(kw.line, kw.col, "'monitor' only supports 'fail'."));
    }
    if !matches!(tokens.get(2).map(|t| t.text.as_str()), Some("if" | "unless")) {
        return Err(ConfigError::new(
            kw.line,
            kw.col,
            "'monitor fail' requires either 'if' or 'unless' followed by a condition.",
        ));
    }
    // The check above leaves a condition to parse, so this never yields `None`.
    monitor_fail.extend(parse_acl_condition_from_tokens(&tokens[2..])?);
    Ok(())
}

/// `monitor-uri <uri>` (frontend and listen sections).
pub(crate) fn parse_monitor_uri(
    monitor_uri: &mut Option<String>,
    tokens: &[Token],
    kw: &Token,
) -> Result<(), ConfigError> {
    let Some(uri) = tokens.get(1).filter(|t| !t.text.is_empty()) else {
        return Err(ConfigError::new(kw.line, kw.col, "'monitor-uri' expects an URI."));
    };
    *monitor_uri = Some(uri.text.clone());
    Ok(())
}

/// The capability a TCP-keepalive setting requires: `clitcpka-*` needs the frontend capability,
/// `srvtcpka-*` the backend one (`proxy_parse_tcpka_*`).
#[derive(Clone, Copy, PartialEq)]
pub(crate) enum TcpkaCap {
    Frontend,
    Backend,
}

/// The capabilities a proxy section carries.
#[derive(Clone, Copy, PartialEq)]
pub(crate) enum SectionCap {
    Frontend, // frontend: no backend capability
    Backend,  // backend: no frontend capability
    Both,     // listen / defaults: both capabilities
}

/// `clitcpka-cnt`/`srvtcpka-cnt` (`proxy_parse_tcpka_cnt`): a decimal integer. `target` is
/// `Some` when the section carries the value; when it is `None` the section lacks the needed
/// capability, so the value is parsed (to reject a malformed argument) but only warned as
/// ignored.
pub(crate) fn parse_tcpka_cnt(
    target: Option<&mut u32>,
    tokens: &[Token],
    kw: &Token,
    section: SectionCap,
    needed: TcpkaCap,
    name: &str,
) -> Result<(), ConfigError> {
    super::platform::keepalive_keyword(kw)?;
    let cnt = parse_tcpka_cnt_value(tokens, kw)?;
    tcpka_cap_warning(kw, section, needed, name);
    if let Some(t) = target {
        *t = cnt;
    }
    Ok(())
}

/// `clitcpka-idle`/`clitcpka-intvl`/`srvtcpka-idle`/`srvtcpka-intvl`
/// (`proxy_parse_tcpka_idle` / `proxy_parse_tcpka_intvl`): a time in seconds, rounded up, with
/// the same capability handling as the count.
pub(crate) fn parse_tcpka_time(
    target: Option<&mut u32>,
    tokens: &[Token],
    kw: &Token,
    section: SectionCap,
    needed: TcpkaCap,
    name: &str,
) -> Result<(), ConfigError> {
    super::platform::keepalive_keyword(kw)?;
    let secs = parse_tcpka_time_value(tokens, kw)?;
    tcpka_cap_warning(kw, section, needed, name);
    if let Some(t) = target {
        *t = secs;
    }
    Ok(())
}

/// `proxy_parse_tcpka_*`: a setting the section has no capability for is warned as ignored.
fn tcpka_cap_warning(kw: &Token, section: SectionCap, needed: TcpkaCap, name: &str) {
    match (section, needed) {
        (SectionCap::Backend, TcpkaCap::Frontend) => {
            warn::push(
                kw.line,
                WarnStyle::Spaced,
                &format!(
                    "{} will be ignored because backend '{}' has no frontend capability",
                    kw.text, name
                ),
            );
        }
        (SectionCap::Frontend, TcpkaCap::Backend) => {
            warn::push(
                kw.line,
                WarnStyle::Spaced,
                &format!(
                    "{} will be ignored because frontend '{}' has no backend capability",
                    kw.text, name
                ),
            );
        }
        _ => {}
    }
}

fn parse_tcpka_cnt_value(tokens: &[Token], kw: &Token) -> Result<u32, ConfigError> {
    if tokens.len() < 2 || tokens[1].text.is_empty() {
        return Err(ConfigError::new(
            kw.line,
            kw.col,
            format!("'{}' expects an integer value", kw.text),
        ));
    }
    // `strtol(args[1], &res, 0)` stored in an `unsigned int`: an optional sign, then `0x`/`0X`
    // for hex, a leading `0` for octal, decimal otherwise. The first character the base does not
    // take is the one the error names.
    let text = &tokens[1].text;
    let bytes = text.as_bytes();
    let mut i = 0;
    let neg = match bytes.first() {
        Some(b'-') => { i = 1; true }
        Some(b'+') => { i = 1; false }
        _ => false,
    };
    let radix = if bytes.get(i) == Some(&b'0') && matches!(bytes.get(i + 1), Some(b'x' | b'X')) && bytes.get(i + 2).is_some_and(u8::is_ascii_hexdigit) {
        i += 2;
        16
    } else if bytes.get(i) == Some(&b'0') {
        8
    } else {
        10
    };
    let mut v: u64 = 0;
    for c in text[i..].chars() {
        let Some(d) = c.to_digit(radix) else {
            return Err(ConfigError::new(
                kw.line,
                kw.col,
                format!("'{}' : unexpected character '{}' in integer value '{}'", kw.text, c, text),
            ));
        };
        v = v.saturating_mul(u64::from(radix)).saturating_add(u64::from(d));
    }
    // `strtol` saturates at `LONG_MAX`; the store keeps the low 32 bits.
    let v = v.min(i64::MAX as u64) as i64;
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let v = (if neg { v.wrapping_neg() } else { v }) as u32;
    Ok(v)
}

/// `max-keep-alive-queue <n>` (`proxy_parse_max_ka_queue`, src/proxy.c). Stores `<n+1>` so
/// that the user-facing value `-1` (no limit) is stored as zero.
pub(crate) fn parse_max_keep_alive_queue(max_ka_queue: &mut Option<i32>, tokens: &[Token], kw: &Token) -> Result<(), ConfigError> {
    if tokens.len() < 2 || tokens[1].text.is_empty() {
        return Err(ConfigError::new(
            kw.line,
            kw.col,
            format!("'{}' expects expects an integer value (or -1 to disable)", kw.text),
        ));
    }
    // `strtol(args[1], &res, 0)`: an optional sign, then `0x`/`0X` for hex, a leading `0` for
    // octal, decimal otherwise. The first character the base does not take is the one the
    // error names.
    let text = &tokens[1].text;
    let bytes = text.as_bytes();
    let mut i = 0;
    let neg = match bytes.first() {
        Some(b'-') => { i = 1; true }
        Some(b'+') => { i = 1; false }
        _ => false,
    };
    let radix = if bytes.get(i) == Some(&b'0') && matches!(bytes.get(i + 1), Some(b'x' | b'X')) && bytes.get(i + 2).is_some_and(u8::is_ascii_hexdigit) {
        i += 2;
        16
    } else if bytes.get(i) == Some(&b'0') {
        8
    } else {
        10
    };
    let mut v: i64 = 0;
    for c in text[i..].chars() {
        let Some(d) = c.to_digit(radix) else {
            return Err(ConfigError::new(
                kw.line,
                kw.col,
                format!("'{}' : unexpected character '{}' in integer value '{}'", kw.text, c, text),
            ));
        };
        v = v.saturating_mul(i64::from(radix)).saturating_add(i64::from(d));
    }
    let v = if neg { v.wrapping_neg() } else { v };
    // `strtol` saturates at `LONG_MAX`; the store keeps the low 32 bits.
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let v = v.min(i64::MAX) as i32;
    *max_ka_queue = Some(v.saturating_add(1));
    Ok(())
}

/// `rate-limit sessions <n>` (`src/proxy.c` `proxy_parse_rate_limit`): the per-frontend
/// session-rate ceiling. `0` disables the limit. The backend-only warning runs before the
/// duplicate-override warning; a backend's `rate-limit` is accepted with a warning and
/// ignored.
pub(crate) fn parse_rate_limit(
    current: &mut Option<u32>,
    defaults_value: Option<u32>,
    has_frontend_capability: bool,
    proxy_name: &str,
    tokens: &[Token],
    kw: &Token,
) -> Result<(), ConfigError> {
    let sub = tokens.get(1).map(|t| t.text.as_str()).unwrap_or("");
    if sub != "sessions" {
        return Err(ConfigError::new(
            kw.line,
            kw.col,
            format!("'rate-limit' only supports 'sessions' (got '{sub}')"),
        ));
    }
    let Some(value_token) = tokens.get(2).filter(|t| !t.text.is_empty()) else {
        return Err(ConfigError::new(
            kw.line,
            kw.col,
            "'rate-limit sessions' expects expects an integer value (in sessions/second)".to_string(),
        ));
    };
    // `strtoul(args[2], &res, 0)`: an optional sign, then `0x`/`0X` for hex, a leading `0` for
    // octal, decimal otherwise. The first character the base does not take is the one the
    // error names.
    let text = &value_token.text;
    let bytes = text.as_bytes();
    let mut i = 0;
    let neg = match bytes.first() {
        Some(b'-') => { i = 1; true }
        Some(b'+') => { i = 1; false }
        _ => false,
    };
    let radix = if bytes.get(i) == Some(&b'0') && matches!(bytes.get(i + 1), Some(b'x' | b'X')) && bytes.get(i + 2).is_some_and(u8::is_ascii_hexdigit) {
        i += 2;
        16
    } else if bytes.get(i) == Some(&b'0') {
        8
    } else {
        10
    };
    let mut v: u64 = 0;
    for c in text[i..].chars() {
        let Some(d) = c.to_digit(radix) else {
            return Err(ConfigError::new(
                kw.line,
                kw.col,
                format!("'rate-limit sessions' : unexpected character '{c}' in integer value '{text}'"),
            ));
        };
        v = v.wrapping_mul(u64::from(radix)).wrapping_add(u64::from(d));
    }
    // `strtoul` keeps the low 32 bits; a negative value is the negation modulo 2^32.
    #[allow(clippy::cast_possible_truncation)]
    let val = if neg { 0u32.wrapping_sub(v as u32) } else { v as u32 };

    if !has_frontend_capability {
        warn::push(
            kw.line,
            WarnStyle::Spaced,
            &format!("rate-limit sessions will be ignored because backend '{proxy_name}' has no frontend capability"),
        );
    } else if current.unwrap_or(0) != defaults_value.unwrap_or(0) {
        warn::push(
            kw.line,
            WarnStyle::Spaced,
            "overwriting rate-limit sessions which was already specified",
        );
    }
    *current = Some(val);
    Ok(())
}

fn parse_tcpka_time_value(tokens: &[Token], kw: &Token) -> Result<u32, ConfigError> {
    if tokens.len() < 2 || tokens[1].text.is_empty() {
        return Err(ConfigError::new(
            kw.line,
            kw.col,
            format!("'{}' expects an integer value", kw.text),
        ));
    }
    parse_time_secs(&tokens[1].text).map_err(|e| match e {
        TimeErr::Char(c) => ConfigError::new(
            kw.line,
            kw.col,
            format!("unexpected character '{c}' in argument to <{}>.", kw.text),
        ),
        TimeErr::Over => ConfigError::new(
            kw.line,
            kw.col,
            format!(
                "timer overflow in argument '{}' to '{}' (maximum value is 2147483647 ms or ~24.8 days)",
                tokens[1].text, kw.text
            ),
        ),
    })
}


