// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

use super::*;
use crate::ast::HttpMode;

#[allow(clippy::too_many_lines)]
pub(crate) fn parse_defaults_directive(
    defaults: &mut DefaultsSection,
    tokens: &[Token],
    kw: &Token,
    email_alert: &mut EmailAlert,
) -> Result<(), ConfigError> {
    match kw.text.as_str() {
        "mode" => {
            let mut mode = defaults.mode.unwrap_or(Mode::Tcp);
            parse_mode(&mut mode, tokens, kw)?;
            defaults.mode = Some(mode);
            Ok(())
        }
        "default_backend" => parse_default_backend(&mut defaults.default_backend, tokens, kw),
        "disabled" => {
            if let Some(extra) = tokens.get(1) {
                return Err(ConfigError::new(kw.line, kw.col, format!("'disabled' cannot handle unexpected argument '{}'.", extra.text)));
            }
            defaults.disabled = true;
            Ok(())
        }
        "enabled" => {
            if let Some(extra) = tokens.get(1) {
                return Err(ConfigError::new(kw.line, kw.col, format!("'enabled' cannot handle unexpected argument '{}'.", extra.text)));
            }
            defaults.disabled = false;
            Ok(())
        }
        "monitor-uri" => parse_monitor_uri(&mut defaults.monitor_uri, tokens, kw),
        "log-steps" => {
            // HAProxy accepts `log-steps` in defaults and it has no effect on the
            // frontends (measured on 3.6-dev1: one log line per request, test
            // `defaults_proxy_kw::l1`; steps apply only where `to_log == LW_LOGSTEPS`).
            // Validate the value, drop it, and warn rather than apply it silently.
            parse_log_steps(&mut None, tokens, kw)?;
            warn::push(kw.line, crate::ast::global::WarnStyle::Bare, &format!(
                "'log-steps' in 'defaults' has no effect and is ignored; set it on the frontend instead."
            ));
            Ok(())
        }
        "timeout" => parse_timeout_directive(&mut defaults.timeouts, tokens, kw, &TimeoutCap::Both),
        "retries" => {
            let mut r = defaults.retries.unwrap_or(0);
            parse_retries(&mut r, tokens, kw)?;
            defaults.retries = Some(r);
            Ok(())
        }
        "retry-on" => {
            let mut r = defaults.retry_on.unwrap_or(crate::ast::RE_CONN_FAILED);
            super::parse_retry_on(&mut r, tokens, kw)?;
            defaults.retry_on = Some(r);
            Ok(())
        }
        "redisp" => parse_redisp(kw),
        "load-server-state-from-file" => {
            defaults.load_server_state = Some(super::server_state::parse_load(tokens, kw)?);
            Ok(())
        }
        "server-state-file-name" => super::server_state::file_name_in_defaults(tokens, kw),
        "maxconn" => {
            let mut mc = defaults.maxconn.unwrap_or(0);
            parse_maxconn(&mut mc, tokens, kw)?;
            defaults.maxconn = Some(mc);
            Ok(())
        }
        "fullconn" => {
            let mut fc = defaults.fullconn.unwrap_or(0);
            super::parse_fullconn(&mut fc, tokens, kw)?;
            defaults.fullconn = Some(fc);
            Ok(())
        }
        "max-session-srv-conns" => super::parse_max_session_srv_conns(&mut defaults.max_session_srv_conns, tokens, kw),
        "backlog" => {
            let mut b = defaults.backlog.unwrap_or(0);
            super::parse_backlog(&mut b, tokens, kw)?;
            defaults.backlog = Some(b);
            Ok(())
        }
        "max-keep-alive-queue" => parse_max_keep_alive_queue(&mut defaults.max_keep_alive_queue, tokens, kw),
        "rate-limit" => {
            let inherited = defaults.rate_limit_sessions;
            parse_rate_limit(&mut defaults.rate_limit_sessions, inherited, true, "", tokens, kw)
        }
        "balance" => {
            let mut b = defaults.balance.unwrap_or_default();
            parse_balance(&mut b, &mut defaults.balance_uri, tokens, kw)?;
            defaults.balance = Some(b);
            Ok(())
        }
        "cookie" => {
            let mut c = defaults.cookie.clone();
            parse_cookie(&mut c, tokens, kw)?;
            defaults.cookie = c;
            Ok(())
        }
        "id" => Err(ConfigError::new(kw.line, kw.col, "'id' not allowed in 'defaults' section.")),
        "guid" => Err(ConfigError::new(kw.line, kw.col, "'guid' not allowed in 'defaults' section.")),
        "be-unpublished" => Err(ConfigError::new(kw.line, kw.col, "'be-unpublished' not allowed in 'defaults' section.")),
        "force-persist" | "ignore-persist" => Err(ConfigError::new(
            kw.line,
            kw.col,
            format!("'{}' not allowed in 'defaults' section.", kw.text),
        )),
        "default-server" => parse_default_server(&mut defaults.default_server, tokens, kw),
        // The defaults' `source` is inherited by every server of the proxies that don't set
        // their own; it is a single address/port (no range) on this line.
        "source" => {
            defaults.source = Some(server::parse_source_arg(&tokens[..], None, false)?);
            Ok(())
        }
        "stats" => parse_stats_directive(&mut defaults.stats, tokens, kw, true),
        "errorfile" | "errorfiles" | "http-error" | "errorloc" | "errorloc302" | "errorloc303" => {
            parse_proxy_error_page(&mut defaults.error_files, &mut defaults.error_replies, tokens, kw)
        }
        // `stream_parse_set_retries`: a retry budget belongs to a backend (named
        // defaults; the anonymous one refuses every `tcp-request content` below).
        "tcp-request" if defaults.name.is_some() && tokens.get(1).is_some_and(|t| t.text == "content") && tokens.get(2).is_some_and(|t| t.text == "set-retries") => {
            Err(ConfigError::new(kw.line, kw.col, "'tcp-request' is not allowed in 'defaults' sections"))
        }
        "tcp-request" => {
            if tokens.len() < 2 {
                return Err(ConfigError::new(
                    kw.line,
                    kw.col,
                    "missing argument for 'tcp-request'",
                ));
            }
            match tokens[1].text.as_str() {
                "inspect-delay" => {
                    if tokens.len() < 3 {
                        return Err(ConfigError::new(
                            kw.line,
                            kw.col,
                            "<tcp-request inspect-delay> expects delay timeout",
                        ));
                    }
                    defaults.tcp_req_inspect_delay = Some(parse_inspect_delay(&tokens[2], "request", "defaults", defaults.name.as_deref().unwrap_or_default())?);
                    Ok(())
                }
                sub @ ("connection" | "session" | "content") if defaults.name.is_none() => Err(ConfigError::new(
                    kw.line,
                    kw.col,
                    format!("tcp-request {sub} is not allowed in anonymous 'defaults' sections"),
                )),
                "connection" => in_proxy(parse_tcp_req_connection(&mut defaults.tcp_req_conn_rules, tokens, kw), "defaults", defaults.name.as_deref().unwrap_or_default()),
                "session" => in_proxy(parse_tcp_req_session(&mut defaults.tcp_req_session_rules, tokens, kw), "defaults", defaults.name.as_deref().unwrap_or_default()),
                "content" => in_proxy(parse_tcp_req_content(&mut defaults.tcp_req_content_rules, tokens, kw), "defaults", defaults.name.as_deref().unwrap_or_default()),
                other => Err(ConfigError::new(
                    tokens[1].line,
                    tokens[1].col,
                    format!("unknown tcp-request subcommand <{other}>, expects 'inspect-delay', 'connection', 'session', or 'content'"),
                )),
            }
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
                    defaults.tcp_res_inspect_delay = Some(parse_inspect_delay(&tokens[2], "response", "defaults", defaults.name.as_deref().unwrap_or_default())?);
                    Ok(())
                }
                "content" if defaults.name.is_none() => Err(ConfigError::new(
                    kw.line,
                    kw.col,
                    "tcp-response content is only allowed in 'backend' sections or 'defaults' section with a name",
                )),
                "content" => in_proxy(parse_tcp_res_content(&mut defaults.tcp_res_content_rules, tokens, kw), "defaults", defaults.name.as_deref().unwrap_or_default()),
                other => Err(ConfigError::new(
                    tokens[1].line,
                    tokens[1].col,
                    format!("unknown tcp-response subcommand <{other}>, expects 'inspect-delay' or 'content'"),
                )),
            }
        }
        // `HAProxy` keeps no rule of an unnamed `defaults` section: the sections that follow
        // do not inherit them (`src/cfgparse-listen.c`).
        "redirect" => Err(ConfigError::new(kw.line, kw.col, "'redirect' not allowed in 'defaults' section.")),
        kw_name @ ("http-request" | "http-response" | "http-after-response") if defaults.name.is_none() => {
            Err(ConfigError::new(kw.line, kw.col, format!("'{kw_name}' not allowed in anonymous 'defaults' section.")))
        }
        "http-request" if tokens.get(1).is_some_and(|t| t.text == "set-retries") => Err(ConfigError::new(
            tokens[1].line,
            tokens[1].col,
            "'set-retries' is not allowed in 'defaults' sections",
        )),
        "http-request" => in_section(parse_http_req_rule(&mut defaults.http_req_rules, tokens, kw), "defaults", defaults.name.as_deref().unwrap_or_default()),
        "http-response" => in_section(parse_http_res_rule(&mut defaults.http_res_rules, tokens, kw), "defaults", defaults.name.as_deref().unwrap_or_default()),
        "http-after-response" => {
            in_section(parse_http_after_res_rule(&mut defaults.http_after_res_rules, tokens, kw), "defaults", defaults.name.as_deref().unwrap_or_default())
        }
        "log" => parse_log(&mut defaults.logs, tokens, kw).map(|g| defaults.log_global |= g),
        "log-tag" => parse_log_tag(tokens, kw).map(|t| defaults.log_tag = Some(t)),
        "option" => parse_option_defaults(defaults, tokens, kw),
        "no" => parse_no_defaults(defaults, tokens, kw),
        "declare" => refuse_declare(DeclareIn::Defaults, kw),
        "contimeout" => parse_contimeout(kw),
        "clitimeout" => parse_clitimeout(kw),
        "srvtimeout" => parse_srvtimeout(kw),
        "dispatch" => parse_dispatch(kw),
        "http-reuse" => parse_http_reuse(&mut defaults.http_reuse, tokens, kw),
        "hash-type" => {
            let mut ht = defaults.hash_type.unwrap_or_default();
            parse_hash_type(&mut ht, tokens, kw)?;
            defaults.hash_type = Some(ht);
            Ok(())
        }
        "hash-preserve-affinity" => {
            // Checked, and not handed to the backends: `HAProxy` does not either (3.6-dev1).
            let mut a = defaults.hash_preserve_affinity.unwrap_or_default();
            parse_hash_preserve_affinity(&mut a, tokens, kw)?;
            defaults.hash_preserve_affinity = Some(a);
            Ok(())
        }
        "hash-balance-factor" => {
            parse_hash_balance_factor(&mut defaults.hash_balance_factor, tokens, kw)?;
            Ok(())
        }
        "grace" => parse_grace(kw),
        "cliexp" => parse_cliexp(kw),
        "srvexp" => parse_srvexp(kw),
        "http-check" => {
            take_own_http_check(&mut defaults.http_check_own, &mut defaults.httpchk, &mut defaults.http_checks);
            parse_http_check_directive(&mut defaults.http_checks, tokens, kw, defaults.httpchk.is_some(), defaults.httpchk_own)?;
            Ok(())
        }
        "tcp-check" => {
            parse_tcp_check_directive(&mut defaults.tcp_checks, tokens, kw)?;
            Ok(())
        }
        "log-format" => {
            defaults.log_format = Some(LogFormatSpec::Custom(Located::at(kw.line, parse_format_arg(tokens, kw)?)?));
            Ok(())
        }
        "log-format-sd" => {
            defaults.log_format_sd = Some(Located::at(kw.line, parse_format_arg(tokens, kw)?)?);
            Ok(())
        }
        "error-log-format" => {
            defaults.error_log_format = Some(Located::at(kw.line, parse_format_arg(tokens, kw)?)?);
            Ok(())
        }
        "unique-id-format" => {
            defaults.unique_id_format = Some(Located::at(kw.line, parse_format_arg(tokens, kw)?)?);
            Ok(())
        }
        "unique-id-header" => match tokens.get(1) {
            Some(t) => {
                defaults.unique_id_header = Some(t.text.clone());
                Ok(())
            }
            None => Err(ConfigError::new(kw.line, kw.col, "unique-id-header expects an argument.".to_string())),
        },
        "http-send-name-header" => {
            defaults.send_name_header = Some(super::proxy::parse_send_name_header(tokens, kw)?);
            Ok(())
        }
        "persist" => {
            defaults.rdp_cookie_name = Some(parse_persist_rdp_cookie(tokens, kw)?);
            Ok(())
        }
        "description" => Err(ConfigError::new(kw.line, kw.col, "'description' not allowed in 'defaults' section.")),
        "monitor" => Err(ConfigError::new(kw.line, kw.col, "'monitor' not allowed in 'defaults' section.")),
        // `HAProxy` (`proxy_parse_capture`): a `capture` in `defaults` is refused, naming the
        // direction (`cookie`, `request` or `response`) it was given.
        "capture" => {
            let what = tokens.get(1).map_or("", |t| t.text.as_str());
            Err(ConfigError::new(kw.line, kw.col, format!("'{} {}' not allowed in 'defaults' section.", kw.text, what)))
        }
        // A `defaults` section has both capabilities, so all six settings are stored as-is.
        "clitcpka-cnt" => super::proxy::parse_tcpka_cnt(Some(&mut defaults.clitcpka_cnt), tokens, kw, super::proxy::SectionCap::Both, super::proxy::TcpkaCap::Frontend, defaults.name.as_deref().unwrap_or_default()),
        "clitcpka-idle" => super::proxy::parse_tcpka_time(Some(&mut defaults.clitcpka_idle), tokens, kw, super::proxy::SectionCap::Both, super::proxy::TcpkaCap::Frontend, defaults.name.as_deref().unwrap_or_default()),
        "clitcpka-intvl" => super::proxy::parse_tcpka_time(Some(&mut defaults.clitcpka_intvl), tokens, kw, super::proxy::SectionCap::Both, super::proxy::TcpkaCap::Frontend, defaults.name.as_deref().unwrap_or_default()),
        "srvtcpka-cnt" => super::proxy::parse_tcpka_cnt(Some(&mut defaults.srvtcpka_cnt), tokens, kw, super::proxy::SectionCap::Both, super::proxy::TcpkaCap::Backend, defaults.name.as_deref().unwrap_or_default()),
        "srvtcpka-idle" => super::proxy::parse_tcpka_time(Some(&mut defaults.srvtcpka_idle), tokens, kw, super::proxy::SectionCap::Both, super::proxy::TcpkaCap::Backend, defaults.name.as_deref().unwrap_or_default()),
        "srvtcpka-intvl" => super::proxy::parse_tcpka_time(Some(&mut defaults.srvtcpka_intvl), tokens, kw, super::proxy::SectionCap::Both, super::proxy::TcpkaCap::Backend, defaults.name.as_deref().unwrap_or_default()),
        "email-alert" => super::mailers::parse_email_alert(email_alert, tokens, kw),
        _ => Err(ConfigError::new(
            kw.line,
            kw.col,
            format!("unknown keyword '{}' in 'defaults' section", kw.text),
        )),
    }
}

#[allow(clippy::unnecessary_wraps)]
pub(crate) fn parse_option_defaults(
    defaults: &mut DefaultsSection,
    tokens: &[Token],
    kw: &Token,
) -> Result<(), ConfigError> {
    if let Some(renamed) = rename_deprecated_option(OptSection::Defaults, tokens, kw)? {
        return parse_option_defaults(defaults, &renamed, kw);
    }
    // `option httplog`/`tcplog` (and `clf`) are the log format (T53), ahead of the option
    // table: the table would otherwise warn and drop them.
    if let Some(spec) = parse_log_option(tokens, kw) {
        defaults.log_format = Some(spec?);
        return Ok(());
    }
    if !check_option(OptSection::Defaults, tokens, kw)? {
        return Ok(());
    }
    match tokens[1].text.as_str() {
        "forwardfor" => {
            let (except, if_none, header) = parse_forward_option(tokens, kw)?;
            defaults.forwardfor = Some(except);
            defaults.forwardfor_if_none = if_none;
            defaults.forwardfor_header_name = header;
        }
        "originalto" => {
            let (except, _, header) = parse_forward_option(tokens, kw)?;
            defaults.originalto = Some(except);
            defaults.originalto_header_name = header;
        }
        "forwarded" => defaults.forwarded = Some(Box::new(parse_forwarded_option(tokens)?)),
        "redispatch" => set_redispatch(&mut defaults.redisp, &mut defaults.redisp_after, tokens),
        "http-buffer-request" => defaults.buffer_request = true,
        "http-use-proxy-header" => defaults.use_proxy_header = true,
        "abortonclose" => defaults.abortonclose = Some(true),
        "idle-close-on-response" => defaults.idle_close_on_response = Some(true),
        "nolinger" => defaults.nolinger = Some(true),
        "http-pretend-keepalive" => defaults.http_pretend_keepalive = Some(true),
        "http-server-close" => defaults.http_mode = HttpMode::ServerClose,
        "httpclose" => defaults.http_mode = HttpMode::Close,
        "persist" => defaults.persist = true,
        "checkcache" => defaults.checkcache = true,
        "allbackups" => defaults.allbackups = true,
        "prefer-last-server" => defaults.prefer_last_server = true,
        "http-keep-alive" => defaults.http_mode = HttpMode::KeepAlive,
        "dontlognull" => defaults.dontlognull = true,
        "socket-stats" => defaults.socket_stats = true,
        "http-ignore-probes" => defaults.http_ignore_probes = true,
        "disable-h2-upgrade" => defaults.disable_h2_upgrade = true,
        "h1-case-adjust-bogus-client" => defaults.h1_adjust |= crate::ast::H1_ADJ_CLIENT,
        "h1-case-adjust-bogus-server" => defaults.h1_adjust |= crate::ast::H1_ADJ_SERVER,
        "http-drop-request-trailers" => defaults.h1_adjust |= crate::ast::H1_DROP_REQ_TRAILERS,
        "http-drop-response-trailers" => defaults.h1_adjust |= crate::ast::H1_DROP_RES_TRAILERS,
        "dontlog-normal" | "log-separate-errors" | "logasap" => defaults.log_opts |= crate::ast::log_opt_bit(&tokens[1].text),
        "accept-unsafe-violations-in-http-request" => defaults.stats.accept_unsafe_request = true,
        "accept-unsafe-violations-in-http-response" | "accept-invalid-http-response" => {
            defaults.stats.accept_unsafe_response = true;
        }
        "log-health-checks" => defaults.log_health_checks = true,
        "httpchk" => {
            take_own_http_check(&mut defaults.http_check_own, &mut defaults.httpchk, &mut defaults.http_checks);
            parse_httpchk_option(&mut defaults.httpchk, tokens, kw)?;
            defaults.httpchk_own = true;
        }
        "tcp-check" => defaults.tcp_check = true,
        "clitcpka" => defaults.clitcpka = true,
        "srvtcpka" => defaults.srvtcpka = true,
        // `option tcpka`: both sides, as this section has both capabilities.
        "tcpka" => (defaults.clitcpka, defaults.srvtcpka) = (true, true),
        "http-restrict-req-hdr-names" => defaults.restrict_req_hdr_names = http_restrict_req_hdr_names(tokens, kw)?,
        _ => {
            parse_proto_check_option(&mut defaults.proto_check, tokens, kw)?;
        }
    }
    Ok(())
}

/// `no option <name>` in `defaults`.
pub(crate) fn parse_no_defaults(defaults: &mut DefaultsSection, tokens: &[Token], kw: &Token) -> Result<(), ConfigError> {
    if tokens.get(1).is_some_and(|t| t.text == "log") {
        defaults.logs.clear();
        defaults.log_global = false;
        return Ok(());
    }
    if tokens.get(1).is_none_or(|t| t.text != "option") {
        return parse_no_directive(tokens, kw);
    }
    match check_no_option(OptSection::Defaults, tokens, kw)? {
        Some("redispatch") => (defaults.redisp, defaults.redisp_after) = (false, -1),
        Some("http-buffer-request") => defaults.buffer_request = false,
        Some("http-use-proxy-header") => defaults.use_proxy_header = false,
        Some("abortonclose") => defaults.abortonclose = Some(false),
        Some("idle-close-on-response") => defaults.idle_close_on_response = Some(false),
        Some("nolinger") => defaults.nolinger = Some(false),
        Some("http-pretend-keepalive") => defaults.http_pretend_keepalive = Some(false),
        Some("http-server-close") if defaults.http_mode == HttpMode::ServerClose => defaults.http_mode = HttpMode::KeepAlive,
        Some("httpclose") if defaults.http_mode == HttpMode::Close => defaults.http_mode = HttpMode::KeepAlive,
        Some("persist") => defaults.persist = false,
        Some("checkcache") => defaults.checkcache = false,
        Some("allbackups") => defaults.allbackups = false,
        Some("prefer-last-server") => defaults.prefer_last_server = false,
        Some("dontlognull") => defaults.dontlognull = false,
        Some("socket-stats") => defaults.socket_stats = false,
        Some("http-ignore-probes") => defaults.http_ignore_probes = false,
        Some("disable-h2-upgrade") => defaults.disable_h2_upgrade = false,
        Some("h1-case-adjust-bogus-client") => defaults.h1_adjust &= !crate::ast::H1_ADJ_CLIENT,
        Some("h1-case-adjust-bogus-server") => defaults.h1_adjust &= !crate::ast::H1_ADJ_SERVER,
        Some("http-drop-request-trailers") => defaults.h1_adjust &= !crate::ast::H1_DROP_REQ_TRAILERS,
        Some("http-drop-response-trailers") => defaults.h1_adjust &= !crate::ast::H1_DROP_RES_TRAILERS,
        Some(n @ ("dontlog-normal" | "log-separate-errors" | "logasap")) => defaults.log_opts &= !crate::ast::log_opt_bit(n),
        Some("accept-unsafe-violations-in-http-request") => defaults.stats.accept_unsafe_request = false,
        Some("accept-unsafe-violations-in-http-response") => defaults.stats.accept_unsafe_response = false,
        Some("log-health-checks") => defaults.log_health_checks = false,
        Some("forwarded") => defaults.forwarded = None,
        Some("clitcpka") => defaults.clitcpka = false,
        Some("srvtcpka") => defaults.srvtcpka = false,
        _ => {}
    }
    Ok(())
}
