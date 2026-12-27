// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

use super::*;
use crate::ast::{AgentCheckConfig, WsProto};
use crate::{ObserveMode, OnErrorMode};

/// The settings a `server` line starts from, and where its keyword loop begins.
pub(crate) enum ServerFrom {
    /// No `from` keyword: the backend's unnamed default-server; keywords start at 3.
    UnnamedDefault,
    /// `from none`: the documented defaults; keywords start at 5.
    None,
    /// `from be:` / `from srv:`: the resolved settings; keywords start at 5.
    Base(DefaultServerConfig),
    /// A `server-template` line: the `from` was already resolved and stripped, so the
    /// constructed line starts its keywords at 3.
    Template(Option<DefaultServerConfig>),
}

/// What a `from` value can name: the section being parsed, and the `backend` and `listen`
/// sections before it (`proxy_be_by_name` finds both kinds; a later one is unknown, as in
/// `HAProxy`, which resolves `from` while it parses the line).
pub(crate) struct FromScope<'a> {
    pub name: &'a str,
    pub servers: &'a [Server],
    pub extras: &'a ServerExtras,
    pub named: &'a std::collections::HashMap<String, DefaultServerConfig>,
    pub default_server: Option<&'a DefaultServerConfig>,
    pub backends: &'a [BackendSection],
    pub listens: &'a [ListenSection],
}

/// One proxy a `from` resolves against: its name, unnamed and named default-servers, servers.
struct Origin<'a> {
    name: &'a str,
    default_server: Option<&'a DefaultServerConfig>,
    named: &'a std::collections::HashMap<String, DefaultServerConfig>,
    servers: &'a [Server],
    extras: &'a ServerExtras,
}

impl<'a> FromScope<'a> {
    /// The proxy `name` names: the current section when empty or its own name, else an
    /// earlier `backend` or `listen` section.
    fn origin(&self, name: &str) -> Option<Origin<'a>> {
        if name.is_empty() || name == self.name {
            return Some(Origin {
                name: self.name,
                default_server: self.default_server,
                named: self.named,
                servers: self.servers,
                extras: self.extras,
            });
        }
        if let Some(b) = self.backends.iter().find(|b| b.name == name) {
            return Some(Origin {
                name: &b.name,
                default_server: b.default_server.as_deref(),
                named: &b.named_default_servers,
                servers: &b.servers,
                extras: &b.server_extras,
            });
        }
        self.listens.iter().find(|l| l.name == name).map(|l| Origin {
            name: &l.name,
            default_server: l.default_server.as_ref(),
            named: &l.named_default_servers,
            servers: &l.servers,
            extras: &l.server_extras,
        })
    }
}

/// Parses the `from` keyword (if present) of a `server` line and resolves it. `from` is
/// positional: it must be the first server setting (position 3), before any other keyword.
pub(crate) fn parse_server_from(scope: &FromScope<'_>, tokens: &[Token], kw: &Token) -> Result<ServerFrom, ConfigError> {
    if tokens.get(3).is_none_or(|t| t.text != "from") {
        return Ok(ServerFrom::UnnamedDefault);
    }
    // The `server` line's `from` errors are prefixed with the server being parsed,
    // `'server <proxy>/<name>' : ` (HAProxy's `_srv_parse_init`); a `default-server` line uses
    // no prefix.
    let prefix = format!("'server {}/{}' : ", scope.name, tokens[1].text);
    let Some(value) = tokens.get(4).map(|t| t.text.as_str()) else {
        return Err(ConfigError::new(
            kw.line,
            kw.col,
            format!("{}from: missing value.", prefix),
        ));
    };
    let base = resolve_from_value(prefix.as_str(), value, scope, kw)?;
    if tokens.get(5).is_some_and(|t| t.text == "from") {
        return Err(ConfigError::new(
            kw.line,
            kw.col,
            format!("{}'from' keyword can only be specified once.", prefix),
        ));
    }
    Ok(match base {
        None => ServerFrom::None,
        Some(cfg) => ServerFrom::Base(cfg),
    })
}

/// Resolves a `from` value into the settings the server (or a named default-server) starts
/// from, or `None` for `from none` (the documented defaults).
fn resolve_from_value(
    prefix: &str,
    value: &str,
    scope: &FromScope<'_>,
    kw: &Token,
) -> Result<Option<DefaultServerConfig>, ConfigError> {
    match value {
        "none" => Ok(None),
        v if v.starts_with("be:") => {
            let be_name = &v[3..];
            let be = scope.origin(be_name).ok_or_else(|| {
                ConfigError::new(kw.line, kw.col, format!("{prefix}from: unknown backend instance '{be_name}'."))
            })?;
            Ok(be.default_server.cloned())
        }
        v if v.starts_with("srv:") => {
            let rest = &v[4..];
            if rest.is_empty() {
                return Err(ConfigError::new(kw.line, kw.col, format!("{prefix}from: require <backend>/<server>.")));
            }
            let (be_name, server_name) = match rest.split_once('/') {
                Some((b, n)) => (b, n),
                None => ("", rest),
            };
            if server_name.is_empty() {
                return Err(ConfigError::new(kw.line, kw.col, format!("{prefix}from: require <backend>/<server>.")));
            }
            let be = scope
                .origin(be_name)
                .ok_or_else(|| ConfigError::new(kw.line, kw.col, format!("{prefix}from: unknown backend '{be_name}'.")))?;
            // `server_find_by_name2` (src/server.c): the regular server wins over the named
            // default-server of the same name.
            let cfg = be
                .servers
                .iter()
                .position(|s| s.id == server_name)
                .map(|i| be.servers[i].to_default_server_config(be.extras, i))
                .or_else(|| be.named.get(server_name).cloned())
                .ok_or_else(|| {
                    ConfigError::new(
                        kw.line,
                        kw.col,
                        format!("{prefix}from: unknown server '{server_name}' in backend '{}'.", be.name),
                    )
                })?;
            Ok(Some(cfg))
        }
        other => Err(ConfigError::new(kw.line, kw.col, format!("{prefix}invalid '{other}' value for 'from' keyword."))),
    }
}

/// The `hash-key` argument (`srv_parse_hash_key`, src/server.c): one of `id`, `id32`,
/// `guid`, `addr`, `addr-port`. The reference binary reports the "has to be" message both
/// when the argument is missing and when it is unrecognized.
fn parse_hash_key(tokens: &[Token], i: usize, server: Option<&str>) -> Result<crate::ast::HashKey, ConfigError> {
    let arg = server_kw_arg(
        tokens,
        i,
        server,
        "has to be 'id', 'id32', 'guid', 'addr', or 'addr-port'.",
    )?;
    let hash_key = match arg.text.as_str() {
        "id" => crate::ast::HashKey::Id,
        "id32" => crate::ast::HashKey::Id32,
        "guid" => crate::ast::HashKey::Guid,
        "addr" => crate::ast::HashKey::Addr,
        "addr-port" => crate::ast::HashKey::AddrPort,
        _ => {
            return Err(ConfigError::new(
                arg.line,
                arg.col,
                format!(
                    "{}'hash-key' has to be 'id', 'id32', 'guid', 'addr', or 'addr-port'.",
                    server_keywords::server_prefix(server)
                ),
            ));
        }
    };
    Ok(hash_key)
}

/// A `server` line. Its errors name the place and `'server <proxy>/<name>'`, as `HAProxy`'s do.
pub(crate) fn parse_server(
    servers: &mut Vec<Server>,
    extras: &mut ServerExtras,
    default_server: Option<&DefaultServerConfig>,
    from: &ServerFrom,
    proxy: &str,
    mode: Mode,
    tokens: &[Token],
    kw: &Token,
) -> Result<(), ConfigError> {
    let label = format!("server {proxy}/{}", tokens.get(1).map_or("", |t| t.text.as_str()));
    parse_server_line(servers, extras, default_server, from, (&label, true), mode, tokens, kw).map_err(ConfigError::placed)
}

/// `label` is `server <proxy>/<name>`, or `server-template <proxy>/<prefix>`; `first` is false for
/// the servers of a template after its first, which do not take its `id`.
#[allow(clippy::too_many_lines)]
fn parse_server_line(
    servers: &mut Vec<Server>,
    extras: &mut ServerExtras,
    default_server: Option<&DefaultServerConfig>,
    from: &ServerFrom,
    (label, first): (&str, bool),
    mode: Mode,
    tokens: &[Token],
    kw: &Token,
) -> Result<(), ConfigError> {
    if tokens.len() < 3 || tokens[1].text.is_empty() || tokens[2].text.is_empty() {
        return Err(ConfigError::new(
            kw.line,
            kw.col,
            "'server' expects <name> and <addr>[:<port>] as arguments.",
        ));
    }
    if let Some(c) = tokens[1].text.chars().find(|c| !(c.is_ascii_alphanumeric() || matches!(c, '.' | ':' | '_' | '-'))) {
        return Err(ConfigError::new(kw.line, kw.col, format!("character '{c}' is not permitted in server name '{}'.", tokens[1].text)));
    }
    let who = Some(label);
    if let Some(first) = extras.name_lines.get(tokens[1].text.as_str()) {
        let id = &tokens[1].text;
        return Err(ConfigError::new(
            kw.line,
            kw.col,
            format!("{}another server named '{id}' was already defined at line {first}, please use a distinct name.", server_keywords::server_prefix(who)),
        ));
    }
    // No port is port 0: the server connects to the stream's destination port
    // (`SRV_F_MAPPORTS`; see `connect_addr` in alcyon-rt). A `+`/`-` port is the same
    // thing with an offset, which `parse_server_addr` returns fourth.
    let (addr, is_quic, fqdn, port_ofst, family, is_udp, unix_path) = parse_server_addr(&tokens[2], Some(0), false).map_err(|e| server_addr_error(e, &tokens[2].text, who))?;
    if is_quic {
        return Err(ConfigError::new(kw.line, kw.col, "QUIC not supported for backend servers".to_string()));
    }
    // A family that contradicts an IP literal (`tcp4@` with an IPv6 address) is refused at parse
    // time, with the same text the resolution step produces for an unresolvable host.
    if let (Some(fam), None) = (family, fqdn.as_ref()) {
        let ip_fam = match addr.ip() {
            std::net::IpAddr::V4(_) => 4,
            std::net::IpAddr::V6(_) => 6,
        };
        if ip_fam != fam && !addr.ip().is_unspecified() {
            let display = match addr.ip() {
                std::net::IpAddr::V6(ip) => format!("[{ip}]"),
                std::net::IpAddr::V4(ip) => ip.to_string(),
            };
            return Err(ConfigError::alerts(vec![
                (kw.line, format!("{{at}} : {}could not resolve address '{display}'.", server_keywords::server_prefix(who))),
                (0, "Failed to initialize server(s) addr.".to_string()),
            ]));
        }
    }
    if let Some(name) = &fqdn {
        let prefix = server_keywords::server_prefix(who);
        // A name starting with `_` is an SRV record (T487): `crate::resolvers` in alcyon-rt
        // queries it and its records fill the slots (`srv_fill`).
        if !address::dn_label_ok(name) {
            return Err(ConfigError::new(tokens[2].line, tokens[2].col, format!("{prefix}Can't create DNS resolution for server '{}'", tokens[1].text)));
        }
    }
    // The settings the server starts from: the backend's unnamed default-server, or the
    // resolved `from` target.
    let base: Option<&DefaultServerConfig> = match from {
        ServerFrom::UnnamedDefault => default_server,
        ServerFrom::None => None,
        ServerFrom::Base(cfg) => Some(cfg),
        ServerFrom::Template(cfg) => cfg.as_ref(),
    };
    let mut init_addr = base.and_then(|d| d.init_addr).unwrap_or_default();
    let mut resolvers = base.and_then(|d| d.resolvers.clone());
    let mut resolve = base.map(|d| d.resolve.clone()).unwrap_or_default();
    let mut check = base.is_some_and(|d| d.check);
    let mut inter = base.and_then(|d| d.inter);
    let mut fastinter = base.and_then(|d| d.fastinter);
    let mut downinter = base.and_then(|d| d.downinter);
    let mut fall = base.and_then(|d| d.fall);
    let mut rise = base.and_then(|d| d.rise);
    let mut send_proxy = base.is_some_and(|d| d.send_proxy);
    let mut send_proxy_v2 = base.is_some_and(|d| d.send_proxy_v2);
    let mut check_send_proxy = base.is_some_and(|d| d.check_send_proxy);
    // `srv_settings_cpy` copies `default-server`'s TLVs first; the server's own
    // `set-proxy-v2-tlv-fmt` entries are appended, so the inherited ones are sent first.
    let mut ppv2_tlvs = base.map(|d| d.ppv2_tlvs.clone()).unwrap_or_default();
    let mut maxconn = base.and_then(|d| d.maxconn);
    let mut minconn = base.and_then(|d| d.minconn);
    let mut maxqueue = base.and_then(|d| d.maxqueue);
    let mut pool_max_conn = base.and_then(|d| d.pool_max_conn).unwrap_or(-1);
    let mut max_reuse = base.and_then(|d| d.max_reuse).unwrap_or(-1);
    let mut pool_low_conn = base.and_then(|d| d.pool_low_conn).unwrap_or(0);
    let mut pool_purge_delay = base.and_then(|d| d.pool_purge_delay).unwrap_or(5000);
    let mut check_port = base.and_then(|d| d.check_port);
    let mut check_addr = base.and_then(|d| d.check_addr);
    let mut observe = base.map(|d| d.observe).unwrap_or_default();
    let mut error_limit = base.and_then(|d| d.error_limit).unwrap_or(10);
    let mut on_error = base.map(|d| d.on_error).unwrap_or_default();
    let mut check_proto = base.and_then(|d| d.check_proto);
    let mut proto_h2 = base.is_some_and(|d| d.proto_h2);
    let mut ws = base.map_or(WsProto::Auto, |d| d.ws);
    let mut weight = base.and_then(|d| d.weight);
    let mut slowstart = base.and_then(|d| d.slowstart);
    let mut backup = base.is_some_and(|d| d.backup);
    let mut tfo = base.is_some_and(|d| d.tfo);
    let mut non_stick = base.is_some_and(|d| d.non_stick);
    let mut cc = base.and_then(|d| d.cc.clone());
    let mut healthcheck = base.and_then(|d| d.healthcheck.clone());
    let mut cookie = base.and_then(|d| d.cookie.clone());
    let mut redir = base.and_then(|d| d.redir.clone());
    let mut pool_conn_name = base.and_then(|d| d.pool_conn_name.clone());
    let mut http_hardening = base.and_then(|d| d.http_hardening);
    let mut proxy_v2_options = base.map_or(0, |d| d.proxy_v2_options);
    let mut ssl = base.map(|d| d.ssl.clone()).unwrap_or_default();
    let mut disabled = base.is_some_and(|d| d.disabled);
    let mut on_marked_down_shutdown = base.is_some_and(|d| d.on_marked_down_shutdown);
    let mut on_marked_up_shutdown_backup = base.is_some_and(|d| d.on_marked_up_shutdown_backup);
    let mut track = base.and_then(|d| d.track.clone());
    let mut init_state = base.map(|d| d.init_state).unwrap_or_default();
    // `srv_settings_cpy` copies `default-server`'s proxy and check mode (src/server.c).
    let mut socks4 = base.and_then(|d| d.socks4);
    let mut check_via_socks4 = base.is_some_and(|d| d.check_via_socks4);
    // The proxy's `source` (its `conn_src`) is inherited; a server's own `source` overrides it.
    let mut source = base.and_then(|d| d.source);
    // `default-server` carries no address, so `HAProxy`'s `srv_parse_tcp_md5sig` stores
    // no key in the default-server (and nothing inherits one); a server's key comes
    // only from its own `tcp-md5sig`.
    let mut md5sig = None;
    // Like `tcp-md5sig`: `default-server` carries no address, so HAProxy's `srv_parse_tcp_ut`
    // stores the value only for servers that have one; a `default-server`'s `tcp-ut` is accepted
    // and dropped, and nothing inherits it.
    let mut tcp_ut = None;
    let mut log = crate::ast::server::LogServer { dgram: is_udp, octet_count: false, bufsize: base.map_or(0, |d| d.log_bufsize), line: 0 };
    let mut agent = base.map(|d| d.agent.clone()).unwrap_or_default();
    let mut puid = 0u32;
    // `hash-key` (HAProxy's `def` flag is 1): inherited from the `default-server` unless the
    // server's own `hash-key` overrides it.
    let mut hash_key = base.and_then(|d| d.hash_key).unwrap_or(crate::ast::HashKey::Id);
    let index = u32::try_from(servers.len()).unwrap_or(u32::MAX);
    if let Some(path) = unix_path {
        extras.unix.push((index, path));
    }
    // `srv_check_health` of a server nothing checks: the last `rise` given (`srv_settings_cpy`
    // copies the one of `default-server`, 2 if it gives none, `srv_parse_check_rise` sets it
    // again if it is not 0), 0 without a `default-server`, and for a server `disabled` after it.
    let mut health = if disabled { 0 } else { base.map_or(0, |d| d.rise.unwrap_or(2)) };

    // Every keyword HAProxy knows is either implemented here or listed, with what Alcyon
    // does about it, in `server_keywords.rs`. A keyword's argument is consumed with it.
    let mut i = match from {
        ServerFrom::UnnamedDefault => 3,
        ServerFrom::None | ServerFrom::Base(_) => 5,
        ServerFrom::Template(_) => 3,
    };
    while i < tokens.len() {
        if let Some(last) = parse_server_ssl_keyword(&mut ssl, tokens, i, who)? {
            i = last + 1;
            continue;
        }
        if let Some(last) = parse_agent_keyword(&mut agent, tokens, i, who)? {
            i = last + 1;
            continue;
        }
        super::platform::server_keyword(&tokens[i])?;
        match tokens[i].text.as_str() {
            "check" => check = true,
            "no-check" => check = false,
            "inter" => {
                inter = Some(parse_server_delay(server_kw_arg(tokens, i, who, "expects a delay as argument..")?, "inter", who)?);
                i += 1;
            }
            "fastinter" => {
                fastinter = Some(parse_server_delay(server_kw_arg(tokens, i, who, "expects a delay as argument..")?, "fastinter", who)?);
                i += 1;
            }
            "downinter" => {
                downinter = Some(parse_server_delay(server_kw_arg(tokens, i, who, "expects a delay as argument..")?, "downinter", who)?);
                i += 1;
            }
            "fall" => {
                fall = Some(parse_check_count(server_kw_arg(tokens, i, who, "expects an integer argument..")?, "fall", who)?);
                i += 1;
            }
            "rise" => {
                let value = parse_check_count(server_kw_arg(tokens, i, who, "expects an integer argument..")?, "rise", who)?;
                rise = Some(value);
                // `srv_parse_check_rise`: only a counter that has started.
                if health != 0 {
                    health = value;
                }
                i += 1;
            }
            "send-proxy" => send_proxy = true,
            "no-send-proxy" => send_proxy = false,
            "send-proxy-v2" => send_proxy_v2 = true,
            "no-send-proxy-v2" => send_proxy_v2 = false,
            // `send-proxy-v2-ssl` is `send-proxy-v2` plus the `ssl` option (and
            // `-ssl-cn` also `cert-cn`), as in HAProxy's `srv_parse_send_proxy_v2_ssl`.
            "send-proxy-v2-ssl" => {
                send_proxy_v2 = true;
                proxy_v2_options |= crate::ast::server::PPV2_SSL;
            }
            "send-proxy-v2-ssl-cn" => {
                send_proxy_v2 = true;
                proxy_v2_options |= crate::ast::server::PPV2_SSL | crate::ast::server::PPV2_CERT_CN;
            }
            // `check-send-proxy` affects only health checks; the server's own
            // `send-proxy` is left alone (`srv_parse_check_send_proxy`, src/check.c).
            "check-send-proxy" => check_send_proxy = true,
            "no-check-send-proxy" => check_send_proxy = false,
            "socks4" => {
                socks4 = Some(parse_socks4_addr(tokens, i, who)?);
                i += 1;
            }
            // The server's own `source` overrides the proxy's (`conn_src`); it may give a port
            // range the server's connections take their source ports from.
            "source" => {
                source = Some(parse_source_arg(&tokens[i..], who, true)?);
                i += 1;
            }
            "check-via-socks4" => check_via_socks4 = true,
            t if t.starts_with("set-proxy-v2-tlv-fmt") => {
                // `srv_parse_set_proxy_v2_tlv_fmt`: the id is in the keyword's
                // parentheses, the log format the following token when there is one.
                let (id, fmt, consumed) = parse_ppv2_tlv_fmt(tokens, i, who)?;
                ppv2_tlvs.push(ProxyV2Tlv { id, fmt });
                if consumed {
                    i += 1;
                }
            }
            "weight" => {
                i += 1;
                if i < tokens.len() {
                    weight = Some(parse_weight(&tokens[i], &tokens[1].text, who)?);
                }
            }
            "slowstart" => {
                slowstart = Some(server_keywords::parse_slowstart(
                    server_kw_arg(tokens, i, who, "expects a delay as argument..")?,
                    who,
                )?);
                i += 1;
            }
            "maxconn" => {
                i += 1;
                if i < tokens.len() {
                    maxconn = Some(parse_u32(&tokens[i], "maxconn")?);
                }
            }
            "minconn" => {
                minconn = Some(parse_u32(server_kw_arg(tokens, i, who, "expects an integer argument.")?, "minconn")?);
                i += 1;
            }
            "maxqueue" => {
                maxqueue = Some(parse_u32(server_kw_arg(tokens, i, who, "expects an integer argument.")?, "maxqueue")?);
                i += 1;
            }
            "pool-max-conn" => {
                pool_max_conn = parse_pool_max_conn(tokens, i, who)?;
                i += 1;
            }
            "max-reuse" => {
                max_reuse = parse_max_reuse(tokens, i, who)?;
                i += 1;
            }
            "pool-low-conn" => {
                pool_low_conn = parse_pool_low_conn(tokens, i, who)?;
                i += 1;
            }
            "pool-purge-delay" => {
                pool_purge_delay = parse_pool_purge_delay(tokens, i, who)?;
                i += 1;
            }
            "port" => {
                let p = parse_u16(server_kw_arg(tokens, i, who, "expects a port number as argument.")?, "port")?;
                check_port = Some(p);
                // `srv_parse_check_port` (`src/check.c`): `if (!(srv->flags &
                // SRV_F_AGENTPORT)) srv->agent.port = srv->check.port;` — while
                // `agent-port` was never written the agent check uses this port.
                if !agent.agent_port_set {
                    agent.port = Some(p);
                }
                i += 1;
            }
            "addr" => {
                let (ip, port) =
                    parse_check_addr(server_kw_arg(tokens, i, who, "expects <ipv4|ipv6> as argument..")?, who)?;
                check_addr = Some(std::net::SocketAddr::new(ip, port));
                // `srv_parse_addr` (`src/check.c`): `if (!(srv->flags & SRV_F_AGENTADDR))
                // srv->agent.addr = *sk;` — while `agent-addr` was never written the agent
                // check follows the `addr` address, port included, and the last `addr` wins.
                if !agent.agent_addr_set {
                    agent.addr = Some(std::net::SocketAddr::new(ip, port));
                }
                i += 1;
            }
            "observe" => {
                observe = parse_observe(server_kw_arg(tokens, i, who, "expects <mode> as argument..")?, who)?;
                i += 1;
            }
            "error-limit" => {
                error_limit = parse_error_limit(server_kw_arg(tokens, i, who, "expects an integer argument.")?, who)?;
                i += 1;
            }
            "on-error" => {
                on_error = parse_on_error(
                    server_kw_arg(tokens, i, who, "expects one of 'fastinter', 'fail-check', 'sudden-death' or 'mark-down' as argument.")?,
                    who,
                )?;
                i += 1;
            }
            "on-marked-down" => {
                on_marked_down_shutdown = parse_on_marked(
                    server_kw_arg(tokens, i, who, "expects 'shutdown-sessions' but got ''.")?,
                    "on-marked-down",
                    "shutdown-sessions",
                    who,
                )?;
                i += 1;
            }
            "on-marked-up" => {
                on_marked_up_shutdown_backup = parse_on_marked(
                    server_kw_arg(tokens, i, who, "expects 'shutdown-backup-sessions' but got ''.")?,
                    "on-marked-up",
                    "shutdown-backup-sessions",
                    who,
                )?;
                i += 1;
            }
            "check-proto" => {
                check_proto = Some(parse_server_proto(tokens, i, who)?);
                i += 1;
            }
            "proto" => {
                proto_h2 = parse_server_proto(tokens, i, who)? == "h2";
                i += 1;
            }
            "ws" => {
                ws = parse_server_ws(tokens, i, who)?;
                i += 1;
            }
            "cookie" => {
                cookie = Some(server_kw_arg(tokens, i, who, "expects <value> as argument..")?.text.clone());
                i += 1;
            }
            "redir" => {
                redir = Some(server_kw_arg(tokens, i, who, "expects <prefix> as argument..")?.text.clone());
                i += 1;
            }
            "pool-conn-name" => {
                // `srv_parse_pool_conn_name`: the sample expression is stored as text and
                // validated + compiled at load (an unknown fetch fails then, as in HAProxy).
                pool_conn_name = Some(server_kw_arg(tokens, i, who, "expects <value> as argument..")?.text.clone());
                i += 1;
            }
            "log-proto" => {
                log.octet_count = server_keywords::parse_log_proto(tokens, i, who)?;
                i += 1;
            }
            "log-bufsize" => {
                log.bufsize = server_keywords::parse_log_bufsize(tokens, i, who)?;
                i += 1;
            }
            "http-hardening" => {
                // Assigned unconditionally (not `Some(...)`): an explicit `auto`
                // clears an inherited `default-server` profile, as it does in HAProxy.
                http_hardening = parse_server_http_hardening(tokens, i, who)?;
                i += 1;
            }
            "proxy-v2-options" => {
                i += 1;
                proxy_v2_options |= parse_proxy_v2_options(tokens.get(i), kw).map_err(|e| e.prefixed(&server_keywords::server_prefix(who)))?;
            }
            "id" => {
                // `srv_parse_id`: `atol`, then 1 to `u32::MAX`; a name is 0.
                let arg = server_kw_arg(tokens, i, who, ": expects an integer argument.")?;
                let digits: String = arg.text.chars().take_while(char::is_ascii_digit).collect();
                let value = digits.parse::<u64>().unwrap_or(0);
                let Some(id) = u32::try_from(value).ok().filter(|&v| v >= 1) else {
                    return Err(ConfigError::new(
                        arg.line,
                        arg.col,
                        format!("{}'id' : custom id has to be between 1 and 4294967295..", server_keywords::server_prefix(who)),
                    ));
                };
                i += 1;
                if let Some(other) = extras.puid.iter().find(|e| first && e.1 == id).and_then(|e| servers.get(e.0 as usize)) {
                    return Err(ConfigError::new(
                        arg.line,
                        arg.col,
                        format!("{}'id' : custom id {id} already used at {{at:{}}} ('server {}').", server_keywords::server_prefix(who), extras.name_lines.get(other.id.as_str()).copied().unwrap_or_default(), other.id),
                    ));
                }
                if first {
                    puid = id;
                }
            }
            "guid" => {
                let arg = server_kw_arg(tokens, i, who, ": expects an argument.")?;
                super::proxy::validate_guid_fmt(&arg.text)
                    .map_err(|e| ConfigError::new(arg.line, arg.col, format!("'guid': {e}")))?;
                extras.guid.retain(|(idx, _)| *idx != index);
                extras.guid.push((index, arg.text.as_str().into()));
                i += 1;
            }
            "hash-key" => {
                // The server's own `hash-key` overrides the one inherited from the
                // `default-server` (if any); it is recorded at the end when it differs from
                // the default (`id`), keeping `extras.hash_key` sparse.
                hash_key = parse_hash_key(tokens, i, who)?;
                i += 1;
            }
            "tfo" => tfo = true,
            "no-tfo" => tfo = false,
            "cc" => {
                // `srv_parse_cc`: the algorithm name is stored verbatim (the next token,
                // whatever it is); the kernel validates it at `connect` time (an unknown
                // name is refused there, not at load, so a bogus name loads cleanly).
                // A missing argument is refused here.
                let kw = &tokens[i];
                if let Some(arg) = tokens.get(i + 1) {
                    cc = Some(arg.text.clone());
                    i += 1;
                } else {
                    return Err(ConfigError::new(
                        kw.line,
                        kw.col,
                        format!(
                            "{}'cc' : missing TCP congestion control algorithm.",
                            server_keywords::server_prefix(who)
                        ),
                    ));
                }
            }
            "tcp-ut" => {
                // `srv_parse_tcp_ut`: a delay in milliseconds. A `server` line always
                // carries an address, so the value is stored here. (`default-server`
                // carries no address, so its `tcp-ut` is accepted and dropped there.)
                let kw = &tokens[i];
                if let Some(arg) = tokens.get(i + 1) {
                    tcp_ut = Some(parse_tcp_ut(arg, &format!(
                        "{}",
                        server_keywords::server_prefix(who)
                    ))?);
                    i += 1;
                } else {
                    return Err(ConfigError::new(
                        kw.line,
                        kw.col,
                        format!(
                            "{}'tcp-ut' : missing TCP User Timeout value.",
                            server_keywords::server_prefix(who)
                        ),
                    ));
                }
            }
            "backup" => backup = true,
            "no-backup" => backup = false,
            "disabled" => {
                disabled = true;
                health = 0;
            }
            "enabled" => {
                disabled = false;
                health = rise.unwrap_or(2);
            }
            "track" => {
                track = Some(server_kw_arg(tokens, i, who, "expects [<proxy>/]<server> as argument..")?.text.as_str().into());
                i += 1;
            }
            "healthcheck" => {
                let name = server_kw_arg(tokens, i, who, "expects a healthcheck section name.")?;
                healthcheck = Some(name.text.as_str().into());
                i += 1;
            }
            "init-state" => {
                // `none` on the line leaves what `default-server` already set
                // (`srv_set_init_state` does nothing for it).
                init_state = match parse_init_state(tokens, i, who)? {
                    crate::InitState::None => base.map_or_else(Default::default, |d| d.init_state),
                    state => state,
                };
                i += 1;
            }
            // `srv_parse_tcp_md5sig`: the key is kept only when the server line has an
            // address (a name-based server keeps none); a key over 80 characters is
            // freed and reported as an alert that does not stop the load.
            "tcp-md5sig" => {
                let key = tokens
                    .get(i + 1)
                    .filter(|t| !t.text.is_empty())
                    .ok_or_else(|| {
                        ConfigError::new(
                            tokens[i].line,
                            tokens[i].col,
                            format!("{}'tcp-md5sig' : missing TCP MD5 signature password.", server_keywords::server_prefix(who)),
                        )
                    })?;
                if fqdn.is_none() {
                    if key.text.len() > alcyon_mmsg::TCP_MD5SIG_MAXKEYLEN {
                        super::warn::push_alert(
                            tokens[i].line,
                            crate::ast::global::WarnStyle::At,
                            &format!("{}'tcp-md5sig' : password too long (at most 80 characters expected).", server_keywords::server_prefix(who)),
                        );
                        md5sig = None;
                    } else {
                        md5sig = Some(key.text.clone());
                    }
                }
                i += 1;
            }
            "init-addr" => {
                init_addr = parse_init_addr(tokens, i, who)?;
                i += 1;
            }
            "resolve-prefer" | "resolve-net" | "resolve-opts" => {
                // `resolve-opts` alone is accepted and changes nothing.
                if parse_resolve_keyword(&mut resolve, tokens, i, who)? {
                    i += 1;
                }
            }
            "resolvers" => {
                resolvers = Some(server_kw_arg(tokens, i, who, "expects <resolvers_id> as argument.")?.text.as_str().into());
                i += 1;
            }
            "non-stick" => non_stick = true,
            "stick" => non_stick = false,
            // What these turn on, Alcyon never does: they leave the server as Alcyon runs it.
            "no-check-reuse-pool" | "no-send-proxy-v2-ssl" | "no-send-proxy-v2-ssl-cn" => {}
            _ => i = unimplemented_server_keyword(tokens, i, who)?,
        }
        i += 1;
    }
    if agent.enabled && agent.port.or(check_port).is_none() {
        // `server.c`: `if (srv->do_agent && !srv->agent.port)` — the agent check is
        // disabled and the configuration is refused.
        return Err(ConfigError::new(
            kw.line,
            kw.col,
            format!("server {} does not have agent port. Agent check has been disabled.", tokens[1].text),
        ));
    }
    // A line without TLS keeps no TLS settings (`ssl: None` below).
    if ssl != ServerSsl::default() {
        super::default_server_lists(&mut ssl);
    }
    if validate_server_ssl(&ssl, check_port, kw, who)? {
        // Whether this is an error waits for the global `ssl-server-verify` (`apply_ssl_server_verify`).
        extras.no_ca.push(crate::ast::NoCa {
            line: kw.line,
            col: kw.col,
            server: tokens[1].text.clone(),
            explicit: ssl.verify == Some(SslVerify::Required),
        });
    }

    // `srv_set_init_state` sets the health from the final `rise` and `fall` (defaults 2 and
    // 3, as in `srv_alloc`), and a final `disabled` wins over it; a later `enabled` re-applies
    // the `init-state`, so only the final `disabled` and `init_state` matter.
    let init_health = if disabled {
        0
    } else {
        match init_state {
            crate::InitState::None => health,
            crate::InitState::FullyUp => rise.unwrap_or(2) + fall.unwrap_or(3) - 1,
            crate::InitState::Up => rise.unwrap_or(2),
            crate::InitState::Down => rise.unwrap_or(2) - 1,
            crate::InitState::FullyDown => 0,
        }
    };
    // Kept apart from the server: a backend of 60,000 of them must stay small.
    if init_health != 0 {
        extras.init_health.push((index, init_health));
    }
    if let Some(mq) = maxqueue {
        if mq > 0 {
            extras.maxqueue.push((index, mq));
        }
    }
    if let Some(mc) = minconn {
        if mc > 0 {
            extras.minconn.push((index, mc));
        }
    }
    if let Some(ss) = slowstart {
        extras.slowstart.push((index, ss));
    }
    if let Some(key) = md5sig {
        extras.md5sig.push((index, key.into_boxed_str()));
    }
    if let Some(prefix) = redir {
        extras.redir.push((index, prefix.into_boxed_str()));
    }
    if let Some(algo) = cc {
        extras.cc.push((index, algo.into_boxed_str()));
    }
    if let Some(expr) = pool_conn_name {
        extras.pool_conn_name.push((index, expr.into_boxed_str()));
    }
    if let Some(hardening) = http_hardening {
        extras.http_hardening.push((index, hardening));
    }
    if let Some(ms) = tcp_ut {
        extras.tcp_ut.push((index, ms));
    }
    if log != crate::ast::server::LogServer::default() || extras.unix.last().is_some_and(|(i, _)| *i == index) {
        log.line = u32::try_from(kw.line).unwrap_or(u32::MAX);
        extras.log.push((index, log));
    }
    if port_ofst != 0 {
        extras.port_ofst.push((index, port_ofst));
    }
    if puid != 0 {
        extras.puid.push((index, puid));
    }
    if hash_key != crate::ast::HashKey::Id {
        extras.hash_key.push((index, hash_key));
    }
    // The `healthcheck <name>` of this server: kept only when it differs from the inherited
    // one (the unnamed default-server's), so a section of servers that inherits one keeps
    // one entry, not one per server.
    if let Some(name) = &healthcheck {
        let inherited = base.and_then(|d| d.healthcheck.as_deref());
        if inherited != Some(name.as_ref()) {
            extras.healthcheck.push((index, name.clone()));
        }
    }
    if !ppv2_tlvs.is_empty() {
        extras.ppv2_tlvs.push((index, ppv2_tlvs));
    }
    if track.is_some() {
        extras.track_line.push((index, u32::try_from(kw.line).unwrap_or(u32::MAX)));
    }
    if agent != AgentCheckConfig::default() {
        extras.agent_checks.push((index, agent));
    }
    if let Some(sec) = &resolvers {
        extras.resolvers_refs.push((index, u32::try_from(kw.line).unwrap_or(u32::MAX), sec.clone()));
    }
    if let Some(name) = fqdn {
        extras.names.push(crate::ast::ServerName {
            index,
            line: u32::try_from(kw.line).unwrap_or(u32::MAX),
            fqdn: name.into_boxed_str(),
            init_addr,
            unresolved: false,
            resolvers,
            resolve,
            last_addr: None,
            fqdn_changed: false,
            template: None,
            family,
        });
    }
    extras.name_lines.insert(tokens[1].text.as_str().into(), u32::try_from(kw.line).unwrap_or(u32::MAX));
    if let Some(p) = socks4 {
        extras.socks4.push((index, p));
    }
    if let Some(s) = source {
        extras.source.push((index, s));
    }
    if check_via_socks4 {
        extras.check_via_socks4.push(index);
    }
    if non_stick {
        extras.non_stick.push(index);
    }
    servers.push(Server {
        check_port,
        check_proto,
        proto_h2,
        // Boxed, and absent when no TLS keyword touched it, so a plaintext server is 8
        // bytes (`Server` embeds no TLS state): the memory-bound tests stay where they were.
        ssl: (ssl != ServerSsl::default()).then(|| Box::new(ssl)),
        proxy_v2_options,
        id: tokens[1].text.clone(),
        addr,
        check,
        inter,
        fall,
        rise,
        send_proxy,
        send_proxy_v2,
        check_send_proxy,
        weight,
        maxconn,
        pool: {
            let pool = crate::ast::server::ServerPool {
                max_conn: pool_max_conn,
                low_conn: pool_low_conn,
                purge_delay: pool_purge_delay,
                fastinter_ms: fastinter.map_or(0, |d| u32::try_from(d.as_millis()).unwrap_or(u32::MAX)),
                downinter_ms: downinter.map_or(0, |d| u32::try_from(d.as_millis()).unwrap_or(u32::MAX)),
                max_reuse,
                check_addr,
                observe,
                error_limit,
                on_error,
                ws,
            };
            (pool != crate::ast::server::ServerPool::default()).then(|| Box::new(pool))
        },
        backup,
        tfo,
        cookie: cookie.map(String::into_boxed_str),
        disabled,
        on_marked_down_shutdown,
        on_marked_up_shutdown_backup,
        track,
        init_state,
    });
    Ok(())
}

/// `init-state <none|fully-up|up|down|fully-down>` (`srv_parse_init_state`, `src/server.c`):
/// the error names all five values, on a bad argument and on a missing one (`but got ''`).
fn parse_init_state(tokens: &[Token], i: usize, who: Option<&str>) -> Result<crate::InitState, ConfigError> {
    let arg = server_kw_arg(
        tokens,
        i,
        who,
        "expects one of 'none', 'fully-up', 'up', 'down', or 'fully-down' but got ''.",
    )?;
    match arg.text.as_str() {
        "none" => Ok(crate::InitState::None),
        "fully-up" => Ok(crate::InitState::FullyUp),
        "up" => Ok(crate::InitState::Up),
        "down" => Ok(crate::InitState::Down),
        "fully-down" => Ok(crate::InitState::FullyDown),
        _ => Err(ConfigError::new(
            arg.line,
            arg.col,
            format!(
                "{}'init-state' expects one of 'none', 'fully-up', 'up', 'down', or 'fully-down' but got '{}'.",
                server_prefix(who),
                arg.text,
            ),
        )),
    }
}

/// The `addr` server keyword (`srv_parse_addr`, `src/check.c`): `HAProxy`'s full address
/// reader, keeping the port the argument carries. The inner message comes from
/// `parse_check_addr_kw`; the `'<server>' : 'addr' : ` prefix is added here.
fn parse_check_addr(tok: &Token, who: Option<&str>) -> Result<(std::net::IpAddr, u16), ConfigError> {
    match super::address::parse_check_addr_kw(tok) {
        Ok(v) => Ok(v),
        Err(e) => {
            let prefix = server_keywords::server_prefix(who);
            Err(ConfigError::new(e.line, e.col, format!("{prefix}'addr' : {}", e.message)))
        }
    }
}

/// The `agent-addr` server keyword (`srv_parse_agent_addr`, `src/check.c`): read with
/// `str2ip` = `str2ip2(str, sa, 1)`, so brackets, `::`, `*` or empty, an IP literal, or a
/// resolvable host name (no port, no address prefix, no environment variables). The port
/// is always 0: `str2ip` leaves it unset.
fn parse_agent_addr(tok: &Token, who: Option<&str>) -> Result<std::net::IpAddr, ConfigError> {
    let s = tok.text.as_str();
    let fail = || {
        let prefix = server_keywords::server_prefix(who);
        ConfigError::new(
            tok.line,
            tok.col,
            // The display layer appends one '.'; the C message already ends in '.', hence '..'.
            format!("{prefix}parsing agent-addr failed. Check if '{s}' is correct address.."),
        )
    };
    let mut h = s;
    if h.starts_with('[') {
        let len = h.len();
        if len < 4 || len >= 48 || !h.ends_with(']') {
            return Err(fail());
        }
        h = &h[1..len - 1];
    }
    if h == "::" {
        return Ok(std::net::IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED));
    }
    if h.is_empty() || h == "*" {
        return Ok(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED));
    }
    if let Ok(ip) = h.parse::<std::net::IpAddr>() {
        return Ok(ip);
    }
    match super::address::libc_resolve(h) {
        Some(ip) => Ok(ip),
        None => Err(fail()),
    }
}

fn parse_observe(tok: &Token, who: Option<&str>) -> Result<ObserveMode, ConfigError> {
    match tok.text.as_str() {
        "none" => Ok(ObserveMode::None),
        "layer4" => Ok(ObserveMode::Layer4),
        "layer7" => Ok(ObserveMode::Layer7),
        other => {
            let prefix = server_keywords::server_prefix(who);
            Err(ConfigError::new(
                tok.line,
                tok.col,
                format!("{prefix}'observe' expects one of 'none', 'layer4', 'layer7' but got '{other}'."),
            ))
        }
    }
}

fn parse_error_limit(tok: &Token, who: Option<&str>) -> Result<u32, ConfigError> {
    let n = atoi(&tok.text);
    if n <= 0 || n > i64::from(u32::MAX) {
        let prefix = server_keywords::server_prefix(who);
        return Err(ConfigError::new(
            tok.line,
            tok.col,
            format!("{prefix}error-limit has to be > 0.."),
        ));
    }
    Ok(u32::try_from(n).unwrap_or(10))
}

fn parse_on_error(tok: &Token, who: Option<&str>) -> Result<OnErrorMode, ConfigError> {
    match tok.text.as_str() {
        "fastinter" => Ok(OnErrorMode::FastInter),
        "fail-check" => Ok(OnErrorMode::FailCheck),
        "sudden-death" => Ok(OnErrorMode::SuddenDeath),
        "mark-down" => Ok(OnErrorMode::MarkDown),
        other => {
            let prefix = server_keywords::server_prefix(who);
            Err(ConfigError::new(
                tok.line,
                tok.col,
                format!("{prefix}'on-error' expects one of 'fastinter', 'fail-check', 'sudden-death' or 'mark-down' but got '{other}'."),
            ))
        }
    }
}

/// `on-marked-down shutdown-sessions` and `on-marked-up shutdown-backup-sessions`
/// (`srv_parse_on_marked_down` / `srv_parse_on_marked_up`): each takes its one word.
fn parse_on_marked(tok: &Token, kw: &str, want: &str, who: Option<&str>) -> Result<bool, ConfigError> {
    match tok.text.as_str() {
        w if w == want => Ok(true),
        other => {
            let prefix = server_keywords::server_prefix(who);
            Err(ConfigError::new(
                tok.line,
                tok.col,
                format!("{prefix}'{kw}' expects '{want}' but got '{other}'."),
            ))
        }
    }
}

/// `atoi`: the leading `[-]digits` of `s`, 0 when there are none.
fn atoi(s: &str) -> i64 {
    let (neg, digits) = s.strip_prefix('-').map_or((false, s), |d| (true, d));
    let n = digits.bytes().take_while(u8::is_ascii_digit).take(12).fold(0i64, |a, b| a * 10 + i64::from(b - b'0'));
    if neg { -n } else { n }
}

/// `server-template <prefix> <num | lo-hi> <addr>[:<port>] [from <origin>] [params*]`
/// (`_srv_parse_init` with `SRV_PARSE_TEMPLATE`): one `server <prefix><n> <addr> params*` per
/// number, so each slot is a server of its own that shares the name (and, with `resolvers`, the
/// resolution) with its siblings.
///
/// `from none` ignores `default-server`. `from be:<backend>` and `from srv:<backend>/<server>`
/// copy the settings of another backend's default server or of a server (`resolve_from_value`).
pub(crate) fn parse_server_template(
    servers: &mut Vec<Server>,
    extras: &mut ServerExtras,
    default_server: Option<&DefaultServerConfig>,
    named: &std::collections::HashMap<String, DefaultServerConfig>,
    backends: &[BackendSection],
    listens: &[ListenSection],
    proxy: &str,
    mode: Mode,
    tokens: &[Token],
    kw: &Token,
) -> Result<(), ConfigError> {
    parse_template_line(servers, extras, default_server, named, backends, listens, proxy, mode, tokens, kw).map_err(ConfigError::placed)
}

#[allow(clippy::too_many_arguments)]
fn parse_template_line(
    servers: &mut Vec<Server>,
    extras: &mut ServerExtras,
    default_server: Option<&DefaultServerConfig>,
    named: &std::collections::HashMap<String, DefaultServerConfig>,
    backends: &[BackendSection],
    listens: &[ListenSection],
    proxy: &str,
    mode: Mode,
    tokens: &[Token],
    kw: &Token,
) -> Result<(), ConfigError> {
    if tokens.len() < 4 || tokens[3].text.is_empty() {
        return Err(ConfigError::new(kw.line, kw.col, "'server-template' expects <prefix> <nb | range> <addr>[:<port>] as arguments."));
    }
    let prefix = &tokens[1].text;
    let range = &tokens[2];
    let (low, high) = match range.text.split_once('-') {
        Some((lo, hi)) => (atoi(lo), atoi(hi)),
        None => (1, atoi(&range.text)),
    };
    // A leading `-` makes the low bound negative (`atoi` of the whole argument).
    let low = if range.text.starts_with('-') { atoi(&range.text) } else { low };
    if low < 0 || high < low {
        return Err(ConfigError::new(range.line, range.col, format!("Wrong server-template number or range arg '{}'.", range.text)));
    }
    let label = format!("server-template {proxy}/{prefix}");
    let who = server_keywords::server_prefix(Some(&label));
    let mut rest = 4;
    let mut from: Option<ServerFrom> = None;
    if tokens.get(4).is_some_and(|t| t.text == "from") {
        let from_tok = tokens.get(5).filter(|t| !t.text.is_empty());
        let Some(from_tok) = from_tok else {
            return Err(ConfigError::new(tokens[4].line, tokens[4].col, format!("{who}from: missing value.")));
        };
        let scope = FromScope {
            name: proxy,
            servers: &servers[..],
            extras: &*extras,
            named,
            default_server,
            backends,
            listens,
        };
        let base = resolve_from_value(&who, &from_tok.text, &scope, kw)?;
        if tokens.get(6).is_some_and(|t| t.text == "from") {
            return Err(ConfigError::new(kw.line, kw.col, format!("{who}'from' keyword can only be specified once.")));
        }
        from = Some(match base {
            None => ServerFrom::Template(None),
            Some(cfg) => ServerFrom::Template(Some(cfg)),
        });
        rest = 6;
    }
    let mut line: Vec<Token> = Vec::with_capacity(tokens.len());
    for n in low..=high {
        let id = format!("{prefix}{n}");
        if let Some(first) = extras.name_lines.get(id.as_str()) {
            return Err(ConfigError::new(
                tokens[1].line,
                tokens[1].col,
                format!("{who}another server named '{id}' was already defined at line {first}, please use a distinct name."),
            ));
        }
        line.clear();
        line.push(Token { text: "server".to_string(), ..kw.clone() });
        line.push(Token { text: id, ..tokens[1].clone() });
        line.push(tokens[3].clone());
        line.extend_from_slice(&tokens[rest.min(tokens.len())..]);
        let before = servers.len();
        // The template stripped its own `from` (see above) and already resolved it, so the
        // per-server line starts at the usual keyword position.
        let server_from = from.as_ref().unwrap_or(&ServerFrom::UnnamedDefault);
        parse_server_line(servers, extras, default_server, server_from, (&label, n == low), mode, &line, kw)?;
        if n == low && extras.names.last().is_some_and(|e| e.index as usize == before) {
            if let Some(e) = extras.names.last_mut() {
                e.template = Some(prefix.as_str().into());
            }
        }
    }
    Ok(())
}

/// `init-addr <method>[,...]` (`srv_parse_init_addr`). A missing argument is an empty
/// list, as in `HAProxy`: the default methods then apply.
pub(super) fn parse_init_addr(tokens: &[Token], i: usize, who: Option<&str>) -> Result<crate::ast::InitAddr, ConfigError> {
    use crate::ast::InitAddrMethod as M;
    let prefix = server_keywords::server_prefix(who);
    let tok = &tokens[i];
    let fail = |msg: String| ConfigError::new(tok.line, tok.col, format!("{prefix}'init-addr' : {msg}"));
    let mut out = crate::ast::InitAddr::default();
    let list = tokens.get(i + 1).map_or("", |t| t.text.as_str());
    for p in list.split(',').filter(|p| !p.is_empty()) {
        let m = match p {
            "libc" => M::Libc,
            "none" => M::None,
            "last" => M::Last,
            _ => match p.parse::<std::net::IpAddr>() {
                Ok(ip) => {
                    if out.ip.is_some() {
                        return Err(fail(format!("initial address already specified, cannot add '{p}'..")));
                    }
                    out.ip = Some(ip);
                    M::Ip
                }
                Err(_) => {
                    return Err(fail(format!("unknown init-addr method '{p}', supported methods are 'libc', 'last', 'none'..")));
                }
            },
        };
        if !out.push(m) {
            return Err(fail(format!("too many init-addr methods when trying to add '{p}'.")));
        }
    }
    Ok(out)
}

/// `resolve-prefer`, `resolve-net` and `resolve-opts` into `opts`, checked as `HAProxy` checks
/// them (`srv_parse_resolve_*`). They act with a server's `resolvers` (T484,
/// `resolvers::pick`). Returns whether the keyword took its argument.
pub(super) fn parse_resolve_keyword(opts: &mut crate::ast::ResolveOpts, tokens: &[Token], i: usize, who: Option<&str>) -> Result<bool, ConfigError> {
    let prefix = server_keywords::server_prefix(who);
    let tok = &tokens[i];
    let kw = tok.text.as_str();
    let fail = |msg: String| ConfigError::new(tok.line, tok.col, format!("{prefix}'{kw}' {msg}"));
    let a = tokens.get(i + 1).map_or("", |t| t.text.as_str());
    match kw {
        "resolve-prefer" => {
            if a != "ipv4" && a != "ipv6" {
                return Err(fail("expects either ipv4 or ipv6 as argument..".to_string()));
            }
            opts.prefer_ipv4 = a == "ipv4";
        }
        "resolve-net" => {
            if a.is_empty() {
                return Err(fail("expects a list of networks..".to_string()));
            }
            opts.nets.clear();
            for (n, net) in a.split(',').filter(|p| !p.is_empty()).enumerate() {
                if n >= 5 {
                    return Err(fail("exceed 5 networks..".to_string()));
                }
                opts.nets.push(parse_network(net).ok_or_else(|| fail(format!("invalid network '{net}'..")))?);
            }
        }
        _ => {
            for p in a.split(',').filter(|p| !p.is_empty()) {
                match p {
                    "allow-dup-ip" => opts.allow_dup_ip = true,
                    "prevent-dup-ip" => opts.allow_dup_ip = false,
                    "ignore-weight" => opts.ignore_weight = true,
                    _ => {
                        return Err(fail(format!(
                            ": unknown resolve-opts option '{p}', supported methods are 'allow-dup-ip', 'ignore-weight', and 'prevent-dup-ip'.."
                        )))
                    }
                }
            }
        }
    }
    Ok(!a.is_empty())
}

/// `str2net` (an IPv4 address, a `/bits` or dotted mask optional) or `str62net` (an IPv6
/// address, `/0` to `/128` optional), as (address, prefix length).
fn parse_network(net: &str) -> Option<(std::net::IpAddr, u8)> {
    let (addr, mask) = match net.rsplit_once('/') {
        Some((a, m)) => (a, Some(m)),
        None => (net, None),
    };
    if let Ok(a) = addr.parse::<std::net::Ipv4Addr>() {
        let bits = match mask {
            None => 32,
            Some(m) => match m.parse::<u8>() {
                Ok(b) if b <= 32 => b,
                Ok(_) => return None,
                // A dotted mask: its leading ones.
                Err(_) => u8::try_from(u32::from(m.parse::<std::net::Ipv4Addr>().ok()?).leading_ones()).ok()?,
            },
        };
        return Some((a.into(), bits));
    }
    let a = addr.parse::<std::net::Ipv6Addr>().ok()?;
    let bits = match mask {
        None => 128,
        Some(m) => m.parse::<u8>().ok().filter(|b| *b <= 128)?,
    };
    Some((a.into(), bits))
}

/// The TLS keywords of a server line (`src/cfgparse-ssl.c`). `Ok(Some(last))` when
/// `tokens[i]` is one, with the index of its last argument; `Ok(None)` when it is not.
///
/// What rustls cannot do is refused rather than approximated: it speaks TLS 1.2 and 1.3
/// only, so a line that pins an older version would describe a server Alcyon can never
/// reach. `no-sslv3`, `no-tlsv10` and `no-tlsv11` are accepted because what they ask for
/// is already the case.
#[allow(clippy::too_many_lines)]
fn parse_server_ssl_keyword(
    ssl: &mut ServerSsl,
    tokens: &[Token],
    i: usize,
    who: Option<&str>,
) -> Result<Option<usize>, ConfigError> {
    let kw = &tokens[i];
    let prefix = server_prefix(who);
    let arg = |what: &str| server_kw_arg(tokens, i, who, what);
    let list = |t: &Token| t.text.split(',').filter(|s| !s.is_empty()).map(str::to_string).collect::<Vec<_>>();
    // A list of suites or groups: refused, or a warning for what Alcyon does not have of it.
    let checked = |keyword: &str, t: &Token| match super::list_warning(keyword, &t.text) {
        Ok(warning) => {
            warning.map(|w| super::warn::push(kw.line, crate::ast::global::WarnStyle::Spaced, &w));
            Ok(Some(t.text.clone()))
        }
        Err(e) => Err(ConfigError::new(kw.line, kw.col, format!("{prefix}{e} for server '{}'.", who.unwrap_or("")))),
    };
    let rustls_only = |what: &str| {
        Err(ConfigError::new(
            kw.line,
            kw.col,
            format!("{prefix}'{}' is not supported: rustls speaks TLS 1.2 and 1.3 only, so {what}.", kw.text),
        ))
    };
    // HAProxy skips these on a default-server line with an alert; the configuration is valid.
    if who.is_none() && matches!(kw.text.as_str(), "no-sslv3" | "no-tlsv10" | "no-tlsv11" | "no-tlsv12" | "no-tlsv13") {
        super::warn::push_alert(kw.line, crate::ast::global::WarnStyle::At, &format!("'{}' option is not accepted in default-server sections", kw.text));
        return Ok(Some(i));
    }
    let last = match kw.text.as_str() {
        "ssl" => {
            ssl.ssl = true;
            ssl.no_ssl = false;
            i
        }
        "no-ssl" => {
            ssl.ssl = false;
            ssl.no_ssl = true;
            i
        }
        "verify" => {
            let v = arg(": missing parameter.")?;
            ssl.verify = Some(match v.text.as_str() {
                "none" => SslVerify::None,
                "required" => SslVerify::Required,
                other => {
                    return Err(ConfigError::new(
                        kw.line,
                        kw.col,
                        format!("{prefix}'verify' : unknown verify method '{other}', only 'none' and 'required' are supported."),
                    ))
                }
            });
            i + 1
        }
        "ca-file" => {
            ssl.ca_file = Some(arg(": missing CAfile path.")?.text.clone());
            i + 1
        }
        "crl-file" => {
            ssl.crl_file = Some(arg(": missing CRLfile path.")?.text.clone());
            i + 1
        }
        "crt" => {
            ssl.crt = Some(arg(": missing certificate file path.")?.text.clone());
            i + 1
        }
        "sni" => {
            ssl.sni = Some(arg(": missing sni expression.")?.text.clone());
            i + 1
        }
        "sni-auto" => {
            ssl.no_sni_auto = false;
            i
        }
        "no-sni-auto" => {
            ssl.no_sni_auto = true;
            i
        }
        "verifyhost" => {
            ssl.verifyhost = Some(arg(": missing hostname to verify against.")?.text.clone());
            i + 1
        }
        "alpn" | "check-alpn" => {
            let v = list(arg(": missing the comma-delimited ALPN protocol suite.")?);
            // A TCP server cannot be offered HTTP/3, which runs over QUIC: Alcyon has no QUIC
            // connections to servers, and offered over TLS it would speak HTTP/1.1 under
            // it (T535). `HAProxy` takes it for a `quic4@` server only.
            if v.iter().any(|p| p == "h3") {
                return Err(ConfigError::new(
                    kw.line,
                    kw.col,
                    format!("{prefix}'{}' : 'h3' is not supported: HTTP/3 to a server runs over QUIC, which Alcyon does not connect to servers with.", kw.text),
                ));
            }
            if kw.text == "alpn" {
                ssl.alpn = v;
            } else {
                ssl.check_alpn = v;
            }
            i + 1
        }
        "check-sni" => {
            ssl.check_sni = Some(arg(": missing SNI.")?.text.clone());
            i + 1
        }
        "check-sni-auto" => {
            ssl.no_check_sni_auto = false;
            i
        }
        "no-check-sni-auto" => {
            ssl.no_check_sni_auto = true;
            i
        }
        "check-ssl" => {
            ssl.check_ssl = Some(true);
            i
        }
        "no-check-ssl" => {
            ssl.check_ssl = Some(false);
            i
        }
        "ssl-min-ver" => {
            ssl.min_ver = Some(parse_tls_version(arg(": missing the ssl/tls version.")?, who)?);
            i + 1
        }
        "ssl-max-ver" => {
            ssl.max_ver = Some(parse_tls_version(arg(": missing the ssl/tls version.")?, who)?);
            i + 1
        }
        "force-tlsv12" => {
            ssl.min_ver = Some(TlsVersion::Tls12);
            ssl.max_ver = Some(TlsVersion::Tls12);
            i
        }
        "force-tlsv13" => {
            ssl.min_ver = Some(TlsVersion::Tls13);
            ssl.max_ver = Some(TlsVersion::Tls13);
            i
        }
        "force-sslv3" | "force-tlsv10" | "force-tlsv11" => {
            return rustls_only("a server that only speaks that version cannot be reached");
        }
        "no-tlsv12" => {
            ssl.min_ver = Some(TlsVersion::Tls13);
            i
        }
        "no-tlsv13" => {
            ssl.max_ver = Some(TlsVersion::Tls12);
            i
        }
        // rustls never offers these: what the keyword asks for is already the case.
        "no-sslv3" | "no-tlsv10" | "no-tlsv11" => i,
        "curves" => {
            ssl.curves = checked("curves", arg(": missing the curves list.")?)?;
            i + 1
        }
        "ciphers" => {
            ssl.ciphers = checked("ciphers", arg(": missing the cipher list.")?)?;
            i + 1
        }
        "ciphersuites" => {
            ssl.ciphersuites = checked("ciphersuites", arg(": missing the cipher suite list.")?)?;
            i + 1
        }
        "ssl-reuse" => {
            ssl.no_reuse = false;
            i
        }
        "no-ssl-reuse" => {
            ssl.no_reuse = true;
            i
        }
        _ => return Ok(None),
    };
    Ok(Some(last))
}

/// `ssl-min-ver` / `ssl-max-ver`: `HAProxy` knows `SSLv3` and `TLSv1.0` to `TLSv1.3`
/// ("'TLSv1.4' : unknown ssl/tls version."); rustls speaks the last two.
fn parse_tls_version(t: &Token, who: Option<&str>) -> Result<TlsVersion, ConfigError> {
    let prefix = server_prefix(who);
    match t.text.as_str() {
        "TLSv1.2" => Ok(TlsVersion::Tls12),
        "TLSv1.3" => Ok(TlsVersion::Tls13),
        "SSLv3" | "TLSv1.0" | "TLSv1.1" => Err(ConfigError::new(
            t.line,
            t.col,
            format!(
                "{prefix}'{}' is not supported: rustls speaks TLS 1.2 and 1.3 only, so a server that needs it cannot be reached.",
                t.text
            ),
        )),
        other => Err(ConfigError::new(t.line, t.col, format!("{prefix}'{other}' : unknown ssl/tls version."))),
    }
}

/// What `HAProxy` checks once a server line is complete (`ssl_sock_prepare_srv_ctx`):
/// a TLS server, or a TLS check, verifies the certificate unless told not to, and that
/// needs trust anchors. The alert is `HAProxy`'s, and whether it is raised depends on the
/// global `ssl-server-verify`, which may come later in the file: `Ok(true)` is a
/// line that needs a CA it has not got, for `apply_ssl_server_verify` to judge.
fn validate_server_ssl(ssl: &ServerSsl, check_port: Option<u16>, kw: &Token, who: Option<&str>) -> Result<bool, ConfigError> {
    let prefix = server_prefix(who);
    if let (Some(min), Some(max)) = (ssl.min_ver, ssl.max_ver) {
        if min > max {
            return Err(ConfigError::new(
                kw.line,
                kw.col,
                format!("{prefix}no TLS version is left between 'ssl-min-ver' and 'ssl-max-ver'."),
            ));
        }
    }
    Ok((ssl.ssl || ssl.check_uses_tls(check_port, None)) && ssl.verify != Some(SslVerify::None) && ssl.ca_file.is_none())
}

/// `server ... http-hardening <name>`: the profile index, as on a `bind` line.
/// `auto` is accepted and keeps the profile unset (`None`): a backend connection
/// is always on the back side, so the mux fallback picks `trusted` -- the same
/// outcome as writing nothing, but it overrides a `default-server` profile.
fn parse_server_http_hardening(tokens: &[Token], i: usize, server: Option<&str>) -> Result<Option<u32>, ConfigError> {
    let arg = server_kw_arg(tokens, i, server, "expects <name> as argument.")?;
    if arg.text == "auto" {
        return Ok(None);
    }
    crate::ast::http_hardening::profile_index(&arg.text).map(Some).ok_or_else(|| {
        ConfigError::new(
            arg.line,
            arg.col,
            format!("{}'http-hardening' : unknown http-hardening profile '{}' (it must be declared before).", server_prefix(server), arg.text),
        )
    })
}

/// `proto <mux>` and `check-proto <mux>`: the protocol spoken to the server, HTTP/1.1 or,
/// since T540, HTTP/2 (`h2`: h2c over cleartext, one stream at a time as `HAProxy` under
/// `http-reuse safe`; for `check-proto h2`, an HTTP check's request goes as an h2 stream). `HAProxy` refuses a protocol it has no mux for ("'proto' :  unknown
/// MUX protocol 'h3'.").
fn parse_server_proto(tokens: &[Token], i: usize, server: Option<&str>) -> Result<&'static str, ConfigError> {
    let kw = &tokens[i];
    let value = &server_kw_arg(tokens, i, server, ": missing value.")?.text;
    let prefix = server_prefix(server);
    match value.as_str() {
        // The one protocol Alcyon speaks to servers; a `&'static str` so `Server` stays the
        // size it was before `ssl` joined it (60,000 of them are measured).
        "h1" => Ok("h1"),
        "h2" => Ok("h2"),
        "fcgi" | "spop" | "quic" | "qmux" | "none" => {
            return Err(ConfigError::new(
                kw.line,
                kw.col,
                format!("{prefix}'{}' : '{value}' is not supported: Alcyon speaks only HTTP/1.1 and HTTP/2 to servers.", kw.text),
            ));
        }
        other => Err(ConfigError::new(
            kw.line,
            kw.col,
            format!("{prefix}'{}' :  unknown MUX protocol '{other}'.", kw.text),
        )),
    }
}

/// `ws { auto | h1 | h2 }` (`srv_parse_ws`): a missing value is a wrong one.
fn parse_server_ws(tokens: &[Token], i: usize, server: Option<&str>) -> Result<WsProto, ConfigError> {
    match tokens.get(i + 1).map(|t| t.text.as_str()) {
        Some("auto") => Ok(WsProto::Auto),
        Some("h1") => Ok(WsProto::H1),
        Some("h2") => Ok(WsProto::H2),
        _ => {
            let kw = &tokens[i];
            Err(ConfigError::new(kw.line, kw.col, format!("{}'{}' has to be 'auto', 'h1' or 'h2'.", server_prefix(server), kw.text)))
        }
    }
}

/// `pool-max-conn <max>` (`srv_parse_pool_max_conn`): `atoi`, so text that is not a number
/// reads as 0, and anything below -1 is refused.
fn parse_pool_max_conn(tokens: &[Token], i: usize, who: Option<&str>) -> Result<i32, ConfigError> {
    let arg = server_kw_arg(tokens, i, who, "expects <value> as argument..")?;
    let t = arg.text.trim_start();
    let (neg, digits) = match t.as_bytes().first() {
        Some(b'-') => (true, &t[1..]),
        Some(b'+') => (false, &t[1..]),
        _ => (false, t),
    };
    let mut n: i64 = 0;
    for b in digits.bytes().take_while(u8::is_ascii_digit) {
        n = (n * 10 + i64::from(b - b'0')).min(i64::from(i32::MAX) + 1);
    }
    let n = if neg { -n } else { n };
    if n < -1 {
        let prefix = server_keywords::server_prefix(who);
        return Err(ConfigError::new(tokens[i].line, tokens[i].col, format!("{prefix}'pool-max-conn' must be >= -1")));
    }
    Ok(n.min(i64::from(i32::MAX)) as i32)
}

/// `max-reuse <count>` (`srv_parse_max_reuse`): `atoi`, so text that is not a number reads as
/// 0 (no reuse) and any negative number is no limit.
fn parse_max_reuse(tokens: &[Token], i: usize, who: Option<&str>) -> Result<i32, ConfigError> {
    let arg = server_kw_arg(tokens, i, who, "expects <value> as argument..")?;
    let t = arg.text.trim_start();
    let (neg, digits) = match t.as_bytes().first() {
        Some(b'-') => (true, &t[1..]),
        Some(b'+') => (false, &t[1..]),
        _ => (false, t),
    };
    let mut n: i64 = 0;
    for b in digits.bytes().take_while(u8::is_ascii_digit) {
        n = (n * 10 + i64::from(b - b'0')).min(i64::from(i32::MAX));
    }
    #[allow(clippy::cast_possible_truncation)]
    Ok(if neg { -n } else { n } as i32)
}

/// `pool-low-conn <max>` (`srv_parse_pool_low_conn`): `atoi` into an unsigned count, so text
/// that is not a number reads as 0 and a negative number wraps.
fn parse_pool_low_conn(tokens: &[Token], i: usize, who: Option<&str>) -> Result<u32, ConfigError> {
    let arg = server_kw_arg(tokens, i, who, "expects <value> as argument..")?;
    let t = arg.text.trim_start();
    let (neg, digits) = match t.as_bytes().first() {
        Some(b'-') => (true, &t[1..]),
        Some(b'+') => (false, &t[1..]),
        _ => (false, t),
    };
    let mut n: i64 = 0;
    for b in digits.bytes().take_while(u8::is_ascii_digit) {
        n = (n * 10 + i64::from(b - b'0')).min(i64::from(i32::MAX));
    }
    let n = if neg { -n } else { n };
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    Ok(n as i32 as u32)
}

/// `pool-purge-delay <delay>` (`srv_parse_pool_purge_delay`): a time in milliseconds by
/// default, with `HAProxy`'s messages.
fn parse_pool_purge_delay(tokens: &[Token], i: usize, who: Option<&str>) -> Result<u32, ConfigError> {
    let arg = server_kw_arg(tokens, i, who, "expects <value> as argument..")?;
    let prefix = server_keywords::server_prefix(who);
    super::rules_http::parse_time_ms(&arg.text).map_err(|e| {
        let msg = if e.starts_with("unexpected character") {
            format!("{prefix}{} in argument to <pool-purge-delay>..", e.trim_end_matches('.'))
        } else {
            format!(
                "{prefix}timer overflow in argument '{}' to 'pool-purge-delay' (maximum value is 2147483647 ms or ~24.8 days)",
                arg.text
            )
        };
        ConfigError::new(tokens[i].line, tokens[i].col, msg)
    })
}

/// The `source <addr>[:<port>]` keyword (`srv_parse_source`): the address (and optionally the
/// port, or a port range on a `server` line) the connections to the server bind to, which is
/// what the server's peer sees. `tokens[0]` is the `source` keyword, `tokens[1]` its argument;
/// `server` is the server name (`None` on a `defaults`/`backend`/`listen` line); `allow_range`
/// is true only on a `server` (or `default-server`) line, where the port may be a range.
pub(crate) fn parse_source_arg(tokens: &[Token], server: Option<&str>, allow_range: bool) -> Result<ServerSource, ConfigError> {
    let prefix = server_keywords::server_prefix(server);
    let kw = &tokens[0];
    let arg = match tokens.get(1).filter(|t| !t.text.is_empty()) {
        Some(a) => a,
        None => {
            // `HAProxy`'s missing-argument message differs by level: the server line allows a
            // range and ends with "as argument" and two dots.
            let what = if allow_range {
                "expects <addr>[:<port>[-<port>]], and optionally 'usesrc' <addr>, and 'interface' <name> as argument.."
            } else {
                "expects <addr>[:<port>], and optionally 'usesrc' <addr>, and 'interface' <name>."
            };
            return Err(ConfigError::new(kw.line, kw.col, format!("{prefix}'source' {what}")));
        }
    };
    match address::parse_source_addr(arg, allow_range) {
        Ok(src) => {
            // `usesrc` and `interface` follow the address in `HAProxy` (`srv_parse_source`);
            // Alcyon does not implement them. Refuse them with the same "not supported"
            // message as the server keywords, rather than silently dropping the trailing
            // word (section lines ignore everything after the `source` argument).
            if let Some(extra) = tokens.get(2) {
                if extra.text.as_str() == "usesrc" {
                    return Err(ConfigError::new(
                        extra.line,
                        extra.col,
                        format!("{prefix}'usesrc' is not supported: Alcyon does not implement it; requests would be routed differently."),
                    ));
                }
                if extra.text.as_str() == "interface" {
                    return Err(ConfigError::new(
                        extra.line,
                        extra.col,
                        format!("{prefix}'interface' is not supported: Alcyon does not implement SO_BINDTODEVICE; connections would be made on the wrong interface."),
                    ));
                }
            }
            Ok(src)
        }
        Err(e) => {
            // A server line ends the error with a period; a section line does not.
            let period = if server.is_some() { "." } else { "" };
            Err(ConfigError::new(
                arg.line,
                arg.col,
                format!("{prefix}'source {}' : {}{}", arg.text, e.message, period),
            ))
        }
    }
}

/// Parses `socks4 <addr>:<port>`: the proxy's name is resolved at load (`PA_O_RESOLVE`),
/// and a QUIC (datagram) prefix is refused (`PA_O_STREAM`).
fn parse_socks4_addr(tokens: &[Token], i: usize, who: Option<&str>) -> Result<SocketAddr, ConfigError> {
    let tok = server_kw_arg(tokens, i, who, "expects <addr>:<port> as argument.")?;
    let (addr, is_quic) = address::parse_socks4_addr(tok).map_err(|e| {
        let arg = &tok.text;
        let what = if e.message.starts_with("missing port") { format!("missing port specification in '{arg}'.") } else { e.message };
        ConfigError::new(tok.line, tok.col, format!("{}'socks4 {arg}' : {what}", server_keywords::server_prefix(who)))
    })?;
    if is_quic {
        let prefix = server_keywords::server_prefix(who);
        return Err(ConfigError::new(
            tok.line,
            tok.col,
            format!("{prefix}'socks4' : stream-type address not acceptable in '{}'", tok.text),
        ));
    }
    // `PA_O_PORT_MAND` (`srv_parse_socks4`): an empty port (`stream+`, `127.0.0.1:`) is
    // `missing port specification`, a written 0 is `invalid port '0'`.
    if addr.port() == 0 {
        let prefix = server_keywords::server_prefix(who);
        let arg = &tok.text;
        let what = match arg.rsplit_once(':') {
            Some((_, p)) if !p.is_empty() && p.bytes().all(|b| b == b'0') => format!("invalid port '{p}'."),
            _ => format!("missing port specification in '{arg}'."),
        };
        return Err(ConfigError::new(tok.line, tok.col, format!("{prefix}'socks4 {arg}' : {what}")));
    }
    Ok(addr)
}

pub(crate) fn parse_default_server(
    def: &mut Option<DefaultServerConfig>,
    tokens: &[Token],
    kw: &Token,
) -> Result<(), ConfigError> {
    let mut cfg = def.take().unwrap_or_default();
    parse_default_server_settings(&mut cfg, tokens, 1, kw).map_err(ConfigError::placed)?;
    *def = Some(cfg);
    Ok(())
}

/// The `default-server` settings, starting at `tokens[i]`.
fn parse_default_server_settings(
    cfg: &mut DefaultServerConfig,
    tokens: &[Token],
    mut i: usize,
    kw: &Token,
) -> Result<(), ConfigError> {
    while i < tokens.len() {
        if let Some(last) = parse_server_ssl_keyword(&mut cfg.ssl, tokens, i, None)? {
            i = last + 1;
            continue;
        }
        if let Some(last) = parse_agent_keyword(&mut cfg.agent, tokens, i, None)? {
            i = last + 1;
            continue;
        }
        super::platform::server_keyword(&tokens[i])?;
        match tokens[i].text.as_str() {
            "check" => cfg.check = true,
            "no-check" => cfg.check = false,
            "inter" => {
                cfg.inter = Some(parse_server_delay(server_kw_arg(tokens, i, None, "expects a delay as argument..")?, "inter", None)?);
                i += 1;
            }
            "fastinter" => {
                cfg.fastinter = Some(parse_server_delay(server_kw_arg(tokens, i, None, "expects a delay as argument..")?, "fastinter", None)?);
                i += 1;
            }
            "downinter" => {
                cfg.downinter = Some(parse_server_delay(server_kw_arg(tokens, i, None, "expects a delay as argument..")?, "downinter", None)?);
                i += 1;
            }
            "fall" => {
                cfg.fall = Some(parse_check_count(server_kw_arg(tokens, i, None, "expects an integer argument..")?, "fall", None)?);
                i += 1;
            }
            "rise" => {
                cfg.rise = Some(parse_check_count(server_kw_arg(tokens, i, None, "expects an integer argument..")?, "rise", None)?);
                i += 1;
            }
            "send-proxy" => cfg.send_proxy = true,
            "no-send-proxy" => cfg.send_proxy = false,
            "send-proxy-v2" => cfg.send_proxy_v2 = true,
            "no-send-proxy-v2" => cfg.send_proxy_v2 = false,
            // `send-proxy-v2-ssl` is `send-proxy-v2` plus the `ssl` option (and
            // `-ssl-cn` also `cert-cn`), as in HAProxy's `srv_parse_send_proxy_v2_ssl`.
            "send-proxy-v2-ssl" => {
                cfg.send_proxy_v2 = true;
                cfg.proxy_v2_options |= crate::ast::server::PPV2_SSL;
            }
            "send-proxy-v2-ssl-cn" => {
                cfg.send_proxy_v2 = true;
                cfg.proxy_v2_options |= crate::ast::server::PPV2_SSL | crate::ast::server::PPV2_CERT_CN;
            }
            // `check-send-proxy` affects only health checks; the server's own
            // `send-proxy` is left alone (`srv_parse_check_send_proxy`, src/check.c).
            "check-send-proxy" => cfg.check_send_proxy = true,
            "no-check-send-proxy" => cfg.check_send_proxy = false,
            // `default-server` inherits `socks4`/`check-via-socks4` to its servers
            // (`srv_settings_cpy` copies both from the default server).
            "socks4" => {
                cfg.socks4 = Some(parse_socks4_addr(tokens, i, None)?);
                i += 1;
            }
            // The `default-server`'s `source` is inherited by the backend's servers; on this
            // line the port may be a range, as on a `server` line.
            "source" => {
                cfg.source = Some(parse_source_arg(&tokens[i..], None, true)?);
                i += 1;
            }
            "check-via-socks4" => cfg.check_via_socks4 = true,
            t if t.starts_with("set-proxy-v2-tlv-fmt") => {
                let (id, fmt, consumed) = parse_ppv2_tlv_fmt(tokens, i, None)?;
                cfg.ppv2_tlvs.push(ProxyV2Tlv { id, fmt });
                if consumed {
                    i += 1;
                }
            }
            "weight" => {
                i += 1;
                if i < tokens.len() {
                    cfg.weight = Some(parse_weight(&tokens[i], "(null)", None)?);
                }
            }
            "slowstart" => {
                cfg.slowstart = Some(server_keywords::parse_slowstart(
                    server_kw_arg(tokens, i, None, "expects a delay as argument..")?,
                    None,
                )?);
                i += 1;
            }
            "maxconn" => {
                i += 1;
                if i < tokens.len() {
                    cfg.maxconn = Some(parse_u32(&tokens[i], "maxconn")?);
                }
            }
            "minconn" => {
                cfg.minconn = Some(parse_u32(server_kw_arg(tokens, i, None, "expects an integer argument.")?, "minconn")?);
                i += 1;
            }
            "maxqueue" => {
                cfg.maxqueue = Some(parse_u32(server_kw_arg(tokens, i, None, "expects an integer argument.")?, "maxqueue")?);
                i += 1;
            }
            "pool-max-conn" => {
                cfg.pool_max_conn = Some(parse_pool_max_conn(tokens, i, None)?);
                i += 1;
            }
            "max-reuse" => {
                cfg.max_reuse = Some(parse_max_reuse(tokens, i, None)?);
                i += 1;
            }
            "pool-low-conn" => {
                cfg.pool_low_conn = Some(parse_pool_low_conn(tokens, i, None)?);
                i += 1;
            }
            "pool-purge-delay" => {
                cfg.pool_purge_delay = Some(parse_pool_purge_delay(tokens, i, None)?);
                i += 1;
            }
            "port" => {
                let p = parse_u16(server_kw_arg(tokens, i, None, "expects a port number as argument.")?, "port")?;
                cfg.check_port = Some(p);
                // As for a `server` line: while `agent-port` was never written the agent
                // check uses this port (`srv_parse_check_port`).
                if !cfg.agent.agent_port_set {
                    cfg.agent.port = Some(p);
                }
                i += 1;
            }
            "addr" => {
                let (ip, port) =
                    parse_check_addr(server_kw_arg(tokens, i, None, "expects <ipv4|ipv6> as argument..")?, None)?;
                cfg.check_addr = Some(std::net::SocketAddr::new(ip, port));
                // As for a `server` line: while `agent-addr` was never written the agent
                // check follows the `addr` address, port included, and the last `addr` wins
                // (`srv_parse_addr`).
                if !cfg.agent.agent_addr_set {
                    cfg.agent.addr = Some(std::net::SocketAddr::new(ip, port));
                }
                i += 1;
            }
            "observe" => {
                cfg.observe = parse_observe(server_kw_arg(tokens, i, None, "expects <mode> as argument..")?, None)?;
                i += 1;
            }
            "error-limit" => {
                cfg.error_limit = Some(parse_error_limit(server_kw_arg(tokens, i, None, "expects an integer argument.")?, None)?);
                i += 1;
            }
            "on-error" => {
                cfg.on_error = parse_on_error(
                    server_kw_arg(tokens, i, None, "expects one of 'fastinter', 'fail-check', 'sudden-death' or 'mark-down' as argument.")?,
                    None,
                )?;
                i += 1;
            }
            "on-marked-down" => {
                cfg.on_marked_down_shutdown = parse_on_marked(
                    server_kw_arg(tokens, i, None, "expects 'shutdown-sessions' but got ''.")?,
                    "on-marked-down",
                    "shutdown-sessions",
                    None,
                )?;
                i += 1;
            }
            "on-marked-up" => {
                cfg.on_marked_up_shutdown_backup = parse_on_marked(
                    server_kw_arg(tokens, i, None, "expects 'shutdown-backup-sessions' but got ''.")?,
                    "on-marked-up",
                    "shutdown-backup-sessions",
                    None,
                )?;
                i += 1;
            }
            "check-proto" => {
                cfg.check_proto = Some(parse_server_proto(tokens, i, None)?);
                i += 1;
            }
            "proto" => {
                cfg.proto_h2 = parse_server_proto(tokens, i, None)? == "h2";
                i += 1;
            }
            "ws" => {
                cfg.ws = parse_server_ws(tokens, i, None)?;
                i += 1;
            }
            "cookie" => {
                cfg.cookie = Some(server_kw_arg(tokens, i, None, "expects <value> as argument..")?.text.clone());
                i += 1;
            }
            "redir" => {
                cfg.redir = Some(server_kw_arg(tokens, i, None, "expects <prefix> as argument..")?.text.clone());
                i += 1;
            }
            "proxy-v2-options" => {
                i += 1;
                cfg.proxy_v2_options |= parse_proxy_v2_options(tokens.get(i), kw)?;
            }
            "tfo" => cfg.tfo = true,
            "no-tfo" => cfg.tfo = false,
            "cc" => {
                // `srv_parse_cc`: the algorithm is inherited by the servers it
                // defines; the kernel validates the name at `connect` time. The name
                // itself is required.
                let kw = &tokens[i];
                if let Some(arg) = tokens.get(i + 1) {
                    cfg.cc = Some(arg.text.as_str().into());
                    i += 1;
                } else {
                    return Err(ConfigError::new(
                        kw.line,
                        kw.col,
                        "'cc' : missing TCP congestion control algorithm.",
                    ));
                }
            }
            "pool-conn-name" => {
                // `srv_parse_pool_conn_name`: the sample expression is stored as text and
                // validated + compiled at load (an unknown fetch fails then, as in HAProxy).
                let kw = &tokens[i];
                if let Some(arg) = tokens.get(i + 1) {
                    cfg.pool_conn_name = Some(arg.text.as_str().into());
                    i += 1;
                } else {
                    return Err(ConfigError::new(
                        kw.line,
                        kw.col,
                        // HAProxy: `'pool-conn-name' expects <value> as argument.`
                        "'pool-conn-name' expects <value> as argument..",
                    ));
                }
            }
            "http-hardening" => {
                cfg.http_hardening = parse_server_http_hardening(tokens, i, None)?;
                i += 1;
            }
            // Read, and not inherited (`srv_settings_cpy` leaves it out).
            "log-proto" => {
                let _ = server_keywords::parse_log_proto(tokens, i, None)?;
                i += 1;
            }
            "log-bufsize" => {
                cfg.log_bufsize = server_keywords::parse_log_bufsize(tokens, i, None)?;
                i += 1;
            }
            "tcp-ut" => {
                // `default-server` has no address, so `srv_parse_tcp_ut` validates the
                // value but stores nothing (HAProxy stores it only when the server has
                // an IPv4/IPv6 address). See the test comment on row 5. The value is
                // still validated, so a bogus one is refused.
                let kw = &tokens[i];
                if let Some(arg) = tokens.get(i + 1) {
                    let _ = parse_tcp_ut(&arg, "")?;
                    i += 1;
                } else {
                    return Err(ConfigError::new(
                        kw.line,
                        kw.col,
                        "'tcp-ut' : missing TCP User Timeout value.",
                    ));
                }
            }
            "backup" => cfg.backup = true,
            "no-backup" => cfg.backup = false,
            "disabled" => cfg.disabled = true,
            "enabled" => cfg.disabled = false,
            "track" => {
                cfg.track = Some(server_kw_arg(tokens, i, None, "expects [<proxy>/]<server> as argument..")?.text.as_str().into());
                i += 1;
            }
            "init-state" => {
                cfg.init_state = parse_init_state(tokens, i, None)?;
                i += 1;
            }
            // `default-server` has no address, so `srv_parse_tcp_md5sig` stores nothing
            // (and runs no length check); only a missing password is a fatal error.
            "tcp-md5sig" => {
                let _key = tokens.get(i + 1).filter(|t| !t.text.is_empty()).ok_or_else(|| {
                    ConfigError::new(tokens[i].line, tokens[i].col, "'tcp-md5sig' : missing TCP MD5 signature password.")
                })?;
                i += 1;
            }
            "init-addr" => {
                cfg.init_addr = Some(parse_init_addr(tokens, i, None)?);
                i += 1;
            }
            "resolve-prefer" | "resolve-net" | "resolve-opts" => {
                if parse_resolve_keyword(&mut cfg.resolve, tokens, i, None)? {
                    i += 1;
                }
            }
            "resolvers" => {
                cfg.resolvers = Some(server_kw_arg(tokens, i, None, "expects <resolvers_id> as argument.")?.text.as_str().into());
                i += 1;
            }
            "non-stick" => cfg.non_stick = true,
            "stick" => cfg.non_stick = false,
            "no-check-reuse-pool" | "no-send-proxy-v2-ssl" | "no-send-proxy-v2-ssl-cn" => {}
            // `hash-key` (HAProxy's `def` flag is 1): the `default-server` sets the ring key
            // for all its servers; a server's own `hash-key` overrides it.
            "hash-key" => {
                cfg.hash_key = Some(parse_hash_key(tokens, i, None)?);
                i += 1;
            }
            "healthcheck" => {
                cfg.healthcheck = Some(server_kw_arg(tokens, i, None, "expects a healthcheck section name.")?.text.as_str().into());
                i += 1;
            }
            _ => i = unimplemented_server_keyword(tokens, i, None)?,
        }
        i += 1;
    }
    Ok(())
}

/// A `default-server` line in a `backend` or `listen` section: the unnamed defaults, or a named
/// one (`default-server name <n>`), each optionally starting from a target given by a positional
/// `from` (`from none`, `from be:<be>` or `from srv:[<be>/]<n>`).
#[allow(clippy::too_many_arguments)]
pub(crate) fn parse_default_server_in_section(
    section_name: &str,
    default_server: &mut Option<DefaultServerConfig>,
    named_default_servers: &mut std::collections::HashMap<String, DefaultServerConfig>,
    servers: &[Server],
    extras: &mut ServerExtras,
    others: (&[BackendSection], &[ListenSection]),
    tokens: &[Token],
    kw: &Token,
) -> Result<(), ConfigError> {
    let mut i = 1;
    let named = if tokens.get(1).is_some_and(|t| t.text == "name") {
        let name = server_kw_arg(tokens, 1, None, "expects a name as argument.")?.text.as_str().to_string();
        i = 3;
        Some(name)
    } else {
        None
    };

    // A named `default-server` is registered like a server name, so a later `server` with the
    // same name is a duplicate (caught by `parse_server`). HAProxy only alerts — and does not
    // create the named default-server — when a regular server already has that name, and the
    // configuration still loads (src/server.c, `default-server name` handling).
    if let Some(name) = &named {
        if !named_default_servers.contains_key(name) && servers.iter().any(|s| s.id == name.as_str()) {
            let line = extras.name_lines.get(name.as_str()).copied().unwrap_or(u32::try_from(kw.line).unwrap_or(u32::MAX));
            warn::push_alert(
                kw.line,
                crate::ast::global::WarnStyle::At,
                &format!("default-server name '{}' conflicts with server defined at line {}.", name, line),
            );
            return Ok(());
        }
    }

    // A positional `from` resets or copies the target before the settings are applied.
    let from_base: Option<Option<DefaultServerConfig>> = if tokens.get(i).is_some_and(|t| t.text == "from") {
        let Some(value) = tokens.get(i + 1).map(|t| t.text.as_str()) else {
            return Err(ConfigError::new(kw.line, kw.col, "from: missing value."));
        };
        let scope = FromScope {
            name: section_name,
            servers,
            extras,
            named: named_default_servers,
            default_server: default_server.as_ref(),
            backends: others.0,
            listens: others.1,
        };
        let base = resolve_from_value("", value, &scope, kw)?;
        i += 2;
        if tokens.get(i).is_some_and(|t| t.text == "from") {
            return Err(ConfigError::new(kw.line, kw.col, "'from' keyword can only be specified once."));
        }
        Some(base)
    } else {
        None
    };

    let target = match &named {
        Some(name) => named_default_servers.entry(name.clone()).or_insert_with(DefaultServerConfig::default),
        None => default_server.get_or_insert_with(DefaultServerConfig::default),
    };
    if let Some(base) = from_base {
        *target = match base {
            None => DefaultServerConfig::default(),
            Some(cfg) => cfg,
        };
    }
    // Record the named default-server's name (with its line) so the regular server duplicate
    // check (`parse_server`) finds it; an existing entry (a regular server with the same name)
    // is preserved.
    if let Some(name) = &named {
        extras.name_lines.entry(name.clone().into()).or_insert(u32::try_from(kw.line).unwrap_or(u32::MAX));
    }
    parse_default_server_settings(target, tokens, i, kw).map_err(ConfigError::placed)?;
    Ok(())
}

pub(crate) fn parse_agent_keyword(
    agent: &mut AgentCheckConfig,
    tokens: &[Token],
    i: usize,
    who: Option<&str>,
) -> Result<Option<usize>, ConfigError> {
    let last = match tokens[i].text.as_str() {
        "agent-check" => {
            agent.enabled = true;
            i
        }
        "no-agent-check" => {
            agent.enabled = false;
            i
        }
        "agent-addr" => {
            let ip = parse_agent_addr(server_kw_arg(tokens, i, who, "expects an address as argument.")?, who)?;
            agent.addr = Some(std::net::SocketAddr::new(ip, 0));
            // `set_srv_agent_addr`: from here on the `addr` keyword no longer feeds the
            // agent address.
            agent.agent_addr_set = true;
            i + 1
        }
        "agent-port" => {
            let p = parse_u16(server_kw_arg(tokens, i, who, "expects a port number as argument.")?, "agent-port")?;
            agent.port = Some(p);
            // `set_srv_agent_port`: from here on the `port` keyword no longer feeds the
            // agent port.
            agent.agent_port_set = true;
            i + 1
        }
        "agent-send" => {
            agent.send = Some(server_kw_arg(tokens, i, who, "expects a string as argument..")?.text.as_str().into());
            i + 1
        }
        "agent-inter" => {
            agent.inter = Some(parse_server_delay(server_kw_arg(tokens, i, who, "expects a delay as argument..")?, "agent-inter", who)?);
            i + 1
        }
        _ => return Ok(None),
    };
    Ok(Some(last))
}

pub(crate) fn parse_balance(
    balance: &mut BalanceAlgorithm,
    uri: &mut UriHash,
    tokens: &[Token],
    _kw: &Token,
) -> Result<(), ConfigError> {
    // HAProxy clears the algorithm's arguments on every `balance` line.
    *uri = UriHash::default();
    if tokens.len() < 2 || tokens[1].text.is_empty() {
        // Bare `balance` selects `BE_LB_ALGO_RND` without setting `arg_opt1` (`backend_parse_balance`),
        // so `get_server_rnd` performs 1 draw.
        *balance = BalanceAlgorithm::Random(1);
        return Ok(());
    }
    *balance = match tokens[1].text.as_str() {
        "roundrobin" => BalanceAlgorithm::RoundRobin,
        "source" => BalanceAlgorithm::Source,
        "uri" => {
            *uri = parse_balance_uri(tokens)?;
            BalanceAlgorithm::Uri
        }
        "leastconn" => BalanceAlgorithm::Leastconn,
        "static-rr" => BalanceAlgorithm::StaticRr,
        "first" => BalanceAlgorithm::First,
        other if other.starts_with("random") => BalanceAlgorithm::Random(parse_random_draws(&tokens[1])?),
        other => {
            return Err(ConfigError::new(
                tokens[1].line,
                tokens[1].col,
                format!("unknown balance algorithm <{other}>"),
            ));
        }
    };
    Ok(())
}

/// Parses `random` / `random(<draws>)` as `backend_parse_balance` (`src/backend.c`) does:
/// `random` or `random()` defaults to 2 draws; otherwise `strtol(beg, &end, 0)` into an `int`.
fn parse_random_draws(tok: &Token) -> Result<u32, ConfigError> {
    let rest = &tok.text["random".len()..];
    let Some(beg) = rest.strip_prefix('(').filter(|b| !b.starts_with(')')) else {
        return Ok(2);
    };
    let (draws, end) = c_strtol0(beg);
    let tail = &beg[end..];
    match tail.chars().next() {
        None => {
            return Err(ConfigError::new(
                tok.line,
                tok.col,
                "balance random : missing closing parenthesis.",
            ));
        }
        Some(ch) if ch != ')' => {
            return Err(ConfigError::new(
                tok.line,
                tok.col,
                format!("balance random : unexpected character '{ch}' after argument."),
            ));
        }
        Some(_) => {}
    }
    #[allow(clippy::cast_possible_truncation)]
    let draws_i32 = draws as i32;
    if draws_i32 < 1 {
        return Err(ConfigError::new(
            tok.line,
            tok.col,
            "balance random : number of draws must be at least 1.",
        ));
    }
    Ok(draws_i32.cast_unsigned())
}

/// C's `strtol(s, &end, 0)`: optional blanks and sign, `0x` hex, leading-`0` octal or decimal,
/// returning `(value, end_byte_offset)` (`end == 0` when no digits were read).
fn c_strtol0(s: &str) -> (i64, usize) {
    let b = s.as_bytes();
    let mut j = b
        .iter()
        .position(|c| !matches!(c, b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c))
        .unwrap_or(b.len());
    let neg = match b.get(j) {
        Some(b'-') => {
            j += 1;
            true
        }
        Some(b'+') => {
            j += 1;
            false
        }
        _ => false,
    };
    let (radix, digits_at) = if b.get(j) == Some(&b'0')
        && matches!(b.get(j + 1), Some(b'x' | b'X'))
        && b.get(j + 2).is_some_and(u8::is_ascii_hexdigit)
    {
        (16, j + 2)
    } else if b.get(j) == Some(&b'0') {
        (8, j)
    } else {
        (10, j)
    };
    let mut k = digits_at;
    while b.get(k).is_some_and(|c| char::from(*c).is_digit(radix)) {
        k += 1;
    }
    if k == digits_at {
        return (0, 0);
    }
    let digits = &s[digits_at..k];
    let val = if neg {
        u64::from_str_radix(digits, radix)
            .ok()
            .and_then(|u| i64::try_from(u).ok().map(i64::wrapping_neg))
            .unwrap_or(i64::MIN)
    } else {
        i64::from_str_radix(digits, radix).unwrap_or(i64::MAX)
    };
    (val, k)
}

/// The options after `balance uri`, read and refused as `backend_parse_balance` does
/// (`src/backend.c`): `whole`, `path-only`, `len <n>` and `depth <n>` in any order, a
/// repeated one keeping its last value, anything else an error. The other algorithms take
/// no option and `HAProxy` does not look at what follows them, so neither does Alcyon.
fn parse_balance_uri(tokens: &[Token]) -> Result<UriHash, ConfigError> {
    let mut opts = UriHash::default();
    let mut i = 2;
    while let Some(tok) = tokens.get(i).filter(|t| !t.text.is_empty()) {
        let name = tok.text.as_str();
        match name {
            "len" | "depth" => {
                let arg = tokens.get(i + 1).map_or("", |t| t.text.as_str());
                let n = c_atoi(arg);
                if n <= 0 {
                    return Err(ConfigError::new(
                        tok.line,
                        tok.col,
                        format!("balance uri : '{name}' expects a positive integer (got '{arg}')."),
                    ));
                }
                if name == "len" {
                    opts.len = n.unsigned_abs();
                } else {
                    opts.depth_end = n.wrapping_add(1);
                }
                i += 2;
            }
            "whole" => {
                opts.whole = true;
                i += 1;
            }
            "path-only" => {
                opts.path_only = true;
                i += 1;
            }
            other => {
                return Err(ConfigError::new(
                    tok.line,
                    tok.col,
                    format!("balance uri only accepts parameters 'len', 'depth', 'path-only', and 'whole' (got '{other}')."),
                ));
            }
        }
    }
    Ok(opts)
}

/// C's `atoi` as glibc runs it, which is how `HAProxy` reads these numbers: blanks, a sign,
/// then digits up to the first other byte (`3x` is 3, `x` is 0), the `long` cut to an
/// `int` (2^31 is negative, 2^32 + 1 is 1).
fn c_atoi(text: &str) -> i32 {
    let t = text.trim_start_matches([' ', '\t', '\n', '\r', '\x0b', '\x0c']);
    let (neg, digits) = match t.as_bytes().first() {
        Some(b'-') => (true, &t[1..]),
        Some(b'+') => (false, &t[1..]),
        _ => (false, t),
    };
    let mut v: i64 = 0;
    for d in digits.bytes().take_while(u8::is_ascii_digit) {
        v = v.saturating_mul(10).saturating_add(i64::from(d - b'0'));
    }
    // Truncation is the point: `(int) strtol(..)`.
    #[allow(clippy::cast_possible_truncation)]
    let n = if neg { v.saturating_neg() } else { v } as i32;
    n
}

/// The `hash-type` line, `src/cfgparse-listen.c`: a method, an optional hash function and an
/// optional `avalanche` modifier. No function on the line means `sdbm`, and `consistent`
/// with no function also avalanches; naming a function turns the default off.
pub(crate) fn parse_hash_type(
    hash_type: &mut HashType,
    tokens: &[Token],
    kw: &Token,
) -> Result<(), ConfigError> {
    if tokens.len() < 2 || tokens[1].text.is_empty() {
        return Err(ConfigError::new(
            kw.line,
            kw.col,
            "'hash-type' only supports 'consistent' and 'map-based'.",
        ));
    }
    let method = match tokens[1].text.as_str() {
        "consistent" => HashMethod::Consistent,
        "map-based" => HashMethod::MapBased,
        // `hash-type avalanche` was the pre-3.0 modifier; the keyword moved after the
        // function.
        "avalanche" => {
            return Err(ConfigError::new(
                tokens[1].line,
                tokens[1].col,
                "experimental feature 'hash-type avalanche' is not supported anymore, please use 'hash-type map-based sdbm avalanche' instead.",
            ));
        }
        _ => {
            return Err(ConfigError::new(
                tokens[1].line,
                tokens[1].col,
                "'hash-type' only supports 'consistent' and 'map-based'.",
            ));
        }
    };
    let mut function = HashFunction::Sdbm;
    let mut avalanche = method == HashMethod::Consistent;
    if tokens.len() > 2 && !tokens[2].text.is_empty() {
        function = match tokens[2].text.as_str() {
            "sdbm" => HashFunction::Sdbm,
            "djb2" => HashFunction::Djb2,
            "wt6" => HashFunction::Wt6,
            "crc32" => HashFunction::Crc32,
            // `none` is valid and not listed in the error: the key is used as a number.
            "none" => HashFunction::None,
            _ => {
                return Err(ConfigError::new(
                    tokens[2].line,
                    tokens[2].col,
                    "'hash-type' only supports 'sdbm', 'djb2', 'crc32', or 'wt6' hash functions.",
                ));
            }
        };
        avalanche = false;
        if tokens.len() > 3 && !tokens[3].text.is_empty() {
            match tokens[3].text.as_str() {
                "avalanche" => avalanche = true,
                _ => {
                    return Err(ConfigError::new(
                        tokens[3].line,
                        tokens[3].col,
                        "'hash-type' only supports 'avalanche' as a modifier for hash functions.",
                    ));
                }
            }
        }
    }
    *hash_type = HashType {
        method,
        function,
        avalanche,
    };
    Ok(())
}

pub(crate) fn parse_hash_preserve_affinity(
    mode: &mut HashPreserveAffinity,
    tokens: &[Token],
    kw: &Token,
) -> Result<(), ConfigError> {
    if tokens.len() < 2 || tokens[1].text.is_empty() {
        return Err(ConfigError::new(
            kw.line,
            kw.col,
            "'hash-preserve-affinity' needs a keyword to specify when to preserve hash affinity.",
        ));
    }
    *mode = match tokens[1].text.as_str() {
        "always" => HashPreserveAffinity::Always,
        "maxconn" => HashPreserveAffinity::MaxConn,
        "maxqueue" => HashPreserveAffinity::MaxQueue,
        other => {
            return Err(ConfigError::new(
                tokens[1].line,
                tokens[1].col,
                format!("'hash-preserve-affinity': unknown keyword '{other}'."),
            ));
        }
    };
    Ok(())
}

/// `hash-balance-factor <n>`: the maximum number of a server's current connections, as a
/// fraction (in percent) of the backend's total; a server whose share is already full is
/// skipped in favour of the next server on the ring. The value is read `atol`-style (a
/// non-numeric argument is 0) and must be 0 (disabled) or greater than 100.
pub(crate) fn parse_hash_balance_factor(
    factor: &mut u32,
    tokens: &[Token],
    kw: &Token,
) -> Result<(), ConfigError> {
    if tokens.len() < 2 || tokens[1].text.is_empty() {
        return Err(ConfigError::new(
            kw.line,
            kw.col,
            "'hash-balance-factor' expects an integer argument.",
        ));
    }
    let raw = crate::parser::server_keywords::atol(tokens[1].text.as_str());
    if raw != 0 && raw <= 100 {
        return Err(ConfigError::new(
            tokens[1].line,
            tokens[1].col,
            "'hash-balance-factor' must be 0 or greater than 100.",
        ));
    }
    *factor = if raw > i64::from(u32::MAX) { u32::MAX } else { raw as u32 };
    Ok(())
}

pub(crate) fn parse_http_reuse(
    reuse: &mut Option<HttpReuse>,
    tokens: &[Token],
    kw: &Token,
) -> Result<(), ConfigError> {
    if tokens.len() < 2 || tokens[1].text.is_empty() {
        return Err(ConfigError::new(
            kw.line,
            kw.col,
            "<http-reuse> expects a strategy ('never', 'safe', 'aggressive', 'always') as argument.",
        ));
    }
    *reuse = match tokens[1].text.as_str() {
        "never" => Some(HttpReuse::Never),
        "safe" => Some(HttpReuse::Safe),
        "aggressive" => Some(HttpReuse::Aggressive),
        "always" => Some(HttpReuse::Always),
        other => {
            return Err(ConfigError::new(
                tokens[1].line,
                tokens[1].col,
                format!("unknown http-reuse strategy <{other}>, expected 'never', 'safe', 'aggressive', or 'always'"),
            ));
        }
    };
    Ok(())
}


/// `proxy-v2-options <option>[,<option>]*` (`srv_parse_proxy_v2_options`): the options it
/// asks for, as `PPV2_*` bits. The options are read left to right, and the first one that is
/// not known is the one named in the error with `HAProxy`'s `proxy v2 option not implemented`.
/// Each SSL option implies `ssl`: the `SSL` TLV is always sent, its sub-TLVs only when the
/// specific option is set.
fn parse_proxy_v2_options(arg: Option<&Token>, kw: &Token) -> Result<u8, ConfigError> {
    use crate::ast::server::{
        PPV2_AUTHORITY, PPV2_CERT_CN, PPV2_CERT_KEY, PPV2_CERT_SIG, PPV2_CRC32C, PPV2_SSL,
        PPV2_SSL_CIPHER, PPV2_UNIQUE_ID,
    };
    let text = arg.map_or("", |t| t.text.as_str());
    let mut opts: u8 = 0;
    for opt in text.split(',') {
        match opt {
            "unique-id" => opts |= PPV2_UNIQUE_ID,
            "authority" => opts |= PPV2_AUTHORITY,
            "crc32c" => opts |= PPV2_CRC32C,
            // Each SSL option implies `ssl`: the `SSL` TLV is always sent, its sub-TLVs
            // only when the specific option is set (`srv_parse_proxy_v2_options`).
            "ssl" => opts |= PPV2_SSL,
            "cert-cn" => opts |= PPV2_SSL | PPV2_CERT_CN,
            "ssl-cipher" => opts |= PPV2_SSL | PPV2_SSL_CIPHER,
            "cert-sig" => opts |= PPV2_SSL | PPV2_CERT_SIG,
            "cert-key" => opts |= PPV2_SSL | PPV2_CERT_KEY,
            _ => {
                return Err(ConfigError::new(kw.line, kw.col, format!("'{opt}' : proxy v2 option not implemented.")));
            }
        }
    }
    Ok(opts)
}

/// `set-proxy-v2-tlv-fmt(<id>) [<fmt>]` on the line of `server` (`None` for
/// `default-server`), at `tokens[i]`. Returns the TLV id, the log format (the following
/// token's text when there is one, else empty) and whether that token was consumed.
/// `srv_parse_set_proxy_v2_tlv_fmt` reads the id from the keyword itself and the format
/// from `args[*cur_arg + 1]`, unconditionally.
fn parse_ppv2_tlv_fmt(
    tokens: &[Token],
    i: usize,
    who: Option<&str>,
) -> Result<(u8, Box<str>, bool), ConfigError> {
    let tok = &tokens[i];
    let token = tok.text.as_str();
    let id = match token.strip_prefix("set-proxy-v2-tlv-fmt(") {
        Some(inner) => parse_ppv2_tlv_id(inner, token, who, tok.line, tok.col)?,
        None => 0, // `set-proxy-v2-tlv-fmt` with no parentheses: `*cmd` is not `'('`, id stays 0.
    };
    let (fmt, consumed) = match tokens.get(i + 1).filter(|t| !t.text.is_empty()) {
        Some(next) => (next.text.clone().into_boxed_str(), true),
        None => (Box::<str>::default(), false),
    };
    Ok((id, fmt, consumed))
}

/// The `<id>` of `set-proxy-v2-tlv-fmt(<id>)`, with C's `strtoul(, 0)` semantics
/// (`srv_parse_set_proxy_v2_tlv_fmt`): an optional sign, then `0x` hex (only when a hex
/// digit follows), `0b` binary (only when a `0`/`1` follows), a leading `0` octal (the `0`
/// itself is the first digit), or decimal. `inner` is the token text after the `(`, so it
/// ends with the closing `)` the scan must stop at. Measured on 3.5-dev11: `08`, `0x`, `0b`
/// and `1e1` all stop mid-number ("expects ..."), `abc` and `()` convert nothing
/// ("could not convert ..."), `0b100` is 4, `-1` is the maximum unsigned and trips the
/// 255 limit.
fn parse_ppv2_tlv_id(inner: &str, token: &str, who: Option<&str>, line: usize, col: usize) -> Result<u8, ConfigError> {
    let reject = |reason: &str| {
        ConfigError::new(line, col, format!("{}'{}' : {reason}", server_keywords::server_prefix(who), token))
    };
    let mut s = inner;
    let neg = match s.as_bytes().first() {
        Some(b'-') => {
            s = &s[1..];
            true
        }
        Some(b'+') => {
            s = &s[1..];
            false
        }
        _ => false,
    };
    let (base, digits) = if s.starts_with("0x") || s.starts_with("0X") {
        let after = &s[2..];
        if after.bytes().next().is_some_and(|c| (c as char).to_digit(16).is_some()) {
            (16, after)
        } else {
            (8, s) // a `0x` with no hex digit is an octal `0` followed by junk.
        }
    } else if s.starts_with("0b") || s.starts_with("0B") {
        let after = &s[2..];
        if after.bytes().next().is_some_and(|c| matches!(c, b'0' | b'1')) {
            (2, after)
        } else {
            (8, s)
        }
    } else if s.starts_with('0') {
        (8, s)
    } else {
        (10, s)
    };
    let mut n = 0usize;
    for c in digits.bytes() {
        if (c as char).to_digit(base).is_some() {
            n += 1;
        } else {
            break;
        }
    }
    if n == 0 {
        return Err(reject("could not convert TLV ID"));
    }
    // `*error` must be the closing parenthesis.
    if digits[n..].as_bytes().first() != Some(&b')') {
        return Err(reject("expects set-proxy-v2-tlv(<TLV ID>)"));
    }
    // The value, C's `ERANGE` included; the sign is applied afterwards, as unsigned.
    let magnitude = u64::from_str_radix(&digits[..n], base).map_err(|_| reject("could not convert TLV ID"))?;
    let value = if neg { magnitude.wrapping_neg() } else { magnitude };
    if value > 0xFF {
        return Err(reject("the maximum allowed TLV ID is 255"));
    }
    Ok(value as u8)
}

/// `fall`/`rise` are `int`s in HAProxy: one past `i32::MAX` reads negative and is refused
/// ("'rise' has to be > 0"; measured on 3.5-dev8: 2147483647 accepted, 2147483648 refused).
fn parse_check_count(token: &Token, keyword: &str, who: Option<&str>) -> Result<u32, ConfigError> {
    let v = parse_u32(token, keyword)?;
    if v == 0 || v > i32::MAX as u32 {
        return Err(ConfigError::new(token.line, token.col, format!("{}'{keyword}' has to be > 0..", server_keywords::server_prefix(who))));
    }
    Ok(v)
}

/// The error of a server's address: a bad port in `HAProxy`'s words (`str2sa_range`).
fn server_addr_error(mut e: ConfigError, addr: &str, who: Option<&str>) -> ConfigError {
    if let Some((port, _)) = e.message.strip_prefix("invalid port '").and_then(|m| m.split_once("' (must")) {
        let digits = port.trim_start_matches(['+', '-']);
        e.message = match digits.chars().find(|c| !c.is_ascii_digit()) {
            Some(c) => format!("invalid character '{c}' in port number '{digits}' in '{addr}'"),
            None => format!("invalid port '{port}'"),
        };
    }
    e.prefixed(&server_keywords::server_prefix(who))
}

/// `weight <n>` of `server` (`(null)` on a `default-server` line): 0 to 256.
fn parse_weight(token: &Token, server: &str, who: Option<&str>) -> Result<u32, ConfigError> {
    let w = parse_u32(token, "weight")?;
    if w > 256 {
        let prefix = server_keywords::server_prefix(who);
        return Err(ConfigError::new(token.line, token.col, format!("{prefix}weight of server {server} is not within 0 and 256 ({w})..")));
    }
    Ok(w)
}

/// Dynamic server keywords accepted by Alcyon (`add server help`).
pub const DYNAMIC_SERVER_HELP_KEYWORDS: &[&str] = &[
    "addr",
    "agent-addr",
    "agent-check",
    "agent-inter",
    "agent-port",
    "agent-send",
    "alpn",
    "backup",
    "ca-file",
    "check",
    "check-alpn",
    "check-proto",
    "check-send-proxy",
    "check-sni",
    "check-ssl",
    "check-via-socks4",
    "cookie",
    "crl-file",
    "crt",
    "disabled",
    "downinter",
    "error-limit",
    "fall",
    "fastinter",
    "force-tlsv12",
    "force-tlsv13",
    "hash-key",
    "id",
    "inter",
    "maxconn",
    "maxqueue",
    "no-backup",
    "no-check-sni-auto",
    "no-send-proxy",
    "no-send-proxy-v2",
    "no-sni-auto",
    "no-ssl-reuse",
    "no-sslv3",
    "no-tfo",
    "no-tlsv10",
    "no-tlsv11",
    "no-tlsv12",
    "no-tlsv13",
    "observe",
    "on-error",
    "pool-low-conn",
    "pool-max-conn",
    "pool-purge-delay",
    "port",
    "proto",
    "proxy-v2-options",
    "rise",
    "send-proxy",
    "send-proxy-v2",
    "set-proxy-v2-tlv-fmt",
    "sni",
    "ssl",
    "ssl-max-ver",
    "ssl-min-ver",
    "tfo",
    "track",
    "verify",
    "verifyhost",
    "weight",
];

/// Every `add server` keyword HAProxy 3.5-dev11 marks `dynamic_ok` (100 keywords), used for
/// fuzzy `"did you mean ... maybe ?"` suggestions on unknown keywords.
const HAPROXY_DYNAMIC_KEYWORDS: &[&str] = &[
    "allow-0rtt", "alpn", "ca-file", "check-alpn", "check-sni", "check-ssl", "ciphers",
    "ciphersuites", "client-sigalgs", "crl-file", "curves", "crt", "force-sslv3",
    "force-tlsv10", "force-tlsv11", "force-tlsv12", "force-tlsv13", "ktls",
    "no-check-sni-auto", "no-pha", "no-renegotiate", "no-sni-auto", "no-ssl-reuse",
    "no-sslv3", "no-tlsv10", "no-tlsv11", "no-tlsv12", "no-tlsv13", "no-tls-tickets",
    "npn", "pha", "renegotiate", "send-proxy-v2-ssl", "send-proxy-v2-ssl-cn", "sigalgs",
    "sni", "ssl", "ssl-min-ver", "ssl-max-ver", "tls-tickets", "verify", "verifyhost",
    "backup", "cookie", "disabled", "error-limit", "guid", "ws", "hash-key", "id",
    "idle-ping", "init-state", "maxconn", "maxqueue", "minconn", "no-backup",
    "http-hardening", "no-send-proxy", "no-send-proxy-v2", "no-tfo", "observe",
    "on-error", "on-marked-down", "on-marked-up", "pool-conn-name", "pool-low-conn",
    "pool-max-conn", "pool-purge-delay", "proto", "proxy-v2-options", "send-proxy",
    "send-proxy-v2", "set-proxy-v2-tlv-fmt", "shard", "slowstart", "source",
    "strict-maxconn", "tfo", "track", "usesrc", "weight", "healthcheck", "addr",
    "agent-addr", "agent-check", "agent-inter", "agent-port", "agent-send", "check",
    "check-pool-conn-name", "check-proto", "check-reuse-pool", "check-send-proxy",
    "check-via-socks4", "rise", "fall", "inter", "fastinter", "downinter", "port",
];

/// The others `HAProxy` knows on a `server` line.
const STATIC_SERVER_KEYWORDS: &[&str] = &[
    "cc", "enabled", "init-addr", "log-bufsize", "log-proto", "max-reuse", "namespace", "no-agent-check", "no-check", "no-check-send-proxy", "non-stick",
    "redir", "resolve-net", "resolve-opts", "resolve-prefer", "resolvers", "socks4", "ssl-reuse", "stick", "tcp-md5sig", "tcp-ut",
];

/// `word` is a keyword name `HAProxy` knows on a `server` line.
pub(crate) fn is_server_keyword(word: &str) -> bool {
    HAPROXY_DYNAMIC_KEYWORDS.contains(&word) || STATIC_SERVER_KEYWORDS.contains(&word)
}

fn edit_distance(a: &str, b: &str) -> usize {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    let mut prev: Vec<usize> = (0..=b.len()).collect();
    let mut curr = vec![0usize; b.len() + 1];
    for (i, &ca) in a.iter().enumerate() {
        curr[0] = i + 1;
        for (j, &cb) in b.iter().enumerate() {
            let cost = usize::from(ca != cb);
            curr[j + 1] = (prev[j + 1] + 1).min(curr[j] + 1).min(prev[j] + cost);
        }
        std::mem::swap(&mut prev, &mut curr);
    }
    prev[b.len()]
}

fn suggest_dynamic_keyword(word: &str) -> Option<&'static str> {
    let mut best: Option<(usize, &'static str)> = None;
    for &cand in HAPROXY_DYNAMIC_KEYWORDS {
        let d = edit_distance(word, cand);
        if d <= 2 && best.is_none_or(|(bd, _)| d < bd) {
            best = Some((d, cand));
        }
    }
    best.map(|(_, w)| w)
}

/// The `default-server` lines of one backend, kept for `add server ... from` and
/// `show default-server` on the CLI.
#[derive(Debug, Default)]
pub struct DefaultServers {
    /// The unnamed one: `from be:`.
    pub unnamed: Option<DefaultServerConfig>,
    /// The ones with a name, in the order `show default-server` lists them: `from srv:<name>`.
    pub named: std::collections::BTreeMap<String, DefaultServerConfig>,
}

impl DefaultServers {
    /// What a section leaves for run time; `None` when it has no `default-server`, or only one
    /// that `from none` emptied.
    #[must_use]
    pub fn from_section(
        unnamed: Option<&DefaultServerConfig>,
        named: &std::collections::HashMap<String, DefaultServerConfig>,
    ) -> Option<Self> {
        let unnamed = unnamed.filter(|d| **d != DefaultServerConfig::default()).cloned();
        (unnamed.is_some() || !named.is_empty())
            .then(|| Self { unnamed, named: named.iter().map(|(k, v)| (k.clone(), v.clone())).collect() })
    }
}

/// The first setting of `d` that a server added at run time cannot have in Alcyon. `add server`
/// refuses these keywords, so a `default-server` that brings one is refused the same way.
/// (`resolvers` and `init-addr` are not among them: an added server is never resolved, in
/// `HAProxy` either.)
fn setting_not_dynamic(d: &DefaultServerConfig) -> Option<&'static str> {
    [
        (d.minconn.is_some_and(|m| m > 0), "minconn"),
        (d.max_reuse.is_some_and(|m| m >= 0), "max-reuse"),
        (d.slowstart.is_some_and(|v| v > 0), "slowstart"),
        (d.non_stick, "non-stick"),
        (d.cc.is_some(), "cc"),
        (d.log_bufsize > 0, "log-bufsize"),
        (d.redir.is_some(), "redir"),
        (d.pool_conn_name.is_some(), "pool-conn-name"),
        (d.http_hardening.is_some(), "http-hardening"),
        (d.on_marked_down_shutdown, "on-marked-down"),
        (d.on_marked_up_shutdown_backup, "on-marked-up"),
        (d.init_state != crate::ast::server::InitState::None, "init-state"),
        (d.healthcheck.is_some(), "healthcheck"),
    ]
    .into_iter()
    .find_map(|(set, name)| set.then_some(name))
}

/// Parses `add server <be>/<srv> <addr>[:<port>] [from <origin>] [params...]`. Without `from`
/// the server starts from the documented defaults, not from the backend's `default-server`
/// (`_srv_parse_from`, src/server.c).
///
/// `args` starts at `<srv>` (`args[0] = srv`, `args[1] = addr`, `args[2..] = keywords`).
/// `origin` finds the settings a `from` value names: `None` for the documented defaults.
///
/// # Errors
/// Returns HAProxy-compatible CLI refusal messages on invalid arguments, refused options,
/// or unknown keywords.
#[allow(clippy::too_many_lines)]
pub fn parse_dynamic_server(
    args: &[&str],
    origin: &dyn Fn(&str) -> Result<Option<DefaultServerConfig>, String>,
) -> Result<(Server, ServerExtras), String> {
    if args.len() < 2 || args[0].is_empty() || args[1].is_empty() {
        return Err("'server' expects <name> and <addr>[:<port>] as arguments.".to_string());
    }
    let srv_name = args[0];
    if srv_name.contains('/') {
        return Err(format!("character '/' is not permitted in server name '{srv_name}'."));
    }
    let tok = |text: &str| Token { text: text.to_string(), line: 1, col: 1 };
    let addr_tok = tok(args[1]);
    // `add server` enforces the address family chosen by the `tcp4@`/`tcp6@`/`ipv4@`/`ipv6@`
    // prefix (see `enforce_dynamic_family` in `address.rs`): a name, or a literal of the other
    // family, is kept as the server's FQDN with the family's zero address, and a name with no
    // family prefix leaves the server with no address. The udp transport is rejected by the CLI
    // handler, which knows the backend's mode.
    let (addr, is_quic, fqdn, port_ofst, family, _is_udp, unix) = parse_server_addr(&addr_tok, Some(0), true).map_err(|e| e.message)?;
    // A UNIX socket path reaches the connect side only through the configuration load (the
    // set's `server_unix`); refuse it here rather than register a server that would connect
    // to its placeholder address.
    if unix.is_some() {
        return Err("UNIX socket address is not supported on a dynamic server in Alcyon.".to_string());
    }
    if is_quic {
        return Err("QUIC not supported for backend servers".to_string());
    }
    if let Some(name) = &fqdn {
        if !address::dn_label_ok(name) {
            return Err(format!("Can't create DNS resolution for server '{srv_name}'"));
        }
    }

    let tokens: Vec<Token> = std::iter::once(tok("server"))
        .chain(args.iter().map(|s| tok(s)))
        .collect();
    let kw_tok = tok("server");

    let mut i = 3;
    let base = if tokens.get(3).is_some_and(|t| t.text == "from") {
        let value = args.get(3).filter(|v| !v.is_empty()).ok_or("from: missing value.")?;
        let base = origin(value)?;
        if args.get(4) == Some(&"from") {
            return Err("'from' keyword can only be specified once.".to_string());
        }
        i = 5;
        base.unwrap_or_default()
    } else {
        DefaultServerConfig::default()
    };
    if let Some(kw) = setting_not_dynamic(&base) {
        return Err(format!("from: '{kw}' is not supported for dynamic server"));
    }

    let mut ssl = base.ssl;
    let mut ppv2_tlvs = base.ppv2_tlvs;
    let mut maxconn = base.maxconn;
    let mut maxqueue = base.maxqueue;
    let mut pool_max_conn = base.pool_max_conn.unwrap_or(-1);
    let mut pool_low_conn = base.pool_low_conn.unwrap_or(0);
    let mut pool_purge_delay = base.pool_purge_delay.unwrap_or(5000);
    let mut fastinter = base.fastinter;
    let mut downinter = base.downinter;
    let mut check_addr = base.check_addr;
    let mut observe = base.observe;
    let mut error_limit = base.error_limit.unwrap_or(10);
    let mut on_error = base.on_error;
    let mut check_send_proxy = base.check_send_proxy;
    let mut check_via_socks4 = base.check_via_socks4;
    let mut source = base.source;
    let mut check = base.check;
    let mut inter = base.inter;
    let mut fall = base.fall;
    let mut rise = base.rise;
    let mut check_port = base.check_port;
    let mut check_proto = base.check_proto;
    let mut track = base.track;
    let mut agent = base.agent;
    let mut proto_h2 = base.proto_h2;
    let mut ws = base.ws;
    let mut weight = base.weight;
    let mut backup = base.backup;
    let mut tfo = base.tfo;
    let mut send_proxy = base.send_proxy;
    let mut send_proxy_v2 = base.send_proxy_v2;
    let mut cookie = base.cookie;
    let mut proxy_v2_options = base.proxy_v2_options;
    let mut disabled = base.disabled;
    let mut puid = 0u32;
    let mut hash_key = base.hash_key.unwrap_or(crate::ast::HashKey::Id);

    while i < tokens.len() {
        let word = tokens[i].text.as_str();
        if word == "from" {
            return Err("'from' is a positional keyword. It must be specified before any other server setting.".to_string());
        }
        // HAProxy dynamic_ok keywords that Alcyon refuses (either unimplemented or cannot safely drop).
        if matches!(
            word,
            "check-pool-conn-name"
                | "check-reuse-pool"
                | "healthcheck"
                | "allow-0rtt"
                | "client-sigalgs"
                | "force-sslv3"
                | "force-tlsv10"
                | "force-tlsv11"
                | "ktls"
                | "no-pha"
                | "no-renegotiate"
                | "no-tls-tickets"
                | "npn"
                | "pha"
                | "renegotiate"
                | "send-proxy-v2-ssl"
                | "send-proxy-v2-ssl-cn"
                | "sigalgs"
                | "tls-tickets"
                | "guid"
                | "idle-ping"
                | "init-state"
                | "minconn"
                | "http-hardening"
                | "on-marked-down"
                | "on-marked-up"
                | "pool-conn-name"
                | "shard"
                | "slowstart"
                | "strict-maxconn"
                | "usesrc"
        ) {
            return Err(format!("'{word}' is not supported for dynamic server"));
        }
        // Non-dynamic HAProxy server keywords (not in `add server help`).
        if matches!(
            word,
            "socks4"
                | "resolvers"
                | "enabled"
                | "tcp-md5sig"
                | "init-addr"
                | "resolve-prefer"
                | "resolve-net"
                | "resolve-opts"
                | "namespace"
                | "non-stick"
                | "redir"
                | "cc"
                | "tcp-ut"
                | "log-bufsize"
                | "log-proto"
                | "max-reuse"
                | "stick"
                | "no-check"
                | "no-ssl"
                | "no-check-ssl"
                | "no-check-reuse-pool"
                | "no-check-send-proxy"
                | "no-send-proxy-v2-ssl"
                | "no-send-proxy-v2-ssl-cn"
                | "sni-auto"
                | "check-sni-auto"
                | "no-agent-check"
                | "ssl-reuse"
        ) {
            return Err(format!("'{word}' option is not accepted for dynamic server"));
        }

        if let Some(last) = parse_server_ssl_keyword(&mut ssl, &tokens, i, None).map_err(|e| e.message)? {
            // The command has no place for a warning: a list with something Alcyon does not have
            // is refused.
            if let Some(w) = super::warn::take().into_iter().find(|w| !w.alert) {
                return Err(w.text);
            }
            i = last + 1;
            continue;
        }
        if let Some(last) = parse_agent_keyword(&mut agent, &tokens, i, None).map_err(|e| e.message)? {
            i = last + 1;
            continue;
        }

        match word {
            "check" => check = true,
            "inter" => {
                inter = Some(parse_server_delay(server_kw_arg(&tokens, i, None, "expects a delay as argument..") .map_err(|e| e.message)?, "inter", None).map_err(|e| e.message)?);
                i += 1;
            }
            "fastinter" => {
                fastinter = Some(parse_server_delay(server_kw_arg(&tokens, i, None, "expects a delay as argument..").map_err(|e| e.message)?, "fastinter", None).map_err(|e| e.message)?);
                i += 1;
            }
            "downinter" => {
                downinter = Some(parse_server_delay(server_kw_arg(&tokens, i, None, "expects a delay as argument..").map_err(|e| e.message)?, "downinter", None).map_err(|e| e.message)?);
                i += 1;
            }
            "fall" => {
                fall = Some(parse_check_count(server_kw_arg(&tokens, i, None, "expects an integer argument.").map_err(|e| e.message)?, "fall", None).map_err(|e| e.message)?);
                i += 1;
            }
            "rise" => {
                rise = Some(parse_check_count(server_kw_arg(&tokens, i, None, "expects an integer argument.").map_err(|e| e.message)?, "rise", None).map_err(|e| e.message)?);
                i += 1;
            }
            "port" => {
                check_port = Some(parse_u16(server_kw_arg(&tokens, i, None, "expects a port number as argument.").map_err(|e| e.message)?, "port").map_err(|e| e.message)?);
                i += 1;
            }
            "addr" => {
                let (ip, port) = parse_check_addr(server_kw_arg(&tokens, i, None, "expects <ipv4|ipv6> as argument..").map_err(|e| e.message)?, None).map_err(|e| e.message)?;
                check_addr = Some(std::net::SocketAddr::new(ip, port));
                i += 1;
            }
            "observe" => {
                observe = parse_observe(server_kw_arg(&tokens, i, None, "expects <mode> as argument..").map_err(|e| e.message)?, None).map_err(|e| e.message)?;
                i += 1;
            }
            "error-limit" => {
                error_limit = parse_error_limit(server_kw_arg(&tokens, i, None, "expects an integer argument.").map_err(|e| e.message)?, None).map_err(|e| e.message)?;
                i += 1;
            }
            "on-error" => {
                on_error = parse_on_error(server_kw_arg(&tokens, i, None, "expects one of 'fastinter', 'fail-check', 'sudden-death' or 'mark-down' as argument.").map_err(|e| e.message)?, None).map_err(|e| e.message)?;
                i += 1;
            }
            "check-proto" => {
                check_proto = Some(parse_server_proto(&tokens, i, None).map_err(|e| e.message)?);
                i += 1;
            }
            "check-send-proxy" => check_send_proxy = true,
            "check-via-socks4" => check_via_socks4 = true,
            "track" => {
                let arg = server_kw_arg(&tokens, i, None, "expects [<proxy>/]<server> as argument..").map_err(|e| e.message)?;
                track = Some(arg.text.as_str().into());
                i += 1;
            }
            "send-proxy" => send_proxy = true,
            "no-send-proxy" => send_proxy = false,
            "send-proxy-v2" => send_proxy_v2 = true,
            "no-send-proxy-v2" => send_proxy_v2 = false,
            t if t.starts_with("set-proxy-v2-tlv-fmt") => {
                let (id, fmt, consumed) = parse_ppv2_tlv_fmt(&tokens, i, None).map_err(|e| e.message)?;
                ppv2_tlvs.push(ProxyV2Tlv { id, fmt });
                if consumed {
                    i += 1;
                }
            }
            "source" => {
                source = Some(parse_source_arg(&tokens[i..], None, true).map_err(|e| e.message)?);
                i += 1;
            }
            "weight" => {
                let arg = server_kw_arg(&tokens, i, None, "expects an integer argument.").map_err(|e| e.message)?;
                let w = server_keywords::atol(&arg.text);
                if !(0..=256).contains(&w) {
                    return Err(format!("weight of server {srv_name} is not within 0 and 256 ({w}).."));
                }
                weight = Some(u32::try_from(w).unwrap_or(256));
                i += 1;
            }
            "maxconn" => {
                if let Some(arg) = tokens.get(i + 1).filter(|t| !t.text.is_empty()) {
                    let mc = server_keywords::atol(&arg.text);
                    maxconn = Some(if mc <= 0 { 0 } else { u32::try_from(mc).unwrap_or(u32::MAX) });
                    i += 1;
                } else {
                    maxconn = Some(0);
                }
            }
            "maxqueue" => {
                let arg = server_kw_arg(&tokens, i, None, "expects an integer argument.").map_err(|e| e.message)?;
                let mq = server_keywords::atol(&arg.text);
                maxqueue = Some(if mq <= 0 { 0 } else { u32::try_from(mq).unwrap_or(u32::MAX) });
                i += 1;
            }
            "pool-max-conn" => {
                pool_max_conn = parse_pool_max_conn(&tokens, i, None).map_err(|e| e.message)?;
                i += 1;
            }
            "pool-low-conn" => {
                pool_low_conn = parse_pool_low_conn(&tokens, i, None).map_err(|e| e.message)?;
                i += 1;
            }
            "pool-purge-delay" => {
                pool_purge_delay = parse_pool_purge_delay(&tokens, i, None).map_err(|e| e.message)?;
                i += 1;
            }
            "proto" => {
                proto_h2 = parse_server_proto(&tokens, i, None).map_err(|e| e.message)? == "h2";
                i += 1;
            }
            "ws" => {
                ws = parse_server_ws(&tokens, i, None).map_err(|e| e.message)?;
                i += 1;
            }
            "cookie" => {
                cookie = Some(server_kw_arg(&tokens, i, None, "expects <value> as argument..").map_err(|e| e.message)?.text.clone());
                i += 1;
            }
            "proxy-v2-options" => {
                i += 1;
                proxy_v2_options |= parse_proxy_v2_options(tokens.get(i), &kw_tok).map_err(|e| e.message)?;
            }
            "id" => {
                let arg = server_kw_arg(&tokens, i, None, "expects an integer argument").map_err(|e| e.message)?;
                let digits: String = arg.text.chars().take_while(char::is_ascii_digit).collect();
                let value = digits.parse::<u64>().unwrap_or(0);
                let Some(id) = u32::try_from(value).ok().filter(|&v| v >= 1) else {
                    return Err("'id' : custom id has to be between 1 and 4294967295..".to_string());
                };
                puid = id;
                i += 1;
            }
            "hash-key" => {
                hash_key = parse_hash_key(&tokens, i, None).map_err(|e| e.message)?;
                i += 1;
            }
            "tfo" => tfo = true,
            "no-tfo" => tfo = false,
            "backup" => backup = true,
            "no-backup" => backup = false,
            "disabled" => disabled = true,
            other => {
                return Err(match suggest_dynamic_keyword(other) {
                    Some(best) => format!("unknown keyword '{other}'; did you mean '{best}' maybe ?"),
                    None => format!("unknown keyword '{other}'."),
                });
            }
        }
        i += 1;
    }

    if check && track.is_some() {
        return Err("unable to enable checks and tracking at the same time!".to_string());
    }
    if agent.enabled && agent.port.or(check_port).is_none() {
        return Err(format!("server {srv_name} does not have agent port. Agent check has been disabled."));
    }

    let mut extras = ServerExtras::default();
    if validate_server_ssl(&ssl, check_port, &kw_tok, None).map_err(|e| e.message)? {
        extras.no_ca.push(crate::ast::NoCa {
            line: 1,
            col: 1,
            server: srv_name.to_string(),
            explicit: ssl.verify == Some(SslVerify::Required),
        });
    }
    if agent != AgentCheckConfig::default() {
        extras.agent_checks.push((0, agent));
    }
    if check_via_socks4 {
        extras.check_via_socks4.push(0);
    }
    if let Some(addr) = base.socks4 {
        extras.socks4.push((0, addr));
    }
    if let Some(s) = source {
        extras.source.push((0, s));
    }
    if let Some(mq) = maxqueue {
        if mq > 0 {
            extras.maxqueue.push((0, mq));
        }
    }
    if puid != 0 {
        extras.puid.push((0, puid));
    }
    if !ppv2_tlvs.is_empty() {
        extras.ppv2_tlvs.push((0, ppv2_tlvs));
    }
    if let Some(name) = fqdn {
        // On the dynamic path a name is never resolved (there are no `resolvers`): with a family
        // prefix the server keeps the family's zero address and is usable, so it is not
        // unresolved; without a family it has no address at all and stays in maintenance, as
        // `srv_get_addr` in HAProxy keeps it there (`SRV_ADMF_RMAINT`).
        extras.names.push(crate::ast::ServerName {
            index: 0,
            line: 1,
            fqdn: name.into_boxed_str(),
            init_addr: crate::ast::InitAddr::default(),
            unresolved: family.is_none(),
            resolvers: None,
            resolve: crate::ast::ResolveOpts::default(),
            last_addr: None,
            fqdn_changed: false,
            template: None,
            family: None,
        });
    }

    let pool = crate::ast::server::ServerPool {
        max_conn: pool_max_conn,
        low_conn: pool_low_conn,
        purge_delay: pool_purge_delay,
        fastinter_ms: fastinter.map_or(0, |d| u32::try_from(d.as_millis()).unwrap_or(u32::MAX)),
        downinter_ms: downinter.map_or(0, |d| u32::try_from(d.as_millis()).unwrap_or(u32::MAX)),
        check_addr,
        observe,
        error_limit,
        on_error,
        ws,
        ..crate::ast::server::ServerPool::default()
    };
    let server = Server {
        check_port,
        check_proto,
        proto_h2,
        ssl: (ssl != ServerSsl::default()).then(|| Box::new(ssl)),
        proxy_v2_options,
        id: srv_name.to_string(),
        addr,
        check,
        inter,
        fall,
        rise,
        send_proxy,
        send_proxy_v2,
        weight,
        maxconn,
        pool: (pool != crate::ast::server::ServerPool::default()).then(|| Box::new(pool)),
        backup,
        tfo,
        cookie: cookie.map(String::into_boxed_str),
        disabled,
        track,
        check_send_proxy,
        // Not in the dynamic keyword table: an added server never has them.
        on_marked_down_shutdown: false,
        on_marked_up_shutdown_backup: false,
        init_state: crate::ast::server::InitState::None,
    };
    if port_ofst != 0 {
        extras.port_ofst.push((0, port_ofst));
    }
    if hash_key != crate::ast::HashKey::Id {
        extras.hash_key.push((0, hash_key));
    }
    Ok((server, extras))
}

#[cfg(test)]
mod dynamic_server_tests {
    use super::parse_dynamic_server;

    #[test]
    fn parse_dynamic_server_accepts_and_refuses_expected_keywords() {
        use crate::ast::DefaultServerConfig;
        let parse_dynamic_server = |args: &[&str]| super::parse_dynamic_server(args, &|_| Ok(None));
        let (srv, extras) = parse_dynamic_server(
            &["s1", "127.0.0.1:8080", "weight", "10", "id", "42", "backup", "maxconn", "64"],
        )
        .expect("valid dynamic server");
        assert_eq!(srv.id, "s1");
        assert_eq!(srv.weight, Some(10));
        assert_eq!(srv.maxconn, Some(64));
        assert!(srv.backup);
        assert_eq!(extras.puid, vec![(0, 42)]);

        let (ssl_srv, _) =
            parse_dynamic_server(&["s2", "127.0.0.1:8443", "ssl", "verify", "none"])
                .expect("ssl verify none");
        assert!(ssl_srv.ssl.is_some());

        for bad in [
            vec!["s3", "127.0.0.1:8080", "healthcheck", "hc1"],
            vec!["s3", "127.0.0.1:8080", "check-reuse-pool"],
            vec!["s3", "127.0.0.1:8080", "check-pool-conn-name", "p1"],
        ] {
            let err = parse_dynamic_server(&bad).unwrap_err();
            assert!(err.contains("is not supported for dynamic server"), "expected refusal, got: {err}");
        }

        let err_chk_trk = parse_dynamic_server(&["s3", "127.0.0.1:8080", "check", "track", "be/s1"]).unwrap_err();
        assert_eq!(err_chk_trk, "unable to enable checks and tracking at the same time!");

        let err_ag_noport = parse_dynamic_server(&["s3", "127.0.0.1:8080", "agent-check"]).unwrap_err();
        assert!(err_ag_noport.contains("does not have agent port"), "got: {err_ag_noport}");

        let (chk_srv, chk_ex) = parse_dynamic_server(
            &[
                "s_chk",
                "127.0.0.1:8080",
                "check",
                "inter", "200ms",
                "fastinter", "100ms",
                "downinter", "300ms",
                "rise", "2",
                "fall", "3",
                "port", "9090",
                "addr", "127.0.0.2",
                "observe", "layer7",
                "error-limit", "5",
                "on-error", "mark-down",
                "check-ssl",
                "verify", "none",
                "check-sni", "chk.local",
                "no-check-sni-auto",
                "check-alpn", "http/1.1",
                "check-proto", "h1",
                "check-send-proxy",
                "check-via-socks4",
                "agent-check",
                "agent-inter", "500ms",
                "agent-port", "9091",
                "agent-addr", "127.0.0.3",
                "agent-send", "ping",
            ],
        )
        .expect("s5d check + agent keywords");
        assert!(chk_srv.check);
        assert_eq!(chk_srv.inter, Some(std::time::Duration::from_millis(200)));
        assert_eq!(chk_srv.fastinter_ms(), 100);
        assert_eq!(chk_srv.downinter_ms(), 300);
        assert_eq!(chk_srv.rise, Some(2));
        assert_eq!(chk_srv.fall, Some(3));
        assert_eq!(chk_srv.check_port, Some(9090));
        assert_eq!(chk_srv.check_addr().map(|a| a.ip()), Some("127.0.0.2".parse().unwrap()));
        assert_eq!(chk_srv.observe(), crate::ObserveMode::Layer7);
        assert_eq!(chk_srv.error_limit(), 5);
        assert_eq!(chk_srv.on_error(), crate::OnErrorMode::MarkDown);
        assert_eq!(chk_srv.check_proto, Some("h1"));
        assert!(chk_srv.check_send_proxy);
        assert_eq!(chk_ex.check_via_socks4, vec![0]);
        assert_eq!(chk_ex.agent_checks.len(), 1);
        assert!(chk_ex.agent_checks[0].1.enabled);
        assert_eq!(chk_ex.agent_checks[0].1.port, Some(9091));
        assert_eq!(chk_ex.agent_checks[0].1.send.as_deref(), Some("ping"));
        let ssl_cfg = chk_srv.ssl.as_deref().expect("ssl");
        assert_eq!(ssl_cfg.check_ssl, Some(true));
        assert_eq!(ssl_cfg.check_sni.as_deref(), Some("chk.local"));
        assert!(ssl_cfg.no_check_sni_auto);
        assert_eq!(ssl_cfg.check_alpn, vec!["http/1.1".to_string()]);

        let (trk_srv, _) = parse_dynamic_server(&["s_trk", "127.0.0.1:8080", "track", "be/s1"]).expect("track");
        assert_eq!(trk_srv.track.as_deref(), Some("be/s1"));

        // What `from` names comes first, the line's own keywords after it.
        let tmpl = |value: &str| {
            assert_eq!(value, "srv:tmpl");
            let socks4 = Some("127.0.0.1:1080".parse().unwrap());
            Ok(Some(DefaultServerConfig { weight: Some(9), maxconn: Some(4), socks4, ..DefaultServerConfig::default() }))
        };
        let (from, from_ex) =
            super::parse_dynamic_server(&["s3", "127.0.0.1:8080", "from", "srv:tmpl", "weight", "8"], &tmpl).expect("from");
        assert_eq!((from.weight, from.maxconn, from_ex.socks4.len()), (Some(8), Some(4), 1));
        // A setting an added server cannot have is refused by its name.
        let d = DefaultServerConfig::default;
        for (cfg, kw) in [
            (DefaultServerConfig { minconn: Some(1), ..d() }, "minconn"),
            (DefaultServerConfig { max_reuse: Some(0), ..d() }, "max-reuse"),
            (DefaultServerConfig { slowstart: Some(1), ..d() }, "slowstart"),
            (DefaultServerConfig { non_stick: true, ..d() }, "non-stick"),
            (DefaultServerConfig { cc: Some("cubic".into()), ..d() }, "cc"),
            (DefaultServerConfig { redir: Some("/x".into()), ..d() }, "redir"),
            (DefaultServerConfig { pool_conn_name: Some("src".into()), ..d() }, "pool-conn-name"),
            (DefaultServerConfig { http_hardening: Some(1), ..d() }, "http-hardening"),
            (DefaultServerConfig { on_marked_down_shutdown: true, ..d() }, "on-marked-down"),
            (DefaultServerConfig { on_marked_up_shutdown_backup: true, ..d() }, "on-marked-up"),
            (DefaultServerConfig { healthcheck: Some("h".into()), ..d() }, "healthcheck"),
        ] {
            let e = super::parse_dynamic_server(&["s3", "127.0.0.1:8080", "from", "be:"], &|_| Ok(Some(cfg.clone()))).unwrap_err();
            assert_eq!(e, format!("from: '{kw}' is not supported for dynamic server"));
        }

        let err_nodyn = parse_dynamic_server(&["s3", "127.0.0.1:8080", "init-addr", "none"]).unwrap_err();
        assert!(err_nodyn.contains("option is not accepted for dynamic server"), "unexpected error: {err_nodyn}");

        let err_unk = parse_dynamic_server(&["s3", "127.0.0.1:8080", "weigth", "5"]).unwrap_err();
        assert!(err_unk.contains("did you mean 'weight' maybe ?"), "unexpected error: {err_unk}");

        let err_w = parse_dynamic_server(&["s3", "127.0.0.1:8080", "weight", "257"]).unwrap_err();
        assert!(err_w.contains("is not within 0 and 256"), "unexpected error: {err_w}");

        let err_quic = parse_dynamic_server(&["s3", "quic4@127.0.0.1:443"]).unwrap_err();
        assert!(err_quic.contains("QUIC"), "unexpected error: {err_quic}");

        let err_fqdn = parse_dynamic_server(&["s3", "bad..host:8080"]).unwrap_err();
        assert!(err_fqdn.contains("DNS resolution"), "unexpected error: {err_fqdn}");

        let err_id0 = parse_dynamic_server(&["s3", "127.0.0.1:8080", "id", "0"]).unwrap_err();
        assert!(err_id0.contains("custom id"), "unexpected error: {err_id0}");

        let err_nomatch = parse_dynamic_server(&["s3", "127.0.0.1:8080", "zzzzzzzzzz"]).unwrap_err();
        assert_eq!(err_nomatch, "unknown keyword 'zzzzzzzzzz'.");

        let (full, full_ex) = parse_dynamic_server(
            &[
                "s_full",
                "example.com:8080",
                "send-proxy",
                "no-send-proxy",
                "send-proxy-v2",
                "no-send-proxy-v2",
                "set-proxy-v2-tlv-fmt(0x20)",
                "%[src]",
                "maxqueue",
                "16",
                "pool-max-conn",
                "32",
                "pool-low-conn",
                "4",
                "pool-purge-delay",
                "10s",
                "proto",
                "h2",
                "cookie",
                "c1",
                "proxy-v2-options",
                "unique-id",
                "tfo",
                "no-tfo",
                "backup",
                "no-backup",
                "disabled",
                "maxconn",
            ],
        )
        .expect("full dynamic server");
        assert!(full.proto_h2 && full.proxy_v2_options & crate::ast::server::PPV2_UNIQUE_ID != 0 && full.disabled);
        assert!(!full.send_proxy && !full.send_proxy_v2 && !full.tfo && !full.backup);
        assert_eq!(full.maxconn, Some(0));
        assert_eq!(full.cookie.as_deref(), Some("c1"));
        assert_eq!(full_ex.maxqueue, vec![(0, 16)]);
        assert_eq!(full_ex.ppv2_tlvs.len(), 1);
        assert_eq!(full_ex.names[0].fqdn.as_ref(), "example.com");
    }
}
