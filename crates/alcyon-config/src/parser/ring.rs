// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! The `ring` and `log-forward` sections (`cfg_parse_ring` in `src/sink.c`,
//! `cfg_parse_log_forward` in `src/log.c`).
//!
//! Every keyword read here reaches the runtime in `alcyon-rt`'s `ring.rs` (the buffers, their
//! forwarders and `show events`) and `logfwd.rs` (the listeners and the relaying); one
//! `HAProxy` has and Alcyon does not is refused rather than read and dropped.

use super::*;
use crate::ast::{LogForwardBind, LogForwardHost, RingFormat, RingServer, RingServerAddr, TlsRange};
use crate::parser::tls_versions::version_keyword;

/// The sinks `HAProxy` always has: a ring cannot take their names.
const BUILTIN_SINKS: &[&str] = &["stdout", "stderr", "buf0", "dpapi"];

/// `invalid_char`: a name is letters, digits and `_ - . :`.
fn invalid_char(name: &str) -> Option<char> {
    name.chars().find(|c| !(c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | ':')))
}

fn err(tok: &Token, msg: impl Into<String>) -> ConfigError {
    ConfigError::new(tok.line, tok.col, msg)
}

pub(crate) fn parse_ring_header(tokens: &[Token], kw: &Token, rings: &[RingSection]) -> Result<RingSection, ConfigError> {
    let Some(name) = tokens.get(1).filter(|t| !t.text.is_empty()) else {
        return Err(err(kw, "missing ring name."));
    };
    if let Some(c) = invalid_char(&name.text) {
        return Err(err(name, format!("invalid ring name '{}' (character '{c}' is not permitted).", name.text)));
    }
    if rings.iter().any(|r| r.name == name.text) || BUILTIN_SINKS.contains(&name.text.as_str()) {
        return Err(err(name, format!("sink named '{}' already exists.", name.text)));
    }
    Ok(RingSection {
        name: name.text.clone(),
        description: None,
        format: RingFormat::Raw,
        maxlen: None,
        size: 16384,
        backing_file: None,
        timeout_connect: Duration::from_millis(5000),
        timeout_server: Duration::from_millis(5000),
        servers: Vec::new(),
    })
}

pub(crate) fn parse_ring_directive(ring: &mut RingSection, tokens: &[Token], kw: &Token) -> Result<(), ConfigError> {
    let arg = tokens.get(1).filter(|t| !t.text.is_empty());
    match kw.text.as_str() {
        "description" => {
            let Some(a) = arg else {
                return Err(err(kw, "missing ring description text."));
            };
            ring.description = Some(a.text.clone());
        }
        "format" => {
            let Some(a) = arg else {
                return Err(err(kw, "unable to set format ''."));
            };
            ring.format = RingFormat::from_name(&a.text).ok_or_else(|| err(a, format!("unknown format '{}'.", a.text)))?;
        }
        "maxlen" => {
            let n = arg.and_then(|a| a.text.parse::<usize>().ok()).filter(|n| *n > 0);
            let Some(n) = n else {
                return Err(err(kw, format!("invalid size '{}' for new sink buffer.", arg.map_or("", |a| a.text.as_str()))));
            };
            ring.maxlen = Some(n);
        }
        "size" => {
            if ring.backing_file.is_some() {
                return Err(err(kw, "cannot resize an already mapped file, please specify 'size' before 'backing-file'."));
            }
            let n = arg.and_then(|a| parse_size(a).ok()).filter(|n| *n > 0);
            let Some(n) = n else {
                return Err(err(kw, format!("invalid size '{}' for new sink buffer.", arg.map_or("", |a| a.text.as_str()))));
            };
            ring.size = n;
        }
        "timeout" => {
            let which = arg.map(|a| a.text.as_str());
            if matches!(which, Some("connect" | "server")) {
                let Some(t) = tokens.get(2).filter(|t| !t.text.is_empty()) else {
                    return Err(err(kw, format!("'timeout {}' expects <time> as argument.", which.unwrap_or(""))));
                };
                let w = which.unwrap_or_default();
                let d = parse_timer(t, "timeout", |a| {
                    format!("timer overflow in argument <{a}> to <timeout {w}>, maximum value is 2147483647 ms (~24.8 days).")
                })?;
                if which == Some("connect") {
                    ring.timeout_connect = d;
                } else {
                    ring.timeout_server = d;
                }
            }
            // Any other `timeout` is read and ignored by `HAProxy` itself.
        }
        "server" => ring.servers.push(parse_ring_server(tokens, kw)?),
        "backing-file" => {
            if ring.backing_file.is_some() {
                return Err(err(kw, format!("'backing-file' already specified for ring '{}' (was '{}').", ring.name, ring.backing_file.as_deref().unwrap_or(""))));
            }
            // An absent argument is the empty path, which the open refuses with
            // "No such file or directory", exactly as `HAProxy` does.
            ring.backing_file = Some(arg.map(|a| a.text.clone()).unwrap_or_default());
        }
        other => return Err(err(kw, format!("unknown statement '{other}'."))),
    }
    Ok(())
}

/// `server <name> <addr> [ssl] [verify none] [log-proto octet-count|legacy]`.
fn parse_ring_server(tokens: &[Token], kw: &Token) -> Result<RingServer, ConfigError> {
    let (Some(name), Some(addr)) = (
        tokens.get(1).filter(|t| !t.text.is_empty()),
        tokens.get(2).filter(|t| !t.text.is_empty()),
    ) else {
        return Err(err(kw, "'server' expects <name> and <addr>[:<port>] as arguments."));
    };
    let target = if let Some(path) = addr.text.strip_prefix("unix@") {
        RingServerAddr::Unix(path.to_string())
    } else if addr.text.starts_with('/') {
        RingServerAddr::Unix(addr.text.clone())
    } else {
        let text = ["tcp@", "tcp4@", "tcp6@", "ipv4@", "ipv6@", "ip@"]
            .iter()
            .find_map(|p| addr.text.strip_prefix(p))
            .unwrap_or(&addr.text);
        let (sa, quic) = parse_socket_addr(&Token { text: text.to_string(), ..addr.clone() }, None)?;
        if quic {
            return Err(err(addr, "QUIC is not supported for a ring server"));
        }
        RingServerAddr::Tcp(sa)
    };
    let mut server = RingServer { name: name.text.clone(), line: kw.line, addr: target, ssl: false, verify_required: false, verify_explicit: false, ca_file: None, octet_count: false, sni: None, ssl_min_ver: None, ssl_max_ver: None };
    let mut i = 3;
    while i < tokens.len() {
        // The TLS version keywords (`ssl-min-ver`, `ssl-max-ver`, `force-tlsv12`, ...):
        // the same parser the backend server lines use.
        let mut range = TlsRange { min: server.ssl_min_ver, max: server.ssl_max_ver };
        if let Some(last) = version_keyword(&mut range, tokens, i, "'server'")? {
            server.ssl_min_ver = range.min;
            server.ssl_max_ver = range.max;
            i = last + 1;
            continue;
        }
        match tokens[i].text.as_str() {
            "ssl" => server.ssl = true,
            "sni" => {
                let Some(a) = tokens.get(i + 1).filter(|t| !t.text.is_empty()) else {
                    return Err(err(&tokens[i], "'sni' expects an expression as argument."));
                };
                server.sni = Some(a.text.clone());
                i += 1;
            }
            "verify" => {
                let v = tokens.get(i + 1).map(|t| t.text.as_str());
                match v {
                    Some("none") => (server.verify_required, server.verify_explicit) = (false, true),
                    Some("required") => (server.verify_required, server.verify_explicit) = (true, true),
                    other => {
                        return Err(err(&tokens[i], format!("'verify' : unknown verify method '{}', only 'none' and 'required' are supported.", other.unwrap_or(""))));
                    }
                }
                i += 1;
            }
            "ca-file" => {
                let Some(path) = tokens.get(i + 1).filter(|t| !t.text.is_empty()) else {
                    return Err(err(&tokens[i], "'ca-file' expects a path as argument."));
                };
                server.ca_file = Some(path.text.clone());
                i += 1;
            }
            "log-proto" => {
                match tokens.get(i + 1).map(|t| t.text.as_str()) {
                    Some("octet-count") => server.octet_count = true,
                    Some("legacy") => server.octet_count = false,
                    _ => return Err(err(&tokens[i], "'log-proto' expects 'legacy' or 'octet-count'")),
                }
                i += 1;
            }
            other => {
                return Err(err(&tokens[i], format!("'server' parameter '{other}' is not implemented in a ring section")));
            }
        }
        i += 1;
    }
    Ok(server)
}

pub(crate) fn parse_log_forward_header(
    tokens: &[Token],
    kw: &Token,
) -> Result<LogForwardSection, ConfigError> {
    let Some(name) = tokens.get(1).filter(|t| !t.text.is_empty()) else {
        return Err(err(kw, "missing name for log-forward section."));
    };
    if let Some(c) = invalid_char(&name.text) {
        return Err(err(name, format!("character '{c}' is not permitted in 'log-forward' name '{}'.", name.text)));
    }
    Ok(LogForwardSection {
        name: name.text.clone(),
        binds: Vec::new(),
        dgram_binds: Vec::new(),
        logs: Vec::new(),
        maxconn: 10,
        timeout_client: None,
        log_global: false,
        assume_ntf: false,
        dont_parse: false,
        backlog: None,
        host: LogForwardHost::Fill,
    })
}

pub(crate) fn parse_log_forward_directive(
    lf: &mut LogForwardSection,
    tokens: &[Token],
    kw: &Token,
) -> Result<(), ConfigError> {
    match kw.text.as_str() {
        "bind" => {
            let Some(addr) = tokens.get(1).filter(|t| !t.text.is_empty()) else {
                return Err(err(kw, "<bind> expects <addr:port> as argument."));
            };
            // A UNIX path may carry `:` or `-` in its name and stays a single address,
            // handled here with its `mode`; every other address goes through the standard
            // bind parser, which expands a comma list and a `<port>-<end>` range into one
            // listener per address and per port.
            let expanded = expand_vars(addr.text.as_str());
            let is_unix = expanded.starts_with("unix@") || expanded.starts_with('/');
            let unix = addr.text.strip_prefix("unix@").or_else(|| addr.text.starts_with('/').then_some(addr.text.as_str()));
            if is_unix && unix.is_some() {
                let path = unix.expect("is_unix");
                let mut mode = None;
                let mut uid = None;
                let mut gid = None;
                let mut i = 2;
                while i < tokens.len() {
                    let key = tokens[i].text.as_str();
                    let value = tokens.get(i + 1).filter(|t| !t.text.is_empty());
                    match key {
                        "mode" => {
                            let m = value.and_then(|t| u32::from_str_radix(&t.text, 8).ok());
                            mode = Some(m.ok_or_else(|| err(&tokens[i], "'mode' expects an octal file mode"))?);
                            i += 2;
                        }
                        "uid" => {
                            let Some(a) = value else {
                                return Err(err(&tokens[i], "'uid' : missing value"));
                            };
                            uid = Some(super::server_keywords::atol(&a.text) as u32);
                            i += 2;
                        }
                        "gid" => {
                            let Some(a) = value else {
                                return Err(err(&tokens[i], "'gid' : missing value"));
                            };
                            gid = Some(super::server_keywords::atol(&a.text) as u32);
                            i += 2;
                        }
                        "user" => {
                            let Some(a) = value else {
                                return Err(err(&tokens[i], "'user' : missing user name"));
                            };
                            match super::proxy::lookup_user_uid(&a.text) {
                                Some(u) => uid = Some(u),
                                None => return Err(err(&a, format!("'user' : unknown user name '{}'", a.text))),
                            }
                            i += 2;
                        }
                        "group" => {
                            let Some(a) = value else {
                                return Err(err(&tokens[i], "'group' : missing group name"));
                            };
                            match super::proxy::lookup_group_gid(&a.text) {
                                Some(g) => gid = Some(g),
                                None => return Err(err(&a, format!("'group' : unknown group name '{}'", a.text))),
                            }
                            i += 2;
                        }
                        other => {
                            return Err(err(&tokens[i], format!("unknown keyword '{other}'")));
                        }
                    }
                }
                lf.binds.push(LogForwardBind::Unix { path: path.to_string(), mode, uid, gid });
            } else {
                let binds = super::proxy::parse_bind(tokens, kw, "log-forward", "")?;
                for bind in binds {
                    if bind.quic {
                        return Err(err(addr, "QUIC is not supported in a log-forward section"));
                    }
                    if bind.sock.as_ref().is_some_and(|s| s.threads.is_some()) {
                        // The section has a thread of its own, with one socket.
                        return Err(err(addr, format!(
                            "'bind {}' : 'thread' and 'shards' are not implemented in Alcyon in a 'log-forward' section.",
                            addr.text
                        )));
                    }
                    if bind.unix.is_some() {
                        // UNIX address lists are not implemented in Alcyon here.
                        return Err(err(addr, format!(
                            "'bind {}' in section 'log-forward' : UNIX address lists are not implemented in Alcyon here.",
                            addr.text
                        )));
                    }
                    lf.binds.push(LogForwardBind::Tcp(bind));
                }
            }
        }
        "dgram-bind" => {
            let Some(addr) = tokens.get(1).filter(|t| !t.text.is_empty()) else {
                return Err(err(kw, "<dgram-bind> expects <addr:port> as argument."));
            };
            if let Some(extra) = tokens.get(2) {
                return Err(err(extra, format!("'dgram-bind' parameter '{}' is not implemented", extra.text)));
            }
            let (sa, quic) = parse_socket_addr(addr, None)?;
            // A datagram listener cannot be created on port 0; the oracle quotes the keyword
            // and the address, unlike the `frontend`/`listen` `bind` which quotes the keyword
            // alone: `'dgram-bind 127.0.0.1:0' : invalid port '0'`.
            if sa.port() == 0 {
                let text = expand_vars(&addr.text);
                let port = text.rsplit(':').next().unwrap_or_default();
                return Err(err(addr, if port.is_empty() {
                    format!("'dgram-bind {text}' : missing port specification in '{text}'")
                } else {
                    format!("'dgram-bind {text}' : invalid port '{port}'")
                }));
            }
            if quic {
                return Err(err(addr, "QUIC is not supported in a log-forward section"));
            }
            lf.dgram_binds.push(sa);
        }
        "log" => {
            if parse_log(&mut lf.logs, tokens, kw)? {
                lf.log_global = true;
            }
        }
        "maxconn" => {
            let Some(a) = tokens.get(1).filter(|t| !t.text.is_empty()) else {
                return Err(err(kw, "'maxconn' expects an integer argument."));
            };
            lf.maxconn = a.text.parse().unwrap_or(0);
        }
        "backlog" => {
            let Some(a) = tokens.get(1).filter(|t| !t.text.is_empty()) else {
                return Err(err(kw, "'backlog' expects an integer argument."));
            };
            // `atol`: leading blanks, one optional sign, then digits; anything else is 0.
            let mut chars = a.text.trim_start().chars();
            let mut sign = 1i32;
            if let Some(c) = chars.next() {
                if c == '-' {
                    sign = -1;
                } else if c != '+' {
                    chars = a.text.trim_start().chars();
                }
            }
            let mut val = 0i32;
            for c in chars {
                if !c.is_ascii_digit() {
                    break;
                }
                val = val.saturating_mul(10).saturating_add(i32::from(c as u8 - b'0'));
            }
            let v = sign.saturating_mul(val);
            lf.backlog = u32::try_from(v).ok().filter(|&v| v > 0);
            if let Some(extra) = tokens.get(2).filter(|t| !t.text.is_empty()) {
                return Err(err(extra, format!("'backlog' cannot handle unexpected argument '{}'.", extra.text)));
            }
        }
        "timeout" => {
            if tokens.get(1).map(|t| t.text.as_str()) == Some("client") {
                let Some(t) = tokens.get(2).filter(|t| !t.text.is_empty()) else {
                    return Err(err(kw, "'timeout client' expects <time> as argument."));
                };
                lf.timeout_client = Some(parse_timer(t, "timeout client", |a| {
                    format!("timeout : timer overflow in argument '{a}' to 'timeout client' {TIMER_LIMIT}")
                })?);
            } else {
                return Err(err(kw, "'timeout' other than 'client' is not implemented in a log-forward section"));
            }
        }
        "option" => match tokens.get(1).map(|t| t.text.as_str()) {
            Some("assume-rfc6587-ntf") => lf.assume_ntf = true,
            Some("dont-parse-log") => lf.dont_parse = true,
            Some("host") => {
                lf.host = match tokens.get(2).map(|t| t.text.as_str()) {
                    Some("replace") => LogForwardHost::Replace,
                    Some("fill") => LogForwardHost::Fill,
                    Some("keep") => LogForwardHost::Keep,
                    Some("append") => LogForwardHost::Append,
                    _ => return Err(err(kw, "'option host' expects one of 'replace', 'fill', 'keep' or 'append'")),
                };
            }
            other => {
                return Err(err(
                    kw,
                    format!("unknown option '{}' in log-forward section", other.unwrap_or("")),
                ));
            }
        },
        other => return Err(err(kw, format!("unknown keyword '{other}' in log-forward section."))),
    }
    Ok(())
}
