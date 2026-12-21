// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! `filter spoe [engine <id>] config <file>` (C0388-SPOECORE): the filter line and the
//! SPOE config file it loads, following `src/flt_spoe.c` (`cfg_parse_spoe`,
//! `cfg_parse_spoe_agent`, `cfg_parse_spoe_message`, `cfg_parse_spoe_group`).
//!
//! The file is parsed when the filter line is read, as HAProxy does. A `[<id>]` header
//! scopes the file to one engine: with `engine <id>` only lines under `[<id>]` are read,
//! without one only the lines before any header are. Only `event on-frontend-http-request`
//! is implemented; every other event and every other `spoe-agent` option is
//! refused by name. The `send-spoe-group` rules (C0389) are parsed in
//! `rules_http.rs` / `rules_tcp.rs` and checked in `validate_config`.

use std::time::Duration;

use crate::ast::{SpoeAgent, SpoeEvent, SpoeFilter, SpoeGroup, SpoeMessage, SpoeMessageArg};
use crate::error::ConfigError;
use crate::lexer::{lex, Token};

/// The events HAProxy knows, other than the one Alcyon implements. Refused by name.
const KNOWN_EVENTS: &[&str] = &[
    "on-client-session",
    "on-frontend-tcp-request",
    "on-switching-rules",
    "on-backend-tcp-request",
    "on-backend-http-request",
    "on-server-session",
    "on-tcp-response",
    "on-http-response",
];

/// `spoe-agent` `option`s HAProxy knows, other than the ones Alcyon implements.
const KNOWN_OPTIONS: &[&str] = &[
    "async",
    "send-frag-payload",
    "dontlog-normal",
    "force-set-var",
    "continue-on-error",
    "set-on-error",
    "set-process-time",
    "set-total-time",
];

/// A `filter` line in a `backend` or a `listen` section: `filter spoe` is refused by name
/// (C0388 implements it on frontends only); any other filter type is the section's usual
/// unknown keyword.
pub(crate) fn refuse_filter(tokens: &[Token], kw: &Token, section: &str) -> Result<(), ConfigError> {
    if tokens.get(1).is_some_and(|t| t.text == "spoe") {
        return Err(ConfigError::new(
            kw.line,
            kw.col,
            format!("'filter spoe' is only supported in frontend sections, not in '{section}' sections"),
        ));
    }
    Err(ConfigError::new(kw.line, kw.col, format!("unknown keyword 'filter' in '{section}' section")))
}

/// Parses one `filter spoe [engine <id>] config <file>` line of a frontend, loading and
/// parsing the config file. Other filter types are refused by name.
pub(crate) fn parse_spoe_filter(
    filters: &mut Vec<SpoeFilter>,
    tokens: &[Token],
    kw: &Token,
) -> Result<(), ConfigError> {
    let Some(ty) = tokens.get(1) else {
        return Err(ConfigError::new(kw.line, kw.col, "'filter' expects a filter type.".to_string()));
    };
    if ty.text != "spoe" {
        return Err(ConfigError::new(
            ty.line,
            ty.col,
            format!("unknown filter type '{}'", ty.text),
        ));
    }
    let mut engine: Option<String> = None;
    let mut config: Option<String> = None;
    let mut i = 2;
    while let Some(tok) = tokens.get(i) {
        match tok.text.as_str() {
            "engine" => {
                let Some(v) = tokens.get(i + 1).filter(|t| !t.text.is_empty()) else {
                    return Err(ConfigError::new(tok.line, tok.col, "'filter' : 'spoe' : 'engine' option without value".to_string()));
                };
                engine = Some(v.text.clone());
                i += 2;
            }
            "config" => {
                let Some(v) = tokens.get(i + 1).filter(|t| !t.text.is_empty()) else {
                    return Err(ConfigError::new(tok.line, tok.col, "'filter' : 'spoe' : 'config' option without value".to_string()));
                };
                config = Some(v.text.clone());
                i += 2;
            }
            other => {
                return Err(ConfigError::new(
                    tok.line,
                    tok.col,
                    format!("'filter' : unknown keyword '{other}'"),
                ));
            }
        }
    }
    let Some(path) = config else {
        return Err(ConfigError::new(kw.line, kw.col, "'spoe' : missing config file".to_string()));
    };
    let text = std::fs::read_to_string(&path).map_err(|e| {
        ConfigError::new(
            kw.line,
            kw.col,
            format!("stat() failed for configuration file {path} : {e}"),
        )
    })?;
    let parsed = parse_spoe_file(&path, &text, engine.as_deref(), kw)?;
    filters.push(SpoeFilter { engine, config: path, agent: parsed.0, messages: parsed.1, groups: parsed.2 });
    Ok(())
}

/// Parses a SPOE config file, reading only the lines in scope for `engine` (the `[<id>]`
/// header matching it, or no header at all when `engine` is `None`).
fn parse_spoe_file(
    path: &str,
    text: &str,
    engine: Option<&str>,
    kw: &Token,
) -> Result<(SpoeAgent, Vec<SpoeMessage>, Vec<SpoeGroup>), ConfigError> {
    let mut agent: Option<SpoeAgent> = None;
    let mut agent_line = 0usize;
    let mut messages: Vec<SpoeMessage> = Vec::new();
    let mut groups: Vec<SpoeGroup> = Vec::new();
    // Which section a directive belongs to: the most recent header in scope.
    enum Section {
        Agent,
        Message(usize),
        Group(usize),
    }
    let mut section: Option<Section> = None;
    let mut scope: Option<String> = None;

    let err = |line: &Token, msg: String| ConfigError::new(line.line, line.col, format!("parsing [{path}:{}] : {msg}", line.line));

    for line in lex(text) {
        let Some(first) = line.tokens.first() else { continue };
        // `[<id>]`: an engine header. Everything after it is in that scope.
        if let Some(header) = first.text.strip_prefix('[').and_then(|h| h.strip_suffix(']')) {
            scope = Some(header.to_string());
            section = None;
            continue;
        }
        let in_scope = match (&engine, &scope) {
            (Some(e), Some(s)) => e == s,
            (None, None) => true,
            _ => false,
        };
        if !in_scope {
            continue;
        }
        let tokens = &line.tokens;
        match first.text.as_str() {
            "spoe-agent" => {
                if agent.is_some() {
                    return Err(err(first, "another spoe-agent section previously defined.".to_string()));
                }
                let Some(name) = tokens.get(1).filter(|t| !t.text.is_empty()) else {
                    return Err(err(first, "missing name for spoe-agent section.".to_string()));
                };
                agent_line = first.line;
                agent = Some(SpoeAgent {
                    id: name.text.clone(),
                    messages: Vec::new(),
                    groups: Vec::new(),
                    var_prefix: name.text.clone(),
                    pipelining: true,
                    processing_timeout: None,
                    use_backend: String::new(),
                });
                section = Some(Section::Agent);
            }
            "spoe-message" => {
                let Some(name) = tokens.get(1).filter(|t| !t.text.is_empty()) else {
                    return Err(err(first, "missing name for spoe-message section.".to_string()));
                };
                if messages.iter().any(|m| m.name == name.text) {
                    return Err(err(
                        first,
                        format!("spoe-message section '{}' has the same name as another one declared.", name.text),
                    ));
                }
                messages.push(SpoeMessage { name: name.text.clone(), args: Vec::new(), events: Vec::new() });
                section = Some(Section::Message(messages.len() - 1));
            }
            "spoe-group" => {
                let Some(name) = tokens.get(1).filter(|t| !t.text.is_empty()) else {
                    return Err(err(first, "missing name for spoe-group section.".to_string()));
                };
                if groups.iter().any(|g| g.name == name.text) {
                    return Err(err(
                        first,
                        format!("spoe-group section '{}' has the same name as another one declared.", name.text),
                    ));
                }
                groups.push(SpoeGroup { name: name.text.clone(), messages: Vec::new() });
                section = Some(Section::Group(groups.len() - 1));
            }
            _ => match section {
                Some(Section::Agent) => parse_agent_directive(agent.as_mut().expect("agent section"), tokens, first, &err)?,
                Some(Section::Message(idx)) => parse_message_directive(&mut messages[idx], tokens, first, &err)?,
                Some(Section::Group(idx)) => parse_group_directive(&mut groups[idx], tokens, first, &err)?,
                None => {
                    return Err(err(first, format!("unknown keyword '{}' in SPOE configuration file.", first.text)));
                }
            },
        }
    }

    let Some(mut agent) = agent else {
        return Err(ConfigError::new(
            kw.line,
            kw.col,
            format!("No SPOE agent found in file {path}"),
        ));
    };
    if agent.use_backend.is_empty() {
        return Err(ConfigError::new(
            kw.line,
            kw.col,
            format!(
                "No backend declared for SPOE agent '{}' declared at {path}:{agent_line}",
                agent.id
            ),
        ));
    }
    for name in &agent.messages {
        if !messages.iter().any(|m| &m.name == name) {
            return Err(ConfigError::new(
                kw.line,
                kw.col,
                format!(
                    "SPOE agent '{}' try to use undefined SPOE message '{}' at {path}:{agent_line}",
                    agent.id, name
                ),
            ));
        }
    }
    for name in &agent.groups {
        if !groups.iter().any(|g| &g.name == name) {
            return Err(ConfigError::new(
                kw.line,
                kw.col,
                format!(
                    "SPOE agent '{}' try to use undefined SPOE group '{}' at {path}:{agent_line}",
                    agent.id, name
                ),
            ));
        }
    }
    for group in &groups {
        for name in &group.messages {
            if !messages.iter().any(|m| &m.name == name) {
                return Err(ConfigError::new(
                    kw.line,
                    kw.col,
                    format!(
                        "SPOE group '{}' try to use undefined SPOE message '{}' at {path}:{agent_line}",
                        group.name, name
                    ),
                ));
            }
        }
    }
    Ok((agent, messages, groups))
}

fn parse_agent_directive(
    agent: &mut SpoeAgent,
    tokens: &[Token],
    first: &Token,
    err: &impl Fn(&Token, String) -> ConfigError,
) -> Result<(), ConfigError> {
    match first.text.as_str() {
        "use-backend" => {
            let Some(v) = tokens.get(1).filter(|t| !t.text.is_empty()) else {
                return Err(err(first, "'use-backend' expects a backend name.".to_string()));
            };
            agent.use_backend = v.text.clone();
        }
        "messages" => push_unique(&mut agent.messages, tokens, err, "spoe-message")?,
        "groups" => push_unique(&mut agent.groups, tokens, err, "spoe-group")?,
        "timeout" => parse_agent_timeout(agent, tokens, first, err)?,
        "option" => parse_agent_option(agent, false, tokens, first, err)?,
        "no" => {
            if tokens.get(1).is_some_and(|t| t.text == "option") {
                parse_agent_option(agent, true, tokens, first, err)?;
            } else {
                return Err(err(first, format!("unknown keyword '{}' in spoe-agent section.", first.text)));
            }
        }
        other => {
            return Err(err(first, format!("unknown keyword '{other}' in spoe-agent section.")));
        }
    }
    Ok(())
}

fn parse_agent_timeout(
    agent: &mut SpoeAgent,
    tokens: &[Token],
    first: &Token,
    err: &impl Fn(&Token, String) -> ConfigError,
) -> Result<(), ConfigError> {
    let Some(kind) = tokens.get(1).filter(|t| !t.text.is_empty()) else {
        return Err(err(first, "'timeout' expects 'hello', 'idle' and 'processing'.".to_string()));
    };
    match kind.text.as_str() {
        // `HAProxy` accepts and ignores these (TODOs in `cfg_parse_spoe_agent`).
        "hello" | "idle" => Ok(()),
        "processing" => {
            let Some(v) = tokens.get(2).filter(|t| !t.text.is_empty()) else {
                return Err(err(first, "'timeout processing' expects an integer value (in milliseconds).".to_string()));
            };
            let ms = parse_processing_ms(&v.text).ok_or_else(|| {
                err(v, format!("unexpected character '{}' in 'timeout processing'.", first_bad_char(&v.text)))
            })?;
            agent.processing_timeout = Some(Duration::from_millis(ms));
            Ok(())
        }
        other => Err(err(first, format!("'timeout' supports 'processing' (got {other})."))),
    }
}

/// A `timeout processing` value, in milliseconds: `parse_time_err` with `TIME_UNIT_MS`.
fn parse_processing_ms(text: &str) -> Option<u64> {
    let (num, factor) = if let Some(n) = text.strip_suffix("ms") {
        (n, 1)
    } else if let Some(n) = text.strip_suffix('s') {
        (n, 1000)
    } else if let Some(n) = text.strip_suffix('m') {
        (n, 60_000)
    } else if let Some(n) = text.strip_suffix('h') {
        (n, 3_600_000)
    } else if let Some(n) = text.strip_suffix('d') {
        (n, 86_400_000)
    } else {
        (text, 1)
    };
    let n: u64 = num.parse().ok()?;
    n.checked_mul(factor).filter(|ms| *ms <= 0x7fff_ffff)
}

fn first_bad_char(text: &str) -> char {
    text.chars().find(|c| !c.is_ascii_digit()).unwrap_or('?')
}

fn parse_agent_option(
    agent: &mut SpoeAgent,
    negated: bool,
    tokens: &[Token],
    first: &Token,
    err: &impl Fn(&Token, String) -> ConfigError,
) -> Result<(), ConfigError> {
    // `tokens[0]` is `option` or `no`; the option name is two words in, one when negated.
    let Some(name) = tokens.get(if negated { 2 } else { 1 }).filter(|t| !t.text.is_empty()) else {
        return Err(err(first, "'option' expects an option name.".to_string()));
    };
    match name.text.as_str() {
        "pipelining" => {
            agent.pipelining = !negated;
            Ok(())
        }
        "var-prefix" => {
            if negated {
                return Err(err(name, format!("negation is not supported for option '{}'.", name.text)));
            }
            let Some(v) = tokens.get(2).filter(|t| !t.text.is_empty()) else {
                return Err(err(name, "'option var-prefix' expects a value.".to_string()));
            };
            if !v.text.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'.') {
                return Err(err(
                    name,
                    "'option var-prefix' only supports [a-zA-Z0-9_.] chars.".to_string(),
                ));
            }
            agent.var_prefix = v.text.clone();
            Ok(())
        }
        other if KNOWN_OPTIONS.contains(&other) => Err(err(
            name,
            format!("'option {other}' is not supported by Alcyon (C0388 implements 'var-prefix' and 'pipelining')"),
        )),
        other => Err(err(name, format!("unknown option '{other}' in spoe-agent section."))),
    }
}

fn parse_message_directive(
    msg: &mut SpoeMessage,
    tokens: &[Token],
    first: &Token,
    err: &impl Fn(&Token, String) -> ConfigError,
) -> Result<(), ConfigError> {
    match first.text.as_str() {
        "args" => {
            for tok in &tokens[1..] {
                let (name, fetch) = match tok.text.split_once('=') {
                    Some((n, f)) if !n.is_empty() && !f.is_empty() => (n, f),
                    _ => {
                        return Err(err(
                            tok,
                            format!("'args': expected <name>=<fetch> but got '{}'.", tok.text),
                        ));
                    }
                };
                msg.args.push(SpoeMessageArg { name: name.to_string(), fetch: fetch.to_string() });
            }
            Ok(())
        }
        "event" => {
            let Some(name) = tokens.get(1).filter(|t| !t.text.is_empty()) else {
                return Err(err(first, "missing event name.".to_string()));
            };
            if name.text == "on-frontend-http-request" {
                if let Some(cond) = tokens.get(2) {
                    if !cond.text.is_empty() {
                        return Err(err(
                            cond,
                            format!(
                                "'event {}' conditions ('if'/'unless') are not supported by Alcyon (C0388 implements the unconditional event)",
                                name.text
                            ),
                        ));
                    }
                }
                msg.events = vec![SpoeEvent::FrontendHttpRequest];
                Ok(())
            } else if KNOWN_EVENTS.contains(&name.text.as_str()) {
                Err(err(
                    name,
                    format!(
                        "'event {}' is not supported by Alcyon (C0388 implements 'on-frontend-http-request' only)",
                        name.text
                    ),
                ))
            } else {
                Err(err(name, format!("unknown event '{}'.", name.text)))
            }
        }
        "acl" => Err(err(
            first,
            "'acl' in spoe-message is not supported by Alcyon (C0388 implements the unconditional 'on-frontend-http-request' event)".to_string(),
        )),
        other => Err(err(first, format!("unknown keyword '{other}' in spoe-message section."))),
    }
}

fn parse_group_directive(
    group: &mut SpoeGroup,
    tokens: &[Token],
    first: &Token,
    err: &impl Fn(&Token, String) -> ConfigError,
) -> Result<(), ConfigError> {
    match first.text.as_str() {
        "messages" => push_unique(&mut group.messages, tokens, err, "spoe-message"),
        other => Err(err(first, format!("unknown keyword '{other}' in spoe-group section."))),
    }
}

/// `messages <list>` / `groups <list>`: space-separated names, each used once
/// (`cfg_parse_spoe_agent`'s `already used` alert).
fn push_unique(
    list: &mut Vec<String>,
    tokens: &[Token],
    err: &impl Fn(&Token, String) -> ConfigError,
    kind: &str,
) -> Result<(), ConfigError> {
    for tok in &tokens[1..] {
        if list.iter().any(|n| n == &tok.text) {
            return Err(err(tok, format!("{kind} '{}' already used.", tok.text)));
        }
        list.push(tok.text.clone());
    }
    Ok(())
}
