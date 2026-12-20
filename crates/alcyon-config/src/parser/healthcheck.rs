// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
//! The `healthcheck <name>` section: a reusable named check ruleset that individual
//! servers attach to with `healthcheck <name>` on the `server` or `default-server` line.
//!
//! `HAProxy` 3.5 parses this with `cfg_parse_healthchecks` (`src/tcpcheck.c`): the
//! section holds a `type` (`tcp-check`, `httpchk`, `ssl-hello-chk`, `smtpchk`,
//! `pgsql-check`, `redis-check`, `mysql-check`, `ldap-check`) plus `http-check` / `tcp-check`
//! rules, and is referenced by servers via `healthcheck <name>`.

use super::{parse_http_check_directive, parse_httpchk_option, parse_proto_check_option, parse_tcp_check_directive, ConfigError, Token};
use crate::ast::HealthcheckSection;

/// `healthcheck <name>`: start a new named healthcheck section.
///
/// `HAProxy` refuses a missing name (`missing name for healthcheck section.`) and a
/// duplicate name, naming both where the section was declared.
pub(crate) fn parse_healthcheck_header(
    tokens: &[Token],
    kw: &Token,
    existing: &[HealthcheckSection],
) -> Result<HealthcheckSection, ConfigError> {
    let Some(name) = tokens.get(1).filter(|t| !t.text.is_empty()) else {
        return Err(ConfigError::new(kw.line, kw.col, "missing name for healthcheck section."));
    };
    if let Some(prev) = existing.iter().find(|m| m.name == name.text) {
        return Err(ConfigError::new(
            kw.line,
            kw.col,
            format!("healthcheck section '{}' already defined at {}.", name.text, prev.line),
        ));
    }
    Ok(HealthcheckSection {
        name: name.text.clone(),
        line: u32::try_from(kw.line).unwrap_or(u32::MAX),
        ..HealthcheckSection::default()
    })
}

/// The directives of a `healthcheck` section: `type <chk>`, `http-check ...` and
/// `tcp-check ...`.
pub(crate) fn parse_healthcheck_directive(
    section: &mut HealthcheckSection,
    tokens: &[Token],
    kw: &Token,
) -> Result<(), ConfigError> {
    match kw.text.as_str() {
        "type" => {
            let Some(ty) = tokens.get(1).filter(|t| !t.text.is_empty()) else {
                return Err(ConfigError::new(
                    kw.line,
                    kw.col,
                    "'type' expects a healthcheck type.",
                ));
            };
            match ty.text.as_str() {
                "tcp-check" => {
                    section.tcp_check = true;
                    Ok(())
                }
                "httpchk" => parse_httpchk_option(&mut section.httpchk, tokens, kw),
                "ssl-hello-chk" | "smtpchk" | "pgsql-check" | "redis-check" | "mysql-check" | "ldap-check" | "spop-check" => {
                    parse_proto_check_option(&mut section.proto_check, tokens, kw)?;
                    Ok(())
                }
                other => Err(ConfigError::new(
                    kw.line,
                    kw.col,
                    format!("unknown healthcheck type '{other}'"),
                )),
            }
        }
        "http-check" => parse_http_check_directive(&mut section.http_checks, tokens, kw, section.httpchk.is_some(), false),
        "tcp-check" => parse_tcp_check_directive(&mut section.tcp_checks, tokens, kw),
        other => Err(ConfigError::new(
            kw.line,
            kw.col,
            format!("unknown keyword '{other}' in 'healthcheck' section"),
        )),
    }
}
