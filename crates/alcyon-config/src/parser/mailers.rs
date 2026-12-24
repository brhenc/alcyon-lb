// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
//! The `mailers` section and its `mailer` / `timeout mail` directives.
//!
//! `HAProxy` 3.5 dropped the built-in mail sender, so this section still loads but
//! sends nothing unless Lua mailers are loaded. Alcyon has no Lua, so it parses the
//! section the same way, checks it the same way, and only warns at start-up.

use super::{parse_level, parse_timeout, ConfigError, Token};
use crate::ast::{EmailAlert, Mailer, MailersSection};

/// `mailers <name>`: start a new named mailers section.
///
/// `HAProxy` refuses a missing name (`missing name for mailers section.`) and a
/// duplicate name, naming both where the section was declared.
pub(crate) fn parse_mailers_header(
    tokens: &[Token],
    kw: &Token,
    existing: &[MailersSection],
) -> Result<MailersSection, ConfigError> {
    let Some(name) = tokens.get(1).filter(|t| !t.text.is_empty()) else {
        return Err(ConfigError::new(kw.line, kw.col, "missing name for mailers section."));
    };
    if let Some(prev) = existing.iter().find(|m| m.name == name.text) {
        // The duplicate is reported as an alert that names where it was seen and where the
        // first section was declared (`{at}` and `{at:<line>}` are filled in by the alert
        // printer, matching HAProxy's own "declared at <file>:<line>").
        return Err(ConfigError::alerts(vec![(
            kw.line,
            format!(
                "config : Parsing {{at}}: mailers section '{}' has the same name as another mailers \
                 section declared at {{at:{}}}.",
                name.text, prev.line
            ),
        )]));
    }
    Ok(MailersSection {
        name: name.text.clone(),
        line: kw.line,
        mailers: Vec::new(),
        timeout_mail: None,
    })
}

/// The directives of a `mailers` section: `mailer <name> <addr>[:<port>]` and
/// `timeout mail <time>`.
pub(crate) fn parse_mailers_directive(
    section: &mut MailersSection,
    tokens: &[Token],
    kw: &Token,
) -> Result<(), ConfigError> {
    match kw.text.as_str() {
        "mailer" => {
            let Some(name) = tokens.get(1).filter(|t| !t.text.is_empty()) else {
                return Err(ConfigError::new(
                    kw.line,
                    kw.col,
                    "'mailer' expects <name> and <addr>[:<port>] as arguments.",
                ));
            };
            let Some(addr) = tokens.get(2).filter(|t| !t.text.is_empty()) else {
                return Err(ConfigError::new(
                    kw.line,
                    kw.col,
                    "'mailer' expects <name> and <addr>[:<port>] as arguments.",
                ));
            };
            section.mailers.push(Mailer {
                name: name.text.clone(),
                addr: addr.text.clone(),
            });
            Ok(())
        }
        "timeout" => {
            // `timeout mail <time>`
            let Some(target) = tokens.get(1).filter(|t| !t.text.is_empty()) else {
                return Err(ConfigError::new(
                    kw.line,
                    kw.col,
                    "'timeout' expects 'mail' and <time> as arguments.",
                ));
            };
            if target.text != "mail" {
                return Err(ConfigError::new(
                    kw.line,
                    kw.col,
                    format!(
                        "'timeout' expects 'mail' and <time> as arguments got '{}'.",
                        target.text
                    ),
                ));
            }
            let Some(value) = tokens.get(2).filter(|t| !t.text.is_empty()) else {
                return Err(ConfigError::new(
                    kw.line,
                    kw.col,
                    "'timeout mail' expects <time> as argument.",
                ));
            };
            section.timeout_mail = Some(parse_timeout(value, "timeout mail")?);
            Ok(())
        }
        other => Err(ConfigError::new(
            kw.line,
            kw.col,
            format!("unknown keyword '{other}' in 'mailers' section"),
        )),
    }
}

/// `email-alert <kind> <value>`: configure an email alert on a proxy.
///
/// `HAProxy` (`src/cfgparse-listen.c`) accepts `from`, `mailers`, `myhostname`, `to` and
/// `level`. The level uses the syslog level names; anything else is a parse error.
pub(crate) fn parse_email_alert(
    email_alert: &mut EmailAlert,
    tokens: &[Token],
    kw: &Token,
) -> Result<(), ConfigError> {
    let Some(kind) = tokens.get(1).filter(|t| !t.text.is_empty()) else {
        return Err(ConfigError::new(
            kw.line,
            kw.col,
            format!("missing argument after '{}'.", "email-alert"),
        ));
    };
    // HAProxy checks the kind before the value, so an unknown kind is reported even when
    // the value is missing (`email-alert: unknown argument '<kind>'.`).
    let kind = kind.text.as_str();
    if kind != "from"
        && kind != "mailers"
        && kind != "myhostname"
        && kind != "to"
        && kind != "level"
    {
        return Err(ConfigError::new(
            kw.line,
            kw.col,
            format!("email-alert: unknown argument '{}'.", kind),
        ));
    }
    let Some(value) = tokens.get(2).filter(|t| !t.text.is_empty()) else {
        return Err(ConfigError::new(
            kw.line,
            kw.col,
            format!("missing argument after '{}'.", kind),
        ));
    };
    if kind == "from" {
        email_alert.from = true;
    } else if kind == "mailers" {
        email_alert.mailers = Some(value.text.clone());
    } else if kind == "myhostname" {
        email_alert.myhostname = true;
    } else if kind == "to" {
        email_alert.to = true;
    } else {
        // `kind` is "level"; `parse_level` knows the valid names, but emit HAProxy's text.
        parse_level(value).map_err(|_| {
            ConfigError::new(kw.line, kw.col, format!("unknown log level '{}' after 'level'", value.text))
        })?;
        email_alert.level = true;
    }
    Ok(())
}
