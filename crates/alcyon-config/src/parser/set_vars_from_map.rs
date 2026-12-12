// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
//
// The one shared parse of `set-vars-from-map(<scope>,<file>[,<type>])`.
// Derived from HAProxy src/vars.c (`parse_set_vars_from_map`).

use crate::error::ConfigError;
use crate::lexer::Token;

/// The scopes `set-vars-from-map` accepts, as HAProxy reads them.
const SCOPES: &[&str] = &["sess", "txn", "req", "res", "check"];

/// The types `set-vars-from-map` accepts, as HAProxy reads them.
const TYPES: &[&str] = &["str", "int", "bool"];

/// Parses the `set-vars-from-map(...)` token and returns `(scope, file, type)`.
///
/// `type` is `str` when the third argument is absent. The file itself is not read here:
/// the load-time check lives in `alcyon-rt` (`check_sample_refs`), where the map store is.
pub(crate) fn parse_set_vars_from_map(
    tokens: &[Token],
    kw: &Token,
) -> Result<Option<(String, String, String)>, ConfigError> {
    let act = tokens.get(2).unwrap_or(kw);
    let text = act.text.as_str();
    let Some(inner) = text.strip_prefix("set-vars-from-map(") else {
        return Ok(None);
    };
    let Some(inner) = inner.strip_suffix(')') else {
        return Err(ConfigError::new(
            act.line,
            act.col,
            "invalid action 'set-vars-from-map('",
        ));
    };
    // Scope is the first comma-separated field.
    let (scope, rest) = inner.split_once(',').ok_or_else(|| {
        ConfigError::new(act.line, act.col, "invalid scope '".to_string())
    })?;
    if !SCOPES.contains(&scope) {
        return Err(ConfigError::new(
            act.line,
            act.col,
            format!("invalid scope '{scope}' in action 'set-vars-from-map("),
        ));
    }
    // The file is the second field, the type the optional third.
    let (file, type_) = match rest.split_once(',') {
        Some((f, t)) => (f, t.trim().to_string()),
        None => (rest, "str".to_string()),
    };
    if file.is_empty() {
        return Err(ConfigError::new(
            act.line,
            act.col,
            "invalid file name in action 'set-vars-from-map(",
        ));
    }
    if !TYPES.contains(&type_.as_str()) {
        return Err(ConfigError::new(
            act.line,
            act.col,
            format!("invalid type '{type_}' in action 'set-vars-from-map("),
        ));
    }
    Ok(Some((scope.to_string(), file.to_string(), type_)))
}
