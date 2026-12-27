// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! The `crt-store` section (`cfg_parse_crtstore` and `crtstore_parse_load`,
//! `src/ssl_ckch.c`), with `HAProxy`'s messages (measured on 3.5-dev11).
//!
//! A `crt-store [name]` section loads certificates and their keys (from separate files if
//! wanted) once, under a name, and lets a `bind ... ssl crt @<store>/<name>` reference them
//! without reading a file. `crt-base` and `key-base` set the directory relative paths are
//! joined against. A `load crt <file> [key <file>] [alias <name>] [jwt on|off]` line
//! adds one entry.
//!
//! The other `load` options (`ocsp`, `issuer`, `sctl`, `ocsp-update`) are out of scope
//! for Alcyon and are refused with a clear "not supported" message.

use super::{ConfigError, Token};
use crate::ast::CrtStoreSection;

fn err(tok: &Token, msg: impl Into<String>) -> ConfigError {
    ConfigError::new(tok.line, tok.col, msg)
}

/// The text of `tokens[i]`, empty when there is none (`*args[i]` in C).
fn arg(tokens: &[Token], i: usize) -> &str {
    tokens.get(i).map_or("", |t| t.text.as_str())
}

/// The store key a `load crt` entry is registered under (`final_name` in `crtstore_parse_load`):
/// the reference a `bind ... crt` looks up. The certificate path is used raw -- `crt-base` is
/// only applied when the file is loaded, not in the key -- and the alias, when present, replaces
/// it entirely.
fn store_key(store_name: &str, crt: &str, alias: &Option<String>) -> String {
    match alias {
        // HAProxy joins the store name and the alias with `/` unconditionally, so an
        // anonymous store still yields `@/alias`.
        Some(alias) => format!("@{store_name}/{alias}"),
        None => {
            if store_name.is_empty() {
                crt.to_string()
            } else if crt.starts_with('/') {
                format!("@{store_name}{crt}")
            } else {
                format!("@{store_name}/{crt}")
            }
        }
    }
}

/// The `crt-store [name]` section header. The name is optional (an anonymous store).
pub(crate) fn parse_crtstore_header(tokens: &[Token], kw: &Token) -> Result<CrtStoreSection, ConfigError> {
    let name = arg(tokens, 1);
    Ok(CrtStoreSection::new(name.to_string(), kw.line))
}

/// One directive inside a `crt-store` section: `crt-base`, `key-base` or `load`.
pub(crate) fn parse_crtstore_directive(
    section: &mut CrtStoreSection,
    tokens: &[Token],
    kw: &Token,
) -> Result<(), ConfigError> {
    match kw.text.as_str() {
        "crt-base" => parse_path_base(section, tokens, kw, "crt-base"),
        "key-base" => parse_path_base(section, tokens, kw, "key-base"),
        "load" => parse_load(section, tokens, kw),
        other => Err(err(
            kw,
            format!("unknown keyword '{other}' in 'crt-store' section"),
        )),
    }
}

/// `crt-base <dir>` or `key-base <dir>`: the directory relative paths are joined against.
/// Refused after a `load` line (`'crt-base' can't be used after a load line, ...`).
fn parse_path_base(
    section: &mut CrtStoreSection,
    tokens: &[Token],
    kw: &Token,
    kw_name: &str,
) -> Result<(), ConfigError> {
    if section.loaded {
        return Err(err(
            kw,
            format!("'{kw_name}' can't be used after a load line, use it at the beginning of the section."),
        ));
    }
    let path = arg(tokens, 1);
    if path.is_empty() {
        return Err(err(kw, format!("'{kw_name}' requires a <path> argument.")));
    }
    if kw_name == "crt-base" {
        section.crt_base = Some(path.to_string());
    } else {
        section.key_base = Some(path.to_string());
    }
    Ok(())
}

/// `load crt <file> [key <file>] [alias <name>] [jwt on|off]`.
fn parse_load(section: &mut CrtStoreSection, tokens: &[Token], kw: &Token) -> Result<(), ConfigError> {
    let mut i = 1;
    let mut crt: Option<&str> = None;
    let mut key: Option<&str> = None;
    let mut alias: Option<&str> = None;
    let mut jwt = false;
    while i < tokens.len() {
        let tok = &tokens[i];
        match tok.text.as_str() {
            "crt" => {
                i += 1;
                crt = Some(arg(tokens, i));
                i += 1;
            }
            "key" => {
                i += 1;
                key = Some(arg(tokens, i));
                i += 1;
            }
            "alias" => {
                i += 1;
                alias = Some(arg(tokens, i));
                i += 1;
            }
            "jwt" => {
                jwt = match arg(tokens, i + 1) {
                    "on" => true,
                    // HAProxy 3.6-dev1 takes `off` for `on` (docs/differences.md).
                    "off" => false,
                    other => return Err(err(tok, format!("cannot parse 'jwt' value '{other}', 'on' or 'off' is expected."))),
                };
                i += 2;
            }
            // Out of scope for Alcyon: refuse with a clear "not supported" message.
            "ocsp" | "issuer" | "sctl" | "ocsp-update" => {
                return Err(err(
                    tok,
                    format!("'load {}' in section 'crt-store': not supported.", tok.text),
                ));
            }
            other => {
                return Err(err(
                    kw,
                    format!("'load {}' in section 'crt-store': unknown keyword '{}'.", other, other),
                ));
            }
        }
    }

    let crt = match crt {
        Some(crt) => crt,
        None => {
            return Err(err(
                kw,
                "'load' in section 'crt-store': mandatory 'crt' parameter not found.",
            ))
        }
    };

    // Reject a store key that is already defined (E3).
    let store_key = store_key(&section.name, crt, &alias.map(|a| a.to_string()));
    if section.entries.iter().any(|e| e.store_key == store_key) {
        return Err(err(
            kw,
            format!("'load' in section 'crt-store': store '{store_key}' was already defined."),
        ));
    }

    section.entries.push(crate::ast::CrtStoreEntry {
        crt: crt.to_string(),
        key: key.map(|k| k.to_string()),
        alias: alias.map(|a| a.to_string()),
        jwt,
        line: kw.line,
        dir: crate::default_path::base_dir(kw.line),
        store_key,
    });
    section.loaded = true;
    Ok(())
}
