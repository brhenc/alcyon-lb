// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
//! The names of the proxies, the `defaults` and the `log-forward` sections read so far, which
//! two sections cannot share (`cfg_parse_listen` in `src/cfgparse-listen.c`,
//! `cfg_parse_log_forward` in `src/log.c`).

use super::proxy::invalid_name_char;
use super::warn;
use crate::ast::global::WarnStyle;
use crate::error::ConfigError;
use crate::lexer::Token;
use std::collections::HashMap;

/// What the check needs of a section already read, by its name.
#[derive(Clone, Copy)]
struct Seen {
    kind: Kind,
    line: usize,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    Listen,
    Frontend,
    Backend,
    LogForward,
}

impl Kind {
    /// `proxy_cap_str`/`proxy_type_str`.
    fn word(self) -> &'static str {
        match self {
            Self::Listen => "proxy",
            Self::Frontend | Self::LogForward => "frontend",
            Self::Backend => "backend",
        }
    }

    /// Whether both take connections, or both have servers.
    fn overlaps(self, other: Self) -> bool {
        (self != Self::Backend && other != Self::Backend) || (matches!(self, Self::Listen | Self::Backend) && matches!(other, Self::Listen | Self::Backend))
    }
}

struct Defaults {
    line: usize,
    /// The one of the same name it replaced.
    replaced: Option<usize>,
    /// A section named it (`from`).
    named: bool,
}

/// The names in use.
#[derive(Default)]
pub(crate) struct Names {
    proxies: HashMap<String, Seen>,
    defaults: HashMap<String, Defaults>,
}

const SINCE: &str = " This is no longer supported as of 3.3. Please rename one or the other.";

/// The alerts a section's line gets, if any, and the closing ones: an error `HAProxy` stops at
/// (`ERR_ABORT`) has no `Fatal errors` line.
fn stop(kw: &Token, mut texts: Vec<String>, fatal: bool) -> Result<(), ConfigError> {
    if texts.is_empty() {
        return Ok(());
    }
    texts.push("config : Error(s) found in configuration file : {file}".to_string());
    if fatal {
        texts.push("config : Fatal errors found in configuration.".to_string());
    }
    Err(ConfigError::alerts(texts.into_iter().map(|t| (kw.line, t)).collect()))
}

/// `defaults from <parent>`, the one form of the line without a name.
fn unnamed(tokens: &[Token]) -> bool {
    matches!(tokens, [kw, from, _] if kw.text == "defaults" && from.text == "from")
}

/// The name on a `defaults` line, if it has one.
pub(crate) fn defaults_name(tokens: &[Token]) -> Option<&str> {
    Some(name(tokens)).filter(|n| !n.is_empty() && !unnamed(tokens))
}

/// The `defaults` section a proxy's or a `defaults` line names after `from` (empty when the line
/// ends there).
pub(crate) fn parent(tokens: &[Token]) -> Option<&str> {
    let at = if unnamed(tokens) { 1 } else { 2 };
    tokens.get(at).filter(|t| t.text == "from")?;
    Some(tokens.get(at + 1).map_or("", |t| t.text.as_str()))
}

fn name(tokens: &[Token]) -> &str {
    tokens.get(1).map_or("", |t| t.text.as_str())
}

impl Names {
    /// A `listen`, `frontend` or `backend` line.
    pub(crate) fn proxy(&mut self, kind: Kind, tokens: &[Token], kw: &Token) -> Result<(), ConfigError> {
        let name = name(tokens);
        let word = kw.text.as_str();
        if name.is_empty() {
            return stop(kw, vec![format!("config : parsing {{at}} : '{word}' expects an <id> argument")], false);
        }
        let new = kind.word();
        let mut texts = Vec::new();
        if let Some(c) = invalid_name_char(name) {
            texts.push(format!("config : parsing {{at}} : character '{c}' is not permitted in '{word}' name '{name}'."));
        }
        let same = self.proxies.get(name).map(|old| {
            (old, format!("config : Parsing {{at}}: {new} '{name}' has the same name as {} '{name}' declared at {{at:{}}}.", old.kind.word(), old.line))
        });
        if let Some((_, text)) = same.as_ref().filter(|(old, _)| kind.overlaps(old.kind)) {
            texts.push(text.clone());
        }
        // The only form that takes arguments is `<kw> <name> from <defaults>`.
        let extra = match tokens.get(2..).unwrap_or_default() {
            [] => None,
            [from, _, rest @ ..] if from.text == "from" => rest.first().map(|t| (t, false)),
            [word, ..] => Some((word, kind != Kind::Backend)),
        };
        if let Some((extra, address)) = extra {
            texts.push(if address {
                "config : parsing {at} : please use the 'bind' keyword for listening addresses.".to_string()
            } else {
                format!("config : parsing {{at}} : '{word}' cannot handle unexpected argument '{}'.", extra.text)
            });
            return stop(kw, texts, true);
        }
        if let Some((old, text)) = same {
            if old.kind == Kind::LogForward {
                texts.push(format!(
                    "config : Parsing {{at}}: {new} '{name}' has the same name as log forward section '{name}' declared at {{at:{}}}.",
                    old.line
                ));
            }
            texts.push(text + SINCE);
            return stop(kw, texts, false);
        }
        if let Some(old) = self.defaults.get(name) {
            texts.push(format!("config : Parsing {{at}}: {new} '{name}' has the same name as defaults '{name}' declared at {{at:{}}}.{SINCE}", old.line));
            return stop(kw, texts, false);
        }
        self.proxies.insert(name.to_string(), Seen { kind, line: kw.line });
        self.from(new, name, tokens, kw, texts)
    }

    /// A `defaults` line.
    pub(crate) fn defaults(&mut self, tokens: &[Token], kw: &Token) -> Result<(), ConfigError> {
        let Some(name) = defaults_name(tokens) else { return self.from("defaults", "", tokens, kw, Vec::new()) };
        // The one it replaces is no longer there to be named, not even by this line.
        let old = self.defaults.remove(name);
        if let Some(old) = old.as_ref().filter(|old| old.named) {
            return stop(
                kw,
                vec![format!(
                    "config : Parsing {{at}}: defaults '{name}' has the same name as another defaults section declared at {{at:{}}} which was explicitly referenced hence cannot be replaced. Please remove or rename one of the offending defaults section.",
                    old.line
                )],
                false,
            );
        }
        if let Some(old) = self.proxies.get(name) {
            let mut texts = Vec::new();
            if old.kind == Kind::LogForward {
                texts.push(format!("config : Parsing {{at}}: defaults '{name}' has the same name as log forward section '{name}' declared at {{at:{}}}.", old.line));
            }
            texts.push(format!("config : Parsing {{at}}: defaults '{name}' has the same name as {} '{name}' declared at {{at:{}}}.{SINCE}", old.kind.word(), old.line));
            return stop(kw, texts, false);
        }
        self.from("defaults", name, tokens, kw, Vec::new())?;
        self.defaults.insert(name.to_string(), Defaults { line: kw.line, replaced: old.map(|old| old.line), named: false });
        Ok(())
    }

    /// A `log-forward` line.
    pub(crate) fn log_forward(&mut self, tokens: &[Token], kw: &Token) -> Result<(), ConfigError> {
        let name = name(tokens);
        if name.is_empty() {
            return Ok(());
        }
        if let Some(old) = self.proxies.get(name) {
            let text = if old.kind == Kind::LogForward {
                format!("log-forward section '{name}' has the same name as another log-forward section declared at {{at:{}}}.", old.line)
            } else {
                format!("log forward section '{name}' has the same name as {} '{name}' declared at {{at:{}}}.", old.kind.word(), old.line)
            };
            return stop(kw, vec![format!("config : Parsing {{at}}: {text}")], true);
        }
        if let Some(old) = self.defaults.get(name) {
            warn::push(kw.line, WarnStyle::Bare, &format!(
                "config : Parsing {{at}}: log-forward section '{name}' has the same name as defaults '{name}' declared at {{at:{}}}. This is dangerous and will not be supported anymore in version 3.3.",
                old.line
            ));
        }
        self.proxies.insert(name.to_string(), Seen { kind: Kind::LogForward, line: kw.line });
        Ok(())
    }

    /// The `from <defaults>` of a section's line, `texts` being the alerts the line already has.
    fn from(&mut self, new: &str, name: &str, tokens: &[Token], kw: &Token, mut texts: Vec<String>) -> Result<(), ConfigError> {
        let Some(parent) = parent(tokens) else { return stop(kw, texts, true) };
        let Some(def) = self.defaults.get_mut(parent) else {
            texts.push(format!("config : parsing {{at}} : defaults section '{parent}' not found for {new} '{name}'."));
            return stop(kw, texts, false);
        };
        if let Some(first) = def.replaced {
            texts.push(format!(
                "config : parsing {{at}} : ambiguous defaults section name '{parent}' referenced by {new} '{name}' exists at least at {{at:{}}} and {{at:{first}}}.",
                def.line
            ));
        }
        if let Some(c) = invalid_name_char(parent) {
            texts.push(format!(
                "config : parsing {{at}} : character '{c}' is not permitted in defaults section name '{parent}' when designated by its name (section found at {{at:{}}}).",
                def.line
            ));
        }
        def.named = true;
        stop(kw, texts, true)
    }
}
