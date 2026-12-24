// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
//! The names of the proxies, the `defaults` and the `log-forward` sections read so far, which
//! two sections cannot share (`cfg_parse_listen` in `src/cfgparse-listen.c`,
//! `cfg_parse_log_forward` in `src/log.c`).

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

fn refused(kw: &Token, texts: Vec<String>) -> Result<(), ConfigError> {
    let texts: Vec<_> = texts.into_iter().map(|t| (kw.line, format!("config : Parsing {{at}}: {t}"))).collect();
    if texts.is_empty() { Ok(()) } else { Err(ConfigError::alerts(texts)) }
}

fn name(tokens: &[Token]) -> &str {
    tokens.get(1).map_or("", |t| t.text.as_str())
}

impl Names {
    /// A `listen`, `frontend` or `backend` line.
    pub(crate) fn proxy(&mut self, kind: Kind, tokens: &[Token], kw: &Token) -> Result<(), ConfigError> {
        let name = name(tokens);
        if name.is_empty() {
            return Ok(()); // the header's own error
        }
        let new = kind.word();
        let mut texts = Vec::new();
        if let Some(old) = self.proxies.get(name) {
            let text = format!("{new} '{name}' has the same name as {} '{name}' declared at {{at:{}}}.", old.kind.word(), old.line);
            if kind.overlaps(old.kind) {
                texts.push(text.clone());
            }
            if old.kind == Kind::LogForward {
                texts.push(format!("{new} '{name}' has the same name as log forward section '{name}' declared at {{at:{}}}.", old.line));
            }
            texts.push(text + SINCE);
        } else if let Some(old) = self.defaults.get(name) {
            texts.push(format!("{new} '{name}' has the same name as defaults '{name}' declared at {{at:{}}}.{SINCE}", old.line));
        }
        refused(kw, texts)?;
        self.proxies.insert(name.to_string(), Seen { kind, line: kw.line });
        self.from(new, name, tokens.get(2..).unwrap_or_default(), kw)
    }

    /// A `defaults` line.
    pub(crate) fn defaults(&mut self, tokens: &[Token], kw: &Token) -> Result<(), ConfigError> {
        let name = name(tokens);
        if name.is_empty() {
            return Ok(());
        }
        // `defaults from <parent>` has no name.
        if name == "from" && tokens.len() == 3 {
            return self.from("defaults", "", &tokens[1..], kw);
        }
        let mut replaced = None;
        if let Some(old) = self.defaults.get(name) {
            if old.named {
                return refused(
                    kw,
                    vec![format!(
                        "defaults '{name}' has the same name as another defaults section declared at {{at:{}}} which was explicitly referenced hence cannot be replaced. Please remove or rename one of the offending defaults section.",
                        old.line
                    )],
                );
            }
            replaced = Some(old.line);
        }
        if let Some(old) = self.proxies.get(name) {
            let mut texts = Vec::new();
            if old.kind == Kind::LogForward {
                texts.push(format!("defaults '{name}' has the same name as log forward section '{name}' declared at {{at:{}}}.", old.line));
            }
            texts.push(format!("defaults '{name}' has the same name as {} '{name}' declared at {{at:{}}}.{SINCE}", old.kind.word(), old.line));
            return refused(kw, texts);
        }
        self.from("defaults", name, tokens.get(2..).unwrap_or_default(), kw)?;
        self.defaults.insert(name.to_string(), Defaults { line: kw.line, replaced, named: false });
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
            return refused(kw, vec![text]);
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

    /// The `from <defaults>` of a section's line, `rest` being what follows its name.
    fn from(&mut self, new: &str, name: &str, rest: &[Token], kw: &Token) -> Result<(), ConfigError> {
        let [from, parent] = rest else { return Ok(()) };
        if from.text != "from" {
            return Ok(());
        }
        let Some(def) = self.defaults.get_mut(&parent.text) else { return Ok(()) };
        if let Some(first) = def.replaced {
            return Err(ConfigError::new(
                kw.line,
                kw.col,
                format!(
                    "ambiguous defaults section name '{}' referenced by {new} '{name}' exists at least at {{at:{}}} and {{at:{first}}}.",
                    parent.text, def.line
                ),
            ));
        }
        def.named = true;
        Ok(())
    }
}
