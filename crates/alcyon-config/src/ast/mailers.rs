// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
//
// `mailers` sections and the `email-alert` keywords of a proxy.
//
// `HAProxy` 3.5 has no built-in mail sender: a `mailers` section and a proxy's
// `email-alert` lines still load, but unless Lua mailers are loaded
// (`examples/lua/mailers.lua`) nothing is sent and a warning is printed at
// start-up. Alcyon has no Lua, so it stores what is parsed and applies the same
// checks and warnings, but sends no mail.

#![allow(clippy::struct_excessive_bools)]

#[allow(unused_imports)]
use super::*;

/// A single mailer entry inside a `mailers` section: `mailer <name> <addr>[:<port>]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mailer {
    /// Mailer name.
    pub name: String,
    /// Address and optional port, as written in the configuration.
    pub addr: String,
}

/// A `mailers` section: `mailers <name>` followed by `mailer` and
/// `timeout mail` lines.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MailersSection {
    /// Section name.
    pub name: String,
    /// The `mailer` entries declared in the section.
    pub mailers: Vec<Mailer>,
    /// The `timeout mail <time>` value, if declared.
    pub timeout_mail: Option<Duration>,
    /// Line number of the `mailers` section header, for error reporting.
    pub line: usize,
}

/// The `email-alert` setting of a proxy.
///
/// `email-alert` is only useful when all of `from`, `mailers` and `to` are
/// present; anything else is ignored with a warning, as `HAProxy` does.
///
/// Only the `mailers` name is retained (it is referenced at check time); the
/// other lines are recorded by presence only, since nothing in Alcyon reads
/// their values (no Lua mailers). Keeping this struct small matters: it is
/// embedded in `DefaultsSection`, which is embedded in `Config`, and the
/// `Arc<Config>` is allocated after the `-m` `RLIMIT_DATA` is applied.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct EmailAlert {
    /// The `email-alert mailers <name>` target, if declared.
    pub mailers: Option<String>,
    /// Whether `email-alert from <addr>` was declared.
    pub from: bool,
    /// Whether `email-alert to <addr>` was declared.
    pub to: bool,
    /// Whether `email-alert myhostname <name>` was declared.
    pub myhostname: bool,
    /// Whether `email-alert level <name>` was declared.
    pub level: bool,
}

impl EmailAlert {
    /// Whether at least one `email-alert` line was declared on this proxy.
    pub fn is_set(&self) -> bool {
        self.mailers.is_some() || self.from || self.to || self.myhostname || self.level
    }

    /// Whether all of `from`, `mailers` and `to` are present, as `HAProxy`
    /// requires for the `email-alert` setting to be used.
    pub fn is_complete(&self) -> bool {
        self.from && self.to && self.mailers.is_some()
    }
}
