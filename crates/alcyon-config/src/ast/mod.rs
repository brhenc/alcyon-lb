// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
//
// HAProxy configuration parser, ported to Rust.
// Derived from HAProxy 1.0 - 3.5 by Willy Tarreau <willy@meta-x.org>.

#![allow(clippy::struct_excessive_bools)]

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, LazyLock, RwLock};
use std::time::Duration;

pub mod global;
pub use global::*;

pub mod spoe;
pub use spoe::*;

pub mod proxy;
pub use proxy::*;

pub mod server;
pub use server::*;

pub mod rules_tcp;
pub use rules_tcp::*;

pub mod rules_http;
pub use rules_http::*;

pub mod acl;
pub use acl::*;

pub mod stick;
pub use stick::*;

pub mod userlist;
pub use userlist::*;

pub mod forwarded;
pub use forwarded::*;

pub mod logging;
pub use logging::*;

pub mod checks;
pub use checks::*;

pub mod ring;
pub use ring::*;

pub mod resolvers;
pub use resolvers::*;
pub mod http_hardening;
pub use http_hardening::*;

pub mod crt_store;
pub use crt_store::*;
pub mod mailers;
pub use mailers::*;
pub mod peers;
pub use peers::*;

/// A parsed rule paired with the 1-based configuration line it was written on.
///
/// Using [`std::num::NonZeroU32`] eliminates the `line: 0` sentinel: a rule cannot be
/// constructed without a line, and the outer rule parser is the only place that wraps a
/// rule in `Located` from the directive keyword's line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Located<T> {
    /// 1-based configuration line the rule was written on.
    pub line: std::num::NonZeroU32,
    pub rule: T,
}

impl<T> Located<T> {
    #[must_use]
    pub const fn new(line: std::num::NonZeroU32, rule: T) -> Self {
        Self { line, rule }
    }

    /// Wraps `rule` with a 1-based `usize` line number, rejecting `0` or lines that
    /// overflow `u32`.
    ///
    /// # Errors
    /// Returns a [`crate::ConfigError`] when `line` is `0` or exceeds `u32::MAX`.
    pub fn at(line: usize, rule: T) -> Result<Self, crate::ConfigError> {
        let n = u32::try_from(line)
            .ok()
            .and_then(std::num::NonZeroU32::new)
            .ok_or_else(|| {
                crate::ConfigError::new(
                    line,
                    1,
                    format!("rule line number {line} is out of range (must be 1..={})", u32::MAX),
                )
            })?;
        Ok(Self { line: n, rule })
    }
}

impl<T> std::ops::Deref for Located<T> {
    type Target = T;

    #[inline]
    fn deref(&self) -> &T {
        &self.rule
    }
}

impl<T> std::ops::DerefMut for Located<T> {
    #[inline]
    fn deref_mut(&mut self) -> &mut T {
        &mut self.rule
    }
}

/// Full `HAProxy` configuration containing one or more proxy sections.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Config {
    /// Optional global settings.
    pub global: Option<GlobalSection>,
    /// Optional defaults settings.
    pub defaults: Option<DefaultsSection>,
    /// Every named `defaults` section, in the order they were written: `defaults_list` in
    /// `HAProxy`. Inheritance aside they hold nothing the proxies use, but `HAProxy` keeps
    /// them and checks the rules written in each as rules of that very section
    /// (`check_config_validity`), which is where a `track-sc` of a `defaults` is refused
    /// for want of the table it names -- a `defaults` can hold no `stick-table`.
    pub defaults_sections: Vec<DefaultsSection>,
    /// List of proxy listen sections in order of definition (`HAProxy` 1.0 style).
    pub listens: Vec<ListenSection>,
    /// List of frontend sections (`HAProxy` 1.1+ style).
    pub frontends: Vec<FrontendSection>,
    /// List of backend sections (`HAProxy` 1.1+ style).
    pub backends: Vec<BackendSection>,
    /// `ring` sections.
    pub rings: Vec<RingSection>,
    /// `log-forward` sections.
    pub log_forwards: Vec<LogForwardSection>,
    /// `log-profile` sections, in the order written.
    pub log_profiles: Vec<LogProfileSection>,
    /// `resolvers` sections, in the order written.
    pub resolvers: Vec<ResolversSection>,
    /// `crt-store` sections, in the order written.
    pub crt_stores: Vec<CrtStoreSection>,
    /// `mailers` sections, in the order written.
    pub mailers: Vec<MailersSection>,
    /// `peers` sections this process has a part in, in the order written.
    pub peers: Vec<PeersSection>,
    /// The `table` lines of all `peers` sections, dropped ones too.
    pub section_tables: Vec<SectionTable>,
    /// Every ACL and log-format sample expression in the proxy and defaults sections, in
    /// the order written. Empty for a configuration not built by the parser.
    pub sample_refs: Vec<SampleRef>,
    /// The first line that reads a map with a converter (`map(<file>)`, `map_beg(<file>)`,
    /// ...): an ACL's `-u -1` written after it is refused.
    pub first_map_line: Option<usize>,
    /// The `userlist` sections, in the order written.
    pub userlists: Vec<Userlist>,
    /// The proxy sections in the order they were written, as `(kind, index in its list)`.
    /// `HAProxy` numbers proxies in this order; empty for a configuration not built by the
    /// parser, which [`Config::proxy_ids`] then takes as listens, backends, frontends.
    pub proxy_order: Vec<(ProxyKind, usize)>,
    /// The line each section of `proxy_order` starts on, in the same order; empty when that is.
    pub proxy_lines: Vec<usize>,
    /// The `.warning` and `.notice` lines of the configuration (an `.alert` fails the
    /// parse), for the caller to print as `HAProxy` does while it loads.
    pub directive_messages: Vec<DirectiveMessage>,
    /// What `setenv`, `presetenv`, `unsetenv` and `resetenv` did, in order, for the caller
    /// to replay on the process environment ([`crate::env::apply_to_process`]) before it
    /// starts a thread: later `${VAR}` of the configuration already saw it, a child process
    /// has to.
    pub env_ops: Vec<crate::env::EnvOp>,
    /// Warnings of the proxy sections' keywords (`stats show-desc` without text), printed
    /// by the caller as `HAProxy` prints them while it loads.
    pub proxy_warnings: Vec<crate::ast::global::LoadWarning>,
    /// The `healthcheck <name>` sections, in the order written.
    pub healthchecks: Vec<crate::ast::HealthcheckSection>,
    /// The `http-hardening <name>` sections, in the order written.
    pub http_hardening_profiles: Vec<crate::ast::HttpHardeningProfile>,
}

/// A `.warning` or `.notice` directive that was in force.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirectiveMessage {
    /// `true` for `.warning`, `false` for `.notice`.
    pub warning: bool,
    /// 1-based line of the directive in the configuration text.
    pub line: usize,
    /// Its argument: empty when it has none.
    pub text: String,
}

/// Which list of [`Config`] a proxy section is in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProxyKind {
    /// `Config::listens`.
    Listen,
    /// `Config::frontends`.
    Frontend,
    /// `Config::backends`.
    Backend,
}

/// What [`Config::proxy_ids`] decides for one proxy section.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ProxyId {
    /// The proxy's numeric id: `iid` in `show stat`, `be_id` in `show servers state`,
    /// what `fe_id` and `be_id` read.
    pub iid: u32,
    /// Its position in the order the sections were written; `show stat` lists proxies in it.
    pub decl: u32,
    /// The section gave the id itself with `id` (`PR_O_FORCED_ID`).
    pub forced: bool,
}

/// The ids of every proxy section, by list and index.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ProxyIds {
    /// `Config::listens`.
    pub listens: Vec<ProxyId>,
    /// `Config::frontends`.
    pub frontends: Vec<ProxyId>,
    /// `Config::backends`.
    pub backends: Vec<ProxyId>,
    /// Next numeric id for dynamically added backends (`dynpx_next_id`).
    pub next_dyn_id: u32,
}

impl Config {
    /// The references `HAProxy` resolves once the whole configuration is read and refuses
    /// when they dangle: `default_backend`, `use_backend` and the table of a `track-sc`
    /// rule; and a backend of a mode its frontend cannot use. Run after the checks of the rules' expressions, which `HAProxy` makes while it
    /// parses and so reports first.
    ///
    /// # Errors
    /// The alerts for the first proxy in error, in [`ConfigError::alerts`].
    pub fn check_references(&self) -> Result<(), crate::error::ConfigError> {
        let order: Vec<(ProxyKind, usize)> = if self.proxy_order.is_empty() {
            (0..self.listens.len())
                .map(|i| (ProxyKind::Listen, i))
                .chain((0..self.frontends.len()).map(|i| (ProxyKind::Frontend, i)))
                .chain((0..self.backends.len()).map(|i| (ProxyKind::Backend, i)))
                .collect()
        } else {
            self.proxy_order.clone()
        };
        crate::parser::refs::validate_references(&order, &self.proxy_lines, &self.listens, &self.frontends, &self.backends, &self.defaults_sections, &self.mailers, &self.section_tables)
    }

    /// What `HAProxy` warns about once the whole configuration is read, in proxy order
    /// (`proxy_finalize`): a frontend with no `bind`, a proxy missing the timeouts it needs
    /// (`client` for a frontend side; `connect` and `server`, or `tunnel` in `tcp` mode, for a
    /// backend side with servers) and `tcp-check` rules no `option tcp-check` uses. Disabled
    /// proxies and modes other than `tcp` and `http` are skipped.
    #[must_use]
    pub fn check_warnings(&self) -> Vec<String> {
        use crate::ast::server::Mode;
        let order: Vec<(ProxyKind, usize)> = if self.proxy_order.is_empty() {
            (0..self.listens.len())
                .map(|i| (ProxyKind::Listen, i))
                .chain((0..self.backends.len()).map(|i| (ProxyKind::Backend, i)))
                .chain((0..self.frontends.len()).map(|i| (ProxyKind::Frontend, i)))
                .collect()
        } else {
            self.proxy_order.clone()
        };
        let mut out = Vec::new();
        for (kind, i) in order {
            // (type word, name, disabled, mode, has frontend cap, has servers, timeouts, unused tcp-check rules, has a cookie capture, incomplete email-alert)
            let (word, name, disabled, mode, fe, servers, t, unused_rules, cookie_capture, email_alert_incomplete, idle_close_on_response, http_pretend_keepalive) = match kind {
                ProxyKind::Listen => {
                    let l = &self.listens[i];
                    ("proxy", &l.name, l.disabled, l.mode, !l.binds.is_empty(), !l.servers.is_empty(), l.timeouts, !l.tcp_checks.is_empty() && !l.tcp_check, l.cookie_capture.is_some(), l.email_alert.is_set() && !l.email_alert.is_complete(), l.idle_close_on_response, l.http_pretend_keepalive.unwrap_or(false))
                }
                ProxyKind::Frontend => {
                    let f = &self.frontends[i];
                    ("frontend", &f.name, f.disabled, f.mode, !f.binds.is_empty(), false, f.timeouts, false, f.cookie_capture.is_some(), f.email_alert.is_set() && !f.email_alert.is_complete(), f.idle_close_on_response, f.http_pretend_keepalive.unwrap_or(false))
                }
                ProxyKind::Backend => {
                    let b = &self.backends[i];
                    ("backend", &b.name, b.disabled, b.mode, false, !b.servers.is_empty(), b.timeouts, !b.tcp_checks.is_empty() && !b.tcp_check, false, b.email_alert.is_set() && !b.email_alert.is_complete(), None, b.http_pretend_keepalive.unwrap_or(false))
                }
            };
            if disabled {
                continue;
            }
            let has_fe_cap = kind != ProxyKind::Backend;
            let has_be_cap = kind != ProxyKind::Frontend;
            if has_fe_cap && !fe {
                out.push(format!("{word} '{name}' has no 'bind' directive. Please declare it as a backend if this was intended."));
            }
            let set = |d: Option<std::time::Duration>| d.is_some_and(|d| !d.is_zero());
            if matches!(mode, Mode::Tcp | Mode::Http)
                && ((has_fe_cap && !set(t.client))
                    || (has_be_cap && servers && (!set(t.connect) || (!set(t.server) && (mode == Mode::Http || !set(t.tunnel))))))
            {
                out.push(format!(
                    "missing timeouts for {word} '{name}'.\n   | While not properly invalid, you will certainly encounter various problems\n   | with such a configuration. To fix this, please ensure that all following\n   | timeouts are set to a non-zero value: 'client', 'connect', 'server'."
                ));
            }
            let (http, tcp) = match kind {
                ProxyKind::Listen => (&self.listens[i].http_req_rules, &self.listens[i].tcp_req_content_rules),
                ProxyKind::Frontend => (&self.frontends[i].http_req_rules, &self.frontends[i].tcp_req_content_rules),
                ProxyKind::Backend => (&self.backends[i].http_req_rules, &self.backends[i].tcp_req_content_rules),
            };
            // Not HAProxy's: it asks the responder. A `deny if revoked` would let everyone in.
            if http.iter().any(|r| matches!(r.action, HttpReqAction::DoOcspRequest(_)))
                || tcp.iter().any(|r| matches!(r.action, TcpReqContentAction::DoOcspRequest(_)))
            {
                out.push(format!(
                    "{word} '{name}': 'do-ocsp-request' does not contact the OCSP responder in Alcyon: a client certificate that names one gets the status 'unknown', even when it is revoked."
                ));
            }
            if !matches!(mode, Mode::Http) && redirects_at(http) < http.len() {
                out.push(format!("'redirect' rules ignored for {word} '{name}' as they require HTTP mode."));
            }
            if unused_rules {
                out.push(format!("{word} '{name}' uses tcp-check rules without 'option tcp-check', so the rules are ignored."));
            }
            // A `capture cookie` only runs the HTTP cookie scan, which a non-HTTP proxy never
            // does (`proxy_finalize`, `src/proxy.c`): the capture is kept but warned of.
            if has_fe_cap && cookie_capture && !matches!(mode, Mode::Http) {
                out.push(format!("'capture' statement ignored for {word} '{name}' as it requires HTTP mode."));
            }
            // `option idle-close-on-response` only runs the HTTP idle-close path (`proxy_finalize`,
            // `src/proxy.c`): kept but warned of.
            if has_fe_cap && idle_close_on_response.unwrap_or(false) && !matches!(mode, Mode::Http) {
                out.push(format!("'option idle-close-on-response' ignored for {word} '{name}' as it requires HTTP mode."));
            }
            // `option http-pretend-keepalive` only rewrites the HTTP/1.1 server request, which
            // a non-HTTP proxy never sends: it is kept but warned of (`proxy_finalize`,
            // `src/proxy.c`).
            if has_be_cap && http_pretend_keepalive && !matches!(mode, Mode::Http) {
                out.push(format!("'option http-pretend-keepalive' ignored for {word} '{name}' as it requires HTTP mode."));
            }
            // An `email-alert` that is not complete (`from`, `mailers` and `to` all present)
            // is ignored and warned of (`proxy_finalize`, `src/proxy.c`).
            if email_alert_incomplete {
                out.push(format!(
                    "'email-alert' will be ignored for {word} '{name}' (the presence any of \
                     'email-alert from', 'email-alert level' 'email-alert mailers', \
                     'email-alert myhostname', or 'email-alert to' requires each of \
                     'email-alert from', 'email-alert mailers' and 'email-alert to' to be present)."
                ));
            }
        }
        // A `mailers` section that no complete `email-alert` references is dropped with a
        // warning (`cfg_parse_mailers` / `mailers` post-check): the reference is only counted
        // when the alert that names it is complete.
        for m in &self.mailers {
            if !self.mailers_referenced(&m.name) {
                out.push(format!("Removing incomplete section 'mailers {}'.", m.name));
            }
        }
        out
    }

    /// Whether a `mailers` section named `name` is referenced by at least one proxy's complete
    /// `email-alert` (an `email-alert mailers <name>` that also has `from` and `to`). `HAProxy`
    /// counts the section as used only in that case: an incomplete alert is dropped before the
    /// reference is resolved, so it leaves the section unreferenced.
    pub fn mailers_referenced(&self, name: &str) -> bool {
        self.listens
            .iter()
            .any(|l| l.email_alert.is_complete() && l.email_alert.mailers.as_deref() == Some(name))
            || self.frontends
                .iter()
                .any(|f| f.email_alert.is_complete() && f.email_alert.mailers.as_deref() == Some(name))
            || self.backends
                .iter()
                .any(|b| b.email_alert.is_complete() && b.email_alert.mailers.as_deref() == Some(name))
    }

    /// Numbers the proxies as `check_config_validity` does (`src/cfgparse.c`): the
    /// explicit `id`s are kept, and each other proxy, in the order written, takes the first
    /// id not in use from a counter that starts at 2 (1 is skipped unless asked for: "an
    /// historical bug" HAProxy keeps) and moves past the id it gave. Disabled proxies
    /// take a number too.
    #[must_use]
    pub fn proxy_ids(&self) -> ProxyIds {
        let total = self.listens.len() + self.frontends.len() + self.backends.len();
        let order: Vec<(ProxyKind, usize)> = if self.proxy_order.len() == total {
            self.proxy_order.clone()
        } else {
            (0..self.listens.len()).map(|i| (ProxyKind::Listen, i))
                .chain((0..self.backends.len()).map(|i| (ProxyKind::Backend, i)))
                .chain((0..self.frontends.len()).map(|i| (ProxyKind::Frontend, i)))
                .collect()
        };
        let explicit = |k: ProxyKind, i: usize| match k {
            ProxyKind::Listen => self.listens[i].id,
            ProxyKind::Frontend => self.frontends[i].id,
            ProxyKind::Backend => self.backends[i].id,
        };
        let mut used: std::collections::HashSet<u32> =
            order.iter().filter_map(|&(k, i)| explicit(k, i)).collect();
        let mut ids = ProxyIds {
            listens: vec![ProxyId::default(); self.listens.len()],
            frontends: vec![ProxyId::default(); self.frontends.len()],
            backends: vec![ProxyId::default(); self.backends.len()],
            next_dyn_id: 2,
        };
        let mut next = 2u32;
        for (decl, &(k, i)) in order.iter().enumerate() {
            let forced = explicit(k, i);
            let iid = forced.unwrap_or_else(|| {
                while used.contains(&next) {
                    next += 1;
                }
                used.insert(next);
                let iid = next;
                next += 1;
                iid
            });
            let slot = match k {
                ProxyKind::Listen => &mut ids.listens[i],
                ProxyKind::Frontend => &mut ids.frontends[i],
                ProxyKind::Backend => &mut ids.backends[i],
            };
            *slot = ProxyId { iid, decl: u32::try_from(decl).unwrap_or(u32::MAX), forced: forced.is_some() };
        }
        ids.next_dyn_id = next;
        ids
    }
}

/// The ids of the `count` servers of one backend, in order, as `server_get_next_id` gives
/// them (`src/server.c`): the explicit ones (`explicit`, as `(index, id)`) are kept, and each
/// other server takes the first id not in use from a counter on, which starts at 1 and moves one
/// on at every server, those with an explicit id too (`a id 4`, `b`, `c`: 4, 2, 3).
#[must_use]
pub fn server_puids(count: usize, explicit: &[(u32, u32)]) -> Vec<u32> {
    let used: std::collections::HashSet<u32> = explicit.iter().map(|e| e.1).collect();
    let mut next = 1u32;
    (0..count)
        .map(|i| {
            if let Some(e) = explicit.iter().find(|e| e.0 as usize == i) {
                next += 1;
                return e.1;
            }
            // What it takes is past every id it took before: only the explicit ones are in
            // the way, so the ones given are not kept (a backend can have 60,000 servers).
            while used.contains(&next) {
                next += 1;
            }
            next += 1;
            next - 1
        })
        .collect()
}

/// The ids of the listeners of one proxy, one per `bind`, in order, as `check_config_validity`
/// gives them (`src/cfgparse.c`) for a single thread: an explicit `id` is kept, and any other
/// listener takes the first id not in use from the one after the previous listener's.
#[must_use]
pub fn listener_ids(binds: &[BindConfig]) -> Vec<u32> {
    let mut used: std::collections::HashSet<u32> = binds.iter().filter_map(|b| b.id).collect();
    let mut ids: Vec<u32> = Vec::with_capacity(binds.len());
    for b in binds {
        let id = b.id.unwrap_or_else(|| {
            let mut next = ids.last().map_or(1, |p| p.saturating_add(1));
            while used.contains(&next) {
                next += 1;
            }
            used.insert(next);
            next
        });
        ids.push(id);
    }
    ids
}




