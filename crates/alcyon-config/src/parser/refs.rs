// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
//! References to other proxies that `HAProxy` resolves when the configuration loads
//! (`check_config_validity`, `src/cfgparse.c`): `default_backend`, `use_backend` and the
//! table a `track-sc` rule names. A name that matches nothing is an alert and the load fails;
//! left unchecked, Alcyon would send the request to the default backend, or to the proxy itself,
//! as if the rule had not matched (T274 A).

use super::ConfigError;
use crate::ast::{
    BackendSection, DefaultsSection, FrontendSection, HttpReqAction, HttpReqRule, HttpResAction, HttpResRule, ListenSection, Located, MailersSection,
    Mode, ProxyKind,
    TcpReqConnAction, TcpReqConnRule, TcpReqContentAction, TcpReqContentRule, TcpReqSessionAction, TcpReqSessionRule, UseBackendRule,
};

/// What the checks read of one proxy, whatever its kind.
struct View<'a> {
    name: &'a str,
    /// What `HAProxy` calls the section (`proxy_type_str`).
    kind: &'static str,
    mode: Mode,
    /// The line the section starts on.
    line: usize,
    disabled: bool,
    /// A listen or a backend can be the target of `use_backend`.
    is_backend: bool,
    default_backend: Option<&'a str>,
    use_backends: &'a [UseBackendRule],
    /// The `track-sc<N>` rules: the counter, the `table` written if any, and the line.
    tracks: Vec<(u8, Option<&'a str>, Option<u32>)>,
    has_table: bool,
    /// The `email-alert mailers <name>` reference, if any.
    email_alert_mailers: Option<&'a str>,
    /// Whether the proxy's `email-alert` is complete (`from`, `mailers` and `to` present).
    /// Incomplete alerts are dropped by `HAProxy` before the mailers reference is resolved,
    /// so they never produce the "unable to find mailers" alert.
    email_alert_complete: bool,
    /// The names this proxy declares with `filter bwlim-*`.
    bwlim_filters: Vec<&'a str>,
    /// The filter names its `set-bandwidth-limit` rules reference, in rule order.
    bwlim_refs: Vec<&'a str>,
}

impl View<'_> {
    /// Whether this proxy may name `be`: the same mode, or `tcp` to `http`, which upgrades the
    /// connection (`proxy_finalize`).
    fn can_use(&self, be: &View<'_>) -> bool {
        self.mode == be.mode || (self.mode == Mode::Tcp && be.mode == Mode::Http)
    }

    /// The alert for a backend this proxy may not name; `{at:<line>}` stands for `file:line`.
    fn incompatible(&self, be: &View<'_>, how: &str) -> String {
        format!(
            "{} {} '{}' ({{at:{}}}) tries to use incompatible {} {} '{}' ({{at:{}}}) {how} (see 'mode').",
            mode_str(self.mode), self.kind, self.name, self.line, mode_str(be.mode), be.kind, be.name, be.line
        )
    }
}

/// What this alert calls a mode: `HAProxy` prints `syslog` for `mode log` here.
fn mode_str(mode: Mode) -> &'static str {
    if mode == Mode::Log { "syslog" } else { mode.name() }
}

fn tracks<'a>(
    conn: &'a [Located<TcpReqConnRule>],
    session: &'a [Located<TcpReqSessionRule>],
    content: &'a [Located<TcpReqContentRule>],
    http: &'a [Located<HttpReqRule>],
    http_res: &'a [Located<HttpResRule>],
) -> Vec<(u8, Option<&'a str>, Option<u32>)> {
    // The line tells a rule written here from a copy of one written in a `defaults`, which
    // the `defaults` is answerable for. A `tcp-request connection` or `session` rule keeps
    // no line of its own, and so is never taken for a copy.
    let mut out = Vec::new();
    for r in conn {
        match &r.action {
            TcpReqConnAction::TrackSc { slot, table, .. } => out.push((*slot, table.as_deref(), None)),
            _ => {}
        }
    }
    for r in session {
        match &r.action {
            TcpReqSessionAction::TrackSc { slot, table, .. } => out.push((*slot, table.as_deref(), None)),
            _ => {}
        }
    }
    for r in content {
        match &r.action {
            TcpReqContentAction::TrackSc { slot, table, .. } => out.push((*slot, table.as_deref(), Some(r.line.get()))),
            _ => {}
        }
    }
    for r in http {
        match &r.action {
            HttpReqAction::TrackSc { slot, table, .. } => out.push((*slot, table.as_deref(), Some(r.line.get()))),
            _ => {}
        }
    }
    for r in http_res {
        match &r.action {
            HttpResAction::TrackSc { slot, table, .. } => out.push((*slot, table.as_deref(), Some(r.line.get()))),
            _ => {}
        }
    }
    out
}

/// The `set-bandwidth-limit` filter names a rule list references, in order.
fn bwlim_refs<'a>(
    content: &'a [Located<TcpReqContentRule>],
    http: &'a [Located<HttpReqRule>],
    http_res: &'a [Located<HttpResRule>],
) -> Vec<&'a str> {
    let mut out = Vec::new();
    for r in content {
        if let TcpReqContentAction::SetBandwidthLimit { name, .. } = &r.action {
            out.push(name.as_str());
        }
    }
    for r in http {
        if let HttpReqAction::SetBandwidthLimit { name, .. } = &r.action {
            out.push(name.as_str());
        }
    }
    for r in http_res {
        if let HttpResAction::SetBandwidthLimit { name, .. } = &r.action {
            out.push(name.as_str());
        }
    }
    out
}

/// The alerts `HAProxy` prints for the first proxy (in the order of the file) that refers to
/// something that does not exist: its `default_backend`, then each `use_backend` rule, then
/// each `track-sc` table, then each `set-bandwidth-limit` filter. A disabled proxy is not
/// checked, and `HAProxy` stops at the first proxy in error.
///
/// The `defaults` sections come first, whatever the proxies did: `check_config_validity`
/// walks `defaults_list` before it walks the proxies, and every one of them is answered for
/// -- a `defaults` in error does not stop the others, nor the proxies. `HAProxy` keeps the
/// rules of a `defaults` in the section and has the proxies that inherit it hold a
/// reference to it (`proxy_ref_defaults`), so a rule written in a `defaults` is reported
/// there and never again in the section which inherited a copy of it; `inherited` is what
/// tells the copies apart, by the line each was written on.
pub(crate) fn validate_references(
    order: &[(ProxyKind, usize)],
    lines: &[usize],
    listens: &[ListenSection],
    frontends: &[FrontendSection],
    backends: &[BackendSection],
    defaults: &[DefaultsSection],
    mailers: &[MailersSection],
    tables: &[crate::ast::SectionTable],
) -> Result<(), ConfigError> {
    let views: Vec<View<'_>> = order
        .iter()
        .enumerate()
        .filter_map(|(n, &(kind, i))| {
            let line = lines.get(n).copied().unwrap_or_default();
            Some(match kind {
                ProxyKind::Listen => {
                    let p = listens.get(i)?;
                    View {
                        name: &p.name,
                        kind: "proxy",
                        mode: p.mode,
                        line,
                        disabled: p.disabled,
                        is_backend: true,
                        default_backend: p.default_backend.as_deref(),
                        use_backends: &p.use_backends,
                        tracks: tracks(&p.tcp_req_conn_rules, &p.tcp_req_session_rules, &p.tcp_req_content_rules, &p.http_req_rules, &p.http_res_rules),
                        has_table: p.stick_table.is_some(),
                        email_alert_mailers: p.email_alert.mailers.as_deref(),
                        email_alert_complete: p.email_alert.is_complete(),
                        bwlim_filters: p.bwlim_filters.iter().map(|f| f.name.as_str()).collect(),
                        bwlim_refs: bwlim_refs(&p.tcp_req_content_rules, &p.http_req_rules, &p.http_res_rules),
                    }
                }
                ProxyKind::Frontend => {
                    let p = frontends.get(i)?;
                    View {
                        name: &p.name,
                        kind: "frontend",
                        mode: p.mode,
                        line,
                        disabled: p.disabled,
                        is_backend: false,
                        default_backend: p.default_backend.as_deref(),
                        use_backends: &p.use_backends,
                        tracks: tracks(&p.tcp_req_conn_rules, &p.tcp_req_session_rules, &p.tcp_req_content_rules, &p.http_req_rules, &p.http_res_rules),
                        has_table: p.stick_table.is_some(),
                        email_alert_mailers: p.email_alert.mailers.as_deref(),
                        email_alert_complete: p.email_alert.is_complete(),
                        bwlim_filters: p.bwlim_filters.iter().map(|f| f.name.as_str()).collect(),
                        bwlim_refs: bwlim_refs(&p.tcp_req_content_rules, &p.http_req_rules, &p.http_res_rules),
                    }
                }
                ProxyKind::Backend => {
                    let p = backends.get(i)?;
                    View {
                        name: &p.name,
                        kind: "backend",
                        mode: p.mode,
                        line,
                        disabled: p.disabled,
                        is_backend: true,
                        default_backend: None,
                        use_backends: &[],
                        tracks: tracks(&[], &[], &p.tcp_req_content_rules, &p.http_req_rules, &p.http_res_rules),
                        has_table: p.stick_table.is_some(),
                        email_alert_mailers: p.email_alert.mailers.as_deref(),
                        email_alert_complete: p.email_alert.is_complete(),
                        bwlim_filters: p.bwlim_filters.iter().map(|f| f.name.as_str()).collect(),
                        bwlim_refs: bwlim_refs(&p.tcp_req_content_rules, &p.http_req_rules, &p.http_res_rules),
                    }
                }
            })
        })
        .collect();
    let backend = |n: &str| views.iter().find(|v| v.is_backend && v.name == n);
    let table_exists = |n: &str| views.iter().any(|v| v.has_table && v.name == n) || tables.iter().any(|t| t.name == n);
    let mailers_exists = |n: &str| mailers.iter().any(|m| m.name == n);

    // The `defaults` sections, in the order they were written. None of them can hold a
    // `stick-table` (`stick-table` is refused in a `defaults`), so a `track-sc` naming no
    // table there names a table that cannot exist; one naming `table <name>` is looked up
    // among the proxies' tables, as everywhere else.
    let mut alerts: Vec<(usize, String)> = Vec::new();
    let mut inherited: Vec<(u32, u8)> = Vec::new();
    for d in defaults {
        // An anonymous `defaults` takes no rule at all, which the parse itself refuses.
        let Some(name) = d.name.as_deref() else { continue };
        // A `defaults` cannot inherit another one that defines rules (the parse refuses it),
        // so every rule seen here was written in this section.
        for (n, table, line) in tracks(&d.tcp_req_conn_rules, &d.tcp_req_session_rules, &d.tcp_req_content_rules, &d.http_req_rules, &d.http_res_rules) {
            if let Some(l) = line {
                inherited.push((l, n));
            }
            let missing = match table {
                None => Some(name),
                Some(t) if !table_exists(t) => Some(t),
                Some(_) => None,
            };
            if let Some(t) = missing {
                alerts.push((0, format!("Proxy '{name}': unable to find table '{t}' referenced by track-sc{n}.")));
            }
        }
    }

    for v in views.iter().filter(|v| !v.disabled) {
        let mut proxy_alerts: Vec<(usize, String)> = Vec::new();
        if let Some(d) = v.default_backend {
            match backend(d) {
                None => proxy_alerts.push((0, format!("Proxy '{}': unable to find required default_backend: '{d}'.", v.name))),
                Some(be) if !v.can_use(be) => proxy_alerts.push((0, v.incompatible(be, "as its default backend"))),
                Some(_) => {}
            }
        }
        for r in v.use_backends.iter().filter(|r| !r.backend.contains('%')) {
            match backend(&r.backend) {
                None => proxy_alerts.push((0, format!("Proxy '{}': unable to find required use_backend: '{}'.", v.name, r.backend))),
                Some(be) if !v.can_use(be) => proxy_alerts.push((0, v.incompatible(be, "in a 'use_backend' rule"))),
                Some(_) => {}
            }
        }
        // `email-alert mailers <name>`: the reference is resolved only for a complete alert;
        // an incomplete one is already warned about (and dropped) by `check_warnings`.
        if v.email_alert_complete {
            if let Some(m) = v.email_alert_mailers.filter(|m| !mailers_exists(m)) {
                proxy_alerts.push((0, format!("Proxy '{}': unable to find mailers '{}'.", v.name, m)));
            }
        }
        for &(n, table, line) in &v.tracks {
            // Written in a `defaults`, which was answered for above: `HAProxy` holds the
            // rule there, and the proxy only references it.
            if line.is_some_and(|l| inherited.contains(&(l, n))) {
                continue;
            }
            let t = table.unwrap_or(v.name);
            if !table_exists(t) {
                proxy_alerts.push((0, format!("Proxy '{}': unable to find table '{t}' referenced by track-sc{n}.", v.name)));
            }
        }
        for name in &v.bwlim_refs {
            if !v.bwlim_filters.contains(name) {
                proxy_alerts.push((0, format!("Proxy '{}': unable to find bwlim filter '{name}' referenced by set-bandwidth-limit rule.", v.name)));
                break;
            }
        }
        if !proxy_alerts.is_empty() {
            alerts.extend(proxy_alerts);
            return Err(ConfigError::alerts(alerts));
        }
    }
    if !alerts.is_empty() {
        return Err(ConfigError::alerts(alerts));
    }
    Ok(())
}
