// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! Which ACLs a condition may name. `HAProxy` resolves each name while it reads the rule,
//! against the ACLs declared so far in the same proxy (an ACL of a `defaults` section, of
//! another proxy or declared further down is "no such ACL") and the predefined ones of
//! `default_acl_list` (`src/acl.c`). The parser keeps that scope here, as it walks the lines,
//! so that [`check_term`] can refuse the name in one place whatever the rule kind. The text
//! of the refusal depends on the rule, as in `HAProxy`; it is built from the line being read.

use std::cell::RefCell;

use super::{ConfigError, Token};
use crate::ast::global::WarnStyle;
use crate::ast::{AclCondition, AclOrigin};

const PREDEFINED: &[&str] = &[
    "TRUE", "FALSE", "LOCALHOST", "HTTP", "HTTP_1.0", "HTTP_1.1", "HTTP_2.0", "HTTP_3.0", "METH_CONNECT", "METH_DELETE",
    "METH_GET", "METH_HEAD", "METH_OPTIONS", "METH_POST", "METH_PUT", "METH_TRACE", "HTTP_URL_ABS", "HTTP_URL_SLASH",
    "HTTP_URL_STAR", "HTTP_CONTENT", "RDP_COOKIE", "REQ_CONTENT", "WAIT_END",
];

#[derive(Default)]
struct Scope {
    /// False outside `parse_str`: the condition parser is then called on its own (unit
    /// tests) and checks nothing.
    active: bool,
    /// Which parse this is ([`crate::ast::AclOrigin::load`]).
    load: u32,
    /// Each with the first keyword of its expressions that [`has_many_forms`].
    acls: Vec<(String, Option<String>)>,
    /// `frontend`, `backend` or `proxy` (a `listen`), and the proxy's name.
    kind: &'static str,
    proxy: String,
    /// The words of the line being read.
    line: Vec<String>,
    /// A `global` line above had `expose-experimental-directives`.
    experimental: bool,
    /// What the last `on-unreliable-rules` above says.
    unreliable: Unreliable,
}

/// How access rules that are easy to bypass are reported (`on-unreliable-rules`).
#[derive(Clone, Copy, Default)]
pub(crate) enum Unreliable {
    #[default]
    Notice,
    Warn,
    Ignore,
}

/// The predefined ACLs on the URL, with the keyword `default_acl_list` has for each.
const PREDEFINED_ON_URL: &[(&str, &str)] = &[("HTTP_URL_ABS", "url_reg"), ("HTTP_URL_SLASH", "url_beg"), ("HTTP_URL_STAR", "url")];

/// The keyword an ACL expression starts with: without arguments and converters.
fn keyword(expr: &str) -> &str {
    expr.split(['(', ',', ' ']).next().unwrap_or("")
}

/// Whether what `kw` matches has other forms that mean the same to a server (`%`-encoding,
/// case, `/./`): the fetches with `SMP_USE__MAY_ALIAS` and the ACL keywords made of them.
fn has_many_forms(kw: &str) -> bool {
    const FETCHES: &[&str] = &[
        "base", "base32", "base32+src", "baseq", "capture.req.uri", "path", "pathq", "query", "req.body_param", "url", "url32", "url32+src",
        "url_param", "urlp", "urlp_val",
    ];
    const MATCHES: &[&str] = &["beg", "dir", "dom", "end", "len", "reg", "sub"];
    FETCHES.contains(&kw)
        || kw.rsplit_once('_').is_some_and(|(fetch, m)| matches!(fetch, "base" | "path" | "url" | "urlp") && MATCHES.contains(&m))
}

thread_local! {
    static SCOPE: RefCell<Scope> = RefCell::new(Scope::default());
}

/// Starts a parse: the scope is active and empty.
pub(crate) fn begin() {
    static LOADS: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    let load = LOADS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    SCOPE.with(|s| *s.borrow_mut() = Scope { active: true, load, ..Scope::default() });
}

/// What identifies the ACL expressions written on `line` in the parse going on.
pub(crate) fn origin(line: usize) -> Option<AclOrigin> {
    SCOPE.with(|s| {
        let s = s.borrow();
        s.active.then_some(AclOrigin { load: s.load, line, nth: 0 })
    })
}

/// `expose-experimental-directives` was read: the experimental actions that follow are allowed.
pub(crate) fn allow_experimental() {
    SCOPE.with(|s| s.borrow_mut().experimental = true);
}

/// `on-unreliable-rules` was read: it is for the rules that follow.
pub(crate) fn set_unreliable(how: Unreliable) {
    SCOPE.with(|s| s.borrow_mut().unreliable = how);
}

/// Reports the access rule `http-request <action>` on `line` if a match on contents of many
/// equivalent forms makes its condition true (`acl_cond_find_positive_use`, `src/acl.c`).
pub(crate) fn report_unreliable(line: usize, action: &str, cond: &AclCondition) {
    let found = SCOPE.with(|s| {
        let s = s.borrow();
        let style = match s.unreliable {
            Unreliable::Notice => WarnStyle::Notice,
            Unreliable::Warn => WarnStyle::Spaced,
            Unreliable::Ignore => return None,
        };
        let what = cond.terms.iter().filter(|t| t.negated != cond.is_if).find_map(|t| {
            if let Some(expr) = t.name.strip_prefix("{ ") {
                return Some(keyword(expr)).filter(|kw| has_many_forms(kw)).map(|kw| format!("'{kw}'"));
            }
            // A declared one comes before the predefined one of its name.
            let kw = match s.acls.iter().find(|(name, _)| *name == t.name) {
                Some((_, kw)) => kw.as_deref(),
                None => PREDEFINED_ON_URL.iter().find(|(name, _)| *name == t.name).map(|(_, kw)| *kw),
            };
            kw.map(|kw| format!("'{kw}' (from ACL '{}')", t.name))
        });
        what.map(|what| (style, what))
    });
    let Some((style, what)) = found else { return };
    let at = if style == WarnStyle::Notice { "config : parsing {at} : " } else { "" };
    let word = if cond.is_if { "if" } else { "unless" };
    super::warn::push(
        line,
        style,
        &format!(
            "{at}'http-request {action}' applies when {what} matches a pattern, which may be bypassed since HTTP allows many equivalent \
             forms of a same request (case, %-encoding, '//', '/./', '/../', '\\', etc). Only rejecting what was not explicitly accepted \
             is reliable (e.g. 'http-request {action} unless <accepted>'). If this rule is only an extra filter, add 'no-warn' before \
             '{word}' to silence this warning. See 'Secure filtering of HTTP requests' in the configuration manual."
        ),
    );
}

/// Whether `expose-experimental-directives` has been read so far in this parse.
pub(crate) fn experimental_allowed() -> bool {
    SCOPE.with(|s| s.borrow().experimental)
}

/// Ends a parse.
pub(crate) fn end() {
    SCOPE.with(|s| *s.borrow_mut() = Scope::default());
}

/// Called for every line before it is parsed: a section header opens a new scope, any line is
/// remembered for the text of a refusal.
pub(crate) fn enter_line(tokens: &[Token]) {
    SCOPE.with(|s| {
        let mut s = s.borrow_mut();
        let kw = tokens.first().map_or("", |t| t.text.as_str());
        let kind = match kw {
            "frontend" => Some("frontend"),
            "backend" => Some("backend"),
            "listen" => Some("proxy"),
            "global" | "defaults" | "ring" | "userlist" | "peers" | "mailers" | "resolvers" | "http-errors" | "cache"
            | "program" | "log-forward" | "fcgi-app" | "crt-store" | "traces" | "acme" | "thread-group" => Some(""),
            _ => None,
        };
        if let Some(kind) = kind {
            s.acls.clear();
            s.kind = if kind.is_empty() { "proxy" } else { kind };
            s.proxy = if kind.is_empty() { String::new() } else { tokens.get(1).map(|t| t.text.clone()).unwrap_or_default() };
        }
        s.line = tokens.iter().map(|t| t.text.clone()).collect();
    });
}

/// Records an `acl` line that parsed.
pub(crate) fn declare(name: &str, expr: &str) {
    SCOPE.with(|s| {
        let mut s = s.borrow_mut();
        let kw = || Some(keyword(expr)).filter(|kw| has_many_forms(kw)).map(str::to_string);
        match s.acls.iter_mut().find(|(a, _)| a == name) {
            Some((_, first)) => *first = first.take().or_else(kw),
            None => s.acls.push((name.to_string(), kw())),
        }
    });
}

/// Refuses the ACL name `name` (a term of a condition, at `at`) if it is neither declared
/// before in this proxy nor predefined, with the text `HAProxy` gives for the rule being read.
pub(crate) fn check_term(name: &str, at: &Token) -> Result<(), ConfigError> {
    SCOPE.with(|s| {
        let s = s.borrow();
        if !s.active || PREDEFINED.contains(&name) || s.acls.iter().any(|(a, _)| a == name) {
            return Ok(());
        }
        let w = |i: usize| s.line.get(i).map_or("", String::as_str);
        let no = format!("no such ACL : '{name}'");
        let msg = match w(0) {
            "use_backend" | "use-server" => format!("error detected while parsing switching rule : {no}."),
            "tcp-request" | "tcp-response" => format!(
                "'{} {} {}' : error detected in {} '{}' while parsing 'if' condition : {no}",
                w(0),
                w(1),
                w(2),
                s.kind,
                s.proxy
            ),
            "http-request" | "http-response" | "http-after-response" if w(1) == "redirect" => format!(
                "error detected in {} '{}' while parsing '{} redirect' rule : error in condition: {no}.",
                s.kind,
                s.proxy,
                w(0)
            ),
            "redirect" => format!("error detected in {} '{}' while parsing redirect rule : error in condition: {no}.", s.kind, s.proxy),
            "http-request" | "http-response" | "http-after-response" => {
                format!("error detected while parsing an '{} {}' condition : {no}.", w(0), w(1))
            }
            // A stats rule is parsed as the proxy's own `http-request` rule, and worded so.
            "stats" if w(1) == "http-request" => {
                format!("error detected while parsing an 'http-request {}' condition : {no}.", w(2))
            }
            "stats" => format!("error detected while parsing a 'stats {}' rule : {no}.", w(1)),
            "monitor" => format!("error detected while parsing a 'monitor fail' condition : {no}."),
            "stick" => format!("'stick': error detected while parsing sticking condition : {no}."),
            "force-be-switch" => format!("'force-be-switch' : {no}."),
            kw => format!("error detected while parsing a '{kw}' rule : {no}."),
        };
        Err(ConfigError::new(at.line, at.col, msg))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_rule_without_a_text_of_its_own_gets_the_generic_one() {
        begin();
        let tok = |t: &str| Token { text: t.to_string(), line: 3, col: 1 };
        enter_line(&[tok("backend"), tok("b")]);
        enter_line(&[tok("some-rule"), tok("if"), tok("nosuch")]);
        let e = check_term("nosuch", &tok("nosuch")).unwrap_err();
        end();
        assert_eq!(e.message, "error detected while parsing a 'some-rule' rule : no such ACL : 'nosuch'.");
    }
}
