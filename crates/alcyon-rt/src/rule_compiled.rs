// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! The expressions of the `http-request`, `http-response` and `http-after-response` rules,
//! compiled when the proxy is built: a rule's condition with its ACLs resolved, its sample
//! expression, its format's `%[...]`. `HAProxy` compiles them at load (`build_acl_cond`,
//! `sample_parse_expr`, `parse_logformat_string`); Alcyon looked each one up by its text, in a
//! per-thread map, on every request (S7, `docs/design/memory-2026-10-24.md` §1.3).
//!
//! What they render and evaluate to is what the text forms do (`eval_condition` in the tests
//! below and [`crate::engine`]'s `render_sample_format_into`); only the lookups are gone.

use alcyon_config::{AclCondition, HttpAfterResAction, HttpReqAction, HttpResAction, TcpReqConnAction, TcpReqContentAction, TcpReqSessionAction, TcpResAction};
use alcyon_sample::acls::AclRef;
use alcyon_sample::{Acls, Expr, Registry, SampleContext};

use crate::logfmt::{LogData, LogFormat, Part};
use crate::proxy::AclEvalResult;

/// One term of a [`Cond`].
#[derive(Debug, Clone)]
enum Term {
    /// `always_true` / `always_false`, and a term that names nothing and does not parse (false).
    Const(bool),
    /// One of the proxy's ACLs.
    Acl(AclRef),
    /// An anonymous ACL (`{ path_beg /x }`) or a bare expression.
    Expr(Box<Expr>),
}

/// Whether `fetch` reads the request's head, which a response rule has not got. The request's
/// timers need it too in `HAProxy`'s tables, and so are warned about, but answer all the same:
/// they read the stream.
fn reads_gone_request(fetch: &str) -> bool {
    !fetch.starts_with("req.timer.") && crate::rule_exprs::request_part(fetch, false).is_some()
}

/// A rule's condition, its terms resolved against the proxy's ACLs.
#[derive(Debug, Clone)]
pub struct Cond {
    is_if: bool,
    /// The alternatives (the runs of terms between `||`), each term with whether it is negated.
    suites: Vec<Vec<(bool, Term)>>,
}

impl Term {
    /// The expression behind the term, if it is not a constant.
    fn expr<'a>(&'a self, acls: &'a Acls) -> Option<&'a Expr> {
        match self {
            Term::Const(_) => None,
            Term::Acl(r) => acls.at(*r),
            Term::Expr(e) => Some(e),
        }
    }
}

impl Cond {
    /// `cond` with its names looked up in `acls` now, not at each
    /// request: `always_true`, `always_false`, then the ACL of that name, then the name as an
    /// expression.
    #[must_use]
    pub fn compile(cond: &AclCondition, acls: &Acls) -> Self {
        let mut braces = 0;
        let mut term = |name: &str| match name {
            "always_true" => Term::Const(true),
            "always_false" => Term::Const(false),
            name => {
                // The n-th `{ ... }` of the line is the n-th reference written there.
                let origin = cond.origin.filter(|_| name.starts_with('{')).map(|o| alcyon_config::AclOrigin { nth: braces, ..o });
                braces += usize::from(origin.is_some());
                acls.resolve(name).map_or_else(|| Expr::parse_at(name, origin).map_or(Term::Const(false), |e| Term::Expr(Box::new(e))), Term::Acl)
            }
        };
        let suites = cond.suites().map(|s| s.iter().map(|t| (t.negated, term(&t.name))).collect()).collect();
        Self { is_if: cond.is_if, suites }
    }

    /// Whether the condition holds, `acls` being the ones it was compiled with.
    #[must_use]
    pub fn eval(&self, ctx: &SampleContext, acls: &Acls, registry: &Registry) -> bool {
        crate::proxy::combine_suites(self.is_if, self.suites.iter().map(Vec::as_slice), |(negated, term)| {
            let res = match term {
                Term::Const(b) => *b,
                Term::Acl(r) => acls.at(*r).is_some_and(|e| e.eval(registry, ctx)),
                Term::Expr(e) => e.eval(registry, ctx),
            };
            if *negated ^ res {
                AclEvalResult::Matched
            } else {
                AclEvalResult::NotMatched
            }
        }) == AclEvalResult::Matched
    }
}

impl Cond {
    /// The condition as a response rule evaluates it: an expression that reads the request's
    /// head finds nothing there (`smp_prefetch_htx`, `src/http_fetch.c`, has no request to read
    /// in the response direction), so its term is false, and one line of an ACL with several is
    /// left out of it. Decided at load: the request path asks nothing.
    fn in_response(self, acls: &Acls) -> Self {
        let blind = |term: Term| {
            let Some(expr) = term.expr(acls) else { return term };
            let mut left = std::iter::once(expr).chain(&expr.alternates).filter(|e| !reads_gone_request(&e.fetch_name));
            if left.clone().count() == 1 + expr.alternates.len() {
                return term;
            }
            left.next().map_or(Term::Const(false), |first| {
                let mut seen = first.clone();
                seen.alternates = left.cloned().collect();
                Term::Expr(Box::new(seen))
            })
        };
        let suites = self.suites.into_iter().map(|s| s.into_iter().map(|(n, t)| (n, blind(t))).collect()).collect();
        Self { suites, ..self }
    }

    /// Whether a term reads the HTTP request.
    fn reads_http_head(&self, acls: &Acls) -> bool {
        self.suites.iter().flatten().any(|(_, term)| {
            term.expr(acls).is_some_and(|e| std::iter::once(e).chain(&e.alternates).any(crate::proxy::reads_http_head))
        })
    }

    /// [`Cond::eval`] for a `tcp-request content` rule, which may wait for more data
    /// (the payload-aware evaluation, `proxy::eval_expr_extended`).
    #[must_use]
    pub fn eval_extended(&self, ctx: &SampleContext, acls: &Acls, registry: &Registry, req_bytes: &[u8], can_wait: bool) -> AclEvalResult {
        self.eval_terms(acls, |e, negated| crate::proxy::eval_expr_extended(e, negated, registry, ctx, req_bytes, can_wait))
    }

    /// The condition combined as `acl_exec_cond` does, each term that resolves to an expression
    /// judged by `judge` (the expression and whether the term is negated). A term that names
    /// nothing is a miss that `!` turns into a hit.
    #[must_use]
    pub fn eval_terms(&self, acls: &Acls, mut judge: impl FnMut(&Expr, bool) -> AclEvalResult) -> AclEvalResult {
        crate::proxy::combine_suites(self.is_if, self.suites.iter().map(Vec::as_slice), |(negated, term)| {
            let hit = |b: bool| if *negated ^ b { AclEvalResult::Matched } else { AclEvalResult::NotMatched };
            match term {
                Term::Const(b) => hit(*b),
                Term::Acl(r) => acls.at(*r).map_or_else(|| hit(false), |e| judge(e, *negated)),
                Term::Expr(e) => judge(e, *negated),
            }
        })
    }
}

/// A rule's format (`set-header`, `add-header`, `set-var-fmt`), compiled by the `log-format`
/// compiler ([`LogFormat::compile_rule`], T455): `HAProxy` compiles it at load
/// (`parse_logformat_string`) and refuses what it does not know, which
/// [`crate::proxy_state::check_sample_refs`] does for Alcyon; what is left here has compiled.
#[derive(Debug, Clone, Default)]
pub struct Format {
    lf: Option<LogFormat>,
    /// The whole format when it is only text: written as it is.
    literal: Option<String>,
    /// The pieces of a format that is text and plain samples: rendered without the line
    /// renderer, as `HAProxy` does a header value (a sample written `%XX`-encoded when `http`).
    parts: Option<Vec<Part>>,
    http: bool,
    /// It has an alias, so it reads the context's names and addresses at least.
    alias: bool,
    /// It reads the stream's measures ([`LogFormat::needs_stream`]) / the request line.
    stream: bool,
    line: bool,
    /// How many back-references its text has ([`count_backrefs`]).
    backrefs: usize,
}

/// `exp_replace_count_backrefs` (`src/regex.c`): the `\0`..`\9` in a replacement. A backslash before
/// anything else is a plain character.
#[must_use]
pub fn count_backrefs(text: &str) -> usize {
    let (mut n, mut b) = (0, text.as_bytes());
    while let Some(at) = b.iter().position(|&c| c == b'\\') {
        b = &b[at + 1..];
        if let [b'0'..=b'9', rest @ ..] = b {
            n += 1;
            b = rest;
        }
    }
    n
}

/// What a format with only text and samples is given in place of the stream's data.
fn no_data() -> &'static LogData<'static> {
    static EMPTY: std::sync::LazyLock<LogData<'static>> = std::sync::LazyLock::new(LogData::default);
    &EMPTY
}

/// Some rule's format reads the request line (`%r`, `%HM`...), so every stream keeps it. Set
/// while the configuration is compiled, before a worker takes a connection. For the process: the
/// backend whose rules will run is not known when a stream begins.
static READS_REQUEST_LINE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Whether a stream must keep its request line for the rules.
#[inline]
pub fn reads_request_line() -> bool {
    READS_REQUEST_LINE.load(std::sync::atomic::Ordering::Relaxed)
}

fn note_request_line(line: bool) -> bool {
    if line {
        READS_REQUEST_LINE.store(true, std::sync::atomic::Ordering::Relaxed);
    }
    line
}

/// Runs `f` with what `ctx` holds of the stream for a format that reads its measures
/// ([`LogData::of_stream`]), with the request line when `line` (none without a request).
fn with_stream<R>(ctx: &SampleContext, line: bool, f: impl FnOnce(LogData) -> R) -> R {
    if line && ctx.req_method().is_some() {
        crate::engine::with_request_line(ctx, |l| f(LogData { request_line: Some(l), ..LogData::of_stream(ctx) }))
    } else {
        f(LogData::of_stream(ctx))
    }
}

impl Format {
    /// [`Format::compile`] that reports what would not render: the `use_backend` names it
    /// compiles refuse the load when they fail to parse, as `HAProxy` does.
    pub fn compile_checked(fmt: &str, http: bool) -> Result<Self, String> {
        let lf = LogFormat::compile_rule(fmt, crate::engine::sample_registry(), http)?;
        let literal = lf.literal();
        let alias = lf.has_alias();
        let stream = lf.needs_stream();
        let line = note_request_line(lf.uses_request_line());
        let parts = lf.parts().filter(|_| literal.is_none());
        Ok(Self { lf: Some(lf), literal, parts, http, alias, stream, line, backrefs: count_backrefs(fmt) })
    }

    /// `fmt` compiled; `http` is whether a sample is written `%XX`-encoded, as a header's or a
    /// path's value wants (`LOG_OPT_HTTP`). A format that does not compile renders nothing: the
    /// load refused it before.
    #[must_use]
    pub fn compile(fmt: &str, http: bool) -> Self {
        let lf = LogFormat::compile_rule(fmt, crate::engine::sample_registry(), http).ok();
        let literal = lf.as_ref().and_then(LogFormat::literal);
        let alias = lf.as_ref().is_some_and(LogFormat::has_alias);
        let stream = lf.as_ref().is_some_and(LogFormat::needs_stream);
        let line = note_request_line(lf.as_ref().is_some_and(LogFormat::uses_request_line));
        let parts = lf.as_ref().and_then(LogFormat::parts).filter(|_| literal.is_none());
        Self { lf, literal, parts, http, alias, stream, line, backrefs: count_backrefs(fmt) }
    }

    /// Rendered and appended to `out`. `data` is what the caller knows of the stream; without
    /// it a format that reads nothing of the stream but `ctx`'s names and addresses is rendered
    /// from `ctx` alone, and any other from what a stream that has just begun measured.
    pub fn render_into(&self, out: &mut String, ctx: &SampleContext, registry: &Registry, data: Option<&LogData>) {
        if let Some(text) = &self.literal {
            out.push_str(text);
            return;
        }
        if let (Some(parts), None) = (&self.parts, data) {
            let push = |out: &mut String, v: &str| if self.http { crate::engine::push_http_encoded(out, v) } else { out.push_str(v) };
            for part in parts {
                match part {
                    Part::Text(t) => out.push_str(t),
                    Part::Sample(e) => {
                        if let Some(smp) = e.eval_smp(registry, ctx) {
                            crate::engine::push_smp(out, &smp, &push);
                            alcyon_sample::spare::give_smp(smp);
                        }
                    }
                }
            }
            return;
        }
        let Some(lf) = &self.lf else { return };
        match data {
            Some(d) => lf.render_value_into(out, d, registry, ctx),
            None if self.stream => with_stream(ctx, self.line, |d| lf.render_value_into(out, &d, registry, ctx)),
            None if self.alias => lf.render_value_into(out, &LogData::of_context(ctx), registry, ctx),
            None => lf.render_value_into(out, no_data(), registry, ctx),
        }
    }

    /// [`Format::render_into`] of a response rule: `%ST` is `status`, the one the response has now.
    pub fn render_response_into(&self, out: &mut String, ctx: &SampleContext, registry: &Registry, status: u16) {
        if self.stream {
            with_stream(ctx, self.line, |d| self.render_into(out, ctx, registry, Some(&LogData { status: i64::from(status), ..d })));
        } else {
            self.render_into(out, ctx, registry, None);
        }
    }

    /// The replacement of a `replace-*` rule, rendered to `out` (of a response rule when `status` is
    /// given). False when the rewrite must fail: a sample added a back-reference or took one away,
    /// and only the configuration may name what the regex caught (T694).
    #[must_use]
    pub fn render_replacement(&self, out: &mut String, ctx: &SampleContext, registry: &Registry, status: Option<u16>) -> bool {
        match status {
            Some(status) => self.render_response_into(out, ctx, registry, status),
            None => self.render_into(out, ctx, registry, None),
        }
        self.literal.is_some() || count_backrefs(out) == self.backrefs
    }

    /// Whether the format reads the request line ([`LogFormat::uses_request_line`]).
    #[must_use]
    pub fn uses_request_line(&self) -> bool {
        self.line
    }

    /// Whether a sample of the format reads the HTTP request.
    fn reads_http_head(&self) -> bool {
        self.parts.iter().flatten().any(|p| matches!(p, Part::Sample(e) if crate::proxy::reads_http_head(e)))
    }

    /// Whether the format reads the stream's measures ([`LogFormat::needs_stream`]).
    #[must_use]
    pub fn needs_stream(&self) -> bool {
        self.stream
    }
}

/// The `lf-string` of a reply (`return`, `deny`, `tarpit`, `http-error`, `errorfiles`), cut at
/// load: the `hdr` lines it carries, then the body. The parser encodes them in one string,
/// `\0HDR:<name>: <format>\n` for each and `\0BODY:<format>` (or a bare format) for the body.
#[derive(Debug, Clone, Default)]
pub struct Reply {
    hdrs: Vec<(String, Format)>,
    body: Option<Format>,
}

/// Two replies are equal when they are the same one (a stop reason carries the rule's).
impl PartialEq for Reply {
    fn eq(&self, other: &Self) -> bool {
        std::ptr::eq(self, other)
    }
}

impl Eq for Reply {}

impl Reply {
    /// `lf_string` cut into its pieces, each format compiled.
    #[must_use]
    pub fn compile(lf_string: Option<&str>) -> Self {
        let mut reply = Self::default();
        let mut rest = lf_string.unwrap_or_default();
        while let Some(stripped) = rest.strip_prefix("\0HDR:") {
            let Some((line, r)) = stripped.split_once('\n') else { break };
            rest = r;
            if let Some((k, v)) = line.split_once(':') {
                reply.hdrs.push((k.to_string(), Format::compile(v, true)));
            }
        }
        if lf_string.is_some() {
            if let Some(b) = rest.strip_prefix("\0BODY:") {
                reply.body = Some(Format::compile(b, false));
            } else if !rest.starts_with('\0') {
                reply.body = Some(Format::compile(rest, false));
            }
        }
        reply
    }

    /// Whether the reply is the same for every request: its formats are only text.
    #[must_use]
    pub fn is_fixed(&self) -> bool {
        self.hdrs.iter().map(|(_, f)| f).chain(self.body.iter()).all(|f| f.literal.is_some())
    }

    /// Whether any of the reply's formats reads the stream's measures.
    #[must_use]
    pub fn needs_stream(&self) -> bool {
        self.hdrs.iter().map(|(_, f)| f).chain(self.body.iter()).any(Format::needs_stream)
    }

    /// Whether any of the reply's formats reads the request line.
    #[must_use]
    pub fn uses_request_line(&self) -> bool {
        self.hdrs.iter().map(|(_, f)| f).chain(self.body.iter()).any(Format::uses_request_line)
    }

    /// The `hdr` lines appended to `head` (`name: value\r\n`, a line whose value is empty
    /// left out) and the body to `body`, in that order, as the formats are evaluated. `data` is
    /// what the caller knows of the stream; the reply's `status` is the one `%ST` prints.
    pub fn render(&self, head: &mut String, body: &mut String, ctx: &SampleContext, registry: &Registry, status: u16, data: Option<&LogData>) {
        match data {
            Some(d) => self.render_with(head, body, ctx, registry, &LogData { status: i64::from(status), ..d.clone() }),
            None if self.needs_stream() => with_stream(ctx, self.uses_request_line(), |d| self.render_with(head, body, ctx, registry, &LogData { status: i64::from(status), ..d })),
            None => self.render_with(head, body, ctx, registry, &LogData { status: i64::from(status), ..LogData::of_context(ctx) }),
        }
    }

    fn render_with(&self, head: &mut String, body: &mut String, ctx: &SampleContext, registry: &Registry, data: &LogData) {
        for (k, f) in &self.hdrs {
            let mark = head.len();
            head.push_str(k);
            head.push_str(": ");
            let at = head.len();
            f.render_into(head, ctx, registry, Some(data));
            if head.len() == at {
                head.truncate(mark);
            } else {
                head.push_str("\r\n");
            }
        }
        if let Some(b) = &self.body {
            b.render_into(body, ctx, registry, Some(data));
        }
    }
}

/// The answer of a `return`, `deny` or `tarpit` that is the same bytes for every request, made
/// once when the configuration is loaded (T769): its `string` and `hdr` hold no sample and no
/// alias, or it is an `errorfile`, or the built-in page.
#[derive(Debug)]
pub struct FixedReply {
    /// The reply as [`crate::engine`] sends one: header names in lower case.
    pub wire: Vec<u8>,
    pub facts: crate::txn::ReplyFacts,
    /// The `tune.bufsize` it needs: one that does not fit is a 500. (0 for a page.)
    pub need: usize,
    /// The built-in page of this status: a page the proxies have for it goes first.
    pub built_in: Option<u16>,
}

/// The templates of a proxy's `http-error` / `errorfiles` replies, compiled.
#[must_use]
#[allow(clippy::implicit_hasher)]
pub fn reply_pages(pages: &std::collections::HashMap<u16, alcyon_config::ErrorPageSource>) -> std::collections::HashMap<u16, std::sync::Arc<Reply>> {
    pages
        .iter()
        .filter_map(|(status, page)| match page {
            alcyon_config::ErrorPageSource::Custom { lf_string, .. } => Some((*status, std::sync::Arc::new(Reply::compile(lf_string.as_deref())))),
            _ => None,
        })
        .collect()
}

/// A `force-persist` / `ignore-persist` rule, compiled (its condition resolved against the
/// proxy's ACLs). The two results are one bit each per request; which wins is the first rule
/// whose condition matches (`src/stream.c`).
#[derive(Debug, Clone)]
pub struct CompiledPersistRule {
    pub is_force: bool,
    pub cond: Cond,
}

/// A proxy's rule lists, compiled ([`crate::engine::Proxy::rules`]): one entry per rule of
/// each list, in its order.
#[derive(Debug, Clone, Default)]
pub struct Rules {
    pub http_req: Vec<Rule>,
    /// Where the `redirect` statements start in `http_req` (`alcyon_config::redirects_at`).
    pub redirects_at: usize,
    pub http_res: Vec<Rule>,
    pub http_after_res: Vec<Rule>,
    /// The `tcp-request connection|session|content` and `tcp-response content` rules, in the
    /// order of `Proxy::tcp_req_*_rules` and `Proxy::tcp_res_content_rules`.
    pub tcp_req_conn: Vec<Rule>,
    pub tcp_req_session: Vec<Rule>,
    pub tcp_req_content: Vec<Rule>,
    pub tcp_res_content: Vec<Rule>,
    /// The `stick` rules and `track-sc` of the old style (`Proxy::stick_rules`).
    pub stick: Vec<Rule>,
    /// `use_backend` and `use-server` rules (their conditions), and `force-be-switch` conditions.
    pub use_backend: Vec<Rule>,
    pub use_server: Vec<Rule>,
    pub force_be: Vec<Cond>,
    /// `force-persist` / `ignore-persist` rules, in order (the first matching rule wins).
    pub persist_rules: Vec<CompiledPersistRule>,
    /// `stats http-request` rules (`StatsConfig::http_req_rules`) and `stats admin` conditions.
    pub stats_http: Vec<Rule>,
    pub stats_admin: Vec<Option<Cond>>,
    /// The `http-error` / `errorfiles` templates of `Proxy::error_replies`, by status.
    pub reply_pages: std::collections::HashMap<u16, std::sync::Arc<Reply>>,
    /// Some response rule's format reads the stream's measures: the response context then
    /// carries the timers.
    pub res_stream: bool,
    /// Some `http-request` rule's format or expression reads a stream timer fetch: the
    /// http-request context then carries the timers (five clock reads, not free - T455).
    pub req_stream: bool,
    /// Some `tcp-request content` rule reads the HTTP request: a TCP proxy then parses it from
    /// the bytes received.
    pub tcp_req_http: bool,
    /// Some `http-response` or `http-after-response` rule sets or reads `StreamLog::log_level`
    /// (`set-log-level`, `do-log`).
    pub res_uses_log_level: bool,
    /// Some `http-response` rule sets task nice (`set-nice`).
    pub res_has_set_nice: bool,
}

impl Rules {
    /// The rules with `res_stream`, `req_stream` and `tcp_req_http` worked out from their formats,
    /// expressions and conditions, `acls` being the ones they were compiled with.
    #[must_use]
    pub fn finish(mut self, acls: &Acls) -> Self {
        self.tcp_req_http = self.tcp_req_content.iter().any(|r| {
            r.expr.as_ref().is_some_and(crate::proxy::reads_http_head)
                || r.fmt.as_ref().is_some_and(Format::reads_http_head)
                || r.cond.as_ref().is_some_and(|c| c.reads_http_head(acls))
        });
        let reads = |r: &Rule| {
            r.fmt.iter().chain(r.fmt2.iter()).any(Format::needs_stream)
                // A bare expression that is not a format: a `set-var` of a timer fetch
                // reads the stream's logs as well.
                || r.expr.as_ref().is_some_and(|e| crate::logfmt::STREAM_TIMER_FETCHES.contains(&e.fetch_name.as_str()))
                || r.reply.iter().chain(r.page.iter()).any(|p| p.needs_stream())
        };
        self.res_stream = self.http_res.iter().chain(&self.http_after_res).any(reads) || self.reply_pages.values().any(|p| p.needs_stream());
        self.req_stream = self.http_req.iter().any(reads);
        self
    }

    /// Records whether any `http-response` or `http-after-response` rule uses `set-log-level`,
    /// `do-log`, or `set-nice`, so response evaluation skips touching them when unused.
    #[must_use]
    pub fn with_res_actions(
        mut self,
        http_res: &[alcyon_config::Located<alcyon_config::HttpResRule>],
        http_after_res: &[alcyon_config::Located<alcyon_config::HttpAfterResRule>],
    ) -> Self {
        self.res_uses_log_level = http_res.iter().any(|r| {
            matches!(r.action, HttpResAction::SetLogLevel(_) | HttpResAction::DoLog)
        }) || http_after_res.iter().any(|r| {
            matches!(r.action, HttpAfterResAction::SetLogLevel(_) | HttpAfterResAction::DoLog)
        });
        self.res_has_set_nice = http_res
            .iter()
            .any(|r| matches!(r.action, HttpResAction::SetNice(_)));
        self
    }
}

/// What the pattern-file actions (`add-acl`, `del-acl`, `set-map`, `del-map`) do, resolved
/// at load: the reference they change -- the same object the CLI's `add acl` / `set map` /
/// `del acl` / `del map` commands change, from `alcyon_sample::patref` -- and the log-formats
/// of their key and, for `set-map`, value.
#[derive(Debug, Clone)]
pub struct PatOp {
    pub kind: PatOpKind,
    pub ref_: std::sync::Arc<alcyon_sample::patref::PatRef>,
    pub key: Format,
    pub value: Option<Format>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PatOpKind {
    AddAcl,
    DelAcl,
    DelMap,
    SetMap,
}

/// What one rule has compiled: its condition, its expression, its format.
#[derive(Debug, Clone, Default)]
pub struct Rule {
    pub cond: Option<Cond>,
    pub expr: Option<Expr>,
    /// A second expression of the rule: the `period` of a `set-bandwidth-limit`.
    pub expr2: Option<Box<Expr>>,
    pub fmt: Option<Format>,
    /// A second format of the rule: a `redirect`'s `set-cookie-fmt`.
    pub fmt2: Option<Format>,
    /// The `lf-string` of a `return`, `deny` or `tarpit` (the reply it builds), and the one of
    /// its `error_page` when that is a template.
    pub reply: Option<std::sync::Arc<Reply>>,
    pub page: Option<std::sync::Arc<Reply>>,
    /// What the rule answers when it is the same for every request.
    pub fixed: Option<std::sync::Arc<FixedReply>>,
    /// The variable of a `set-var`, `set-var-fmt` or `unset-var`, resolved to its number at
    /// load (T595): the request path looks up no name.
    pub var: Option<alcyon_sample::vars::VarRef>,
    /// The target server index of a `use-server` rule, resolved at load (T632): the request path
    /// looks up no server name.
    pub server: Option<usize>,
    /// What `add-acl`/`del-acl`/`set-map`/`del-map` changes, resolved at load (the reg-test
    /// `http-rules/acl_map_updates.vtc`): the request path writes through it and looks up no
    /// name. `None` when no reference by the rule's name is registered; as `HAProxy`, whose
    /// `pat_ref_lookup` finds nothing, the action then does nothing.
    /// Boxed: only these four actions set it, and the 192 bytes of a [`PatOp`] inline would
    /// grow every compiled rule (624 to 816 bytes); boxed, it stays at 624.
    pub pat: Option<Box<PatOp>>,
    /// Where [`Self::table_slot`] found the proxy a `track-sc` rule's `table` names.
    table: std::sync::OnceLock<usize>,
}

impl Rule {
    /// The variable `spec` (`name[,<cond>...]`) this rule names. A rule built without it (a
    /// test) resolves it here, by name.
    #[must_use]
    pub fn var(&self, spec: &str) -> std::borrow::Cow<'_, alcyon_sample::vars::VarRef> {
        match &self.var {
            Some(v) => std::borrow::Cow::Borrowed(v),
            None => std::borrow::Cow::Owned(alcyon_sample::vars::VarRef::resolve(spec)),
        }
    }

    /// The rule with its variable `spec` resolved.
    fn with_var(mut self, spec: &str) -> Self {
        self.var = Some(alcyon_sample::vars::VarRef::resolve(spec));
        self
    }

    fn new(cond: Option<&AclCondition>, acls: &Acls, expr: Option<&str>, fmt: Option<(&str, bool)>) -> Self {
        Self {
            cond: cond.map(|c| Cond::compile(c, acls)),
            expr: expr.and_then(|e| Expr::parse(e).ok()),
            expr2: None,
            fmt: fmt.map(|(f, http)| Format::compile(f, http)),
            fmt2: None,
            reply: None,
            page: None,
            fixed: None,
            var: None,
            server: None,
            pat: None,
            table: std::sync::OnceLock::new(),
        }
    }

    /// A `set-bandwidth-limit`: the expression of its limit and that of its period.
    fn bwlim(cond: Option<&AclCondition>, acls: &Acls, limit: Option<&alcyon_config::BwlimValue>, period: Option<&alcyon_config::BwlimValue>) -> Self {
        let expr2 = period.and_then(alcyon_config::BwlimValue::expr).and_then(|e| Expr::parse(e).ok()).map(Box::new);
        Self { expr2, ..Self::new(cond, acls, limit.and_then(alcyon_config::BwlimValue::expr), None) }
    }

    /// The rule with its condition as a response rule evaluates it ([`Cond::in_response`]).
    fn in_response(mut self, acls: &Acls) -> Self {
        self.cond = self.cond.map(|c| c.in_response(acls));
        self
    }

    /// The slot of the proxy whose table a `track-sc` rule names, `own` when it names none or
    /// one that is not there. The proxies are searched once; later one comparison confirms that
    /// the slot still has the name (a deleted backend leaves it).
    #[inline]
    #[must_use]
    pub fn table_slot(&self, name: Option<&str>, own: usize, proxies: &crate::table::Table) -> usize {
        let Some(name) = name else { return own };
        if let Some(&i) = self.table.get().filter(|&&i| proxies.get(i).is_some_and(|p| p.name == name)) {
            return i;
        }
        let Some(i) = proxies.iter().position(|p| p.name == name) else { return own };
        let _ = self.table.set(i);
        i
    }

    /// The rule with the reply its `lf-string` and `error_page` make.
    fn with_reply(mut self, lf_string: Option<&str>, page: Option<&alcyon_config::ErrorPageSource>) -> Self {
        self.reply = lf_string.map(|l| std::sync::Arc::new(Reply::compile(Some(l))));
        self.page = match page {
            Some(alcyon_config::ErrorPageSource::Custom { lf_string, .. }) => Some(std::sync::Arc::new(Reply::compile(lf_string.as_deref()))),
            _ => None,
        };
        self
    }

    /// The rule (after [`Self::with_reply`]) with the answer it gives with `status` made now, when
    /// no request changes it.
    fn with_fixed(mut self, status: u16, content_type: Option<&str>, page: Option<&alcyon_config::ErrorPageSource>) -> Self {
        let reply = self.reply.as_deref();
        self.fixed = match page {
            None if reply.is_none_or(Reply::is_fixed) => Some(crate::engine::fixed_reply(status, content_type, reply)),
            Some(alcyon_config::ErrorPageSource::Raw(bytes)) => Some(crate::engine::fixed_page(bytes, None)),
            Some(alcyon_config::ErrorPageSource::DefaultErrorfiles) => crate::engine::builtin_error_page(status).map(|p| crate::engine::fixed_page(p, Some(status))),
            // A format, or the empty answer of an `errorfiles` section without the status.
            _ => None,
        }
        .map(std::sync::Arc::new);
        self
    }

    /// The rule with `fmt` as its second format (rendered `%XX`-encoded, like a header's).
    fn with_fmt2(mut self, fmt: Option<&str>) -> Self {
        self.fmt2 = fmt.map(|f| Format::compile(f, true));
        self
    }

    /// The rule with its pattern-file action resolved (`pat: None` keeps it a no-op).
    fn with_pat(mut self, op: Option<PatOp>) -> Self {
        self.pat = op.map(Box::new);
        self
    }
}

/// The [`PatOp`] of a pattern-file action rule, or `None` when no reference answers the
/// file it names: `patref::lookup` first (stripping `file@`/`opt@` as `HAProxy`'s
/// `pat_ref_lookup` does), then the loading lookup, which creates a `virt@`/`opt@`
/// reference empty and reads a plain file that is on disk. The build runs before
/// `patref::scan_config`, so a file a later rule's converter would load is not
/// registered yet (C0228); a plain file that is not on disk still answers with `None`,
/// and the rule does nothing, as `HAProxy`'s action does.
fn pat_op(kind: PatOpKind, file: &str, key: &str, value: Option<&str>) -> Option<PatOp> {
    use alcyon_sample::patref::RefKind;
    let ref_ = match kind {
        PatOpKind::AddAcl | PatOpKind::DelAcl => patref::lookup(RefKind::Acl, file).or_else(|| patref::acl_file(file).ok()),
        PatOpKind::DelMap | PatOpKind::SetMap => {
            patref::lookup(RefKind::Map, file).or_else(|| patref::resolve_map(file, patref::MapKeys::Str, patref::MapVals::Str))
        }
    }?;
    Some(PatOp { kind, ref_, key: Format::compile(key, false), value: value.map(|v| Format::compile(v, false)) })
}

use alcyon_sample::patref;

/// The `http-request` rules', in their order.
#[must_use]
pub fn http_req(rules: &[alcyon_config::Located<alcyon_config::HttpReqRule>], acls: &Acls) -> Vec<Rule> {
    rules
        .iter()
        .map(|r| {
            if let HttpReqAction::SetBandwidthLimit { limit, period, .. } = &r.action {
                return Rule::bwlim(r.cond.as_ref(), acls, limit.as_ref(), period.as_ref());
            }
            let (expr, fmt) = match &r.action {
                HttpReqAction::Capture { expr, .. }
                | HttpReqAction::DoResolve(alcyon_config::ast::DoResolve { expr, .. })
                | HttpReqAction::SetVar { expr, .. }
                | HttpReqAction::TrackSc { expr, .. }
                | HttpReqAction::SetSrc { expr }
                | HttpReqAction::SetDst { expr }
                | HttpReqAction::SetSrcPort { expr }
                | HttpReqAction::SetDstPort { expr }
                | HttpReqAction::SetPriorityClass { expr }
                | HttpReqAction::SetPriorityOffset { expr }
                | HttpReqAction::SetRetries { value: alcyon_config::RetriesValue::Expr(expr) }
                | HttpReqAction::ScSetGpt0 { expr, .. }
                | HttpReqAction::ScAddGpc { expr, .. }
                | HttpReqAction::ScSetGpt { expr, .. }
                | HttpReqAction::Pause { expr: Some(expr), .. }
                | HttpReqAction::HeadersBin { expr, .. }
                | HttpReqAction::SetTimeout { timeout_val: expr, .. }
                | HttpReqAction::SetFcTos { expr }
                | HttpReqAction::SetBcTos { expr }
                | HttpReqAction::SetFcMark { expr }
                | HttpReqAction::SetBcMark { expr }
                | HttpReqAction::SetTos { expr }
                | HttpReqAction::SetMark { expr } => (Some(expr.as_str()), None),
                HttpReqAction::SetVarFmt { fmt, .. } => (None, Some((fmt.as_str(), false))),
                HttpReqAction::ReplaceHeader { repl, .. }
                | HttpReqAction::ReplaceValue { repl, .. }
                | HttpReqAction::ReplacePath { repl, .. }
                | HttpReqAction::ReplacePathq { repl, .. }
                | HttpReqAction::ReplaceUri { repl, .. } => (None, Some((repl.as_str(), true))),
                HttpReqAction::SetHeader { fmt, .. }
                | HttpReqAction::AddHeader { fmt, .. }
                | HttpReqAction::EarlyHint { fmt, .. }
                | HttpReqAction::SetPath { fmt }
                | HttpReqAction::SetPathq { fmt }
                | HttpReqAction::SetQuery { fmt }
                | HttpReqAction::SetUri { fmt }
                | HttpReqAction::SetMethod { fmt } => (None, Some((fmt.as_str(), true))),
                HttpReqAction::Redirect(rd) => (None, Some((rd.target.as_str(), true))),
                _ => (None, None),
            };
            let cookie = match &r.action {
                HttpReqAction::Redirect(alcyon_config::RedirectRule { cookie: Some(alcyon_config::RedirectCookie::SetFmt(f)), .. }) => Some(f.as_str()),
                _ => None,
            };
            let (lf, page) = match &r.action {
                HttpReqAction::Return { lf_string, error_page, .. }
                | HttpReqAction::Deny { lf_string, error_page, .. }
                | HttpReqAction::Tarpit { lf_string, error_page, .. } => (lf_string.as_deref(), error_page.as_ref()),
                _ => (None, None),
            };
            let rule = Rule::new(r.cond.as_ref(), acls, expr, fmt).with_fmt2(cookie).with_reply(lf, page);
            match &r.action {
                HttpReqAction::Return { status, content_type, error_page, .. } => rule.with_fixed(*status, content_type.as_deref(), error_page.as_ref()),
                HttpReqAction::Deny { deny_status, content_type, error_page, .. } => rule.with_fixed(deny_status.unwrap_or(403), content_type.as_deref(), error_page.as_ref()),
                HttpReqAction::Tarpit { deny_status, content_type, error_page, .. } => rule.with_fixed(deny_status.unwrap_or(500), content_type.as_deref(), error_page.as_ref()),
                HttpReqAction::SetVar { var_name, .. } | HttpReqAction::SetVarFmt { var_name, .. } | HttpReqAction::UnsetVar { var_name } => rule.with_var(var_name),
                HttpReqAction::AddAcl { file, key } => rule.with_pat(pat_op(PatOpKind::AddAcl, file, key, None)),
                HttpReqAction::DelAcl { file, key } => rule.with_pat(pat_op(PatOpKind::DelAcl, file, key, None)),
                HttpReqAction::DelMap { file, key } => rule.with_pat(pat_op(PatOpKind::DelMap, file, key, None)),
                HttpReqAction::SetMap { file, key, value } => rule.with_pat(pat_op(PatOpKind::SetMap, file, key, Some(value))),
                _ => rule,
            }
        })
        .collect()
}

/// What a response `set-header`/`add-header` compiles: the response rules keep their other
/// actions under names that start with a NUL (`\0set-var:<name>` and its expression, ...);
/// of those, `set-var` has an expression and `set-var-fmt` a format.
fn res_header(cond: Option<&AclCondition>, acls: &Acls, name: &str, fmt: &str) -> Rule {
    if let Some(spec) = name.strip_prefix("\0set-var:") {
        Rule::new(cond, acls, Some(fmt), None).with_var(spec)
    } else if name.starts_with("\0hdrs-bin:") {
        Rule::new(cond, acls, Some(fmt), None)
    } else if let Some(spec) = name.strip_prefix("\0set-var-fmt:") {
        Rule::new(cond, acls, None, Some((fmt, false))).with_var(spec)
    } else if name.starts_with("\0replace-header:") || name.starts_with("\0replace-value:") {
        // `<regex>\t<replacement>`: the replacement is a format.
        Rule::new(cond, acls, None, fmt.split_once('\t').map(|(_, repl)| (repl, true)))
    } else if !name.starts_with('\0') {
        Rule::new(cond, acls, None, Some((fmt, true)))
    } else {
        Rule::new(cond, acls, None, None)
    }
}

/// The `http-response` rules', in their order.
#[must_use]
pub fn http_res(rules: &[alcyon_config::Located<alcyon_config::HttpResRule>], acls: &Acls) -> Vec<Rule> {
    rules
        .iter()
        .map(|r| match &r.action {
            HttpResAction::SetHeader { name, fmt } | HttpResAction::AddHeader { name, fmt } => res_header(r.cond.as_ref(), acls, name, fmt),
            HttpResAction::TrackSc { expr, .. }
            | HttpResAction::ScSetGpt0 { expr, .. } | HttpResAction::ScAddGpc { expr, .. } | HttpResAction::ScSetGpt { expr, .. } => {
                Rule::new(r.cond.as_ref(), acls, Some(expr), None)
            }
            HttpResAction::Capture { expr, .. } | HttpResAction::Pause { expr: Some(expr), .. } => Rule::new(r.cond.as_ref(), acls, Some(expr), None),
            HttpResAction::SetBandwidthLimit { limit, period, .. } => Rule::bwlim(r.cond.as_ref(), acls, limit.as_ref(), period.as_ref()),
            HttpResAction::SetFcTos { expr } | HttpResAction::SetFcMark { expr } => Rule::new(r.cond.as_ref(), acls, Some(expr), None),
            // `set-timeout`: the rule's expression is the timeout value, evaluated at fire.
            HttpResAction::SetTimeout { timeout_val, .. } => Rule::new(r.cond.as_ref(), acls, Some(timeout_val), None),
            HttpResAction::Return { lf_string, error_page, .. }
            | HttpResAction::Deny { lf_string, error_page, .. } => Rule::new(r.cond.as_ref(), acls, None, None).with_reply(lf_string.as_deref(), error_page.as_ref()),
            HttpResAction::Redirect { location, cookie, .. } => {
                let cookie = match cookie {
                    Some(alcyon_config::RedirectCookie::SetFmt(f)) => Some(f.as_str()),
                    _ => None,
                };
                Rule::new(r.cond.as_ref(), acls, None, Some((location, true))).with_fmt2(cookie)
            }
            _ => Rule::new(r.cond.as_ref(), acls, None, None),
        })
        .map(|rule| rule.in_response(acls))
        .collect()
}

/// The `http-after-response` rules', in their order.
#[must_use]
pub fn http_after_res(rules: &[alcyon_config::Located<alcyon_config::HttpAfterResRule>], acls: &Acls) -> Vec<Rule> {
    rules
        .iter()
        .map(|r| match &r.action {
            HttpAfterResAction::SetHeader { name, fmt } | HttpAfterResAction::AddHeader { name, fmt } => res_header(r.cond.as_ref(), acls, name, fmt),
            HttpAfterResAction::Capture { expr, .. } => Rule::new(r.cond.as_ref(), acls, Some(expr), None),
            HttpAfterResAction::DelHeader { .. } => Rule::new(r.cond.as_ref(), acls, None, None),
            // `HAProxy` lists `del-acl`, `set-map` and `del-map` for `http-after-response`.
            HttpAfterResAction::SetMap { file, key, value } => Rule::new(r.cond.as_ref(), acls, None, None).with_pat(pat_op(PatOpKind::SetMap, file, key, Some(value))),
            HttpAfterResAction::DelMap { file, key } => Rule::new(r.cond.as_ref(), acls, None, None).with_pat(pat_op(PatOpKind::DelMap, file, key, None)),
            HttpAfterResAction::DelAcl { file, key } => Rule::new(r.cond.as_ref(), acls, None, None).with_pat(pat_op(PatOpKind::DelAcl, file, key, None)),
            // `do-log` and `set-log-level` carry no sample or pattern: the actions are read
            // from the AST at run time.
            HttpAfterResAction::DoLog | HttpAfterResAction::SetLogLevel(_) => {
                Rule::new(r.cond.as_ref(), acls, None, None)
            }
            // The stick-counter actions: the `sc-*` action itself is read from the AST at
            // run time; the three that carry a value compile that value as a sample, as the
            // `http-request` forms do.
            HttpAfterResAction::ScSetGpt0 { expr, .. }
            | HttpAfterResAction::ScAddGpc { expr, .. }
            | HttpAfterResAction::ScSetGpt { expr, .. } => Rule::new(r.cond.as_ref(), acls, Some(expr), None),
            HttpAfterResAction::ScIncGpc0 { .. }
            | HttpAfterResAction::ScIncGpc1 { .. }
            | HttpAfterResAction::ScIncGpc { .. } => Rule::new(r.cond.as_ref(), acls, None, None),
            // `set-vars-from-map` carries no sample or pattern: the action is read
            // from the AST at run time.
            HttpAfterResAction::SetVarsFromMap { .. } => Rule::new(r.cond.as_ref(), acls, None, None),
        })
        .map(|rule| rule.in_response(acls))
        .collect()
}

/// The `use_backend` rules', in their order: the condition.
pub fn use_backend(rules: &[alcyon_config::UseBackendRule], acls: &Acls) -> Result<Vec<Rule>, String> {
    let mut out = Vec::with_capacity(rules.len());
    for r in rules {
        // A name `HAProxy` builds per request (`process_switching_rules`, `src/stream.c`)
        // when it is a log-format: the rule renders it and looks the result up by name.
        // It must parse at load, as the expression `HAProxy` parses there.
        let fmt = r.backend.contains('%').then(|| Format::compile_checked(&r.backend, false)).transpose()?;
        let mut rule = Rule::new(r.cond.as_ref(), acls, None, None);
        rule.fmt = fmt;
        out.push(rule);
    }
    Ok(out)
}

thread_local! {
    static SERVER_NAME_LOOKUPS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// How many by-name server lookups this thread has made (debug builds only; always 0 in
/// release): a test reads it around requests to show that `use-server` names are resolved at
/// load (T632).
#[must_use]
pub fn server_name_lookups_on_this_thread() -> u64 {
    SERVER_NAME_LOOKUPS.with(std::cell::Cell::get)
}

/// The `use-server` rules', in their order: the condition and the resolved server index
/// (static name) or the log-format to build the name per request (dynamic name).
pub fn use_server(
    rules: &[alcyon_config::UseServerRule],
    acls: &Acls,
    servers: &[alcyon_config::ast::Server],
    section: &str,
    name: &str,
) -> Result<Vec<Rule>, String> {
    let mut out = Vec::with_capacity(rules.len());
    for r in rules {
        if r.server.contains('%') {
            // A log-format name: `HAProxy` builds it per request (`process_server_rules`,
            // `src/stream.c`) and looks the result up by name. It must parse at load, as the
            // expression `HAProxy` parses there; no static lookup here.
            let fmt = Format::compile_checked(&r.server, false)?;
            let mut rule = Rule::new(Some(&r.cond), acls, None, None);
            rule.fmt = Some(fmt);
            out.push(rule);
        } else {
            #[cfg(debug_assertions)]
            SERVER_NAME_LOOKUPS.with(|n| n.set(n.get() + 1));
            let idx = servers.iter().position(|s| s.id == r.server).ok_or_else(|| {
                format!("{section} '{name}' : unable to find server '{}' referenced in a 'use-server' rule.", r.server)
            })?;
            let mut rule = Rule::new(Some(&r.cond), acls, None, None);
            rule.server = Some(idx);
            out.push(rule);
        }
    }
    Ok(out)
}

/// The `force-be-switch` or `monitor fail` conditions, compiled.
#[must_use]
pub fn conds(conds: &[AclCondition], acls: &Acls) -> Vec<Cond> {
    conds.iter().map(|c| Cond::compile(c, acls)).collect()
}

/// The `force-persist` / `ignore-persist` rules, in order.
#[must_use]
pub fn persist_rules(rules: &[alcyon_config::PersistRule], acls: &Acls) -> Vec<CompiledPersistRule> {
    rules.iter().map(|r| CompiledPersistRule { is_force: r.is_force, cond: Cond::compile(&r.cond, acls) }).collect()
}

/// The `stick` rules', in their order: the condition, the key's expression.
#[must_use]
pub fn stick(rules: &[alcyon_config::StickRule], acls: &Acls) -> Vec<Rule> {
    rules.iter().map(|r| Rule::new(r.cond.as_ref(), acls, Some(&r.expr), None)).collect()
}

/// The `tcp-request connection` rules', in their order: the condition, and the expression of
/// `track-sc`, `set-src`, `set-dst` and their ports.
#[must_use]
pub fn tcp_req_conn(rules: &[alcyon_config::Located<alcyon_config::TcpReqConnRule>], acls: &Acls) -> Vec<Rule> {
    rules
        .iter()
        .map(|r| {
            let (expr, fmt) = match &r.action {
                TcpReqConnAction::TrackSc { expr, .. }
                | TcpReqConnAction::SetSrc { expr }
                | TcpReqConnAction::SetDst { expr }
                | TcpReqConnAction::SetSrcPort { expr }
                | TcpReqConnAction::SetDstPort { expr }
                | TcpReqConnAction::SetFcTos { expr }
                | TcpReqConnAction::SetFcMark { expr }
                | TcpReqConnAction::SetTos { expr }
                | TcpReqConnAction::SetMark { expr }
                | TcpReqConnAction::ScSetGpt0 { expr, .. }
                | TcpReqConnAction::ScAddGpc { expr, .. }
                | TcpReqConnAction::ScSetGpt { expr, .. }
                | TcpReqConnAction::SetVar { expr, .. } => (Some(expr.as_str()), None),
                TcpReqConnAction::SetVarFmt { fmt, .. } => (None, Some((fmt.as_str(), false))),
                _ => (None, None),
            };
            let rule = Rule::new(r.cond.as_ref(), acls, expr, fmt);
            match &r.action {
                TcpReqConnAction::SetVar { var_name, .. } | TcpReqConnAction::SetVarFmt { var_name, .. } | TcpReqConnAction::UnsetVar { var_name } => rule.with_var(var_name),
                _ => rule,
            }
        })
        .collect()
}

/// The `tcp-request session` rules', in their order.
#[must_use]
pub fn tcp_req_session(rules: &[alcyon_config::Located<alcyon_config::TcpReqSessionRule>], acls: &Acls) -> Vec<Rule> {
    rules
        .iter()
        .map(|r| {
            let (expr, fmt) = match &r.action {
                TcpReqSessionAction::TrackSc { expr, .. }
                | TcpReqSessionAction::SetVar { expr, .. }
                | TcpReqSessionAction::SetSrc { expr }
                | TcpReqSessionAction::SetDst { expr }
                | TcpReqSessionAction::SetSrcPort { expr }
                | TcpReqSessionAction::SetDstPort { expr }
                | TcpReqSessionAction::ScSetGpt0 { expr, .. }
                | TcpReqSessionAction::ScAddGpc { expr, .. }
                | TcpReqSessionAction::ScSetGpt { expr, .. }
                | TcpReqSessionAction::SetFcTos { expr }
                | TcpReqSessionAction::SetFcMark { expr }
                | TcpReqSessionAction::SetTos { expr }
                | TcpReqSessionAction::SetMark { expr } => (Some(expr.as_str()), None),
                TcpReqSessionAction::SetVarFmt { fmt, .. } => (None, Some((fmt.as_str(), false))),
                _ => (None, None),
            };
            let rule = Rule::new(r.cond.as_ref(), acls, expr, fmt);
            match &r.action {
                TcpReqSessionAction::SetVar { var_name, .. } | TcpReqSessionAction::SetVarFmt { var_name, .. } | TcpReqSessionAction::UnsetVar { var_name } => rule.with_var(var_name),
                _ => rule,
            }
        })
        .collect()
}

/// The `tcp-request content` rules', in their order.
#[must_use]
pub fn tcp_req_content(rules: &[alcyon_config::Located<alcyon_config::TcpReqContentRule>], acls: &Acls) -> Vec<Rule> {
    rules
        .iter()
        .map(|r| {
            if let TcpReqContentAction::SetBandwidthLimit { limit, period, .. } = &r.action {
                return Rule::bwlim(r.cond.as_ref(), acls, limit.as_ref(), period.as_ref());
            }
            let (expr, fmt) = match &r.action {
                TcpReqContentAction::TrackSc { expr, .. }
                | TcpReqContentAction::SetVar { expr, .. }
                | TcpReqContentAction::DoResolve(alcyon_config::ast::DoResolve { expr, .. })
                | TcpReqContentAction::SetSrc { expr }
                | TcpReqContentAction::SetDst { expr }
                | TcpReqContentAction::SetSrcPort { expr }
                | TcpReqContentAction::SetDstPort { expr }
                | TcpReqContentAction::Capture { expr, .. }
                | TcpReqContentAction::ScSetGpt0 { expr, .. }
                | TcpReqContentAction::ScAddGpc { expr, .. }
                | TcpReqContentAction::ScSetGpt { expr, .. }
                | TcpReqContentAction::SetFcTos { expr }
                | TcpReqContentAction::SetFcMark { expr }
                | TcpReqContentAction::SetTos { expr }
                | TcpReqContentAction::SetMark { expr }
                | TcpReqContentAction::SetBcTos { expr }
                | TcpReqContentAction::SetBcMark { expr }
                | TcpReqContentAction::SetPriorityClass { expr }
                | TcpReqContentAction::SetPriorityOffset { expr }
                | TcpReqContentAction::SetRetries { value: alcyon_config::RetriesValue::Expr(expr) } => (Some(expr.as_str()), None),
                TcpReqContentAction::SetVarFmt { fmt, .. } => (None, Some((fmt.as_str(), false))),
                _ => (None, None),
            };
            let rule = Rule::new(r.cond.as_ref(), acls, expr, fmt);
            match &r.action {
                TcpReqContentAction::SetVar { var_name, .. } | TcpReqContentAction::SetVarFmt { var_name, .. } | TcpReqContentAction::UnsetVar { var_name } => rule.with_var(var_name),
                _ => rule,
            }
        })
        .collect()
}

/// The `tcp-response content` rules', in their order.
#[must_use]
pub fn tcp_res_content(rules: &[alcyon_config::Located<alcyon_config::TcpResContentRule>], acls: &Acls) -> Vec<Rule> {
    rules
        .iter()
        .map(|r| match &r.action {
            TcpResAction::SetVar { expr, var_name } => Rule::new(r.cond.as_ref(), acls, Some(expr), None).with_var(var_name),
            TcpResAction::SetVarFmt { fmt, var_name } => Rule::new(r.cond.as_ref(), acls, None, Some((fmt, false))).with_var(var_name),
            TcpResAction::UnsetVar { var_name } => Rule::new(r.cond.as_ref(), acls, None, None).with_var(var_name),
            // The value is compiled once, as `tcp_req_content` does for its twins.
            TcpResAction::ScSetGpt0 { expr, .. }
            | TcpResAction::ScAddGpc { expr, .. }
            | TcpResAction::ScSetGpt { expr, .. }
            | TcpResAction::SetFcTos { expr }
            | TcpResAction::SetFcMark { expr }
            | TcpResAction::SetTos { expr }
            | TcpResAction::SetMark { expr } => Rule::new(r.cond.as_ref(), acls, Some(expr), None),
            _ => Rule::new(r.cond.as_ref(), acls, None, None),
        })
        .map(|rule| rule.in_response(acls))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A condition evaluated from its text, each name looked up when it is reached.
    fn eval_condition(
        cond: &alcyon_config::AclCondition,
        ctx: &SampleContext,
        acls: &alcyon_sample::Acls,
        registry: &Registry,
    ) -> bool {
        crate::proxy::combine_suites(cond.is_if, cond.suites(), |term| {
            let term_res = if term.name == "always_true" {
                true
            } else if term.name == "always_false" {
                false
            } else if let Some(expr) = acls.get(&term.name) {
                expr.eval(registry, ctx)
            } else {
                Expr::cached(&term.name).is_ok_and(|expr| expr.eval(registry, ctx))
            };
            if term.negated ^ term_res {
                crate::proxy::AclEvalResult::Matched
            } else {
                crate::proxy::AclEvalResult::NotMatched
            }
        }) == crate::proxy::AclEvalResult::Matched
    }

    use alcyon_config::AclTerm;

    #[test]
    fn a_condition_says_whether_it_reads_the_request() {
        let acls = Acls::compile([("p", "path /u"), ("s", "src 127.0.0.1")]);
        for (name, reads) in [("always_true", false), ("p", true), ("s", false), ("{ path /u }", true), ("{ src 127.0.0.1 }", false)] {
            let cond = AclCondition { origin: None, is_if: true, terms: vec![AclTerm { negated: false, name: name.to_string() }] };
            assert_eq!(Cond::compile(&cond, &acls).reads_http_head(&acls), reads, "{name}");
        }
    }

    /// A compiled condition holds when its text does (`eval_condition`, which looks each term
    /// up per request).
    #[test]
    fn conditions_hold_as_their_text_does() {
        let acls = Acls::compile([("yes", "always_true"), ("no", "always_false")]);
        let registry = crate::engine::sample_registry();
        let ctx = SampleContext::default();
        let cases: &[&[(bool, &str)]] = &[
            &[(false, "always_true")],
            &[(true, "always_true")],
            &[(false, "always_false")],
            &[(false, "yes"), (true, "no")],
            &[(false, "no"), (false, AclCondition::OR), (false, "yes")],
            &[(false, "yes"), (false, AclCondition::OR)],
            &[(false, "TRUE")],
            &[(true, "FALSE")],
            &[(false, "{ always_true }")],
            &[(false, "not an expression(")],
            &[(true, "not an expression(")],
            &[],
        ];
        for is_if in [true, false] {
            for terms in cases {
                let cond = AclCondition { origin: None, is_if, terms: terms.iter().map(|&(negated, name)| AclTerm { negated, name: name.to_string() }).collect() };
                let text = eval_condition(&cond, &ctx, &acls, registry);
                assert_eq!(Cond::compile(&cond, &acls).eval(&ctx, &acls, registry), text, "{cond:?}");
            }
        }
    }

    /// A constant term (`always_true`, `always_false`) is decided without the judge, the way
    /// [`Cond::eval`] decides it; an expression term goes to the judge with its negation.
    #[test]
    fn eval_terms_decides_constant_terms_itself() {
        let acls = Acls::compile([]);
        let cases: &[(&[(bool, &str)], AclEvalResult)] = &[
            (&[(false, "always_true")], AclEvalResult::Matched),
            (&[(true, "always_true")], AclEvalResult::NotMatched),
            (&[(false, "always_false")], AclEvalResult::NotMatched),
            (&[(true, "always_false")], AclEvalResult::Matched),
        ];
        for &(terms, want) in cases {
            let cond = AclCondition { origin: None, is_if: true, terms: terms.iter().map(|&(negated, name)| AclTerm { negated, name: name.to_string() }).collect() };
            let got = Cond::compile(&cond, &acls).eval_terms(&acls, |_, _| panic!("a constant needs no judge"));
            assert_eq!(got, want, "{terms:?}");
        }
        let cond = AclCondition { origin: None, is_if: true, terms: vec![AclTerm { negated: true, name: "src 1.2.3.4".to_string() }] };
        let mut seen = None;
        let got = Cond::compile(&cond, &acls).eval_terms(&acls, |_, negated| {
            seen = Some(negated);
            AclEvalResult::MissingData
        });
        assert_eq!((got, seen), (AclEvalResult::MissingData, Some(true)));
    }

    /// Two replies are equal only when they are the same reply.
    #[test]
    fn a_reply_equals_only_itself() {
        let a = Reply::compile(Some("x"));
        let b = Reply::compile(Some("x"));
        assert!(a == a);
        assert!(a != b);
    }

    /// A compiled format renders what the old text renderer did, for the formats that
    /// renderer knew (`render_sample_format_into`): samples, the address and name aliases.
    #[test]
    fn formats_render_as_their_text_does() {
        let registry = crate::engine::sample_registry();
        let ctx = SampleContext::default();
        let formats = ["", "plain", "%[str(a)]", "a%[str(x)]b%[str(y)]c", "%[str(a),concat([x])]", "%%", "%ci:%cp-%[str(b)]", "%fi:%fp", "\u{e9}%[str(\u{fc} x)]"];
        for http in [false, true] {
            for fmt in formats {
                let mut text = String::new();
                crate::engine::render_sample_format_into(&mut text, fmt, &ctx, registry, http);
                let mut compiled = String::new();
                Format::compile(fmt, http).render_into(&mut compiled, &ctx, registry, None);
                assert_eq!(compiled, text, "{fmt:?} (http {http})");
            }
        }
    }

    /// A format of text and plain samples is rendered by its own pieces; the line renderer gives
    /// the same text for it, whichever way the sample is written (T455).
    #[test]
    fn the_piecewise_renderer_writes_what_the_line_renderer_does() {
        let registry = crate::engine::sample_registry();
        let ctx = SampleContext::default();
        let formats = [
            "x%[str(a)]y",
            "%[str(a b)]",
            "%[int(5)]-%[int(-3)]",
            "%[str(caf\u{e9})]",
            "%[str(a%b)]",
            "%[str(abc),upper]%[str()]z",
            "%[str(a),hex]",
            "%[bool(true)]",
            "%[ipv4(1.2.3.4)] %[ipv6(::1)]",
            "100%%",
            "%[str(a)]%%[b]",
        ];
        for http in [false, true] {
            for fmt in formats {
                let piecewise = Format::compile(fmt, http);
                assert!(piecewise.parts.is_some() || piecewise.literal.is_some(), "{fmt:?} is not piecewise");
                let mut fast = String::new();
                piecewise.render_into(&mut fast, &ctx, registry, None);
                let mut line = String::new();
                LogFormat::compile_rule(fmt, registry, http).expect("compiles").render_value_into(&mut line, &LogData::default(), registry, &ctx);
                assert_eq!(fast, line, "{fmt:?} (http {http})");
            }
        }
    }
}

#[cfg(test)]
mod var_ref_tests {
    use super::Rule;

    /// A rule compiled from the configuration carries its variable resolved; one built
    /// without it (as unit tests build rules) resolves it on demand, to the same variable.
    #[test]
    fn a_rule_without_a_resolved_variable_resolves_it_by_name() {
        let bare = Rule::default();
        let compiled = Rule::default().with_var("txn.p,ifnotset");
        assert_eq!(bare.var("txn.p,ifnotset").name(), compiled.var("txn.p,ifnotset").name());
        assert!(matches!(bare.var("txn.p"), std::borrow::Cow::Owned(_)));
        assert!(matches!(compiled.var("txn.p,ifnotset"), std::borrow::Cow::Borrowed(_)));
    }
}
