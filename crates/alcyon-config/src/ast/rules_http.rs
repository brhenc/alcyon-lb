// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
#![allow(clippy::struct_excessive_bools)]

#[allow(unused_imports)]
use super::*;
use std::cell::RefCell;

/// What a `*-headers-bin` action does with the list it is given, and for `del-headers-bin`
/// how a name of the list is matched against the headers (`-m str|beg|end|sub`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeadersBinOp {
    Set,
    Add,
    DelStr,
    DelBeg,
    DelEnd,
    DelSub,
}

impl HeadersBinOp {
    /// The word of the action in the configuration.
    #[must_use]
    pub const fn keyword(self) -> &'static str {
        match self {
            Self::Set => "set-headers-bin",
            Self::Add => "add-headers-bin",
            Self::DelStr | Self::DelBeg | Self::DelEnd | Self::DelSub => "del-headers-bin",
        }
    }

    const fn code(self) -> &'static str {
        match self {
            Self::Set => "set",
            Self::Add => "add",
            Self::DelStr => "str",
            Self::DelBeg => "beg",
            Self::DelEnd => "end",
            Self::DelSub => "sub",
        }
    }

    /// The `-m` word of a `del-headers-bin`, `None` for a method it does not take.
    #[must_use]
    pub fn del_from_match(m: &str) -> Option<Self> {
        match m {
            "str" => Some(Self::DelStr),
            "beg" => Some(Self::DelBeg),
            "end" => Some(Self::DelEnd),
            "sub" => Some(Self::DelSub),
            _ => None,
        }
    }

    /// `http-response` and `http-after-response` carry the action as a header action named
    /// `"\0hdrs-bin:<op>:<prefix>"` whose format is the sample expression.
    #[must_use]
    pub fn encode_name(self, prefix: &str) -> String {
        format!("\0hdrs-bin:{}:{prefix}", self.code())
    }

    /// The operation and the prefix of a name made by [`Self::encode_name`].
    #[must_use]
    pub fn decode_name(name: &str) -> Option<(Self, &str)> {
        let (op, prefix) = name.strip_prefix("\0hdrs-bin:")?.split_once(':')?;
        let op = match op {
            "set" => Self::Set,
            "add" => Self::Add,
            m => Self::del_from_match(m)?,
        };
        Some((op, prefix))
    }
}

/// Modern HTTP-request action.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HttpReqAction {
    /// `track-sc<n> <fetch> [table <name>]`: the slot, the fetch, the table.
    TrackSc {
        slot: u8,
        expr: String,
        table: Option<String>,
    },
    Return {
        status: u16,
        content_type: Option<String>,
        lf_string: Option<String>,
        /// `default-errorfiles`/`errorfile`/`errorfiles`: use the proxy's configured
        /// error page for `status` instead of the dummy/templated body above.
        error_page: Option<ErrorPageSource>,
    },
    Deny {
        deny_status: Option<u16>,
        /// Templated response payload, same encoding as `Return::content_type`.
        content_type: Option<String>,
        /// Templated response payload, same encoding as `Return::lf_string`.
        lf_string: Option<String>,
        /// `default-errorfiles`/`errorfile`/`errorfiles`: use the proxy's configured
        /// error page for the deny status instead of the templated body above. `HAProxy`
        /// implies this when `deny` carries no body argument at all (or only
        /// `deny_status`), so the parser sets it in that case too.
        error_page: Option<ErrorPageSource>,
    },
    /// Holds the request for `timeout tarpit` (`timeout connect` when unset), then answers
    /// as `Deny` does, with status 500 unless given.
    Tarpit {
        deny_status: Option<u16>,
        content_type: Option<String>,
        lf_string: Option<String>,
        error_page: Option<ErrorPageSource>,
    },
    Allow,
    /// `use-service prometheus-exporter`: the request is answered with the metrics page and
    /// no later rule runs (T368). The `scope`, `no-maint` and `extra-counters` query
    /// parameters are read from the request URI at run time.
    UseServicePrometheus,
    /// `reject`: the connection is closed with no response (a stream of an HTTP/2
    /// connection is reset with `ENHANCE_YOUR_CALM`).
    Reject,
    /// `silent-drop`: the client is not told (no FIN, an RST that does not reach it).
    SilentDrop,
    /// `silent-drop rst-ttl <1-255>`: the RST is sent with that TTL (`SilentDrop` is a TTL of 1).
    SilentDropTtl(u8),
    SetHeader {
        name: String,
        fmt: String,
    },
    AddHeader {
        name: String,
        fmt: String,
    },
    DelHeader {
        name: String,
    },
    /// `early-hint <name> <fmt>`: while the request is still being processed, send a
    /// `103 Early Hints` interim response to the client carrying the header `<name>:
    /// <value>`, where `<value>` is the log-format string `fmt` evaluated on the request.
    /// A run of unconditional `early-hint` rules shares one 103; the run ends (and the 103
    /// is sent) with the next rule that is not an unconditional `early-hint` (e.g. the
    /// `set-header`/`deny` between two hints, or any conditional rule).
    EarlyHint {
        name: String,
        fmt: String,
    },
    /// `add-headers-bin`, `set-headers-bin` and `del-headers-bin <sample> [prefix <p> | -m <m>]`:
    /// `expr` yields a varint-encoded header list, `prefix` (add/set) keeps the names that
    /// start with it.
    HeadersBin {
        op: HeadersBinOp,
        expr: String,
        prefix: String,
    },
    ReplaceHeader {
        name: String,
        regex: String,
        repl: String,
    },
    ReplaceValue {
        name: String,
        regex: String,
        repl: String,
    },
    SetPath {
        fmt: String,
    },
    ReplacePath {
        regex: String,
        repl: String,
    },
    SetPathq {
        fmt: String,
    },
    ReplacePathq {
        regex: String,
        repl: String,
    },
    ReplaceUri {
        regex: String,
        repl: String,
    },
    SetQuery {
        fmt: String,
    },
    SetUri {
        fmt: String,
    },
    SetMethod {
        fmt: String,
    },
    SetSrc {
        expr: String,
    },
    SetDst {
        expr: String,
    },
    /// Rewrites the port of the stream's source (`src`).
    SetSrcPort {
        expr: String,
    },
    /// Rewrites the port of the stream's destination (`dst`), which a server without a
    /// port connects to.
    SetDstPort {
        expr: String,
    },
    /// `set-priority-class <expr>`: the stream's queue class, clamped to +-2047.
    SetPriorityClass {
        expr: String,
    },
    /// `set-priority-offset <expr>`: the stream's queue offset, clamped to +-524287.
    SetPriorityOffset {
        expr: String,
    },
    /// Replaces the stream's retry budget.
    SetRetries {
        value: RetriesValue,
    },
    /// `set-bandwidth-limit <name> [limit <size>] [period <time>]`: throttle this stream
    /// through the `filter bwlim-*` named `name`; each of `limit` and `period` omitted
    /// takes the filter's `default-limit` / `default-period` (period in ms).
    SetBandwidthLimit {
        name: String,
        limit: Option<BwlimValue>,
        period: Option<BwlimValue>,
    },
    /// `http-request redirect location|prefix|scheme <fmt> [options]`.
    Redirect(RedirectRule),
    StrictMode {
        on: bool,
    },
    /// `http-request disable-l7-retry`: no retry on the server's answer for this request.
    DisableL7Retry,
    SetVar {
        var_name: String,
        expr: String,
    },
    /// `do-ocsp-request status-var <var> [reason-var <var>]` (C0385, `ocsp_action_do_ocsp_request`).
    DoOcspRequest(crate::ast::DoOcspRequest),
    /// `do-resolve(<var>,<resolvers>[,ipv4|ipv6]) <expr>` (T489, `resolv_action_do_resolve`).
    DoResolve(crate::ast::DoResolve),
    SetVarFmt {
        var_name: String,
        fmt: String,
    },
    UnsetVar {
        var_name: String,
    },
    /// `set-vars-from-map(<scope>,<file>[,<type>])`: load the two-column map file and set one
    /// variable per entry, in `<scope>`, with the value converted as `str` (default), `int`
    /// or `bool`.
    SetVarsFromMap {
        scope: String,
        file: String,
        type_: String,
    },
    NormalizeUri {
        normalizer: String,
        full: bool,
        strict: bool,
    },
    SetTimeout {
        timeout_type: String,
        timeout_val: String,
    },
    /// `auth [realm <realm>]`: the 401 that asks for credentials; no realm is the proxy's name.
    Auth {
        realm: Option<String>,
    },
    Capture {
        expr: String,
        len: Option<usize>,
        id: Option<usize>,
    },
    ScIncGpc0 {
        sc: u8,
    },
    ScIncGpc1 {
        sc: u8,
    },
    ScSetGpt0 {
        sc: u8,
        expr: String,
    },
    /// `sc-inc-gpc(<idx>,<sc>)`, `sc-add-gpc(<idx>,<sc>) <value>`, `sc-set-gpt(<idx>,<sc>) <value>`:
    /// the array form of the general purpose storage.
    ScIncGpc {
        idx: usize,
        sc: u8,
    },
    ScAddGpc {
        idx: usize,
        sc: u8,
        expr: String,
    },
    ScSetGpt {
        idx: usize,
        sc: u8,
        expr: String,
    },
    /// `http-request wait-for-body time <t> [at-least <bytes>]`: the rules after this one
    /// run once the request body is complete, or `at_least` bytes of it are here, or the
    /// buffer is full; `time_ms` after the rule is reached, the client gets a 408. `None`
    /// is the wait `option http-buffer-request` stands for: `timeout http-request`, else
    /// `timeout client`.
    WaitForBody {
        time_ms: Option<u32>,
        at_least: u32,
        no_fail: bool,
        large_buffer: bool,
    },
    /// `wait-for-handshake`: a request that came in TLS early data waits here until the
    /// handshake is done, when it can no longer be a replay. Nothing to wait for otherwise.
    WaitForHandshake,
    /// `pause <time|expr>`: the rules after this one wait `time_ms` (or, with `expr`, the
    /// milliseconds it gives; none when it has no value or is not above 0).
    Pause {
        time_ms: u32,
        expr: Option<String>,
    },
    /// `add-acl(<file>) <key>`: add `key` to the pattern file `file` when it is not already
    /// in it (`http_action_set_map`, `src/http_act.c`). `file` may carry the `file@`, `opt@`
    /// or `virt@` prefix of `doc/configuration.txt`.
    AddAcl {
        file: String,
        key: String,
    },
    /// `del-acl(<file>) <key>`: remove `key` from the pattern file `file`; a no-op when it
    /// is not there.
    DelAcl {
        file: String,
        key: String,
    },
    /// `set-map(<file>) <key> <value>`: set the value of `key` in the map file `file`, or
    /// add it.
    SetMap {
        file: String,
        key: String,
        value: String,
    },
    /// `del-map(<file>) <key>`: remove `key` from the map file `file`; a no-op when it is
    /// not there.
    DelMap {
        file: String,
        key: String,
    },
    /// `do-log`: send the stream's log line for the `http-req` step, with no argument.
    DoLog,
    /// `set-log-level <level|silent>`: the stream's log level, `silent` being -1 and a level
    /// name its syslog number plus one (`emerg` 1 .. `debug` 8), as `s->logs.level`.
    SetLogLevel(i8),
    /// `set-nice <n>`: the stream's task nice, clamped to -1024..=1024 at load, as
    /// `s->task->nice`.
    SetNice(i16),
    /// `set-fc-tos <n|expr>`: the client connection's `IP_TOS`, set on the client socket
    /// when the rule runs; an integer (decimal or `0x` hex) or a sample expression that
    /// must convert to an integer.
    SetFcTos { expr: String },
    /// `set-bc-tos <n|expr>`: the server connection's `IP_TOS`; the value is kept on the
    /// stream and applied to the server socket when the connection is made.
    SetBcTos { expr: String },
    /// `set-fc-mark <n|expr>`: the client connection's `SO_MARK` (needs `CAP_NET_ADMIN`;
    /// a refused `setsockopt` is ignored).
    SetFcMark { expr: String },
    /// `set-bc-mark <n|expr>`: the server connection's `SO_MARK` (see `SetFcMark`).
    SetBcMark { expr: String },
    /// `set-tos <n|expr>`: deprecated alias for `set-fc-tos`.
    SetTos { expr: String },
    /// `set-mark <n|expr>`: deprecated alias for `set-fc-mark`.
    SetMark { expr: String },
    /// `send-spoe-group <engine> <group>`: send every message of the SPOE
    /// group `group` of engine `engine` to its agent (`flt_spoe.c`,
    /// `parse_send_spoe_group`). The engine id is the `filter spoe` line's
    /// `engine`, or the agent id when the line names none.
    SendSpoeGroup { engine: String, group: String },
}

/// The argument of `set-retries`: an integer from 0 to 100, or an expression evaluated per
/// request whose result is used only when it falls in that range.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RetriesValue {
    Fixed(u16),
    Expr(String),
}

/// What `set-bandwidth-limit` takes as `limit` (bytes) or `period` (milliseconds).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BwlimValue {
    Fixed(u32),
    /// A sample expression, evaluated when the rule runs.
    Expr(String),
}

impl BwlimValue {
    /// The expression, for one that has it.
    #[must_use]
    pub fn expr(&self) -> Option<&str> {
        match self {
            Self::Fixed(_) => None,
            Self::Expr(e) => Some(e),
        }
    }
}

/// Rule pairing an HTTP-request action with an optional condition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpReqRule {
    pub action: HttpReqAction,
    pub cond: Option<AclCondition>,
}

/// Modern HTTP-response action.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HttpResAction {
    SetHeader { name: String, fmt: String },
    AddHeader { name: String, fmt: String },
    DelHeader { name: String },
    /// `set-status <code> [reason <text>]`; the reason is literal (measured: no log-format).
    SetStatus { status: u16, reason: Option<String> },
    /// `http-response capture <sample> id <id>`: the sample into the frontend's response
    /// capture slot `id` (a `declare capture response`, or a `capture response header`),
    /// cut to that slot's length.
    Capture { expr: String, id: usize },
    /// `http-response wait-for-body time <t> [at-least <bytes>]`: the rules after this one
    /// run once the response body is complete, or `at_least` bytes of it are here, or the
    /// buffer is full; after `time_ms` the client gets a 504.
    WaitForBody { time_ms: u32, at_least: u32, no_fail: bool, large_buffer: bool },
    /// `pause <time|expr>`, as for `http-request`.
    Pause { time_ms: u32, expr: Option<String> },
    /// `http-response redirect location <fmt> [code <c>] [set-cookie <c>|clear-cookie <n>]
    /// [ignore-empty]`: the response is replaced by an empty redirect to `location` (a
    /// log-format string). With `ignore-empty`, an empty `location` skips the rule and the
    /// response is forwarded instead. `HAProxy` refuses the `prefix` and `scheme` types in a
    /// response.
    Redirect { location: String, code: u16, cookie: Option<RedirectCookie>, ignore_empty: bool },
    /// `http-response return ...`: the server's response is dropped and the client gets this
    /// reply, built as `http-request return` builds it (see `HttpReqAction::Return`).
    Return {
        status: u16,
        content_type: Option<String>,
        lf_string: Option<String>,
        error_page: Option<ErrorPageSource>,
    },
    /// `http-response deny ...`: the server's response is dropped and the client gets this
    /// reply, built as `http-request deny` builds it (see `HttpReqAction::Deny`): the
    /// default status is 502, and `default-errorfiles` is implied when nothing, or only a
    /// `deny_status`, is given. Unlike `return`, the stream is terminated in `PH` and the
    /// log's status is this rule's status, even when an `errorfile`'s own status line is
    /// sent. Every fired deny counts in `dresp`, on the frontend, the backend and the
    /// server.
    Deny {
        status: u16,
        content_type: Option<String>,
        lf_string: Option<String>,
        error_page: Option<ErrorPageSource>,
    },
    /// `silent-drop`: the client is not told (no FIN, an RST that does not reach it).
    SilentDrop,
    /// `silent-drop rst-ttl <1-255>`: the RST is sent with that TTL (`SilentDrop` is a TTL of 1).
    SilentDropTtl(u8),
    /// `do-log`: send the stream's log line for the `http-res` step, with no argument.
    DoLog,
    /// `set-log-level <level|silent>`, as [`HttpReqAction::SetLogLevel`].
    SetLogLevel(i8),
    /// `set-nice <n>`, as [`HttpReqAction::SetNice`].
    SetNice(i16),
    /// `set-fc-tos <n|expr>`: the client connection's `IP_TOS`, as [`HttpReqAction::SetFcTos`].
    SetFcTos { expr: String },
    /// `set-fc-mark <n|expr>`: the client connection's `SO_MARK`, as [`HttpReqAction::SetFcMark`].
    SetFcMark { expr: String },
    /// `set-tos <n|expr>`: deprecated alias for `set-fc-tos`.
    SetTos { expr: String },
    /// `set-mark <n|expr>`: deprecated alias for `set-fc-mark`.
    SetMark { expr: String },
    /// `set-vars-from-map(<scope>,<file>[,<type>])`, as [`HttpReqAction::SetVarsFromMap`].
    SetVarsFromMap {
        scope: String,
        file: String,
        type_: String,
    },
    /// `http-response set-timeout <timeout-type> <delay>`: as [`HttpReqAction::SetTimeout`],
    /// once the response head is in; a `server` one then governs reading the rest of the body.
    SetTimeout {
        timeout_type: String,
        timeout_val: String,
    },
    /// `set-bandwidth-limit <name> [limit <size>] [period <time>]`: throttle this stream
    /// through the `filter bwlim-*` named `name`; each of `limit` and `period` omitted
    /// takes the filter's `default-limit` / `default-period` (period in ms).
    SetBandwidthLimit {
        name: String,
        limit: Option<BwlimValue>,
        period: Option<BwlimValue>,
    },
    /// `track-sc[0-2] <fetch> [table <name>] [if|unless <cond>]`, as the [`HttpReqAction`]
    /// variants of the same name, run when the response arrives.
    /// `track-sc<n> <fetch> [table <name>]`: the slot, the fetch, the table.
    TrackSc {
        slot: u8,
        expr: String,
        table: Option<String>,
    },
    /// `sc-inc-gpc0(<sc>)`, as [`HttpReqAction::ScIncGpc0`].
    ScIncGpc0 {
        sc: u8,
    },
    /// `sc-inc-gpc1(<sc>)`, as [`HttpReqAction::ScIncGpc1`].
    ScIncGpc1 {
        sc: u8,
    },
    /// `sc-set-gpt0(<sc>) <value>`, as [`HttpReqAction::ScSetGpt0`]: the value is the
    /// response's own sample (`status`, ...), read when the rule runs.
    ScSetGpt0 {
        sc: u8,
        expr: String,
    },
    /// `sc-inc-gpc(<idx>,<sc>)`, `sc-add-gpc(<idx>,<sc>) <value>` and
    /// `sc-set-gpt(<idx>,<sc>) <value>`, as the [`HttpReqAction`] variants of the same name.
    ScIncGpc {
        idx: usize,
        sc: u8,
    },
    ScAddGpc {
        idx: usize,
        sc: u8,
        expr: String,
    },
    ScSetGpt {
        idx: usize,
        sc: u8,
        expr: String,
    },
    /// `send-spoe-group <engine> <group>`: as [`HttpReqAction::SendSpoeGroup`],
    /// run on the response.
    SendSpoeGroup { engine: String, group: String },
}

/// The three kinds of `http-request redirect`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RedirectKind {
    /// `location <fmt>`: the location is the formatted text.
    Location,
    /// `prefix <fmt>`: the formatted text, then the request's path and query.
    Prefix,
    /// `scheme <fmt>`: `<scheme>://<host>` then the request's path and query.
    Scheme,
}

/// An `http-request redirect` rule (`http_parse_redirect_rule`, `src/http_act.c`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RedirectRule {
    pub kind: RedirectKind,
    /// The log-format text of the location, prefix or scheme (a statement's has its `%`
    /// doubled, as it is a plain string).
    pub target: String,
    pub code: u16,
    pub cookie: Option<RedirectCookie>,
    /// `drop-query`: a prefix or scheme redirect leaves the query out.
    pub drop_query: bool,
    /// `keep-query`: a location redirect appends the request's query.
    pub keep_query: bool,
    /// `append-slash`: a prefix or scheme redirect ends with a `/`.
    pub append_slash: bool,
    /// `ignore-empty`: an empty location skips the rule.
    pub ignore_empty: bool,
    /// A `redirect` line of the section, not an `http-request redirect`: these are the last
    /// rules of the section's list ([`redirects_at`]) and run once the others are done.
    pub statement: bool,
}

/// Where the `redirect` statements of an `http-request` list start.
#[must_use]
pub fn redirects_at(rules: &[Located<HttpReqRule>]) -> usize {
    let statement = |r: &&Located<HttpReqRule>| matches!(&r.action, HttpReqAction::Redirect(rd) if rd.statement);
    rules.len() - rules.iter().rev().take_while(statement).count()
}

/// The cookie a redirect sets or clears: of `set-cookie` and `clear-cookie` the last one
/// on the line stands.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RedirectCookie {
    /// `set-cookie NAME[=VALUE]`: `set-cookie: NAME[=VALUE]; path=/;`.
    Set(String),
    /// `set-cookie-fmt <log-format>`: as `Set`, the text being formatted for the request.
    SetFmt(String),
    /// `clear-cookie NAME`: `set-cookie: NAME; path=/; Max-Age=0;`.
    Clear(String),
}

/// Rule pairing an HTTP-response action with an optional condition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpResRule {
    pub action: HttpResAction,
    pub cond: Option<AclCondition>,
}

/// Modern HTTP-after-response action.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HttpAfterResAction {
    SetHeader { name: String, fmt: String },
    AddHeader { name: String, fmt: String },
    DelHeader { name: String },
    /// `capture <sample> id <idx>`: a frontend response slot, as `http-response capture`.
    Capture { expr: String, id: usize },
    /// `set-map(<file>) <key> <value>`, `del-map(<file>) <key>` and `del-acl(<file>) <key>`:
    /// the same pattern-file changes as the `http-request` form, made once the response is
    /// out (`HAProxy` lists these three for `http-after-response`, not `add-acl`).
    SetMap {
        file: String,
        key: String,
        value: String,
    },
    DelMap {
        file: String,
        key: String,
    },
    DelAcl {
        file: String,
        key: String,
    },
    /// `set-vars-from-map(<scope>,<file>[,<type>])`, as [`HttpReqAction::SetVarsFromMap`].
    SetVarsFromMap { scope: String, file: String, type_: String },
    /// `do-log`: send the stream's log line for the `http-after-res` step, with no argument.
    DoLog,
    /// `set-log-level <level|silent>`, as [`HttpReqAction::SetLogLevel`]. `HAProxy` lists it
    /// for `http-after-response` (not `set-nice`).
    SetLogLevel(i8),
    /// `sc-inc-gpc0[(<sc>)]`, `sc-inc-gpc1[(<sc>)]` and `sc-set-gpt0[(<sc>)] <value>`: the
    /// legacy single-counter forms, run after the response is out (forwarded or generated
    /// locally), as their `http-request` twins.
    ScIncGpc0 { sc: u8 },
    ScIncGpc1 { sc: u8 },
    ScSetGpt0 { sc: u8, expr: String },
    /// `sc-inc-gpc(<idx>,<sc>)`, `sc-add-gpc(<idx>,<sc>) <value>` and `sc-set-gpt(<idx>,<sc>)
    /// <value>`: the array form of the general purpose storage, as [`HttpReqAction::ScIncGpc`].
    ScIncGpc { idx: usize, sc: u8 },
    ScAddGpc { idx: usize, sc: u8, expr: String },
    ScSetGpt { idx: usize, sc: u8, expr: String },
}

/// Rule pairing an HTTP-after-response action with an optional condition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpAfterResRule {
    pub action: HttpAfterResAction,
    pub cond: Option<AclCondition>,
}

/// Source of a custom error page, as selected by `default-errorfiles`, `errorfile
/// <file>`, or `errorfiles <name>` on `http-request return`/`deny`, or by `http-error`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ErrorPageSource {
    /// `default-errorfiles`: use the proxy's own configured error page for this status
    /// (an `http-error` override if any, else an `errorfile`/`errorfiles` entry, else
    /// `HAProxy`'s built-in page for the code), rather than a page named by this rule.
    DefaultErrorfiles,
    /// A full raw HTTP response, loaded verbatim from a file at config time (`errorfile
    /// <file>`, or a status code resolved out of an `errorfiles <name>` / `http-errors`
    /// section).
    Raw(Vec<u8>),
    /// `http-error`'s inline templated body (`content-type`/`hdr`/`string`/`lf-string`),
    /// built at request/response time against the denying request -- the same encoding
    /// `http-request return`'s own `content_type`/`lf_string` fields use.
    ///
    /// On `deny`/`return`, `Custom { None, None }` is also what `errorfiles <name>` names
    /// when the section has no page for the status: `HAProxy` then sends the status line
    /// with `content-length: 0`, which is what an empty template builds.
    Custom {
        content_type: Option<String>,
        lf_string: Option<String>,
    },
}

/// One `http-errors <name>` section: status code to the raw response `errorfile` loaded.
type HttpErrorsTable = HashMap<u16, Vec<u8>>;

thread_local! {
    /// Named `http-errors <name>` sections from the parse in progress on this thread.
    ///
    /// `errorfiles <name> [<code>...]` (a proxy directive or an `http-request`
    /// `return`/`deny`/`http-error` argument) looks entries up here by name. HAProxy
    /// requires a section to be declared before it is used, so the lookup is resolved at
    /// parse time. Thread-local, not process-global: `parse_str` clears it on entry, and
    /// two parses on different threads (tests, a reload beside a running check) must not
    /// clear or read each other's sections.
    static HTTP_ERRORS_SECTIONS: RefCell<HashMap<String, HttpErrorsTable>> =
        RefCell::new(HashMap::new());
}

/// Clears this thread's `http-errors` sections. Called at the start of `parse_str`.
pub fn clear_http_errors_sections() {
    HTTP_ERRORS_SECTIONS.with_borrow_mut(HashMap::clear);
}

/// Registers a parsed `http-errors <name>` section's `errorfile` table under its name.
pub fn register_http_errors_section(name: String, table: HttpErrorsTable) {
    HTTP_ERRORS_SECTIONS.with_borrow_mut(|m| {
        m.insert(name, table);
    });
}

/// Every `errorfile` entry declared in the named `http-errors` section.
#[must_use]
pub fn http_errors_section(name: &str) -> Option<HttpErrorsTable> {
    HTTP_ERRORS_SECTIONS.with_borrow(|m| m.get(name).cloned())
}

/// One status code's `errorfile` entry in the named `http-errors` section.
#[must_use]
pub fn http_errors_section_code(name: &str, code: u16) -> Option<Vec<u8>> {
    HTTP_ERRORS_SECTIONS.with_borrow(|m| m.get(name).and_then(|t| t.get(&code).cloned()))
}


#[cfg(test)]
mod headers_bin_tests {
    use super::HeadersBinOp;

    #[test]
    fn the_encoded_name_round_trips_for_every_operation() {
        for m in ["str", "beg", "end", "sub"] {
            let op = HeadersBinOp::del_from_match(m).unwrap();
            assert_eq!(op.keyword(), "del-headers-bin");
            assert_eq!(HeadersBinOp::decode_name(&op.encode_name("p-")), Some((op, "p-")));
        }
        for op in [HeadersBinOp::Set, HeadersBinOp::Add] {
            assert_eq!(HeadersBinOp::decode_name(&op.encode_name("")), Some((op, "")));
        }
        assert_eq!(HeadersBinOp::del_from_match("reg"), None);
        assert_eq!(HeadersBinOp::decode_name("x-a"), None);
    }
}
