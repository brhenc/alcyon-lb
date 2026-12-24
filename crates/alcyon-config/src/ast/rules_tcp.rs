// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
#![allow(clippy::struct_excessive_bools)]

#[allow(unused_imports)]
use super::*;

/// Modern TCP-request connection action.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TcpReqConnAction {
    /// `track-sc<n> <fetch> [table <name>]`: the slot, the fetch, the table.
    TrackSc { slot: u8, expr: String, table: Option<String> },
    SilentDrop,
    /// `silent-drop rst-ttl <1-255>`: the RST is sent with that TTL (`SilentDrop` is a TTL of 1).
    SilentDropTtl(u8),
    Reject,
    Accept,
    SetSrc { expr: String },
    SetDst { expr: String },
    SetSrcPort { expr: String },
    SetDstPort { expr: String },
    /// `set-fc-tos <n|expr>`: the client connection's `IP_TOS`, as `HttpReqAction::SetFcTos`.
    SetFcTos { expr: String },
    /// `set-fc-mark <n|expr>`: the client connection's `SO_MARK`, as `HttpReqAction::SetFcMark`.
    SetFcMark { expr: String },
    /// `set-tos <n|expr>`: deprecated alias for `set-fc-tos`.
    SetTos { expr: String },
    /// `set-mark <n|expr>`: deprecated alias for `set-fc-mark`.
    SetMark { expr: String },
    DoLog,
    /// `expect-proxy layer4`: a PROXY header is expected on the connections the rule matches.
    ExpectProxy,
    /// `expect-netscaler-cip layer4`: a NetScaler Client IP header is expected on the
    /// connections the rule matches; its magic is the bind's (`0` when the bind sets none).
    ExpectNetscalerCip,
    ScIncGpc0 { sc: u8 },
    ScIncGpc1 { sc: u8 },
    ScSetGpt0 { sc: u8, expr: String },
    /// `sc-inc-gpc(<idx>,<sc>)`, `sc-add-gpc(<idx>,<sc>) <value>`, `sc-set-gpt(<idx>,<sc>) <value>`:
    /// the array form of the general purpose storage.
    ScIncGpc { idx: usize, sc: u8 },
    ScAddGpc { idx: usize, sc: u8, expr: String },
    ScSetGpt { idx: usize, sc: u8, expr: String },
    SetVar { var_name: String, expr: String },
    SetVarFmt { var_name: String, fmt: String },
    UnsetVar { var_name: String },
    /// `set-vars-from-map(<scope>,<file>[,<type>])`, as
    /// [`crate::ast::rules_http::HttpReqAction::SetVarsFromMap`].
    SetVarsFromMap { scope: String, file: String, type_: String },
}

/// Rule pairing a TCP-request connection action with an optional condition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TcpReqConnRule {
    pub action: TcpReqConnAction,
    pub cond: Option<AclCondition>,
}

/// Modern TCP-request session action.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TcpReqSessionAction {
    /// `track-sc<n> <fetch> [table <name>]`: the slot, the fetch, the table.
    TrackSc { slot: u8, expr: String, table: Option<String> },
    SetVar { var_name: String, expr: String },
    SetVarFmt { var_name: String, fmt: String },
    UnsetVar { var_name: String },
    /// `set-vars-from-map(<scope>,<file>[,<type>])`, as [`crate::ast::rules_http::HttpReqAction::SetVarsFromMap`].
    SetVarsFromMap { scope: String, file: String, type_: String },
    SetSrc { expr: String },
    SetDst { expr: String },
    SetSrcPort { expr: String },
    SetDstPort { expr: String },
    /// `set-fc-tos <n|expr>`: the client connection's `IP_TOS`, as `HttpReqAction::SetFcTos`.
    SetFcTos { expr: String },
    /// `set-fc-mark <n|expr>`: the client connection's `SO_MARK`, as `HttpReqAction::SetFcMark`.
    SetFcMark { expr: String },
    /// `set-tos <n|expr>`: deprecated alias for `set-fc-tos`.
    SetTos { expr: String },
    /// `set-mark <n|expr>`: deprecated alias for `set-fc-mark`.
    SetMark { expr: String },
    /// `capture <sample> len <n>`: the sample, cut at `len`, in a slot of its own in the
    /// request captures of the proxy holding the rule. `id` is that slot, assigned when the
    /// proxy is built (`None` until then); a stream whose frontend is another proxy ignores it.
    Capture { expr: String, len: usize, id: Option<usize> },
    SilentDrop,
    /// `silent-drop rst-ttl <1-255>`: the RST is sent with that TTL (`SilentDrop` is a TTL of 1).
    SilentDropTtl(u8),
    Reject,
    Accept,
    AttachSrv { name: String },
    DoLog,
    ScIncGpc0 { sc: u8 },
    ScIncGpc1 { sc: u8 },
    ScSetGpt0 { sc: u8, expr: String },
    /// `sc-inc-gpc(<idx>,<sc>)`, `sc-add-gpc(<idx>,<sc>) <value>`, `sc-set-gpt(<idx>,<sc>) <value>`:
    /// the array form of the general purpose storage.
    ScIncGpc { idx: usize, sc: u8 },
    ScAddGpc { idx: usize, sc: u8, expr: String },
    ScSetGpt { idx: usize, sc: u8, expr: String },
}

/// Rule pairing a TCP-request session action with an optional condition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TcpReqSessionRule {
    pub action: TcpReqSessionAction,
    pub cond: Option<AclCondition>,
}

/// Modern TCP-request content action.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TcpReqContentAction {
    /// `track-sc<n> <fetch> [table <name>]`: the slot, the fetch, the table.
    TrackSc { slot: u8, expr: String, table: Option<String> },
    SetVar { var_name: String, expr: String },
    /// `do-ocsp-request status-var <var> [reason-var <var>]` (C0385).
    DoOcspRequest(crate::ast::DoOcspRequest),
    /// `do-resolve(<var>,<resolvers>[,ipv4|ipv6]) <expr>` (T489).
    DoResolve(crate::ast::DoResolve),
    SetVarFmt { var_name: String, fmt: String },
    UnsetVar { var_name: String },
    /// `set-vars-from-map(<scope>,<file>[,<type>])`, as [`crate::ast::rules_http::HttpReqAction::SetVarsFromMap`].
    SetVarsFromMap { scope: String, file: String, type_: String },
    /// `set-bandwidth-limit <name> [limit <size>] [period <time>]`: throttle this stream
    /// through the `filter bwlim-*` named `name`; each of `limit` and `period` omitted
    /// takes the filter's `default-limit` / `default-period` (period in ms).
    SetBandwidthLimit { name: String, limit: Option<crate::ast::rules_http::BwlimValue>, period: Option<crate::ast::rules_http::BwlimValue> },
    SetSrc { expr: String },
    SetDst { expr: String },
    SetSrcPort { expr: String },
    SetDstPort { expr: String },
    /// `set-fc-tos <n|expr>`: the client connection's `IP_TOS`, as `HttpReqAction::SetFcTos`.
    SetFcTos { expr: String },
    /// `set-fc-mark <n|expr>`: the client connection's `SO_MARK`, as `HttpReqAction::SetFcMark`.
    SetFcMark { expr: String },
    /// `set-tos <n|expr>`: deprecated alias for `set-fc-tos`.
    SetTos { expr: String },
    /// `set-mark <n|expr>`: deprecated alias for `set-fc-mark`.
    SetMark { expr: String },
    /// `set-bc-tos <n|expr>`: the server connection's `IP_TOS`, as `HttpReqAction::SetBcTos`.
    SetBcTos { expr: String },
    /// `set-bc-mark <n|expr>`: the server connection's `SO_MARK`, as `HttpReqAction::SetBcMark`.
    SetBcMark { expr: String },
    /// `capture <sample> len <n>`: the sample, cut at `len`, in a slot of its own in the
    /// request captures of the proxy holding the rule. `id` is that slot, assigned when the
    /// proxy is built (`None` until then); a stream whose frontend is another proxy ignores it.
    Capture { expr: String, len: usize, id: Option<usize> },
    SilentDrop,
    /// `silent-drop rst-ttl <1-255>`: the RST is sent with that TTL (`SilentDrop` is a TTL of 1).
    SilentDropTtl(u8),
    Reject,
    Accept,
    SwitchModeHttp { proto: Option<String> },
    ScIncGpc0 { sc: u8 },
    ScIncGpc1 { sc: u8 },
    ScSetGpt0 { sc: u8, expr: String },
    /// `sc-inc-gpc(<idx>,<sc>)`, `sc-add-gpc(<idx>,<sc>) <value>`, `sc-set-gpt(<idx>,<sc>) <value>`:
    /// the array form of the general purpose storage.
    ScIncGpc { idx: usize, sc: u8 },
    ScAddGpc { idx: usize, sc: u8, expr: String },
    ScSetGpt { idx: usize, sc: u8, expr: String },
    DoLog,
    /// `set-log-level <level>|silent`: the stream's log level from the next line on, as
    /// `s->logs.level`: -1 for `silent`, the level's syslog number plus one for a name.
    SetLogLevel(i8),
    /// `set-nice <n>`: the stream's task nice, clamped to -1024..=1024 at load, as
    /// `s->task->nice`.
    SetNice(i16),
    /// `set-priority-class <expr>`: the stream's queue class, clamped to +-2047, as
    /// [`HttpReqAction::SetPriorityClass`].
    SetPriorityClass {
        expr: String,
    },
    /// `set-priority-offset <expr>`: the stream's queue offset, clamped to +-524287, as
    /// [`HttpReqAction::SetPriorityOffset`].
    SetPriorityOffset {
        expr: String,
    },
    /// Replaces the stream's retry budget, as [`HttpReqAction::SetRetries`].
    SetRetries {
        value: RetriesValue,
    },
    UseService { service: String },
    Lua { name: String },
    /// `send-spoe-group <engine> <group>`: as
    /// [`crate::ast::rules_http::HttpReqAction::SendSpoeGroup`], run on the
    /// request content.
    SendSpoeGroup { engine: String, group: String },
}

/// What a `tcp-response content` rule can do in Alcyon: the parser refuses every other
/// action (`parse_tcp_res_content`), so the runtime has nothing else to handle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TcpResAction {
    Accept,
    Reject,
    SilentDrop,
    /// `silent-drop rst-ttl <1-255>`: the RST is sent with that TTL (`SilentDrop` is a TTL of 1).
    SilentDropTtl(u8),
    /// Reset the server connection and close the client side at once; the response bytes the
    /// rule saw are not forwarded but are still counted (`%B`, `bout`). Final: later
    /// `tcp-response content` rules do not run.
    Close,
    SetVar { var_name: String, expr: String },
    SetVarFmt { var_name: String, fmt: String },
    UnsetVar { var_name: String },
    /// `set-vars-from-map(<scope>,<file>[,<type>])`, as [`crate::ast::rules_http::HttpReqAction::SetVarsFromMap`].
    SetVarsFromMap { scope: String, file: String, type_: String },
    /// `set-log-level <level>|silent`: the stream's log level from the next line on, as
    /// `s->logs.level`: -1 for `silent`, the level's syslog number plus one for a name.
    SetLogLevel(i8),
    /// `set-fc-tos <n|expr>`: the client connection's `IP_TOS`, as `HttpReqAction::SetFcTos`.
    SetFcTos { expr: String },
    /// `set-fc-mark <n|expr>`: the client connection's `SO_MARK`, as `HttpReqAction::SetFcMark`.
    SetFcMark { expr: String },
    /// `set-tos <n|expr>`: deprecated alias for `set-fc-tos`.
    SetTos { expr: String },
    /// `set-mark <n|expr>`: deprecated alias for `set-fc-mark`.
    SetMark { expr: String },
    /// Send the stream's line for the `tcp-res-cont` step.
    DoLog,
    /// `set-nice <n>`: the stream's task nice, clamped to -1024..=1024 at load, as
    /// `s->task->nice`.
    SetNice(i16),
    ScIncGpc0 { sc: u8 },
    ScIncGpc1 { sc: u8 },
    ScSetGpt0 { sc: u8, expr: String },
    /// The array forms, read and run like their `tcp-request content` twins.
    ScIncGpc { idx: usize, sc: u8 },
    ScAddGpc { idx: usize, sc: u8, expr: String },
    ScSetGpt { idx: usize, sc: u8, expr: String },
}

/// Rule pairing a `tcp-response content` action with an optional condition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TcpResContentRule {
    pub action: TcpResAction,
    pub cond: Option<AclCondition>,
}

/// Rule pairing a TCP-request content action with an optional condition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TcpReqContentRule {
    pub action: TcpReqContentAction,
    pub cond: Option<AclCondition>,
}

