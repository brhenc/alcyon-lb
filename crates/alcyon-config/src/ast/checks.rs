// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
#![allow(clippy::struct_excessive_bools)]

#[allow(unused_imports)]
use super::*;

/// Regular expression search and replacement rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeaderExp {
    /// Regular expression pattern to match.
    pub regex: String,
    /// Replacement string.
    pub replacement: String,
}

/// Configuration for `option httpchk [<method>] <uri> [<version>] [<host>]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpChkConfig {
    pub method: Option<String>,
    pub uri: Option<String>,
    pub version: Option<String>,
    pub host: Option<String>,
}

/// Action in an `http-check` rule list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HttpCheckAction {
    Connect {
        addr: Option<SocketAddr>,
        port: Option<u16>,
        send_proxy: bool,
        /// `linger`: an ordinary close, not a reset (`TCPCHK_OPT_LINGER`).
        linger: bool,
    },
    Send {
        method: Option<String>,
        uri: Option<String>,
        /// `uri-lf`: `uri` is a log-format.
        uri_lf: bool,
        version: Option<String>,
        /// `hdr <name> <fmt>`: every value is a log-format.
        headers: Vec<(String, String)>,
        body: Option<String>,
        /// `body-lf`: `body` is a log-format.
        body_lf: bool,
    },
    Expect {
        /// `None` when the rule defers its `pattern not found` refusal to the load-time
        /// validation (`rule_exprs`), because a `status-code`/`on-success`/`on-error` option
        /// must be validated first.
        pattern: Option<HttpCheckExpectPattern>,
        negate: bool,
        /// `min-recv`; -1 when not given.
        min_recv: i64,
        comment: Option<String>,
        /// `on-success <fmt>`: a log-format rendered when the check passes (the last
        /// `expect` rule's, as `HAProxy` evaluates them); empty when not given.
        on_success: Option<String>,
        /// `on-error <fmt>`: a log-format rendered when this rule fails, in place of the
        /// default message; empty when not given.
        on_error: Option<String>,
        /// `ok-status`: the status to report when the check passes on this rule.
        ok_status: Option<&'static str>,
        /// `error-status`: the status to report when the check fails on this rule.
        err_status: Option<&'static str>,
        /// `tout-status`: the status to report when `timeout check` expires on this rule.
        tout_status: Option<&'static str>,
        /// `status-code <expr>`: evaluated against the response once the rule is, and the
        /// result, cast to an integer, overrides the reported status code, as `HAProxy`'s
        /// `tcpcheck_expect_on{success,error}_message` do.
        status_code: Option<String>,
        /// The 1-based line of the `http-check expect` directive, for the load-time refusal.
        line: usize,
    },
    Comment(String),
    SendState,
    /// `http-check disable-on-404`: a ruleset flag (not a rule); a `404` health-check
    /// response passes the check conditionally (`L7OKC`) and puts the server in `NOLB`.
    DisableOn404,
    SetVar {
        var_name: String,
        expr: String,
    },
    UnsetVar {
        var_name: String,
    },
    SetVarFmt {
        var_name: String,
        fmt: String,
    },
}

/// A header name or value pattern of `http-check expect hdr` / `fhdr`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HdrPattern {
    pub text: String,
    /// `name-lf` / `value-lf`: `text` is a log-format, rendered when the rule runs.
    pub lf: bool,
    pub mt: MatchType,
}

/// Pattern to expect in an `http-check expect` rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HttpCheckExpectPattern {
    /// `status`: inclusive ranges.
    Status(Vec<(u16, u16)>),
    RStatus(String),
    /// `string` / `rstring`: matched against the response body.
    String(String),
    StringLf(String),
    RString(String),
    /// `hdr` (the comma-separated values of each header) or `fhdr` (`full`: each header's
    /// whole value).
    Hdr {
        full: bool,
        name: HdrPattern,
        value: Option<HdrPattern>,
    },
}

/// Match type for header expectation rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum MatchType {
    #[default]
    Str,
    Beg,
    End,
    Sub,
    Reg,
}

/// A named check status of a `tcp-check expect` rule (`ok-status`, `error-status`,
/// `tout-status`); `Unknown` when the rule names none.
///
/// `L7OKC` ("conditionally passed") is the one status the parser never stores: it puts the
/// server in HAProxy's stopping (NOLB) state, which Alcyon has no notion of, so the parser
/// refuses it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TcpCheckExpectStatus {
    #[default]
    Unknown,
    L4Ok,
    L6Ok,
    L7Ok,
    L4Con,
    L6Rsp,
    L7Rsp,
    L7Sts,
    L4Tout,
    L6Tout,
    L7Tout,
}

/// Action in a `tcp-check` rule list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TcpCheckAction {
    Connect {
        port: Option<u16>,
        send_proxy: bool,
        comment: Option<String>,
        /// `linger`: an ordinary close, not a reset (`TCPCHK_OPT_LINGER`).
        linger: bool,
    },
    Send(Vec<u8>),
    /// `send-lf <fmt>`: `fmt` is a log-format string rendered at check time.
    SendLf {
        fmt: String,
        comment: Option<String>,
    },
    /// `send-binary-lf <fmt>`: `fmt` is a log-format string rendered at check time, and the
    /// rendering is parsed as hex pairs before it is sent.
    SendBinaryLf {
        fmt: String,
        comment: Option<String>,
    },
    Expect {
        /// `None` when the rule defers its `pattern not found` refusal to the load-time
        /// validation (`rule_exprs`), because a `status-code`/`on-success`/`on-error` option
        /// must be validated first.
        pattern: Option<TcpCheckExpectPattern>,
        negate: bool,
        min_recv: Option<i64>,
        comment: Option<String>,
        /// The named status reported when the check succeeds on this rule, or `Unknown` (the
        /// rule then reports `L7OK`).
        ok_status: TcpCheckExpectStatus,
        /// The named status reported when the check fails on this rule, or `Unknown` (the
        /// rule then reports `L7RSP`).
        err_status: TcpCheckExpectStatus,
        /// The named status reported when `timeout check` expires while this rule waits,
        /// or `Unknown` (the check then reports `L7TOUT`).
        tout_status: TcpCheckExpectStatus,
        /// `status-code <expr>`: the raw expression, evaluated at the check completion
        /// (the expect rule that decides pass or failure) and stored as the check's code.
        /// The line names the `tcp-check expect` directive, for the load-time refusal.
        status_code: Option<(String, usize)>,
        /// `on-success <fmt>`: the log-format string reported as the check's `info` when
        /// the check succeeds on this rule.
        on_success: Option<String>,
        /// `on-error <fmt>`: the log-format string reported as the check's `info` when the
        /// check fails on this rule (a timeout keeps its own info).
        on_error: Option<String>,
        /// The 1-based line of the `tcp-check expect` directive, for the load-time refusal.
        line: usize,
    },
    Comment(String),
    /// `set-var(check.<name>) <expr>`: the expression is evaluated at check time and
    /// stored in the check's variable map.
    SetVar {
        var_name: String,
        expr: String,
    },
    /// `set-var-fmt(check.<name>) <fmt>`: the log-format is rendered at check time and
    /// stored in the check's variable map.
    SetVarFmt {
        var_name: String,
        fmt: String,
    },
    /// `unset-var(check.<name>)`: the variable is removed from the check's variable map.
    UnsetVar {
        var_name: String,
    },
}

/// Pattern to expect in a `tcp-check expect` rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TcpCheckExpectPattern {
    String(String),
    Binary(Vec<u8>),
    RString(String),
    /// `rbinary`: a regex matched against the reply dumped as uppercase hexadecimal.
    RBinary(String),
    /// `string-lf`: the pattern is a log-format, rendered when the rule runs.
    StringLf(String),
    /// `binary-lf`: the pattern is a log-format whose result is parsed as hex digits when
    /// the rule runs.
    BinaryLf(String),
}

/// Version for `option mysql-check`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum MysqlCheckVersion {
    #[default]
    Post41,
    Pre41,
    Post80,
}

/// Protocol-specific health check configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProtoCheckConfig {
    Redis,
    Smtp {
        cmd: Option<String>,
    },
    Ldap,
    Mysql {
        user: Option<String>,
        version: MysqlCheckVersion,
    },
    Pgsql {
        user: String,
    },
    SslHello,
    Spop,
}

/// The PROXY protocol header a check's connect sends, resolved at load time
/// (`init_srv_check`): the server's `send-proxy`/`send-proxy-v2` turn the header on for
/// checks (when there is neither a check port nor a check address), in addition to
/// `check-send-proxy`, and the version is v2 only for `send-proxy-v2` servers. A v2 check
/// header is the `LOCAL` command (no addresses); with the global `pp2-never-send-local` it
/// carries the `PROXY` command and the check connection's addresses instead.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CheckSendProxy {
    /// No PROXY header on the check connection.
    #[default]
    None,
    /// A PROXY protocol v1 line (`PROXY TCP4 ...`).
    V1,
    /// A PROXY protocol v2 header.
    V2,
}

impl CheckSendProxy {
    /// The version a check sends: v2 for a `send-proxy-v2` server, v1 otherwise.
    #[must_use]
    pub const fn version(v2: bool) -> Self {
        if v2 {
            Self::V2
        } else {
            Self::V1
        }
    }

    /// Whether the check sends a PROXY header (in any version).
    #[must_use]
    pub const fn is_some(self) -> bool {
        matches!(self, Self::V1 | Self::V2)
    }
}

/// Fully resolved health check configuration for a backend server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResolvedCheckConfig {
    /// A plain connect: `send_proxy` is the header the check sends right after connecting.
    TcpConnect { send_proxy: CheckSendProxy },
    Http(Box<ResolvedHttpCheck>),
    TcpSteps(Vec<ResolvedTcpStep>),
    Redis,
    Smtp(Option<String>),
    Ldap,
    Mysql {
        user: Option<String>,
        version: MysqlCheckVersion,
    },
    Pgsql {
        user: String,
    },
    SslHello,
    Spop,
}

/// Resolved HTTP health check parameters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedHttpCheck {
    pub send_state: bool,
    pub steps: Vec<ResolvedHttpStep>,
    /// The `ok-status` of the last rule the check completes on (`HAProxy` reports the
    /// success through its `ok_status`, or `L7OKD` for a default); `None` without it.
    pub ok_status: Option<&'static str>,
    /// `http-check disable-on-404`: a `404` health-check response passes the check
    /// conditionally (`L7OKC`) and puts the server in `NOLB`, instead of failing it.
    pub disable_on_404: bool,
}

/// Single step in an HTTP health check sequence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResolvedHttpStep {
    Connect {
        addr: Option<SocketAddr>,
        port: Option<u16>,
        send_proxy: CheckSendProxy,
        /// `linger`: an ordinary close, not a reset (`TCPCHK_OPT_LINGER`).
        linger: bool,
    },
    Send(ResolvedHttpSend),
    Expect(ResolvedHttpExpectRule),
    SetVar {
        var_name: String,
        expr: String,
    },
    UnsetVar {
        var_name: String,
    },
    SetVarFmt {
        var_name: String,
        fmt: String,
    },
}

/// Request parameters for an `http-check send` (or `option httpchk`) step.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedHttpSend {
    pub method: String,
    pub uri: String,
    /// `uri` is a log-format (`uri-lf`); otherwise it is sent as written.
    pub uri_lf: bool,
    pub version: String,
    pub host: Option<String>,
    pub headers: Vec<(String, String)>,
    pub body: Option<String>,
    /// `body` is a log-format (`body-lf`).
    pub body_lf: bool,
}

/// Single expectation rule for an HTTP health check response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedHttpExpectRule {
    pub pattern: HttpCheckExpectPattern,
    pub negate: bool,
    pub min_recv: i64,
    pub comment: Option<String>,
    /// `on-success <fmt>`: a log-format rendered when the check passes (the last `expect`
    /// rule's, as `HAProxy` evaluates them); empty when not given.
    pub on_success: Option<String>,
    /// `on-error <fmt>`: a log-format rendered when this rule fails, in place of the
    /// default message; empty when not given.
    pub on_error: Option<String>,
    /// `status-code <expr>`: evaluated against the response once the rule is, and the
    /// result, cast to an integer, overrides the reported status code.
    pub status_code: Option<String>,
    /// The step `HAProxy` names in this rule's failure messages: its index among the
    /// section's `http-check` lines plus one; 2 for the expect added when there is none.
    pub step: usize,
    /// `ok-status` / `error-status` / `tout-status` of this rule, upper-cased.
    pub ok_status: Option<&'static str>,
    pub err_status: Option<&'static str>,
    pub tout_status: Option<&'static str>,
}

/// Single step in a multi-step TCP health check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResolvedTcpStep {
    Connect {
        port: Option<u16>,
        send_proxy: CheckSendProxy,
        /// The `connect` HAProxy adds when the rules do not start with one: it is step 0
        /// in the failure messages and the rules after it are numbered from 1.
        implicit: bool,
        /// The port of the `tcp-check connect port` rule itself, which the failure
        /// message names (`port` also folds in the server's `port`/`check_port`).
        rule_port: Option<u16>,
        comment: Option<String>,
        /// `linger`: an ordinary close, not a reset (`TCPCHK_OPT_LINGER`).
        linger: bool,
    },
    Send(Vec<u8>),
    /// `send-lf` / `send-binary-lf`: `fmt` is a log-format string rendered at check time
    /// (`sample_refs` validated it at load). With `binary`, the rendering is parsed as hex
    /// pairs before it is sent, and an invalid rendering fails the check with `L7RSP`.
    SendLf {
        fmt: String,
        binary: bool,
        comment: Option<String>,
    },
    Expect {
        /// The pattern is always present in a resolved step: a rule that defers its
        /// `pattern not found` refusal to the load-time validation (`rule_exprs`) carries
        /// a placeholder that is never evaluated, because that validation refuses it.
        pattern: ResolvedTcpExpectPattern,
        negate: bool,
        /// `min-recv`; -1 when not given: a mismatch is then never conclusive before the
        /// end of the response.
        min_recv: i64,
        comment: Option<String>,
        /// The named status reported when the check succeeds on this rule, or `Unknown` (the
        /// rule then reports `L7OK`).
        ok_status: TcpCheckExpectStatus,
        /// The named status reported when the check fails on this rule, or `Unknown` (the
        /// rule then reports `L7RSP`).
        err_status: TcpCheckExpectStatus,
        /// The named status reported when `timeout check` expires while this rule waits,
        /// or `Unknown` (the check then reports `L7TOUT`).
        tout_status: TcpCheckExpectStatus,
        /// `status-code <expr>`: the raw expression, evaluated at the check completion
        /// (the expect rule that decides pass or failure) and stored as the check's code.
        status_code: Option<String>,
        /// `on-success <fmt>`: the log-format string reported as the check's `info` when
        /// the check succeeds on this rule.
        on_success: Option<String>,
        /// `on-error <fmt>`: the log-format string reported as the check's `info` when the
        /// check fails on this rule (a timeout keeps its own info).
        on_error: Option<String>,
    },
    Comment(String),
    /// `set-var(check.<name>) <expr>`: evaluated at check time, stored in the check's
    /// variable map.
    SetVar {
        var_name: String,
        expr: String,
    },
    /// `set-var-fmt(check.<name>) <fmt>`: the log-format is rendered at check time and
    /// stored in the check's variable map.
    SetVarFmt {
        var_name: String,
        fmt: String,
    },
    /// `unset-var(check.<name>)`: the variable is removed from the check's variable map.
    UnsetVar {
        var_name: String,
    },
}

/// Pattern to match against TCP received data in a TCP health check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResolvedTcpExpectPattern {
    String(String),
    Binary(Vec<u8>),
    RString(String),
    /// `rbinary`: a regex matched against the bytes dumped as uppercase hexadecimal.
    RBinary(String),
    /// `string-lf`: the format text; the check renders it and matches the result.
    StringLf(String),
    /// `binary-lf`: the format text; the check renders it, parses the result as hex
    /// digits and matches those bytes.
    BinaryLf(String),
}

impl From<&TcpCheckExpectPattern> for ResolvedTcpExpectPattern {
    fn from(pattern: &TcpCheckExpectPattern) -> Self {
        match pattern {
            TcpCheckExpectPattern::String(s) => Self::String(s.clone()),
            TcpCheckExpectPattern::Binary(b) => Self::Binary(b.clone()),
            TcpCheckExpectPattern::RString(r) => Self::RString(r.clone()),
            TcpCheckExpectPattern::RBinary(r) => Self::RBinary(r.clone()),
            TcpCheckExpectPattern::StringLf(s) => Self::StringLf(s.clone()),
            TcpCheckExpectPattern::BinaryLf(s) => Self::BinaryLf(s.clone()),
        }
    }
}

impl ResolvedTcpExpectPattern {
    #[must_use]
    pub fn matches(&self, data: &[u8]) -> bool {
        match self {
            ResolvedTcpExpectPattern::String(s) => {
                let needle = s.as_bytes();
                if needle.is_empty() {
                    true
                } else {
                    data.windows(needle.len()).any(|w| w == needle)
                }
            }
            ResolvedTcpExpectPattern::Binary(b) => {
                if b.is_empty() {
                    true
                } else {
                    data.windows(b.len()).any(|w| w == b.as_slice())
                }
            }
            ResolvedTcpExpectPattern::RString(pattern) => {
                let data_str = String::from_utf8_lossy(data);
                alcyon_regex::UserRegex::new_nocapture(pattern).is_ok_and(|re| re.is_match(&data_str))
            }
            ResolvedTcpExpectPattern::RBinary(pattern) => {
                // `tcpcheck_eval_expect` dumps the received bytes with `dump_binary`
                // (`src/tools.c`): two uppercase hex digits per byte, then runs the regex on
                // that text.
                const HEX: &[u8; 16] = b"0123456789ABCDEF";
                let mut hex = String::with_capacity(data.len() * 2);
                for &b in data {
                    hex.push(HEX[(b >> 4) as usize] as char);
                    hex.push(HEX[(b & 0xf) as usize] as char);
                }
                alcyon_regex::UserRegex::new_nocapture(pattern)
                    .is_ok_and(|re| re.is_match(&hex))
            }
            // The check renders the format first and matches the result with
            // `alcyon_rt::check_reply::tcp_expect_lf`; matching the raw text would be
            // wrong, so a direct call is a bug.
            ResolvedTcpExpectPattern::StringLf(_) | ResolvedTcpExpectPattern::BinaryLf(_) => {
                unreachable!("string-lf/binary-lf patterns are rendered before matching")
            }
        }
    }
}

/// The resolved check of each `(proxy, server)`, and of each check address. The value is
/// shared: every server of a backend whose resolved check is the same holds the same `Arc`
/// (`register_section_checks`), so 60,000 servers of one backend keep one copy of its
/// method, URI, headers and expect rules (T304).
static RESOLVED_CHECKS: CheckTable<(usize, usize)> = LazyLock::new(|| RwLock::new(HashMap::new()));

static ADDR_CHECKS: CheckTable<SocketAddr> = LazyLock::new(|| RwLock::new(HashMap::new()));

type CheckTable<K> = LazyLock<RwLock<HashMap<K, Arc<ResolvedCheckConfig>>>>;

pub fn register_resolved_check(proxy_idx: usize, server_idx: usize, check: Arc<ResolvedCheckConfig>) {
    if let Ok(mut map) = RESOLVED_CHECKS.write() {
        map.insert((proxy_idx, server_idx), check);
    }
}

pub fn register_resolved_check_for_addr(addr: SocketAddr, check: Arc<ResolvedCheckConfig>) {
    if let Ok(mut map) = ADDR_CHECKS.write() {
        map.insert(addr, check);
    }
}

pub fn clear_resolved_checks() {
    if let Ok(mut map) = RESOLVED_CHECKS.write() {
        map.clear();
    }
    if let Ok(mut map) = ADDR_CHECKS.write() {
        map.clear();
    }
}

/// The resolved check of a server: a reference to the shared copy, not a copy.
#[must_use]
pub fn get_resolved_check_config(
    proxy_idx: usize,
    server_idx: usize,
    addr: SocketAddr,
) -> Option<Arc<ResolvedCheckConfig>> {
    if let Ok(map) = RESOLVED_CHECKS.read() {
        if let Some(cfg) = map.get(&(proxy_idx, server_idx)) {
            return Some(Arc::clone(cfg));
        }
    }
    if let Ok(map) = ADDR_CHECKS.read() {
        if let Some(cfg) = map.get(&addr) {
            return Some(Arc::clone(cfg));
        }
    }
    None
}

/// Section-level check ruleset kept on runtime proxies so dynamically added servers (`add server`)
/// resolve the backend's `option httpchk`, `http-check`, `tcp-check`, or protocol check identically
/// to static servers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxyCheckTemplate {
    pub httpchk: Option<HttpChkConfig>,
    pub proto_check: Option<ProtoCheckConfig>,
    pub http_checks: Vec<HttpCheckAction>,
    pub tcp_checks: Vec<TcpCheckAction>,
    pub tcp_check: bool,
}

impl ProxyCheckTemplate {
    /// Returns `Some` when the section defines any non-default check ruleset.
    #[must_use]
    pub fn from_parts(
        httpchk: Option<&HttpChkConfig>,
        proto_check: Option<&ProtoCheckConfig>,
        http_checks: &[HttpCheckAction],
        tcp_checks: &[TcpCheckAction],
        tcp_check: bool,
    ) -> Option<Self> {
        if httpchk.is_none()
            && proto_check.is_none()
            && http_checks.is_empty()
            && tcp_checks.is_empty()
            && !tcp_check
        {
            return None;
        }
        Some(Self {
            httpchk: httpchk.cloned(),
            proto_check: proto_check.cloned(),
            http_checks: http_checks.to_vec(),
            tcp_checks: tcp_checks.to_vec(),
            tcp_check,
        })
    }

    /// True if an enabled `http-check connect` or `tcp-check connect` rule already supplies a port.
    #[must_use]
    pub fn has_connect_port(&self) -> bool {
        (self.httpchk.is_some()
            && self
                .http_checks
                .iter()
                .any(|a| matches!(a, HttpCheckAction::Connect { port: Some(_), .. })))
            || self
                .tcp_checks
                .iter()
                .any(|a| matches!(a, TcpCheckAction::Connect { port: Some(_), .. }))
    }
}

#[cfg(test)]
mod tests {
    use super::ResolvedTcpExpectPattern;

    #[test]
    #[should_panic(expected = "rendered before matching")]
    fn lf_patterns_are_rendered_before_matching() {
        // A `[!]string-lf` / `[!]binary-lf` pattern only matches bytes once the check has
        // rendered the log-format; matching the raw format text would be wrong, so this
        // call is a bug, not a fallback.
        let p = ResolvedTcpExpectPattern::BinaryLf("4f4b".into());
        let _ = p.matches(b"OK");
    }
}

/// A healthcheck section holds the same check-mode and http-check/tcp-check rule fields a backend already uses.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct HealthcheckSection {
    pub name: String,
    /// The line of the `healthcheck <name>` line.
    pub line: u32,
    pub httpchk: Option<HttpChkConfig>,
    pub proto_check: Option<ProtoCheckConfig>,
    pub http_checks: Vec<HttpCheckAction>,
    pub tcp_checks: Vec<TcpCheckAction>,
    pub tcp_check: bool,
}

