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
        pattern: HttpCheckExpectPattern,
        negate: bool,
        /// `min-recv`; -1 when not given.
        min_recv: i64,
        comment: Option<String>,
    },
    Comment(String),
    SendState,
    SetVar {
        var_name: String,
        expr: String,
    },
    UnsetVar {
        var_name: String,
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

/// Action in a `tcp-check` rule list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TcpCheckAction {
    Connect {
        port: Option<u16>,
        send_proxy: bool,
        comment: Option<String>,
    },
    Send(Vec<u8>),
    Expect {
        pattern: TcpCheckExpectPattern,
        negate: bool,
        min_recv: Option<i64>,
        comment: Option<String>,
    },
    Comment(String),
}

/// Pattern to expect in a `tcp-check expect` rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TcpCheckExpectPattern {
    String(String),
    Binary(Vec<u8>),
    RString(String),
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
}

/// Fully resolved health check configuration for a backend server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResolvedCheckConfig {
    TcpConnect,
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
}

/// Resolved HTTP health check parameters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedHttpCheck {
    pub send_state: bool,
    pub steps: Vec<ResolvedHttpStep>,
}

/// Single step in an HTTP health check sequence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResolvedHttpStep {
    Connect {
        addr: Option<SocketAddr>,
        port: Option<u16>,
        send_proxy: bool,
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
    /// The step `HAProxy` names in this rule's failure messages: its index among the
    /// section's `http-check` lines plus one; 2 for the expect added when there is none.
    pub step: usize,
}

/// Single step in a multi-step TCP health check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResolvedTcpStep {
    Connect {
        port: Option<u16>,
        send_proxy: bool,
        /// The `connect` HAProxy adds when the rules do not start with one: it is step 0
        /// in the failure messages and the rules after it are numbered from 1.
        implicit: bool,
        /// The port of the `tcp-check connect port` rule itself, which the failure
        /// message names (`port` also folds in the server's `port`/`check_port`).
        rule_port: Option<u16>,
        comment: Option<String>,
    },
    Send(Vec<u8>),
    Expect {
        pattern: ResolvedTcpExpectPattern,
        negate: bool,
        /// `min-recv`; -1 when not given: a mismatch is then never conclusive before the
        /// end of the response.
        min_recv: i64,
        comment: Option<String>,
    },
    Comment(String),
}

/// Pattern to match against TCP received data in a TCP health check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResolvedTcpExpectPattern {
    String(String),
    Binary(Vec<u8>),
    RString(String),
}

impl From<&TcpCheckExpectPattern> for ResolvedTcpExpectPattern {
    fn from(pattern: &TcpCheckExpectPattern) -> Self {
        match pattern {
            TcpCheckExpectPattern::String(s) => Self::String(s.clone()),
            TcpCheckExpectPattern::Binary(b) => Self::Binary(b.clone()),
            TcpCheckExpectPattern::RString(r) => Self::RString(r.clone()),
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

