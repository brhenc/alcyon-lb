// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
#![allow(clippy::struct_excessive_bools)]

#[allow(unused_imports)]
use super::*;

/// Defaults section configuration.
/// The connection mode `option http-keep-alive`, `http-server-close` and `httpclose` choose
/// (`PR_O_HTTP_MODE`); the last one in a section wins.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum HttpMode {
    #[default]
    KeepAlive,
    /// Each request on its own server connection, asked to close; the client connection stays.
    ServerClose,
    /// As `ServerClose` on the server side, and the client connection closes after each
    /// response when the frontend has it.
    Close,
}

/// `load-server-state-from-file` (T490): which server-state file a backend reads at start,
/// before its servers take traffic (`apply_server_state`, src/server_state.c).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum LoadServerState {
    /// `none`, and what a backend has when nothing says otherwise.
    #[default]
    None,
    /// The `global` `server-state-file`.
    Global,
    /// `server-state-file-name`, or else the backend's name, under `server-state-base`.
    Local,
}

/// `option http-restrict-req-hdr-names`: what to do with a request header whose name has a
/// character other than a letter, a digit or `-` (as in `x_y` or `x.c`): `preserve` (the
/// default) forwards it, `delete` removes it, `reject` answers the request with `403`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum HttpRestrictReqHdrNames {
    /// Forward the header as is.
    #[default]
    Preserve,
    /// Remove the header from the request.
    Delete,
    /// Answer the request with `403`.
    Reject,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DefaultsSection {
    /// Operating mode (tcp, http).
    pub mode: Option<Mode>,
    /// `disabled` (or a later `enabled`) in `defaults`: proxies that inherit from it start
    /// disabled unless their own section says `enabled`.
    pub disabled: bool,
    /// Configured timeouts.
    pub timeouts: TimeoutConfig,
    /// Default retries count.
    pub retries: Option<u32>,
    /// `retry-on`, as the `RE_*` bits; `None` is the default, `RE_CONN_FAILED`.
    pub retry_on: Option<u32>,
    /// Default redispatch flag.
    pub redisp: bool,
    /// `load-server-state-from-file` (T490); `server-state-file-name` is not inherited.
    pub load_server_state: Option<LoadServerState>,
    /// `option redispatch <interval>`: retries between redispatches (`redispatch_after`);
    /// negative counts back from the last retry, the default `-1` redispatches on it.
    pub redisp_after: i32,
    /// Default maxconn.
    pub maxconn: Option<u32>,
    /// Default `fullconn` (the backend's dynamic-connection limit; see `BackendSection`).
    pub fullconn: Option<u32>,
    /// `max-session-srv-conns <nb>`: how many idle server connections of its own a session
    /// keeps; `None`: the default, 5.
    pub max_session_srv_conns: Option<u32>,
    /// Default `backlog` (the proxy `backlog` keyword).
    pub backlog: Option<u32>,
    /// `default_backend`, inherited by the frontends and listens that name none.
    pub default_backend: Option<String>,
    /// `monitor-uri` in `defaults`, inherited by the frontends and listens that set none.
    pub monitor_uri: Option<String>,
    /// Default load balancing algorithm.
    pub balance: Option<BalanceAlgorithm>,
    /// The options of a `balance uri` line (none after any other `balance`).
    pub balance_uri: UriHash,
    /// `option allbackups`: when every active server is down, balance across all usable
    /// backups instead of the first one.
    pub allbackups: bool,
    /// The `cookie` line, inherited by the backends and listens that have none.
    pub cookie: Option<CookieConfig>,
    /// Default server options.
    pub default_server: Option<DefaultServerConfig>,
    /// `source <addr>[:<port>]`: the proxies' own source (`px->conn_src`), inherited by the
    /// backends and listens as their `ServerExtras::proxy_source`.
    pub source: Option<crate::ast::ServerSource>,
    /// Default stats configuration.
    pub stats: StatsConfig,
    /// Whether syslog logging is forwarded to global targets.
    pub log_global: bool,
    /// Syslog targets declared in `defaults`, inherited by every proxy that declares none.
    pub logs: Vec<LogConfig>,
    /// `option log-health-checks` in `defaults`.
    /// `log-format`, or the default chosen by `option httplog` / `option tcplog`.
    pub log_format: Option<LogFormatSpec>,
    /// `unique-id-format`: the transaction's unique ID, built when first used.
    pub unique_id_format: Option<Located<String>>,
    /// `error-log-format`: the line for a connection that fails before a stream exists
    /// (a failed TLS handshake, a refused PROXY header, a request the mux refuses).
    pub error_log_format: Option<Located<String>>,
    /// `log-format-sd`: the STRUCTURED-DATA of the lines this proxy sends to an `rfc5424`
    /// target.
    pub log_format_sd: Option<Located<String>>,
    /// `unique-id-header`: the request header the unique ID is sent to the server in.
    pub unique_id_header: Option<String>,
    /// `http-send-name-header`: the request header the server's name is sent to it in.
    pub send_name_header: Option<String>,
    pub log_health_checks: bool,
    /// `option http-buffer-request`: wait for the request body before the rules run (as
    /// an implicit `http-request wait-for-body` ahead of them).
    pub buffer_request: bool,
    /// `option http-use-proxy-header`: a request whose target is not origin-form (an
    /// absolute URI or a `CONNECT`) is treated as a forward-proxy request.
    pub use_proxy_header: bool,
    /// `option abortonclose` (`Some(true)`), `no option abortonclose` (`Some(false)`), or
    /// neither: then on for an HTTP stream, as `HAProxy` has it (`proxy_abrt_close_def`).
    pub abortonclose: Option<bool>,
    /// `option idle-close-on-response` (`Some(true)`), `no option idle-close-on-response`
    /// (`Some(false)`), or neither (`None`). Only meaningful in HTTP mode; a `mode tcp`
    /// frontend/listen is warned about and the option is ignored.
    pub idle_close_on_response: Option<bool>,
    /// `option nolinger` (`Some(true)`), `no option nolinger` (`Some(false)`), or
    /// neither (`None`): on for neither side, as `HAProxy` has it.
    pub nolinger: Option<bool>,
    /// `option h1-case-adjust-bogus-client` ([`H1_ADJ_CLIENT`]) and `-server` ([`H1_ADJ_SERVER`]).
    pub h1_adjust: u8,
    /// The last of `option http-keep-alive`, `http-server-close` and `httpclose`.
    pub http_mode: HttpMode,
    /// `option http-pretend-keepalive` (`Some(true)`), `no option http-pretend-keepalive`
    /// (`Some(false)`), or neither (`None`).
    pub http_pretend_keepalive: Option<bool>,
    /// `option http-restrict-req-hdr-names`: what to do with a request header whose name has a
    /// character other than a letter, a digit or `-`.
    pub restrict_req_hdr_names: HttpRestrictReqHdrNames,
    /// `option persist`: a server a cookie or stick table names is used even when it is down.
    pub persist: bool,
    /// `persist rdp-cookie`: the name of the RDP cookie that names the server (`msts` when the
    /// statement gives none).
    pub rdp_cookie_name: Option<String>,
    /// `option checkcache`: a cacheable response that sets a cookie is blocked with a 502.
    pub checkcache: bool,
    /// `option dontlognull`: no log line for a connection that carried nothing.
    pub dontlognull: bool,
    /// `option socket-stats`: the listeners of the section that sets it count for themselves
    /// (one `show stat` row per `bind`).
    pub socket_stats: bool,
    /// `option http-ignore-probes`: a connection that sends nothing before it closes or
    /// times out is sent nothing, not logged and not counted.
    pub http_ignore_probes: bool,
    /// `option disable-h2-upgrade`: forbid the implicit h2c upgrade on this HTTP/1 listener.
    pub disable_h2_upgrade: bool,
    /// `option dontlog-normal`, `option log-separate-errors` and `option logasap`, as the
    /// `LOG_OPT_*` bits.
    pub log_opts: u8,
    /// `option forwardfor` in `defaults`: the `except` network, empty for none.
    pub forwardfor: Option<String>,
    /// `option forwardfor ... if-none` (without it, `HAProxy` adds the header always).
    pub forwardfor_if_none: bool,
    /// `option forwardfor header <name>` in `defaults`: the header to write the address in;
    /// `None` when the standard `X-Forwarded-For` is used.
    pub forwardfor_header_name: Option<Box<str>>,
    /// `option forwarded`: the RFC 7239 header parameters to add; `None` when it is off.
    pub forwarded: Option<Box<Forwarded>>,
    /// `option originalto` in `defaults`: the `except` network, empty for none.
    pub originalto: Option<String>,
    /// `option originalto header <name>` in `defaults`: the header to write the address in;
    /// `None` when the standard `X-Original-To` is used.
    pub originalto_header_name: Option<Box<str>>,
    /// Default TCP request inspection delay.
    pub tcp_req_inspect_delay: Option<Duration>,
    /// Default HTTP connection reuse strategy (`http-reuse`).
    pub http_reuse: Option<HttpReuse>,
    /// `option prefer-last-server` in `defaults`.
    pub prefer_last_server: bool,
    /// `max-keep-alive-queue <n>` in `defaults`; `None` is not set (no limit).
    pub max_keep_alive_queue: Option<i32>,
    /// `rate-limit sessions <n>` in `defaults`; `None` is not set (no limit).
    pub rate_limit_sessions: Option<u32>,
    /// Default hashing method for hash-based balancing algorithms (`hash-type`).
    pub hash_type: Option<HashType>,
    /// Default affinity-preservation mode for hash-based algorithms (`hash-preserve-affinity`).
    pub hash_preserve_affinity: Option<HashPreserveAffinity>,
    /// Default `hash-balance-factor`: the maximum number of connections one server of a
    /// consistent-hash backend may hold. `0` is the default (no bound).
    pub hash_balance_factor: u32,
    /// Default HTTP check configuration (`option httpchk`).
    pub httpchk: Option<HttpChkConfig>,
    /// This section has an `option httpchk` line of its own (so far): that is what
    /// plants the implicit `http-check send` in its ruleset; an inherited
    /// `option httpchk` does not (`HAProxy` keys the http-check ruleset per section).
    pub httpchk_own: bool,
    /// This section has an `http-check` line of its own (so far). The first one drops
    /// the rules cloned from a `defaults ... from` parent, as the first own line does
    /// in a backend or listen section.
    pub http_check_own: bool,
    /// Protocol-specific check configuration (`option redis-check`, `option smtpchk`, etc.).
    pub proto_check: Option<ProtoCheckConfig>,
    /// Optional name for named defaults sections (`defaults <name>`).
    pub name: Option<String>,
    /// Default custom HTTP check directives (`http-check`).
    pub http_checks: Vec<HttpCheckAction>,
    /// Default custom TCP check directives (`tcp-check`).
    pub tcp_checks: Vec<TcpCheckAction>,
    /// Default TCP check mode enabled (`option tcp-check`).
    pub tcp_check: bool,
    /// Default HTTP request rules (`http-request`).
    pub http_req_rules: Vec<Located<HttpReqRule>>,
    /// Default HTTP response rules (`http-response`).
    pub http_res_rules: Vec<Located<HttpResRule>>,
    /// Default HTTP after-response rules (`http-after-response`).
    pub http_after_res_rules: Vec<Located<HttpAfterResRule>>,
    /// Default TCP request connection rules (`tcp-request connection`).
    pub tcp_req_conn_rules: Vec<Located<TcpReqConnRule>>,
    /// Default TCP request session rules (`tcp-request session`).
    pub tcp_req_session_rules: Vec<Located<TcpReqSessionRule>>,
    /// Default TCP request content rules (`tcp-request content`).
    pub tcp_req_content_rules: Vec<Located<TcpReqContentRule>>,
    /// Default TCP response inspection delay.
    pub tcp_res_inspect_delay: Option<Duration>,
    /// Default TCP response content rules (`tcp-response content`).
    pub tcp_res_content_rules: Vec<Located<TcpResContentRule>>,
    /// Default custom error pages (`errorfile`/`errorfiles`), keyed by status code.
    pub error_files: HashMap<u16, Vec<u8>>,
    /// Default `http-error` overrides, keyed by status code.
    pub error_replies: HashMap<u16, ErrorPageSource>,
    /// Default log tag (`log-tag`).
    pub log_tag: Option<std::sync::Arc<str>>,
    /// `option clitcpka`: enable TCP keepalive on accepted client connections.
    pub clitcpka: bool,
    /// `clitcpka-cnt <n>`: the number of keepalive probes (`TCP_KEEPCNT`); 0 when not set.
    pub clitcpka_cnt: u32,
    /// `clitcpka-idle <t>`: the idle time before the first keepalive probe, in seconds.
    pub clitcpka_idle: u32,
    /// `clitcpka-intvl <t>`: the interval between keepalive probes, in seconds.
    pub clitcpka_intvl: u32,
    /// `option srvtcpka`: enable TCP keepalive on the connections to the servers.
    pub srvtcpka: bool,
    /// `srvtcpka-cnt <n>`: the number of keepalive probes (`TCP_KEEPCNT`); 0 when not set.
    pub srvtcpka_cnt: u32,
    /// `srvtcpka-idle <t>`: the idle time before the first keepalive probe, in seconds.
    pub srvtcpka_idle: u32,
    /// `srvtcpka-intvl <t>`: the interval between keepalive probes, in seconds.
    pub srvtcpka_intvl: u32,
}

/// A backend's `cookie <name> [options]` line (`ck_opts`, `cookie_*` in HAProxy's
/// `struct proxy`). A later line replaces it whole, as HAProxy resets them all.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CookieConfig {
    pub name: String,
    pub rewrite: bool,
    pub indirect: bool,
    pub insert: bool,
    pub prefix: bool,
    pub nocache: bool,
    pub postonly: bool,
    pub preserve: bool,
    pub httponly: bool,
    pub secure: bool,
    /// `dynamic`: a server without a `cookie` value of its own gets one computed from the
    /// backend's `dynamic-cookie-key` and its address and port (`PR_CK_DYNAMIC`).
    pub dynamic: bool,
    /// Every `domain`, joined as HAProxy joins them: `a; domain=b`.
    pub domain: Option<String>,
    /// Every `attr`, joined with `; `.
    pub attrs: Option<String>,
    /// Seconds; 0 is unset.
    pub maxidle: u32,
    pub maxlife: u32,
}

/// A `force-persist` / `ignore-persist` rule (backend and listen only), in the order given:
/// the first matching condition wins (`src/stream.c`, the `persist_rules` list).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PersistRule {
    /// True for `force-persist` (keep a down server named by the cookie, and disable the
    /// final redispatch), false for `ignore-persist` (treat the request as if it had no
    /// cookie, and do not insert the cookie in the response).
    pub is_force: bool,
    /// The condition (`if` or `unless`).
    pub cond: AclCondition,
}

/// Unified timeouts configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TimeoutConfig {
    pub connect: Option<Duration>,
    pub client: Option<Duration>,
    pub client_fin: Option<Duration>,
    /// `timeout client-hs`: the timeout of a connection's handshake (the PROXY or NetScaler
    /// header, or the TLS accept) before its session begins. The handshake runs under
    /// `timeout client` when unset.
    pub client_hs: Option<Duration>,
    pub server: Option<Duration>,
    pub server_fin: Option<Duration>,
    pub http_request: Option<Duration>,
    pub http_keep_alive: Option<Duration>,
    pub check: Option<Duration>,
    pub queue: Option<Duration>,
    pub tunnel: Option<Duration>,
    pub tarpit: Option<Duration>,
}

/// The socket options a `bind` line sets on its listening sockets (T207).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SocketTuning {
    /// `backlog <n>`: the `listen()` backlog; `None` keeps the runtime default.
    pub backlog: Option<u32>,
    /// `maxconn <n>`: the per-listener concurrent-connection limit; `0` is unlimited. `None`
    /// keeps the runtime default (unlimited). Used by `listener_backlog()` as the bind's
    /// `maxconn` (between the bind's `backlog` and the proxy's `maxconn`).
    pub maxconn: Option<u32>,
    /// `v6only` (`Some(true)`) / `v4v6` (`Some(false)`): `IPV6_V6ONLY` on an IPv6 address.
    pub v6only: Option<bool>,
    /// `tcp-ut <delay>`: `TCP_USER_TIMEOUT`.
    pub tcp_user_timeout: Option<Duration>,
    /// `cc <algo>`: `TCP_CONGESTION`.
    pub congestion: Option<String>,
    /// `mss <n>`: `TCP_MAXSEG`.
    pub mss: Option<u32>,
    /// `tcp-md5sig <key>`: the RFC 2385 signature key of the listening socket
    /// (`setsockopt(TCP_MD5SIG)` in `alcyon-rt`'s listener).
    pub md5sig: Option<String>,
    /// `tcp-ss <0|1|2>`: `TCP_SAVE_SYN` on the listening socket: the kernel records the
    /// SYN of every accepted connection for a one-time `getsockopt(TCP_SAVED_SYN)` (the
    /// fetch `fc_saved_syn`), with mode 2 adding its Ethernet header. 0 (the default)
    /// turns the recording off.
    pub tcp_save_syn: u8,
    /// `quic-force-retry`: a QUIC listener answers every new connection with a Retry first
    /// (`QuicEndpoint`'s Retry policy). Accepted on a TCP bind, where it does nothing, as
    /// `HAProxy` accepts it.
    pub quic_force_retry: bool,
    /// `defer-accept`: `TCP_DEFER_ACCEPT = 1` on the listening socket (before `listen()`).
    pub defer_accept: bool,
    /// `tfo`: `TCP_FASTOPEN` = the bind's effective backlog on the listening socket
    /// (before `listen()`).
    pub tfo: bool,
    /// `transparent`: `IP_TRANSPARENT = 1` on the listening socket; if the kernel refuses
    /// it, `IP_FREEBIND = 1` (before `bind()`).
    pub transparent: bool,
    /// `interface <name>`: `SO_BINDTODEVICE = <name>` on the listening socket (before
    /// `bind()`).
    pub interface: Option<String>,
    /// `thread <set>` and `shards <n>` (T736): which workers listen, on how many sockets.
    pub threads: Option<Box<crate::threads::BindThreads>>,
}

/// Maximum OpenSSL `X509_V_ERR_*` code accepted by `HAProxy`'s `crt-ignore-err` and
/// `ca-ignore-err` (`SSL_MAX_VFY_ERROR_CODE` in `include/haproxy/listener-t.h`).
pub const X509_V_ERR_MAX: i32 = 94;

/// OpenSSL `X509_V_ERR_*` constant names indexed by code `0..=94` (`src/ssl_utils.c`).
const X509_V_ERR_NAMES: [&str; 95] = [
    "X509_V_OK",
    "X509_V_ERR_UNSPECIFIED",
    "X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT",
    "X509_V_ERR_UNABLE_TO_GET_CRL",
    "X509_V_ERR_UNABLE_TO_DECRYPT_CERT_SIGNATURE",
    "X509_V_ERR_UNABLE_TO_DECRYPT_CRL_SIGNATURE",
    "X509_V_ERR_UNABLE_TO_DECODE_ISSUER_PUBLIC_KEY",
    "X509_V_ERR_CERT_SIGNATURE_FAILURE",
    "X509_V_ERR_CRL_SIGNATURE_FAILURE",
    "X509_V_ERR_CERT_NOT_YET_VALID",
    "X509_V_ERR_CERT_HAS_EXPIRED",
    "X509_V_ERR_CRL_NOT_YET_VALID",
    "X509_V_ERR_CRL_HAS_EXPIRED",
    "X509_V_ERR_ERROR_IN_CERT_NOT_BEFORE_FIELD",
    "X509_V_ERR_ERROR_IN_CERT_NOT_AFTER_FIELD",
    "X509_V_ERR_ERROR_IN_CRL_LAST_UPDATE_FIELD",
    "X509_V_ERR_ERROR_IN_CRL_NEXT_UPDATE_FIELD",
    "X509_V_ERR_OUT_OF_MEM",
    "X509_V_ERR_DEPTH_ZERO_SELF_SIGNED_CERT",
    "X509_V_ERR_SELF_SIGNED_CERT_IN_CHAIN",
    "X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY",
    "X509_V_ERR_UNABLE_TO_VERIFY_LEAF_SIGNATURE",
    "X509_V_ERR_CERT_CHAIN_TOO_LONG",
    "X509_V_ERR_CERT_REVOKED",
    "X509_V_ERR_NO_ISSUER_PUBLIC_KEY",
    "X509_V_ERR_PATH_LENGTH_EXCEEDED",
    "X509_V_ERR_INVALID_PURPOSE",
    "X509_V_ERR_CERT_UNTRUSTED",
    "X509_V_ERR_CERT_REJECTED",
    "X509_V_ERR_SUBJECT_ISSUER_MISMATCH",
    "X509_V_ERR_AKID_SKID_MISMATCH",
    "X509_V_ERR_AKID_ISSUER_SERIAL_MISMATCH",
    "X509_V_ERR_KEYUSAGE_NO_CERTSIGN",
    "X509_V_ERR_UNABLE_TO_GET_CRL_ISSUER",
    "X509_V_ERR_UNHANDLED_CRITICAL_EXTENSION",
    "X509_V_ERR_KEYUSAGE_NO_CRL_SIGN",
    "X509_V_ERR_UNHANDLED_CRITICAL_CRL_EXTENSION",
    "X509_V_ERR_INVALID_NON_CA",
    "X509_V_ERR_PROXY_PATH_LENGTH_EXCEEDED",
    "X509_V_ERR_KEYUSAGE_NO_DIGITAL_SIGNATURE",
    "X509_V_ERR_PROXY_CERTIFICATES_NOT_ALLOWED",
    "X509_V_ERR_INVALID_EXTENSION",
    "X509_V_ERR_INVALID_POLICY_EXTENSION",
    "X509_V_ERR_NO_EXPLICIT_POLICY",
    "X509_V_ERR_DIFFERENT_CRL_SCOPE",
    "X509_V_ERR_UNSUPPORTED_EXTENSION_FEATURE",
    "X509_V_ERR_UNNESTED_RESOURCE",
    "X509_V_ERR_PERMITTED_VIOLATION",
    "X509_V_ERR_EXCLUDED_VIOLATION",
    "X509_V_ERR_SUBTREE_MINMAX",
    "X509_V_ERR_APPLICATION_VERIFICATION",
    "X509_V_ERR_UNSUPPORTED_CONSTRAINT_TYPE",
    "X509_V_ERR_UNSUPPORTED_CONSTRAINT_SYNTAX",
    "X509_V_ERR_UNSUPPORTED_NAME_SYNTAX",
    "X509_V_ERR_CRL_PATH_VALIDATION_ERROR",
    "X509_V_ERR_PATH_LOOP",
    "X509_V_ERR_SUITE_B_INVALID_VERSION",
    "X509_V_ERR_SUITE_B_INVALID_ALGORITHM",
    "X509_V_ERR_SUITE_B_INVALID_CURVE",
    "X509_V_ERR_SUITE_B_INVALID_SIGNATURE_ALGORITHM",
    "X509_V_ERR_SUITE_B_LOS_NOT_ALLOWED",
    "X509_V_ERR_SUITE_B_CANNOT_SIGN_P_384_WITH_P_256",
    "X509_V_ERR_HOSTNAME_MISMATCH",
    "X509_V_ERR_EMAIL_MISMATCH",
    "X509_V_ERR_IP_ADDRESS_MISMATCH",
    "X509_V_ERR_DANE_NO_MATCH",
    "X509_V_ERR_EE_KEY_TOO_SMALL",
    "X509_V_ERR_CA_KEY_TOO_SMALL",
    "X509_V_ERR_CA_MD_TOO_WEAK",
    "X509_V_ERR_INVALID_CALL",
    "X509_V_ERR_STORE_LOOKUP",
    "X509_V_ERR_NO_VALID_SCTS",
    "X509_V_ERR_PROXY_SUBJECT_NAME_VIOLATION",
    "X509_V_ERR_OCSP_VERIFY_NEEDED",
    "X509_V_ERR_OCSP_VERIFY_FAILED",
    "X509_V_ERR_OCSP_CERT_UNKNOWN",
    "X509_V_ERR_UNSUPPORTED_SIGNATURE_ALGORITHM",
    "X509_V_ERR_SIGNATURE_ALGORITHM_MISMATCH",
    "X509_V_ERR_SIGNATURE_ALGORITHM_INCONSISTENCY",
    "X509_V_ERR_INVALID_CA",
    "X509_V_ERR_PATHLEN_INVALID_FOR_NON_CA",
    "X509_V_ERR_PATHLEN_WITHOUT_KU_KEY_CERT_SIGN",
    "X509_V_ERR_KU_KEY_CERT_SIGN_INVALID_FOR_NON_CA",
    "X509_V_ERR_ISSUER_NAME_EMPTY",
    "X509_V_ERR_SUBJECT_NAME_EMPTY",
    "X509_V_ERR_MISSING_AUTHORITY_KEY_IDENTIFIER",
    "X509_V_ERR_MISSING_SUBJECT_KEY_IDENTIFIER",
    "X509_V_ERR_EMPTY_SUBJECT_ALT_NAME",
    "X509_V_ERR_EMPTY_SUBJECT_SAN_NOT_CRITICAL",
    "X509_V_ERR_CA_BCONS_NOT_CRITICAL",
    "X509_V_ERR_AUTHORITY_KEY_IDENTIFIER_CRITICAL",
    "X509_V_ERR_SUBJECT_KEY_IDENTIFIER_CRITICAL",
    "X509_V_ERR_CA_CERT_MISSING_KEY_USAGE",
    "X509_V_ERR_EXTENSIONS_REQUIRE_VERSION_3",
    "X509_V_ERR_EC_KEY_EXPLICIT_PARAMS",
];

/// Resolves an OpenSSL `X509_V_ERR_*` (or `X509_V_OK`) constant name to its numeric code
/// (`x509_v_err_str_to_int` in `HAProxy` `src/ssl_utils.c`).
#[must_use]
pub fn x509_v_err_code(name: &str) -> Option<i32> {
    X509_V_ERR_NAMES.iter().position(|&n| n == name).and_then(|i| i32::try_from(i).ok())
}

/// Bitmask of ignored OpenSSL `X509_V_ERR_*` codes `1..=94` (`crt-ignore-err` / `ca-ignore-err`),
/// matching `HAProxy`'s `cert_ignerr_bitfield`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct X509ErrMask(pub u128);

impl X509ErrMask {
    /// No errors ignored.
    pub const EMPTY: Self = Self(0);
    /// Every error `1..=94` ignored (`all`).
    pub const ALL: Self = Self((1u128 << 95) - 2);

    /// Whether no error code is marked ignored.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// Marks error `code` (`1..=94`) as ignored.
    pub fn insert(&mut self, code: u8) {
        if i32::from(code) >= 1 && i32::from(code) <= X509_V_ERR_MAX {
            self.0 |= 1u128 << code;
        }
    }

    /// Combines another mask into `self` (repeated `crt-ignore-err`/`ca-ignore-err` keywords).
    pub fn union_with(&mut self, other: Self) {
        self.0 |= other.0;
    }

    /// Whether OpenSSL error `code` (`1..=94`) is ignored by this mask.
    #[must_use]
    pub const fn contains(self, code: i32) -> bool {
        code >= 1 && code <= X509_V_ERR_MAX && (self.0 & (1u128 << code.cast_unsigned())) != 0
    }
}

/// Client certificate verification mode on a `bind ... ssl` line (`verify none|optional|required`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum BindVerify {
    #[default]
    None,
    Optional,
    Required,
}

/// Client certificate authentication settings of a `bind` line (`verify`, `ca-file`,
/// `ca-verify-file`, `crl-file`, `crt-ignore-err`, `ca-ignore-err`, `no-ca-names`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct BindClientAuth {
    /// `verify none|optional|required` (`None` when omitted).
    pub verify: BindVerify,
    /// `ca-file <path>`: trust anchors for client verification and `CertificateRequest` CA hints.
    pub ca_file: Option<String>,
    /// `ca-verify-file <path>`: trust anchors for verification only (not advertised in CA hints).
    pub ca_verify_file: Option<String>,
    /// `crl-file <path>`: PEM-encoded certificate revocation lists checked across the whole chain.
    pub crl_file: Option<String>,
    /// `crt-ignore-err all|<list>`: ignored `X509_V_ERR_*` codes on the client leaf (depth 0).
    pub crt_ignore_err: X509ErrMask,
    /// `ca-ignore-err all|<list>`: ignored `X509_V_ERR_*` codes in the CA chain (depth > 0).
    pub ca_ignore_err: X509ErrMask,
    /// `no-ca-names`: omit CA subject hints from the `CertificateRequest`.
    pub no_ca_names: bool,
    /// Raw bind address token as written (`:443`, `127.0.0.1:8443`), for `HAProxy`'s alert text.
    pub bind_arg: String,
}

/// A Linux abstract `AF_UNIX` bind (`abns@<name>` / `abnsz@<name>`): the name is the whole
/// abstract socket name (no NUL byte, no path). `padded` is `abns@` (the socket is bound with
/// the name NUL-padded to the whole `sun_path`, `addrlen = sizeof(sockaddr_un)`); `abnsz@`
/// binds the exact-length form (`addrlen = 2 + len`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AbstractBind {
    pub name: Box<str>,
    pub padded: bool,
}

impl AbstractBind {
    /// The abstract socket name.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }
    /// `true` for `abns@` (NUL-padded to the whole `sun_path`).
    #[must_use]
    pub fn padded(&self) -> bool {
        self.padded
    }
}

/// The `crt-list` files of a `bind` line, and where a name in them is.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CrtLists {
    /// Each file, and how many `crt` keywords precede it on the line.
    pub files: Vec<(usize, String)>,
    /// What a relative certificate name in them follows: the `crt-base` with its slash, or the
    /// directory of `default-path`; empty for the current directory.
    pub base: String,
    /// The same for the CA and CRL files in the options of a line: the `ca-base`.
    pub ca_base: String,
    /// The limit of an `allow-0rtt` among them, or why the bind cannot have it.
    pub early_data: Option<Result<u32, String>>,
}

/// Bind configuration for frontend listeners.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BindConfig {
    /// Socket options from the `bind` line; `None` when it sets none (boxed: a frontend
    /// and a bind are paid for 60,000 times over in `request_allocations`).
    pub sock: Option<Box<SocketTuning>>,
    /// Client certificate verification settings (`verify`, `ca-file`), `None` when the bind
    /// sets neither (boxed for the same reason as `sock`).
    pub client_auth: Option<Box<BindClientAuth>>,
    /// The configuration line of the `bind` (0 for one made in code), for the messages that
    /// name it.
    pub line: usize,
    pub addr: SocketAddr,
    /// `AF_UNIX` stream socket path (`unix@<path>` or bare `/<path>`); `None` for inet binds
    /// (boxed so inet binds pay one pointer and zero heap allocation, keeping `addr` plain
    /// `SocketAddr` all the way to inet `accept`).
    pub unix: Option<Box<std::path::PathBuf>>,
    /// Linux abstract `AF_UNIX` socket (`abns@<name>` / `abnsz@<name>`); `None` for inet and
    /// path binds (boxed so inet binds pay one pointer and zero heap allocation).
    pub abstract_bind: Option<Box<AbstractBind>>,
    pub quic: bool,
    pub ssl: bool,
    pub crt: Vec<String>,
    /// `crt-list <file>`, or only the `crt-base` for the `crt` directories (boxed: few binds
    /// have one).
    pub crt_lists: Option<Box<CrtLists>>,
    /// `strict-sni`: refuse the handshake (alert 112) when the SNI matches no certificate.
    /// The last of `strict-sni` / `no-strict-sni` on the line wins (`HAProxy`'s behaviour).
    pub strict_sni: Option<bool>,
    /// `default-crt <file>`: the certificate served when the SNI matches no certificate of
    /// the bind (`None` when the line sets none). The first one given wins; the certificate is
    /// also registered in the SNI tree, like a `crt` one.
    pub default_crt: Option<String>,
    /// How many `crt` keywords precede the `default-crt` on the line: where the default
    /// certificate sits in the line order (the oracle ranks the two default candidates by
    /// signature priority, ties broken by insertion order). 0 when the line sets no
    /// `default-crt`.
    pub default_crt_pos: usize,
    /// Global `issuers-chain-path <dir>` (carried over at load): the directory of issuer
    /// certificates used to complete this bind's chain when a `crt` file carries no chain.
    pub issuers_chain_path: Option<String>,
    /// Global `ssl-skip-self-issued-ca` (carried over at load): do not send the self-issued
    /// certificates of this bind's chain.
    pub skip_self_issued_ca: bool,
    pub alpn: Vec<String>,
    pub proto: Option<String>,
    pub accept_proxy: bool,
    pub accept_proxy_v2: bool,
    /// `accept-netscaler-cip <magic>`: connections the bind accepts start with a NetScaler
    /// Client IP header whose first 4 bytes are the magic. `None` when the bind sets none
    /// (0 when the rule that expects one reads it, as in `HAProxy`).
    pub accept_netscaler_cip: Option<u32>,
    /// `name <n>`: what `so_name` reads on connections this bind accepted.
    pub name: Option<String>,
    /// `id <n>`: the listener's explicit numeric id, what `so_id` reads. `None` takes the
    /// next free one in the proxy.
    pub id: Option<u32>,
    /// `ssl-min-ver`, also `force-tlsvN` / `no-tlsvN`, and `ssl-default-bind-options` where the line says nothing.
    pub min_ver: Option<TlsVersion>,
    /// `ssl-max-ver`, likewise.
    pub max_ver: Option<TlsVersion>,
    /// `no-tls-tickets` / `tls-tickets` on the line (`None` when neither): whether the bind
    /// issues TLS 1.2 session tickets (RFC 5077). The last one given wins; `ssl-default-bind-options`
    /// fills in the `None` case in `apply_ssl_default_versions`.
    pub tls_tickets: Option<bool>,
    /// `allow-0rtt`: how many bytes of TLS 1.3 early data the bind takes from one connection
    /// (`tune.bufsize` less `tune.maxrewrite`, as `HAProxy`), or `None` when it takes none.
    pub allow_0rtt: Option<u32>,
    /// `tls-ticket-keys <file>`: the file holding the TLS session-ticket keys (one base64
    /// 48-byte key per line, at least 3). `None` when the bind does not name one. The file is
    /// validated at parse time (as HAProxy does); the ring is loaded from it at bind-build.
    pub tls_ticket_keys: Option<std::path::PathBuf>,
    /// `no-alpn` on the line: do not offer any ALPN on this bind, even when `alpn` is given
    /// (`alpn` resets this, the last one wins).
    pub no_alpn: bool,
    /// `tune.ssl.maxrecord` / `tune.ssl.hard-maxrecord` (global), applied to this SSL bind: the
    /// maximum number of bytes of plaintext in one record, 0 for no limit. The effective limit
    /// is the smaller of the two (the hard cap always applies).
    pub ssl_maxrecord: usize,
    /// `tune.ssl.keylog on` (global), applied to this SSL bind.
    pub ssl_keylog: bool,
    /// `unix` binds only: `bind <path> mode <mode>`, the UNIX socket file's permission bits
    /// (octal), applied with `chmod` on the temporary name before the rename. `None` when the
    /// bind sets none; accepted (and ignored) on inet binds, as in `HAProxy`.
    pub unix_mode: Option<u32>,
    /// `unix` binds only: `bind <path> uid <uid>` or `user <user>`, the UNIX socket file's
    /// owner uid, applied with `chown`. `None` when the bind sets none.
    pub unix_uid: Option<i32>,
    /// `unix` binds only: `bind <path> gid <gid>` or `group <group>`, the UNIX socket
    /// file's owner gid, applied with `chown`. `None` when the bind sets none.
    pub unix_gid: Option<i32>,
    /// `bind ... nice <n>`: the task nice of the sessions this bind accepts (`-1024..=1024`).
    /// 0 when the bind sets none, which is the default: the accepted task is left alone.
    pub nice: i16,
    /// `ssl-load-extra-files` (global): which extra files are looked for when a `crt` PEM
    /// has no private key. `None` when the global section did not set it (the loader then
    /// uses the `HAProxy` default of `all`).
    pub ssl_load_extra_files: Option<SslExtraFiles>,
    /// `ssl-load-extra-del-ext` (global): remove the `.crt` extension before looking for
    /// `<crt>.key`. `None` when the global section did not set it.
    pub ssl_load_extra_del_ext: Option<bool>,
    /// `guid-prefix <p>` on the `bind` line: this listener's GUID, `<p>-<n>` where `<n>` is
    /// the listener's position on the line (one per address, so `bind a,b` has two). `None`
    /// when the line sets no prefix. Built once at parse time; the stats file writes it.
    pub guid: Option<Box<str>>,
    /// NEW-IN-3.5 The `http-hardening` profile of this bind (`bind ... http-hardening
    /// <name>`): the index into the in-memory registry, or `None` when the bind applies no
    /// profile (or the profile is `trusted`/`auto` from a local address). The mask is read
    /// from the registry for every request head, so `set http-hardening` changes it at run
    /// time, from the next request of a connection.
    pub http_hardening: Option<u32>,
    /// `ciphers <list>`: the TLS 1.2 cipher suites this bind offers, in the order given
    /// (`HAProxy`'s OpenSSL names, `,`/`:`-separated). `None` when the bind sets none
    /// (the provider's default). The raw string is kept verbatim, as HAProxy does.
    pub ciphers: Option<String>,
    /// `ciphersuites <list>`: the TLS 1.3 cipher suites this bind offers, in the order given
    /// (IANA names, `,`/`:`-separated). `None` when the bind sets none (the provider's
    /// default). The raw string is kept verbatim, as HAProxy does.
    pub ciphersuites: Option<String>,
    /// `curves <list>`: the key-exchange groups this bind takes, in its order of preference.
    pub curves: Option<String>,
    /// `ecdhe <list>`: the same, used where no `curves` is set.
    pub ecdhe: Option<String>,
    /// `prefer-client-ciphers`: the server chooses the suite by the client's order instead of
    /// its own.
    pub prefer_client_ciphers: bool,
}

impl BindConfig {
    /// Effective UNIX socket ownership/permission settings: the bind's own `mode`/`uid`/`gid`
    /// override the global `unix-bind` settings (`None` when neither sets them). Used at bind
    /// time to decide the `chown`/`chmod` to apply on the socket file.
    #[must_use]
    pub fn effective_unix_opts(&self, global: Option<&GlobalSection>) -> (Option<u32>, Option<i32>, Option<i32>) {
        (
            self.unix_mode.or(global.and_then(|g| g.unix_bind.mode)),
            self.unix_uid.or(global.and_then(|g| g.unix_bind.uid)),
            self.unix_gid.or(global.and_then(|g| g.unix_bind.gid)),
        )
    }

    /// Effective client verification mode (`BindVerify::None` when unset).
    #[must_use]
    pub fn verify(&self) -> BindVerify {
        self.client_auth.as_deref().map_or(BindVerify::None, |c| c.verify)
    }

    /// Configured `ca-file` path, if any.
    #[must_use]
    pub fn ca_file(&self) -> Option<&str> {
        self.client_auth.as_deref().and_then(|c| c.ca_file.as_deref())
    }

    /// Configured `ca-verify-file` path, if any.
    #[must_use]
    pub fn ca_verify_file(&self) -> Option<&str> {
        self.client_auth.as_deref().and_then(|c| c.ca_verify_file.as_deref())
    }

    /// Configured `crl-file` path, if any.
    #[must_use]
    pub fn crl_file(&self) -> Option<&str> {
        self.client_auth.as_deref().and_then(|c| c.crl_file.as_deref())
    }

    /// Ignored client-leaf verification error mask (`crt-ignore-err`).
    #[must_use]
    pub fn crt_ignore_err(&self) -> X509ErrMask {
        self.client_auth.as_deref().map_or(X509ErrMask::EMPTY, |c| c.crt_ignore_err)
    }

    /// Ignored CA-chain verification error mask (`ca-ignore-err`).
    #[must_use]
    pub fn ca_ignore_err(&self) -> X509ErrMask {
        self.client_auth.as_deref().map_or(X509ErrMask::EMPTY, |c| c.ca_ignore_err)
    }

    /// Whether `no-ca-names` suppresses CA hints in the `CertificateRequest`.
    #[must_use]
    pub fn no_ca_names(&self) -> bool {
        self.client_auth.as_deref().is_some_and(|c| c.no_ca_names)
    }

    /// Configured `AF_UNIX` socket path, if this is a unix bind.
    #[must_use]
    pub fn unix_path(&self) -> Option<&std::path::Path> {
        self.unix.as_deref().map(std::path::PathBuf::as_path)
    }

    /// Whether this bind listens on an `AF_UNIX` stream socket rather than an inet address.
    #[must_use]
    pub const fn is_unix(&self) -> bool {
        self.unix.is_some() || self.abstract_bind.is_some()
    }

    /// Human-readable bind address for diagnostic messages (the unix path, or `ip:port`).
    #[must_use]
    pub fn display_addr(&self) -> String {
        if let Some(a) = self.abstract_bind.as_deref() {
            return format!("{}{}", if a.padded { "abns@" } else { "abnsz@" }, a.name);
        }
        match self.unix.as_deref() {
            Some(p) => p.display().to_string(),
            None => self.addr.to_string(),
        }
    }
}

/// Which way a `filter bwlim-*` filter throttles.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BwlimDirection {
    /// `bwlim-in`: bytes forwarded to the server.
    In,
    /// `bwlim-out`: bytes forwarded to the client.
    Out,
}

/// A `filter bwlim-in|bwlim-out <name> default-limit <size> default-period <time>` line,
/// in per-stream mode only (the shared `key`/`table` mode stays refused). A
/// `set-bandwidth-limit` naming the filter takes its limits from the rule, falling back
/// to these defaults for each of `limit` and `period` the rule omits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BwlimFilter {
    pub direction: BwlimDirection,
    pub name: String,
    pub default_limit: u32,
    /// Milliseconds.
    pub default_period_ms: u32,
    /// `min-size`: the smallest piece forwarded while the limit holds the rest back, 0 for any.
    pub min_size: u32,
}

/// A `listen` proxy section combining frontend and backend.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools)]
pub struct ListenSection {
    /// Proxy name / identifier.
    pub name: String,
    /// The `email-alert` setting.
    pub email_alert: EmailAlert,
    /// Address of the first `bind` line (what the proxy reports as its address).
    pub addr: SocketAddr,
    /// Every `bind` line, with its TLS settings. Empty only for a section built in code
    /// that sets `addr` alone: that is one plaintext bind on `addr`.
    pub binds: Vec<BindConfig>,
    /// Operating mode (tcp, http, health).
    pub mode: Mode,
    /// Whether this proxy is disabled.
    pub disabled: bool,
    /// `be-unpublished`: the listen proxy starts with its `unpublished` flag set, as a
    /// `publish backend` on the stats socket would clear it (`PR_FL_BE_UNPUBLISHED`).
    pub be_unpublished: bool,
    /// `description <text>`: free text shown on the stats page above the proxy's table (`px->desc`).
    pub description: Option<String>,
    /// `id <n>`: the proxy's explicit numeric id (`HAProxy` `PR_O_FORCED_ID`); `None` takes the next free one.
    pub id: Option<u32>,
    /// `guid <val>`: global unique identifier in the GUID tree.
    pub guid: Option<Box<str>>,
    /// The `cookie` line: HTTP session persistence.
    pub cookie: Option<CookieConfig>,
    /// `force-persist` / `ignore-persist` rules, in order.
    pub persist_rules: Vec<PersistRule>,
    /// Connect timeout in milliseconds / Duration.
    pub contimeout: Option<Duration>,
    /// Client timeout in milliseconds / Duration.
    pub clitimeout: Option<Duration>,
    /// Server timeout in milliseconds / Duration.
    pub srvtimeout: Option<Duration>,
    /// Modern structured timeouts.
    pub timeouts: TimeoutConfig,
    /// Number of connection retries before failing over (default: 3).
    pub retries: u32,
    /// `retry-on`, as the `RE_*` bits: what a failed attempt is retried on.
    pub retry_on: u32,
    /// Whether reconnection to dispatch address is enabled on error.
    pub redisp: bool,
    /// `load-server-state-from-file` (T490), from `defaults` unless the section has its own.
    pub load_server_state: LoadServerState,
    /// `server-state-file-name` (T490): the file `load-server-state-from-file local` reads,
    /// relative to `server-state-base`; `None` is the section's name.
    pub server_state_file_name: Option<String>,
    /// `dynamic-cookie-key`: the secret the dynamic cookie values are computed from.
    /// `None`: no dynamic cookies.
    pub dynamic_cookie_key: Option<Box<str>>,
    /// `option redispatch <interval>`: retries between redispatches (`redispatch_after`);
    /// negative counts back from the last retry, the default `-1` redispatches on it.
    pub redisp_after: i32,
    /// Maximum concurrent connections for this proxy; 0 when not set, which is the global `maxconn`.
    pub maxconn: u32,
    /// `fullconn <n>`: the dynamic connection limit (0 when not set; see `BackendSection`).
    pub fullconn: Option<u32>,
    /// `max-session-srv-conns <nb>`: how many idle server connections of its own a session
    /// keeps; `None`: the default, 5.
    pub max_session_srv_conns: Option<u32>,
    /// `backlog <n>`: the `listen()` backlog of its binds that set none; 0 when not set.
    pub backlog: u32,
    /// Default dispatch address to connect to.
    pub dispatch: Option<SocketAddr>,
    /// Known backend servers.
    pub servers: Vec<Server>,
    /// The explicit `id` and the initial health of some of the servers.
    pub server_extras: ServerExtras,
    /// Syslog logging destinations (up to 2).
    pub logs: Vec<LogConfig>,
    /// `log global`: inherit the targets declared in the `global` section.
    pub log_global: bool,
    /// `option log-health-checks`: log every check whose health counter moved, not only
    /// the transitions between UP and DOWN.
    /// `log-format`, or the default chosen by `option httplog` / `option tcplog`.
    pub log_format: Option<LogFormatSpec>,
    /// `unique-id-format`: the transaction's unique ID, built when first used.
    pub unique_id_format: Option<Located<String>>,
    /// `error-log-format`: the line for a connection that fails before a stream exists
    /// (a failed TLS handshake, a refused PROXY header, a request the mux refuses).
    pub error_log_format: Option<Located<String>>,
    /// `log-format-sd`: the STRUCTURED-DATA of the lines this proxy sends to an `rfc5424`
    /// target.
    pub log_format_sd: Option<Located<String>>,
    /// `log-steps <steps>`: the log steps this proxy sends. `None` is no directive;
    /// `Some(0)` is `all`; otherwise the bitmask of the named steps
    /// (`accept`=0x01, `request`=0x02, `connect`=0x04, `response`=0x08, `error`=0x10,
    /// `close`=0x20, plus the `do-log` steps).
    pub log_steps: Option<u8>,
    /// `unique-id-header`: the request header the unique ID is sent to the server in.
    pub unique_id_header: Option<String>,
    /// `http-send-name-header`: the request header the server's name is sent to it in.
    pub send_name_header: Option<String>,
    /// `capture request header`, in declaration order.
    pub req_header_captures: Vec<HeaderCapture>,
    /// `capture response header`, in declaration order.
    pub res_header_captures: Vec<HeaderCapture>,
    /// `capture cookie <name> len <n>`: the cookie the frontend captures (`%CC`/`%CS`); a
    /// second line replaces the first.
    pub cookie_capture: Option<CookieCapture>,
    pub log_health_checks: bool,
    /// `option http-buffer-request`: wait for the request body before the rules run (as
    /// an implicit `http-request wait-for-body` ahead of them).
    pub buffer_request: bool,
    /// `option http-use-proxy-header`: a request whose target is not origin-form (an
    /// absolute URI or a `CONNECT`) is treated as a forward-proxy request.
    pub use_proxy_header: bool,
    /// `option abortonclose` (`Some(true)`), `no option abortonclose` (`Some(false)`), or
    /// neither: then on for an HTTP stream, as `HAProxy` has it (`proxy_abrt_close_def`).
    pub abortonclose: Option<bool>,
    /// `option idle-close-on-response` (`Some(true)`), `no option idle-close-on-response`
    /// (`Some(false)`), or neither (`None`). Only meaningful in HTTP mode; a `mode tcp`
    /// frontend/listen is warned about and the option is ignored.
    pub idle_close_on_response: Option<bool>,
    /// `option nolinger` (`Some(true)`), `no option nolinger` (`Some(false)`), or
    /// neither (`None`): off, as `HAProxy` has it.
    pub nolinger: Option<bool>,
    /// `option h1-case-adjust-bogus-client` ([`H1_ADJ_CLIENT`]) and `-server` ([`H1_ADJ_SERVER`]).
    pub h1_adjust: u8,
    /// The last of `option http-keep-alive`, `http-server-close` and `httpclose`.
    pub http_mode: HttpMode,
    /// `option http-pretend-keepalive` (`Some(true)`), `no option http-pretend-keepalive`
    /// (`Some(false)`), or neither (`None`).
    pub http_pretend_keepalive: Option<bool>,
    /// `option http-restrict-req-hdr-names`: what to do with a request header whose name has a
    /// character other than a letter, a digit or `-`.
    pub restrict_req_hdr_names: HttpRestrictReqHdrNames,
    /// `option persist`: a server a cookie or stick table names is used even when it is down.
    pub persist: bool,
    /// `persist rdp-cookie`: see [`BackendSection::rdp_cookie_name`].
    pub rdp_cookie_name: Option<String>,
    /// `option checkcache`: a cacheable response that sets a cookie is blocked with a 502.
    pub checkcache: bool,
    /// `option prefer-last-server`: see [`BackendSection::prefer_last_server`].
    pub prefer_last_server: bool,
    /// `max-keep-alive-queue <n>`: see [`BackendSection::max_keep_alive_queue`].
    pub max_keep_alive_queue: Option<i32>,
    /// `rate-limit sessions <n>`; `None` is not set (no limit).
    pub rate_limit_sessions: Option<u32>,
    /// The `rate-limit sessions` value this section inherited from its `defaults` (or `None`).
    /// Carried only for the duplicate-override warning; not read by the data path.
    pub inherited_rate_limit_sessions: Option<u32>,
    /// `option dontlognull`: no log line for a connection that carried nothing.
    pub dontlognull: bool,
    /// `option socket-stats`: the listeners of the section that sets it count for themselves
    /// (one `show stat` row per `bind`).
    pub socket_stats: bool,
    /// `option http-ignore-probes`: a connection that sends nothing before it closes or
    /// times out is sent nothing, not logged and not counted.
    pub http_ignore_probes: bool,
    /// `option disable-h2-upgrade`: forbid the implicit h2c upgrade on this HTTP/1 listener.
    pub disable_h2_upgrade: bool,
    /// `option dontlog-normal`, `option log-separate-errors` and `option logasap`, as the
    /// `LOG_OPT_*` bits.
    pub log_opts: u8,
    /// Client header regex rewrite rules (up to 10).
    pub cliexp: Vec<HeaderExp>,
    /// Server header regex rewrite rules (up to 10).
    pub srvexp: Vec<HeaderExp>,
    /// Declared ACL rules.
    pub acls: Vec<AclRule>,
    /// Dynamic switching rules (`use_backend <name> [if|unless <acl_cond>]`).
    pub use_backends: Vec<UseBackendRule>,
    /// `force-be-switch if|unless <cond>`: when one matches, `use_backend` and
    /// `default_backend` may pick a backend that is disabled.
    pub force_be_switch: Vec<AclCondition>,
    /// `monitor fail if|unless <cond>`: when one holds, the `monitor-uri` answer is a 503.
    pub monitor_fail: Vec<AclCondition>,
    /// `monitor-uri <uri>`: requests for this URI are answered by the proxy itself, for
    /// an external load balancer's health probe (`src/http_ana.c`).
    pub monitor_uri: Option<String>,
    /// Default backend name to forward traffic to.
    pub default_backend: Option<String>,
    /// Load balancing algorithm.
    pub balance: BalanceAlgorithm,
    /// The options of a `balance uri` line (none after any other `balance`).
    pub balance_uri: UriHash,
    /// `option allbackups`: when every active server is down, balance across all usable
    /// backups instead of the first one.
    pub allbackups: bool,
    /// Stick table configuration.
    pub stick_table: Option<StickTableConfigAst>,
    /// `filter bwlim-in|bwlim-out` lines, in per-stream mode.
    pub bwlim_filters: Vec<BwlimFilter>,
    /// Stick rules.
    pub stick_rules: Vec<StickRule>,
    /// TCP-request inspect delay.
    pub tcp_req_inspect_delay: Option<Duration>,
    /// Modern TCP-request connection rules.
    pub tcp_req_conn_rules: Vec<Located<TcpReqConnRule>>,
    /// Modern TCP-request session rules.
    pub tcp_req_session_rules: Vec<Located<TcpReqSessionRule>>,
    /// Modern TCP-request content rules.
    pub tcp_req_content_rules: Vec<Located<TcpReqContentRule>>,
    /// TCP-response inspect delay.
    pub tcp_res_inspect_delay: Option<Duration>,
    /// Modern TCP-response content rules.
    pub tcp_res_content_rules: Vec<Located<TcpResContentRule>>,
    /// Modern HTTP-request rules.
    pub http_req_rules: Vec<Located<HttpReqRule>>,
    /// Modern HTTP-response rules.
    pub http_res_rules: Vec<Located<HttpResRule>>,
    /// Modern HTTP-after-response rules.
    pub http_after_res_rules: Vec<Located<HttpAfterResRule>>,
    /// Whether this listen section accepts PROXY protocol (v1 or v2).
    pub accept_proxy: bool,
    /// Whether this listen section strictly requires PROXY protocol v2.
    pub accept_proxy_v2: bool,
    /// Forwardfor header options.
    pub forwardfor: Option<String>,
    /// `option forwardfor ... if-none` (without it, `HAProxy` adds the header always).
    pub forwardfor_if_none: bool,
    /// `option forwardfor header <name>`: the header to write the address in; `None` when the
    /// standard `X-Forwarded-For` is used.
    pub forwardfor_header_name: Option<Box<str>>,
    /// `option forwarded`: the RFC 7239 header parameters to add; `None` when it is off.
    pub forwarded: Option<Box<Forwarded>>,
    /// Originalto header options.
    pub originalto: Option<String>,
    /// `option originalto header <name>`: the header to write the address in; `None` when the
    /// standard `X-Original-To` is used.
    pub originalto_header_name: Option<Box<str>>,
    /// Default server options applied to all servers in this listen section.
    pub default_server: Option<DefaultServerConfig>,
    /// Named `default-server` settings (`default-server name <n>`), used only by `server ... from`.
    pub named_default_servers: std::collections::HashMap<String, DefaultServerConfig>,
    /// `use-server <server> if|unless <cond>` rules, in order.
    pub use_servers: Vec<UseServerRule>,
    /// HTTP connection reuse strategy (`http-reuse`).
    pub http_reuse: Option<HttpReuse>,
    /// Hashing method for hash-based balancing algorithms (`hash-type`).
    pub hash_type: Option<HashType>,
    /// Affinity-preservation mode for hash-based algorithms (`hash-preserve-affinity`).
    pub hash_preserve_affinity: Option<HashPreserveAffinity>,
    /// `hash-balance-factor`: the maximum number of connections one server of a consistent-hash
    /// backend may hold. `0` is the default (no bound).
    pub hash_balance_factor: u32,
    /// Stats applet and dashboard configuration.
    pub stats: StatsConfig,
    /// HTTP check configuration (`option httpchk`).
    pub httpchk: Option<HttpChkConfig>,
    /// Protocol-specific check configuration (`option redis-check`, `option smtpchk`, etc.).
    pub proto_check: Option<ProtoCheckConfig>,
    /// Custom HTTP check directives (`http-check`).
    pub http_checks: Vec<HttpCheckAction>,
    /// This section has `http-check` rules or `option httpchk` of its own, so none of the
    /// defaults' were kept (`HAProxy` hands a proxy the defaults' rule set only when it
    /// has none).
    pub http_check_own: bool,
    /// Custom TCP check directives (`tcp-check`).
    pub tcp_checks: Vec<TcpCheckAction>,
    /// TCP check mode enabled (`option tcp-check`).
    pub tcp_check: bool,
    /// Custom error pages (`errorfile`/`errorfiles`), keyed by status code.
    pub error_files: HashMap<u16, Vec<u8>>,
    /// `http-error` overrides, keyed by status code.
    pub error_replies: HashMap<u16, ErrorPageSource>,
    /// Log tag (`log-tag`).
    pub log_tag: Option<std::sync::Arc<str>>,
    /// This section has an `option httpchk` line of its own (so far): that is what
    /// plants the implicit `http-check send` in its ruleset; an inherited
    /// `option httpchk` does not (`HAProxy` keys the http-check ruleset per section).
    pub httpchk_own: bool,
    /// `option clitcpka`: enable TCP keepalive on the accepted client connections.
    pub clitcpka: bool,
    /// `clitcpka-cnt <n>`: the number of keepalive probes (`TCP_KEEPCNT`); 0 when not set.
    pub clitcpka_cnt: u32,
    /// `clitcpka-idle <t>`: the idle time before the first keepalive probe, in seconds.
    pub clitcpka_idle: u32,
    /// `clitcpka-intvl <t>`: the interval between keepalive probes, in seconds.
    pub clitcpka_intvl: u32,
    /// `option srvtcpka`: enable TCP keepalive on the connections to the servers.
    pub srvtcpka: bool,
    /// `srvtcpka-cnt <n>`: the number of keepalive probes (`TCP_KEEPCNT`); 0 when not set.
    pub srvtcpka_cnt: u32,
    /// `srvtcpka-idle <t>`: the idle time before the first keepalive probe, in seconds.
    pub srvtcpka_idle: u32,
    /// `srvtcpka-intvl <t>`: the interval between keepalive probes, in seconds.
    pub srvtcpka_intvl: u32,
}

/// Stats configuration options for a proxy.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct StatsConfig {
    pub enable: bool,
    pub uri: Option<String>,
    pub refresh: Option<Duration>,
    pub admin: bool,
    /// One entry per `stats admin` line, in order: `None` for a line without a condition
    /// (always), else its `if`/`unless` condition. The page is administrable when any entry
    /// holds (`uri_auth->admin_rules`, `http_handle_stats`).
    pub admin_rules: Vec<Option<AclCondition>>,
    pub show_legends: bool,
    pub show_desc: Option<Box<str>>,
    pub show_node: Option<Box<str>>,
    /// A `stats` line of the proxy's own has dropped what `defaults` set (see `detach`).
    pub detached: bool,
    /// `stats auth`, `realm`, `show-version`, `http-request` and `scope`; boxed, as almost no
    /// proxy has any of them.
    pub auth: Option<Box<StatsAuth>>,
    /// The proxy's own timeouts before `defaults` inherited into them (`%Tt` and the stats
    /// socket report them). Boxed: it is a `TimeoutConfig`, which `Proxy` holds through this
    /// `StatsConfig` by value, so a new timeout keyword must not grow every `Proxy`.
    pub raw_timeouts: Box<TimeoutConfig>,
    pub forwardfor: Option<String>,
    /// `option forwardfor ... if-none` (without it, `HAProxy` adds the header always).
    pub forwardfor_if_none: bool,
    /// `option forwardfor header <name>`: the header to write the address in; `None` when the
    /// standard `X-Forwarded-For` is used.
    pub forwardfor_header_name: Option<Box<str>>,
    /// `option forwarded`: the RFC 7239 header parameters to add; `None` when it is off.
    pub forwarded: Option<Box<Forwarded>>,
    pub originalto: Option<String>,
    /// `option originalto header <name>`: the header to write the address in; `None` when the
    /// standard `X-Original-To` is used.
    pub originalto_header_name: Option<Box<str>>,
    pub maxrewrite: Option<usize>,
    /// `option accept-unsafe-violations-in-http-request`: a `#` in the request target (and a
    /// forbidden character in an absolute-form authority) is let through, not refused.
    pub accept_unsafe_request: bool,
    /// `option accept-unsafe-violations-in-http-response` (and its deprecated alias
    /// `accept-invalid-http-response`): what `alcyon_proto::response_head` lets through from a
    /// server under the option (T275).
    pub accept_unsafe_response: bool,
}

/// What `stats auth`, `stats realm`, `stats show-version`, `stats http-request` and
/// `stats scope` set.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct StatsAuth {
    /// `stats auth <user>:<password>`, in the order written (a repeated user is ignored).
    pub users: Vec<(Box<str>, Box<str>)>,
    /// Line of the first `stats auth` directive, for the synthesized auth rule.
    pub auth_line: Option<std::num::NonZeroU32>,
    /// `stats realm`.
    pub realm: Option<Box<str>>,
    /// `stats show-version` (and not `hide-version` after it): the page names the build.
    pub show_version: bool,
    /// `stats http-request`, then the rule `stats auth` becomes (see `finish_stats_auth`).
    pub http_req_rules: Vec<Located<HttpReqRule>>,
    /// `stats scope <proxy>`, in the order written (a repeated name is ignored, as in
    /// HAProxy's `stats_add_scope`). `.` names the proxy serving the page. The stats page
    /// shows a proxy only when its name is here, or when the list is empty (no scope line).
    pub scopes: Vec<Box<str>>,
}

impl StatsConfig {
    /// The first `stats` line of a proxy drops everything `defaults` set for the stats page
    /// (`stats_uri_auth_drop` in cfgparse-listen.c): not the uri alone, the auth and the
    /// rest too. The fields that are not the page's stay.
    pub fn detach(&mut self) {
        if !self.detached {
            self.detached = true;
            self.enable = false;
            self.uri = None;
            self.refresh = None;
            self.admin = false;
            self.admin_rules.clear();
            self.show_legends = false;
            self.show_desc = None;
            self.show_node = None;
            self.auth = None;
        }
    }

    /// The `stats http-request` rules, `stats auth`'s included.
    #[must_use]
    pub fn http_req_rules(&self) -> &[Located<HttpReqRule>] {
        self.auth.as_deref().map_or(&[], |a| &a.http_req_rules)
    }

    /// Whether the page names the build (`stats show-version`).
    #[must_use]
    pub fn show_version(&self) -> bool {
        self.auth.as_deref().is_some_and(|a| a.show_version)
    }

    /// The `stats scope` names, in the order written (HAProxy's `uri_auth->scope`); `None`
    /// when no scope line was written, in which case every proxy is in scope.
    #[must_use]
    pub fn scope_names(&self) -> Option<&[Box<str>]> {
        self.auth.as_deref().filter(|a| !a.scopes.is_empty()).map(|a| &*a.scopes)
    }

    /// What a proxy takes from the `defaults` it follows. HAProxy shares the defaults' whole
    /// stats page setup (uri, auth, realm, ...) with a proxy that has no `stats` line, and a
    /// proxy with one starts from nothing (`detach`); measured on 3.5-dev8.
    #[must_use]
    pub fn inherited(&self) -> Self {
        Self { detached: false, ..self.clone() }
    }
}

impl Default for ListenSection {
    fn default() -> Self {
        Self {
            name: String::new(),
            email_alert: EmailAlert::default(),
            addr: SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED), 0),
            binds: Vec::new(),
            mode: Mode::Tcp,
            disabled: false,
            be_unpublished: false,
            id: None,
            guid: None,
            description: None,
            cookie: None,
            persist_rules: Vec::new(),
            contimeout: None,
            clitimeout: None,
            srvtimeout: None,
            timeouts: TimeoutConfig::default(),
            retries: 3,
            retry_on: RE_CONN_FAILED,
            redisp: false,
            load_server_state: LoadServerState::None,
            server_state_file_name: None,
            dynamic_cookie_key: None,
            redisp_after: -1,
            maxconn: 0,
            fullconn: None,
            max_session_srv_conns: None,
            backlog: 0,
            dispatch: None,
            default_server: None,
            named_default_servers: std::collections::HashMap::new(),
            use_servers: Vec::new(),
            servers: Vec::new(),
            server_extras: ServerExtras::default(),
            logs: Vec::new(),
            log_global: false,
            log_format: None,
            unique_id_format: None,
            error_log_format: None,
            log_format_sd: None,
            log_steps: None,
            unique_id_header: None,
            send_name_header: None,
            req_header_captures: Vec::new(),
            res_header_captures: Vec::new(),
            cookie_capture: None,
            log_health_checks: false,
            buffer_request: false,
            use_proxy_header: false,
            abortonclose: None,
            idle_close_on_response: None,
            nolinger: None,
            h1_adjust: 0,
            http_mode: HttpMode::KeepAlive,
            http_pretend_keepalive: None,
            restrict_req_hdr_names: HttpRestrictReqHdrNames::Preserve,
            persist: false,
            rdp_cookie_name: None,
            checkcache: false,
            prefer_last_server: false,
            max_keep_alive_queue: None,
            rate_limit_sessions: None,
            inherited_rate_limit_sessions: None,
            dontlognull: false,
            socket_stats: false,
            http_ignore_probes: false,
            disable_h2_upgrade: false,
            log_opts: 0,
            cliexp: Vec::new(),
            srvexp: Vec::new(),
            acls: Vec::new(),
            use_backends: Vec::new(),
            force_be_switch: Vec::new(),
            monitor_fail: Vec::new(),
            monitor_uri: None,
            default_backend: None,
            balance: BalanceAlgorithm::default(),
            balance_uri: UriHash::default(),
            allbackups: false,
            stick_table: None,
            bwlim_filters: Vec::new(),
            stick_rules: Vec::new(),
            tcp_req_inspect_delay: None,
            tcp_req_conn_rules: Vec::new(),
            tcp_req_session_rules: Vec::new(),
            tcp_req_content_rules: Vec::new(),
            tcp_res_inspect_delay: None,
            tcp_res_content_rules: Vec::new(),
            http_req_rules: Vec::new(),
            http_res_rules: Vec::new(),
            http_after_res_rules: Vec::new(),
            accept_proxy: false,
            accept_proxy_v2: false,
            http_reuse: None,
            hash_type: None,
            hash_preserve_affinity: None,
            hash_balance_factor: 0,
            forwardfor: None,
            forwardfor_if_none: false,
            forwardfor_header_name: None,
            forwarded: None,
            originalto: None,
            originalto_header_name: None,
            stats: StatsConfig::default(),
            httpchk: None,
            proto_check: None,
            http_checks: Vec::new(),
            http_check_own: false,
            tcp_checks: Vec::new(),
            tcp_check: false,
            error_files: HashMap::new(),
            error_replies: HashMap::new(),
            log_tag: None,
            httpchk_own: false,
            clitcpka: false,
            clitcpka_cnt: 0,
            clitcpka_idle: 0,
            clitcpka_intvl: 0,
            srvtcpka: false,
            srvtcpka_cnt: 0,
            srvtcpka_idle: 0,
            srvtcpka_intvl: 0,
        }
    }
}

/// A `frontend` proxy section.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools)]
pub struct FrontendSection {
    /// Frontend name / identifier.
    pub name: String,
    /// The `email-alert` setting.
    pub email_alert: EmailAlert,
    /// Listening socket address (primary/legacy).
    pub bind: Option<SocketAddr>,
    /// Multiple bind listeners with SSL/ALPN/PROXY protocol options.
    pub binds: Vec<BindConfig>,
    /// Operating mode (tcp, http, health).
    pub mode: Mode,
    /// Whether this frontend is disabled.
    pub disabled: bool,
    /// `description <text>`: free text shown on the stats page above the proxy's table (`px->desc`).
    pub description: Option<String>,
    /// `id <n>`: the proxy's explicit numeric id (`HAProxy` `PR_O_FORCED_ID`); `None` takes the next free one.
    pub id: Option<u32>,
    /// `guid <val>`: global unique identifier in the GUID tree.
    pub guid: Option<Box<str>>,
    /// Client timeout in milliseconds / Duration.
    pub clitimeout: Option<Duration>,
    /// Structured timeouts.
    pub timeouts: TimeoutConfig,
    /// Maximum concurrent connections for this proxy; 0 when not set, which is the global `maxconn`.
    pub maxconn: u32,
    /// `max-session-srv-conns <nb>`: how many idle server connections of its own a session
    /// keeps; `None`: the default, 5.
    pub max_session_srv_conns: Option<u32>,
    /// `backlog <n>`: the `listen()` backlog of its binds that set none; 0 when not set.
    pub backlog: u32,
    /// Default backend name to forward traffic to.
    pub default_backend: Option<String>,
    /// Dynamic switching rules (`use_backend <name> [if|unless <acl_cond>]`).
    pub use_backends: Vec<UseBackendRule>,
    /// `force-be-switch if|unless <cond>`: when one matches, `use_backend` and
    /// `default_backend` may pick a backend that is disabled.
    pub force_be_switch: Vec<AclCondition>,
    /// `monitor fail if|unless <cond>`: when one holds, the `monitor-uri` answer is a 503.
    pub monitor_fail: Vec<AclCondition>,
    /// `monitor-uri <uri>`: requests for this URI are answered by the proxy itself, for
    /// an external load balancer's health probe (`src/http_ana.c`).
    pub monitor_uri: Option<String>,
    /// Declared ACL rules.
    pub acls: Vec<AclRule>,
    /// Client header regex rewrite rules.
    pub cliexp: Vec<HeaderExp>,
    /// Syslog logging destinations.
    pub logs: Vec<LogConfig>,
    /// `log global`: inherit the targets declared in the `global` section.
    pub log_global: bool,
    /// `option log-health-checks`: log every check whose health counter moved, not only
    /// the transitions between UP and DOWN.
    /// `log-format`, or the default chosen by `option httplog` / `option tcplog`.
    pub log_format: Option<LogFormatSpec>,
    /// `unique-id-format`: the transaction's unique ID, built when first used.
    pub unique_id_format: Option<Located<String>>,
    /// `error-log-format`: the line for a connection that fails before a stream exists
    /// (a failed TLS handshake, a refused PROXY header, a request the mux refuses).
    pub error_log_format: Option<Located<String>>,
    /// `log-format-sd`: the STRUCTURED-DATA of the lines this proxy sends to an `rfc5424`
    /// target.
    pub log_format_sd: Option<Located<String>>,
    /// `log-steps <steps>`: the log steps this proxy sends. `None` is no directive;
    /// `Some(0)` is `all`; otherwise the bitmask of the named steps
    /// (`accept`=0x01, `request`=0x02, `connect`=0x04, `response`=0x08, `error`=0x10,
    /// `close`=0x20, plus the `do-log` steps).
    pub log_steps: Option<u8>,
    /// `unique-id-header`: the request header the unique ID is sent to the server in.
    pub unique_id_header: Option<String>,
    /// `http-send-name-header`: the request header the server's name is sent to it in.
    pub send_name_header: Option<String>,
    /// `capture request header`, in declaration order.
    pub req_header_captures: Vec<HeaderCapture>,
    /// `capture response header`, in declaration order.
    pub res_header_captures: Vec<HeaderCapture>,
    /// `capture cookie <name> len <n>`: the cookie the frontend captures (`%CC`/`%CS`); a
    /// second line replaces the first.
    pub cookie_capture: Option<CookieCapture>,
    pub log_health_checks: bool,
    /// `option http-buffer-request`: wait for the request body before the rules run (as
    /// an implicit `http-request wait-for-body` ahead of them).
    pub buffer_request: bool,
    /// `option http-use-proxy-header`: a request whose target is not origin-form (an
    /// absolute URI or `CONNECT x:443`) is treated as a forward-proxy request: basic
    /// auth reads `Proxy-Authorization`, and `http-request auth` answers 407 with
    /// `Proxy-Authenticate`.
    pub use_proxy_header: bool,
    /// The last of `option http-keep-alive`, `http-server-close` and `httpclose`.
    pub http_mode: HttpMode,
    /// `option http-pretend-keepalive` (`Some(true)`), `no option http-pretend-keepalive`
    /// (`Some(false)`), or neither (`None`).
    pub http_pretend_keepalive: Option<bool>,
    /// `option http-restrict-req-hdr-names`: what to do with a request header whose name has a
    /// character other than a letter, a digit or `-`.
    pub restrict_req_hdr_names: HttpRestrictReqHdrNames,
    /// `option dontlognull`: no log line for a connection that carried nothing.
    pub dontlognull: bool,
    /// `option socket-stats`: the listeners of the section that sets it count for themselves
    /// (one `show stat` row per `bind`).
    pub socket_stats: bool,
    /// `option http-ignore-probes`: a connection that sends nothing before it closes or
    /// times out is sent nothing, not logged and not counted.
    pub http_ignore_probes: bool,
    /// `option disable-h2-upgrade`: forbid the implicit h2c upgrade on this HTTP/1 listener.
    pub disable_h2_upgrade: bool,
    /// `option h1-case-adjust-bogus-client` ([`H1_ADJ_CLIENT`]).
    pub h1_adjust: u8,
    /// `option abortonclose` (`Some(true)`), `no option abortonclose` (`Some(false)`), or
    /// neither: then on for an HTTP stream, as `HAProxy` has it (`proxy_abrt_close_def`).
    pub abortonclose: Option<bool>,
    /// `option nolinger` (`Some(true)`), `no option nolinger` (`Some(false)`), or
    /// neither (`None`): off, as `HAProxy` has it.
    pub nolinger: Option<bool>,
    /// `option idle-close-on-response` (`Some(true)`), `no option idle-close-on-response`
    /// (`Some(false)`), or neither (`None`). Only meaningful in HTTP mode; a `mode tcp`
    /// frontend is warned about and the option is ignored.
    pub idle_close_on_response: Option<bool>,
    /// `option dontlog-normal`, `option log-separate-errors` and `option logasap`, as the
    /// `LOG_OPT_*` bits.
    pub log_opts: u8,
    /// Stick table configuration.
    pub stick_table: Option<StickTableConfigAst>,
    /// `filter bwlim-in|bwlim-out` lines, in per-stream mode.
    pub bwlim_filters: Vec<BwlimFilter>,
    /// Stick rules.
    pub stick_rules: Vec<StickRule>,
    /// TCP-request inspect delay.
    pub tcp_req_inspect_delay: Option<Duration>,
    /// Modern TCP-request connection rules.
    pub tcp_req_conn_rules: Vec<Located<TcpReqConnRule>>,
    /// Modern TCP-request session rules.
    pub tcp_req_session_rules: Vec<Located<TcpReqSessionRule>>,
    /// Modern TCP-request content rules.
    pub tcp_req_content_rules: Vec<Located<TcpReqContentRule>>,
    /// Modern HTTP-request rules.
    pub http_req_rules: Vec<Located<HttpReqRule>>,
    /// Modern HTTP-response rules.
    pub http_res_rules: Vec<Located<HttpResRule>>,
    /// Modern HTTP-after-response rules.
    pub http_after_res_rules: Vec<Located<HttpAfterResRule>>,
    /// Whether this frontend accepts PROXY protocol (v1 or v2).
    pub accept_proxy: bool,
    /// Whether this frontend strictly requires PROXY protocol v2.
    pub accept_proxy_v2: bool,
    /// Forwardfor header options.
    pub forwardfor: Option<String>,
    /// `option forwardfor ... if-none` (without it, `HAProxy` adds the header always).
    pub forwardfor_if_none: bool,
    /// `option forwardfor header <name>`: the header to write the address in; `None` when the
    /// standard `X-Forwarded-For` is used.
    pub forwardfor_header_name: Option<Box<str>>,
    /// Originalto header options.
    pub originalto: Option<String>,
    /// `option originalto header <name>`: the header to write the address in; `None` when the
    /// standard `X-Original-To` is used.
    pub originalto_header_name: Option<Box<str>>,
    /// Stats applet and dashboard configuration.
    pub stats: StatsConfig,
    /// Custom error pages (`errorfile`/`errorfiles`), keyed by status code.
    pub error_files: HashMap<u16, Vec<u8>>,
    /// `http-error` overrides, keyed by status code.
    pub error_replies: HashMap<u16, ErrorPageSource>,
    /// Log tag (`log-tag`).
    pub log_tag: Option<std::sync::Arc<str>>,
    /// `option clitcpka`: enable TCP keepalive on the accepted client connections.
    pub clitcpka: bool,
    /// `clitcpka-cnt <n>`: the number of keepalive probes (`TCP_KEEPCNT`); 0 when not set.
    pub clitcpka_cnt: u32,
    /// `clitcpka-idle <t>`: the idle time before the first keepalive probe, in seconds.
    pub clitcpka_idle: u32,
    /// `clitcpka-intvl <t>`: the interval between keepalive probes, in seconds.
    pub clitcpka_intvl: u32,
    /// `rate-limit sessions <n>`; `None` is not set (no limit).
    pub rate_limit_sessions: Option<u32>,
    /// The `rate-limit sessions` value this section inherited from its `defaults` (or `None`).
    /// Carried only for the duplicate-override warning; not read by the data path.
    pub inherited_rate_limit_sessions: Option<u32>,
    /// `filter spoe [engine <id>] config <file>` lines, with the SPOE config files they
    /// loaded (C0388-SPOECORE). A frontend only: `filter spoe` on a backend or a listen is
    /// refused.
    pub spoe_filters: Vec<SpoeFilter>,
}

impl Default for FrontendSection {
    fn default() -> Self {
        Self {
            name: String::new(),
            email_alert: EmailAlert::default(),
            bind: None,
            binds: Vec::new(),
            mode: Mode::Tcp,
            disabled: false,
            id: None,
            guid: None,
            description: None,
            clitimeout: None,
            timeouts: TimeoutConfig::default(),
            maxconn: 0,
            max_session_srv_conns: None,
            backlog: 0,
            default_backend: None,
            use_backends: Vec::new(),
            force_be_switch: Vec::new(),
            monitor_fail: Vec::new(),
            monitor_uri: None,
            acls: Vec::new(),
            cliexp: Vec::new(),
            logs: Vec::new(),
            log_global: false,
            log_format: None,
            unique_id_format: None,
            error_log_format: None,
            log_format_sd: None,
            log_steps: None,
            unique_id_header: None,
            send_name_header: None,
            req_header_captures: Vec::new(),
            res_header_captures: Vec::new(),
            cookie_capture: None,
            log_health_checks: false,
            buffer_request: false,
            use_proxy_header: false,
            http_mode: HttpMode::KeepAlive,
            http_pretend_keepalive: None,
            restrict_req_hdr_names: HttpRestrictReqHdrNames::Preserve,
            dontlognull: false,
            socket_stats: false,
            http_ignore_probes: false,
            disable_h2_upgrade: false,
            h1_adjust: 0,
            abortonclose: None,
            nolinger: None,
            idle_close_on_response: None,
            log_opts: 0,
            stick_table: None,
            bwlim_filters: Vec::new(),
            stick_rules: Vec::new(),
            tcp_req_inspect_delay: None,
            tcp_req_conn_rules: Vec::new(),
            tcp_req_session_rules: Vec::new(),
            tcp_req_content_rules: Vec::new(),
            http_req_rules: Vec::new(),
            http_res_rules: Vec::new(),
            http_after_res_rules: Vec::new(),
            accept_proxy: false,
            accept_proxy_v2: false,
            forwardfor: None,
            forwardfor_if_none: false,
            forwardfor_header_name: None,
            originalto: None,
            originalto_header_name: None,
            stats: StatsConfig::default(),
            error_files: HashMap::new(),
            error_replies: HashMap::new(),
            log_tag: None,
            clitcpka: false,
            clitcpka_cnt: 0,
            clitcpka_idle: 0,
            clitcpka_intvl: 0,
            rate_limit_sessions: None,
            inherited_rate_limit_sessions: None,
            spoe_filters: Vec::new(),
        }
    }
}

/// A `backend` proxy section.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackendSection {
    /// Backend name / identifier.
    pub name: String,
    /// The `email-alert` setting.
    pub email_alert: EmailAlert,
    /// Syslog targets. `log` is valid in every proxy section, backends included.
    pub logs: Vec<LogConfig>,
    /// `log global`: inherit the targets declared in the `global` section.
    pub log_global: bool,
    /// `option log-health-checks`: log every check whose health counter moved, not only
    /// the transitions between UP and DOWN.
    /// `log-format`, or the default chosen by `option httplog` / `option tcplog`.
    pub log_format: Option<LogFormatSpec>,
    /// `log-steps <steps>`: the log steps this proxy sends. `None` is no directive;
    /// `Some(0)` is `all`; otherwise the bitmask of the named steps
    /// (`accept`=0x01, `request`=0x02, `connect`=0x04, `response`=0x08, `error`=0x10,
    /// `close`=0x20, plus the `do-log` steps).
    pub log_steps: Option<u8>,
    /// `unique-id-format`: the transaction's unique ID, built when first used.
    pub unique_id_format: Option<Located<String>>,
    /// `unique-id-header`: the request header the unique ID is sent to the server in.
    pub unique_id_header: Option<String>,
    /// `http-send-name-header`: the request header the server's name is sent to it in.
    pub send_name_header: Option<String>,
    pub log_health_checks: bool,
    /// `option http-buffer-request`: wait for the request body before the rules run (as
    /// an implicit `http-request wait-for-body` ahead of them).
    pub buffer_request: bool,
    /// `option abortonclose` in a backend: accepted, and without effect, as in `HAProxy` 3.6: the
    /// frontend's decides (T693).
    pub abortonclose: Option<bool>,
    /// `option nolinger` (`Some(true)`), `no option nolinger` (`Some(false)`), or
    /// neither (`None`): off, as `HAProxy` has it.
    pub nolinger: Option<bool>,
    /// `option h1-case-adjust-bogus-client` ([`H1_ADJ_CLIENT`]) and `-server` ([`H1_ADJ_SERVER`]).
    pub h1_adjust: u8,
    /// The last of `option http-keep-alive`, `http-server-close` and `httpclose`.
    pub http_mode: HttpMode,
    /// `option http-pretend-keepalive` (`Some(true)`), `no option http-pretend-keepalive`
    /// (`Some(false)`), or neither (`None`).
    pub http_pretend_keepalive: Option<bool>,
    /// `option http-restrict-req-hdr-names`: what to do with a request header whose name has a
    /// character other than a letter, a digit or `-`.
    pub restrict_req_hdr_names: HttpRestrictReqHdrNames,
    /// `option persist`: a server a cookie or stick table names is used even when it is down.
    pub persist: bool,
    /// `persist rdp-cookie`: in `mode tcp`, the server whose address this RDP cookie carries is
    /// used (`msts` when the statement gives no name).
    pub rdp_cookie_name: Option<String>,
    /// `option checkcache`: a cacheable response that sets a cookie is blocked with a 502.
    pub checkcache: bool,
    /// Operating mode (tcp, http, health).
    pub mode: Mode,
    /// Whether this backend is disabled.
    pub disabled: bool,
    /// `be-unpublished`: the backend starts with its `unpublished` flag set, as a
    /// `publish backend` on the stats socket would clear it (`PR_FL_BE_UNPUBLISHED`).
    pub be_unpublished: bool,
    /// `fullconn <n>`: the dynamic connection limit the backend applies to its servers
    /// (with `minconn`); `None` when unset, in which case the runtime derives 10% of the
    /// sum of the frontends' `maxconn` that reach this backend.
    pub fullconn: Option<u32>,
    /// `description <text>`: free text shown on the stats page above the proxy's table (`px->desc`).
    pub description: Option<String>,
    /// `id <n>`: the proxy's explicit numeric id (`HAProxy` `PR_O_FORCED_ID`); `None` takes the next free one.
    pub id: Option<u32>,
    /// `guid <val>`: global unique identifier in the GUID tree.
    pub guid: Option<Box<str>>,
    /// Load balancing algorithm.
    pub balance: BalanceAlgorithm,
    /// The options of a `balance uri` line (none after any other `balance`).
    pub balance_uri: UriHash,
    /// `option allbackups`: when every active server is down, balance across all usable
    /// backups instead of the first one.
    pub allbackups: bool,
    /// The `cookie` line: HTTP session persistence.
    pub cookie: Option<CookieConfig>,
    /// `force-persist` / `ignore-persist` rules, in order.
    pub persist_rules: Vec<PersistRule>,
    /// Connect timeout in milliseconds / Duration.
    pub contimeout: Option<Duration>,
    /// Server timeout in milliseconds / Duration.
    pub srvtimeout: Option<Duration>,
    /// Structured timeouts.
    pub timeouts: TimeoutConfig,
    /// Number of connection retries before failing over (default: 3).
    pub retries: u32,
    /// `retry-on`, as the `RE_*` bits: what a failed attempt is retried on.
    pub retry_on: u32,
    /// Whether reconnection to dispatch address is enabled on error.
    pub redisp: bool,
    /// `load-server-state-from-file` (T490), from `defaults` unless the section has its own.
    pub load_server_state: LoadServerState,
    /// `server-state-file-name` (T490): the file `load-server-state-from-file local` reads,
    /// relative to `server-state-base`; `None` is the section's name.
    pub server_state_file_name: Option<String>,
    /// `dynamic-cookie-key <secret>`: the secret the dynamic cookie values are computed from.
    pub dynamic_cookie_key: Option<Box<str>>,
    /// `option redispatch <interval>`: retries between redispatches (`redispatch_after`);
    /// negative counts back from the last retry, the default `-1` redispatches on it.
    pub redisp_after: i32,
    /// Default dispatch address to connect to.
    pub dispatch: Option<SocketAddr>,
    /// Default server options applied to all servers.
    pub default_server: Option<Box<DefaultServerConfig>>,
    /// Named default-servers (`default-server name <n>`), keyed by name. Configuration-time
    /// data only: nothing reads it at run time (an `add server` with `from` would, but that
    /// is not implemented yet).
    pub named_default_servers: std::collections::HashMap<String, DefaultServerConfig>,
    /// `use-server <server> if|unless <cond>` rules, in order.
    pub use_servers: Vec<UseServerRule>,
    /// Known backend servers.
    pub servers: Vec<Server>,
    /// The explicit `id` and the initial health of some of the servers.
    pub server_extras: ServerExtras,
    /// Server header regex rewrite rules.
    pub srvexp: Vec<HeaderExp>,
    /// Declared ACL rules.
    pub acls: Vec<AclRule>,
    /// Stick table configuration.
    pub stick_table: Option<StickTableConfigAst>,
    /// `filter bwlim-in|bwlim-out` lines, in per-stream mode.
    pub bwlim_filters: Vec<BwlimFilter>,
    /// Stick rules.
    pub stick_rules: Vec<StickRule>,
    /// TCP-request inspect delay.
    pub tcp_req_inspect_delay: Option<Duration>,
    /// Modern TCP-request content rules.
    pub tcp_req_content_rules: Vec<Located<TcpReqContentRule>>,
    /// TCP-response inspect delay.
    pub tcp_res_inspect_delay: Option<Duration>,
    /// Modern TCP-response content rules.
    pub tcp_res_content_rules: Vec<Located<TcpResContentRule>>,
    /// Modern HTTP-request rules.
    pub http_req_rules: Vec<Located<HttpReqRule>>,
    /// Modern HTTP-response rules.
    pub http_res_rules: Vec<Located<HttpResRule>>,
    /// Modern HTTP-after-response rules.
    pub http_after_res_rules: Vec<Located<HttpAfterResRule>>,
    /// Forwardfor header options.
    pub forwardfor: Option<String>,
    /// `option forwardfor ... if-none` (without it, `HAProxy` adds the header always).
    pub forwardfor_if_none: bool,
    /// `option forwardfor header <name>`: the header to write the address in; `None` when the
    /// standard `X-Forwarded-For` is used.
    pub forwardfor_header_name: Option<Box<str>>,
    /// `option forwarded`: the RFC 7239 header parameters to add; `None` when it is off.
    pub forwarded: Option<Box<Forwarded>>,
    /// Originalto header options.
    pub originalto: Option<String>,
    /// `option originalto header <name>`: the header to write the address in; `None` when the
    /// standard `X-Original-To` is used.
    pub originalto_header_name: Option<Box<str>>,
    /// HTTP connection reuse strategy (`http-reuse`).
    pub http_reuse: Option<HttpReuse>,
    /// `option prefer-last-server`: a request may go to the server the client's session
    /// already holds a private connection to, even when that server is full (the request
    /// then waits in its queue).
    pub prefer_last_server: bool,
    /// `max-keep-alive-queue <n>`: the maximum number of keep-alive requests that may already
    /// be queued on the last server before `HAProxy` gives up on it and load-balances instead.
    /// The user-facing value (`-1` is no limit); `None` is not set (no limit).
    pub max_keep_alive_queue: Option<i32>,
    /// `rate-limit sessions <n>`; `None` is not set (no limit).
    pub rate_limit_sessions: Option<u32>,
    /// The `rate-limit sessions` value this section inherited from its `defaults` (or `None`).
    /// Carried only for the duplicate-override warning; not read by the data path.
    pub inherited_rate_limit_sessions: Option<u32>,
    /// Hashing method for hash-based balancing algorithms (`hash-type`).
    pub hash_type: Option<HashType>,
    /// Affinity-preservation mode for hash-based algorithms (`hash-preserve-affinity`).
    pub hash_preserve_affinity: Option<HashPreserveAffinity>,
    /// `hash-balance-factor`: the maximum number of connections one server of a consistent-hash
    /// backend may hold. `0` is the default (no bound).
    pub hash_balance_factor: u32,
    /// Stats applet and dashboard configuration.
    pub stats: StatsConfig,
    /// HTTP check configuration (`option httpchk`).
    pub httpchk: Option<HttpChkConfig>,
    /// Protocol-specific check configuration (`option redis-check`, `option smtpchk`, etc.).
    pub proto_check: Option<ProtoCheckConfig>,
    /// Custom HTTP check directives (`http-check`).
    pub http_checks: Vec<HttpCheckAction>,
    /// This section has `http-check` rules or `option httpchk` of its own, so none of the
    /// defaults' were kept (`HAProxy` hands a proxy the defaults' rule set only when it
    /// has none).
    pub http_check_own: bool,
    /// Custom TCP check directives (`tcp-check`).
    pub tcp_checks: Vec<TcpCheckAction>,
    /// TCP check mode enabled (`option tcp-check`).
    pub tcp_check: bool,
    /// Custom error pages (`errorfile`/`errorfiles`), keyed by status code.
    pub error_files: HashMap<u16, Vec<u8>>,
    /// `http-error` overrides, keyed by status code.
    pub error_replies: HashMap<u16, ErrorPageSource>,
    /// Log tag (`log-tag`).
    pub log_tag: Option<std::sync::Arc<str>>,
    /// This section has an `option httpchk` line of its own (so far): that is what
    /// plants the implicit `http-check send` in its ruleset; an inherited
    /// `option httpchk` does not (`HAProxy` keys the http-check ruleset per section).
    pub httpchk_own: bool,
    /// `option srvtcpka`: enable TCP keepalive on the connections to the servers.
    pub srvtcpka: bool,
    /// `srvtcpka-cnt <n>`: the number of keepalive probes (`TCP_KEEPCNT`); 0 when not set.
    pub srvtcpka_cnt: u32,
    /// `srvtcpka-idle <t>`: the idle time before the first keepalive probe, in seconds.
    pub srvtcpka_idle: u32,
    /// `srvtcpka-intvl <t>`: the interval between keepalive probes, in seconds.
    pub srvtcpka_intvl: u32,
}

impl Default for BackendSection {
    fn default() -> Self {
        Self {
            name: String::new(),
            email_alert: EmailAlert::default(),
            logs: Vec::new(),
            log_global: false,
            log_format: None,
            log_steps: None,
            unique_id_format: None,
            unique_id_header: None,
            send_name_header: None,
            log_health_checks: false,
            buffer_request: false,
            abortonclose: None,
            nolinger: None,
            h1_adjust: 0,
            http_mode: HttpMode::KeepAlive,
            http_pretend_keepalive: None,
            restrict_req_hdr_names: HttpRestrictReqHdrNames::Preserve,
            persist: false,
            rdp_cookie_name: None,
            checkcache: false,
            mode: Mode::Tcp,
            disabled: false,
            be_unpublished: false,
            fullconn: None,
            id: None,
            guid: None,
            description: None,
            balance: BalanceAlgorithm::default(),
            balance_uri: UriHash::default(),
            allbackups: false,
            cookie: None,
            persist_rules: Vec::new(),
            contimeout: None,
            srvtimeout: None,
            timeouts: TimeoutConfig::default(),
            retries: 3,
            retry_on: RE_CONN_FAILED,
            redisp: false,
            load_server_state: LoadServerState::None,
            server_state_file_name: None,
            dynamic_cookie_key: None,
            redisp_after: -1,
            dispatch: None,
            default_server: None,
            use_servers: Vec::new(),
            servers: Vec::new(),
            server_extras: ServerExtras::default(),
            named_default_servers: std::collections::HashMap::new(),
            srvexp: Vec::new(),
            acls: Vec::new(),
            stick_table: None,
            bwlim_filters: Vec::new(),
            stick_rules: Vec::new(),
            tcp_req_inspect_delay: None,
            tcp_req_content_rules: Vec::new(),
            tcp_res_inspect_delay: None,
            tcp_res_content_rules: Vec::new(),
            http_req_rules: Vec::new(),
            http_res_rules: Vec::new(),
            http_after_res_rules: Vec::new(),
            forwardfor: None,
            forwardfor_if_none: false,
            forwardfor_header_name: None,
            forwarded: None,
            originalto: None,
            originalto_header_name: None,
            http_reuse: None,
            prefer_last_server: false,
            max_keep_alive_queue: None,
            rate_limit_sessions: None,
            inherited_rate_limit_sessions: None,
            hash_type: None,
            hash_preserve_affinity: None,
            hash_balance_factor: 0,
            stats: StatsConfig::default(),
            httpchk: None,
            proto_check: None,
            http_checks: Vec::new(),
            http_check_own: false,
            tcp_checks: Vec::new(),
            tcp_check: false,
            error_files: HashMap::new(),
            error_replies: HashMap::new(),
            log_tag: None,
            httpchk_own: false,
            srvtcpka: false,
            srvtcpka_cnt: 0,
            srvtcpka_idle: 0,
            srvtcpka_intvl: 0,
        }
    }
}


/// `option dontlog-normal`: a stream that did not fail logs nothing.
pub const LOG_OPT_DONTLOG_NORMAL: u8 = 1;
/// `option log-separate-errors`: a failed stream is logged at level `err`.
pub const LOG_OPT_SEPARATE_ERRORS: u8 = 2;
/// `option logasap`: the line is sent when the response head is, not at the end.
pub const LOG_OPT_ASAP: u8 = 4;

/// `h1_adjust` bit: `option h1-case-adjust-bogus-client` (the response to the client).
pub const H1_ADJ_CLIENT: u8 = 1;
/// `h1_adjust` bit: `option h1-case-adjust-bogus-server` (the request to the server).
pub const H1_ADJ_SERVER: u8 = 2;
/// `h1_adjust` bit: `option http-drop-request-trailers` (a backend's: the request to the server).
pub const H1_DROP_REQ_TRAILERS: u8 = 4;
/// `h1_adjust` bit: `option http-drop-response-trailers` (a frontend's: the response to the client).
pub const H1_DROP_RES_TRAILERS: u8 = 8;

/// The `LOG_OPT_*` bit of the option `name`, 0 for any other.
#[must_use]
pub fn log_opt_bit(name: &str) -> u8 {
    match name {
        "dontlog-normal" => LOG_OPT_DONTLOG_NORMAL,
        "log-separate-errors" => LOG_OPT_SEPARATE_ERRORS,
        "logasap" => LOG_OPT_ASAP,
        _ => 0,
    }
}

/// `retry-on` bits, `HAProxy`'s `PR_RE_*`.
pub const RE_CONN_FAILED: u32 = 0x0000_0001;
/// `empty-response`: the server closed with nothing sent back.
pub const RE_DISCONNECTED: u32 = 0x0000_0002;
/// `response-timeout`: `timeout server` ran out before any response.
pub const RE_TIMEOUT: u32 = 0x0000_0004;
/// `0rtt-rejected`.
pub const RE_EARLY_ERROR: u32 = 0x0001_0000;
/// `junk-response`: something that is not a complete HTTP response head.
pub const RE_JUNK_RESPONSE: u32 = 0x0002_0000;
/// The statuses `retry-on` takes, with their bits.
pub const RE_STATUSES: [(u16, u32); 12] = [
    (401, 0x0008),
    (403, 0x0010),
    (404, 0x0020),
    (408, 0x0040),
    (421, 0x0080),
    (425, 0x0100),
    (429, 0x0200),
    (500, 0x0400),
    (501, 0x0800),
    (502, 0x1000),
    (503, 0x2000),
    (504, 0x4000),
];
/// Any of the status bits.
pub const RE_STATUS_MASK: u32 = 0x7ff8;
