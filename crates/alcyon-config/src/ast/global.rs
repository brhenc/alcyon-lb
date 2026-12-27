// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
#![allow(clippy::struct_excessive_bools)]

#[allow(unused_imports)]
use super::*;
use crate::default_path::DefaultPath;

/// Which HTTP/2 decoding errors get a log line (`tune.h2.log-errors`): `none` (no error is
/// logged), `connection` (only the errors that kill the connection), or `stream` (the
/// default: the connection errors and the stream errors).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum H2LogErrors {
    /// No error is logged (`tune.h2.log-errors none`).
    None,
    /// Only errors that kill the connection are logged (`tune.h2.log-errors connection`).
    Connection,
    /// The default: connection errors and stream errors are logged
    /// (`tune.h2.log-errors stream`).
    #[default]
    Stream,
}

impl H2LogErrors {
    /// Whether a stream error (a stream reset before it became a request) gets a line.
    #[must_use]
    pub fn logs_stream(self) -> bool {
        self == H2LogErrors::Stream
    }

    /// Whether a connection error gets a line.
    #[must_use]
    pub fn logs_connection(self) -> bool {
        self != H2LogErrors::None
    }
}

/// A set of HTTP status codes (100..=599), as `http-err-codes` and `http-fail-codes` build it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct StatusCodeSet([u64; 8]);

impl StatusCodeSet {
    /// No code at all.
    pub const EMPTY: Self = Self([0; 8]);
    const LOW: u16 = 100;
    const HIGH: u16 = 599;

    /// What `HAProxy` counts as an error without `http-err-codes`: 400 to 499.
    #[must_use]
    pub fn default_err() -> Self {
        let mut s = Self::default();
        s.apply(true, 400, 499);
        s
    }

    /// What `HAProxy` counts as a failure without `http-fail-codes`: 500 to 599 except 501 and 505.
    #[must_use]
    pub fn default_fail() -> Self {
        let mut s = Self::default();
        s.apply(true, 500, 599);
        s.apply(false, 501, 501);
        s.apply(false, 505, 505);
        s
    }

    #[must_use]
    pub fn contains(&self, code: u16) -> bool {
        (Self::LOW..=Self::HIGH).contains(&code) && self.0[usize::from(code - Self::LOW) / 64] & (1 << (usize::from(code - Self::LOW) % 64)) != 0
    }

    fn apply(&mut self, add: bool, lo: u16, hi: u16) {
        for code in lo..=hi {
            let (w, b) = (usize::from(code - Self::LOW) / 64, usize::from(code - Self::LOW) % 64);
            if add {
                self.0[w] |= 1 << b;
            } else {
                self.0[w] &= !(1 << b);
            }
        }
    }

    /// Applies one argument of `http-err-codes`/`http-fail-codes`, `[+-]{low[-{high}]}[,...]`
    /// (`http_parse_status_ranges`): the sign sticks along the comma list, and an element
    /// with no sign empties the set before adding its codes.
    ///
    /// # Errors
    /// The `HAProxy` message, without the `config : parsing [file:line] :` prefix.
    pub fn parse_arg(&mut self, kw: &str, arg: &str) -> Result<(), String> {
        let form = || format!("Ranges must be in the form [+-]{{low[-{{high}}]}}[,...].");
        let bytes = arg.as_bytes();
        let mut i = 0;
        let mut sign: Option<bool> = None;
        let bad_pos = |pos: usize| format!("Invalid status codes range '{arg}' in '{kw}' at position {pos}. {}", form());
        let num = |i: &mut usize| -> Option<u16> {
            let start = *i;
            while *i < bytes.len() && bytes[*i].is_ascii_digit() {
                *i += 1;
            }
            if *i == start {
                return None;
            }
            arg[start..*i].parse::<u16>().ok()
        };
        loop {
            let mut elem_sign = sign;
            if i < bytes.len() && (bytes[i] == b'+' || bytes[i] == b'-') {
                elem_sign = Some(bytes[i] == b'+');
                sign = elem_sign;
                i += 1;
            }
            let at = i;
            let Some(lo) = num(&mut i) else {
                return Err(bad_pos(at));
            };
            let mut hi = lo;
            if i < bytes.len() && bytes[i] == b'-' {
                i += 1;
                let at = i;
                hi = num(&mut i).ok_or_else(|| bad_pos(at))?;
            }
            if !(Self::LOW..=Self::HIGH).contains(&lo) || !(Self::LOW..=Self::HIGH).contains(&hi) || lo > hi {
                return Err(format!("Invalid status codes range '{arg}' in '{kw}'."));
            }
            match elem_sign {
                Some(add) => self.apply(add, lo, hi),
                None => {
                    self.0 = [0; 8];
                    self.apply(true, lo, hi);
                }
            }
            if i >= bytes.len() {
                return Ok(());
            }
            if bytes[i] != b',' {
                return Err(bad_pos(i));
            }
            i += 1;
        }
    }
}

/// A `stats socket` line after the first (the first fills [`GlobalSection::stats_socket`]
/// and its companions).
/// `tune.vars.*-max-size` and `tune.vars.from-map.max`: `unsigned int` in `HAProxy` (src/vars.c),
/// 0 for no limit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VarsLimits {
    pub global: u32,
    pub proc_: u32,
    pub sess: u32,
    pub txn: u32,
    pub reqres: u32,
    pub check: u32,
    /// `tune.vars.from-map.max`; HAProxy's `svfm_max`, 100 when the config does not set it.
    pub from_map_max: u32,
}

impl Default for VarsLimits {
    fn default() -> Self {
        Self {
            global: 0,
            proc_: 0,
            sess: 0,
            txn: 0,
            reqres: 0,
            check: 0,
            from_map_max: 100,
        }
    }
}

/// Where `alcyon.debug.panic` makes a stream's run panic (T447): when a request whose path
/// starts with `path` has its head parsed, or, with `at_response`, has its response head;
/// `under_lock`: while holding a shared lock, which the panic poisons.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DebugPanic {
    pub at_response: bool,
    pub under_lock: bool,
    pub path: String,
}

/// The `severity-output` format a `stats socket` binds (`bind_parse_severity_output`,
/// src/cli.c): the prefix CLI feedback messages carry. `None` is the default (no prefix).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SeverityOutput {
    /// No prefix.
    #[default]
    None,
    /// `[<number>]: ` (e.g. `[6]: `).
    Number,
    /// `[<name>]: ` (e.g. `[info]: `).
    String,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct StatsSocket {
    /// The unix socket path; for the other forms, [`StatsAddr::name`].
    pub path: String,
    /// What the socket listens on.
    pub addr: StatsAddr,
    pub mode: Option<u32>,
    /// `uid <n>` / `user <name>`, resolved at parse time, applied on the temporary
    /// name before the rename (UNIXOWNER).
    pub uid: Option<i32>,
    /// `gid <n>` / `group <name>`, resolved at parse time, applied on the temporary
    /// name before the rename (UNIXOWNER).
    pub gid: Option<i32>,
    pub level: Option<String>,
    pub expose_fd: bool,
    /// `maxconn <n>`: the concurrent CLI connections the socket serves (`0` is unlimited).
    pub maxconn: Option<u32>,
    /// `backlog <n>`: the listen backlog for the socket's `listen` call.
    pub backlog: Option<u32>,
    /// The `severity-output` format the socket binds; `None` is the default.
    pub severity_output: SeverityOutput,
    /// The line of the `stats socket` in the merged configuration text (0 for sockets
    /// created in code, such as the master's worker socket).
    pub line: usize,
}

/// What a `stats socket` listens on (`str2sa_range`, src/tools.c, with the forms Alcyon serves).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StatsAddr {
    /// A unix socket file (`/path`, `unix@path`, `uxst@path`).
    Unix(String),
    /// A Linux abstract socket: `abns@name` binds the name zero-padded to the whole
    /// `sun_path`, as `HAProxy` does; `abnsz@name` (`padded == false`) binds it as written.
    Abstract { name: String, padded: bool },
    /// A TCP listener (`ipv4@`, `ipv6@`, `tcp@`, `ip@`, `host:port`).
    Tcp(std::net::SocketAddr),
}

impl Default for StatsAddr {
    fn default() -> Self {
        Self::Unix(String::new())
    }
}

impl StatsAddr {
    /// The name `HAProxy`'s `show cli sockets` prints for it: `unix@/p`, `abns@n` (for
    /// `abnsz@` too), `ipv4@1.2.3.4:5`, `ipv6@[::1]:5`.
    #[must_use]
    pub fn name(&self) -> String {
        match self {
            Self::Unix(p) => format!("unix@{p}"),
            Self::Abstract { name, .. } => format!("abns@{name}"),
            Self::Tcp(a @ std::net::SocketAddr::V4(_)) => format!("ipv4@{a}"),
            Self::Tcp(a @ std::net::SocketAddr::V6(_)) => format!("ipv6@{a}"),
        }
    }
}

/// Global section configuration.
/// `tune.alcyon.zero-on-free off|soft|hard` (Alcyon-only, T459): what the allocator does with a
/// freed block (`alcyon_alloc::zero_on_free`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ZeroOnFree {
    /// Freed as it is.
    Off,
    /// Quarantined per thread, wiped and freed when the thread has time, within bounds.
    Soft,
    /// Wiped, then freed.
    Hard,
}

/// `tune.alcyon.counters shared|per-thread` (Alcyon-only, T582): who writes the per-request counter
/// rows of the frontends, backends and servers (`docs/design/per-thread-counters-2026-11-02.md`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CountersMode {
    /// One set of relaxed atomics per object, written by every thread (`HAProxy` with one thread
    /// group). The default.
    Shared,
    /// One row per object per thread, written by its thread alone; the readers sum the rows.
    PerThread,
}

/// `dns-accept-family <family>[,...]` (`cfg_parse_dns_accept_family`, `resolvers.c:4227`).
/// `auto` anywhere in the list wins: IPv4, and IPv6 while the host has a route to it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DnsAcceptFamily {
    pub ipv4: bool,
    pub ipv6: bool,
    pub auto: bool,
}

impl Default for DnsAcceptFamily {
    fn default() -> Self {
        Self { ipv4: false, ipv6: false, auto: true }
    }
}

/// Global `unix-bind`: the default ownership and permissions for every UNIX-socket bind, plus
/// an optional path prefix. `mode` is the socket file's permission bits (octal); `uid`/`gid`
/// the owner ids. `None` on any of them means "not set" (in which case the socket keeps the
/// process's uid/gid and the default mode), matching `HAProxy`'s `global.unix_bind` defaults
/// (`uid`/`gid` = -1, `mode` = 0).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct UnixBind {
    /// `unix-bind prefix <path>`: prepended to UNIX-socket bind paths (a plain string
    /// concatenation, no `/` added).
    pub prefix: Option<String>,
    /// `unix-bind mode <mode>`: the UNIX socket file's permission bits (octal).
    pub mode: Option<u32>,
    /// `unix-bind uid <uid>` (or `user <user>`): the UNIX socket file's owner uid.
    pub uid: Option<i32>,
    /// `unix-bind gid <gid>` (or `group <group>`): the UNIX socket file's owner gid.
    pub gid: Option<i32>,
}

/// The extra files `ssl-load-extra-files` makes `HAProxy` look for when a `crt` PEM has no
/// private key. The default (keyword absent) is `all`, i.e. `SSL_GF_ALL`. Only `key` is
/// implemented in Alcyon (it loads `<crt>.key`); the others are accepted so the keyword
/// parses but load no file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SslExtraFiles {
    /// `key`: look for the private key in `<crt>.key`.
    pub key: bool,
    /// `bundle`: load a `bundle` file (not implemented; accepted).
    pub bundle: bool,
    /// `sctl`: load an `sctl` file (not implemented; accepted).
    pub sctl: bool,
    /// `ocsp`: load an `ocsp` file (not implemented; accepted).
    pub ocsp: bool,
    /// `issuer`: load an `issuer` file (not implemented; accepted).
    pub issuer: bool,
}

impl SslExtraFiles {
    /// `HAProxy`'s `SSL_GF_ALL`: every extra file is looked for.
    pub fn all() -> Self {
        Self {
            key: true,
            bundle: true,
            sctl: true,
            ocsp: true,
            issuer: true,
        }
    }

    /// `none`: look for no extra file.
    pub fn none() -> Self {
        Self {
            key: false,
            bundle: false,
            sctl: false,
            ocsp: false,
            issuer: false,
        }
    }
}

impl Default for SslExtraFiles {
    fn default() -> Self {
        Self::all()
    }
}

/// What `ssl-default-bind-options` sets besides versions. A bind takes them over at its `ssl`
/// word; what the line says behind it wins.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BindFlags {
    /// `no-tls-tickets`: no TLS 1.2 session tickets (RFC 5077); session-ID resumption still
    /// works.
    pub no_tls_tickets: bool,
    /// `strict-sni`: a client whose server name matches no certificate is refused.
    pub strict_sni: bool,
    /// `prefer-client-ciphers`: the suite is chosen by the client's order.
    pub prefer_client_ciphers: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GlobalSection {
    /// `node <name>`: the name `show info` and the stats page report (`global.node`); `None` is the host name.
    pub node: Option<String>,
    /// `description <text>`: `show info`'s `description` and the stats page's `show-desc` text (`global.desc`).
    pub description: Option<String>,
    /// `default-path { current | config | parent | origin <path> }`: where files named by a
    /// relative path in the configuration are loaded from. `DefaultPath::default()` (`current`)
    /// when unset.
    pub default_path: DefaultPath,
    /// `h1-case-adjust` and `h1-case-adjust-file`: `(from, to)` pairs in the order given, `from`
    /// unique (`add_hdr_case_adjust`).
    pub h1_case_adjust: Vec<(String, String)>,
    /// `dns-accept-family`: the families the resolvers ask for and accept
    /// (`resolv_accept_families`); the default is `auto`.
    pub dns_accept_family: DnsAcceptFamily,
    /// `tune.resolvers.cache-size` (Alcyon-only, T489): the `do-resolve` answers each worker
    /// keeps (default 1024).
    pub resolvers_cache_size: Option<usize>,
    /// `tune.stick-counters`: how many stick counters `track-sc*` and the `sc-inc-gpc*` /
    /// `sc-add-gpc*` / `sc-set-gpt*` actions may use (0 disables them). Default 3,
    /// `MAX_SESS_STKCTR`; `None` is that default. `HAProxy` allows up to 100; Alcyon
    /// implements 0..=100.
    pub stick_counters: Option<u8>,
    /// `http-err-codes`: the statuses that count as an error (`http_err_cnt`), if set.
    pub http_err_codes: Option<StatusCodeSet>,
    /// `http-fail-codes`: the statuses that count as a failure (`http_fail_cnt`), if set.
    pub http_fail_codes: Option<StatusCodeSet>,
    /// Number of worker threads.
    pub nbthread: Option<u32>,
    /// `thread-hard-limit <n>`: the most threads the process runs, cutting the automatic
    /// count and an explicit `nbthread` (with a warning) to `<n>`; `None` is no limit, and
    /// the value is capped at `HAProxy`'s `MAX_THREADS` (1024) at parse time.
    pub thread_hard_limit: Option<u32>,
    /// Thread groups and the CPUs of the threads (T736).
    pub threads: Box<crate::threads::ThreadConf>,
    /// Runtime admin socket path (for a TCP or abstract socket, [`StatsAddr::name`]).
    pub stats_socket: Option<String>,
    /// What the first `stats socket` listens on; set whenever `stats_socket` is.
    pub stats_socket_addr: Option<StatsAddr>,
    /// The line of the first `stats socket` in the merged configuration text (0 when it
    /// comes from the command line or from code).
    pub stats_socket_line: usize,
    /// Permissions mode for admin socket.
    pub stats_socket_mode: Option<u32>,
    /// Owner uid for the first `stats socket` (`uid`/`user`), resolved at parse time.
    pub stats_socket_uid: Option<i32>,
    /// Owner gid for the first `stats socket` (`gid`/`group`), resolved at parse time.
    pub stats_socket_gid: Option<i32>,
    /// Privilege level for admin socket.
    pub stats_socket_level: Option<String>,
    /// Global `unix-bind`: default ownership/permissions and path prefix for UNIX-socket binds.
    pub unix_bind: UnixBind,
    /// `stats socket ... maxconn <n>`: the concurrent CLI connections the socket serves
    /// (`0` is unlimited).
    pub stats_socket_maxconn: Option<u32>,
    /// `stats socket ... backlog <n>`: the listen backlog for the socket.
    pub stats_socket_backlog: Option<u32>,
    /// `stats socket ... expose-fd listeners`: the socket may hand this process's listening
    /// sockets to a new process during a reload (`_getsocks`, `-x`).
    pub stats_socket_expose_fd: bool,
    /// `stats socket ... severity-output`: the format the first socket's CLI replies carry.
    pub stats_socket_severity_output: SeverityOutput,
    /// `stats timeout`: how long a CLI connection may stay idle, on every stats socket
    /// (`HAProxy`'s CLI frontend `timeout client`, 10 s when unset).
    pub stats_timeout: Option<Duration>,
    /// `stats maxconn`: how many CLI connections are served at once, on every stats socket
    /// (10 when unset, `HAProxy`'s default).
    pub stats_maxconn: Option<u32>,
    /// `stats calculate-max-counters`: whether the high-water mark counters (`smax`, `qmax`,
    /// `max_conn`, `rate_max`, `conn_rate_max`, `req_rate_max`, `SSL_MAX`) are computed on the
    /// data path. `false` sets `GTUNE_NO_MAX_COUNTER`; the totals keep updating.
    pub stats_calculate_max_counters: bool,
    /// The `stats socket` lines after the first, in order: `HAProxy` binds every one.
    pub extra_stats_sockets: Vec<StatsSocket>,
    /// `tune.peers.max-updates-at-once <n>`: how many updates of a table are sent to a peer in
    /// one go; `None` is 200.
    pub peers_updates_at_once: Option<usize>,
    /// `tune.alcyon.peers-lanes <n>`: how many connections at most share the tables between this
    /// process and another Alcyon; `None` is 1.
    pub peers_lanes: Option<usize>,
    /// `tune.alcyon.reported-version <x.y.z[-text]>`: the version `show info` and `show version`
    /// give; `None` is Alcyon's own.
    pub reported_version: Option<String>,
    /// `tune.alcyon.reported-name <name>`: the `Name` `show info` gives; `None` is `Alcyon`.
    pub reported_name: Option<String>,
    /// Maximum rewrite size in bytes.
    pub maxrewrite: Option<usize>,
    /// `tune.http.logurilen <n>`: how many bytes of the request line are kept for the log
    /// (`%r`, `%HU`, `%HP`, `%HM`, `%HV` and `capture.req.uri` are cut to `<n>` bytes); `None`
    /// is the default, 1023 bytes.
    pub logurilen: Option<usize>,
    /// `tune.http.cookielen <n>`: the longest `capture cookie <name> len <len>` allowed; a
    /// longer `len` is cut to `<n>` with a warning. `None` is the default, 63.
    pub cookielen: Option<usize>,
    /// `tune.http.maxhdr`: how many header lines a request or response head may carry, plus
    /// one (a head may hold the value minus one; the default is 101, so 100 lines). `None`
    /// is the default.
    pub max_http_hdr: Option<u16>,
    /// `tune.quic.fe.sec.retry-threshold`: half-open QUIC connections past which a new one
    /// is answered by a Retry; `None` is the default, 100.
    pub quic_retry_threshold: Option<u64>,
    /// `tune.quic.sec.stateless-reset-rate`: stateless resets a second, all threads together;
    /// `None` is the default, 1000.
    pub quic_reset_rate: Option<u32>,
    /// `harden.reject-privileged-ports.tcp`: whether a TCP client whose source port is 1 to
    /// 1023 is refused; `None` is the default, no.
    pub reject_privileged_tcp: Option<bool>,
    /// `harden.reject-privileged-ports.quic`: the same for QUIC; `None` is the default, yes.
    pub reject_privileged_quic: Option<bool>,
    /// `tune.quic.fe.max-idle-timeout`: milliseconds, the transport parameter sent to a QUIC
    /// client and the idle time after which the connection closes; `None` is 30 s. `0`
    /// sends none (no transport idle timeout). T525.
    pub quic_max_idle_timeout: Option<u32>,
    /// `tune.quic.fe.stream.max-concurrent`: `initial_max_streams_bidi` sent to a client
    /// (default 100). T525.
    pub quic_stream_max_concurrent: Option<u32>,
    /// `tune.quic.fe.stream.max-total`: request streams one QUIC connection may carry; it
    /// is closed once the last of them is done (unset: no limit). T525.
    pub quic_stream_max_total: Option<u32>,
    /// `tune.alcyon.quic-ack-frequency on|off` (Alcyon-only, Q0): ask a QUIC peer that supports the
    /// ACK_FREQUENCY extension to acknowledge less often; `None` is off.
    pub quic_ack_frequency: Option<bool>,
    /// `tune.alcyon.quic-ack-frequency-threshold`: ack-eliciting packets the peer may receive
    /// before it acknowledges at once (0 to 255); `None` is 2.
    pub quic_ack_frequency_threshold: Option<u32>,
    /// `tune.alcyon.quic-ack-frequency-max-delay`: milliseconds (1 to 16383) the peer may delay
    /// an acknowledgement; `None` is 25.
    pub quic_ack_frequency_max_delay_ms: Option<u32>,
    /// `tune.alcyon.quic-transport quinn|fused` (Alcyon-only, Q-2/Q-6): which QUIC transport drives
    /// frontend listeners; `None` is `Fused` (or `Quinn` when `tune.alcyon.h3-path relay`).
    pub quic_transport: Option<QuicTransportMode>,
    /// `tune.alcyon.quic-migration on|off` (Alcyon-only, T687): whether a client may move an HTTP/3
    /// connection to another address of its own accord; `None` is on.
    pub quic_migration: Option<bool>,
    /// `tune.quic.listen off`: `quic4@`/`quic6@` binds get no UDP socket. T525.
    pub quic_listen: Option<bool>,
    /// `alcyon.debug.panic <request|response> <path-prefix>`: a test-only fault (T447), accepted
    /// only in builds with `debug_assertions`.
    pub debug_panic: Option<DebugPanic>,
    /// `tune.maxaccept`: how many connections one listener wakeup accepts in a row before
    /// the thread goes back to its other work; `-1` (any negative) is no limit, `0` the
    /// default (`HAProxy`'s `MAX_ACCEPT`, 4; Alcyon: no limit, `docs/differences.md`). The
    /// first one set stays (`HAProxy` warns on a second and continues).
    pub maxaccept: Option<i32>,
    /// `tune.renice.startup <v>`: the nice value applied while the configuration is parsed
    /// (`setpriority`, `PRIO_PROCESS`); `-20` to `19` inclusive. `None` when unset.
    pub renice_startup: Option<i32>,
    /// `tune.renice.runtime <v>`: the nice value applied once after parsing, before the
    /// workers start (`setpriority`, `PRIO_PROCESS`); `-20` to `19` inclusive. `None` when
    /// unset.
    pub renice_runtime: Option<i32>,
    /// `tune.idle-pool.shared off`: each worker takes only the idle server connections it
    /// released itself (the default, `on` or `full`, lets it take another worker's).
    pub idle_pool_unshared: bool,
    /// `no strict-limits`: when the soft limit on open files cannot be raised to `maxsock`,
    /// warn and run with the hard limit instead of refusing to start (`strict-limits`, the
    /// default).
    pub no_strict_limits: bool,
    /// `zero-warning`: any warning at load is fatal -- `HAProxy` prints the warnings, then an
    /// alert and exits 1, both under `-c` and at a normal start (`MODE_ZERO_WARNING`).
    pub zero_warning: bool,
    /// `quiet`: nothing is printed at startup (as the `-q` command-line option); the startup
    /// log on stderr, including the `zero-warning` alert, is silenced (`MODE_QUIET`).
    pub quiet: bool,
    /// `h1-accept-payload-with-any-method`: accept a HTTP/1.0 `GET`/`HEAD`/`DELETE` request
    /// that carries a body instead of refusing it with `413 Payload Too Large`.
    pub h1_accept_payload_with_any_method: bool,
    /// `h1-do-not-close-on-insecure-transfer-encoding`: when a request carries both
    /// `Transfer-Encoding` and `Content-Length`, its `Content-Length` is still dropped but
    /// the connection is not closed after the response.
    pub h1_do_not_close_on_insecure_t_e: bool,
    /// `acceptable-http-request-violations`: the bitmask of HTTP/1 request violations an
    /// `option accept-unsafe-violations-in-http-request` frontend may relax (`global.acc_hreq_vio`);
    /// all bits set (`u32::MAX`) when unset, as in `haproxy.c`.
    pub acc_hreq_vio: u32,
    /// `acceptable-http-response-violations`: the bitmask of HTTP/1 response violations an
    /// `option accept-unsafe-violations-in-http-response` backend may relax (`global.acc_hres_vio`);
    /// all bits set (`u32::MAX`) when unset.
    pub acc_hres_vio: u32,
    /// `pp2-never-send-local`: a PROXY protocol v2 header sent by a check (which is not a
    /// proxied client) carries the `PROXY` command and the check connection's addresses,
    /// instead of the `LOCAL` command without addresses.
    pub pp2_never_send_local: bool,
    /// `tune.pool-high-fd-ratio`: the percentage of `maxsock` in use past which no released
    /// server connection is kept idle (25 when unset).
    pub pool_high_fd_ratio: Option<u8>,
    /// `tune.pool-low-fd-ratio`: the percentage of `maxsock` in use past which a server keeps
    /// no more idle connections than it was seen to need (20 when unset).
    pub pool_low_fd_ratio: Option<u8>,
    /// `tune.max-checks-per-thread`: at most this many health checks per thread at once
    /// (`0`, the default, is no limit; `-1` is read with `atoi` into `u32::MAX`, so no limit).
    pub max_checks_per_thread: Option<u32>,
    /// `spread-checks <n>`: jitter each check's interval by up to `n` percent
    /// (`global.spread_checks` in HAProxy, 0..=50; `None` is the default, 0). A second
    /// non-zero value warns and keeps the first.
    pub spread_checks: Option<u8>,
    /// `max-spread-checks <time>`: cap on the first-run stagger delay
    /// (`global.max_spread_checks`, milliseconds; `None` is the default, 0 = no cap).
    pub max_spread_checks_ms: Option<u32>,
    /// The `tune.vars.*` limits (T364 S5).
    pub vars_limits: VarsLimits,
    /// `tune.alcyon.h1-lowercase-headers on|off` (Alcyon-only, X5, D-E): `Some(true)` writes every
    /// header name of a forwarded HTTP/1 head in lower case, as HAProxy (whose HTX names are);
    /// off when unset: a name goes in the case it came in (or a rule wrote it in).
    pub h1_lowercase_headers: Option<bool>,
    /// `tune.alcyon.zero-buffers on|off` (Alcyon-only): zero a buffer's used bytes when it is released. Off when unset.
    pub zero_buffers: Option<bool>,
    /// `tune.alcyon.zero-spares on|off` (Alcyon-only): zero a spare string's or list's used bytes when
    /// it is given back to its pool. Off when unset.
    pub zero_spares: Option<bool>,
    /// `tune.alcyon.ssl-zero-buffers on|off` (Alcyon-only): zero the TLS record buffers (plaintext and
    /// ciphertext) when they are released. On when unset.
    pub ssl_zero_buffers: Option<bool>,
    /// `tune.alcyon.ssl-zero-buffers on-free` (T553): `ssl_zero_buffers` is `Some(true)` and the
    /// pooled TLS send buffer is wiped when its pool frees it, not on each give-back.
    pub ssl_zero_on_free: bool,
    /// `tune.alcyon.h3-path relay|mux` (Alcyon-only, T509, deleted with the relay in slice H5):
    /// `Some(true)` serves HTTP/3 request streams through the h3 mux and the bridge h2
    /// streams use, `Some(false)` through the HTTP/1 relay; unset, the `ALCYON_H3_PATH`
    /// environment variable decides, then the mux (T536).
    pub h3_mux: Option<bool>,
    /// `tune.alcyon.zero-on-free off|soft|hard` (Alcyon-only, T459): wipe every freed heap block. Off
    /// when unset.
    pub zero_on_free: Option<ZeroOnFree>,
    /// `tune.alcyon.counters shared|per-thread` (Alcyon-only, T582): `shared` when unset.
    pub counters: Option<CountersMode>,
    /// `tune.memory.hot-size <bytes>`: the most each thread keeps in its pools together
    /// (`global.tune.pool_cache_size`, 524288 when unset).
    pub hot_size: Option<usize>,
    /// `tune.fail-alloc <0..100>`: the percentage of pool allocations refused at random, which
    /// counts only under `-dMfail` (`mem_fail_rate`; `-dMfail` alone makes it 1).
    pub fail_alloc: Option<u8>,
    /// `tune.buffers.limit <n>`: the most standard buffers held at once (0: none; 1 and 2 are 3,
    /// as `HAProxy` makes them).
    pub buffers_limit: Option<usize>,
    /// `tune.buffers.reserve <n>`: emergency standard buffers per thread, made at start, which
    /// raise the limit by as many (S6b; `None`: Alcyon's 0, `HAProxy`'s 4: see differences.md).
    pub buffers_reserve: Option<usize>,
    /// `tune.memory.prealloc on|off` (Alcyon-only, T468): fill the standard buffer pool and the
    /// session arenas to what `maxconn` implies at start, and keep the buffer pool there. Needs
    /// an explicit `maxconn` or `-m` (checked at load). Off when unset.
    pub memory_prealloc: Option<bool>,
    /// `busy-polling`: busy-poll the event loop. Alcyon has no such knob, so the keyword is
    /// accepted with a warning and this value is never read.
    pub busy_polling: Option<bool>,
    /// `tune.maxpollevents <n>`: the most events a poll call returns. Alcyon has no such knob,
    /// so the keyword is accepted with a warning and this value is never read.
    pub maxpollevents: Option<i64>,
    /// `tune.events.max-events-at-once <n>`: the most events processed at once (1..=10000).
    /// Alcyon has no such knob, so the keyword is accepted with a warning and this value is never read.
    pub max_events_at_once: Option<i64>,
    /// `tune.recv_enough <n>`: the read threshold (a short read is below it). Alcyon has no such
    /// knob, so the keyword is accepted with a warning and this value is never read.
    pub recv_enough: Option<usize>,
    /// `tune.idletimer <ms>`: the idle-detection timer (0 disables it). Alcyon has no such knob,
    /// so the keyword is accepted with a warning and this value is never read.
    pub idletimer: Option<u16>,
    /// `tune.alcyon.crypto-provider ring|ring-alcyon` (Alcyon-only, T460): the rustls crypto provider
    /// of every TCP TLS configuration. Vanilla ring when unset.
    pub crypto_provider: Option<TlsCryptoProvider>,
    /// Buffer size in bytes (`tune.bufsize`).
    pub bufsize: Option<usize>,
    /// Small buffer size in bytes (`tune.bufsize.small`).
    pub bufsize_small: Option<usize>,
    /// Large buffer size in bytes (`tune.bufsize.large`).
    pub bufsize_large: Option<usize>,
    /// The largest payload a CLI command may carry in its dedicated area
    /// (`tune.cli.max-payload-size`, default 128 kB).
    pub cli_max_payload_size: Option<usize>,
    /// `tune.rcvbuf.client`: the `SO_RCVBUF` of each accepted client connection (0 = unset).
    pub rcvbuf_client: Option<usize>,
    /// `tune.sndbuf.client`: the `SO_SNDBUF` of each accepted client connection (0 = unset).
    pub sndbuf_client: Option<usize>,
    /// `tune.notsent-lowat.client`: the `TCP_NOTSENT_LOWAT` of each accepted client connection
    /// (IPv4/IPv6 only) (0 = unset).
    pub notsent_lowat_client: Option<usize>,
    /// `tune.rcvbuf.server`: the `SO_RCVBUF` of each connection to a server (0 = unset).
    pub rcvbuf_server: Option<usize>,
    /// `tune.sndbuf.server`: the `SO_SNDBUF` of each connection to a server (0 = unset).
    pub sndbuf_server: Option<usize>,
    /// `tune.notsent-lowat.server`: the `TCP_NOTSENT_LOWAT` of each connection to a server (0 = unset).
    pub notsent_lowat_server: Option<usize>,
    /// `tune.h2.max-concurrent-streams`: the HTTP/2 concurrent-stream limit of both sides (0: none given). Default: 100.
    pub h2_max_concurrent_streams: Option<u32>,
    /// `tune.h2.fe.max-concurrent-streams`: the same for frontends, over the global one when not 0.
    pub h2_fe_max_concurrent_streams: Option<u32>,
    /// `tune.h2.fe.rxbuf`: the bytes a frontend HTTP/2 connection may hold for its streams (default: one 16 KB buffer per allowed stream).
    pub h2_fe_rxbuf: Option<usize>,
    /// Maximum total streams per HTTP/2 connection (`tune.h2.fe.max-total-streams`). Default: 0 (unlimited).
    pub h2_max_total_streams: Option<usize>,
    /// Glitches threshold before graceful GOAWAY and hard close (`tune.h2.fe.glitches-threshold`). Default: 0 (disabled).
    pub h2_glitches_threshold: Option<usize>,
    /// Incoming frames the demux handles in one pass before yielding (`tune.h2.fe.max-frames-at-once`).
    /// 0 is no limit. Default: 0.
    pub h2_fe_max_frames_at_once: Option<u32>,
    /// `tune.h2.fe.max-rst-at-once`: the number of RST_STREAM frames the demux handles in one
    /// pass before yielding (`atoi`, stored as `u32`; 0 is no limit). Default: 0 (no limit).
    pub h2_max_rst_at_once: Option<u32>,
    /// `tune.h2.header-table-size`: the HPACK dynamic table size (4096..=65536). Default: 4096.
    pub h2_header_table_size: Option<u32>,
    /// `tune.h2.initial-window-size`: the common initial window size (default: 16384).
    pub h2_initial_window_size: Option<u32>,
    /// `tune.h2.fe.initial-window-size`: the frontend's initial window size, over the common one.
    pub h2_fe_initial_window_size: Option<u32>,
    /// `tune.h2.max-frame-size`: the advertised maximum frame size (16384..=16777215),
    /// advertised capped at `tune.bufsize`. Default: 16384 (the protocol default; Alcyon does not
    /// change the announcement with `tune.bufsize`).
    pub h2_max_frame_size: Option<u32>,
    /// Which HTTP/2 decoding errors get a log line (`tune.h2.log-errors`): `None` (unset,
    /// the default is `stream`), `connection` (only the connection errors), `none` (no error).
    pub h2_log_errors: Option<H2LogErrors>,
    /// HTTP/1 frontend glitch threshold (`tune.h1.fe.glitches-threshold`). Default: 0 (disabled).
    /// Stored as `u16`: the threshold only needs to compare against the per-connection glitch
    /// count (itself a `u16`), so a value above `u16::MAX` is capped at `u16::MAX` at parse time.
    pub h1_fe_glitches_threshold: Option<u16>,
    /// HTTP/1 backend glitch threshold (`tune.h1.be.glitches-threshold`). Default: 0 (disabled).
    /// See `h1_fe_glitches_threshold` for the `u16` storage note.
    pub h1_be_glitches_threshold: Option<u16>,
    /// Global maximum connection limit.
    pub maxconn: Option<u32>,
    /// `maxsslconn <n>`: the cap on concurrent TLS connections (front + back), `0` (or
    /// unset) = unlimited.
    pub maxsslconn: Option<u32>,
    /// `maxconnrate`: the per-process connection rate ceiling per second (`global.cps_lim`).
    /// `HAProxy` accepts any integer (no range check) and keeps the 32-bit truncated value
    /// in its `int`; a negative one reads huge through the unsigned `freq` of
    /// `freq_ctr_remain` and is no limit. 0 (or unset) is no limit.
    pub maxconnrate: Option<i32>,
    /// `maxsessrate`: the per-process session rate ceiling per second (`global.sps_lim`);
    /// stored and limited as `maxconnrate`.
    pub maxsessrate: Option<i32>,
    /// `maxsslrate`: the per-process SSL-session rate ceiling per second (`global.ssl_lim`);
    /// it applies to `ssl` binds only, stored and limited as `maxconnrate`.
    pub maxsslrate: Option<i32>,
    /// `fd-hard-limit <n>`: the cap on the descriptors the process plans for when computing
    /// `maxsock` and the automatic `maxconn` (only when no `maxconn` is given); the soft limit
    /// is also refused above it (`global.fd_hard_limit`).
    pub fd_hard_limit: Option<u32>,
    /// `ulimit-n <n>`: the soft `RLIMIT_NOFILE` to set at start (`global.rlimit_nofile`);
    /// `show info` `Ulimit-n` reports it. Startup fails when the hard limit is lower.
    pub rlimit_nofile: Option<u32>,
    /// The memory budget in megabytes, `-m` on the command line (`global.rlimit_memmax`): it
    /// sizes `maxconn` and is what `Memmax_MB` shows; it is not a limit on the process.
    pub memmax_mb: Option<u32>,
    /// The line of `daemon`: go to the background (`bin/alcyon/daemon.rs`).
    pub daemon: Option<usize>,
    /// User name for privilege dropping.
    pub user: Option<String>,
    /// Group name for privilege dropping.
    pub group: Option<String>,
    /// Chroot directory (`chroot`), entered once the listeners are bound.
    pub chroot: Option<String>,
    /// The uid to switch to, from `uid` or `user` (resolved with `getpwnam` while parsing,
    /// as `HAProxy` does). Applied only when above 0 (`set_identity`, src/haproxy.c).
    pub uid: Option<i32>,
    /// The gid to switch to, from `gid` or `group`. Applied only when above 0.
    pub gid: Option<i32>,
    /// Non-fatal messages of the `global` keywords, printed while the configuration loads.
    pub load_warnings: Vec<LoadWarning>,
    /// Pidfile path.
    pub pidfile: Option<(usize, String)>,
    /// `server-state-file` (T490): the file `load-server-state-from-file global` reads;
    /// relative to `server-state-base`, or else to the working directory.
    pub server_state_file: Option<String>,
    /// `server-state-base` (T490): the directory of the server-state files whose name does
    /// not start with `/`.
    pub server_state_base: Option<String>,
    /// `stats-file` (T281): the file whose counters are preloaded at startup for the
    /// frontends, backends and servers that have a `guid`.
    pub stats_file: Option<String>,
    /// Hard stop timeout on reload/exit.
    pub hard_stop_after: Option<Duration>,
    /// `grace`: how long to keep accepting and serving connections after a soft stop, before
    /// the listeners close (a bare number is milliseconds; 0 is no grace).
    pub grace: Option<Duration>,
    /// `warn-blocked-traffic-after`: the watchdog's tick and warning delay, 1 to 1000 ms.
    pub warn_blocked_traffic_after: Option<Duration>,
    /// `alcyon.watchdog-warn-only` (Alcyon only): the watchdog warns but never aborts.
    pub alcyon_watchdog_warn_only: bool,
    /// `tune.ssl.capture-buffer-size` (or its deprecated alias `tune.ssl.capture-cipherlist-size`):
    /// the bytes of each TLS connection's `ClientHello` capture (`global_ssl.capture_buffer_size`);
    /// 0, the default, captures nothing and the `ssl_fc_cipherlist_*` fetches give no sample.
    pub tune_ssl_capture_buffer_size: usize,
    /// One of the two spellings was given: a second one is refused (`pool_head_ssl_capture`).
    pub tune_ssl_capture_configured: bool,
    /// `tune.ssl.cachesize`: the number of entries in the session-ID cache. `None`, the default,
    /// is 20000; an explicit 0 turns the cache off (no session ID is handed out).
    pub tune_ssl_cachesize: Option<usize>,
    /// `tune.ssl.lifetime`: how long a session (or ticket) can be resumed, in seconds. `None`,
    /// the default, is 7200; an explicit 0 keeps the default (like `if (global_ssl.life_time)`).
    pub tune_ssl_lifetime: Option<u32>,
    /// `alcyon.ja4-compat spec` (Alcyon-only): `ssl_fc_ja4` follows the JA4 specification text where
    /// FoxIO's tools differ; false (`foxio`, the default) follows the tools.
    pub alcyon_ja4_compat_spec: bool,
    /// `alcyon.ja4-compat` was given: a second one is refused.
    pub alcyon_ja4_compat_configured: bool,
    /// The version bounds `ssl-default-bind-options` sets: what a `bind` that names none gets.
    pub ssl_default_bind_versions: TlsRange,
    /// What `ssl-default-server-*` give the `server` lines, those of `add server` included.
    pub ssl_default_server: ServerTlsDefaults,
    /// The words of `ssl-default-bind-options` that are not versions.
    pub ssl_default_bind_flags: BindFlags,
    /// `tune.ssl.maxrecord` (`global_ssl.max_record`): the maximum number of bytes of plaintext
    /// in a single TLS record; 0 means no limit. Alcyon has no streamer flag, so it is applied
    /// to every record (HAProxy stops limiting once a stream is detected).
    pub tune_ssl_maxrecord: usize,
    /// `tune.ssl.hard-maxrecord` (`global_ssl.hard_max_record`): the maximum number of bytes of
    /// plaintext in a TLS record that is never exceeded; 0 means no limit.
    pub tune_ssl_hard_maxrecord: usize,
    /// `tune.ssl.keylog` (`global_ssl.keylog`): each front TLS connection keeps its secrets for
    /// the `ssl_fc_*_secret*` fetches. Off by default.
    pub tune_ssl_keylog: bool,
    /// `tune.ssl.keyupdate-rate-limit` (`global_ssl.keyupdate_rate_limit`): the number of TLS 1.3
    /// KeyUpdate messages a connection may send per second; 0 disables the limit. Default 100.
    /// Alcyon's TLS layer (rustls) exposes no KeyUpdate event, so the value is accepted and
    /// carried but not enforced; a load warning says so.
    pub tune_ssl_keyupdate_rate_limit: usize,
    /// Syslog targets declared here. Proxy sections inherit these with `log global`,
    /// which is how the canonical `HAProxy` configuration declares logging.
    pub logs: Vec<LogConfig>,
    /// Global variables initialized at startup via `set-var` and `set-var-fmt`.
    pub set_vars: Vec<GlobalSetVar>,
    /// `crt-base <dir>`: where a relative `crt` path of a `bind` or `server` is read.
    pub crt_base: Option<String>,
    /// `ca-base <dir>`: where a relative `ca-file` / `crl-file` path of a `server` is read.
    pub ca_base: Option<String>,
    /// `issuers-chain-path <dir>`: the directory of issuer certificates used to complete the
    /// chain of a `bind ... ssl crt` file that carries no chain (indexed by Subject Key
    /// Identifier, as in `HAProxy`).
    pub issuers_chain_path: Option<String>,
    /// `ssl-skip-self-issued-ca`: do not send the self-issued certificates of the chain.
    pub skip_self_issued_ca: bool,
    /// `ssl-load-extra-files`: which extra files are looked for when a `crt` PEM has no
    /// private key. Defaults to `all`.
    pub ssl_load_extra_files: SslExtraFiles,
    /// `ssl-load-extra-del-ext`: remove the `.crt` extension before looking for `<crt>.key`.
    pub ssl_load_extra_del_ext: bool,
    /// `ssl-passphrase-cmd <cmd> [<args>...]`: the command that prints the passphrase of an
    /// encrypted private key, then its arguments. Empty when it is not set.
    pub ssl_passphrase_cmd: Vec<String>,
    /// `jwt.decrypt_alg_list` and `jwt.decrypt_enc_list`.
    pub jwe_allowed: JweAllowed,
    /// `ssl-server-verify`: the `verify` of a `server` line that does not say; `None` is
    /// the keyword absent, which is `required`.
    pub ssl_server_verify: Option<crate::SslVerify>,
    /// Global log tag (`log-tag`). Defaults to "haproxy".
    pub log_tag: Option<std::sync::Arc<str>>,
    /// `log-send-hostname [<name>]`: the hostname field of the syslog header, as written.
    /// `None` is the keyword absent; an empty string is the keyword with no argument, and
    /// the system's hostname is used then (the engine resolves it, as `%H` does).
    pub log_send_hostname: Option<String>,
    /// `no-memory-trimming`: never call the allocator's `malloc_trim`.
    pub no_memory_trimming: bool,
    /// `h2-workaround-bogus-websocket-clients`: do not announce `SETTINGS_ENABLE_CONNECT_PROTOCOL`
    /// (RFC 8441, id 8) on HTTP/2 frontends, and refuse an extended `CONNECT` from the client
    /// with a stream `PROTOCOL_ERROR` (it does not reach the backend). On when set (the default
    /// is off, matching `HAProxy`).
    pub h2_workaround_bogus_websocket_clients: bool,
    /// `anonkey <n>`: the global anonymization key (`global.anon_key`); `0` means no global key
    /// (an `anonkey 0` explicitly clears it). `set anon on` without a key falls back to this,
    /// and `set anon global-key <n>` changes it at runtime.
    pub anon_key: u32,
}

/// Global variable initialized at startup via `set-var` or `set-var-fmt`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GlobalSetVar {
    /// Variable name (e.g. `proc.foo`).
    pub name: String,
    /// Expression or format string.
    pub expr: String,
    /// Whether this variable uses format-string interpolation (`set-var-fmt`).
    pub is_fmt: bool,
    /// 1-based line of the configuration it is written on.
    pub line: usize,
}


/// A message `HAProxy` prints while it parses a line and then goes on (`ERR_WARN`, or an
/// `ERR_ALERT` that is not fatal).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoadWarning {
    /// 1-based line of the merged configuration text.
    pub line: usize,
    /// `true` for `[ALERT]`, `false` for `[WARNING]`.
    pub alert: bool,
    /// The text after `parsing [file:line] :`.
    pub text: String,
    /// How `HAProxy` frames the text on the line.
    pub style: WarnStyle,
}

/// The frame `HAProxy` puts around a message of the configuration load; each message has its
/// own, the space before the colon included.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum WarnStyle {
    /// `config : parsing [file:line] : text`
    #[default]
    Spaced,
    /// As `Spaced`, and the message HAProxy formats ends in a newline of its own, so a blank
    /// line follows (`'chroot' is already specified`).
    SpacedBlank,
    /// `config : parsing [file:line]: text`
    Tight,
    /// `config : [file:line] : text`
    At,
    /// `text`, with no frame: `{at}` in it is `[file:line]` (`resolvers 'r' [f:3] has no
    /// nameservers configured!`).
    Bare,
    /// As `Bare`, printed as a `[NOTICE]` (`could not resolve address 'x', disabling server.`).
    Notice,
    /// `config : parsing [file:line] : 'text'.` -- the HTTP-rule warning frame: `HAProxy`
    /// wraps the message in single quotes with a trailing period for `http-request`,
    /// `http-response` and `http-after-response` rules (`http_rules.c`'s `warnif_cond_conflicts`).
    SpacedQuote,
}

/// The QUIC transport driving frontend listeners (`tune.alcyon.quic-transport`, Q-2/Q-6).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum QuicTransportMode {
    /// `quinn-proto` fallback transport.
    Quinn,
    /// Alcyon's own fused QUIC transport (`alcyon_quic::fused::FusedEndpoint`, default since Q-6).
    #[default]
    Fused,
}

impl QuicTransportMode {
    /// The transport a configuration name means.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "quinn" => Some(Self::Quinn),
            "fused" => Some(Self::Fused),
            _ => None,
        }
    }
}

/// The rustls crypto provider TLS over TCP runs on (`tune.alcyon.crypto-provider`, T460).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum TlsCryptoProvider {
    /// Upstream ring (`rustls-ring`): the default.
    #[default]
    Ring,
    /// The ring fork that wipes key material when it is freed (`vendor/ringalcyon`, feature
    /// `zeroize`, through `vendor/rustls-ringalcyon`).
    RingAlcyon,
}

impl TlsCryptoProvider {
    /// Every provider, in the order `show ssl crypto-provider` lists them.
    pub const ALL: [Self; 2] = [Self::Ring, Self::RingAlcyon];

    /// The provider a configuration or CLI name means.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "ring" => Some(Self::Ring),
            "ring-alcyon" => Some(Self::RingAlcyon),
            _ => None,
        }
    }

    /// The name the configuration and the CLI use.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Ring => "ring",
            Self::RingAlcyon => "ring-alcyon",
        }
    }
}




/// The JWE key management algorithms (`jwe_algs` in `src/jwe.c`). The last four are off by default.
const JWE_ALGS: [&str; 17] = [
    "RSA-OAEP",
    "RSA-OAEP-256",
    "A128KW",
    "A192KW",
    "A256KW",
    "dir",
    "ECDH-ES",
    "ECDH-ES+A128KW",
    "ECDH-ES+A192KW",
    "ECDH-ES+A256KW",
    "A128GCMKW",
    "A192GCMKW",
    "A256GCMKW",
    "RSA1_5",
    "PBES2-HS256+A128KW",
    "PBES2-HS384+A192KW",
    "PBES2-HS512+A256KW",
];
const JWE_ALGS_DEFAULT: u32 = (1 << 13) - 1;

/// The JWE content encryption algorithms (`jwe_encodings`), all on by default.
const JWE_ENCS: [&str; 6] = ["A128CBC-HS256", "A192CBC-HS384", "A256CBC-HS512", "A128GCM", "A192GCM", "A256GCM"];

/// The algorithms the `jwt_decrypt_*` converters accept: bit N is the Nth name of the table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JweAllowed {
    pub algs: u32,
    pub encs: u32,
}

impl Default for JweAllowed {
    fn default() -> Self {
        Self { algs: JWE_ALGS_DEFAULT, encs: (1 << JWE_ENCS.len()) - 1 }
    }
}

impl JweAllowed {
    #[must_use]
    pub fn alg(self, name: &str) -> bool {
        JWE_ALGS.iter().position(|n| *n == name).is_some_and(|i| self.algs & (1 << i) != 0)
    }

    #[must_use]
    pub fn enc(self, name: &str) -> bool {
        JWE_ENCS.iter().position(|n| *n == name).is_some_and(|i| self.encs & (1 << i) != 0)
    }

    /// `jwt.decrypt_alg_list`: replaces the enabled algorithms. The error is the unknown name.
    pub(crate) fn set_algs(&mut self, list: &str) -> Result<(), String> {
        self.algs = enabled(&JWE_ALGS, list)?;
        Ok(())
    }

    /// `jwt.decrypt_enc_list`, likewise.
    pub(crate) fn set_encs(&mut self, list: &str) -> Result<(), String> {
        self.encs = enabled(&JWE_ENCS, list)?;
        Ok(())
    }
}

/// `parse_alg_enc_list` (`src/jwe.c`): starts from none; `ALL` (and `!ALL`) enables all of
/// them, `name` one, and `!name` takes one out. A final `:` is allowed, any other empty name is unknown.
fn enabled(names: &[&str], list: &str) -> Result<u32, String> {
    let mut mask = 0;
    for item in list.split_terminator(':') {
        let name = item.strip_prefix('!').unwrap_or(item);
        if name == "ALL" {
            mask = (1 << names.len()) - 1;
            continue;
        }
        let bit = 1 << names.iter().position(|n| *n == name).ok_or_else(|| name.to_string())?;
        if name.len() == item.len() {
            mask |= bit;
        } else {
            mask &= !bit;
        }
    }
    Ok(mask)
}

/// What a `server` line that names none of its own gets.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ServerTlsDefaults {
    /// `ssl-default-server-options`: its version bounds.
    pub versions: TlsRange,
    /// `ssl-default-server-ciphers`.
    pub ciphers: Option<String>,
    /// `ssl-default-server-ciphersuites`.
    pub ciphersuites: Option<String>,
    /// `ssl-default-server-curves`.
    pub curves: Option<String>,
}

impl ServerTlsDefaults {
    /// Gives `ssl` what it does not name.
    pub fn fill(&self, ssl: &mut crate::ast::ServerSsl) {
        let range = TlsRange { min: ssl.min_ver, max: ssl.max_ver }.or(self.versions);
        ssl.min_ver = range.min;
        ssl.max_ver = range.max;
        for (own, default) in [(&mut ssl.ciphers, &self.ciphers), (&mut ssl.ciphersuites, &self.ciphersuites), (&mut ssl.curves, &self.curves)] {
            if own.is_none() {
                own.clone_from(default);
            }
        }
    }
}

impl Default for GlobalSection {
    fn default() -> Self {
        Self {
            node: Default::default(),
            description: Default::default(),
            default_path: Default::default(),
            h1_case_adjust: Default::default(),
            dns_accept_family: Default::default(),
            resolvers_cache_size: Default::default(),
            stick_counters: Default::default(),
            http_err_codes: Default::default(),
            http_fail_codes: Default::default(),
            nbthread: Default::default(),
            thread_hard_limit: Default::default(),
            threads: Default::default(),
            stats_socket: Default::default(),
            stats_socket_addr: Default::default(),
            stats_socket_line: Default::default(),
            stats_socket_mode: Default::default(),
            stats_socket_uid: Default::default(),
            stats_socket_gid: Default::default(),
            stats_socket_level: Default::default(),
            unix_bind: Default::default(),
            stats_socket_maxconn: Default::default(),
            stats_socket_severity_output: Default::default(),
            stats_socket_backlog: Default::default(),
            stats_socket_expose_fd: Default::default(),
            stats_timeout: Default::default(),
            stats_maxconn: Default::default(),
            stats_calculate_max_counters: true,
            extra_stats_sockets: Default::default(),
            peers_updates_at_once: Default::default(),
            peers_lanes: Default::default(),
            reported_version: Default::default(),
            reported_name: None,
            maxrewrite: Default::default(),
            logurilen: Default::default(),
            cookielen: Default::default(),
            max_http_hdr: Default::default(),
            quic_retry_threshold: Default::default(),
            quic_reset_rate: Default::default(),
            reject_privileged_tcp: Default::default(),
            reject_privileged_quic: Default::default(),
            quic_max_idle_timeout: Default::default(),
            quic_stream_max_concurrent: Default::default(),
            quic_stream_max_total: Default::default(),
            quic_ack_frequency: Default::default(),
            quic_ack_frequency_threshold: Default::default(),
            quic_ack_frequency_max_delay_ms: Default::default(),
            quic_listen: Default::default(),
            debug_panic: Default::default(),
            maxaccept: Default::default(),
            renice_startup: Default::default(),
            renice_runtime: Default::default(),
            idle_pool_unshared: Default::default(),
            no_strict_limits: Default::default(),
            zero_warning: Default::default(),
            quiet: Default::default(),
            h1_accept_payload_with_any_method: Default::default(),
            h1_do_not_close_on_insecure_t_e: Default::default(),
            acc_hreq_vio: u32::MAX,
            acc_hres_vio: u32::MAX,
            pp2_never_send_local: Default::default(),
            pool_high_fd_ratio: Default::default(),
            pool_low_fd_ratio: Default::default(),
            max_checks_per_thread: Default::default(),
            spread_checks: Default::default(),
            max_spread_checks_ms: Default::default(),
            vars_limits: Default::default(),
            h1_lowercase_headers: Default::default(),
            zero_buffers: Default::default(),
            zero_spares: Default::default(),
            ssl_zero_buffers: Default::default(),
            ssl_zero_on_free: Default::default(),
            h3_mux: Default::default(),
            zero_on_free: Default::default(),
            counters: Default::default(),
            hot_size: Default::default(),
            fail_alloc: Default::default(),
            buffers_limit: Default::default(),
            buffers_reserve: Default::default(),
            memory_prealloc: Default::default(),
            quic_transport: Default::default(),
            quic_migration: Default::default(),
            busy_polling: Default::default(),
            maxpollevents: Default::default(),
            max_events_at_once: Default::default(),
            recv_enough: Default::default(),
            idletimer: Default::default(),
            crypto_provider: Default::default(),
            bufsize: Default::default(),
            bufsize_small: Default::default(),
            bufsize_large: Default::default(),
            cli_max_payload_size: Default::default(),
            rcvbuf_client: Default::default(),
            sndbuf_client: Default::default(),
            notsent_lowat_client: Default::default(),
            rcvbuf_server: Default::default(),
            sndbuf_server: Default::default(),
            notsent_lowat_server: Default::default(),
            h2_max_concurrent_streams: Default::default(),
            h2_fe_max_concurrent_streams: Default::default(),
            h2_fe_rxbuf: Default::default(),
            h2_max_total_streams: Default::default(),
            h2_glitches_threshold: Default::default(),
            h2_fe_max_frames_at_once: Default::default(),
            h2_max_rst_at_once: Default::default(),
            h2_header_table_size: Default::default(),
            h2_initial_window_size: Default::default(),
            h2_fe_initial_window_size: Default::default(),
            h2_max_frame_size: Default::default(),
            h2_log_errors: Default::default(),
            h1_fe_glitches_threshold: Default::default(),
            h1_be_glitches_threshold: Default::default(),
            maxconn: Default::default(),
            maxsslconn: Default::default(),
            maxconnrate: Default::default(),
            maxsessrate: Default::default(),
            maxsslrate: Default::default(),
            fd_hard_limit: Default::default(),
            rlimit_nofile: Default::default(),
            memmax_mb: Default::default(),
            daemon: Default::default(),
            user: Default::default(),
            group: Default::default(),
            chroot: Default::default(),
            uid: Default::default(),
            gid: Default::default(),
            load_warnings: Default::default(),
            pidfile: Default::default(),
            server_state_file: Default::default(),
            server_state_base: Default::default(),
            stats_file: Default::default(),
            hard_stop_after: Default::default(),
            grace: Default::default(),
            warn_blocked_traffic_after: Default::default(),
            alcyon_watchdog_warn_only: Default::default(),
            tune_ssl_capture_buffer_size: Default::default(),
            tune_ssl_capture_configured: Default::default(),
            tune_ssl_cachesize: Default::default(),
            tune_ssl_lifetime: Default::default(),
            alcyon_ja4_compat_spec: Default::default(),
            alcyon_ja4_compat_configured: Default::default(),
            ssl_default_bind_versions: Default::default(),
            ssl_default_server: Default::default(),
            ssl_default_bind_flags: Default::default(),
            tune_ssl_maxrecord: Default::default(),
            tune_ssl_hard_maxrecord: Default::default(),
            tune_ssl_keylog: false,
            tune_ssl_keyupdate_rate_limit: 100,
            logs: Default::default(),
            set_vars: Default::default(),
            crt_base: Default::default(),
            ca_base: Default::default(),
            issuers_chain_path: Default::default(),
            skip_self_issued_ca: Default::default(),
            ssl_load_extra_files: Default::default(),
            ssl_load_extra_del_ext: Default::default(),
            ssl_passphrase_cmd: Vec::new(),
            jwe_allowed: JweAllowed::default(),
            ssl_server_verify: Default::default(),
            log_tag: Default::default(),
            log_send_hostname: Default::default(),
            no_memory_trimming: Default::default(),
            h2_workaround_bogus_websocket_clients: Default::default(),
            anon_key: Default::default(),
        }
    }
}
