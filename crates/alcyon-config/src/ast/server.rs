// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
#![allow(clippy::struct_excessive_bools)]

#[allow(unused_imports)]
use super::*;

/// One `set-proxy-v2-tlv-fmt(<id>) [<fmt>]`: a TLV of type `<id>` added to the PROXY v2
/// header the server connection sends, its value the log-format `<fmt>` rendered per
/// connection (`make_proxy_line_v2`); an empty format gives an empty TLV.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxyV2Tlv {
    pub id: u8,
    pub fmt: Box<str>,
}

/// `observe <mode>` (`HANA_OBS_*` in `include/haproxy/check-t.h`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(u8)]
pub enum ObserveMode {
    #[default]
    None = 0,
    Layer4 = 1,
    Layer7 = 2,
}

/// `on-error <mode>` (`HANA_ONERR_*` in `include/haproxy/check-t.h`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(u8)]
pub enum OnErrorMode {
    FastInter = 0,
    #[default]
    FailCheck = 1,
    SuddenDeath = 2,
    MarkDown = 3,
}

/// Agent check configuration (`agent-check`, `agent-addr`, `agent-port`, `agent-send`, `agent-inter`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AgentCheckConfig {
    pub enabled: bool,
    /// Where the agent check connects: `agent-addr` (port 0, it carries no port) or, when
    /// `agent-addr` was never given, the `addr` address and port (`srv_parse_addr`,
    /// `src/check.c`: `if (!(srv->flags & SRV_F_AGENTADDR)) srv->agent.addr = *sk;`).
    pub addr: Option<std::net::SocketAddr>,
    /// `SRV_F_AGENTADDR`: `agent-addr` was written. While it is false the `addr`
    /// keyword keeps backfilling `addr` (so the last `addr` wins); once `agent-addr`
    /// appears, later `addr`s touch only the checks. Inherited from the default
    /// server, as `srv_settings_cpy` inherits the flags.
    pub agent_addr_set: bool,
    /// `SRV_F_AGENTPORT`: `agent-port` was written. While it is false the `port` keyword
    /// keeps backfilling the agent port (`srv_parse_check_port`: `if (!(srv->flags &
    /// SRV_F_AGENTPORT)) srv->agent.port = srv->check.port;`), so `agent-port` wins
    /// whatever the order.
    pub agent_port_set: bool,
    pub port: Option<u16>,
    pub send: Option<Box<str>>,
    pub inter: Option<Duration>,
}

/// The `proxy-v2-options` bits (HAProxy's `srv->pp_opts`): which TLVs the PROXY v2 header sent
/// to the server carries. A bit set, one byte per server, because a configuration may hold
/// 60,000 servers (`struct_sizes.rs`).
pub const PPV2_UNIQUE_ID: u8 = 1 << 0;
pub const PPV2_AUTHORITY: u8 = 1 << 1;
pub const PPV2_CRC32C: u8 = 1 << 2;
/// `ssl`: send the SSL TLV (the client's TLS session) to the server.
pub const PPV2_SSL: u8 = 1 << 3;
/// `cert-cn`: the SSL TLV carries the client certificate's common name.
pub const PPV2_CERT_CN: u8 = 1 << 4;
/// `ssl-cipher`: the SSL TLV carries the negotiated cipher.
pub const PPV2_SSL_CIPHER: u8 = 1 << 5;
/// `cert-sig`: the SSL TLV carries the frontend certificate's signature algorithm.
pub const PPV2_CERT_SIG: u8 = 1 << 6;
/// `cert-key`: the SSL TLV carries the frontend certificate's key algorithm.
pub const PPV2_CERT_KEY: u8 = 1 << 7;

/// A server's initial health and state, from `init-state` (`srv_set_init_state`,
/// `include/haproxy/server.h`): the health counter the first check starts from, and whether
/// the server takes traffic before any check has run.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum InitState {
    /// No `init-state`: the server starts with zero health; a first check decides.
    #[default]
    None,
    /// Starts UP at full health (`rise + fall - 1`): only `fall` consecutive failures mark it DOWN.
    FullyUp,
    /// Starts UP at `rise`: one failed check marks it DOWN.
    Up,
    /// Starts DOWN at `rise - 1`: one successful check marks it UP.
    Down,
    /// Starts DOWN at zero health: `rise` consecutive successes mark it UP.
    FullyDown,
}

/// The `source <addr>[:<port>]` keyword (`src/server.c` `srv_parse_source`, `src/cfgparse-listen.c`):
/// the address (and optionally the port) the proxy binds to on the connections it opens to the
/// server, and what the server's peer sees. The port may be a single port (`:20005`) or, on a
/// `server` line only, a range (`:20000-20002`) the connections take their source ports from.
/// The port fields are 0 when not given; `range_low` is non-zero only for the range form.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ServerSource {
    /// The address to bind to.
    pub addr: std::net::IpAddr,
    /// The single source port, 0 when the source is an address only (an ephemeral port).
    pub port: u16,
    /// The low end of the range, 0 when there is no range.
    pub range_low: u16,
    /// The high end of the range, 0 when there is no range.
    pub range_high: u16,
}

/// Default server options applied to all servers in a backend.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DefaultServerConfig {
    pub check: bool,
    pub inter: Option<Duration>,
    /// `fastinter`: the interval while the server changes state.
    pub fastinter: Option<Duration>,
    /// `downinter`: the interval while the server is down.
    pub downinter: Option<Duration>,
    pub fall: Option<u32>,
    pub rise: Option<u32>,
    pub send_proxy: bool,
    pub send_proxy_v2: bool,
    /// `check-send-proxy`: the health check sends a PROXY protocol v1 header.
    pub check_send_proxy: bool,
    pub maxconn: Option<u32>,
    /// `minconn`: the server's dynamic connection floor (see `Server::minconn`).
    pub minconn: Option<u32>,
    /// `maxqueue`: the server's own queue cap; 0 (the default) is unlimited.
    pub maxqueue: Option<u32>,
    /// `pool-max-conn`.
    pub pool_max_conn: Option<i32>,
    /// `max-reuse`.
    pub max_reuse: Option<i32>,
    /// `pool-low-conn`.
    pub pool_low_conn: Option<u32>,
    /// `pool-purge-delay`, in milliseconds.
    pub pool_purge_delay: Option<u32>,
    pub check_port: Option<u16>,
    /// `addr <address>`: the address the checks connect to, with the port that was in
    /// the argument (0 when there was none).
    pub check_addr: Option<std::net::SocketAddr>,
    pub observe: ObserveMode,
    pub error_limit: Option<u32>,
    pub on_error: OnErrorMode,
    pub check_proto: Option<&'static str>,
    /// `proto h2` (T540).
    pub proto_h2: bool,
    /// `ws`.
    pub ws: WsProto,
    /// The TLS keywords (`ssl`, `verify`, `sni`, `check-ssl`, ...).
    pub ssl: ServerSsl,
    /// `proxy-v2-options`: the options of the PROXY v2 header this line sends
    /// (`PPV2_UNIQUE_ID`, `PPV2_AUTHORITY`, `PPV2_CRC32C`).
    pub proxy_v2_options: u8,
    /// `set-proxy-v2-tlv-fmt(<id>) [<fmt>]`, in line order.
    pub ppv2_tlvs: Vec<ProxyV2Tlv>,
    pub weight: Option<u32>,
    /// `slowstart`: the warm-up in seconds after the server comes back up
    /// (`srv_parse_slowstart` stores `(ms + 999) / 1000`); 0 is no warm-up.
    pub slowstart: Option<u32>,
    pub backup: bool,
    /// `tfo` / `no-tfo`: TCP Fast Open on the connection to the server.
    pub tfo: bool,
    /// `non-stick` / `stick`: a server marked `non-stick` is never written to a stick table.
    pub non_stick: bool,
    /// `cc <algo>`: the TCP congestion control algorithm, inherited by the backend's servers.
    /// The `tcp-ut` of a `default-server` line is accepted but dropped (it carries no address,
    /// so `srv_parse_tcp_ut` stores nothing), and has no field here.
    pub cc: Option<String>,
    pub cookie: Option<String>,
    /// `log-bufsize <size>`: the buffer of the servers of a `mode log` backend
    /// ([`LogServer::bufsize`]); 0 without one. (A `default-server`'s `log-proto` is not
    /// inherited, as in `HAProxy`.)
    pub log_bufsize: u32,
    /// `redir <prefix>`: `GET`/`HEAD` requests to the servers become a `302` to
    /// `<prefix><path>` instead of reaching them.
    pub redir: Option<String>,
    /// `pool-conn-name <expr>`: idle backend connections are partitioned by the evaluated
    /// sample expression (see `srv_parse_pool_conn_name` / `be_calculate_conn_hash`).
    pub pool_conn_name: Option<String>,
    /// `http-hardening <name>`: the index of the profile applied to the responses from the
    /// servers that inherit it, or `None` when none is set (including `auto`, which
    /// keeps the profile unset and so resolves to `trusted` on the back side).
    pub http_hardening: Option<u32>,
    /// `disabled` / `enabled`: servers declared after start in maintenance.
    pub disabled: bool,
    /// `on-marked-down shutdown-sessions`: the server's streams end the moment it is marked
    /// down, instead of running out.
    pub on_marked_down_shutdown: bool,
    /// `on-marked-up shutdown-backup-sessions`: the backend's backup servers' streams end the
    /// moment this server (a non-backup with weight > 0) is marked up.
    pub on_marked_up_shutdown_backup: bool,
    /// `track [<proxy>/]<server>`, as written.
    pub track: Option<Box<str>>,
    /// `init-state`: the servers' initial health and state (re-applied by a later `enabled`).
    pub init_state: InitState,
    /// `socks4 <proxy>`: the servers' connections go to the SOCKS4 proxy, which is asked
    /// for each server's address (inherited by the servers, as in `HAProxy`).
    pub socks4: Option<SocketAddr>,
    /// `check-via-socks4`: the health checks ride the `socks4` tunnel.
    pub check_via_socks4: bool,
    /// `source <addr>[:<port>]`: the address (and optionally the port) the connections to the
    /// servers bind to, inherited by the servers (as in `HAProxy`'s `be->conn_src`).
    pub source: Option<ServerSource>,
    /// `init-addr`.
    pub init_addr: Option<InitAddr>,
    /// `resolvers <section>`.
    pub resolvers: Option<Box<str>>,
    /// `resolve-prefer`, `resolve-net`, `resolve-opts`.
    pub resolve: ResolveOpts,
    /// `agent-check` and its companions.
    pub agent: AgentCheckConfig,
    /// `hash-key <id|id32|guid|addr|addr-port>`: the consistent-hash ring key, inherited by
    /// the servers (HAProxy marks it as supported on `default-server` lines, so a
    /// `default-server` sets it for all of them unless a server overrides it).
    pub hash_key: Option<HashKey>,
    /// `healthcheck <name>`: the named healthcheck section this line attaches to, inherited
    /// by the servers (as `HAProxy`'s `srv_parse_healthcheck` on `default-server` lines).
    pub healthcheck: Option<Box<str>>,
}

/// `resolve-prefer`, `resolve-net` and `resolve-opts` (`struct resolv_options`): how a server
/// picks its address among the records of an answer (`resolv_get_ip_from_response`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ResolveOpts {
    /// `resolve-prefer ipv4`; the default is IPv6, as `HAProxy`'s (`family_prio = AF_INET6`).
    pub prefer_ipv4: bool,
    /// `resolve-net`: up to five networks, as (address, prefix length).
    pub nets: Vec<(std::net::IpAddr, u8)>,
    /// `resolve-opts allow-dup-ip` (`prevent-dup-ip`, the default, clears it).
    pub allow_dup_ip: bool,
    /// `resolve-opts ignore-weight`: an SRV record's weight leaves the slot's alone (T487,
    /// `resolvers::srv_answer`).
    pub ignore_weight: bool,
}

/// One method of `init-addr` (`enum srv_initaddr`, its values `HAProxy`'s).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum InitAddrMethod {
    /// `none`: the server starts in maintenance with no address.
    None = 1,
    /// `libc`: `getaddrinfo` while the configuration loads.
    Libc = 2,
    /// `last`: the address the server-state file has for the server ([`ServerName::last_addr`]).
    Last = 3,
    /// `<ip>`: [`InitAddr::ip`].
    Ip = 4,
}

/// `init-addr <method>[,...]`: how a server whose address is a name gets its first one, in
/// order (`srv_iterate_initaddr`). `methods` holds up to ten, three bits each, first in the
/// lowest bits, as `srv_append_initaddr` packs them; 0 is "none given" (`last,libc`, plus
/// `none` with `resolvers`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct InitAddr {
    pub methods: u32,
    /// The `<ip>` method's address.
    pub ip: Option<std::net::IpAddr>,
}

impl InitAddr {
    /// `srv_append_initaddr`: `false` when the ten slots are taken.
    pub fn push(&mut self, m: InitAddrMethod) -> bool {
        let mut shift = 0;
        while shift + 3 < 32 && (self.methods >> shift) != 0 {
            shift += 3;
        }
        if shift + 3 > 32 {
            return false;
        }
        self.methods |= (m as u32) << shift;
        true
    }

    /// The methods, in order.
    pub fn iter(self) -> impl Iterator<Item = InitAddrMethod> {
        let mut list = self.methods;
        std::iter::from_fn(move || {
            let m = list & 7;
            list >>= 3;
            Some(match m {
                1 => InitAddrMethod::None,
                2 => InitAddrMethod::Libc,
                3 => InitAddrMethod::Last,
                4 => InitAddrMethod::Ip,
                _ => return None,
            })
        })
    }
}

/// `verify none|required` on a server line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SslVerify {
    None,
    Required,
}

/// `ws { auto | h1 | h2 }`: the protocol a WebSocket is relayed to the server over (T705).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum WsProto {
    /// The server's own; over TLS, `http/1.1` when its `alpn` has it and a connection is opened.
    #[default]
    Auto,
    H1,
    H2,
}

/// A TLS protocol version rustls speaks (`ssl-min-ver`, `ssl-max-ver`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum TlsVersion {
    Tls12,
    Tls13,
}

/// The bounds a line puts on the TLS version, `None` being "nothing said": the global
/// `ssl-default-bind-options` / `ssl-default-server-options` fill those in.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TlsRange {
    pub min: Option<TlsVersion>,
    pub max: Option<TlsVersion>,
}

impl TlsRange {
    /// Whether no version is left between the bounds.
    #[must_use]
    pub fn is_empty(self) -> bool {
        matches!((self.min, self.max), (Some(lo), Some(hi)) if lo > hi)
    }

    /// This range, with what it leaves open taken from `defaults`.
    #[must_use]
    pub fn or(self, defaults: TlsRange) -> TlsRange {
        TlsRange { min: self.min.or(defaults.min), max: self.max.or(defaults.max) }
    }
}

/// The TLS settings of a `server` line (`src/cfgparse-ssl.c`), for the data path and
/// for the health checks. Everything here is accepted without `ssl` too, as `HAProxy`
/// does: it applies once `ssl` (data path) or `check-ssl` (checks) turns TLS on.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ServerSsl {
    /// `ssl`: the data path is TLS. `no-ssl` undoes an inherited one.
    pub ssl: bool,
    /// `verify none|required`. `None` is `HAProxy`'s default, `required`, which needs a
    /// `ca-file` or the configuration is refused.
    pub verify: Option<SslVerify>,
    /// `ca-file <path>`: the trust anchors. `@system-ca` is the system's bundle.
    pub ca_file: Option<String>,
    /// `crl-file <path>`.
    pub crl_file: Option<String>,
    /// `crt <path>`: the client certificate and its key, in one PEM file.
    pub crt: Option<String>,
    /// `sni <expr>`: a sample expression giving the name to send.
    pub sni: Option<String>,
    /// `no-sni-auto`: without `sni`, do not send the request's Host header as SNI.
    pub no_sni_auto: bool,
    /// `verifyhost <name>`: the name the certificate is checked against when no SNI is sent.
    pub verifyhost: Option<String>,
    /// `alpn <protos>`, as written, in order.
    pub alpn: Vec<String>,
    /// `ssl-min-ver`, also `force-tlsv1x` / `no-tlsv12`.
    pub min_ver: Option<TlsVersion>,
    /// `ssl-max-ver`, also `force-tlsv1x` / `no-tlsv13`.
    pub max_ver: Option<TlsVersion>,
    /// `tune.ssl.maxrecord` / `tune.ssl.hard-maxrecord` (global), applied to this server's
    /// TLS: the maximum number of bytes of plaintext in one record, 0 for no limit (the
    /// smaller of the two limits).
    pub maxrecord: usize,
    /// `ssl-load-extra-files` (global): which extra files are looked for when a `crt` PEM
    /// has no private key. `None` when the global section did not set it.
    pub ssl_load_extra_files: Option<SslExtraFiles>,
    /// `ssl-load-extra-del-ext` (global): remove the `.crt` extension before looking for
    /// `<crt>.key`. `None` when the global section did not set it.
    pub ssl_load_extra_del_ext: Option<bool>,
    /// `no-ssl-reuse`: no session resumption.
    pub no_reuse: bool,
    /// `no-ssl` was written and no later `ssl` undid it: `srv_use_ssl` is -1, not 0.
    pub no_ssl: bool,
    /// `check-ssl` (`Some(true)`), `no-check-ssl` (`Some(false)`); `None` follows `ssl`
    /// unless the check has its own `port`.
    pub check_ssl: Option<bool>,
    /// `check-sni <name>`.
    pub check_sni: Option<String>,
    /// `curves <list>`: the key-exchange groups this server offers, as canonical IANA
    /// names, in the order the list gave them. `None` when the server line names none.
    pub curves: Option<String>,
    /// `ciphers <list>`: the TLS 1.2 suites this server is offered.
    pub ciphers: Option<String>,
    /// `ciphersuites <list>`: the TLS 1.3 suites this server is offered.
    pub ciphersuites: Option<String>,
    /// `check-alpn <protos>`.
    pub check_alpn: Vec<String>,
    /// `no-check-sni-auto`: without `check-sni`, do not send the `http-check` Host header.
    pub no_check_sni_auto: bool,
}

impl ServerSsl {
    /// Whether the health checks of a server with this configuration, `check_port` and
    /// `check_addr` use TLS: `check-ssl` says so; otherwise they follow `ssl` unless the
    /// check has a port or an address of its own (`init_srv_check`, `src/check.c`).
    #[must_use]
    pub fn check_uses_tls(&self, check_port: Option<u16>, check_addr: Option<std::net::SocketAddr>) -> bool {
        match self.check_ssl {
            Some(explicit) => explicit,
            None => self.ssl && check_port.is_none() && check_addr.is_none(),
        }
    }
}

/// Connection reuse mode for backends (`http-reuse`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum HttpReuse {
    Never,
    #[default]
    Safe,
    Aggressive,
    Always,
}

/// Operating mode for a proxy listener.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Mode {
    /// TCP stream proxy (default).
    #[default]
    Tcp,
    /// HTTP proxy with cookie / header rewriting support.
    Http,
    /// Health check responder (replies OK and closes).
    Health,
    /// Syslog log target: accepts only `udp@` servers and is reached through
    /// `log backend@<name>`, never through HTTP/TCP request routing.
    Log,
    /// SPOP (Stream Processing Offload Protocol): the backend an SPOE agent is reached
    /// through (`filter spoe ... use-backend`). Its servers are dialled by the SPOE client,
    /// never by request routing.
    Spop,
}

impl Mode {
    /// The name the configuration and the CLI use (HAProxy's `proxy_mode_str`): the mode that
    /// `unsupported transport for server address in '<mode>' backend.` reports.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Mode::Tcp => "tcp",
            Mode::Http => "http",
            Mode::Health => "health",
            Mode::Log => "log",
            Mode::Spop => "spop",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mode_name_matches_proxy_mode_str() {
        assert_eq!(Mode::Tcp.name(), "tcp");
        assert_eq!(Mode::Http.name(), "http");
        assert_eq!(Mode::Health.name(), "health");
        assert_eq!(Mode::Log.name(), "log");
    }
}

/// The options of `balance uri` (`lbprm.arg_opt1` to `arg_opt3`, `backend_parse_balance`):
/// which part of the request URI is hashed. Kept beside the section's `balance`, not in
/// [`BalanceAlgorithm`], which every runtime proxy holds and which they would grow.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct UriHash {
    /// `len <n>`: only the first `n` bytes of the URI; 0 without the option.
    pub len: u32,
    /// `depth <n>`: the slash that ends the hashed part, the `n + 1`-th, as `HAProxy` stores
    /// it (as an `int`: a depth of `INT_MAX` wraps to a count never reached); 0 without.
    pub depth_end: i32,
    /// `whole`: the query string is hashed too.
    pub whole: bool,
    /// `path-only`: the scheme and authority of an absolute URI are left out.
    pub path_only: bool,
}

/// Load balancing algorithm.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BalanceAlgorithm {
    /// Round-robin across active servers.
    RoundRobin,
    /// Source IP hash.
    Source,
    /// URI hash, over the part of the URI the section's [`UriHash`] selects.
    Uri,
    /// Least connections.
    Leastconn,
    /// Static round-robin.
    StaticRr,
    /// First server (in declaration order) with a free slot.
    First,
    /// Random draw over the weighted server set. The value is the number of
    /// draws (`random(N)`; bare `random` is `N == 2`, matching HAProxy).
    Random(u32),
}

impl Default for BalanceAlgorithm {
    /// What a section without a `balance` line does, HAProxy's default since 3.3: one random
    /// draw by weight. `proxy_finalize` chooses `BE_LB_ALGO_RND` without setting a number of draws, so
    /// `get_server_rnd` never compares two servers as it does for a `balance random` line.
    fn default() -> Self {
        Self::Random(1)
    }
}

/// Hashing method for hash-based balancing algorithms (`hash-type`), with the hash
/// function and modifier the line names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct HashType {
    /// `hash-type` method: the weighted modulo over the hash value (default) or the
    /// consistent-hash ring.
    pub method: HashMethod,
    /// The hash function `gen_hash` (`src/backend.c`) applies to the key. No function on
    /// the line means `sdbm` for both methods.
    pub function: HashFunction,
    /// The `avalanche` modifier: `gen_hash` spreads the hash with `full_hash`. `hash-type
    /// consistent` alone means `sdbm avalanche` (`cfgparse-listen.c`); naming a function
    /// turns the default off unless `avalanche` follows it.
    pub avalanche: bool,
}

/// The `hash-type` method.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum HashMethod {
    /// Weighted modulo over the hash value (default).
    #[default]
    MapBased,
    /// Consistent hashing ring: minimal remapping when a server's
    /// eligibility changes, and the point where `hash-preserve-affinity`
    /// takes effect.
    Consistent,
}

/// The `hash-type` hash function, as `gen_hash` (`src/backend.c`) selects it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum HashFunction {
    /// SDBM database hash, the default for both methods.
    #[default]
    Sdbm,
    /// Bernstein djb2.
    Djb2,
    /// WT6, Willy Tarreau's.
    Wt6,
    /// CRC-32 (IEEE).
    Crc32,
    /// `none`: no hash, the key as a signed decimal integer (`read_int64`).
    None,
}

/// When a hash-based algorithm keeps sending a key to the same server after
/// that server is no longer able to take the request immediately
/// (`hash-preserve-affinity`). Only meaningful with `hash-type consistent`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum HashPreserveAffinity {
    /// Always preserve affinity: keep using the hashed server regardless of
    /// its load (default, matches HAProxy).
    #[default]
    Always,
    /// Preserve affinity until the hashed server reaches `maxconn`, then
    /// move on to the next server on the ring.
    MaxConn,
    /// Preserve affinity while the hashed server has room in its `maxconn` or in
    /// its per-server queue (`maxqueue`); move on to the next server on the ring
    /// only once both are full.
    MaxQueue,
}

/// Dynamic backend switching rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UseBackendRule {
    /// Destination backend name.
    pub backend: String,
    /// Optional conditional expression.
    pub cond: Option<AclCondition>,
}

/// `use-server <server> if|unless <cond>`: the rule picks the server, bypassing the
/// balance algorithm (`process_server_rules`, `src/stream.c`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UseServerRule {
    /// The server's name, in the backend the rule is in.
    pub server: String,
    /// The condition; `use-server` requires one.
    pub cond: AclCondition,
}

/// The server key of a consistent-hash ring (`hash-key`): what each server's point on the
/// ring is derived from. `id` (the default) uses the server's numeric id; `id32` hashes it;
/// `guid` hashes the server's guid; `addr`/`addr-port` use the server's address, which keeps
/// the ring the same across configurations that list the same servers in a different order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum HashKey {
    /// The server's numeric id.
    #[default]
    Id,
    /// A hash of the server's numeric id.
    Id32,
    /// A hash of the server's guid (the id when the server has none).
    Guid,
    /// The server's IP address.
    Addr,
    /// The server's IP address and port.
    AddrPort,
}

/// What a section knows about some of its servers beyond the `Server`s themselves. Kept
/// apart, as `(index in the section's servers, value)` for those that have one, so a
/// backend of 60,000 servers does not pay for them in every `Server`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ServerExtras {
    /// `id <n>` (`SRV_F_FORCED_ID`): the server's explicit numeric id, what `srv_id` and
    /// the `sid` column of `show stat` report.
    pub puid: Vec<(u32, u32)>,
    /// `hash-key <id|id32|guid|addr|addr-port>`: what each server's consistent-hash ring
    /// point is derived from. Sparse because most servers use the default (`id`); a `None`
    /// entry means the default.
    pub hash_key: Vec<(u32, HashKey)>,
    /// The servers with `set-proxy-v2-tlv-fmt(<id>) [<fmt>]` (`default-server` ones
    /// inherited, then the server's own, in line order: HAProxy's `srv->pp_tlvs`); sparse
    /// because most servers have none.
    pub ppv2_tlvs: Vec<(u32, Vec<ProxyV2Tlv>)>,
    /// What `show servers state` reports as `srv_check_health` while no check runs on the
    /// server, when that is not 0; see `parse_server`.
    pub init_health: Vec<(u32, u32)>,
    /// The `maxqueue` effective on each server that has one set (its own, or its
    /// `default-server`'s), as `HAProxy`'s `srv->maxqueue`: 0 is unlimited, so only
    /// positive limits are kept.
    pub maxqueue: Vec<(u32, u32)>,
    /// The `minconn` effective on each server that has one set (its own, or its
    /// `default-server`'s), as `HAProxy`'s `srv->minconn`: the dynamic connection
    /// floor. Sparse, as most servers have none: kept here, not in `Server`, whose size
    /// is bounded in `struct_sizes.rs`.
    pub minconn: Vec<(u32, u32)>,
    /// The `slowstart` warm-up in seconds of each server that sets one (its own, or its
    /// `default-server`'s; `srv_parse_slowstart` stores `(ms + 999) / 1000`), 0 being no
    /// warm-up. Sparse, as most servers have none: kept here, not in `Server`, whose size
    /// is bounded in `struct_sizes.rs`.
    pub slowstart: Vec<(u32, u32)>,
    /// The `tcp-md5sig <key>` of each server that sets one (`srv->tcp_md5sig`): the RFC
    /// 2385 signature key applied with `setsockopt(TCP_MD5SIG)` on the outgoing socket
    /// before `connect` (`alcyon-rt`). Sparse, as most servers have none: kept here, not
    /// in `Server`, whose size is bounded in `struct_sizes.rs`.
    pub md5sig: Vec<(u32, Box<str>)>,
    /// The `redir <prefix>` of each server that has one (its own or inherited from
    /// `default-server`): `GET`/`HEAD` requests to such a server become a `302` to
    /// `<prefix><path>` instead of reaching the server. Sparse, as most servers have
    /// none: kept here, not in `Server`, whose size is bounded in `struct_sizes.rs`.
    pub redir: Vec<(u32, Box<str>)>,
    /// The effective `cc <algo>` of each server that has one (its own or inherited from
    /// `default-server`): the TCP congestion control algorithm set on the outgoing socket
    /// before `connect` (`TCP_CONGESTION`). Sparse, as most servers have none: kept here, not
    /// in `Server`, whose size is bounded in `struct_sizes.rs`.
    pub cc: Vec<(u32, Box<str>)>,
    /// The effective `pool-conn-name <expr>` of each server that has one (its own or
    /// inherited from `default-server`): the sample expression that partitions the server's
    /// idle connection pool (`srv_parse_pool_conn_name` / `be_calculate_conn_hash`). The
    /// expression is stored as text and validated + compiled at load; sparse, as most servers
    /// have none: kept here, not in `Server`, whose size is bounded in `struct_sizes.rs`.
    pub pool_conn_name: Vec<(u32, Box<str>)>,
    /// The `tcp-ut <delay>` of each server that has one: the TCP user timeout (milliseconds)
    /// set on the outgoing socket before `connect` (`TCP_USER_TIMEOUT`). A `default-server`
    /// line's `tcp-ut` is accepted but dropped (it has no address), so only the server's own
    /// value is stored here. Sparse, as most servers have none: kept here, not in `Server`,
    /// whose size is bounded in `struct_sizes.rs`.
    pub tcp_ut: Vec<(u32, u32)>,
    /// The `http-hardening <name>` profile index of each server that has one (its own, or
    /// inherited from `default-server`): the `http-hardening` checks applied to the
    /// responses from that server. Sparse, as most servers have none: kept here, not in
    /// `Server`, whose size is bounded in `struct_sizes.rs`.
    pub http_hardening: Vec<(u32, u32)>,
    /// The port offset of each server whose address has a `+N`/`-N` port (`SRV_F_MAPPORTS`
    /// with an offset): the proxy connects to the client's destination port plus this.
    /// Sparse, as most servers have a fixed port: kept here, not in `Server`, whose size is
    /// bounded in `struct_sizes.rs`.
    pub port_ofst: Vec<(u32, i32)>,
    /// The line of the `server` line of each server that has a `track`, for the alerts of
    /// the check after the parse (`unable to find required server ... for tracking`).
    pub track_line: Vec<(u32, u32)>,
    /// TLS servers with no CA file to verify against, whose refusal waits for the global
    /// `ssl-server-verify`, which may come later in the file; see [`NoCa`].
    pub no_ca: Vec<NoCa>,
    /// The servers whose address is a name, in order; see [`ServerName`].
    pub names: Vec<ServerName>,
    /// Every server's `resolvers <section>`, an address or a name, with its line: the
    /// section must exist (checked at the end of the parse, as `HAProxy`'s
    /// `resolvers_finalize_config`).
    pub resolvers_refs: Vec<(u32, u32, Box<str>)>,
    /// The line of the `server` line of each server, by name: a second server of one name is
    /// refused (`another server named ... was already defined at line N`, T513).
    pub name_lines: std::collections::HashMap<Box<str>, u32>,
    /// Servers with `agent-check` (or `agent-*` options) configured.
    pub agent_checks: Vec<(u32, AgentCheckConfig)>,
    /// The servers with a `socks4 <proxy>`: the connection to the server goes to the proxy,
    /// which is asked to dial the server (`socks4_addr` in `src/server.c`); sparse, most
    /// servers have no tunnel.
    pub socks4: Vec<(u32, SocketAddr)>,
    /// `source <addr>[:<port>]` on a `server` line; it overrides the proxy's (`DefaultServerConfig::source`).
    /// Sparse, so servers without `source` pay zero heap bytes.
    pub source: Vec<(u32, ServerSource)>,
    /// The proxy's own `source <addr>[:<port>]` (`px->conn_src`), from its `defaults`,
    /// `backend` or `listen` line: the servers without a `source` of their own (from their line
    /// or `default-server`) use it at connect time, whatever the order of the lines, and so do
    /// the servers added on the CLI.
    pub proxy_source: Option<ServerSource>,
    /// The servers whose health checks ride their `socks4` tunnel (`check-via-socks4`); a
    /// server without `socks4` is a no-op.
    pub check_via_socks4: Vec<u32>,
    /// `guid <val>` on a `server` line, sparse so servers without a GUID pay zero heap bytes.
    pub guid: Vec<(u32, Box<str>)>,
    /// The servers whose address is a UNIX socket path (`unix@<path>` or bare `/<path>`),
    /// sparse: kept here, not in `Server`, whose size is bounded in `struct_sizes.rs`.
    pub unix: Vec<(u32, Box<str>)>,
    /// The servers with `non-stick` (`SRV_F_NON_STICK`): a request they serve is never written
    /// to a stick table, so the next one is load-balanced again. Sparse, as most servers are
    /// sticky: kept here, not in `Server`, whose size is bounded in `struct_sizes.rs`.
    pub non_stick: Vec<u32>,
    /// The `healthcheck <name>` of each server that has one (its own, or inherited from
    /// `default-server`): the name of the named `healthcheck` section to run. Sparse, as
    /// most servers have none: kept here, not in `Server`, whose size is bounded in
    /// `struct_sizes.rs`.
    pub healthcheck: Vec<(u32, Box<str>)>,
    /// What a `mode log` backend needs to know of each server that says more than its address;
    /// sparse, see [`Self::log_server`].
    pub log: Vec<(u32, LogServer)>,
}

/// How a `mode log` backend reaches a server.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct LogServer {
    /// `udp@`: a datagram for each message. Otherwise the messages go through a buffer to one
    /// connection, as a `ring` section's do.
    pub dgram: bool,
    /// `log-proto octet-count`: each message is sent as `<len> <message>` (RFC 6587) instead of
    /// ending with a line feed.
    pub octet_count: bool,
    /// `log-bufsize <size>`: the size of that buffer; 0 for `HAProxy`'s `BUFSIZE`.
    pub bufsize: u32,
    /// The line of its `server` line, for what is refused once the whole section is read.
    pub line: u32,
}

impl LogServer {
    /// `BUFSIZE`: the buffer of a server without `log-bufsize`.
    const DEFAULT_BUFSIZE: usize = 16384;
    /// `sizeof(struct ring_storage)`: what the header of the buffer takes of its size.
    const HEADER: usize = 192;

    /// The bytes the buffer holds, or `None` when the size does not leave it two (`ring_new`).
    #[must_use]
    pub fn room(self) -> Option<usize> {
        let size = if self.bufsize == 0 { Self::DEFAULT_BUFSIZE } else { self.bufsize as usize };
        size.checked_sub(Self::HEADER).filter(|&n| n >= 2)
    }
}

impl ServerExtras {
    /// How a `mode log` backend reaches server `idx`.
    #[must_use]
    pub fn log_server(&self, idx: usize) -> LogServer {
        self.log.iter().find(|(i, _)| *i as usize == idx).map(|(_, l)| *l).unwrap_or_default()
    }

    /// The `maxqueue` on server `idx` after `default-server` inheritance: 0 (unlimited,
    /// `HAProxy`'s default) when no positive one was written for it.
    #[must_use]
    pub fn maxqueue(&self, idx: usize) -> u32 {
        self.maxqueue.iter().find(|(i, _)| *i as usize == idx).map_or(0, |(_, m)| *m)
    }

    /// The `minconn` on server `idx` after `default-server` inheritance: 0 (unset) when none
    /// was written for it.
    #[must_use]
    pub fn minconn(&self, idx: usize) -> u32 {
        self.minconn.iter().find(|(i, _)| *i as usize == idx).map_or(0, |(_, m)| *m)
    }

    /// The `http-hardening` profile index on server `idx` after `default-server`
    /// inheritance, or `None` when none was written for it.
    #[must_use]
    pub fn http_hardening(&self, idx: usize) -> Option<u32> {
        self.http_hardening.iter().find(|(i, _)| *i as usize == idx).map(|(_, h)| *h)
    }

    /// The name the address of server `idx` was written as, if it was one.
    #[must_use]
    pub fn fqdn(&self, idx: usize) -> Option<&str> {
        self.names.iter().find(|n| n.index as usize == idx).map(|n| &*n.fqdn)
    }

    /// Whether server `idx` started without an address ([`ServerName::unresolved`]).
    #[must_use]
    pub fn unresolved(&self, idx: usize) -> bool {
        self.names.iter().any(|n| n.index as usize == idx && n.unresolved)
    }
}

/// A server whose address was written as a name (`srv->hostname`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerName {
    /// The server's index in its section.
    pub index: u32,
    /// The line of its `server` line.
    pub line: u32,
    /// The name, what `show servers state` prints as `srv_fqdn`. The server's `addr` is
    /// what libc gave for it while the configuration loaded (`resolve_server_addrs`).
    pub fqdn: Box<str>,
    /// Its `init-addr`, the `default-server`'s if it has none.
    pub init_addr: InitAddr,
    /// The name did not resolve and `init-addr none` let the server start without an
    /// address: in maintenance (`SRV_ADMF_RMAINT`, `MAINT (resolution)`) until its resolvers
    /// give it one, for good without `resolvers`. `addr` is then the unspecified address.
    pub unresolved: bool,
    /// `resolvers <section>`: the section that resolves the name at run time (T484).
    pub resolvers: Option<Box<str>>,
    pub resolve: ResolveOpts,
    /// `srv_addr` of the server's line in the server-state file, as written
    /// (`srv->lastaddr`): what `init-addr last` gives it (T490).
    pub last_addr: Option<Box<str>>,
    /// `SRV_ADMF_FQDN_CHANGED`: the server-state file had `srv_fqdn` set from the CLI and it
    /// differs from the configuration's name (`srv_state_srv_update`); `show servers state`
    /// keeps the flag in `srv_admin_state`. With `resolvers`, `fqdn` is then the file's.
    pub fqdn_changed: bool,
    /// The prefix of the `server-template` line this is the first slot of (T486): HAProxy
    /// names that slot in the start-up notices as `server-template <proxy>/<prefix>`.
    pub template: Option<Box<str>>,
    /// The family a `tcp4@`/`tcp6@` prefix set (`4` or `6`): the start-up lookup takes only
    /// that family's addresses, as HAProxy's `str2ip2` does.
    pub family: Option<u8>,
}

/// A TLS server line that needs a CA file it has not got; see [`ServerExtras::no_ca`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NoCa {
    /// Where its line was.
    pub line: usize,
    pub col: usize,
    /// The server's name.
    pub server: String,
    /// `verify required` was said on the server line (or its `default-server`).
    pub explicit: bool,
}

/// Backend server definition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Server {
    /// Server identifier (e.g. cookie value or name).
    pub id: String,
    /// Server address and port.
    pub addr: SocketAddr,
    /// Whether health checks are enabled.
    pub check: bool,
    /// Health check interval.
    pub inter: Option<Duration>,
    /// Consecutive failures before marking DOWN.
    pub fall: Option<u32>,
    /// Consecutive successes before marking UP.
    pub rise: Option<u32>,
    /// Whether to prepend PROXY v1 header when forwarding to this server.
    pub send_proxy: bool,
    /// Whether to prepend PROXY v2 header when forwarding to this server.
    pub send_proxy_v2: bool,
    /// `check-send-proxy`: the health check sends a PROXY protocol v1 header.
    pub check_send_proxy: bool,
    /// Server load balancing weight.
    pub weight: Option<u32>,
    /// Server connection limit.
    pub maxconn: Option<u32>,
    /// `pool-max-conn`, `pool-low-conn` and `pool-purge-delay`; `None` when all three are
    /// the defaults (boxed: `Server`'s size is bounded in `struct_sizes.rs`).
    pub pool: Option<Box<ServerPool>>,
    /// Whether this server is a backup server.
    pub backup: bool,
    /// `tfo` / `no-tfo`: TCP Fast Open on the connection to the server.
    pub tfo: bool,
    /// Custom port for health checks (`port`).
    pub check_port: Option<u16>,
    /// Protocol for health checks (`check-proto`).
    pub check_proto: Option<&'static str>,
    /// `proto h2`: HTTP/2 to the server, h2c over cleartext, and over TLS whatever ALPN
    /// selects (T540).
    pub proto_h2: bool,
    /// The TLS keywords (`ssl`, `verify`, `sni`, `check-ssl`, ...), boxed and absent for
    /// a plaintext server so 60,000 of them stay cheap (`request_allocations`).
    pub ssl: Option<Box<ServerSsl>>,
    /// `proxy-v2-options`: the options of the PROXY v2 header this line sends
    /// (`PPV2_UNIQUE_ID`, `PPV2_AUTHORITY`, `PPV2_CRC32C`).
    pub proxy_v2_options: u8,
    /// The value of the persistence cookie that selects this server (`cookie <value>`).
    pub cookie: Option<Box<str>>,
    /// `disabled`: the server starts in maintenance and takes no traffic until the CLI's
    /// `enable server` brings it back.
    pub disabled: bool,
    /// `on-marked-down shutdown-sessions`: the server's streams end the moment it is marked
    /// down, instead of running out.
    pub on_marked_down_shutdown: bool,
    /// `on-marked-up shutdown-backup-sessions`: the backend's backup servers' streams end the
    /// moment this server (a non-backup with weight > 0) is marked up.
    pub on_marked_up_shutdown_backup: bool,
    /// `track [<proxy>/]<server>`, as written.
    pub track: Option<Box<str>>,
    /// `init-state`: the initial health and state (inherited from `default-server`).
    pub init_state: InitState,
    // `socks4` and `check-via-socks4` are in `ServerExtras` (sparse): a tunnel is rare,
    // and a `Server` is paid 60,000 times over (`struct_sizes.rs`), so they do not live
    // here.
}

impl Default for Server {
    fn default() -> Self {
        Self {
            id: String::new(),
            addr: SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED), 0),
            check: false,
            init_state: InitState::None,
            inter: None,
            fall: None,
            rise: None,
            send_proxy: false,
            send_proxy_v2: false,
            check_send_proxy: false,
            weight: None,
            maxconn: None,
            pool: None,
            backup: false,
            tfo: false,
            check_port: None,
            check_proto: None,
            proto_h2: false,
            ssl: None,
            proxy_v2_options: 0,
            cookie: None,
            disabled: false,
            on_marked_down_shutdown: false,
            on_marked_up_shutdown_backup: false,
            track: None,
        }
    }
}

impl Server {
    /// The `DefaultServerConfig` a fully-parsed server would be treated as by a
    /// `from srv:<name>` reference: its settings, as `srv_settings_cpy` copies them. This is
    /// configuration-time data only; nothing reads it at run time. `extras` and `index` are the
    /// server's section's [`ServerExtras`] and the server's index in it: the settings kept
    /// there (agent check, `maxqueue`, `redir`, TLVs, `socks4`, `resolvers`) are copied too.
    #[must_use]
    pub fn to_default_server_config(&self, extras: &ServerExtras, index: usize) -> DefaultServerConfig {
        let pool = self.pool.as_deref();
        let at = |i: u32| i as usize == index;
        let name = extras.names.iter().find(|n| at(n.index));
        DefaultServerConfig {
            log_bufsize: extras.log_server(index).bufsize,
            check: self.check,
            inter: self.inter,
            fastinter: pool.and_then(|p| (p.fastinter_ms > 0).then(|| Duration::from_millis(p.fastinter_ms as u64))),
            downinter: pool.and_then(|p| (p.downinter_ms > 0).then(|| Duration::from_millis(p.downinter_ms as u64))),
            fall: self.fall,
            rise: self.rise,
            send_proxy: self.send_proxy,
            send_proxy_v2: self.send_proxy_v2,
            check_send_proxy: self.check_send_proxy,
            maxconn: self.maxconn,
            minconn: Some(extras.minconn(index)).filter(|m| *m > 0),
            maxqueue: Some(extras.maxqueue(index)).filter(|m| *m > 0),
            pool_max_conn: pool.map(|p| p.max_conn),
            max_reuse: pool.map(|p| p.max_reuse),
            pool_low_conn: pool.map(|p| p.low_conn),
            pool_purge_delay: pool.map(|p| p.purge_delay),
            check_port: self.check_port,
            check_addr: pool.and_then(|p| p.check_addr),
            observe: self.observe(),
            error_limit: Some(self.error_limit()),
            on_error: self.on_error(),
            check_proto: self.check_proto,
            proto_h2: self.proto_h2,
            ws: pool.map_or(WsProto::Auto, |p| p.ws),
            ssl: self.ssl.as_ref().map(|b| b.as_ref().clone()).unwrap_or_default(),
            proxy_v2_options: self.proxy_v2_options,
            ppv2_tlvs: extras.ppv2_tlvs.iter().find(|(i, _)| at(*i)).map(|(_, t)| t.clone()).unwrap_or_default(),
            weight: self.weight,
            slowstart: extras.slowstart.iter().find(|(i, _)| at(*i)).map(|&(_, v)| v),
            backup: self.backup,
            tfo: self.tfo,
            non_stick: extras.non_stick.iter().any(|i| at(*i)),
            cookie: self.cookie.as_deref().map(|s| s.to_string()),
            redir: extras.redir.iter().find(|(i, _)| at(*i)).map(|(_, r)| r.to_string()),
            cc: extras.cc.iter().find(|(i, _)| at(*i)).map(|(_, c)| c.to_string()),
            pool_conn_name: extras.pool_conn_name.iter().find(|(i, _)| at(*i)).map(|(_, e)| e.to_string()),
            http_hardening: extras.http_hardening(index),
            disabled: self.disabled,
            on_marked_down_shutdown: self.on_marked_down_shutdown,
            on_marked_up_shutdown_backup: self.on_marked_up_shutdown_backup,
            track: self.track.clone(),
            init_state: self.init_state,
            socks4: extras.socks4.iter().find(|(i, _)| at(*i)).map(|(_, a)| *a),
            source: extras.source.iter().find(|(i, _)| at(*i)).map(|(_, s)| *s),
            check_via_socks4: extras.check_via_socks4.iter().any(|i| at(*i)),
            init_addr: name.map(|n| n.init_addr),
            resolvers: extras.resolvers_refs.iter().find(|(i, _, _)| at(*i)).map(|(_, _, r)| r.clone()),
            resolve: name.map(|n| n.resolve.clone()).unwrap_or_default(),
            agent: extras.agent_checks.iter().find(|(i, _)| at(*i)).map(|(_, a)| a.clone()).unwrap_or_default(),
            hash_key: extras.hash_key.iter().find(|(i, _)| at(*i)).map(|(_, h)| *h),
            healthcheck: extras.healthcheck.iter().find(|(i, _)| at(*i)).map(|(_, h)| h.clone()),
        }
    }
}

/// A server's idle connection settings and check pacing (`fastinter`, `downinter`): the
/// per-server settings most servers leave alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ServerPool {
    /// `pool-max-conn`: the most idle connections kept for this server; -1 is unlimited
    /// (the default), 0 keeps none, not even for the next request of the same client.
    pub max_conn: i32,
    /// `pool-low-conn`: idle connections kept beyond what the server was seen to need
    /// (`low_idle_conns`, 0 by default).
    pub low_conn: u32,
    /// `pool-purge-delay` in milliseconds: how often the idle connections beyond the need
    /// are purged; 0 keeps none. 5000 by default.
    pub purge_delay: u32,
    /// `fastinter` in milliseconds: the check interval while the server changes state; 0 is
    /// `inter`. Kept here, boxed, because `Server`'s size is bounded (`struct_sizes.rs`).
    pub fastinter_ms: u32,
    /// `downinter` in milliseconds: the check interval while the server is down; 0 is `inter`.
    pub downinter_ms: u32,
    /// `max-reuse`: how many times an h2 connection is reused (it carries one stream more);
    /// -1, the default, is no limit. Ignored on HTTP/1.1, as `HAProxy` ignores it there (T540).
    pub max_reuse: i32,
    /// `addr <address>`: the address to send health checks to instead of the server's,
    /// with the port that was in the argument (0 when there was none).
    pub check_addr: Option<std::net::SocketAddr>,
    /// `observe <none|layer4|layer7>`: health adjusting from traffic.
    pub observe: ObserveMode,
    /// `error-limit <count>`: consecutive errors before `on-error` triggers (default 10).
    pub error_limit: u32,
    /// `on-error <mode>`: action when `error-limit` is reached (default `fail-check`).
    pub on_error: OnErrorMode,
    /// `ws`: the protocol of a WebSocket's connection (T705).
    pub ws: WsProto,
}

impl Default for ServerPool {
    fn default() -> Self {
        Self {
            max_conn: -1,
            low_conn: 0,
            purge_delay: 5000,
            fastinter_ms: 0,
            downinter_ms: 0,
            max_reuse: -1,
            check_addr: None,
            observe: ObserveMode::None,
            error_limit: 10,
            on_error: OnErrorMode::FailCheck,
            ws: WsProto::Auto,
        }
    }
}

impl Server {
    /// `fastinter`, 0 when unset.
    #[must_use]
    pub fn fastinter_ms(&self) -> u32 {
        self.pool.as_ref().map_or(0, |p| p.fastinter_ms)
    }

    /// `downinter`, 0 when unset.
    #[must_use]
    pub fn downinter_ms(&self) -> u32 {
        self.pool.as_ref().map_or(0, |p| p.downinter_ms)
    }

    /// `addr`, `None` when unset.
    #[must_use]
    pub fn check_addr(&self) -> Option<std::net::SocketAddr> {
        self.pool.as_ref().and_then(|p| p.check_addr)
    }

    /// `observe`, `ObserveMode::None` when unset.
    #[must_use]
    pub fn observe(&self) -> ObserveMode {
        self.pool.as_ref().map_or(ObserveMode::None, |p| p.observe)
    }

    /// `error-limit`, 10 when unset.
    #[must_use]
    pub fn error_limit(&self) -> u32 {
        self.pool.as_ref().map_or(10, |p| p.error_limit)
    }

    /// `on-error`, `OnErrorMode::FailCheck` when unset.
    #[must_use]
    pub fn on_error(&self) -> OnErrorMode {
        self.pool.as_ref().map_or(OnErrorMode::FailCheck, |p| p.on_error)
    }

    /// `ws`: the protocol of a WebSocket's connection.
    #[must_use]
    pub fn ws(&self) -> WsProto {
        self.pool.as_ref().map_or(WsProto::Auto, |p| p.ws)
    }

    #[must_use]
    pub fn new(id: impl Into<String>, addr: SocketAddr) -> Self {
        Self {
            id: id.into(),
            addr,
            check: false,
            init_state: InitState::None,
            inter: None,
            fall: None,
            rise: None,
            send_proxy: false,
            send_proxy_v2: false,
            check_send_proxy: false,
            weight: None,
            maxconn: None,
            pool: None,
            backup: false,
            tfo: false,
            check_port: None,
            check_proto: None,
            proto_h2: false,
            ssl: None,
            proxy_v2_options: 0,
            cookie: None,
            disabled: false,
            on_marked_down_shutdown: false,
            on_marked_up_shutdown_backup: false,
            track: None,
        }
    }
}
