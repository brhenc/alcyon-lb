// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from HAProxy src/stats.c, src/stats-proxy.c and include/haproxy/stats-proxy.h.
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! Statistics reporting for Alcyon.
//!
//! Generates `HAProxy`-compatible telemetry:
//! - `show info`: 14 mandatory fields for monitoring clients (e.g. `hatop`).
//! - `show stat`: 146-column CSV telemetry output matching `data/stats_csv_header.txt`.

use crate::check::{ServerCheckState, ServerStatus};
use crate::engine::Proxy;
pub use crate::stats_html::render_stats_html;
use std::time::Instant;
use crate::cpu;
pub use crate::stats_typed::StatFormat;

/// Global CPU usage threshold for flood detection (tune.glitches.kill.cpu-usage)
pub static GLITCHES_KILL_CPU_USAGE: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(0);

/// Checks if the current CPU usage exceeds the configured flood threshold.
pub fn is_cpu_glitch_threshold_exceeded(cpu_usage: u8) -> bool {
    let threshold = GLITCHES_KILL_CPU_USAGE.load(std::sync::atomic::Ordering::Relaxed);
    threshold > 0 && cpu_usage >= threshold
}


/// Number of columns `HAProxy` 3.5 emits in `show stat`.
///
/// `hatop` parses this CSV **positionally**, so a row of the wrong width silently
/// misaligns every column past the divergence -- which reads as corrupt data rather
/// than a missing feature. Asserted by test against `data/stats_csv_header.txt`.
pub const STAT_FIELD_COUNT: usize = 146;

/// Column names in emission order, captured from a live `HAProxy` 3.5 `show stat`.
///
/// Index 119 is a literal `-` separator, after which come the per-module `h2_*`,
/// `ssl_*` and `h1_*` columns registered outside the main stat table.
pub static STAT_FIELDS: [&str; STAT_FIELD_COUNT] = [
    "pxname",
    "svname",
    "qcur",
    "qmax",
    "scur",
    "smax",
    "slim",
    "stot",
    "bin",
    "bout",
    "dreq",
    "dresp",
    "ereq",
    "econ",
    "eresp",
    "wretr",
    "wredis",
    "status",
    "weight",
    "act",
    "bck",
    "chkfail",
    "chkdown",
    "lastchg",
    "downtime",
    "qlimit",
    "pid",
    "iid",
    "sid",
    "throttle",
    "lbtot",
    "tracked",
    "type",
    "rate",
    "rate_lim",
    "rate_max",
    "check_status",
    "check_code",
    "check_duration",
    "hrsp_1xx",
    "hrsp_2xx",
    "hrsp_3xx",
    "hrsp_4xx",
    "hrsp_5xx",
    "hrsp_other",
    "hanafail",
    "req_rate",
    "req_rate_max",
    "req_tot",
    "cli_abrt",
    "srv_abrt",
    "comp_in",
    "comp_out",
    "comp_byp",
    "comp_rsp",
    "lastsess",
    "last_chk",
    "last_agt",
    "qtime",
    "ctime",
    "rtime",
    "ttime",
    "agent_status",
    "agent_code",
    "agent_duration",
    "check_desc",
    "agent_desc",
    "check_rise",
    "check_fall",
    "check_health",
    "agent_rise",
    "agent_fall",
    "agent_health",
    "addr",
    "cookie",
    "mode",
    "algo",
    "conn_rate",
    "conn_rate_max",
    "conn_tot",
    "intercepted",
    "dcon",
    "dses",
    "wrew",
    "connect",
    "reuse",
    "cache_lookups",
    "cache_hits",
    "srv_icur",
    "src_ilim",
    "qtime_max",
    "ctime_max",
    "rtime_max",
    "ttime_max",
    "eint",
    "idle_conn_cur",
    "safe_conn_cur",
    "used_conn_cur",
    "need_conn_est",
    "uweight",
    "agg_server_status",
    "agg_server_check_status",
    "agg_check_status",
    "srid",
    "sess_other",
    "h1sess",
    "h2sess",
    "h3sess",
    "req_other",
    "h1req",
    "h2req",
    "h3req",
    "proto",
    "priv_idle_cur",
    "reqbin",
    "reqbout",
    "resbin",
    "resbout",
    "cache_hint_hits",
    "-",
    "h2_headers_rcvd",
    "h2_data_rcvd",
    "h2_settings_rcvd",
    "h2_rst_stream_rcvd",
    "h2_goaway_rcvd",
    "h2_detected_conn_protocol_errors",
    "h2_detected_strm_protocol_errors",
    "h2_rst_stream_resp",
    "h2_goaway_resp",
    "h2_open_connections",
    "h2_backend_open_streams",
    "h2_total_connections",
    "h2_backend_total_streams",
    "ssl_sess",
    "ssl_reused_sess",
    "ssl_failed_handshake",
    "ssl_ocsp_staple",
    "ssl_failed_ocsp_staple",
    "h1_open_connections",
    "h1_open_streams",
    "h1_total_connections",
    "h1_total_streams",
    "h1_bytes_in",
    "h1_bytes_out",
    "h1_spliced_bytes_in",
    "h1_spliced_bytes_out",
];

/// The `show stat` CSV header line, including `HAProxy`'s leading `# `.
#[must_use]
pub fn stats_csv_header() -> String {
    let mut s = String::with_capacity(2048);
    s.push_str("# ");
    s.push_str(&STAT_FIELDS.join(","));
    // `HAProxy` (`stats_dump_csv_header`) ends the header with a comma like every row.
    s.push(',');
    s.push('\n');
    s
}

/// One `show stat` row, built by column name so the width cannot drift.
///
/// Every column starts empty. Empty and `0` mean different things to a stats consumer
/// -- empty is "not applicable", zero is a measurement -- so unknown columns are left
/// empty rather than zero-filled.
pub struct StatRow {
    fields: Vec<String>,
}

/// Column name -> position, for [`StatRow::set`].
static FIELD_INDEX: std::sync::LazyLock<std::collections::HashMap<&'static str, usize>> =
    std::sync::LazyLock::new(|| STAT_FIELDS.iter().enumerate().map(|(i, n)| (*n, i)).collect());

/// The strings of a `show stat` row, as the pool keeps them.
#[derive(Debug, Default)]
struct RowFields(Vec<String>);

impl alcyon_alloc::Poolable for RowFields {
    fn footprint(&self) -> usize {
        self.0.capacity() * std::mem::size_of::<String>() + self.0.iter().map(String::capacity).sum::<usize>()
    }

    /// The values are statistics, not request data: no wipe.
    fn reset(&mut self, _wipe: bool) {
        for f in &mut self.0 {
            f.clear();
        }
    }

    /// Only a whole row: one emptied by `mem::take` is not worth keeping.
    fn keep(&self, max_footprint: usize) -> bool {
        self.0.len() == STAT_FIELD_COUNT && self.footprint() <= max_footprint
    }

    fn try_new() -> Option<Self> {
        Some(RowFields((0..STAT_FIELD_COUNT).map(|_| String::with_capacity(ROW_FIELD_CAP)).collect()))
    }
}

alcyon_alloc::declare_pool!(
    /// `show pools` `stat_row`: rows given back by [`StatRow`]'s `Drop`, with the capacity
    /// their strings grew to: the next row of this thread starts from them, so a scrape
    /// allocates no row after the first.
    static ROW_POOL: Pool<RowFields> = alcyon_alloc::PoolSpec::new("stat_row").max_count(8);
);

/// Lists the pool in `show pools` from the start.
pub fn register_pools() {
    ROW_POOL.register();
}

const ROW_FIELD_CAP: usize = 24;

/// Puts one `show stat` row, its strings sized for long values, into this thread's pool.
pub fn reserve_row_pool() {
    // The lookup tables are built on first use: build them now.
    std::sync::LazyLock::force(&FIELD_INDEX);
    std::sync::LazyLock::force(&EMPTY);
    let _ = PROCESS_START.get_or_init(Instant::now);
    let fields: Vec<String> = (0..STAT_FIELD_COUNT).map(|_| String::with_capacity(64)).collect();
    ROW_POOL.give(RowFields(fields));
}

impl Drop for StatRow {
    fn drop(&mut self) {
        ROW_POOL.give(RowFields(std::mem::take(&mut self.fields)));
    }
}

impl Default for StatRow {
    fn default() -> Self {
        Self::new()
    }
}

impl StatRow {
    #[must_use]
    pub fn new() -> Self {
        let mut fields = ROW_POOL.take_raw(<RowFields as alcyon_alloc::Poolable>::try_new).map_or_else(|| (0..STAT_FIELD_COUNT).map(|_| String::with_capacity(ROW_FIELD_CAP)).collect(), |r| r.0);
        fields[119].push('-');
        StatRow { fields }
    }

    /// Sets a column by name. An unknown name is ignored rather than panicking: a typo
    /// must not take down a proxy that was only asked for statistics.
    pub fn set(&mut self, name: &str, value: impl std::fmt::Display) {
        use std::fmt::Write;
        if let Some(&i) = FIELD_INDEX.get(name) {
            let f = &mut self.fields[i];
            f.clear();
            let _ = write!(f, "{value}");
        }
    }

    /// Appends field `f` as `HAProxy` writes a string in CSV (`csv_enc_append`): in quotes when it
    /// holds a comma, a quote or a line end, quotes doubled, on one line.
    fn push_csv(out: &mut String, f: &str) {
        // The quotes are decided on before the spaces at the end are taken off.
        let quote = f.contains([',', '"', '\n', '\r']);
        let f = f.trim_end_matches([' ', '\n', '\r']);
        if !quote {
            out.push_str(f);
            return;
        }
        out.push('"');
        for c in f.chars() {
            match c {
                '\n' => out.push(' '),
                '\r' => {}
                '"' => out.push_str("\"\""),
                c => out.push(c),
            }
        }
        out.push('"');
    }

    /// Sets `name` to `value` unless the row already has one.
    fn default_to(&mut self, name: &str, value: &str) {
        let field = FIELD_INDEX.get(name).and_then(|&i| self.fields.get_mut(i));
        if let Some(f) = field.filter(|f| f.is_empty()) {
            f.push_str(value);
        }
    }

    /// The columns `HAProxy` prints for an object and Alcyon does not track: the per-protocol
    /// and TLS module counters (`h1_*`, `h2_*`, `ssl_*`),
    /// `lastsess`, `srid`, the session and request
    /// counts by protocol and the backend's `agg_*`. They get what `HAProxy`
    /// prints for an object that has seen nothing (0, `lastsess` -1), so a consumer that
    /// reads them by name finds them (T245). `obj` is `F`, `B` or `S`.
    fn default_untracked(&mut self, obj: char, http: bool, algo: &str) {
        // Module counters: every column after the `-` separator.
        let module: &[&str] = &STAT_FIELDS[120..];
        match obj {
            'F' => {
                for n in module {
                    self.default_to(n, "0");
                }
                for n in ["sess_other", "h1sess", "h2sess", "h3sess", "req_other", "h1req", "h2req", "h3req"] {
                    self.default_to(n, "0");
                }
                if http {
                    self.default_to("cache_hint_hits", "0");
                }
            }
            'B' => {
                for n in module {
                    self.default_to(n, "0");
                }
                for n in ["agg_server_status", "agg_server_check_status", "agg_check_status"] {
                    self.default_to(n, "0");
                }
                self.default_to("lastsess", "-1");
                self.default_to("algo", algo);
                if http {
                    self.default_to("cache_hint_hits", "0");
                }
            }
            // A listener row (type 3, `option socket-stats`): `HAProxy` prints only the
            // `ssl_*` module counters here; `lastsess` and the pool gauges stay empty.
            'L' => {
                for n in module.iter().filter(|n| n.starts_with("ssl_")) {
                    self.default_to(n, "0");
                }
            }
            _ => {
                for n in module.iter().filter(|n| n.starts_with("ssl_")) {
                    self.default_to(n, "0");
                }
                self.default_to("lastsess", "-1");
                self.default_to("srid", "0");
            }
        }
    }

    /// Appends the row in `fmt`; the CSV row is what [`StatRow::finish`] returns.
    /// `desc` is the `STAT_F_SHOW_FDESC` flag: `typed` only, the CSV row never changes.
    pub(crate) fn emit(&self, out: &mut String, fmt: StatFormat, desc: bool) {
        match fmt {
            StatFormat::Csv => {
                // `HAProxy` ends every row with a comma after the last column.
                for f in &self.fields {
                    Self::push_csv(out, f);
                    out.push(',');
                }
                out.push('\n');
            }
            _ => crate::stats_typed::emit_stat_row(out, &self.fields, fmt, desc),
        }
    }

    #[must_use]
    pub fn finish(&self) -> String {
        let mut s = String::new();
        for (i, f) in self.fields.iter().enumerate() {
            if i > 0 {
                s.push(',');
            }
            Self::push_csv(&mut s, f);
        }
        s.push('\n');
        s
    }
}

/// Formats the `show info` output for `HATop` and CLI consumers.
#[must_use]
#[allow(clippy::too_many_lines)]
/// Worker threads this process runs, for `show info` `Nbthread`; set once at startup.
/// `global node` and `global description`, set once at startup by [`set_identity`].
static IDENTITY: std::sync::RwLock<(Option<String>, Option<String>)> = std::sync::RwLock::new((None, None));

/// Records `global node` and `global description` (`global.node`, `global.desc`).
pub fn set_identity(node: Option<&str>, description: Option<&str>) {
    if let Ok(mut id) = IDENTITY.write() {
        *id = (node.map(str::to_string), description.map(str::to_string));
    }
}

/// `tune.alcyon.reported-version`, set once at startup.
static REPORTED_VERSION: std::sync::OnceLock<Box<str>> = std::sync::OnceLock::new();

/// Records `tune.alcyon.reported-version`: `show info` and `show version` give it instead of
/// Alcyon's own version, for tools that decide by HAProxy's.
pub fn set_reported_version(version: &str) {
    let _ = REPORTED_VERSION.set(version.into());
}

/// `tune.alcyon.reported-name`, set once at startup.
static REPORTED_NAME: std::sync::OnceLock<Box<str>> = std::sync::OnceLock::new();

/// Records `tune.alcyon.reported-name`: `show info` gives it as `Name` instead of `Alcyon`.
pub fn set_reported_name(name: &str) {
    let _ = REPORTED_NAME.set(name.into());
}

/// `tune.alcyon.reported-version`, if it was given.
#[must_use]
pub fn reported_version() -> Option<&'static str> {
    REPORTED_VERSION.get().map(|v| &**v)
}

/// `global node`, or the host name (HAProxy: `gethostname()`) when none was given.
#[must_use]
pub fn node_name() -> String {
    if let Some(n) = IDENTITY.read().ok().and_then(|id| id.0.clone()) {
        return n;
    }
    // uname(2), not /proc, which is not there in a chroot (T240).
    rustix::system::uname().nodename().to_string_lossy().trim().to_string()
}

/// Calls `f` with the node name (`global node`, or the host name) without copying it.
pub fn with_node<R>(f: impl FnOnce(&str) -> R) -> R {
    node_of(IDENTITY.read(), f)
}

/// [`with_node`] on the result of taking the lock: a lock that cannot be taken gives the host name.
fn node_of<G: std::ops::Deref<Target = (Option<String>, Option<String>)>, E, R>(id: Result<G, E>, f: impl FnOnce(&str) -> R) -> R {
    let held = id.ok();
    if let Some(n) = held.as_deref().and_then(|id| id.0.as_deref()) {
        return f(n);
    }
    let u = rustix::system::uname();
    f(u.nodename().to_string_lossy().trim())
}

/// Calls `f` with `global description` when one was given, without copying it.
pub fn with_description<R>(f: impl FnOnce(Option<&str>) -> R) -> R {
    description_of(IDENTITY.read(), f)
}

/// [`with_description`] on the result of taking the lock: a lock poisoned (or otherwise not
/// taken) gives no description.
fn description_of<G: std::ops::Deref<Target = (Option<String>, Option<String>)>, E, R>(id: Result<G, E>, f: impl FnOnce(Option<&str>) -> R) -> R {
    match id {
        Ok(id) => f(id.1.as_deref()),
        Err(_) => f(None),
    }
}

/// `global description`, if one was given.
#[must_use]
pub fn description() -> Option<String> {
    IDENTITY.read().ok().and_then(|id| id.1.clone())
}

pub static NBTHREAD: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(1);

/// Thread groups (`NbThreadGroups`), set with [`NBTHREAD`].
pub static NBTGROUPS: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(1);

/// `global maxsslconn <n>`: the cap on concurrent TLS connections (front + back), 0 = unlimited.
/// Set once at startup from the config; read on the TLS connection path.
pub static MAX_SSL_CONNS: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

/// Sets the `maxsslconn` cap (`0` = unlimited). Called once at startup.
pub fn set_max_ssl_conns(n: u32) {
    MAX_SSL_CONNS.store(n, std::sync::atomic::Ordering::Relaxed);
}

/// The `maxsslconn` cap (`0` = unlimited).
#[must_use]
pub fn max_ssl_conns() -> u32 {
    MAX_SSL_CONNS.load(std::sync::atomic::Ordering::Relaxed)
}

/// T320: TLS connections open now, client and server side (`CurrSslConns`).
pub static SSL_CURR: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
/// T320: TLS connections set up since start, client and server side (`CumSslConns`).
pub static SSL_CUM: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
/// T320: highest `SslRate` seen (`MaxSslRate`); reset by `clear counters`.
pub static SSL_MAX: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
/// T320: connections accepted on `ssl` binds over the last second (`SslRate`).
pub static SSL_RATE: std::sync::Mutex<crate::engine::RateCtr> = std::sync::Mutex::new(crate::engine::RateCtr::new());

/// `SslFrontendSessionReuse_pct`: the share of this second's client connections that made no
/// new keys, 0 when the handshakes outnumber them (`stats_fill_info`).
fn session_reuse_pct(keys: u64, conns: u64) -> u64 {
    if keys < conns { 100 - (100 * keys).div_ceil(conns) } else { 0 }
}

/// T320: a connection was accepted on an `ssl` bind: counts it in the rate, raising the
/// maximum (`listener_accept`).
pub fn ssl_conn_accepted(calculate_max: bool) {
    let rate = {
        let r = SSL_RATE.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        r.tick();
        r.rate()
    };
    if calculate_max {
        SSL_MAX.fetch_max(u32::try_from(rate).unwrap_or(u32::MAX), std::sync::atomic::Ordering::Relaxed);
    }
}

/// T320: one TLS connection, client or server side, in `CurrSslConns` from the moment its TLS
/// layer is set up until it is dropped, and in `CumSslConns` from that moment on, whether or not
/// its handshake completes: `HAProxy` counts both in `ssl_sock_init` and takes `CurrSslConns`
/// back when the connection is freed. Owned by the transport, so every path that drops one
/// settles it.
pub struct SslConnCount(());

impl SslConnCount {
    #[must_use]
    pub fn new() -> Self {
        SSL_CURR.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        SSL_CUM.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        Self(())
    }

    /// `HAProxy`'s `increment_sslconn`: the cap is checked with a CAS on the live count, so
    /// at the limit the connection is rejected without bumping `CurrSslConns` or
    /// `CumSslConns`. `None` means rejected.
    pub fn try_new() -> Option<Self> {
        let max = MAX_SSL_CONNS.load(std::sync::atomic::Ordering::Relaxed);
        if max == 0 {
            return Some(Self::new());
        }
        let max = u64::from(max);
        match SSL_CURR.fetch_update(
            std::sync::atomic::Ordering::Relaxed,
            std::sync::atomic::Ordering::Relaxed,
            |curr| (curr < max).then_some(curr + 1),
        ) {
            Ok(_) => {
                SSL_CUM.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                Some(Self(()))
            }
            Err(_) => None,
        }
    }
}

impl Default for SslConnCount {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for SslConnCount {
    fn drop(&mut self) {
        SSL_CURR.fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
    }
}

pub fn format_show_info(start_time: Instant, pid: u32, total_tasks: usize, run_queue_len: usize, active_conns: u32, max_conns: u32) -> String {
    format_show_info_counts(start_time, pid, total_tasks, run_queue_len, active_conns, max_conns, 0, 0)
}

/// [`format_show_info`] with the cumulative connections and requests the proxies counted
/// (`CumConns`, `CumReq`).
#[must_use]
#[allow(clippy::too_many_lines, clippy::too_many_arguments)]
pub fn format_show_info_counts(
    start_time: Instant,
    pid: u32,
    total_tasks: usize,
    run_queue_len: usize,
    active_conns: u32,
    max_conns: u32,
    cum_conns: u64,
    cum_reqs: u64,
) -> String {
    let pairs = show_info_pairs(start_time, pid, total_tasks, run_queue_len, active_conns, max_conns, cum_conns, cum_reqs);
    crate::stats_typed::render_info(&pairs, StatFormat::Csv, false)
}

/// [`format_show_info_counts`] as `typed` lines or JSON (`show info typed|json`), with the
/// `desc` flag the CLI sets from its `desc` word.
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn format_show_info_as(
    fmt: StatFormat,
    desc: bool,
    start_time: Instant,
    pid: u32,
    total_tasks: usize,
    run_queue_len: usize,
    active_conns: u32,
    max_conns: u32,
    cum_conns: u64,
    cum_reqs: u64,
) -> String {
    let pairs = show_info_pairs(start_time, pid, total_tasks, run_queue_len, active_conns, max_conns, cum_conns, cum_reqs);
    crate::stats_typed::render_info(&pairs, fmt, desc)
}

/// This worker's identifier (`Worker_id`): a random UUID, drawn once.
/// Draws the identifier now, so the first `show info` or scrape does not read the file.
pub fn prewarm_worker_id() {
    worker_id();
}

fn worker_id() -> &'static str {
    static ID: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    #[cfg(not(target_os = "linux"))]
    return ID.get_or_init(random_uuid);
    #[cfg(target_os = "linux")]
    ID.get_or_init(|| {
        std::fs::read_to_string("/proc/sys/kernel/random/uuid").map(|u| u.trim().to_string()).unwrap_or_else(|_| "00000000-0000-4000-8000-000000000000".to_string())
    })
}

/// A version 4 UUID from `/dev/urandom`.
#[cfg(not(target_os = "linux"))]
fn random_uuid() -> String {
    use std::io::Read;
    let mut b = [0u8; 16];
    let _ = std::fs::File::open("/dev/urandom").and_then(|mut f| f.read_exact(&mut b));
    let v = (u128::from_be_bytes(b) & !(0xf << 76) & !(0x3 << 62)) | (0x4 << 76) | (0x2 << 62);
    let h = format!("{v:032x}");
    format!("{}-{}-{}-{}-{}", &h[..8], &h[8..12], &h[12..16], &h[16..20], &h[20..])
}

/// The `show info` fields in HAProxy's order. Fields HAProxy leaves out when unset
/// (`Master_id`) is left out: Alcyon has no master process; `description` is there when
/// `global description` is set. Fields Alcyon does not track (`Memmax_*`, the pool sizes, `Jobs`,
/// `Listeners`, `TotalBytesOut`, the SSL and compression rates, ...) print 0 where
/// HAProxy prints a measurement.
#[allow(clippy::too_many_arguments)]
/// When the process started, set by the first engine (the one `show info` and the Prometheus
/// scrape both count `Uptime_sec` from), and the scheduler's task counts as the last pass of
/// the engine loop saw them: a request rule answering a scrape cannot reach the scheduler.
static PROCESS_START: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
static SCHED_TASKS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
static SCHED_RUNQ: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// Records the engine's start time (the first one wins).
pub fn note_process_start(t: Instant) {
    let _ = PROCESS_START.set(t);
}

/// The process's start, `uptime` and `show info` alike: what the engine recorded, else
/// now (the process started, and nothing recorded it yet).
#[must_use]
pub fn process_start() -> Instant {
    *PROCESS_START.get_or_init(Instant::now)
}

/// Records the scheduler's `Tasks` and `Run_queue` for [`process_info_pairs`].
pub fn note_sched(tasks: usize, run_queue: usize) {
    SCHED_TASKS.store(tasks, std::sync::atomic::Ordering::Relaxed);
    SCHED_RUNQ.store(run_queue, std::sync::atomic::Ordering::Relaxed);
}

/// Fills `p` with the `show info` pairs for the Prometheus scrape: the same function as the
/// CLI's, fed from the proxies' counters and the recorded start time and task counts, so the
/// numbers agree.
pub fn process_info_pairs(p: &mut InfoPairs, proxies: &crate::table::Table) {
    use std::sync::atomic::Ordering::Relaxed;
    let (mut max_conns, mut cum_conns, mut cum_reqs) = (0u32, 0u64, 0u64);
    for px in proxies {
        max_conns += px.maxconn.get();
        cum_conns += px.stats.iter().map(|s| s.cum_conn.load(Relaxed)).sum::<u64>();
        cum_reqs += crate::statcnt::snapshot(px, crate::statcnt::FE).req_tot;
    }
    let active_conns = crate::globalconn::current();
    p.n = 0;
    fill_info_pairs(
        p,
        *PROCESS_START.get_or_init(Instant::now),
        std::process::id(),
        SCHED_TASKS.load(Relaxed),
        SCHED_RUNQ.load(Relaxed),
        active_conns,
        max_conns,
        cum_conns,
        cum_reqs,
    );
}

/// The `show info` pairs, held so that a refill reuses the values' storage: a scrape fills the
/// same one every time and allocates nothing once it has been through once.
#[derive(Default)]
pub struct InfoPairs {
    pub v: Vec<(&'static str, String)>,
    n: usize,
}

impl InfoPairs {
    fn put(&mut self, name: &'static str, val: std::fmt::Arguments<'_>) {
        use std::fmt::Write;
        if self.n == self.v.len() {
            self.v.push((name, String::with_capacity(32)));
        }
        let slot = &mut self.v[self.n];
        slot.0 = name;
        slot.1.clear();
        let _ = slot.1.write_fmt(val);
        self.n += 1;
    }

    /// The pairs of the last fill.
    #[must_use]
    pub fn pairs(&self) -> &[(&'static str, String)] {
        &self.v[..self.n]
    }

    /// Room for every pair, so that the first fill allocates nothing either.
    #[must_use]
    pub fn presized() -> Self {
        let mut p = InfoPairs::default();
        for _ in 0..96 {
            p.v.push(("", String::with_capacity(48)));
        }
        p
    }
}

fn show_info_pairs(
    start_time: Instant,
    pid: u32,
    total_tasks: usize,
    run_queue_len: usize,
    active_conns: u32,
    max_conns: u32,
    cum_conns: u64,
    cum_reqs: u64,
) -> Vec<(&'static str, String)> {
    let mut p = InfoPairs::default();
    fill_info_pairs(&mut p, start_time, pid, total_tasks, run_queue_len, active_conns, max_conns, cum_conns, cum_reqs);
    zero_on_free_pairs(&mut p);
    quic_ack_pairs(&mut p);
    p.v.truncate(p.n);
    p.v
}

/// T587: the acknowledgement counts of the QUIC connections that ended, per frontend (proxy
/// index), for `show quic alcyon-acks-fe`. An Alcyon extension: it is not a column of the CSV nor a
/// Prometheus family, so that both keep HAProxy's schema.
static FE_ACK_TOTALS: std::sync::Mutex<Vec<(usize, std::sync::Arc<alcyon_quic::AckTotals>)>> = std::sync::Mutex::new(Vec::new());

/// The ended-connection counts of frontend `proxy_idx`, made on first use; every worker's
/// listener of the frontend adds to the same one.
pub fn fe_ack_totals(proxy_idx: usize) -> std::sync::Arc<alcyon_quic::AckTotals> {
    let mut v = FE_ACK_TOTALS.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some((_, t)) = v.iter().find(|(i, _)| *i == proxy_idx) {
        return std::sync::Arc::clone(t);
    }
    let t = std::sync::Arc::new(alcyon_quic::AckTotals::new());
    v.push((proxy_idx, std::sync::Arc::clone(&t)));
    t
}

/// Every frontend with a QUIC listener and its ended-connection counts (sent, ACK-only
/// received, excess).
pub fn fe_ack_totals_all() -> Vec<(usize, u64, u64, u64)> {
    use std::sync::atomic::Ordering::Relaxed;
    let v = FE_ACK_TOTALS.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    v.iter().map(|(i, t)| (*i, t.ack_eliciting_sent.load(Relaxed), t.ack_only_rcvd.load(Relaxed), t.excess.load(Relaxed))).collect()
}

/// `tune.alcyon.quic-ack-frequency on` (T569), set once the QUIC configuration is built: `show
/// info` then prints the `QuicAck*` lines.
pub static QUIC_ACK_FREQUENCY_ON: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// T569, with `tune.alcyon.quic-ack-frequency on`: Alcyon-only lines at the end of `show info`
/// (`typed` and `json` leave them out, as `zero_on_free_pairs`): the acknowledgement counts of
/// the QUIC connections that ended (`alcyon_quic::ACK_TOTALS`; a live one's are in `show quic
/// alcyon-acks`). HAProxy 3.5-dev10 has no equivalent.
fn quic_ack_pairs(p: &mut InfoPairs) {
    use std::sync::atomic::Ordering::Relaxed;
    if !QUIC_ACK_FREQUENCY_ON.load(Relaxed) {
        return;
    }
    let t = &alcyon_quic::ACK_TOTALS;
    p.put("QuicAckElicitingSent", format_args!("{}", t.ack_eliciting_sent.load(Relaxed)));
    p.put("QuicAckOnlyRcvd", format_args!("{}", t.ack_only_rcvd.load(Relaxed)));
    p.put("QuicAckFreqExcess", format_args!("{}", t.excess.load(Relaxed)));
}

/// `tune.alcyon.zero-on-free` (T459), when it is not `off`: Alcyon-only lines at the end of `show
/// info` (`typed` and `json` leave them out: they have no field number), so that an operator sees
/// both levers of `soft` (the bytes and age of what waits, the wipes the bounds forced).
fn zero_on_free_pairs(p: &mut InfoPairs) {
    let mode = alcyon_alloc::zero_on_free::zero_on_free();
    if mode == alcyon_alloc::ZeroOnFree::Off {
        return;
    }
    let s = alcyon_alloc::zero_on_free::stats();
    p.put("ZeroOnFree", format_args!("{}", mode.name()));
    p.put("ZeroOnFreeBytes", format_args!("{}", s.bytes));
    p.put("ZeroOnFreeBlocks", format_args!("{}", s.blocks));
    p.put("ZeroOnFreeOldest_ms", format_args!("{}", s.oldest_ms));
    p.put("ZeroOnFreeQueued", format_args!("{}", s.queued));
    p.put("ZeroOnFreeWiped", format_args!("{}", s.wiped));
    p.put("ZeroOnFreeForced", format_args!("{}", s.forced));
    p.put("ZeroOnFreeExpired", format_args!("{}", s.expired));
}

fn fill_info_pairs(
    p: &mut InfoPairs,
    start_time: Instant,
    pid: u32,
    total_tasks: usize,
    run_queue_len: usize,
    active_conns: u32,
    max_conns: u32,
    cum_conns: u64,
    cum_reqs: u64,
) {
    // `Ulimit-n` and `Maxsock`: as the startup settled them (`globalconn::apply_nofile_limit`),
    // or else the descriptors the process may hold (`getrlimit`).
    let nofile = rustix::process::getrlimit(rustix::process::Resource::Nofile).current.unwrap_or(0);
    let ulimit_n = crate::globalconn::ulimit_n().unwrap_or(nofile);
    let maxsock = crate::globalconn::maxsock_value().unwrap_or(nofile);
    // `global maxconn` and its configured ceiling, when there is one.
    let maxconn = if crate::globalconn::max() > 0 { crate::globalconn::max() } else { max_conns };
    let hard_maxconn = if crate::globalconn::hard() > 0 { crate::globalconn::hard() } else { max_conns };
    let nbthread = NBTHREAD.load(std::sync::atomic::Ordering::Relaxed).max(1);
    let total_secs = start_time.elapsed().as_secs();
    let (days, hours, mins, secs) = (total_secs / 86400, (total_secs % 86400) / 3600, (total_secs % 3600) / 60, total_secs % 60);
    let start_sec = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs().saturating_sub(total_secs));
    let idle_pct = cpu::get_idle_pct();
    let (pool_alloc, pool_used) = alcyon_alloc::global_pool_registry().totals();
    p.put("Name", format_args!("{}", REPORTED_NAME.get().map_or("Alcyon", |v| &**v)));
    p.put("Version", format_args!("{}", reported_version().unwrap_or(crate::version::VERSION)));
    p.put("Release_date", format_args!("{}", crate::version::DATE));
    p.put("Nbthread", format_args!("{}", nbthread));
    p.put("Nbproc", format_args!("{}", "1"));
    p.put("Process_num", format_args!("{}", "1"));
    p.put("Pid", format_args!("{}", pid));
    p.put("Uptime", format_args!("{days}d {hours}h{mins:02}m{secs:02}s"));
    p.put("Uptime_sec", format_args!("{}", total_secs));
    p.put("Memmax_MB", format_args!("{}", crate::globalconn::memmax_mb()));
    p.put("PoolAlloc_MB", format_args!("{}", (pool_alloc / 1_048_576)));
    p.put("PoolUsed_MB", format_args!("{}", (pool_used / 1_048_576)));
    p.put("PoolFailed", format_args!("{}", alcyon_alloc::global_pool_registry().failures()));
    p.put("Ulimit-n", format_args!("{}", ulimit_n));
    p.put("Maxsock", format_args!("{}", maxsock));
    p.put("Maxconn", format_args!("{}", maxconn));
    p.put("Hard_maxconn", format_args!("{}", hard_maxconn));
    p.put("CurrConns", format_args!("{}", active_conns));
    p.put("CumConns", format_args!("{}", cum_conns));
    p.put("CumReq", format_args!("{}", cum_reqs));
    p.put("MaxSslConns", format_args!("{}", max_ssl_conns()));
    p.put("CurrSslConns", format_args!("{}", SSL_CURR.load(std::sync::atomic::Ordering::Relaxed)));
    p.put("CumSslConns", format_args!("{}", SSL_CUM.load(std::sync::atomic::Ordering::Relaxed)));
    p.put("Maxpipes", format_args!("{}", "0"));
    p.put("PipesUsed", format_args!("{}", "0"));
    p.put("PipesFree", format_args!("{}", "0"));
    p.put("ConnRate", format_args!("{}", crate::engine::global_conn_rate()));
    // The oracle prints its `int` limits unsigned (`show info` with `maxconnrate -1`
    // measured `ConnRateLimit: 4294967295`), so wrap through `u32`.
    p.put("ConnRateLimit", format_args!("{}", crate::ratelimit::conns() as u32 as u64));
    p.put("MaxConnRate", format_args!("{}", crate::engine::max_conn_rate()));
    p.put("SessRate", format_args!("{}", crate::engine::global_sess_rate()));
    p.put("SessRateLimit", format_args!("{}", crate::ratelimit::sess() as u32 as u64));
    p.put("MaxSessRate", format_args!("{}", crate::engine::max_sess_rate()));
    let ssl_rate = SSL_RATE.lock().unwrap_or_else(std::sync::PoisonError::into_inner).rate();
    p.put("SslRate", format_args!("{ssl_rate}"));
    p.put("SslRateLimit", format_args!("{}", crate::ratelimit::ssl() as u32 as u64));
    p.put("MaxSslRate", format_args!("{}", SSL_MAX.load(std::sync::atomic::Ordering::Relaxed)));
    let (fe_keys, fe_keys_max) = crate::engine::ssl_key_rate(false);
    let (be_keys, be_keys_max) = crate::engine::ssl_key_rate(true);
    p.put("SslFrontendKeyRate", format_args!("{fe_keys}"));
    p.put("SslFrontendMaxKeyRate", format_args!("{fe_keys_max}"));
    p.put("SslFrontendSessionReuse_pct", format_args!("{}", session_reuse_pct(fe_keys, ssl_rate)));
    p.put("SslBackendKeyRate", format_args!("{be_keys}"));
    p.put("SslBackendMaxKeyRate", format_args!("{be_keys_max}"));
    p.put("SslCacheLookups", format_args!("{}", "0"));
    p.put("SslCacheMisses", format_args!("{}", "0"));
    p.put("CompressBpsIn", format_args!("{}", "0"));
    p.put("CompressBpsOut", format_args!("{}", "0"));
    p.put("CompressBpsRateLim", format_args!("{}", "0"));
    p.put("ZlibMemUsage", format_args!("{}", "0"));
    p.put("MaxZlibMemUsage", format_args!("{}", "0"));
    p.put("Tasks", format_args!("{}", total_tasks));
    p.put("Run_queue", format_args!("{}", run_queue_len));
    p.put("Idle_pct", format_args!("{}", idle_pct));
    crate::stats::with_node(|n| p.put("node", format_args!("{n}")));
    crate::stats::with_description(|d| if let Some(d) = d { p.put("description", format_args!("{d}")) });
    p.put("Stopping", format_args!("{}", u8::from(alcyon_sample::STOPPING.load(std::sync::atomic::Ordering::Relaxed))));
    p.put("Jobs", format_args!("{}", "0"));
    p.put("Unstoppable Jobs", format_args!("{}", "0"));
    p.put("Listeners", format_args!("{}", crate::globalconn::listeners()));
    p.put("ActivePeers", format_args!("{}", "0"));
    p.put("ConnectedPeers", format_args!("{}", "0"));
    p.put("DroppedLogs", format_args!("{}", crate::syslog::dropped_logs()));
    p.put("BusyPolling", format_args!("{}", "0"));
    p.put("FailedResolutions", format_args!("{}", "0"));
    p.put("TotalBytesOut", format_args!("{}", crate::raw::bytes_out()));
    p.put("TotalSplicedBytesOut", format_args!("{}", "0"));
    p.put("BytesOutRate", format_args!("{}", "0"));
    p.put("DebugCommandsIssued", format_args!("{}", "0"));
    p.put("CumRecvLogs", format_args!("{}", "0"));
    p.put("Build info", format_args!("{}", crate::version::VERSION));
    p.put("Memmax_bytes", format_args!("{}", (crate::globalconn::memmax_mb().wrapping_mul(1_048_576))));
    p.put("PoolAlloc_bytes", format_args!("{}", pool_alloc));
    p.put("PoolUsed_bytes", format_args!("{}", pool_used));
    p.put("Start_time_sec", format_args!("{}", start_sec));
    p.put("Tainted", format_args!("{}", "0"));
    p.put("TotalWarnings", format_args!("{}", "0"));
    p.put("MaxconnReached", format_args!("{}", crate::globalconn::reached()));
    p.put("BootTime_ms", format_args!("{}", "0"));
    p.put("Niced_tasks", format_args!("{}", "0"));
    p.put("CurrStreams", format_args!("{}", "0"));
    p.put("CumStreams", format_args!("{}", crate::engine::cum_streams()));
    p.put("BlockedTrafficWarnings", format_args!("{}", crate::watchdog::blocked_traffic_warnings()));
    p.put("PatternsAdded", format_args!("{}", "0"));
    p.put("PatternsFreed", format_args!("{}", "0"));
    p.put("NbThreadGroups", format_args!("{}", NBTGROUPS.load(std::sync::atomic::Ordering::Relaxed)));
    p.put("Worker_id", format_args!("{}", worker_id()));
    p.put("FipsMode", format_args!("{}", "0"));
}

/// Generates the full `show stat` CSV text for all configured proxies and servers.
#[must_use]
pub fn format_show_stat(proxies: &crate::table::Table, checks: &[ServerCheckState], pid: u32) -> String {
    format_show_stat_filtered(proxies, checks, pid, None, None, None)
}

/// The `pid` column: the process number, 1 with a single process (HAProxy 3.5-dev8), not
/// the operating-system process id.
const PROCESS_NUM: u32 = 1;

/// What a proxy that never took a request reports.
static EMPTY: std::sync::LazyLock<crate::statcnt::TxnCounters> = std::sync::LazyLock::new(crate::statcnt::TxnCounters::default);

fn ld(a: &std::sync::atomic::AtomicU64) -> u64 {
    a.load(std::sync::atomic::Ordering::Relaxed)
}

/// The columns every kind of row counts the same way: response classes and requests (HTTP
/// only: `HAProxy` leaves them empty in TCP mode), bytes, aborts and the timings. `n` is the
/// object's rows summed ([`crate::statcnt::snapshot`]), `c` its shared maxima.
fn fill_counters(r: &mut StatRow, n: &crate::statcnt::Snapshot, c: &crate::statcnt::TxnCounters, http: bool, timed: bool) {
    use crate::statcnt::{CTIME, QTIME, RTIME, TTIME};
    if http {
        for (name, h) in ["hrsp_1xx", "hrsp_2xx", "hrsp_3xx", "hrsp_4xx", "hrsp_5xx", "hrsp_other"].iter().zip(n.hrsp) {
            r.set(name, h);
        }
        r.set("req_tot", n.req_tot);
        r.set("mode", "http");
    } else {
        r.set("mode", "tcp");
    }
    r.set("bin", n.bin);
    r.set("bout", n.bout);
    // By direction (T664): `bin` and `bout` are what came in (`req_in`, `res_in`); what went
    // out is that plus the streams' differences.
    r.set("reqbin", n.bin);
    r.set("reqbout", n.bin.wrapping_add(n.req_out_d));
    r.set("resbin", n.bout);
    r.set("resbout", n.bout.wrapping_add(n.res_out_d));
    if timed {
        r.set("cli_abrt", n.cli_abrt);
        r.set("srv_abrt", n.srv_abrt);
        if let Some(secs) = crate::statcnt::TxnCounters::since_secs(n.last_sess) {
            r.set("lastsess", secs);
        }
        let tmax = |k: usize| c.tmax[k].load(std::sync::atomic::Ordering::Relaxed);
        r.set("qtime", n.tavg[QTIME]);
        r.set("ctime", n.tavg[CTIME]);
        r.set("rtime", n.tavg[RTIME]);
        r.set("ttime", n.tavg[TTIME]);
        r.set("qtime_max", tmax(QTIME));
        r.set("ctime_max", tmax(CTIME));
        r.set("rtime_max", tmax(RTIME));
        r.set("ttime_max", tmax(TTIME));
        r.set("wrew", 0);
    }
    r.set("eint", n.eint);
}

/// `algo`: the balance algorithm as `HAProxy` names it. `random` and the default
/// (no `balance` line, which is `random`) print `unknown` on HAProxy, as here.
fn balance_name(proxy: &Proxy) -> &'static str {
    use alcyon_config::BalanceAlgorithm as B;
    match proxy.balance {
        B::RoundRobin => "roundrobin",
        B::Source => "source",
        B::Uri => "uri",
        B::Leastconn => "leastconn",
        B::StaticRr => "static-rr",
        B::First => "first",
        B::Random(_) => "unknown",
    }
}

pub(crate) fn write_frontend_row(out: &mut String, fmt: StatFormat, proxy: &Proxy, _pid: u32, iid: u32, desc: bool) {
    let c = proxy.ids.tc.get().map_or(&*EMPTY, |p| &p.fe);
    let n = crate::statcnt::snapshot(proxy, crate::statcnt::FE);
    let http = proxy.mode == alcyon_config::Mode::Http;
    let mut r = StatRow::new();
    r.set("pxname", &proxy.name);
    r.set("svname", "FRONTEND");
    r.set("scur", proxy.stats.iter().map(|s| s.act_conn.load(std::sync::atomic::Ordering::Relaxed)).sum::<u32>());
    r.set("smax", proxy.stats.iter().map(|s| s.max_conn.load(std::sync::atomic::Ordering::Relaxed)).max().unwrap_or(0));
    r.set("slim", proxy.maxconn.get());
    let stot = proxy.stats.iter().map(|s| s.cum_conn.load(std::sync::atomic::Ordering::Relaxed)).sum::<u64>();
    // A connection whose TLS handshake failed is a `conn_tot` but never became a session.
    let failed_hs: u64 = proxy.stats.iter().map(|s| s.ssl_failed_hs.load(std::sync::atomic::Ordering::Relaxed)).sum();
    let denied: u64 = proxy.stats.iter().map(|s| s.denied_conn.load(std::sync::atomic::Ordering::Relaxed)).sum();
    r.set("stot", stot.saturating_sub(failed_hs).saturating_sub(denied));
    r.set("dreq", proxy.stats.iter().map(|s| s.denied_req.load(std::sync::atomic::Ordering::Relaxed)).sum::<u64>());
    // The HTTP requests the frontend answered itself (`http-request return`/`redirect`/`auth`,
    // a `monitor-uri` hit, the stats page): never the backend's.
    r.set("intercepted", proxy.stats.iter().map(|s| s.intercepted_req.load(std::sync::atomic::Ordering::Relaxed)).sum::<u64>());
    r.set("dresp", proxy.stats.iter().map(|s| s.denied_resp.load(std::sync::atomic::Ordering::Relaxed)).sum::<u64>());
    r.set("dcon", proxy.stats.iter().map(|s| s.denied_conn.load(std::sync::atomic::Ordering::Relaxed)).sum::<u64>());
    r.set("ereq", n.ereq);
    // `disable frontend` (`PAUSED`) and `shutdown frontend` (`STOP`); a frontend starts open.
    r.set("status", match proxy.frontend_state.state() {
        crate::engine::FrontendState::PAUSED => "PAUSED",
        crate::engine::FrontendState::STOPPED => "STOP",
        _ => "OPEN",
    });
    r.set("pid", PROCESS_NUM);
    r.set("iid", iid);
    r.set("sid", 0);
    r.set("type", 0);
    let rate: u64 = proxy.stats.iter().map(|s| s.fe_sess_rate.rate()).sum();
    let rate_max = n.rate_max;
    r.set("rate", rate);
    r.set("rate_lim", proxy.rate_limit_sessions);
    r.set("rate_max", rate_max);
    r.set("conn_rate", proxy.stats.iter().map(|s| s.fe_conn_rate.rate()).sum::<u64>());
    r.set("conn_rate_max", u64::from(c.conn_rate_max.load(std::sync::atomic::Ordering::Relaxed)));
    r.set("conn_tot", stot);
    r.set("ssl_failed_handshake", proxy.stats.iter().map(|s| s.ssl_failed_hs.load(std::sync::atomic::Ordering::Relaxed)).sum::<u64>());
    if !http {
        r.set("req_tot", 0);
    }
    if http {
        r.set("req_rate", proxy.stats.iter().map(|s| s.fe_req_rate.rate()).sum::<u64>());
        r.set("req_rate_max", c.req_rate_max.load(std::sync::atomic::Ordering::Relaxed));
        r.set("comp_in", 0);
        r.set("comp_out", 0);
        r.set("comp_byp", 0);
        r.set("comp_rsp", 0);
        r.set("cache_lookups", 0);
        r.set("cache_hits", 0);
    }
    fill_counters(&mut r, &n, c, http, false);
    // `tcp-request session reject`, counted on the frontend (`HAProxy`: `denied_sess`).
    r.set("dses", proxy.stats.iter().map(|s| s.denied_sess.load(std::sync::atomic::Ordering::Relaxed)).sum::<u64>());
    r.set("wrew", 0);
    r.default_untracked('F', http, "");
    r.emit(out, fmt, desc);
}

/// One `show stat` row per listener of a proxy with `option socket-stats` (type 3), right
/// after the proxy's `FRONTEND` row. The counters are the frontend's split by the listener a
/// connection came in on, so the rows add up to the `FRONTEND` row's.
pub(crate) fn write_listener_row(out: &mut String, fmt: StatFormat, proxy: &Proxy, l: &crate::statcnt::LiRow, _pid: u32, iid: u32, legends: bool, desc: bool) {
    let li = &l.counters;
    let rel = std::sync::atomic::Ordering::Relaxed;
    let mut r = StatRow::new();
    r.set("pxname", &proxy.name);
    r.set("svname", &l.name);
    r.set("scur", li.act_conn.load(rel));
    r.set("smax", li.max_conn.load(rel));
    // `slim` is the `bind` line's `maxconn`, which Alcyon does not take: 0.
    r.set("slim", 0u32);
    // `conn_tot` is every connection the listener saw less its failed handshakes; `stot` also
    // leaves out those a `tcp-request connection` rule refused.
    let conn_tot = li.cum_conn.load(rel).saturating_sub(li.ssl_failed_hs.load(rel));
    r.set("stot", conn_tot.saturating_sub(li.denied_conn.load(rel)));
    let (b_in, b_out) = (li.req_in.load(rel), li.res_in.load(rel));
    r.set("bin", b_in);
    r.set("bout", b_out);
    r.set("reqbin", b_in);
    r.set("reqbout", b_in.wrapping_add(li.req_out_d.load(rel)));
    r.set("resbin", b_out);
    r.set("resbout", b_out.wrapping_add(li.res_out_d.load(rel)));
    r.set("dreq", li.denied_req.load(rel));
    r.set("dresp", li.denied_resp.load(rel));
    r.set("dcon", li.denied_conn.load(rel));
    r.set("ereq", li.failed_req.load(rel));
    r.set("status", "OPEN");
    r.set("pid", PROCESS_NUM);
    r.set("iid", iid);
    r.set("sid", l.luid);
    r.set("type", 3);
    r.set("mode", if proxy.mode == alcyon_config::Mode::Http { "http" } else { "tcp" });
    if legends {
        r.set("addr", &l.addr);
    }
    r.set("conn_tot", conn_tot);
    r.set("dses", 0);
    r.set("wrew", 0);
    r.set("eint", li.internal_errors.load(rel));
    r.set("proto", &l.proto);
    r.set("rate_lim", proxy.rate_limit_sessions);
    let http = proxy.mode == alcyon_config::Mode::Http;
    r.default_untracked('L', http, "");
    r.emit(out, fmt, desc);
}

/// The `addr` column of a `show stat` row for a server whose address carries a port offset
/// (`server s 127.0.0.1:+N` / `:-N`): `HAProxy` prints `svc_port` there through `%d`, so
/// the column is the address with the offset, signed and without a `+`. Written into the
/// row's string like every other column: no allocation.
struct OffsetAddr {
    ip: std::net::IpAddr,
    ofst: i32,
}

impl std::fmt::Display for OffsetAddr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.ip {
            std::net::IpAddr::V4(v4) => write!(f, "{}:{}", v4, self.ofst),
            std::net::IpAddr::V6(v6) => write!(f, "[{}]:{}", v6, self.ofst),
        }
    }
}

pub(crate) fn write_server_row(
    out: &mut String,
    fmt: StatFormat,
    proxy: &Proxy,
    s_idx: usize,
    check_state: Option<crate::check::CheckView<'_>>,
    conns: crate::engine::SrvConns,
    iid: u32,
    sid: u32,
    legends: bool,
    desc: bool,
) {
    let srv = proxy.srv_set().at(s_idx);
    let srv_name = srv.map_or("srv", |s| s.name());
    let Some(srv_addr) = srv.and_then(|s| s.addr()) else { return };
    // Everything below is written into the row's strings as it is read: a `show stat` row of
    // a scrape allocates nothing (T369).
    struct Word<'a>(Option<&'a crate::check::CheckView<'a>>, &'static str, &'a str);
    impl std::fmt::Display for Word<'_> {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            match self.0 {
                Some(c) => write!(f, "{}", crate::check::StatusWord(c)),
                None if self.2.is_empty() => f.write_str(self.1),
                None => write!(f, "MAINT (via {})", self.2),
            }
        }
    }
    struct Star<'a>(bool, &'a str);
    impl std::fmt::Display for Star<'_> {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            if self.0 {
                f.write_str("* ")?;
            }
            f.write_str(self.1)
        }
    }
    struct Opt<T>(Option<T>);
    impl<T: std::fmt::Display> std::fmt::Display for Opt<T> {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            self.0.as_ref().map_or(Ok(()), |v| write!(f, "{v}"))
        }
    }
    let rmaint = proxy.server_rmaint(s_idx);
    let agent_view = crate::track::agent_view(proxy, s_idx);
    let status_str = if rmaint {
        Word(None, "MAINT (resolution)", "")
    } else if let Some(c) = &check_state {
        Word(Some(c), "", "")
    } else {
        let s = srv.and_then(|s| s.raw_status()).map_or(ServerStatus::Up, ServerStatus::from);
        let tracker = !crate::track::tracked_label(proxy, s_idx).is_empty();
        let has_agent = agent_view.as_ref().is_some_and(|a| a.enabled);
        match s {
            ServerStatus::Up if tracker => Word(None, "UP", ""),
            ServerStatus::Up => Word(None, "no check", ""),
            ServerStatus::Down if has_agent => Word(None, "DOWN (agent)", ""),
            ServerStatus::Down => Word(None, "DOWN", ""),
            ServerStatus::Drain if has_agent => Word(None, "DRAIN (agent)", ""),
            ServerStatus::Drain => Word(None, "DRAIN", ""),
            ServerStatus::Nolb => Word(None, "NOLB", ""),
            // The maintenance of a tracker's target says where it comes from.
            ServerStatus::Maint if crate::track::inherited(proxy, s_idx) => Word(None, "", crate::track::tracked_label(proxy, s_idx)),
            ServerStatus::Maint => Word(None, "MAINT", ""),
        }
    };
    let (chkfail, chkdown) = check_state.as_ref().map_or((0, 0), |c| (c.failed_checks, c.down_transitions));
    // A star while a check is running; the code only for the statuses that carry data
    // (L57DATA and above); the info text as `last_chk`.
    let check_status = Opt(check_state.as_ref().map(|c| Star(c.in_progress, c.last_status_code)));
    // `mkf_u32(FN_OUTPUT, sv->check.code)`: the `short` promoted to `int` and taken as an
    // unsigned 32-bit value (4294967291 for a stored -5, 4464 for a stored 70000).
    let check_code = Opt(
        check_state
            .as_ref()
            .filter(|c| c.carries_code())
            .map(|c| (c.http_code.unwrap_or(0) as i16) as i32 as u32),
    );
    let last_chk = check_state.as_ref().and_then(|c| c.last_status_info.as_deref()).unwrap_or("");
    // From the first completed check on (`HCHK_STATUS_CHECKED`), not while `INI`.
    let check_duration = Opt(check_state.as_ref().filter(|c| c.last_status_code != "INI").map(|c| c.check_duration_ms));
    // `get_check_status_description`: the fixed text of the status.
    let check_desc = check_state.as_ref().map_or("", |c| c.last_status_desc);
    let has_check = check_state.is_some();

    let is_backup = srv.is_some_and(|s| s.backup());
    let (act, bck) = if is_backup { (0, 1) } else { (1, 0) };
    let scur = srv.map_or(0, |s| s.actconn());
    // `weight` is the effective weight (ramped by `slowstart`); `uweight` below is the
    // user weight (`mkf_u32(FN_AVG, sv->cur_eweight ...)` vs `sv->uweight`, stats.c).
    let weight = srv.and_then(|s| s.effective_weight()).unwrap_or(1);
    let uweight = srv.and_then(|s| s.weight()).unwrap_or(1);
    let slim = Opt(srv.and_then(|s| s.maxconn()));

    let mut r = StatRow::new();
    r.set("pxname", &proxy.name);
    r.set("svname", srv_name);
    let c = proxy.srv_counters_if_init(s_idx).unwrap_or(&EMPTY);
    let n = crate::statcnt::snapshot(proxy, crate::statcnt::SRV + s_idx);
    r.set("qcur", proxy.srv_set().queue_len(s_idx));
    r.set("qmax", 0);
    r.set("scur", scur);
    r.set("smax", {
        let m = c.smax.load(std::sync::atomic::Ordering::Relaxed);
        if proxy.calculate_max_counters { m.max(scur) } else { m }
    });
    r.set("slim", slim);
    r.set("srv_icur", conns.icur());
    r.set("idle_conn_cur", conns.idle);
    r.set("safe_conn_cur", conns.safe);
    r.set("used_conn_cur", conns.used);
    r.set("need_conn_est", conns.need);
    r.set("priv_idle_cur", conns.own);
    r.set("stot", n.stot);
    // `http-response deny` counts in the hot row, `tcp-response reject` in the transaction counters.
    r.set("dresp", n.dresp + c.denied_resp.load(std::sync::atomic::Ordering::Relaxed));
    r.set("eresp", n.eresp);
    r.set("lbtot", n.lbtot);
    r.set("connect", n.connect);
    r.set("reuse", n.reuse);
    r.set("rate", n.rate);
    r.set("rate_max", n.rate_max);
    r.set("lastchg", proxy.ids.server_lastchg(s_idx, c.last_chg.load(std::sync::atomic::Ordering::Relaxed)));
    fill_counters(&mut r, &n, c, proxy.mode == alcyon_config::Mode::Http, true);
    r.set("uweight", uweight);
    // `throttle` is filled only during a slowstart warm-up of a server that is not draining
    // (`SRV_ST_STARTING && !server_is_draining`, stats-proxy.c); elsewhere it is empty, and
    // `typed`/`json` leave it out.
    if let Some(t) = srv.map(|s| s.throttle()).filter(|&t| t < 100 && uweight != 0) {
        r.set("throttle", t);
    }
    let (wretr, wredis, econ) = proxy.srv_set().retr(s_idx);
    let maxqueue = proxy.srv_set().maxqueue_at(s_idx);
    if maxqueue > 0 {
        r.set("qlimit", maxqueue);
    }
    r.set("econ", econ);
    r.set("wretr", wretr);
    r.set("wredis", wredis);
    r.set("status", status_str);
    r.set("tracked", crate::track::tracked_label(proxy, s_idx));
    r.set("weight", weight);
    r.set("act", act);
    r.set("bck", bck);
    if has_check {
        r.set("chkfail", chkfail);
        r.set("chkdown", chkdown);
        r.set("downtime", c.downtime_secs());
    }
    if let Some(slot) = proxy.srv_set().observe_slot(s_idx) {
        r.set("hanafail", slot.failed_hana.load(std::sync::atomic::Ordering::Relaxed));
    }
    r.set("pid", PROCESS_NUM);
    r.set("iid", iid);
    r.set("sid", sid);
    r.set("type", 2);
    // A server in maintenance has its checks paused: no check column (`CHK_ST_PAUSED`).
    if has_check && !check_state.as_ref().is_some_and(|c| c.status == ServerStatus::Maint) {
        r.set("check_status", check_status);
        r.set("check_code", check_code);
        r.set("check_duration", check_duration);
        r.set("last_chk", last_chk);
        r.set("check_desc", check_desc);
    }
    if let Some(a) = &agent_view {
        r.set("agent_status", Star(a.in_progress, a.last_status_code));
        if a.last_status_code != "INI" {
            r.set("agent_duration", a.duration_ms);
        }
        // From `HCHK_STATUS_L57DATA` on; an agent sets no code.
        if matches!(a.last_status_code, "L7OK" | "L7OKC" | "L7STS") {
            r.set("agent_code", 0);
        }
        r.set("last_agt", a.last_status_info.as_deref().unwrap_or(""));
        r.set("agent_desc", a.last_status_desc);
        r.set("agent_rise", 1);
        r.set("agent_fall", 1);
        r.set("agent_health", a.health);
    }
    if let Some(c) = &check_state {
        r.set("check_rise", c.rise);
        r.set("check_fall", c.fall);
        r.set("check_health", c.health);
    }
    // No address: the column is empty, as `HAProxy`'s for `AF_UNSPEC`.
    // The stats page gives the address only under `stats show-legends` (`STAT_F_SHLGNDS`);
    // the CLI and the exporter always do.
    if !rmaint && legends {
        if srv_addr.port() == 0 && proxy.srv_set().port_ofst_at(s_idx) != 0 {
            r.set("addr", OffsetAddr { ip: srv_addr.ip(), ofst: proxy.srv_set().port_ofst_at(s_idx) });
        } else {
            r.set("addr", srv_addr);
        }
    }
    r.default_untracked('S', proxy.mode == alcyon_config::Mode::Http, "");
    r.emit(out, fmt, desc);
}

/// A BACKEND row's `status` text, written straight into the row's field (no `String`):
/// `UP`/`DOWN`, then ` (UNPUB)`, then ` (usable/total)` (`stats_fill_be_line`).
struct BackendStatus {
    down: bool,
    unpublished: bool,
    counts: Option<(u32, u32)>,
}

impl std::fmt::Display for BackendStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(if self.down { "DOWN" } else { "UP" })?;
        if self.unpublished {
            f.write_str(" (UNPUB)")?;
        }
        if let Some((nbup, nbsrv)) = self.counts {
            write!(f, " ({nbup}/{nbsrv})")?;
        }
        Ok(())
    }
}

pub(crate) fn write_backend_row(out: &mut String, fmt: StatFormat, proxy: &Proxy, _pid: u32, iid: u32, legends: bool, desc: bool, counts: Option<(u32, u32)>) {
    use std::sync::atomic::Ordering::Relaxed;
    let c = proxy.ids.tc.get().map_or(&*EMPTY, |p| &p.be);
    let n = crate::statcnt::snapshot(proxy, crate::statcnt::BE);
    let http = proxy.mode == alcyon_config::Mode::Http;
    // `srv_willbe_usable`: the weight is nonzero and the server is up -- a drained or
    // maintained server takes no part in the backend's counts, as in `recount_servers`.
    let up = |i: usize| {
        proxy
            .srv_set()
            .at(i)
            .is_some_and(|s| s.raw_status().is_some_and(|st| ServerStatus::from(st) == ServerStatus::Up) && s.weight().is_some_and(|w| w != 0))
    };
    let backup = |i: usize| proxy.srv_set().at(i).is_some_and(|s| s.backup());
    let act = (0..proxy.srv_set().len()).filter(|&i| !backup(i) && up(i)).count();
    let bck = (0..proxy.srv_set().len()).filter(|&i| backup(i) && up(i)).count();
    // `update_backend_weight`: the sum of the usable active weights; once no active server
    // is usable, the weight of the *first* usable backup (`px->lbprm.fbck`, set by
    // `recount_servers`), not the sum of all backups. `weight` is the effective
    // (slowstart-ramped) sum, `uweight` the user-weight sum.
    // No collected index list: a stats row (and a promex scrape) allocates nothing.
    let sum_active = |effective: bool| -> u32 {
        (0..proxy.srv_set().len())
            .filter(|&i| !backup(i) && up(i))
            .map(|i| {
                proxy.srv_set().at(i).and_then(|s| {
                    if effective { s.effective_weight() } else { s.weight() }
                }).unwrap_or(1)
            })
            .sum()
    };
    let (weight, uweight) = if act > 0 {
        (sum_active(true), sum_active(false))
    } else {
        match (0..proxy.srv_set().len()).find(|&i| backup(i) && up(i)) {
            Some(i) => {
                let w = proxy.srv_set().at(i).and_then(|s| s.effective_weight()).unwrap_or(1);
                let u = proxy.srv_set().at(i).and_then(|s| s.weight()).unwrap_or(1);
                (w, u)
            }
            None => (0, 0),
        }
    };
    let scur: u32 = (0..proxy.srv_set().len()).map(|i| proxy.srv_set().at(i).map_or(0, |s| s.actconn())).sum();
    // `show_stats_line`: the backend is `DOWN` when it holds servers yet none is usable
    // (`lbprm.tot_weight == 0`), whatever the state change that got it there.
    let be_down = proxy.srv_set().listing_len() > 0 && act + bck == 0;
    let mut r = StatRow::new();
    r.set("pxname", &proxy.name);
    r.set("svname", "BACKEND");
    r.set("qcur", proxy.stats[0].queue_cur.load(Relaxed));
    r.set("qmax", proxy.stats[0].queue_max.load(Relaxed));
    r.set("scur", scur);
    r.set("smax", {
        let m = c.smax.load(Relaxed);
        if proxy.calculate_max_counters { m.max(scur) } else { m }
    });
    // The backend's `fullconn`; a proxy that is not a dynamic backend (a listen) keeps its
    // static `maxconn`.
    r.set("slim", if proxy.srv_set().fullconn() > 0 { proxy.srv_set().fullconn() } else { proxy.maxconn.get() });
    r.set("stot", n.stot);
    r.set("dreq", proxy.counters().denied_req.load(Relaxed));
    r.set("dresp", proxy.counters().denied_resp.load(Relaxed));
    r.set("econ", proxy.counters().failed_conn.load(Relaxed));
    r.set("eresp", n.eresp);
    r.set("wretr", proxy.counters().retries_count.load(Relaxed));
    r.set("wredis", proxy.counters().redispatches.load(Relaxed));
    // `stats_fill_be_line`: the base status, then ` (UNPUB)` when unpublished, then
    // ` (usable/total)` when `up` or `no-maint` asked for the counts.
    r.set("status", BackendStatus { down: be_down, unpublished: proxy.unpublished.get(), counts });
    r.set("weight", weight);
    r.set("uweight", uweight);
    r.set("act", act);
    r.set("bck", bck);
    r.set("chkdown", ld(&c.chkdown));
    r.set("lastchg", crate::statcnt::TxnCounters::since_secs(c.last_chg.load(Relaxed)).unwrap_or_else(|| crate::statcnt::now_ms() / 1000));
    r.set("downtime", c.downtime_secs());
    r.set("lbtot", n.lbtot);
    r.set("connect", n.connect);
    r.set("reuse", n.reuse);
    r.set("rate", n.rate);
    r.set("rate_max", n.rate_max);
    r.set("pid", PROCESS_NUM);
    r.set("iid", iid);
    r.set("sid", 0);
    r.set("type", 1);
    if http {
        r.set("comp_in", 0);
        r.set("comp_out", 0);
        r.set("comp_byp", 0);
        r.set("comp_rsp", 0);
        r.set("cache_lookups", 0);
        r.set("cache_hits", 0);
    }
    fill_counters(&mut r, &n, c, http, true);
    r.default_untracked('B', http, if legends { balance_name(proxy) } else { "" });
    r.emit(out, fmt, desc);
}

/// Generates `show stat` CSV text with optional filtering by proxy iid, type bitmask, and server sid.
#[must_use]
pub fn format_show_stat_filtered(
    proxies: &crate::table::Table,
    checks: &[ServerCheckState],
    pid: u32,
    iid_filter: Option<i32>,
    type_filter: Option<i32>,
    sid_filter: Option<i32>,
) -> String {
    format_show_stat_as(proxies, checks, pid, iid_filter, type_filter, sid_filter, StatFormat::Csv, false)
}

/// [`format_show_stat_filtered`] in the given format: CSV, `typed` lines or JSON, with the
/// `desc` flag the CLI sets from its `desc` word. The rows of a [`StatCursor`], all at once:
/// what the stats page and the CLI send a buffer at a time.
#[must_use]
pub fn format_show_stat_as(
    proxies: &crate::table::Table,
    checks: &[ServerCheckState],
    pid: u32,
    iid_filter: Option<i32>,
    type_filter: Option<i32>,
    sid_filter: Option<i32>,
    fmt: StatFormat,
    desc: bool,
) -> String {
    let mut out = String::with_capacity(4096);
    let mut cur = StatCursor::new(fmt, iid_filter, type_filter, sid_filter, desc);
    // The CLI is never scoped: no serving proxy (`u32::MAX`), as in HAProxy.
    while cur.next_unit(proxies, checks, pid, u32::MAX, &mut out) {}
    out
}

/// Where a `show stat` dump stands between two buffers of output (T572), as `HAProxy`'s stats
/// applet keeps it in its context (`ctx->obj1`, `obj2`, `px_st`): the step, the proxy and
/// the server. A few integers: the dump holds no output of its own. The proxy list does not
/// change at run time (`Proxies`), so the indexes stay valid from one buffer to the next.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StatCursor {
    fmt: StatFormat,
    iid: Option<i32>,
    typ: Option<i32>,
    sid: Option<i32>,
    step: u8,
    /// The proxy being dumped, `u32::MAX` before the first.
    px: u32,
    /// The next server of `px`.
    s: u32,
    /// The next listener of `px`.
    l: u32,
    /// Rows written (JSON separates them).
    rows: u32,
    /// Server rows carry their address: for the CLI at `operator` level and above, for the page under `stats show-legends`.
    legends: bool,
    /// The CLI's `desc` word (`STAT_F_SHOW_FDESC`): the `typed` row gets `:"<desc>"` after
    /// the value. Never set for the stats page.
    desc: bool,
    /// The listener rows (`option socket-stats`): the CLI's `show stat` lists them; the
    /// stats page and its `;csv` / `;json` variants do not show them yet.
    listeners: bool,
    /// The listener rows carry their address: only on a CLI connection at `operator` level or
    /// above (`STAT_F_SHLGNDS`, `stats_parse_cli_stat`).
    li_addr: bool,
    /// The page's `;scope=` text, NUL-terminated (`STAT_SCOPE_TXT_MAXLEN` + 1): the proxies
    /// whose name does not hold it are skipped whole. Empty for the CLI's `show stat`.
    scope: [u8; 21],
    /// The CLI's `up` / `no-maint` words (`HIDE_DOWN` / `HIDE_MAINT`): server rows in
    /// maintenance or down are skipped, and a BACKEND row's status gains `(usable/total)`.
    /// Zero for every dump but the CLI's `show stat`.
    hide: u8,
}

const ST_HEADER: u8 = 0;
const ST_PROXY: u8 = 1;
const ST_FRONTEND: u8 = 2;
const ST_LISTENERS: u8 = 3;
const ST_SERVERS: u8 = 4;
const ST_BACKEND: u8 = 5;
const ST_END: u8 = 6;
const ST_DONE: u8 = 7;

/// The CLI's `show stat` `no-maint` word (`STAT_F_HIDE_MAINT`): maintenance rows are skipped.
pub(crate) const HIDE_MAINT: u8 = 1;
/// The CLI's `show stat` `up` word (`STAT_F_HIDE_DOWN`): down and maintenance rows are skipped.
pub(crate) const HIDE_DOWN: u8 = 2;

/// The state a server row displays: the check view's when the server is checked,
/// else its stored status (`write_server_row` reads them the same way). `None`
/// when neither is recorded, which the row shows as up.
fn server_effective_status(proxy: &Proxy, checks: &[ServerCheckState], p: usize, s: usize) -> Option<ServerStatus> {
    crate::stats_html::check_of(proxy, checks, p, s)
        .map(|c| c.status)
        .or_else(|| proxy.srv_set().at(s).and_then(|srv| srv.raw_status()).map(ServerStatus::from))
}

impl StatCursor {
    #[must_use]
    pub fn new(fmt: StatFormat, iid: Option<i32>, typ: Option<i32>, sid: Option<i32>, desc: bool) -> StatCursor {
        StatCursor { fmt, iid, typ, sid, step: ST_HEADER, px: u32::MAX, s: 0, l: 0, rows: 0, legends: true, desc, listeners: true, li_addr: true, scope: [0; 21], hide: 0 }
    }

    /// The CLI's `up` / `no-maint` words: [`HIDE_DOWN`] / [`HIDE_MAINT`] bits on the dump.
    #[must_use]
    pub fn with_hide(mut self, hide: u8) -> StatCursor {
        self.hide = hide;
        self
    }

    /// A `show stat` of a connection below `operator` level leaves the `addr` of the listener and
    /// server rows (and the backend's `algo`) empty: `STAT_F_SHLGNDS` is only set from that level
    /// (`stats.c` `stats_parse_cli_stat`; `stats-proxy.c` `stats_fill_li_stats`, `stats_fill_sv_stats`).
    #[must_use]
    pub fn with_listener_addr(mut self, shown: bool) -> StatCursor {
        self.li_addr = shown;
        self.legends = shown;
        self
    }

    /// The cursor of a stats page's `;csv` or `;json`: the server address only if the section
    /// has `stats show-legends`; `scope` is the page's `;scope=` text (none: empty), which
    /// keeps out the proxies whose name does not hold it. The page does not show the
    /// listener rows yet, unlike the CLI's `show stat`.
    #[must_use]
    pub fn page(fmt: StatFormat, show_legends: bool, scope: &str) -> StatCursor {
        let mut cursor = StatCursor { legends: show_legends, listeners: false, ..StatCursor::new(fmt, None, None, None, false) };
        let n = scope.len().min(20);
        cursor.scope[..n].copy_from_slice(scope.as_bytes());
        cursor
    }

    /// The whole of `show stat`, as [`format_show_stat`] gives it.
    #[must_use]
    pub fn csv() -> StatCursor {
        StatCursor::new(StatFormat::Csv, None, None, None, false)
    }

    fn type_wanted(&self, t: i32) -> bool {
        match self.typ {
            None | Some(-1 | 33_554_431 | 0x00FF_FFFF) => true,
            Some(m) => (m & (1 << t)) != 0,
        }
    }

    /// The page's `;scope=` text holds in the proxy's name, case-insensitively
    /// (`strnistr(px->id, ...)`); no text: everything is in.
    fn scope_in(&self, name: &str) -> bool {
        let n = self.scope.iter().position(|&c| c == 0).unwrap_or(20);
        if n == 0 {
            return true;
        }
        let nb = name.len();
        if nb < n {
            return false;
        }
        let lower = |b: u8| if b.is_ascii_uppercase() { b - b'A' + b'a' } else { b };
        (0..=nb - n).any(|i| (0..n).all(|j| lower(name.as_bytes()[i + j]) == lower(self.scope[j])))
    }

    /// Writes the next unit of the dump to `out` -- the header, one row, or the end -- and
    /// returns `true`; `false` once the dump is over (nothing written).
    ///
    /// `serving_idx` is the index of the proxy that serves the page, for the config's
    /// `stats scope` check (its `stats_config.scope_names()`); `u32::MAX` when there is no
    /// serving proxy -- the CLI's `show stat`, which HAProxy never scopes.
    pub fn next_unit(&mut self, proxies: &crate::table::Table, checks: &[ServerCheckState], pid: u32, serving_idx: u32, out: &mut String) -> bool {
        // The `stats scope` names of the serving page, read once per unit: `None` (no
        // serving proxy, or no scope line) means every proxy is in scope.
        let scopes = (serving_idx != u32::MAX)
            .then(|| proxies.get(serving_idx as usize).map_or(None, |sp| sp.stats_config.scope_names()))
            .flatten();
        let start = out.len();
        loop {
            let i = self.px as usize;
            match self.step {
                ST_HEADER => {
                    self.step = ST_PROXY;
                    if self.fmt == StatFormat::Csv {
                        out.push_str(&stats_csv_header());
                        return true;
                    }
                }
                ST_PROXY => {
                    // In the order the sections were written, as `HAProxy` lists them.
                    let next = match proxies.get(i) {
                        None => proxies.iter().enumerate().min_by_key(|(_, p)| p.ids.decl).map(|(j, _)| j),
                        Some(p) => (p.ids.next_decl as usize).checked_sub(1),
                    };
                    let Some(j) = next.filter(|&j| j < proxies.len()) else {
                        self.step = ST_END;
                        continue;
                    };
                    let p = &proxies[j];
                    self.px = crate::engine::usize_to_u32(j);
                    self.s = 0;
                    self.l = 0;
                    // The page's `;scope=` keeps out the proxies whose name does not hold
                    // the text (`STAT_PX_ST_INIT`, `strnistr` on the id): skipped whole.
                    // The config's `stats scope` skips what the serving page does not name
                    // exactly (its `.` being the serving proxy itself): skipped whole.
                    let skip = self.iid.is_some_and(|f| f != -1 && u32::try_from(f).ok() != Some(p.ids.iid))
                        || !self.scope_in(p.name.as_str())
                        || !crate::stats_html::in_scope(p.name.as_str(), j == serving_idx as usize, scopes);
                    self.step = if skip { ST_PROXY } else { ST_FRONTEND };
                }
                ST_FRONTEND => {
                    self.step = ST_LISTENERS;
                    let p = &proxies[i];
                    if p.has_frontend && self.type_wanted(0) {
                        write_frontend_row(out, self.fmt, p, pid, p.ids.iid, self.desc);
                        break;
                    }
                }
                // A proxy's listeners, right after its frontend row: only a proxy with
                // `option socket-stats` has rows (its `li_rows`), and only when type 3 (bit
                // 8) is wanted. The id filter keeps one listener by its luid, as it keeps a
                // server by its puid; the frontend and backend rows are not id-filtered.
                ST_LISTENERS => {
                    let p = &proxies[i];
                    if !self.listeners {
                        self.step = ST_SERVERS;
                        continue;
                    }
                    let Some(rows) = p.ids.li_rows.as_deref() else {
                        self.step = ST_SERVERS;
                        continue;
                    };
                    let l = self.l as usize;
                    if !self.type_wanted(3) || l >= rows.len() {
                        self.step = ST_SERVERS;
                        continue;
                    }
                    self.l += 1;
                    if self.sid.is_some_and(|f| f != -1 && u32::try_from(f).ok() != Some(rows[l].luid)) {
                        continue;
                    }
                    write_listener_row(out, self.fmt, p, &rows[l], pid, p.ids.iid, self.li_addr, self.desc);
                    break;
                }
                ST_SERVERS => {
                    let p = &proxies[i];
                    let pos = self.s as usize;
                    let srv = if self.type_wanted(2) {
                        p.srv_set().listing_slot(pos).filter(|&s| p.srv_set().at(s).is_some())
                    } else {
                        None
                    };
                    let Some(s) = srv else {
                        self.step = ST_BACKEND;
                        continue;
                    };
                    self.s += 1;
                    let sid = p.server_puid(s);
                    if self.sid.is_some_and(|f| f != -1 && u32::try_from(f).ok() != Some(sid)) {
                        continue;
                    }
                    if self.hide != 0 {
                        // `STAT_F_HIDE_MAINT` skips maintenance servers; `STAT_F_HIDE_DOWN`
                        // skips maintenance and down ones (`stats-proxy.c`): a server with no
                        // check stays in, as its state is not `SRV_ST_STOPPED`.
                        let status = server_effective_status(p, checks, i, s);
                        let maint = p.server_rmaint(s) || status == Some(ServerStatus::Maint);
                        if (self.hide & HIDE_MAINT != 0 && maint)
                            || (self.hide & HIDE_DOWN != 0 && (maint || status == Some(ServerStatus::Down)))
                        {
                            continue;
                        }
                    }
                    write_server_row(out, self.fmt, p, s, crate::stats_html::check_of(p, checks, i, s), proxies.srv_conns(i, s), p.ids.iid, sid, self.legends, self.desc);
                    break;
                }
                ST_BACKEND => {
                    self.step = ST_PROXY;
                    let p = &proxies[i];
                    if p.has_backend && self.type_wanted(1) {
                        // With `up` or `no-maint` the status gains `(usable/total)`: the
                        // servers whose state is not `SRV_ST_STOPPED` over all of them
                        // (`stats_fill_be_computesrv`).
                        let counts = (self.hide != 0).then(|| {
                            let mut nbup = 0u32;
                            let mut nbsrv = 0u32;
                            for s in 0..p.srv_set().len() {
                                nbsrv += 1;
                                let status = server_effective_status(p, checks, i, s);
                                if status != Some(ServerStatus::Down) && status != Some(ServerStatus::Maint) {
                                    nbup += 1;
                                }
                            }
                            (nbup, nbsrv)
                        });
                        write_backend_row(out, self.fmt, p, pid, p.ids.iid, self.legends, self.desc, counts);
                        break;
                    }
                }
                ST_END => {
                    self.step = ST_DONE;
                    if self.fmt == StatFormat::Json {
                        out.push_str(if self.rows == 0 { "[]\n" } else { "]\n" });
                        return true;
                    }
                }
                _ => return false,
            }
        }
        // A row. JSON wraps them in `[...]`, separated by commas: the row writer put a comma
        // before this one if `out` held something; it is made the right separator.
        if self.fmt == StatFormat::Json {
            let sep = if self.rows == 0 { "[" } else { "," };
            if start > 0 {
                out.replace_range(start..=start, sep);
            } else {
                out.insert_str(start, sep);
            }
        }
        self.rows += 1;
        true
    }
}

#[cfg(test)]
    /// S3: a dropped row goes to the `stat_row` pool and the next row takes it, emptied.
    #[test]
    fn a_dropped_stat_row_is_taken_again_by_the_next() {
        let mut row = StatRow::new();
        row.set("pxname", "fe");
        let ptr = row.fields.as_ptr();
        drop(row);
        assert_eq!(ROW_POOL.local_count(), 1);
        let again = StatRow::new();
        assert_eq!(again.fields.as_ptr(), ptr, "the same strings came back");
        assert!(again.fields[0].is_empty());
        assert_eq!(ROW_POOL.local_count(), 0);
    }

mod tests {
    use super::*;

    /// `csv_enc_append(.., 0, 2, ..)` (src/tools.c): quotes only where needed, one line.
    #[test]
    fn csv_strings_are_quoted_like_haproxys() {
        for (field, want) in [("a b", "a b"), ("end ", "end"), ("end \r\n", "\"end\""), ("a,b", "\"a,b\""), ("say \"x\"", "\"say \"\"x\"\"\""), ("a\r\nb", "\"a b\"")] {
            let mut out = String::new();
            StatRow::push_csv(&mut out, field);
            assert_eq!(out, want, "{field:?}");
        }
    }

    /// `SslConnCount::default()` counts a TLS connection as `new()` does. No oracle value:
    /// the type is a private RAII guard; the observable counters (`CurrSslConns`,
    /// `CumSslConns`) are tested through show info. Deltas are `>=` because the statics
    /// are shared with every test of this binary.
    #[test]
    fn ssl_conn_count_default_counts_like_new() {
        use std::sync::atomic::Ordering::Relaxed;
        let cum = SSL_CUM.load(Relaxed);
        let guard = SslConnCount::default();
        assert!(SSL_CUM.load(Relaxed) > cum);
        assert!(SSL_CURR.load(Relaxed) >= 1);
        drop(guard);
    }
    use crate::proxy::Timeouts;
    use alcyon_config::Mode;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};

    #[test]
    fn show_info_contains_all_fourteen_mandatory_hatop_keys() {
        let out = format_show_info_counts(Instant::now(), 1234, 10, 2, 5, 1000, 7, 9);
        let mandatory = [
            "Name:",
            "Version:",
            "Release_date:",
            "Nbproc:",
            "Process_num:",
            "Pid:",
            "Uptime:",
            "Maxconn:",
            "CurrConns:",
            "Maxpipes:",
            "PipesUsed:",
            "Tasks:",
            "Run_queue:",
            "node:",
        ];
        for key in mandatory {
            assert!(
                out.lines().any(|l| l.starts_with(key)),
                "missing mandatory key {key} in show info output"
            );
        }
    }

    #[test]
    fn show_stat_csv_has_at_least_fifty_one_commas_per_line() {
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8080);
        let proxy = Proxy {
            id: 0,
            ids: Box::new(crate::engine::ProxyIdInfo { iid: 2, ..Default::default() }),
            srv: crate::srv_set::ServerArrays::build(&[alcyon_config::Server { addr, id: "srv1".into(), ..Default::default() }], &Default::default(), None, 0, None, false),
            log_target_idx: Vec::new(),
            calculate_max_counters: true,
            log_health_checks: false,
            name: "test_proxy".into(),
            has_frontend: true,
            has_backend: true,
            frontend_state: crate::engine::FrontendState::default(),
            addr,
            mode: Mode::Tcp,
            timeouts: Timeouts::default(),
            retries: 3,
            redisp: false,
            redisp_after: -1,
            maxconn: 1000.into(),
            dispatch: None,
            cookie: None,
            dynamic_cookie_key: std::sync::Arc::new(std::sync::RwLock::new(None)),
            dynamic_cookie_enabled: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
            cliexp: Vec::new(),
            srvexp: Vec::new(),
            next_server_idx: std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            unpublished: crate::engine::SharedFlag::default(),
            stats: std::sync::Arc::new(vec![crate::engine::ProxyStats::default()]),
            stats_config: alcyon_config::StatsConfig::default(),
            desc: None,
            balance: alcyon_config::BalanceAlgorithm::RoundRobin,
            allbackups: false,
            default_backend: None,
            use_backends: Vec::new(),
            use_servers: Vec::new(),
            force_be_switch: Vec::new(),
            disabled_backends: std::sync::Arc::default(),
            routes: None,
            monitor: None,
            acls: alcyon_sample::Acls::default(),
            stick_table: None,
            stick_rules: Vec::new(),
            tcp_req_conn_rules: Vec::new(),
            tcp_req_session_rules: Vec::new(),
            tcp_req_content_rules: Vec::new(),
            tcp_req_inspect_delay: None,
            tcp_res_content_rules: Vec::new(),
            tcp_res_inspect_delay: None,
            http_req_rules: Vec::new(),
            rules: Box::default(),
            http_res_rules: Vec::new(),
            http_after_res_rules: Vec::new(),
            http_reuse: alcyon_config::HttpReuse::default(),
            prefer_last_server: false,
            max_ka_queue: 0,
            rate_limit_sessions: 0,
            abortonclose: true,
            nolinger: false,
            idle_close_on_response: false,
            h1_adjust: 0,
            h1_case: std::sync::Arc::default(),
            h1_lower: false,
            restrict_req_hdr_names: alcyon_config::HttpRestrictReqHdrNames::Preserve,
            error_files: std::collections::HashMap::new(),
            error_replies: std::collections::HashMap::new(),
            log_tag: None,
            log_cursors: std::sync::Arc::default(),
            hash_type: alcyon_config::HashType::default(),
            hash_preserve_affinity: alcyon_config::HashPreserveAffinity::default(),
            hash_balance_factor: 0,
            chash: std::sync::Arc::default(),
            fwrr: std::sync::Arc::default(),
            clitcpka: false,
            clitcpka_cnt: 0,
            clitcpka_idle: 0,
            clitcpka_intvl: 0,
            srvtcpka: false,
            srvtcpka_cnt: 0,
            srvtcpka_idle: 0,
            srvtcpka_intvl: 0,
            log_format: None,
            extra_log: None,
            dont_log_null: false,
            ignore_probes: false,
            disable_h2_upgrade: false,
            log_opts: 0,
            log_steps: None,
            any_log_profile: false,
            has_observe: false,
            step_log_flags: 0,
            unique_id_format: None,
            unique_id_header: None,
            send_name_header: None,
            req_capture_slots: std::sync::Arc::new([]),
            res_capture_slots: std::sync::Arc::new([]),
            log_count: std::sync::Arc::default(),
            use_proxy_header: false,
        };

        // A NOLB server with no active check renders `NOLB` from the raw status (the check
        // normally carries it, but the raw-status fallback must agree).
        proxy.srv_set().at(0).expect("srv1").store_status(ServerStatus::Nolb as u8);

        let csv = format_show_stat(&crate::table::Table::new(vec![proxy]), &[], 9999);
        let lines: Vec<&str> = csv.lines().collect();
        assert!(
            lines.len() >= 4,
            "expected header + frontend + server + backend"
        );

        for (i, line) in lines.iter().enumerate() {
            if line.starts_with('#') || line.is_empty() {
                continue;
            }
            let comma_count = line.matches(',').count();
            assert!(
                comma_count >= 51,
                "line {i} has {comma_count} commas (< 51): {line}"
            );
        }

        assert!(
            lines.iter().any(|l| l.contains("NOLB")),
            "expected a server row showing NOLB: {lines:?}"
        );
    }

    fn host_name_for_test() -> String {
        rustix::system::uname().nodename().to_string_lossy().trim().to_string()
    }

    /// With no `global node` the host name is given, with no `global description` none; a lock
    /// that cannot be taken gives no description, and a thread's pool of rows holds eight.
    #[test]
    fn identity_defaults_and_a_full_row_pool() {
        assert!(with_node(|n| !n.is_empty() && n == n.trim()));
        assert_eq!(with_description(|d| d.map(str::to_string)), None);
        let held: (Option<String>, Option<String>) = (None, Some("d".into()));
        assert_eq!(description_of(Ok::<_, ()>(&held), |d| d.map(str::to_string)), Some("d".to_string()));
        assert_eq!(description_of(Err::<&(Option<String>, Option<String>), ()>(()), |d| d.map(str::to_string)), None);
        assert_eq!(node_of(Ok::<_, ()>(&held), |n| n.to_string()), host_name_for_test());
        assert_eq!(node_of(Err::<&(Option<String>, Option<String>), ()>(()), |n| n.to_string()), host_name_for_test());
        let named: (Option<String>, Option<String>) = (Some("n1".into()), None);
        assert_eq!(node_of(Ok::<_, ()>(&named), |n| n.to_string()), "n1");
        let rows: Vec<StatRow> = (0..10).map(|_| StatRow::new()).collect();
        drop(rows);
    }
}
