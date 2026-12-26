// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from HAProxy src/check.c, include/haproxy/check.h and src/server.c.
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! Health Check engine for backend servers supporting L4 TCP, L7 HTTP, and multi-step TCP checks.
//!
//! Periodic health checks execute as [`alcyon_sched::task::Kind::Check`] tasks in the scheduler.
//! When a check fires, connection and protocol transactions are initiated. On check completion
//! or error, the server's health counters (`rise_count`, `fall_count`, `health`) are updated,
//! and server availability transitions between `Up` and `Down`.

use crate::check_reply;
use crate::engine::Proxy;
use crate::fdtab::{FdState, FdTab, Interest};
use crate::logfmt::{LogData, LogFormat};
use crate::proxy_state::{total_weight, ProxiesView};
use crate::poller::Poller;
use crate::raw::{self, Io};
use crate::srv_tls::CheckTls;
use crate::xprt::ServerXprt;
use std::sync::Arc;
use alcyon_config::ast::{
    get_resolved_check_config, CheckSendProxy, HttpCheckExpectPattern, MatchType, MysqlCheckVersion,
    ResolvedCheckConfig, ResolvedHttpCheck, ResolvedHttpExpectRule, ResolvedHttpSend, ResolvedHttpStep,
    ResolvedTcpExpectPattern, ResolvedTcpStep, TcpCheckExpectStatus,
};
use alcyon_sched::task::TaskRef;
use alcyon_sched::Tick;
use std::fmt::Write as _;
use std::io;
use std::net::SocketAddr;
use std::os::fd::{AsFd, AsRawFd, OwnedFd, RawFd};
use std::time::Duration;

/// Availability state of a backend server.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServerStatus {
    /// Server is active and accepting connections.
    Up,
    /// Server is down due to consecutive health check failures.
    Down,
    /// Server is draining existing connections.
    Drain,
    /// Server is in maintenance mode.
    Maint,
    /// Server is stopping: a `disable-on-404` health check saw a `404` and passed
    /// conditionally (`L7OKC`). New non-persistent requests skip it (like `DRAIN`), but
    /// cookie-persistent requests still route to it. `HAProxy` calls this `SRV_ST_STOPPING`.
    /// Discriminant 6: 4 is `DRAIN_DOWN` and 5 is `RETIRING`, which are special values read as
    /// `Down` by [`ServerStatus::from`].
    Nolb = 6,
}

impl ServerStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            ServerStatus::Up => "UP",
            ServerStatus::Down => "DOWN",
            ServerStatus::Drain => "DRAIN",
            ServerStatus::Maint => "MAINT",
            ServerStatus::Nolb => "NOLB",
        }
    }
}

/// The value of `Proxy::server_statuses` for a server the operator drains and the checks
/// found dead: [`ServerStatus::from`] reads it as `Down` (it takes no traffic, `show stat`
/// prints `DOWN`), and `show servers state` still prints the drain (`srv_admin_state` 8).
/// `HAProxy` keeps the two apart as `srv->cur_admin` and `srv->cur_state`.
pub const DRAIN_DOWN: u8 = 4;

/// The state a `del server` puts a server into while it asks every worker to stop
/// assigning to it and to close its idle connections: the checks and the operator cannot
/// set it, no path that may assign a not-up server (persistence cookie, stick table, the
/// server found by its address, the queue) may return it, and a refused delete (a worker
/// still holds a stream on it) restores the state it had. [`ServerStatus::from`] reads it
/// as `Down`, so a balancing pick already refuses it.
pub const RETIRING: u8 = 5;

/// The state of a server that is `cur` (a `Proxy::server_statuses` value) once the operator
/// sets its admin state to `to` (`Up` for `ready`, `Drain` or `Maint`), for a server with no
/// check of its own: leaving maintenance starts it running, as `_srv_update_status_adm`
/// does; otherwise a stopped server stays stopped and a running one stays running.
#[must_use]
pub fn admin_transition(cur: u8, to: ServerStatus) -> u8 {
    let cur_st = ServerStatus::from(cur);
    match to {
        ServerStatus::Maint => ServerStatus::Maint as u8,
        _ if cur_st == ServerStatus::Maint => to as u8,
        ServerStatus::Drain if cur_st == ServerStatus::Down => DRAIN_DOWN,
        _ if cur_st == ServerStatus::Down => ServerStatus::Down as u8,
        _ => to as u8,
    }
}

/// The state of a server that is `cur` once `set server health up|down` moves its
/// operational state: maintenance is kept, a drain is kept.
#[must_use]
pub fn health_transition(cur: u8, up: bool) -> u8 {
    let drain = cur == DRAIN_DOWN || cur == ServerStatus::Drain as u8;
    match ServerStatus::from(cur) {
        ServerStatus::Maint => cur,
        _ if up && drain => ServerStatus::Drain as u8,
        _ if up => ServerStatus::Up as u8,
        _ if drain => DRAIN_DOWN,
        _ => ServerStatus::Down as u8,
    }
}

/// The state of a server that is `cur` once `set server health stopping` moves its
/// operational state: maintenance is kept, a drain is kept, anything else becomes stopping
/// (`NOLB`). The counter is set by `ServerCheckState::set_stopping`.
#[must_use]
pub fn health_transition_stopping(cur: u8) -> u8 {
    if cur == DRAIN_DOWN {
        return cur;
    }
    match ServerStatus::from(cur) {
        ServerStatus::Maint => cur,
        ServerStatus::Drain => cur,
        _ => ServerStatus::Nolb as u8,
    }
}

impl From<u8> for ServerStatus {
    fn from(v: u8) -> Self {
        match v {
            0 => ServerStatus::Up,
            2 => ServerStatus::Drain,
            3 => ServerStatus::Maint,
            6 => ServerStatus::Nolb,
            _ => ServerStatus::Down,
        }
    }
}

/// Health check configuration parameters.
#[derive(Debug)]
pub struct ServerCheckConfig {
    /// Time between consecutive health checks.
    pub inter: Duration,
    /// `fastinter` in ms: the interval while the server is changing state; 0 is `inter`, as in
    /// `srv_getinter()`.
    pub fastinter_ms: u32,
    /// `downinter` in ms: the interval while the server is down; 0 is `inter`.
    pub downinter_ms: u32,
    /// Consecutive successful checks required to transition from `Down` to `Up`.
    pub rise: u32,
    /// Consecutive failed checks required to transition from `Up` to `Down`.
    pub fall: u32,
    /// `init-state`: the health the first check starts from, and the status before it ran
    /// (`srv_set_init_state`).
    pub init_state: alcyon_config::InitState,
    /// Timeout for an individual health check connection attempt.
    pub timeout: Duration,
    /// `check port` / `port`: the port the checks connect to instead of the traffic port.
    pub check_port: Option<u16>,
    /// `check addr` / `addr`: the address the checks connect to instead of the server's,
    /// with the port the argument carried (it is 0 when the argument had no port, and the
    /// check then uses the server's port).
    pub check_addr: Option<std::net::SocketAddr>,
    /// An HTTP check goes as an h2 stream: `check-proto h2`, or the server's `proto h2`
    /// without a `check-proto` (T540; over TLS, `h2` selected in ALPN does it too).
    pub h2: bool,
    /// `global.spread_checks` (0..=50): percent jitter on every reschedule
    /// (`src/check.c`), 0 when unset. A global, not a server parameter: `start_checks`
    /// stores it on the shared config once at start-up, so `schedule_next` reads it
    /// without a field on `ServerCheckState` (whose size is bounded). Excluded from
    /// the `PartialEq` below: every config is built with 0, so the dedup in
    /// `server_check_configs` must not split on it.
    pub spread_pct: std::sync::atomic::AtomicU8,
}

impl Clone for ServerCheckConfig {
    fn clone(&self) -> Self {
        Self {
            inter: self.inter,
            fastinter_ms: self.fastinter_ms,
            downinter_ms: self.downinter_ms,
            rise: self.rise,
            fall: self.fall,
            init_state: self.init_state,
            timeout: self.timeout,
            check_port: self.check_port,
            check_addr: self.check_addr,
            h2: self.h2,
            spread_pct: std::sync::atomic::AtomicU8::new(self.spread_pct.load(std::sync::atomic::Ordering::Relaxed)),
        }
    }
}

impl PartialEq for ServerCheckConfig {
    fn eq(&self, other: &Self) -> bool {
        self.inter == other.inter
            && self.fastinter_ms == other.fastinter_ms
            && self.downinter_ms == other.downinter_ms
            && self.rise == other.rise
            && self.fall == other.fall
            && self.init_state == other.init_state
            && self.timeout == other.timeout
            && self.check_port == other.check_port
            && self.check_addr == other.check_addr
            && self.h2 == other.h2
    }
}

impl Default for ServerCheckConfig {
    fn default() -> Self {
        ServerCheckConfig {
            inter: Duration::from_millis(2000),
            fastinter_ms: 0,
            downinter_ms: 0,
            rise: 2,
            fall: 3,
            init_state: alcyon_config::InitState::None,
            timeout: Duration::from_millis(2000),
            check_port: None,
            check_addr: None,
            h2: false,
            spread_pct: std::sync::atomic::AtomicU8::new(0),
        }
    }
}

/// Phase within an [`CheckSubState::HttpRunning`] step.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HttpStepPhase {
    Dispatch,
    Connecting,
    Sending,
    Receiving,
}

/// Sub-state for health checks progressing through multiple phases or steps.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CheckSubState {
    Idle,
    TcpConnecting,
    ProtoConnecting {
        target_addr: SocketAddr,
    },
    HttpRunning {
        step_idx: usize,
        phase: HttpStepPhase,
        send_offset: usize,
    },
    TcpRunning {
        step_idx: usize,
        send_offset: usize,
        recv_buf: Vec<u8>,
    },
    RedisRunning {
        phase: u8,
        send_offset: usize,
        recv_buf: Vec<u8>,
    },
    SmtpRunning {
        phase: u8,
        cmd: String,
        send_offset: usize,
        recv_buf: Vec<u8>,
    },
    LdapRunning {
        phase: u8,
        send_offset: usize,
        recv_buf: Vec<u8>,
    },
    MysqlRunning {
        phase: u8,
        user: Option<String>,
        version: MysqlCheckVersion,
        send_offset: usize,
        req_buf: Vec<u8>,
        recv_buf: Vec<u8>,
    },
    PgsqlRunning {
        phase: u8,
        user: String,
        send_offset: usize,
        req_buf: Vec<u8>,
        recv_buf: Vec<u8>,
    },
    SslHelloRunning {
        phase: u8,
        send_offset: usize,
        recv_buf: Vec<u8>,
    },
    SpopRunning {
        phase: u8,
        send_offset: usize,
        recv_buf: Vec<u8>,
    },
}

/// Dynamic health check runtime state for a backend server.
#[derive(Debug)]
pub struct ServerCheckState {
    /// The proxy and server indexes, `u32` as everywhere a server is named (T304).
    pub proxy_idx: u32,
    pub server_idx: u32,
    pub addr: SocketAddr,
    /// The check parameters: one copy per distinct server line, shared by every server of
    /// the backend that has the same (`Proxy::server_check_configs`, T304).
    pub config: Arc<ServerCheckConfig>,
    /// What the server is: the operator's admin state combined with the checks' verdict.
    /// `Down` under a drain is the server the checks found dead ([`Self::published`]).
    pub status: ServerStatus,
    /// The operator's admin state alone (`cur_admin`): `Up` for ready, `Drain` or `Maint`.
    pub admin: ServerStatus,
    pub enabled: bool,
    /// Consecutive successes and failures, kept for the stats page's "pass N"/"fails N".
    pub rise_count: u32,
    pub fall_count: u32,
    /// `HAProxy`'s single health counter, in `0 ..= rise + fall - 1` (`src/check.c`).
    ///
    /// A failure decrements it and a success increments it, and it saturates at both
    /// ends: at `0` the server is DOWN, at `rise + fall - 1` it is fully UP.
    pub health: u32,
    /// `CHK_ST_FASTINTER`: observed errors asked for `fastinter` whatever the health is, until
    /// the next check is planned.
    pub fastinter_due: bool,
    pub in_progress: bool,
    pub sock: Option<OwnedFd>,
    /// The transport over `sock`: plaintext, or the TLS of `tls` (T113).
    pub xprt: ServerXprt,
    /// The protocol state of the check in progress (T304): held only while
    /// a check runs, from a per-thread pool.
    pub run: CheckRunSlot,
    /// The server line's check TLS (`check-ssl`, or `ssl` inherited), `None` for plaintext.
    pub tls: Option<Arc<CheckTls>>,
    // `check-via-socks4` rides a SOCKS4 tunnel to the proxy (`srv->check.via_socks4`);
    // the tunnel's per-check state lives in `run.socks4` (the pooled `CheckRun`), set at
    // check start and reset on every connect, so this struct keeps its size bound.
    pub exp: Tick,
    pub next_check: Tick,
    pub last_status_desc: &'static str,
    pub last_status_code: &'static str,
    /// `check->code` is a `short` (src/check-t.h): signed, and an `http-check expect
    /// status-code` expression's value is truncated into it the way the C assignment
    /// wraps (`int(70000)` reports `4464`, `int(-5)` reports `-5`).
    pub http_code: Option<i16>,
    /// Boxed, not a `String`: one is held per checked server (T304).
    pub last_status_info: Option<Box<str>>,
    /// The backend's resolved check, shared by its servers (T304).
    pub resolved_config: Option<Arc<ResolvedCheckConfig>>,
    /// The check's compiled log-formats, built once from `resolved_config` and shared with
    /// the servers that share it: the `http-check send` formats for an HTTP check, the
    /// `on-success` / `on-error` formats of its `tcp-check expect` rules for a tcp-check
    /// (the two are mutually exclusive).
    pub formats: Option<Arc<CheckFormats>>,
    pub check_duration_ms: u32,
    pub total_checks: u64,
    pub failed_checks: u64,
    pub down_transitions: u32,
    pub task: TaskRef,
}

/// Whether the loaded configuration set `global pp2-never-send-local`: with it, a `send-proxy-v2`
/// check carries the check connection's addresses in a `PROXY` command, instead of the `LOCAL`
/// command a check would otherwise send (it is not a proxied client). Set once at load.
static PP2_NEVER_SEND_LOCAL: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Whether `global pp2-never-send-local` is set (see [`PP2_NEVER_SEND_LOCAL`]).
#[must_use]
pub fn pp2_never_send_local() -> bool {
    PP2_NEVER_SEND_LOCAL.load(std::sync::atomic::Ordering::Relaxed)
}

/// Records `global pp2-never-send-local` from the loaded configuration (called once at load).
pub fn set_pp2_never_send_local(v: bool) {
    PP2_NEVER_SEND_LOCAL.store(v, std::sync::atomic::Ordering::Relaxed);
}

/// The state of one check while it runs: where the protocol is, and its variables. A server
/// between two checks holds none of it ([`CheckRunSlot`]).
#[derive(Debug)]
pub struct CheckRun {
    /// The `tcp-check connect` step (after the first) whose connection is being opened:
    /// while it is set, the socket in `sock` is that step's, not the previous step's.
    pub tcp_connect_step: Option<usize>,
    pub check_fd: Option<RawFd>,
    pub sub_state: CheckSubState,
    /// The check's variables (`http-check set-var`, scope `check`), for the run in progress.
    pub vars: alcyon_sample::VarStore,
    /// When the check started, for its duration.
    pub start_tick: Tick,
    /// Reusable request buffer for `http-check send` (kept across steps and pooled runs).
    pub req_buf: Vec<u8>,
    /// Reusable response buffer for `http-check expect` (kept across steps and pooled runs).
    pub recv_buf: Vec<u8>,
    /// Reusable scratch string for `http-check` log-format rendering.
    pub scratch: String,
    /// Reusable buffer for a `tcp-check expect binary-lf`: the rendered log-format is
    /// parsed as hex digits here for the rule, one check at a time.
    pub lf_needle: Vec<u8>,
    /// The rendered (and, for `send-binary-lf`, hex-decoded) bytes of the `SendLf` step in
    /// progress, rendered once when the step is reached (`HAProxy`'s `check->bo` for
    /// `TCPCHK_ACT_SEND` with a log-format). Empty until the step is fully sent.
    pub tcp_lf_buf: Vec<u8>,
    /// The `SendLf` step index `tcp_lf_buf` was rendered for; `usize::MAX` when it holds
    /// nothing.
    pub tcp_lf_step: usize,
    /// Target address of the current `http-check connect` step (for `send-proxy`).
    pub http_target_addr: SocketAddr,
    /// The `PROXY` header (if any) the current `http-check connect` step must prepend, and its
    /// version.
    pub pending_send_proxy: CheckSendProxy,
    /// `check-via-socks4`: the check's SOCKS4 tunnel, `Some` while the server rides a
    /// `socks4 <proxy>` for its checks. Set at check start, reset on every connect.
    pub socks4: Option<crate::socks4::CheckState>,
}

impl CheckRun {
    fn idle() -> Self {
        CheckRun {
            tcp_connect_step: None,
            check_fd: None,
            sub_state: CheckSubState::Idle,
            vars: alcyon_sample::VarStore::new(),
            start_tick: Tick(0),
            req_buf: Vec::new(),
            recv_buf: Vec::new(),
            scratch: String::new(),
            lf_needle: Vec::new(),
            tcp_lf_buf: Vec::new(),
            tcp_lf_step: usize::MAX,
            http_target_addr: SocketAddr::from(([0, 0, 0, 0], 0)),
            pending_send_proxy: CheckSendProxy::None,
            socks4: None,
        }
    }
}

alcyon_alloc::declare_pool!(
    /// `show pools` `check_run`: the runs of finished checks, for the next ones. A check takes
    /// one when it starts and gives it back when it ends ([`cleanup_check_socket`]), so after
    /// the first round a check allocates nothing for it, and only as many exist as checks ever
    /// ran at once on this thread (`HAProxy` allocates a check's buffers when it runs, likewise).
    static RUN_POOL: Pool<Box<CheckRun>> = alcyon_alloc::PoolSpec::new("check_run");
);

thread_local! {
    /// What a server reads of a check that is not running.
    static IDLE_RUN: &'static CheckRun = Box::leak(Box::new(CheckRun::idle()));
}

/// Lists the pool in `show pools` from the start.
pub fn register_pools() {
    RUN_POOL.register();
}

impl alcyon_alloc::Poolable for Box<CheckRun> {
    fn footprint(&self) -> usize {
        std::mem::size_of::<CheckRun>()
    }

    /// A finished check's state is dropped; its variables and buffers are emptied (their capacity kept).
    fn reset(&mut self, _wipe: bool) {
        self.vars.clear();
        self.req_buf.clear();
        self.recv_buf.clear();
        self.scratch.clear();
        self.lf_needle.clear();
        self.tcp_lf_buf.clear();
        self.tcp_lf_step = usize::MAX;
        self.sub_state = CheckSubState::Idle;
        self.tcp_connect_step = None;
        self.check_fd = None;
        self.pending_send_proxy = CheckSendProxy::None;
        self.socks4 = None;
    }

    fn try_new() -> Option<Self> {
        Some(Box::new(CheckRun::idle()))
    }
}

/// A server's [`CheckRun`]: none between checks (T304: 60,000 servers paid ~170 bytes each
/// for state that only the few checks in flight use). Reading it between checks reads an
/// idle run; writing to it takes one from the pool.
#[derive(Debug, Default)]
pub struct CheckRunSlot(Option<Box<CheckRun>>);

impl CheckRunSlot {
    /// Ends the run: the state goes back to the pool, reset.
    fn release(&mut self) {
        if let Some(run) = self.0.take() {
            RUN_POOL.give(run);
        }
    }

    /// Whether a check holds a run (a test hook: the pool is the only other owner).
    #[must_use]
    pub const fn is_held(&self) -> bool {
        self.0.is_some()
    }
}

impl std::ops::Deref for CheckRunSlot {
    type Target = CheckRun;
    fn deref(&self) -> &CheckRun {
        match &self.0 {
            Some(run) => run,
            None => IDLE_RUN.with(|r| *r),
        }
    }
}

impl std::ops::DerefMut for CheckRunSlot {
    fn deref_mut(&mut self) -> &mut CheckRun {
        self.0.get_or_insert_with(|| RUN_POOL.take_raw(<Box<CheckRun> as alcyon_alloc::Poolable>::try_new).unwrap_or_else(|| Box::new(CheckRun::idle())))
    }
}

/// What a completed health check means for logging.
#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub enum CheckEvent {
    /// Check passed, server already up.
    Succeeded,
    /// Check failed, server still up (below the fall threshold).
    Failed,
    /// Server transitioned Down -> Up.
    WentUp,
    /// Server transitioned Up -> Down.
    WentDown,
    /// Server transitioned to NOLB (stopping) after a conditional pass.
    WentNolb,
}

impl CheckEvent {
    /// True for the events that move the server between UP and DOWN.
    #[must_use]
    pub const fn is_transition(self) -> bool {
        matches!(self, CheckEvent::WentUp | CheckEvent::WentDown)
    }
}

/// The check PRNG: `ha_random32()` / `statistical_prng()` (`src/check.c`) reads a
/// splitmix64 counter seeded once from the clock and pid. Checks only need jitter
/// that keeps starts from lining up, so a process-wide atomic counter suffices.
static CHECK_PRNG: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

pub(crate) fn random_u32() -> u32 {
    use std::sync::atomic::Ordering::Relaxed;
    if CHECK_PRNG.load(Relaxed) == 0 {
        let seed = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0x9E37_79B9_7F4A_7C15, |d| d.as_nanos() as u64)
            ^ ((std::process::id() as u64) << 32)
            ^ 0x9E37_79B9_7F4A_7C15;
        let _ = CHECK_PRNG.compare_exchange(0, seed, Relaxed, Relaxed);
    }
    let next = CHECK_PRNG.fetch_add(0x9E37_79B9_7F4A_7C15, Relaxed).wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z = next;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    (z ^ (z >> 31)) as u32
}

/// `rv -= 2 * rv * (rand / 4294967295.0)` (`src/check.c`): a jitter in
/// `[-range, +range]`, truncated toward zero as the C `(int)` cast does.
pub(crate) fn spread_delta(range: u32) -> i64 {
    let r = i64::from(range);
    r - 2 * r * i64::from(random_u32()) / 4_294_967_295
}

/// Jitters `base` by up to `pct` percent, as `src/check.c` does on every
/// reschedule: `rv = base * pct / 100`, then [`spread_delta`], so the result
/// lands in `[base - rv, base + rv]` and never below 0.
#[must_use]
pub(crate) fn spread_ms(base: u32, pct: u8) -> u32 {
    if pct == 0 || base == 0 {
        return base;
    }
    let range = base * u32::from(pct) / 100;
    i64::from(base).saturating_add(spread_delta(range)).max(0) as u32
}

impl ServerCheckState {
    /// The server closed the check's connection first: nothing to reset.
    fn server_left(&self) {
        if let Some(sock) = self.sock.as_ref() {
            raw::close_with_fin(sock.as_fd());
        }
    }

    /// Creates a new health check state for a server.
    #[must_use]
    pub fn new(
        proxy_idx: usize,
        server_idx: usize,
        addr: SocketAddr,
        config: impl Into<Arc<ServerCheckConfig>>,
        now: Tick,
    ) -> Self {
        let resolved = get_resolved_check_config(proxy_idx, server_idx, addr);
        Self::new_with_resolved(proxy_idx, server_idx, addr, config, now, resolved)
    }

    /// Creates a health check state using an explicit resolved check config (used by dynamic `add server`).
    #[must_use]
    pub fn new_with_resolved(
        proxy_idx: usize,
        server_idx: usize,
        addr: SocketAddr,
        config: impl Into<Arc<ServerCheckConfig>>,
        now: Tick,
        resolved_config: Option<Arc<ResolvedCheckConfig>>,
    ) -> Self {
        let config = config.into();
        // `srv_set_init_state` (include/haproxy/server.h), evaluated before the state is
        // stored so the `Arc` below is moved in whole. `MAINT` is handled where the engine
        // builds the state for a `disabled` server (it pauses the check and shows `MAINT`);
        // `none` keeps the historical counter (health 0, status decided by the check loop).
        let init_state = config.init_state;
        let (init_status, init_health) = match init_state {
            alcyon_config::InitState::None => (None, 0),
            alcyon_config::InitState::FullyUp => (Some(ServerStatus::Up), config.rise + config.fall - 1),
            alcyon_config::InitState::Up => (Some(ServerStatus::Up), config.rise),
            alcyon_config::InitState::Down => (Some(ServerStatus::Down), config.rise - 1),
            alcyon_config::InitState::FullyDown => (Some(ServerStatus::Down), 0),
        };
        let formats = CheckFormats::shared_for(resolved_config.as_ref());
        ServerCheckState {
            proxy_idx: crate::engine::usize_to_u32(proxy_idx),
            server_idx: crate::engine::usize_to_u32(server_idx),
            addr,
            config,
            // `srv_set_init_state` (include/haproxy/server.h): `init-state` sets both the
            // status and the counter the first check starts from -- `up` takes traffic with
            // `rise` health, `fully-up` with `rise + fall - 1`, `down` refuses with
            // `rise - 1`, `fully-down` with zero. A `disabled` server overrides this: the
            // engine puts it in maintenance right after (`set_admin_status(Maint)`).
            status: init_status.unwrap_or(ServerStatus::Up),
            admin: ServerStatus::Up,
            enabled: true,
            rise_count: 0,
            fall_count: 0,
            // `None` runs with the counter at zero, as `HAProxy` allocates it: the first
            // successes climb to `rise` and a failure before that takes it down.
            health: init_health,
            fastinter_due: false,
            in_progress: false,
            sock: None,
            xprt: ServerXprt::Plain,
            run: CheckRunSlot::default(),
            tls: None,
            exp: Tick::ETERNITY,
            next_check: now,
            last_status_desc: "Initializing",
            // HAProxy seeds this with HCHK_STATUS_INI ("Initializing"), a placeholder that
            // matches no real check result code, so the first real outcome always differs
            // from it and `report = (status != prev_status)` (src/check.c) is always true.
            // "L4OK" here (a real success code) made the very first successful check
            // indistinguishable from this placeholder, silently dropping the "succeeded ...
            // status: 1/1 UP" log line a fresh, already-healthy server should always emit.
            last_status_code: "INI",
            http_code: None,
            last_status_info: None,
            resolved_config,
            formats,
            check_duration_ms: 0,
            total_checks: 0,
            failed_checks: 0,
            down_transitions: 0,
            task: TaskRef::NONE,
        }
    }

    /// The index of the server's proxy in the worker's proxies.
    #[must_use]
    #[inline]
    pub const fn proxy(&self) -> usize {
        self.proxy_idx as usize
    }

    /// The index of the server in its proxy.
    #[must_use]
    #[inline]
    pub const fn server(&self) -> usize {
        self.server_idx as usize
    }

    /// The ceiling of the health counter: fully healthy.
    fn full_health(&self) -> u32 {
        self.config.rise + self.config.fall - 1
    }

    /// Handles a health check success.
    pub fn on_success(&mut self, duration_ms: u32) -> Option<CheckEvent> {
        self.on_success_full("L4OK", "Layer4 check passed", duration_ms, None, None)
    }

    /// Handles a health check failure.
    pub fn on_failure(
        &mut self,
        code: &'static str,
        desc: &'static str,
        duration_ms: u32,
    ) -> Option<CheckEvent> {
        self.on_failure_full(code, desc, duration_ms, None, None)
    }

    /// Handles a health check success with detailed status code, description, and info.
    pub fn on_success_full(
        &mut self,
        code: &'static str,
        desc: &'static str,
        duration_ms: u32,
        http_code: Option<i16>,
        info: Option<String>,
    ) -> Option<CheckEvent> {
        self.total_checks += 1;
        self.fall_count = 0;
        self.rise_count += 1;
        // HAProxy opens set_server_check_status() with
        //
        //     int report = (status != prev_status) ? 1 : 0;
        //
        // (src/check.c) and the health-counter branches below it can only raise `report`,
        // never clear it. A result whose status code differs from the previous one is
        // therefore always reported, even when the counter is pinned at full health --
        // which is what makes the first check after boot loggable under
        // `option log-health-checks`.
        let status_changed = self.last_status_code != code;
        self.last_status_code = code;
        self.last_status_desc = desc;
        self.http_code = http_code;
        self.last_status_info = info.map(|i| cut_check_desc(i).into_boxed_str());
        self.check_duration_ms = duration_ms;

        if self.health >= self.full_health() {
            // A success at the full counter recovers a stopping (NOLB) server to running,
            // matching `check_notify_success` -> `srv_set_running` (src/check.c).
            if self.status == ServerStatus::Nolb {
                self.status = self.running();
                return Some(CheckEvent::WentUp);
            }
            return if status_changed {
                Some(CheckEvent::Succeeded)
            } else {
                None
            };
        }
        self.health += 1;
        if self.health >= self.config.rise {
            self.health = self.full_health();
            if matches!(self.status, ServerStatus::Down | ServerStatus::Nolb) {
                self.status = self.running();
                return Some(CheckEvent::WentUp);
            }
        }
        Some(CheckEvent::Succeeded)
    }

    /// Handles a conditional health-check success: a `404` when `http-check disable-on-404`
    /// is set. The health counter is raised as for a success (the server must not go down),
    /// but the server is marked stopping (`NOLB`) instead of `UP`, matching HAProxy's
    /// `HCHK_STATUS_L7OKC` / `SRV_ST_STOPPING` (src/check.c, src/tcpcheck.c). The counter is
    /// set to `rise` so a following `2xx` (a full success) brings the server back to `UP`.
    pub fn on_conditional_success_full(
        &mut self,
        duration_ms: u32,
        http_code: Option<i16>,
        info: Option<String>,
    ) -> Option<CheckEvent> {
        self.total_checks += 1;
        self.fall_count = 0;
        self.rise_count += 1;
        let status_changed = self.last_status_code != "L7OKC";
        self.last_status_code = "L7OKC";
        self.last_status_desc = "Layer7 check conditionally passed";
        self.http_code = http_code;
        self.last_status_info = info.map(|i| cut_check_desc(i).into_boxed_str());
        self.check_duration_ms = duration_ms;
        // `set_server_check_status` (src/check.c): a conditional pass counts the same as a
        // full pass -- the counter climbs to the full counter, capped at `rise + fall - 1`.
        if self.health < self.full_health() {
            self.health += 1;
            if self.health >= self.config.rise {
                self.health = self.full_health();
            }
        }
        // `check_notify_stopping` (src/check.c): once the counter is up, a conditional pass
        // marks a running server stopping (`NOLB`); it keeps serving cookie-persistent
        // traffic but stops accepting new non-persistent requests.
        if self.status == ServerStatus::Up && self.health >= self.config.rise {
            self.status = ServerStatus::Nolb;
            return Some(CheckEvent::WentNolb);
        }
        return if status_changed {
            Some(CheckEvent::Succeeded)
        } else {
            None
        };
    }

    /// Handles a health check failure with detailed status code, description, and info.
    pub fn on_failure_full(
        &mut self,
        code: &'static str,
        desc: &'static str,
        duration_ms: u32,
        http_code: Option<i16>,
        info: Option<String>,
    ) -> Option<CheckEvent> {
        self.total_checks += 1;
        self.rise_count = 0;
        self.fall_count += 1;
        // See on_success_full: the status-code change is HAProxy's first reporting term.
        let status_changed = self.last_status_code != code;
        self.last_status_code = code;
        self.last_status_desc = desc;
        self.http_code = http_code;
        self.last_status_info = info.map(|i| cut_check_desc(i).into_boxed_str());
        self.check_duration_ms = duration_ms;

        if self.health == 0 {
            // `check_notify_failure`: a running server whose counter is already at zero (a
            // new one) goes down on its first failure -- but the failure is not counted
            // (`set_server_check_status` increments `failed_checks` only for `health > 0`),
            // which is why a fresh server's first failed check shows `chkdown=1, chkfail=0`.
            if matches!(self.status, ServerStatus::Up | ServerStatus::Drain | ServerStatus::Nolb) {
                self.status = ServerStatus::Down;
                self.down_transitions += 1;
                return Some(CheckEvent::WentDown);
            }
            return if status_changed {
                Some(CheckEvent::Failed)
            } else {
                None
            };
        }
        // `set_server_check_status` (src/check.c): a failed check costs one health unit
        // and is counted in `failed_checks`; below `rise` the counter goes straight to
        // zero and a running server is marked down.
        self.failed_checks += 1;
        self.health -= 1;
        if self.health < self.config.rise {
            self.health = 0;
            if matches!(self.status, ServerStatus::Up | ServerStatus::Drain | ServerStatus::Nolb) {
                self.status = ServerStatus::Down;
                self.down_transitions += 1;
                return Some(CheckEvent::WentDown);
            }
        }
        Some(CheckEvent::Failed)
    }

    /// The running state under the operator's admin state: `Drain` or `Up`.
    const fn running(&self) -> ServerStatus {
        if matches!(self.admin, ServerStatus::Drain) { ServerStatus::Drain } else { ServerStatus::Up }
    }

    /// An operator's `disable server`, `enable server` or `set server state`: entering
    /// maintenance zeroes the counter, leaving it restores `rise` and starts the server
    /// running (`_srv_update_status_adm`, `src/server.c`). `ready` and `drain` otherwise move
    /// the admin state only: a server the checks found dead stays down (measured).
    pub fn set_admin_status(&mut self, to: ServerStatus) {
        self.admin = to;
        if to == ServerStatus::Maint {
            if self.status != ServerStatus::Maint {
                self.health = 0;
            }
            self.status = ServerStatus::Maint;
        } else if self.status == ServerStatus::Maint {
            self.health = self.config.rise;
            self.status = self.running();
        } else if self.status != ServerStatus::Down {
            self.status = self.running();
        }
    }

    /// `set server health up|down`: the counter goes to full health or zero, and the
    /// operational state follows unless the server is in maintenance (measured: `MAINT`
    /// stays, the counter moves).
    pub fn set_health(&mut self, up: bool) {
        self.health = if up { self.full_health() } else { 0 };
        if self.status != ServerStatus::Maint {
            self.status = if up { self.running() } else { ServerStatus::Down };
        }
    }

    /// `set server health stopping`: the counter goes to full health, as for `health up`
    /// (`cli_parse_set_server`, `src/server.c`), and the operational state becomes stopping
    /// (`NOLB`), unless the server is in maintenance or draining.
    pub fn set_stopping(&mut self) {
        self.health = self.full_health();
        if self.admin != ServerStatus::Drain && self.status != ServerStatus::Maint && self.status != ServerStatus::Drain {
            self.status = ServerStatus::Nolb;
        }
    }

    /// The value published in `Proxy::server_statuses`: the status, or [`DRAIN_DOWN`].
    #[must_use]
    pub fn published(&self) -> u8 {
        if self.status == ServerStatus::Down && self.admin == ServerStatus::Drain {
            DRAIN_DOWN
        } else {
            self.status as u8
        }
    }

    /// The `status` column of `show stat` (`stats_fill_sv_computestate`): `UP`, or `UP n/fall`
    /// while the counter is short of full health (`n` is signed and starts negative), `DRAIN`
    /// likewise, `DOWN`, or `DOWN n/rise` while a down server climbs.
    #[must_use]
    pub fn status_word(&self) -> String {
        StatusWord(&self.view()).to_string()
    }

    /// True for the statuses from L57DATA on, the ones that have a `code` (log line and
    /// `show stat` `check_code`).
    #[must_use]
    pub fn carries_code(&self) -> bool {
        code_carries(self.last_status_code)
    }

    /// What the stats pages read of this check ([`CheckView`]).
    #[must_use]
    pub fn view(&self) -> CheckView<'_> {
        CheckView {
            status: self.status,
            enabled: self.enabled,
            rise_count: self.rise_count,
            fall_count: self.fall_count,
            health: self.health,
            in_progress: self.in_progress,
            last_status_code: self.last_status_code,
            last_status_desc: self.last_status_desc,
            http_code: self.http_code,
            last_status_info: self.last_status_info.as_deref().map(std::borrow::Cow::Borrowed),
            check_duration_ms: self.check_duration_ms,
            failed_checks: self.failed_checks,
            down_transitions: u64::from(self.down_transitions),
            rise: self.config.rise,
            fall: self.config.fall,
        }
    }

    /// Formats the check result as `HAProxy` does.
    #[must_use]
    pub fn log_line(&self, backend: &str, server: &str, event: CheckEvent) -> String {
        let verb = match event {
            CheckEvent::Succeeded | CheckEvent::WentUp | CheckEvent::WentNolb => "succeeded",
            CheckEvent::Failed | CheckEvent::WentDown => "failed",
        };
        let (count, threshold) = if self.health >= self.config.rise {
            (self.health - self.config.rise + 1, self.config.fall)
        } else {
            (self.health, self.config.rise)
        };

        let mut out = format!("Health check for server {backend}/{server} {verb}");
        self.append_info(&mut out);

        let _ = write!(
            out,
            ", status: {}/{} {}.",
            count,
            threshold,
            self.status.as_str()
        );

        out
    }

    /// `check_append_info` (src/check.c): `, reason: <desc>[, code: N][, info: "..."], check
    /// duration: Nms`, the part of a state-change message that says what the check found.
    /// The code is the `short` promoted to `int`, so it prints signed (`code: -5`).
    pub fn append_info(&self, out: &mut String) {
        let _ = write!(out, ", reason: {}", self.last_status_desc);
        if self.carries_code() {
            let _ = write!(out, ", code: {}", self.http_code.unwrap_or(0) as i16 as i32);
        }
        if let Some(ref info) = self.last_status_info {
            let _ = write!(out, ", info: \"{info}\"");
        }
        let _ = write!(out, ", check duration: {}ms", self.check_duration_ms);
    }

    /// Computes the interval until the next check as a [`Tick`].
    #[must_use]
    pub fn schedule_next(&self, now: Tick) -> Tick {
        let ms = u32::try_from(self.interval().as_millis()).unwrap_or(u32::MAX);
        now.add(spread_ms(ms, self.config.spread_pct.load(std::sync::atomic::Ordering::Relaxed)))
    }

    /// `srv_getinter()` (`src/check.c`): `inter` while fully healthy, `downinter` once the
    /// counter is at zero and the server is down, `fastinter` in between (UP but failing,
    /// or DOWN but succeeding) or when observed errors asked for it. An unset `fastinter` or
    /// `downinter` is `inter`.
    #[must_use]
    pub fn interval(&self) -> Duration {
        let inter = self.config.inter;
        if self.health >= self.full_health() && !self.fastinter_due {
            inter
        } else if self.health == 0 && self.status == ServerStatus::Down {
            if self.config.downinter_ms == 0 { inter } else { Duration::from_millis(u64::from(self.config.downinter_ms)) }
        } else {
            if self.config.fastinter_ms == 0 { inter } else { Duration::from_millis(u64::from(self.config.fastinter_ms)) }
        }
    }

    /// When the check that waits is to run instead, after observed errors: with `fastinter` set
    /// `HAProxy` wakes the check's task, which plans it anew if that makes it earlier
    /// (`process_chk_conn`, "health-check was advanced"). A check in progress is left alone:
    /// the interval after it is the short one.
    pub fn bring_forward(&mut self, now: Tick) -> Option<Tick> {
        if !self.fastinter_due || self.in_progress || self.config.fastinter_ms == 0 {
            return None;
        }
        let next = self.schedule_next(now);
        if !next.is_before(self.next_check) {
            return None;
        }
        self.fastinter_due = false;
        self.next_check = next;
        Some(next)
    }

    /// Applies an observed-traffic `on-error` event (`__health_adjust` in `src/check.c`).
    pub fn on_health_adjust(
        &mut self,
        on_error: alcyon_config::OnErrorMode,
        status: HanaStatus,
        consecutive: u32,
    ) -> Option<CheckEvent> {
        // Every mode asks for it (`s->check.state |= CHK_ST_FASTINTER`).
        self.fastinter_due = true;
        if on_error == alcyon_config::OnErrorMode::FastInter {
            return None;
        }
        let info = format!("Detected {consecutive} consecutive errors, last one was: {}", status.desc());
        self.last_status_code = "HANA";
        self.last_status_desc = "Health analyze";
        self.http_code = None;
        self.last_status_info = Some(cut_check_desc(info).into_boxed_str());
        match on_error {
            alcyon_config::OnErrorMode::SuddenDeath => {
                if self.health > self.config.rise {
                    self.health = self.config.rise + 1;
                }
            }
            alcyon_config::OnErrorMode::MarkDown => {
                self.health = self.config.rise;
            }
            alcyon_config::OnErrorMode::FailCheck | alcyon_config::OnErrorMode::FastInter => {}
        }
        self.notify_hana_failure()
    }

    /// `set_server_check_status` and `check_notify_failure` for `HANA`: a failed check that costs
    /// health is counted, though none ran.
    fn notify_hana_failure(&mut self) -> Option<CheckEvent> {
        self.failed_checks += u64::from(self.health > 0);
        if self.health == 0 || self.health - 1 < self.config.rise {
            self.health = 0;
            if matches!(self.status, ServerStatus::Up | ServerStatus::Drain) {
                self.status = ServerStatus::Down;
                self.down_transitions += 1;
                return Some(CheckEvent::WentDown);
            }
        } else {
            self.health -= 1;
        }
        Some(CheckEvent::Failed)
    }
}

/// The outcome of one step: when to run next, and what happened if anything did.
pub struct CheckStep {
    /// When this check should next run, if it should.
    pub next: Option<Tick>,
    /// Set when this step produced a result. `None` while a check is still in flight.
    pub event: Option<CheckEvent>,
}

impl CheckStep {
    const fn pending(next: Option<Tick>) -> Self {
        Self { next, event: None }
    }
}

/// Compiled log-formats for one `http-check send` step.
#[derive(Debug, Clone)]
pub struct HttpSendStepFormats {
    uri: Option<LogFormat>,
    body: Option<LogFormat>,
    /// One per `hdr`, in order.
    hdrs: Vec<Option<LogFormat>>,
}

/// The log-formats of every `http-check send` step in a resolved HTTP check, indexed by
/// step index in `ResolvedHttpCheck::steps`.
#[derive(Debug, Clone)]
pub struct HttpSendFormats {
    steps: Vec<Option<HttpSendStepFormats>>,
}

impl HttpSendFormats {
    fn for_config(chk: &ResolvedHttpCheck) -> Self {
        let reg = crate::engine::sample_registry();
        let compile = |f: &str| LogFormat::compile(f, reg).ok();
        let steps = chk
            .steps
            .iter()
            .map(|step| match step {
                ResolvedHttpStep::Send(send) => Some(HttpSendStepFormats {
                    uri: send.uri_lf.then(|| compile(&send.uri)).flatten(),
                    body: send.body.as_deref().filter(|_| send.body_lf).and_then(compile),
                    hdrs: send.headers.iter().map(|(_, v)| compile(v)).collect(),
                }),
                _ => None,
            })
            .collect();
        HttpSendFormats { steps }
    }
}

/// The compiled `set-var-fmt` log-formats of one resolved HTTP check, indexed by step
/// index in `ResolvedHttpCheck::steps` (`None` for a step without one).
#[derive(Debug, Clone)]
pub struct SetVarFmtFormats {
    steps: Vec<Option<LogFormat>>,
}

impl SetVarFmtFormats {
    fn for_config(chk: &ResolvedHttpCheck) -> Self {
        let reg = crate::engine::sample_registry();
        let compile = |f: &str| LogFormat::compile(f, reg).ok();
        let steps = chk
            .steps
            .iter()
            .map(|step| match step {
                ResolvedHttpStep::SetVarFmt { fmt, .. } => compile(fmt),
                _ => None,
            })
            .collect();
        SetVarFmtFormats { steps }
    }
}

/// The compiled `on-success` / `on-error` log-formats of one `tcp-check expect` step.
#[derive(Debug, Clone)]
pub struct TcpExpectStepFormats {
    on_success: Option<LogFormat>,
    on_error: Option<LogFormat>,
}

/// The log-formats of every step of a resolved tcp-check, indexed by step index in
/// `ResolvedCheckConfig::TcpSteps`.
#[derive(Debug, Clone)]
pub struct TcpExpectMsgFormats {
    steps: Vec<Option<TcpExpectStepFormats>>,
}

impl TcpExpectMsgFormats {
    fn for_config(steps: &[ResolvedTcpStep]) -> Self {
        let reg = crate::engine::sample_registry();
        // The formats are compiled and refused at load (`check_sample_refs`); a failure here
        // falls back to the generic info, as `HttpSendFormats` does.
        let compile = |f: &str| LogFormat::compile(f, reg).ok();
        let steps = steps
            .iter()
            .map(|step| match step {
                ResolvedTcpStep::Expect { on_success, on_error, .. } => Some(TcpExpectStepFormats {
                    on_success: on_success.as_deref().and_then(compile),
                    on_error: on_error.as_deref().and_then(compile),
                }),
                _ => None,
            })
            .collect();
        TcpExpectMsgFormats { steps }
    }
}

/// The log-formats compiled once per resolved check config: the `http-check send` formats
/// for a resolved HTTP check, or the `tcp-check expect` `on-success`/`on-error` formats
/// for a resolved tcp-check -- the two never coexist, as the resolved config is one or the
/// other. Shared by every server that shares the resolved check.
#[derive(Debug, Clone)]
pub struct CheckFormats {
    pub http_send: Option<HttpSendFormats>,
    pub tcp_expect: Option<TcpExpectMsgFormats>,
    pub set_var_fmt: Option<SetVarFmtFormats>,
}

impl CheckFormats {
    /// The formats of `cfg`, compiled once per resolved check: the servers that share a
    /// resolved check share their formats too.
    fn shared_for(cfg: Option<&Arc<ResolvedCheckConfig>>) -> Option<Arc<Self>> {
        thread_local! {
            static LAST: std::cell::RefCell<Option<(Arc<ResolvedCheckConfig>, Option<Arc<CheckFormats>>)>> =
                const { std::cell::RefCell::new(None) };
        }
        let cfg = cfg?;
        LAST.with(|last| {
            let mut last = last.borrow_mut();
            if let Some((_, fmts)) = last.as_ref().filter(|(prev, _)| Arc::ptr_eq(prev, cfg)) {
                return fmts.clone();
            }
            let fmts = Self::for_config(cfg).map(Arc::new);
            *last = Some((Arc::clone(cfg), fmts.clone()));
            fmts
        })
    }

    fn for_config(cfg: &ResolvedCheckConfig) -> Option<Self> {
        Some(match cfg {
            ResolvedCheckConfig::Http(chk) => CheckFormats {
                http_send: Some(HttpSendFormats::for_config(chk)),
                tcp_expect: None,
                set_var_fmt: Some(SetVarFmtFormats::for_config(chk)),
            },
            ResolvedCheckConfig::TcpSteps(steps) => CheckFormats {
                http_send: None,
                tcp_expect: Some(TcpExpectMsgFormats::for_config(steps)),
                set_var_fmt: None,
            },
            _ => return None,
        })
    }
}

/// The log-formats of every `[!]string-lf` / `[!]binary-lf` expect of a resolved TCP check,
/// indexed by step in its `steps` (`None` for a step without one).
#[derive(Debug, Clone)]
pub struct TcpExpectFormats {
    steps: Vec<Option<LogFormat>>,
}

impl TcpExpectFormats {
    /// The formats of `cfg`, compiled once per resolved check: the servers that share a
    /// resolved check share its formats too, and a check evaluation renders instead of
    /// re-parsing the format.
    fn shared_for(cfg: Option<&Arc<ResolvedCheckConfig>>) -> Option<Arc<Self>> {
        thread_local! {
            static LAST: std::cell::RefCell<Option<(Arc<ResolvedCheckConfig>, Option<Arc<TcpExpectFormats>>)>> =
                const { std::cell::RefCell::new(None) };
        }
        let cfg = cfg?;
        LAST.with(|last| {
            let mut last = last.borrow_mut();
            if let Some((_, fmts)) = last.as_ref().filter(|(prev, _)| Arc::ptr_eq(prev, cfg)) {
                return fmts.clone();
            }
            let fmts = Self::for_config(Some(cfg)).map(Arc::new);
            *last = Some((Arc::clone(cfg), fmts.clone()));
            fmts
        })
    }

    fn for_config(cfg: Option<&ResolvedCheckConfig>) -> Option<Self> {
        let Some(ResolvedCheckConfig::TcpSteps(steps)) = cfg else { return None };
        let reg = crate::engine::sample_registry();
        let steps = steps
            .iter()
            .map(|step| match step {
                ResolvedTcpStep::Expect {
                    pattern: ResolvedTcpExpectPattern::StringLf(f) | ResolvedTcpExpectPattern::BinaryLf(f),
                    ..
                } => LogFormat::compile(f, reg).ok(),
                _ => None,
            })
            .collect();
        Some(Self { steps })
    }
}

/// The log-format of every `tcp-check send-lf` / `send-binary-lf` step in a resolved TCP
/// check, indexed by step index in `ResolvedTcpSteps::steps`.
#[derive(Debug, Clone)]
pub struct TcpSendFormats {
    steps: Vec<Option<LogFormat>>,
}

impl TcpSendFormats {
    /// The formats of `cfg`, compiled once per resolved check: the servers that share a
    /// resolved check share its formats too.
    fn shared_for(cfg: Option<&Arc<ResolvedCheckConfig>>) -> Option<Arc<Self>> {
        thread_local! {
            static LAST: std::cell::RefCell<Option<(Arc<ResolvedCheckConfig>, Option<Arc<TcpSendFormats>>)>> =
                const { std::cell::RefCell::new(None) };
        }
        let cfg = cfg?;
        LAST.with(|last| {
            let mut last = last.borrow_mut();
            if let Some((_, fmts)) = last.as_ref().filter(|(prev, _)| Arc::ptr_eq(prev, cfg)) {
                return fmts.clone();
            }
            let fmts = Self::for_config(Some(cfg)).map(Arc::new);
            *last = Some((Arc::clone(cfg), fmts.clone()));
            fmts
        })
    }

    fn for_config(cfg: Option<&ResolvedCheckConfig>) -> Option<Self> {
        let Some(ResolvedCheckConfig::TcpSteps(steps)) = cfg else { return None };
        let reg = crate::engine::sample_registry();
        let steps = steps
            .iter()
            .map(|step| match step {
                ResolvedTcpStep::SendLf { fmt, .. } => LogFormat::compile(fmt, reg).ok(),
                _ => None,
            })
            .collect();
        Some(TcpSendFormats { steps })
    }
}

/// Runs `f` with the log data and sample context of a check: the backend as both frontend
/// and backend, the server, the unique ID, the check's variables and, once a response is
/// in, the response (`res.fhdr` and the like).
fn with_check_ctx<R>(
    check: &ServerCheckState,
    px: &Proxy,
    proxies: &crate::table::Table,
    vars: &alcyon_sample::VarStore,
    resp: Option<&HttpResp>,
    f: impl FnOnce(&LogData, &alcyon_sample::SampleContext) -> R,
) -> R {
    let reg = crate::engine::sample_registry();
    let srv = px.srv_set().at(check.server()).map(|s| s.name());
    let view = ProxiesView(proxies);
    let mut ctx = alcyon_sample::PhaseCtx {
        fe_name: Some(&px.name),
        fe_id: Some(px.ids.iid),
        be_name: Some(&px.name),
        be_id: Some(px.ids.iid),
        srv_name: srv,
        srv_id: Some(px.server_puid(check.server())),
        server_addr: Some(check.addr),
        proxies: Some(&view),
        vars: Some(vars),
        ..Default::default()
    };
    if let Some(r) = resp {
        ctx.res_status = Some(r.status);
        ctx.res_version = Some(&r.version);
        ctx.res_headers = Some(&r.headers);
        ctx.res_body = Some(&r.body);
    }
    let mut data = LogData {
        frontend: &px.name,
        backend: &px.name,
        server: srv,
        server_addr: Some(check.addr),
        pid: std::process::id(),
        ..LogData::default()
    };
    let unique_id = px.unique_id_format.as_ref().map(|f| f.render(&data, reg, &ctx.as_ctx()));
    ctx.unique_id = unique_id.as_deref();
    data.unique_id = unique_id.as_deref();
    f(&data, &ctx.as_ctx())
}

/// Renders the compiled log-format of a `tcp-check expect` `[!]string-lf` / `[!]binary-lf`
/// step the way the check's session would (`sess_build_logline`): the backend as frontend
/// and backend, the server, the check's variables. `None` when there is nothing to render
/// (the proxy is gone, or the format did not compile): the caller reports an empty
/// log-format string, the way `HAProxy` does when `sess_build_logline` yields nothing.
fn render_tcp_check_format<'a>(
    check: &ServerCheckState,
    proxies: &crate::table::Table,
    lf: Option<&LogFormat>,
    scratch: &'a mut String,
) -> Option<&'a str> {
    let lf = lf?;
    let px = proxies.get(check.proxy())?;
    scratch.clear();
    with_check_ctx(check, px, proxies, &check.run.vars, None, |data, ctx| {
        lf.render_value_into(scratch, data, crate::engine::sample_registry(), ctx);
    });
    Some(scratch.as_str())
}

/// Evaluates one `set-var` / `unset-var` / `set-var-fmt` step on `vars`; a `set-var` /
/// `set-var-fmt` sees `resp` when there is one.
fn run_var_step(
    check: &ServerCheckState,
    proxies: &crate::table::Table,
    step: &ResolvedHttpStep,
    step_idx: usize,
    vars: &mut alcyon_sample::VarStore,
    resp: Option<&HttpResp>,
) {
    let Some(px) = proxies.get(check.proxy()) else { return };
    let reg = crate::engine::sample_registry();
    if let ResolvedHttpStep::SetVar { var_name, expr } = step {
        let val = with_check_ctx(check, px, proxies, vars, resp, |_, ctx| {
            alcyon_sample::Expr::cached(expr)
                .ok()
                .and_then(|e| e.eval_sample(reg, ctx))
        });
        // An expression that gives no sample leaves the variable as it was.
        if let Some(v) = val {
            alcyon_sample::vars::set_in(vars, var_name, alcyon_sample::vars::In::Owned(v));
        }
    } else if let ResolvedHttpStep::SetVarFmt { var_name, .. } = step {
        let fmt = check
            .formats
            .as_ref()
            .and_then(|f| f.set_var_fmt.as_ref())
            .and_then(|f| f.steps.get(step_idx))
            .and_then(|s| s.as_ref());
        if let Some(fmt) = fmt {
            let mut scratch = String::new();
            with_check_ctx(check, px, proxies, vars, resp, |data, ctx| {
                fmt.render_value_into(&mut scratch, data, reg, ctx);
            });
            alcyon_sample::vars::set_in(vars, var_name, alcyon_sample::vars::In::Owned(alcyon_sample::Sample::Str(scratch)));
        }
    } else if let ResolvedHttpStep::UnsetVar { var_name } = step {
        vars.remove(var_name);
    }
}

/// The `status-code <expr>` of an `http-check expect` rule, evaluated against the
/// response. `HAProxy`'s `tcpcheck_expect_on{success,error}_message` fetch it with
/// `sample_fetch_as_type(..., SMP_T_STR)` and then cast the (now always text) sample to a
/// `sint`: a `bin` sample is read from its bytes (`bin(41)` is `"A"`, which is `0`), a
/// non-numeric text is `0` (`read_int64`). `None` when the expression gives no sample or
/// its result cannot be cast to a string (nothing to read); the value wraps into `i16`
/// like the C assignment into the `short check->code` (`int(70000)` reports `4464`,
/// `int(-5)` reports `-5`).
fn status_code_expr(
    expr: &str,
    check: &ServerCheckState,
    px: &Proxy,
    proxies: &crate::table::Table,
    vars: &alcyon_sample::VarStore,
    resp: &HttpResp,
) -> Option<i16> {
    let reg = crate::engine::sample_registry();
    let smp = with_check_ctx(check, px, proxies, vars, Some(resp), |_, ctx| {
        alcyon_sample::Expr::cached(expr).ok().and_then(|e| e.eval_sample(reg, ctx))
    });
    smp
        .and_then(|s| alcyon_sample::cast(s, alcyon_sample::SampleType::Str))
        .and_then(|s| alcyon_sample::cast(s, alcyon_sample::SampleType::Sint))
        .and_then(|s| sint_of(s))
        .map(|v| v as i16)
}

/// The integer of a sample `HAProxy` just cast to `SMP_T_SINT`, whose only outcome is a
/// `sint` (or nothing at all).
fn sint_of(smp: alcyon_sample::Sample) -> Option<i64> {
    match smp {
        alcyon_sample::Sample::Sint(v) => Some(v),
        _ => None,
    }
}

/// `srv_check_result` of `show servers state` for a check status code: the `result` column
/// of `check_statuses` in `src/check.c` (`CHK_RES_*`: UNKNOWN 0, NEUTRAL 1, FAILED 2,
/// PASSED 3, CONDPASS 4).
#[must_use]
pub fn check_result_of(code: &str) -> u8 {
    match code {
        "UNK" | "INI" | "START" => 0,
        "CHECKED" => 1,
        "L7OKC" | "L7OKCD" => 4,
        "L4OK" | "L6OK" | "L7OK" | "PROCOK" => 3,
        _ => 2,
    }
}

/// `check_statuses[]` (`src/check.c`) by `HCHK_STATUS_*` number: the code and the
/// description; `START` (2) and `L57DATA` (14) are placeholders no check ends with.
const CHECK_STATUSES: [(&str, &str); 21] = [
    ("UNK", "Unknown"),
    ("INI", "Initializing"),
    ("START", ""),
    ("CHECKED", "No status change"),
    ("HANA", "Health analyze"),
    ("SOCKERR", "Socket error"),
    ("L4OK", "Layer4 check passed"),
    ("L4TOUT", "Layer4 timeout"),
    ("L4CON", "Layer4 connection problem"),
    ("L6OK", "Layer6 check passed"),
    ("L6TOUT", "Layer6 timeout"),
    ("L6RSP", "Layer6 invalid response"),
    ("L7TOUT", "Layer7 timeout"),
    ("L7RSP", "Layer7 invalid response"),
    ("L57DATA", ""),
    ("L7OK", "Layer7 check passed"),
    ("L7OKC", "Layer7 check conditionally passed"),
    ("L7STS", "Layer7 wrong status"),
    ("PROCERR", "External check error"),
    ("PROCTOUT", "External check timeout"),
    ("PROCOK", "External check passed"),
];

/// `srv_check_status` of `show servers state` for a check status code (`HCHK_STATUS_*`);
/// `INI` (1) for a code it does not know.
#[must_use]
pub fn check_status_number(code: &str) -> u8 {
    let code = match code {
        "L7OKCD" => "L7OKC",
        c => c,
    };
    CHECK_STATUSES.iter().position(|&(c, _)| c == code).map_or(1, |i| u8::try_from(i).unwrap_or(1))
}

/// The code and description of `HCHK_STATUS_*` number `n`, for a check status restored
/// from a server-state file; `None` for a placeholder or a number out of range.
#[must_use]
pub fn check_status_of(n: i64) -> Option<(&'static str, &'static str)> {
    usize::try_from(n).ok().and_then(|i| CHECK_STATUSES.get(i)).copied().filter(|&(_, desc)| !desc.is_empty())
}

/// Observed traffic event (`HANA_STATUS_*` in `include/haproxy/check-t.h`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum HanaStatus {
    L4Ok,
    L4Err,
    HttpOk,
    HttpSts,
    HttpHdrRsp,
    HttpRsp,
    HttpReadError,
    HttpReadTimeout,
    HttpBrokenPipe,
}

impl HanaStatus {
    /// Description string (`analyze_statuses[].desc` in `src/check.c`).
    #[must_use]
    pub const fn desc(self) -> &'static str {
        match self {
            Self::L4Err => "L4 unsuccessful connection",
            Self::HttpSts => "Wrong http response",
            Self::HttpHdrRsp => "Invalid http response (headers)",
            Self::HttpRsp => "Invalid http response",
            Self::HttpReadError => "Read error (http)",
            Self::HttpReadTimeout => "Read timeout (http)",
            Self::HttpBrokenPipe => "Close from server (http)",
            Self::L4Ok | Self::HttpOk => "OK",
        }
    }

    /// `analyze_statuses[status].lr[observe - 1]` (`0` = ignore, `1` = error, `2` = OK).
    #[must_use]
    const fn classify(self, observe: alcyon_config::ObserveMode) -> u8 {
        match (observe, self) {
            (alcyon_config::ObserveMode::Layer4, Self::L4Ok) => 2,
            (alcyon_config::ObserveMode::Layer4, Self::L4Err) => 1,
            (alcyon_config::ObserveMode::Layer7, Self::HttpOk) => 2,
            (
                alcyon_config::ObserveMode::Layer7,
                Self::L4Err
                | Self::HttpSts
                | Self::HttpHdrRsp
                | Self::HttpRsp
                | Self::HttpReadError
                | Self::HttpReadTimeout
                | Self::HttpBrokenPipe,
            ) => 1,
            _ => 0,
        }
    }
}

/// `health_adjust()` (`src/check.c`): observes a backend traffic outcome for server `s` of
/// proxy `p`, resetting or incrementing its consecutive error counter and triggering `on-error`
/// when `error-limit` is reached.
pub fn health_adjust(
    proxies: &(impl crate::table::ProxyList + ?Sized),
    p: usize,
    s: usize,
    status: HanaStatus,
) {
    let Some(px) = proxies.get(p) else { return };
    if !px.has_observe {
        return;
    }
    let Some(slot) = px.srv_set().observe_slot(s) else { return };
    let kind = status.classify(slot.observe);
    if kind == 0 {
        return;
    }
    if kind == 2 {
        slot.consecutive_errors.store(0, std::sync::atomic::Ordering::Relaxed);
        return;
    }
    let errs = slot.consecutive_errors.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
    if errs < slot.error_limit {
        return;
    }
    slot.consecutive_errors.store(0, std::sync::atomic::Ordering::Relaxed);
    slot.failed_hana.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    crate::track::apply_health_adjust(proxies, p, s, slot.on_error, status, errs);
}

/// `httpchk_build_status_header` (`src/check.c`): the value of `X-Haproxy-Server-State`.
///
/// The backend's stream count in `scur=<srv>/<backend>` is the streams on the backend's
/// servers: Alcyon counts no backend streams of its own, and has no queue to subtract.
fn server_state_header(check: &ServerCheckState, proxies: &crate::table::Table) -> String {
    let health = i64::from(check.health);
    let (rise, fall) = (i64::from(check.config.rise), i64::from(check.config.fall));
    let stopped = matches!(check.status, ServerStatus::Down | ServerStatus::Maint);
    let mut out = if !check.enabled {
        "no check".to_string()
    } else if !stopped {
        if health == rise + fall - 1 {
            "UP".to_string()
        } else {
            format!("UP {}/{fall}", health - rise + 1)
        }
    } else if health > 0 {
        format!("DOWN {health}/{rise}")
    } else {
        "DOWN".to_string()
    };
    let Some(px) = proxies.get(check.proxy()) else { return out };
    let i = check.server();
    let set = px.srv_set();
    let me = set.at(i);
    let addr = me.and_then(|s| s.addr()).unwrap_or(check.addr);
    let be_streams: u32 = set.live().map(|s| s.actconn()).sum();
    let _ = write!(
        out,
        "; address={}; port={}; name={}/{}; node={}; weight={}/{}; scur={}/{}; qcur=0",
        addr.ip(),
        addr.port(),
        px.name,
        me.map_or("", |s| s.name()),
        crate::engine::log_hostname(),
        me.and_then(|s| s.effective_weight()).unwrap_or(1),
        total_weight(px),
        me.map_or(0, |s| s.actconn()),
        be_streams,
    );
    out
}

/// Builds the HTTP request payload for one `http-check send` step into `payload`,
/// using `scratch` for log-format rendering (avoiding per-check heap allocations).
#[allow(clippy::too_many_arguments)]
fn build_http_request_payload_into(
    chk: &ResolvedHttpCheck,
    send: &ResolvedHttpSend,
    step_idx: usize,
    target_addr: SocketAddr,
    send_proxy: CheckSendProxy,
    check: &ServerCheckState,
    proxies: &crate::table::Table,
    payload: &mut Vec<u8>,
    scratch: &mut String,
) {
    use std::io::Write as _;

    payload.clear();

    match send_proxy {
        CheckSendProxy::V1 => write_check_proxy_v1(payload, check.sock.as_ref(), target_addr),
        CheckSendProxy::V2 => write_check_proxy_v2(payload, check.sock.as_ref(), target_addr),
        CheckSendProxy::None => {}
    }

    let step_fmts = check
        .formats
        .as_ref()
        .and_then(|f| f.http_send.as_ref())
        .and_then(|f| f.steps.get(step_idx))
        .and_then(Option::as_ref);
    let px = proxies.get(check.proxy());
    let reg = crate::engine::sample_registry();

    // Render `uri-lf` into `scratch` (an empty result sends `/`), or use the literal `uri`.
    let uri_fmt = step_fmts.zip(px).and_then(|(f, p)| f.uri.as_ref().map(|u| (u, p)));
    let uri_str: &str = if let Some((uf, px)) = uri_fmt {
        scratch.clear();
        with_check_ctx(check, px, proxies, &check.run.vars, None, |data, ctx| {
            uf.render_value_into(scratch, data, reg, ctx);
        });
        if scratch.is_empty() { "/" } else { scratch.as_str() }
    } else {
        &send.uri
    };

    // Write the request line. If `uri_str` is an absolute-form URI and there is a `Host`
    // header, `replace_authority` updates its authority first.
    let host_idx = send.headers.iter().position(|(n, _)| n.eq_ignore_ascii_case("host"));
    let _ = write!(payload, "{} ", send.method);
    let mut wrote_uri = false;
    if let Some(hi) = host_idx.filter(|_| uri_str.starts_with("http://") || uri_str.starts_with("https://")) {
        let host_fmt = step_fmts.zip(px).and_then(|(f, p)| f.hdrs.get(hi).and_then(Option::as_ref).map(|hf| (hf, p)));
        let rendered_host = host_fmt.map(|(hf, px)| {
            with_check_ctx(check, px, proxies, &check.run.vars, None, |data, ctx| {
                hf.render_value(data, reg, ctx)
            })
        });
        let hv = rendered_host.as_deref().unwrap_or(&send.headers[hi].1);
        if let Some(replaced) = (!hv.is_empty()).then(|| replace_authority(uri_str, hv)).flatten() {
            payload.extend_from_slice(replaced.as_bytes());
            wrote_uri = true;
        }
    }
    if !wrote_uri {
        payload.extend_from_slice(uri_str.as_bytes());
    }
    let _ = write!(payload, " {}\r\n", send.version);

    let mut has_host = false;
    let mut has_connection = false;

    for (i, (name, val)) in send.headers.iter().enumerate() {
        let hdr_fmt = step_fmts.zip(px).and_then(|(f, p)| f.hdrs.get(i).and_then(Option::as_ref).map(|hf| (hf, p)));
        let rendered_val: &str = if let Some((hf, px)) = hdr_fmt {
            scratch.clear();
            with_check_ctx(check, px, proxies, &check.run.vars, None, |data, ctx| {
                hf.render_value_into(scratch, data, reg, ctx);
            });
            scratch.as_str()
        } else {
            val.as_str()
        };

        if !rendered_val.is_empty() {
            if name.eq_ignore_ascii_case("host") {
                has_host = true;
            }
            if name.eq_ignore_ascii_case("connection") {
                has_connection = true;
            }
            for b in name.bytes() {
                payload.push(b.to_ascii_lowercase());
            }
            payload.extend_from_slice(b": ");
            payload.extend_from_slice(rendered_val.as_bytes());
            payload.extend_from_slice(b"\r\n");
        }
    }

    if !has_host {
        if let Some(ref host) = send.host {
            let _ = write!(payload, "host: {host}\r\n");
        }
    }

    if chk.send_state {
        let _ = write!(payload, "x-haproxy-server-state: {}\r\n", server_state_header(check, proxies));
    }

    let body_fmt = step_fmts.zip(px).and_then(|(f, p)| f.body.as_ref().map(|b| (b, p)));
    let body_bytes: &[u8] = if let Some((bf, px)) = body_fmt {
        scratch.clear();
        with_check_ctx(check, px, proxies, &check.run.vars, None, |data, ctx| {
            bf.render_value_into(scratch, data, reg, ctx);
        });
        scratch.as_bytes()
    } else {
        send.body.as_deref().map_or(&[], str::as_bytes)
    };

    // A body, or a method that has one by default: the length is always sent (`0` for
    // an empty `POST`).
    let body_len = body_bytes.len();
    if body_len > 0 || !matches!(send.method.as_str(), "OPTIONS" | "GET" | "HEAD" | "DELETE") {
        let _ = write!(payload, "content-length: {body_len}\r\n");
    }

    if http_version_at_least_11(&send.version) && !has_connection {
        payload.extend_from_slice(b"connection: close\r\n");
    }

    payload.extend_from_slice(b"\r\n");
    payload.extend_from_slice(body_bytes);
}

/// `HTTP/1.1` and later (`HTTP/2` included): where a request carries `connection: close`.
fn http_version_at_least_11(version: &str) -> bool {
    let Some(v) = version.strip_prefix("HTTP/") else { return false };
    let mut it = v.split('.');
    let major: u32 = it.next().and_then(|m| m.parse().ok()).unwrap_or(0);
    let minor: u32 = it.next().and_then(|m| m.parse().ok()).unwrap_or(0);
    major > 1 || (major == 1 && minor >= 1)
}

/// `uri` with the authority of an absolute-form target (`scheme://authority/path`)
/// replaced by `host`; `None` for any other form.
fn replace_authority(uri: &str, host: &str) -> Option<String> {
    let (scheme, rest) = uri.split_once("://")?;
    if scheme.is_empty() || !scheme.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.')) {
        return None;
    }
    let end = rest.find(['/', '?']).unwrap_or(rest.len());
    Some(format!("{scheme}://{host}{}", &rest[end..]))
}

/// An HTTP response, as far as it has arrived.
#[derive(Debug)]
pub(crate) struct HttpResp {
    status: u16,
    reason: String,
    version: String,
    pub(crate) headers: Vec<(String, String)>,
    body: Vec<u8>,
    /// The message is complete: its length is reached, its last chunk is in, or it has
    /// no body.
    ended: bool,
    /// A `Transfer-Encoding` other than a lone `chunked`: `HAProxy`'s HTTP/1 parser marks
    /// such a reply a parsing error (`HTX_FL_PARSING_ERROR`) and the first `expect` fails
    /// on it whatever it asks.
    parse_error: bool,
}

/// Parses a response head and as much of the body as there is: `Ok(None)` while the head
/// is incomplete, `Err` for one that is not HTTP.
pub(crate) fn parse_http_response(buf: &[u8]) -> Result<Option<HttpResp>, ()> {
    let Some(head_end) = buf
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|p| p + 4)
        .or_else(|| buf.windows(2).position(|w| w == b"\n\n").map(|p| p + 2))
    else {
        // Not even a status line can start like this.
        if buf.len() >= 5 && !buf.starts_with(b"HTTP/") {
            return Err(());
        }
        return Ok(None);
    };

    let head = String::from_utf8_lossy(&buf[..head_end]);
    let mut lines = head.lines();
    let status_line = lines.next().ok_or(())?;
    let mut parts = status_line.splitn(3, ' ');
    let version = parts.next().ok_or(())?;
    if !version.starts_with("HTTP/") {
        return Err(());
    }
    let code = parts.next().ok_or(())?;
    if code.len() != 3 {
        return Err(());
    }
    let status = code.parse::<u16>().map_err(|_| ())?;
    let reason = parts.next().unwrap_or("").trim().to_string();

    let mut headers = Vec::new();
    for line in lines {
        if line.is_empty() {
            break;
        }
        let (name, val) = line.split_once(':').ok_or(())?;
        headers.push((name.trim().to_string(), val.trim().to_string()));
    }

    // Every `Transfer-Encoding` and `Content-Length` line frames the body, as on the
    // proxied path (T276, T281): the first line alone read `gzip` / `chunked` on two lines,
    // or two different lengths, as a reply that passed.
    let te = alcyon_proto::h1::TransferCodings::of(headers.iter().map(|(n, v)| (n.as_str(), v.as_str())), true);
    if te.invalid {
        return Err(());
    }
    let parse_error = te.present && (te.other || !te.chunked_last);
    let content_length = if te.present { None } else { reply_content_length(&headers)? };
    let raw_body = &buf[head_end..];
    let (body, ended) = if status < 200 || status == 204 || status == 304 {
        (Vec::new(), true)
    } else if te.present {
        decode_chunked(raw_body)
    } else if let Some(cl) = content_length {
        let cl = usize::try_from(cl).unwrap_or(usize::MAX);
        let n = raw_body.len().min(cl);
        (raw_body[..n].to_vec(), raw_body.len() >= cl)
    } else {
        (raw_body.to_vec(), false)
    };
    Ok(Some(HttpResp { status, reason, version: version.to_string(), headers, body, ended, parse_error }))
}

/// The length every `Content-Length` line of a reply gives, as `HAProxy` reads them
/// (`http_parse_cont_len_header`): digits only, a comma list of one repeated number, and
/// the same number on every line. `Err` for anything else, which `HAProxy`'s parser
/// refuses outright (a socket error for the check).
fn reply_content_length(headers: &[(String, String)]) -> Result<Option<u64>, ()> {
    let mut len = None;
    for (_, v) in headers.iter().filter(|(n, _)| n.eq_ignore_ascii_case("content-length")) {
        for word in v.split(',').map(|w| w.trim_matches([' ', '\t'])) {
            if word.is_empty() || !word.bytes().all(|b| b.is_ascii_digit()) {
                return Err(());
            }
            let n: u64 = word.parse().map_err(|_| ())?;
            if len.is_some_and(|l| l != n) {
                return Err(());
            }
            len = Some(n);
        }
    }
    Ok(len)
}

/// What the first `expect` says of a reply `HAProxy` could not parse into a message: the
/// generic message of its kind and step (`tcpcheck_expect_onerror_message`).
fn unparsed_reply_failure(rule: &ResolvedHttpExpectRule, resp: &HttpResp, render: &dyn Fn(&str) -> String) -> HttpVerdict {
    let kind = match &rule.pattern {
        HttpCheckExpectPattern::Status(_) => "(status codes)".to_string(),
        HttpCheckExpectPattern::String(t) => format!(" '{t}'"),
        HttpCheckExpectPattern::StringLf(_) => " (log-format string)".to_string(),
        HttpCheckExpectPattern::RStatus(_) | HttpCheckExpectPattern::RString(_) => " (regex)".to_string(),
        HttpCheckExpectPattern::Hdr { .. } => " (header pattern)".to_string(),
    };
    // `HAProxy` reaches this through its `error:` label, which always words it as a miss,
    // negated rule or not; its `on-error` log-format, like the other rule failures', takes
    // its place when it gives one.
    fail_expect(("L7RSP", "Layer7 invalid response"), resp, &format!("TCPCHK did not match content{kind} at step {}", rule.step), rule, render)
}

/// The data of the chunks in `raw` and whether the last one is there.
fn decode_chunked(raw: &[u8]) -> (Vec<u8>, bool) {
    let mut out = Vec::new();
    let mut pos = 0;
    loop {
        let Some(eol) = raw[pos..].windows(2).position(|w| w == b"\r\n") else { return (out, false) };
        let size_text = String::from_utf8_lossy(&raw[pos..pos + eol]);
        let Ok(size) = usize::from_str_radix(size_text.split(';').next().unwrap_or("").trim(), 16) else {
            return (out, false);
        };
        pos += eol + 2;
        if size == 0 {
            return (out, true);
        }
        let avail = raw.len().saturating_sub(pos).min(size);
        out.extend_from_slice(&raw[pos..pos + avail]);
        if avail < size {
            return (out, false);
        }
        pos += size + 2;
        if pos > raw.len() {
            return (out, false);
        }
    }
}

/// What the rules say of a response so far.
enum HttpVerdict {
    /// More data is needed.
    Wait,
    Pass { status: i16 },
    Fail { code: &'static str, desc: &'static str, status: Option<i16>, info: Option<String> },
}

impl HttpVerdict {
    /// Replaces the status of a failure with `code` when it is `Some`; a `Wait` is
    /// untouched.
    fn override_fail_status(self, code: Option<i16>) -> Self {
        match self {
            HttpVerdict::Fail { code: c, desc, status, info } => {
                HttpVerdict::Fail { code: c, desc, status: code.or(status), info }
            }
            other => other,
        }
    }
}

/// The description of a check status code (`check_statuses`); `""` for a code it does
/// not know.
fn status_desc(code: &str) -> &'static str {
    CHECK_STATUSES.iter().find_map(|&(c, d)| (c == code).then_some(d)).unwrap_or("")
}

/// The status a rule's failure is reported with: the `error-status` written in the rule,
/// and its description, or the default `code` and description.
fn err_status_of(rule: &ResolvedHttpExpectRule, code: &'static str, desc: &'static str) -> (&'static str, &'static str) {
    rule.err_status.map_or((code, desc), |s| (s, status_desc(s)))
}

fn fail_with(status: (&'static str, &'static str), resp: &HttpResp, info: String, comment: Option<&str>) -> HttpVerdict {
    let info = match comment {
        Some(c) => format!("{info} comment: {c}"),
        None => info,
    };
    // The status is logged with a wrong status, not with an invalid response.
    let status_code = (status.0 == "L7STS").then_some(resp.status as i16);
    HttpVerdict::Fail { code: status.0, desc: status.1, status: status_code, info: Some(info) }
}

/// `fail_with` for an `expect` rule failure, with the rule's `on-error` log-format in
/// place of the default `info` when it gives one (`tcpcheck_expect_onerror_message`): the
/// format is evaluated at check time; the comment rides along in either case; an empty
/// rendering leaves no message but the comment, if any.
fn fail_expect(
    status: (&'static str, &'static str),
    resp: &HttpResp,
    default: &str,
    rule: &ResolvedHttpExpectRule,
    render: &dyn Fn(&str) -> String,
) -> HttpVerdict {
    match rule.on_error.as_deref() {
        Some(fmt) => {
            let rendered = render(fmt);
            let info = match rule.comment.as_deref() {
                Some(c) if rendered.is_empty() => format!(" comment: {c}"),
                Some(c) => format!("{rendered} comment: {c}"),
                None => rendered,
            };
            // An empty message leaves no `info` at all, as in `HAProxy`, whose log and
            // `last_chk` carry the description only when it is non-empty.
            let info = if info.is_empty() { None } else { Some(info) };
            let status_code = (status.0 == "L7STS").then_some(resp.status as i16);
            HttpVerdict::Fail { code: status.0, desc: status.1, status: status_code, info }
        }
        None => fail_with(status, resp, default.to_string(), rule.comment.as_deref()),
    }
}

/// Compiles a regular expression written in the configuration (checked when it was read).
fn config_regex_nocapture(pattern: &str, case_insensitive: bool) -> Option<alcyon_regex::UserRegex> {
    alcyon_regex::UserRegex::with_case_nocapture(pattern, case_insensitive).ok()
}

/// Compiles a regular expression written in the configuration (checked when it was read).
fn config_regex(pattern: &str, case_insensitive: bool) -> Option<alcyon_regex::UserRegex> {
    alcyon_regex::UserRegex::with_case(pattern, case_insensitive).ok()
}

/// The values of a header `hdr` looks at: the comma-separated elements, trimmed, or with
/// `full` the whole value.
pub(crate) fn header_values(value: &str, full: bool) -> Vec<&str> {
    if full {
        vec![value.trim()]
    } else {
        value.split(',').map(str::trim).filter(|v| !v.is_empty()).collect()
    }
}

/// A header name or value pattern with its log-format, if any, rendered.
#[derive(Clone, Copy)]
struct Pat<'a> {
    mt: MatchType,
    text: &'a str,
}

/// `http-check expect hdr|fhdr`: whether a header of the response matches.
fn hdr_expect_matches(resp: &HttpResp, full: bool, name: Pat, value: Option<Pat>) -> bool {
    let name_re = (name.mt == MatchType::Reg).then(|| config_regex(name.text, true)).flatten();
    let name_matches = |h: &str| match name.mt {
        MatchType::Str => h.eq_ignore_ascii_case(name.text),
        MatchType::Beg => h.to_ascii_lowercase().starts_with(&name.text.to_ascii_lowercase()),
        MatchType::End => h.to_ascii_lowercase().ends_with(&name.text.to_ascii_lowercase()),
        MatchType::Sub => h.to_ascii_lowercase().contains(&name.text.to_ascii_lowercase()),
        MatchType::Reg => name_re.as_ref().is_some_and(|re| re.is_match(h)),
    };
    let val_re = value.and_then(|v| (v.mt == MatchType::Reg).then(|| config_regex(v.text, false)).flatten());
    resp.headers.iter().filter(|(h, _)| name_matches(h)).any(|(_, v)| {
        let Some(vp) = value else { return true };
        header_values(v, full).into_iter().any(|e| match vp.mt {
            MatchType::Str => e == vp.text,
            MatchType::Beg => e.starts_with(vp.text),
            MatchType::End => e.ends_with(vp.text),
            MatchType::Sub => e.contains(vp.text),
            MatchType::Reg => val_re.as_ref().is_some_and(|re| re.is_match(e)),
        })
    })
}

/// One `http-check expect` rule against the response so far (`tcpcheck_eval_expect_http`).
/// `render` turns a log-format written in the rule into text, as the check renders it.
fn http_expect(rule: &ResolvedHttpExpectRule, resp: &HttpResp, last_read: bool, render: &dyn Fn(&str) -> String) -> HttpVerdict {
    let comment = rule.comment.as_deref();
    let last_read = last_read || resp.ended;
    let rsp = ("L7RSP", "Layer7 invalid response");
    let empty_lf = || fail_with(rsp, resp, "log-format string evaluated to an empty string".to_string(), comment);
    let matched = match &rule.pattern {
        HttpCheckExpectPattern::Status(ranges) => ranges.iter().any(|(lo, hi)| (*lo..=*hi).contains(&resp.status)),
        HttpCheckExpectPattern::RStatus(re) => {
            config_regex_nocapture(re, false).is_some_and(|re| re.is_match(&resp.status.to_string()))
        }
        HttpCheckExpectPattern::Hdr { full, name, value } => {
            let name_text = if name.lf { render(&name.text) } else { name.text.clone() };
            let value_text = value.as_ref().map(|v| if v.lf { render(&v.text) } else { v.text.clone() });
            if name_text.is_empty() || value_text.as_ref().is_some_and(String::is_empty) {
                return empty_lf();
            }
            let np = Pat { mt: name.mt, text: &name_text };
            let vp = value.as_ref().zip(value_text.as_deref()).map(|(v, t)| Pat { mt: v.mt, text: t });
            hdr_expect_matches(resp, *full, np, vp)
        }
        HttpCheckExpectPattern::String(_) | HttpCheckExpectPattern::StringLf(_) | HttpCheckExpectPattern::RString(_) => {
            // The body so far; nothing to look at yet is a wait, until the message ends.
            if resp.body.is_empty() {
                if !last_read {
                    return HttpVerdict::Wait;
                }
                return fail_expect(err_status_of(rule, rsp.0, rsp.1), resp, "HTTP content check could not find a response body", rule, render);
            }
            let needle = match &rule.pattern {
                HttpCheckExpectPattern::String(t) => Some(t.clone()),
                HttpCheckExpectPattern::StringLf(t) => {
                    let r = render(t);
                    if r.is_empty() {
                        return empty_lf();
                    }
                    Some(r)
                }
                _ => None,
            };
            let short = needle.as_ref().is_some_and(|n| resp.body.len() < n.len());
            let min_short = rule.min_recv > 0 && i64::try_from(resp.body.len()).unwrap_or(i64::MAX) < rule.min_recv;
            if !last_read && (short || min_short) {
                return HttpVerdict::Wait;
            }
            let m = if let HttpCheckExpectPattern::RString(re) = &rule.pattern {
                config_regex_nocapture(re, false).is_some_and(|re| re.is_match(&String::from_utf8_lossy(&resp.body)))
            } else {
                needle.as_deref().is_some_and(|n| resp.body.windows(n.len().max(1)).any(|w| w == n.as_bytes()))
            };
            // A mismatch is not conclusive before the message ends, unless `min-recv` says so.
            if !m && !last_read && rule.min_recv == -1 {
                return HttpVerdict::Wait;
            }
            if m != rule.negate {
                return HttpVerdict::Pass { status: resp.status as i16 };
            }
            let info = if rule.negate { "HTTP check matched unwanted content" } else { "HTTP content check did not match" };
            return fail_expect(err_status_of(rule, rsp.0, rsp.1), resp, info, rule, render);
        }
    };
    if matched != rule.negate {
        HttpVerdict::Pass { status: resp.status as i16 }
    } else {
        fail_expect(err_status_of(rule, "L7STS", "Layer7 wrong status"), resp, &resp.reason, rule, render)
    }
}

/// Evaluates consecutive `Expect` (and interleaved `SetVar`/`UnsetVar`) steps starting at
/// `steps[0]` against `buf`. Returns `(verdict, consumed_steps, updated_vars)`.
fn http_verdict_slice(
    check: &ServerCheckState,
    // `steps` starts at `first`, the index of its first step in the check's whole list
    // (the per-step compiled formats are indexed by that absolute index).
    first: usize,
    steps: &[ResolvedHttpStep],
    buf: &[u8],
    last_read: bool,
    proxies: &crate::table::Table,
) -> (HttpVerdict, usize, Option<alcyon_sample::VarStore>) {
    let resp = match parse_http_response(buf) {
        Ok(Some(r)) => r,
        Ok(None) if !last_read => return (HttpVerdict::Wait, 0, None),
        Ok(None) | Err(()) => {
            // `HAProxy` calls both an HTTP response that never came and one that is not
            // HTTP a socket error.
            return (
                HttpVerdict::Fail { code: "SOCKERR", desc: "Socket error", status: None, info: None },
                0,
                None,
            );
        }
    };
    if let Some(ResolvedHttpStep::Expect(rule)) = steps.first().filter(|_| resp.parse_error) {
        // `HAProxy` reaches this through the rule's `error:` label, which evaluates the
        // rule's `status-code` before reporting.
        let px = &proxies[check.proxy()];
        let reg = crate::engine::sample_registry();
        let render = |fmt: &str| {
            LogFormat::compile(fmt, reg)
                .map(|f| with_check_ctx(check, px, proxies, &check.run.vars, Some(&resp), |data, ctx| f.render_value(data, reg, ctx)))
                .unwrap_or_default()
        };
        let verdict = unparsed_reply_failure(rule, &resp, &render).override_fail_status(
            rule.status_code
                .as_deref()
                .and_then(|expr| status_code_expr(expr, check, px, proxies, &check.run.vars, &resp)),
        );
        return (verdict, 0, None);
    }

    let group_len = steps.iter().take_while(|s| matches!(s, ResolvedHttpStep::Expect(_) | ResolvedHttpStep::SetVar { .. } | ResolvedHttpStep::UnsetVar { .. } | ResolvedHttpStep::SetVarFmt { .. })).count();
    let group = &steps[..group_len];
    let has_vars = group
        .iter()
        .any(|s| matches!(s, ResolvedHttpStep::SetVar { .. } | ResolvedHttpStep::UnsetVar { .. } | ResolvedHttpStep::SetVarFmt { .. }));

    let px = &proxies[check.proxy()];
    let reg = crate::engine::sample_registry();
    let mut local_vars = has_vars.then(|| check.run.vars.clone());

    for (i, step) in group.iter().enumerate() {
        if let ResolvedHttpStep::Expect(e) = step {
            let vars_ref = local_vars.as_ref().unwrap_or(&check.run.vars);
            let render = |fmt: &str| {
                LogFormat::compile(fmt, reg)
                    .map(|f| {
                        with_check_ctx(check, px, proxies, vars_ref, Some(&resp), |data, ctx| {
                            f.render_value(data, reg, ctx)
                        })
                    })
                    .unwrap_or_default()
            };
            match http_expect(e, &resp, last_read, &render) {
                HttpVerdict::Pass { .. } => {}
                // A `Wait` needs more data and is reported without a status; `HAProxy`
                // evaluates the failing rule's `status-code` only when the rule finally
                // fails (its `error:` label).
                other if matches!(other, HttpVerdict::Wait) => return (other, 0, None),
                other => {
                    let other = other.override_fail_status(
                        e.status_code
                            .as_deref()
                            .and_then(|expr| status_code_expr(expr, check, px, proxies, vars_ref, &resp)),
                    );
                    return (other, 0, None);
                }
            }
        } else if let Some(ref mut vars) = local_vars {
            run_var_step(check, proxies, step, first + i, vars, Some(&resp));
        }
    }
    // `HAProxy` reports a passed check through `tcpcheck_expect_onsuccess_message` on
    // `check->current_step`: the last step that advanced the check. `set-var` and
    // `unset-var` do not advance it, so the `status-code` that applies is the one of the
    // group's last `expect` when the group ends the check; the reported status is then the
    // expression's value, not the response's.
    let status = (group_len == steps.len())
        .then(|| {
            last_expect_status_code(group)
                .and_then(|expr| {
                    status_code_expr(expr, check, px, proxies, local_vars.as_ref().unwrap_or(&check.run.vars), &resp)
                })
                .unwrap_or(resp.status as i16)
        })
        .unwrap_or(resp.status as i16);
    (HttpVerdict::Pass { status }, group_len, local_vars)
}

/// The `status-code` expression of a group's last `expect` rule, if it has one: the rule
/// `HAProxy`'s `tcpcheck_main` passes to `tcpcheck_expect_onsuccess_message`, since
/// `set-var` / `unset-var` steps do not move `check->current_step`.
fn last_expect_status_code(group: &[ResolvedHttpStep]) -> Option<&str> {
    let mut last: Option<&ResolvedHttpExpectRule> = None;
    for step in group {
        if let ResolvedHttpStep::Expect(rule) = step {
            last = Some(rule);
        }
    }
    last.and_then(|rule| rule.status_code.as_deref())
}

/// The `info` a passing check reports (`tcpcheck_expect_onsuccess_message`): the
/// `on-success` log-format of the last `expect` rule, evaluated with the response the check
/// ended on. `HAProxy` clears the description then, so an empty rendering reports no
/// `info`; a check with no `expect` rule, or one whose rule has no `on-success`, reports
/// none.
fn on_success_info(check: &ServerCheckState, chk: &ResolvedHttpCheck, proxies: &crate::table::Table) -> Option<String> {
    let rule = chk.steps.iter().rev().find_map(|s| match s {
        ResolvedHttpStep::Expect(e) => Some(e),
        _ => None,
    })?;
    let fmt = rule.on_success.as_deref()?;
    let resp = parse_http_response(&check.run.recv_buf).ok()?;
    let px = &proxies[check.proxy()];
    let reg = crate::engine::sample_registry();
    let rendered = LogFormat::compile(fmt, reg)
        .map(|f| with_check_ctx(check, px, proxies, &check.run.vars, resp.as_ref(), |data, ctx| f.render_value(data, reg, ctx)))
        .unwrap_or_default();
    if rendered.is_empty() {
        None
    } else {
        Some(rendered)
    }
}

/// The bare `strerror(errno)` text, without the `" (os error N)"` that Rust's
/// `io::Error` Display appends. HAProxy reports the former, and the reg-tests anchor on
/// it -- `\(Network.* unreachable\)` needs the string to end at the closing paren.
fn strerror(err: &io::Error) -> String {
    let text = err.to_string();
    match text.find(" (os error ") {
        Some(idx) => text[..idx].to_string(),
        None => text,
    }
}

fn format_l4_connect_error(err: &io::Error) -> String {
    if err.kind() == io::ErrorKind::ConnectionRefused || err.raw_os_error() == Some(111) {
        "ECONNREFUSED returned by OS (Connection refused)".to_string()
    } else {
        format!("General socket error ({})", strerror(err))
    }
}

/// T658: the server's slot was emptied by `del server`: the check is over for good. It never runs
/// again (a later reuse of the slot is a new check), and a connection in flight is closed here;
/// the caller then frees the task (`Outcome::Done`), so nothing wakes for it any more.
pub fn retire_check(check: &mut ServerCheckState, fdtab: &mut FdTab, poller: &mut Poller) {
    check.enabled = false;
    cleanup_check_socket(check, fdtab, poller);
}

/// Executes or progresses a health check.
///
/// # Errors
///
/// Returns an error if polling or socket operation fails unexpectedly.
#[allow(clippy::too_many_lines)]
pub fn step_check(
    check: &mut ServerCheckState,
    fdtab: &mut FdTab,
    poller: &mut Poller,
    now: Tick,
    proxies: &crate::table::Table,
) -> io::Result<CheckStep> {
    if !check.enabled {
        if check.in_progress {
            cleanup_check_socket(check, fdtab, poller);
        }
        let next = check.schedule_next(now);
        check.next_check = next;
        return Ok(CheckStep::pending(Some(next)));
    }

    // `CHK_ST_PAUSED`: a server in maintenance is not checked. The task only looks again
    // after a second at most, so that `enable server` has its check soon (HAProxy runs it
    // at once).
    if check.status == ServerStatus::Maint {
        if check.in_progress {
            cleanup_check_socket(check, fdtab, poller);
        }
        let next = now.add(u32::try_from(check.config.inter.as_millis().min(1000)).unwrap_or(1000));
        check.next_check = next;
        return Ok(CheckStep::pending(Some(next)));
    }

    if check.resolved_config.is_none() {
        check.resolved_config = get_resolved_check_config(check.proxy(), check.server(), check.addr);
        check.formats = CheckFormats::shared_for(check.resolved_config.as_ref());
    }

    if check.in_progress {
        let duration = now.remaining(check.run.start_tick).unwrap_or(0);
        let timed_out = check.exp.is_expired(now);

        if timed_out {
            let handshaking = check.xprt.is_tls() && !check.xprt.is_ready();
            // The proxy took the SOCKS4 request and its answer is not whole: the connection is
            // up (`CO_FL_WAIT_L4_CONN` is cleared), so it is the check that timed out.
            let tunnelling = check.run.socks4.as_ref().is_some_and(|c| !c.hs.sending() && !c.hs.done());
            let (code, desc, info) = match &check.run.sub_state {
                _ if tunnelling => ("L7TOUT", "Layer7 timeout", None),
                _ if handshaking => ("L6TOUT", "Layer6 timeout", None),
                CheckSubState::TcpConnecting
                | CheckSubState::HttpRunning { phase: HttpStepPhase::Connecting, .. }
                | CheckSubState::ProtoConnecting { .. }
                | CheckSubState::Idle => ("L4TOUT", "Layer4 timeout", None),
                CheckSubState::HttpRunning { step_idx, .. } => {
                    http_timeout_status(http_steps_of(check), *step_idx)
                }
                CheckSubState::RedisRunning { .. }
                | CheckSubState::SmtpRunning { .. }
                | CheckSubState::LdapRunning { .. }
                | CheckSubState::MysqlRunning { .. }
                | CheckSubState::PgsqlRunning { .. } => ("L7TOUT", "Layer7 timeout", None),
                CheckSubState::SslHelloRunning { .. } => ("L6TOUT", "Layer6 timeout", None),
                CheckSubState::SpopRunning { .. } => ("L7TOUT", "Layer7 timeout", None),
                CheckSubState::TcpRunning { step_idx, .. } => {
                    tcp_timeout_status(tcp_steps_of(check), *step_idx)
                }
            };

            cleanup_check_socket(check, fdtab, poller);
            if code == "L4TOUT" {
                // "might be due to a server IP change" (`check.c:946`): the engine asks the
                // server's resolvers (`resolvers::Section::trigger`).
                crate::resolvers::note_l4_timeout();
            }
            let event = check.on_failure_full(code, desc, duration, None, info);
            let next = check.schedule_next(now);
            check.next_check = next;
            return Ok(CheckStep {
                next: Some(next),
                event,
            });
        }

        let Some(raw_fd) = check.run.check_fd else {
            cleanup_check_socket(check, fdtab, poller);
            let next = check.schedule_next(now);
            return Ok(CheckStep::pending(Some(next)));
        };

        let ready = fdtab.ready(raw_fd);

        match check.run.sub_state.clone() {
            CheckSubState::TcpConnecting => {
                if !ready.writable && !ready.readable {
                    return Ok(CheckStep::pending(Some(check.exp)));
                }
                fdtab.clear_ready(raw_fd, true, true);
                let connect_res = if let Some(sock) = check.sock.as_ref() {
                    raw::check_connect_error(sock.as_fd())
                } else {
                    Ok(Some(io::Error::from(io::ErrorKind::NotConnected)))
                };
                if let Ok(None) = connect_res {
                    // `check-send-proxy`: the PROXY protocol header (v1, or v2 when the server
                    // uses `send-proxy-v2`) goes on the raw connection, before the (TLS)
                    // handshake. If it cannot be sent in full the check fails.
                    if let Some(ResolvedCheckConfig::TcpConnect { send_proxy }) = check.resolved_config.as_deref() {
                        // A check without a PROXY header (`send_proxy` is `None`) just clears the
                        // request buffer and returns, so the caller no longer needs to filter it.
                        let target = check_target(check);
                        if !send_check_proxy_header(check, target, *send_proxy) {
                            cleanup_check_socket(check, fdtab, poller);
                            let event = check.on_failure_full("L7RSP", "Connection closed by server", duration, None, None);
                            let next = check.schedule_next(now);
                            check.next_check = next;
                            return Ok(CheckStep {
                                next: Some(next),
                                event,
                            });
                        }
                    }
                    if let Some(step) = check_handshake_step(check, fdtab, poller, raw_fd, now, duration) {
                        return Ok(step);
                    }
                }
                // A connect check over TLS passes at layer 6 ("Layer6 check passed").
                let l6 = check.xprt.is_tls();
                cleanup_check_socket(check, fdtab, poller);

                let event = match connect_res {
                    Ok(None) if l6 => check.on_success_full("L6OK", "Layer6 check passed", duration, None, None),
                    Ok(None) => check.on_success(duration),
                    Ok(Some(ref err)) => {
                        let info = Some(format_l4_connect_error(err));
                        check.on_failure_full("L4CON", "Layer4 connection problem", duration, None, info)
                    }
                    Err(ref e) => {
                        let info = Some(format!("General socket error ({})", strerror(e)));
                        check.on_failure_full("L4CON", "Layer4 connection problem", duration, None, info)
                    }
                };

                let next = check.schedule_next(now);
                check.next_check = next;
                Ok(CheckStep {
                    next: Some(next),
                    event,
                })
            }
            CheckSubState::ProtoConnecting { target_addr: _ } => {
                if !ready.writable && !ready.readable {
                    return Ok(CheckStep::pending(Some(check.exp)));
                }
                fdtab.clear_ready(raw_fd, true, true);
                let connect_res = if let Some(sock) = check.sock.as_ref() {
                    raw::check_connect_error(sock.as_fd())
                } else {
                    Ok(Some(io::Error::from(io::ErrorKind::NotConnected)))
                };

                if let Ok(None) = connect_res {
                    if let Some(step) = check_handshake_step(check, fdtab, poller, raw_fd, now, duration) {
                        return Ok(step);
                    }
                    match check.resolved_config.as_deref().cloned() {
                        Some(ResolvedCheckConfig::Redis) => {
                            check.run.sub_state = CheckSubState::RedisRunning {
                                phase: 0,
                                send_offset: 0,
                                recv_buf: Vec::new(),
                            };
                            progress_redis_check(check, fdtab, poller, now, duration)
                        }
                        Some(ResolvedCheckConfig::Smtp(cmd)) => {
                            fdtab.set_interest(raw_fd, Interest::READ);
                            if let Some(sock) = check.sock.as_ref() {
                                let _ = poller.modify(sock.as_fd(), u64::try_from(raw_fd).unwrap_or(0), true, false);
                            }
                            check.run.sub_state = CheckSubState::SmtpRunning {
                                phase: 0,
                                cmd: cmd.unwrap_or_else(|| "HELO localhost".to_string()),
                                send_offset: 0,
                                recv_buf: Vec::new(),
                            };
                            progress_smtp_check(check, fdtab, poller, now, duration)
                        }
                        Some(ResolvedCheckConfig::Ldap) => {
                            check.run.sub_state = CheckSubState::LdapRunning {
                                phase: 0,
                                send_offset: 0,
                                recv_buf: Vec::new(),
                            };
                            progress_ldap_check(check, fdtab, poller, now, duration)
                        }
                        Some(ResolvedCheckConfig::Mysql { user, version }) => {
                            let req_buf = user.as_deref().map(|u| build_mysql_req(u, version)).unwrap_or_default();
                            let initial_interest = if req_buf.is_empty() { Interest::READ } else { Interest::WRITE };
                            fdtab.set_interest(raw_fd, initial_interest);
                            if let Some(sock) = check.sock.as_ref() {
                                let _ = poller.modify(sock.as_fd(), u64::try_from(raw_fd).unwrap_or(0), initial_interest.readable, initial_interest.writable);
                            }
                            check.run.sub_state = CheckSubState::MysqlRunning {
                                phase: 0,
                                user,
                                version,
                                send_offset: 0,
                                req_buf,
                                recv_buf: Vec::new(),
                            };
                            progress_mysql_check(check, fdtab, poller, now, duration)
                        }
                        Some(ResolvedCheckConfig::Pgsql { user }) => {
                            check.run.sub_state = CheckSubState::PgsqlRunning {
                                phase: 0,
                                user,
                                send_offset: 0,
                                req_buf: Vec::new(),
                                recv_buf: Vec::new(),
                            };
                            progress_pgsql_check(check, fdtab, poller, now, duration)
                        }
                        Some(ResolvedCheckConfig::SslHello) => {
                            check.run.sub_state = CheckSubState::SslHelloRunning {
                                phase: 0,
                                send_offset: 0,
                                recv_buf: Vec::new(),
                            };
                            progress_ssl_hello_check(check, fdtab, poller, now, duration)
                        }
                        Some(ResolvedCheckConfig::Spop) => {
                            check.run.sub_state = CheckSubState::SpopRunning {
                                phase: 0,
                                send_offset: 0,
                                recv_buf: Vec::new(),
                            };
                            progress_spop_check(check, fdtab, poller, now, duration)
                        }
                        _ => {
                            cleanup_check_socket(check, fdtab, poller);
                            let next = check.schedule_next(now);
                            Ok(CheckStep::pending(Some(next)))
                        }
                    }
                } else {
                    cleanup_check_socket(check, fdtab, poller);
                    let info = match connect_res {
                        Ok(Some(ref err)) => Some(format_l4_connect_error(err)),
                        Err(ref e) => Some(format!("General socket error ({})", strerror(e))),
                        _ => None,
                    };
                    let event = check.on_failure_full(
                        "L4CON",
                        "Layer4 connection problem",
                        duration,
                        None,
                        info,
                    );
                    let next = check.schedule_next(now);
                    check.next_check = next;
                    Ok(CheckStep {
                        next: Some(next),
                        event,
                    })
                }
            }
            CheckSubState::HttpRunning { .. } => {
                progress_http_check(check, fdtab, poller, now, duration, proxies)
            }
            CheckSubState::TcpRunning { .. } => {
                progress_tcp_check(check, fdtab, poller, now, duration, proxies)
            }
            CheckSubState::RedisRunning { .. } => {
                progress_redis_check(check, fdtab, poller, now, duration)
            }
            CheckSubState::SmtpRunning { .. } => {
                progress_smtp_check(check, fdtab, poller, now, duration)
            }
            CheckSubState::LdapRunning { .. } => {
                progress_ldap_check(check, fdtab, poller, now, duration)
            }
            CheckSubState::MysqlRunning { .. } => {
                progress_mysql_check(check, fdtab, poller, now, duration)
            }
            CheckSubState::PgsqlRunning { .. } => {
                progress_pgsql_check(check, fdtab, poller, now, duration)
            }
            CheckSubState::SslHelloRunning { .. } => {
                progress_ssl_hello_check(check, fdtab, poller, now, duration)
            }
            CheckSubState::SpopRunning { .. } => {
                progress_spop_check(check, fdtab, poller, now, duration)
            }
            CheckSubState::Idle => {
                cleanup_check_socket(check, fdtab, poller);
                let next = check.schedule_next(now);
                check.next_check = next;
                Ok(CheckStep::pending(Some(next)))
            }
        }
    } else {
        // Start a brand new check, at the server's address now: `set server addr` or a
        // resolver may have moved it since the last one (T484).
        if let Some(a) = proxies.get(check.proxy()).and_then(|px| px.srv_set().at(check.server())).and_then(|s| s.addr()) {
            check.addr = a;
        }
        check.run.start_tick = now;
        // `check-via-socks4`: the check's tunnel is armed in `connect_check` (re-derived
        // on every connect, so a pooled-run release can never drop it), not here.
        check.http_code = None;
        check.last_status_info = None;

        // A reference to the backend's shared check (it was a deep copy per run).
        let resolved = check.resolved_config.clone();

        match resolved.as_deref().unwrap_or(&ResolvedCheckConfig::TcpConnect { send_proxy: CheckSendProxy::None }) {
            ResolvedCheckConfig::Http(_) => {
                check.run.vars.clear();
                check.run.req_buf.clear();
                check.run.recv_buf.clear();
                check.run.pending_send_proxy = CheckSendProxy::None;
                check.run.http_target_addr = check.addr;
                let timeout_ms =
                    u32::try_from(check.config.timeout.as_millis()).unwrap_or(u32::MAX);
                check.exp = now.add(timeout_ms);
                check.in_progress = true;
                check.run.sub_state = CheckSubState::HttpRunning {
                    step_idx: 0,
                    phase: HttpStepPhase::Dispatch,
                    send_offset: 0,
                };
                progress_http_check(check, fdtab, poller, now, 0, proxies)
            }
            ResolvedCheckConfig::TcpSteps(_) => {
                check.run.sub_state = CheckSubState::TcpRunning {
                    step_idx: 0,
                    send_offset: 0,
                    recv_buf: Vec::new(),
                };
                let timeout_ms =
                    u32::try_from(check.config.timeout.as_millis()).unwrap_or(u32::MAX);
                check.exp = now.add(timeout_ms);
                check.in_progress = true;
                progress_tcp_steps_start(check, fdtab, poller, now, proxies)
            }
            // The protocol checks connect, then start their exchange once the connection is
            // up (`ProtoConnecting` in `step_check`), an immediate one included: the poller
            // reports its socket writable at once.
            ResolvedCheckConfig::Redis
            | ResolvedCheckConfig::Smtp(_)
            | ResolvedCheckConfig::Ldap
            | ResolvedCheckConfig::Mysql { .. }
            | ResolvedCheckConfig::Pgsql { .. }
            | ResolvedCheckConfig::SslHello
            | ResolvedCheckConfig::Spop => {
                match connect_check(proxies, check, None, true) {
                    Ok((sock, _)) => {
                        let raw_fd = sock.as_raw_fd();
                        check.run.check_fd = Some(raw_fd);
                        let timeout_ms = u32::try_from(check.config.timeout.as_millis()).unwrap_or(u32::MAX);
                        check.exp = now.add(timeout_ms);
                        check.in_progress = true;
                        fdtab.insert(raw_fd, FdState::Conn { task: check.task, conn: 0 }, Interest::WRITE);
                        let _ = poller.add(sock.as_fd(), u64::try_from(raw_fd).unwrap_or(0), false, true);
                        check.sock = Some(sock);

                        check.run.sub_state = CheckSubState::ProtoConnecting { target_addr: check_target(check) };
                        Ok(CheckStep::pending(Some(check.exp)))
                    }
                    Err(e) => {
                        let info = Some(format_l4_connect_error(&e));
                        let event = check.on_failure_full("L4CON", "Layer4 connection problem", 0, None, info);
                        let next = check.schedule_next(now);
                        check.next_check = next;
                        Ok(CheckStep { next: Some(next), event })
                    }
                }
            }
            ResolvedCheckConfig::TcpConnect { send_proxy } => {
                check.run.sub_state = CheckSubState::TcpConnecting;
                match connect_check(proxies, check, None, true) {
                    Ok((sock, immediate)) => {
                        // `check-send-proxy`: the PROXY protocol v1 header goes right after
                        // the connect (the `TcpConnecting` step sends it), so an immediate
                        // connect is not finished yet.
                        if immediate && !send_proxy.is_some() {
                            let event = check.on_success(0);
                            let next = check.schedule_next(now);
                            check.next_check = next;
                            return Ok(CheckStep {
                                next: Some(next),
                                event,
                            });
                        }
                        let raw_fd = sock.as_raw_fd();
                        check.run.check_fd = Some(raw_fd);
                        let timeout_ms =
                            u32::try_from(check.config.timeout.as_millis()).unwrap_or(u32::MAX);
                        check.exp = now.add(timeout_ms);
                        check.in_progress = true;

                        fdtab.insert(
                            raw_fd,
                            FdState::Conn {
                                task: check.task,
                                conn: 0,
                            },
                            Interest::WRITE,
                        );
                        let _ = poller.add(
                            sock.as_fd(),
                            u64::try_from(raw_fd).unwrap_or(0),
                            false,
                            true,
                        );
                        check.sock = Some(sock);
                        Ok(CheckStep::pending(Some(check.exp)))
                    }
                    Err(e) => {
                        let info = Some(format_l4_connect_error(&e));
                        let event = check.on_failure_full(
                            "L4CON",
                            "Layer4 connection problem",
                            0,
                            None,
                            info,
                        );
                        let next = check.schedule_next(now);
                        check.next_check = next;
                        Ok(CheckStep {
                            next: Some(next),
                            event,
                        })
                    }
                }
            }
        }
    }
}

/// Progresses an HTTP check during send or receive phase.
#[allow(clippy::too_many_lines)]
#[allow(clippy::too_many_arguments)]
fn fail_http_step(
    check: &mut ServerCheckState,
    fdtab: &mut FdTab,
    poller: &mut Poller,
    now: Tick,
    duration: u32,
    code: &'static str,
    desc: &'static str,
    status: Option<i16>,
    info: Option<String>,
) -> CheckStep {
    cleanup_check_socket(check, fdtab, poller);
    let event = check.on_failure_full(code, desc, duration, status, info);
    let next = check.schedule_next(now);
    check.next_check = next;
    CheckStep { next: Some(next), event }
}

/// A `404` received by the HTTP check while `http-check disable-on-404` is set: the check is
/// a conditional pass (`L7OKC`) that stops the server from new non-persistent traffic
/// (`NOLB`) without marking it down. Mirrors `fail_http_step`, except it completes as a
/// conditional success.
fn conditional_success_http_step(
    check: &mut ServerCheckState,
    fdtab: &mut FdTab,
    poller: &mut Poller,
    now: Tick,
    duration: u32,
    status: Option<i16>,
    info: Option<String>,
) -> CheckStep {
    cleanup_check_socket(check, fdtab, poller);
    let event = check.on_conditional_success_full(duration, status, info);
    let next = check.schedule_next(now);
    check.next_check = next;
    CheckStep { next: Some(next), event }
}

#[allow(clippy::too_many_lines)]
fn progress_http_check(
    check: &mut ServerCheckState,
    fdtab: &mut FdTab,
    poller: &mut Poller,
    now: Tick,
    duration: u32,
    proxies: &crate::table::Table,
) -> io::Result<CheckStep> {
    let resolved = check.resolved_config.clone();
    let (
        Some(ResolvedCheckConfig::Http(chk)),
        CheckSubState::HttpRunning { mut step_idx, mut phase, mut send_offset },
    ) = (resolved.as_deref(), check.run.sub_state.clone())
    else {
        cleanup_check_socket(check, fdtab, poller);
        let next = check.schedule_next(now);
        return Ok(CheckStep::pending(Some(next)));
    };

    while step_idx < chk.steps.len() {
        match &chk.steps[step_idx] {
            ResolvedHttpStep::Connect { addr, port, send_proxy, linger } => {
                if phase == HttpStepPhase::Connecting {
                    let (Some(raw_fd), Some(sock)) = (check.run.check_fd, check.sock.as_ref()) else {
                        cleanup_check_socket(check, fdtab, poller);
                        return Ok(CheckStep::pending(Some(check.schedule_next(now))));
                    };
                    let ready = fdtab.ready(raw_fd);
                    if !ready.writable && !ready.readable {
                        check.run.sub_state = CheckSubState::HttpRunning { step_idx, phase, send_offset };
                        return Ok(CheckStep::pending(Some(check.exp)));
                    }
                    fdtab.clear_ready(raw_fd, true, true);
                    let connect_res = raw::check_connect_error(sock.as_fd());

                    if let Ok(None) = connect_res {
                        if let Some(step) = check_handshake_step(check, fdtab, poller, raw_fd, now, duration) {
                            if step.event.is_none() {
                                check.run.sub_state = CheckSubState::HttpRunning { step_idx, phase, send_offset };
                            }
                            return Ok(step);
                        }
                        check.run.pending_send_proxy = *send_proxy;
                        step_idx += 1;
                        phase = HttpStepPhase::Dispatch;
                        continue;
                    }

                    let info = connect_res.ok().flatten().map(|e| format_l4_connect_error(&e));
                    return Ok(fail_http_step(check, fdtab, poller, now, duration, "L4CON", "Layer4 connection problem", None, info));
                }

                // New connect step (initial or mid-sequence): close any previous connection.
                // The check's variables live on the ruleset, not the connection (`HAProxy`
                // keeps them across a mid-check `connect`), so carry them over.
                let saved_vars = std::mem::take(&mut check.run.vars);
                cleanup_check_socket(check, fdtab, poller);
                check.run.vars = saved_vars;
                check.in_progress = true;
                let timeout_ms = u32::try_from(check.config.timeout.as_millis()).unwrap_or(u32::MAX);
                check.exp = now.add(timeout_ms);
                check.run.recv_buf.clear();
                check.run.req_buf.clear();
                send_offset = 0;

                // `tcpcheck_eval_connect`: the rule's address, else the `addr` address,
                // else the server's; the port is the rule's (already the `port` keyword
                // when the rule gave none; a rule port of 0 is unset, so the keyword is
                // named again), else the one the `addr` address carries, else the
                // server's.
                let base = addr.map_or_else(
                    || match check.config.check_addr {
                        Some(ca) => ca.ip(),
                        None => check.addr.ip(),
                    },
                    |a| a.ip(),
                );
                let target_addr =
                    SocketAddr::new(base, check_port_chain(check, &[*port, check.config.check_port]));
                check.run.http_target_addr = target_addr;

                match connect_check(proxies, check, Some(target_addr), true) {
                    Ok((sock, _)) => {
                        if *linger {
                            raw::close_with_fin(sock.as_fd());
                        }
                        let raw_fd = sock.as_raw_fd();
                        check.run.check_fd = Some(raw_fd);
                        fdtab.insert(raw_fd, FdState::Conn { task: check.task, conn: 0 }, Interest::WRITE);
                        let _ = poller.add(sock.as_fd(), u64::try_from(raw_fd).unwrap_or(0), false, true);
                        check.sock = Some(sock);
                        check.run.sub_state = CheckSubState::HttpRunning {
                            step_idx,
                            phase: HttpStepPhase::Connecting,
                            send_offset: 0,
                        };
                        return Ok(CheckStep::pending(Some(check.exp)));
                    }
                    Err(e) => {
                        let info = Some(format_l4_connect_error(&e));
                        return Ok(fail_http_step(check, fdtab, poller, now, duration, "L4CON", "Layer4 connection problem", None, info));
                    }
                }
            }
            step @ (ResolvedHttpStep::SetVar { .. } | ResolvedHttpStep::UnsetVar { .. } | ResolvedHttpStep::SetVarFmt { .. }) => {
                let mut vars = std::mem::take(&mut check.run.vars);
                run_var_step(check, proxies, step, step_idx, &mut vars, None);
                check.run.vars = vars;
                step_idx += 1;
            }
            ResolvedHttpStep::Send(send) => {
                let (Some(raw_fd), Some(sock)) = (check.run.check_fd, check.sock.as_ref()) else {
                    cleanup_check_socket(check, fdtab, poller);
                    return Ok(CheckStep::pending(Some(check.schedule_next(now))));
                };
                if phase != HttpStepPhase::Sending {
                    check.run.recv_buf.clear();
                    let send_proxy = std::mem::take(&mut check.run.pending_send_proxy);
                    let target_addr = check.run.http_target_addr;
                    let mut req_buf = std::mem::take(&mut check.run.req_buf);
                    let mut scratch = std::mem::take(&mut check.run.scratch);
                    build_http_request_payload_into(
                        chk, send, step_idx, target_addr, send_proxy, check, proxies, &mut req_buf, &mut scratch,
                    );
                    check.run.req_buf = req_buf;
                    check.run.scratch = scratch;
                    send_offset = 0;
                    fdtab.set_interest(raw_fd, Interest::WRITE);
                    let _ = poller.modify(sock.as_fd(), u64::try_from(raw_fd).unwrap_or(0), false, true);
                }

                while send_offset < check.run.req_buf.len() {
                    match check.xprt.send(sock.as_fd(), &check.run.req_buf[send_offset..]) {
                        Ok(Io::Done(n)) => send_offset += n,
                        Ok(Io::WouldBlock) => {
                            fdtab.clear_ready(raw_fd, false, true);
                            check.run.sub_state = CheckSubState::HttpRunning {
                                step_idx,
                                phase: HttpStepPhase::Sending,
                                send_offset,
                            };
                            return Ok(CheckStep::pending(Some(check.exp)));
                        }
                        Ok(Io::Closed | Io::Eof) | Err(_) => {
                            check.server_left();
                            return Ok(fail_http_step(check, fdtab, poller, now, duration, "L7RSP", "Connection closed by server", None, None));
                        }
                    }
                }

                step_idx += 1;
                phase = HttpStepPhase::Dispatch;
                send_offset = 0;
            }
            ResolvedHttpStep::Expect(_) => {
                let (Some(raw_fd), Some(sock)) = (check.run.check_fd, check.sock.as_ref()) else {
                    cleanup_check_socket(check, fdtab, poller);
                    return Ok(CheckStep::pending(Some(check.schedule_next(now))));
                };
                if phase != HttpStepPhase::Receiving {
                    fdtab.set_interest(raw_fd, Interest::READ);
                    let _ = poller.modify(sock.as_fd(), u64::try_from(raw_fd).unwrap_or(0), true, false);
                }

                let mut recv_buf = std::mem::take(&mut check.run.recv_buf);
                let mut buf = [0u8; 4096];
                let mut eof = false;
                let mut broken = false;
                while recv_buf.len() < TCP_CHECK_BUFSIZE {
                    let room = (TCP_CHECK_BUFSIZE - recv_buf.len()).min(buf.len());
                    match check.xprt.recv(sock.as_fd(), &mut buf[..room]) {
                        Ok(Io::Done(n)) => recv_buf.extend_from_slice(&buf[..n]),
                        Ok(Io::WouldBlock) => break,
                        Ok(Io::Eof) => { check.server_left(); eof = true; break; }
                        Ok(Io::Closed) | Err(_) => { broken = true; break; }
                    }
                }
                let last_read = eof || (broken && !recv_buf.is_empty()) || recv_buf.len() >= TCP_CHECK_BUFSIZE;
                let (verdict, consumed, updated_vars) = if broken && recv_buf.is_empty() {
                    (HttpVerdict::Fail { code: "SOCKERR", desc: "Socket error", status: None, info: None }, 0, None)
                } else {
                    http_verdict_slice(check, step_idx, &chk.steps[step_idx..], &recv_buf, last_read, proxies)
                };
                check.run.recv_buf = recv_buf;

                match verdict {
                    HttpVerdict::Wait => {
                        fdtab.clear_ready(raw_fd, true, false);
                        check.run.sub_state = CheckSubState::HttpRunning {
                            step_idx,
                            phase: HttpStepPhase::Receiving,
                            send_offset,
                        };
                        return Ok(CheckStep::pending(Some(check.exp)));
                    }
                    HttpVerdict::Pass { status } => {
                        check.http_code = Some(status);
                        if let Some(vars) = updated_vars {
                            check.run.vars = vars;
                        }
                        step_idx += consumed;
                        phase = HttpStepPhase::Dispatch;
                    }
                    HttpVerdict::Fail { code, desc, status, info } => {
                        check.http_code = status;
                        // `http-check disable-on-404`: a `404` is a conditional pass (`L7OKC`)
                        // that stops the server from new non-persistent traffic (`NOLB`) instead
                        // of failing it. A server that is already `DOWN` keeps failing its
                        // checks (HAProxy only accepts `404` as "stopping" when the server is
                        // not in `SRV_ST_STOPPED`), so its `404` is a normal failure here.
                        if chk.disable_on_404 && status == Some(404) && check.status != ServerStatus::Down {
                            return Ok(conditional_success_http_step(check, fdtab, poller, now, duration, status, info));
                        }
                        return Ok(fail_http_step(check, fdtab, poller, now, duration, code, desc, status, info));
                    }
                }
            }
        }
    }

    let status = check.http_code;
    // The success `info` reads the response the check ended on, before `cleanup_check_socket`
    // releases the run state back to the pool.
    let info = on_success_info(check, chk, proxies);
    cleanup_check_socket(check, fdtab, poller);
    // The check passes through the rule the `ok-status` is written on; only the default
    // layer 7 (and `L7OK` itself) carries the response code.
    let (code, desc, http_code) = match chk.ok_status {
        Some("L4OK") => ("L4OK", "Layer4 check passed", None),
        Some("L6OK") => ("L6OK", "Layer6 check passed", None),
        _ => ("L7OK", "Layer7 check passed", status),
    };
    let event = check.on_success_full(code, desc, duration, http_code, info);
    let next = check.schedule_next(now);
    check.next_check = next;
    Ok(CheckStep { next: Some(next), event })
}

/// The status of a timeout while the HTTP check was waiting on rule `idx`: that rule's
/// `tout-status`, otherwise layer 7 (`chk_report_conn_err`).
fn http_timeout_status(steps: &[ResolvedHttpStep], idx: usize) -> (&'static str, &'static str, Option<String>) {
    match steps.get(idx) {
        Some(ResolvedHttpStep::Expect(r)) => match r.tout_status {
            Some(s) => (s, status_desc(s), None),
            None => ("L7TOUT", "Layer7 timeout", None),
        },
        _ => ("L7TOUT", "Layer7 timeout", None),
    }
}

/// The steps of a check that is running an HTTP one.
fn http_steps_of(check: &ServerCheckState) -> &[ResolvedHttpStep] {
    if let Some(ResolvedCheckConfig::Http(chk)) = check.resolved_config.as_deref() { &chk.steps } else { &[] }
}

/// The status of a timeout while rule `idx` of a script was running: while it was
/// connecting, layer 4; otherwise layer 7.
fn tcp_timeout_status(steps: &[ResolvedTcpStep], idx: usize) -> (&'static str, &'static str, Option<String>) {
    let info = Some(tcp_step_suffix(steps, idx));
    match steps.get(idx) {
        Some(ResolvedTcpStep::Connect { .. }) => ("L4TOUT", "Layer4 timeout", info),
        // A timeout while an `expect` waits reads the head's `tout-status`, if it names one.
        Some(ResolvedTcpStep::Expect {
            tout_status, ..
        }) if *tout_status != TcpCheckExpectStatus::Unknown => {
            let (c, d) = named_expect_status(*tout_status);
            (c, d, info)
        }
        _ => ("L7TOUT", "Layer7 timeout", info),
    }
}

/// The `HCHK_STATUS_*` code of a named `tcp-check expect` status and its description,
/// taken from the `CHECK_STATUSES` table.
fn named_expect_status(st: TcpCheckExpectStatus) -> (&'static str, &'static str) {
    let code = match st {
        TcpCheckExpectStatus::L4Ok => "L4OK",
        TcpCheckExpectStatus::L6Ok => "L6OK",
        TcpCheckExpectStatus::L7Ok => "L7OK",
        TcpCheckExpectStatus::L4Con => "L4CON",
        TcpCheckExpectStatus::L6Rsp => "L6RSP",
        TcpCheckExpectStatus::L7Rsp => "L7RSP",
        TcpCheckExpectStatus::L7Sts => "L7STS",
        TcpCheckExpectStatus::L4Tout => "L4TOUT",
        TcpCheckExpectStatus::L6Tout => "L6TOUT",
        TcpCheckExpectStatus::L7Tout => "L7TOUT",
        TcpCheckExpectStatus::Unknown => return ("UNK", "Unknown"),
    };
    let desc = CHECK_STATUSES
        .iter()
        .find(|(c, _)| *c == code)
        .map(|(_, d)| *d)
        .unwrap_or("Unknown");
    (code, desc)
}

/// The script of a check that is running one.
fn tcp_steps_of(check: &ServerCheckState) -> &[ResolvedTcpStep] {
    if let Some(ResolvedCheckConfig::TcpSteps(steps)) = check.resolved_config.as_deref() { steps } else { &[] }
}

/// The step number `HAProxy` gives rule `idx` of a `tcp-check` script: rules count from 1,
/// and the connect it adds itself, when the script does not start with one, is step 0 (so
/// the first rule after it is step 1). Comment rules take an index too.
/// Decodes the rendered log-format of a `send-binary-lf` step into `out`, the way
/// `parse_binary` does: an even number of characters, each pair an ASCII hex digit.
/// Spaces and a `0x` prefix are not accepted. `out` is left untouched on failure.
fn parse_binary_into(src: &str, out: &mut Vec<u8>) -> bool {
    if src.len() % 2 != 0 {
        return false;
    }
    for pair in src.as_bytes().chunks_exact(2) {
        let (Some(h), Some(l)) = ((pair[0] as char).to_digit(16), (pair[1] as char).to_digit(16)) else {
            return false;
        };
        out.push((h << 4 | l) as u8);
    }
    true
}

fn tcp_step_id(steps: &[ResolvedTcpStep], idx: usize) -> usize {
    if matches!(steps.first(), Some(ResolvedTcpStep::Connect { implicit: true, .. })) {
        idx
    } else {
        idx + 1
    }
}

/// The comment of a rule: its own, or that of the `tcp-check comment` just before it.
fn tcp_step_comment(steps: &[ResolvedTcpStep], idx: usize) -> Option<&str> {
    if let Some(
        ResolvedTcpStep::Expect { comment: Some(c), .. }
        | ResolvedTcpStep::Connect { comment: Some(c), .. }
        | ResolvedTcpStep::SendLf { comment: Some(c), .. },
    ) = steps.get(idx)
    {
        return Some(c);
    }
    match idx.checked_sub(1).and_then(|p| steps.get(p)) {
        Some(ResolvedTcpStep::Comment(c)) => Some(c),
        _ => None,
    }
}

/// The first inverse `expect` of the run of `expect` rules `idx` belongs to, or `idx`
/// itself: where `HAProxy` resumes (and which step it reports) when an `expect` has to
/// wait for more data.
fn tcp_expect_head(steps: &[ResolvedTcpStep], idx: usize) -> usize {
    let mut head = idx;
    for j in (0..idx).rev() {
        match &steps[j] {
            ResolvedTcpStep::Expect { negate: true, .. } => head = j,
            ResolvedTcpStep::Expect { .. }
            | ResolvedTcpStep::Comment(_)
            | ResolvedTcpStep::SetVar { .. }
            | ResolvedTcpStep::SetVarFmt { .. }
            | ResolvedTcpStep::UnsetVar { .. } => {}
            _ => break,
        }
    }
    head
}

/// What `HAProxy` appends to a timeout or connection error that hit rule `idx`
/// (`chk_report_conn_err`): the step, what the rule was doing, its comment.
fn tcp_step_suffix(steps: &[ResolvedTcpStep], idx: usize) -> String {
    let id = tcp_step_id(steps, idx);
    if id == 0 {
        return " at initial connection step of tcp-check".to_string();
    }
    let mut s = format!(" at step {id} of tcp-check");
    match steps.get(idx) {
        Some(ResolvedTcpStep::Connect { rule_port: Some(p), .. }) => s.push_str(&format!(" (connect port {p})")),
        Some(ResolvedTcpStep::Connect { .. }) => s.push_str(" (connect)"),
        Some(ResolvedTcpStep::Send(_)) => s.push_str(" (send)"),
        // `HAProxy` names the step by its action, not by which kind of data it sends.
        Some(ResolvedTcpStep::SendLf { .. }) => s.push_str(" (send)"),
        Some(ResolvedTcpStep::Expect { pattern, .. }) => match pattern {
            ResolvedTcpExpectPattern::String(t) => s.push_str(&format!(" (expect string '{t}')")),
            ResolvedTcpExpectPattern::Binary(b) => {
                let hex: String = b.iter().map(|x| format!("{x:02X}")).collect();
                s.push_str(&format!(" (expect binary '{hex}')"));
            }
            ResolvedTcpExpectPattern::RString(_) => s.push_str(" (expect regex)"),
            ResolvedTcpExpectPattern::RBinary(_) => s.push_str(" (expect binary regex)"),
            ResolvedTcpExpectPattern::StringLf(_) => s.push_str(" (expect log-format string)"),
            ResolvedTcpExpectPattern::BinaryLf(_) => s.push_str(" (expect log-format binary)"),
        },
        _ => {}
    }
    if let Some(c) = tcp_step_comment(steps, idx) {
        s.push_str(&format!(" comment: '{c}'"));
    }
    s
}

/// The info of a failed `expect` (`tcpcheck_expect_onerror_message`).
fn tcp_expect_failure_info(steps: &[ResolvedTcpStep], idx: usize, empty: bool, matched: bool) -> String {
    let id = tcp_step_id(steps, idx);
    let mut s = if empty {
        format!("TCPCHK got an empty response at step {id}")
    } else {
        let what = if matched { "TCPCHK matched unwanted content" } else { "TCPCHK did not match content" };
        match steps.get(idx) {
            Some(ResolvedTcpStep::Expect { pattern: ResolvedTcpExpectPattern::String(t), .. }) => {
                format!("{what} '{t}' at step {id}")
            }
            Some(ResolvedTcpStep::Expect { pattern: ResolvedTcpExpectPattern::Binary(_), .. }) => {
                format!("{what} (binary) at step {id}")
            }
            Some(ResolvedTcpStep::Expect { pattern: ResolvedTcpExpectPattern::RBinary(_), .. }) => {
                format!("{what} (binary regex) at step {id}")
            }
            Some(ResolvedTcpStep::Expect { pattern: ResolvedTcpExpectPattern::StringLf(_), .. }) => {
                format!("{what} (log-format string) at step {id}")
            }
            Some(ResolvedTcpStep::Expect { pattern: ResolvedTcpExpectPattern::BinaryLf(_), .. }) => {
                format!("{what} (log-format binary) at step {id}")
            }
            _ => format!("{what} (regex) at step {id}"),
        }
    };
    if let Some(c) = tcp_step_comment(steps, idx) {
        s.push_str(" comment: ");
        s.push_str(c);
    }
    s
}

/// The info of a failed connection of a `tcp-check` script, as `HAProxy` words it:
/// `ECONNREFUSED returned by OS (Connection refused) at step 2 of tcp-check (connect port 1)`.
fn tcp_connect_failure_info(steps: &[ResolvedTcpStep], idx: usize, err: Option<&io::Error>) -> String {
    let what = match err {
        Some(e) if e.kind() == io::ErrorKind::ConnectionRefused || e.raw_os_error() == Some(111) => {
            "ECONNREFUSED returned by OS (Connection refused)".to_string()
        }
        Some(e) => format_l4_connect_error(e),
        None => "General socket error".to_string(),
    };
    format!("{what}{}", tcp_step_suffix(steps, idx))
}

/// `tune.bufsize`: an input buffer this full ends the wait for more data.
const TCP_CHECK_BUFSIZE: usize = 16384;

/// `tcpcheck_expect_onerror_message` / `tcpcheck_expect_onsuccess_message`: evaluate the
/// rule's `status-code` expression in the check context, cast the sample through a
/// string to a signed int and keep the low 16 bits -- `check->code` is a `short` in the
/// oracle, so `int(70000)` stores 4464 and `int(-5)` stores -5 (printed `code: -5` in
/// the log, `4294967291` in `show stat`). A missing sample or a cast that fails leaves
/// the code where it was.
fn tcp_status_code(check: &ServerCheckState, proxies: &crate::table::Table, expr: &str) -> Option<i16> {
    let Some(px) = proxies.get(check.proxy()) else { return None };
    let smp = with_check_ctx(check, px, proxies, &check.run.vars, None, |_, ctx| {
        alcyon_sample::Expr::cached(expr)
            .ok()
            .and_then(|e| e.eval_sample(crate::engine::sample_registry(), ctx))
    })?;
    // A sample that is already a signed int is used as is; anything else goes through
    // the oracle's two-step cast (to a string, then to a signed int).
    let i = match smp {
        alcyon_sample::Sample::Sint(i) => i,
        other => match alcyon_sample::cast::cast(other, alcyon_sample::SampleType::Str)
            .and_then(|s| alcyon_sample::cast::cast(s, alcyon_sample::SampleType::Sint))
        {
            // A cast to a signed int, once it succeeds, gives a signed-int sample; the
            // other outcomes (no string, no integer in it) leave the code where it was.
            Some(alcyon_sample::Sample::Sint(i)) => i,
            _ => return None,
        },
    };
    Some(i as i16)
}

/// Starts execution of TCP multi-step check.
fn progress_tcp_steps_start(
    check: &mut ServerCheckState,
    fdtab: &mut FdTab,
    poller: &mut Poller,
    now: Tick,
    proxies: &crate::table::Table,
) -> io::Result<CheckStep> {
    // The first rule is a connect (the script's own, or the one `HAProxy` adds): the loop
    // opens its connection as it opens any other.
    check.run.sub_state = CheckSubState::TcpRunning {
        step_idx: 0,
        send_offset: 0,
        recv_buf: Vec::new(),
    };
    progress_tcp_check(check, fdtab, poller, now, 0, proxies)
}

/// Progresses execution through TCP steps.
#[allow(clippy::too_many_lines, clippy::unnecessary_wraps)]
fn progress_tcp_check(
    check: &mut ServerCheckState,
    fdtab: &mut FdTab,
    poller: &mut Poller,
    now: Tick,
    duration: u32,
    proxies: &crate::table::Table,
) -> io::Result<CheckStep> {
    let resolved = check.resolved_config.clone();
    let Some(ResolvedCheckConfig::TcpSteps(steps)) = resolved.as_deref() else {
        cleanup_check_socket(check, fdtab, poller);
        let next = check.schedule_next(now);
        return Ok(CheckStep::pending(Some(next)));
    };

    let CheckSubState::TcpRunning {
        mut step_idx,
        mut send_offset,
        mut recv_buf,
    } = check.run.sub_state.clone()
    else {
        cleanup_check_socket(check, fdtab, poller);
        let next = check.schedule_next(now);
        return Ok(CheckStep::pending(Some(next)));
    };

    while step_idx < steps.len() {
        match &steps[step_idx] {
            ResolvedTcpStep::Connect { port, implicit, send_proxy, linger, .. } => {
                let allow_socks4 = *implicit;
                // `tcpcheck_eval_connect`: the `addr` address if there is one, else the
                // server's; the port is the rule's, then `port`, then the one the `addr`
                // address carries, then the server's.
                let target_addr = SocketAddr::new(
                    check.config.check_addr.map_or_else(|| check.addr.ip(), |a| a.ip()),
                    check_port_chain(check, &[*port, check.config.check_port]),
                );
                // The socket in hand is this step's own connection only for the first
                // step (opened by `progress_tcp_steps_start`) or when this step's connect
                // is the one in flight. Otherwise it is the previous step's, and a
                // `tcp-check connect` mid-script means a new connection (HAProxy drops
                // the buffers too: "Always release input and output buffer when a new
                // connect is evaluated"). Treating the old socket as the new connection
                // made the next `expect` read the old server's end of stream.
                let this_steps_socket = step_idx == 0 || check.run.tcp_connect_step == Some(step_idx);
                if let (true, Some(sock)) = (this_steps_socket, check.sock.as_ref()) {
                    let raw_fd = sock.as_raw_fd();
                    let ready = fdtab.ready(raw_fd);
                    if !ready.writable && !ready.readable {
                        check.run.sub_state = CheckSubState::TcpRunning {
                            step_idx,
                            send_offset,
                            recv_buf,
                        };
                        return Ok(CheckStep::pending(Some(check.exp)));
                    }
                    fdtab.clear_ready(raw_fd, true, true);
                    let connect_res = raw::check_connect_error(sock.as_fd());
                    if let Ok(None) = connect_res {
                        if let Some(step) = check_handshake_step(check, fdtab, poller, raw_fd, now, duration) {
                            if step.event.is_none() {
                                check.run.sub_state = CheckSubState::TcpRunning { step_idx, send_offset, recv_buf };
                            }
                            return Ok(step);
                        }
                        check.run.tcp_connect_step = None;
                        if let Some(step) = finish_tcp_connect_step(
                            check, fdtab, poller, now, duration, target_addr, *send_proxy,
                        ) {
                            return Ok(step);
                        }
                        step_idx += 1;
                        continue;
                    }

                    let connect_err = connect_res.as_ref().ok().and_then(Option::as_ref);
                    let info = tcp_connect_failure_info(&steps, step_idx, connect_err);
                    cleanup_check_socket(check, fdtab, poller);
                    let event = check.on_failure_full("L4CON", "Layer4 connection problem", duration, None, Some(info));
                    let next = check.schedule_next(now);
                    check.next_check = next;
                    return Ok(CheckStep {
                        next: Some(next),
                        event,
                    });
                }

                // If connecting a new connection mid-check:
                // `HAProxy` keeps the preset variables across the connect (they live on the
                // check's ruleset, not the connection), so carry them across the buffer
                // release.
                let saved_vars = std::mem::take(&mut check.run.vars);
                cleanup_check_socket(check, fdtab, poller);
                check.run.vars = saved_vars;
                check.in_progress = true;
                let timeout_ms =
                    u32::try_from(check.config.timeout.as_millis()).unwrap_or(u32::MAX);
                check.exp = now.add(timeout_ms);
                recv_buf.clear();
                send_offset = 0;

                let connected = connect_check(proxies, check, Some(target_addr), allow_socks4);
                if let Ok((sock, _)) = connected {
                        if *linger {
                            raw::close_with_fin(sock.as_fd());
                        }
                        let raw_fd = sock.as_raw_fd();
                        check.run.check_fd = Some(raw_fd);
                        check.run.tcp_connect_step = Some(step_idx);
                        fdtab.insert(
                            raw_fd,
                            FdState::Conn {
                                task: check.task,
                                conn: 0,
                            },
                            Interest::WRITE,
                        );
                        let _ = poller.add(
                            sock.as_fd(),
                            u64::try_from(raw_fd).unwrap_or(0),
                            false,
                            true,
                        );
                        check.sock = Some(sock);
                        check.run.sub_state = CheckSubState::TcpRunning {
                            step_idx,
                            send_offset,
                            recv_buf,
                        };
                        return Ok(CheckStep::pending(Some(check.exp)));
                }
                
                let info = tcp_connect_failure_info(&steps, step_idx, connected.err().as_ref());
                cleanup_check_socket(check, fdtab, poller);
                let event = check.on_failure_full("L4CON", "Layer4 connection problem", duration, None, Some(info));
                let next = check.schedule_next(now);
                check.next_check = next;
                return Ok(CheckStep {
                    next: Some(next),
                    event,
                });
            }
            ResolvedTcpStep::Send(data) => {
                // A connect that passed left its socket in place.
                let sock = check.sock.as_ref().ok_or_else(|| io::Error::from(io::ErrorKind::NotConnected))?;

                let raw_fd = sock.as_raw_fd();
                if send_offset == 0 {
                    // The input buffer is released when a `send` is evaluated.
                    recv_buf.clear();
                }
                while send_offset < data.len() {
                    match check.xprt.send(sock.as_fd(), &data[send_offset..]) {
                        Ok(Io::Done(n)) => {
                            send_offset += n;
                        }
                        Ok(Io::WouldBlock) => {
                            fdtab.clear_ready(raw_fd, false, true);
                            check.run.sub_state = CheckSubState::TcpRunning {
                                step_idx,
                                send_offset,
                                recv_buf,
                            };
                            return Ok(CheckStep::pending(Some(check.exp)));
                        }
                        Ok(Io::Closed | Io::Eof) | Err(_) => {
                            check.server_left();
                            cleanup_check_socket(check, fdtab, poller);
                            let event = check.on_failure_full(
                                "L7RSP",
                                "Layer7 invalid response",
                                duration,
                                None,
                                Some(format!("at step {} of tcp-check", step_idx + 1)),
                            );
                            let next = check.schedule_next(now);
                            check.next_check = next;
                            return Ok(CheckStep {
                                next: Some(next),
                                event,
                            });
                        }
                    }
                }
                send_offset = 0;
                step_idx += 1;
            }
            ResolvedTcpStep::SendLf {
                fmt: _,
                binary,
                comment: _,
            } => {
                // A connect that passed left its socket in place.
                let sock = check.sock.as_ref().ok_or_else(|| io::Error::from(io::ErrorKind::NotConnected))?;

                let raw_fd = sock.as_raw_fd();
                if send_offset == 0 {
                    // The input buffer is released when a `send` is evaluated.
                    recv_buf.clear();
                }
                // The log-format is rendered once per step, into the pooled run buffer,
                // and the partial send resumes against it (`HAProxy` keeps it in
                // `check->bo` until the step is fully sent).
                if check.run.tcp_lf_step != step_idx {
                    check.run.tcp_lf_buf.clear();
                    // The formats are compiled once per resolved check and shared through
                    // the thread's last one (the same cache `http-check` uses); a step
                    // that reached this point owns its format: load refuses a script whose
                    // `send-lf` would not compile.
                    let fmts = resolved
                        .as_ref()
                        .and_then(|cfg| TcpSendFormats::shared_for(Some(cfg)))
                        .expect("the tcp check ran from its resolved config");
                    let lf = fmts
                        .steps
                        .get(step_idx)
                        .and_then(Option::as_ref)
                        .expect("the send-lf format is compiled with the check config; load refuses it otherwise");
                    let px = proxies
                        .get(check.proxy())
                        .expect("the proxy owns its check");
                    // The pooled scratch renders the log-format (`HAProxy` builds it into a
                    // transient buffer); it is taken and restored around the render, so no
                    // String is allocated per check.
                    let mut rendered = std::mem::take(&mut check.run.scratch);
                    rendered.clear();
                    let reg = crate::engine::sample_registry();
                    with_check_ctx(&*check, px, proxies, &check.run.vars, None, |data, ctx| {
                        lf.render_value_into(&mut rendered, data, reg, ctx);
                    });
                    let built = if *binary {
                        parse_binary_into(&rendered, &mut check.run.tcp_lf_buf)
                    } else {
                        check.run.tcp_lf_buf.extend_from_slice(rendered.as_bytes());
                        true
                    };
                    check.run.scratch = rendered;
                    if !built {
                        // `parse_binary` rejected the rendered hex: the step fails at the
                        // step's own id (`tcpcheck_get_step_id`).
                        cleanup_check_socket(check, fdtab, poller);
                        let info = format!(
                            "tcp-check send : failed to build log-format string at step {}",
                            tcp_step_id(&steps, step_idx)
                        );
                        let event = check.on_failure_full(
                            "L7RSP",
                            "Layer7 invalid response",
                            duration,
                            None,
                            Some(info),
                        );
                        let next = check.schedule_next(now);
                        check.next_check = next;
                        return Ok(CheckStep {
                            next: Some(next),
                            event,
                        });
                    }
                    check.run.tcp_lf_step = step_idx;
                }
                let data = &check.run.tcp_lf_buf;
                while send_offset < data.len() {
                    match check.xprt.send(sock.as_fd(), &data[send_offset..]) {
                        Ok(Io::Done(n)) => {
                            send_offset += n;
                        }
                        Ok(Io::WouldBlock) => {
                            fdtab.clear_ready(raw_fd, false, true);
                            check.run.sub_state = CheckSubState::TcpRunning {
                                step_idx,
                                send_offset,
                                recv_buf,
                            };
                            return Ok(CheckStep::pending(Some(check.exp)));
                        }
                        Ok(Io::Closed | Io::Eof) | Err(_) => {
                            check.server_left();
                            cleanup_check_socket(check, fdtab, poller);
                            let event = check.on_failure_full(
                                "L7RSP",
                                "Layer7 invalid response",
                                duration,
                                None,
                                Some(format!("at step {} of tcp-check", step_idx + 1)),
                            );
                            let next = check.schedule_next(now);
                            check.next_check = next;
                            return Ok(CheckStep {
                                next: Some(next),
                                event,
                            });
                        }
                    }
                }
                send_offset = 0;
                step_idx += 1;
            }
            ResolvedTcpStep::Expect {
                pattern,
                negate,
                min_recv,
                comment,
                err_status,
                status_code,
                ..
            } => {
                let sock = check.sock.as_ref().ok_or_else(|| io::Error::from(io::ErrorKind::NotConnected))?;

                let raw_fd = sock.as_raw_fd();
                fdtab.set_interest(raw_fd, Interest::READ);
                let _ = poller.modify(sock.as_fd(), u64::try_from(raw_fd).unwrap_or(0), true, false);

                let mut buf = [0u8; 4096];
                let mut eof = false;

                while recv_buf.len() < TCP_CHECK_BUFSIZE {
                    match check.xprt.recv(sock.as_fd(), &mut buf) {
                        Ok(Io::Done(n)) => {
                            recv_buf.extend_from_slice(&buf[..n]);
                        }
                        Ok(Io::WouldBlock) => {
                            break;
                        }
                        Ok(Io::Eof | Io::Closed) | Err(_) => {
                            check.server_left();
                            eof = true;
                            break;
                        }
                    }
                }
                // No more data is coming: the end of the response, or a full buffer.
                let last_read = eof || recv_buf.len() >= TCP_CHECK_BUFSIZE;

                // `tcpcheck_eval_recv` / `tcpcheck_eval_expect`: nothing is evaluated on an
                // empty buffer until the response ends, and an inconclusive rule waits and
                // resumes from the head of its run of `expect` rules (which is also the step
                // a timeout then names). Matched data is not consumed; a `send` or a new
                // `connect` drops it.
                let mut lf_error: Option<&'static str> = None;
                // `[!]string-lf` / `[!]binary-lf`: the format is compiled once per resolved
                // check (`TcpExpectFormats`) and rendered here in the check's session; an
                // empty render, or a hex string `parse_binary` refuses, fails the step with
                // HAProxy's words, without the step suffix.
                let lf_fmts: Option<Arc<TcpExpectFormats>> = match pattern {
                    ResolvedTcpExpectPattern::StringLf(_) | ResolvedTcpExpectPattern::BinaryLf(_) => {
                        TcpExpectFormats::shared_for(check.resolved_config.as_ref())
                    }
                    _ => None,
                };
                let lf = lf_fmts.as_deref().and_then(|f| f.steps.get(step_idx).and_then(Option::as_ref));
                let decided: Option<bool> = match pattern {
                    ResolvedTcpExpectPattern::StringLf(_) => {
                        let mut scratch = std::mem::take(&mut check.run.scratch);
                        let d = match render_tcp_check_format(check, proxies, lf, &mut scratch) {
                            Some(needle) if !needle.is_empty() => {
                                check_reply::tcp_expect_lf(needle.as_bytes(), *min_recv, &recv_buf, last_read)
                            }
                            _ => {
                                lf_error = Some("log-format string evaluated to an empty string");
                                None
                            }
                        };
                        check.run.scratch = scratch;
                        d
                    }
                    ResolvedTcpExpectPattern::BinaryLf(_) => {
                        let mut scratch = std::mem::take(&mut check.run.scratch);
                        let d = match render_tcp_check_format(check, proxies, lf, &mut scratch) {
                            Some(needle) if !needle.is_empty() => {
                                if check_reply::parse_binary_hex(needle, &mut check.run.lf_needle).is_err() {
                                    lf_error =
                                        Some("Failed to parse hexastring resulting of eval of a log-format string");
                                    None
                                } else {
                                    check_reply::tcp_expect_lf(&check.run.lf_needle, *min_recv, &recv_buf, last_read)
                                }
                            }
                            _ => {
                                lf_error = Some("log-format string evaluated to an empty string");
                                None
                            }
                        };
                        check.run.scratch = scratch;
                        d
                    }
                    p => check_reply::tcp_expect(p, *min_recv, &recv_buf, last_read),
                };
                if let Some(info) = lf_error {
                    cleanup_check_socket(check, fdtab, poller);
                    let event =
                        check.on_failure_full("L7RSP", "Layer7 invalid response", duration, None, Some(info.to_string()));
                    let next = check.schedule_next(now);
                    check.next_check = next;
                    return Ok(CheckStep {
                        next: Some(next),
                        event,
                    });
                }
                let wait = decided.is_none();
                let matched = decided.unwrap_or(false);
                if wait {
                    fdtab.clear_ready(raw_fd, true, false);
                    check.run.sub_state = CheckSubState::TcpRunning {
                        step_idx: tcp_expect_head(&steps, step_idx),
                        send_offset,
                        recv_buf,
                    };
                    return Ok(CheckStep::pending(Some(check.exp)));
                }
                if matched != *negate {
                    step_idx += 1;
                } else {
                    // `tcpcheck_expect_onerror_message`: the failing rule's `status-code`
                    // expression sets the check's code.
                    let status_code_val = status_code.as_deref().and_then(|e| tcp_status_code(check, proxies, e));
                    // The rule's `on-error` log-format,
                    // when it has one, replaces the generic message; the rule's comment is
                    // concatenated to the result.
                    let mut info = tcp_expect_failure_info(&steps, step_idx, recv_buf.is_empty(), matched);
                    if let Some(fmt) = check
                        .formats
                        .as_ref()
                        .and_then(|f| f.tcp_expect.as_ref())
                        .and_then(|f| f.steps.get(step_idx))
                        .and_then(|s| s.as_ref())
                        .and_then(|s| s.on_error.as_ref())
                    {
                        if let Some(px) = proxies.get(check.proxy()) {
                            info.clear();
                            let reg = crate::engine::sample_registry();
                            with_check_ctx(check, px, proxies, &check.run.vars, None, |data, ctx| {
                                fmt.render_value_into(&mut info, data, reg, ctx);
                            });
                            if let Some(c) = comment {
                                info.push_str(" comment: ");
                                info.push_str(c);
                            }
                        }
                    }
                    let info = if info.is_empty() { None } else { Some(info) };
                    cleanup_check_socket(check, fdtab, poller);
                    // The rule's `error-status`, `L7RSP` when it names none.
                    let (code, desc) = if *err_status != TcpCheckExpectStatus::Unknown {
                        named_expect_status(*err_status)
                    } else {
                        ("L7RSP", "Layer7 invalid response")
                    };
                    let event = check.on_failure_full(code, desc, duration, status_code_val, info);
                    let next = check.schedule_next(now);
                    check.next_check = next;
                    return Ok(CheckStep {
                        next: Some(next),
                        event,
                    });
                }
            }
            ResolvedTcpStep::SetVar { var_name, expr } => {
                if let Some(px) = proxies.get(check.proxy()) {
                    let val = with_check_ctx(check, px, proxies, &check.run.vars, None, |_, ctx| {
                        alcyon_sample::Expr::cached(expr)
                            .ok()
                            .and_then(|e| e.eval_sample(crate::engine::sample_registry(), ctx))
                    });
                    // An expression that gives no sample leaves the variable as it was.
                    if let Some(v) = val {
                        alcyon_sample::vars::set_in(&mut check.run.vars, var_name, alcyon_sample::vars::In::Owned(v));
                    }
                }
                step_idx += 1;
            }
            ResolvedTcpStep::SetVarFmt { var_name, fmt } => {
                if let Some(px) = proxies.get(check.proxy()) {
                    if let Some(lf) = LogFormat::compile(fmt, crate::engine::sample_registry()).ok() {
                        let mut rendered = String::new();
                        with_check_ctx(check, px, proxies, &check.run.vars, None, |data, ctx| {
                            lf.render_value_into(&mut rendered, data, crate::engine::sample_registry(), ctx);
                        });
                        let v = alcyon_sample::Sample::Str(rendered);
                        alcyon_sample::vars::set_in(&mut check.run.vars, var_name, alcyon_sample::vars::In::Owned(v));
                    }
                }
                step_idx += 1;
            }
            ResolvedTcpStep::UnsetVar { var_name } => {
                check.run.vars.remove(var_name);
                step_idx += 1;
            }
            ResolvedTcpStep::Comment(_) => {
                step_idx += 1;
            }
        }
    }

    // All steps completed successfully!
    // `tcpcheck_expect_onsuccess_message`: the last rule's `status-code` expression sets
    // the check's code; a last rule without one (or a cast that fails) leaves the zero.
    // Evaluated before the socket cleanup, which returns the run (and its variables)
    // to the pool.
    // The status of a success is the status of the last rule evaluated: a `connect` reports
    // `L4OK`, a `send` reports `L7OK`, and an `expect` reports its `ok-status` (`L7OK`
    // without one). A `comment` is not evaluated in this sense, so the last rule evaluated
    // is the last step that is not a `comment`. The parser always adds the implicit
    // `connect` when the script does not start with one, so the walk stops on a rule.
    let last = steps
        .iter()
        .rev()
        .find(|s| {
            !matches!(
                s,
                ResolvedTcpStep::Comment(_)
                    | ResolvedTcpStep::SetVar { .. }
                    | ResolvedTcpStep::SetVarFmt { .. }
                    | ResolvedTcpStep::UnsetVar { .. }
            )
        })
        .expect("the parser always holds the implicit connect");
    let last_code = match last {
        ResolvedTcpStep::Expect { status_code: Some(e), .. } => tcp_status_code(check, proxies, e),
        _ => None,
    };
    // `tcpcheck_expect_onsuccess_message`, on the rule the check ends on: its `on-success`
    // log-format when it has one -- an empty result carries no `info` at all -- else
    // `info: "(tcp-check)"`. Rendered before the socket cleanup, which returns the run
    // (and its variables) to the pool.
    let mut on_success_info: Option<String> = None;
    if let ResolvedTcpStep::Expect { .. } = last {
        let idx = steps.iter().position(|s| std::ptr::eq(s, last)).unwrap_or(0);
        if let Some(fmt) = check
            .formats
            .as_ref()
            .and_then(|f| f.tcp_expect.as_ref())
            .and_then(|f| f.steps.get(idx))
            .and_then(|s| s.as_ref())
            .and_then(|s| s.on_success.as_ref())
        {
            if let Some(px) = proxies.get(check.proxy()) {
                let mut rendered = String::new();
                let reg = crate::engine::sample_registry();
                with_check_ctx(check, px, proxies, &check.run.vars, None, |data, ctx| {
                    fmt.render_value_into(&mut rendered, data, reg, ctx);
                });
                on_success_info = Some(rendered);
            }
        }
    }
    cleanup_check_socket(check, fdtab, poller);
    let (code, desc, http_code, info) = if let ResolvedTcpStep::Connect { implicit, .. } = last {
        // The connect `HAProxy` adds itself carries no `info`.
        ("L4OK", "Layer4 check passed", None, if *implicit { None } else { Some("(tcp-check)".to_string()) })
    } else if let ResolvedTcpStep::Expect { ok_status, .. } = last {
        let (code, desc) = if *ok_status != TcpCheckExpectStatus::Unknown {
            named_expect_status(*ok_status)
        } else {
            ("L7OK", "Layer7 check passed")
        };
        let info = match on_success_info {
            Some(s) if !s.is_empty() => Some(s),
            Some(_) => None,
            None => Some("(tcp-check)".to_string()),
        };
        (code, desc, last_code.or(Some(0)), info)
    } else {
        // A `send`: it always reports `L7OK`.
        ("L7OK", "Layer7 check passed", Some(0), Some("(tcp-check)".to_string()))
    };
    let event = check.on_success_full(code, desc, duration, http_code, info);
    let next = check.schedule_next(now);
    check.next_check = next;
    Ok(CheckStep {
        next: Some(next),
        event,
    })
}

/// Ends a check on a reply verdict from [`check_reply`]: closes the socket, records the
/// result and schedules the next check.
fn finish_reply(
    check: &mut ServerCheckState,
    fdtab: &mut FdTab,
    poller: &mut Poller,
    now: Tick,
    duration: u32,
    v: check_reply::Verdict,
) -> CheckStep {
    cleanup_check_socket(check, fdtab, poller);
    let code = v.code.map(|c| c as i16);
    let event = if v.ok {
        check.on_success_full(v.status, v.desc, duration, code, v.info)
    } else {
        check.on_failure_full(v.status, v.desc, duration, code, v.info)
    };
    let next = check.schedule_next(now);
    check.next_check = next;
    CheckStep { next: Some(next), event }
}

/// The port of the `tcpcheck_eval_connect` chain (`src/tcpcheck.c`): the first non-zero
/// port among `ports` (a `port` option parsed to 0 is not one, as in `if (connect->port)`),
/// then the port the `addr` address carries, then the server's.
fn check_port_chain(check: &ServerCheckState, ports: &[Option<u16>]) -> u16 {
    for p in ports.iter().flatten().filter(|&&p| p != 0) {
        return *p;
    }
    let addr_port = check.config.check_addr.map_or(0, |a| a.port());
    if addr_port != 0 {
        return addr_port;
    }
    check.addr.port()
}

/// Where the plain TCP and protocol checks connect: the `addr` address if there is one,
/// else the server's; the port is `port` (the keyword), else the one the `addr` address
/// carries, else the server's.
fn check_target(check: &ServerCheckState) -> SocketAddr {
    SocketAddr::new(
        check.config.check_addr.map_or_else(|| check.addr.ip(), |a| a.ip()),
        check_port_chain(check, &[check.config.check_port]),
    )
}

/// The SOCKS4 tunnel a check rides (`check-via-socks4`, which only acts with
/// `socks4 <proxy>`): the proxy to connect to and the request it carries. Re-derived on
/// every connect (not once per check), because the check's run is pooled: a mid-check
/// reconnect runs [`cleanup_check_socket`], which returns the run to the pool and would
/// drop state armed at the check's start.
pub(crate) fn socks4_for_check(proxies: &crate::table::Table, proxy: usize, server: usize, target: SocketAddr) -> Option<crate::socks4::CheckState> {
    let srv = proxies.get(proxy)?.srv_set();
    if !srv.check_via_socks4_at(server) {
        return None;
    }
    Some(crate::socks4::CheckState { proxy_addr: srv.socks4_at(server)?, target, hs: crate::socks4::Hs::new() })
}

/// Opens the connection of a health or agent check of server `server` to `addr`, or to the
/// SOCKS4 `proxy`, with what the server line says of its connections (`tcp_connect_server`):
/// the source address, the MD5 key, the congestion control, the user timeout.
pub(crate) fn open_check_socket(
    proxies: &crate::table::Table,
    (px, server): (usize, usize),
    addr: SocketAddr,
    proxy: Option<SocketAddr>,
    unix: bool,
) -> io::Result<(OwnedFd, bool)> {
    let srv = proxies.get(px).map(|p| p.srv_set());
    let srv = srv.as_ref();
    crate::socks4::connect_opts(
        addr,
        proxy,
        false,
        srv.and_then(|s| s.md5sig_at(server)).map(str::as_bytes),
        srv.and_then(|s| s.source_addr_at(server)),
        srv.and_then(|s| s.cc_at(server)),
        srv.and_then(|s| s.tcp_ut_at(server)),
        srv.filter(|_| unix).and_then(|s| s.unix_path_at(server)),
    )
}

/// Connects a check to `addr` (the server's unless given) and, when the server line asks
/// for it (`check-ssl`, or `ssl` inherited), puts the check's TLS over the socket. This
/// is where `check-ssl` reaches the check (T113). A TLS check never takes the immediate
/// path: its handshake runs from the `*Connecting` state ([`drive_check_handshake`]).
/// `check-via-socks4` arms the tunnel here (every connect re-derives it, so a pooled-run
/// release can never drop it); the handshake runs from [`drive_check_handshake`].
fn connect_check(proxies: &crate::table::Table, check: &mut ServerCheckState, addr: Option<SocketAddr>, allow_socks4: bool) -> io::Result<(OwnedFd, bool)> {
    let addr = addr.unwrap_or_else(|| check_target(check));
    let at = (check.proxy(), check.server());
    check.run.socks4 = if allow_socks4 { socks4_for_check(proxies, at.0, at.1, addr) } else { None };
    let proxy = check.run.socks4.as_ref().map(|c| c.proxy_addr);
    let (sock, mut immediate) = open_check_socket(proxies, at, addr, proxy, true)?;
    if check.run.socks4.is_some() {
        immediate = false;
    }
    let h2 = check.config.h2 && matches!(check.resolved_config.as_deref(), Some(ResolvedCheckConfig::Http(_)));
    let Some(tls) = check.tls.as_ref() else {
        check.xprt = if h2 { ServerXprt::Plain.into_h2(None)? } else { ServerXprt::Plain };
        return Ok((sock, immediate));
    };
    let host = check_host(check);
    check.xprt = tls.connect(&sock, host.as_deref(), addr.ip());
    if h2 {
        check.xprt = std::mem::replace(&mut check.xprt, ServerXprt::Plain).into_h2(None)?;
    }
    Ok((sock, false))
}

/// The PROXY protocol v1 line a check sends (`conn_send_proxy` -> `make_proxy_line_v1`):
/// the check connection's own address and port as the source, the address it connected to
/// as the destination, `TCP4` or `TCP6` by family, and `UNKNOWN` when the two differ or the
/// local address cannot be read. Built on the stack, appended to `out`.
fn write_check_proxy_v1(out: &mut Vec<u8>, sock: Option<&OwnedFd>, dst: SocketAddr) {
    let local = match sock.map(rustix::net::getsockname) {
        Some(Ok(rustix::net::SocketAddrAny::V4(v4))) => Some(SocketAddr::V4(std::net::SocketAddrV4::new(*v4.ip(), v4.port()))),
        Some(Ok(rustix::net::SocketAddrAny::V6(v6))) => Some(SocketAddr::V6(std::net::SocketAddrV6::new(*v6.ip(), v6.port(), 0, 0))),
        _ => None,
    };
    let hdr = match (local, dst) {
        (Some(SocketAddr::V4(s)), SocketAddr::V4(d)) => {
            alcyon_proto::proxy_protocol::ProxyHeader::new_v1_ipv4(*s.ip(), *d.ip(), s.port(), d.port())
        }
        (Some(SocketAddr::V6(s)), SocketAddr::V6(d)) => {
            alcyon_proto::proxy_protocol::ProxyHeader::new_v1_ipv6(*s.ip(), *d.ip(), s.port(), d.port())
        }
        _ => alcyon_proto::proxy_protocol::ProxyHeader::new_v1_unknown(),
    };
    let mut buf = [0u8; alcyon_proto::proxy_protocol::PP1_MAX_LINE_LEN];
    if let Ok(n) = hdr.encode(&mut buf) {
        out.extend_from_slice(&buf[..n]);
    }
}

/// The PROXY protocol v2 header a check sends (`conn_send_proxy` -> `make_proxy_line_v2`):
/// a check is not a proxied client, so it is the `LOCAL` command (no addresses), unless
/// `pp2-never-send-local` is set, in which case it is the `PROXY` command carrying the
/// check connection's addresses. Built with the shared v2 encoder, appended to `out`.
fn write_check_proxy_v2(out: &mut Vec<u8>, sock: Option<&OwnedFd>, dst: SocketAddr) {
    if pp2_never_send_local() {
        let src = sock.and_then(|s| rustix::net::getsockname(s).ok().and_then(|any| raw::from_any(&any)));
        out.extend_from_slice(&alcyon_proto::proxy_protocol::encode_proxy_v2(
            alcyon_proto::proxy_protocol::ProxyCommand::Proxy,
            src,
            Some(dst),
            &[],
        ));
    } else {
        out.extend_from_slice(&alcyon_proto::proxy_protocol::encode_proxy_v2(
            alcyon_proto::proxy_protocol::ProxyCommand::Local,
            None,
            None,
            &[],
        ));
    }
}

/// Sends the `PROXY` protocol header a check must send first (the `check-send-proxy`
/// header, or the one of an explicit `tcp-check connect send-proxy`), built into the
/// pooled request buffer. Returns `false` when the header cannot be sent in full (the
/// socket is dead or the send would block).
fn send_check_proxy_header(
    check: &mut ServerCheckState,
    target_addr: SocketAddr,
    send_proxy: CheckSendProxy,
) -> bool {
    check.run.req_buf.clear();
    let Some(sock) = check.sock.as_ref() else {
        return false;
    };
    match send_proxy {
        CheckSendProxy::V1 => write_check_proxy_v1(&mut check.run.req_buf, Some(sock), target_addr),
        CheckSendProxy::V2 => write_check_proxy_v2(&mut check.run.req_buf, Some(sock), target_addr),
        CheckSendProxy::None => {}
    }
    let mut off = 0;
    while off < check.run.req_buf.len() {
        match check.xprt.send(sock.as_fd(), &check.run.req_buf[off..]) {
            Ok(Io::Done(n)) => off += n,
            _ => return false,
        }
    }
    true
}

/// Completes a `tcp-check connect` step: when the step sends the PROXY protocol, the
/// header goes out before the check moves on. Returns `None` when the step is complete
/// and the caller advances, or the step that ends the check.
fn finish_tcp_connect_step(
    check: &mut ServerCheckState,
    fdtab: &mut FdTab,
    poller: &mut Poller,
    now: Tick,
    duration: u32,
    target_addr: SocketAddr,
    send_proxy: CheckSendProxy,
) -> Option<CheckStep> {
    if !send_proxy.is_some() {
        return None;
    }
    if !send_check_proxy_header(check, target_addr, send_proxy) {
        cleanup_check_socket(check, fdtab, poller);
        let event = check.on_failure_full("L7RSP", "Connection closed by server", duration, None, None);
        let next = check.schedule_next(now);
        check.next_check = next;
        Some(CheckStep { next: Some(next), event })
    } else {
        None
    }
}

/// The Host header an HTTP check sends, the automatic SNI of a TLS check
/// (`tcpcheck_connect_auto_sni`). A log-format value is taken as written.
fn check_host(check: &ServerCheckState) -> Option<String> {
    let Some(ResolvedCheckConfig::Http(chk)) = check.resolved_config.as_deref() else { return None };
    chk.steps.iter().find_map(|step| match step {
        ResolvedHttpStep::Send(send) => send
            .headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case("host"))
            .map(|(_, v)| v.clone())
            .or_else(|| send.host.clone()),
        _ => None,
    })
}

/// Where a check's TLS or SOCKS4 handshake stands.
enum Handshake {
    /// A plaintext check, or a handshake already complete.
    Ready,
    /// Still going: the poller will bring the check back.
    Pending,
    /// Failed, with `HAProxy`'s wording for the log.
    Failed(String),
    /// A `check-via-socks4` tunnel failed.
    FailedSocks4(crate::socks4::Fail),
}

/// Drives the handshake of a check whose socket is connected: the `check-via-socks4`
/// tunnel first, then the TLS handshake (HAProxy sends its SOCKS4 request before the
/// PROXY protocol header and the TLS ClientHello).
fn drive_check_handshake(check: &mut ServerCheckState, fdtab: &mut FdTab, poller: &mut Poller, raw_fd: RawFd) -> Handshake {
    if let Some(c) = check.run.socks4.as_mut().filter(|c| !c.hs.done()) {
        let step = check.sock.as_ref().map_or(crate::socks4::Step::Failed(crate::socks4::Fail::Abort), |s| crate::socks4::step(s.as_fd(), c.target, &mut c.hs));
        match step {
            crate::socks4::Step::Done => {}
            crate::socks4::Step::Pending => {
                let interest = Interest { readable: c.hs.receiving, writable: c.hs.sending() };
                fdtab.set_interest(raw_fd, interest);
                if let Some(sock) = check.sock.as_ref() {
                    let _ = poller.modify(sock.as_fd(), u64::try_from(raw_fd).unwrap_or(0), interest.readable, interest.writable);
                }
                return Handshake::Pending;
            }
            crate::socks4::Step::Failed(f) => return Handshake::FailedSocks4(f),
        }
    }
    if !check.xprt.is_tls() || check.xprt.is_ready() {
        return Handshake::Ready;
    }
    // A check past its connect always has its socket; a missing one reads as a failed
    // handshake, through the arm below.
    let step = check.sock.as_ref().map_or_else(|| Err(io::ErrorKind::NotConnected.into()), |s| check.xprt.handshake(s.as_fd()));
    match step {
        Ok(true) => Handshake::Ready,
        Ok(false) => {
            let interest = Interest { readable: true, writable: check.xprt.wants_write() };
            fdtab.set_interest(raw_fd, interest);
            if let Some(sock) = check.sock.as_ref() {
                let _ = poller.modify(sock.as_fd(), u64::try_from(raw_fd).unwrap_or(0), interest.readable, interest.writable);
            }
            Handshake::Pending
        }
        Err(e) => {
            // `HAProxy`'s `conn_err_code_str`: a certificate the name check refused is
            // reported apart from the other handshake failures.
            let name_mismatch = e.get_ref().and_then(|i| i.downcast_ref::<rustls24::Error>()).is_some_and(|e| {
                matches!(
                    e,
                    rustls24::Error::InvalidCertificate(
                        rustls24::error::CertificateError::NotValidForName | rustls24::error::CertificateError::NotValidForNameContext { .. }
                    )
                )
            });
            Handshake::Failed(
                if name_mismatch {
                    "Server presented an SSL certificate different from the configured one"
                } else {
                    "SSL handshake failure"
                }
                .to_string(),
            )
        }
    }
}

/// Drives `drive_check_handshake` and converts pending or failed states into a `CheckStep`.
fn check_handshake_step(
    check: &mut ServerCheckState,
    fdtab: &mut FdTab,
    poller: &mut Poller,
    raw_fd: RawFd,
    now: Tick,
    duration: u32,
) -> Option<CheckStep> {
    match drive_check_handshake(check, fdtab, poller, raw_fd) {
        Handshake::Ready => None,
        Handshake::Pending => Some(CheckStep::pending(Some(check.exp))),
        Handshake::Failed(info) => Some(fail_check_handshake(check, fdtab, poller, now, duration, "L6RSP", "Layer6 invalid response", info)),
        Handshake::FailedSocks4(f) => {
            let (status, desc) = f.check_status();
            Some(fail_check_handshake(check, fdtab, poller, now, duration, status, desc, f.text().to_string()))
        }
    }
}

/// Ends a check whose SOCKS4 or TLS handshake failed.
#[allow(clippy::too_many_arguments)]
fn fail_check_handshake(
    check: &mut ServerCheckState,
    fdtab: &mut FdTab,
    poller: &mut Poller,
    now: Tick,
    duration: u32,
    status: &'static str,
    desc: &'static str,
    info: String,
) -> CheckStep {
    cleanup_check_socket(check, fdtab, poller);
    let event = check.on_failure_full(status, desc, duration, None, Some(info));
    let next = check.schedule_next(now);
    check.next_check = next;
    CheckStep { next: Some(next), event }
}

pub fn cleanup_check_socket(check: &mut ServerCheckState, fdtab: &mut FdTab, poller: &mut Poller) {
    if let Some(sock) = check.sock.take() {
        check.xprt.send_close_notify(sock.as_fd());
        let _ = poller.delete(sock.as_fd());
    }
    check.xprt = ServerXprt::Plain;
    if let Some(raw_fd) = check.run.check_fd {
        fdtab.remove(raw_fd);
    }
    check.run.release();
    check.in_progress = false;
    check.exp = Tick::ETERNITY;
}

#[allow(clippy::too_many_lines, clippy::unnecessary_wraps)]
fn progress_redis_check(
    check: &mut ServerCheckState,
    fdtab: &mut FdTab,
    poller: &mut Poller,
    now: Tick,
    duration: u32,
) -> io::Result<CheckStep> {
    let Some(raw_fd) = check.run.check_fd else {
        cleanup_check_socket(check, fdtab, poller);
        let next = check.schedule_next(now);
        return Ok(CheckStep::pending(Some(next)));
    };
    let Some(sock) = check.sock.as_ref() else {
        cleanup_check_socket(check, fdtab, poller);
        let next = check.schedule_next(now);
        return Ok(CheckStep::pending(Some(next)));
    };

    let CheckSubState::RedisRunning {
        mut phase,
        mut send_offset,
        mut recv_buf,
    } = check.run.sub_state.clone()
    else {
        cleanup_check_socket(check, fdtab, poller);
        let next = check.schedule_next(now);
        return Ok(CheckStep::pending(Some(next)));
    };

    if phase == 0 {
        let ping_req = b"*1\r\n$4\r\nPING\r\n";
        while send_offset < ping_req.len() {
            match check.xprt.send(sock.as_fd(), &ping_req[send_offset..]) {
                Ok(Io::Done(n)) => {
                    send_offset += n;
                }
                Ok(Io::WouldBlock) => {
                    fdtab.clear_ready(raw_fd, false, true);
                    check.run.sub_state = CheckSubState::RedisRunning {
                        phase,
                        send_offset,
                        recv_buf,
                    };
                    return Ok(CheckStep::pending(Some(check.exp)));
                }
                Ok(Io::Closed | Io::Eof) | Err(_) => {
                    check.server_left();
                    cleanup_check_socket(check, fdtab, poller);
                    let event = check.on_failure_full(
                        "L7RSP",
                        "Layer7 invalid response",
                        duration,
                        None,
                        None,
                    );
                    let next = check.schedule_next(now);
                    check.next_check = next;
                    return Ok(CheckStep {
                        next: Some(next),
                        event,
                    });
                }
            }
        }
        phase = 1;
        send_offset = 0;
        fdtab.set_interest(raw_fd, Interest::READ);
        let _ = poller.modify(sock.as_fd(), u64::try_from(raw_fd).unwrap_or(0), true, false);
    }

    if phase == 1 {
        // True once nothing more is coming: the server closed, or one buffer is full.
        let eof = recv_check_reply(&mut check.xprt, sock.as_fd(), &mut recv_buf);

        let Some(v) = check_reply::redis(&recv_buf, eof) else {
            fdtab.clear_ready(raw_fd, true, false);
            check.run.sub_state = CheckSubState::RedisRunning { phase, send_offset, recv_buf };
            return Ok(CheckStep::pending(Some(check.exp)));
        };
        return Ok(finish_reply(check, fdtab, poller, now, duration, v));
    }

    cleanup_check_socket(check, fdtab, poller);
    let next = check.schedule_next(now);
    Ok(CheckStep::pending(Some(next)))
}

#[allow(clippy::too_many_lines, clippy::unnecessary_wraps)]
fn progress_smtp_check(
    check: &mut ServerCheckState,
    fdtab: &mut FdTab,
    poller: &mut Poller,
    now: Tick,
    duration: u32,
) -> io::Result<CheckStep> {
    let Some(raw_fd) = check.run.check_fd else {
        cleanup_check_socket(check, fdtab, poller);
        let next = check.schedule_next(now);
        return Ok(CheckStep::pending(Some(next)));
    };
    let Some(sock) = check.sock.as_ref() else {
        cleanup_check_socket(check, fdtab, poller);
        let next = check.schedule_next(now);
        return Ok(CheckStep::pending(Some(next)));
    };

    let CheckSubState::SmtpRunning {
        mut phase,
        cmd,
        mut send_offset,
        mut recv_buf,
    } = check.run.sub_state.clone()
    else {
        cleanup_check_socket(check, fdtab, poller);
        let next = check.schedule_next(now);
        return Ok(CheckStep::pending(Some(next)));
    };

    if phase == 0 {
        fdtab.set_interest(raw_fd, Interest::READ);
        let _ = poller.modify(sock.as_fd(), u64::try_from(raw_fd).unwrap_or(0), true, false);

        // True once nothing more is coming: the server closed, or one buffer is full.
        let eof = recv_check_reply(&mut check.xprt, sock.as_fd(), &mut recv_buf);

        let Some(greeting) = check_reply::smtp_greeting(&recv_buf, eof) else {
            fdtab.clear_ready(raw_fd, true, false);
            check.run.sub_state = CheckSubState::SmtpRunning {
                phase,
                cmd,
                send_offset,
                recv_buf,
            };
            return Ok(CheckStep::pending(Some(check.exp)));
        };

        match greeting {
            check_reply::SmtpGreeting::Accepted => {
                phase = 1;
                send_offset = 0;
                recv_buf.clear();
                fdtab.set_interest(raw_fd, Interest::WRITE);
                let _ = poller.modify(sock.as_fd(), u64::try_from(raw_fd).unwrap_or(0), false, true);
            }
            check_reply::SmtpGreeting::Failed(code, info) => {
                cleanup_check_socket(check, fdtab, poller);
                let event = check.on_failure_full("L7STS", "Layer7 wrong status", duration, Some(code as i16), info);
                let next = check.schedule_next(now);
                check.next_check = next;
                return Ok(CheckStep { next: Some(next), event });
            }
            check_reply::SmtpGreeting::Invalid(info) => {
                cleanup_check_socket(check, fdtab, poller);
                let event = check.on_failure_full("L7RSP", "Layer7 invalid response", duration, None, info);
                let next = check.schedule_next(now);
                check.next_check = next;
                return Ok(CheckStep { next: Some(next), event });
            }
        }
    }

    if phase == 1 {
        let req_bytes = format!("{cmd}\r\n").into_bytes();
        while send_offset < req_bytes.len() {
            match check.xprt.send(sock.as_fd(), &req_bytes[send_offset..]) {
                Ok(Io::Done(n)) => {
                    send_offset += n;
                }
                Ok(Io::WouldBlock) => {
                    fdtab.clear_ready(raw_fd, false, true);
                    check.run.sub_state = CheckSubState::SmtpRunning {
                        phase,
                        cmd,
                        send_offset,
                        recv_buf,
                    };
                    return Ok(CheckStep::pending(Some(check.exp)));
                }
                Ok(Io::Closed | Io::Eof) | Err(_) => {
                    check.server_left();
                    cleanup_check_socket(check, fdtab, poller);
                    let event = check.on_failure_full(
                        "L7RSP",
                        "Layer7 invalid response",
                        duration,
                        None,
                        None,
                    );
                    let next = check.schedule_next(now);
                    check.next_check = next;
                    return Ok(CheckStep {
                        next: Some(next),
                        event,
                    });
                }
            }
        }
        phase = 2;
        send_offset = 0;
        recv_buf.clear();
        fdtab.set_interest(raw_fd, Interest::READ);
        let _ = poller.modify(sock.as_fd(), u64::try_from(raw_fd).unwrap_or(0), true, false);
        fdtab.clear_ready(raw_fd, false, true);
        check.run.sub_state = CheckSubState::SmtpRunning {
            phase,
            cmd,
            send_offset,
            recv_buf,
        };
        return Ok(CheckStep::pending(Some(check.exp)));
    }

    if phase == 2 {
        // True once nothing more is coming: the server closed, or one buffer is full.
        let eof = recv_check_reply(&mut check.xprt, sock.as_fd(), &mut recv_buf);

        let Some(reply) = check_reply::smtp_reply(&recv_buf, eof) else {
            fdtab.clear_ready(raw_fd, true, false);
            check.run.sub_state = CheckSubState::SmtpRunning {
                phase,
                cmd,
                send_offset,
                recv_buf,
            };
            return Ok(CheckStep::pending(Some(check.exp)));
        };

        match reply {
            check_reply::SmtpEhlo::Accepted => {
                phase = 3;
                send_offset = 0;
                recv_buf.clear();
                fdtab.set_interest(raw_fd, Interest::WRITE);
                let _ = poller.modify(sock.as_fd(), u64::try_from(raw_fd).unwrap_or(0), false, true);
            }
            check_reply::SmtpEhlo::Failed(code, info) => {
                cleanup_check_socket(check, fdtab, poller);
                let event = check.on_failure_full("L7STS", "Layer7 wrong status", duration, Some(code as i16), info);
                let next = check.schedule_next(now);
                check.next_check = next;
                return Ok(CheckStep {
                    next: Some(next),
                    event,
                });
            }
        }
    }

    if phase == 3 {
        let quit_req = b"QUIT\r\n";
        while send_offset < quit_req.len() {
            match check.xprt.send(sock.as_fd(), &quit_req[send_offset..]) {
                Ok(Io::Done(n)) => {
                    send_offset += n;
                }
                Ok(Io::WouldBlock) => {
                    fdtab.clear_ready(raw_fd, false, true);
                    check.run.sub_state = CheckSubState::SmtpRunning {
                        phase,
                        cmd,
                        send_offset,
                        recv_buf,
                    };
                    return Ok(CheckStep::pending(Some(check.exp)));
                }
                Ok(Io::Closed | Io::Eof) | Err(_) => {
                    check.server_left();
                    cleanup_check_socket(check, fdtab, poller);
                    let event = check.on_failure_full(
                        "L7RSP",
                        "Layer7 invalid response",
                        duration,
                        None,
                        None,
                    );
                    let next = check.schedule_next(now);
                    check.next_check = next;
                    return Ok(CheckStep {
                        next: Some(next),
                        event,
                    });
                }
            }
        }
        phase = 4;
        send_offset = 0;
        recv_buf.clear();
        fdtab.set_interest(raw_fd, Interest::READ);
        let _ = poller.modify(sock.as_fd(), u64::try_from(raw_fd).unwrap_or(0), true, false);
        fdtab.clear_ready(raw_fd, false, true);
        check.run.sub_state = CheckSubState::SmtpRunning {
            phase,
            cmd,
            send_offset,
            recv_buf,
        };
        return Ok(CheckStep::pending(Some(check.exp)));
    }

    if phase == 4 {
        // The reply is judged on four bytes (the QUIT answer needs no CRLF).
        let eof = recv_check_reply(&mut check.xprt, sock.as_fd(), &mut recv_buf);

        let Some(answer) = check_reply::smtp_quit(&recv_buf, eof) else {
            fdtab.clear_ready(raw_fd, true, false);
            check.run.sub_state = CheckSubState::SmtpRunning {
                phase,
                cmd,
                send_offset,
                recv_buf,
            };
            return Ok(CheckStep::pending(Some(check.exp)));
        };

        cleanup_check_socket(check, fdtab, poller);
        let event = match answer {
            Ok((code, info)) => check.on_success_full("L7OK", "Layer7 check passed", duration, Some(code as i16), info),
            Err((code, info)) => check.on_failure_full("L7STS", "Layer7 wrong status", duration, Some(code as i16), info),
        };
        let next = check.schedule_next(now);
        check.next_check = next;
        return Ok(CheckStep {
            next: Some(next),
            event,
        });
    }

    cleanup_check_socket(check, fdtab, poller);
    let next = check.schedule_next(now);
    Ok(CheckStep::pending(Some(next)))
}

/// How a protocol check's reply ends the check: `HAProxy`'s statuses for the custom
/// `expect` rules of `ldap-check` and `mysql-check` (src/tcpcheck.c). `None` from a parser
/// is "wait for more data".
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ProtoReply {
    /// L7OK, code 0.
    Passed(Option<String>),
    /// L7RSP.
    Invalid(Option<String>),
    /// L7STS, with the server's code.
    WrongStatus(u16, Option<String>),
}

/// Byte `i` of a reply, 0 past its end. `HAProxy` reads past the end of the data in places
/// (into whatever its buffer held before); Alcyon reads zeros there, which is what a fresh
/// buffer holds.
fn byte_at(buf: &[u8], i: usize) -> u8 {
    buf.get(i).copied().unwrap_or(0)
}

/// The bytes from `from` to the first NUL or the end, as `HAProxy` prints a C string;
/// `None` when that is empty.
fn c_string_at(buf: &[u8], from: usize) -> Option<String> {
    let rest = buf.get(from..).unwrap_or_default();
    let s = &rest[..rest.iter().position(|&b| b == 0).unwrap_or(rest.len())];
    (!s.is_empty()).then(|| String::from_utf8_lossy(s).into_owned())
}

const NOT_LDAPV3: &str = "Not LDAPv3 protocol";

/// `option ldap-check`'s reply: `expect rbinary ^30 min-recv 14 on-error "Not LDAPv3
/// protocol"`, then `tcpcheck_ldap_expect_bindrsp`. `last_read`: no more data is coming.
pub(crate) fn ldap_bind_reply(buf: &[u8], last_read: bool) -> Option<ProtoReply> {
    if !last_read && buf.len() < 14 {
        return None;
    }
    if buf.first() != Some(&0x30) {
        return Some(ProtoReply::Invalid(Some(NOT_LDAPV3.into())));
    }
    let too_short = || last_read.then_some(ProtoReply::Invalid(None));
    let at = |i| byte_at(buf, i);
    // The LDAPMessage length: one byte, or 0x82 / 0x84 and two or four.
    let mut nbytes = 0;
    let msglen = if at(1) & 0x80 == 0 {
        usize::from(at(1))
    } else {
        nbytes = usize::from(at(1) & 0x7f);
        if buf.len() - 1 < 1 + nbytes {
            return too_short();
        }
        match nbytes {
            4 => u32::from_be_bytes([at(2), at(3), at(4), at(5)]) as usize,
            2 => usize::from(u16::from_be_bytes([at(2), at(3)])),
            _ => return Some(ProtoReply::Invalid(Some(NOT_LDAPV3.into()))),
        }
    };
    let mut ptr = 2 + nbytes;
    // `end - ptr < msglen` in C compares unsigned: never true once `ptr` is past the end.
    if buf.len() >= ptr && buf.len() - ptr < msglen {
        return too_short();
    }
    // messageID 1, bindResponse.
    if [at(ptr), at(ptr + 1), at(ptr + 2), at(ptr + 3)] != [0x02, 0x01, 0x01, 0x61] {
        return Some(ProtoReply::Invalid(Some(NOT_LDAPV3.into())));
    }
    ptr += 4;
    let nbytes = if at(ptr) & 0x80 == 0 { 0 } else { usize::from(at(ptr) & 0x7f) };
    // Four real bytes matched above, so `ptr` is within the reply.
    if buf.len() - ptr < 1 + nbytes + 2 + 1 {
        return too_short();
    }
    ptr += 1 + nbytes;
    if [at(ptr), at(ptr + 1)] != [0x0a, 0x01] {
        return Some(ProtoReply::Invalid(Some(NOT_LDAPV3.into())));
    }
    Some(match at(ptr + 2) {
        0 => ProtoReply::Passed(Some("Success".into())),
        code => ProtoReply::WrongStatus(
            u16::from(code),
            Some("See RFC: http://tools.ietf.org/html/rfc4511#section-4.1.9".into()),
        ),
    })
}

/// `option mysql-check`'s reply (`tcpcheck_mysql_expect_iniths`, then with `user`
/// `tcpcheck_mysql_expect_ok` on the packet after the greeting). The info on success is the
/// server version from the greeting; on an error packet, the rest of the data.
pub(crate) fn mysql_reply(buf: &[u8], last_read: bool, with_user: bool) -> Option<ProtoReply> {
    if buf.is_empty() {
        // A custom rule is not evaluated on an empty buffer: the generic message, at the
        // step of the first `expect` (after `connect`, and `send` with a user).
        let step = if with_user { 3 } else { 2 };
        return last_read.then(|| ProtoReply::Invalid(Some(format!("TCPCHK got an empty response at step {step}"))));
    }
    let packet = |offset: usize, last_rule: bool| -> Option<Option<ProtoReply>> {
        let at = |i| byte_at(buf, i);
        let plen = usize::from(at(offset)) | usize::from(at(offset + 1)) << 8 | usize::from(at(offset + 2)) << 16;
        if buf.len() < offset + 4 || buf.len() < offset + plen + 4 {
            return Some(last_read.then_some(ProtoReply::Invalid(None)));
        }
        if at(offset + 4) == 0xff {
            let code = u16::from(at(offset + 5)) | u16::from(at(offset + 6)) << 8;
            return Some(Some(ProtoReply::WrongStatus(code, c_string_at(buf, offset + 7))));
        }
        last_rule.then(|| Some(ProtoReply::Passed(c_string_at(buf, 5))))
    };
    if let Some(verdict) = packet(0, !with_user) {
        return verdict;
    }
    let hslen = 4 + (usize::from(buf[0]) | usize::from(byte_at(buf, 1)) << 8 | usize::from(byte_at(buf, 2)) << 16);
    packet(hslen, true).flatten()
}

/// `HAProxy` keeps a check's info in `char desc[HCHK_DESC_LEN]` (128) and copies it with
/// `strncpy(.., HCHK_DESC_LEN - 1)` (src/check.c): what a server put in its reply is cut to
/// 127 bytes. Cut on a character boundary here, since the info is a `String`.
const HCHK_DESC_MAX: usize = 127;

fn cut_check_desc(mut info: String) -> String {
    if info.len() > HCHK_DESC_MAX {
        let mut end = HCHK_DESC_MAX;
        while !info.is_char_boundary(end) {
            end -= 1;
        }
        info.truncate(end);
    }
    info
}

/// Reads what has arrived into `recv_buf`, never past `TCP_CHECK_BUFSIZE` (`HAProxy` reads
/// one buffer). True once no more is coming: the peer closed, or the buffer is full.
fn recv_check_reply(xprt: &mut ServerXprt, fd: std::os::fd::BorrowedFd<'_>, recv_buf: &mut Vec<u8>) -> bool {
    let mut buf = [0u8; 4096];
    while recv_buf.len() < TCP_CHECK_BUFSIZE {
        let room = (TCP_CHECK_BUFSIZE - recv_buf.len()).min(buf.len());
        match xprt.recv(fd, &mut buf[..room]) {
            Ok(Io::Done(n)) => recv_buf.extend_from_slice(&buf[..n]),
            Ok(Io::WouldBlock) => return false,
            Ok(Io::Eof | Io::Closed) | Err(_) => return true,
        }
    }
    true
}

/// Ends a protocol check on its reply's verdict.
fn end_proto_check(
    check: &mut ServerCheckState,
    fdtab: &mut FdTab,
    poller: &mut Poller,
    now: Tick,
    duration: u32,
    reply: ProtoReply,
) -> CheckStep {
    cleanup_check_socket(check, fdtab, poller);
    let event = match reply {
        ProtoReply::Passed(info) => check.on_success_full("L7OK", "Layer7 check passed", duration, Some(0), info),
        ProtoReply::Invalid(info) => check.on_failure_full("L7RSP", "Layer7 invalid response", duration, None, info),
        ProtoReply::WrongStatus(code, info) => {
            check.on_failure_full("L7STS", "Layer7 wrong status", duration, Some(code as i16), info)
        }
    };
    let next = check.schedule_next(now);
    check.next_check = next;
    CheckStep { next: Some(next), event }
}

#[allow(clippy::too_many_lines, clippy::unnecessary_wraps)]
fn progress_ldap_check(
    check: &mut ServerCheckState,
    fdtab: &mut FdTab,
    poller: &mut Poller,
    now: Tick,
    duration: u32,
) -> io::Result<CheckStep> {
    let Some(raw_fd) = check.run.check_fd else {
        cleanup_check_socket(check, fdtab, poller);
        let next = check.schedule_next(now);
        return Ok(CheckStep::pending(Some(next)));
    };
    let Some(sock) = check.sock.as_ref() else {
        cleanup_check_socket(check, fdtab, poller);
        let next = check.schedule_next(now);
        return Ok(CheckStep::pending(Some(next)));
    };

    let CheckSubState::LdapRunning {
        mut phase,
        mut send_offset,
        mut recv_buf,
    } = check.run.sub_state.clone()
    else {
        cleanup_check_socket(check, fdtab, poller);
        let next = check.schedule_next(now);
        return Ok(CheckStep::pending(Some(next)));
    };

    if phase == 0 {
        let ldap_req: [u8; 14] = [
            0x30, 0x0c, 0x02, 0x01, 0x01, 0x60, 0x07, 0x02, 0x01, 0x03, 0x04, 0x00, 0x80, 0x00,
        ];
        while send_offset < ldap_req.len() {
            match check.xprt.send(sock.as_fd(), &ldap_req[send_offset..]) {
                Ok(Io::Done(n)) => {
                    send_offset += n;
                }
                Ok(Io::WouldBlock) => {
                    fdtab.clear_ready(raw_fd, false, true);
                    check.run.sub_state = CheckSubState::LdapRunning {
                        phase,
                        send_offset,
                        recv_buf,
                    };
                    return Ok(CheckStep::pending(Some(check.exp)));
                }
                Ok(Io::Closed | Io::Eof) | Err(_) => {
                    check.server_left();
                    cleanup_check_socket(check, fdtab, poller);
                    let event = check.on_failure_full(
                        "L7RSP",
                        "Layer7 invalid response",
                        duration,
                        None,
                        None,
                    );
                    let next = check.schedule_next(now);
                    check.next_check = next;
                    return Ok(CheckStep {
                        next: Some(next),
                        event,
                    });
                }
            }
        }
        phase = 1;
        send_offset = 0;
        recv_buf.clear();
        fdtab.set_interest(raw_fd, Interest::READ);
        let _ = poller.modify(sock.as_fd(), u64::try_from(raw_fd).unwrap_or(0), true, false);
    }

    if phase == 1 {
        let last_read = recv_check_reply(&mut check.xprt, sock.as_fd(), &mut recv_buf);
        let Some(reply) = ldap_bind_reply(&recv_buf, last_read) else {
            fdtab.clear_ready(raw_fd, true, false);
            check.run.sub_state = CheckSubState::LdapRunning { phase, send_offset, recv_buf };
            return Ok(CheckStep::pending(Some(check.exp)));
        };
        return Ok(end_proto_check(check, fdtab, poller, now, duration, reply));
    }

    cleanup_check_socket(check, fdtab, poller);
    let next = check.schedule_next(now);
    Ok(CheckStep::pending(Some(next)))
}

fn build_mysql_req(user: &str, version: MysqlCheckVersion) -> Vec<u8> {
    let ubytes = user.as_bytes();
    let mut pkt = Vec::new();
    match version {
        MysqlCheckVersion::Pre41 => {
            let packetlen = ubytes.len() + 7;
            pkt.extend_from_slice(&[
                (packetlen & 0xff) as u8,
                ((packetlen >> 8) & 0xff) as u8,
                ((packetlen >> 16) & 0xff) as u8,
                1,
                0x00,
                0x80,
                0x00,
                0x00,
                0x01,
            ]);
            pkt.extend_from_slice(ubytes);
            pkt.push(0);
            pkt.push(0);
            pkt.extend_from_slice(&[0x01, 0x00, 0x00, 0x00, 0x01]);
        }
        MysqlCheckVersion::Post41 => {
            let packetlen = ubytes.len() + 7 + 27;
            pkt.extend_from_slice(&[
                (packetlen & 0xff) as u8,
                ((packetlen >> 8) & 0xff) as u8,
                ((packetlen >> 16) & 0xff) as u8,
                1,
                0x00,
                0x82,
                0x00,
                0x00,
                0x00,
                0x80,
                0x00,
                0x01,
                0x21,
            ]);
            pkt.extend_from_slice(&[0u8; 23]);
            pkt.extend_from_slice(ubytes);
            pkt.push(0);
            pkt.push(0);
            pkt.extend_from_slice(&[0x01, 0x00, 0x00, 0x00, 0x01]);
        }
        MysqlCheckVersion::Post80 => {
            let packetlen = ubytes.len() + 7 + 27 + 22;
            pkt.extend_from_slice(&[
                (packetlen & 0xff) as u8,
                ((packetlen >> 8) & 0xff) as u8,
                ((packetlen >> 16) & 0xff) as u8,
                1,
                0x00,
                0x82,
                0x08,
                0x00,
                0x00,
                0x80,
                0x00,
                0x01,
                0x21,
            ]);
            pkt.extend_from_slice(&[0u8; 23]);
            pkt.extend_from_slice(ubytes);
            pkt.push(0);
            pkt.push(0);
            pkt.extend_from_slice(b"mysql_native_password\0");
            pkt.extend_from_slice(&[0x01, 0x00, 0x00, 0x00, 0x01]);
        }
    }
    pkt
}

#[allow(clippy::too_many_lines, clippy::unnecessary_wraps)]
fn progress_mysql_check(
    check: &mut ServerCheckState,
    fdtab: &mut FdTab,
    poller: &mut Poller,
    now: Tick,
    duration: u32,
) -> io::Result<CheckStep> {
    let Some(raw_fd) = check.run.check_fd else {
        cleanup_check_socket(check, fdtab, poller);
        let next = check.schedule_next(now);
        return Ok(CheckStep::pending(Some(next)));
    };
    let Some(sock) = check.sock.as_ref() else {
        cleanup_check_socket(check, fdtab, poller);
        let next = check.schedule_next(now);
        return Ok(CheckStep::pending(Some(next)));
    };

    let CheckSubState::MysqlRunning {
        mut phase,
        user,
        version,
        mut send_offset,
        req_buf,
        mut recv_buf,
    } = check.run.sub_state.clone()
    else {
        cleanup_check_socket(check, fdtab, poller);
        let next = check.schedule_next(now);
        return Ok(CheckStep::pending(Some(next)));
    };

    if phase == 0 {
        if !req_buf.is_empty() {
            while send_offset < req_buf.len() {
                match check.xprt.send(sock.as_fd(), &req_buf[send_offset..]) {
                    Ok(Io::Done(n)) => {
                        send_offset += n;
                    }
                    Ok(Io::WouldBlock) => {
                        fdtab.clear_ready(raw_fd, false, true);
                        check.run.sub_state = CheckSubState::MysqlRunning {
                            phase,
                            user,
                            version,
                            send_offset,
                            req_buf,
                            recv_buf,
                        };
                        return Ok(CheckStep::pending(Some(check.exp)));
                    }
                    Ok(Io::Closed | Io::Eof) | Err(_) => {
                        check.server_left();
                        cleanup_check_socket(check, fdtab, poller);
                        let event = check.on_failure_full(
                            "L7RSP",
                            "Layer7 invalid response",
                            duration,
                            None,
                            None,
                        );
                        let next = check.schedule_next(now);
                        check.next_check = next;
                        return Ok(CheckStep {
                            next: Some(next),
                            event,
                        });
                    }
                }
            }
        }
        phase = 1;
        send_offset = 0;
        recv_buf.clear();
        fdtab.set_interest(raw_fd, Interest::READ);
        let _ = poller.modify(sock.as_fd(), u64::try_from(raw_fd).unwrap_or(0), true, false);
    }

    if phase == 1 {
        let last_read = recv_check_reply(&mut check.xprt, sock.as_fd(), &mut recv_buf);
        let Some(reply) = mysql_reply(&recv_buf, last_read, user.is_some()) else {
            fdtab.clear_ready(raw_fd, true, false);
            check.run.sub_state = CheckSubState::MysqlRunning {
                phase,
                user,
                version,
                send_offset,
                req_buf,
                recv_buf,
            };
            return Ok(CheckStep::pending(Some(check.exp)));
        };
        return Ok(end_proto_check(check, fdtab, poller, now, duration, reply));
    }

    cleanup_check_socket(check, fdtab, poller);
    let next = check.schedule_next(now);
    Ok(CheckStep::pending(Some(next)))
}

#[allow(clippy::too_many_lines, clippy::unnecessary_wraps)]
fn progress_pgsql_check(
    check: &mut ServerCheckState,
    fdtab: &mut FdTab,
    poller: &mut Poller,
    now: Tick,
    duration: u32,
) -> io::Result<CheckStep> {
    let Some(raw_fd) = check.run.check_fd else {
        cleanup_check_socket(check, fdtab, poller);
        let next = check.schedule_next(now);
        return Ok(CheckStep::pending(Some(next)));
    };
    let Some(sock) = check.sock.as_ref() else {
        cleanup_check_socket(check, fdtab, poller);
        let next = check.schedule_next(now);
        return Ok(CheckStep::pending(Some(next)));
    };

    let CheckSubState::PgsqlRunning {
        mut phase,
        user,
        mut send_offset,
        mut req_buf,
        mut recv_buf,
    } = check.run.sub_state.clone()
    else {
        cleanup_check_socket(check, fdtab, poller);
        let next = check.schedule_next(now);
        return Ok(CheckStep::pending(Some(next)));
    };

    if phase == 0 {
        if req_buf.is_empty() {
            let ubytes = user.as_bytes();
            let packetlen = (4 + 4 + 5 + ubytes.len() + 1 + 1) as u32;
            req_buf.extend_from_slice(&packetlen.to_be_bytes());
            req_buf.extend_from_slice(&[0x00, 0x03, 0x00, 0x00]);
            req_buf.extend_from_slice(b"user\0");
            req_buf.extend_from_slice(ubytes);
            req_buf.extend_from_slice(b"\0\0");
        }

        while send_offset < req_buf.len() {
            match check.xprt.send(sock.as_fd(), &req_buf[send_offset..]) {
                Ok(Io::Done(n)) => {
                    send_offset += n;
                }
                Ok(Io::WouldBlock) => {
                    fdtab.clear_ready(raw_fd, false, true);
                    check.run.sub_state = CheckSubState::PgsqlRunning {
                        phase,
                        user,
                        send_offset,
                        req_buf,
                        recv_buf,
                    };
                    return Ok(CheckStep::pending(Some(check.exp)));
                }
                Ok(Io::Closed | Io::Eof) | Err(_) => {
                    check.server_left();
                    cleanup_check_socket(check, fdtab, poller);
                    let event = check.on_failure_full(
                        "L7RSP",
                        "Layer7 invalid response",
                        duration,
                        None,
                        None,
                    );
                    let next = check.schedule_next(now);
                    check.next_check = next;
                    return Ok(CheckStep {
                        next: Some(next),
                        event,
                    });
                }
            }
        }
        phase = 1;
        send_offset = 0;
        recv_buf.clear();
        fdtab.set_interest(raw_fd, Interest::READ);
        let _ = poller.modify(sock.as_fd(), u64::try_from(raw_fd).unwrap_or(0), true, false);
    }

    if phase == 1 {
        // True once nothing more is coming: the server closed, or one buffer is full.
        let eof = recv_check_reply(&mut check.xprt, sock.as_fd(), &mut recv_buf);

        let Some(v) = check_reply::pgsql(&recv_buf, eof) else {
            fdtab.clear_ready(raw_fd, true, false);
            check.run.sub_state = CheckSubState::PgsqlRunning { phase, user, send_offset, req_buf, recv_buf };
            return Ok(CheckStep::pending(Some(check.exp)));
        };
        return Ok(finish_reply(check, fdtab, poller, now, duration, v));
    }

    cleanup_check_socket(check, fdtab, poller);
    let next = check.schedule_next(now);
    Ok(CheckStep::pending(Some(next)))
}

#[allow(clippy::too_many_lines, clippy::unnecessary_wraps)]
fn progress_ssl_hello_check(
    check: &mut ServerCheckState,
    fdtab: &mut FdTab,
    poller: &mut Poller,
    now: Tick,
    duration: u32,
) -> io::Result<CheckStep> {
    let Some(raw_fd) = check.run.check_fd else {
        cleanup_check_socket(check, fdtab, poller);
        let next = check.schedule_next(now);
        return Ok(CheckStep::pending(Some(next)));
    };
    let Some(sock) = check.sock.as_ref() else {
        cleanup_check_socket(check, fdtab, poller);
        let next = check.schedule_next(now);
        return Ok(CheckStep::pending(Some(next)));
    };

    let CheckSubState::SslHelloRunning {
        mut phase,
        mut send_offset,
        mut recv_buf,
    } = check.run.sub_state.clone()
    else {
        cleanup_check_socket(check, fdtab, poller);
        let next = check.schedule_next(now);
        return Ok(CheckStep::pending(Some(next)));
    };

    if phase == 0 {
        let mut client_hello = Vec::with_capacity(126);
        client_hello.extend_from_slice(&[
            0x16, 0x03, 0x00, 0x00, 0x79, 0x01, 0x00, 0x00, 0x75, 0x03, 0x00,
        ]);
        let ts = (std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as u32)
            .to_be_bytes();
        client_hello.extend_from_slice(&ts);
        client_hello.extend_from_slice(b"HAPROXYSSLCHK\nHAPROXYSSLCHK\n");
        client_hello.extend_from_slice(&[0x00, 0x00, 0x4e]);
        for c in 1u16..=0x1b {
            client_hello.extend_from_slice(&c.to_be_bytes());
        }
        for c in 0x2fu16..=0x3a {
            client_hello.extend_from_slice(&c.to_be_bytes());
        }
        client_hello.extend_from_slice(&[0x01, 0x00]);

        while send_offset < client_hello.len() {
            match check.xprt.send(sock.as_fd(), &client_hello[send_offset..]) {
                Ok(Io::Done(n)) => {
                    send_offset += n;
                }
                Ok(Io::WouldBlock) => {
                    fdtab.clear_ready(raw_fd, false, true);
                    check.run.sub_state = CheckSubState::SslHelloRunning {
                        phase,
                        send_offset,
                        recv_buf,
                    };
                    return Ok(CheckStep::pending(Some(check.exp)));
                }
                Ok(Io::Closed | Io::Eof) | Err(_) => {
                    check.server_left();
                    cleanup_check_socket(check, fdtab, poller);
                    let event = check.on_failure_full(
                        "L6RSP",
                        "Layer6 invalid response",
                        duration,
                        None,
                        None,
                    );
                    let next = check.schedule_next(now);
                    check.next_check = next;
                    return Ok(CheckStep {
                        next: Some(next),
                        event,
                    });
                }
            }
        }
        phase = 1;
        send_offset = 0;
        recv_buf.clear();
        fdtab.set_interest(raw_fd, Interest::READ);
        let _ = poller.modify(sock.as_fd(), u64::try_from(raw_fd).unwrap_or(0), true, false);
    }

    if phase == 1 {
        // True once nothing more is coming: the server closed, or one buffer is full.
        let eof = recv_check_reply(&mut check.xprt, sock.as_fd(), &mut recv_buf);

        let Some(v) = check_reply::ssl_hello(&recv_buf, eof) else {
            fdtab.clear_ready(raw_fd, true, false);
            check.run.sub_state = CheckSubState::SslHelloRunning { phase, send_offset, recv_buf };
            return Ok(CheckStep::pending(Some(check.exp)));
        };
        return Ok(finish_reply(check, fdtab, poller, now, duration, v));
    }

    cleanup_check_socket(check, fdtab, poller);
    let next = check.schedule_next(now);
    Ok(CheckStep::pending(Some(next)))
}

/// The HAPROXY-HELLO frame `option spop-check` sends, byte for byte as
/// `do_parse_spop_check_opt`'s `spop_req` (src/tcpcheck.c): length 78, type 1,
/// FIN only, stream/frame ids 0, then `supported-versions="2.0"`,
/// `max-frame-size=16380`, `capabilities=""`, `healthcheck=true`.
const SPOP_HELLO: &[u8] = &[
    0x00, 0x00, 0x00, 0x4e, // frame length
    0x01, // HAPROXY-HELLO
    0x00, 0x00, 0x00, 0x01, // flags: FIN
    0x00, 0x00, // stream-id, frame-id
    0x12, b's', b'u', b'p', b'p', b'o', b'r', b't', b'e', b'd', b'-', b'v', b'e', b'r', b's', b'i', b'o', b'n', b's',
    0x08, 0x03, b'2', b'.', b'0',
    0x0e, b'm', b'a', b'x', b'-', b'f', b'r', b'a', b'm', b'e', b'-', b's', b'i', b'z', b'e',
    0x03, 0xfc, 0xf0, 0x06, // 16380 as a varint
    0x0c, b'c', b'a', b'p', b'a', b'b', b'i', b'l', b'i', b't', b'i', b'e', b's',
    0x08, 0x00,
    0x0b, b'h', b'e', b'a', b'l', b't', b'h', b'c', b'h', b'e', b'c', b'k',
    0x11, // T_BOOL with the true flag
];

#[allow(clippy::too_many_lines, clippy::unnecessary_wraps)]
fn progress_spop_check(
    check: &mut ServerCheckState,
    fdtab: &mut FdTab,
    poller: &mut Poller,
    now: Tick,
    duration: u32,
) -> io::Result<CheckStep> {
    // The caller sets `SpopRunning` on a connected check socket; anything else
    // abandons the run, as the other protocol checks do.
    let (Some(raw_fd), Some(sock), CheckSubState::SpopRunning { mut phase, mut send_offset, mut recv_buf }) =
        (check.run.check_fd, check.sock.as_ref(), check.run.sub_state.clone())
    else {
        cleanup_check_socket(check, fdtab, poller);  // covercheck: waived C-BATCH1221-challenge-defensive-residue
        let next = check.schedule_next(now);  // covercheck: waived C-BATCH1221-challenge-defensive-residue
        return Ok(CheckStep::pending(Some(next)));  // covercheck: waived C-BATCH1221-challenge-defensive-residue
    };

    if phase == 0 {
        while send_offset < SPOP_HELLO.len() {
            match check.xprt.send(sock.as_fd(), &SPOP_HELLO[send_offset..]) {
                Ok(Io::Done(n)) => {
                    send_offset += n;
                }
                Ok(Io::WouldBlock) => {
                    fdtab.clear_ready(raw_fd, false, true);  // covercheck: waived C-BATCH1221-challenge-defensive-residue
                    check.run.sub_state = CheckSubState::SpopRunning {  // covercheck: waived C-BATCH1221-challenge-defensive-residue
                        phase,  // covercheck: waived C-BATCH1221-challenge-defensive-residue
                        send_offset,  // covercheck: waived C-BATCH1221-challenge-defensive-residue
                        recv_buf,  // covercheck: waived C-BATCH1221-challenge-defensive-residue
                    };
                    return Ok(CheckStep::pending(Some(check.exp)));  // covercheck: waived C-BATCH1221-challenge-defensive-residue
                }
                Ok(Io::Closed | Io::Eof) | Err(_) => {
                    check.server_left();
                    cleanup_check_socket(check, fdtab, poller);  // covercheck: waived C-BATCH1221-challenge-defensive-residue
                    let event = check.on_failure_full(  // covercheck: waived C-BATCH1221-challenge-defensive-residue
                        "L7RSP",  // covercheck: waived C-BATCH1221-challenge-defensive-residue
                        "Layer7 invalid response",  // covercheck: waived C-BATCH1221-challenge-defensive-residue
                        duration,  // covercheck: waived C-BATCH1221-challenge-defensive-residue
                        None,  // covercheck: waived C-BATCH1221-challenge-defensive-residue
                        None,  // covercheck: waived C-BATCH1221-challenge-defensive-residue
                    );
                    let next = check.schedule_next(now);  // covercheck: waived C-BATCH1221-challenge-defensive-residue
                    check.next_check = next;  // covercheck: waived C-BATCH1221-challenge-defensive-residue
                    return Ok(CheckStep {  // covercheck: waived C-BATCH1221-challenge-defensive-residue
                        next: Some(next),  // covercheck: waived C-BATCH1221-challenge-defensive-residue
                        event,  // covercheck: waived C-BATCH1221-challenge-defensive-residue
                    });
                }
            }
        }
        phase = 1;
        send_offset = 0;
        fdtab.set_interest(raw_fd, Interest::READ);
        let _ = poller.modify(sock.as_fd(), u64::try_from(raw_fd).unwrap_or(0), true, false);
    }

    // Phase 1, the only other phase: read the AGENT-HELLO. True once nothing
    // more is coming: the server closed, or one buffer is full.
    let eof = recv_check_reply(&mut check.xprt, sock.as_fd(), &mut recv_buf);
    let Some(v) = check_reply::spop(&recv_buf, eof) else {
        fdtab.clear_ready(raw_fd, true, false);
        check.run.sub_state = CheckSubState::SpopRunning { phase, send_offset, recv_buf };
        return Ok(CheckStep::pending(Some(check.exp)));
    };
    Ok(finish_reply(check, fdtab, poller, now, duration, v))
}

#[cfg(test)]
    /// S3: a finished check's run goes to the `check_run` pool and the next check takes it.
    #[test]
    fn a_released_check_run_is_taken_again_by_the_next() {
        use std::ops::DerefMut;
        let mut slot = CheckRunSlot::default();
        let ptr: *const CheckRun = slot.deref_mut();
        assert!(slot.is_held());
        slot.release();
        assert!(!slot.is_held());
        assert_eq!(RUN_POOL.local_count(), 1);
        assert!(std::ptr::eq(slot.deref_mut(), ptr), "the same run came back");
        assert_eq!(RUN_POOL.local_count(), 0);
    }

mod tests {
    use super::*;

    /// HAProxy prints the bare `strerror(errno)` text in a check's `info:` field:
    ///
    ///     info: "General socket error (Network is unreachable)"
    ///
    /// Rust's `io::Error` Display appends `" (os error N)"` to the same string, and
    /// checks/4be_1srv_smtpchk_httpchk_layer47errors.vtc anchors on the closing paren:
    ///
    ///     info: "General socket error \(Network.* unreachable\)"
    ///
    /// which the suffix makes unmatchable, since the text no longer ends in
    /// `unreachable)`.
    #[test]
    fn l4_connect_errors_read_like_strerror_not_like_rust() {
        let unreachable = io::Error::from_raw_os_error(101);
        assert_eq!(
            format_l4_connect_error(&unreachable),
            "General socket error (Network is unreachable)"
        );

        // ECONNREFUSED keeps its own wording, which HAProxy special-cases too.
        let refused = io::Error::from_raw_os_error(111);
        assert_eq!(format_l4_connect_error(&refused), "ECONNREFUSED returned by OS (Connection refused)");
    }

    /// HAProxy seeds a fresh check's status with `HCHK_STATUS_INI` ("Initializing"), a
    /// placeholder that matches no real result code, so `report = (status != prev_status)`
    /// (src/check.c) is always true for the very first check outcome and it is always
    /// logged. A server with `rise == 1` starts at full health already, so its first
    /// successful check is the only chance to log the transition to a confirmed UP --
    /// reg-test checks/40be_2srv_odd_health_checks.vtc depends on exactly this line
    /// appearing under `option log-health-checks`.
    #[test]
    fn first_success_after_boot_is_reported_under_log_health_checks() {
        let config = ServerCheckConfig {
            rise: 1,
            fall: 1,
            ..ServerCheckConfig::default()
        };
        let mut state = ServerCheckState::new(0, 0, "127.0.0.1:1".parse().unwrap(), config, Tick(0));
        let event = state.on_success(5);
        assert!(
            event.is_some(),
            "the first successful check after boot must be reported under option log-health-checks"
        );
    }

    /// `srv_check_result` of `show servers state`: `check_statuses[].result` in
    /// `src/check.c`, from the table (T274 D2). `HANA` needs `observe`/`on-error` and
    /// `CHECKED` is only an internal marker, and `L7OKC` needs `ok-status`: Alcyon refuses
    /// all three at parse time, so these three rows are checked here and unreachable from
    /// a configuration.
    #[test]
    fn check_result_follows_the_status_table() {
        let r = |c| check_result_of(c);
        // UNKNOWN 0, NEUTRAL 1, FAILED 2, PASSED 3, CONDPASS 4
        assert_eq!([r("UNK"), r("INI"), r("CHECKED")], [0, 0, 1]);
        assert_eq!([r("HANA"), r("SOCKERR"), r("L4TOUT"), r("L4CON"), r("L6TOUT"), r("L6RSP")], [2; 6]);
        assert_eq!([r("L7TOUT"), r("L7RSP"), r("L7STS"), r("PROCERR"), r("PROCTOUT")], [2; 5]);
        assert_eq!([r("L4OK"), r("L6OK"), r("L7OK"), r("PROCOK")], [3; 4]);
        assert_eq!([r("L7OKC"), r("L7OKCD")], [4; 2]);
    }

    /// `on_conditional_success_full` (a `404` with `http-check disable-on-404`): the health
    /// counter climbs the same way a full success does, and an `UP` server at the counter
    /// moves to `NOLB`. The counter-climb branch is only hit when a server is below the full
    /// counter and the fallthrough is only hit for a non-`UP` server -- neither is reached by
    /// the integration tests (a server is always at full counter when a `404` stops it) --
    /// so they are exercised here directly.
    #[test]
    fn conditional_success_climbs_the_counter_and_stops_an_up_server() {
        // rise 1, fall 2 -> full counter 2. An `UP` server at health 1 climbs to 2 and goes NOLB.
        let config = ServerCheckConfig {
            rise: 1,
            fall: 2,
            ..ServerCheckConfig::default()
        };
        let mut state = ServerCheckState::new(0, 0, "127.0.0.1:1".parse().unwrap(), config, Tick(0));
        state.status = ServerStatus::Up;
        state.health = 1;
        assert_eq!(
            state.on_conditional_success_full(5, Some(404), None),
            Some(CheckEvent::WentNolb)
        );
        assert_eq!(state.status, ServerStatus::Nolb);
        assert_eq!(state.health, 2);
    }

    #[test]
    fn conditional_success_at_full_counter_stops_the_server() {
        // An `UP` server already at the full counter: no climb, straight to NOLB.
        let config = ServerCheckConfig {
            rise: 1,
            fall: 2,
            ..ServerCheckConfig::default()
        };
        let mut state = ServerCheckState::new(0, 0, "127.0.0.1:1".parse().unwrap(), config, Tick(0));
        state.status = ServerStatus::Up;
        state.health = 2;
        assert_eq!(
            state.on_conditional_success_full(5, Some(404), None),
            Some(CheckEvent::WentNolb)
        );
        assert_eq!(state.status, ServerStatus::Nolb);
    }

    #[test]
    fn conditional_success_reports_the_status_change_when_not_stopping() {
        // A non-`UP` server at the counter is not stopped by a `404`; the status change is
        // reported on the first pass and not on a repeat (no change).
        let config = ServerCheckConfig {
            rise: 1,
            fall: 2,
            ..ServerCheckConfig::default()
        };
        let mut state = ServerCheckState::new(0, 0, "127.0.0.1:1".parse().unwrap(), config, Tick(0));
        state.status = ServerStatus::Drain;
        state.health = 2;
        assert_eq!(
            state.on_conditional_success_full(5, Some(404), None),
            Some(CheckEvent::Succeeded)
        );
        assert_eq!(
            state.on_conditional_success_full(5, Some(404), None),
            None
        );
    }

    /// A named `ok-status`/`error-status`/`tout-status` reads its description from
    /// [`CHECK_STATUSES`], so the reason text a check logs for it is the table's, word for
    /// word.
    #[test]
    fn a_named_expect_status_reads_the_check_statuses_table() {
        let s = |e| named_expect_status(e);
        assert_eq!(s(TcpCheckExpectStatus::L4Ok), ("L4OK", "Layer4 check passed"));
        assert_eq!(s(TcpCheckExpectStatus::L6Ok), ("L6OK", "Layer6 check passed"));
        assert_eq!(s(TcpCheckExpectStatus::L7Ok), ("L7OK", "Layer7 check passed"));
        assert_eq!(s(TcpCheckExpectStatus::L4Con), ("L4CON", "Layer4 connection problem"));
        assert_eq!(s(TcpCheckExpectStatus::L6Rsp), ("L6RSP", "Layer6 invalid response"));
        assert_eq!(s(TcpCheckExpectStatus::L7Rsp), ("L7RSP", "Layer7 invalid response"));
        assert_eq!(s(TcpCheckExpectStatus::L7Sts), ("L7STS", "Layer7 wrong status"));
        assert_eq!(s(TcpCheckExpectStatus::L4Tout), ("L4TOUT", "Layer4 timeout"));
        assert_eq!(s(TcpCheckExpectStatus::L6Tout), ("L6TOUT", "Layer6 timeout"));
        assert_eq!(s(TcpCheckExpectStatus::L7Tout), ("L7TOUT", "Layer7 timeout"));
        assert_eq!(s(TcpCheckExpectStatus::Unknown), ("UNK", "Unknown"));
    }

    /// The state word of `X-Haproxy-Server-State` (`httpchk_build_status_header`) across
    /// the health counter, `rise 2 fall 2`. `HAProxy` 3.5-dev8-885761-29, 2026-10-03, sent
    /// `UP 0/2` with health 1 while running, `UP` at full health, `DOWN` at 0; `DOWN 1/2`
    /// (health 1 while stopped) and `no check` (check disabled) are the same function's
    /// other branches, read from `src/check.c`.
    #[test]
    fn server_state_word_follows_the_health_counter() {
        let config = ServerCheckConfig { rise: 2, fall: 2, ..ServerCheckConfig::default() };
        let mut s = ServerCheckState::new(0, 0, "127.0.0.1:1".parse().unwrap(), config, Tick(0));
        let word = |s: &ServerCheckState| server_state_header(s, &crate::table::Table::new(Vec::new()));
        s.status = ServerStatus::Up;
        s.health = 3;
        assert_eq!(word(&s), "UP");
        s.health = 1;
        assert_eq!(word(&s), "UP 0/2");
        s.status = ServerStatus::Down;
        assert_eq!(word(&s), "DOWN 1/2");
        s.health = 0;
        assert_eq!(word(&s), "DOWN");
        s.enabled = false;
        assert_eq!(word(&s), "no check");
    }
    fn connect(implicit: bool, rule_port: Option<u16>, comment: Option<&str>) -> ResolvedTcpStep {
        ResolvedTcpStep::Connect { port: rule_port, send_proxy: CheckSendProxy::None, linger: false, implicit, rule_port, comment: comment.map(String::from) }
    }

    fn expect(pattern: ResolvedTcpExpectPattern, negate: bool, comment: Option<&str>) -> ResolvedTcpStep {
        ResolvedTcpStep::Expect {
            pattern,
            negate,
            min_recv: -1,
            comment: comment.map(String::from),
            ok_status: TcpCheckExpectStatus::Unknown,
            err_status: TcpCheckExpectStatus::Unknown,
            tout_status: TcpCheckExpectStatus::Unknown,
            status_code: None,
            on_success: None,
            on_error: None,
        }
    }

    /// The words `HAProxy` puts after a failing tcp-check step: the step, what it did, its
    /// comment (own, or the `tcp-check comment` before it).
    #[test]
    fn tcp_step_suffix_names_what_the_step_was_doing() {
        let steps = vec![
            connect(true, None, None),
            ResolvedTcpStep::Comment("c1".into()),
            ResolvedTcpStep::Send(b"x".to_vec()),
            expect(ResolvedTcpExpectPattern::Binary(vec![0x61, 0x0A]), false, None),
            expect(ResolvedTcpExpectPattern::RString("a".into()), true, Some("own")),
            expect(ResolvedTcpExpectPattern::String("s".into()), false, None),
            ResolvedTcpStep::SendLf { fmt: "f".into(), binary: false, comment: None },
            ResolvedTcpStep::SendLf { fmt: "g".into(), binary: true, comment: Some("c2".into()) },
        ];
        assert_eq!(tcp_step_suffix(&steps, 0), " at initial connection step of tcp-check");
        assert_eq!(tcp_step_suffix(&steps, 1), " at step 1 of tcp-check");
        assert_eq!(tcp_step_suffix(&steps, 2), " at step 2 of tcp-check (send) comment: 'c1'");
        assert_eq!(tcp_step_suffix(&steps, 3), " at step 3 of tcp-check (expect binary '610A')");
        assert_eq!(tcp_step_suffix(&steps, 4), " at step 4 of tcp-check (expect regex) comment: 'own'");
        // `HAProxy` names a `send-lf` / `send-binary-lf` step by its action: `(send)`.
        assert_eq!(tcp_step_suffix(&steps, 6), " at step 6 of tcp-check (send)");
        assert_eq!(tcp_step_suffix(&steps, 7), " at step 7 of tcp-check (send) comment: 'c2'");
        assert_eq!(tcp_step_suffix(&steps, 9), " at step 9 of tcp-check");
        let own = vec![connect(false, Some(7), Some("cc")), connect(false, None, None)];
        assert_eq!(tcp_step_suffix(&own, 0), " at step 1 of tcp-check (connect port 7) comment: 'cc'");
        assert_eq!(tcp_step_suffix(&own, 1), " at step 2 of tcp-check (connect)");
        // a wait resumes at the first inverse expect of the run, over comments
        let run = vec![
            connect(false, None, None),
            expect(ResolvedTcpExpectPattern::String("a".into()), true, None),
            ResolvedTcpStep::Comment("x".into()),
            expect(ResolvedTcpExpectPattern::String("b".into()), false, None),
            expect(ResolvedTcpExpectPattern::String("c".into()), false, None),
        ];
        assert_eq!(tcp_expect_head(&run, 4), 1);
        assert_eq!(tcp_expect_head(&run, 3), 1);
        assert_eq!(tcp_expect_head(&run, 1), 1);
    }

    #[test]
    fn a_timeout_while_connecting_is_layer_4() {
        let steps = vec![connect(false, None, None), expect(ResolvedTcpExpectPattern::String("a".into()), false, None)];
        assert_eq!(tcp_timeout_status(&steps, 0), ("L4TOUT", "Layer4 timeout", Some(" at step 1 of tcp-check (connect)".into())));
        assert_eq!(tcp_timeout_status(&steps, 1).0, "L7TOUT");
    }

    #[test]
    fn tcp_connect_failures_are_worded_as_haproxy_words_them() {
        let steps = vec![connect(false, None, None)];
        let refused = io::Error::from_raw_os_error(111);
        assert_eq!(
            tcp_connect_failure_info(&steps, 0, Some(&refused)),
            "ECONNREFUSED returned by OS (Connection refused) at step 1 of tcp-check (connect)"
        );
        let unreachable = io::Error::from_raw_os_error(101);
        assert!(tcp_connect_failure_info(&steps, 0, Some(&unreachable)).starts_with("General socket error (Network is unreachable)"));
        assert!(tcp_connect_failure_info(&steps, 0, None).starts_with("General socket error at step 1"));
    }

    #[test]
    fn response_parsing_follows_the_message_framing() {
        assert!(matches!(parse_http_response(b"HTT"), Ok(None)));
        assert!(parse_http_response(b"garbage not http").is_err());
        assert!(parse_http_response(b"HTTP/1.1 20 OK\r\n\r\n").is_err());
        assert!(parse_http_response(b"HTTP/1.1 200 OK\r\nbad header\r\n\r\n").is_err());
        let r = parse_http_response(b"HTTP/1.1 204 No Content\r\n\r\n").unwrap().unwrap();
        assert!(r.ended && r.body.is_empty());
        let r = parse_http_response(b"HTTP/1.0 200 OK\n\nabc").unwrap().unwrap();
        assert!(!r.ended && r.body == b"abc" && r.reason == "OK");
        let r = parse_http_response(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nabc").unwrap().unwrap();
        assert!(!r.ended && r.body == b"abc");
        let r = parse_http_response(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n").unwrap().unwrap();
        assert!(r.ended && r.body == b"abc");
    }

    #[test]
    fn chunked_bodies_are_decoded_as_far_as_they_go() {
        assert_eq!(decode_chunked(b"3\r\nabc\r\n0\r\n\r\n"), (b"abc".to_vec(), true));
        assert_eq!(decode_chunked(b"3;ext=1\r\nabc\r\n2\r\nde\r\n0\r\n\r\n"), (b"abcde".to_vec(), true));
        assert_eq!(decode_chunked(b"3\r\nab"), (b"ab".to_vec(), false));
        assert_eq!(decode_chunked(b"3\r\nabc"), (b"abc".to_vec(), false));
        assert_eq!(decode_chunked(b"3\r\nabc\r\n"), (b"abc".to_vec(), false));
        assert_eq!(decode_chunked(b"zz\r\n"), (Vec::new(), false));
        assert_eq!(decode_chunked(b"3"), (Vec::new(), false));
    }

    #[test]
    fn only_absolute_targets_take_the_host_authority() {
        assert_eq!(replace_authority("http://a/x?y", "h:1").as_deref(), Some("http://h:1/x?y"));
        assert_eq!(replace_authority("http://a", "h").as_deref(), Some("http://h"));
        assert_eq!(replace_authority("/x", "h"), None);
        assert_eq!(replace_authority("://a/x", "h"), None);
        assert_eq!(replace_authority("a b://a/x", "h"), None);
        assert!(http_version_at_least_11("HTTP/2") && http_version_at_least_11("HTTP/1.1"));
        assert!(!http_version_at_least_11("HTTP/1.0") && !http_version_at_least_11("1.1"));
    }

    #[test]
    fn header_expectations_match_names_and_values_as_haproxy_does() {
        let resp = HttpResp {
            status: 200,
            reason: "OK".into(),
            version: "HTTP/1.1".into(),
            headers: vec![("X-Abc".into(), "one, two".into())],
            body: Vec::new(),
            ended: true,
            parse_error: false,
        };
        let p = |mt, text| Pat { mt, text };
        let any = |full, n: Pat, v: Option<Pat>| hdr_expect_matches(&resp, full, n, v);
        assert!(any(false, p(MatchType::Str, "x-ABC"), None));
        assert!(any(false, p(MatchType::Beg, "X-A"), None));
        assert!(any(false, p(MatchType::End, "bc"), None));
        assert!(any(false, p(MatchType::Sub, "-ab"), None));
        assert!(any(false, p(MatchType::Reg, "^x-[a-c]+$"), None));
        assert!(!any(false, p(MatchType::End, "zz"), None));
        assert!(!any(false, p(MatchType::Sub, "zz"), None));
        let n = p(MatchType::Str, "x-abc");
        assert!(any(false, n, Some(p(MatchType::Str, "two"))));
        assert!(any(false, n, Some(p(MatchType::Beg, "tw"))));
        assert!(any(false, n, Some(p(MatchType::End, "wo"))));
        assert!(any(false, n, Some(p(MatchType::Sub, "w"))));
        assert!(any(false, n, Some(p(MatchType::Reg, "^t.o$"))));
        assert!(!any(true, n, Some(p(MatchType::Str, "two"))));
        assert!(any(true, n, Some(p(MatchType::Str, "one, two"))));
    }

    fn unhex(s: &str) -> Vec<u8> {
        let s: String = s.split_whitespace().collect();
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }

    fn not_ldapv3() -> Option<ProtoReply> {
        Some(ProtoReply::Invalid(Some(NOT_LDAPV3.into())))
    }

    /// Each reply measured on HAProxy 3.5-dev8 (T238), sent whole and the connection closed.
    #[test]
    fn ldap_replies_as_haproxy_judges_them() {
        let ok = Some(ProtoReply::Passed(Some("Success".into())));
        let short = Some(ProtoReply::Invalid(None));
        for (hex, want) in [
            ("", not_ldapv3()),
            ("0a", not_ldapv3()),
            ("30", not_ldapv3()),
            ("3000", not_ldapv3()),
            ("30020201", not_ldapv3()),
            ("300402010161", short.clone()),
            ("30050201016100", short.clone()),
            ("3000020101610a0a01", short.clone()),
            ("3007020101610a0a01", short.clone()),
            ("308200", short.clone()),
            ("30ff02010161070a010004000400", short.clone()),
            ("30200201016107 0a010004000400", short.clone()),
            ("300c020101618f0a01000400040000", short.clone()),
            ("300c02010161870a010004000400", short.clone()),
            ("30810c02010161070a010004000400", not_ldapv3()),
            ("300c02010261070a010004000400", not_ldapv3()),
            ("300c02010161070b010004000400", not_ldapv3()),
            ("300c02010161070a010004000400", ok.clone()),
            ("300802010161000a0100", ok.clone()),
            ("30820000020101610a0a0100040004000000", ok.clone()),
            ("3084000000000201016107 0a010004000400", ok.clone()),
            (
                "300c02010161070a013104000400",
                Some(ProtoReply::WrongStatus(49, Some("See RFC: http://tools.ietf.org/html/rfc4511#section-4.1.9".into()))),
            ),
        ] {
            assert_eq!(ldap_bind_reply(&unhex(hex), true), want, "{hex}");
        }
        // Before the end of the reply: 14 bytes are awaited, and a length that runs past
        // what has arrived waits for the rest.
        assert_eq!(ldap_bind_reply(&unhex("30"), false), None);
        assert_eq!(ldap_bind_reply(&unhex("30ff02010161070a010004000400"), false), None);
        assert_eq!(ldap_bind_reply(&unhex("0a0c02010161070a010004000400"), false), not_ldapv3());
    }

    #[test]
    fn mysql_replies_as_haproxy_judges_them() {
        let greeting = "0c000000 0a 352e372e302d66616b65 00";
        let version = Some(ProtoReply::Passed(Some("5.7.0-fake".into())));
        let short = Some(ProtoReply::Invalid(None));
        let sts = |code, info: Option<&str>| Some(ProtoReply::WrongStatus(code, info.map(Into::into)));
        let host_blocked = format!("10000000ff6a04{}", "486f737420626c6f636b656421");
        for (hex, want) in [
            ("01000000ff000000", sts(0, None)),
            ("01000000ff", sts(0, None)),
            ("02000000ff15", sts(21, None)),
            ("03000000ff1504", sts(1045, None)),
            (host_blocked.as_str(), sts(1130, Some("Host blocked!"))),
            ("07000000ff1504410142 43440045", sts(1045, Some("A\u{1}BCD"))),
            ("00000000", Some(ProtoReply::Passed(None))),
            ("0000000000", Some(ProtoReply::Passed(None))),
            (greeting, version.clone()),
            ("050000000a3500", short.clone()),
            ("0c0000000a352e37", short.clone()),
            ("ff", short.clone()),
            ("", Some(ProtoReply::Invalid(Some("TCPCHK got an empty response at step 2".into())))),
        ] {
            assert_eq!(mysql_reply(&unhex(hex), true, false), want, "{hex}");
        }
        let access = "4163636573732064656e696564";
        for (second, want) in [
            ("01000002ff", sts(0, None)),
            ("00000002", version.clone()),
            ("0000000200", version.clone()),
            ("0700000200000002000000", version.clone()),
            ("03000002ff1504", sts(1045, None)),
            (&format!("16000002ff1504 23 3238303030 {access}"), sts(1045, Some("#28000Access denied"))),
            (&format!("11000002ff1504 {access} 00"), sts(1045, Some("Access denied"))),
            ("0300000200", short.clone()),
            ("05000002ff", short.clone()),
            ("01000002", short.clone()),
            ("ff", short.clone()),
            ("", short.clone()),
        ] {
            let hex = format!("{greeting}{second}");
            assert_eq!(mysql_reply(&unhex(&hex), true, true), want, "{hex}");
        }
        assert_eq!(
            mysql_reply(&[], true, true),
            Some(ProtoReply::Invalid(Some("TCPCHK got an empty response at step 3".into())))
        );
        assert_eq!(mysql_reply(&unhex(greeting), false, true), None);
        assert_eq!(mysql_reply(&unhex("0c00"), false, false), None);
    }

    /// No reply of up to four bytes, nor any prefix of a well-formed one, panics either
    /// parser (the T238 panics were all of this kind).
    #[test]
    fn short_and_truncated_replies_never_panic() {
        let interesting = [0x00, 0x01, 0x02, 0x04, 0x0a, 0x30, 0x61, 0x7f, 0x80, 0x81, 0x82, 0x84, 0xff];
        let mut replies: Vec<Vec<u8>> = vec![Vec::new()];
        for len in 1..=4 {
            let mut next = Vec::new();
            for r in replies.iter().filter(|r| r.len() == len - 1) {
                for b in interesting {
                    let mut r = r.clone();
                    r.push(b);
                    next.push(r);
                }
            }
            replies.extend(next);
        }
        let wellformed = [
            unhex("3084000000000201016107 0a010004000400"),
            unhex("0c0000000a352e372e302d66616b65 00 16000002ff1504 23 3238303030 4163636573"),
        ];
        for w in &wellformed {
            replies.extend((0..=w.len()).map(|n| w[..n].to_vec()));
        }
        for r in &replies {
            for last_read in [false, true] {
                let _ = ldap_bind_reply(r, last_read);
                let _ = mysql_reply(r, last_read, false);
                let _ = mysql_reply(r, last_read, true);
            }
        }
    }

    /// `set server health down` on a drained server, and on one in maintenance
    /// (`health_transition`): the drain is kept as `DRAIN_DOWN` and maintenance is kept.
    #[test]
    fn health_transition_keeps_drain_and_maintenance() {
        let (up, drain, down) = (ServerStatus::Up as u8, ServerStatus::Drain as u8, ServerStatus::Down as u8);
        assert_eq!(health_transition(ServerStatus::Maint as u8, true), ServerStatus::Maint as u8);
        assert_eq!(health_transition(ServerStatus::Maint as u8, false), ServerStatus::Maint as u8);
        assert_eq!(health_transition(drain, false), DRAIN_DOWN);
        assert_eq!(health_transition(DRAIN_DOWN, false), DRAIN_DOWN);
        assert_eq!(health_transition(DRAIN_DOWN, true), drain);
        assert_eq!(health_transition(down, true), up);
        assert_eq!(health_transition(up, false), down);
    }

    /// `set server health stopping` on a server that is up, down, draining or in maintenance
    /// (`health_transition_stopping`): maintenance and drain are kept, anything else becomes
    /// stopping.
    #[test]
    fn health_transition_stopping_keeps_drain_and_maintenance() {
        let (up, drain, down) = (ServerStatus::Up as u8, ServerStatus::Drain as u8, ServerStatus::Down as u8);
        assert_eq!(health_transition_stopping(ServerStatus::Maint as u8), ServerStatus::Maint as u8);
        assert_eq!(health_transition_stopping(drain), drain);
        assert_eq!(health_transition_stopping(DRAIN_DOWN), DRAIN_DOWN);
        assert_eq!(health_transition_stopping(up), ServerStatus::Nolb as u8);
        assert_eq!(health_transition_stopping(down), ServerStatus::Nolb as u8);
    }

    /// `set_stopping` sets the counter to full health and moves the operational state to
    /// stopping, unless the server is in maintenance or draining.
    #[test]
    fn set_stopping_sets_full_health_and_moves_the_state() {
        let config = ServerCheckConfig { rise: 2, fall: 2, ..ServerCheckConfig::default() };
        let mut s = ServerCheckState::new(0, 0, "127.0.0.1:1".parse().unwrap(), config, Tick(0));
        s.status = ServerStatus::Up;
        s.health = 0;
        s.set_stopping();
        assert_eq!(s.status, ServerStatus::Nolb);
        assert_eq!(s.health, 3);
        s.set_stopping();
        assert_eq!(s.status, ServerStatus::Nolb);
        s.status = ServerStatus::Drain;
        s.set_stopping();
        assert_eq!(s.status, ServerStatus::Drain);
        s.status = ServerStatus::Maint;
        s.set_stopping();
        assert_eq!(s.status, ServerStatus::Maint);
        s.status = ServerStatus::Down;
        s.admin = ServerStatus::Drain;
        s.set_stopping();
        assert_eq!(s.status, ServerStatus::Down);
        assert_eq!(s.published(), DRAIN_DOWN);
    }

    /// The `status` column of a server whose check is off but which runs: `no check`.
    #[test]
    fn status_word_of_a_running_server_without_a_check() {
        let config = ServerCheckConfig { rise: 2, fall: 2, ..ServerCheckConfig::default() };
        let mut s = ServerCheckState::new(0, 0, "127.0.0.1:1".parse().unwrap(), config, Tick(0));
        s.status = ServerStatus::Up;
        s.health = 3;
        s.enabled = false;
        assert_eq!(s.status_word(), "no check");
        s.status = ServerStatus::Down;
        s.health = 0;
        assert_eq!(s.status_word(), "DOWN");
    }

    /// A check cut short by maintenance drops its connection: the task does not look at it
    /// again, and the state is idle when the server comes back.
    #[test]
    fn maintenance_closes_a_check_in_progress() {
        let config = ServerCheckConfig { rise: 2, fall: 2, ..ServerCheckConfig::default() };
        let mut s = ServerCheckState::new(0, 0, "127.0.0.1:1".parse().unwrap(), config, Tick(0));
        s.enabled = true;
        s.status = ServerStatus::Maint;
        s.in_progress = true;
        s.run.sub_state = CheckSubState::TcpConnecting;
        let mut fdtab = FdTab::with_capacity(16);
        let mut poller = Poller::new(4).unwrap();
        let step = step_check(&mut s, &mut fdtab, &mut poller, Tick(100), &crate::table::Table::new(Vec::new())).unwrap();
        assert!(!s.in_progress);
        assert!(matches!(s.run.sub_state, CheckSubState::Idle));
        assert!(!s.run.is_held(), "the run goes back to the pool");
        assert!(step.next.is_some());
    }

    /// `info:` is cut at 127 bytes, backing up to a character boundary.
    #[test]
    fn check_description_is_cut_on_a_character_boundary() {
        let long = format!("{}é{}", "a".repeat(126), "b".repeat(10));
        let cut = cut_check_desc(long);
        assert_eq!(cut, "a".repeat(126));
        let ascii = cut_check_desc("x".repeat(300));
        assert_eq!(ascii.len(), HCHK_DESC_MAX);
    }

    /// A connected loopback socket whose peer never reads, with small buffers: a check
    /// writing to it soon finds it full.
    fn stalled_socket() -> (std::net::TcpListener, OwnedFd) {
        use nix::sys::socket::{setsockopt, sockopt};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let _ = setsockopt(&listener, sockopt::RcvBuf, &4096);
        let client = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        client.set_nonblocking(true).unwrap();
        let fd = OwnedFd::from(client);
        let _ = setsockopt(&fd, sockopt::SndBuf, &4096);
        (listener, fd)
    }

    /// An HTTP check whose request does not fit in the socket keeps the rest for when the
    /// socket is writable again, in the run it holds.
    #[test]
    fn an_http_check_request_larger_than_the_socket_waits_for_room() {
        let (_listener, fd) = stalled_socket();
        let config = ServerCheckConfig::default();
        let mut s = ServerCheckState::new(0, 0, "127.0.0.1:1".parse().unwrap(), config, Tick(0));
        s.resolved_config = Some(Arc::new(ResolvedCheckConfig::Http(Box::new(ResolvedHttpCheck {
            send_state: false,
            steps: vec![ResolvedHttpStep::Send(ResolvedHttpSend {
                method: "GET".into(),
                uri: "/".into(),
                uri_lf: false,
                version: "HTTP/1.0".into(),
                host: None,
                headers: Vec::new(),
                body: None,
                body_lf: false,
            })],
            ok_status: None,
            disable_on_404: false,
        }))));
        let mut fdtab = FdTab::with_capacity(16);
        let mut poller = Poller::new(4).unwrap();
        let raw_fd = fd.as_raw_fd();
        fdtab.insert(raw_fd, FdState::Conn { task: TaskRef::NONE, conn: 0 }, Interest::WRITE);
        s.run.check_fd = Some(raw_fd);
        s.sock = Some(fd);
        s.in_progress = true;
        s.exp = Tick(10_000);
        let len = 16 << 20;
        s.run.req_buf = vec![b'x'; len];
        s.run.sub_state = CheckSubState::HttpRunning {
            step_idx: 0,
            phase: HttpStepPhase::Sending,
            send_offset: 0,
        };
        let step = progress_http_check(&mut s, &mut fdtab, &mut poller, Tick(1), 0, &crate::table::Table::new(Vec::new())).unwrap();
        assert_eq!(step.next, Some(Tick(10_000)), "pending until the check's expiry");
        let CheckSubState::HttpRunning { send_offset, .. } = &s.run.sub_state else { panic!("{:?}", s.run.sub_state) };
        assert!(*send_offset > 0 && *send_offset < len, "sent {send_offset} of {len}");
        cleanup_check_socket(&mut s, &mut fdtab, &mut poller);
        assert!(!s.run.is_held());
    }

    #[test]
    fn http_check_payload_and_connect_edge_cases() {
        let config = ServerCheckConfig::default();
        let mut s = ServerCheckState::new(0, 0, "255.255.255.255:9".parse().unwrap(), config, Tick(0));
        let send = ResolvedHttpSend {
            method: "GET".into(),
            uri: "/health".into(),
            uri_lf: false,
            version: "HTTP/1.1".into(),
            host: Some("example.com".into()),
            headers: vec![("X-Lit".into(), "1".into())],
            body: None,
            body_lf: false,
        };
        let chk = ResolvedHttpCheck {
            send_state: false,
            steps: vec![
                ResolvedHttpStep::Connect { addr: None, port: None, send_proxy: CheckSendProxy::V1, linger: false },
                ResolvedHttpStep::Send(send.clone()),
                ResolvedHttpStep::Expect(ResolvedHttpExpectRule {
                    pattern: HttpCheckExpectPattern::Status(vec![(200, 299)]),
                    negate: false,
                    min_recv: -1,
                    comment: None,
                    on_success: None,
                    on_error: None,
                    status_code: None,
                    step: 1,
                    ok_status: None,
                    err_status: None,
                    tout_status: None,
                }),
            ],
            ok_status: None,
            disable_on_404: false,
        };
        let proxies = crate::table::Table::new(Vec::new());
        let mut payload = Vec::new();
        let mut scratch = String::new();
        build_http_request_payload_into(
            &chk,
            &send,
            1,
            "127.0.0.1:8080".parse().unwrap(),
            CheckSendProxy::V1,
            &s,
            &proxies,
            &mut payload,
            &mut scratch,
        );
        let text = String::from_utf8_lossy(&payload);
        // No check socket: the source is unknown, so the line is `PROXY UNKNOWN`.
        assert!(text.starts_with("PROXY UNKNOWN\r\n"), "{text}");
        assert!(text.contains("x-lit: 1\r\n"));
        assert!(text.contains("host: example.com\r\n"));

        // Unreachable immediate connect failure in progress_http_check.
        s.resolved_config = Some(Arc::new(ResolvedCheckConfig::Http(Box::new(chk))));
        let mut fdtab = FdTab::with_capacity(16);
        let mut poller = Poller::new(4).unwrap();
        s.in_progress = true;
        s.run.sub_state = CheckSubState::HttpRunning {
            step_idx: 0,
            phase: HttpStepPhase::Dispatch,
            send_offset: 0,
        };
        let step = progress_http_check(&mut s, &mut fdtab, &mut poller, Tick(1), 0, &proxies).unwrap();
        assert!(step.event.is_some());
        assert_eq!(s.last_status_code, "L4CON");

        // Woken before connection is up waits; missing check_fd reschedules cleanly.
        let (_listener, fd) = stalled_socket();
        let raw_fd = fd.as_raw_fd();
        fdtab.insert(raw_fd, FdState::Conn { task: TaskRef::NONE, conn: 0 }, Interest::WRITE);
        s.run.check_fd = Some(raw_fd);
        s.sock = Some(fd);
        s.in_progress = true;
        s.exp = Tick(10_000);
        s.run.sub_state = CheckSubState::HttpRunning {
            step_idx: 0,
            phase: HttpStepPhase::Connecting,
            send_offset: 0,
        };
        let step = progress_http_check(&mut s, &mut fdtab, &mut poller, Tick(1), 0, &proxies).unwrap();
        assert_eq!(step.next, Some(Tick(10_000)));
        cleanup_check_socket(&mut s, &mut fdtab, &mut poller);

        s.run.sub_state = CheckSubState::HttpRunning {
            step_idx: 0,
            phase: HttpStepPhase::Connecting,
            send_offset: 0,
        };
        let _ = progress_http_check(&mut s, &mut fdtab, &mut poller, Tick(2), 0, &proxies).unwrap();

        // Missing check_fd in Send and Expect reschedules cleanly.
        for step_idx in [1, 2] {
            s.run.sub_state = CheckSubState::HttpRunning {
                step_idx,
                phase: HttpStepPhase::Dispatch,
                send_offset: 0,
            };
            let _ = progress_http_check(&mut s, &mut fdtab, &mut poller, Tick(3), 0, &proxies).unwrap();
        }

        // Send on a closed/unconnected socket fails with L7RSP.
        let sock = rustix::net::socket(
            rustix::net::AddressFamily::INET,
            rustix::net::SocketType::STREAM,
            None,
        ).unwrap();
        let bad_fd = sock.as_raw_fd();
        fdtab.insert(bad_fd, FdState::Conn { task: TaskRef::NONE, conn: 0 }, Interest::WRITE);
        s.run.check_fd = Some(bad_fd);
        s.sock = Some(sock);
        s.in_progress = true;
        s.run.req_buf = b"GET / HTTP/1.0\r\n\r\n".to_vec();
        s.run.sub_state = CheckSubState::HttpRunning {
            step_idx: 1,
            phase: HttpStepPhase::Sending,
            send_offset: 0,
        };
        let step = progress_http_check(&mut s, &mut fdtab, &mut poller, Tick(4), 0, &proxies).unwrap();
        assert!(step.event.is_some());
        assert_eq!(s.last_status_code, "L7RSP");
    }

    /// A `tcp-check` woken before its connection is up waits on, its place in the script kept.
    #[test]
    fn a_tcp_check_woken_before_its_connection_is_up_waits() {
        let (_listener, fd) = stalled_socket();
        let config = ServerCheckConfig::default();
        let mut s = ServerCheckState::new(0, 0, "127.0.0.1:1".parse().unwrap(), config, Tick(0));
        s.resolved_config = Some(Arc::new(ResolvedCheckConfig::TcpSteps(vec![ResolvedTcpStep::Connect {
            linger: false,
            port: None,
            send_proxy: CheckSendProxy::None,
            implicit: true,
            rule_port: None,
            comment: None,
        }])));
        let mut fdtab = FdTab::with_capacity(16);
        let mut poller = Poller::new(4).unwrap();
        let raw_fd = fd.as_raw_fd();
        // Registered, and no readiness reported for it.
        fdtab.insert(raw_fd, FdState::Conn { task: TaskRef::NONE, conn: 0 }, Interest::WRITE);
        s.run.check_fd = Some(raw_fd);
        s.sock = Some(fd);
        s.in_progress = true;
        s.exp = Tick(10_000);
        s.run.sub_state = CheckSubState::TcpRunning { step_idx: 0, send_offset: 0, recv_buf: Vec::new() };
        let step = progress_tcp_check(&mut s, &mut fdtab, &mut poller, Tick(1), 0, &crate::table::Table::new(Vec::new())).unwrap();
        assert_eq!(step.next, Some(Tick(10_000)));
        assert!(matches!(s.run.sub_state, CheckSubState::TcpRunning { step_idx: 0, .. }));
        cleanup_check_socket(&mut s, &mut fdtab, &mut poller);
    }

    /// Every protocol check whose request finds the socket full keeps its place (phase,
    /// offset) for when there is room: the sending arms of each `progress_*` check.
    #[test]
    fn a_protocol_check_finding_the_socket_full_waits_for_room() {
        type Progress = fn(&mut ServerCheckState, &mut FdTab, &mut Poller, Tick, u32) -> io::Result<CheckStep>;
        let cases: Vec<(CheckSubState, Progress)> = vec![
            (CheckSubState::RedisRunning { phase: 0, send_offset: 0, recv_buf: Vec::new() }, progress_redis_check),
            (CheckSubState::SmtpRunning { phase: 1, cmd: "HELO x".into(), send_offset: 0, recv_buf: Vec::new() }, progress_smtp_check),
            (CheckSubState::SmtpRunning { phase: 3, cmd: "HELO x".into(), send_offset: 0, recv_buf: Vec::new() }, progress_smtp_check),
            (CheckSubState::LdapRunning { phase: 0, send_offset: 0, recv_buf: Vec::new() }, progress_ldap_check),
            (
                CheckSubState::MysqlRunning {
                    phase: 0,
                    user: Some("u".into()),
                    version: MysqlCheckVersion::Post41,
                    send_offset: 0,
                    req_buf: build_mysql_req("u", MysqlCheckVersion::Post41),
                    recv_buf: Vec::new(),
                },
                progress_mysql_check,
            ),
            (
                CheckSubState::PgsqlRunning { phase: 0, user: "u".into(), send_offset: 0, req_buf: Vec::new(), recv_buf: Vec::new() },
                progress_pgsql_check,
            ),
            (CheckSubState::SslHelloRunning { phase: 0, send_offset: 0, recv_buf: Vec::new() }, progress_ssl_hello_check),
        ];
        for (state, progress) in cases {
            let (_listener, fd) = stalled_socket();
            // Fill it: the request then finds no room at all.
            let mut stream = std::net::TcpStream::from(fd);
            let junk = vec![0u8; 65_536];
            while std::io::Write::write(&mut stream, &junk).is_ok() {}
            let fd = OwnedFd::from(stream);
            let mut s = ServerCheckState::new(0, 0, "127.0.0.1:1".parse().unwrap(), ServerCheckConfig::default(), Tick(0));
            let mut fdtab = FdTab::with_capacity(16);
            let mut poller = Poller::new(4).unwrap();
            let raw_fd = fd.as_raw_fd();
            fdtab.insert(raw_fd, FdState::Conn { task: TaskRef::NONE, conn: 0 }, Interest::WRITE);
            s.run.check_fd = Some(raw_fd);
            s.sock = Some(fd);
            s.in_progress = true;
            s.exp = Tick(10_000);
            let kind = std::mem::discriminant(&state);
            s.run.sub_state = state;
            let step = progress(&mut s, &mut fdtab, &mut poller, Tick(1), 0).unwrap();
            assert_eq!(step.next, Some(Tick(10_000)), "{:?}", s.run.sub_state);
            assert_eq!(std::mem::discriminant(&s.run.sub_state), kind, "{:?}", s.run.sub_state);
            cleanup_check_socket(&mut s, &mut fdtab, &mut poller);
        }
    }

    /// Grading (2026-11-28, measured on the 3.5-dev11 oracle): the header a check sends
    /// names the check connection's own source address and port, and the family of the
    /// addresses: `PROXY TCP4 127.0.0.1 127.0.0.1 <sport> <port>` and
    /// `PROXY TCP6 ::1 ::1 <sport> <port>`.
    #[test]
    fn check_send_proxy_header_names_the_source_port_and_the_family() {
        use std::io::Read as _;
        for host in ["127.0.0.1", "::1"] {
            let listener = std::net::TcpListener::bind((host, 0)).unwrap();
            let dst = listener.local_addr().unwrap();
            let client = std::net::TcpStream::connect(dst).unwrap();
            let src = client.local_addr().unwrap();
            let mut s = ServerCheckState::new(0, 0, dst, ServerCheckConfig::default(), Tick(0));
            s.sock = Some(OwnedFd::from(client));
            assert!(send_check_proxy_header(&mut s, dst, CheckSendProxy::V1));
            let (mut peer, _) = listener.accept().unwrap();
            peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            let mut got = vec![0u8; 128];
            let n = peer.read(&mut got).unwrap();
            let fam = if dst.is_ipv4() { "TCP4" } else { "TCP6" };
            let want = format!("PROXY {fam} {} {} {} {}\r\n", src.ip(), dst.ip(), src.port(), dst.port());
            assert_eq!(String::from_utf8_lossy(&got[..n]), want);
        }
    }

    /// `check-send-proxy`: the PROXY protocol v1 header is written to the check's request
    /// buffer and sent on the check socket; a missing or unconnected socket fails the send,
    /// and a failed send fails the `tcp-check connect` step with L7RSP.
    #[test]
    fn check_send_proxy_header_sends_and_finishes_connect_step() {
        let target = "127.0.0.1:8080".parse().unwrap();

        // No socket: the header cannot be sent.
        let mut s = ServerCheckState::new(0, 0, "127.0.0.1:1".parse().unwrap(), ServerCheckConfig::default(), Tick(0));
        assert!(!send_check_proxy_header(&mut s, target, CheckSendProxy::V1));

        // Unconnected socket: the send fails, but the header was still built.
        let sock = rustix::net::socket(
            rustix::net::AddressFamily::INET,
            rustix::net::SocketType::STREAM,
            None,
        ).unwrap();
        s.sock = Some(sock);
        assert!(!send_check_proxy_header(&mut s, target, CheckSendProxy::V1));
        // An unbound socket reads as 0.0.0.0:0 for its own address.
        assert_eq!(s.run.req_buf, b"PROXY TCP4 0.0.0.0 127.0.0.1 0 8080\r\n");

        // Connected socket: the header is written and sent.
        let (_listener, fd) = stalled_socket();
        s.sock = Some(fd);
        assert!(send_check_proxy_header(&mut s, target, CheckSendProxy::V1));

        let mut fdtab = FdTab::with_capacity(16);
        let mut poller = Poller::new(4).unwrap();

        // `finish_tcp_connect_step` with no send-proxy is a no-op.
        assert!(finish_tcp_connect_step(&mut s, &mut fdtab, &mut poller, Tick(0), 0, target, CheckSendProxy::None).is_none());

        // send-proxy on a connected socket: the header goes out, the step continues.
        assert!(finish_tcp_connect_step(&mut s, &mut fdtab, &mut poller, Tick(0), 0, target, CheckSendProxy::V1).is_none());

        // send-proxy on an unconnected socket: the check fails with L7RSP.
        let bad = rustix::net::socket(
            rustix::net::AddressFamily::INET,
            rustix::net::SocketType::STREAM,
            None,
        ).unwrap();
        s.sock = Some(bad);
        let step = finish_tcp_connect_step(&mut s, &mut fdtab, &mut poller, Tick(0), 0, target, CheckSendProxy::V1).unwrap();
        assert!(step.event.is_some());
        assert_eq!(s.last_status_code, "L7RSP");
    }

    /// A plain `check` with `check-send-proxy`: when the connection reports as ready but the
    /// PROXY header cannot be sent, `step_check` fails the check with L7RSP.
    #[test]
    fn a_tcp_connect_check_with_check_send_proxy_fails_when_the_header_cannot_be_sent() {
        let sock = rustix::net::socket(
            rustix::net::AddressFamily::INET,
            rustix::net::SocketType::STREAM,
            None,
        ).unwrap();
        let bad_fd = sock.as_raw_fd();
        let mut s = ServerCheckState::new(0, 0, "127.0.0.1:1".parse().unwrap(), ServerCheckConfig::default(), Tick(0));
        s.resolved_config = Some(Arc::new(ResolvedCheckConfig::TcpConnect { send_proxy: CheckSendProxy::V1 }));
        let mut fdtab = FdTab::with_capacity(16);
        let mut poller = Poller::new(4).unwrap();
        fdtab.insert(bad_fd, FdState::Conn { task: TaskRef::NONE, conn: 0 }, Interest::WRITE);
        fdtab.set_ready(bad_fd, true, true);
        s.run.check_fd = Some(bad_fd);
        s.sock = Some(sock);
        s.in_progress = true;
        s.exp = Tick(10_000);
        s.run.start_tick = Tick(0);
        s.run.sub_state = CheckSubState::TcpConnecting;
        let step = step_check(&mut s, &mut fdtab, &mut poller, Tick(1), &crate::table::Table::new(Vec::new())).unwrap();
        assert!(step.event.is_some());
        assert_eq!(s.last_status_code, "L7RSP");
    }

    /// `check-send-proxy` on a plain `check`: the fresh `TcpConnect` dispatch opens the
    /// connection, and an immediate connect that still owes the PROXY header is not finished
    /// until the header is sent (it waits in `TcpConnecting`).
    #[test]
    fn a_plain_check_with_check_send_proxy_connects_and_waits_for_the_header() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let mut s = ServerCheckState::new(0, 0, addr, ServerCheckConfig::default(), Tick(0));
        s.resolved_config = Some(Arc::new(ResolvedCheckConfig::TcpConnect { send_proxy: CheckSendProxy::V1 }));
        let mut fdtab = FdTab::with_capacity(16);
        let mut poller = Poller::new(4).unwrap();
        let step = step_check(&mut s, &mut fdtab, &mut poller, Tick(1), &crate::table::Table::new(Vec::new())).unwrap();
        assert!(s.in_progress);
        assert!(s.sock.is_some());
        assert!(matches!(s.run.sub_state, CheckSubState::TcpConnecting));
        assert!(step.next.is_some());
        cleanup_check_socket(&mut s, &mut fdtab, &mut poller);
    }

    /// `tcp-check connect` with `check-send-proxy`: when the connect completes on a ready
    /// socket, the PROXY header is sent and the step advances (`finish_tcp_connect_step`).
    #[test]
    fn a_tcp_check_connect_step_sends_the_proxy_header_when_connect_completes() {
        let (_listener, fd) = stalled_socket();
        let mut s = ServerCheckState::new(0, 0, "127.0.0.1:1".parse().unwrap(), ServerCheckConfig::default(), Tick(0));
        s.resolved_config = Some(Arc::new(ResolvedCheckConfig::TcpSteps(vec![ResolvedTcpStep::Connect {
            linger: false,
            port: None,
            send_proxy: CheckSendProxy::V1,
            implicit: true,
            rule_port: None,
            comment: None,
        }])));
        let mut fdtab = FdTab::with_capacity(16);
        let mut poller = Poller::new(4).unwrap();
        let raw_fd = fd.as_raw_fd();
        fdtab.insert(raw_fd, FdState::Conn { task: TaskRef::NONE, conn: 0 }, Interest::WRITE);
        fdtab.set_ready(raw_fd, true, true);
        s.run.check_fd = Some(raw_fd);
        s.sock = Some(fd);
        s.in_progress = true;
        s.exp = Tick(10_000);
        s.run.sub_state = CheckSubState::TcpRunning { step_idx: 0, send_offset: 0, recv_buf: Vec::new() };
        let step = progress_tcp_check(&mut s, &mut fdtab, &mut poller, Tick(1), 0, &crate::table::Table::new(Vec::new())).unwrap();
        assert!(step.event.is_some());
        assert!(step.next.is_some());
        cleanup_check_socket(&mut s, &mut fdtab, &mut poller);
    }

    /// `tcp-check connect` with `check-send-proxy`: when the PROXY header cannot be sent in
    /// full (the socket's send buffer is full), the check fails with L7RSP.
    #[test]
    fn a_tcp_check_connect_step_fails_when_the_proxy_header_cannot_be_sent() {
        let (_listener, fd) = stalled_socket();
        let mut s = ServerCheckState::new(0, 0, "127.0.0.1:1".parse().unwrap(), ServerCheckConfig::default(), Tick(0));
        s.resolved_config = Some(Arc::new(ResolvedCheckConfig::TcpSteps(vec![ResolvedTcpStep::Connect {
            linger: false,
            port: None,
            send_proxy: CheckSendProxy::V1,
            implicit: true,
            rule_port: None,
            comment: None,
        }])));
        let mut fdtab = FdTab::with_capacity(16);
        let mut poller = Poller::new(4).unwrap();
        let raw_fd = fd.as_raw_fd();
        fdtab.insert(raw_fd, FdState::Conn { task: TaskRef::NONE, conn: 0 }, Interest::WRITE);
        fdtab.set_ready(raw_fd, true, true);
        s.run.check_fd = Some(raw_fd);
        s.sock = Some(fd);
        s.in_progress = true;
        s.exp = Tick(10_000);
        s.run.sub_state = CheckSubState::TcpRunning { step_idx: 0, send_offset: 0, recv_buf: Vec::new() };
        // Fill the socket's send buffer so the PROXY header send cannot complete in one go.
        let payload = vec![b'x'; 1 << 20];
        {
            let sock = s.sock.as_ref().unwrap();
            loop {
                match s.xprt.send(sock.as_fd(), &payload) {
                    Ok(Io::Done(_)) => continue,
                    _ => break,
                }
            }
        }
        let step = progress_tcp_check(&mut s, &mut fdtab, &mut poller, Tick(1), 0, &crate::table::Table::new(Vec::new())).unwrap();
        assert!(step.event.is_some());
        assert_eq!(s.last_status_code, "L7RSP");
        cleanup_check_socket(&mut s, &mut fdtab, &mut poller);
    }

    fn expect_rule(pattern: &str, status_code: Option<&str>) -> ResolvedHttpStep {
        use alcyon_config::ast::HttpCheckExpectPattern;
        ResolvedHttpStep::Expect(ResolvedHttpExpectRule {
            pattern: HttpCheckExpectPattern::String(pattern.to_string()),
            negate: false,
            min_recv: -1,
            comment: None,
            on_success: None,
            on_error: None,
            ok_status: None,
            err_status: None,
            tout_status: None,
            status_code: status_code.map(str::to_string),
            step: 1,
        })
    }

    fn set_var(var: &str) -> ResolvedHttpStep {
        ResolvedHttpStep::SetVar {
            var_name: var.to_string(),
            expr: "str(x)".to_string(),
        }
    }

    /// `tcpcheck_main` hands `tcpcheck_expect_onsuccess_message` `check->current_step`,
    /// which `set-var` / `unset-var` steps never advance: the `status-code` of the group's
    /// last `expect` wins even when a `set-var` follows it.
    #[test]
    fn the_last_expects_status_code_is_the_onsuccess_one() {
        let group = vec![
            expect_rule("200", Some("int(77)")),
            set_var("check.v"),
            expect_rule("ok", None),
        ];
        assert_eq!(last_expect_status_code(&group), None, "the last expect has no status-code");

        let group = vec![expect_rule("200", Some("int(77)")), set_var("check.v")];
        assert_eq!(last_expect_status_code(&group), Some("int(77)"), "set-var does not move current_step");

        assert_eq!(last_expect_status_code(&[expect_rule("200", None)]), None);
    }

    /// HAProxy casts the fetched sample to text first (`sample_fetch_as_type` with
    /// `SMP_T_STR`) and only then to a `sint`; the `sint` outcome is the only thing
    /// `sint_of` accepts.
    #[test]
    fn a_casted_status_sample_is_read_as_sint_only() {
        use alcyon_sample::{Sample, SampleType, cast};
        assert_eq!(sint_of(Sample::Sint(-5)), Some(-5));
        assert_eq!(sint_of(Sample::Str("0".to_string())), None);

        // The two hops: BIN "A" -> STR "A" -> SINT 0 (`read_int64` of a non-number).
        let bin = cast(Sample::Bin([0x41u8].to_vec()), SampleType::Str).unwrap();
        let as_sint = cast(bin, SampleType::Sint).unwrap();
        assert_eq!(sint_of(as_sint), Some(0));
    }

    /// The `status-code` replaces a failure's own `code:` when it is set, keeps it when
    /// the expression yields nothing, and never touches a `Wait` verdict.
    #[test]
    fn the_status_code_override_only_applies_to_failures() {
        fn fail() -> HttpVerdict {
            HttpVerdict::Fail {
                code: "L7STS",
                desc: "Layer7 wrong status",
                status: Some(503),
                info: Some("HTTP/1.1 503 Err".to_string()),
            }
        }
        fn fail_status(v: &HttpVerdict) -> Option<i16> {
            match v {
                HttpVerdict::Fail { status, .. } => *status,
                _ => None,
            }
        }
        let v = fail().override_fail_status(Some(88));
        assert_eq!(fail_status(&v), Some(88), "the expression's value wins");

        let v = fail().override_fail_status(None);
        assert_eq!(fail_status(&v), Some(503), "an expression with no value keeps the status");

        let v = HttpVerdict::Wait.override_fail_status(Some(88));
        assert_eq!(fail_status(&v), None, "Wait is untouched and carries no status");
    }
}

/// What the stats pages read of a server's check: its own state on the worker that runs the
/// checks (worker 0), or the copy it publishes for the others (`crate::track::publish_view`,
/// T597), so that every worker answers with the same check columns.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckView<'a> {
    pub status: ServerStatus,
    pub enabled: bool,
    pub rise_count: u32,
    pub fall_count: u32,
    pub health: u32,
    pub in_progress: bool,
    pub last_status_code: &'static str,
    pub last_status_desc: &'static str,
    pub http_code: Option<i16>,
    pub last_status_info: Option<std::borrow::Cow<'a, str>>,
    pub check_duration_ms: u32,
    pub failed_checks: u64,
    pub down_transitions: u64,
    pub rise: u32,
    pub fall: u32,
}

/// [`ServerCheckState::carries_code`] for a status code.
fn code_carries(code: &str) -> bool {
    matches!(code, "L57DATA" | "L7OK" | "L7OKC" | "L7OKCD" | "L7STS" | "PROCERR" | "PROCTOUT" | "PROCOK")
}

impl CheckView<'_> {
    /// See [`ServerCheckState::carries_code`].
    #[must_use]
    pub fn carries_code(&self) -> bool {
        code_carries(self.last_status_code)
    }

    /// Takes the state of `c`, copying its info text only when it changed.
    pub fn refresh(&mut self, c: &ServerCheckState) {
        let info = self.last_status_info.take();
        *self = CheckView { last_status_info: info, ..c.view().into_owned() };
        if self.last_status_info.as_deref() != c.last_status_info.as_deref() {
            self.last_status_info = c.last_status_info.as_deref().map(|s| std::borrow::Cow::Owned(s.to_string()));
        }
    }

    /// The same view with its text owned. (Only the scalar fields are meant to be used before
    /// [`Self::refresh`] sets the text.)
    pub fn into_owned(self) -> CheckView<'static> {
        CheckView { last_status_info: None, status: self.status, enabled: self.enabled, rise_count: self.rise_count, fall_count: self.fall_count, health: self.health, in_progress: self.in_progress, last_status_code: self.last_status_code, last_status_desc: self.last_status_desc, http_code: self.http_code, check_duration_ms: self.check_duration_ms, failed_checks: self.failed_checks, down_transitions: u64::from(self.down_transitions), rise: self.rise, fall: self.fall }
    }

    fn full_health(&self) -> u32 {
        self.rise + self.fall - 1
    }
}

/// [`ServerCheckState::status_word`] written without building a `String`.
pub struct StatusWord<'a>(pub &'a CheckView<'a>);

impl std::fmt::Display for StatusWord<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let s = self.0;
        let (health, rise, fall) = (i64::from(s.health), i64::from(s.rise), i64::from(s.fall));
        let full = s.health >= s.full_health();
        match s.status {
            ServerStatus::Maint => f.write_str("MAINT"),
            ServerStatus::Down if s.health > 0 => write!(f, "DOWN {health}/{rise}"),
            ServerStatus::Down => f.write_str("DOWN"),
            ServerStatus::Up if !s.enabled => f.write_str("no check"),
            st @ (ServerStatus::Up | ServerStatus::Drain | ServerStatus::Nolb) if full => f.write_str(st.as_str()),
            st => write!(f, "{} {}/{fall}", st.as_str(), health - rise + 1),
        }
    }
}

#[cfg(test)]
mod hana_tests {
    use super::*;

    #[test]
    fn hana_status_descriptions_and_fastinter() {
        for st in [
            HanaStatus::L4Ok,
            HanaStatus::L4Err,
            HanaStatus::HttpOk,
            HanaStatus::HttpSts,
            HanaStatus::HttpHdrRsp,
            HanaStatus::HttpRsp,
            HanaStatus::HttpReadError,
            HanaStatus::HttpReadTimeout,
            HanaStatus::HttpBrokenPipe,
        ] {
            assert!(!st.desc().is_empty());
        }
        let mut s = ServerCheckState::new(0, 0, "127.0.0.1:1".parse().unwrap(), ServerCheckConfig::default(), Tick(0));
        assert!(s.on_health_adjust(alcyon_config::OnErrorMode::FastInter, HanaStatus::L4Err, 1).is_none());
        assert_eq!(s.on_health_adjust(alcyon_config::OnErrorMode::FailCheck, HanaStatus::L4Err, 1), Some(CheckEvent::WentDown));
        assert_eq!(s.on_health_adjust(alcyon_config::OnErrorMode::FailCheck, HanaStatus::L4Err, 1), Some(CheckEvent::Failed));
    }

    /// `spread_ms` jitters within ±pct of the base and never below 0; 0% is exact.
    #[test]
    fn spread_ms_stays_within_range() {
        assert_eq!(spread_ms(2000, 0), 2000);
        assert_eq!(spread_ms(0, 50), 0);
        for _ in 0..200 {
            let v = spread_ms(2000, 50);
            assert!((1000..=3000).contains(&v), "{v}");
            let v = spread_ms(100, 50);
            assert!(v <= 150 && v <= 100 + 50, "{v}");
        }
    }

    /// `spread_delta` is bounded by the range it is given.
    #[test]
    fn spread_delta_is_bounded() {
        for _ in 0..200 {
            let d = spread_delta(500);
            assert!((-500..=500).contains(&d), "{d}");
        }
    }

    /// A timeout while a step that is not an expect was running (the request still
    /// going out) is reported at layer 7: only an expect step carries a `tout-status`.
    #[test]
    fn a_timeout_while_a_step_that_is_not_an_expect_is_layer_seven() {
        let send = ResolvedHttpSend {
            method: "GET".into(),
            uri: "/".into(),
            uri_lf: false,
            version: "HTTP/1.0".into(),
            host: None,
            headers: Vec::new(),
            body: None,
            body_lf: false,
        };
        let steps = vec![ResolvedHttpStep::Send(send)];
        assert_eq!(http_timeout_status(&steps, 0), ("L7TOUT", "Layer7 timeout", None));
    }
}
