// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from HAProxy src/cli.c, src/stats.c, and src/applet.c.
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! CLI Applet and Runtime Management Socket (`Kind::Applet`).
//!
//! Provides the interactive management socket compatible with `hatop` and administrative tools.
//! Supports:
//! - `prompt`: enables interactive session mode, demarcated with `\n> `
//! - `set timeout cli <sec>`: configures session idle timeout
//! - `show info`: 14 mandatory fields for monitoring clients
//! - `show stat [<iid> <type> <sid>]`: 146-column CSV stats output
//! - `enable server <px>/<sv>`: enables traffic to server
//! - `disable server <px>/<sv>`: sets server to maintenance mode
//! - `set server <px>/<sv> state [ready|maint|drain]`: changes server state
//! - `set weight <px>/<sv> <weight>`: updates server weight
//! - `help`: displays available commands
//! - `quit`: closes the session

use crate::check::{ServerCheckState, ServerStatus};
use crate::engine::SessionArena;
use crate::fdtab::Interest;
use crate::mailbox::{Gather, Mailboxes, Msg, QuicSnap, SessFilter, SessSnap};
use alcyon_tls::ca_store::{self, Abort, Commit, Del, Kind, Set};
use alcyon_sched::task::TaskRef;
use alcyon_sched::Tick;
use std::fmt::Write as FmtWrite;
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, RawFd};
use crate::cli_listener::CliStream;
use alcyon_config::LogLevel;
use std::sync::Arc;
use std::time::Instant;

/// `tune.cli.max-payload-size` (128 kB by default). Set once at load
/// (`set_cli_max_payload_size`), read per payload by [`payload_too_big`].
static CLI_MAX_PAYLOAD: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(131_072);

/// The configured `tune.cli.max-payload-size` (default 131072). Called once at load.
pub fn set_cli_max_payload_size(v: usize) {
    CLI_MAX_PAYLOAD.store(v, std::sync::atomic::Ordering::Relaxed);
}

/// The configured `tune.cli.max-payload-size` (default 131072).
#[must_use]
pub fn get_cli_max_payload_size() -> usize {
    CLI_MAX_PAYLOAD.load(std::sync::atomic::Ordering::Relaxed)
}

/// Whether a payload of `body` bytes (lines with their LFs), after a command line of `head`
/// bytes (its LF included), is refused. HAProxy (`cli_parse_request`, `src/cli.c`) reads the
/// command line and its payload into one `tune.bufsize` buffer and only moves to the
/// dedicated area, capped by `tune.cli.max-payload-size`, once that buffer is full; the cap
/// is checked as `inbuf + buf + 1 > max`. Measured on HAProxy 3.5-dev11: a payload passes
/// when `head + body` is at most `tune.bufsize` less two, whatever the cap (a cap of 0 too),
/// and otherwise when `body` is at most the cap less two (131070 by default; 1022 for 1024).
fn payload_too_big(head: usize, body: usize) -> bool {
    body > get_cli_max_payload_size().saturating_sub(2) && head + body > crate::buf::get_bufsize().saturating_sub(2)
}

/// The refusal of a command line of more than one buffer (`tune.bufsize`), feed included,
/// byte-exact against `HAProxy 3.5-dev11` (reg-tests/cli/cmdline_full_buffer.vtc, T617).
const CMDLINE_TOO_BIG: &[u8] = b"The command line is too big for the buffer size. Please change 'tune.bufsize' in the configuration to use a bigger command.\n";

/// Runtime context passed to CLI applet command handlers.
/// Queued check/agent scheduler lifecycle changes requested during CLI execution on worker 0.
#[derive(Debug)]
pub enum PendingCheckOp {
    SpawnCheck(usize),
    SpawnAgent(usize),
    RetireCheck(usize),
    RetireAgent(usize),
}

pub struct AppletContext<'a> {
    pub proxies: &'a mut crate::engine::Proxies,
    pub checks: &'a mut Vec<ServerCheckState>,
    pub agent_checks: &'a mut Vec<crate::agent_check::AgentCheckState>,
    pub check_index: &'a mut crate::track::CheckIndex,
    pub agent_index: &'a mut crate::track::CheckIndex,
    pub timer_updates: Option<&'a mut Vec<(TaskRef, Tick)>>,
    pub pending_check_ops: Option<&'a mut Vec<PendingCheckOp>>,
    pub sessions: Option<&'a mut SessionArena>,
    pub wake_queue: Option<&'a mut Vec<TaskRef>>,
    pub start_time: Instant,
    pub pid: u32,
    pub total_tasks: usize,
    pub run_queue_len: usize,
    pub now: Tick,
    /// Every worker's mailbox: `show sess` and `shutdown session(s)` ask them all.
    pub mailboxes: &'a Arc<Mailboxes>,
    /// Named `defaults` sections retained on worker 0 (`show defaults`, `add backend`, T637 S6b).
    pub defaults_sections: &'a [alcyon_config::DefaultsSection],
    /// The worker serving this CLI connection, and the connection's task, woken when every
    /// worker has answered.
    pub worker_id: usize,
    pub task: TaskRef,
    /// The idle server connections of every worker (`show servers conn` reads them). None in
    /// the unit tests, which have no pools.
    pub idle_pools: Option<&'a Arc<crate::engine::IdlePools>>,
    /// The global log targets (`log` lines outside a proxy), for `debug dev log`. None in the
    /// unit tests, which have no log targets.
    pub global_log: Option<GlobalLogCtx<'a>>,
}

/// The global log targets a `debug dev log` sends to: the resolved targets, the indices of
/// the ones the global `log` lines made, the tag and the hostname.
pub struct GlobalLogCtx<'a> {
    pub targets: &'a [crate::syslog::SyslogTarget],
    pub global: &'a [usize],
    pub tag: &'a str,
    pub hostname: &'a str,
}

/// The change guard (T637 S4, S6a): held by every command that changes the set of servers or
/// backends (`del server`, `del backend`) from its checks to its commit, so that two
/// commands from two connections never pass the checks for one object at once (C5). As in
/// `HAProxy`, where a change runs with the other threads isolated, a second command waits for
/// the first: it parks (`Pending::Wait`) and its connection's task is woken when the guard is
/// released, without ever blocking a worker thread.
struct ChangeState {
    busy: bool,
    /// The connections to wake when the guard is released: their worker's mailboxes, the
    /// worker and the task.
    waiters: Vec<(Arc<Mailboxes>, usize, TaskRef)>,
    /// The last table a change posted. Its connection may close, and so release the guard,
    /// before every worker has it: the next change copies its worker's table, which must be
    /// that one.
    last: std::sync::Weak<Gather<u64>>,
}

impl ChangeState {
    /// Whether some worker has yet to take the last table posted. The messages own the
    /// gather, so one that is gone was answered by all.
    fn spreading(&self) -> bool {
        self.last.upgrade().is_some_and(|g| !g.is_complete())
    }
}

static CHANGE: std::sync::Mutex<ChangeState> =
    std::sync::Mutex::new(ChangeState { busy: false, waiters: Vec::new(), last: std::sync::Weak::new() });

fn change_state() -> std::sync::MutexGuard<'static, ChangeState> {
    CHANGE.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Guard for an in-flight `del server` or `del backend` (C4, C5): releases the change guard on
/// drop and, if armed and not disarmed before drop (e.g. client disconnected mid-delete),
/// restores `prev` on the server slot (`srv`) or the backend (`None`) if it is still
/// retiring.
pub(crate) struct RetireGuard {
    table: Option<Arc<crate::table::Table>>,
    be: usize,
    srv: Option<usize>,
    prev: u8,
    armed: bool,
}

/// The change guard is process-wide: the tests that take it run one at a time.
#[cfg(test)]
pub(crate) fn serial() -> std::sync::MutexGuard<'static, ()> {
    static SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());
    SERIAL.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

impl RetireGuard {
    const fn held() -> Self {
        Self { table: None, be: 0, srv: None, prev: 0, armed: false }
    }

    /// The guard, if no change is in flight.
    pub(crate) fn try_acquire() -> Option<Self> {
        let mut st = change_state();
        if st.busy || st.spreading() {
            return None;
        }
        st.busy = true;
        Some(Self::held())
    }

    /// The guard, or, when a change is in flight, `None` with the caller's connection noted
    /// for the wakeup that its release posts.
    fn acquire_or_wait(ctx: &AppletContext) -> Option<Self> {
        let mut st = change_state();
        if st.busy {
            st.waiters.push((Arc::clone(ctx.mailboxes), ctx.worker_id, ctx.task));
            return None;
        }
        if st.spreading() {
            // Every worker takes the table on its next pass: look again on this one's.
            ctx.mailboxes.post(ctx.worker_id, crate::mailbox::Msg::Wake(ctx.task));
            return None;
        }
        st.busy = true;
        Some(Self::held())
    }

    /// Notes the table this change posted: the next one waits until every worker has it.
    pub(crate) fn published(&self, g: &Arc<Gather<u64>>) {
        change_state().last = Arc::downgrade(g);
    }

    pub(crate) fn arm(&mut self, table: Arc<crate::table::Table>, be: usize, srv: Option<usize>, prev: u8) {
        self.table = Some(table);
        self.be = be;
        self.srv = srv;
        self.prev = prev;
        self.armed = true;
    }

    pub(crate) fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for RetireGuard {
    fn drop(&mut self) {
        if let Some(px) = self.armed.then_some(()).and(self.table.as_ref()).and_then(|t| t.get(self.be)) {
            match self.srv {
                Some(srv) => {
                    if let Some(cell) = px.srv_set().status_cell(srv) {
                        let _ = cell.compare_exchange(
                            crate::check::RETIRING,
                            self.prev,
                            std::sync::atomic::Ordering::AcqRel,
                            std::sync::atomic::Ordering::Relaxed,
                        );
                    }
                }
                None => {
                    px.unpublished.transition(crate::engine::SharedFlag::RETIRING, self.prev);
                }
            }
        }
        let waiters = {
            let mut st = change_state();
            st.busy = false;
            std::mem::take(&mut st.waiters)
        };
        for (boxes, wid, task) in waiters {
            boxes.post(wid, crate::mailbox::Msg::Wake(task));
        }
    }
}

/// What `purge all servers` has done and has left to do ([`CliApplet::purge_next`]).
struct PurgeAll {
    be: usize,
    guard: RetireGuard,
    removed: u64,
    scheduled: u64,
    skipped: u64,
    remaining: Vec<usize>,
}

/// A command waiting for every worker's answer (`crate::mailbox`). The connection reads no
/// further command until it is answered.
enum Pending {
    Sess(Arc<Gather<Vec<SessSnap>>>, SessOpts),
    /// `show quic`; which connections to list.
    Quic(Arc<Gather<Vec<QuicSnap>>>, QuicShow),
    /// `shutdown session(s)`; `by_id` answers HAProxy's message when nothing matched.
    Shut(Arc<Gather<usize>>, bool),
    /// T637 S4/S5b, `del server`: every worker's count of the server's streams and queued
    /// requests, asked after the server went [`crate::check::RETIRING`]; then, with none held,
    /// every worker's answer to the table without the server (`published`), so the freed slot
    /// is safe for P1 re-use once the command answers.
    Retire {
        counts: Arc<Gather<u64>>,
        published: Option<Arc<Gather<u64>>>,
        be: usize,
        srv: usize,
        prev: u8,
        guard: RetireGuard,
        /// `purge server`: a server found in use after all is flagged, not refused.
        purge: bool,
    },
    /// T637 S5b/S5d, `add server`: waiting for every worker to swap to the table carrying the
    /// added/re-used server slot before answering `"New server registered."` and spawning any
    /// check / agent-check tasks on worker 0.
    AddServer {
        published: Arc<Gather<u64>>,
        guard: RetireGuard,
        be: usize,
        srv: usize,
        resolved_check: Option<Arc<alcyon_config::ast::ResolvedCheckConfig>>,
    },
    /// T637 S6b, `add backend`: waiting for every worker to swap to the table carrying the
    /// appended backend before answering `"New backend registered."`.
    AddBackend {
        published: Arc<Gather<u64>>,
        guard: RetireGuard,
        notice: String,
    },
    /// `purge all servers <bk>`: the same retire flow as `del server` for the first idle
    /// server; the remaining idle servers are deleted by the housekeeping task once the first
    /// is gone, and the counts are answered after the first is deleted.
    PurgeAll {
        counts: Arc<Gather<u64>>,
        published: Option<Arc<Gather<u64>>>,
        be: usize,
        srv: usize,
        prev: u8,
        guard: RetireGuard,
        removed: u64,
        scheduled: u64,
        skipped: u64,
        remaining: Vec<usize>,
    },
    /// T637 S6a, `del backend`: every worker's count of the backend's streams and queued
    /// requests, asked after the backend went retiring; then, with none held, every worker's
    /// answer to the table without the backend (`published`), after which the backend is gone
    /// for all of them and the command answers. `guard` holds the change guard, and puts the
    /// backend back to unpublished if the CLI connection closes before the table is out.
    DelBackend {
        counts: Arc<Gather<u64>>,
        published: Option<Arc<Gather<u64>>>,
        be: usize,
        guard: RetireGuard,
    },
    /// A command that found the change guard held (P2: it waits, as in `HAProxy`); the
    /// guard's release wakes the connection, and the command runs again.
    Wait(String),
    /// `set dynamic-cookie-key` / `enable|disable dynamic-cookie`: waiting for every worker
    /// to swap to the table carrying the recomputed values before answering an empty line.
    DynCookie {
        published: Arc<Gather<u64>>,
        guard: RetireGuard,
    },
    /// `disable`/`enable`/`shutdown frontend`: every worker has paused, resumed, or stopped
    /// the target proxy's listeners; the reply is a single empty line.
    FrontendControl(Arc<Gather<()>>),
    /// `wait`: the specified delay and the condition. `cli_io_handler_wait` re-checks the
    /// condition at `next`, on a backoff from `start` (see [`wait_next`]), until `deadline`;
    /// `msg` is the last check's reason, printed if the deadline passes or the client shuts
    /// its side first (`(null)` when the check gave none).
    WaitFor {
        start: Tick,
        deadline: Tick,
        next: Tick,
        msg: &'static str,
        condition: WaitCondition,
        /// `wait -u`: the client going away does not interrupt the wait; only
        /// `kill unintr` (via [`kill`]) ends it early, with `Killed.`
        uninterruptible: bool,
        kill: std::sync::Arc<std::sync::atomic::AtomicBool>,
    },
}

/// Parked `wait -u` jobs, as `kill unintr` finds them: each entry is the
/// kill flag of one uninterruptible wait, set by `kill` and read by the
/// wait's next wake. Process-wide like `HAProxy`'s `cli_session_list`
/// scan; only the park and `kill` touch it, never the request path.
static UNINTR_WAITS: std::sync::Mutex<Vec<std::sync::Arc<std::sync::atomic::AtomicBool>>> =
    std::sync::Mutex::new(Vec::new());

fn register_unintr() -> std::sync::Arc<std::sync::atomic::AtomicBool> {
    let flag = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    UNINTR_WAITS.lock().unwrap_or_else(std::sync::PoisonError::into_inner).push(flag.clone());
    flag
}

fn unregister_unintr(flag: &std::sync::Arc<std::sync::atomic::AtomicBool>) {
    UNINTR_WAITS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .retain(|f| !std::sync::Arc::ptr_eq(f, flag));
}

/// What a `wait` command waits for (as `cli_parse_wait` records it).
enum WaitCondition {
    /// `<none>`: just sleep for the specified duration.
    None,
    /// `srv-removable <px>/<sv>`: wait for this server to become removable.
    SrvRemovable { be: String, sv: String },
    /// `srv-unknown <px>/<sv>`: wait for this server name to be available.
    SrvUnknown { be: String, sv: String },
    /// `be-removable <px>`: wait for this backend to become removable.
    BeRemovable { be: String },
    /// `be-unknown <px>`: wait for this backend name to be available.
    BeUnknown { be: String },
}

/// The result of checking a `wait` condition: the answer, or that the condition keeps waiting.
#[derive(Debug, PartialEq)]
enum WaitResult {
    Done,
    Fail(&'static str),
    /// Not yet: the condition may still change. The text is `ctx->msg`, `(null)` for none.
    Wait(&'static str),
}

/// `cli_io_handler_wait`'s next check of a parked `wait`: half the time waited so far plus one
/// millisecond, at most a tenth of the whole duration and never past the deadline (and at least
/// one millisecond, so a short wait does not spin).
fn wait_next(start: Tick, deadline: Tick, now: Tick) -> Tick {
    let left = deadline.remaining(now).unwrap_or(0);
    let total = deadline.0.wrapping_sub(start.0);
    let elapsed = total.saturating_sub(left);
    let mut wait = elapsed / 2 + 1;
    if wait > left {
        wait = left;
    } else if wait > total / 10 {
        wait = total / 10;
    }
    now.add(wait.max(1))
}

/// What a `show quic` waiting for the workers prints: which connections, and (T569, `alcyon-acks`)
/// their acknowledgement counts instead of the one-line form.
struct QuicShow {
    filter: QuicFilter,
    acks: bool,
    /// T587, `alcyon-acks-fe`: one line per frontend instead of one per connection.
    per_fe: bool,
}

/// Which connections `show quic` lists (`QC_CLI_FL_SHOW_*`).
#[derive(Clone, Copy)]
enum QuicFilter {
    Active,
    All,
    Closing,
    Backend,
}

const SHOW_QUIC_HEADER: &str = "# conn/frontend                     state   in_flight infl_p lost_p         Local Address           Foreign Address      local & remote CIDs\n";

/// `show quic alcyon-acks` (T569, an Alcyon extension), the columns of [`CliApplet::quic_acks_line`].
const SHOW_QUIC_ACKS_HEADER: &str = "# conn/frontend                     state   ack_elic_sent ack_only_rcvd ratio_pm ackf_thr ackf_excess\n";

/// `show quic help`, as HAProxy answers it.
/// `show quic alcyon-acks-fe` (T587, an Alcyon extension): per frontend, the live connections and the
/// ack-eliciting packets sent, ACK-only received and unexplained ones of those and of the ended.
const SHOW_QUIC_ACKS_FE_HEADER: &str = "# frontend                conns ack_elic_sent ack_only_rcvd ratio_pm ackf_excess\n";

const SHOW_QUIC_HELP: &str = "Usage: show quic [help|<format>] [<filter>]\n\
Dumps information about QUIC connections. Available output formats:\n\
\x20 oneline    dump a single, netstat-like line per connection (default)\n\
\x20 stream     dump a list of streams, one per line, sorted by connection\n\
\x20 full       dump all known information about each connection\n\
\x20 <levels>*  only dump certain information, defined by a comma-delimited list\n\
\x20            of levels among 'tp', 'sock', 'pktns', 'cc', or 'mux'\n\
\x20 alcyon-acks  (Alcyon) per connection ACK counts; alcyon-acks-fe: the same per frontend\n\
\x20 help       display this help\n\
Available output filters:\n\
\x20 all        dump all connections\n\
\x20 clo        dump frontend closing connections\n\
\x20 be         dump backend connections\n\
\x20 <id>       dump only the connection matching this identifier (0x...)\n\
Without any argument, active frontend connections are dumped using the oneline format.";

/// `wait` help, as HAProxy answers it (for `-h` and for an unknown condition).
const WAIT_USAGE: &str = r#"Usage: wait {-h|[-u] <duration>} [condition [args...]]
  - '-h' displays this help
  - '-u' activates uninterruptible mode
  - <duration> is the maximum wait time, optionally suffixed by the unit among
    'us', 'ms', 's', 'm', 'h', and 'd'. ; the default unit is milliseconds.
  - <condition> indicates what to wait for, no longer than the specified
    duration. Supported conditions are:
    - <none> : by default, just sleep for the specified duration.
    - srv-removable <px>/<sv> : wait for this server to become removable.
    - srv-unknown <px>/<sv> : wait for this server name to be available.
    - be-removable <px> : wait for this backend to become removable.
    - be-unknown <px> : wait for this backend name to become available.
"#;

/// `show sess` options (`cli_parse_show_sess`).
#[derive(Default)]
struct SessOpts {
    fe: Option<usize>,
    be: Option<usize>,
    srv: Option<(usize, usize)>,
    uri: bool,
}

/// `show sess help`, as HAProxy answers it.
const SHOW_SESS_HELP: &str = "Usage: show sess [<id> | all | help] [<options>*]\n\
Dumps active streams (formerly called 'sessions'). Available selectors:\n   \
<id>         dump only this stream identifier (0x...)\n   \
all          dump all matching streams in large format\n   \
help         show this message\n   \
susp         report streams considered suspicious\n\
Available options: \n   \
show-uri     also display the transaction URI, if available\n   \
older <age>  only display streams older than <age> seconds\n   \
server <b/s> only show streams attached to this backend+server\n   \
backend <b>  only show streams attached to this backend\n   \
frontend <f> only show streams attached to this frontend\n\
Without any argument, all streams are dumped in a shorter format.";

/// C's `strtoul(s, NULL, 0)`: the leading number in base 16 (`0x`), 8 (`0`) or 10; 0 when
/// there is none.
fn strtoul0(s: &str) -> u64 {
    let t = s.trim_start();
    let (radix, digits) = if let Some(h) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        (16, h)
    } else if let Some(o) = t.strip_prefix('0') {
        (8, o)
    } else {
        (10, t)
    };
    let end = digits.find(|c: char| !c.is_digit(radix)).unwrap_or(digits.len());
    u64::from_str_radix(&digits[..end], radix).unwrap_or(if end == 0 { 0 } else { u64::MAX })
}

/// C's `strtoul(s, NULL, 0)` with the sign handled: a leading `+` or `-` is consumed, the
/// magnitude is parsed, and a `-` negates it (wrapping to a huge unsigned value, as C does).
fn strtoul0_signed(s: &str) -> u64 {
    let t = s.trim_start();
    let (neg, t) = match t.as_bytes().first() {
        Some(b'+') => (false, &t[1..]),
        Some(b'-') => (true, &t[1..]),
        _ => (false, t),
    };
    let magnitude = strtoul0(t);
    if neg {
        magnitude.wrapping_neg()
    } else {
        magnitude
    }
}

/// A timer of `show sess`: `HAProxy`'s `human_time(TICKS_TO_MS(exp - now_ms), 1000)`.
fn sess_timer(ms: Option<i64>) -> String {
    match ms {
        None => String::new(),
        Some(ms) if ms < 0 => "?".into(),
        Some(ms) => crate::mailbox::human_time(ms / 1000),
    }
}

/// The privilege level of a CLI connection: the socket's `level`, which `user` and `operator`
/// commands can only lower (`HAProxy`'s `ACCESS_LVL_*`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum CliLevel {
    User,
    Operator,
    Admin,
}

impl CliLevel {
    /// The level a `stats socket ... level <name>` names.
    #[must_use]
    pub fn parse(name: &str) -> Option<Self> {
        match name {
            "user" => Some(Self::User),
            "operator" => Some(Self::Operator),
            "admin" => Some(Self::Admin),
            _ => None,
        }
    }

    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::User => "user",
            Self::Operator => "operator",
            Self::Admin => "admin",
        }
    }

    /// The level a command needs, measured on `HAProxy` 3.5-dev8 by running each at every
    /// level. Commands not listed here are admin-only, as most of HAProxy's are.
    #[must_use]
    pub fn required_for(cmd: &str) -> Option<Self> {
        let is = |p: &str| cmd == p || cmd.starts_with(&format!("{p} "));
        // What a ring holds: more than its name and size. (One entry of a table needs the same
        // level, but only after the table and key checks: `show_table_key` asks for it.)
        if is("show events") && cmd.split_whitespace().nth(2).is_some() {
            return Some(Self::Operator);
        }
        for p in [
            "show info", "show stat", "dump stats-file", "show servers state", "show table", "show peers", "show pools", "show version",
            "show backend", "show default-server", "show cli", "show resolvers", "show schema json", "show events", "show servers conn", "help", "prompt", "quit",
            "set severity-output", "set timeout", "user", "echo", "get weight", "show ssl cert", "show quic",
            // `set anon global-key` is not listed here, so it stays admin-only.
            "show anon", "set anon on", "set anon off", "debug dev hash",
            // Checked by its handler: without `expert-mode on`, which only an admin can
            // set, it answers "restricted to expert mode only" whatever the level.
            "debug dev loop", "debug dev write", "debug dev delay", "debug dev log",
        ] {
            if is(p) {
                return Some(Self::User);
            }
        }
        for p in [
            "show env", "get var", "show sess", "show activity", "show fd", "show startup-logs",
            "show errors", "operator", "set table", "clear table", "show ssl ca-file", "show ssl crl-file",
        ] {
            if is(p) {
                return Some(Self::Operator);
            }
        }
        if cmd == "clear counters" {
            return Some(Self::Operator);
        }
        // Anything else is admin-only unless it is one of the known operator/user
        // commands above; but an unrecognized command must get `None` so that the
        // dispatch can answer with the usage list instead of `Permission denied`.
        // HAProxy finds unknown commands via cli_find_kw before checking access level.
        // The usage list is the source of truth for "recognized"; the builtins
        // handled by `applet.rs`'s own dispatch branches (`user`, `operator`,
        // `prompt`, `quit`, `help`, `_getsocks`, `debug dev ...`, `set var ...`,
        // `show events`, `set anon`, `set severity-output`, `set timeout`) are
        // already covered by the explicit lists above.
        // The builtins handled by `applet.rs`'s own dispatch branches that are not in either explicit list:
        if cmd == "_getsocks" || cmd == "expert-mode" || cmd.starts_with("expert-mode ")
            || cmd == "experimental-mode on" || cmd == "experimental-mode off"
            || cmd.starts_with("set var ") || cmd == "debug dev exit" || cmd.starts_with("debug dev exit ")
            || cmd.starts_with("shutdown sessions backend ") || cmd.starts_with("shutdown session backend ")
            || cmd == "set ssl crypto-provider" || cmd.starts_with("set ssl crypto-provider ")
            || cmd == "show ssl crypto-provider"
            || cmd == "set maxconn backend" || cmd.starts_with("set maxconn backend ") {
            return Some(Self::Admin);
        }
        if crate::cli_unknown::is_recognized(cmd) {
            return Some(Self::Admin);
        }
        None
    }
}

/// How a CLI session prefixes the feedback of its commands with the syslog severity, as set
/// by `set severity-output` (`CLI_SEVERITY_*`, src/cli.c). The connection starts with the
/// socket's configured format (`severity-output` on the `stats socket` line), or none.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SeverityOutput {
    /// `[<number>]: ` (e.g. `[6]:`), as `CLI_SEVERITY_NUMBER`.
    Number,
    /// `[<name>]: ` (e.g. `[info]:`), as `CLI_SEVERITY_STRING`.
    String,
}

impl SeverityOutput {
    /// The socket's configured format (`stats socket ... severity-output`): `None` (no prefix)
    /// stays `None`, like `HAProxy`'s `CLI_SEVERITY_NONE` session default.
    pub fn from_config(v: alcyon_config::SeverityOutput) -> Option<Self> {
        match v {
            alcyon_config::SeverityOutput::None => None,
            alcyon_config::SeverityOutput::Number => Some(Self::Number),
            alcyon_config::SeverityOutput::String => Some(Self::String),
        }
    }
}

/// `stats maxconn` when unset (`HAProxy`: 10, measured).
pub const DEFAULT_CLI_MAXCONN: usize = 10;

/// The verb and the kind of a command that changes the CA or CRL files. There is no `add` for
/// CRL files.
fn ssl_store_command(cmd: &str) -> Option<(&str, Kind)> {
    let mut words = cmd.split_ascii_whitespace();
    let verb = words.next().filter(|v| matches!(*v, "new" | "set" | "add" | "commit" | "abort" | "del"))?;
    match (words.next()?, words.next()?) {
        ("ssl", "ca-file") => Some((verb, Kind::Ca)),
        ("ssl", "crl-file") if verb != "add" => Some((verb, Kind::Crl)),
        _ => None,
    }
}

/// The keyword of a kind of file, and what the answers call it.
const fn ssl_store_names(kind: Kind) -> (&'static str, &'static str) {
    match kind {
        Kind::Ca => ("ca-file", "CA"),
        Kind::Crl => ("crl-file", "CRL"),
    }
}

/// `HAProxy`'s CLI idle timeout when `stats timeout` is not set (`cli_fe->timeout.client`,
/// src/cli.c).
pub const DEFAULT_CLI_TIMEOUT_MS: u32 = 10_000;

/// The global anonymization key (`HAProxy`: `global.anon_key`, set by the `anonkey` global
/// keyword and by `set anon global-key`). It is read with an acquire load (`show anon` /
/// `set anon on` without a key) and only written when the admin runs `set anon global-key`,
/// which is not a per-request operation.
static GLOBAL_ANON_KEY: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

/// Sets the global key from the configuration (`anonkey <n>`), called once at load.
pub(crate) fn set_global_anon_key(key: u32) {
    GLOBAL_ANON_KEY.store(key, std::sync::atomic::Ordering::Release);
}

/// A key as `show table` prints it (`dump_text`, `src/tools.c`): one word on one line, whatever
/// a client put in it.
fn key_text(key: &str) -> String {
    let mut out = String::with_capacity(key.len());
    for &b in &*alcyon_regex::bytetext::text_to_bytes(key) {
        match b {
            b'\t' => out.push_str("\\t"),
            b'\n' => out.push_str("\\n"),
            b'\r' => out.push_str("\\r"),
            0x1b => out.push_str("\\e"),
            b' ' | b'=' | b'\\' => out.extend(['\\', b as char]),
            _ if b.is_ascii_graphic() => out.push(b as char),
            _ => {
                let _ = write!(out, "\\x{b:02X}");
            }
        }
    }
    out
}

/// `hash_anon` (src/tools.c): `XXH32(word, len, key) & 0xFFFFFF`, printed as six hex digits.
/// The empty word stays empty.
fn hash_anon(key: u32, word: &str) -> String {
    // Key 0 doesn't hash, and the empty word stays empty (src/tools.c `hash_anon`).
    if key == 0 || word.is_empty() {
        return word.to_string();
    }
    let h = alcyon_sample::hash::hash_xxh32(word.as_bytes(), key) & 0xFFFFFF;
    format!("{h:06x}")
}

/// `hash_ipanon` (src/tools.c): `IPV4(<hash>)` / `IPV6(<hash>)`; the address is printed to
/// text before it is hashed. Loopback addresses (`127.*`, `::1`) are never hashed.
fn hash_ipanon(key: u32, addr: &std::net::IpAddr) -> String {
    if matches!(addr, std::net::IpAddr::V4(a) if a.is_loopback())
        || matches!(addr, std::net::IpAddr::V6(a) if a.is_loopback())
    {
        return addr.to_string();
    }
    let text = addr.to_string();
    if addr.is_ipv4() {
        format!("IPV4({})", hash_anon(key, &text))
    } else {
        format!("IPV6({})", hash_anon(key, &text))
    }
}

/// A CLI applet connection session.
pub struct CliApplet {
    /// What this connection may do; starts at the socket's level.
    pub level: CliLevel,
    /// The feedback format `set severity-output` set for this session, or `None` (no prefix).
    pub severity_output: Option<SeverityOutput>,
    /// The name of the socket the connection came in on (`unix@/p`, `ipv4@a:p`, `abns@n`),
    /// for `show cli sockets`.
    pub socket_name: Option<String>,
    /// Every CLI socket of the process with the level it was bound at, one line each, for
    /// `show cli sockets`; the engine fills it for every applet.
    pub socket_list: String,
    pub stream: Option<CliStream>,
    pub raw_fd: RawFd,
    pub task: TaskRef,
    pub in_buf: Vec<u8>,
    pub out_buf: Vec<u8>,
    pub out_offset: usize,
    pub interactive: bool,
    /// `experimental-mode on` was sent on this connection.
    experimental: bool,
    /// `expert-mode on` was sent on this connection, and the level has not gone down since.
    expert: bool,
    /// The anonymization key `set anon on` set on this connection; 0 means the mode is off.
    /// Like HAProxy's `appctx->cli_ctx.anon_key`, it lives on the CLI connection, not the
    /// global state (the global key is `GLOBAL_ANON_KEY`).
    anon_key: u32,
    pub timeout_ms: u32,
    pub last_activity: Tick,
    pub is_done: bool,
    /// The client shut its write side. What it sent is still run and answered, as
    /// `HAProxy` does: `echo "show sess" | socat - UNIX-CONNECT:...` stops writing before
    /// the workers have answered (T226).
    pub read_shut: bool,
    pub interest: Interest,
    /// An `add map <id> <<[pattern]` waiting for its payload.
    payload: Option<Payload>,
    /// When the connection was accepted, for its own `show sess` line.
    pub created: Instant,
    /// A command waiting for the other workers, and what followed it on its line.
    pending: Option<Pending>,
    pending_rest: Option<String>,
    /// How many commands of the current line are left, this one included: `close_command`
    /// only marks the connection done for the last one, so a `;`-chained line runs to
    /// completion (T281).
    chain_left: usize,
    /// A `show table` being written, a chunk at a time (`pump_table`).
    table_dump: Option<TableDump>,
    /// A `show stat` being written, a buffer at a time (`pump_table`, T572).
    stat_dump: Option<crate::stats_stream::Dump>,
    /// A `debug dev write` payload being written, a chunk at a time (`pump_table`).
    write_dump: Option<WriteDump>,
}

/// What a completed payload runs.
enum PayloadKind {
    /// A pattern-reference command (`add map`, ...), run by `run_patref`.
    Patref,
    /// A `set ssl cert` payload, run by `handle_set_ssl_cert`.
    SetCert,
    /// The line of an `add ssl crt-list`, run by `handle_ssl_crtlist_add`.
    AddCrtList,
    /// A `set` or `add` of a CA or CRL file, run by `handle_ssl_store_set`.
    SslStore,
}

/// An `add map <id> <<[pattern]` waiting for its payload: the command with the marker
/// word cut off, the lines so far (each kept with its `\n`), and the line that ends it
/// (the empty one for a bare `<<`).
struct Payload {
    cmd: String,
    /// The command line's length, its LF included: it shares the buffer with the payload.
    head: usize,
    body: String,
    end: String,
    kind: PayloadKind,
}

/// A `debug dev write` payload being written, a chunk at a time (`pump_table`).
struct WriteDump {
    /// Total bytes of the payload (`tune.bufsize - 1` at most).
    total: u64,
    /// Bytes already written.
    pos: u64,
}

/// Where a `show table` is: the filters, the proxy and the slot of its table to read next.
struct TableDump {
    target: Option<String>,
    filter: Vec<(String, String, u64)>,
    /// The single key to show (the `key` path); all other entries are skipped.
    key: Option<alcyon_stick_table::entry::StickKey>,
    /// Whether entry lines may be dumped (operator level or higher).
    dump_entries: bool,
    proxy: usize,
    slot: usize,
    /// The `# table:` line of the current table is out.
    header: bool,
}

impl TableDump {
    /// A dump from the first proxy's table.
    fn new(target: Option<String>, filter: Vec<(String, String, u64)>, key: Option<alcyon_stick_table::entry::StickKey>, dump_entries: bool) -> Self {
        Self { target, filter, key, dump_entries, proxy: 0, slot: 0, header: false }
    }
}

/// The way a `show table` key lookup fails, so `show_table_key` can answer the two different
/// messages (`Invalid key` vs the note for binary tables).
enum ShowKeyError {
    Invalid,
    Binary,
}

/// About how much of a `show table` is put in the output buffer at a time.
const TABLE_CHUNK: usize = 64 * 1024;
/// How much of a `show table` one turn of the connection writes before it yields.
const PUMP_BUDGET: usize = 1024 * 1024;
/// The output buffer of a `show stat`: one `tune.bufsize`'s worth, as HAProxy's CLI applet
/// fills its channel. One a turn: the other streams of the worker run between two.
const STAT_CHUNK: usize = 16384;

/// The data types a `set table` can store, with the index of the array types.
#[derive(Clone, Copy, Debug)]
enum SetDataType {
    ServerId,
    /// Accepted with a number, which changes nothing: `HAProxy` stores no string from here.
    ServerKey,
    Gpt0,
    Gpc0,
    Gpc1,
    Gpc0Rate,
    Gpc1Rate,
    Gpt(usize),
    Gpc(usize),
    GpcRate(usize),
    ConnCnt,
    ConnRate,
    ConnCur,
    SessCnt,
    SessRate,
    HttpReqCnt,
    HttpReqRate,
    HttpErrCnt,
    HttpErrRate,
    BytesInCnt,
    BytesInRate,
    BytesOutCnt,
    BytesOutRate,
    HttpFailCnt,
    HttpFailRate,
    GlitchCnt,
    GlitchRate,
}

/// The settings the `from <value>` of an `add server` in backend `own` names (`_srv_parse_from`,
/// src/server.c): `None` for `from none` and for a backend without a `default-server`.
fn dynamic_origin<'a>(
    mut proxies: impl Iterator<Item = &'a crate::engine::Proxy>,
    own: &'a crate::engine::Proxy,
    value: &str,
) -> Result<Option<alcyon_config::ast::DefaultServerConfig>, String> {
    let mut find = |name: &str| if name.is_empty() { Some(own) } else { proxies.find(|p| p.has_backend && p.name == name) };
    if value == "none" {
        Ok(None)
    } else if let Some(name) = value.strip_prefix("be:") {
        let p = find(name).ok_or_else(|| format!("from: unknown backend or defaults instance '{name}'."))?;
        Ok(p.ids.default_servers.as_deref().and_then(|d| d.unnamed.clone()))
    } else if let Some(name) = value.strip_prefix("srv:") {
        let (be, srv) = name.split_once('/').unwrap_or(("", name));
        if srv.is_empty() {
            return Err("from: require <backend>/<server>.".to_string());
        }
        let p = find(be).ok_or_else(|| format!("from: unknown backend or defaults '{be}'."))?;
        // The server wins over a default-server of the same name (`server_find_by_name2`).
        // What a `server` line said is not kept once the server runs.
        if p.srv_set().find(srv).is_some() {
            return Err(format!("from: '{srv}' is a server, only a default-server is supported for dynamic server"));
        }
        let named = p.ids.default_servers.as_deref().and_then(|d| d.named.get(srv));
        named.cloned().map(Some).ok_or_else(|| format!("from: unknown server '{srv}' in backend '{}'.", p.name))
    } else {
        Err(format!("invalid '{value}' value for 'from' keyword."))
    }
}

impl CliApplet {
    /// Creates a new `CliApplet` for an accepted CLI connection.
    #[must_use]
    pub fn new(stream: impl Into<CliStream>, now: Tick) -> Self {
        let stream = stream.into();
        let raw_fd = stream.as_raw_fd();
        CliApplet {
            level: CliLevel::Admin,
            severity_output: None,
            socket_name: None,
            socket_list: String::new(),
            stream: Some(stream),
            raw_fd,
            task: TaskRef::NONE,
            in_buf: Vec::with_capacity(1024),
            out_buf: Vec::with_capacity(4096),
            out_offset: 0,
            interactive: false,
            experimental: false,
            expert: false,
            anon_key: 0,
            timeout_ms: DEFAULT_CLI_TIMEOUT_MS,
            last_activity: now,
            is_done: false,
            read_shut: false,
            interest: Interest::READ,
            payload: None,
            created: Instant::now(),
            pending: None,
            pending_rest: None,
            chain_left: 1,
            table_dump: None,
            stat_dump: None,
            write_dump: None,
        }
    }

    /// Reads incoming data from the socket stream into `in_buf`.
    pub fn read_input(&mut self) {
        let Some(stream) = self.stream.as_mut() else {
            return;
        };

        let mut buf = [0u8; 4096];
        loop {
            match stream.read(&mut buf) {
                Ok(0) => {
                    self.read_shut = true;
                    break;
                }
                Ok(n) => {
                    self.in_buf.extend_from_slice(&buf[..n]);
                    // A command line is at most one buffer (`tune.bufsize`): HAProxy answers
                    // this and closes (measured, T239). Nothing longer is kept.
                    let tail = self.in_buf.iter().rposition(|&b| b == b'\n').map_or(self.in_buf.len(), |p| self.in_buf.len() - p - 1);
                    // A payload line (after `<cmd> <<[pattern]`) is limited by the payload
                    // cap instead (T251): the last word of a command line starts with
                    // `<<`, as in `HAProxy`'s master CLI.
                    let in_payload = self.payload.is_some()
                        || self.in_buf[..self.in_buf.len() - tail].split(|&b| b == b'\n').any(|l| {
                            let l = l.trim_ascii_end();
                            let word = l.iter().rposition(|&c| c == b' ' || c == b'\t').map_or(l, |p| &l[p + 1..]);
                            word.starts_with(b"<<")
                        });
                    if in_payload {
                        // The partial line alone: what came before it only adds to the total.
                        if payload_too_big(0, tail) {
                            self.refuse_payload();
                            break;
                        }
                    } else if tail >= crate::buf::get_bufsize() {
                        // A partial line that already fills the buffer will never finish:
                        // refuse it now, before more data arrives.
                        self.in_buf.clear();
                        self.out_buf.extend_from_slice(CMDLINE_TOO_BIG);
                        self.is_done = true;
                        break;
                    }
                }
                Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {
                    break;
                }
                Err(_) => {
                    self.is_done = true;
                    break;
                }
            }
        }
    }

    /// Writes pending `out_buf` data to the socket stream.
    pub fn write_output(&mut self) {
        let Some(stream) = self.stream.as_mut() else {
            return;
        };

        while self.out_offset < self.out_buf.len() {
            match stream.write(&self.out_buf[self.out_offset..]) {
                Ok(n) if n > 0 => {
                    self.out_offset += n;
                    crate::raw::count_out(n);
                    if self.out_offset >= self.out_buf.len() {
                        self.out_buf.clear();
                        self.out_offset = 0;
                        break;
                    }
                }
                Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {
                    break;
                }
                // The client is gone (an error, or a socket that takes nothing): what was
                // left of the answer has nowhere to go.
                _ => {
                    self.is_done = true;
                    self.out_buf.clear();
                    self.out_offset = 0;
                    break;
                }
            }
        }
    }

    /// Executes complete command lines available in `in_buf`.
    pub fn process_commands(&mut self, ctx: &mut AppletContext) {
        // Nothing new runs while a `show table` or `show stat` is still being written.
        if self.table_pending() {
            return;
        }
        if let Some(p) = self.pending.take() {
            if !self.resume_pending(p, ctx) {
                return;
            }
            if let Some(rest) = self.pending_rest.take() {
                self.execute_line(&rest, ctx);
                if self.pending.is_some() || self.table_pending() {
                    return;
                }
            }
            // Out of `prompt` mode, the line that waited was the connection's only one.
            if !self.interactive {
                self.in_buf.clear();
                return;
            }
        }
        // A streaming dump that just finished: what followed it on the line runs now.
        if let Some(rest) = self.pending_rest.take() {
            self.execute_line(&rest, ctx);
            if self.pending.is_some() || self.table_pending() {
                return;
            }
            if !self.interactive {
                self.in_buf.clear();
                return;
            }
        }

        while let Some(newline_pos) = self.in_buf.iter().position(|&b| b == b'\n') {
            let line_bytes = self.in_buf[..newline_pos].to_vec();
            self.in_buf.drain(..=newline_pos);

            let line = String::from_utf8_lossy(&line_bytes);
            let line = line.trim_end_matches('\r');

            if let Some(mut pl) = self.payload.take() {
                if line == pl.end {
                    // The end-of-payload line is not part of the payload.
                    match pl.kind {
                        PayloadKind::Patref => self.run_patref(&pl.cmd, Some(&pl.body)),
                        PayloadKind::SetCert => self.handle_set_ssl_cert(&pl.cmd, &pl.body),
                        PayloadKind::SslStore => self.handle_ssl_store_set(&pl.cmd, Some(&pl.body)),
                        PayloadKind::AddCrtList => self.handle_ssl_crtlist_add(&pl.cmd, Some(&pl.body)),
                    }
                } else {
                    pl.body.push_str(line);
                    pl.body.push('\n');
                    if payload_too_big(pl.head, pl.body.len()) {
                        self.refuse_payload();
                        return;
                    }
                    self.payload = Some(pl);
                    continue;
                }
            } else if newline_pos + 1 > crate::buf::get_bufsize() {
                // A line of more than the buffer, feed included, is refused whole and the
                // connection closed. A line of exactly the buffer size, feed included,
                // filled the chunk it was copied into and its last command used to go
                // unseen (T617); it must run in full.
                self.in_buf.clear();
                self.out_buf.extend_from_slice(CMDLINE_TOO_BIG);
                self.is_done = true;
                return;
            } else {
                self.execute_line(line, ctx);
                if self.pending.is_some() {
                    // Answered once every worker has; what follows waits until then.
                    return;
                }
                if self.table_pending() {
                    // A `show table` is written first; in `prompt` mode what follows runs
                    // once it is out (`pump_table`), otherwise nothing more runs.
                    if !self.interactive {
                        self.in_buf.clear();
                    }
                    return;
                }
                if let Some(pl) = self.payload.as_mut() {
                    // The command line that opened the payload, as read here.
                    pl.head = newline_pos + 1;
                    continue;
                }
            }
            // A connection that is not in `prompt` mode runs one command line and closes;
            // what came after it in the same write is never run (HAProxy, T146 item 4).
            // `user`/`operator` end their answer without closing (the rest of the line
            // still runs), so the line itself owns the close here.
            if !self.interactive {
                self.is_done = true;
                self.in_buf.clear();
                break;
            }
        }
        // A payload line that has not ended yet counts as well.
        if self.payload.as_ref().is_some_and(|pl| payload_too_big(pl.head, pl.body.len() + self.in_buf.len())) {
            self.refuse_payload();
        }
    }

    /// A payload over the configured limit: refused whole, and the connection closed, in
    /// `prompt` mode too.
    fn refuse_payload(&mut self) {
        self.payload = None;
        self.in_buf.clear();
        self.out_buf.extend_from_slice(
            b"The payload is too big. Please change 'tune.cli.max-payload-size' in the configuration to use a bigger payload.\n",
        );
        self.is_done = true;
    }

    /// The support list of `set rate-limit`, byte-exact against the oracle
    /// (`cli_parse_set_ratelimit`, src/cli.c). No final line feed: `finish_msg` terminates.
    const RATE_LIMIT_ONLY_SUPPORTS: &str = "'set rate-limit' only supports :\n   - 'connections global' to set the per-process maximum connection rate\n   - 'sessions global' to set the per-process maximum session rate\n   - 'ssl-sessions global' to set the per-process maximum SSL session rate\n   - 'http-compression global' to set the per-process maximum compression speed in kB/s";

    /// `set rate-limit <setting> <value>` (src/cli.c). Admin-only, enforced by the dispatch
    /// (`CliLevel::required_for` defaults it to admin), which answers `Permission denied`
    /// below admin -- the byte-exact reply the oracle (3.5-dev11) sends from a user or
    /// operator socket -- so this handler only ever runs at admin level.
    fn handle_set_rate_limit(&mut self, cmd: &str) {
        // `args[0]` is `set`, `args[1]` is `rate-limit` (src/cli.c).
        let w = cli_words(cmd);
        let (Some(setting), Some(target)) = (w.get(2).map(String::as_str), w.get(3).map(String::as_str)) else {
            return self.finish_err(Self::RATE_LIMIT_ONLY_SUPPORTS);
        };
        if target != "global" || !matches!(setting, "connections" | "sessions" | "ssl-sessions" | "http-compression") {
            return self.finish_err(Self::RATE_LIMIT_ONLY_SUPPORTS);
        }
        if setting == "http-compression" {
            // Alcyon has no HTTP compression: there is no rate to limit, so the setting is
            // refused rather than stored where nothing would read it (docs/differences.md).
            return self.finish_err("Alcyon does not implement HTTP compression; 'http-compression' cannot be rate-limited.");
        }
        let Some(v_str) = w.get(4) else {
            return self.finish_err("Expects an integer value.");
        };
        // C's `atoi` returns an `int`: a digit string whose value wraps negative in 32 bits
        // is refused, measured (setting `2147483648` leaves the previous value).
        let v = atoi(v_str) as i32;
        if v < 0 {
            return self.finish_err("Value out of range.");
        }
        if setting == "connections" {
            crate::ratelimit::set_conns(v);
        } else if setting == "sessions" {
            crate::ratelimit::set_sess(v);
        } else {
            crate::ratelimit::set_ssl(v);
        }
        self.finish_msg("");
    }

    fn execute_line(&mut self, line: &str, ctx: &mut AppletContext) {
        let sub_commands = split_commands(line);
        for (i, raw_cmd) in sub_commands.iter().enumerate() {
            self.chain_left = sub_commands.len() - i;
            let cmd = raw_cmd.trim();
            if cmd.is_empty() {
                if self.interactive {
                    self.out_buf.extend_from_slice(b"\n> ");
                }
                continue;
            }
            self.execute_command(cmd, ctx);
            // Each command is a run of HAProxy's CLI task, after which its scheduler counts
            // the thread as making progress (measured: 20 x `debug dev loop 80` on one line
            // are not reported, T361).
            crate::watchdog::progress();
            if self.pending.is_some() {
                // The rest of the line runs once this command is answered.
                self.pending_rest = Some(sub_commands[i + 1..].join(";")).filter(|r| !r.is_empty());
                return;
            }
            if self.table_pending() {
                // A streaming `show stat` / `show table`: the rest of the line waits for it.
                self.pending_rest = Some(sub_commands[i + 1..].join(";")).filter(|r| !r.is_empty());
                return;
            }
        }
    }

    #[allow(clippy::too_many_lines)]
    fn execute_command(&mut self, cmd: &str, ctx: &mut AppletContext) {
        // Every command line is cut into words with `cli_parse_request`'s unescaping. The
        // handlers that need the word boundaries (map, ACL, `set var`) cut the raw line
        // themselves; for the others the words are put back, single-spaced.
        let normalized;
        let cmd = if Self::is_patref_command(cmd) || cmd.starts_with("set var ") || !cmd.contains('\\') {
            cmd
        } else {
            normalized = cli_words(cmd).join(" ");
            &normalized
        };
        // HAProxy refuses a line whose only word is a payload start marker
        // (`<<`) before any command lookup, whatever the level.
        if Self::payload_without_command(cmd) {
            self.out_buf.extend_from_slice(b"The payload cannot be passed without command.\n");
            self.is_done = true;
            return;
        }
        // Command lookup happens before the access-level check (src/cli.c
        // `cli_parse_request`): a command that is not recognized answers with the
        // usage list, whatever the level. `required_for` returns `None` for those.
        let lvl = CliLevel::required_for(cmd);
        if lvl.is_none() {
            self.unknown_command(cmd);
            return;
        }
        let lvl = lvl.unwrap();
        if (cmd == "debug dev exit" || cmd.starts_with("debug dev exit ")) && !self.expert {
            // The expert check comes before the level check (src/cli.c:907), whatever the level.
            self.finish_err("This command is restricted to expert mode only.");
        } else if self.level < lvl {
            // `cli_parse_show_cafile` and its CRL twin fail without a word of their own.
            let shows = ["show ssl ca-file", "show ssl crl-file"].iter().any(|c| cmd.starts_with(c));
            self.finish_err(if shows { "Can't allocate memory!" } else { "Permission denied" });
        } else if cmd == "user" || cmd == "operator" {
            // The levels only go down.
            self.level = self.level.min(if cmd == "user" { CliLevel::User } else { CliLevel::Operator });
            // HAProxy replaces the whole level, mode bits included.
            self.expert = false;
            // The rest of this line still runs, at the new level: emit only the separator,
            // not `finish_msg`, which would mark the connection done and swallow the
            // commands after the `;` (reg-test cli/levels.vtc).
            if self.interactive {
                self.out_buf.extend_from_slice(b"\n> ");
            } else {
                self.out_buf.extend_from_slice(b"\n");
            }
        } else if cmd == "show cli level" {
            self.finish_msg(self.level.name());
        } else if cmd == "show cli sockets" {
            let msg = format!("# socket lvl processes\n{}", self.socket_list);
            self.finish_raw(&msg);
        } else if cmd == "show version" {
            self.finish_msg(crate::stats::reported_version().unwrap_or(env!("CARGO_PKG_VERSION")));
        } else if cmd == "prompt" {
            self.interactive = true;
            self.out_buf.extend_from_slice(b"\n> ");
        } else if cmd == "quit" {
            self.is_done = true;
        } else if cmd == "_getsocks" {
            // Answered on the stream itself: the listening sockets travel as SCM_RIGHTS,
            // which the buffered output path cannot carry. See crate::handover.
            // Over TCP no descriptor can travel (`SCM_RIGHTS` is unix-only; HAProxy's sendmsg
            // goes out without them): the connection is closed with nothing sent.
            if let Some(stream) = self.stream.as_ref().and_then(CliStream::as_unix) {
                if let Err(e) = crate::handover::serve_getsocks(stream) {
                    self.out_buf.extend_from_slice(format!("{e}\n").as_bytes());
                }
            }
            self.is_done = true;
        } else if cmd == "set timeout" || cmd.starts_with("set timeout ") {
            self.handle_set_timeout(cmd);
        } else if cmd == "show anon" {
            self.handle_show_anon();
        } else if cmd.starts_with("set anon ") {
            self.handle_set_anon(cmd);
        } else if cmd == "debug dev hash" || cmd.starts_with("debug dev hash ") {
            self.handle_debug_dev_hash(cmd);
        } else if cmd == "show events" || cmd.starts_with("show events ") {
            let args: Vec<&str> = cmd["show events".len()..].split_whitespace().collect();
            let (severity, events) = crate::ring::show_events(&args);
            if let Some(severity) = severity {
                self.out_buf.extend_from_slice(self.severity_tag(severity).as_bytes());
            }
            self.out_buf.extend_from_slice(&events);
            if self.interactive {
                self.out_buf.extend_from_slice(b"\n> ");
            } else {
                self.out_buf.push(b'\n');
                self.is_done = true;
            }
        } else if cmd == "show info" || cmd.starts_with("show info ") {
            self.handle_show_info(cmd, ctx);
        } else if cmd == "show env" || cmd.starts_with("show env ") {
            self.handle_show_env(cmd);
        } else if cmd == "show errors" || cmd.starts_with("show errors ") {
            self.handle_show_errors(cmd, ctx);
        } else if cmd == "show default-server" || cmd.starts_with("show default-server ") {
            self.handle_show_default_server(cmd, ctx);
        } else if cmd == "show backend" || cmd.starts_with("show backend ") {
            self.out_buf.extend_from_slice(b"# name\n");
            // A deleted backend's slot is a tombstone: neither kind, no row (T637 S6a).
            // Only backends are listed (HAProxy's PR_CAP_BE filter), never frontends.
            for p in ctx.proxies.iter().filter(|p| p.has_backend) {
                self.out_buf.extend_from_slice(format!("{}\n", p.name).as_bytes());
            }
            if self.interactive {
                self.out_buf.extend_from_slice(b"\n> ");
            } else {
                self.out_buf.push(b'\n');
                self.is_done = true;
            }
        } else if cmd == "show defaults" || cmd.starts_with("show defaults ") {
            let mut out = String::new();
            for d in ctx.defaults_sections {
                if let Some(ref name) = d.name {
                    out.push_str(name);
                    out.push('\n');
                }
            }
            self.finish_msg(out.trim_end_matches('\n'));
        } else if cmd == "show default-server" {
            if self.interactive {
                self.out_buf.extend_from_slice(b"\n> ");
            } else {
                self.is_done = true;
            }
        } else if cmd == "add backend" || cmd.starts_with("add backend ") {
            self.handle_add_backend(cmd["add backend".len()..].trim(), ctx);
        } else if cmd == "add server" || cmd.starts_with("add server ") {
            self.handle_add_server(cmd["add server".len()..].trim(), ctx);
        } else if cmd == "del backend" || cmd.starts_with("del backend ") {
            self.handle_del_backend(cmd["del backend".len()..].trim(), ctx);
        } else if cmd == "del server" || cmd.starts_with("del server ") {
            self.handle_del_server(cmd["del server".len()..].trim(), ctx);
        } else if cmd == "purge server" || cmd.starts_with("purge server ") {
            self.handle_purge_server(cmd["purge server".len()..].trim(), ctx);
        } else if cmd == "purge all servers" || cmd.starts_with("purge all servers ") {
            self.handle_purge_all_servers(cmd["purge all servers".len()..].trim(), ctx);
        } else if cmd == "purge backend" || cmd.starts_with("purge backend ") {
            self.handle_purge_backend(cmd["purge backend".len()..].trim(), ctx);
        } else if let Some(target) = cmd.strip_prefix("unpublish backend") {
            self.handle_be_publish(target.trim(), false, ctx);
        } else if let Some(target) = cmd.strip_prefix("publish backend") {
            self.handle_be_publish(target.trim(), true, ctx);
        } else if cmd == "show servers conn" || cmd.starts_with("show servers conn ") {
            let be_filter = cmd.strip_prefix("show servers conn").map(str::trim).filter(|s| !s.is_empty());
            self.handle_show_servers_conn(be_filter, ctx);
        } else if cmd == "show servers state" || cmd.starts_with("show servers state ") {
            let be_filter = cmd.strip_prefix("show servers state").map(str::trim).filter(|s| !s.is_empty());
            if let Some(target) = be_filter {
                if !ctx.proxies.iter().any(|p| p.name == target || p.ids.iid.to_string() == target) {
                    self.finish_err("Can't find backend.");
                    return;
                }
            }
            self.out_buf.extend_from_slice(b"1\n# be_id be_name srv_id srv_name srv_addr srv_op_state srv_admin_state srv_uweight srv_iweight srv_time_since_last_change srv_check_status srv_check_result srv_check_health srv_check_state srv_agent_state bk_f_forced_id srv_f_forced_id srv_fqdn srv_port srvrecord srv_use_ssl srv_check_port srv_check_addr srv_agent_addr srv_agent_port\n");
            // `HAProxy` lists the proxies in the order the sections were written.
            let mut order: Vec<usize> = (0..ctx.proxies.len()).collect();
            order.sort_by_key(|&i| ctx.proxies[i].ids.decl);
            for p_idx in order {
                let p = &ctx.proxies[p_idx];
                if let Some(target) = be_filter {
                    if p.name != target && p.ids.iid.to_string() != target { continue; }
                }
                for srv in p.srv_set().live() {
                    let (s_idx, s) = (srv.index(), srv.name());
                    let rmaint = srv.rmaint();
                    let addr = srv.addr().filter(|_| !rmaint).map_or_else(|| "-".to_string(), |a| a.ip().to_string());
                    // Anonymized `show servers state` (src/proxy.c): when the connection's key
                    // is set, the backend name, the server name and the address are printed as
                    // hashes; loopback addresses are never hashed.
                    let be_name = if self.anon_key != 0 { hash_anon(self.anon_key, &p.name) } else { p.name.to_string() };
                    let srv_name = if self.anon_key != 0 { hash_anon(self.anon_key, s) } else { s.to_string() };
                    let addr_out = if self.anon_key != 0 {
                        // `addr` is `"-"` when the server has no address or is in maintenance,
                        // so `unwrap_or` keeps it; otherwise the address is hashed.
                        srv.addr().filter(|_| !rmaint).map(|a| hash_ipanon(self.anon_key, &a.ip())).unwrap_or(addr)
                    } else {
                        addr
                    };
                    // A server written with a port offset (`:+N`/`:-N`) carries the offset
                    // in its `svc_port`, which `HAProxy` prints as an unsigned 32-bit number:
                    // `-1000` is `4294966296`.
                    let port = srv.addr().map_or_else(|| "-".to_string(), |a| {
                        if a.port() == 0 && p.srv_set().port_ofst_at(s_idx) != 0 {
                            (p.srv_set().port_ofst_at(s_idx) as u32).to_string()
                        } else {
                            a.port().to_string()
                        }
                    });
                    let raw = srv.raw_status();
                    let status = raw.map(ServerStatus::from);
                    // srv_op_state: 2 running, 0 stopped (a draining server still runs).
                    let op_state = match status {
                        Some(ServerStatus::Up | ServerStatus::Drain) => 2,
                        Some(ServerStatus::Nolb) => 3,
                        _ => 0,
                    };
                    // srv_admin_state: SRV_ADMF_FMAINT 1, SRV_ADMF_FDRAIN 8.
                    // A tracker whose target is in maintenance or drain has the inherited flags
                    // instead (SRV_ADMF_IMAINT 2, SRV_ADMF_IDRAIN 16).
                    let inherited = crate::track::inherited(p, s_idx);
                    // A server the file disabled keeps SRV_ADMF_CMAINT (4) for good.
                    let admin_state = match status {
                        Some(ServerStatus::Maint) if inherited => 2,
                        Some(ServerStatus::Drain) if inherited => 16,
                        Some(ServerStatus::Maint) => 1,
                        Some(ServerStatus::Drain) => 8,
                        // Drained, and found dead by its checks.
                        _ if raw == Some(crate::check::DRAIN_DOWN) => 8,
                        _ => 0,
                    } | if p.server_cmaint(s_idx) { 4 } else { 0 };
                    // No address: SRV_ADMF_RMAINT (32) is the maintenance; the operator's kept
                    // under it is FMAINT (1) or FDRAIN (8).
                    let admin_state = if rmaint {
                        let kept = match p.server_rmaint_kept(s_idx) {
                            ServerStatus::Maint => 1,
                            ServerStatus::Drain => 8,
                            _ => 0,
                        };
                        (admin_state & !1) | 32 | kept
                    } else {
                        admin_state
                    };
                    let admin_state = admin_state | if p.server_fqdn_changed(s_idx) { 64 } else { 0 };
                    // `check.port` (the file may have changed it), and `agent.port`, which the
                    // `port` keyword sets too.
                    let agent_cfg = p.server_agent_config(s_idx);
                    let agent_port = agent_cfg
                        .and_then(|a| a.port)
                        .unwrap_or_else(|| p.server_check_port(s_idx));
                    let agent_addr_str = agent_cfg.and_then(|a| a.addr).map(|a| a.ip().to_string());
                    let agent_addr_field = agent_addr_str.as_deref().unwrap_or("-");
                    let agent_state = if agent_cfg.is_some_and(|a| a.enabled) {
                        let view = crate::track::agent_view(p, s_idx);
                        let mut st = 2u8 | 16; // CHK_ST_CONFIGURED | CHK_ST_AGENT
                        if view.as_ref().map_or(true, |v| v.enabled) {
                            st |= 4; // CHK_ST_ENABLED
                        }
                        if view.as_ref().is_some_and(|v| v.in_progress) {
                            st |= 1; // CHK_ST_INPROGRESS
                        }
                        st
                    } else {
                        0
                    };
                    let mut check_port = p.server_check_port(s_idx);
                    let mut check_addr = p.server_check_addr(s_idx);
                    let uweight = srv.weight().unwrap_or(1);
                    let iweight = p.initial_weight(s_idx);
                    
                    let mut check_status = 1;
                    let mut check_result = 0;
                    let mut check_health = p.server_init_health(s_idx);
                    let mut check_state = 0;
                    
                    let active_check = ctx
                        .check_index
                        .get(p_idx, s_idx, ctx.checks)
                        .and_then(|i| ctx.checks.get(i));
                    if let Some(check) = active_check {
                        check_health = check.health;
                        check_port = check.config.check_port.unwrap_or(0);
                        check_addr = check.config.check_addr;
                        check_state = 2; // CHK_ST_CONFIGURED
                        if check.enabled {
                            check_state |= 4; // CHK_ST_ENABLED
                        }
                        if check.in_progress {
                            check_state |= 1; // CHK_ST_INPROGRESS
                        }

                        check_status = crate::check::check_status_number(check.last_status_code);
                        check_result = crate::check::check_result_of(check.last_status_code);
                        // CHK_ST_PAUSED while the server is in maintenance (only when checks are enabled;
                        // dynamically added checks start disabled with `srv_check_state 2`).
                        if check.enabled && check.status == ServerStatus::Maint {
                            check_state |= 8;
                        }
                    } else if p.server_cmaint(s_idx) {
                        // A server with no check that the configuration disabled keeps
                        // CHK_ST_PAUSED, also once it is enabled (measured).
                        check_state = 8;
                    }
                    let lastchg = p.ids.server_lastchg(
                        s_idx,
                        p.srv_counters_if_init(s_idx).map_or(0, |c| c.last_chg.load(std::sync::atomic::Ordering::Relaxed)),
                    );
                    // -1: `no-ssl` was written (`srv_parse_no_ssl`).
                    let use_ssl = if p.server_no_ssl(s_idx) { -1 } else { i8::from(srv.has_tls()) };

                    let puid = p.server_puid(s_idx);
                    let bk_forced = u8::from(p.ids.forced_id);
                    let srv_forced = u8::from(p.server_forced_id(s_idx));
                    let srv_fqdn = p.server_srv_fqdn(s_idx);
                    let check_addr_str = check_addr.map(|a| a.ip().to_string());
                    let check_addr_field = check_addr_str.as_deref().unwrap_or("-");
                    self.out_buf.extend_from_slice(
                        format!(
                            "{} {} {} {} {} {} {} {} {} {} {} {} {} {} {} {} {} {} {} {} {} {} {} {} {}\n",
                            p.ids.iid, be_name, puid, srv_name, addr_out, op_state, admin_state, uweight, iweight, lastchg, check_status, check_result, check_health, check_state, agent_state, bk_forced, srv_forced,
                            srv_fqdn.as_deref().or_else(|| p.server_fqdn(s_idx)).unwrap_or("-"), port, p.server_srv_record(s_idx).unwrap_or("-"), use_ssl, check_port, check_addr_field, agent_addr_field, agent_port
                        ).as_bytes()
                    );
                }
            }
            self.close_command();
        } else if cmd == "show schema json" || cmd.starts_with("show schema json ") {
            // The schema of `show stat json` / `show info json`, as the stats page's `;json-schema`.
            self.finish_raw(include_str!("stats_json_schema.json").trim_end_matches('\n'));
        } else if cmd == "dump stats-file" {
            self.finish_raw(&crate::stats_file::dump(ctx.proxies.iter().collect::<Vec<_>>().as_slice()));
        } else if cmd == "show stat" || cmd.starts_with("show stat ") {
            self.handle_show_stat(cmd, ctx);
        } else if cmd == "show table" || cmd.starts_with("show table ") {
            self.handle_show_table(cmd, ctx);
        } else if cmd == "clear table" || cmd.starts_with("clear table ") {
            let msg = Self::clear_table(cmd, ctx);
            self.finish_err(&msg);
        } else if cmd == "set table" || cmd.starts_with("set table ") {
            let msg = Self::set_table(cmd, ctx);
            self.finish_err(&msg);
        } else if cmd == "show tls-keys" || cmd.starts_with("show tls-keys ") {
            let target = cmd.strip_prefix("show tls-keys").map(str::trim).unwrap_or("");
            self.handle_show_tls_keys(target);
        } else if cmd == "set ssl tls-key" || cmd.starts_with("set ssl tls-key ") {
            let rest = cmd.strip_prefix("set ssl tls-key").map(str::trim).unwrap_or("");
            self.handle_set_ssl_tls_key(rest);
        } else if let Some(rest) = cmd.strip_prefix("set ssl crypto-provider").filter(|r| r.is_empty() || r.starts_with(' ')) {
            // T460 (Alcyon-only, admin): the provider of the handshakes from now on.
            match crate::crypto_provider::set(rest) {
                Ok(msg) => self.finish_msg(&msg),
                Err(msg) => self.finish_err(&msg),
            }
        } else if cmd == "show ssl crypto-provider" {
            // T460 (Alcyon-only): the provider and the handshakes of each, then the empty line.
            self.finish_err(&crate::crypto_provider::show());
        } else if cmd == "show ssl cert" || cmd.starts_with("show ssl cert ") {
            // `show ssl cert` lists the certificate files a bind loaded; `show ssl cert <file>`
            // shows one of them. The details come from the in-memory certificates loaded at
            // load time, not a re-read of the disk.
            self.handle_show_ssl_cert(cmd["show ssl cert".len()..].trim());
        } else if cmd == "show ssl crt-list" || cmd.starts_with("show ssl crt-list ") {
            self.handle_ssl_crtlist_show(cmd);
        } else if cmd == "show http-hardening" || cmd.starts_with("show http-hardening ") {
            self.handle_show_http_hardening(cmd["show http-hardening".len()..].trim());
        } else if cmd == "show ssl ca-file" || cmd.starts_with("show ssl ca-file ") {
            // The details come from the process's memory (`alcyon_tls::ca_store`), not from the
            // disk.
            self.handle_show_ssl_cafile(cli_words(cmd).get(3).map_or("", |w| w.as_ref()));
        } else if cmd == "show ssl crl-file" || cmd.starts_with("show ssl crl-file ") {
            self.handle_show_ssl_crlfile(cli_words(cmd).get(3).map_or("", |w| w.as_ref()));
        } else if cmd == "acme status" {
            // Alcyon has no ACME client (the parser refuses its sections), so no certificate is
            // ever listed.
            self.finish_raw("# certificate\tsection\tstate\texpiration date (UTC)\texpires in\tscheduled date (UTC)\tscheduled in");
        } else if cmd == "show profiling" || cmd.starts_with("show profiling ") {
            if cmd["show profiling".len()..].trim() == "status" {
                self.finish_raw(
                    "Per-task CPU profiling              : off           # set profiling tasks {on|auto|off}\n\
                     Memory usage profiling              : off           # set profiling memory {on|off}",
                );
            } else {
                self.finish_err("Alcyon has no profiler: only 'show profiling status' is supported.");
            }
        } else if cmd == "show resolvers" || cmd.starts_with("show resolvers ") {
            // The section counters worker 0's resolver tasks publish (`crate::resolvers`).
            let id = cmd["show resolvers".len()..].split_whitespace().next();
            match crate::resolvers::show(id) {
                Ok(out) => self.finish_raw(&out),
                Err(msg) => self.finish_err(msg),
            }
        } else if cmd == "show peers" || cmd.starts_with("show peers ") {
            match crate::peers::show(&cmd["show peers".len()..]) {
                Ok(out) => self.finish_raw(&out),
                Err(msg) => self.finish_err(msg),
            }
        } else if cmd == "show pools" || cmd.starts_with("show pools ") {
            let args: Vec<&str> = cmd["show pools".len()..].split_whitespace().collect();
            // The answer ends with the empty line already, also when it is the error.
            let output = alcyon_alloc::global_pool_registry().show_pools(&args);
            if output.starts_with("Expects ") {
                self.out_buf.extend_from_slice(self.severity_tag(LogLevel::Err).as_bytes());
            }
            self.out_buf.extend_from_slice(output.as_bytes());
            if self.interactive {
                self.out_buf.extend_from_slice(b"> ");
            } else {
                self.is_done = true;
            }
        } else if cmd == "show quic" || cmd.starts_with("show quic ") {
            self.handle_show_quic(&cmd["show quic".len()..], ctx);
        } else if cmd == "show sess" || cmd.starts_with("show sess ") {
            self.handle_show_sess(&cmd["show sess".len()..], ctx);
        } else if cmd == "show startup-logs" || cmd.starts_with("show startup-logs ") {
            // The messages printed while the process was starting, then the empty line, as
            // HAProxy does (`cli_parse_show_startup_logs`); an argument is ignored.
            let logs = alcyon_config::startup_logs::data();
            self.finish_raw(&String::from_utf8_lossy(&logs));
        } else if let Some(target) = cmd.strip_prefix("shutdown sessions server ")
            .or_else(|| cmd.strip_prefix("shutdown session server "))
        {
            self.handle_shutdown_sessions_server(target.trim(), ctx);
        } else if let Some(target) = cmd.strip_prefix("shutdown sessions backend ")
            .or_else(|| cmd.strip_prefix("shutdown session backend "))
        {
            self.handle_shutdown_sessions_backend(target.trim(), ctx);
        } else if cmd == "shutdown session" || cmd.starts_with("shutdown session ") {
            self.handle_shutdown_session(cmd["shutdown session".len()..].trim(), ctx);
        } else if cmd == "clear counters" || cmd.starts_with("clear counters ") {
            self.handle_clear_counters(cmd["clear counters".len()..].trim(), ctx);
        } else if let Some(target) = cmd.strip_prefix("enable agent ") {
            self.handle_set_agent_enabled(target.trim(), true, ctx);
        } else if cmd == "enable agent" {
            self.finish_err("Require 'backend/server'.");
        } else if let Some(target) = cmd.strip_prefix("disable agent ") {
            self.handle_set_agent_enabled(target.trim(), false, ctx);
        } else if cmd == "disable agent" {
            self.finish_err("Require 'backend/server'.");
        } else if let Some(target) = cmd.strip_prefix("enable health").filter(|t| t.is_empty() || t.starts_with(' ')) {
            self.handle_set_health_enabled(target, true, ctx);
        } else if let Some(target) = cmd.strip_prefix("disable health").filter(|t| t.is_empty() || t.starts_with(' ')) {
            self.handle_set_health_enabled(target, false, ctx);
        } else if let Some(target) = cmd.strip_prefix("enable server ") {
            self.handle_enable_server(target.trim(), ctx);
        } else if let Some(target) = cmd.strip_prefix("disable server ") {
            self.handle_disable_server(target.trim(), ctx);
        } else if let Some(rest) = cmd.strip_prefix("set http-hardening").filter(|r| r.is_empty() || r.starts_with(' ')) {
            self.handle_set_http_hardening(rest.trim(), ctx);
        } else if let Some(rest) = cmd.strip_prefix("set server").filter(|r| r.is_empty() || r.starts_with(' ')) {
            self.handle_set_server(rest.trim(), ctx);
        } else if let Some(rest) = cmd.strip_prefix("get weight").filter(|r| r.is_empty() || r.starts_with(' ')) {
            self.handle_get_weight(rest.trim(), ctx);
        } else if let Some(rest) = cmd.strip_prefix("set weight").filter(|r| r.is_empty() || r.starts_with(' ')) {
            self.handle_set_weight(rest.trim(), ctx);
        } else if let Some(rest) = cmd.strip_prefix("set dynamic-cookie-key").filter(|r| {
            // The command is `set dynamic-cookie-key backend <bk> <key>`: anything else is an
            // unknown command (`cli_find_kw` requires the `backend` word).
            let r = r.trim();
            r == "backend" || r.starts_with("backend ")
        }) {
            self.handle_set_dynamic_cookie_key(rest.trim(), ctx);
        } else if let Some(target) = cmd.strip_prefix("enable dynamic-cookie").filter(|r| {
            let r = r.trim();
            r == "backend" || r.starts_with("backend ")
        }) {
            self.handle_dynamic_cookie_toggle(target.trim(), true, ctx);
        } else if let Some(target) = cmd.strip_prefix("disable dynamic-cookie").filter(|r| {
            let r = r.trim();
            r == "backend" || r.starts_with("backend ")
        }) {
            self.handle_dynamic_cookie_toggle(target.trim(), false, ctx);
        } else if cmd == "set severity-output" || cmd.starts_with("set severity-output ") {
            self.handle_set_severity_output(cmd);
        } else if let Some(rest) = cmd.strip_prefix("set maxconn ") {
            self.handle_set_maxconn(rest.trim(), ctx);
        } else if cmd.starts_with("disable frontend")
            || cmd.starts_with("enable frontend")
            || cmd.starts_with("shutdown frontend")
        {
            self.handle_frontend_control(cmd, ctx);
        } else if cmd == "expert-mode" || cmd.starts_with("expert-mode ") {
            // `cli_parse_expert_experimental_mode` (src/cli.c:2254): no argument reports
            // it, `on` sets it and any other word clears it.
            match cmd.split_whitespace().nth(1) {
                None => {
                    let msg = format!("expert-mode is {}", if self.expert { "ON" } else { "OFF" });
                    self.finish_msg(&msg);
                }
                Some(arg) => {
                    self.expert = arg == "on";
                    self.finish_msg("");
                }
            }
        } else if cmd == "debug dev write" || cmd.starts_with("debug dev write ") {
            self.handle_debug_dev_write(cmd);
        } else if cmd == "debug dev exit" || cmd.starts_with("debug dev exit ") {
            // src/debug.c:1124: atoi of the word after the command, the low 8 bits of the
            // result are the status. Exits at once: no reply is flushed, no shutdown runs.
            let code = atoi(cmd.split_whitespace().nth(3).unwrap_or(""));
            std::process::exit(i32::from(code as u8));
        } else if cmd == "debug dev log" || cmd.starts_with("debug dev log ") {
            if !self.expert {
                self.finish_err("This command is restricted to expert mode only.");
            } else {
                self.handle_debug_dev_log(cmd, ctx);
            }
        } else if cmd == "debug dev loop" || cmd.starts_with("debug dev loop ") {
            if !self.expert {
                self.finish_err("This command is restricted to expert mode only.");
            } else if cmd.split_whitespace().nth(4) == Some("isolated") {
                // HAProxy stops every other thread for the loop; Alcyon cannot (T361 slice 5).
                self.finish_err("'debug dev loop ... isolated' is not supported: Alcyon has no thread isolation.");
            } else {
                Self::debug_dev_loop(cmd);
                self.finish_msg("");
            }
        } else if cmd == "debug dev delay" || cmd.starts_with("debug dev delay ") {
            if !self.expert {
                self.finish_err("This command is restricted to expert mode only.");
            } else {
                Self::debug_dev_delay(cmd);
                self.finish_msg("");
            }
        } else if cmd == "experimental-mode on" || cmd == "experimental-mode off" {
            self.experimental = cmd.ends_with(" on");
            self.finish_msg("");
        } else if cmd == "get var" || cmd.starts_with("get var ") {
            self.handle_get_var(cmd["get var".len()..].trim());
        } else if cmd.starts_with("set var ") && !self.experimental {
            self.finish_err("This command is restricted to experimental mode only.");
        } else if let Some(target) = cmd.strip_prefix("set var ") {
            self.handle_set_var(&cli_words(target).join(" "));
        } else if cmd == "help" || cmd.starts_with("help ") {
            self.handle_help(cmd);
        } else if cmd == "echo" || cmd.starts_with("echo ") {
            self.handle_echo(cmd.strip_prefix("echo").unwrap_or("").trim());
        } else if cmd == "wait" || cmd.starts_with("wait ") {
            self.handle_wait(cmd.strip_prefix("wait").unwrap_or("").trim(), ctx);
        } else if cmd == "kill" || cmd.starts_with("kill ") {
            self.handle_kill(cmd.strip_prefix("kill").unwrap_or("").trim());
        } else if cmd == "set rate-limit" || cmd.starts_with("set rate-limit ") {
            self.handle_set_rate_limit(cmd);
        } else if cmd == "add ssl crt-list" || cmd.starts_with("add ssl crt-list ") {
            if let Some((cmd, end)) = payload_marker(cmd) {
                self.payload = Some(Payload { cmd, head: 0, body: String::new(), end, kind: PayloadKind::AddCrtList });
            } else {
                self.handle_ssl_crtlist_add(cmd, None);
            }
        } else if let Some((verb, kind)) = ssl_store_command(cmd) {
            match (verb, payload_marker(cmd)) {
                ("set" | "add", Some((cmd, end))) => {
                    self.payload = Some(Payload { cmd, head: 0, body: String::new(), end, kind: PayloadKind::SslStore });
                }
                ("set" | "add", None) => self.handle_ssl_store_set(cmd, None),
                _ => self.handle_ssl_store(verb, kind, cli_words(cmd).get(3).map(|w| w.as_ref())),
            }
        } else if cmd == "del ssl crt-list" || cmd.starts_with("del ssl crt-list ") {
            self.handle_ssl_crtlist_del(cmd);
        } else if cmd == "new ssl cert" || cmd.starts_with("new ssl cert ") {
            self.handle_ssl_cert_new(cmd["new ssl cert".len()..].trim());
        } else if cmd == "del ssl cert" || cmd.starts_with("del ssl cert ") {
            self.handle_ssl_cert_del(cmd["del ssl cert".len()..].trim());
        } else if cmd == "commit ssl cert" || cmd.starts_with("commit ssl cert ") {
            self.handle_ssl_cert_commit(cmd["commit ssl cert".len()..].trim());
        } else if cmd == "abort ssl cert" || cmd.starts_with("abort ssl cert ") {
            self.handle_ssl_cert_abort(cmd["abort ssl cert".len()..].trim());
        } else if cmd == "set ssl cert" || cmd.starts_with("set ssl cert ") {
            // The payload carries the certificate; without a `<<` marker there is no
            // payload and the command refuses at once (as the oracle's parse does).
            if let Some((cmd, end)) = payload_marker(cmd) {
                self.payload = Some(Payload {
                    cmd,
                    head: 0,
                    body: String::new(),
                    end,
                    kind: PayloadKind::SetCert,
                });
            } else {
                self.finish_err("'set ssl cert' expects a filename and a certificate as a payload");
            }
        } else if Self::is_patref_command(cmd) {
            if cmd.starts_with("add map ") {
                if let Some((cmd, end)) = payload_marker(cmd) {
                    self.payload = Some(Payload {
                        cmd,
                        head: 0,
                        body: String::new(),
                        end,
                        kind: PayloadKind::Patref,
                    });
                } else {
                    self.run_patref(cmd, None);
                }
            } else {
                self.run_patref(cmd, None);
            }
        } else {
            self.unknown_command(cmd);
        }
    }

    /// Answer an unknown command with the usage list (src/cli.c `cli_parse_request` /
    /// `cli_gen_usage_msg`): the commands that begin with the typed words, else the nearest
    /// ones, plus `help`/`prompt`/`quit`.
    fn unknown_command(&mut self, cmd: &str) {
        let msg = crate::cli_unknown::answer(&cli_words(cmd));
        // `cli_parse_request` answers an unknown command with `cli_msg`, an info message
        // (`[6]:` under `set severity-output number`, measured).
        self.out_buf.extend_from_slice(self.severity_tag(LogLevel::Info).as_bytes());
        self.out_buf.extend_from_slice(msg.as_bytes());
        if self.interactive {
            self.out_buf.extend_from_slice(b"\n> ");
        } else {
            self.out_buf.extend_from_slice(b"\n");
            self.is_done = true;
        }
    }

    /// `show|add|set|del|clear|prepare|commit` of `map` or `acl`, and `get map|acl`.
    fn is_patref_command(cmd: &str) -> bool {
        // The words `run_patref` sees: `show\ map` is one word there, not two.
        let w = cli_words(cmd);
        if w.len() < 2 {
            return false;
        }
        matches!(w[1].as_str(), "map" | "acl")
            && matches!(w[0].as_str(), "show" | "add" | "set" | "del" | "clear" | "prepare" | "commit" | "get")
    }

    /// A line whose only word is a payload start marker: there is no command before it,
    /// and `HAProxy` refuses the line instead of gathering a payload.
    fn payload_without_command(cmd: &str) -> bool {
        !cmd.contains(|c| c == ' ' || c == '\t') && cmd.starts_with("<<")
    }

    /// Runs a map or ACL command on the process-wide pattern references
    /// ([`alcyon_sample::patref`]): every worker thread matches against what it leaves.
    fn run_patref(&mut self, cmd: &str, payload: Option<&str>) {
        let owned = cli_words(cmd);
        let words: Vec<&str> = owned.iter().map(String::as_str).collect();
        if words.len() < 2 {
            self.out_buf.extend_from_slice(crate::cli_unknown::answer(&owned).as_bytes());
            self.finish_msg("");
            return;
        }
        let kind = if words[1] == "map" { alcyon_sample::patref::RefKind::Map } else { alcyon_sample::patref::RefKind::Acl };
        // `get map|acl` answers in one `tune.bufsize` buffer; a piece that does not fit
        // is dropped whole (T281). The other verbs build their answers in place.
        let out = if words[0] == "get" {
            if words[1] == "acl" {
                alcyon_sample::patref::get_acl(words.get(2).copied(), words.get(3).copied(), crate::buf::get_bufsize())
            } else {
                alcyon_sample::patref::get_map(words.get(2).copied(), words.get(3).copied(), crate::buf::get_bufsize())
            }
        } else {
            alcyon_sample::patref::run(words[0], kind, &words[2..], payload)
        };
        match out {
            // The number of a new version is a message, the entries are data.
            Ok(out) if words[0] == "prepare" => self.finish_msg(&out),
            Ok(out) => {
                self.out_buf.extend_from_slice(out.as_bytes());
                self.close_command();
            }
            Err(msg) => self.finish_err(&msg),
        }
    }

    /// `publish backend <be>` and `unpublish backend <be>` (`cli_parse_publish_backend` and
    /// `cli_parse_unpublish_backend`, `src/proxy.c`): the flag the switching rules skip and
    /// `show stat` spells `(UNPUB)`, and the answer.
    fn handle_be_publish(&mut self, target: &str, publish: bool, ctx: &mut AppletContext) {
        if !ctx.proxies.iter().any(|p| p.has_backend && p.name == target) {
            // A backend the configuration `disabled` is not built at all (`init_proxies`),
            // but the name is still one: the flag the command would set cannot be reached,
            // as in `HAProxy` (`cli_parse_unpublish_backend`, `src/cfgparse-cli.c`).
            let disabled = ctx
                .proxies
                .iter()
                .any(|p| p.disabled_backends.iter().any(|n| n == target));
            self.finish_err(if disabled { "No effect on a disabled backend." } else { "No such backend." });
            return;
        }
        for p in ctx.proxies.iter().filter(|p| p.has_backend && p.name == target) {
            p.unpublished.set(!publish);
        }
        self.finish_msg(if publish { "Backend published." } else { "Backend unpublished." });
    }

    /// `del backend <name>` (T637 S6a, `cli_parse_delete_backend`): the checks of
    /// `be_check_for_deletion` in `HAProxy`'s order, then the backend goes retiring (no path
    /// enters it, `force-be-switch` included), every worker counts the streams and queued
    /// requests it holds (`Msg::Retire`), and with none the table without the backend is
    /// published (`Table::remove`) and the command answers once every worker reads it. The
    /// refusal for a held stream puts the backend back to unpublished.
    fn handle_del_backend(&mut self, args: &str, ctx: &mut AppletContext) {
        let mut words = args.split_whitespace();
        let name = words.next().unwrap_or("");
        if words.next().is_some() {
            self.finish_err("Usage: del backend <name>.");
            return;
        }
        let Some(mut guard) = RetireGuard::acquire_or_wait(ctx) else {
            self.pending = Some(Pending::Wait(format!("del backend {name}")));
            return;
        };
        // `proxy_be_by_name`: a backend, or a `listen` section.
        let Some((be, px)) = ctx.proxies.iter().enumerate().find(|(_, p)| p.has_backend && p.name == name) else {
            self.finish_err("No such backend.");
            return;
        };
        // `be_check_for_deletion`: the same refusals the `wait be-removable` condition runs.
        if let Some(msg) = self.be_check_for_deletion(px, false) {
            self.finish_err(msg);
            return;
        }
        // Close the door: no switching rule enters the backend from here on.
        px.unpublished.transition(crate::engine::SharedFlag::UNPUBLISHED, crate::engine::SharedFlag::RETIRING);
        guard.arm(ctx.proxies.arc(), be, None, crate::engine::SharedFlag::UNPUBLISHED);
        let counts = crate::mailbox::Gather::new(ctx.mailboxes, ctx.worker_id, ctx.task);
        ctx.mailboxes.broadcast(|| crate::mailbox::Msg::Retire { be, srv: None, gather: Arc::clone(&counts) });
        self.pending = Some(Pending::DelBackend { counts, published: None, be, guard });
    }

    /// `add backend <name> from <defproxy> [mode <px_mode>] [guid <val>]` (T637 S6b,
    /// `cli_parse_add_backend`): creates an unpublished backend from a named `defaults` section,
    /// inserts any `guid` into the shared GUID tree (`Decision P3`), appends via `Table::push`,
    /// and publishes to all workers under the shared change guard (`P2`).
    fn handle_add_backend(&mut self, rest: &str, ctx: &mut AppletContext) {
        let words = cli_words(rest);
        let be_name = words.first().map(String::as_str).unwrap_or("");
        if be_name.is_empty() {
            self.finish_err("Require backend name.");
            return;
        }
        if let Some(bad) = alcyon_config::invalid_name_char(be_name) {
            self.finish_err(&format!("Invalid character '{bad}' in backend name."));
            return;
        }
        let from_kw = words.get(1).map(String::as_str);
        let def_name = words.get(2).map(String::as_str).unwrap_or("");
        if from_kw != Some("from") || def_name.is_empty() {
            self.finish_err("Usage: add backend <name> from <defproxy>.");
            return;
        }
        let mut mode_override: Option<alcyon_config::Mode> = None;
        let mut guid_arg: Option<&str> = None;
        let mut i = 3;
        while i < words.len() {
            let key = words[i].as_str();
            let Some(val) = words.get(i + 1).map(String::as_str).filter(|v| !v.is_empty()) else {
                self.finish_err("Usage: add backend <name> from <defproxy> [mode <px_mode>] [guid <val>].");
                return;
            };
            if key == "mode" && mode_override.is_none() {
                match val {
                    "tcp" => mode_override = Some(alcyon_config::Mode::Tcp),
                    "http" => mode_override = Some(alcyon_config::Mode::Http),
                    "log" | "spop" => {
                        self.finish_err("Dynamic backends are compatible with only TCP or HTTP mode.");
                        return;
                    }
                    _ => {
                        self.finish_err("Unknown proxy mode.");
                        return;
                    }
                }
            } else if key == "guid" && guid_arg.is_none() {
                guid_arg = Some(val);
            } else {
                self.finish_err("Usage: add backend <name> from <defproxy> [mode <px_mode>] [guid <val>].");
                return;
            }
            i += 2;
        }
        let Some(defpx) = ctx
            .defaults_sections
            .iter()
            .find(|d| d.name.as_deref() == Some(def_name))
        else {
            self.finish_err(&format!("Cannot find default proxy '{def_name}'."));
            return;
        };
        if defpx.mode.is_none() && mode_override.is_none() {
            self.finish_err(&format!(
                "Mode is required as '{def_name}' default proxy does not explicitly defines it."
            ));
            return;
        }
        let Some(guard) = RetireGuard::acquire_or_wait(ctx) else {
            self.pending = Some(Pending::Wait(format!("add backend {rest}")));
            return;
        };
        if let Some(slot) = ctx.proxies.table().slot_by_name(be_name) {
            let existing = &ctx.proxies[slot];
            let cap = match (existing.has_frontend, existing.has_backend) {
                (true, true) => "proxy",
                (true, false) => "frontend",
                _ => "backend",
            };
            self.finish_err(&format!(
                "Error during backend creation : name is already used by other proxy '{cap} {be_name}'."
            ));
            return;
        }
        if ctx
            .defaults_sections
            .iter()
            .any(|d| d.name.as_deref() == Some(be_name))
        {
            self.finish_err(&format!(
                "Error during backend creation : name is already used by other proxy 'defaults {be_name}'."
            ));
            return;
        }
        if let Some(g) = guid_arg {
            let mut guids = ctx
                .proxies
                .table()
                .guids()
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Err(err) = guids.insert(g, format!("backend {be_name}")) {
                self.finish_err(&format!("Error during backend creation : GUID insertion : {err}."));
                return;
            }
        }
        let be_section = alcyon_config::backend_from_defaults(be_name, defpx, mode_override, guid_arg);
        let build_res = (|| -> std::io::Result<(Arc<crate::table::Table>, String)> {
            let mut px = crate::engine::init_proxy_from_backend(
                0,
                alcyon_config::ast::ProxyId::default(),
                &be_section,
                be_section.fullconn.unwrap_or(0),
            )?;
            px.calculate_max_counters = ctx
                .proxies
                .table()
                .live()
                .first()
                .and_then(|&s| ctx.proxies.get(s as usize))
                .map_or(true, |p| p.calculate_max_counters);
            px.unpublished = crate::engine::SharedFlag::new(true);
            let live_rows = ctx
                .proxies
                .table()
                .live()
                .first()
                .and_then(|&s| ctx.proxies.get(s as usize))
                .and_then(|p| p.ids.rows.clone());
            if let Some(rows) = live_rows {
                px.ids.rows = Some(rows);
                px.ids.dyn_rows = Some(Arc::new(crate::statcnt::DynProxyRows::new(ctx.mailboxes.len())));
            }
            let notice = if Self::be_supports_dynamic_srv(&px) {
                "New backend registered.".to_string()
            } else {
                format!(
                    "New backend registered (no support for dynamic servers: backend '{be_name}' uses a non dynamic load balancing method)."
                )
            };
            let next = ctx.proxies.table().push(px).map_err(std::io::Error::other)?;
            Ok((Arc::new(next), notice))
        })();
        let (next, notice) = match build_res {
            Ok(ok) => ok,
            Err(e) => {
                if let Some(g) = guid_arg {
                    ctx.proxies
                        .table()
                        .guids()
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .remove(g);
                }
                self.finish_err(&format!("Error during backend creation : {e}"));
                return;
            }
        };
        let published = crate::table::publish(ctx.mailboxes, &next, ctx.worker_id, ctx.task);
        guard.published(&published);
        self.pending = Some(Pending::AddBackend { published, guard, notice });
    }

    /// `del server <backend>/<server>` (T637 S4, `cli_parse_delete_server`): the server is
    /// removed when nothing in the configuration points to it, it is in maintenance, and
    /// no worker holds a stream, a queued request or an idle connection on it. The workers
    /// are each asked between their events (`Msg::Retire`); none is stopped, and the commit
    /// empties the slot's name, which every reader and listing goes through.
    fn handle_del_server(&mut self, target: &str, ctx: &mut AppletContext) {
        // `cli_parse_delete_server` parses `args[1]` only: the words after it are ignored.
        let target = target.split_whitespace().next().unwrap_or("");
        // `parse_be_srv`: a `backend/server`, and the server's name is not empty.
        let Some((be_name, sv_name)) = target.split_once('/').filter(|(_, s)| !s.is_empty()) else {
            self.finish_err("Require 'backend/server'.");
            return;
        };
        let Some(mut guard) = RetireGuard::acquire_or_wait(ctx) else {
            self.pending = Some(Pending::Wait(format!("del server {target}")));
            return;
        };
        // `proxy_be_by_name`: a backend (or a `listen` section); a frontend is not one.
        let Some((be, px)) = ctx.proxies.iter().enumerate().find(|(_, p)| p.has_backend && p.name == be_name) else {
            self.finish_err("No such backend.");
            return;
        };
        // `server_find`, under `change`: the slot it names cannot be emptied by another
        // `del server` before the commit, because every one of them holds `change` too.
        let Some(srv) = px.srv_set().find(sv_name) else {
            self.finish_err("No such server.");
            return;
        };
        let srv_idx = srv.index();
        // `srv_check_for_deletion`: the same refusals the `wait srv-removable` condition runs.
        if let Some(msg) = self.srv_check_for_deletion(px, &srv) {
            self.finish_err(msg);
            return;
        }
        // Close the door: from here on, no path may assign the server (C2), and the
        // operator's `enable` and `set server ... state` refuse to leave this state. Its
        // state before the door is what a refusal restores (C4).
        let raw = srv.raw_status().unwrap_or(0);
        let prev = srv.swap_status(crate::check::RETIRING).unwrap_or(raw);
        guard.arm(ctx.proxies.arc(), be, Some(srv_idx), prev);
        let counts = crate::mailbox::Gather::new(ctx.mailboxes, ctx.worker_id, ctx.task);
        ctx.mailboxes.broadcast(|| crate::mailbox::Msg::Retire {
            be,
            srv: Some(srv_idx),
            gather: std::sync::Arc::clone(&counts),
        });
        self.pending = Some(Pending::Retire { counts, published: None, be, srv: srv_idx, prev, guard, purge: false });
    }

    /// `srv_check_for_deletion` (`src/server.c`): the checks a server must pass to be deleted,
    /// in order. Returns the refusal message, or `None` if the server is removable. The
    /// `backend/server` lookup is left to the caller.
    fn srv_check_for_deletion(&self, px: &crate::engine::Proxy, srv: &crate::srv_set::Srv) -> Option<&'static str> {
        // `SRV_F_NON_PURGEABLE`/`SRV_F_NAME_REFD`: marked at load, never cleared.
        if srv.name_refd() || srv.non_purgeable() {
            return Some("This server cannot be removed at runtime due to other configuration elements pointing to it.");
        }
        // The admin state the operator set: a server the configuration disabled is in
        // maintenance, and so is one whose address the resolvers gave up on (`SRV_ADMF_MAINT`
        // includes `RMAINT`).
        let raw = srv.raw_status().unwrap_or(0);
        if !px.server_cmaint(srv.index()) && !srv.rmaint() && ServerStatus::from(raw) != ServerStatus::Maint {
            return Some("Only servers in maintenance mode can be deleted.");
        }
        None
    }

    /// `purge server <bk>/<srv>` (`cli_parse_purge_server`, `src/server.c`): the same refusals
    /// as `del server`, but the server is put into maintenance first (`SRV_ADMF_MAINT`) and,
    /// when it still has active or queued streams, flagged for purge and answered with
    /// `Server scheduled for purge.` instead of the delete.
    fn handle_purge_server(&mut self, target: &str, ctx: &mut AppletContext) {
        let target = target.split_whitespace().next().unwrap_or("");
        let Some((be_name, sv_name)) = target.split_once('/').filter(|(_, s)| !s.is_empty()) else {
            self.finish_err("Require 'backend/server'.");
            return;
        };
        let Some(mut guard) = RetireGuard::acquire_or_wait(ctx) else {
            self.pending = Some(Pending::Wait(format!("purge server {target}")));
            return;
        };
        let Some((be, px)) = ctx.proxies.iter().enumerate().find(|(_, p)| p.has_backend && p.name == be_name) else {
            self.finish_err("No such backend.");
            return;
        };
        let Some(srv) = px.srv_set().find(sv_name) else {
            self.finish_err("No such server.");
            return;
        };
        if srv.name_refd() || srv.non_purgeable() {
            self.finish_err("This server cannot be removed at runtime due to other configuration elements pointing to it.");
            return;
        }
        let raw = srv.raw_status().unwrap_or(0);
        if !px.server_cmaint(srv.index()) && !srv.rmaint() && ServerStatus::from(raw) != ServerStatus::Maint {
            // `srv_adm_set_maint`: the door is closed, the server goes maintenance.
            crate::track::apply_admin(ctx.proxies, ctx.checks, be, srv.index(), ServerStatus::Maint, crate::srvlog::Cause::Cli);
        }
        let in_use = px.srv_set().actconn_at(srv.index()) > 0 || crate::proxy::queued_on(be, srv.index()) > 0;
        if in_use {
            // `srv_purge_task`: flagged for purge; the housekeeping task deletes it once the
            // active stream count drops to zero.
            let _ = px.srv_set().set_to_purge(srv.index(), true);
            self.finish_msg("Server scheduled for purge.");
            return;
        }
        // Idle: the same delete as `del server`.
        let raw = srv.raw_status().unwrap_or(0);
        let prev = srv.swap_status(crate::check::RETIRING).unwrap_or(raw);
        guard.arm(ctx.proxies.arc(), be, Some(srv.index()), prev);
        let counts = crate::mailbox::Gather::new(ctx.mailboxes, ctx.worker_id, ctx.task);
        ctx.mailboxes.broadcast(|| crate::mailbox::Msg::Retire {
            be,
            srv: Some(srv.index()),
            gather: std::sync::Arc::clone(&counts),
        });
        self.pending = Some(Pending::Retire { counts, published: None, be, srv: srv.index(), prev, guard, purge: true });
    }

    /// `purge all servers <bk>` (`cli_parse_purge_all_servers`, `src/server.c`): every purgeable
    /// server in the backend is put into maintenance and either deleted now (idle) or flagged
    /// for purge (in use); the answer is the counts.
    fn handle_purge_all_servers(&mut self, args: &str, ctx: &mut AppletContext) {
        let mut words = args.split_whitespace();
        let be_name = words.next().unwrap_or("");
        if words.next().is_some() {
            self.finish_err("A backend name is expected.");
            return;
        }
        if be_name.is_empty() {
            self.finish_err("A backend name is expected.");
            return;
        }
        let Some(mut guard) = RetireGuard::acquire_or_wait(ctx) else {
            self.pending = Some(Pending::Wait(format!("purge all servers {be_name}")));
            return;
        };
        let Some((be, px)) = ctx.proxies.iter().enumerate().find(|(_, p)| p.has_backend && p.name == be_name) else {
            self.finish_err("No such backend.");
            return;
        };
        let mut removed = 0u64;
        let mut scheduled = 0u64;
        let mut skipped = 0u64;
        let mut idle_to_delete: Vec<usize> = Vec::new();
        for srv in px.srv_set().live() {
            if srv.name_refd() || srv.non_purgeable() {
                skipped += 1;
                continue;
            }
            let raw = srv.raw_status().unwrap_or(0);
            if !px.server_cmaint(srv.index()) && !srv.rmaint() && ServerStatus::from(raw) != ServerStatus::Maint {
                crate::track::apply_admin(ctx.proxies, ctx.checks, be, srv.index(), ServerStatus::Maint, crate::srvlog::Cause::Cli);
            }
            let in_use = px.srv_set().actconn_at(srv.index()) > 0 || crate::proxy::queued_on(be, srv.index()) > 0;
            if in_use {
                let _ = px.srv_set().set_to_purge(srv.index(), true);
                scheduled += 1;
            } else {
                removed += 1;
                idle_to_delete.push(srv.index());
            }
        }
        // Delete the idle servers: the same retire flow as `del server`, one at a time.
        self.purge_next(ctx, None, PurgeAll { be, guard, removed, scheduled, skipped, remaining: idle_to_delete });
    }

    /// `purge all servers`: closes the door on the next idle server and asks every worker what
    /// it holds of it. With none left, the answer: once every worker has the last table
    /// (`published`), or now, `true`, when there is none to wait for.
    fn purge_next(&mut self, ctx: &mut AppletContext, published: Option<Arc<Gather<u64>>>, all: PurgeAll) -> bool {
        let PurgeAll { be, mut guard, removed, scheduled, skipped, mut remaining } = all;
        while !remaining.is_empty() {
            let srv = remaining.remove(0);
            // The guard keeps every other deletion out: the slot still holds the server.
            let Some(prev) = ctx.proxies[be].srv_set().at(srv).and_then(|s| s.swap_status(crate::check::RETIRING)) else { continue };
            guard.arm(ctx.proxies.arc(), be, Some(srv), prev);
            let counts = Gather::new(ctx.mailboxes, ctx.worker_id, ctx.task);
            ctx.mailboxes.broadcast(|| crate::mailbox::Msg::Retire { be, srv: Some(srv), gather: Arc::clone(&counts) });
            self.pending = Some(Pending::PurgeAll { counts, published: None, be, srv, prev, guard, removed, scheduled, skipped, remaining });
            return false;
        }
        if let Some(published) = published {
            let counts = Arc::clone(&published);
            self.pending = Some(Pending::PurgeAll { counts, published: Some(published), be, srv: 0, prev: 0, guard, removed, scheduled, skipped, remaining });
            return false;
        }
        self.finish_msg(&format!("Servers backend iteration performed: {removed} removed, {scheduled} scheduled, {skipped} skipped."));
        true
    }

    /// Server `srv` of `be`, on which the door was closed, is back as it was, and flagged for
    /// purge with `purge`.
    fn reopen(ctx: &AppletContext, be: usize, srv: usize, prev: u8, purge: bool) {
        let set = ctx.proxies[be].srv_set();
        if let Some(s) = set.at(srv) {
            s.store_status(prev);
        }
        if purge {
            set.set_to_purge(srv, true);
        }
    }

    /// `purge backend <bk>` (`cli_parse_purge_backend`, `src/proxy.c`): the same checks as
    /// `del backend`, plus the requirement that every server is flagged for purge.
    fn handle_purge_backend(&mut self, args: &str, ctx: &mut AppletContext) {
        let mut words = args.split_whitespace();
        let name = words.next().unwrap_or("");
        if words.next().is_some() {
            self.finish_err("Usage: purge backend <name>.");
            return;
        }
        let Some(mut guard) = RetireGuard::acquire_or_wait(ctx) else {
            self.pending = Some(Pending::Wait(format!("purge backend {name}")));
            return;
        };
        let Some((be, px)) = ctx.proxies.iter().enumerate().find(|(_, p)| p.has_backend && p.name == name) else {
            self.finish_err("No such backend.");
            return;
        };
        if let Some(msg) = self.be_check_for_deletion(px, true) {
            self.finish_err(msg);
            return;
        }
        // All servers are flagged for purge: the backend goes retiring.
        px.unpublished.transition(crate::engine::SharedFlag::UNPUBLISHED, crate::engine::SharedFlag::RETIRING);
        guard.arm(ctx.proxies.arc(), be, None, crate::engine::SharedFlag::UNPUBLISHED);
        let counts = crate::mailbox::Gather::new(ctx.mailboxes, ctx.worker_id, ctx.task);
        ctx.mailboxes.broadcast(|| crate::mailbox::Msg::Retire { be, srv: None, gather: Arc::clone(&counts) });
        self.pending = Some(Pending::DelBackend { counts, published: None, be, guard });
    }

    /// `be_check_for_deletion` (`src/proxy.c`): the checks a backend must pass to be deleted,
    /// in order. Returns the refusal message, or `None` if the backend is removable.
    fn be_check_for_deletion(&self, px: &crate::engine::Proxy, purge: bool) -> Option<&'static str> {
        if px.has_frontend {
            Some("Cannot delete a listen section.")
        } else if px.stick_table.is_some() {
            Some("Cannot remove a backend with stick-table.")
        } else if px.ids.non_purgeable {
            Some("This proxy cannot be removed at runtime due to other configuration elements pointing to it.")
        } else if px.unpublished.state() != crate::engine::SharedFlag::UNPUBLISHED {
            Some("Backend must be unpublished prior to its deletion.")
        } else if px.srv_set().live().next().is_some() {
            if purge {
                for srv in px.srv_set().live() {
                    if !px.srv_set().to_purge(srv.index()) {
                        return Some("At least one server not flagged for purge.");
                    }
                }
                None
            } else {
                Some("Only a backend without server can be deleted.")
            }
        } else {
            None
        }
    }

    /// `wait srv-unknown <px>/<sv>`: the name is available once the server is gone or has
    /// never existed; a server still present and not scheduled for purge fails the wait.
    fn srv_unknown_check(&self, ctx: &AppletContext, be_name: &str, sv_name: &str) -> WaitResult {
        let Some((_, px)) = ctx.proxies.iter().enumerate().find(|(_, p)| p.has_backend && p.name == be_name) else {
            return WaitResult::Done;
        };
        let Some(srv) = px.srv_set().find(sv_name) else {
            return WaitResult::Done;
        };
        // Gone soon: retiring, or `purge server` waits for its streams to end.
        if srv.raw_status() == Some(crate::check::RETIRING) || px.srv_set().to_purge(srv.index()) {
            WaitResult::Wait("(null)")
        } else {
            WaitResult::Fail("Server not scheduled for purge.")
        }
    }

    /// `wait be-unknown <px>`: the name is available once the backend is gone or has never
    /// existed; the checks run against the name, in `HAProxy`'s order.
    fn be_unknown_check(&self, ctx: &AppletContext, name: &str) -> WaitResult {
        if ctx.defaults_sections.iter().any(|d| d.name.as_deref() == Some(name)) {
            return WaitResult::Fail("Name already used by a default instance.");
        }
        let Some((_, px)) = ctx.proxies.iter().enumerate().find(|(_, p)| p.name == name) else {
            return WaitResult::Done;
        };
        if px.has_frontend {
            WaitResult::Fail("Name already used by a frontend/listen instance.")
        } else if px.unpublished.state() != crate::engine::SharedFlag::RETIRING {
            WaitResult::Fail("Backend not scheduled for purge.")
        } else {
            WaitResult::Wait("(null)")
        }
    }

    /// `echo <text>` (`cli_parse_echo`): the words, separated by single spaces. The output is
    /// written straight to the buffer (not through `output_msg`) because an empty `echo` still
    /// answers, and `output_msg` would swallow an empty message.
    fn handle_echo(&mut self, rest: &str) {
        self.out_buf.extend_from_slice(self.severity_tag(LogLevel::Info).as_bytes());
        self.out_buf.extend_from_slice(cli_words(rest).join(" ").as_bytes());
        self.out_buf.push(b'\n');
        self.close_command();
    }

    /// `wait <duration> [condition [args...]]` (`cli_parse_wait`): the duration is parsed with
    /// the default unit of milliseconds and the condition checked once; while it still holds the
    /// connection parks until the deadline (or until the client goes away).
    fn handle_wait(&mut self, rest: &str, ctx: &mut AppletContext) {
        let mut words: Vec<&str> = rest.split_whitespace().collect();
        // `-u` (3.6) activates uninterruptible mode: the wait runs to its
        // deadline or condition even if the client goes away.
        let uninterruptible = words.first() == Some(&"-u");
        if uninterruptible {
            words.remove(0);
        }
        let Some(duration) = words.first().copied() else {
            self.finish_err("Expects a duration in milliseconds.");
            return;
        };
        // `-h` in the duration slot shows the help, as the condition slot does.
        if duration == "-h" {
            self.finish_err(WAIT_USAGE);
            return;
        }
        let Some(ms) = parse_wait_duration(duration) else {
            self.finish_err("Invalid duration.");
            return;
        };
        if ms < 1 {
            self.finish_err("Invalid duration.");
            return;
        }
        let condition = match words.get(1).copied() {
            None => WaitCondition::None,
            Some("-h") => {
                self.finish_err(WAIT_USAGE);
                return;
            }
            Some(cond) => match cond {
                "srv-removable" | "srv-unknown" => {
                    let Some(arg) = words.get(2).copied() else {
                        self.finish_err("Missing server name (<backend>/<server>).");
                        return;
                    };
                    let Some((be, sv)) = arg.split_once('/').filter(|(_, s)| !s.is_empty()) else {
                        self.finish_err("Require 'backend/server'.");
                        return;
                    };
                    if cond == "srv-removable" {
                        WaitCondition::SrvRemovable { be: be.to_string(), sv: sv.to_string() }
                    } else {
                        WaitCondition::SrvUnknown { be: be.to_string(), sv: sv.to_string() }
                    }
                }
                "be-removable" | "be-unknown" => {
                    let Some(arg) = words.get(2).copied() else {
                        self.finish_err("Missing backend name.");
                        return;
                    };
                    if cond == "be-removable" {
                        WaitCondition::BeRemovable { be: arg.to_string() }
                    } else {
                        WaitCondition::BeUnknown { be: arg.to_string() }
                    }
                }
                _ => {
                    self.finish_err(WAIT_USAGE);
                    return;
                }
            },
        };
        // Check the condition once, as `cli_io_handler_wait` does on its first wake; while it
        // still holds, park. `step_applet` then queues the one timer for this applet at
        // `next_wake()` (the next check), which is what wakes the wait again.
        match self.wait_check(ctx, &condition) {
            WaitResult::Done => self.finish_msg("Done."),
            WaitResult::Fail(msg) => self.finish_err(&format!("Failed. {}", msg)),
            WaitResult::Wait(msg) => {
                let (start, deadline) = (ctx.now, ctx.now.add(ms));
                let next = wait_next(start, deadline, ctx.now);
                let kill = if uninterruptible { register_unintr() } else { std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)) };
                self.pending = Some(Pending::WaitFor { start, deadline, next, msg, condition, uninterruptible, kill });
            }
        }
    }

    /// `kill <target>` (`cli_parse_kill`): only `unintr` is a target; it ends every
    /// parked `wait -u` job, which then answers `Killed.`
    fn handle_kill(&mut self, rest: &str) {
        let words: Vec<&str> = rest.split_whitespace().collect();
        let Some(target) = words.first().copied() else {
            self.finish_err("Expects an argument.");
            return;
        };
        if target != "unintr" {
            self.finish_err("Unsupported target value.");
            return;
        }
        if words.len() > 1 {
            self.finish_err("Invalid extra argument.");
            return;
        }
        let mut count = 0;
        for flag in UNINTR_WAITS.lock().unwrap_or_else(std::sync::PoisonError::into_inner).iter() {
            flag.store(true, std::sync::atomic::Ordering::Relaxed);
            count += 1;
        }
        self.finish_msg(&format!("Killed {count} {}.", if count == 1 { "job" } else { "jobs" }));
    }

    /// The condition of a parked `wait`, checked each time the wait wakes (the deadline or the
    /// client going away).
    fn wait_check(&self, ctx: &AppletContext, condition: &WaitCondition) -> WaitResult {
        match condition {
            WaitCondition::None => WaitResult::Wait("(null)"),
            WaitCondition::SrvRemovable { be, sv } => match ctx.proxies.iter().find(|p| p.has_backend && p.name == *be) {
                None => WaitResult::Fail("No such backend."),
                Some(px) => match px.srv_set().find(sv) {
                    None => WaitResult::Fail("No such server."),
                    Some(srv) => match self.srv_check_for_deletion(px, &srv) {
                        Some(msg) => WaitResult::Fail(msg),
                        // `srv_in_use`, which may change over time: a stream the server serves
                        // or one queued on it (idle connections are closed by `del server`).
                        None if px.srv_set().actconn_at(srv.index()) != 0 || px.srv_set().queue_len(srv.index()) != 0 => {
                            WaitResult::Wait("Server still has connections attached to it, cannot remove it.")
                        }
                        None => WaitResult::Done,
                    },
                },
            },
            WaitCondition::SrvUnknown { be, sv } => self.srv_unknown_check(ctx, be, sv),
            WaitCondition::BeRemovable { be } => match ctx.proxies.iter().find(|p| p.has_backend && p.name == *be) {
                None => WaitResult::Fail("No such backend."),
                Some(px) => match self.be_check_for_deletion(px, false) {
                    Some(msg) => WaitResult::Fail(msg),
                    None => WaitResult::Done,
                },
            },
            WaitCondition::BeUnknown { be } => self.be_unknown_check(ctx, be),
        }
    }

    /// `be_supports_dynamic_srv` (`src/backend.c`): roundrobin, leastconn, first, random, or
    /// any `hash-type consistent` algorithm; `static-rr` and map-based hashes refuse.
    fn be_supports_dynamic_srv(px: &crate::engine::Proxy) -> bool {
        match px.balance {
            alcyon_config::BalanceAlgorithm::RoundRobin
            | alcyon_config::BalanceAlgorithm::Leastconn
            | alcyon_config::BalanceAlgorithm::First
            | alcyon_config::BalanceAlgorithm::Random(_) => true,
            alcyon_config::BalanceAlgorithm::Source | alcyon_config::BalanceAlgorithm::Uri => {
                px.hash_type.method == alcyon_config::HashMethod::Consistent
            }
            alcyon_config::BalanceAlgorithm::StaticRr => false,
        }
    }

    /// `add server <backend>/<server> <addr>[:<port>] [params...]` (T637 S5b,
    /// `cli_parse_add_server`): validates target, backend, LB algorithm, server name, keywords,
    /// `id` and TLS, then commits via `Proxy::clone` + `ServerSetMut::insert_dynamic` +
    /// `Table::replace` + `table::publish` under the shared change guard (P1, P2).
    fn handle_add_server(&mut self, rest: &str, ctx: &mut AppletContext) {
        let words = cli_words(rest);
        if words.first().map(String::as_str) == Some("help") {
            let mut out = String::from("List of keywords supported for dynamic server:\n");
            for kw in alcyon_config::DYNAMIC_SERVER_HELP_KEYWORDS {
                out.push_str(kw);
                out.push('\n');
            }
            self.finish_msg(out.trim_end_matches('\n'));
            return;
        }
        let Some(target) = words.first().map(String::as_str) else {
            self.finish_err("Require 'backend/server'.");
            return;
        };
        let Some((be_name, sv_name)) = target.split_once('/').filter(|(b, s)| !b.is_empty() && !s.is_empty()) else {
            self.finish_err("Require 'backend/server'.");
            return;
        };
        let Some(guard) = RetireGuard::acquire_or_wait(ctx) else {
            self.pending = Some(Pending::Wait(format!("add server {rest}")));
            return;
        };
        let Some((be, px)) = ctx.proxies.iter().enumerate().find(|(_, p)| p.has_backend && p.name == be_name) else {
            self.finish_err("No such backend.");
            return;
        };
        if !Self::be_supports_dynamic_srv(px) {
            self.finish_err(&format!(
                "Backend does not support dynamic servers : backend '{be_name}' uses a non dynamic load balancing method."
            ));
            return;
        }
        if px.srv_set().find(sv_name).is_some() {
            self.finish_err("Already exists a server with the same name in backend.");
            return;
        }
        // `udp@`/`udp4@`/`udp6@` select the dgram protocol, which a backend server cannot use.
        // The address family itself is enforced by `parse_dynamic_server` (see
        // `enforce_dynamic_family` in `alcyon-config`): a name or a literal of the other family
        // becomes the server's FQDN with the family's zero address; a name with no family prefix
        // leaves the server with no address, so it stays in maintenance.
        if let Some(addr) = words.get(1) {
            if addr.starts_with("udp@") || addr.starts_with("udp4@") || addr.starts_with("udp6@") {
                self.finish_err(&format!(
                    "unsupported transport for server address in '{}' backend.",
                    px.mode.name()
                ));
                return;
            }
        }
        let mut parse_args: Vec<&str> = Vec::with_capacity(words.len());
        parse_args.push(sv_name);
        for w in &words[1..] {
            parse_args.push(w.as_str());
        }
        let (mut server, extras) = match alcyon_config::parse_dynamic_server(&parse_args, &|from| dynamic_origin(ctx.proxies.iter(), px, from)) {
            Ok(res) => res,
            Err(msg) => {
                self.finish_err(&msg);
                return;
            }
        };
        if let Some(ssl) = server.ssl.as_mut() {
            crate::srv_tls::fill_defaults(ssl);
        }
        // The h2 mux carries HTTP only (`cli_parse_add_server`).
        if server.proto_h2 && px.mode == alcyon_config::Mode::Tcp {
            self.finish_err("MUX protocol is not usable for server.");
            return;
        }
        // Only files that the process has (`srv_parse_ca_file` and `srv_parse_crl_file`).
        if let Some(ssl) = server.ssl.as_deref() {
            use alcyon_tls::ca_store::{usable, Kind};
            for (word, file, kind) in [("ca-file", &ssl.ca_file, Kind::Ca), ("crl-file", &ssl.crl_file, Kind::Crl)] {
                if let Some(file) = file.as_deref().filter(|f| !usable(f, kind)) {
                    self.finish_err(&format!("'{word}' : unable to load {file}."));
                    return;
                }
            }
        }
        let verify_none = crate::engine::ssl_server_verify_none();
        if let Some(e) = extras.no_ca.first() {
            let msg = if verify_none && e.explicit {
                "verify is enabled but no CA file specified."
            } else {
                "verify is enabled by default but no CA file specified. If you're running on a LAN where you're certain to trust \
                 the server's certificate, please set an explicit 'verify none' statement on the 'server' line, or use \
                 'ssl-server-verify none' in the global section to disable server-side verifications by default."
            };
            if !verify_none || e.explicit {
                self.finish_err(msg);
                return;
            }
        }
        if verify_none {
            if let Some(ssl) = server.ssl.as_mut() {
                if ssl.verify.is_none() {
                    ssl.verify = Some(alcyon_config::SslVerify::None);
                }
            }
        }
        let puid = if let Some(&(_, id)) = extras.puid.first() {
            if let Some(other) = px.srv_set().by_puid(id) {
                self.finish_err(&format!("'id' : custom id {id} already used by 'server {}'.", other.name()));
                return;
            }
            id
        } else {
            px.srv_set().lowest_free_puid()
        };
        let who = format!("'server {be_name}/{sv_name}'");
        if server.check {
            let has_port = server.addr.port() != 0
                || server.check_port.is_some()
                || px
                    .ids
                    .check_rules
                    .as_deref()
                    .is_some_and(alcyon_config::ast::ProxyCheckTemplate::has_connect_port);
            if !has_port {
                self.finish_err(&format!(
                    "config: backend '{be_name}': server '{sv_name}' has neither service port nor check port nor tcp_check rule 'connect' with port information."
                ));
                return;
            }
        }
        let track_obj = if let Some(spec) = server.track.as_deref() {
            let (tpx_name, tsv_name) = alcyon_config::parser::tracked_target(be_name, spec);
            let Some((tpx_idx, tpx)) = ctx.proxies.iter().enumerate().find(|(_, p)| p.has_backend && p.name == tpx_name) else {
                self.finish_err(&format!("unable to find required proxy '{tpx_name}' for tracking."));
                return;
            };
            let Some(tsv) = tpx.srv_set().find(tsv_name) else {
                self.finish_err(&format!("unable to find required server '{tsv_name}' for tracking."));
                return;
            };
            if tsv.is_dynamic() {
                self.finish_err(&format!("unable to use {tpx_name}/{tsv_name} for tracking as it is a dynamic server."));
                return;
            }
            let ts_idx = tsv.index();
            let has_check_or_track = tpx.srv_set().checked(ts_idx)
                || tpx.server_agent_config(ts_idx).is_some_and(|a| a.enabled)
                || tpx.srv_set().track(ts_idx).is_some();
            if !has_check_or_track {
                self.finish_err(&format!(
                    "unable to use {tpx_name}/{tsv_name} for tracking as it does not have any check nor agent enabled."
                ));
                return;
            }
            Some(crate::track::Track {
                target: (tpx_idx, ts_idx),
                label: format!("{tpx_name}/{tsv_name}"),
                own: std::sync::atomic::AtomicU8::new(crate::check::ServerStatus::Maint as u8),
                seq: crate::track::next_track_seq(),
            })
        } else {
            None
        };
        // A server added at run time is checked over TLS only with `check-ssl`
        // (`init_srv_check`: its `ssl` does not reach the check).
        if let Some(ssl) = server.ssl.as_mut() {
            ssl.check_ssl.get_or_insert(false);
        }
        let tls = match crate::srv_tls::ServerTls::from_server(&server, px.mode == alcyon_config::Mode::Http, &who) {
            Ok(t) => t.map(Arc::new),
            Err(e) => {
                self.finish_err(&e.to_string());
                return;
            }
        };
        let check_tls = if server.check {
            match crate::srv_tls::CheckTls::from_server(&server, &who) {
                Ok(t) => t.map(Arc::new),
                Err(e) => {
                    self.finish_err(&e.to_string());
                    return;
                }
            }
        } else {
            None
        };
        let resolved_check = server
            .check
            .then(|| Arc::new(alcyon_config::resolve_check_for_server(px.ids.check_rules.as_deref(), &server)));
        if !px.srv_set().has_room() { return self.finish_err("Too many servers in this backend."); }
        let mut next_px = px.clone();
        let mode_http = next_px.mode == alcyon_config::Mode::Http;
        let slot = next_px
            .srv_set_mut()
            .insert_dynamic_with(&server, &extras, mode_http, puid, tls, check_tls, track_obj);
        if let Some(c) = next_px.srv_counters(slot) {
            c.last_chg.store(crate::statcnt::now_ms(), std::sync::atomic::Ordering::Relaxed);
        }
        // Data-path publish line: Table::replace + table::publish puts the new ServerSet
        // (and its updated ServerSet::len()) on every worker; answered after gather.
        let next = Arc::new(ctx.proxies.table().replace(be, next_px));
        let published = crate::table::publish(ctx.mailboxes, &next, ctx.worker_id, ctx.task);
        guard.published(&published);
        self.pending = Some(Pending::AddServer { published, guard, be, srv: slot, resolved_check });
    }

    /// `vars_parse_cli_get_var` (src/vars.c): the CLI has no stream, so only the `proc`
    /// scope is looked in; any other name is not found.
    fn handle_get_var(&mut self, var_name: &str) {
        if var_name.is_empty() {
            self.finish_err("Missing process-wide variable identifier.");
            return;
        }
        let Some(smp) = var_name.starts_with("proc.").then(|| alcyon_sample::vars::get_proc(var_name)).flatten() else {
            self.finish_err("Variable not found.");
            return;
        };
        // The value cast to a string (`bin` stops at its first NUL byte), a byte that is not printable
        // ASCII shown as `.`: `isprint` in the oracle's loop. The type is the stored one (T364 S4).
        let bytes: Vec<u8> = match &smp {
            alcyon_sample::Sample::Bin(b) => b.iter().copied().take_while(|&c| c != 0).collect(),
            alcyon_sample::Sample::Str(t) => alcyon_regex::bytetext::text_to_bytes(t).into_owned(),
            other => alcyon_sample::registry::sample_to_string(other).into_bytes(),
        };
        let shown: String = bytes.iter().map(|&c| if (0x20..0x7f).contains(&c) { char::from(c) } else { '.' }).collect();
        self.finish_msg(&format!("{var_name}: type={} value=<{shown}>", smp.sample_type().as_str()));
    }

    fn handle_set_var(&mut self, rest: &str) {
        let mut parts = rest.splitn(2, |c: char| c.is_whitespace());
        let var_name = parts.next().unwrap_or("").trim();
        let expr_part = parts.next().unwrap_or("").trim();
        if var_name.is_empty() || expr_part.is_empty() {
            self.out_buf.extend_from_slice(b"Missing variable or expression.\n");
        } else if !var_name.starts_with("proc.") {
            self.out_buf.extend_from_slice(b"Only scope 'proc' is permitted here.\n");
        } else {
            let (is_fmt, expr) = if let Some(fmt_str) = expr_part.strip_prefix("fmt ") {
                (true, fmt_str.trim())
            } else if let Some(expr_str) = expr_part.strip_prefix("expr ") {
                (false, expr_str.trim())
            } else {
                (false, expr_part)
            };
            let registry = crate::engine::sample_registry();
            let ctx = alcyon_sample::SampleContext::default();
            // `set var ... expr` keeps the sample's type, `fmt` stores a string (T364).
            let val = if is_fmt {
                alcyon_sample::Sample::Str(crate::engine::format_sample_string(expr, &ctx, registry))
            } else {
                // An expression that does not parse is refused with the parser's message, and
                // the variable is left alone (cli_parse_set_var).
                let parsed = crate::rule_exprs::check_sample_expr(expr, registry).and_then(|()| alcyon_sample::Expr::parse(expr));
                match parsed {
                    Ok(e) => e.eval_sample(registry, &ctx).unwrap_or_else(|| alcyon_sample::Sample::Str(expr.to_string())),
                    Err(err) => {
                        self.finish_err(&err);
                        return;
                    }
                }
            };
            alcyon_sample::vars::set_proc(var_name, val);
        }
        if self.interactive {
            self.out_buf.extend_from_slice(b"\n> ");
        } else {
            self.is_done = true;
        }
    }

    /// `show anon` (src/cli.c `cli_parse_show_anon`): reports the mode for every level, but the
    /// key only at operator level or above, and only when a key is set.
    fn handle_show_anon(&mut self) {
        let anon_mode = if self.anon_key != 0 {
            "Anonymized mode enabled"
        } else {
            "Anonymized mode disabled"
        };
        if self.level >= CliLevel::Operator && self.anon_key != 0 {
            self.finish_msg(&format!("{}\nKey : {}", anon_mode, self.anon_key));
        } else {
            self.finish_msg(anon_mode);
        }
    }

    /// `show default-server [<backend>]` (src/proxy.c `cli_io_handler_show_default_server`): what
    /// `add server ... from` can name, a `*` before each backend's first line.
    fn handle_show_default_server(&mut self, cmd: &str, ctx: &AppletContext) {
        let only = cmd.split_whitespace().nth(2);
        if only.is_some_and(|n| !ctx.proxies.iter().any(|p| p.has_backend && p.name == n)) {
            self.finish_err("Can't find backend.");
            return;
        }
        let mut out = String::new();
        for p in ctx.proxies.iter().filter(|p| p.has_backend && only.is_none_or(|n| p.name == n)) {
            let Some(d) = p.ids.default_servers.as_deref() else { continue };
            let unnamed = d.unnamed.iter().map(|_| p.name.clone());
            let named = d.named.keys().map(|n| format!("{}/{n}", p.name));
            for (i, name) in unnamed.chain(named).enumerate() {
                out.push_str(if i == 0 { "* " } else { "  " });
                out.push_str(&name);
                out.push('\n');
            }
        }
        if out.is_empty() {
            self.close_command();
        } else {
            self.finish_msg(&out);
        }
    }

    /// `show env [var]` (src/cli.c `cli_parse_show_env`): dumps every environment variable as
    /// a `KEY=VALUE\n` line (or a single one when a name is given), ending with a blank line.
    /// A missing name answers `Variable not found`.
    fn handle_show_env(&mut self, cmd: &str) {
        let var = cmd.split_whitespace().nth(2);
        let out = match var {
            Some(var) => match std::env::var(var) {
                Ok(v) => format!("{var}={v}\n"),
                Err(_) => return self.finish_err("Variable not found"),
            },
            None => {
                let mut out = String::new();
                for (k, v) in std::env::vars() {
                    out.push_str(&format!("{k}={v}\n"));
                }
                out
            }
        };
        self.finish_raw(&out);
    }

    /// `set timeout cli <delay>` (src/cli.c `cli_parse_set_timeout`): the CLI connection's idle
    /// timeout, `parse_time_err` with `TIME_UNIT_S`, stored as milliseconds on `timeout_ms`.
    fn handle_set_timeout(&mut self, cmd: &str) {
        let mut words = cmd.split_whitespace();
        match (words.nth(2), words.next()) {
            (Some("cli"), Some(value)) => match parse_time_ms(value) {
                Some(ms) => {
                    self.timeout_ms = ms;
                    self.finish_msg("");
                }
                None => self.finish_err("Invalid timeout value."),
            },
            (Some("cli"), None) => self.finish_err("Expects an integer value."),
            _ => self.finish_err("'set timeout' only supports 'cli'."),
        }
    }

    /// `set anon on [key]`, `set anon off`, `set anon global-key <key>` (src/cli.c
    /// `cli_parse_set_anon` / `cli_parse_set_global_key`). The connection's key lives on
    /// `self.anon_key`; the global one on `GLOBAL_ANON_KEY`.
    fn handle_set_anon(&mut self, cmd: &str) {
        let mut words = cmd.split_whitespace();
        let _ = words.next(); // `set`
        let _ = words.next(); // `anon`
        // The `set anon ` prefix (after the command's trim) guarantees a sub-command.
        let sub = words.next().unwrap_or("");
        let key = words.next();
        match sub {
            "on" => match key {
                Some(k) => {
                    let key = k.parse::<i64>().unwrap_or(0);
                    if key < 1 || key > u32::MAX as i64 {
                        self.finish_err("Value out of range (1 to 4294967295 expected).");
                    } else {
                        self.anon_key = key as u32;
                        self.finish_msg("");
                    }
                }
                None => {
                    let gkey = GLOBAL_ANON_KEY.load(std::sync::atomic::Ordering::Acquire);
                    let k = if gkey != 0 {
                        gkey
                    } else {
                        // HAProxy: ha_random32(); guard against the (negligible) zero so the
                        // mode always reports enabled with a key in the 1..=4294967295 range.
                        let r = crate::lb::next_random_u64() as u32;
                        if r == 0 { 1 } else { r }
                    };
                    self.anon_key = k;
                    self.finish_msg("");
                }
            },
            "off" => {
                if key.is_some() {
                    self.finish_err("Key can't be added while disabling anonymized mode");
                } else {
                    self.anon_key = 0;
                    self.finish_msg("");
                }
            }
            "global-key" => match key {
                Some(k) => {
                    let key = k.parse::<i64>().unwrap_or(0);
                    if key < 0 || key > u32::MAX as i64 {
                        self.finish_err("Value out of range (0 to 4294967295 expected).");
                    } else {
                        GLOBAL_ANON_KEY.store(key as u32, std::sync::atomic::Ordering::Release);
                        self.finish_msg("");
                    }
                }
                None => {
                    self.finish_err("Expects an integer value.");
                }
            },
            // An unsupported sub-command is not a real `set anon` command: answer it as any
            // other unknown command (usage list), as `HAProxy` does, not with an error.
            _ => self.unknown_command(cmd),
        }
    }

    /// `debug dev hash <word>` (src/debug.c `debug_parse_cli_hash`): prints the anonymization
    /// hash of the word when a key is set, else the word unchanged; the empty word stays empty.
    fn handle_debug_dev_hash(&mut self, cmd: &str) {
        let word = cmd.split_whitespace().nth(3).unwrap_or("");
        let hash = hash_anon(self.anon_key, word);
        if hash.is_empty() {
            // The reference message is `"%s\n"`: a bare newline for the empty word, which
            // `output_msg` would drop. Emit the newline directly so the result is `\n\n`.
            self.out_buf.extend_from_slice(self.severity_tag(LogLevel::Info).as_bytes());
            self.out_buf.push(b'\n');
            self.close_command();
        } else {
            self.finish_msg(&hash);
        }
    }

    /// `show info [typed|json] [desc]`. `float` changes the output in a way Alcyon does not
    /// implement: it is refused rather than ignored. `desc` is the `STAT_F_SHOW_FDESC` flag:
    /// the plain and `typed` forms append `:"<desc>"` after every value, the JSON one does not.
    fn handle_show_info(&mut self, cmd: &str, ctx: &AppletContext) {
        let args: Vec<&str> = cmd.split_whitespace().skip(2).collect();
        let fmt = Self::stat_format(&args);
        if args.iter().any(|a| *a == "float") {
            self.finish_err("'show info float' is not supported by Alcyon.");
            return;
        }
        let desc = args.iter().any(|a| *a == "desc");
        // `actconn`: includes the QUIC connections `maxconn` holds (T504).
        let active_conns = crate::globalconn::current();
        let max_conns: u32 = ctx.proxies.iter().map(|p| p.maxconn.get()).sum();
        let cum_conns: u64 = ctx.proxies.iter().map(|p| p.stats.iter().map(|s| s.cum_conn.load(std::sync::atomic::Ordering::Relaxed)).sum::<u64>()).sum();
        let cum_reqs: u64 = ctx.proxies.iter().map(|p| crate::statcnt::snapshot(p, crate::statcnt::FE).req_tot).sum();
        let info = crate::stats::format_show_info_as(
            fmt,
            desc,
            ctx.start_time,
            ctx.pid,
            ctx.total_tasks,
            ctx.run_queue_len,
            active_conns,
            max_conns,
            cum_conns,
            cum_reqs,
        );
        self.out_buf.extend_from_slice(info.as_bytes());
        self.end_stat_answer();
    }

    /// `show errors [<px>] [request|response]` (C0233): the last invalid
    /// request and/or response of each proxy, captured on the error path
    /// (`crate::errors`). The proxy is a name or an `iid`; 0 (or a word
    /// that is neither) is `No such proxy.`, as in HAProxy.
    fn handle_show_errors(&mut self, cmd: &str, ctx: &AppletContext) {
        let mut args = cmd["show errors".len()..].split_whitespace();
        let filter = match args.next() {
            None => None,
            Some(name) => match ctx.proxies.iter().find(|p| p.name == name) {
                Some(p) => Some(p.ids.iid as i32),
                None => match name.parse::<i32>() {
                    Ok(iid) if iid != 0 => Some(iid),
                    _ => {
                        self.finish_err("No such proxy.");
                        return;
                    }
                },
            },
        };
        let only = match args.next() {
            Some("request") => crate::errors::Only::Request,
            Some("response") => crate::errors::Only::Response,
            _ => crate::errors::Only::Both,
        };
        self.out_buf
            .extend_from_slice(crate::errors::show(&ctx.proxies, filter, only).as_bytes());
        self.end_stat_answer();
    }

    /// The format a `show info` / `show stat` command asks for: the last of the `typed` and
    /// `json` words wins, as `HAProxy`'s parse loop re-sets the flag for every word it reads.
    fn stat_format(args: &[&str]) -> crate::stats::StatFormat {
        let mut fmt = crate::stats::StatFormat::Csv;
        for a in args {
            match *a {
                "typed" => fmt = crate::stats::StatFormat::Typed,
                "json" => fmt = crate::stats::StatFormat::Json,
                _ => {}
            }
        }
        fmt
    }

    /// Ends a `show info` / `show stat` answer: the prompt in interactive mode, otherwise the
    /// empty line `HAProxy` sends after the last row.
    fn end_stat_answer(&mut self) {
        if self.interactive {
            self.out_buf.extend_from_slice(b"\n> ");
        } else {
            self.out_buf.push(b'\n');
            if self.chain_left <= 1 {
                self.is_done = true;
            }
        }
    }

    /// `show servers conn [<backend>]`: the connection-reuse counters of every server, one
    /// row per server, as `HAProxy` prints them (`cli_parse_show_servers`).
    fn handle_show_servers_conn(&mut self, be_filter: Option<&str>, ctx: &AppletContext) {
        if let Some(target) = be_filter {
            if !ctx.proxies.iter().any(|p| p.has_backend && (p.name == target || p.ids.iid.to_string() == target)) {
                self.finish_err("Can't find backend.");
                return;
            }
        }
        let nbthread = ctx.idle_pools.map(|p| p.workers()).unwrap_or(1);
        self.out_buf.extend_from_slice(
            format!("# bkname/svname bkid/svid addr port - purge_delay served used_cur used_max need_est idle_sess unsafe_nb safe_nb idle_lim idle_cur idle_per_thr[{}]\n", nbthread).as_bytes(),
        );
        // `HAProxy` lists the proxies in the order the sections were written.
        let mut order: Vec<usize> = (0..ctx.proxies.len()).collect();
        order.sort_by_key(|&i| ctx.proxies[i].ids.decl);
        for p_idx in order {
            let p = &ctx.proxies[p_idx];
            if let Some(target) = be_filter {
                if !p.has_backend || (p.name != target && p.ids.iid.to_string() != target) { continue; }
            }
            for srv in p.srv_set().live() {
                let s_idx = srv.index();
                let addr = srv.addr();
                let addr_str = addr.map(|a| a.ip().to_string()).unwrap_or_else(|| "-".to_string());
                let port_str = addr.map(|a| a.port().to_string()).unwrap_or_else(|| "-".to_string());
                let purge_delay = p.ids.server_pool(s_idx).purge_delay_ms;
                let served = p.srv_set().actconn_at(s_idx);
                let c = ctx.proxies.srv_conns(p_idx, s_idx);
                let idle_lim = p.ids.server_pool(s_idx).max_conn;
                let idle_per_thr = match ctx.idle_pools {
                    Some(pools) => pools.per_thread_idle((p_idx, s_idx)),
                    None => vec![0; nbthread],
                };
                let mut row = format!(
                    "{}/{} {}/{} {} {} - {} {} {} {} {} {} {} {} {} {}",
                    p.name, srv.name(), p.ids.iid, s_idx + 1, addr_str, port_str,
                    purge_delay, served, c.used, c.used_max, c.need, c.own,
                    c.idle, c.safe, idle_lim, c.icur(),
                );
                if idle_lim != 0 {
                    for v in &idle_per_thr {
                        row.push(' ');
                        row.push_str(&v.to_string());
                    }
                }
                self.out_buf.extend_from_slice(row.as_bytes());
                self.out_buf.push(b'\n');
            }
        }
        self.out_buf.push(b'\n');
        if self.interactive {
            self.out_buf.extend_from_slice(b"> ");
        } else {
            self.is_done = true;
        }
    }

    fn handle_show_stat(&mut self, cmd: &str, ctx: &AppletContext) {
        // `cli_parse_show_stat`: a `domain` word first, then the filter only when three
        // words remain, then a keyword loop over what is left. The loop takes `typed`,
        // `json`, `desc`, `no-maint` and `up` and skips every other word, so `show stat
        // float` dumps the whole table and `show stat up b 4 -1` reads `up`, `b` and `4`
        // as the filter.
        let mut words: Vec<&str> = cmd.split_whitespace().skip(2).collect();
        if words.first() == Some(&"domain") {
            // Proxy is the default domain. `domain resolvers` has a dump of its own,
            // which Alcyon does not have; anything else after `domain` is an error.
            if words.get(1) == Some(&"proxy") {
                words.drain(..2);
            } else {
                self.finish_err("Invalid statistics domain.");
                return;
            }
        }
        let (filter, rest): (&[&str], &[&str]) = if words.len() >= 3 { (&words[..3], &words[3..]) } else { (&[], &words[..]) };
        let mut iid_filter = None;
        let mut type_filter = None;
        let mut sid_filter = None;
        if !filter.is_empty() {
            // A name first; a name that is no proxy (a deleted backend's included) falls
            // back to `atoi`, and 0 is an error, not an empty dump (`stats_find_proxy`).
            if let Some(p_idx) = ctx.proxies.iter().position(|p| p.name == filter[0]) {
                iid_filter = Some(i32::try_from(ctx.proxies[p_idx].ids.iid).unwrap_or(-2));
            } else {
                let id = atoi(filter[0]) as i32;
                if id == 0 {
                    self.finish_err("No such proxy.");
                    return;
                }
                iid_filter = Some(id);
            }
            type_filter = Some(atoi(filter[1]) as i32);
            sid_filter = Some(atoi(filter[2]) as i32);
        }
        let fmt = Self::stat_format(rest);
        let desc = rest.iter().any(|a| *a == "desc");
        let mut hide = 0u8;
        for a in rest {
            match *a {
                "no-maint" => hide |= crate::stats::HIDE_MAINT,
                "up" => hide |= crate::stats::HIDE_DOWN,
                _ => {}
            }
        }
        // Written a buffer at a time by `pump_table`, then ended by `end_stat_answer`.
        let rows = crate::stats::StatCursor::new(fmt, iid_filter, type_filter, sid_filter, desc)
            .with_listener_addr(self.level >= CliLevel::Operator)
            .with_hide(hide);
        self.stat_dump = Some(crate::stats_stream::Dump::new(crate::stats_stream::Page::Rows(rows), false, 0));
    }

    /// Fills `out_buf` with the next chunk of a `debug dev write` payload: `.` everywhere
    /// except a `\n` at every 64th byte below the total. The payload is `tune.bufsize - 1`
    /// bytes at most; it is written in chunks of [`STAT_CHUNK`] so no buffer of the
    /// payload's size is ever allocated. The last chunk ends the answer: the payload's
    /// trailing `\n` (when it ends on one) is stripped by the message writer, so the
    /// terminator below replaces it.
    fn write_chunk(&mut self) {
        let Some(mut d) = self.write_dump.take() else { return };
        let budget = STAT_CHUNK as u64;
        let start = d.pos;
        let mut end = (start + budget).min(d.total);
        // The payload's last byte is a `\n` when the total is 1 mod 64 (and >= 65); the
        // message writer strips trailing newlines, so it is not written.
        let strip = end == d.total && d.total >= 65 && d.total % 64 == 1;
        if strip {
            end -= 1;
        }
        self.out_buf.resize((end - start) as usize, 0);
        for (i, b) in self.out_buf.iter_mut().enumerate() {
            let idx = start + i as u64;
            *b = if idx >= 64 && idx % 64 == 0 { b'\n' } else { b'.' };
        }
        if strip || end >= d.total {
            // The payload is out: the terminator, then the finish newline.
            self.out_buf.push(b'\n');
            self.close_command();
            self.write_dump = None;
        } else {
            d.pos = end;
            self.write_dump = Some(d);
        }
    }

    /// Puts the next buffer of a running `show stat` in the (empty) output buffer; the
    /// answer's end once the rows are out.
    fn stat_chunk(&mut self, ctx: &AppletContext) {
        let Some(mut d) = self.stat_dump.take() else { return };
        let none = |_| String::new();
        let cfg = alcyon_config::StatsConfig::default();
        let sctx = crate::stats_stream::Ctx { proxies: ctx.proxies, checks: ctx.checks, pid: ctx.pid, cfg: &cfg, serving: u32::MAX, banner: &none };
        self.out_buf.resize(STAT_CHUNK, 0);
        let n = crate::stats_stream::fill(&mut d, &sctx, &mut self.out_buf);
        self.out_buf.truncate(n);
        if d.finished {
            self.end_stat_answer();
        } else {
            self.stat_dump = Some(d);
        }
    }

    /// `clear table <table> [key <k> | ptr <p> | data.<type> <op> <v> ...]` (`table_process_entry_per_key`
    /// and `cli_parse_clear_table`): the answer, empty on success. Entries a session tracks stay.
    fn clear_table(cmd: &str, ctx: &AppletContext) -> String {
        use alcyon_stick_table::entry::{StickEntryData, StickKey};
        use alcyon_stick_table::table::KeyType;
        const REQ: &str = "Required arguments: <table> \"data.<store_data_type>\" <operator> <value> or <table> key <key> or <table> ptr <ptr>";
        const TYPES: [&str; 25] = [
            "server_id", "gpc0", "gpc0_rate", "gpc1", "gpc1_rate", "conn_cnt", "conn_rate", "conn_cur", "sess_cnt", "sess_rate", "http_req_cnt",
            "http_req_rate", "http_err_cnt", "http_err_rate", "bytes_in_cnt", "bytes_in_rate", "bytes_out_cnt", "bytes_out_rate", "gpt0", "gpt",
            "gpc", "gpc_rate", "glitch_cnt", "glitch_rate", "server_key",
        ];
        let w: Vec<&str> = cmd.split_whitespace().skip(2).collect();
        let Some(&name) = w.first() else { return REQ.to_string() };
        let Some(table) = ctx.proxies.iter().find_map(|p| p.stick_table.as_ref().filter(|t| t.config().name == name || p.name == name)) else {
            return "No such table".to_string();
        };
        match w.get(1).copied() {
            Some("key") => {
                let Some(&k) = w.get(2) else { return "Key value expected".to_string() };
                let key = match table.config().key_type {
                    KeyType::Ip => k.parse::<std::net::Ipv4Addr>().ok().map(|a| StickKey::Ip(a.into())),
                    KeyType::Ipv6 => k.parse::<std::net::Ipv6Addr>().ok().map(|a| StickKey::Ip(a.into())),
                    // `atoi`, as HAProxy reads it: the leading digits, 0 without any.
                    KeyType::Integer => Some(StickKey::Integer(k.bytes().take_while(u8::is_ascii_digit).fold(0u64, |n, d| n.wrapping_mul(10).wrapping_add(u64::from(d - b'0'))))),
                    KeyType::String => Some(StickKey::String(k.to_string())),
                    KeyType::Binary => return "Removing keys from tables of type other than ip, ipv6, string and integer is not supported".to_string(),
                };
                let Some(key) = key else { return "Invalid key".to_string() };
                match table.remove_unused(&key) {
                    Some(false) => "Entry currently in use, cannot remove".to_string(),
                    _ => String::new(),
                }
            }
            Some("ptr") => "No entry can be found matching ptr.".to_string(),
            Some(f) if f.starts_with("data.") => {
                let stored: Vec<String> = table.data_fields(&StickEntryData::default()).into_iter().map(|(n, _, _)| n).collect();
                let mut filters: Vec<(String, &str, u64)> = Vec::new();
                let mut i = 1;
                while i < w.len() {
                    let n = filters.len() + 1;
                    let Some(ty) = w[i].strip_prefix("data.").map(Self::data_type_name).filter(|t| TYPES.contains(t)) else {
                        return format!("Filter entry #{n}: Unknown data type");
                    };
                    if !stored.iter().any(|s| s == ty) {
                        return format!("Filter entry #{n}: Data type not stored in this table");
                    }
                    let op = w.get(i + 1).copied().unwrap_or("");
                    if !["eq", "ne", "le", "ge", "lt", "gt"].contains(&op) {
                        return format!("Filter entry #{n}: Require and operator among \"eq\", \"ne\", \"le\", \"ge\", \"lt\", \"gt\"");
                    }
                    let Some(v) = w.get(i + 2).and_then(|v| v.parse::<u64>().ok()) else {
                        return format!("Filter entry #{n}: Require a valid integer value to compare against");
                    };
                    filters.push((ty.to_string(), op, v));
                    i += 3;
                }
                Self::clear_matching(table, &filters);
                String::new()
            }
            Some(_) => REQ.to_string(),
            None => {
                Self::clear_matching(table, &[]);
                String::new()
            }
        }
    }

    /// `set table <table> key <key> [data.<store_data_type> <value>]*`: create the entry for
    /// `<key>` if it does not exist, store each `data.<type> <value>` pair in order (stopping at
    /// the first error), and refresh the entry's expiration. The entry is created and touched
    /// even when a data check fails, as in `HAProxy`'s `table_process_entry_per_key`. The `ptr`
    /// form is not implemented: it answers with the same text `clear table` gives for `ptr`.
    fn set_table(cmd: &str, ctx: &AppletContext) -> String {
        const REQ: &str =
            "Required arguments: <table> key <key> [data.<store_data_type> <value>]* or <table> ptr <ptr> [data.<store_data_type> <value>]*";
        let w: Vec<&str> = cmd.split_whitespace().skip(2).collect();
        let Some(&name) = w.first() else { return REQ.to_string() };
        let Some(table) = ctx.proxies.iter().find_map(|p| p.stick_table.as_ref().filter(|t| t.config().name == name || p.name == name)) else {
            return "No such table".to_string();
        };
        match w.get(1).copied() {
            Some("key") => Self::set_table_key(table, &w[2..]),
            Some("ptr") => "No entry can be found matching ptr.".to_string(),
            // A `data.` filter is the content-based lookup of `show` and `clear` only.
            Some(f) if f.starts_with("data.") => {
                "content-based lookup is only supported with the \"show\" and \"clear\" actions".to_string()
            }
            // Neither a key nor a ptr: the usage, and the table is left alone (3.5-dev13).
            Some(_) | None => REQ.to_string(),
        }
    }

    /// The `key` form of `set table`: `w[0]` is the key and `w[1..]` the `data.<type> <value>`
    /// pairs.
    fn set_table_key(table: &alcyon_stick_table::table::StickTable, w: &[&str]) -> String {
        use alcyon_stick_table::entry::{StickEntryData, StickKey};
        use alcyon_stick_table::table::KeyType;
        let Some(&k) = w.first() else { return "Key value expected".to_string() };
        let key = match table.config().key_type {
            KeyType::Ip => k.parse::<std::net::Ipv4Addr>().ok().map(|a| StickKey::Ip(a.into())),
            KeyType::Ipv6 => k.parse::<std::net::Ipv6Addr>().ok().map(|a| StickKey::Ip(a.into())),
            // `atoi`, as HAProxy reads it: the leading digits, 0 without any.
            KeyType::Integer => Some(StickKey::Integer(k.bytes().take_while(u8::is_ascii_digit).fold(0u64, |n, d| n.wrapping_mul(10).wrapping_add(u64::from(d - b'0'))))),
            KeyType::String => Some(StickKey::String(k.to_string())),
            KeyType::Binary => return "Inserting keys into tables of type other than ip, ipv6, string and integer is not supported".to_string(),
        };
        let Some(key) = key else { return "Invalid key".to_string() };

        // Parse the data pairs in order, keeping the valid ones and the first error; the entry
        // is created and touched either way.
        let mut ops: Vec<(SetDataType, i64)> = Vec::new();
        let mut err: Option<&'static str> = None;
        let mut i = 1;
        while i < w.len() {
            let Some(name) = w.get(i) else { break };
            // The `data.` prefix.
            let Some(ty) = name.strip_prefix("data.") else {
                err = Some("\"data.<type>\" followed by a value expected");
                break;
            };
            // The type name, and its index for the array types.
            let Some(dtype) = Self::parse_set_data_type(ty) else {
                err = Some("Unknown data type");
                break;
            };
            // Whether the table stores that type.
            if !Self::set_table_stored(table, dtype) {
                err = Some("Data type not stored in this table");
                break;
            }
            // The value, in `strl2llrc`'s format.
            let Some(value) = Self::parse_set_value(w.get(i + 1).copied().unwrap_or("")) else {
                err = Some("Require a valid integer value to store");
                break;
            };
            // The index of an array type, in range.
            if !Self::set_table_index_in_range(table, dtype) {
                err = Some("index out of range in this data array");
                break;
            }
            ops.push((dtype, value));
            i += 2;
        }

        // Create the entry (if absent) and store the valid pairs; the closure runs under the
        // table's write lock, and the entry is touched for the expiration either way.
        let _ = table.update_entry(&key, |e: &mut StickEntryData| {
            for &(dtype, value) in &ops {
                Self::set_table_store(e, dtype, value);
            }
        });
        err.map_or_else(String::new, |e| e.to_string())
    }

    /// Whether `table` stores the data type `dt` (the "Data type not stored in this table"
    /// check). An array type is stored when it is configured at all; its index range is a
    /// separate check (`set_table_index_in_range`).
    fn set_table_stored(table: &alcyon_stick_table::table::StickTable, dt: SetDataType) -> bool {
        let c = table.config();
        let (f, x) = (&c.flags, &c.extra);
        match dt {
            SetDataType::ServerId => f.server_id,
            SetDataType::ServerKey => x.server_key.is_some(),
            SetDataType::Gpt0 => f.gpt0 && x.gpt_n == 0,
            SetDataType::Gpc0 => f.gpc0 && x.gpc_n == 0,
            SetDataType::Gpc1 => f.gpc1 && x.gpc_n == 0,
            SetDataType::Gpc0Rate => x.gpc0_rate_ms.is_some(),
            SetDataType::Gpc1Rate => x.gpc1_rate_ms.is_some(),
            SetDataType::Gpt(_) => x.gpt_n > 0,
            SetDataType::Gpc(_) => x.gpc_n > 0,
            SetDataType::GpcRate(_) => x.gpc_rate_n > 0,
            SetDataType::ConnCnt => f.conn_cnt,
            SetDataType::ConnRate => c.track_conn_rate_ms.is_some(),
            SetDataType::ConnCur => f.conn_cur,
            SetDataType::SessCnt => f.sess_cnt,
            SetDataType::SessRate => x.sess_rate_ms.is_some(),
            SetDataType::HttpReqCnt => f.http_req_cnt,
            SetDataType::HttpReqRate => c.track_http_req_rate_ms.is_some(),
            SetDataType::HttpErrCnt => f.http_err_cnt,
            SetDataType::HttpErrRate => c.track_http_err_rate_ms.is_some(),
            SetDataType::BytesInCnt => f.bytes_in_cnt,
            SetDataType::BytesInRate => x.bytes_in_rate_ms.is_some(),
            SetDataType::BytesOutCnt => f.bytes_out_cnt,
            SetDataType::BytesOutRate => x.bytes_out_rate_ms.is_some(),
            SetDataType::HttpFailCnt => f.http_fail_cnt,
            SetDataType::HttpFailRate => x.http_fail_rate_ms.is_some(),
            SetDataType::GlitchCnt => f.glitch_cnt,
            SetDataType::GlitchRate => x.glitch_rate_ms.is_some(),
        }
    }

    /// Whether the index of an array data type is in range; the scalars always are.
    fn set_table_index_in_range(table: &alcyon_stick_table::table::StickTable, dt: SetDataType) -> bool {
        let x = &table.config().extra;
        match dt {
            SetDataType::Gpt(i) => i < x.gpt_n,
            SetDataType::Gpc(i) => i < x.gpc_n,
            SetDataType::GpcRate(i) => i < x.gpc_rate_n,
            _ => true,
        }
    }

    /// Stores the value of the data type `dt` into the entry `e`, casting it as `HAProxy` does
    /// for the type's standard type: unsigned types are truncated to 32 bits, unsigned long
    /// long ones are not, and frequency counters have their current count set and their previous
    /// count cleared.
    fn set_table_store(e: &mut alcyon_stick_table::entry::StickEntryData, dt: SetDataType, value: i64) {
        let u32 = value as u32;
        match dt {
            SetDataType::ServerId => e.server_id = Some(u32),
            SetDataType::ServerKey => {}
            SetDataType::Gpt0 => e.gpt0 = u32,
            SetDataType::Gpc0 => e.gpc0 = u32 as u64,
            SetDataType::Gpc1 => e.gpc1 = u32 as u64,
            SetDataType::Gpt(i) => e.gpt[i] = u32,
            SetDataType::Gpc(i) => e.gpc[i] = u32 as u64,
            SetDataType::ConnCnt => e.conn_cnt = u32 as u64,
            SetDataType::ConnCur => e.conn_cur = u32,
            SetDataType::SessCnt => e.sess_cnt = u32 as u64,
            SetDataType::HttpReqCnt => e.http_req_cnt = u32 as u64,
            SetDataType::HttpErrCnt => e.http_err_cnt = u32 as u64,
            SetDataType::BytesInCnt => e.bytes_in_cnt = value as u64,
            SetDataType::BytesOutCnt => e.bytes_out_cnt = value as u64,
            SetDataType::HttpFailCnt => e.http_fail_cnt = u32 as u64,
            SetDataType::GlitchCnt => e.glitch_cnt = u32 as u64,
            SetDataType::Gpc0Rate => if let Some(r) = e.gpc0_rate.as_mut() { r.set_value(value as u64) },
            SetDataType::Gpc1Rate => if let Some(r) = e.gpc1_rate.as_mut() { r.set_value(value as u64) },
            SetDataType::ConnRate => if let Some(r) = e.conn_rate.as_mut() { r.set_value(value as u64) },
            SetDataType::SessRate => if let Some(r) = e.sess_rate.as_mut() { r.set_value(value as u64) },
            SetDataType::HttpReqRate => if let Some(r) = e.http_req_rate.as_mut() { r.set_value(value as u64) },
            SetDataType::HttpErrRate => if let Some(r) = e.http_err_rate.as_mut() { r.set_value(value as u64) },
            SetDataType::BytesInRate => if let Some(r) = e.bytes_in_rate.as_mut() { r.set_value(value as u64) },
            SetDataType::BytesOutRate => if let Some(r) = e.bytes_out_rate.as_mut() { r.set_value(value as u64) },
            SetDataType::HttpFailRate => if let Some(r) = e.http_fail_rate.as_mut() { r.set_value(value as u64) },
            SetDataType::GlitchRate => if let Some(r) = e.glitch_rate.as_mut() { r.set_value(value as u64) },
            SetDataType::GpcRate(i) => if let Some(r) = e.gpc_rate.get_mut(i) { r.set_value(value as u64) },
        }
    }

    /// The one name of a data type that has two.
    fn data_type_name(name: &str) -> &str {
        if name == "server_name" { "server_key" } else { name }
    }

    /// Parses the name after `data.` into a data type, and its index for the array types
    /// (`gpt`, `gpc`, `gpc_rate`); `None` where the name is not a known data type.
    fn parse_set_data_type(name: &str) -> Option<SetDataType> {
        if let Some((prefix, rest)) = name.split_once('[') {
            let idx = rest.strip_suffix(']').and_then(|r| r.parse::<usize>().ok())?;
            return match prefix {
                "gpt" => Some(SetDataType::Gpt(idx)),
                "gpc" => Some(SetDataType::Gpc(idx)),
                "gpc_rate" => Some(SetDataType::GpcRate(idx)),
                _ => None,
            };
        }
        match Self::data_type_name(name) {
            "server_id" => Some(SetDataType::ServerId),
            "server_key" => Some(SetDataType::ServerKey),
            "gpt0" => Some(SetDataType::Gpt0),
            "gpc0" => Some(SetDataType::Gpc0),
            "gpc1" => Some(SetDataType::Gpc1),
            "gpc0_rate" => Some(SetDataType::Gpc0Rate),
            "gpc1_rate" => Some(SetDataType::Gpc1Rate),
            "conn_cnt" => Some(SetDataType::ConnCnt),
            "conn_rate" => Some(SetDataType::ConnRate),
            "conn_cur" => Some(SetDataType::ConnCur),
            "sess_cnt" => Some(SetDataType::SessCnt),
            "sess_rate" => Some(SetDataType::SessRate),
            "http_req_cnt" => Some(SetDataType::HttpReqCnt),
            "http_req_rate" => Some(SetDataType::HttpReqRate),
            "http_err_cnt" => Some(SetDataType::HttpErrCnt),
            "http_err_rate" => Some(SetDataType::HttpErrRate),
            "bytes_in_cnt" => Some(SetDataType::BytesInCnt),
            "bytes_in_rate" => Some(SetDataType::BytesInRate),
            "bytes_out_cnt" => Some(SetDataType::BytesOutCnt),
            "bytes_out_rate" => Some(SetDataType::BytesOutRate),
            "http_fail_cnt" => Some(SetDataType::HttpFailCnt),
            "http_fail_rate" => Some(SetDataType::HttpFailRate),
            "glitch_cnt" => Some(SetDataType::GlitchCnt),
            "glitch_rate" => Some(SetDataType::GlitchRate),
            _ => None,
        }
    }

    /// Parses a value as in `HAProxy`'s `strl2llrc`: an optional single `-`, then digits only,
    /// range-checked against `i64`. `None` on any error.
    fn parse_set_value(s: &str) -> Option<i64> {
        let b = s.as_bytes();
        if b.is_empty() {
            return None;
        }
        let (neg, digits) = if b[0] == b'-' {
            if b.len() == 1 {
                return None;
            }
            (true, &b[1..])
        } else {
            (false, b)
        };
        let mut i: i128 = 0;
        for &d in digits {
            if d < b'0' || d > b'9' {
                return None;
            }
            let j = i128::from(d - b'0');
            if neg {
                if i < i64::MIN as i128 / 10 {
                    return None;
                }
                i = i * 10 - j;
            } else {
                if i > i64::MAX as i128 / 10 {
                    return None;
                }
                i = i * 10 + j;
            }
        }
        i.try_into().ok()
    }

    /// Removes the unused entries of `table` that satisfy every filter; the lock is taken per
    /// batch, never across the whole table.
    fn clear_matching(table: &alcyon_stick_table::table::StickTable, filters: &[(String, &str, u64)]) {
        let mut slot = 0;
        loop {
            let (entries, next) = table.dump_from(slot, 256);
            for (k, v) in entries {
                let fields = table.data_fields(&v);
                let keep = filters.iter().all(|(ty, op, val)| {
                    let x = fields.iter().find(|(n, _, _)| n == ty).map_or(0, |(_, _, x)| *x);
                    match *op {
                        "eq" => x == *val,
                        "ne" => x != *val,
                        "le" => x <= *val,
                        "ge" => x >= *val,
                        "lt" => x < *val,
                        _ => x > *val,
                    }
                });
                if keep {
                    let _ = table.remove_unused(&k);
                }
            }
            match next {
                Some(n) => slot = n,
                None => return,
            }
        }
    }

    fn handle_show_table(&mut self, cmd: &str, ctx: &AppletContext) {
        let parts: Vec<&str> = cmd.split_whitespace().collect();
        let table_name = if parts.len() >= 3 {
            Some(parts[2])
        } else {
            None
        };

        // The action after the (optional) table name: `key`, `ptr`, a `data.<type>` filter, or
        // nothing (a bare dump). `HAProxy`'s `cli_parse_table_req` dispatches on it.
        let action = if parts.len() >= 4 { Some(parts[3]) } else { None };

        // No name: `show table` dumps every table. `HAProxy` returns before dispatching on the
        // action for the show action, so the (absent) action is ignored here.
        let Some(table_name) = table_name else {
            self.table_dump = Some(TableDump::new(None, Vec::new(), None, self.level >= CliLevel::Operator));
            return;
        };
        // A named table must exist (T149); the table drives the key and filter checks below.
        let table = match ctx.proxies.iter().find_map(|p| {
            p.stick_table
                .as_ref()
                .filter(|t| t.config().name == table_name || p.name == table_name)
                .map(|t| t.as_ref())
        }) {
            Some(t) => t,
            None => {
                self.finish_err("No such table");
                return;
            }
        };

        match action {
            Some("key") => self.show_table_key(table, parts.get(4).map(|s| *s)),
            Some("ptr") => self.show_table_ptr(parts.get(4).map(|s| *s)),
            Some(a) if a.starts_with("data.") => {
                // Up to four filters, each validated against the table (T6-T8).
                let filters = match self.parse_table_filters(table, &parts) {
                    Ok(f) => f,
                    Err(msg) => {
                        self.finish_err(&msg);
                        return;
                    }
                };
                self.table_dump = Some(TableDump::new(Some(table.config().name.to_string()), filters, None, self.level >= CliLevel::Operator));
            }
            Some(_) => {
                self.finish_err("Optional argument only supports \"data.<store_data_type>\" <operator> <value> or key <key> or ptr <ptr>");
            }
            None => {
                self.table_dump = Some(TableDump::new(Some(table.config().name.to_string()), Vec::new(), None, self.level >= CliLevel::Operator));
            }
        }
    }

    /// The `key <key>` path (`table_process_entry_per_key`): a single entry, or an error. The
    /// level check comes after the table and key checks (`table_process_entry`), as in `HAProxy`.
    fn show_table_key(
        &mut self,
        table: &alcyon_stick_table::table::StickTable,
        key: Option<&str>,
    ) {
        // `key` with no value.
        let key = match key {
            Some(k) if !k.is_empty() => k,
            _ => {
                self.finish_err("Key value expected");
                return;
            }
        };
        // `smp_to_stkey`: the key is cast to the table's type; a bad cast is "Invalid key", and
        // binary tables cannot be looked up by key.
        let key = match self.parse_show_key(table.config().key_type, key) {
            Ok(k) => k,
            Err(ShowKeyError::Binary) => {
                self.finish_err("Showing keys from tables of type other than ip, ipv6, string and integer is not supported");
                return;
            }
            Err(ShowKeyError::Invalid) => {
                self.finish_err("Invalid key");
                return;
            }
        };
        // `table_process_entry`: the level is checked after the key type, and before the answer
        // could tell whether the entry exists.
        if self.level < CliLevel::Operator {
            self.finish_err("Permission denied");
            return;
        }
        match table.get_entry(&key) {
            Ok(Some(_)) => {
                // One entry: the dump streams it with the `key` filter.
                self.table_dump = Some(TableDump::new(Some(table.config().name.to_string()), Vec::new(), Some(key), true));
            }
            Ok(None) | Err(_) => self.finish_msg(""),
        }
    }

    /// The `ptr <ptr>` path (`table_process_entry_per_ptr`): Alcyon does not expose raw C
    /// pointers, so a syntactically valid `0x<hex>` always misses (like `clear table`/`set
    /// table` today).
    fn show_table_ptr(&mut self, ptr: Option<&str>) {
        let ptr = match ptr {
            Some(p) if p.starts_with("0x") => p,
            _ => {
                self.finish_err("Pointer expected (0xffff notation)");
                return;
            }
        };
        if !ptr[2..].is_empty() && ptr[2..].bytes().all(|b| b.is_ascii_hexdigit()) {
            self.finish_err("No entry can be found matching ptr.");
        } else {
            self.finish_err("Malformed ptr.");
        }
    }

    /// Parse and validate up to four `data.<type> <op> <value>` filters (
    /// `table_prepare_data_request`); each error is returned for `finish_msg`.
    fn parse_table_filters(
        &self,
        table: &alcyon_stick_table::table::StickTable,
        parts: &[&str],
    ) -> Result<Vec<(String, String, u64)>, String> {
        const FILTER_LEN: usize = 4; // `STKTABLE_FILTER_LEN`
        // The data types this table stores, computed once (`data_ofs` in `HAProxy`).
        let stored: Vec<String> = table
            .data_fields(&alcyon_stick_table::entry::StickEntryData::default())
            .into_iter()
            .map(|(n, _, _)| n)
            .collect();
        let mut filters = Vec::new();
        let mut i = 0usize;
        // Parse up to four filters; the loop stops at the first missing filter position.
        while i < FILTER_LEN && 3 + 3 * i < parts.len() {
            let fi = 3 + 3 * i;
            let name = parts[fi].strip_prefix("data.").map(Self::data_type_name).ok_or_else(|| {
                format!("Filter entry #{}: Unknown data type", i + 1)
            })?;
            // Unknown data type (`stktable_get_data_type_idx` returns -1).
            if Self::parse_set_data_type(name).is_none() {
                return Err(format!("Filter entry #{}: Unknown data type", i + 1));
            }
            // Not stored in this table (`data_ofs`).
            if !stored.iter().any(|s| s.as_str() == name) {
                return Err(format!("Filter entry #{}: Data type not stored in this table", i + 1));
            }
            let op = parts.get(fi + 1).copied().unwrap_or("");
            let allowed_ops = ["eq", "ne", "le", "ge", "lt", "gt"];
            if !allowed_ops.contains(&op) {
                return Err(format!(
                    "Filter entry #{}: Require and operator among \"eq\", \"ne\", \"le\", \"ge\", \"lt\", \"gt\"",
                    i + 1
                ));
            }
            let val = Self::parse_set_value(parts.get(fi + 2).copied().unwrap_or("")).ok_or_else(|| {
                format!("Filter entry #{}: Require a valid integer value to compare against", i + 1)
            })?;
            filters.push((name.to_string(), op.to_string(), val as u64));
            i += 1;
        }
        // An extra filter: `Detected extra data in filter, Nth word of input, after '<v>'`.
        // The loop left `i` at the first un-parsed filter; a non-empty type there is extra data.
        let fi = 3 + 3 * i;
        if fi < parts.len() && !parts[fi].is_empty() {
            let after = parts[2 + 3 * i];
            return Err(format!(
                "Detected extra data in filter, {}th word of input, after '{}'",
                3 + 3 * i + 1, after
            ));
        }
        Ok(filters)
    }

    /// Parse a `key` value into the table's key type, as `HAProxy`'s `smp_to_stkey` does: the
    /// value is cast to the table's type, and a cast that fails (or a binary table) is
    /// rejected. Returns [`ShowKeyError::Invalid`] on "Invalid key" and [`ShowKeyError::Binary`]
    /// for binary tables.
    fn parse_show_key(
        &self,
        key_type: alcyon_stick_table::table::KeyType,
        key: &str,
    ) -> Result<alcyon_stick_table::entry::StickKey, ShowKeyError> {
        use alcyon_stick_table::entry::StickKey;
        match key_type {
            // `HAProxy`'s `smp_to_stkey` uses `inet_pton` per the table's type: the IPv4 table
            // only accepts IPv4 literals, the IPv6 table only IPv6 literals.
            alcyon_stick_table::table::KeyType::Ip => {
                key.parse::<std::net::Ipv4Addr>()
                    .ok()
                    .map(|a| StickKey::Ip(a.into()))
                    .ok_or(ShowKeyError::Invalid)
            }
            alcyon_stick_table::table::KeyType::Ipv6 => {
                key.parse::<std::net::Ipv6Addr>()
                    .ok()
                    .map(|a| StickKey::Ip(a.into()))
                    .ok_or(ShowKeyError::Invalid)
            }
            // `atoi` (`sample_convert` for the integer type): the leading integer, the rest of
            // the string ignored (`"42xyz"` -> 42, `"abc"` -> 0); a negative one wraps.
            alcyon_stick_table::table::KeyType::Integer => Ok(StickKey::Integer(atoi(key).cast_unsigned())),
            alcyon_stick_table::table::KeyType::String => Ok(StickKey::String(key.to_string())),
            alcyon_stick_table::table::KeyType::Binary => Err(ShowKeyError::Binary),
        }
    }

    /// Writes the next chunk of a `show table` into `out_buf`, until about `budget` bytes are
    /// out or the dump is over (`table_dump` is then `None`). The table is read a few entries at a
    /// time and its lock is never held across a write: a table of millions of entries
    /// neither sits in memory twice nor stops the data path (`HAProxy`'s applet does the
    /// same).
    fn table_chunk(&mut self, ctx: &AppletContext, budget: usize) {
        use std::fmt::Write;
        let Some(mut dump) = self.table_dump.take() else { return };
        let mut out = String::new();
        let mut scanned = 0usize;
        // Also bounded by the entries looked at: a filter that keeps none must not read a
        // whole table in one turn.
        while out.len() < budget && scanned < 4096 {
            let Some(proxy) = ctx.proxies.get(dump.proxy) else {
                // Past the last proxy: the dump is over.
                self.out_buf.extend_from_slice(out.as_bytes());
                self.finish_msg("");
                return;
            };
            let Some(table) = proxy.stick_table.as_ref().filter(|t| dump.target.as_deref().is_none_or(|n| t.config().name == n || proxy.name == n)) else {
                dump.proxy += 1;
                continue;
            };
            let cfg = table.config();
            if !dump.header {
                // What expired since the timer last came round is not shown, and must not be counted.
                let _ = table.purge_expired();
                let key_type_str = match cfg.key_type {
                    alcyon_stick_table::table::KeyType::Ip => "ip",
                    alcyon_stick_table::table::KeyType::Ipv6 => "ipv6",
                    alcyon_stick_table::table::KeyType::Integer => "integer",
                    alcyon_stick_table::table::KeyType::String => "string",
                    alcyon_stick_table::table::KeyType::Binary => "binary",
                };
                let _ = writeln!(out, "# table: {}, type: {}, size:{}, used:{}", cfg.name, key_type_str, cfg.max_size, table.len());
                // A target table below `operator` level shows the header only.
                if dump.target.is_some() && !dump.dump_entries {
                    let _ = writeln!(out, "# contents not dumped due to insufficient privileges");
                }
                dump.header = true;
            }
            let (entries, next) = table.dump_from(dump.slot, 64);
            let parts = crate::peers::parts(table);
            // The entries come with the end of the table: they are written, then the next
            // table is started.
            match next {
                Some(n) => dump.slot = n,
                None => {
                    dump.proxy += 1;
                    dump.slot = 0;
                    dump.header = false;
                }
            }
            scanned += 64;
            for (k, v) in entries {
                // Entry lines are only shown at operator level or higher.
                if !dump.dump_entries {
                    continue;
                }
                // The `key` path shows a single entry; skip everything else.
                if let Some(key) = dump.key.as_ref() {
                    if *key != k {
                        continue;
                    }
                }
                // Every filter is ANDed. The field was validated against the table's stored
                // fields at parse time, so it is present on every entry (mirrors HAProxy's
                // `BUG_ON(!ptr)`).
                let fields = table.data_fields(&v);
                let mut keep = true;
                for (ff, fo, fv) in &dump.filter {
                    // An entry without the field does not match.
                    let ok = fields.iter().find(|(n, _, _)| n == ff).is_some_and(|&(_, _, field_val)| match fo.as_str() {
                        "eq" => field_val == *fv,
                        "ne" => field_val != *fv,
                        "le" => field_val <= *fv,
                        "ge" => field_val >= *fv,
                        "lt" => field_val < *fv,
                        "gt" => field_val > *fv,
                        _ => true,
                    });
                    if !ok {
                        keep = false;
                        break;
                    }
                }
                if !keep {
                    continue;
                }
                let part = table.with_wire_key(&k, |k| parts.of(k)).unwrap_or(0);
                let key_str = match k {
                    alcyon_stick_table::entry::StickKey::Ip(ip) => ip.to_string(),
                    alcyon_stick_table::entry::StickKey::Integer(i) => i.to_string(),
                    alcyon_stick_table::entry::StickKey::String(s) => key_text(&s),
                    alcyon_stick_table::entry::StickKey::Binary(b) => {
                        let mut s = String::new();
                        for byte in b {
                            let _ = write!(s, "{byte:02x}");
                        }
                        s
                    }
                };
                // `exp=` is what is left of `expire`; the address is only an identity.
                let left = cfg.expire.saturating_sub(v.last_updated.elapsed()).as_millis();
                let addr = {
                    use std::hash::{Hash, Hasher};
                    let mut h = std::collections::hash_map::DefaultHasher::new();
                    key_str.hash(&mut h);
                    h.finish() & 0xffff_ffff_f0
                };
                let _ = write!(out, "{addr:#x}: key={key_str} use={} exp={left} shard={part}", v.trackers);
                for (name, period, val) in &fields {
                    match period {
                        Some(p) => {
                            let _ = write!(out, " {name}({p})={val}");
                        }
                        None if name == "server_key" => {
                            let key = v.server_key.and_then(alcyon_stick_table::KeyId::text);
                            let _ = write!(out, " server_key={}", key.as_deref().unwrap_or("-"));
                        }
                        None => {
                            let _ = write!(out, " {name}={val}");
                        }
                    }
                }
                out.push('\n');
            }
        }
        self.out_buf.extend_from_slice(out.as_bytes());
        self.table_dump = Some(dump);
    }

    /// Fills `out_buf` from a running `show table` and writes it, until the socket takes
    /// no more, the dump is over, or [`PUMP_BUDGET`] bytes have gone (the connection's task
    /// is then due again at once, so that one dump does not hold the worker).
    pub fn pump_table(&mut self, ctx: &AppletContext) {
        let mut sent = 0usize;
        let budget = if self.stat_dump.is_some() || self.write_dump.is_some() { STAT_CHUNK } else { PUMP_BUDGET };
        while self.table_pending() && sent < budget && !self.is_done {
            if self.out_buf.is_empty() {
                self.out_offset = 0;
                // The last chunk ends the answer, so it is never empty.
                if self.stat_dump.is_some() {
                    self.stat_chunk(ctx);
                } else if self.write_dump.is_some() {
                    self.write_chunk();
                } else {
                    self.table_chunk(ctx, TABLE_CHUNK);
                }
            }
            let before = self.out_buf.len() - self.out_offset;
            self.write_output();
            let left = if self.out_buf.is_empty() { 0 } else { self.out_buf.len() - self.out_offset };
            sent += before - left;
            if left > 0 {
                return;
            }
        }
        // The client is gone (a write failed, or it left before this call): the rest of the
        // dump has nowhere to go.
        if self.is_done {
            self.table_dump = None;
            self.stat_dump = None;
            self.write_dump = None;
        }
    }

    /// Whether a `show table` or `show stat` has more to send once what is queued is written.
    #[must_use]
    pub fn table_pending(&self) -> bool {
        self.table_dump.is_some() || self.stat_dump.is_some() || self.write_dump.is_some()
    }

    /// `shutdown sessions server <be>/<srv>` (`cli_parse_shutdown_sessions_server`): every
    /// stream on the server, on every worker.
    fn handle_shutdown_sessions_server(&mut self, target: &str, ctx: &mut AppletContext) {
        match Self::find_server(target, ctx) {
            Err(msg) => self.finish_err(msg),
            Ok((be, srv)) => self.ask_shutdown(SessFilter::Server { be, srv }, false, ctx),
        }
    }

    /// `shutdown sessions backend <be>` (Alcyon's; HAProxy has no such command): every stream
    /// on the backend's servers, on every worker.
    fn handle_shutdown_sessions_backend(&mut self, target: &str, ctx: &mut AppletContext) {
        match ctx.proxies.iter().position(|p| p.name == target.trim()) {
            None => self.finish_err("No such backend."),
            Some(be) => self.ask_shutdown(SessFilter::Backend(be), false, ctx),
        }
    }

    /// `shutdown session <id>` (`cli_parse_shutdown_session`): the stream `show sess` listed
    /// as `<id>`, on whichever worker it is.
    fn handle_shutdown_session(&mut self, arg: &str, ctx: &mut AppletContext) {
        let id = strtoul0(arg.split_whitespace().next().unwrap_or(""));
        if id == 0 {
            self.finish_err("Session pointer expected (use 'show sess').");
        } else {
            self.ask_shutdown(SessFilter::Id(id), true, ctx);
        }
    }

    /// Asks every worker to shut down the streams `f` names; answered in `resume_pending`.
    fn ask_shutdown(&mut self, f: SessFilter, by_id: bool, ctx: &mut AppletContext) {
        let g = Gather::new(ctx.mailboxes, ctx.worker_id, ctx.task);
        let f = Arc::new(f);
        ctx.mailboxes.broadcast(|| Msg::Shutdown(Arc::clone(&f), Arc::clone(&g)));
        self.pending = Some(Pending::Shut(g, by_id));
    }

    /// `show sess [<options>]` (`cli_parse_show_sess`, `src/stream.c`), the one-line-per-stream
    /// format only: the forms that select the long format answer an explicit refusal.
    fn handle_show_sess(&mut self, rest: &str, ctx: &mut AppletContext) {
        let args: Vec<&str> = rest.split_whitespace().collect();
        let mut i = 0;
        match args.first().copied() {
            Some("help") => return self.finish_msg(SHOW_SESS_HELP),
            Some(a @ ("all" | "older")) => {
                return self.finish_err(&format!(
                    "'show sess {a}' is not supported by Alcyon: it prints the long format, of which Alcyon has only the one-line form."
                ));
            }
            Some(a) if strtoul0(a) != 0 => {
                return self.finish_err(
                    "'show sess <id>' is not supported by Alcyon: it prints the long format, of which Alcyon has only the one-line form.",
                );
            }
            _ => {}
        }
        let mut opts = SessOpts::default();
        let one_of = "Only one of backend, frontend or server may be set.";
        while let Some(&a) = args.get(i) {
            let set = opts.fe.is_some() || opts.be.is_some() || opts.srv.is_some();
            let next = args.get(i + 1).copied();
            match a {
                "show-uri" => opts.uri = true,
                "susp" => return self.finish_err("'show sess susp' is not supported by Alcyon."),
                "server" | "backend" | "frontend" if set => return self.finish_err(one_of),
                "server" => {
                    let Some(t) = next else {
                        return self.finish_err("Missing server name (<backend>/<server>).");
                    };
                    match Self::find_server(t, ctx) {
                        Ok(bs) => opts.srv = Some(bs),
                        Err(msg) => return self.finish_err(msg),
                    }
                    i += 1;
                }
                "backend" => {
                    let Some(n) = next else {
                        return self.finish_err("Missing backend name.");
                    };
                    let Some(be) = ctx.proxies.iter().position(|p| p.has_backend && p.name == n) else {
                        return self.finish_err("No such backend.");
                    };
                    opts.be = Some(be);
                    i += 1;
                }
                "frontend" => {
                    let Some(n) = next else {
                        return self.finish_err("Missing frontend name.");
                    };
                    let Some(fe) = ctx.proxies.iter().position(|p| p.has_frontend && p.name == n) else {
                        return self.finish_err("No such frontend.");
                    };
                    opts.fe = Some(fe);
                    i += 1;
                }
                _ => return self.finish_err(&format!("Unsupported option '{a}', try 'help' for more info.")),
            }
            i += 1;
        }
        let g = Gather::new(ctx.mailboxes, ctx.worker_id, ctx.task);
        ctx.mailboxes.broadcast(|| Msg::ShowSess(Arc::clone(&g)));
        self.pending = Some(Pending::Sess(g, opts));
    }

    /// `show quic [<format>] [<filter>]` (`cli_parse_show_quic`, `src/quic_cli.c`): the
    /// one-line format only. The other formats answer an explicit refusal, naming them.
    fn handle_show_quic(&mut self, rest: &str, ctx: &mut AppletContext) {
        let args: Vec<&str> = rest.split_whitespace().collect();
        let mut i = 0;
        let invalid_field = "Invalid field, use 'help' for more options.";
        let refuse = |this: &mut Self, what: &str| {
            this.finish_err(&format!(
                "'show quic {what}' is not supported by Alcyon: it prints more than the one-line form, which is all Alcyon has."
            ));
        };
        let mut acks = false;
        let mut per_fe = false;
        match args.first().copied() {
            // T587, an Alcyon extension: the same counts per frontend, live and ended connections.
            Some("alcyon-acks-fe") => {
                per_fe = true;
                i += 1;
            }
            Some("oneline") => i += 1,
            // T569, an Alcyon extension: how each connection's peer acknowledges.
            Some("alcyon-acks") => {
                acks = true;
                i += 1;
            }
            Some("help") => return self.finish_msg(SHOW_QUIC_HELP),
            Some(a @ ("stream" | "full")) => return refuse(self, a),
            Some(a) => {
                // A comma list of levels: valid names are taken while they last. A word that
                // is not one is a filter, unless a level came before it or more follows.
                let mut fields = a.split(',');
                let mut seen = false;
                while let Some(f) = fields.next() {
                    if ["tp", "sock", "pktns", "cc", "mux"].contains(&f) {
                        seen = true;
                    } else if seen || fields.next().is_some() {
                        return self.finish_err(invalid_field);
                    } else {
                        break;
                    }
                }
                if seen {
                    return refuse(self, a);
                }
            }
            None => {}
        }
        let mut filter = QuicFilter::Active;
        if let Some(&a) = args.get(i) {
            if let Some(hex) = a.strip_prefix("0x") {
                if u64::from_str_radix(hex, 16).is_err() {
                    return self.finish_err("Invalid quic_conn pointer.");
                }
                return refuse(self, a);
            } else if a.starts_with("all") {
                filter = QuicFilter::All;
            } else if a.starts_with("clo") {
                filter = QuicFilter::Closing;
            } else if a.starts_with("be") {
                filter = QuicFilter::Backend;
            } else {
                return self.finish_err("Invalid argument, use 'help' for more options.");
            }
        }
        let g = Gather::new(ctx.mailboxes, ctx.worker_id, ctx.task);
        ctx.mailboxes.broadcast(|| Msg::ShowQuic(Arc::clone(&g)));
        self.pending = Some(Pending::Quic(g, QuicShow { filter, acks, per_fe }));
    }

    /// `show tls-keys` lists the key files (`# id (file)`), or with a target the keys of
    /// one file (`# id secret`, then `<id>.<i> <key>` per key, oldest first).
    fn handle_show_tls_keys(&mut self, target: &str) {
        if target.is_empty() {
            let rings = alcyon_tls::ticket_keys::rings();
            let mut out = String::from("# id (file)\n");
            for (id, path, _ring) in &rings {
                out.push_str(&id.to_string());
                out.push_str(" (");
                out.push_str(&path.display().to_string());
                out.push(')');
                out.push('\n');
            }
            self.finish_raw(out.trim_end_matches('\n'));
            return;
        }
        let rings = if target == "*" {
            alcyon_tls::ticket_keys::rings()
        } else {
            match alcyon_tls::ticket_keys::ring_by_ref(target) {
                Some(r) => vec![r],
                None => {
                    self.finish_err("'show tls-keys' unable to locate referenced filename");
                    return;
                }
            }
        };
        let mut out = String::from("# id secret\n");
        for (id, path, ring) in &rings {
            out.push_str(&format!("# {} ({})\n", id, path.display()));
            for (i, key) in ring.printed_keys().iter().enumerate() {
                out.push_str(&format!("{}.{} {}\n", id, i, alcyon_tls::ticket_keys::key_b64(key)));
            }
        }
        self.finish_raw(out.trim_end_matches('\n'));
    }

    /// `set ssl tls-key <file> <key>` rotates a new key into the file's ring: the oldest is
    /// dropped and the new key appended. The checks run in HAProxy's order: arguments, then
    /// the filename, then the base64, then the size.
    fn handle_set_ssl_tls_key(&mut self, rest: &str) {
        // args[3] and args[4]; words after the key are ignored, as HAProxy ignores them.
        let mut words = rest.split_whitespace();
        let (Some(reference), Some(b64)) = (words.next(), words.next()) else {
            self.finish_err("'set ssl tls-key' expects a filename and the new TLS key in base64 encoding.");
            return;
        };
        let Some((_, _, ring)) = alcyon_tls::ticket_keys::ring_by_ref(reference) else {
            self.finish_err("'set ssl tls-key' unable to locate referenced filename");
            return;
        };
        let Some(key) = alcyon_tls::ticket_keys::decode_key(b64) else {
            self.finish_err("'set ssl tls-key' received invalid base64 encoded TLS key.");
            return;
        };
        if ring.rotate(key).is_err() {
            self.finish_err("'set ssl tls-key' received a key of wrong size.");
            return;
        }
        self.finish_msg("TLS ticket key updated!");
    }

    /// `show ssl cert` lists the certificate files a bind loaded (`# filename` plus one line
    /// each, sorted); `show ssl cert <file>` prints the details of one. The certificate data
    /// comes from the in-memory registry (`alcyon_tls::config::cert_file_certs`), populated at
    /// load time, so nothing is re-read from the disk -- HAProxy shows what is loaded.
    /// The per-certificate detail lines (`Serial`..`Issuer`) that both `show ssl cert` and
    /// `show ssl ca-file` print, in HAProxy's `show_cert_detail` order.
    fn cert_detail_lines(cert: &[u8]) -> String {
        let mut out = String::new();
        if let Some(c) = alcyon_tls::x509::Cert::parse(cert) {
            out.push_str(&format!("Serial: {}\n", alcyon_tls::x509::serial_hex(c.serial)));
            if let Some(nb) = alcyon_tls::x509::asn1_time_text(c.not_before) {
                out.push_str(&format!("notBefore: {}\n", nb));
            }
            if let Some(na) = alcyon_tls::x509::asn1_time_text(c.not_after) {
                out.push_str(&format!("notAfter: {}\n", na));
            }
            out.push_str(&format!(
                "Subject Alternative Name: {}\n",
                alcyon_tls::x509::san_oneline(cert).unwrap_or_default()
            ));
            if let Some(alg) = alcyon_tls::x509::key_algo(cert) {
                out.push_str(&format!("Algorithm: {}\n", alg));
            }
            // The SHA-1 over the certificate's DER, upper-case hex (same helper as the serial).
            let fp = alcyon_sample::hash::sha1_digest(cert);
            out.push_str(&format!("SHA1 FingerPrint: {}\n", alcyon_tls::x509::serial_hex(&fp)));
            out.push_str(&format!("Subject: {}\n", alcyon_tls::x509::dn_oneline(c.subject).map(|v| String::from_utf8_lossy(&v).into_owned()).unwrap_or_default()));
            out.push_str(&format!("Issuer: {}\n", alcyon_tls::x509::dn_oneline(c.issuer).map(|v| String::from_utf8_lossy(&v).into_owned()).unwrap_or_default()));
        }
        out
    }

    /// `show ssl crt-list [-n] [<list>]` (`cli_parse_dump_crtlist`): the lists and `crt`
    /// directories, or the lines of one, with their numbers for `-n`.
    fn handle_ssl_crtlist_show(&mut self, cmd: &str) {
        use std::fmt::Write as _;
        let words = cli_words(cmd);
        let numbers = words.get(3).is_some_and(|w| w == "-n");
        let Some(list) = words.get(if numbers { 4 } else { 3 }) else {
            if numbers {
                self.finish_err("'show ssl crt-list -n' expects a filename or a directory");
            } else {
                self.finish_raw(&alcyon_tls::tcp::crtlist::names().join("\n"));
            }
            return;
        };
        let Some((name, entries)) = alcyon_tls::tcp::crtlist::entries(list) else {
            self.finish_err("didn't find the specified filename");
            return;
        };
        let mut out = format!("# {name}\n");
        for e in &entries {
            out.push_str(&e.crt);
            if numbers {
                let _ = write!(out, ":{}", e.num);
            }
            if let Some(o) = &e.options {
                let _ = write!(out, " [{o}]");
            }
            for f in e.filters.iter() {
                let _ = write!(out, " {f}");
            }
            out.push('\n');
        }
        self.finish_raw(&out);
    }

    /// `add ssl crt-list <list> <cert>`, or `<list> <<` with the line as the payload
    /// (`cli_parse_add_crtlist`).
    fn handle_ssl_crtlist_add(&mut self, cmd: &str, payload: Option<&str>) {
        use alcyon_tls::tcp::crtlist::Added;
        let words = cli_words(cmd);
        let (Some(list), crt) = (words.get(3), words.get(4)) else {
            self.finish_err("'add ssl crtlist' expects a filename and a certificate name");
            return;
        };
        if payload.is_none() && crt.is_none() {
            self.finish_err("'add ssl crtlist' expects a filename and a certificate name");
            return;
        }
        match alcyon_tls::tcp::crtlist::add(list, crt.map(|c| c.as_ref()), payload) {
            // `cli_io_handler_add_crtlist` writes its progress without a severity.
            Added::Done { crt, list, dots } => {
                self.finish_raw(&format!("Inserting certificate '{crt}' in crt-list '{list}'{}\nSuccess!", ".".repeat(dots)));
            }
            Added::Failed { crt, list, why } => {
                self.finish_raw(&format!("Inserting certificate '{crt}' in crt-list '{list}'\n{why}\nFailed!"));
            }
            Added::Refused(why) => self.finish_err(&format!("Can't edit the crt-list: {why}")),
        }
    }

    /// `del ssl crt-list <list> <cert>[:<line>]` (`cli_parse_del_crtlist`).
    fn handle_ssl_crtlist_del(&mut self, cmd: &str) {
        use alcyon_tls::tcp::crtlist::Kept;
        let words = cli_words(cmd);
        let (Some(list), Some(crt)) = (words.get(3), words.get(4)) else {
            self.finish_err("'del ssl crtlist' expects a filename and a certificate name");
            return;
        };
        match alcyon_tls::tcp::crtlist::del(list, crt) {
            Ok((crt, list)) => self.finish_notice(&format!("Entry '{crt}' deleted in crtlist '{list}'!")),
            Err(Kept::Refused(why)) => self.finish_err(&format!("Can't delete the entry: {why}")),
            Err(Kept::Default { crt, binds }) => {
                let mut why = format!("Can't delete the entry: certificate '{crt}' cannot be deleted, it is used as default certificate by the following frontends:");
                for line in binds {
                    let (file, line) = u32::try_from(line).ok().and_then(crate::engine::config_file_line).unwrap_or(("<cfg>", 0));
                    why.push_str(&format!("\n\t- {file}:{line}"));
                }
                self.finish_err(&why);
            }
        }
    }

    /// `new ssl cert <file>` (`cli_parse_new_cert`): create an empty certificate entry
    /// in the registry. The path need not exist on disk; a name already known (a bind
    /// loaded it, or an earlier `new` made it) is refused. Only the first word is used.
    fn handle_ssl_cert_new(&mut self, target: &str) {
        let Some(path) = target.split_whitespace().next() else {
            self.finish_err("'new ssl cert' expects a filename");
            return;
        };
        match alcyon_tls::config::new_cert_file(std::path::Path::new(path)) {
            Ok(()) => self.finish_notice(&format!("New empty certificate store '{path}'!")),
            Err(()) => self.finish_err(&format!("Certificate '{path}' already exists!")),
        }
    }

    /// `del ssl cert <file>` (`cli_parse_del_cert`): remove an entry no bind uses and
    /// with no `set` transaction in flight. The in-use decision is `binds > 0` in
    /// `alcyon_tls::config::del_cert_file`. Only the first word is used.
    fn handle_ssl_cert_del(&mut self, target: &str) {
        let Some(path) = target.split_whitespace().next() else {
            self.finish_err("'del ssl cert' expects a certificate name");
            return;
        };
        match alcyon_tls::config::del_cert_file(std::path::Path::new(path)) {
            alcyon_tls::config::DelCert::Deleted => {
                self.finish_notice(&format!("Certificate '{path}' deleted!"));
            }
            alcyon_tls::config::DelCert::NotFound => {
                self.finish_err(&format!(
                    "Can't remove the certificate: certificate '{path}' doesn't exist!"
                ));
            }
            alcyon_tls::config::DelCert::InUse => {
                self.finish_err(&format!(
                    "Can't remove the certificate: certificate '{path}' in use, can't be deleted!"
                ));
            }
            alcyon_tls::config::DelCert::OngoingTransaction => {
                self.finish_err(&format!(
                    "Can't remove the certificate: ongoing transaction for the certificate '{path}'"
                ));
            }
        }
    }

    /// `commit ssl cert <file>` (`cli_parse_commit_cert`): install the pending `set`
    /// payload. `Committing <file>` takes one `.` per bind, so an unused entry gets
    /// none. Only the first word is used.
    fn handle_ssl_cert_commit(&mut self, target: &str) {
        let Some(path) = target.split_whitespace().next() else {
            self.finish_err("'commit ssl cert' expects a filename");
            return;
        };
        use alcyon_tls::config::CommitCert;
        match alcyon_tls::config::commit_cert_file(std::path::Path::new(path)) {
            // `cli_io_handler_commit_cert` writes its progress without a severity.
            CommitCert::Committed { dots } => {
                self.finish_raw(&format!("Committing {path}{}\nSuccess!", ".".repeat(dots)));
            }
            CommitCert::Failed(why) => self.finish_raw(&format!("Committing {path}\n{why}.\nFailed!")),
            CommitCert::NoTransaction => {
                self.finish_err(&format!("No ongoing transaction! !\nCan't commit {path}!"));
            }
            CommitCert::OtherTransaction(other) => self.finish_err(&format!(
                "The ongoing transaction is about '{}' but you are trying to set '{path}'\nCan't commit {path}!",
                other.display()
            )),
            CommitCert::Mismatch => self.finish_err(&format!(
                "inconsistencies between private key and certificate loaded '{path}'.\nCan't commit {path}!"
            )),
        }
    }

    /// `abort ssl cert <file>` (`cli_parse_abort_cert`): drop the pending `set`
    /// payload, zeroing its key. Only the first word is used.
    fn handle_ssl_cert_abort(&mut self, target: &str) {
        let Some(path) = target.split_whitespace().next() else {
            self.finish_err("'abort ssl cert' expects a filename");
            return;
        };
        use alcyon_tls::config::AbortCert;
        match alcyon_tls::config::abort_cert_file(std::path::Path::new(path)) {
            AbortCert::Aborted => self.finish_notice(&format!("Transaction aborted for certificate '{path}'!")),
            AbortCert::NoTransaction => self.finish_err("No ongoing transaction!"),
            AbortCert::OtherTransaction(other) => self.finish_err(&format!(
                "The ongoing transaction is about '{}' but you are trying to abort a transaction for '{path}'",
                other.display()
            )),
        }
    }

    /// `set ssl cert <file> <<[pattern]` (`cli_parse_set_cert`): hold the payload as
    /// the file's pending transaction. The marker was already cut off by
    /// `payload_marker`, so the filename is the third word.
    fn handle_set_ssl_cert(&mut self, cmd: &str, payload: &str) {
        let words = cli_words(cmd);
        let Some(path) = words.get(3) else {
            self.finish_err("'set ssl cert' expects a filename and a certificate as a payload");
            return;
        };
        match alcyon_tls::config::set_cert_file(std::path::Path::new(path), payload) {
            alcyon_tls::config::SetCert::Created => {
                self.finish_notice(&format!("Transaction created for certificate {path}!"));
            }
            alcyon_tls::config::SetCert::Updated => {
                self.finish_notice(&format!("Transaction updated for certificate {path}!"));
            }
            alcyon_tls::config::SetCert::NotReferenced => {
                self.finish_err(&format!(
                    "Can't replace a certificate which is not referenced by the configuration!\nCan't update {path}!"
                ));
            }
            alcyon_tls::config::SetCert::OtherTransaction(other) => {
                self.finish_err(&format!(
                    "The ongoing transaction is about '{}' but you are trying to set '{path}'\nCan't update {path}!",
                    other.display()
                ));
            }
            alcyon_tls::config::SetCert::LoadError(e) => {
                self.finish_err(&format!(
                    "unable to load certificate from file '{path}': {e}.\nCan't load the payload\nCan't update {path}!"
                ));
            }
        }
    }

    fn handle_show_ssl_cert(&mut self, target: &str) {
        use alcyon_tls::config::CertStatus;
        let transaction = alcyon_tls::config::cert_transaction();
        if target.is_empty() {
            // The transaction in flight, then a `# filename` header and one line per entry,
            // sorted by path.
            let mut out = String::new();
            if let Some((path, _)) = &transaction {
                out.push_str(&format!("# transaction\n*{}\n", path.display()));
            }
            out.push_str("# filename\n");
            for name in &alcyon_tls::config::cert_file_names() {
                out.push_str(&name.to_string_lossy());
                out.push('\n');
            }
            self.finish_raw(out.trim_end_matches('\n'));
            return;
        }
        // The details of one certificate file, matched against the name used in the config, or
        // of the transaction on it (`*<file>`).
        let entry = match target.strip_prefix('*') {
            Some(name) => transaction.filter(|(p, _)| p == std::path::Path::new(name)).map(|(_, certs)| (None, certs, None)),
            None => alcyon_tls::config::cert_file_entry(std::path::Path::new(target)).map(|(s, certs, chain)| (Some(s), certs, chain)),
        };
        let Some((status, certs, chain_path)) = entry else {
            self.finish_err("Can't display the certificate: Not found or the certificate is a bundle!");
            return;
        };
        let display = target.strip_prefix('*').unwrap_or(target);
        let mut out = format!("Filename: {target}\n");
        if status.is_none_or(|s| s == CertStatus::Used) {
            out.push_str(&format!("Crt filename: {display}\n"));
            out.push_str(&format!("Key filename: {display}\n"));
            out.push_str(&format!("OCSP filename: {display}.ocsp\n"));
            out.push_str(&format!("SCTL filename: {display}.sctl\n"));
        }
        out.push_str("Option: ocsp-update off\n");
        out.push_str("Option: jwt off\n");
        match status {
            None => {
                out.push_str("Status: Uncommitted\n");
                Self::push_cert_details(&mut out, &certs);
            }
            Some(CertStatus::Empty) => {
                // `new` made it and no `commit` filled it: no certificate detail at all.
                out.push_str("Status: Empty\n");
            }
            Some(CertStatus::Unused) => {
                out.push_str("Status: Unused\n");
                Self::push_cert_details(&mut out, &certs);
            }
            Some(CertStatus::Used) => {
                // The certificate is loaded and bound to a listener, and no transaction
                // or `jwt` option is in effect: it is `Used` (see `show_cert_detail`
                // in the HAProxy source).
                out.push_str("Status: Used\n");
                // `Chain Filename:` is printed before `Serial:`, only when an external
                // issuer file (`issuers-chain-path`) supplied the chain.
                if let Some(chain_path) = &chain_path {
                    out.push_str(&format!("Chain Filename: {}\n", chain_path.display()));
                }
                Self::push_cert_details(&mut out, &certs);
            }
        }
        out.push_str("OCSP Response Key: ");
        self.finish_raw(&out.trim_end_matches('\n'));
    }

    /// The certificate detail lines of one entry: the leaf's full detail, then one
    /// `Chain Subject`/`Chain Issuer` pair per certificate after it.
    fn push_cert_details(out: &mut String, certs: &[rustls24::pki_types::CertificateDer<'static>]) {
        for (idx, cert) in certs.iter().enumerate() {
            if idx == 0 {
                out.push_str(&Self::cert_detail_lines(cert.as_ref()));
            } else if let Some(c) = alcyon_tls::x509::Cert::parse(cert.as_ref()) {
                out.push_str(&format!("Chain Subject: {}\n", alcyon_tls::x509::dn_oneline(c.subject).map(|v| String::from_utf8_lossy(&v).into_owned()).unwrap_or_default()));
                out.push_str(&format!("Chain Issuer: {}\n", alcyon_tls::x509::dn_oneline(c.issuer).map(|v| String::from_utf8_lossy(&v).into_owned()).unwrap_or_default()));
            }
        }
    }

    /// `new`, `commit`, `abort` and `del` of a CA or CRL file (`cli_parse_new_cafile`,
    /// `cli_parse_commit_cafile`, ... and their CRL twins in `src/ssl_ckch.c`).
    fn handle_ssl_store(&mut self, verb: &str, kind: Kind, path: Option<&str>) {
        let (word, name) = ssl_store_names(kind);
        let Some(path) = path else {
            self.finish_err(&match verb {
                "del" => format!("'del ssl {word}' expects a {name} file name"),
                // One function for both kinds, with one text.
                "commit" => "'commit ssl ca-file' expects a filename".to_string(),
                _ => format!("'{verb} ssl {word}' expects a filename"),
            });
            return;
        };
        match verb {
            "new" if ca_store::create(path, kind) => self.finish_notice(&format!("New {name} file created '{path}'!")),
            "new" => self.finish_err(&format!("{name} file '{path}' already exists!")),
            "commit" => match ca_store::commit(path, kind) {
                // `cli_io_handler_commit_cafile_crlfile` writes its progress without a severity.
                Commit::Done(dots) => self.finish_raw(&format!("Committing {path}{}\nSuccess!", ".".repeat(dots))),
                Commit::Failed(why) => self.finish_raw(&format!("Committing {path}\n{why}\nFailed!")),
                Commit::NoTransaction => self.finish_err(&format!("No ongoing transaction! !\nCan't commit {path}!")),
                Commit::Other(other) => self.finish_err(&format!(
                    "The ongoing transaction is about '{}' but you are trying to set '{path}'\nCan't commit {path}!",
                    other.display()
                )),
            },
            "abort" => match ca_store::abort(path, kind) {
                Abort::Done => self.finish_notice(&format!("Transaction aborted for certificate '{path}'!")),
                Abort::NoTransaction => self.finish_err("No ongoing transaction!"),
                Abort::Other(other) => self.finish_err(&format!(
                    "The ongoing transaction is about '{}' but you are trying to abort a transaction for '{path}'",
                    other.display()
                )),
            },
            _ => {
                let why = match ca_store::delete(path, kind) {
                    Del::Done => return self.finish_notice(&format!("{name} file '{path}' deleted!")),
                    Del::Transaction => format!("ongoing transaction for the {name} file '{path}'"),
                    Del::NotFound => format!("{name} file '{path}' doesn't exist!"),
                    Del::CaFile => "'del ssl crl-file' does not work on CA files!".to_string(),
                    Del::InUse => format!("{name} file '{path}' in use, can't be deleted!"),
                };
                self.finish_err(&format!("Can't remove the {name} file: {why}"));
            }
        }
    }

    /// `set` or `add` of a CA or CRL file, whose payload is held until its `commit`
    /// (`cli_parse_set_cafile`, `cli_parse_set_crlfile`).
    fn handle_ssl_store_set(&mut self, cmd: &str, payload: Option<&str>) {
        let words = cli_words(cmd);
        let (append, kind) = (words[0] == "add", if words[2] == "crl-file" { Kind::Crl } else { Kind::Ca });
        let (word, name) = ssl_store_names(kind);
        let (Some(path), Some(payload)) = (words.get(3), payload) else {
            self.finish_err(&format!("'set ssl {word}' expects a filename and {name}s as a payload"));
            return;
        };
        let why = match ca_store::set(path, kind, payload, append) {
            Set::Created => return self.finish_notice(&format!("transaction created for {name} {path}!")),
            Set::Updated => return self.finish_notice(&format!("transaction updated for {name} {path}!")),
            Set::NotReferenced => format!("Can't replace a {name} file which is not referenced by the configuration!"),
            Set::Other(other) => format!("The ongoing transaction is about '{}' but you are trying to set '{path}'", other.display()),
            Set::Invalid => "Invalid payload".to_string(),
        };
        self.finish_err(&format!("{why}\nCan't update {path}!"));
    }

    /// The names a `show ssl ca-file` or `show ssl crl-file` starts with: the transaction, then
    /// the files, each written by `line`.
    fn ssl_store_list(kind: Kind, line: impl Fn(&std::path::Path, usize) -> String) -> String {
        let mut out = String::new();
        if let Some((path, content)) = ca_store::transaction(kind) {
            out.push_str(&format!("# transaction\n*{}", line(&path, content.certs.len())));
        }
        out.push_str("# filename\n");
        out.extend(ca_store::names(kind).iter().map(|(path, certs)| line(path, *certs)));
        out
    }

    /// The file a `show` names, or with a `*` the transaction on it: its content and its status.
    fn ssl_store_shown(file: &str, kind: Kind) -> Option<(std::sync::Arc<ca_store::CaFile>, &'static str)> {
        if let Some(path) = file.strip_prefix('*') {
            let (_, content) = ca_store::transaction(kind).filter(|(p, _)| p == std::path::Path::new(path))?;
            return Some((content, "Uncommitted"));
        }
        let (content, used) = ca_store::file(std::path::Path::new(file), kind)?;
        let status = match (used, *content == ca_store::CaFile::default()) {
            (true, _) => "Used",
            (false, true) => "Empty",
            (false, false) => "Unused",
        };
        Some((content, status))
    }

    /// `show ssl ca-file` lists the CA files of the process, and `show ssl ca-file
    /// <file>[:<index>]` prints the certificates of one (`cli_io_handler_show_cafile`,
    /// `cli_io_handler_show_cafile_detail`).
    ///
    /// The header (`Filename:`/`Status:`) is only sent once a certificate is displayed: the
    /// reference handler appends it to a buffer and only flushes it after the first certificate
    /// (`applet_putchk`), so an empty store or an index past the end yields an empty answer.
    fn handle_show_ssl_cafile(&mut self, target: &str) {
        if target.is_empty() {
            // `@system-ca` comes last. The oracle loads the system store from the default
            // certificate directory, which in this environment has no certificates, so it is
            // always reported as 0.
            let list = Self::ssl_store_list(Kind::Ca, |path, certs| format!("{} - {certs} certificate(s)\n", path.display()));
            self.finish_raw(&(list + "@system-ca - 0 certificate(s)"));
            return;
        }

        // An optional `:index` selects a single certificate (1-based, in display order). The
        // index is validated before the file is looked up, and the error names the full target.
        let (file, index) = match target.split_once(':') {
            Some((f, idx)) => match idx.parse::<usize>() {
                Ok(v) if v > 0 => (f, Some(v)),
                _ => {
                    self.finish_err(&format!("wrong CA index after colons in '{target}'!"));
                    return;
                }
            },
            None => (target, None),
        };

        // The special system-CAs entry: it has no certificates, so its detail is empty.
        if file == "@system-ca" {
            self.finish_raw("");
            return;
        }
        let Some((content, status)) = Self::ssl_store_shown(file, Kind::Ca) else {
            self.finish_err("Can't display the CA file : Not found!");
            return;
        };
        let mut out = String::new();
        for (n, cert) in (1..).zip(&content.certs).filter(|(n, _)| index.is_none_or(|i| i == *n)) {
            if out.is_empty() {
                out = format!("Filename: {file}\nStatus: {status}\n");
            }
            out.push_str(&format!(" \nCertificate #{n}:\n{}", Self::cert_detail_lines(cert.as_ref())));
        }
        self.finish_raw(out.trim_end_matches('\n'));
    }

    /// `show ssl crl-file` lists the CRL files of the process, and `show ssl crl-file
    /// <file>[:<index>]` prints the lists of one (`show_crl_detail`).
    fn handle_show_ssl_crlfile(&mut self, target: &str) {
        use alcyon_tls::x509;
        use std::fmt::Write as _;
        if target.is_empty() {
            self.finish_raw(&Self::ssl_store_list(Kind::Crl, |path, _| format!("{}\n", path.display())));
            return;
        }
        let (file, index) = match target.split_once(':') {
            Some((file, index)) => match index.parse::<usize>() {
                Ok(i) if i > 0 => (file, Some(i)),
                _ => return self.finish_err(&format!("wrong CRL index after colons in '{target}'!")),
            },
            None => (target, None),
        };
        let Some((content, status)) = Self::ssl_store_shown(file, Kind::Crl) else {
            return self.finish_err("Can't display the CRL file : Not found!");
        };
        let mut out = format!("Filename: {file}\nStatus: {status}\n");
        let date = |t| x509::asn1_time_text(t).unwrap_or_else(|| "Bad time value".into());
        for (n, der) in (1..).zip(&content.crls).filter(|(n, _)| index.is_none_or(|i| i == *n)) {
            let _ = writeln!(out, " \nCertificate Revocation List #{n}:");
            let Some(crl) = x509::Crl::parse(der.as_ref()) else { continue };
            let issuer = x509::dn_oneline(crl.issuer).unwrap_or_default();
            let _ = writeln!(out, "Version {}\nSignature Algorithm: {}", u16::from(crl.version) + 1, x509::sig_alg_long_name(crl.sig_oid));
            let _ = writeln!(out, "Issuer: {}\nLast Update: {}", String::from_utf8_lossy(&issuer), date(crl.last_update));
            let _ = writeln!(out, "Next Update: {}", crl.next_update.map(date).unwrap_or_default());
            out.push_str(if crl.revoked.is_empty() { "No Revoked Certificates.\n" } else { "Revoked Certificates:\n" });
            for (serial, at) in &crl.revoked {
                let _ = writeln!(out, "    Serial Number: {}\n        Revocation Date: {}", x509::serial_hex(serial), date(*at));
            }
        }
        self.finish_raw(&out);
    }

    /// One connection as `dump_quic_oneline` prints it: `%p[%02u]/%-.12s ` padded to 36
    /// columns, the state, `%9llu %6llu %6llu`, the two addresses `%15s:%-5s`, the CIDs. The
    /// columns Alcyon has no value for (bytes and packets in flight, both CIDs) print `-`.
    fn quic_line(s: &QuicSnap, fe: &str) -> String {
        let mut id = [0u8; 8];
        for (d, b) in id.iter_mut().zip(s.id.as_bytes()) {
            *d = *b;
        }
        let head = format!("0x{:x}[{:02}]/{} ", u64::from_be_bytes(id), s.worker, fe.chars().take(12).collect::<String>());
        let state = match s.phase {
            alcyon_quic::ConnPhase::Handshake => "HDSHK",
            alcyon_quic::ConnPhase::Established => "ESTAB",
            alcyon_quic::ConnPhase::Closing => "CLOSE",
        };
        format!(
            "{head:<36}{state}   {:>9} {:>6} {:>6}   {:>15}:{:<5}   {:>15}:{:<5} - -\n",
            "-",
            "-",
            s.lost_packets,
            s.local.ip(),
            s.local.port(),
            s.peer.ip(),
            s.peer.port(),
        )
    }

    /// T569: one connection for `show quic alcyon-acks`: the head as [`Self::quic_line`], the state,
    /// the ack-eliciting packets sent, the ACK-only packets received, those per 1000 sent, the
    /// Ack-Eliciting Threshold the peer acknowledged (`-`: none, it is never judged) and the
    /// ACK-only packets that threshold does not explain (`-` likewise).
    fn quic_acks_line(s: &QuicSnap, fe: &str) -> String {
        // The head (padded to 36 columns, never longer: 35 at most) and the state with its
        // three blanks, as the one-line form prints them.
        let one = Self::quic_line(s, fe);
        let lead = one.get(..44).unwrap_or(&one);
        let a = &s.acks;
        let ratio = if a.ack_eliciting_sent == 0 { "-".to_string() } else { (a.ack_only_received.saturating_mul(1000) / a.ack_eliciting_sent).to_string() };
        let (thr, excess) = match a.ack_frequency_threshold {
            Some(t) => (t.to_string(), a.ack_frequency_excess.to_string()),
            None => ("-".to_string(), "-".to_string()),
        };
        format!("{lead}{:>13} {:>13} {:>8} {:>8} {:>11}\n", a.ack_eliciting_sent, a.ack_only_received, ratio, thr, excess)
    }

    /// The two waits of `del backend`: the workers' counts, then their reads of the table without
    /// the backend. `true` once answered.
    fn resume_del_backend(&mut self, counts: Arc<Gather<u64>>, published: Option<Arc<Gather<u64>>>, be: usize, mut guard: RetireGuard, ctx: &mut AppletContext) -> bool {
        if let Some(published) = published {
            // The table without the backend is out: every worker reads it.
            if published.take().is_none() {
                self.pending = Some(Pending::DelBackend { counts, published: Some(published), be, guard });
                return false;
            }
            guard.disarm();
            self.finish_msg("Backend deleted.");
            return true;
        }
        let Some(held) = counts.take() else {
            self.pending = Some(Pending::DelBackend { counts, published: None, be, guard });
            return false;
        };
        if held.iter().sum::<u64>() != 0 {
            // The backend is back exactly as it was before the door: `guard` restores it.
            self.finish_err("Backend still has attached streams on it.");
            return true;
        }
        // The line where the delete reaches the data path: from the epoch this table
        // carries, `Table::route` and `slot_by_name` of every worker miss the backend.
        let next = Arc::new(ctx.proxies.table().remove(be));
        let published = crate::table::publish(ctx.mailboxes, &next, ctx.worker_id, ctx.task);
        guard.published(&published);
        self.pending = Some(Pending::DelBackend { counts, published: Some(published), be, guard });
        false
    }

    /// Answers the command waiting for the workers once all have replied; `false` while it
    /// still waits.
    fn resume_pending(&mut self, p: Pending, ctx: &mut AppletContext) -> bool {
        match p {
            Pending::Shut(g, by_id) => {
                let Some(counts) = g.take() else {
                    self.pending = Some(Pending::Shut(g, by_id));
                    return false;
                };
                let hit = counts.iter().sum::<usize>() > 0;
                self.finish_err(if by_id && !hit { "No such session (use 'show sess')." } else { "" });
                true
            }
            Pending::DynCookie { published, guard } => {
                if published.take().is_none() {
                    self.pending = Some(Pending::DynCookie { published, guard });
                    return false;
                }
                self.finish_msg("");
                true
            }
            Pending::FrontendControl(g) => {
                let Some(_) = g.take() else {
                    self.pending = Some(Pending::FrontendControl(g));
                    return false;
                };
                self.finish_msg("");
                true
            }
            Pending::Quic(g, filter) => {
                let Some(per_worker) = g.take() else {
                    self.pending = Some(Pending::Quic(g, filter));
                    return false;
                };
                let QuicShow { filter, acks, per_fe } = filter;
                if per_fe {
                    self.out_buf.extend_from_slice(SHOW_QUIC_ACKS_FE_HEADER.as_bytes());
                    // Per frontend: the live connections' counts, then the ended ones'.
                    let mut rows: Vec<(usize, u64, u64, u64, u64)> =
                        crate::stats::fe_ack_totals_all().into_iter().map(|(i, s, o, x)| (i, 0, s, o, x)).collect();
                    for snap in per_worker.iter().flatten().filter(|s| s.phase != alcyon_quic::ConnPhase::Closing) {
                        // Every listener with a frontend registered its row when it bound.
                        let Some(r) = rows.iter_mut().find(|r| Some(r.0) == snap.fe) else { continue };
                        r.1 += 1;
                        r.2 += snap.acks.ack_eliciting_sent;
                        r.3 += snap.acks.ack_only_received;
                        r.4 += snap.acks.ack_frequency_excess;
                    }
                    rows.sort_by_key(|r| r.0);
                    for (fe, conns, sent, only, excess) in rows {
                        let name = ctx.proxies.get(fe).map_or("UNKNOWN", |p| p.name.as_str());
                        let ratio = if sent == 0 { "-".to_string() } else { (only.saturating_mul(1000) / sent).to_string() };
                        self.out_buf.extend_from_slice(format!("{name:<24} {conns:>5} {sent:>13} {only:>13} {ratio:>8} {excess:>11}\n").as_bytes());
                    }
                    self.finish_msg("");
                    return true;
                }
                self.out_buf.extend_from_slice(if acks { SHOW_QUIC_ACKS_HEADER } else { SHOW_QUIC_HEADER }.as_bytes());
                // Backend connections do not exist (no `quic4@` server), and closing ones are
                // only those quinn-proto still holds.
                for snap in per_worker.iter().flatten() {
                    let closing = snap.phase == alcyon_quic::ConnPhase::Closing;
                    let wanted = match filter {
                        QuicFilter::Active => !closing,
                        QuicFilter::All => true,
                        QuicFilter::Closing => closing,
                        QuicFilter::Backend => false,
                    };
                    if wanted {
                        let fe = snap.fe.and_then(|f| ctx.proxies.get(f)).map_or("UNKNOWN", |p| p.name.as_str());
                        let line = if acks { Self::quic_acks_line(snap, fe) } else { Self::quic_line(snap, fe) };
                        self.out_buf.extend_from_slice(line.as_bytes());
                    }
                }
                self.finish_msg("");
                true
            }
            Pending::Sess(g, opts) => {
                let Some(per_worker) = g.take() else {
                    self.pending = Some(Pending::Sess(g, opts));
                    return false;
                };
                let now = Instant::now();
                for snap in per_worker.iter().flatten() {
                    if opts.fe.is_some_and(|f| snap.fe != Some(f))
                        || opts.be.is_some_and(|b| snap.be != Some(b))
                        || opts.srv.is_some_and(|(b, s)| snap.be != Some(b) || snap.srv != Some(s))
                    {
                        continue;
                    }
                    let line = Self::sess_line(snap, &opts, ctx, now, self.anon_key);
                    self.out_buf.extend_from_slice(line.as_bytes());
                }
                self.finish_msg("");
                true
            }
            Pending::PurgeAll { counts, published, be, srv, prev, mut guard, removed, scheduled, skipped, remaining } => {
                if let Some(published) = published {
                    if published.take().is_none() {
                        self.pending = Some(Pending::PurgeAll { counts, published: Some(published), be, srv, prev, guard, removed, scheduled, skipped, remaining });
                        return false;
                    }
                    guard.disarm();
                    self.finish_msg(&format!("Servers backend iteration performed: {removed} removed, {scheduled} scheduled, {skipped} skipped."));
                    return true;
                }
                let Some(held) = counts.take() else {
                    self.pending = Some(Pending::PurgeAll { counts, published: None, be, srv, prev, guard, removed, scheduled, skipped, remaining });
                    return false;
                };
                if !ctx.proxies[be].srv_set().still_used(srv, &held) {
                    if let Some(ci) = ctx.check_index.remove(be, srv, ctx.checks) {
                        if let Some(c) = ctx.checks.get_mut(ci) {
                            c.enabled = false;
                            c.last_status_code = "RETIRED";
                        }
                        if let Some(ops) = ctx.pending_check_ops.as_deref_mut() {
                            ops.push(PendingCheckOp::RetireCheck(ci));
                        }
                    } else {
                        for (ci, c) in ctx.checks.iter_mut().enumerate() {
                            if c.proxy() == be && c.server() == srv {
                                c.enabled = false;
                                c.last_status_code = "RETIRED";
                                if let Some(ops) = ctx.pending_check_ops.as_deref_mut() {
                                    ops.push(PendingCheckOp::RetireCheck(ci));
                                }
                            }
                        }
                    }
                    if let Some(ai) = ctx.agent_index.remove(be, srv, ctx.agent_checks) {
                        if let Some(a) = ctx.agent_checks.get_mut(ai) {
                            a.enabled = false;
                            a.last_status_code = "RETIRED";
                        }
                        if let Some(ops) = ctx.pending_check_ops.as_deref_mut() {
                            ops.push(PendingCheckOp::RetireAgent(ai));
                        }
                    }
                    let mut next_px = ctx.proxies[be].clone();
                    if let Some(g) = next_px.ids.srv.server_guid(srv) {
                        ctx.proxies
                            .table()
                            .guids()
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .remove(g);
                    }
                    next_px.srv_set_mut().remove(srv);
                    let next = Arc::new(ctx.proxies.table().replace(be, next_px));
                    // The context moves to the new table: the remaining servers are deleted
                    // from it, and the test/worker sees the same state the workers will.
                    *ctx.proxies = crate::engine::Proxies::from_table(Arc::clone(&next));
                    let published = crate::table::publish(ctx.mailboxes, &next, ctx.worker_id, ctx.task);
                    guard.published(&published);
                    guard.disarm();
                    return self.purge_next(ctx, Some(published), PurgeAll { be, guard, removed, scheduled, skipped, remaining });
                }
                // In use after all: `purge` leaves it to the task, as the servers in use from
                // the start.
                Self::reopen(ctx, be, srv, prev, true);
                guard.disarm();
                self.purge_next(ctx, None, PurgeAll { be, guard, removed: removed.saturating_sub(1), scheduled: scheduled + 1, skipped, remaining })
            }
            Pending::Retire { counts, published, be, srv, prev, mut guard, purge } => {
                if let Some(published) = published {
                    if published.take().is_none() {
                        self.pending = Some(Pending::Retire { counts, published: Some(published), be, srv, prev, guard, purge });
                        return false;
                    }
                    guard.disarm();
                    self.finish_msg("Server deleted.");
                    return true;
                }
                let Some(held) = counts.take() else {
                    self.pending = Some(Pending::Retire { counts, published: None, be, srv, prev, guard, purge });
                    return false;
                };
                if !ctx.proxies[be].srv_set().still_used(srv, &held) {
                    if let Some(ci) = ctx.check_index.remove(be, srv, ctx.checks) {
                        if let Some(c) = ctx.checks.get_mut(ci) {
                            c.enabled = false;
                            c.last_status_code = "RETIRED";
                        }
                        if let Some(ops) = ctx.pending_check_ops.as_deref_mut() {
                            ops.push(PendingCheckOp::RetireCheck(ci));
                        }
                    } else {
                        for (ci, c) in ctx.checks.iter_mut().enumerate() {
                            if c.proxy() == be && c.server() == srv {
                                c.enabled = false;
                                c.last_status_code = "RETIRED";
                                if let Some(ops) = ctx.pending_check_ops.as_deref_mut() {
                                    ops.push(PendingCheckOp::RetireCheck(ci));
                                }
                            }
                        }
                    }
                    if let Some(ai) = ctx.agent_index.remove(be, srv, ctx.agent_checks) {
                        if let Some(a) = ctx.agent_checks.get_mut(ai) {
                            a.enabled = false;
                            a.last_status_code = "RETIRED";
                        }
                        if let Some(ops) = ctx.pending_check_ops.as_deref_mut() {
                            ops.push(PendingCheckOp::RetireAgent(ai));
                        }
                    }
                    let mut next_px = ctx.proxies[be].clone();
                    if let Some(g) = next_px.ids.srv.server_guid(srv) {
                        ctx.proxies
                            .table()
                            .guids()
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .remove(g);
                    }
                    next_px.srv_set_mut().remove(srv);
                    let next = Arc::new(ctx.proxies.table().replace(be, next_px));
                    // Disarm before publish so a disconnect mid-publish does not restore `prev`;
                    // `guard` stays held until the gather replies, keeping slots safe for P1 re-use.
                    guard.disarm();
                    let published = crate::table::publish(ctx.mailboxes, &next, ctx.worker_id, ctx.task);
                    guard.published(&published);
                    ctx.proxies[be].chash.changed();
                    self.pending = Some(Pending::Retire { counts, published: Some(published), be, srv, prev, guard, purge });
                    return false;
                }
                // C4: the server is back exactly as it was before the door.
                Self::reopen(ctx, be, srv, prev, purge);
                guard.disarm();
                if purge {
                    self.finish_msg("Server scheduled for purge.");
                    return true;
                }
                self.finish_err("Server still has connections attached to it, cannot remove it.");
                true
            }
            Pending::AddServer { published, mut guard, be, srv, resolved_check } => {
                if published.take().is_none() {
                    self.pending = Some(Pending::AddServer { published, guard, be, srv, resolved_check });
                    return false;
                }
                if ctx.worker_id == 0 {
                    if let Some(px) = ctx.proxies.get(be) {
                        if let Some(check_cfg) = px.srv_set().check_config(srv).cloned() {
                            let idx = crate::engine::spawn_dynamic_check(
                                px,
                                be,
                                srv,
                                check_cfg,
                                resolved_check,
                                ctx.checks,
                                ctx.check_index,
                                ctx.now,
                            );
                            if let Some(ops) = ctx.pending_check_ops.as_deref_mut() {
                                ops.push(PendingCheckOp::SpawnCheck(idx));
                            }
                        }
                        if let Some(agent_cfg) = px.server_agent_config(srv).filter(|a| a.enabled).cloned() {
                            let idx = crate::engine::spawn_dynamic_agent(
                                px,
                                be,
                                srv,
                                agent_cfg,
                                ctx.agent_checks,
                                ctx.agent_index,
                                ctx.now,
                            );
                            if let Some(ops) = ctx.pending_check_ops.as_deref_mut() {
                                ops.push(PendingCheckOp::SpawnAgent(idx));
                            }
                        }
                    }
                }
                guard.disarm();
                self.finish_msg("New server registered.");
                true
            }
            Pending::AddBackend { published, mut guard, notice } => {
                if published.take().is_none() {
                    self.pending = Some(Pending::AddBackend { published, guard, notice });
                    return false;
                }
                guard.disarm();
                self.finish_msg(&notice);
                true
            }
            Pending::DelBackend { counts, published, be, guard } => self.resume_del_backend(counts, published, be, guard, ctx),
            Pending::Wait(cmd) => {
                // The change guard was released: the command runs again, and parks again if
                // another one took the guard first.
                self.execute_command(&cmd, ctx);
                self.pending.is_none()
            }
            Pending::WaitFor { start, deadline, next, msg, condition, uninterruptible, kill } => {
                // `kill unintr` ended this job (`cli_io_handler_wait`'s KILLED check).
                if kill.load(std::sync::atomic::Ordering::Relaxed) {
                    unregister_unintr(&kill);
                    self.finish_msg("Killed.");
                    return true;
                }
                // The client shut its side while the wait was parked: HAProxy's `Interrupted.`
                // with the last check's reason. An uninterruptible wait keeps going.
                if self.read_shut && !uninterruptible {
                    unregister_unintr(&kill);
                    self.finish_err(&format!("Interrupted. {}", msg));
                    return true;
                }
                match self.wait_check(ctx, &condition) {
                    WaitResult::Done => {
                        unregister_unintr(&kill);
                        self.finish_msg("Done.");
                        true
                    }
                    WaitResult::Fail(msg) => {
                        unregister_unintr(&kill);
                        self.finish_err(&format!("Failed. {}", msg));
                        true
                    }
                    WaitResult::Wait(msg) => {
                        // The condition still holds. Once the deadline is reached a bare
                        // `wait <duration>` succeeds, a condition that never became true does
                        // not; before it, the next check is due on the backoff. A wake before
                        // `next` (the client's data) keeps the check already due.
                        if deadline.is_expired(ctx.now) {
                            unregister_unintr(&kill);
                            if matches!(condition, WaitCondition::None) {
                                self.finish_msg("Done.");
                            } else {
                                self.finish_err(&format!("Wait delay expired. {}", msg));
                            }
                            true
                        } else {
                            let next = if next.is_expired(ctx.now) { wait_next(start, deadline, ctx.now) } else { next };
                            self.pending = Some(Pending::WaitFor { start, deadline, next, msg, condition, uninterruptible, kill });
                            false
                        }
                    }
                }
            }
        }
    }

    /// One stream as HAProxy's `show sess` prints it. The fields Alcyon has no value for --
    /// `ts`, `epoch`, `calls`, `rate`, `cpu`, `lat`, the channel and stream-connector flag
    /// words and analysers, `ax`, the server side's `wex` -- are printed in their place with a neutral value.
    fn sess_line(s: &SessSnap, opts: &SessOpts, ctx: &AppletContext, now: Instant, anon_key: u32) -> String {
        // A name that resolves is hashed under `set anon`; the placeholder for a missing one
        // (`<NONE>`, `<none>`) never is.
        let anon = |n: Option<&str>, none: &str| match n {
            Some(n) if anon_key != 0 => hash_anon(anon_key, n),
            n => n.unwrap_or(none).to_string(),
        };
        let name = |i: Option<usize>, none: &str| anon(i.and_then(|i| ctx.proxies.get(i)).map(|p| p.name.as_str()), none);
        let srv = anon(
            s.srv.and_then(|sv| s.be.and_then(|b| ctx.proxies.get(b)).and_then(|p| p.srv_set().at(sv))).map(|s| s.name()),
            "<none>",
        );
        // `addr_to_str` (src/tools.c): the address text, no brackets for IPv6, hashed with the
        // CLI's key; the port is printed in clear.
        let src = s.src.map_or_else(|| format!("unix:{}", s.so_id.max(1)), |a| {
            let addr = a.ip().to_string();
            let addr = if anon_key != 0 { hash_anon(anon_key, &addr) } else { addr };
            format!("{addr}:{}", a.port())
        });
        let age = i64::try_from(now.saturating_duration_since(s.since).as_secs()).unwrap_or(i64::MAX);
        let scb_state = if s.srv_fd >= 0 || s.fe.is_none() { 8 } else { 0 };
        // The CLI's own stream has no frontend: HAProxy names it after its `GLOBAL` proxy, hashed too.
        let fe = anon(Some(s.fe.and_then(|i| ctx.proxies.get(i)).map_or("GLOBAL", |p| p.name.as_str())), "");
        let be = name(s.be, "<NONE>");
        let mut l = format!(
            "0x{:x}: proto={} src={src} fe={} be={} srv={srv} ts=00 epoch=0 age={} calls=0 rate=0 cpu=0 lat=0 \
             rq[f=000000h,i={},an=00h,ax=] rp[f=000000h,i={},an=00h,ax=] \
             scf=[8,0h,fd=1/{},rex={},wex={}] scb=[{scb_state},0h,fd=1/{},rex={},wex=] exp={} rc={} c_exp={}",
            s.id,
            s.proto,
            fe,
            be,
            crate::mailbox::human_time(age),
            s.req_in,
            s.rep_in,
            s.cli_fd,
            sess_timer(s.cli_rex),
            sess_timer(s.cli_wex),
            s.srv_fd,
            sess_timer(s.srv_rex),
            sess_timer(s.exp),
            s.retries,
            sess_timer(s.c_exp),
        );
        if opts.uri {
            if let Some(u) = &s.uri {
                let _ = write!(l, " uri=\"{u}\"");
            }
        }
        l.push('\n');
        l
    }

    /// `clear counters [all | server <be>/<sv> [force] | <anything>]` (`cli_parse_clear_counters`,
    /// `src/stats.c`; measured on HAProxy 3.5-dev8-885761-29): `all` resets every counter of
    /// every proxy, `server` those of one server, and anything else -- no word, or one that is
    /// neither, there is no per-proxy form -- only the maxima of every proxy.
    fn handle_clear_counters(&mut self, rest: &str, ctx: &mut AppletContext) {
        let first = rest.split_whitespace().next();
        if first == Some("server") {
            let rest = rest["server".len()..].trim();
            let rest = rest.strip_suffix(" force").unwrap_or(rest).trim();
            let Some((px_name, sv_name)) = rest.split_once('/') else {
                self.finish_err("Require 'backend/server'.");
                return;
            };
            let mut found_px = false;
            let mut found = None;
            for (p_idx, p) in ctx.proxies.iter().enumerate() {
                if p.name == px_name {
                    found_px = true;
                    if let Some(s_idx) = p.srv_set().find(sv_name).map(|s| s.index()) {
                        found = Some((p_idx, s_idx));
                        break;
                    }
                }
            }
            if !found_px {
                self.finish_err("No such backend.");
            } else if let Some((p_idx, s_idx)) = found {
                crate::engine::clear_server_counters(&ctx.proxies[p_idx], s_idx);
                self.finish_notice("Server counters cleared.");
            } else {
                self.finish_err("No such server.");
            }
            return;
        } else if first == Some("all") {
            crate::engine::clear_proxy_counters(ctx.proxies, None);
            crate::engine::clear_rate_maxima();
            crate::stats::SSL_MAX.store(0, std::sync::atomic::Ordering::Relaxed); // T320
            self.finish_msg("");
            return;
        } else {
            crate::engine::clear_proxy_maxima(ctx.proxies);
            crate::engine::clear_rate_maxima();
            crate::stats::SSL_MAX.store(0, std::sync::atomic::Ordering::Relaxed); // T320
            self.finish_msg("");
            return;
        }
    }

    fn handle_set_agent_enabled(&mut self, target: &str, enabled: bool, ctx: &mut AppletContext) {
        let Some((px_name, sv_name)) = target.split_once('/').filter(|(p, s)| !p.is_empty() && !s.is_empty()) else {
            self.finish_err("Require 'backend/server'.");
            return;
        };
        let Some((p_idx, px)) = ctx.proxies.iter().enumerate().find(|(_, p)| p.has_backend && p.name == px_name) else {
            self.finish_err("No such backend.");
            return;
        };
        let Some(sv) = px.srv_set().find(sv_name) else {
            self.finish_err("No such server.");
            return;
        };
        let s_idx = sv.index();
        if !px.server_agent_config(s_idx).is_some_and(|a| a.enabled) {
            if enabled {
                self.finish_err("Agent was not configured on this server, cannot enable.");
            } else {
                self.finish_msg("");
            }
            return;
        }
        if let Some(idx) = ctx.agent_index.get(p_idx, s_idx, ctx.agent_checks) {
            if let Some(agent) = ctx.agent_checks.get_mut(idx) {
                agent.enabled = enabled;
                if enabled {
                    agent.next_check = ctx.now;
                    if let Some(tu) = ctx.timer_updates.as_deref_mut() {
                        tu.push((agent.task, ctx.now));
                    }
                }
                crate::track::publish_agent_view(px, agent);
            }
        }
        self.finish_msg("");
    }

    /// `enable health` and `disable health` (`cli_parse_enable_health`, src/server.c). Words
    /// after the server are ignored.
    fn handle_set_health_enabled(&mut self, args: &str, enabled: bool, ctx: &mut AppletContext) {
        let (p, s) = match Self::find_server(args.split_whitespace().next().unwrap_or(""), ctx) {
            Ok(found) => found,
            Err(e) => return self.finish_err(e),
        };
        // Without a check there is nothing to stop, and nothing to start.
        if !crate::track::set_check_enabled(ctx.proxies, ctx.checks, p, s, enabled, ctx.now) && enabled {
            return self.finish_err("Health check was not configured on this server, cannot enable.");
        }
        if enabled {
            if let Some(check) = ctx.check_index.get(p, s, ctx.checks).and_then(|ci| ctx.checks.get(ci)) {
                if check.task != TaskRef::NONE {
                    if let Some(tu) = ctx.timer_updates.as_deref_mut() {
                        tu.push((check.task, ctx.now));
                    }
                }
            }
        }
        self.finish_msg("");
    }

    /// `set severity-output <fmt>` (`cli_parse_set_severity_output`, src/cli.c): whether this
    /// session prefixes the feedback of its commands with the syslog severity. A missing or
    /// invalid `<fmt>` leaves the setting unchanged and answers with an error.
    fn handle_set_severity_output(&mut self, cmd: &str) {
        let Some(fmt) = cmd.split_whitespace().nth(2) else {
            self.finish_err("one of 'none', 'number', 'string' is a required argument");
            return;
        };
        match fmt {
            "none" => self.severity_output = None,
            "number" => self.severity_output = Some(SeverityOutput::Number),
            "string" => self.severity_output = Some(SeverityOutput::String),
            _ => {
                self.finish_err("one of 'none', 'number', 'string' is a required argument");
                return;
            }
        }
        // A successful command has no feedback message: just the command separator.
        self.finish_msg("");
    }

    /// `show http-hardening [<name>]` lists the profiles (`<name> (implicit)` for the three
    /// implicit ones, `<name>` otherwise), or dumps one profile's rows. The rows come from the
    /// in-memory registry, which `set http-hardening` mutates.
    fn handle_show_http_hardening(&mut self, rest: &str) {
        let registry = crate::http_hardening::registry().unwrap_or_default();
        // HAProxy ignores extra arguments to `show http-hardening` (it shows the profile
        // named by the first token).
        let arg = rest.split_whitespace().next().unwrap_or("");
        if arg.is_empty() {
            let mut out = String::new();
            // The implicit profiles no section redefined come first, in their own order,
            // then the configured ones by name (`cli_io_handler_show_http_hardening`).
            let is_implicit = |e: &crate::http_hardening::ProfileEntry| e.implicit.load(std::sync::atomic::Ordering::Relaxed);
            let mut configured: Vec<_> = registry.iter().filter(|e| !is_implicit(e)).collect();
            configured.sort_by(|a, b| a.name.cmp(&b.name));
            let by_name = registry.iter().filter(|e| is_implicit(e)).chain(configured);
            for e in by_name {
                out.push_str(&e.name);
                if e.implicit.load(std::sync::atomic::Ordering::Relaxed) {
                    out.push_str(" (implicit)");
                }
                out.push('\n');
            }
            self.finish_raw(&out);
            return;
        }
        let Some(idx) = registry.iter().position(|e| e.name == arg) else {
            self.finish_err("Unknown http-hardening profile.");
            return;
        };
        let rows = crate::http_hardening::options_at(idx as u32);
        let mut out = String::new();
        for (number, name, dir, on) in rows {
            out.push_str(&crate::http_hardening::row(number, name, dir, on));
            out.push('\n');
        }
        self.finish_raw(&out);
    }

    /// `set http-hardening <name> <opt> on|off` flips one option of one profile, live.
    /// `<opt>` is a row number or a name; `all`, `all-reject` and `all-delete` are shorthands
    /// for every option, every reject check and every delete check. The change is not
    /// persistent (HAProxy re-derives the profiles from the config on reload).
    fn handle_set_http_hardening(&mut self, rest: &str, ctx: &mut AppletContext) {
        let registry = crate::http_hardening::registry().unwrap_or_default();
        let parts: Vec<&str> = rest.split_whitespace().collect();
        if parts.len() != 3 {
            self.finish_err("Usage: set http-hardening <name> <option> {on|off}");
            return;
        }
        let name = parts[0];
        let Some(idx) = registry.iter().position(|e| e.name == name) else {
            self.finish_err("Unknown http-hardening profile.");
            return;
        };
        // The option is judged before `on`/`off`, as HAProxy does.
        let opt = parts[1];
        let bits = match opt {
            "all" => Some(alcyon_proto::HTTP_HRD_ALL),
            "all-reject" => Some(alcyon_proto::HTTP_HRD_ALL_REJECT),
            "all-delete" => Some(alcyon_proto::HTTP_HRD_ALL_DELETE),
            _ => alcyon_proto::option_by_name(opt)
                .or_else(|| alcyon_proto::option_by_number(opt.parse().unwrap_or(0)))
                .map(|o| o.bit),
        };
        let Some(bits) = bits else {
            self.finish_err(&format!("Unknown http-hardening option.{}", alcyon_proto::option_hint(opt)));
            return;
        };
        let on = match parts[2] {
            "on" => true,
            "off" => false,
            _ => {
                self.finish_err("Expects 'on' or 'off'.");
                return;
            }
        };
        let idx = idx as u32;
        let old_mask = crate::http_hardening::mask_at(idx);
        let new_mask = if on { old_mask | bits } else { old_mask & !bits };
        if new_mask != old_mask {
            crate::http_hardening::set_mask(idx, new_mask);
        }
        self.finish_msg("");
    }

    fn handle_set_maxconn(&mut self, rest: &str, ctx: &mut AppletContext) {
        let parts: Vec<&str> = rest.split_whitespace().collect();
        match parts.first().copied() {
            Some(kind @ ("server" | "frontend" | "backend")) => {
                let mut sv = None;
                let px_name;
                let target = parts.get(1).copied().unwrap_or("");
                if kind == "server" {
                    match Self::find_server(target, ctx) {
                        Ok((p_idx, s_idx)) => {
                            let Some(srv) = ctx.proxies[p_idx].srv_set().at(s_idx) else { return self.finish_err("No such server.") };
                            px_name = ctx.proxies[p_idx].name.clone();
                            sv = Some(srv.name().to_string());
                        }
                        Err(msg) => {
                            self.finish_err(msg);
                            return;
                        }
                    }
                } else if ctx.proxies.iter().any(|p| p.name == target) {
                    px_name = target.to_string();
                } else {
                    self.finish_err(if kind == "frontend" { "No such frontend." } else { "No such backend." });
                    return;
                }
                let Some(val_s) = parts.get(2).copied() else {
                    self.finish_err("Require <maxconn>.");
                    return;
                };
                let Ok(val) = val_s.parse::<u32>() else {
                    self.finish_err("maxconn string empty or preceded by garbage");
                    return;
                };
                // `server_maxconn` and `Proxy::maxconn` are what admission reads.
                let _ = crate::engine::set_proxy_maxconn(ctx.proxies, &px_name, sv.as_deref(), val);
                self.finish_msg("");
            }
            // `global.maxconn`, enforced by `globalconn` (listeners stop accepting at it).
            Some("global") => {
                let Some(v) = parts.get(1) else {
                    self.finish_err("Expects an integer value.");
                    return;
                };
                // `atoi`: digits after an optional sign, anything else counts as 0.
                let v = crate::applet::atoi(v);
                match crate::globalconn::set(v) {
                    Ok(()) => self.finish_msg(""),
                    Err(msg) => self.finish_err(msg),
                }
            }
            _ => self.unknown_command(&format!("set maxconn {rest}")),
        }
    }

    /// `disable frontend <name>`, `enable frontend <name>` and `shutdown frontend <name>`
    /// (`cli_parse_disable_frontend`, `cli_parse_enable_frontend` and
    /// `cli_parse_shutdown_frontend` in `src/proxy.c`): pause, resume, or permanently stop a
    /// frontend's (a `listen` counts) listeners, reflected as `PAUSED`, `OPEN`, `STOP` in
    /// `show stat`. Admin-only, enforced by the dispatch; `GLOBAL` and pure backends are not
    /// frontends.
    fn handle_frontend_control(&mut self, cmd: &str, ctx: &mut AppletContext) {
        let (verb, rest) = if cmd.starts_with("disable frontend") {
            ("disable", &cmd["disable frontend".len()..])
        } else if cmd.starts_with("enable frontend") {
            ("enable", &cmd["enable frontend".len()..])
        } else {
            ("shutdown", &cmd["shutdown frontend".len()..])
        };
        // `cli_find_frontend`: a missing `<name>` is its own error, before the lookup.
        let name = rest.trim();
        if name.is_empty() {
            return self.finish_err("A frontend name is expected.");
        }
        // Only frontends and `listen`s: `GLOBAL` and pure backends are not frontends.
        let Some(p_idx) = ctx.proxies.iter().position(|p| p.has_frontend && p.name == name) else {
            return self.finish_err("No such frontend.");
        };
        let state = ctx.proxies[p_idx].frontend_state.state();
        // `shutdown` is not blocked by the current state: it only reports when already stopped.
        if verb == "shutdown" {
            if state == crate::engine::FrontendState::STOPPED {
                self.finish_notice("Frontend was already shut down.");
                return;
            }
            self.frontend_stop(p_idx, ctx);
            return;
        }
        if verb == "disable" {
            if state == crate::engine::FrontendState::STOPPED {
                self.finish_notice("Frontend was previously shut down, cannot disable.");
                return;
            }
            if state == crate::engine::FrontendState::PAUSED {
                self.finish_notice("All sockets are already disabled.");
                return;
            }
            #[cfg(not(target_os = "linux"))]
            if ctx.proxies[p_idx].frontend_state.cannot_pause() {
                let p = &ctx.proxies[p_idx];
                let kind = if p.has_backend { "proxy" } else { "frontend" };
                crate::stderr_line!("[WARNING]  ({}) : {kind} {} failed to enter pause mode.", std::process::id(), p.name);
                self.finish_err("Failed to pause frontend, check logs for precise cause.");
                return;
            }
            // OPEN
            self.frontend_pause(p_idx, ctx);
            return;
        }
        // `enable`
        if state == crate::engine::FrontendState::STOPPED {
            self.finish_err("Frontend was previously shut down, cannot enable.");
            return;
        }
        if state == crate::engine::FrontendState::PAUSED {
            self.frontend_resume(p_idx, ctx);
            return;
        }
        // OPEN
        self.finish_notice("All sockets are already enabled.");
    }

    /// `disable frontend`: mark the proxy paused and ask every worker to pause its listeners.
    fn frontend_pause(&mut self, p_idx: usize, ctx: &mut AppletContext) {
        ctx.proxies[p_idx].frontend_state.set(crate::engine::FrontendState::PAUSED);
        let g = Gather::new(ctx.mailboxes, ctx.worker_id, ctx.task);
        ctx.mailboxes.broadcast(|| crate::mailbox::Msg::PauseFrontend(p_idx, Arc::clone(&g)));
        self.pending = Some(Pending::FrontendControl(Arc::clone(&g)));
    }

    /// `enable frontend`: mark the proxy open and ask every worker to resume its listeners.
    fn frontend_resume(&mut self, p_idx: usize, ctx: &mut AppletContext) {
        ctx.proxies[p_idx].frontend_state.set(crate::engine::FrontendState::OPEN);
        let g = Gather::new(ctx.mailboxes, ctx.worker_id, ctx.task);
        ctx.mailboxes.broadcast(|| crate::mailbox::Msg::ResumeFrontend(p_idx, Arc::clone(&g)));
        self.pending = Some(Pending::FrontendControl(Arc::clone(&g)));
    }

    /// `shutdown frontend`: mark the proxy stopped and ask every worker to stop its listeners.
    fn frontend_stop(&mut self, p_idx: usize, ctx: &mut AppletContext) {
        ctx.proxies[p_idx].frontend_state.set(crate::engine::FrontendState::STOPPED);
        let g = Gather::new(ctx.mailboxes, ctx.worker_id, ctx.task);
        ctx.mailboxes.broadcast(|| crate::mailbox::Msg::StopFrontend(p_idx, Arc::clone(&g)));
        self.pending = Some(Pending::FrontendControl(Arc::clone(&g)));
    }

    fn handle_enable_server(&mut self, target: &str, ctx: &mut AppletContext) {
        let Some((px_name, sv_name)) = target.split_once('/') else {
            self.finish_err("Require 'backend/server'.");
            return;
        };
        let mut found_px = false;
        let mut track_changes = Vec::new();
        let mut found_sv = false;
        let mut retiring = false;
        for (p_idx, proxy) in ctx.proxies.iter().enumerate() {
            if proxy.name == px_name {
                found_px = true;
                for srv in proxy.srv_set().live() {
                    let (s_idx, sid) = (srv.index(), srv.name());
                    if sid == sv_name {
                        // A `del server` waiting for its workers has closed the door on
                        // this server: its state must not be left (C2).
                        if proxy.srv_set().status_at(s_idx) == Some(crate::check::RETIRING) {
                            retiring = true;
                        } else {
                            track_changes.push((p_idx, s_idx, ServerStatus::Up));
                        }
                        found_sv = true;
                    }
                }
            }
        }
        for (p_idx, s_idx, st) in track_changes {
            // The operator's word on a server cancels a scheduled purge (`wait srv-unknown`).
            // The state goes first: the purge looks at it once it has closed the door.
            crate::track::apply_admin(ctx.proxies, ctx.checks, p_idx, s_idx, st, crate::srvlog::Cause::Cli);
            ctx.proxies[p_idx].srv_set().set_to_purge(s_idx, false);
        }
        // `HAProxy` ends every answer, an empty one too, with an empty line.
        self.finish_err(if !found_px {
            "No such backend."
        } else if !found_sv {
            "No such server."
        } else if retiring {
            "The server is being deleted; its state cannot be changed."
        } else {
            ""
        });
    }

    fn handle_disable_server(&mut self, target: &str, ctx: &mut AppletContext) {
        let Some((px_name, sv_name)) = target.split_once('/') else {
            self.finish_err("Require 'backend/server'.");
            return;
        };
        let mut found_px = false;
        let mut track_changes = Vec::new();
        let mut found_sv = false;
        let mut retiring = false;
        for (p_idx, proxy) in ctx.proxies.iter().enumerate() {
            if proxy.name == px_name {
                found_px = true;
                for srv in proxy.srv_set().live() {
                    let (s_idx, sid) = (srv.index(), srv.name());
                    if sid == sv_name {
                        // A `del server` waiting for its workers has closed the door on
                        // this server: its state must not be left (C2).
                        if proxy.srv_set().status_at(s_idx) == Some(crate::check::RETIRING) {
                            retiring = true;
                        } else {
                            track_changes.push((p_idx, s_idx, ServerStatus::Maint));
                        }
                        found_sv = true;
                    }
                }
            }
        }
        for (p_idx, s_idx, st) in track_changes {
            // The operator's word on a server cancels a scheduled purge (`wait srv-unknown`).
            // The state goes first: the purge looks at it once it has closed the door.
            crate::track::apply_admin(ctx.proxies, ctx.checks, p_idx, s_idx, st, crate::srvlog::Cause::Cli);
            ctx.proxies[p_idx].srv_set().set_to_purge(s_idx, false);
        }
        // `HAProxy` ends every answer, an empty one too, with an empty line.
        self.finish_err(if !found_px {
            "No such backend."
        } else if !found_sv {
            "No such server."
        } else if retiring {
            "The server is being deleted; its state cannot be changed."
        } else {
            ""
        });
    }

    /// `debug dev write [size]` (src/debug.c:1497): writes `size` bytes of `.`, with a `\n`
    /// written over the byte at index 64, 128, 192, ... below `size`, streamed in chunks
    /// through the output path. Expert-mode only (the check runs before the size check);
    /// the size is `strtoul(args[3], NULL, 0)` (the prefix decides the base, a non-number
    /// parses as 0). A size at or above `tune.bufsize` is refused. Extra words are ignored.
    fn handle_debug_dev_write(&mut self, cmd: &str) {
        if !self.expert {
            self.finish_err("This command is restricted to expert mode only.");
            return;
        }
        let size = cmd.split_whitespace().nth(3);
        let Some(size) = size else {
            self.finish_err("Missing output size.");
            return;
        };
        let size = strtoul0_signed(size);
        if size >= crate::buf::get_bufsize() as u64 {
            self.finish_err("Output too large, must be <tune.bufsize.");
            return;
        }
        self.write_dump = Some(WriteDump { total: size, pos: 0 });
    }

    /// `debug dev log <words...>` (src/debug.c `debug_parse_cli_log`): the words after `log`,
    /// joined by one space, are sent to the GLOBAL log targets through the context.
    fn handle_debug_dev_log(&mut self, cmd: &str, ctx: &AppletContext) {
        let rest = cmd.strip_prefix("debug dev log").unwrap_or("");
        let words = cli_words(rest);
        let mut buf = [0u8; 1024];
        let mut len = 0usize;
        for (i, w) in words.iter().enumerate() {
            if i > 0 {
                if len >= 1023 { break; }
                buf[len] = b' ';
                len += 1;
            }
            for &b in w.as_bytes() {
                if len >= 1023 { break; }
                buf[len] = b;
                len += 1;
            }
        }
        if let Some(g) = ctx.global_log.as_ref() {
            crate::engine::send_global_log(g.targets, g.global, g.tag, g.hostname, &buf[..len]);
        }
        self.finish_msg("");
    }

    /// Ends a command that answers `msg` (empty for success): HAProxy's CLI prints the message
    /// and one more empty line, so a command with nothing to say still answers `"\n"`.
    /// `debug dev loop <ms> [warn]` (src/debug.c:1281): spins this thread for `<ms>` of
    /// wall time, which is how the watchdog is tested (T361). `warn` says the loop is under
    /// control, so it is reported but not killed. A missing or bad `<ms>` is 0 (`atoi`).
    /// `isolated` is refused by the caller.
    fn debug_dev_loop(cmd: &str) {
        let mut words = cmd.split_whitespace().skip(3);
        let ms = words.next().map_or(0, |w| {
            let digits = w.bytes().take_while(u8::is_ascii_digit).count();
            w[..digits].parse::<u64>().unwrap_or(0)
        });
        let warn = words.next() == Some("warn");
        let deadline = std::time::Instant::now() + std::time::Duration::from_millis(ms);
        while std::time::Instant::now() < deadline {
            if warn {
                crate::watchdog::under_control();
            }
        }
    }

    /// `debug dev delay <ms>` (src/debug.c:1248): sleeps this thread for `<ms>` of wall time,
    /// as HAProxy's `usleep` does. The value is parsed with `atoi` (a non-number is 0, extra
    /// words are ignored); a value so large that the microsecond count overflows is clamped
    /// rather than panicking.
    fn debug_dev_delay(cmd: &str) {
        let mut words = cmd.split_whitespace().skip(3);
        let ms = words.next().map_or(0, atoi);
        let micros = u64::try_from(ms.max(0)).unwrap_or(u64::MAX).saturating_mul(1000);
        std::thread::sleep(std::time::Duration::from_micros(micros));
    }

    /// The severity tag for a feedback message under this session's `severity-output` format
    /// (`cli_output_msg`, src/cli.c): `[<number>]: ` or `[<name>]: ` for the message's level,
    /// or nothing when the format is not armed. Precomputed, allocation-free.
    const NUMBER_TAGS: [&'static str; 8] = [
        "[0]: ", "[1]: ", "[2]: ", "[3]: ", "[4]: ", "[5]: ", "[6]: ", "[7]: ",
    ];
    const STRING_TAGS: [&'static str; 8] = [
        "[emerg]: ", "[alert]: ", "[crit]: ", "[err]: ", "[warning]: ", "[notice]: ", "[info]: ", "[debug]: ",
    ];

    /// Prepends the message's syslog severity to it when the session's `severity-output` format
    /// is armed, then appends the message with exactly one trailing newline (its own trailing
    /// newlines are stripped first, as in `cli_output_msg`). An empty message is skipped, so a
    /// successful command with no feedback emits no tag.
    fn output_msg(&mut self, msg: &str, severity: LogLevel) {
        if msg.is_empty() {
            return;
        }
        self.out_buf.extend_from_slice(self.severity_tag(severity).as_bytes());
        if let Some(end) = msg.as_bytes().iter().rposition(|&b| b != b'\n').map(|i| i + 1) {
            self.out_buf.extend_from_slice(&msg.as_bytes()[..end]);
            self.out_buf.push(b'\n');
        }
    }

    /// Close the command's output: the interactive prompt, or the end of the connection.
    /// A command that is not the last on its line (a `;`-chained command) only closes its
    /// own output; the connection closes when the last command of the line does.
    fn close_command(&mut self) {
        if self.interactive {
            self.out_buf.extend_from_slice(b"\n> ");
        } else {
            self.out_buf.push(b'\n');
            if self.chain_left <= 1 {
                self.is_done = true;
            }
        }
    }

    /// The tag `set severity-output` puts before a feedback message of this severity, or
    /// `""` when the session has no format.
    fn severity_tag(&self, severity: LogLevel) -> &'static str {
        let code = crate::syslog::level_code(severity) as usize;
        match self.severity_output {
            None => "",
            Some(SeverityOutput::Number) => Self::NUMBER_TAGS[code],
            Some(SeverityOutput::String) => Self::STRING_TAGS[code],
        }
    }

    /// A status reply (e.g. `show version`, `show cli level`): the message with the
    /// connection's severity tag when armed.
    fn finish_msg(&mut self, msg: &str) {
        self.output_msg(msg, LogLevel::Info);
        self.close_command();
    }

    /// A notice (`cli_msg(appctx, LOG_NOTICE, ...)`, e.g. `All sockets are already
    /// disabled.`): the message with the connection's severity tag when armed.
    fn finish_notice(&mut self, msg: &str) {
        self.output_msg(msg, LogLevel::Notice);
        self.close_command();
    }

    /// A warning: what `set server <srv> addr|fqdn` answers, whether it changed anything or not
    /// (`cli_msg(appctx, LOG_WARNING, warning)`, src/server.c).
    fn finish_warning(&mut self, msg: &str) {
        self.output_msg(msg, LogLevel::Warning);
        self.close_command();
    }

    /// An error reply (e.g. `No such frontend.`, `Permission denied`): the message with the
    /// connection's severity tag when armed.
    fn finish_err(&mut self, msg: &str) {
        self.output_msg(msg, LogLevel::Err);
        self.close_command();
    }

    /// A raw data reply (tables, dumps, `get weight`): no severity tag, whatever the format.
    fn finish_raw(&mut self, msg: &str) {
        if let Some(end) = msg.as_bytes().iter().rposition(|&b| b != b'\n').map(|i| i + 1) {
            self.out_buf.extend_from_slice(&msg.as_bytes()[..end]);
            self.out_buf.push(b'\n');
        }
        self.close_command();
    }

    /// Resolves `<backend>/<server>` to its indices, or the message HAProxy answers.
    fn find_server(target: &str, ctx: &AppletContext) -> Result<(usize, usize), &'static str> {
        let Some((px_name, sv_name)) = target.split_once('/') else {
            return Err("Require 'backend/server'.");
        };
        let mut found_px = false;
        for (p_idx, proxy) in ctx.proxies.iter().enumerate() {
            if proxy.name == px_name {
                found_px = true;
                if let Some(s_idx) = proxy.srv_set().find(sv_name).map(|s| s.index()) {
                    return Ok((p_idx, s_idx));
                }
            }
        }
        Err(if found_px { "No such server." } else { "No such backend." })
    }

    /// The new weight `arg` asks for (`<n>` or `<n>%` of `iweight`), or HAProxy's message
    /// (`server_parse_weight_change_request`, `src/server.c`).
    pub(crate) fn parse_weight_change(arg: &str, iweight: u32) -> Result<u32, &'static str> {
        let digits_end = arg
            .char_indices()
            .find(|&(i, c)| !(c.is_ascii_digit() || (i == 0 && (c == '-' || c == '+'))))
            .map_or(arg.len(), |(i, _)| i);
        let (num, rest) = arg.split_at(digits_end);
        if num.is_empty() || num == "-" || num == "+" {
            return Err("Empty weight string empty or preceded by garbage");
        }
        let relative = rest.starts_with('%');
        let trailing = if relative { &rest[1..] } else { rest };
        if !trailing.is_empty() {
            return Err("Trailing garbage in weight string");
        }
        let n: i64 = num.parse().unwrap_or(if num.starts_with('-') { i64::MIN } else { i64::MAX });
        if relative {
            if n < 0 {
                return Err("Relative weight must be positive.");
            }
            let w = (i64::from(iweight).saturating_mul(n) / 100).min(256);
            Ok(u32::try_from(w).unwrap_or(256))
        } else if (0..=256).contains(&n) {
            Ok(u32::try_from(n).unwrap_or(256))
        } else {
            Err("Absolute weight can only be between 0 and 256 inclusive.")
        }
    }

    fn apply_weight(&mut self, ctx: &mut AppletContext, loc: (usize, usize), arg: Option<&str>) {
        let Some(arg) = arg else {
            self.finish_err("Require <weight> or <weight%>.");
            return;
        };
        let (p_idx, s_idx) = loc;
        let iw = ctx.proxies[p_idx].initial_weight(s_idx);
        match Self::parse_weight_change(arg, iw) {
            Ok(w) => {
                // Read by every balancing algorithm (`lb.rs`) and by `show stat`.
                ctx.proxies[p_idx].set_weight(s_idx, w);
                self.finish_msg("");
            }
            Err(msg) => self.finish_err(msg),
        }
    }

    fn handle_set_server(&mut self, rest: &str, ctx: &mut AppletContext) {
        const USAGE: &str = "usage: set server <backend>/<server> addr | agent | agent-addr | agent-port | agent-send | check-addr | check-port | fqdn | health | name | ssl | state | weight";
        let parts: Vec<&str> = rest.split_whitespace().collect();
        let Some(&target) = parts.first() else {
            self.finish_err("Require 'backend/server'.");
            return;
        };
        let loc = match Self::find_server(target, ctx) {
            Ok(l) => l,
            Err(msg) => {
                // `cli_parse_set_server`: a missing backend is an error, not an info message.
                self.finish_err(msg);
                return;
            }
        };
        let (p_idx, s_idx) = loc;
        match parts.get(1).copied() {
            Some("state") => {
                let status = match parts.get(2).copied() {
                    Some("ready") => ServerStatus::Up,
                    Some("maint") => ServerStatus::Maint,
                    Some("drain") => ServerStatus::Drain,
                    _ => {
                        self.finish_err("'set server <srv> state' expects 'ready', 'drain' and 'maint'.");
                        return;
                    }
                };
                // A `del server` waiting for its workers has closed the door on this
                // server: its state must not be left until that wait ends (C2).
                if ctx.proxies[p_idx].srv_set().status_at(s_idx) == Some(crate::check::RETIRING) {
                    self.finish_err("The server is being deleted; its state cannot be changed.");
                    return;
                }
                // The operator's word on a server cancels a scheduled purge (`wait srv-unknown`).
                // The state goes first: the purge looks at it once it has closed the door.
                crate::track::apply_admin(ctx.proxies, ctx.checks, p_idx, s_idx, status, crate::srvlog::Cause::Cli);
                ctx.proxies[p_idx].srv_set().set_to_purge(s_idx, false);
                self.finish_msg("");
            }
            Some("weight") => self.apply_weight(ctx, loc, parts.get(2).copied()),
            Some("health") => {
                // `cli_parse_set_server`: a tracker has no health of its own.
                if !crate::track::tracked_label(&ctx.proxies[p_idx], s_idx).is_empty() {
                    self.finish_err("cannot change health on a tracking server.");
                    return;
                }
                match parts.get(2).copied() {
                    Some("stopping") => {
                        // The counter goes to full health and the operational state becomes stopping
                        // (`NOLB`); maintenance and drain are kept.
                        crate::track::apply_health_stopping(ctx.proxies, ctx.checks, p_idx, s_idx, crate::srvlog::Cause::Cli);
                    }
                    Some("up") | Some("down") => {
                        let up = parts.get(2).copied() == Some("up");
                        // The operator's maintenance or drain is kept: the operational state moves
                        // under it (`DRAIN` becomes `DOWN`, `MAINT` keeps only the counter).
                        crate::track::apply_health(ctx.proxies, ctx.checks, p_idx, s_idx, up, crate::srvlog::Cause::Cli);
                    }
                    _ => {
                        self.finish_err("'set server <srv> health' expects 'up', 'stopping', or 'down'.");
                        return;
                    }
                }
                self.finish_msg("");
            }
            Some("addr") => {
                // No address, so no family to keep (`srv_update_addr_port`, measured).
                if ctx.proxies[p_idx].server_rmaint(s_idx) {
                    self.finish_warning("Update for the current server address family is only supported through configuration file.");
                    return;
                }
                let Some(&ip_s) = parts.get(2) else {
                    self.finish_err("set server <b>/<s> addr requires an address and optionally a port.");
                    return;
                };
                let Ok(ip) = ip_s.parse::<std::net::IpAddr>() else {
                    self.finish_warning(&format!("Invalid addr '{ip_s}'"));
                    return;
                };
                let old = ctx.proxies[p_idx].srv_set().addr_at(s_idx);
                let mut new_port = old.port();
                if parts.get(3) == Some(&"port") {
                    let p_s = parts.get(4).copied().unwrap_or("");
                    match p_s.parse::<i64>() {
                        // HAProxy keeps the low 16 bits of what it parsed.
                        Ok(n) => new_port = (n & 0xffff) as u16,
                        Err(_) => {
                            self.finish_warning(&format!("problem converting port '{p_s}' to an int"));
                            return;
                        }
                    }
                }
                let new = std::net::SocketAddr::new(ip, new_port);
                let mut msg = String::new();
                if new.ip() != old.ip() {
                    msg.push_str(&format!("IP changed from '{}' to '{}'", old.ip(), new.ip()));
                }
                if new.port() != old.port() {
                    let sep = if msg.is_empty() { "" } else { ", " };
                    msg.push_str(&format!("{sep}port changed from '{}' to '{}'", old.port(), new.port()));
                }
                if msg.is_empty() {
                    self.finish_warning("nothing changed");
                    return;
                }
                msg.push_str(" by 'stats socket command'");
                // the server's address is where every connection to this server takes its address.
                ctx.proxies[p_idx].srv_set().set_addr_at(s_idx, new);
                crate::track::close_idle(p_idx, s_idx);
                if let Some(check) = ctx.checks.iter_mut().find(|c| c.proxy() == p_idx && c.server() == s_idx) {
                    check.addr = new;
                }
                self.finish_warning(&msg);
            }
            Some("fqdn") => {
                // `cli_parse_set_server` (`server.c:6065`), then `srv_update_fqdn` and
                // `srv_set_fqdn`; the answer is the reply, nothing is logged (measured).
                let Some(&name) = parts.get(2) else {
                    self.finish_err("set server <b>/<s> fqdn requires a FQDN.");
                    return;
                };
                let px = &ctx.proxies[p_idx];
                if px.server_resolvers(s_idx).is_none() {
                    self.finish_err("set server <b>/<s> fqdn failed because no resolution is configured.");
                    return;
                }
                if px.server_srv_record(s_idx).is_some() {
                    self.finish_err("set server <b>/<s> fqdn failed because SRV resolution is configured.");
                    return;
                }
                const BY: &str = " by 'stats socket command'";
                let cur = px.server_hostname(s_idx);
                if cur.as_deref() == Some(name) {
                    self.finish_warning(&format!("no need to change the FDQN{BY}"));
                    return;
                }
                if name.len() > 255 || alcyon_config::server_state_file::invalid_domain(name) {
                    self.finish_warning(&format!("invalid fqdn '{name}'{BY}"));
                    return;
                }
                // `resolv_str_to_dn_label`: an empty label (a final dot aside) is refused.
                let dn = |n: &str| n.strip_suffix('.').unwrap_or(n).to_ascii_lowercase();
                let new_dn = dn(name);
                if new_dn.is_empty() || new_dn.split('.').any(str::is_empty) {
                    self.finish_warning(&format!("could not update {target} FQDN{BY}"));
                    return;
                }
                // The same name but for case or a final dot is the same resolution: the
                // server keeps its name (`srv_set_fqdn` returns before changing it).
                if cur.as_deref().map(dn) != Some(new_dn) {
                    px.set_server_hostname(s_idx, name);
                    crate::resolvers::request_fqdn(p_idx, s_idx, name);
                }
                self.finish_warning(&format!("{target} changed its FQDN from {} to {name}{BY}", cur.as_deref().unwrap_or("(null)")));
            }
            Some("name") => {
                let Some(&new) = parts.get(2) else {
                    self.finish_err("set server <b>/<s> name requires a new name.");
                    return;
                };
                match Self::rename_server(ctx, p_idx, s_idx, new) {
                    Ok(()) => self.finish_notice("Server name updated."),
                    Err(msg) => self.finish_err(msg),
                }
            }
            _ => self.finish_err(USAGE),
        }
    }

    /// `srv_update_server_name` (`server.c`): the refusals in HAProxy's order, or "" once done.
    fn rename_server(ctx: &AppletContext, p_idx: usize, s_idx: usize, new: &str) -> Result<(), &'static str> {
        let px = &ctx.proxies[p_idx];
        if new.chars().any(|c| !(c.is_ascii_alphanumeric() || matches!(c, '_' | ':' | '.' | '-'))) {
            return Err("Server name contains invalid characters.");
        }
        if new.len() >= 64 {
            return Err("Server name too long.");
        }
        let Some(srv) = px.srv_set().at(s_idx) else { return Err("No such server.") };
        let cur_status = srv.raw_status().unwrap_or(0);
        if ServerStatus::from(cur_status) != ServerStatus::Maint {
            return Err("Server must be in maintenance mode to be renamed (set server <b>/<s> state maint).");
        }
        let old = srv.name();
        if px.use_servers.iter().any(|r| r.server == *old)
            || crate::track::is_tracked(ctx.proxies, p_idx, s_idx)
            || srv.name_refd()
        {
            return Err("Cannot rename: server's name is statically referenced (use-server, track, or sample argument).");
        }
        if old == new {
            return Ok(());
        }
        if px.srv_set().find(new).is_some() {
            return Err("A server with the same name already exists in this backend.");
        }
        crate::stderr_line!("[NOTICE]   ({}) : Server {}/{new} renamed from '{old}'.", std::process::id(), px.name);
        srv.rename(new);
        Ok(())
    }

    fn handle_get_weight(&mut self, target: &str, ctx: &mut AppletContext) {
        let target = target.split_whitespace().next().unwrap_or("");
        match Self::find_server(target, ctx) {
            Ok((p_idx, s_idx)) => {
                let px = &ctx.proxies[p_idx];
                let w = px.srv_set().at(s_idx).and_then(|s| s.weight()).unwrap_or(1);
                let iw = px.initial_weight(s_idx);
                self.finish_raw(&format!("{w} (initial {iw})"));
            }
            Err(msg) => self.finish_err(msg),
        }
    }

    fn handle_set_weight(&mut self, rest: &str, ctx: &mut AppletContext) {
        let parts: Vec<&str> = rest.split_whitespace().collect();
        match Self::find_server(parts.first().copied().unwrap_or(""), ctx) {
            Ok(loc) => self.apply_weight(ctx, loc, parts.get(1).copied()),
            Err(msg) => self.finish_err(msg),
        }
    }

    /// `set dynamic-cookie-key backend <bk> <key>` (`cli_parse_set_dyncookie_key_backend`,
    /// `src/proxy.c`): the secret the dynamic cookie values are computed from. Empty answer.
    fn handle_set_dynamic_cookie_key(&mut self, rest: &str, ctx: &mut AppletContext) {
        let parts: Vec<&str> = rest.split_whitespace().collect();
        // The dispatch required the `backend` word, so `parts[0]` is it.
        let Some(bk) = parts.get(1).copied() else {
            self.finish_err("A backend name is expected.");
            return;
        };
        let Some((px, _)) = ctx.proxies.iter().enumerate().find(|(_, p)| p.has_backend && p.name == bk) else {
            self.finish_err("No such backend.");
            return;
        };
        let Some(key) = parts.get(2).copied() else {
            self.finish_err("String value expected.");
            return;
        };
        // One table change at a time: this one copies the whole backend, and beside an
        // `add server` one of the two would be lost.
        let Some(guard) = RetireGuard::acquire_or_wait(ctx) else {
            self.pending = Some(Pending::Wait(format!("set dynamic-cookie-key {rest}")));
            return;
        };
        let mut next_px = ctx.proxies[px].clone();
        next_px.set_dynamic_cookie_key(Some(key));
        let next = Arc::new(ctx.proxies.table().replace(px, next_px));
        let published = crate::table::publish(ctx.mailboxes, &next, ctx.worker_id, ctx.task);
        guard.published(&published);
        self.pending = Some(Pending::DynCookie { published, guard });
    }

    /// `enable dynamic-cookie backend <bk>` / `disable dynamic-cookie backend <bk>`
    /// (`cli_parse_enable_dyncookie_backend` / `cli_parse_disable_dyncookie_backend`,
    /// `src/proxy.c`): turn the dynamic cookie on or off, recomputing every server's value.
    /// Empty answer.
    fn handle_dynamic_cookie_toggle(&mut self, rest: &str, enable: bool, ctx: &mut AppletContext) {
        let parts: Vec<&str> = rest.split_whitespace().collect();
        // The dispatch required the `backend` word, so `parts[0]` is it.
        let Some(bk) = parts.get(1).copied() else {
            self.finish_err("A backend name is expected.");
            return;
        };
        let Some((px, _)) = ctx.proxies.iter().enumerate().find(|(_, p)| p.has_backend && p.name == bk) else {
            self.finish_err("No such backend.");
            return;
        };
        let Some(guard) = RetireGuard::acquire_or_wait(ctx) else {
            self.pending = Some(Pending::Wait(format!("{} dynamic-cookie {rest}", if enable { "enable" } else { "disable" })));
            return;
        };
        let mut next_px = ctx.proxies[px].clone();
        next_px.set_dynamic_cookie_enabled(enable);
        let next = Arc::new(ctx.proxies.table().replace(px, next_px));
        let published = crate::table::publish(ctx.mailboxes, &next, ctx.worker_id, ctx.task);
        guard.published(&published);
        self.pending = Some(Pending::DynCookie { published, guard });
    }

    fn handle_help(&mut self, cmd: &str) {
        // `help` and `help <words>` (src/cli.c `cli_parse_simple` / `cli_gen_usage_msg`):
        // the oracle's usage list for the current level, sorted, plus the `help`/`prompt`/`quit`
        // tail. The words after `help` pick the prefix matches or the nearest ones.
        let words = cli_words(cmd.strip_prefix("help").unwrap_or(cmd));
        let msg = crate::cli_unknown::help_answer(&words);
        // `cli_parse_request` answers with `cli_msg`, an info message (`[6]:` under
        // `set severity-output number`, measured).
        self.out_buf.extend_from_slice(self.severity_tag(LogLevel::Info).as_bytes());
        self.out_buf.extend_from_slice(msg.as_bytes());
        if self.interactive {
            self.out_buf.extend_from_slice(b"\n> ");
        } else {
            self.out_buf.extend_from_slice(b"\n");
            self.is_done = true;
        }
    }

    /// What the connection waits for: the client's next bytes until it shuts its side or
    /// the connection ends, and room for the answer while some of it is unsent. Neither,
    /// while a command waits for the workers after the client shut its side.
    #[must_use]
    pub fn wants(&self) -> Interest {
        Interest {
            readable: !self.read_shut && !self.is_done,
            writable: self.out_offset < self.out_buf.len(),
        }
    }

    /// When this connection must be woken again: a parked `wait` is its deadline, otherwise
    /// the CLI timeout. The engine queues exactly one timer for the applet per pass, so this
    /// single value keeps the timer tree key and the task's deadline in agreement.
    #[must_use]
    pub fn next_wake(&self) -> Tick {
        match self.pending {
            Some(Pending::WaitFor { next, .. }) => next,
            _ => self.last_activity.add(self.timeout_ms),
        }
    }

    /// Whether the connection is over: its answer is all written, and it has ended
    /// (`quit`, one command out of `prompt` mode, the client gone) or the client shut its
    /// side and nothing it sent is left to answer.
    #[must_use]
    pub fn is_finished(&self) -> bool {
        // A command of the line that still waits for the workers keeps the connection open for its answer.
        self.out_buf.is_empty() && !self.table_pending() && self.pending.is_none() && (self.is_done || self.read_shut)
    }
}

/// Slots of every worker's [`AppletArena`], for `show pools` (pool `appctx`).
pub static APPCTX_POOL: alcyon_alloc::ArenaStats = alcyon_alloc::ArenaStats::new(
    "appctx",
    std::mem::size_of::<Option<CliApplet>>(),
    std::mem::align_of::<Option<CliApplet>>(),
    file!(),
    line!(),
);

/// `show pools` provider for the `appctx` pool: the slots ever created, those in use.
#[allow(clippy::unnecessary_wraps)]
pub fn appctx_pool_stats() -> Option<alcyon_alloc::PoolHead> {
    Some(APPCTX_POOL.head())
}

impl Drop for AppletArena {
    fn drop(&mut self) {
        APPCTX_POOL.retire(&mut self.published);
    }
}

/// Per-thread storage for active CLI applet sessions: an [`alcyon_alloc::Arena`] (design 3.7).
pub struct AppletArena {
    entries: Vec<Option<CliApplet>>,
    free: Vec<u32>,
    live: usize,
    floor: usize,
    peak: usize,
    published: alcyon_alloc::arena::Published,
}

impl AppletArena {
    #[must_use]
    pub fn with_capacity(cap: usize) -> Self {
        // Reserved if the memory is there (a tiny `-m`, T508): else the arena grows on use, and
        // refuses a CLI connection it cannot grow for.
        fn reserved<T>(cap: usize) -> Vec<T> {
            let mut v = Vec::new();
            let _ = v.try_reserve_exact(cap);
            v
        }
        let (entries, free) = (reserved(cap), reserved(cap));
        AppletArena {
            entries,
            free,
            live: 0,
            floor: cap,
            peak: 0,
            published: alcyon_alloc::arena::Published::default(),
        }
    }

    /// Slots the arena can hold before it grows.
    #[must_use]
    pub fn capacity(&self) -> usize {
        self.entries.capacity()
    }

    /// Adds this arena's change since the last pass to `show pools` (once per loop pass).
    #[inline]
    pub fn publish(&mut self) {
        let mut last = self.published;
        APPCTX_POOL.publish_arena::<CliApplet>(&mut last, self);
        self.published = last;
    }

    /// A slot for `entry`, or `None` when the arena is full and cannot grow: the CLI
    /// connection is refused.
    pub fn alloc(&mut self, entry: CliApplet) -> Option<u32> {
        if let Some(idx) = self.free.pop() {
            self.entries[idx as usize] = Some(entry);
            self.live += 1;
            return Some(idx);
        }
        let idx = u32::try_from(self.entries.len()).ok()?;
        if !alcyon_alloc::arena::grow_for_one(&mut self.entries, &mut self.free) {
            APPCTX_POOL.failed();
            return None;
        }
        self.live += 1;
        self.entries.push(Some(entry));
        self.peak = self.peak.max(self.entries.len());
        Some(idx)
    }

    #[must_use]
    pub fn get(&self, idx: u32) -> Option<&CliApplet> {
        self.entries.get(idx as usize)?.as_ref()
    }

    pub fn get_mut(&mut self, idx: u32) -> Option<&mut CliApplet> {
        self.entries.get_mut(idx as usize)?.as_mut()
    }

    pub fn free(&mut self, idx: u32) -> Option<CliApplet> {
        let entry = self.entries.get_mut(idx as usize)?.take();
        if entry.is_some() {
            self.live -= 1;
            self.free.push(idx);
        }
        entry
    }

    #[must_use]
    pub const fn live(&self) -> usize {
        self.live
    }

    pub fn iter(&self) -> impl Iterator<Item = (u32, &CliApplet)> {
        self.entries.iter().enumerate().filter_map(|(i, a)| Some((u32::try_from(i).ok()?, a.as_ref()?)))
    }
}

impl alcyon_alloc::Arena<CliApplet> for AppletArena {
    fn slots(&self) -> usize {
        self.entries.len()
    }

    fn live(&self) -> usize {
        self.live
    }

    fn compact(&mut self) -> usize {
        alcyon_alloc::arena::compact_slots(&mut self.entries, &mut self.free, self.live, self.floor, &mut self.peak, &APPCTX_POOL)
    }
}

/// C's `atoi` on the leading integer of `s`: 0 when there is none.
fn atoi(s: &str) -> i64 {
    let t = s.trim_start();
    let (neg, digits) = match t.as_bytes().first() {
        Some(b'-') => (true, &t[1..]),
        Some(b'+') => (false, &t[1..]),
        _ => (false, t),
    };
    let n: i64 = digits.bytes().take_while(u8::is_ascii_digit).fold(0i64, |a, d| a.saturating_mul(10).saturating_add(i64::from(d - b'0')));
    if neg { -n } else { n }
}

/// The commands of a line, cut at each `;` that no backslash protects: `cli_parse_request`
/// skips the character after a backslash when it looks for the end of a command, so `\;`
/// stays in its command (and `cli_words` later turns it into `;`).
pub fn split_commands(line: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let (mut start, mut escaped) = (0, false);
    for (i, c) in line.char_indices() {
        if escaped {
            escaped = false;
        } else if c == '\\' {
            escaped = true;
        } else if c == ';' {
            out.push(&line[start..i]);
            start = i + 1;
        }
    }
    out.push(&line[start..]);
    out
}

/// The payload start marker at the end of a command, as `HAProxy`'s CLIs take it (the process's
/// and the master's): the last word starts with `<<` (the word is the whole line's tail after
/// the last blank), and the pattern after `<<` is at most 64 characters (a longer one is not a
/// payload there either). `None` when the line carries no marker; otherwise the command with the
/// marker word cut off and the end-of-payload pattern (empty for a bare `<<`).
#[must_use]
pub fn payload_marker(cmd: &str) -> Option<(String, String)> {
    let pos = cmd.rfind([' ', '\t'])?;
    let pat = cmd[pos + 1..].strip_prefix("<<")?;
    (pat.len() <= 64).then(|| (cmd[..pos].to_string(), pat.to_string()))
}

/// Parse a `wait` duration in milliseconds, as `parse_time_err` with the default unit of ms.
/// Returns the value in milliseconds, or `None` for a non-numeric value, an invalid unit, or a
/// value that does not fit.
fn parse_wait_duration(s: &str) -> Option<u32> {
    let bytes = s.as_bytes();
    if bytes.is_empty() || !bytes[0].is_ascii_digit() {
        return None;
    }
    let mut value: u64 = 0;
    let mut i = 0;
    while i < bytes.len() && bytes[i].is_ascii_digit() {
        value = value.checked_mul(10).and_then(|v| v.checked_add((bytes[i] - b'0') as u64))?;
        i += 1;
    }
    let (mult, div) = match &s[i..] {
        "" => (1, 1),
        "s" => (1000, 1),
        "us" => (1000, 1_000_000),
        "ms" => (1000, 1000),
        "m" => (60_000, 1),
        "h" => (3_600_000, 1),
        "d" => (86_400_000, 1),
        _ => return None,
    };
    // `(value * mult + (div - 1)) / div`: `parse_time_err`'s ceiling division.
    let num = value.checked_mul(mult).and_then(|v| v.checked_add(div - 1))?;
    let result = num / div;
    if result >= 0x8000_0000 {
        return None;
    }
    Some(result as u32)
}

/// Parse a CLI timeout the way HAProxy's `cli_parse_set_timeout` does: `parse_time_err` with
/// `TIME_UNIT_S` (src/tools.c), which ceiling-divides the value to whole seconds. Returns the
/// value in milliseconds, or `None` when it is invalid (unparseable, rounds to less than one
/// second, or overflows).
fn parse_time_ms(text: &str) -> Option<u32> {
    let bytes = text.as_bytes();
    if bytes.is_empty() || !bytes[0].is_ascii_digit() {
        return None;
    }
    let mut value: u128 = 0;
    let mut i = 0;
    while i < bytes.len() && bytes[i].is_ascii_digit() {
        value = value.checked_mul(10)?.checked_add((bytes[i] - b'0') as u128)?;
        i += 1;
    }
    // Unit multipliers/divisors, in whole seconds (`TIME_UNIT_S`).
    let (imult, idiv): (u128, u128) = match bytes.get(i) {
        None => (1, 1), // no unit: seconds
        Some(b's') => (1, 1),
        Some(b'u') if bytes.get(i + 1) == Some(&b's') => (1, 1_000_000), // us
        Some(b'm') if bytes.get(i + 1) == Some(&b's') => (1, 1_000), // ms
        Some(b'm') => (60, 1), // minute
        Some(b'h') => (3_600, 1), // hour
        Some(b'd') => (86_400, 1), // day
        _ => return None,
    };
    // Ceiling division: `(value * imult + (idiv - 1)) / idiv`.
    let result = (value.checked_mul(imult)? + (idiv - 1)) / idiv;
    if result >= 0x8000_0000 {
        return None; // overflow (`timeout >= 0x80000000`)
    }
    if result == 0 {
        return None; // rounds to less than one second (`timeout < 1`)
    }
    Some((result as u32).saturating_mul(1000))
}

/// The words of a CLI command line the way `cli_parse_request` cuts them: blanks (space,
/// tab) separate words, `\\` is one backslash, and a backslash before any other character
/// (a blank included) goes, the character staying in the word. A lone backslash at the
/// end stays. There is no quoting.
pub fn cli_words(line: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut cur = String::new();
    let mut in_word = false;
    let mut chars = line.chars();
    while let Some(c) = chars.next() {
        match c {
            ' ' | '\t' | '\r' | '\n' => {
                if in_word {
                    words.push(std::mem::take(&mut cur));
                    in_word = false;
                }
            }
            '\\' => {
                in_word = true;
                cur.push(chars.next().unwrap_or('\\'));
            }
            _ => {
                in_word = true;
                cur.push(c);
            }
        }
    }
    if in_word {
        words.push(cur);
    }
    words
}

#[cfg(test)]
mod rv_d_tests {
    use super::*;

    /// ALCYON-CLI-PATREF-IDX-001: `is_patref_command` split on Unicode whitespace but
    /// `run_patref` on `cli_words` (space, tab, CR, LF, backslash escapes); `show\ map` is one
    /// word for the latter and `words[1]` panicked, aborting the process (the CLI applet is
    /// not under `crash::contain`).
    #[test]
    fn an_escaped_space_is_not_a_map_command_and_does_not_panic() {
        let (a, _b) = std::os::unix::net::UnixStream::pair().expect("pair");
        for cmd in ["show\\ map", "show\u{a0}map", "clear\\ acl", "add\\ map"] {
            assert!(!CliApplet::is_patref_command(cmd), "{cmd:?}");
        }
        let mut applet = CliApplet::new(a, Tick::ETERNITY);
        applet.run_patref("show\\ map", None);
        assert!(CliApplet::is_patref_command("show map"));
    }

    fn test_ctx<'a>(proxies: &'a mut crate::engine::Proxies, mailboxes: &'a Arc<Mailboxes>) -> AppletContext<'a> {
        AppletContext {
            proxies,
            checks: Box::leak(Box::new(Vec::new())),
            agent_checks: Box::leak(Box::new(Vec::new())),
            check_index: Box::leak(Box::new(crate::track::CheckIndex::default())),
            agent_index: Box::leak(Box::new(crate::track::CheckIndex::default())),
            timer_updates: None,
            pending_check_ops: None,
            sessions: None,
            wake_queue: None,
            start_time: Instant::now(),
            pid: 0,
            total_tasks: 0,
            run_queue_len: 0,
            now: Tick::ETERNITY,
            mailboxes,
            defaults_sections: &[],
            worker_id: 0,
            task: TaskRef::NONE,
            idle_pools: None,
            global_log: None,
        }
    }

    #[test]
    fn retire_guard_restores_prev_on_drop_when_armed() {
        let _s = serial();
        let cfg = alcyon_config::parse_str("defaults\n  mode http\nbackend be\n  server s1 127.0.0.1:80\n").expect("parse");
        let table = crate::engine::Engine::build_shared_state(&cfg).expect("proxies").arc();
        table[0].srv_set().at(0).expect("s1").store_status(crate::check::RETIRING);
        let mut guard = RetireGuard::try_acquire().expect("acquire");
        guard.arm(Arc::clone(&table), 0, Some(0), crate::check::ServerStatus::Maint as u8);
        drop(guard);
        assert_eq!(table[0].srv_set().status_at(0), Some(crate::check::ServerStatus::Maint as u8));
        assert!(!change_state().busy);
    }

    /// A change whose table some worker has yet to take: the next one is not started, its
    /// connection looks again on the worker's next pass.
    #[test]
    fn a_change_waits_until_every_worker_has_the_last_table() {
        let _s = serial();
        let cfg = alcyon_config::parse_str("defaults\n  mode http\nbackend be\n  server s1 127.0.0.1:80\n").expect("parse");
        let mut proxies = crate::engine::Engine::build_shared_state(&cfg).expect("proxies");
        let boxes = Mailboxes::new(2).expect("mailboxes");
        let ctx = test_ctx(&mut proxies, &boxes);
        let gather = Gather::new(&boxes, 0, TaskRef::NONE);
        RetireGuard::try_acquire().expect("free").published(&gather);
        gather.reply(0, 1);
        assert!(RetireGuard::acquire_or_wait(&ctx).is_none(), "one worker has yet to answer");
        assert!(boxes.take(0).iter().any(|m| matches!(m, crate::mailbox::Msg::Wake(_))), "looks again");
        gather.reply(1, 1);
        assert!(RetireGuard::acquire_or_wait(&ctx).is_some(), "every worker has it");
    }

    #[test]
    fn retiring_refuses_enable_disable_and_set_server_state() {
        let cfg = alcyon_config::parse_str("defaults\n  mode http\nbackend be\n  server s1 127.0.0.1:80\n").expect("parse");
        let mut proxies = crate::engine::Engine::build_shared_state(&cfg).expect("proxies");
        proxies[0].srv_set().at(0).expect("s1").store_status(crate::check::RETIRING);
        let (a, _b) = std::os::unix::net::UnixStream::pair().expect("pair");
        let mailboxes = crate::mailbox::Mailboxes::new(1).expect("eventfd");
        let mut applet = CliApplet::new(a, Tick::ETERNITY);
        let mut checks = Vec::new();
        let mut agent_checks = Vec::new();
        let mut check_index = crate::track::CheckIndex::default();
        let mut agent_index = crate::track::CheckIndex::default();
        let mut ctx = AppletContext {
            proxies: &mut proxies,
            checks: &mut checks,
            agent_checks: &mut agent_checks,
            check_index: &mut check_index,
            agent_index: &mut agent_index,
            timer_updates: None,
            pending_check_ops: None,
            sessions: None,
            wake_queue: None,
            start_time: Instant::now(),
            pid: 0,
            total_tasks: 0,
            run_queue_len: 0,
            now: Tick::ETERNITY,
            mailboxes: &mailboxes,
            defaults_sections: &[],
            worker_id: 0,
            task: TaskRef::NONE,
            idle_pools: None,
            global_log: None,
        };
        for step in [
            |a: &mut CliApplet, c: &mut AppletContext| a.handle_enable_server("be/s1", c),
            |a: &mut CliApplet, c: &mut AppletContext| a.handle_disable_server("be/s1", c),
            |a: &mut CliApplet, c: &mut AppletContext| a.handle_set_server("be/s1 state ready", c),
        ] {
            applet.out_buf.clear();
            step(&mut applet, &mut ctx);
            let out = std::str::from_utf8(&applet.out_buf).expect("utf8");
            assert_eq!(out, "The server is being deleted; its state cannot be changed.\n\n");
            assert_eq!(ctx.proxies[0].srv_set().status_at(0), Some(crate::check::RETIRING));
        }
    }

    #[test]
    fn resume_pending_retire_waits_and_restores_on_held() {
        let _s = serial();
        let cfg = alcyon_config::parse_str("defaults\n  mode http\nbackend be\n  server s1 127.0.0.1:80\n").expect("parse");
        let mut proxies = crate::engine::Engine::build_shared_state(&cfg).expect("proxies");
        proxies[0].srv_set().at(0).expect("s1").store_status(crate::check::RETIRING);
        let (a, _b) = std::os::unix::net::UnixStream::pair().expect("pair");
        let mailboxes = crate::mailbox::Mailboxes::new(2).expect("eventfd");
        let mut applet = CliApplet::new(a, Tick::ETERNITY);
        let counts = crate::mailbox::Gather::new(&mailboxes, 0, TaskRef::NONE);
        let mut guard = RetireGuard::try_acquire().expect("acquire");
        guard.arm(proxies.arc(), 0, Some(0), crate::check::ServerStatus::Maint as u8);
        let pending = Pending::Retire {
            counts: Arc::clone(&counts),
            published: None,
            be: 0,
            srv: 0,
            prev: crate::check::ServerStatus::Maint as u8,
            guard,
            purge: false,
        };
        let mut checks = Vec::new();
        let mut agent_checks = Vec::new();
        let mut check_index = crate::track::CheckIndex::default();
        let mut agent_index = crate::track::CheckIndex::default();
        let mut ctx = AppletContext {
            proxies: &mut proxies,
            checks: &mut checks,
            agent_checks: &mut agent_checks,
            check_index: &mut check_index,
            agent_index: &mut agent_index,
            timer_updates: None,
            pending_check_ops: None,
            sessions: None,
            wake_queue: None,
            start_time: Instant::now(),
            pid: 0,
            total_tasks: 0,
            run_queue_len: 0,
            now: Tick::ETERNITY,
            mailboxes: &mailboxes,
            defaults_sections: &[],
            worker_id: 0,
            task: TaskRef::NONE,
            idle_pools: None,
            global_log: None,
        };
        assert!(!applet.resume_pending(pending, &mut ctx));
        counts.reply(0, 1);
        counts.reply(1, 0);
        let pending = applet.pending.take().expect("pending");
        assert!(applet.resume_pending(pending, &mut ctx));
        let out = std::str::from_utf8(&applet.out_buf).expect("utf8");
        assert_eq!(out, "Server still has connections attached to it, cannot remove it.\n\n");
        assert_eq!(ctx.proxies[0].srv_set().status_at(0), Some(crate::check::ServerStatus::Maint as u8));
    }

    /// `disable frontend` parks until every worker has paused its listeners, then answers.
    #[test]
    fn frontend_control_waits_for_the_workers_before_answering() {
        let _s = serial();
        let cfg = alcyon_config::parse_str("defaults\n  mode http\nfrontend f\n  bind 127.0.0.1:8080\n").expect("parse");
        let mut proxies = crate::engine::Engine::build_shared_state(&cfg).expect("proxies");
        let (a, _b) = std::os::unix::net::UnixStream::pair().expect("pair");
        let mailboxes = crate::mailbox::Mailboxes::new(2).expect("eventfd");
        let mut applet = CliApplet::new(a, Tick::ETERNITY);
        let mut ctx = test_ctx(&mut proxies, &mailboxes);
        applet.handle_frontend_control("disable frontend f", &mut ctx);
        assert!(matches!(&applet.pending, Some(Pending::FrontendControl(_))), "parked");
        let p = applet.pending.take().expect("pending");
        assert!(!applet.resume_pending(p, &mut ctx), "no replies yet");
        assert!(matches!(&applet.pending, Some(Pending::FrontendControl(_))), "kept pending");
        let mut gather = None;
        for m in mailboxes.take(0) {
            if let crate::mailbox::Msg::PauseFrontend(_, g) = m {
                gather = Some(g);
            }
        }
        let gather = gather.expect("no PauseFrontend");
        gather.reply(0, ());
        gather.reply(1, ());
        let p = applet.pending.take().expect("counting");
        assert!(applet.resume_pending(p, &mut ctx));
        assert_eq!(std::str::from_utf8(&applet.out_buf).expect("utf8"), "\n");
        assert_eq!(proxies[0].frontend_state.state(), crate::engine::FrontendState::PAUSED);
    }

    /// `set dynamic-cookie-key` parks until every worker has published the new table, then
    /// answers with the empty line `HAProxy` prints.
    #[test]
    fn dynamic_cookie_key_waits_for_the_workers_before_answering() {
        let _s = serial();
        let cfg = alcyon_config::parse_str("defaults\n  mode http\nbackend be\n  server s1 127.0.0.1:80\n").expect("parse");
        let mut proxies = crate::engine::Engine::build_shared_state(&cfg).expect("proxies");
        let (a, _b) = std::os::unix::net::UnixStream::pair().expect("pair");
        let mailboxes = crate::mailbox::Mailboxes::new(2).expect("eventfd");
        let mut applet = CliApplet::new(a, Tick::ETERNITY);
        let mut ctx = test_ctx(&mut proxies, &mailboxes);
        applet.handle_set_dynamic_cookie_key("backend be other", &mut ctx);
        assert!(matches!(&applet.pending, Some(Pending::DynCookie { .. })), "parked");
        let p = applet.pending.take().expect("pending");
        assert!(!applet.resume_pending(p, &mut ctx), "no replies yet");
        assert!(matches!(&applet.pending, Some(Pending::DynCookie { .. })), "kept pending");
        let mut gather = None;
        for m in mailboxes.take(0) {
            if let crate::mailbox::Msg::Table(_, g) = m {
                gather = Some(g);
            }
        }
        let gather = gather.expect("no Table");
        gather.reply(0, 1);
        gather.reply(1, 0);
        let p = applet.pending.take().expect("counting");
        assert!(applet.resume_pending(p, &mut ctx));
        assert_eq!(std::str::from_utf8(&applet.out_buf).expect("utf8"), "\n");
    }

    /// The error paths of the two dynamic-cookie commands answer HAProxy's messages.
    #[test]
    fn dynamic_cookie_errors_answer_haproxy_messages() {
        let _s = serial();
        let cfg = alcyon_config::parse_str("defaults\n  mode http\nbackend be\n  server s1 127.0.0.1:80\n").expect("parse");
        let mut proxies = crate::engine::Engine::build_shared_state(&cfg).expect("proxies");
        let (a, _b) = std::os::unix::net::UnixStream::pair().expect("pair");
        let mailboxes = crate::mailbox::Mailboxes::new(1).expect("eventfd");
        let mut applet = CliApplet::new(a, Tick::ETERNITY);
        let mut ctx = test_ctx(&mut proxies, &mailboxes);
        for (rest, enable, want) in [
            ("backend", true, "A backend name is expected."),
            ("backend nosuch", true, "No such backend."),
            ("backend nosuch x", true, "No such backend."),
            ("backend be", true, "String value expected."),
            ("backend nosuch", false, "No such backend."),
            ("backend", false, "A backend name is expected."),
        ] {
            applet.out_buf.clear();
            applet.is_done = false;
            if enable {
                applet.handle_set_dynamic_cookie_key(rest, &mut ctx);
            } else {
                applet.handle_dynamic_cookie_toggle(rest, false, &mut ctx);
            }
            let out = std::str::from_utf8(&applet.out_buf).expect("utf8");
            assert_eq!(out.trim(), want, "{rest:?}");
            assert!(applet.is_done, "the command closed the connection");
        }
    }

    /// `enable dynamic-cookie` parks the same way.
    #[test]
    fn dynamic_cookie_toggle_waits_for_the_workers_before_answering() {
        let _s = serial();
        let cfg = alcyon_config::parse_str("defaults\n  mode http\nbackend be\n  server s1 127.0.0.1:80\n").expect("parse");
        let mut proxies = crate::engine::Engine::build_shared_state(&cfg).expect("proxies");
        let (a, _b) = std::os::unix::net::UnixStream::pair().expect("pair");
        let mailboxes = crate::mailbox::Mailboxes::new(2).expect("eventfd");
        let mut applet = CliApplet::new(a, Tick::ETERNITY);
        let mut ctx = test_ctx(&mut proxies, &mailboxes);
        applet.handle_dynamic_cookie_toggle("backend be", true, &mut ctx);
        let p = applet.pending.take().expect("pending");
        assert!(!applet.resume_pending(p, &mut ctx), "no replies yet");
        let mut gather = None;
        for m in mailboxes.take(0) {
            if let crate::mailbox::Msg::Table(_, g) = m {
                gather = Some(g);
            }
        }
        let gather = gather.expect("no Table");
        gather.reply(0, 1);
        gather.reply(1, 0);
        let p = applet.pending.take().expect("counting");
        assert!(applet.resume_pending(p, &mut ctx));
    }

    /// P2: a change that finds the guard held waits, as in `HAProxy`, and runs when it is released.
    #[test]
    fn a_second_del_server_waits_for_the_change_guard_and_then_runs() {
        let _s = serial();
        let cfg = alcyon_config::parse_str("defaults\n  mode http\nbackend be\n  server s1 127.0.0.1:80 disabled\n").expect("parse");
        let mut proxies = crate::engine::Engine::build_shared_state(&cfg).expect("proxies");
        let (a, _b) = std::os::unix::net::UnixStream::pair().expect("pair");
        let mailboxes = crate::mailbox::Mailboxes::new(1).expect("eventfd");
        let mut applet = CliApplet::new(a, Tick::ETERNITY);
        let mut ctx = test_ctx(&mut proxies, &mailboxes);
        let held = RetireGuard::try_acquire().expect("acquire");
        applet.handle_del_server("be/s1", &mut ctx);
        assert!(matches!(&applet.pending, Some(Pending::Wait(c)) if c == "del server be/s1"), "parked, not refused");
        assert_eq!(applet.out_buf.len(), 0);
        drop(held);
        assert!(matches!(mailboxes.take(0).as_slice(), [crate::mailbox::Msg::Wake(_)]), "the release woke the connection");
        // Another change took the guard first: the command parks again.
        let other = RetireGuard::try_acquire().expect("acquire");
        let p = applet.pending.take().expect("parked");
        assert!(!applet.resume_pending(p, &mut ctx));
        assert!(matches!(&applet.pending, Some(Pending::Wait(_))));
        drop(other);
        let _ = mailboxes.take(0);
        let p = applet.pending.take().expect("parked");
        assert!(!applet.resume_pending(p, &mut ctx), "it runs now: the count round is out");
        let Some(crate::mailbox::Msg::Retire { gather, .. }) = mailboxes.take(0).into_iter().next() else { panic!("no Retire") };
        gather.reply(0, 0);
        let p = applet.pending.take().expect("counting");
        assert!(!applet.resume_pending(p, &mut ctx), "table publish is out");
        let Some(crate::mailbox::Msg::Table(t, g)) = mailboxes.take(0).into_iter().find(|m| matches!(m, crate::mailbox::Msg::Table(..))) else { panic!("no table") };
        let p = applet.pending.take().expect("publishing");
        assert!(!applet.resume_pending(p, &mut ctx), "waits while table publish is pending");
        g.reply(0, t.epoch());
        let p = applet.pending.take().expect("publishing");
        assert!(applet.resume_pending(p, &mut ctx));
        assert_eq!(std::str::from_utf8(&applet.out_buf).expect("utf8"), "Server deleted.\n\n");
        assert!(!change_state().busy && change_state().waiters.is_empty());
    }

    #[test]
    fn a_second_del_backend_waits_for_the_change_guard() {
        let _s = serial();
        let cfg = alcyon_config::parse_str("defaults\n  mode http\nbackend be\n").expect("parse");
        let mut proxies = crate::engine::Engine::build_shared_state(&cfg).expect("proxies");
        let (a, _b) = std::os::unix::net::UnixStream::pair().expect("pair");
        let mailboxes = crate::mailbox::Mailboxes::new(1).expect("eventfd");
        let mut applet = CliApplet::new(a, Tick::ETERNITY);
        let mut ctx = test_ctx(&mut proxies, &mailboxes);
        let held = RetireGuard::try_acquire().expect("acquire");
        applet.handle_del_backend("be", &mut ctx);
        assert!(matches!(&applet.pending, Some(Pending::Wait(c)) if c == "del backend be"));
        drop(held);
        applet.handle_del_backend("be x", &mut ctx);
        assert!(std::str::from_utf8(&applet.out_buf).expect("utf8").ends_with("Usage: del backend <name>.\n\n"));
    }

    /// The whole of `del backend` with one worker: door, count, table, answer.
    #[test]
    fn del_backend_counts_then_publishes_the_table_without_it() {
        let _s = serial();
        let cfg = alcyon_config::parse_str("defaults\n  mode http\nbackend be\nbackend other\n").expect("parse");
        let mut proxies = crate::engine::Engine::build_shared_state(&cfg).expect("proxies");
        proxies[0].unpublished.set(true);
        let (a, _b) = std::os::unix::net::UnixStream::pair().expect("pair");
        let mailboxes = crate::mailbox::Mailboxes::new(1).expect("eventfd");
        let mut applet = CliApplet::new(a, Tick::ETERNITY);
        let mut ctx = test_ctx(&mut proxies, &mailboxes);

        // A stream is attached: the refusal puts the backend back as it was.
        applet.handle_del_backend("be", &mut ctx);
        assert_eq!(ctx.proxies[0].unpublished.state(), crate::engine::SharedFlag::RETIRING, "the door is closed");
        let Some(crate::mailbox::Msg::Retire { be: 0, srv: None, gather }) = mailboxes.take(0).into_iter().next() else { panic!("no Retire") };
        let p = applet.pending.take().expect("counting");
        assert!(!applet.resume_pending(p, &mut ctx), "not every worker has answered");
        gather.reply(0, 2);
        let p = applet.pending.take().expect("counting");
        assert!(applet.resume_pending(p, &mut ctx));
        assert_eq!(std::str::from_utf8(&applet.out_buf).expect("utf8"), "Backend still has attached streams on it.\n\n");
        assert_eq!(ctx.proxies[0].unpublished.state(), crate::engine::SharedFlag::UNPUBLISHED);

        // A client that closes while the workers count leaves it as it was.
        applet.out_buf.clear();
        applet.handle_del_backend("be", &mut ctx);
        drop(applet.pending.take());
        assert_eq!(ctx.proxies[0].unpublished.state(), crate::engine::SharedFlag::UNPUBLISHED);
        let _ = mailboxes.take(0);

        // Nothing held: the table without it goes to every worker, and the answer waits for them.
        applet.handle_del_backend("be", &mut ctx);
        let Some(crate::mailbox::Msg::Retire { gather, .. }) = mailboxes.take(0).into_iter().next() else { panic!("no Retire") };
        gather.reply(0, 0);
        let p = applet.pending.take().expect("counting");
        assert!(!applet.resume_pending(p, &mut ctx), "the table is out");
        let Some(crate::mailbox::Msg::Table(t, g)) = mailboxes.take(0).into_iter().find(|m| matches!(m, crate::mailbox::Msg::Table(..))) else { panic!("no table") };
        assert_eq!((t.epoch(), &*t[0].name, t.slot_by_name("be"), t.slot_by_name("other")), (2, "", None, Some(1)));
        let p = applet.pending.take().expect("publishing");
        assert!(!applet.resume_pending(p, &mut ctx), "a worker still reads the old table");
        g.reply(0, t.epoch());
        let p = applet.pending.take().expect("publishing");
        assert!(applet.resume_pending(p, &mut ctx));
        assert_eq!(std::str::from_utf8(&applet.out_buf).expect("utf8"), "Backend deleted.\n\n");
        assert!(!change_state().busy);
    }

    #[test]
    fn add_server_waits_for_table_publish_and_finishes() {
        let _s = serial();
        let cfg = alcyon_config::parse_str("defaults\n  mode http\nbackend be\n  balance roundrobin\n  server s1 127.0.0.1:80\n").expect("parse");
        let mut proxies = crate::engine::Engine::build_shared_state(&cfg).expect("proxies");
        let (a, _b) = std::os::unix::net::UnixStream::pair().expect("pair");
        let mailboxes = crate::mailbox::Mailboxes::new(1).expect("eventfd");
        let mut applet = CliApplet::new(a, Tick::ETERNITY);
        let mut ctx = test_ctx(&mut proxies, &mailboxes);

        let held = RetireGuard::try_acquire().expect("acquire");
        applet.handle_add_server("be/s2 127.0.0.1:81", &mut ctx);
        assert!(matches!(&applet.pending, Some(Pending::Wait(c)) if c == "add server be/s2 127.0.0.1:81"));
        drop(held);
        let _ = mailboxes.take(0);
        let p = applet.pending.take().expect("wait");
        assert!(!applet.resume_pending(p, &mut ctx), "table publish is out");
        let mut table = None;
        for m in mailboxes.take(0) {
            if let crate::mailbox::Msg::Table(t, g) = m {
                table = Some((t, g));
            }
        }
        let (t, g) = table.expect("no table publish");
        let p = applet.pending.take().expect("publishing");
        assert!(!applet.resume_pending(p, &mut ctx), "waits while table publish is pending");
        g.reply(0, t.epoch());
        let p = applet.pending.take().expect("publishing");
        assert!(applet.resume_pending(p, &mut ctx));
        assert_eq!(std::str::from_utf8(&applet.out_buf).expect("utf8"), "New server registered.\n\n");
        assert!(!change_state().busy);
    }

    /// The `udp@`/`udp4@`/`udp6@` prefixes select the dgram protocol, which a backend server
    /// cannot use, so `add server` refuses them (matching HAProxy's `unsupported transport for
    /// server address in '<mode>' backend.`).
    #[test]
    fn add_server_refuses_udp_transport() {
        let _s = serial();
        let cfg = alcyon_config::parse_str("defaults\n  mode http\nbackend be\n  balance roundrobin\n  server s1 127.0.0.1:80\n").expect("parse");
        let mut proxies = crate::engine::Engine::build_shared_state(&cfg).expect("proxies");
        let (a, _b) = std::os::unix::net::UnixStream::pair().expect("pair");
        let mailboxes = crate::mailbox::Mailboxes::new(1).expect("eventfd");
        let mut applet = CliApplet::new(a, Tick::ETERNITY);
        let mut ctx = test_ctx(&mut proxies, &mailboxes);

        // No guard held: the change runs straight through to the transport check and the
        // refusal answers in place (no park), dropping the guard as it returns.
        applet.handle_add_server("be/s2 udp@127.0.0.1:81", &mut ctx);
        assert!(applet.pending.is_none(), "refused immediately, not parked");
        assert_eq!(std::str::from_utf8(&applet.out_buf).expect("utf8"), "unsupported transport for server address in 'http' backend.\n\n");
        assert!(!change_state().busy);
    }

    #[test]
    fn add_backend_at_table_limit_refuses_and_cleans_guid() {
        let _s = serial();
        let cfg = alcyon_config::parse_str("defaults dflt\n  mode http\nbackend be\n  server s1 127.0.0.1:80\n").expect("parse");
        let mut full_tbl = crate::engine::Engine::build_shared_state(&cfg).expect("proxies").arc();
        Arc::get_mut(&mut full_tbl).expect("unique").force_full_for_test();
        let mut proxies = crate::engine::Proxies::from_table(full_tbl);
        let (a, _b) = std::os::unix::net::UnixStream::pair().expect("pair");
        let mailboxes = crate::mailbox::Mailboxes::new(1).expect("eventfd");
        let mut applet = CliApplet::new(a, Tick::ETERNITY);
        let mut ctx = test_ctx(&mut proxies, &mailboxes);
        ctx.defaults_sections = &cfg.defaults_sections;
        applet.handle_add_backend("dyn_fail from dflt guid g_tmp", &mut ctx);
        let out = std::str::from_utf8(&applet.out_buf).expect("utf8");
        assert_eq!(out, "Error during backend creation : Maximum number of proxies (131072) reached.\n\n");
        assert!(!ctx.proxies.table().guids().lock().unwrap().contains("g_tmp"));
    }

    #[test]
    fn add_backend_waits_for_table_publish_and_del_server_releases_guid() {
        let _s = serial();
        let cfg = alcyon_config::parse_str(
            "defaults dflt\n  mode http\nbackend be\n  server s1 127.0.0.1:80 disabled guid g_srv\n",
        )
        .expect("parse");
        let mut proxies = crate::engine::Engine::build_shared_state(&cfg).expect("proxies");
        let (a, _b) = std::os::unix::net::UnixStream::pair().expect("pair");
        let mailboxes = crate::mailbox::Mailboxes::new(1).expect("eventfd");
        let mut applet = CliApplet::new(a, Tick::ETERNITY);
        let mut ctx = test_ctx(&mut proxies, &mailboxes);
        ctx.defaults_sections = &cfg.defaults_sections;

        // Pending::AddBackend waits for table publish before answering.
        applet.handle_add_backend("dyn_w from dflt", &mut ctx);
        let mut table = None;
        for m in mailboxes.take(0) {
            if let crate::mailbox::Msg::Table(t, g) = m {
                table = Some((t, g));
            }
        }
        let (t, g) = table.expect("no add_backend publish");
        let p = applet.pending.take().expect("publishing");
        assert!(!applet.resume_pending(p, &mut ctx), "waits while publish pending");
        g.reply(0, t.epoch());
        let p = applet.pending.take().expect("publishing");
        assert!(applet.resume_pending(p, &mut ctx));
        assert_eq!(std::str::from_utf8(&applet.out_buf).expect("utf8"), "New backend registered.\n\n");

        // del server releases server GUID from the process GUID tree.
        applet.out_buf.clear();
        applet.handle_del_server("be/s1", &mut ctx);
        let p = applet.pending.take().expect("retire counts");
        let Pending::Retire { ref counts, .. } = p else { panic!("expected Retire") };
        let counts = Arc::clone(counts);
        for m in mailboxes.take(0) {
            if let crate::mailbox::Msg::Retire { gather, .. } = m {
                gather.reply(0, 0);
            }
        }
        let _ = counts;
        assert!(!applet.resume_pending(p, &mut ctx));
        let mut table = None;
        for m in mailboxes.take(0) {
            if let crate::mailbox::Msg::Table(t, g) = m {
                table = Some((t, g));
            }
        }
        let (t, g) = table.expect("no del_server publish");
        g.reply(0, t.epoch());
        let p = applet.pending.take().expect("publishing");
        assert!(applet.resume_pending(p, &mut ctx));
        assert!(!ctx.proxies.table().guids().lock().unwrap().contains("g_srv"));
    }

    #[test]
    fn parse_wait_duration_units() {
        // The default unit is milliseconds; the other units apply `parse_time_err`'s factors.
        assert_eq!(parse_wait_duration("800"), Some(800));
        assert_eq!(parse_wait_duration("500ms"), Some(500));
        assert_eq!(parse_wait_duration("1s"), Some(1000));
        assert_eq!(parse_wait_duration("1m"), Some(60_000));
        assert_eq!(parse_wait_duration("1h"), Some(3_600_000));
        assert_eq!(parse_wait_duration("1d"), Some(86_400_000));
        assert_eq!(parse_wait_duration("1000us"), Some(1));
        assert_eq!(parse_wait_duration("0"), Some(0));
        // Non-numeric, an invalid unit, and overflow (>= 2^31 ms) are rejected.
        assert_eq!(parse_wait_duration(""), None);
        assert_eq!(parse_wait_duration("abc"), None);
        assert_eq!(parse_wait_duration("1x"), None);
        assert_eq!(parse_wait_duration("100000000s"), None);
    }

    #[test]
    fn wait_check_conditions() {
        let _s = serial();
        let cfg = alcyon_config::parse_str("defaults defsec\n  mode http\nbackend be\n  server s1 127.0.0.1:80\nbackend empty\n").expect("parse");
        let mut proxies = crate::engine::Engine::build_shared_state(&cfg).expect("proxies");
        let (a, _b) = std::os::unix::net::UnixStream::pair().expect("pair");
        let mailboxes = crate::mailbox::Mailboxes::new(1).expect("eventfd");
        let applet = CliApplet::new(a, Tick::ETERNITY);
        let mut checks = Vec::new();
        let mut agent_checks = Vec::new();
        let mut check_index = crate::track::CheckIndex::default();
        let mut agent_index = crate::track::CheckIndex::default();
        let mut ctx = AppletContext {
            proxies: &mut proxies,
            checks: &mut checks,
            agent_checks: &mut agent_checks,
            check_index: &mut check_index,
            agent_index: &mut agent_index,
            timer_updates: None,
            pending_check_ops: None,
            sessions: None,
            wake_queue: None,
            start_time: Instant::now(),
            pid: 0,
            total_tasks: 0,
            run_queue_len: 0,
            now: Tick::ETERNITY,
            mailboxes: &mailboxes,
            defaults_sections: &cfg.defaults_sections,
            worker_id: 0,
            task: TaskRef::NONE,
            idle_pools: None,
            global_log: None,
        };
        // `srv-unknown`: a server in retirement is not yet unknown -> wait; otherwise it is
        // not scheduled for purge.
        ctx.proxies[0].srv_set().at(0).expect("s1").store_status(crate::check::RETIRING);
        assert_eq!(applet.wait_check(&ctx, &WaitCondition::SrvUnknown { be: "be".into(), sv: "s1".into() }), WaitResult::Wait("(null)"));
        ctx.proxies[0].srv_set().at(0).expect("s1").store_status(crate::check::ServerStatus::Up as u8);
        assert_eq!(applet.wait_check(&ctx, &WaitCondition::SrvUnknown { be: "be".into(), sv: "s1".into() }), WaitResult::Fail("Server not scheduled for purge."));

        // `be-unknown`: a name used by a defaults section is not free.
        assert_eq!(applet.wait_check(&ctx, &WaitCondition::BeUnknown { be: "defsec".into() }), WaitResult::Fail("Name already used by a default instance."));
        // A backend in retirement waits; a published one is not scheduled for purge.
        ctx.proxies[0].unpublished.transition(crate::engine::SharedFlag::PUBLISHED, crate::engine::SharedFlag::RETIRING);
        assert_eq!(applet.wait_check(&ctx, &WaitCondition::BeUnknown { be: "be".into() }), WaitResult::Wait("(null)"));
        ctx.proxies[0].unpublished.transition(crate::engine::SharedFlag::RETIRING, crate::engine::SharedFlag::PUBLISHED);
        assert_eq!(applet.wait_check(&ctx, &WaitCondition::BeUnknown { be: "be".into() }), WaitResult::Fail("Backend not scheduled for purge."));

        // `be-removable`: a backend with a live server is not removable; an unpublished empty
        // backend is.
        assert!(matches!(applet.wait_check(&ctx, &WaitCondition::BeRemovable { be: "be".into() }), WaitResult::Fail(_)));
        ctx.proxies[1].unpublished.transition(crate::engine::SharedFlag::PUBLISHED, crate::engine::SharedFlag::UNPUBLISHED);
        assert_eq!(applet.wait_check(&ctx, &WaitCondition::BeRemovable { be: "empty".into() }), WaitResult::Done);
    }

    /// `purge server` on a server named by a sample fetch refuses it, like `del server`.
    #[test]
    fn purge_server_refuses_a_name_refd_server() {
        let _s = serial();
        let cfg = alcyon_config::parse_str("defaults\n  mode http\nbackend be\n  server s1 127.0.0.1:80\n").expect("parse");
        let proxies = crate::engine::Engine::build_shared_state(&cfg).expect("proxies");
        let mut vec = proxies.into_vec();
        vec[0].srv_set_mut().mark_name_refd(0);
        let mut proxies = crate::engine::Proxies::new(vec);
        let (a, _b) = std::os::unix::net::UnixStream::pair().expect("pair");
        let mailboxes = crate::mailbox::Mailboxes::new(1).expect("eventfd");
        let mut applet = CliApplet::new(a, Tick::ETERNITY);
        let mut ctx = test_ctx(&mut proxies, &mailboxes);
        applet.handle_purge_server("be/s1", &mut ctx);
        assert!(applet.pending.is_none(), "refused in place");
        assert_eq!(std::str::from_utf8(&applet.out_buf).expect("utf8"), "This server cannot be removed at runtime due to other configuration elements pointing to it.\n\n");
    }

    /// `purge server` on a server with active streams answers `Server scheduled for purge.`
    /// immediately and flags it for purge, without deleting it.
    #[test]
    fn purge_server_schedules_an_active_server() {
        let _s = serial();
        let cfg = alcyon_config::parse_str("defaults\n  mode http\nbackend be\n  server s1 127.0.0.1:80\n").expect("parse");
        let mut proxies = crate::engine::Engine::build_shared_state(&cfg).expect("proxies");
        let (a, _b) = std::os::unix::net::UnixStream::pair().expect("pair");
        let mailboxes = crate::mailbox::Mailboxes::new(1).expect("eventfd");
        let mut applet = CliApplet::new(a, Tick::ETERNITY);
        let mut ctx = test_ctx(&mut proxies, &mailboxes);
        ctx.proxies[0].srv_set().actconn_inc(0);
        applet.handle_purge_server("be/s1", &mut ctx);
        assert!(applet.pending.is_none(), "answered in place");
        assert_eq!(std::str::from_utf8(&applet.out_buf).expect("utf8"), "Server scheduled for purge.\n\n");
        assert!(ctx.proxies[0].srv_set().to_purge(0), "the server is flagged for purge");
        assert_eq!(ctx.proxies[0].srv_set().at(0).expect("s1").raw_status(), Some(crate::check::ServerStatus::Maint as u8), "the door is closed");
    }

    /// `purge server` parks on the change guard, like `del server`.
    #[test]
    fn purge_server_waits_for_the_change_guard() {
        let _s = serial();
        let cfg = alcyon_config::parse_str("defaults\n  mode http\nbackend be\n  server s1 127.0.0.1:80\n").expect("parse");
        let mut proxies = crate::engine::Engine::build_shared_state(&cfg).expect("proxies");
        let (a, _b) = std::os::unix::net::UnixStream::pair().expect("pair");
        let mailboxes = crate::mailbox::Mailboxes::new(1).expect("eventfd");
        let mut applet = CliApplet::new(a, Tick::ETERNITY);
        let mut ctx = test_ctx(&mut proxies, &mailboxes);
        let held = RetireGuard::try_acquire().expect("acquire");
        applet.handle_purge_server("be/s1", &mut ctx);
        assert!(matches!(&applet.pending, Some(Pending::Wait(c)) if c == "purge server be/s1"));
        drop(held);
    }

    /// `purge all servers` answers the counts of the purge it performed.
    #[test]
    fn purge_all_servers_counts_and_parks_on_the_guard() {
        let _s = serial();
        let cfg = alcyon_config::parse_str("defaults\n  mode http\nbackend be\n  server s1 127.0.0.1:80\n  server s2 127.0.0.1:81\n").expect("parse");
        let mut proxies = crate::engine::Engine::build_shared_state(&cfg).expect("proxies");
        let (a, _b) = std::os::unix::net::UnixStream::pair().expect("pair");
        let mailboxes = crate::mailbox::Mailboxes::new(1).expect("eventfd");
        let mut applet = CliApplet::new(a, Tick::ETERNITY);
        let mut ctx = test_ctx(&mut proxies, &mailboxes);
        // s2 is in use: it is flagged for purge and counted as scheduled.
        ctx.proxies[0].srv_set().actconn_inc(1);
        // Extra words are refused.
        applet.handle_purge_all_servers("be s1", &mut ctx);
        assert!(applet.pending.is_none());
        assert!(std::str::from_utf8(&applet.out_buf).expect("utf8").ends_with("A backend name is expected.\n\n"));
        applet.out_buf.clear();
        // Extra words are refused.
        applet.handle_purge_all_servers("", &mut ctx);
        assert!(std::str::from_utf8(&applet.out_buf).expect("utf8").ends_with("A backend name is expected.\n\n"));
        applet.out_buf.clear();
        // Guard held: the whole purge parks.
        let held = RetireGuard::try_acquire().expect("acquire");
        applet.handle_purge_all_servers("be", &mut ctx);
        assert!(matches!(&applet.pending, Some(Pending::Wait(c)) if c == "purge all servers be"));
        drop(held);
        // No guard: the first idle server is retired and the reply is parked on the count.
        applet.handle_purge_all_servers("be", &mut ctx);
        assert!(matches!(&applet.pending, Some(Pending::PurgeAll { removed, scheduled, skipped, .. }) if *removed == 1 && *scheduled == 1 && *skipped == 0));
        assert!(ctx.proxies[0].srv_set().to_purge(1), "the in-use server is flagged for purge");
        let mut gather = None;
        for m in mailboxes.take(0) {
            if let crate::mailbox::Msg::Retire { gather: g, .. } = m { gather = Some(g); }
        }
        let gather = gather.expect("no Retire");
        gather.reply(0, 0);
        let p = applet.pending.take().expect("counting");
        assert!(!applet.resume_pending(p, &mut ctx), "the table is out");
        let mut table = None;
        for m in mailboxes.take(0) {
            if let crate::mailbox::Msg::Table(t, g) = m { table = Some((t, g)); }
        }
        let (t, g) = table.expect("no table publish");
        let p = applet.pending.take().expect("publishing");
        assert!(!applet.resume_pending(p, &mut ctx), "a worker still reads the old table");
        g.reply(0, t.epoch());
        let p = applet.pending.take().expect("publishing");
        assert!(applet.resume_pending(p, &mut ctx));
        assert_eq!(std::str::from_utf8(&applet.out_buf).expect("utf8"), "Servers backend iteration performed: 1 removed, 1 scheduled, 0 skipped.\n\n");
        assert!(!change_state().busy);
    }

    /// `purge all servers` skips a name-refd server and counts it as skipped.
    #[test]
    fn purge_all_servers_skips_a_name_refd_server() {
        let _s = serial();
        let cfg = alcyon_config::parse_str("defaults\n  mode http\nbackend be\n  server s1 127.0.0.1:80\n  server s2 127.0.0.1:81\n").expect("parse");
        let proxies = crate::engine::Engine::build_shared_state(&cfg).expect("proxies");
        let mut vec = proxies.into_vec();
        vec[0].srv_set_mut().mark_name_refd(1);
        let mut proxies = crate::engine::Proxies::new(vec);
        let (a, _b) = std::os::unix::net::UnixStream::pair().expect("pair");
        let mailboxes = crate::mailbox::Mailboxes::new(1).expect("eventfd");
        let mut applet = CliApplet::new(a, Tick::ETERNITY);
        let mut ctx = test_ctx(&mut proxies, &mailboxes);
        applet.handle_purge_all_servers("be", &mut ctx);
        assert!(matches!(&applet.pending, Some(Pending::PurgeAll { removed, scheduled, skipped, .. }) if *removed == 1 && *scheduled == 0 && *skipped == 1));
        let Some(crate::mailbox::Msg::Retire { gather, .. }) = mailboxes.take(0).into_iter().next() else { panic!("no Retire") };
        gather.reply(0, 0);
        let p = applet.pending.take().expect("counting");
        assert!(!applet.resume_pending(p, &mut ctx), "the table is out");
        let mut table = None;
        for m in mailboxes.take(0) {
            if let crate::mailbox::Msg::Table(t, g) = m { table = Some((t, g)); }
        }
        let (t, g) = table.expect("no table publish");
        let p = applet.pending.take().expect("publishing");
        assert!(!applet.resume_pending(p, &mut ctx), "a worker still reads the old table");
        g.reply(0, t.epoch());
        let p = applet.pending.take().expect("publishing");
        assert!(applet.resume_pending(p, &mut ctx));
        assert_eq!(std::str::from_utf8(&applet.out_buf).expect("utf8"), "Servers backend iteration performed: 1 removed, 0 scheduled, 1 skipped.\n\n");
        assert!(!change_state().busy);
    }

    /// `purge all servers` waits for the retire gather before it does anything.
    #[test]
    fn purge_all_servers_waits_for_the_gather() {
        let _s = serial();
        let cfg = alcyon_config::parse_str("defaults\n  mode http\nbackend be\n  server s1 127.0.0.1:80\n").expect("parse");
        let mut proxies = crate::engine::Engine::build_shared_state(&cfg).expect("proxies");
        let (a, _b) = std::os::unix::net::UnixStream::pair().expect("pair");
        let mailboxes = crate::mailbox::Mailboxes::new(1).expect("eventfd");
        let mut applet = CliApplet::new(a, Tick::ETERNITY);
        let mut ctx = test_ctx(&mut proxies, &mailboxes);
        applet.handle_purge_all_servers("be", &mut ctx);
        let p = applet.pending.take().expect("counting");
        assert!(!applet.resume_pending(p, &mut ctx), "the gather is not ready yet");
        assert!(matches!(&applet.pending, Some(Pending::PurgeAll { .. })), "still purge-all");
    }

    /// `purge all servers` deletes the remaining idle servers one at a time, and removes the
    /// GUID of the first one from the tree.
    #[test]
    fn purge_all_servers_deletes_the_remaining_servers_one_at_a_time() {
        let _s = serial();
        let cfg = alcyon_config::parse_str("defaults\n  mode http\nbackend be\n  server s1 127.0.0.1:80 guid g_s1\n  server s2 127.0.0.1:81\n").expect("parse");
        let mut proxies = crate::engine::Engine::build_shared_state(&cfg).expect("proxies");
        assert!(proxies.table().guids().lock().unwrap_or_else(std::sync::PoisonError::into_inner).contains("g_s1"), "the GUID is registered");
        let (a, _b) = std::os::unix::net::UnixStream::pair().expect("pair");
        let mailboxes = crate::mailbox::Mailboxes::new(1).expect("eventfd");
        let mut applet = CliApplet::new(a, Tick::ETERNITY);
        let mut ctx = test_ctx(&mut proxies, &mailboxes);
        applet.handle_purge_all_servers("be", &mut ctx);
        assert!(matches!(&applet.pending, Some(Pending::PurgeAll { removed, scheduled, skipped, .. }) if *removed == 2 && *scheduled == 0 && *skipped == 0));
        let Some(crate::mailbox::Msg::Retire { gather, .. }) = mailboxes.take(0).into_iter().next() else { panic!("no Retire") };
        gather.reply(0, 0);
        let p = applet.pending.take().expect("counting");
        assert!(!applet.resume_pending(p, &mut ctx), "the first server is deleted, the second is armed");
        let mut table = None;
        let mut second_gather = None;
        for m in mailboxes.take(0) {
            match m {
                crate::mailbox::Msg::Retire { gather, .. } => second_gather = Some(gather),
                crate::mailbox::Msg::Table(t, g) => table = Some((t, g)),
                _ => {}
            }
        }
        let second_gather = second_gather.expect("no Retire for the second server");
        second_gather.reply(0, 0);
        let p = applet.pending.take().expect("counting");
        assert!(!applet.resume_pending(p, &mut ctx), "the table is out");
        let mut table2 = None;
        for m in mailboxes.take(0) {
            if let crate::mailbox::Msg::Table(t, g) = m { table2 = Some((t, g)); }
        }
        let (t, g) = table2.or(table).expect("no table publish");
        let p = applet.pending.take().expect("publishing");
        assert!(!applet.resume_pending(p, &mut ctx), "a worker still reads the old table");
        g.reply(0, t.epoch());
        let p = applet.pending.take().expect("publishing");
        assert!(applet.resume_pending(p, &mut ctx));
        assert_eq!(std::str::from_utf8(&applet.out_buf).expect("utf8"), "Servers backend iteration performed: 2 removed, 0 scheduled, 0 skipped.\n\n");
        drop(ctx);
        assert!(!proxies.table().guids().lock().unwrap_or_else(std::sync::PoisonError::into_inner).contains("g_s1"), "the GUID is gone");
        assert!(t[0].srv_set().live().next().is_none(), "both servers are gone");
    }

    /// `purge all servers` schedules a server that is in use once its turn comes.
    #[test]
    fn purge_all_servers_schedules_a_remaining_server_with_connections() {
        let _s = serial();
        let cfg = alcyon_config::parse_str("defaults\n  mode http\nbackend be\n  server s1 127.0.0.1:80\n  server s2 127.0.0.1:81\n").expect("parse");
        let mut proxies = crate::engine::Engine::build_shared_state(&cfg).expect("proxies");
        let (a, _b) = std::os::unix::net::UnixStream::pair().expect("pair");
        let mailboxes = crate::mailbox::Mailboxes::new(1).expect("eventfd");
        let mut applet = CliApplet::new(a, Tick::ETERNITY);
        let mut ctx = test_ctx(&mut proxies, &mailboxes);
        applet.handle_purge_all_servers("be", &mut ctx);
        let Some(crate::mailbox::Msg::Retire { gather, .. }) = mailboxes.take(0).into_iter().next() else { panic!("no Retire") };
        gather.reply(0, 0);
        let p = applet.pending.take().expect("counting");
        assert!(!applet.resume_pending(p, &mut ctx), "the first server is deleted, the second is armed");
        let mut second_gather = None;
        for m in mailboxes.take(0) {
            if let crate::mailbox::Msg::Retire { gather, .. } = m { second_gather = Some(gather); }
        }
        let second_gather = second_gather.expect("no Retire for the second server");
        second_gather.reply(0, 1);
        let p = applet.pending.take().expect("counting");
        assert!(applet.resume_pending(p, &mut ctx), "the remaining server is still attached");
        assert_eq!(std::str::from_utf8(&applet.out_buf).expect("utf8"), "Servers backend iteration performed: 1 removed, 1 scheduled, 0 skipped.\n\n");
        assert_eq!(proxies[0].srv_set().live().count(), 1, "the second server is still there");
        assert!(proxies[0].srv_set().to_purge(1), "and flagged: HAProxy leaves a server in use to its purge task");
    }

    /// `purge backend` with extra words is refused with a usage line.
    #[test]
    fn purge_backend_refuses_extra_words() {
        let _s = serial();
        let cfg = alcyon_config::parse_str("defaults\n  mode http\nbackend be\n").expect("parse");
        let mut proxies = crate::engine::Engine::build_shared_state(&cfg).expect("proxies");
        let (a, _b) = std::os::unix::net::UnixStream::pair().expect("pair");
        let mailboxes = crate::mailbox::Mailboxes::new(1).expect("eventfd");
        let mut applet = CliApplet::new(a, Tick::ETERNITY);
        let mut ctx = test_ctx(&mut proxies, &mailboxes);
        applet.handle_purge_backend("be x", &mut ctx);
        assert!(applet.pending.is_none());
        assert!(std::str::from_utf8(&applet.out_buf).expect("utf8").ends_with("Usage: purge backend <name>.\n\n"));
    }

    /// `purge backend` parks on the change guard when it is held.
    #[test]
    fn purge_backend_parks_on_the_change_guard() {
        let _s = serial();
        let cfg = alcyon_config::parse_str("defaults\n  mode http\nbackend be\n").expect("parse");
        let mut proxies = crate::engine::Engine::build_shared_state(&cfg).expect("proxies");
        proxies[0].unpublished.set(true);
        let (a, _b) = std::os::unix::net::UnixStream::pair().expect("pair");
        let mailboxes = crate::mailbox::Mailboxes::new(1).expect("eventfd");
        let mut applet = CliApplet::new(a, Tick::ETERNITY);
        let mut ctx = test_ctx(&mut proxies, &mailboxes);
        let held = RetireGuard::try_acquire().expect("acquire");
        applet.handle_purge_backend("be", &mut ctx);
        assert!(matches!(&applet.pending, Some(Pending::Wait(c)) if c == "purge backend be"));
        drop(held);
        applet.handle_purge_backend("be", &mut ctx);
        assert!(matches!(&applet.pending, Some(Pending::DelBackend { .. })));
    }

    /// `purge backend` refuses a backend with a server not flagged for purge.
    #[test]
    fn purge_backend_refuses_a_server_not_flagged_for_purge() {
        let _s = serial();
        let cfg = alcyon_config::parse_str("defaults\n  mode http\nbackend be\n  server s1 127.0.0.1:80\n").expect("parse");
        let mut proxies = crate::engine::Engine::build_shared_state(&cfg).expect("proxies");
        proxies[0].unpublished.set(true);
        let (a, _b) = std::os::unix::net::UnixStream::pair().expect("pair");
        let mailboxes = crate::mailbox::Mailboxes::new(1).expect("eventfd");
        let mut applet = CliApplet::new(a, Tick::ETERNITY);
        let mut ctx = test_ctx(&mut proxies, &mailboxes);
        applet.handle_purge_backend("be", &mut ctx);
        assert!(std::str::from_utf8(&applet.out_buf).expect("utf8").ends_with("At least one server not flagged for purge.\n\n"));
        assert!(applet.pending.is_none());
        // Flag the server: the purge goes through.
        ctx.proxies[0].srv_set().set_to_purge(0, true);
        applet.handle_purge_backend("be", &mut ctx);
        assert!(matches!(&applet.pending, Some(Pending::DelBackend { .. })));
    }

    /// `purge all servers` retires the check of the first idle server, through the
    /// `Pending::PurgeAll` resume arm.
    #[test]
    fn purge_all_servers_retires_the_check_of_the_first_idle_server() {
        let _s = serial();
        let cfg = alcyon_config::parse_str("defaults\n  mode http\nbackend be\n  server s1 127.0.0.1:80 check inter 1s\n").expect("parse");
        let mut proxies = crate::engine::Engine::build_shared_state(&cfg).expect("proxies");
        let (a, _b) = std::os::unix::net::UnixStream::pair().expect("pair");
        let mailboxes = crate::mailbox::Mailboxes::new(1).expect("eventfd");
        let mut applet = CliApplet::new(a, Tick::ETERNITY);
        let mut ctx = test_ctx(&mut proxies, &mailboxes);
        // A check state for the first server, registered in the index.
        let mut checks = Vec::new();
        let mut check_index = crate::track::CheckIndex::default();
        let check = crate::check::ServerCheckState::new(0, 0, std::net::SocketAddr::from(([127, 0, 0, 1], 80)), crate::check::ServerCheckConfig::default(), Tick::ETERNITY);
        let idx = check_index.alloc_slot(&mut checks, check);
        ctx.checks = &mut checks;
        ctx.check_index = &mut check_index;
        assert_eq!(idx, 0);
        // An agent check for the same server, registered in the agent index.
        let mut agent_checks = Vec::new();
        let mut agent_index = crate::track::CheckIndex::default();
        let agent = crate::agent_check::AgentCheckState::new(0, 0, std::net::SocketAddr::from(([127, 0, 0, 1], 80)), alcyon_config::ast::AgentCheckConfig { enabled: true, ..Default::default() }, Tick::ETERNITY);
        let aidx = agent_index.alloc_slot(&mut agent_checks, agent);
        ctx.agent_checks = &mut agent_checks;
        ctx.agent_index = &mut agent_index;
        assert_eq!(aidx, 0);
        let mut ops = Vec::new();
        ctx.pending_check_ops = Some(&mut ops);
        applet.handle_purge_all_servers("be", &mut ctx);
        assert!(matches!(&applet.pending, Some(Pending::PurgeAll { removed, scheduled, skipped, .. }) if *removed == 1 && *scheduled == 0 && *skipped == 0));
        let Some(crate::mailbox::Msg::Retire { gather, .. }) = mailboxes.take(0).into_iter().next() else { panic!("no Retire") };
        gather.reply(0, 0);
        let p = applet.pending.take().expect("counting");
        assert!(!applet.resume_pending(p, &mut ctx), "the table is out");
        let mut table = None;
        for m in mailboxes.take(0) {
            if let crate::mailbox::Msg::Table(t, g) = m { table = Some((t, g)); }
        }
        let (t, g) = table.expect("no table publish");
        let p = applet.pending.take().expect("publishing");
        assert!(!applet.resume_pending(p, &mut ctx), "a worker still reads the old table");
        g.reply(0, t.epoch());
        let p = applet.pending.take().expect("publishing");
        assert!(applet.resume_pending(p, &mut ctx));
        assert_eq!(std::str::from_utf8(&applet.out_buf).expect("utf8"), "Servers backend iteration performed: 1 removed, 0 scheduled, 0 skipped.\n\n");
        assert!(!checks[0].enabled, "the check is retired");
        assert_eq!(checks[0].last_status_code, "RETIRED");
        assert!(!agent_checks[0].enabled, "the agent check is retired");
        assert_eq!(agent_checks[0].last_status_code, "RETIRED");
        assert!(agent_index.get(0, 0, &agent_checks).is_none(), "the agent check is out of the index");
        assert!(matches!(&ops[..], [PendingCheckOp::RetireCheck(0), PendingCheckOp::RetireAgent(0)]), "the ops are RetireCheck and RetireAgent, got {ops:?}");
    }

    /// `purge all servers` retires a check the index misses, by scanning the checks.
    #[test]
    fn purge_all_servers_retires_a_check_the_index_misses() {
        let _s = serial();
        let cfg = alcyon_config::parse_str("defaults\n  mode http\nbackend be\n  server s1 127.0.0.1:80 check inter 1s\n").expect("parse");
        let mut proxies = crate::engine::Engine::build_shared_state(&cfg).expect("proxies");
        let (a, _b) = std::os::unix::net::UnixStream::pair().expect("pair");
        let mailboxes = crate::mailbox::Mailboxes::new(1).expect("eventfd");
        let mut applet = CliApplet::new(a, Tick::ETERNITY);
        let mut ctx = test_ctx(&mut proxies, &mailboxes);
        let mut checks = Vec::new();
        checks.push(crate::check::ServerCheckState::new(0, 0, std::net::SocketAddr::from(([127, 0, 0, 1], 80)), crate::check::ServerCheckConfig::default(), Tick::ETERNITY));
        ctx.checks = &mut checks;
        let mut ops = Vec::new();
        ctx.pending_check_ops = Some(&mut ops);
        applet.handle_purge_all_servers("be", &mut ctx);
        let Some(crate::mailbox::Msg::Retire { gather, .. }) = mailboxes.take(0).into_iter().next() else { panic!("no Retire") };
        gather.reply(0, 0);
        let p = applet.pending.take().expect("counting");
        assert!(!applet.resume_pending(p, &mut ctx), "the table is out");
        let mut table = None;
        for m in mailboxes.take(0) {
            if let crate::mailbox::Msg::Table(t, g) = m { table = Some((t, g)); }
        }
        let (t, g) = table.expect("no table publish");
        let p = applet.pending.take().expect("publishing");
        assert!(!applet.resume_pending(p, &mut ctx), "a worker still reads the old table");
        g.reply(0, t.epoch());
        let p = applet.pending.take().expect("publishing");
        assert!(applet.resume_pending(p, &mut ctx));
        assert!(!checks[0].enabled, "the check is retired");
        assert!(matches!(&ops[..], [PendingCheckOp::RetireCheck(0)]), "the op is RetireCheck, got {ops:?}");
    }

    #[test]
    fn resume_pending_waits() {
        let _s = serial();
        let cfg = alcyon_config::parse_str("defaults\n  mode http\nbackend be\n  server s1 127.0.0.1:80\n").expect("parse");
        let mut proxies = crate::engine::Engine::build_shared_state(&cfg).expect("proxies");
        let (a, _b) = std::os::unix::net::UnixStream::pair().expect("pair");
        let mailboxes = crate::mailbox::Mailboxes::new(1).expect("eventfd");
        let mut applet = CliApplet::new(a, Tick::ETERNITY);
        let mut checks = Vec::new();
        let mut agent_checks = Vec::new();
        let mut check_index = crate::track::CheckIndex::default();
        let mut agent_index = crate::track::CheckIndex::default();
        let mut ctx = AppletContext {
            proxies: &mut proxies,
            checks: &mut checks,
            agent_checks: &mut agent_checks,
            check_index: &mut check_index,
            agent_index: &mut agent_index,
            timer_updates: None,
            pending_check_ops: None,
            sessions: None,
            wake_queue: None,
            start_time: Instant::now(),
            pid: 0,
            total_tasks: 0,
            run_queue_len: 0,
            now: Tick::ETERNITY,
            mailboxes: &mailboxes,
            defaults_sections: &[],
            worker_id: 0,
            task: TaskRef::NONE,
            idle_pools: None,
            global_log: None,
        };

        // A condition that already holds answers `Done.` (a server in maintenance is removable).
        ctx.proxies[0].srv_set().at(0).expect("s1").store_status(crate::check::ServerStatus::Maint as u8);
        applet.out_buf.clear();
        applet.pending = Some(Pending::WaitFor { start: Tick(0), deadline: Tick::ETERNITY, next: Tick::ETERNITY, msg: "(null)", condition: WaitCondition::SrvRemovable { be: "be".into(), sv: "s1".into() }, uninterruptible: false, kill: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)) });
        let p = applet.pending.take().expect("pending");
        assert!(applet.resume_pending(p, &mut ctx));
        assert_eq!(std::str::from_utf8(&applet.out_buf).expect("utf8"), "Done.\n\n");

        // A condition that cannot hold answers `Failed. <reason>` (a server not in maintenance).
        ctx.proxies[0].srv_set().at(0).expect("s1").store_status(crate::check::ServerStatus::Up as u8);
        applet.out_buf.clear();
        applet.pending = Some(Pending::WaitFor { start: Tick(0), deadline: Tick::ETERNITY, next: Tick::ETERNITY, msg: "(null)", condition: WaitCondition::SrvRemovable { be: "be".into(), sv: "s1".into() }, uninterruptible: false, kill: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)) });
        let p = applet.pending.take().expect("pending");
        assert!(applet.resume_pending(p, &mut ctx));
        assert_eq!(std::str::from_utf8(&applet.out_buf).expect("utf8"), "Failed. Only servers in maintenance mode can be deleted.\n\n");

        // A condition that still waits (a retiring server is not yet unknown) answers nothing and
        // parks again until the deadline.
        ctx.proxies[0].srv_set().at(0).expect("s1").store_status(crate::check::RETIRING);
        applet.out_buf.clear();
        applet.pending = Some(Pending::WaitFor { start: Tick(0), deadline: Tick(1000), next: Tick(1000), msg: "(null)", condition: WaitCondition::SrvUnknown { be: "be".into(), sv: "s1".into() }, uninterruptible: false, kill: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)) });
        let p = applet.pending.take().expect("pending");
        assert!(!applet.resume_pending(p, &mut ctx));
        assert!(matches!(applet.pending, Some(Pending::WaitFor { condition: WaitCondition::SrvUnknown { .. }, .. })), "kept pending");

        // On the deadline the wait ends: a bare duration is `Done.`, a held condition is `Wait delay expired.`.
        applet.out_buf.clear();
        ctx.now = Tick(1000);
        applet.pending = Some(Pending::WaitFor { start: Tick(0), deadline: Tick(1000), next: Tick(1000), msg: "(null)", condition: WaitCondition::None, uninterruptible: false, kill: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)) });
        let p = applet.pending.take().expect("pending");
        assert!(applet.resume_pending(p, &mut ctx));
        assert_eq!(std::str::from_utf8(&applet.out_buf).expect("utf8"), "Done.\n\n");
        applet.out_buf.clear();
        ctx.now = Tick(1000);
        applet.pending = Some(Pending::WaitFor { start: Tick(0), deadline: Tick(1000), next: Tick(1000), msg: "(null)", condition: WaitCondition::SrvUnknown { be: "be".into(), sv: "s1".into() }, uninterruptible: false, kill: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)) });
        let p = applet.pending.take().expect("pending");
        assert!(applet.resume_pending(p, &mut ctx));
        assert_eq!(std::str::from_utf8(&applet.out_buf).expect("utf8"), "Wait delay expired. (null)\n\n");
    }

    /// `show servers conn` without a pool (the unit-test shape): the row is printed with the
    /// zeroed idle counters, and the interactive prompt is appended.
    #[test]
    fn show_servers_conn_without_pools_and_interactive() {
        let cfg = alcyon_config::parse_str("defaults\n  mode http\nbackend be\n  server s1 127.0.0.1:80\n").expect("parse");
        let mut proxies = crate::engine::Engine::build_shared_state(&cfg).expect("proxies");
        let (a, _b) = std::os::unix::net::UnixStream::pair().expect("pair");
        let mailboxes = crate::mailbox::Mailboxes::new(1).expect("eventfd");
        let mut applet = CliApplet::new(a, Tick::ETERNITY);
        applet.interactive = true;
        let mut ctx = test_ctx(&mut proxies, &mailboxes);
        applet.handle_show_servers_conn(None, &mut ctx);
        let out = std::str::from_utf8(&applet.out_buf).expect("utf8").to_string();
        assert!(out.contains("be/s1"), "out: {out:?}");
        assert!(out.ends_with("\n> "), "out: {out:?}");

        // A backend name that is not a backend: the refusal, with the prompt too.
        applet.out_buf.clear();
        applet.handle_show_servers_conn(Some("nope"), &mut ctx);
        let out = std::str::from_utf8(&applet.out_buf).expect("utf8").to_string();
        assert_eq!(out, "Can't find backend.\n\n> ", "out: {out:?}");

        // A frontend name is not a backend either.
        applet.out_buf.clear();
        applet.handle_show_servers_conn(Some("f"), &mut ctx);
        let out = std::str::from_utf8(&applet.out_buf).expect("utf8").to_string();
        assert_eq!(out, "Can't find backend.\n\n> ", "out: {out:?}");
    }
}

#[cfg(test)]
mod wait_next_tests {
    use super::{wait_next, Tick};

    /// `cli_io_handler_wait`'s backoff for a 3 s wait: 1 ms first, half the elapsed time plus one
    /// after, at most 300 ms (a tenth), never past the deadline; at least 1 ms for a short wait.
    #[test]
    fn backs_off_to_a_tenth_and_stops_at_the_deadline() {
        let (start, deadline) = (Tick(10), Tick(3010));
        assert_eq!(wait_next(start, deadline, Tick(10)), Tick(11));
        assert_eq!(wait_next(start, deadline, Tick(110)), Tick(161));
        assert_eq!(wait_next(start, deadline, Tick(1010)), Tick(1310));
        assert_eq!(wait_next(start, deadline, Tick(2910)), Tick(3010));
        assert_eq!(wait_next(Tick(10), Tick(15), Tick(10)), Tick(11));
    }
}
