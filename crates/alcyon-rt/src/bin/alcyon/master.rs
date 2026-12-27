// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! The master process of `-W -S <socket>` (T200), HAProxy's master CLI.
//!
//! The master runs no proxy. It holds the `-S` socket, starts the binary again as a worker
//! process, and on every reload starts another worker, which takes the listening sockets
//! over from the serving one (`-x <dir>/<pid>.sock`) and soft-stops it (`-sf`). A worker
//! whose configuration does not load exits; the serving worker is never told anything, so
//! it goes on serving. See `tasks/T200-master-cli.md`.
//!
//! The link with a worker:
//! - env `ALCYON_MASTER_DIR=<dir>`: the worker binds an admin CLI socket `<dir>/<pid>.sock`,
//!   which `@1 <cmd>` is forwarded to and the next worker's `-x` takes the listeners from;
//! - its stderr is a pipe the master reads: copied to the master's stderr, and kept as the
//!   startup logs until the worker writes [`READY_MARK`], its "loaded" signal (on the same
//!   pipe, so its own startup lines are always ahead of the master's "Loading success.").

use crate::daemon::Detached;
use std::collections::HashMap;
use std::io::{self, BufRead, Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::process::{self, Child, Command, Stdio};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rustix::process::{kill_process, Pid, Signal};

/// The line a worker started by a master writes on stderr once every thread listens.
pub const READY_MARK: &str = "\u{1}alcyon-worker-ready";
/// The environment variable that makes a process a master's worker.
pub const MASTER_DIR_ENV: &str = "ALCYON_MASTER_DIR";

const VERSION: &str = env!("CARGO_PKG_VERSION");
const STARTUP_LOG_CAP: usize = 256 * 1024;

const HELP: &[(&str, &str)] = &[
    ("@!<pid>", "send a command to the <pid> process"),
    ("@<relative pid>", "send a command to the <relative pid> process"),
    ("@master", "send a command to the master process"),
    ("echo <text>", "print text to the output"),
    ("hard-reload", "achieve a hard-reload (-st) of haproxy"),
    ("operator", "lower the level of the current CLI session to operator"),
    ("reload", "achieve a soft-reload (-sf) of haproxy"),
    ("show cli level", "display the level of the current CLI session"),
    ("show cli sockets", "dump list of cli sockets"),
    ("show env [var]", "dump environment variables known to the process"),
    ("show proc", "show processes status"),
    ("show startup-logs", "report logs emitted during HAProxy startup"),
    ("show version", "show version of the current process"),
    ("user", "lower the level of the current CLI session to user"),
    ("help [<command>]", "list matching or all commands"),
    ("prompt [help | n | i | p | timed ]*", "toggle interactive mode with prompt"),
    ("quit", "disconnect"),
];

/// `-S <path>[,<option>[,<value>]]...`.
#[derive(Debug, Clone)]
pub struct MasterSocket {
    pub path: PathBuf,
    pub mode: Option<u32>,
    /// `uid <n>` / `user <name>`, resolved at parse time, applied on the temporary
    /// name before the rename (UNIXOWNER).
    pub uid: Option<i32>,
    /// `gid <n>` / `group <name>`, resolved at parse time, applied on the temporary
    /// name before the rename (UNIXOWNER).
    pub gid: Option<i32>,
    pub level: Level,
}

/// Parses `-S`'s argument. An option Alcyon would not apply is an error, as HAProxy's own
/// unknown keywords are, rather than something dropped.
pub fn parse_socket(raw: &str) -> Result<MasterSocket, String> {
    let mut parts = raw.split(',');
    let addr = parts.next().unwrap_or_default();
    let path = addr.strip_prefix("unix@").unwrap_or(addr);
    if path.is_empty() || (path.contains('@') || (path.contains(':') && !path.contains('/'))) {
        return Err(format!("'{addr}' : the master CLI socket must be a unix socket path in Alcyon."));
    }
    let mut sock = MasterSocket {
        path: PathBuf::from(path),
        mode: None,
        uid: None,
        gid: None,
        level: Level::Admin,
    };
    while let Some(kw) = parts.next() {
        match kw {
            "mode" => {
                let v = parts.next().unwrap_or_default();
                sock.mode = Some(
                    u32::from_str_radix(v, 8)
                        .map_err(|_| format!("'{path} mode' : '{v}' is not an octal mode."))?,
                );
            }
            "level" => {
                let v = parts.next().unwrap_or_default();
                if v.is_empty() {
                    return Err(format!("'{path} level' : ''level' : missing level"));
                }
                match v {
                    "admin" => sock.level = Level::Admin,
                    "operator" => sock.level = Level::Operator,
                    "user" => sock.level = Level::User,
                    other => {
                        return Err(format!(
                            "'{path} level' : ''level' only supports 'user', 'operator', and 'admin' (got '{other}')"
                        ));
                    }
                }
            }
            // `bind_parse_uid`/`bind_parse_gid`/`bind_parse_user`/`bind_parse_group`,
            // as on a `bind` line: applied on the temporary name before the rename. The
            // number is what `atol` makes of the word, cut to 32 bits.
            "uid" | "gid" => {
                let v = parts.next().unwrap_or_default();
                if v.is_empty() {
                    return Err(format!("'{path} {kw}' : ''{kw}' : missing value'"));
                }
                let id = Some(alcyon_config::atol(&v) as i32);
                if kw == "uid" { sock.uid = id } else { sock.gid = id }
            }
            "user" => {
                let v = parts.next().unwrap_or_default();
                let found = nix::unistd::User::from_name(&v).map(|u| u.map(|u| u.uid.as_raw()));
                match found {
                    Ok(Some(uid)) => sock.uid = Some(uid as i32),
                    _ => return Err(format!("'{path} user' : ''user' : unknown user name '{v}''")),
                }
            }
            "group" => {
                let v = parts.next().unwrap_or_default();
                let found = nix::unistd::Group::from_name(&v).map(|g| g.map(|g| g.gid.as_raw()));
                match found {
                    Ok(Some(gid)) => sock.gid = Some(gid as i32),
                    _ => return Err(format!("'{path} group' : ''group' : unknown group name '{v}''")),
                }
            }
            "expose-fd" | "maxconn" | "name" | "process" | "accept-netscaler-cip"
            | "accept-proxy" | "backlog" | "id" | "nice" | "severity-output" => {
                return Err(format!("'{path} {kw}' : '{kw}' is not supported on the master CLI by Alcyon."));
            }
            _ => return Err(format!("'{path} {kw}' : unknown keyword '{kw}'.")),
        }
    }
    Ok(sock)
}

fn now_secs() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

fn uptime(since: u64) -> String {
    let up = now_secs().saturating_sub(since);
    format!("{}d{:02}h{:02}m{:02}s", up / 86400, (up % 86400) / 3600, (up % 3600) / 60, up % 60)
}

fn signal(pid: u32, sig: Signal) {
    if let Some(p) = i32::try_from(pid).ok().and_then(Pid::from_raw) {
        let _ = kill_process(p, sig);
    }
}

/// `exited with code <n> (<why>)`, as HAProxy's master words it.
pub fn exit_text(st: process::ExitStatus) -> (i32, String) {
    use std::os::unix::process::ExitStatusExt;
    // strsignal(3) for the signals a worker dies of in practice.
    const NAMES: [(i32, &str); 6] =
        [(1, "Hangup"), (2, "Interrupt"), (6, "Aborted"), (9, "Killed"), (11, "Segmentation fault"), (15, "Terminated")];
    let s = st.signal().unwrap_or(0);
    let name = NAMES.iter().find(|(n, _)| *n == s).map_or_else(|| format!("Signal {s}"), |(_, t)| (*t).to_string());
    st.code().map_or((128 + s, name), |c| (c, "Exit".into()))
}

#[derive(Debug, Clone)]
struct WorkerInfo {
    pid: u32,
    reloads: u32,
    started: u64,
    leaving: bool,
}

#[derive(Default)]
struct State {
    reloads: u32,
    failed: u32,
    load_failed: bool,
    /// In start order.
    workers: Vec<WorkerInfo>,
    /// The worker that last loaded and is still alive: `@1`, and the next `-x`.
    serving: Option<u32>,
    /// The worker that is loading, and whether it wrote [`READY_MARK`].
    loading: Option<u32>,
    loaded: bool,
    /// A reload asked for on the CLI (`Some(hard)`), for the main loop.
    requested: Option<bool>,
    /// Bumped each time a load finishes; `reload` sessions wait for it.
    results: u64,
    last_ok: bool,
    startup_logs: Vec<u8>,
}

struct Shared {
    state: Mutex<State>,
    done: Condvar,
    pid: u32,
    started: u64,
    dir: PathBuf,
}

impl Shared {
    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// One of the master's own log lines: to its stderr and into the startup logs.
    fn log(&self, st: &mut State, sev: &str, msg: &str) {
        let pad = " ".repeat(9usize.saturating_sub(sev.len()));
        let line = format!("[{sev}]{pad}({}) : {msg}\n", self.pid);
        let _ = alcyon_rt::syslog::write_stderr_nonblocking(line.as_bytes());
        push_log(st, line.as_bytes());
    }

    fn link(&self, pid: u32) -> PathBuf {
        self.dir.join(format!("{pid}.sock"))
    }
}

fn push_log(st: &mut State, bytes: &[u8]) {
    if st.startup_logs.len() + bytes.len() <= STARTUP_LOG_CAP {
        st.startup_logs.extend_from_slice(bytes);
    }
}

/// The arguments of a worker: the master's, less what described the master's own start.
/// The first worker keeps `-x`, `-sf` and `-st`: they name what the service replaces.
fn worker_args(args: &[String], first: bool) -> Vec<String> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        match a {
            "-S" | "-p" => i += 2,
            "-x" if !first => i += 2,
            "-sf" | "-st" if !first => {
                i += 1;
                while i < args.len() && !args[i].starts_with('-') {
                    i += 1;
                }
            }
            "-D" => i += 1,
            _ if a.starts_with("-p") && a.len() > 2 => i += 1,
            _ => {
                out.push(a.to_string());
                i += 1;
            }
        }
    }
    out
}

fn exe() -> io::Result<PathBuf> {
    let exe = std::env::current_exe()?;
    let text = exe.to_string_lossy();
    Ok(text.strip_suffix(" (deleted)").map_or(exe.clone(), PathBuf::from))
}

fn private_dir() -> io::Result<PathBuf> {
    use std::os::unix::fs::DirBuilderExt;
    let name = format!("alcyon-master-{}", process::id());
    // `<dir>/<pid>.sock` must fit in sun_path (108 bytes).
    let base = Some(std::env::temp_dir()).filter(|t| t.as_os_str().len() <= 60).unwrap_or_else(|| PathBuf::from("/tmp"));
    let dir = base.join(name);
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::DirBuilder::new().mode(0o700).create(&dir)?;
    Ok(dir)
}

/// Becomes the master. Never returns.
/// Without `sock` (plain `-W` with `user`/`group`/`chroot`), there is no master CLI.
pub fn run(
    sock: Option<&MasterSocket>,
    args: &[String],
    start_dir: Option<PathBuf>,
    systemd: bool,
    pid_file: Option<PathBuf>,
    detached: Option<Detached>,
) -> ! {
    // Reads NOTIFY_SOCKET and takes it out of the environment the workers inherit.
    alcyon_rt::systemd::init();
    let lifecycle = alcyon_rt::lifecycle::Lifecycle::new();
    let setup = lifecycle
        .install_signal_handlers()
        .and_then(|()| lifecycle.install_term_handler())
        .and_then(|()| private_dir())
        .map_err(|e| (e, "Can't create the master's CLI."))
        .and_then(|dir| {
            let Some(sock) = sock else { return Ok((dir, None)) };
            // Bind a temporary name, apply `mode`/`uid`/`gid` on it and rename into
            // place (the shared helper, as for the `stats socket` and `log-forward`):
            // a failed change fails the start instead of serving with the wrong
            // mode (UNIXOWNER).
            let bound = alcyon_rt::listener::bind_unix_listener_with_opts(
                &sock.path,
                128,
                sock.mode,
                sock.uid,
                sock.gid,
            );
            if bound.is_err() {
                let _ = std::fs::remove_dir_all(&dir);
            }
            bound.map(|l| (dir, Some(l))).map_err(|e| {
                let failure = alcyon_rt::engine::BindFailure {
                    line: 0,
                    proxy_type: "proxy",
                    proxy: "MASTER".to_string(),
                    proto: "unix_stream",
                    errmsg: alcyon_rt::listener::unix_bind_errmsg(&e, &sock.path),
                };
                (
                    io::Error::new(e.kind(), failure.sentence("master-socket", 0)),
                    "[haproxy.main()] Some protocols failed to start their listeners! Exiting.",
                )
            })
        });
    let (dir, listener) = setup.unwrap_or_else(|(e, end)| {
        let _ = writeln!(io::stderr(), "[ALERT]    ({}) : {e}", process::id());
        let _ = writeln!(io::stderr(), "[ALERT]    ({}) : {end}", process::id());
        process::exit(1);
    });
    if let Some(l) = listener.as_ref() {
        let _ = l.set_nonblocking(true);
    }

    let shared = Arc::new(Shared {
        state: Mutex::new(State::default()),
        done: Condvar::new(),
        pid: process::id(),
        started: now_secs(),
        dir: dir.clone(),
    });
    let mut m = Master {
        shared: Arc::clone(&shared),
        children: HashMap::new(),
        readers: HashMap::new(),
        first_args: worker_args(args, true),
        base_args: worker_args(args, false),
        start_dir,
        systemd,
        stopping: false,
        exit_code: 0,
        first: true,
        sock_path: sock.map(|s| s.path.clone()),
        released: false,
        loading_since: None,
        load_timeout: load_timeout(),
        pid_file,
        background: detached.is_some(),
        detached,
    };
    m.start_worker(false);

    loop {
        if lifecycle.term_requested() {
            m.terminate();
        }
        if lifecycle.take_soft_stop_request() && !m.stopping {
            m.stopping = true;
            // The workers close their listeners on SIGUSR1: none is left to hand over.
            m.released = true;
            if systemd {
                alcyon_rt::systemd::notify_stopping_once();
            }
            let mut st = shared.lock();
            shared.log(&mut st, "WARNING", "Exiting Master process...");
            drop(st);
            for pid in m.children.keys() {
                signal(*pid, Signal::Usr1);
            }
        }
        // SIGTTOU and SIGTTIN go to every worker, as HAProxy's master relays them
        // (`mworker_broadcast_signal`, measured on 3.5-dev8-885761-29: TTOU to the master
        // pauses the worker's listeners, TTIN resumes them; T456).
        let (ttou, ttin) = lifecycle.take_pause_signals();
        for (yes, sig) in [(ttou, Signal::Ttou), (ttin, Signal::Ttin)] {
            if yes {
                m.children.keys().for_each(|p| signal(*p, sig));
            }
        }
        if lifecycle.take_reload_request() {
            let mut st = shared.lock();
            if st.requested.is_none() {
                st.requested = Some(false);
            }
        }
        let wanted = {
            let mut st = shared.lock();
            if st.loading.is_none() { st.requested.take() } else { None }
        };
        if let Some(hard) = wanted {
            // A reload while stopping is served, and the master runs on with the new
            // worker: HAProxy's re-executes and forgets it was stopping (measured on
            // 3.5-dev8: `Success=1`, the master stays). Not serving it left the `reload`
            // session waiting until the master exited (T252).
            m.stopping = false;
            m.start_worker(hard);
        }
        m.check_loaded();
        m.check_load_timeout();
        m.reap();
        if m.stopping && m.children.is_empty() {
            let mut st = shared.lock();
            let code = m.exit_code;
            shared.log(&mut st, "WARNING", &format!("All workers exited. Exiting... ({code})"));
            drop(st);
            m.cleanup();
            process::exit(code);
        }
        let initial_level = sock.map(|s| s.level).unwrap_or(Level::Admin);
        while let Some(Ok((stream, _))) = listener.as_ref().map(UnixListener::accept) {
            // A session waits for its commands; on macOS the connection has the mode of its listener.
            let Ok(()) = stream.set_nonblocking(false) else { continue };
            let shared = Arc::clone(&shared);
            std::thread::spawn(move || session(&shared, stream, initial_level));
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

struct Master {
    shared: Arc<Shared>,
    children: HashMap<u32, Child>,
    readers: HashMap<u32, Option<std::thread::JoinHandle<()>>>,
    first_args: Vec<String>,
    base_args: Vec<String>,
    start_dir: Option<PathBuf>,
    systemd: bool,
    stopping: bool,
    exit_code: i32,
    first: bool,
    sock_path: Option<PathBuf>,
    /// The workers were told to stop, so they closed their listeners: the next one binds
    /// its own instead of asking for theirs with `-x`.
    released: bool,
    /// When the loading worker was started, and whether it was killed for taking too long.
    loading_since: Option<(Instant, bool)>,
    load_timeout: Duration,
    /// Written, and the launcher told, once the first worker serves.
    pid_file: Option<PathBuf>,
    detached: Option<Detached>,
    background: bool,
}

/// How long a reloaded worker may take to become ready before it is killed and the reload
/// reported failed, so that one that hangs (a configuration that opens a FIFO, a stalled
/// filesystem) does not block every later reload. `HAProxy` has no such bound: its master
/// waits for ever and answers every later `reload` "Another reload is still in progress."
/// `ALCYON_WORKER_LOAD_TIMEOUT_MS` overrides it (the tests use it).
const LOAD_TIMEOUT: Duration = Duration::from_secs(120);

fn load_timeout() -> Duration {
    std::env::var("ALCYON_WORKER_LOAD_TIMEOUT_MS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .map_or(LOAD_TIMEOUT, Duration::from_millis)
}

impl Master {
    fn start_worker(&mut self, hard: bool) {
        let shared = Arc::clone(&self.shared);
        let mut st = shared.lock();
        let mut args = if self.first { self.first_args.clone() } else { self.base_args.clone() };
        if !self.first {
            st.reloads += 1;
            for w in &mut st.workers {
                w.reloads += 1;
                w.leaving = true;
            }
            st.startup_logs.clear();
            // On the master's stderr only: the startup logs are what `reload` answers with.
            let line = format!("[NOTICE]   ({}) : Reloading HAProxy\n", shared.pid);
            let _ = alcyon_rt::syslog::write_stderr_nonblocking(line.as_bytes());
            if self.systemd {
                alcyon_rt::systemd::notify_reloading();
            }
        }
        if let Some(s) = st.serving.filter(|_| !self.released) {
            args.push("-x".into());
            args.push(shared.link(s).display().to_string());
        }
        let old: Vec<String> = st.workers.iter().map(|w| w.pid.to_string()).collect();
        if !old.is_empty() {
            args.push(if hard { "-st" } else { "-sf" }.into());
            args.extend(old);
        }
        let spawned = exe().and_then(|exe| {
            let mut cmd = Command::new(exe);
            cmd.args(&args)
                .env(MASTER_DIR_ENV, &shared.dir)
                .env_remove("NOTIFY_SOCKET")
                .stdin(Stdio::null())
                .stderr(Stdio::piped());
            if let Some(ref d) = self.start_dir {
                cmd.current_dir(d);
            }
            if self.background {
                // Not the launcher's, which whoever started it may be reading to its end.
                cmd.stdout(Stdio::null());
            }
            cmd.spawn()
        });
        let mut child = match spawned {
            Ok(c) => c,
            Err(e) => {
                // As a worker that failed to load (the binary is gone after an upgrade...).
                shared.log(&mut st, "ALERT", &format!("Cannot fork new worker: {e}"));
                return self.load_failed(st, None, 1);
            }
        };
        let pid = child.id();
        shared.log(&mut st, "NOTICE", &format!("Initializing new worker ({pid})"));
        st.workers.push(WorkerInfo { pid, reloads: 0, started: now_secs(), leaving: false });
        st.loading = Some(pid);
        st.loaded = false;
        self.loading_since = Some((Instant::now(), false));
        self.released = false;
        drop(st);
        let shared = Arc::clone(&self.shared);
        let reader = child.stderr.take().map(|err| std::thread::spawn(move || read_worker_stderr(&shared, pid, err)));
        self.readers.insert(pid, reader);
        self.children.insert(pid, child);
    }

    /// The loading worker wrote its ready line.
    fn check_loaded(&mut self) {
        let shared = Arc::clone(&self.shared);
        let mut st = shared.lock();
        if st.loading.is_some() && st.loaded {
            let pid = st.loading.take().unwrap_or_default();
            st.serving = Some(pid);
            shared.log(&mut st, "NOTICE", "Loading success.");
            self.finish_load(&mut st, true);
            drop(st);
            if self.pid_file.take().is_some_and(|p| !crate::handle_pid_file(&p)) {
                self.stop_workers();
                process::exit(1);
            }
            if let Some(d) = self.detached.take() {
                d.ready();
            }
            if self.systemd {
                let _ = alcyon_rt::systemd::notify_ready();
            }
        }
    }

    /// A reloaded worker that has neither become ready nor exited within the load timeout
    /// is killed; [`Self::reap`] then reports the load failed and the old worker serves on.
    /// The first worker is not timed: the master has nothing to fall back to.
    fn check_load_timeout(&mut self) {
        let Some((since, killed)) = self.loading_since else { return };
        if killed || self.first || since.elapsed() < self.load_timeout {
            return;
        }
        let shared = Arc::clone(&self.shared);
        let mut st = shared.lock();
        let Some(pid) = st.loading.filter(|_| !st.loaded) else { return };
        let secs = self.load_timeout.as_secs_f64();
        shared.log(&mut st, "ALERT", &format!("New worker ({pid}) not ready after {secs}s, killing it."));
        drop(st);
        self.loading_since = Some((since, true));
        signal(pid, Signal::Kill);
    }

    /// The new worker did not load. The first one takes the master with it, with its code;
    /// after that, the serving worker goes on serving.
    fn load_failed(&mut self, mut st: std::sync::MutexGuard<'_, State>, pid: Option<u32>, code: i32) {
        let first = self.first;
        st.workers.retain(|w| Some(w.pid) != pid);
        self.finish_load(&mut st, false);
        drop(st);
        if first {
            self.cleanup();
            process::exit(code);
        }
        if self.systemd {
            let _ = alcyon_rt::systemd::notify_reload_failed();
        }
    }

    fn finish_load(&mut self, st: &mut State, ok: bool) {
        st.loading = None;
        st.last_ok = ok;
        st.load_failed = !ok;
        if ok {
            st.failed = 0;
        } else if !self.first {
            // Whether the last reload failed, as HAProxy: its master starts each reload
            // afresh, so a second failure in a row still reads 1.
            st.failed = 1;
        }
        st.results += 1;
        self.first = false;
        self.shared.done.notify_all();
    }

    /// Workers that have exited.
    fn reap(&mut self) {
        let exited: Vec<(u32, process::ExitStatus)> = self
            .children
            .iter_mut()
            .filter_map(|(pid, c)| c.try_wait().ok().flatten().map(|s| (*pid, s)))
            .collect();
        for (pid, status) in exited {
            self.children.remove(&pid);
            // Everything it wrote is read before its exit is reported.
            if let Some(Some(h)) = self.readers.remove(&pid) {
                let _ = h.join();
            }
            let _ = std::fs::remove_file(self.shared.link(pid));
            let (code, why) = exit_text(status);
            let shared = Arc::clone(&self.shared);
            let mut st = shared.lock();
            let info = st.workers.iter().find(|w| w.pid == pid).cloned();
            st.workers.retain(|w| w.pid != pid);
            if st.serving == Some(pid) {
                st.serving = None;
            }
            // Loading still (its ready line, if any, not yet acted on): a failed load.
            if st.loading == Some(pid) {
                shared.log(&mut st, "WARNING", &format!("Failed to load worker ({pid}) exited with code {code} ({why})"));
                self.load_failed(st, Some(pid), code);
                continue;
            }
            let current = info.as_ref().is_some_and(|w| !w.leaving);
            if self.stopping {
                let which = if current { "Current" } else { "Former" };
                shared.log(&mut st, "WARNING", &format!("{which} worker ({pid}) exited with code {code} ({why})"));
                if current {
                    self.exit_code = code;
                }
            } else if current {
                // HAProxy's default, exit-on-failure.
                shared.log(&mut st, "ALERT", &format!("Current worker ({pid}) exited with code {code} ({why})"));
                shared.log(&mut st, "ALERT", "exit-on-failure: killing every processes with SIGTERM");
                drop(st);
                self.exit_code = code;
                self.stopping = true;
                self.children.keys().for_each(|p| signal(*p, Signal::Term));
            } else {
                shared.log(&mut st, "WARNING", &format!("Former worker ({pid}) exited with code {code} ({why})"));
            }
        }
    }

    /// SIGTERM: every worker is stopped at once, and the master exits 0.
    fn terminate(&mut self) -> ! {
        // Sends nothing without a NOTIFY_SOCKET.
        alcyon_rt::systemd::notify_stopping_once();
        self.stop_workers();
        process::exit(0);
    }

    /// Ends every worker at once, and removes what the master left on disk.
    fn stop_workers(&mut self) {
        for p in self.children.keys() {
            signal(*p, Signal::Term);
        }
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while !self.children.is_empty() && std::time::Instant::now() < deadline {
            self.children.retain(|_, c| c.try_wait().ok().flatten().is_none());
            std::thread::sleep(Duration::from_millis(10));
        }
        self.cleanup();
    }

    fn cleanup(&self) {
        if let Some(p) = self.sock_path.as_ref() {
            let _ = std::fs::remove_file(p);
        }
        let _ = std::fs::remove_dir_all(&self.shared.dir);
    }
}

fn read_worker_stderr(shared: &Shared, pid: u32, err: process::ChildStderr) {
    let mut r = io::BufReader::new(err);
    let mut line = Vec::new();
    let mut startup = true;
    loop {
        line.clear();
        match r.read_until(b'\n', &mut line) {
            Ok(0) | Err(_) => return,
            Ok(_) => {}
        }
        if startup && line.strip_suffix(b"\n").unwrap_or(&line) == READY_MARK.as_bytes() {
            startup = false;
            let mut st = shared.lock();
            if st.loading == Some(pid) {
                st.loaded = true;
            }
            continue;
        }
        let _ = alcyon_rt::syslog::write_stderr_nonblocking(&line);
        let mut st = shared.lock();
        if startup && st.loading == Some(pid) {
            push_log(&mut st, &line);
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, PartialOrd)]
enum Level {
    User,
    Operator,
    Admin,
}

impl Level {
    fn name(&self) -> &'static str {
        match self {
            Level::User => "user",
            Level::Operator => "operator",
            Level::Admin => "admin",
        }
    }
}

/// `set severity-output <fmt>`: the format the master's replies use.
#[derive(Clone, Copy, PartialEq)]
enum Severity {
    None,
    Number,
    String,
}

impl Severity {
    /// Parse the `<fmt>` of `set severity-output <fmt>`; `None` on a missing/invalid argument.
    fn parse(fmt: &str) -> Option<Self> {
        match fmt {
            "none" => Some(Self::None),
            "number" => Some(Self::Number),
            "string" => Some(Self::String),
            _ => None,
        }
    }
}

struct Session {
    level: Level,
    interactive: bool,
    done: bool,
    target: Option<u32>,
    expert: bool,
    experimental: bool,
    severity: Severity,
    /// The payload lines of the command being run, its end line included.
    payload: Option<String>,
}

/// Reads the payload that `cmd` announces with a last word `<<[pattern]`: the lines up to the
/// one that is the pattern (an empty line for a bare `<<`), that line included, as the worker
/// has to see them (`pcli_parse_request`, `src/cli.c`). The outer `None`: the client left before
/// the end.
fn read_payload(reader: &mut impl BufRead, out: &mut UnixStream, cmd: &str, interactive: bool, reply: &mut String) -> Option<Option<String>> {
    let Some((_, end)) = alcyon_rt::applet::payload_marker(cmd) else { return Some(None) };
    // The answers to the commands before it on the line come before its prompts.
    out.write_all(std::mem::take(reply).as_bytes()).ok()?;
    let mut body = String::new();
    loop {
        // HAProxy prompts for each line of a payload.
        if interactive {
            out.write_all(b"+ ").ok()?;
        }
        let start = body.len();
        if reader.read_line(&mut body).ok()? == 0 || !body.ends_with('\n') {
            return None;
        }
        if body[start..].trim_end_matches('\n') == end {
            return Some(Some(body));
        }
    }
}

fn session(shared: &Shared, stream: UnixStream, initial_level: Level) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(600)));
    let Ok(mut out) = stream.try_clone() else { return };
    let mut reader = io::BufReader::new(stream);
    let mut s = Session {
        level: initial_level,
        interactive: false,
        done: false,
        target: None,
        expert: false,
        experimental: false,
        severity: Severity::None,
        payload: None,
    };
    let mut line = String::new();
    loop {
        line.clear();
        match reader.read_line(&mut line) {
            Ok(0) | Err(_) => return,
            Ok(_) => {}
        }
        let text = line.trim_end_matches(['\n', '\r']);
        let mut reply = String::new();
        // An empty command (an empty line, `a;;b`) answers an empty line, as HAProxy's.
        for cmd in alcyon_rt::applet::split_commands(text).into_iter().map(str::trim) {
            if cmd.is_empty() {
                reply.push_str("\n");
                continue;
            }
            // Only the last command of a line can have one: its marker ends the line.
            match read_payload(&mut reader, &mut out, cmd, s.interactive, &mut reply) {
                Some(p) => s.payload = p,
                None => return,
            }
            if !command(shared, &mut s, cmd, &mut reply) || s.done {
                break;
            }
        }
        if s.interactive && !s.done {
            reply.push_str(&prompt(shared, &s));
        }
        // The session lasts until `quit` or the client's end, prompt or not.
        if out.write_all(reply.as_bytes()).is_err() || s.done {
            return;
        }
    }
}

fn prompt(shared: &Shared, s: &Session) -> String {
    // `master` for the master (no target or `@0`), the worker's PID otherwise, then
    // the active modes as `(x)`/`(e)` (`experimental-mode` then `expert-mode`).
    let mut out = String::new();
    match s.target {
        None | Some(0) => out.push_str("master"),
        Some(pid) => out.push_str(&format!("{pid}")),
    }
    if s.experimental || s.expert {
        out.push('(');
        if s.experimental {
            out.push('x');
        }
        if s.expert {
            out.push('e');
        }
        out.push(')');
    }
    if shared.lock().load_failed {
        out.push_str("[ReloadFailed]> ");
    } else {
        out.push_str("> ");
    }
    out
}

fn help_line(cmd: &str, what: &str) -> String {
    format!("  {cmd:<39} : {what}\n")
}

/// The help list under `head`: every command, or those whose first words are `words`
/// (and help, prompt, quit, which HAProxy always lists).
fn help_list(head: &str, words: &[&str]) -> String {
    let wanted = |c: &str| words.is_empty() || c.split_whitespace().zip(words).all(|(a, b)| a == *b);
    let always = |c: &str| matches!(c, "help [<command>]" | "prompt [help | n | i | p | timed ]*" | "quit");
    let any = HELP.iter().any(|(c, _)| !always(c) && wanted(c));
    let mut h = format!("{head}\n");
    for (c, w) in HELP.iter().filter(|(c, _)| !any || always(c) || wanted(c)) {
        h.push_str(&help_line(c, w));
    }
    h.push('\n');
    h
}

/// The PID a `-S` target names: `None` is the master, `Some(pid)` a worker. An error means the
/// target does not match any known process (`@99`, `@!9999`, ...).
fn resolve_target(shared: &Shared, target: &str) -> Result<Option<u32>, String> {
    // `@`, `@0`, `@master` all address the master itself.
    if target.is_empty() || target == "master" || target == "0" {
        return Ok(None);
    }
    if target == "1" {
        // `@1`: the current worker (the one with the least reloads). With none serving, fall
        // through to the error below, which formats the same message with `target` = "1".
        if let Some(pid) = shared.lock().serving {
            return Ok(Some(pid));
        }
    } else if let Some(pid) = target.strip_prefix('!') {
        let p = pid.parse::<u32>().ok();
        let st = shared.lock();
        if let Some(p) = p.filter(|&p| st.workers.iter().any(|w| w.pid == p)) {
            return Ok(Some(p));
        }
    }
    Err(format!("Can't find the target PID matching the prefix '@{target}'\n"))
}

/// Run a command (no `@` prefix) on the master's own CLI, or forward it to the session's
/// persistent target. Returns `false` when the rest of the line must not run (HAProxy closes the
/// connection with a `pcli_error` for these).
fn command(shared: &Shared, s: &mut Session, cmd: &str, reply: &mut String) -> bool {
    if let Some(rest) = cmd.strip_prefix('@') {
        let (target, sub) = rest.split_once(char::is_whitespace).unwrap_or((rest, ""));
        let sub = sub.trim();
        match resolve_target(shared, target) {
            Ok(None) => {
                // `@`, `@0`, `@master`: the master itself.
                if sub.is_empty() {
                    s.target = None;
                    true
                } else {
                    // Run on the master without changing the session's persistent target.
                    command_master(shared, s, sub, reply)
                }
            }
            Ok(Some(pid)) => {
                // A bare `@<target>` makes it the session's persistent target.
                if sub.is_empty() {
                    s.target = Some(pid);
                    true
                } else {
                    forward(shared, pid, sub, s.payload.take().as_deref(), s.level, s.expert, s.experimental, s.severity, reply);
                    true
                }
            }
            Err(msg) => {
                reply.push_str(&msg);
                false
            }
        }
    } else if is_session_op(cmd) {
        // No `@` prefix and a session-level operation: it always applies to the master CLI
        // session, even when a persistent target is set (`expert-mode off` after `@1`).
        command_master(shared, s, cmd, reply)
    } else if let Some(pid) = s.target {
        // No `@` prefix: the command goes to the session's persistent target.
        forward(shared, pid, cmd, s.payload.take().as_deref(), s.level, s.expert, s.experimental, s.severity, reply);
        true
    } else {
        command_master(shared, s, cmd, reply)
    }
}

/// A master-CLI session operation, which applies to the master session even when a persistent
/// target is set (HAProxy's `pcli_find_and_exec_kw` consumes these before any target routing).
fn is_session_op(cmd: &str) -> bool {
    let first = cmd.split_whitespace().next().unwrap_or("");
    matches!(first, "prompt" | "quit" | "operator" | "user" | "expert-mode" | "experimental-mode")
        || cmd.starts_with("set severity-output")
}

/// The master's own commands (no `@` prefix and no persistent target). Returns `false` when the
/// rest of the line must not run.
fn command_master(shared: &Shared, s: &mut Session, cmd: &str, reply: &mut String) -> bool {
    // None of the master's own commands takes a payload: it was read, and is dropped as there.
    let marked = s.payload.take().and_then(|_| alcyon_rt::applet::payload_marker(cmd));
    let cmd = marked.as_ref().map_or(cmd, |(c, _)| c.trim_end());
    let words: Vec<&str> = cmd.split_whitespace().collect();
    let mut stop = false;
    let output = match words.as_slice() {
        ["help", rest @ ..] => help_list("The following commands are valid at this level:", rest),
        ["prompt", ..] => {
            s.interactive = !s.interactive;
            String::new()
        }
        ["quit", ..] => {
            s.done = true;
            String::new()
        }
        ["echo", ..] => format!("{}\n\n", alcyon_rt::applet::cli_words(cmd["echo".len()..].trim_start()).join(" ")),
        ["user"] => {
            s.level = Level::User;
            String::new()
        }
        ["operator"] if s.level < Level::Operator => {
            // Measured: the rest of the line is not run.
            s.done = true;
            "Permission denied!\n".into()
        }
        ["operator"] => {
            s.level = Level::Operator;
            String::new()
        }
        ["expert-mode", "on"] | ["expert-mode", "off"] => {
            if s.level < Level::Admin {
                stop = true;
                "Permission denied!\n".into()
            } else {
                s.expert = words[1] == "on";
                String::new()
            }
        }
        ["experimental-mode", "on"] | ["experimental-mode", "off"] => {
            if s.level < Level::Admin {
                stop = true;
                "Permission denied!\n".into()
            } else {
                s.experimental = words[1] == "on";
                String::new()
            }
        }
        ["set", "severity-output", ..] => match words.get(2).copied().and_then(Severity::parse) {
            Some(severity) => {
                s.severity = severity;
                String::new()
            }
            None => {
                stop = true;
                "one of 'none', 'number', 'string' is a required argument\n".into()
            }
        },
        ["show", "cli", "level"] => format!("{}\n\n", s.level.name()),
        ["show", "cli", "sockets"] => "\n".into(),
        ["show", "version"] => format!("{VERSION}\n\n"),
        ["show", "env"] => std::env::vars().map(|(k, v)| format!("{k}={v}\n")).chain(["\n".into()]).collect(),
        ["show", "env", var] => match std::env::var(var) {
            Ok(v) => format!("{var}={v}\n\n"),
            Err(_) => "Variable not found\n\n".into(),
        },
        ["show", "proc"] | ["show", "proc", "debug"] => show_proc(shared),
        ["show", "proc", ..] => "'show proc' only supports 'debug' as argument\n\n".into(),
        ["show", "startup-logs"] => {
            let st = shared.lock();
            format!("{}\n", String::from_utf8_lossy(&st.startup_logs))
        }
        ["reload"] | ["hard-reload"] => {
            if s.level < Level::Operator {
                "Permission denied\n\n".into()
            } else {
                s.done = true;
                reload(shared, words[0] == "hard-reload")
            }
        }
        _ => help_list(
            &format!("Unknown command: '{}', but maybe one of the following ones is a better match:", words[0]),
            &words[..1],
        ),
    };
    reply.push_str(&output);
    !stop
}

fn show_proc(shared: &Shared) -> String {
    let st = shared.lock();
    let mut o = format!("#{:<14} {:<15} {:<15} {:<15} {:<15}\n", "<PID>", "<type>", "<reloads>", "<uptime>", "<version>");
    let reloads = format!("{} [failed: {}]", st.reloads, st.failed);
    o.push_str(&format!("{:<15} {:<15} {:<15} {:<15} {:<15}\n", shared.pid, "master", reloads, uptime(shared.started), VERSION));
    let row = |w: &WorkerInfo| format!("{:<15} {:<15} {:<15} {:<15} {:<15}\n", w.pid, "worker", w.reloads, uptime(w.started), VERSION);
    o.push_str("# workers\n");
    for w in st.workers.iter().filter(|w| !w.leaving) {
        o.push_str(&row(w));
    }
    if st.workers.iter().any(|w| w.leaving) {
        o.push_str("# old workers\n");
        // Newest first, as HAProxy lists them.
        for w in st.workers.iter().rev().filter(|w| w.leaving) {
            o.push_str(&row(w));
        }
    }
    o.push('\n');
    o
}

fn reload(shared: &Shared, hard: bool) -> String {
    let mut st = shared.lock();
    if st.loading.is_some() || st.requested.is_some() {
        return "Success=0\n--\nAnother reload is still in progress.\n".into();
    }
    st.requested = Some(hard);
    let seen = st.results;
    while st.results == seen {
        st = shared.done.wait(st).unwrap_or_else(std::sync::PoisonError::into_inner);
    }
    let mut o = format!("Success={}\n", u8::from(st.last_ok));
    if !st.startup_logs.is_empty() {
        o.push_str("--\n");
        o.push_str(&String::from_utf8_lossy(&st.startup_logs));
    }
    o.push('\n');
    o
}

/// `@<target> <cmd>`: the command on that worker's own CLI, at this session's level.
/// `@<target> <cmd>` (or a no-prefix command on the sticky target): the command on that worker's
/// own CLI, at this session's level, modes and severity-output. The setup commands are prepended
/// in the order HAProxy uses and each answers an empty line that is not relayed to the master CLI.
fn forward(
    shared: &Shared,
    pid: u32,
    cmd: &str,
    payload: Option<&str>,
    level: Level,
    expert: bool,
    experimental: bool,
    severity: Severity,
    reply: &mut String,
) {
    let mut prefix = String::new();
    let mut setup = 0usize;
    if level == Level::Operator {
        prefix.push_str("operator;");
        setup += 1;
    } else if level == Level::User {
        prefix.push_str("user;");
        setup += 1;
    }
    if expert {
        prefix.push_str("expert-mode on;");
        setup += 1;
    }
    if experimental {
        prefix.push_str("experimental-mode on;");
        setup += 1;
    }
    match severity {
        Severity::String => {
            prefix.push_str("set severity-output string;");
            setup += 1;
        }
        Severity::Number => {
            prefix.push_str("set severity-output number;");
            setup += 1;
        }
        Severity::None => {}
    }
    let answer = UnixStream::connect(shared.link(pid)).and_then(|mut s| {
        s.set_read_timeout(Some(Duration::from_secs(30)))?;
        s.write_all(prefix.as_bytes())?;
        s.write_all(cmd.as_bytes())?;
        s.write_all(b"\n")?;
        s.write_all(payload.unwrap_or_default().as_bytes())?;
        let mut out = Vec::new();
        s.read_to_end(&mut out).map(|_| out)
    });
    // The worker CLI socket is gone (the worker restarted): report it and move on.
    let err = format!("Can't connect to the target CLI ({pid})!\n");
    let out = answer
        .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
        .unwrap_or(err);
    let mut text: &str = &out;
    // Strip the empty lines the worker answers to the setup commands (one per setup command).
    for _ in 0..setup {
        text = text.strip_prefix('\n').unwrap_or(text);
    }
    reply.push_str(text);
}
