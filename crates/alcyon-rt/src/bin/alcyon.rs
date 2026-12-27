// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
// Alcyon Load Balancer main daemon entrypoint.

//! Alcyon main executable binary with `HAProxy` 3.5 command-line interface compatibility.

#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used, clippy::panic))]
#![allow(clippy::struct_excessive_bools)]

#[path = "alcyon/daemon.rs"]
mod daemon;
#[path = "alcyon/identity.rs"]
mod identity;
#[path = "alcyon/master.rs"]
mod master;

use alcyon_rt::Engine;
use rustix::process::{kill_process, Pid, Signal};
use std::env;
use std::io;
use std::path::{Path, PathBuf};
use std::process;

/// The system allocator with `tune.alcyon.zero-on-free` on every free (T459): off until the
/// configuration says otherwise, a load and a compare per free then.
#[global_allocator]
static ALLOCATOR: alcyon_alloc::AlcyonAllocator = alcyon_alloc::AlcyonAllocator;

/// `println!` that does not panic when stdout is closed (`alcyon -h | head`): the output is
/// best effort, and an EPIPE is the reader's choice, not an error of ours.
macro_rules! println {
    ($($arg:tt)*) => {{
        use std::io::Write as _;
        let _ = writeln!(std::io::stdout(), $($arg)*);
    }};
}

/// Command-line parsed options for Alcyon runtime.
#[derive(Debug, Default)]
struct CliOptions {
    config_paths: Vec<PathBuf>,
    stats_socket: Option<PathBuf>,
    /// `-S <path>[,<opts>]`: the master CLI, raw (see `master::parse_socket`).
    master_socket: Option<String>,
    check_only: bool,
    /// `-cc <condition>`: evaluated once the whole command line is read, the last one wins.
    check_condition: Option<String>,
    change_dir: Option<PathBuf>,
    pid_file: Option<PathBuf>,
    quiet: bool,
    verbose: bool,
    /// `-D`; it beats `foreground`.
    daemon_mode: bool,
    /// `-d`, `-db` or `-Ws`: `daemon` in the configuration is not followed.
    foreground: bool,
    debug_mode: bool,
    master_worker: bool,
    systemd_notify: bool,
    maxconn: Option<u32>,
    maxpconn: Option<u32>,
    memory_limit_mb: Option<u64>,
    sf_pids: Vec<u32>,
    /// `-x <socket>`: take the listening sockets over from the process behind this socket.
    old_socket: Option<PathBuf>,
    st_pids: Vec<u32>,
    ignore_resolve_fail: bool,
    disable_epoll: bool,
    disable_poll: bool,
    dump_libs: bool,
    dump_cpus: bool,
}

fn print_help(program: &str) {
    println!("Alcyon {} - Memory-Safe Soft-Realtime Load Balancer (HAProxy 3.5 compatibility)", alcyon_rt::version::VERSION);
    println!("Usage : {program} [-f <cfgfile|cfgdir>]* [ -vdVD ] [ -n <maxconn> ] [ -N <maxpconn> ]");
    println!("        [ -p <pidfile> ] [ -m <max megs> ] [ -C <dir> ] [-- <cfgfile>*]");
    println!("        -v displays version ; -vv shows known build options.");
    println!("        -vq/-vqs/-vqb only displays version, short version, branch.");
    println!("        -d enters debug mode ; -db only disables background mode.");
    println!("        -V enters verbose mode (disables quiet mode)");
    println!("        -D goes daemon ; -C changes to <dir> before loading files.");
    println!("        -L set local peer name (default to hostname)");
    println!("        -W reload on SIGUSR2, handing listening sockets to the new process.");
    println!("        -Ws as -W, with systemd notify support (Type=notify).");
    println!("        -x <unix_socket> get listening sockets from a unix socket");
    println!("        -q quiet mode : don't display messages");
    println!("        -c check mode : only check config files and exit");
    println!("        -n sets the maximum total # of connections");
    println!("        -m limits the usable amount of memory (in MB)");
    println!("        -N sets the default, per-proxy maximum # of connections");
    println!("        -p writes pids of all children to this file");
    println!("        -de disables epoll() usage even when available");
    println!("        -dp disables poll() usage even when available");
    println!("        -dr ignores server address resolution failures");
    println!("        -dL dumps loaded object files after config checks");
    println!("        -dc dumps the list of selected and evicted CPUs");
    println!("        -sf/-st [pid ]* finishes/terminates old pids.");
    println!("        -S <bind>[,<bind options>...] master CLI / stats socket");
    println!("        -h, --help show this help message");
}

/// `Alcyon version 0.1.0-rc1 2026/10/18 (commit bc168dca) - <url>`: the date and commit only
/// when the build had git.
fn print_version_line() {
    use alcyon_rt::version::{COMMIT, DATE, VERSION};
    print!("Alcyon version {VERSION}");
    if !DATE.is_empty() {
        print!(" {DATE}");
    }
    if !COMMIT.is_empty() {
        print!(" (commit {COMMIT})");
    }
    println!(" - https://github.com/brhenc/alcyon-lb");
}

/// The system `-v` and `-vv` name.
const SYSTEM: &str = if cfg!(target_os = "macos") {
    "macOS"
} else if cfg!(target_os = "freebsd") {
    "FreeBSD"
} else if cfg!(target_os = "openbsd") {
    "OpenBSD"
} else {
    "Linux"
};

/// The end of the build target's name.
const VENDOR: &str = if cfg!(target_os = "macos") {
    "apple-darwin"
} else if cfg!(target_os = "freebsd") {
    "unknown-freebsd"
} else if cfg!(target_os = "openbsd") {
    "unknown-openbsd"
} else {
    "unknown-linux-gnu"
};

/// Whether threads can be bound to CPUs (`USE_CPU_AFFINITY`). Without it `HAProxy` does not
/// compare the threads with the CPUs.
const CPU_AFFINITY: bool = cfg!(any(target_os = "linux", target_os = "freebsd"));

/// Whether the poller is `kqueue` (`src/poller.rs`), not `epoll`.
const KQUEUE: bool = !cfg!(target_os = "linux");

fn print_running_on() {
    println!("Running on: {SYSTEM} {}", std::env::consts::ARCH);
}

fn print_version() {
    print_version_line();
    println!("HAProxy 3.5 Compatibility Layer (Memory-Safe Soft-Realtime Engine)");
    print_running_on();
}

fn print_plain_version(arg: &str) {
    match arg {
        "-vqs" | "-vqb" => println!("0.1"),
        _ => println!("{}", alcyon_rt::version::VERSION),
    }
}

fn print_extended_version() {
    print_version_line();
    println!("HAProxy 3.5 Compatibility Layer (Memory-Safe Soft-Realtime Engine)");
    print_running_on();
    println!();
    println!("Build options :");
    println!("  TARGET  = {}-{VENDOR}", std::env::consts::ARCH);
    println!("  CC      = rustc (cargo)");
    println!("  OPTIONS = STRICT_FORBID_UNSAFE=1 {} USE_POLL=1 USE_RUSTLS=1 USE_HTX=1", if KQUEUE { "USE_KQUEUE=1" } else { "USE_EPOLL=1" });
    println!();
    println!("Feature list : {} -EVPORTS +H1 +H2 +HTX +PROXY_V1 +PROXY_V2 +STICK_TABLES +CRDT +APPLET +CLI +HEALTH_CHECKS +CONTENT_SWITCHING +FORBID_UNSAFE_CODE", if KQUEUE { "-EPOLL +POLL +KQUEUE" } else { "+EPOLL +POLL -KQUEUE" });
    println!();
    println!("Default settings :");
    println!("  bufsize = 16384, maxconn = 65536, maxpollevents = 200");
    println!();
    println!("Available polling systems :");
    let poller = if KQUEUE { "kqueue" } else { "epoll" };
    println!(" {poller:>10} : pref=300,  test result OK");
    println!("       poll : pref=200,  test result OK");
    println!("Total: 2 (2 usable), will use {poller}.");
    println!();
    println!("Available multiplexer protocols :");
    println!("         h2 : mode=HTTP  side=FE|BE  mux=H2    flags=");
    println!("         h1 : mode=HTTP  side=FE|BE  mux=H1    flags=");
    println!("       none : mode=TCP   side=FE|BE  mux=PASS  flags=");
    println!();
    println!("Memory safety :");
    println!("  Alcyon's own code forbids unsafe Rust, except in alcyon-alloc (global allocator)");
    println!("  and alcyon-mmsg (batched UDP system calls). C and assembly: cryptography only");
    println!("  (ring, ringalcyon). Dependencies may contain unsafe Rust.");
}

/// Expands a list of files and directories into a flattened, lexically-ordered file list.
///
/// Follows `HAProxy` 3.5 `cfgfiles_expand_directories()` semantics:
/// - Hidden files (starting with '.') are skipped.
/// - Only regular files ending with `.cfg` are included.
/// - Directory entries are sorted in strict lexical order (`LC_COLLATE=C`).
fn expand_config_paths(inputs: &[PathBuf]) -> Result<Vec<PathBuf>, String> {
    let mut files = Vec::new();
    for path in inputs {
        if !path.exists() {
            return Err(format!(
                "Cannot open configuration file/directory {} : No such file or directory",
                path.display()
            ));
        }
        if path.is_dir() {
            let entries = std::fs::read_dir(path).map_err(|e| {
                format!(
                    "Cannot open configuration directory '{}': {e}",
                    path.display()
                )
            })?;
            let mut dir_files = Vec::new();
            for entry in entries {
                let entry = entry.map_err(|e| format!("Error reading directory entry: {e}"))?;
                let file_name = entry.file_name();
                let name = file_name.to_string_lossy();
                let is_cfg = Path::new(&*name)
                    .extension()
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("cfg"));
                if name.starts_with('.') || !is_cfg {
                    continue;
                }
                let file_type = entry.file_type().map_err(|e| {
                    format!(
                        "Error reading file metadata for '{}': {e}",
                        entry.path().display()
                    )
                })?;
                if file_type.is_file() {
                    dir_files.push(entry.path());
                }
            }
            dir_files.sort();
            files.extend(dir_files);
        } else {
            files.push(path.clone());
        }
    }
    if files.is_empty() {
        return Err("No configuration files found to parse.".to_string());
    }
    Ok(files)
}

/// Safely sends signal `sig` to each PID in `pids`.
fn send_signals_to_pids(pids: &[u32], signal: Signal, quiet: bool) {
    for &pid in pids {
        if let Ok(pid_i32) = i32::try_from(pid) {
            if let Some(target) = Pid::from_raw(pid_i32) {
                if let Err(err) = kill_process(target, signal) {
                    if !quiet && err != rustix::io::Errno::SRCH {
                        alcyon_rt::stderr_line!("[WARNING] Failed to send signal {signal:?} to PID {pid}: {err}");
                    }
                }
            }
        }
    }
}

/// Dumps loaded dynamic libraries by safely parsing `/proc/self/maps`.
fn dump_loaded_libraries() {
    if let Ok(maps) = std::fs::read_to_string("/proc/self/maps") {
        let mut seen = std::collections::BTreeSet::new();
        for line in maps.lines() {
            if let Some(idx) = line.find('/') {
                let path = &line[idx..];
                let is_so = Path::new(path)
                    .extension()
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("so"))
                    || path.contains(".so.");
                if is_so {
                    seen.insert(path.to_string());
                }
            }
        }
        for lib in seen {
            println!("{lib}");
        }
    }
}

fn parse_arg_u32(val: &str, flag: &str) -> u32 {
    val.parse::<u32>().unwrap_or_else(|_| {
        alcyon_rt::stderr_line!("Option {flag}: invalid integer argument '{val}'");
        process::exit(1);
    })
}

fn parse_arg_u64(val: &str, flag: &str) -> u64 {
    val.parse::<u64>().unwrap_or_else(|_| {
        alcyon_rt::stderr_line!("Option {flag}: invalid integer argument '{val}'");
        process::exit(1);
    })
}

#[allow(clippy::too_many_lines)]
fn parse_cli_args(args: &[String]) -> (String, CliOptions) {
    let program = args.first().map_or("alcyon", String::as_str).to_string();
    let mut opts = CliOptions::default();

    let mut i = 1;
    while i < args.len() {
        let arg = &args[i];
        match arg.as_str() {
            "-f" => {
                i += 1;
                if i >= args.len() {
                    alcyon_rt::stderr_line!("Option -f expects a configuration file/directory path argument.");
                    process::exit(1);
                }
                opts.config_paths.push(PathBuf::from(&args[i]));
            }
            "--" => {
                // All remaining arguments are treated as configuration paths
                while i + 1 < args.len() {
                    i += 1;
                    opts.config_paths.push(PathBuf::from(&args[i]));
                }
            }
            // `-cc <expr>` evaluates a build condition and exits: 0 for true, 1 for
            // false. The reg-tests gate themselves on it, and a binary that does not
            // implement it fails every gate, so every gated test skips -- which a
            // scoreboard cannot tell apart from "not applicable".
            //
            // Matched before "-c" because a prefix match would swallow it.
            "-cc" => {
                i += 1;
                if i >= args.len() {
                    alcyon_rt::stderr_line!("Option -cc expects a condition expression.");
                    process::exit(1);
                }
                opts.check_condition = Some(args[i].clone());
            }
            "-c" => {
                opts.check_only = true;
            }
            "-C" => {
                i += 1;
                if i >= args.len() {
                    alcyon_rt::stderr_line!("Option -C expects a directory path argument.");
                    process::exit(1);
                }
                opts.change_dir = Some(PathBuf::from(&args[i]));
            }
            "-q" => {
                opts.quiet = true;
            }
            "-V" => {
                opts.verbose = true;
                opts.quiet = false;
            }
            "-v" | "--version" => {
                print_version();
                process::exit(0);
            }
            "-vv" => {
                print_extended_version();
                process::exit(0);
            }
            "-vq" | "-vqs" | "-vqb" => {
                print_plain_version(arg);
                process::exit(0);
            }
            "-h" | "--help" => {
                print_help(&program);
                process::exit(0);
            }
            "-D" => {
                opts.daemon_mode = true;
            }
            "-db" => {
                opts.debug_mode = false;
                opts.foreground = true;
            }
            "-d" => {
                opts.debug_mode = true;
                opts.foreground = true;
            }
            "-W" => {
                opts.master_worker = true;
            }
            "-Ws" => {
                opts.master_worker = true;
                opts.systemd_notify = true;
                opts.foreground = true;
            }
            "-p" => {
                i += 1;
                if i >= args.len() {
                    alcyon_rt::stderr_line!("Option -p expects a pidfile path argument.");
                    process::exit(1);
                }
                opts.pid_file = Some(PathBuf::from(&args[i]));
            }
            "-L" => {
                i += 1;
                if i >= args.len() {
                    alcyon_rt::stderr_line!("Option -L requires a peer name");
                    process::exit(1);
                }
                alcyon_config::local_peer::set_from_command_line(&args[i]);
            }
            "-x" => {
                i += 1;
                if i >= args.len() {
                    alcyon_rt::stderr_line!("Option -x requires a unix socket path");
                    process::exit(1);
                }
                opts.old_socket = Some(PathBuf::from(&args[i]));
            }
            "-sf" => {
                while i + 1 < args.len() && !args[i + 1].starts_with('-') {
                    i += 1;
                    opts.sf_pids.push(parse_arg_u32(&args[i], "-sf"));
                }
            }
            "-st" => {
                while i + 1 < args.len() && !args[i + 1].starts_with('-') {
                    i += 1;
                    opts.st_pids.push(parse_arg_u32(&args[i], "-st"));
                }
            }
            "-S" | "-s" | "--stats-socket" => {
                i += 1;
                if i >= args.len() {
                    alcyon_rt::stderr_line!("Option -S expects a socket path argument.");
                    process::exit(1);
                }
                // `-S` is the master CLI (see master.rs); `-s` / `--stats-socket` are Alcyon's
                // command-line stats socket.
                let raw = &args[i];
                let sock_str = raw.split(',').next().unwrap_or(raw);
                let sock_str = sock_str.strip_prefix("unix@").unwrap_or(sock_str);
                if arg == "-S" {
                    opts.master_socket = Some(raw.clone());
                } else {
                    opts.stats_socket = Some(PathBuf::from(sock_str));
                }
            }
            "-n" => {
                i += 1;
                if i >= args.len() {
                    alcyon_rt::stderr_line!("Option -n expects an integer argument (maxconn).");
                    process::exit(1);
                }
                opts.maxconn = Some(parse_arg_u32(&args[i], "-n"));
            }
            "-N" => {
                i += 1;
                if i >= args.len() {
                    alcyon_rt::stderr_line!("Option -N expects an integer argument (maxpconn).");
                    process::exit(1);
                }
                opts.maxpconn = Some(parse_arg_u32(&args[i], "-N"));
            }
            "-m" => {
                i += 1;
                if i >= args.len() {
                    alcyon_rt::stderr_line!("Option -m expects an integer argument (megabytes).");
                    process::exit(1);
                }
                opts.memory_limit_mb = Some(parse_arg_u64(&args[i], "-m"));
            }
            "-dr" => {
                opts.ignore_resolve_fail = true;
            }
            "-de" => {
                opts.disable_epoll = true;
            }
            "-dp" => {
                opts.disable_poll = true;
            }
            "-dc" => {
                opts.dump_cpus = true;
            }
            "-dL" => {
                opts.dump_libs = true;
            }
            other if other.starts_with("-f") => {
                opts.config_paths.push(PathBuf::from(&other[2..]));
            }
            other if other.starts_with("-C") => {
                opts.change_dir = Some(PathBuf::from(&other[2..]));
            }
            other if other.starts_with("-p") => {
                opts.pid_file = Some(PathBuf::from(&other[2..]));
            }
            other if other.starts_with("-n") => {
                opts.maxconn = Some(parse_arg_u32(&other[2..], "-n"));
            }
            other if other.starts_with("-N") => {
                opts.maxpconn = Some(parse_arg_u32(&other[2..], "-N"));
            }
            other if other.starts_with("-m") => {
                opts.memory_limit_mb = Some(parse_arg_u64(&other[2..], "-m"));
            }
            other if other.starts_with("-dM") => {
                // Of `HAProxy`'s pool debugging features only `fail` / `no-fail` are honoured (S5:
                // `tune.fail-alloc` refusals, `alcyon_alloc::pool`); poisoning, tags, UAF checks
                // and the rest are refused rather than accepted and ignored (AGENTS.md 5).
                let feats = &other[3..];
                if feats.is_empty() || !feats.split(',').all(|f| f == "fail" || f == "no-fail") {
                    alcyon_rt::stderr_line!(
                        "{other}: -dM (memory pool debugging) is not supported, except -dMfail and -dMno-fail"
                    );
                    process::exit(1);
                }
                for f in feats.split(',') {
                    alcyon_alloc::pool::set_debug_fail(f == "fail");
                }
            }
            unknown => {
                alcyon_rt::stderr_line!("Unknown option: {unknown}");
                print_help(&program);
                process::exit(1);
            }
        }
        i += 1;
    }

    (program, opts)
}

/// `HAProxy`'s alert line without a subsystem: `[ALERT]    (<pid>) : <text>`.
fn config_alert_plain(text: &str) {
    alcyon_rt::stderr_line!("[ALERT]    ({}) : {text}", process::id());
}

/// `HAProxy`'s alert line: `[ALERT]    (<pid>) : config : <text>`.
fn config_alert(text: &str) {
    alcyon_rt::stderr_line!("[ALERT]    ({}) : config : {text}", process::id());
}

/// The file a line of the merged configuration text is in, and its line there.
fn locate(starts: &[(u32, String)], line: usize) -> (&str, usize) {
    let line = u32::try_from(line).unwrap_or(u32::MAX);
    starts
        .iter()
        .rev()
        .find(|(first, _)| *first <= line)
        .map_or(("", line as usize), |(first, path)| (path.as_str(), (line - first + 1) as usize))
}

/// `text` with each `{at:<line>}`, a line of the merged configuration, as `<file>:<line>`.
fn name_places(starts: &[(u32, String)], text: &str) -> String {
    let mut parts = text.split("{at:");
    let mut out = parts.next().unwrap_or_default().to_string();
    for part in parts {
        let (line, rest) = part.split_once('}').unwrap_or(("", part));
        let (file, line) = locate(starts, line.parse().unwrap_or(1));
        out.push_str(&format!("{file}:{line}{rest}"));
    }
    out
}

/// Reports a configuration that does not load as `HAProxy` does and exits 1: the alerts, then
/// the file the errors are in.
fn config_failed(starts: &[(u32, String)], at: Option<usize>, msg: &str) -> ! {
    config_failed_kind(starts, at, msg, false)
}

/// `config_failed`, with `format` true for a `log-format`/`unique-id-format` refusal:
/// `HAProxy` prints `Parsing [<file>:<line>]: <text>.` and nothing else.
fn config_failed_kind(starts: &[(u32, String)], at: Option<usize>, msg: &str, format: bool) -> ! {
    // A format refusal carries the line of its directive (`validate_formats` sets it with
    // the error); one without falls through to the plain alert below.
    if let (true, Some((file, line))) = (format, at.map(|line| locate(starts, line))) {
        config_alert_plain(&format!("Parsing [{file}:{line}]: {msg}"));
        process::exit(1);
    }
    match at.map(|line| locate(starts, line)) {
        Some((file, line)) => {
            config_alert(&format!("parsing [{file}:{line}] : {}", name_places(starts, msg)));
            config_alert(&format!("Error(s) found in configuration file : {file}"));
        }
        None => {
            config_alert(msg);
            let files: Vec<&str> = starts.iter().map(|(_, f)| f.as_str()).collect();
            config_alert(&format!("Error(s) found in configuration file : {}", files.join(", ")));
        }
    }
    config_alert("Fatal errors found in configuration.");
    process::exit(1);
}

fn load_and_merge_configs(config_files: &[PathBuf]) -> (String, Vec<(u32, String)>) {
    let mut combined = String::new();
    // Where each file starts in the text, for the `file:line` of `last_rule_file`.
    let mut starts = Vec::new();
    for path in config_files {
        match std::fs::read_to_string(path) {
            Ok(content) => {
                starts.push((u32::try_from(combined.matches('\n').count() + 1).unwrap_or(u32::MAX), path.display().to_string()));
                combined.push_str(&content);
                if !combined.ends_with('\n') {
                    combined.push('\n');
                }
            }
            Err(err) => {
                config_alert(&format!("Cannot open configuration file/directory {} : {err}", path.display()));
                process::exit(1);
            }
        }
    }
    alcyon_rt::engine::set_config_files(starts.clone());
    (combined, starts)
}

fn report_diagnostics(opts: &CliOptions) {
    if opts.ignore_resolve_fail && !opts.quiet {
        alcyon_rt::stderr_line!("[DIAG] Flag -dr: ignoring server address resolution failures.");
    }
    if opts.disable_epoll && !opts.quiet {
        alcyon_rt::stderr_line!("[DIAG] Flag -de: disabling epoll poller (falling back to standard poll).");
    }
    if opts.disable_poll && !opts.quiet {
        alcyon_rt::stderr_line!("[DIAG] Flag -dp: disabling poll poller.");
    }
    if opts.dump_libs {
        dump_loaded_libraries();
    }
}

/// Writes the pidfile; false (after the alert) when it cannot be.
fn handle_pid_file(pid_path: &Path) -> bool {
    let pid = std::process::id();
    if let Err(err) = std::fs::write(pid_path, format!("{pid}\n")) {
        alcyon_rt::stderr_line!("Cannot create pidfile '{}': {err}", pid_path.display());
        return false;
    }
    true
}

/// A worker could not serve a CLI / stats socket it was handed: the start is told, with the reason.
fn adoption_failed(e: &std::io::Error, ready_tx: &std::sync::mpsc::Sender<Result<(), ()>>) {
    alcyon_rt::stderr_line!("Failed to serve a CLI / stats socket: {e}");
    let _ = ready_tx.send(Err(()));
}

/// Starts the watchdog with `start`; false (after the alert) when its thread cannot be created
/// (T508: HAProxy's watchdog is a timer that cannot fail like this; running without Alcyon's
/// would be a silent loss of lockup detection, so the start fails instead).
fn start_watchdog(start: fn(std::time::Duration, bool) -> std::io::Result<()>, warn_after: std::time::Duration, warn_only: bool) -> bool {
    if let Err(e) = start(warn_after, warn_only) {
        alcyon_rt::stderr_line!("[ALERT]    ({}) : Failed to start the watchdog thread ({e}); the memory limit (-m) is too small for the threads.", process::id());
        return false;
    }
    true
}

/// What a worker, bound and waiting, is told: to serve, or to drop what it bound and
/// return (a start abandoned after a bind, see `abort_start` in `main`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Start {
    Wait,
    Go,
    Abort,
}

/// Applies `tune.renice.startup` and `tune.renice.runtime`, mirroring HAProxy's
/// `cfg_parse_tune_renice` (src/cfgparse-global.c) and the runtime application in
/// src/haproxy.c. A failure to set the value is a warning, never fatal (an unprivileged
/// user cannot lower the nice value). This runs on the main thread before any worker thread
/// is spawned, so `setpriority(PRIO_PROCESS, ...)`, which only affects the calling thread,
/// covers every thread the process creates.
fn apply_renice(global: &alcyon_config::ast::GlobalSection) {
    // `tune.renice.startup`: set the priority now (while the configuration is known). If it
    // fails, warn. Then read the priority back and store it as the runtime value unless one
    // was given explicitly -- the binary stores the `getpriority` result, so with no explicit
    // runtime value the runtime value becomes the startup value.
    let mut runtime = global.renice_runtime;
    if let Some(startup) = global.renice_startup {
        if let Err(err) = rustix::process::setpriority_process(None, startup) {
            alcyon_rt::stderr_line!("[WARNING]  ({}) : couldn't set the startup nice value to {}: {}", std::process::id(), startup, strerror_text(&err));
        }
        if let Ok(prio) = rustix::process::getpriority_process(None) {
            if runtime.is_none() {
                runtime = Some(prio);
            }
        }
    }
    // `tune.renice.runtime`: applied once, after parsing, before the threads are started.
    if let Some(r) = runtime {
        if let Err(err) = rustix::process::setpriority_process(None, r) {
            let argv0 = env::args().next().unwrap_or_else(|| "<alcyon>".to_string());
            alcyon_rt::stderr_line!("[WARNING]  ({}) : [{}.main()] couldn't set the runtime nice value to {}: {}", std::process::id(), argv0, r, strerror_text(&err));
        }
    }
}

/// The bare `strerror(errno)` text, without the `" (os error N)"` that `io::Error`'s Display
/// appends -- HAProxy reports the former.
fn strerror_text(err: &rustix::io::Errno) -> String {
    // The part of the `io::Error` display before `" (os error N)"`; the whole text when the
    // marker is absent.
    err.to_string().split(" (os error ").next().unwrap_or_default().to_string()
}

#[allow(clippy::too_many_lines)]
fn main() {
    alcyon_rt::globalconn::record_inherited_fds();
    // A panic anywhere is a bug and takes the whole process down (T238).
    alcyon_rt::crash::abort_on_panic();
    let detached = daemon::Detached::enter().unwrap_or_else(|e| {
        alcyon_rt::stderr_line!("Failed to daemonize: {e}");
        process::exit(1);
    });
    // For the process that stays in daemon mode: the configuration changes the environment.
    let start_env: Vec<_> = env::vars_os().collect();
    let raw_args: Vec<String> = env::args().collect();
    let (program, opts) = parse_cli_args(&raw_args);
    // `HAProxy` evaluates a `-cc` condition before anything else and exits: 0 for true, 1
    // for false, 2 when it does not evaluate.
    if let Some(cond) = &opts.check_condition {
        match alcyon_rt::cond::eval_cc(cond) {
            Ok(true) => process::exit(0),
            Ok(false) => process::exit(1),
            Err(msg) => {
                alcyon_rt::stderr_line!("[ALERT] : {msg}");
                process::exit(2);
            }
        }
    }
    // `-S` is HAProxy's master CLI: it needs master-worker mode, and an option it does not
    // apply stops the start rather than being dropped.
    let master_sock = opts.master_socket.as_deref().map(|raw| {
        if !opts.master_worker {
            config_alert_plain("a master CLI socket was defined, but master-worker mode (-W) is not enabled.");
            process::exit(1);
        }
        master::parse_socket(raw).unwrap_or_else(|e| {
            config_alert_plain(&e);
            config_alert_plain("Can't create the master's CLI.");
            process::exit(1);
        })
    });
    // Set by the master that started this process as one of its workers.
    let master_dir = std::env::var_os(master::MASTER_DIR_ENV).map(PathBuf::from);
    std::env::remove_var(master::MASTER_DIR_ENV);
    // A reload restarts this binary with these same arguments; relative paths in them are
    // relative to where it was started, not to wherever `-C` moved it.
    let start_dir = std::env::current_dir().ok();
    // Set by the process that started this one to take over from it (see `Reload`).
    let reload_child = std::env::var_os("ALCYON_RELOAD_CHILD").is_some();
    std::env::remove_var("ALCYON_RELOAD_CHILD");

    // `HAProxy` exports the local peer name (the host name) as HAPROXY_LOCALPEER before it
    // reads the configuration, replacing any inherited value. Still single-threaded here: no
    // worker exists yet. (The `localpeer` keyword changes it while the configuration is read.)
    std::env::set_var("HAPROXY_LOCALPEER", alcyon_config::local_peer::name());

    // 1. Change working directory if requested via -C <dir>
    if let Some(ref dir) = opts.change_dir {
        if let Err(err) = std::env::set_current_dir(dir) {
            alcyon_rt::stderr_line!("Cannot change directory to '{}': {err}", dir.display());
            process::exit(1);
        }
    }

    // 2. Validate that configuration files were provided
    if opts.config_paths.is_empty() {
        alcyon_rt::stderr_line!("Error: No configuration file specified. Use -f <path>.");
        print_help(&program);
        process::exit(1);
    }

    // 3. Expand directories and collect config files in lexical order
    let config_files = match expand_config_paths(&opts.config_paths) {
        Ok(files) => files,
        Err(err) => {
            config_alert(&err);
            process::exit(1);
        }
    };

    // 4. Read and concatenate all configuration files
    let (combined_config, config_starts) = load_and_merge_configs(&config_files);

    // `HAProxy` (haproxy.c, read_cfg) exports these for the configuration to read, replacing
    // inherited values: the default log formats, the branch and the whole file list, as
    // given and joined by `;`. Only the five HTTP/TCP log format ones are unset after the
    // parse, so that children do not inherit them. Still single-threaded here.
    {
        use alcyon_rt::logfmt as lf;
        let cfgfiles = config_files.iter().map(|p| p.display().to_string()).collect::<Vec<_>>().join(";");
        std::env::set_var("HAPROXY_HTTP_LOG_FMT", lf::DEFAULT_HTTP_LOG_FORMAT);
        std::env::set_var("HAPROXY_HTTP_CLF_LOG_FMT", lf::CLF_HTTP_LOG_FORMAT);
        std::env::set_var("HAPROXY_HTTPS_LOG_FMT", lf::DEFAULT_HTTPS_LOG_FORMAT);
        std::env::set_var("HAPROXY_TCP_LOG_FMT", lf::DEFAULT_TCP_LOG_FORMAT);
        std::env::set_var("HAPROXY_TCP_CLF_LOG_FMT", lf::CLF_TCP_LOG_FORMAT);
        std::env::set_var("HAPROXY_KEYLOG_FC_LOG_FMT", lf::KEYLOG_FC_FORMAT);
        std::env::set_var("HAPROXY_KEYLOG_BC_LOG_FMT", lf::KEYLOG_BC_FORMAT);
        std::env::set_var("HAPROXY_BRANCH", alcyon_rt::version::HAPROXY_BRANCH);
        std::env::set_var("HAPROXY_STARTUP_VERSION", alcyon_rt::version::VERSION);
        std::env::set_var("HAPROXY_CFGFILES", cfgfiles);
    }

    // 5. Parse unified configuration AST
    if config_files.len() == 1 {
        alcyon_config::env::set_file(&config_files[0].display().to_string());
    }
    alcyon_config::set_resolve_dontfail(opts.ignore_resolve_fail);
    // The `-W` master (this process, before any worker child) does not create the
    // implicit `resolvers default` section; workers do.
    alcyon_config::set_master_process(opts.master_worker && master_dir.is_none());
    // Set up the `default-path` context: the file starts of the merged configuration and the
    // working directory (after any `-C`), so the relative paths named in the configuration are
    // resolved against the right base when they are read. Alcyon does not `chdir()`, so every
    // read site resolves the path itself.
    alcyon_config::set_path_ctx(
        Some(config_starts.iter().map(|(l, p)| (*l as usize, p.clone())).collect()),
        std::env::current_dir().ok(),
    );
    let parsed = alcyon_config::parse_str(&combined_config);
    alcyon_sample::patref::set_file_paths(alcyon_config::take_named_files());
    for name in ["HAPROXY_HTTP_LOG_FMT", "HAPROXY_HTTP_CLF_LOG_FMT", "HAPROXY_HTTPS_LOG_FMT", "HAPROXY_TCP_LOG_FMT", "HAPROXY_TCP_CLF_LOG_FMT"] {
        std::env::remove_var(name);
    }
    let mut config = match parsed {
        Ok(cfg) => cfg,
        Err(err) if !err.alerts.is_empty() => {
            // Checks that name their own place print as `HAProxy`'s do: one alert each, its
            // `[file:line]` in the text, and no other line (`src/proxy.c`'s check of the
            // buffer size for HTTP/2).
            for (line, text) in &err.alerts {
                let (file, line) = locate(&config_starts, *line);
                alcyon_rt::stderr_line!("[ALERT]    ({}) : {}", process::id(), name_places(&config_starts, &text.replace("{at}", &format!("[{file}:{line}]")).replace("{file}", file)));
            }
            process::exit(1);
        }
        Err(err) => {
            if let Some(def_line) = err.defaults_line {
                // An inheritance refusal: `HAProxy` prints `parsing [file:line]: <text>.` and
                // `Error(s) found` with no `Fatal errors` line (`ERR_ALERT | ERR_ABORT`).
                let (file, line) = locate(&config_starts, err.line);
                let (dfile, dline) = locate(&config_starts, def_line);
                let text = err.message.replace("{defaults_at}", &format!("{dfile}:{dline}"));
                config_alert(&format!("parsing [{file}:{line}]: {text}"));
                config_alert(&format!("Error(s) found in configuration file : {file}"));
                process::exit(1);
            }
            if err.placed {
                let (file, line) = locate(&config_starts, err.line);
                config_alert(&format!("[{file}:{line}] : {}", name_places(&config_starts, &err.message)));
                config_alert(&format!("Error(s) found in configuration file : {file}"));
                config_alert("Fatal errors found in configuration.");
                process::exit(1);
            }
            config_failed(&config_starts, Some(err.line), &err.message);
        }
    };

    // `setenv`, `presetenv`, `unsetenv` and `resetenv` change the environment of the process,
    // and of the children it starts. No thread exists yet, which `set_var` needs.
    alcyon_config::env::apply_to_process(&config.env_ops);

    // What the command line makes of two global keywords.
    if let Some(g) = config.global.as_mut() {
        use alcyon_config::ast::global::{LoadWarning, WarnStyle};
        if let (Some(_), Some((line, _))) = (&opts.pid_file, &g.pidfile) {
            let text = "'pidfile' already specified. Continuing.".to_string();
            g.load_warnings.push(LoadWarning { line: *line, alert: false, text, style: WarnStyle::Spaced });
        }
        if let (true, Some(line)) = (opts.systemd_notify, g.daemon) {
            let text = "config : 'daemon' is not compatible with -Ws (master-worker mode for systemd), ignoring.".to_string();
            g.load_warnings.push(LoadWarning { line, alert: false, text, style: WarnStyle::Bare });
        }
    }

    // The startup switches, read once from the global section: `quiet` (or the `-q`
    // command-line option) silences everything the configuration load prints on stderr, as
    // `HAProxy`'s `MODE_QUIET` does -- alerts included, which is why `zero-warning` and
    // `quiet` together exit 1 with an empty stderr. `zero_warning` makes any warning fatal,
    // decided below, after the whole file is parsed.
    let global = config.global.as_ref();
    let quiet = opts.quiet || global.map(|g| g.quiet).unwrap_or(false);
    let zero_warning = global.map(|g| g.zero_warning).unwrap_or(false);

    // 5-bis. `.warning` and `.notice` lines of the configuration, as HAProxy prints them
    //     while it loads (`.alert` has failed the parse).
    // Under `quiet` they still go into the startup log (`show startup-logs`).
    for m in &config.directive_messages {
        let file = if config_files.len() == 1 { config_files[0].display().to_string() } else { "<config>".to_string() };
        let (sev, pad) = if m.warning { ("WARNING", " ") } else { ("NOTICE", "  ") };
        alcyon_rt::startup_line!(quiet, "[{sev}]{pad} ({}) : config : parsing [{file}:{}]: '{}'.", process::id(), m.line, m.text);
    }

    // A `tcp-request`/`tcp-response` condition that can never match in this rule set: `HAProxy`
    // warns from `tcp_parse_tcp_req`/`tcp_parse_tcp_rep` while it reads the rule, so its message
    // goes out with the load ones, in the order of the lines, and `zero-warning` refuses it.
    let cond_msgs: Vec<alcyon_config::ast::global::LoadWarning> = alcyon_rt::cond_warnings(&config)
        .into_iter()
        .map(|(line, text, style)| alcyon_config::ast::global::LoadWarning {
            line: line as usize,
            text,
            style,
            alert: false,
        })
        .collect();

    // 5-ter. What the keywords printed while they were parsed and went on (a second `user`,
    //     a `uid` that is not a number, `cookie` in a frontend), in the order of the lines,
    //     each in the frame HAProxy gives it; then what it finds once everything is read
    //     (no `bind`, missing timeouts).
    let mut load_msgs: Vec<&alcyon_config::ast::global::LoadWarning> =
        config
            .global
            .iter()
            .flat_map(|g| &g.load_warnings)
            .chain(&config.proxy_warnings)
            .chain(cond_msgs.iter())
            .collect();
    load_msgs.sort_by_key(|w| w.line);
    let mut warned = config.directive_messages.iter().any(|m| m.warning);
    for w in load_msgs {
        use alcyon_config::ast::global::WarnStyle;
        let (file, line) = locate(&config_starts, w.line);
        let sev = if w.alert { "[ALERT]   " } else if w.style == WarnStyle::Notice { "[NOTICE]  " } else { "[WARNING] " };
        let pid = process::id();
        match w.style {
            WarnStyle::Bare | WarnStyle::Notice => {
                alcyon_rt::startup_line!(quiet, "{sev} ({pid}) : {}", name_places(&config_starts, &w.text.replace("{at}", &format!("[{file}:{line}]")).replace("{file}", file)));
            }
            WarnStyle::Spaced => alcyon_rt::startup_line!(quiet, "{sev} ({pid}) : config : parsing [{file}:{line}] : {}", w.text),
            WarnStyle::SpacedQuote => alcyon_rt::startup_line!(quiet, "{sev} ({pid}) : config : parsing [{file}:{line}] : '{}'.", w.text),
            WarnStyle::SpacedBlank => alcyon_rt::startup_line!(quiet, "{sev} ({pid}) : config : parsing [{file}:{line}] : {}\n", w.text),
            WarnStyle::Tight => alcyon_rt::startup_line!(quiet, "{sev} ({pid}) : config : parsing [{file}:{line}]: {}", w.text.replace("{file}", &file)),
            WarnStyle::At => alcyon_rt::startup_line!(quiet, "{sev} ({pid}) : config : [{file}:{line}] : {}", w.text),
        }
        warned |= !w.alert && w.style != WarnStyle::Notice;
    }
    for text in config.check_warnings() {
        alcyon_rt::startup_line!(quiet, "[WARNING]  ({}) : {text}", process::id());
        warned = true;
    }

    // The threads, their groups and their CPUs (T736).
    let (boot_cpus, quota) = alcyon_rt::cpu_topo::started_on();
    let no_threads = alcyon_config::threads::ThreadConf::default();
    let asked = config.global.as_ref();
    let threads_plan = alcyon_rt::cpu_topo::plan(&alcyon_rt::cpu_topo::Ask {
        conf: asked.map_or(&no_threads, |g| &g.threads),
        nbthread: asked.and_then(|g| g.nbthread).map(|n| n as usize),
        limit: asked.and_then(|g| g.thread_hard_limit).map(|n| n as usize),
        bound: boot_cpus,
        quota,
        sys: Path::new("/sys/devices/system"),
    });
    let notices = threads_plan.as_ref().map_or_else(|(n, _)| n, |p| &p.notices);
    for text in notices {
        alcyon_rt::startup_line!(quiet, "[NOTICE]   ({}) : {text}", process::id());
    }
    let threads_plan = match threads_plan {
        Ok(plan) => plan,
        Err((_, alert)) => {
            config_alert_plain(&alert);
            process::exit(1);
        }
    };
    for text in threads_plan.warnings.iter().filter(|_| CPU_AFFINITY) {
        alcyon_rt::startup_line!(quiet, "[WARNING]  ({}) : {text}", process::id());
        warned = true;
    }
    // Which of them listen on each `bind` line (`thread`, `shards`).
    let mut sizes = vec![0; threads_plan.groups];
    for t in &threads_plan.threads {
        sizes[t.group] += 1;
    }
    match alcyon_config::threads::place_binds(&mut config, &sizes, !cfg!(any(target_os = "openbsd", target_os = "macos"))) {
        Ok(warnings) => {
            for w in warnings {
                let (file, line) = locate(&config_starts, w.line);
                alcyon_rt::startup_line!(quiet, "[WARNING]  ({}) : [{file}:{line}]: {}", process::id(), w.text);
                warned = true;
            }
        }
        Err(alerts) => {
            for a in alerts {
                let (file, line) = locate(&config_starts, a.line);
                config_alert_plain(&format!("{}[{file}:{line}].", a.text));
            }
            process::exit(1);
        }
    }
    if opts.dump_cpus {
        println!("{}", threads_plan.dump);
    }

    // `zero-warning`: any warning at load is fatal. Decided here, after the whole file is
    // parsed, so a warning emitted by a frontend or backend (not the global section) counts.
    // The alert goes through the same startup log, so `quiet` silences it too.
    if warned && zero_warning {
        if !quiet {
            config_alert_plain("Some warnings were found and 'zero-warning' is set. Aborting.");
        }
        process::exit(1);
    }

    // From here until every worker has built its binds, encrypted private keys may be decrypted
    // with what `ssl-passphrase-cmd` prints. Before the rules are checked: `jwt_decrypt_cert` reads its keys there.
    alcyon_tls::passphrase::begin_load(config.global.as_ref().map_or(&[], |g| &g.ssl_passphrase_cmd));

    // 5a. Every rule action's expression must name fetches and converters that exist.
    //     `HAProxy` refuses the configuration otherwise; checked here so that `-c` reports
    //     it and a start fails before anything is daemonized, signalled or bound.
    //     A refusal of a `tcp-*` rule carries the line the rule is on, and `HAProxy` puts the
    //     file and the line in front of it ("parsing [t.cfg:10] : ...").
    if let Err(e) = alcyon_rt::rule_exprs::validate_config_line(&config) {
        let at = e.line.map(|n| n.get() as usize);
        let format = e.kind == alcyon_rt::rule_exprs::RuleErrorKind::Format;
        config_failed_kind(&config_starts, at, &e.text, format);
    }

    // 5a-bis. `default_backend`, `use_backend` and `track-sc` tables that name nothing: what
    //     `HAProxy` checks once everything is read, after the rules' expressions.
    if let Err(err) = config.check_references() {
        for (_, text) in &err.alerts {
            alcyon_rt::stderr_line!("[ALERT]    ({}) : {}", process::id(), name_places(&config_starts, text));
        }
        process::exit(1);
    }

    // 5b. TLS is wired now: `Engine::new` builds a rustls config per `bind ... ssl crt`
    // and refuses to start if one cannot be loaded, so the blanket guard that used to
    // live here is gone. What it protected against has not changed -- a listener on :443
    // serving cleartext to clients that believe they negotiated TLS -- it is just
    // enforced where the certificates actually are, in `bind_tls`, and again per
    // connection in the accept path, which drops rather than downgrades.

    // 6a. `-N <maxpconn>`: the maxconn of every proxy that sets none (`cfg_maxpconn`, the
    // initial `p->maxconn` of `init_new_proxy` in `src/proxy.c`).
    if let Some(n) = opts.maxpconn {
        for listen in &mut config.listens {
            if listen.maxconn == 0 {
                listen.maxconn = n;
            }
        }
        for frontend in &mut config.frontends {
            if frontend.maxconn == 0 {
                frontend.maxconn = n;
            }
        }
    }

    // 6. Apply command-line maxconn override (-n <maxconn>)
    if let Some(mc) = opts.maxconn {
        for listen in &mut config.listens {
            if listen.maxconn == 0 || listen.maxconn > mc {
                listen.maxconn = mc;
            }
        }
        for frontend in &mut config.frontends {
            if frontend.maxconn == 0 || frontend.maxconn > mc {
                frontend.maxconn = mc;
            }
        }
    }

    // 7. Diagnostic reporting
    report_diagnostics(&opts);

    // 7.5 Daemon mode: `-D`, or `daemon` in the configuration unless an option keeps this
    //     process in the foreground. A worker of a master and the process a reload starts are
    //     in the background already.
    let daemon = opts.daemon_mode || (!opts.foreground && config.global.as_ref().is_some_and(|g| g.daemon.is_some()));
    if let Some(d) = &detached {
        d.speak();
    } else if daemon && !opts.check_only && !reload_child && master_dir.is_none() {
        daemon::launch(&raw_args[1..], start_dir.as_deref(), start_env, quiet);
    }

    // 8. The pidfile (`-p`, else `pidfile`) is written once everything is bound, in daemon and
    //    master-worker mode only, as `HAProxy` does: a start that fails leaves it naming the
    //    process that still serves.
    let pid_file = opts.pid_file.clone().or_else(|| config.global.as_ref()?.pidfile.as_ref().map(|(_, p)| PathBuf::from(p)));
    let pid_file = pid_file.filter(|_| (daemon || opts.master_worker) && master_dir.is_none());

    // 8b. `tune.memory.prealloc` needs `maxconn` or `-m` to size the pools, and must fit `-m`
    //     (T468); under `-c` too.
    if let Err(alert) = alcyon_rt::prealloc::check(&config, opts.memory_limit_mb) {
        config_alert(&alert);
        process::exit(1);
    }

    // 9. Handle check-only syntax validation (-c)
    if opts.check_only {
        // A ring's backing file must be openable, as `HAProxy` checks at parse time. This
        // runs under `-c` only, and creates or truncates nothing.
        if let Err(e) = alcyon_rt::ring::validate_backing_files(&config) {
            alcyon_rt::stderr_line!("[ALERT]    ({}) : {e}", process::id());
            process::exit(1);
        }
        // Certificates are loaded here, not just parsed. Reporting a config valid and
        // then failing to start on it moves the discovery from CI to production.
        if let Err(e) = alcyon_rt::validate_tls(&config) {
            let text = name_places(&config_starts, &e.to_string());
            if alcyon_rt::NoCertificate::is(&e) {
                text.lines().for_each(config_alert_plain);
            } else {
                text.lines().for_each(config_alert);
                config_alert("Fatal errors found in configuration.");
            }
            process::exit(1);
        }
        if warned {
            println!("Warnings were found.");
        }
        if !opts.quiet {
            if opts.verbose {
                println!("Configuration file(s) are valid.");
                if let Some(mc) = opts.maxconn {
                    println!("Global maxconn override: {mc}");
                }
                if let Some(ref p) = opts.pid_file {
                    println!("PID file configured: {}", p.display());
                }
                println!("Total configuration files loaded: {}", config_files.len());
            } else {
                println!("Configuration file is valid.");
            }
        }
        process::exit(0);
    }

    // M1. A `mailers` section referenced by at least one proxy's complete `email-alert`:
    // `HAProxy` warns, at start-up (not under `-c`), that the mailers are ignored because Lua
    // mailers are not configured. Alcyon has no Lua, so this always applies. `HAProxy` warns
    // once, for the first such section.
    for m in &config.mailers {
        if config.mailers_referenced(&m.name) {
            alcyon_rt::stderr_line!(
                "[WARNING]  ({}) : mailers '{}' is referenced on at least one proxy but Lua mailers are not configured so the setting will be ignored. Use 'examples/lua/mailers.lua' file for basic mailers support.",
                process::id(), m.name
            );
            break;
        }
    }

    // A `log ... profile <name>` is resolved at startup, not under `-c`: the oracle starts,
    // prints one alert per unresolvable profile and exits 1 (`postresolve_loggers`).
    {
        use alcyon_config::ast::ProxyKind;
        let mut bad = false;
        let mut check_logs = |logs: &[alcyon_config::LogConfig], section: Option<&str>| {
            for log in logs {
                let Some(profile) = log.profile.as_deref() else { continue };
                if config.log_profiles.iter().any(|p| p.name == profile) {
                    continue;
                }
                let (file, line) = locate(&config_starts, log.line);
                let msg = match section {
                    None => format!(
                        "global log directive declared in file {file} at line '{line}' \
                         unknown log-profile '{profile}'."
                    ),
                    Some(name) => format!(
                        "log directive declared in proxy section '{name}' in file '{file}' \
                         at line {line} unknown log-profile '{profile}'."
                    ),
                };
                config_alert_plain(&msg);
                bad = true;
            }
        };
        if let Some(global) = &config.global {
            check_logs(&global.logs, None);
        }
        let order: Vec<(ProxyKind, usize)> = if config.proxy_order.is_empty() {
            (0..config.listens.len()).map(|i| (ProxyKind::Listen, i))
                .chain((0..config.frontends.len()).map(|i| (ProxyKind::Frontend, i)))
                .chain((0..config.backends.len()).map(|i| (ProxyKind::Backend, i)))
                .collect()
        } else {
            config.proxy_order.clone()
        };
        for (kind, idx) in order {
            let (name, logs) = match kind {
                ProxyKind::Listen => (&config.listens[idx].name, &config.listens[idx].logs),
                ProxyKind::Frontend => (&config.frontends[idx].name, &config.frontends[idx].logs),
                ProxyKind::Backend => (&config.backends[idx].name, &config.backends[idx].logs),
            };
            check_logs(logs, Some(name));
        }
        if bad {
            process::exit(1);
        }
    }

    // 9a. `-W -S`: this process becomes the master, and the proxy runs in worker processes
    //     it starts (see master.rs).
    //     Plain `-W` is a process of its own that reloads by starting the binary again,
    //     which it could no longer do once it has given up root or entered a chroot: with
    //     `user`/`group`/`chroot` it becomes a master as well, which keeps its privileges
    //     while its workers drop theirs, as `HAProxy`'s does.
    let identity = identity::Identity::from_config(&config);
    if master_dir.is_none() && (master_sock.is_some() || (opts.master_worker && identity.any())) {
        master::run(master_sock.as_ref(), &raw_args[1..], start_dir, opts.systemd_notify, pid_file, detached)
    }

    // `tune.renice.startup` and `tune.renice.runtime`: applied on the main thread before any
    // worker thread is spawned, so `setpriority(PRIO_PROCESS, ...)` (which only affects the
    // calling thread) covers every thread the process creates (src/cfgparse-global.c,
    // src/haproxy.c).
    if let Some(global) = config.global.as_ref() {
        apply_renice(global);
    }

    // 10. Enforce memory limits if requested (-m <megabytes>): a budget for `maxconn`
    //     (`engine::apply_memmax`) and `RLIMIT_DATA`, set below (tradeoff.md 6.25).
    if let Some(megs) = opts.memory_limit_mb {
        config.global.get_or_insert_with(Default::default).memmax_mb = Some(u32::try_from(megs).unwrap_or(u32::MAX));
    }

    // 11. SIGUSR1 is the soft stop, as in HAProxy. Installed before any listener exists,
    //     so there is no moment where this process is serving and the signal is fatal.
    alcyon_rt::systemd::init();
    let lifecycle = alcyon_rt::lifecycle::Lifecycle::new();
    // Under -W / -Ws, SIGTERM is a stop that exits 0, as HAProxy's master does.
    let master_worker = opts.master_worker;
    let installed = lifecycle
        .install_signal_handlers()
        .and_then(|()| if master_worker { lifecycle.install_term_handler() } else { Ok(()) });
    if let Err(e) = installed {
        alcyon_rt::stderr_line!("Failed to install signal handlers: {e}");
        process::exit(1);
    }

    // 12. Initialize Alcyon soft-realtime engine
    
    let capacity = opts.maxconn.unwrap_or(65536) as usize;
    let nbthread = threads_plan.threads.len();
    alcyon_rt::stats::set_identity(
        config.global.as_ref().and_then(|g| g.node.as_deref()),
        config.global.as_ref().and_then(|g| g.description.as_deref()),
    );
    if let Some(v) = config.global.as_ref().and_then(|g| g.reported_version.as_deref()) {
        alcyon_rt::stats::set_reported_version(v);
    }
    if let Some(n) = config.global.as_ref().and_then(|g| g.reported_name.as_deref()) {
        alcyon_rt::stats::set_reported_name(n);
    }
    alcyon_rt::stats::NBTHREAD.store(nbthread as u32, std::sync::atomic::Ordering::Relaxed);
    alcyon_rt::stats::NBTGROUPS.store(threads_plan.groups as u32, std::sync::atomic::Ordering::Relaxed);
    alcyon_rt::stats::set_max_ssl_conns(config.global.as_ref().and_then(|g| g.maxsslconn).unwrap_or(0));

    // The soft limit on open files goes up to `maxsock` before any socket is opened;
    // `maxsock` counts `maxconn`, settled first.
    // `strict-limits` (`HAProxy`'s `GTUNE_STRICT_LIMITS`, on by default; `no strict-limits`
    // clears it) only makes the failed raise fatal when an explicit limit that can be too high
    // was given: `maxconn` (its `maxsock` may overshoot the hard limit) or `ulimit-n` (it may
    // exceed the hard limit). Without one, an overshoot from the automatic `maxconn` is only a
    // warning, as `HAProxy` never has it (its `maxsock` always fits the hard limit).
    let strict = config.global.as_ref().is_some_and(|g| (g.maxconn.is_some() || g.rlimit_nofile.is_some()) && !g.no_strict_limits);
    if let Err(alert) = alcyon_rt::engine::apply_memmax(&mut config) {
        config_alert_plain(&alert);
        process::exit(1);
    }
    // One configuration for every worker, as the proxies are (T160): a worker reads it while
    // it starts, and a copy each held it for the life of the process. It is moved into an
    // `Arc` *before* the `-m` limit is applied (after `build_shared_state`, below), so the
    // config's own size never counts against the budget: it is loaded at startup and the
    // limit is for the runtime (`maxconn`, connections), as in HAProxy. An allocation that
    // fails after the limit is set aborts the process (T557); the config must not be one of them.
    let config = std::sync::Arc::new(config);
    // Under `-m` the session arenas are presized for the cleartext sessions the budget holds
    // (as `maxconn` without one is sized), not for 65536 (100 MiB a worker, past a 64 MB
    // `RLIMIT_DATA` before the first accept; T465). Past the presize they grow fallibly.
    // The budget is the process's and the arenas are each worker's: a worker takes its share, as
    // `tune.memory.prealloc` gives it (VV-36: 16 threads needed `-m 3072`).
    let capacity = match opts.memory_limit_mb {
        Some(megs) => capacity.min(alcyon_rt::globalconn::memmax_maxconn(u32::try_from(megs).unwrap_or(u32::MAX), None, 0, 16384, 0).map_or(1, |n| (n as usize).div_ceil(nbthread.max(1)))),
        None => capacity,
    };
    alcyon_rt::engine::configure_maxconn(&config);
    alcyon_rt::engine::configure_rate_limits(&config);
    let maxsock = alcyon_rt::engine::config_maxsock(&config, nbthread);
    match alcyon_rt::globalconn::apply_nofile_limit(
        u64::try_from(maxsock).unwrap_or(u64::MAX),
        config.global.as_ref().and_then(|g| g.rlimit_nofile).map(u64::from),
        config.global.as_ref().and_then(|g| g.fd_hard_limit).map(u64::from),
        strict,
    ) {
        Ok(None) => {}
        Ok(Some(warning)) => alcyon_rt::stderr_line!("[WARNING]  ({}) : {warning}", process::id()),
        Err(alert) => {
            config_alert_plain(&alert);
            process::exit(1);
        }
    }

    let cli_socket: Option<alcyon_config::StatsAddr> = opts
        .stats_socket
        .as_ref()
        .map(|p| alcyon_config::StatsAddr::Unix(p.display().to_string()))
        .or_else(|| config.global.as_ref().and_then(|g| g.stats_socket_addr.clone()));
    
    let mut extra_sockets: Vec<alcyon_config::StatsSocket> =
        config.global.as_ref().map(|g| g.extra_stats_sockets.clone()).unwrap_or_default();
    // A master's worker: one more admin socket, which the master forwards `@1 <cmd>` to and
    // the next worker takes the listening sockets from (see master.rs).
    extra_sockets.extend(master_dir.as_ref().map(|d| alcyon_config::StatsSocket {
        path: d.join(format!("{}.sock", process::id())).display().to_string(),
        addr: alcyon_config::StatsAddr::Unix(d.join(format!("{}.sock", process::id())).display().to_string()),
        mode: None,
        uid: None,
        gid: None,
        level: Some("admin".into()),
        expose_fd: true,
        maxconn: None,
        backlog: None,
        // A socket made in code, not from a configuration file: no line to point at.
        line: 0,
        severity_output: alcyon_config::SeverityOutput::None,
    }));
    let stats_socket_mode = config.global.as_ref().and_then(|g| g.stats_socket_mode);
    let stats_socket_uid = config.global.as_ref().and_then(|g| g.stats_socket_uid);
    let stats_socket_gid = config.global.as_ref().and_then(|g| g.stats_socket_gid);
    let stats_timeout = config.global.as_ref().and_then(|g| g.stats_timeout);
    let stats_maxconn = config.global.as_ref().and_then(|g| g.stats_maxconn);
    // A `stats socket` without `level` is operator, as in HAProxy (`bind_conf->level |=
    // ACCESS_LVL_OPER`, src/cli.c); the master socket `-S` is admin.
    let default_level = if opts.stats_socket.is_some() {
        alcyon_rt::applet::CliLevel::Admin
    } else {
        alcyon_rt::applet::CliLevel::Operator
    };
    let stats_socket_level = Some(
        config
            .global
            .as_ref()
            .and_then(|g| g.stats_socket_level.as_deref())
            .and_then(alcyon_rt::applet::CliLevel::parse)
            .unwrap_or(default_level),
    );

    // 12b. Hitless reload: take the listening sockets over from the old process rather
    //      than binding new ones, so the connections already queued on them survive it
    //      exiting. See crates/alcyon-rt/src/handover.rs.
    if opts.master_worker || config.global.as_ref().is_some_and(|g| g.stats_socket_expose_fd) {
        alcyon_rt::handover::enable_expose();
    }
    if let Some(ref old) = opts.old_socket {
        if old != Path::new("/dev/null") {
            match alcyon_rt::handover::fetch(old) {
                Ok(socks) => {
                    if !opts.quiet {
                        alcyon_rt::stderr_line!(
                            "[NOTICE] took over {} listening socket(s) from {}",
                            socks.inet.len() + socks.unix.len(),
                            old.display()
                        );
                    }
                    alcyon_rt::handover::distribute_fetched(socks, nbthread, &alcyon_rt::engine::workers_by_address(&config));
                }
                Err(e) => {
                    // HAProxy's behaviour exactly (src/haproxy.c:2069): refuse to start. The
                    // old process has not been signalled yet -- that only happens once this
                    // one is listening -- so it keeps serving and nothing is lost.
                    alcyon_rt::stderr_line!("[ALERT] Failed to get the sockets from the old process! ({}: {e})", old.display());
                    process::exit(1);
                }
            }
        }
    }

    if !(opts.sf_pids.is_empty() && opts.st_pids.is_empty()) {
        alcyon_rt::peers::replaces_another();
    }
    // After 12b: `build_shared_state` binds the `log-forward` sockets, which take the ones
    // handed over by `-x` and are exposed for the next reload only once 12b has run.
    let shared_proxies = match Engine::build_shared_state(&config) {
        Ok(p) => p,
        Err(err) => {
            alcyon_rt::stderr_line!("Failed to build shared state: {}", name_places(&config_starts, &err.to_string()));
            process::exit(1);
        }
    };
    // 9b. The ACL and map files the configuration reads become the objects `show map`,
    //     `add acl` and the other runtime commands work on, numbered in the order written.
    //     Runs after `build_shared_state`, which compiles the ACL expressions and creates the
    //     live inline references: `scan_config` adopts those (users, ids in configuration
    //     order) instead of recording a second, unreachable copy, so a CLI change reaches
    //     the matcher (C0228).
    alcyon_sample::patref::scan_config(&combined_config, &|line| {
        let (file, l) = locate(&config_starts, line);
        (file.to_string(), l)
    });

    // The `-m` limit (`RLIMIT_DATA`) is set once the startup state is built, the proxies'
    // tables as the config above: whether a 1 MB limit set before them left room for them
    // depended on the host's heap layout, and when it did not the start aborted ("memory
    // allocation of 8208 bytes failed", exit 134, 12-12 on a 12-core host) where the threads'
    // own refusal below exits 1 with an `[ALERT]` (T508).
    if let Some(Err(alert)) = opts.memory_limit_mb.map(alcyon_rt::globalconn::apply_memmax_rlimit) {
        config_alert_plain(&alert);
        process::exit(1);
    }

    // 12c. Every worker's QUIC socket is bound here, before the first worker starts, so the
    //      reuseport group a client's datagrams are hashed over is whole from its first
    //      datagram on (T210). HAProxy binds all its listeners before creating its threads.
    if let Err(err) = alcyon_rt::engine::prebind_quic(&config, nbthread) {
        alcyon_rt::stderr_line!("[ALERT] {err}");
        alcyon_rt::stderr_line!("[ALERT] [haproxy.main()] Some protocols failed to start their listeners! Exiting.");
        process::exit(1);
    }
    // 12c2. Every TCP bind (IPv4 and IPv6) is checked here too, with the workers' own
    //      options (`Listener::bind_tuned`), so a failure is reported the way
    //      `protocol_bind_all` reports it -- every failure, before the last line --
    //      instead of surfacing late in a worker. `HAProxy` binds every listener before
    //      it starts its threads; Alcyon binds every listener in the workers and listens
    //      on all of them once every worker has bound (T281), so every bind is listening
    //      before the first one accepts.
    let tcp_failures = alcyon_rt::engine::prebind_tcp(&config);
    // Every UNIX bind as well: all the failures are collected (not just the first). An
    // `expose`/`dup` failure (a poisoned lock, not a bind) keeps the old single-alert.
    let unix_failures = match alcyon_rt::engine::prebind_unix(&config) {
        Ok(failures) => failures,
        Err(err) => {
            alcyon_rt::stderr_line!("[ALERT] {err}");
            alcyon_rt::stderr_line!("[ALERT] [haproxy.main()] Some protocols failed to start their listeners! Exiting.");
            process::exit(1);
        }
    };

    // 12d. Every stats socket is bound here too (T220), so the file exists before any worker
    //      accepts a client and an unbindable path stops the start before any port listens
    //      (HAProxy: `protocol_bind_all`). Worker 0 serves them.
    // A TCP or abstract stats socket (T246) is bound here the same way; `mode` applies to
    // socket files only, as on the oracle, which accepts it on the others and ignores it.
    // The processes being replaced (`-sf`, `-st`): told to let go of their abstract stats
    // sockets when a bind finds one in use, and told to take them back (`abort_start`) if
    // this process then fails to start.
    let replaced: Vec<u32> = opts.sf_pids.iter().chain(&opts.st_pids).copied().collect();
    // A start that fails after a bind, as HAProxy's `main` ends one (src/haproxy.c:2113-2117,
    // 3779-3780, 3822-3823), but with every socket this process bound closed *before* the
    // old processes are told to resume (T370): an abstract_bind name is free only once its
    // socket is closed, and HAProxy's order (SIGTTIN, then `protocol_unbind_all`) lets the
    // old process's one bind race the exit. The workers are told to abort and joined, so
    // their listeners are gone, then the signal goes out.
    let abort_start = |go: &std::sync::Arc<(std::sync::Mutex<Start>, std::sync::Condvar)>, threads: Vec<std::thread::JoinHandle<()>>| -> ! {
        {
            let (lock, cvar) = &**go;
            *lock.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = Start::Abort;
            cvar.notify_all();
        }
        for t in threads {
            let _ = t.join();
        }
        alcyon_rt::engine::finish_prebind_unix();
        send_signals_to_pids(&replaced, Signal::Ttin, true);
        process::exit(1);
    };
    let bind_cli = |addr: &alcyon_config::StatsAddr,
                    mode: Option<u32>,
                    uid: Option<i32>,
                    gid: Option<i32>,
                    backlog: i32,
                    line: usize| -> Result<(alcyon_rt::cli_listener::CliListener, String, Option<PathBuf>), alcyon_rt::engine::BindFailure> {
        use alcyon_config::StatsAddr;
        use alcyon_rt::cli_listener::CliListener;
        let name = addr.name();
        let old_pids = &replaced;
        // A failed stats socket is not printed yet: it is collected and printed with
        // every other failed bind, in `protocol_bind_all`'s order.
        let fail = |proto: &'static str, errmsg: String| alcyon_rt::engine::BindFailure {
            line,
            proxy_type: "frontend",
            proxy: "GLOBAL".to_string(),
            proto,
            errmsg,
        };
        let why = |err: &std::io::Error| -> String {
            let why = err.to_string();
            why.split(" (os error").next().unwrap_or(&why).to_string()
        };
        match addr {
            StatsAddr::Unix(p) => {
                let path = Path::new(p);
                // `bind_unix_listener` binds a temporary name, applies `mode`/`uid`/`gid`
                // on it and renames it into place; a failed change is an error here,
                // collected with the other bind failures (UNIXOWNER).
                match alcyon_rt::engine::bind_unix_listener(path, backlog, mode, uid, gid) {
                    Ok((l, path)) => Ok((l.into(), name, Some(path))),
                    Err(err) => Err(fail("unix_stream", alcyon_rt::listener::unix_bind_errmsg(&err, path))),
                }
            }
            StatsAddr::Abstract { name: n, padded } => {
                // An abstract_bind name cannot be shared, so when a process we replace (`-sf`,
                // `-st`) still holds it, it is told to pause (SIGTTOU: it lets go of its
                // abstract stats sockets) and the bind is retried, as HAProxy does (T354).
                let mut paused = false;
                let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
                loop {
                    match CliListener::bind_abstract(n, *padded) {
                        Ok(l) => break Ok((l, name, None)),
                        Err(err)
                            if err.kind() == std::io::ErrorKind::AddrInUse
                                && !old_pids.is_empty()
                                && std::time::Instant::now() < deadline =>
                        {
                            if !paused {
                                send_signals_to_pids(old_pids, Signal::Ttou, true);
                                paused = true;
                            }
                            std::thread::sleep(std::time::Duration::from_millis(20));
                        }
                        Err(err) => break Err(fail("abns", format!("cannot bind UNIX socket ({}) [{name}]", why(&err)))),
                    }
                }
            }
            StatsAddr::Tcp(a) => match CliListener::bind_tcp(*a, backlog) {
                Ok(l) => Ok((l, name, None)),
                Err(err) => Err(fail(
                    if a.is_ipv4() { "tcpv4" } else { "tcpv6" },
                    format!("cannot bind socket ({}) for [{}:{}]", why(&err), a.ip(), a.port()),
                )),
            },
        }
    };
    // Each worker reports once it is listening, or that it could not start, on a channel of its
    // own (in the spawn loop). `-sf` and READY=1 wait for all of them. And then it waits for `go` before it accepts anything: the process changes root, group
    // and user in between (see identity.rs), and nothing is served before it has.
    let go = std::sync::Arc::new((std::sync::Mutex::new(Start::Wait), std::sync::Condvar::new()));
    // The line of the first `stats socket` (0 when it comes from the command line, or is
    // not from a configuration file at all).
    let cli_socket_line = if opts.stats_socket.is_some() {
        0
    } else {
        config.global.as_ref().map_or(0, |g| g.stats_socket_line)
    };
    // A failed stats socket is not reported yet: `protocol_bind_all` reports every failed
    // receiver (of every protocol) before the last line, so it is collected with the
    // proxy binds' failures and printed with them.
    let mut cli_failures: Vec<alcyon_rt::engine::BindFailure> = Vec::new();
    let stats_socket_backlog = config.global.as_ref().and_then(|g| g.stats_socket_backlog);
    let cli_backlog = stats_socket_backlog.map_or(128, |b| b.max(1) as i32);
    let mut cli_pre = match cli_socket.as_ref().map(|a| bind_cli(a, stats_socket_mode, stats_socket_uid, stats_socket_gid, cli_backlog, cli_socket_line)).transpose() {
        Ok(pre) => pre,
        Err(f) => {
            cli_failures.push(f);
            None
        }
    };
    let mut extra_pre: Vec<_> = Vec::new();
    for x in &extra_sockets {
        let level = x.level.as_deref().and_then(alcyon_rt::applet::CliLevel::parse).unwrap_or(alcyon_rt::applet::CliLevel::Operator);
        match bind_cli(&x.addr, x.mode, x.uid, x.gid, x.backlog.map_or(128, |b| b.max(1) as i32), x.line) {
            Ok((l, name, file)) => extra_pre.push((l, name, file, level, alcyon_rt::applet::SeverityOutput::from_config(x.severity_output))),
            Err(f) => cli_failures.push(f),
        }
    }
    if !tcp_failures.is_empty() || !unix_failures.is_empty() || !cli_failures.is_empty() {
        // `protocol_bind_all` reports by protocol -- `tcpv6`, then `tcpv4`, then
        // `unix_stream` -- and, within one protocol, in configuration order. The sort is
        // stable, so the order in which the binds were checked (stats sockets first, then
        // the proxies in file order) is kept inside each protocol.
        let mut failures: Vec<alcyon_rt::engine::BindFailure> = Vec::new();
        failures.extend(cli_failures);
        failures.extend(tcp_failures);
        failures.extend(unix_failures);
        failures.sort_by_key(|f| match f.proto { "tcpv6" => 0, "tcpv4" => 1, _ => 2 });
        for f in &failures {
            let (file, line) = locate(&config_starts, f.line);
            config_alert_plain(&f.sentence(file, line));
        }
        config_alert_plain("[haproxy.main()] Some protocols failed to start their listeners! Exiting.");
        // The sockets this run bound are closed on exit; the socket files it created
        // stay behind, as on the oracle.
        drop(cli_pre);
        abort_start(&go, Vec::new());
    }

    let mut threads = Vec::new();
    // The idle server connections, one slot per worker, taken across workers unless
    // `tune.idle-pool.shared off`.
    let idle_pools = alcyon_rt::engine::IdlePools::new(nbthread, &config);
    // One mailbox per worker: the CLI's `show sess` and `shutdown session(s)` ask them all.
    // A failure is reported by each worker as its engine's.
    let mailboxes = alcyon_rt::mailbox::Mailboxes::new(nbthread).map_err(|e| e.to_string());
    // The supervising thread wakes them when a signal arrives: their pollers have no timeout.
    if let Ok(boxes) = &mailboxes {
        lifecycle.attach_workers(boxes);
    }
    alcyon_rt::watchdog::init(nbthread);
    // What the first worker cost under `-m` (`VmData` growth while it started), the measure of
    // what each later one needs (T557).
    let mut worker_cost: Option<usize> = None;
    for (worker_id, on) in threads_plan.threads.iter().enumerate() {
        let cpus = on.cpus;
        let config_clone = std::sync::Arc::clone(&config);
        let starts = config_starts.clone();
        let proxies_clone = shared_proxies.clone();
        let idle_pools = std::sync::Arc::clone(&idle_pools);
        let mailboxes = mailboxes.clone();
        let (cli_pre, extra_pre) =
            if worker_id == 0 { (cli_pre.take(), Some(std::mem::replace(&mut extra_pre, Vec::new()))) } else { (None, None) };
        let lifecycle_clone = lifecycle.clone();
        // A channel per worker, its only sender moved into it: a worker that panics in its
        // setup closes it, and the wait for it below ends.
        let (ready_tx, ready_rx) = std::sync::mpsc::channel::<Result<(), ()>>();
        let worker_go = std::sync::Arc::clone(&go);

        // The stack and std's alternative signal stack, probed together: a spawn that maps the
        // stack and then fails the second aborts in std (T540's gate, `-m 6`).
        // Under `-m` a later worker is probed for what the first one cost, setup included: a
        // Rust allocation that fails in its setup aborts the process (T557, VV-29).
        let worker_stack = std::env::var("RUST_MIN_STACK").ok().and_then(|s| s.parse().ok()).unwrap_or(2 * 1024 * 1024);
        let budget = opts.memory_limit_mb.map_or(0, |m| usize::try_from(m.saturating_mul(1 << 20)).unwrap_or(usize::MAX));
        let reserve_blocks = alcyon_alloc::reserve::blocks_for(budget, nbthread);
        let data_before = if worker_id == 0 { alcyon_alloc::headroom::data_bytes_under_limit() } else { None };
        let fits = match worker_cost {
            Some(cost) => alcyon_alloc::headroom::fits(alcyon_alloc::headroom::worker_need(cost).max(worker_stack + alcyon_alloc::headroom::THREAD_EXTRA)),
            None => alcyon_alloc::headroom::thread_fits(worker_stack),
        };
        let spawned = fits.and_then(|()| std::thread::Builder::new().name(format!("alcyon-w{worker_id}")).spawn(move || {
            // Wakes the supervising thread when this worker ends (T659).
            let _exit = lifecycle_clone.exit_guard();
            // First, so that what this worker allocates is on its own memory node.
            alcyon_rt::cpu_topo::bind_thread(&cpus, &boot_cpus);
            // Before the ready message, so before the chroot: it opens this thread's
            // /proc/thread-self/schedstat.
            alcyon_rt::watchdog::register(worker_id);
            let started = Engine::new_worker(&config_clone, capacity, worker_id, proxies_clone).and_then(|mut eng| {
                let boxes = mailboxes.as_ref().map_err(|m| std::io::Error::other(m.clone()))?;
                eng.share_mailboxes(boxes, worker_id)?;
                eng.share_idle_pools(&idle_pools, worker_id);
                Ok(eng)
            });
            // A worker that cannot start reports it and returns, dropping what it bound;
            // the main thread ends the process (`abort_start`) once every worker has.
            let mut engine = match started {
                Ok(eng) => eng,
                Err(err) => {
                    if alcyon_rt::NoCertificate::is(&err) {
                        // Every worker fails on the first such bind: one of them reports them all.
                        if let (0, Err(all)) = (worker_id, alcyon_rt::validate_tls(&config_clone)) {
                            name_places(&starts, &all.to_string()).lines().for_each(config_alert_plain);
                        }
                    } else {
                        alcyon_rt::stderr_line!("Failed to initialize Alcyon engine (worker {worker_id}): {}", name_places(&starts, &err.to_string()));
                    }
                    let _ = ready_tx.send(Err(()));
                    return;
                }
            };

            if let Some(t) = stats_timeout {
                engine.set_cli_timeout(t);
            }
            if let Some(n) = stats_maxconn {
                engine.set_cli_maxconn(n as usize);
            }
            let adopted = (|| -> std::io::Result<()> {
                if let Some((listener, name, file)) = cli_pre {
                    if let Some(level) = stats_socket_level {
                        engine.set_cli_level(level);
                    }
                    if let Some(g) = config_clone.global.as_ref() {
                        engine.set_cli_severity_output(alcyon_rt::applet::SeverityOutput::from_config(g.stats_socket_severity_output));
                    }
                    // Only an epoll_ctl failure on a fresh descriptor can fail here.
                    engine.adopt_cli(listener, name, file)?;
                }
                for (listener, name, file, level, severity_output) in extra_pre.into_iter().flatten() {
                    engine.adopt_extra_cli(listener, name, file, level, severity_output)?;
                }
                Ok(())
            })();
            let Ok(()) = adopted.map_err(|e| adoption_failed(&e, &ready_tx)) else { return };
            engine.set_lifecycle(lifecycle_clone);
            let _ = ready_tx.send(Ok(()));
            drop(ready_tx);
            let (lock, cvar) = &*worker_go;
            let mut released = lock.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            while matches!(*released, Start::Wait) {
                released = cvar.wait(released).unwrap_or_else(std::sync::PoisonError::into_inner);
            }
            let start = *released;
            drop(released);
            if matches!(start, Start::Abort) {
                // Closes this worker's listeners before the old processes are signalled.
                drop(engine);
                return;
            }
            // `-m`: part of what is left is this worker's for the allocations that cannot fail
            // (VV-37); after every worker's start, whose own probes need the room.
            // A budget is split over the workers, the descriptors are the process's: each
            // worker's table has room for all of them, and never grows while serving.
            if budget != 0 {
                engine.reserve_fds(alcyon_rt::globalconn::fd_ceiling());
            }
            alcyon_alloc::reserve::arm(reserve_blocks);
            if let Err(err) = engine.run_loop() {
                alcyon_rt::stderr_line!("Engine error (worker {}): {}", worker_id, err);
                process::exit(1);
            }
        }));
        match spawned {
            Ok(t) => {
                threads.push(t);
                // One worker at a time: the next is probed only once this one has started (or
                // failed to), so its setup cannot race the probe (T557: the start was racy).
                if !matches!(ready_rx.recv(), Ok(Ok(()))) {
                    abort_start(&go, threads);
                }
                if let (Some(before), Some(after)) = (data_before, alcyon_alloc::headroom::data_bytes_under_limit()) {
                    worker_cost = Some(after.saturating_sub(before));
                }
            }
            Err(e) => {
                // Under a tiny `-m` the stack of a thread does not fit (T508): the start fails
                // with a message, the workers already started are told to give up.
                alcyon_rt::stderr_line!("[ALERT]    ({}) : Failed to create thread {worker_id} ({e}); the memory limit (-m) is too small for {nbthread} threads.", process::id());
                abort_start(&go, threads);
            }
        }
    }

    // 13. Only now, with every worker bound, tell the old process to go and tell systemd we
    //     are up. These used to run before the engine was built: a reload signalled the old
    //     process to stop before the new one was listening, so there was always a window
    //     with nothing accepting, and READY=1 reported a service that did not exist yet. A
    //     worker that fails to start says so (or, if it panicked, closes its end), and the
    //     start is abandoned with every worker's sockets closed first.
    // Every worker has reported ready, one at a time, in the spawn loop above.
    alcyon_tls::passphrase::end_load();
    let mut started = true;
    // HAProxy arms its watchdog per thread at thread init (src/wdt.c:246) and does not fail
    // to start without it.
    let warn_after = config.global.as_ref().and_then(|g| g.warn_blocked_traffic_after).unwrap_or(alcyon_rt::watchdog::DEFAULT_WARN_AFTER);
    started = started && start_watchdog(alcyon_rt::watchdog::start, warn_after, config.global.as_ref().is_some_and(|g| g.alcyon_watchdog_warn_only));
    if !started {
        abort_start(&go, threads);
    }
    alcyon_rt::engine::finish_prebind_unix();
    let unused = alcyon_rt::handover::drop_unused_inherited();
    if unused > 0 && !opts.quiet {
        alcyon_rt::stderr_line!("[NOTICE] closed {unused} inherited socket(s) that no bind in this configuration uses");
    }
    // `HAProxy`'s order (src/haproxy.c `main`): the pidfile is written before the chroot,
    // the old processes are signalled before the user changes (it may no longer be allowed
    // to), and a chroot or identity that fails exits 1 before anything is served.
    if pid_file.as_deref().is_some_and(|p| !handle_pid_file(p)) {
        abort_start(&go, threads);
    }
    if !identity::chroot(&program, &identity) {
        abort_start(&go, threads);
    }
    if !opts.sf_pids.is_empty() {
        send_signals_to_pids(&opts.sf_pids, Signal::Usr1, opts.quiet);
    }
    if !opts.st_pids.is_empty() {
        send_signals_to_pids(&opts.st_pids, Signal::Term, opts.quiet);
    }
    identity::set_identity(&program, &identity);
    // Every worker is up and nothing is served yet: what is open now is Alcyon's own.
    alcyon_rt::globalconn::settle_fd_ceiling();
    {
        let (lock, cvar) = &*go;
        *lock.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = Start::Go;
        cvar.notify_all();
    }
    if master_dir.is_some() {
        // To the master, on the stderr pipe it reads: loaded (see master.rs).
        alcyon_rt::stderr_line!("{}", master::READY_MARK);
    }
    // A reload child does not announce itself: it is not systemd's main PID yet, and under
    // the default `NotifyAccess=main` systemd would drop the message. The process it
    // replaces names it with `MAINPID=` instead (see `supervise`).
    if opts.systemd_notify && !reload_child && master_dir.is_none() {
        // crates/alcyon-rt/src/systemd.rs, not a local copy: `Path` cannot address the
        // abstract socket systemd hands out as `@name`, and the module sends the full
        // READY=1/MAINPID/STATUS message HAProxy does (src/cli.c:3087).
        if let Err(e) = alcyon_rt::systemd::notify_ready() {
            alcyon_rt::stderr_line!("[WARNING] systemd notify failed: {e}");
        }
    }

    if let Some(d) = detached {
        d.ready();
    }

    let respawn = Respawn { args: raw_args[1..].to_vec(), dir: start_dir };
    // A master's worker leaves reloads to the master, and goes when the master does.
    let master_ppid = master_dir.as_ref().map(|_| rustix::process::Pid::as_raw(rustix::process::getppid()));
    // Every worker has finished its setup and the main thread has finished its own: freeze the
    // startup log, so the messages recorded by `show startup-logs` are exactly the ones printed
    // while the process was starting (the ring is frozen after startup, as in HAProxy).
    alcyon_config::startup_logs::mark_started();
    supervise(threads, &lifecycle, opts.master_worker && master_ppid.is_none(), &respawn, opts.quiet, master_ppid);
}

/// How to start the process that replaces this one on reload.
struct Respawn {
    args: Vec<String>,
    dir: Option<PathBuf>,
}

impl Respawn {
    /// The same arguments, less the ones that described *this* start: which process to take
    /// over from, which to stop, and `-D` -- this process is already detached, and a
    /// daemonising child would exit at once, which the supervisor would read as a failed
    /// reload.
    fn child_args(&self, sock: &Path) -> Vec<String> {
        let mut out = Vec::new();
        let mut i = 0;
        while i < self.args.len() {
            match self.args[i].as_str() {
                "-x" => i += 2,
                "-sf" | "-st" => {
                    i += 1;
                    while i < self.args.len() && !self.args[i].starts_with('-') {
                        i += 1;
                    }
                }
                "-D" => i += 1,
                a => {
                    out.push(a.to_string());
                    i += 1;
                }
            }
        }
        out.extend([
            "-x".to_string(),
            sock.display().to_string(),
            "-sf".to_string(),
            process::id().to_string(),
        ]);
        out
    }

    /// The binary to run. `/proc/self/exe` still names this binary after it has been
    /// replaced on disk, with " (deleted)" appended; the path without that suffix is the
    /// upgraded binary, which is what a reload after an upgrade should run.
    fn exe() -> io::Result<PathBuf> {
        let exe = std::env::current_exe()?;
        let text = exe.to_string_lossy();
        Ok(text.strip_suffix(" (deleted)").map_or(exe.clone(), PathBuf::from))
    }
}

/// One reload in progress: the new process, and the private socket it takes our listening
/// sockets from.
///
/// The socket lives in a fresh 0700 directory rather than the stats socket's path, so a
/// SIGUSR2 reload needs no `expose-fd listeners` in the configuration, and nothing else on
/// the host can connect to it and walk off with the listeners.
struct Reload {
    child: std::process::Child,
    listener: std::os::unix::net::UnixListener,
    dir: PathBuf,
    served: bool,
    /// An accepted connection and the part of its request line received so far.
    pending: Option<(std::os::unix::net::UnixStream, Vec<u8>)>,
}

impl Reload {
    fn start(respawn: &Respawn) -> io::Result<Self> {
        use std::os::unix::fs::DirBuilderExt;
        static SEQ: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        // The name carries our PID, and a process that had it before us may have left its
        // directory behind (T565: one that exited while draining never removed it, and
        // after a PID wrap the next process with that PID could not reload: `File exists`).
        // A leftover is removed first; a name that still cannot be created (someone
        // else's, in a sticky /tmp) gives way to the next sequence number.
        let mut tries = 0;
        let dir = loop {
            let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!("alcyon-reload-{}-{seq}", process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            match std::fs::DirBuilder::new().mode(0o700).create(&dir) {
                Ok(()) => break dir,
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists && tries < 8 => tries += 1,
                Err(e) => return Err(e),
            }
        };
        let sock = dir.join("s");
        let listener = std::os::unix::net::UnixListener::bind(&sock)?;
        listener.set_nonblocking(true)?;

        let mut cmd = std::process::Command::new(Respawn::exe()?);
        cmd.args(respawn.child_args(&sock)).env("ALCYON_RELOAD_CHILD", "1");
        if let Some(ref d) = respawn.dir {
            cmd.current_dir(d);
        }
        if let Some(n) = alcyon_rt::systemd::notify_socket_env() {
            cmd.env("NOTIFY_SOCKET", n);
        }
        let child = cmd.spawn()?;
        Ok(Self { child, listener, dir, served: false, pending: None })
    }

    /// Answers the new process's `_getsocks`, once, when it has sent the whole request.
    ///
    /// Never waits: a new process starved of CPU can connect and send its line seconds
    /// later (T565), and the old one goes on serving meanwhile; the partial line is kept
    /// and completed on a later call. A connection that closes without a full request is
    /// dropped and the next one is accepted.
    fn serve_pending(&mut self) {
        if self.served {
            return;
        }
        if self.pending.is_none() {
            let Ok(stream) = self.listener.accept().and_then(|(s, _)| s.set_nonblocking(true).map(|()| s)) else { return };
            self.pending = Some((stream, Vec::new()));
        }
        let Some((stream, line)) = self.pending.as_mut() else { return };
        let mut byte = [0u8; 64];
        loop {
            match io::Read::read(&mut &*stream, &mut byte) {
                Ok(0) => {
                    self.pending = None;
                    return;
                }
                Ok(n) => {
                    line.extend_from_slice(&byte[..n]);
                    if line.len() > 64 {
                        self.pending = None;
                        return;
                    }
                    if line.contains(&b'\n') {
                        break;
                    }
                }
                // Interrupted: the next call, 20 ms on, reads again.
                Err(e) if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted) => return,
                Err(_) => {
                    self.pending = None;
                    return;
                }
            }
        }
        let Some((stream, line)) = self.pending.take() else { return };
        self.served = true;
        let _ = stream.set_nonblocking(false);
        if line.strip_suffix(b"\n") != Some(b"_getsocks") {
            return;
        }
        if let Err(e) = alcyon_rt::handover::serve_getsocks(&stream) {
            alcyon_rt::stderr_line!("[ALERT] could not hand the listening sockets over: {e}");
        }
        // The new process has what it came for: the directory goes now, not at an exit
        // that `process::exit` never drops it at.
        self.remove_dir();
    }

    fn remove_dir(&self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

impl Drop for Reload {
    fn drop(&mut self) {
        self.remove_dir();
    }
}

/// The main thread, once the workers are running: waits for them, and carries out
/// SIGUSR2 reloads under `-W` / `-Ws`.
///
/// A reload starts a new process on the same arguments. It loads its configuration, takes
/// the listening sockets over from us, and once it is listening sends us `-sf`. That
/// SIGUSR1 is how we know it succeeded: we name it systemd's main PID and soft-stop. If it
/// exits instead, the reload failed -- systemd is told so, and we go on serving, which is
/// the property HAProxy's master-worker mode exists to provide.
fn supervise(
    threads: Vec<std::thread::JoinHandle<()>>,
    lifecycle: &alcyon_rt::lifecycle::Lifecycle,
    reloadable: bool,
    respawn: &Respawn,
    quiet: bool,
    master_ppid: Option<i32>,
) -> ! {
    let mut reload: Option<Reload> = None;
    let mut handed_over = false;
    loop {
        if lifecycle.term_requested() {
            // HAProxy's worker is killed by SIGTERM on the spot; the master, which is what
            // systemd supervises, then exits 0. Connections are dropped, not drained.
            alcyon_rt::systemd::notify_stopping_once();
            drop(reload.take());
            process::exit(0);
        }
        if let Some(pp) = master_ppid {
            if rustix::process::Pid::as_raw(rustix::process::getppid()) != pp {
                // The master is gone; HAProxy's workers leave with it.
                process::exit(0);
            }
            let _ = lifecycle.take_reload_request();
        }
        if lifecycle.take_reload_request() {
            if !reloadable {
                if !quiet {
                    alcyon_rt::stderr_line!("[NOTICE] SIGUSR2 ignored: reloading on SIGUSR2 needs -W or -Ws");
                }
            } else if reload.is_none() && !lifecycle.soft_stop_requested() {
                alcyon_rt::systemd::notify_reloading();
                alcyon_rt::systemd::set_handing_over(true);
                match Reload::start(respawn) {
                    Ok(r) => reload = Some(r),
                    Err(e) => {
                        alcyon_rt::stderr_line!("[ALERT] reload failed to start a new process: {e}");
                        alcyon_rt::systemd::set_handing_over(false);
                        let _ = alcyon_rt::systemd::notify_reload_failed();
                    }
                }
            }
        }

        if let Some(r) = reload.as_mut() {
            r.serve_pending();
            if !handed_over {
                if let Ok(Some(st)) = r.child.try_wait() {
                    alcyon_rt::stderr_line!(
                        "[ALERT] reload failed: the new process exited ({st}) before taking over; \
                         still serving on the previous configuration"
                    );
                    alcyon_rt::systemd::set_handing_over(false);
                    let _ = alcyon_rt::systemd::notify_reload_failed();
                    reload = None;
                }
            }
        }

        // Checked before the workers are, so that a process with nothing to drain -- whose
        // workers may be finished by the time we look -- still names its successor first.
        if !handed_over && lifecycle.soft_stop_requested() {
            handed_over = true;
            if let Some(r) = reload.as_ref() {
                alcyon_rt::systemd::notify_handover(r.child.id());
            }
        }

        if threads.iter().all(std::thread::JoinHandle::is_finished) {
            break;
        }
        // Nothing to look at until a signal arrives or a worker ends (T659: this was a 20 ms
        // nap, 50 wakeups a second for as long as the process lived). A reload in progress is
        // watched for its child's exit and its client; a master's worker for its master.
        // A worker that has ended is not yet `is_finished`: look again at once.
        let timeout = if reload.is_some() {
            Some(std::time::Duration::from_millis(20))
        } else if master_ppid.is_some() {
            Some(std::time::Duration::from_secs(1))
        } else if lifecycle.worker_exited() {
            Some(std::time::Duration::from_millis(5))
        } else {
            None
        };
        lifecycle.wait(timeout);
    }
    for t in threads {
        let _ = t.join();
    }
    drop(reload.take());
    process::exit(0);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_socket_that_cannot_be_served_fails_the_start() {
        let (tx, rx) = std::sync::mpsc::channel();
        adoption_failed(&std::io::Error::from_raw_os_error(9), &tx);
        assert_eq!(rx.recv(), Ok(Err(())));
    }

    #[test]
    fn a_watchdog_that_cannot_start_fails_the_start() {
        assert!(!start_watchdog(|_, _| Err(std::io::Error::from_raw_os_error(11)), std::time::Duration::from_millis(10), false));
        assert!(start_watchdog(|_, _| Ok(()), std::time::Duration::from_millis(10), false));
    }
    #[test]
    fn a_slow_getsocks_is_still_answered() {
        // The new process of a reload can be starved for seconds between connecting and
        // sending its request (T565): the old process must keep serving the reload until it
        // gets the whole line, not give up on the first look.
        use std::io::{Read, Write};
        alcyon_rt::handover::enable_expose();
        let dir = std::env::temp_dir().join(format!("alcyon-t565-{}", process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("dir");
        let sock = dir.join("s");
        let listener = std::os::unix::net::UnixListener::bind(&sock).expect("bind");
        listener.set_nonblocking(true).expect("nonblocking");
        let child = std::process::Command::new("sleep").arg("30").spawn().expect("spawn");
        let mut r = Reload { child, listener, dir: dir.clone(), served: false, pending: None };
        let client = std::thread::spawn(move || {
            let mut s = std::os::unix::net::UnixStream::connect(&sock).expect("connect");
            s.write_all(b"_get").expect("write");
            std::thread::sleep(std::time::Duration::from_millis(2500));
            s.write_all(b"socks\n").expect("write");
            let mut out = Vec::new();
            let _ = s.read_to_end(&mut out);
            out
        });
        let t0 = std::time::Instant::now();
        while t0.elapsed() < std::time::Duration::from_secs(6) {
            r.serve_pending();
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        let out = client.join().expect("client");
        let _ = r.child.kill();
        let _ = r.child.wait();
        assert!(out.ends_with(b"END\n"), "the late _getsocks was not answered: {out:?}");
    }

    /// A `_getsocks` client that closes before its line, one whose read fails, and one
    /// that sends 64 bytes without a newline are each dropped without the reload being
    /// counted as served; the next client is answered.
    #[test]
    fn a_getsocks_client_that_closes_babbles_or_resets_is_dropped_and_the_next_is_answered() {
        use std::io::{Read, Write};
        use std::os::unix::net::UnixStream;
        alcyon_rt::handover::enable_expose();
        let dir = std::env::temp_dir().join(format!("alcyon-t565b-{}", process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("dir");
        let sock = dir.join("s");
        let listener = std::os::unix::net::UnixListener::bind(&sock).expect("bind");
        listener.set_nonblocking(true).expect("nonblocking");
        let child = std::process::Command::new("sleep").arg("30").spawn().expect("spawn");
        let mut r = Reload { child, listener, dir: dir.clone(), served: false, pending: None };
        let serve = |r: &mut Reload| {
            for _ in 0..5 {
                r.serve_pending();
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
        };
        // 1. Closes after a partial line: dropped (read returns 0).
        let mut c = UnixStream::connect(&sock).expect("connect");
        c.write_all(b"_get").expect("write");
        serve(&mut r);
        assert!(r.pending.is_some() && !r.served, "partial line kept pending");
        drop(c);
        serve(&mut r);
        assert!(r.pending.is_none() && !r.served, "a closed client is dropped");
        // 2. Closes with unread data from us in its queue: our read fails (ECONNRESET).
        let mut c = UnixStream::connect(&sock).expect("connect");
        c.write_all(b"_get").expect("write");
        serve(&mut r);
        (&r.pending.as_ref().expect("pending").0).write_all(b"x").expect("write to client");
        drop(c);
        serve(&mut r);
        assert!(r.pending.is_none() && !r.served, "a reset client is dropped");
        // 3. More than 64 bytes and no newline: dropped.
        let mut c = UnixStream::connect(&sock).expect("connect");
        c.write_all(&[b'a'; 100]).expect("write");
        serve(&mut r);
        assert!(r.pending.is_none() && !r.served, "a babbling client is dropped");
        let mut out = Vec::new();
        assert_eq!(c.read_to_end(&mut out).ok(), Some(0), "the babbling client is closed, not answered: {out:?}");
        // 4. The next one is answered.
        let mut c = UnixStream::connect(&sock).expect("connect");
        c.write_all(b"_getsocks\n").expect("write");
        serve(&mut r);
        assert!(r.served);
        let mut out = Vec::new();
        let _ = c.read_to_end(&mut out);
        assert!(out.ends_with(b"END\n"), "the next _getsocks was not answered: {out:?}");
        let _ = r.child.kill();
        let _ = r.child.wait();
    }
}
