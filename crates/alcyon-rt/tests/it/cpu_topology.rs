// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! Threads, thread groups and the CPUs they are bound to (T736).
//!
//! The layouts are `HAProxy`'s own (`tests/data/cpu_topology.txt`), on machines made up here as
//! a `/sys/devices/system` directory. The process tests run on the real machine, and against
//! `HAProxy` with `T281_ORACLE=/path/to/haproxy`.

use crate::common;

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::io::{Read, Write as _};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::process::{Command, Output, Stdio};

use alcyon_config::threads::{CpuSet, ThreadConf};
use alcyon_rt::cpu_topo::{Ask, Plan, bind_thread, boot_cpus, plan, started_on};

/// One CPU of a made-up machine: numbers of the core, the caches and so on it belongs to.
#[derive(Clone, Copy, Default)]
struct Cpu {
    pkg: usize,
    node: usize,
    core: usize,
    /// L1 to L4.
    cache: [Option<usize>; 4],
    cluster: Option<usize>,
    /// A file with the speed, and its content.
    speed: Option<(&'static str, usize)>,
    /// Only the number of the package is known, not its CPUs.
    package_id_only: bool,
}

const FREQ: &str = "cpufreq/scaling_max_freq";
const CAPACITY: &str = "cpu_capacity";

/// Linux numbers the first threads of all cores, then the second ones.
fn two_threads(packages: usize, cores: usize, cpu: fn(usize, usize) -> Cpu) -> Vec<Cpu> {
    (0..2)
        .flat_map(|_| (0..packages).flat_map(move |p| (0..cores).map(move |k| Cpu { pkg: p, core: k, ..cpu(p, k) })))
        .collect()
}

/// The CPUs of a machine, and which are offline.
fn machine(name: &str) -> (Vec<Cpu>, &'static [usize]) {
    let all = |n, cpu: fn(usize) -> Cpu| (0..n).map(cpu).collect::<Vec<_>>();
    match name {
        "intel2s" => (two_threads(2, 16, |p, k| Cpu { node: p, cache: [Some(k), Some(k), Some(0), None], speed: Some((FREQ, 3_500_000)), ..Cpu::default() }), &[]),
        "epyc2s_nps1" => (two_threads(2, 16, |p, k| Cpu { node: p, cache: [Some(k), Some(k), Some(k / 4), None], speed: Some((FREQ, 3_400_000)), ..Cpu::default() }), &[]),
        "holes" => (two_threads(1, 12, |_, k| Cpu { node: k / 6, cache: [Some(k), Some(k), Some(k / 3), None], speed: Some((FREQ, 3_000_000)), ..Cpu::default() }), &[1, 5, 13, 20]),
        "hybrid" => (
            all(32, |i| {
                let (core, l2, khz) = if i < 16 { (i / 2, i / 2, 5_200_000) } else { (i - 8, 8 + (i - 16) / 4, 3_900_000) };
                Cpu { core, cache: [Some(core), Some(l2), Some(0), None], speed: Some((FREQ, khz)), ..Cpu::default() }
            }),
            &[],
        ),
        "arm_biglittle" => (
            all(8, |i| {
                let (cluster, capacity) = [(0, 290), (1, 760), (2, 1024)][usize::from(i > 3) + usize::from(i > 6)];
                Cpu { core: i, cache: [Some(i), Some(i), Some(0), None], cluster: Some(cluster), speed: Some((CAPACITY, capacity)), ..Cpu::default() }
            }),
            &[],
        ),
        "clus2" => (
            all(16, |i| Cpu { core: i, cache: [Some(i), Some(i / 2), Some(0), None], cluster: Some(i / 2), speed: Some((CAPACITY, 1024)), ..Cpu::default() }),
            &[],
        ),
        "vm_nocache" => (all(6, |i| Cpu { core: i, ..Cpu::default() }), &[]),
        "odd" => (
            all(16, |i| Cpu {
                pkg: i / 8,
                node: i / 8,
                core: i / 2,
                cache: [Some(i / 2), Some(i / 2), Some(i / 4), Some(i / 8)],
                cluster: None,
                speed: Some(("acpi_cppc/nominal_perf", if i < 8 { 200 } else { 120 })),
                package_id_only: true,
            }),
            &[],
        ),
        other => panic!("no machine {other}"),
    }
}

/// Writes the files of a machine under `sys`.
fn build(sys: &Path, cpus: &[Cpu], offline: &[usize]) {
    let write = |path: String, text: String| {
        let path = sys.join(path);
        std::fs::create_dir_all(path.parent().expect("parent")).expect("mkdir");
        std::fs::write(path, text + "\n").expect("write");
    };
    let online: Vec<(usize, &Cpu)> = cpus.iter().enumerate().filter(|(i, _)| !offline.contains(i)).collect();
    let list = |same: &dyn Fn(&Cpu) -> bool| {
        let mut set = CpuSet::default();
        online.iter().filter(|(_, c)| same(c)).for_each(|(i, _)| set.set(*i));
        set.to_string()
    };
    write("cpu/online".into(), list(&|_| true));
    write("cpu/possible".into(), format!("0-{}", cpus.len() - 1));
    for (i, c) in &online {
        let dir = format!("cpu/cpu{i}");
        write(format!("{dir}/topology/thread_siblings_list"), list(&|o| (o.pkg, o.core) == (c.pkg, c.core)));
        if c.cluster.is_some() {
            write(format!("{dir}/topology/cluster_cpus_list"), list(&|o| (o.pkg, o.cluster) == (c.pkg, c.cluster)));
        }
        if c.package_id_only {
            write(format!("{dir}/topology/physical_package_id"), c.pkg.to_string());
        } else {
            write(format!("{dir}/topology/package_cpus_list"), list(&|o| o.pkg == c.pkg));
        }
        let mut index = 0;
        for (level, kind) in [(1, "Data"), (1, "Instruction"), (2, "Unified"), (3, "Unified"), (4, "Unified")] {
            let of = |o: &Cpu| o.cache[level - 1];
            if of(c).is_some() {
                let dir = format!("{dir}/cache/index{index}");
                write(format!("{dir}/type"), kind.into());
                write(format!("{dir}/level"), level.to_string());
                write(format!("{dir}/shared_cpu_list"), list(&|o| (o.pkg, of(o)) == (c.pkg, of(c))));
                index += 1;
            }
        }
        if let Some((file, value)) = c.speed {
            write(format!("{dir}/{file}"), value.to_string());
        }
        write(format!("node/node{}/cpulist", c.node), list(&|o| o.node == c.node));
    }
}

fn first(n: usize) -> CpuSet {
    let mut set = CpuSet::default();
    (0..n).for_each(|c| set.set(c));
    set
}

/// The plan for some `global` lines.
fn planned(sys: &Path, lines: &str, bound: CpuSet, quota: Option<usize>) -> Result<Plan, (Vec<String>, String)> {
    let cfg = format!("global\n{}", lines.split(';').map(|l| format!(" {l}\n")).collect::<String>());
    let g = alcyon_config::parse_str(&cfg).unwrap_or_else(|e| panic!("{lines}: {e}")).global.expect("global");
    plan(&Ask {
        conf: &g.threads,
        nbthread: g.nbthread.map(|n| n as usize),
        limit: g.thread_hard_limit.map(|n| n as usize),
        bound,
        quota,
        sys,
    })
}

/// The lines of the plan's dump that say where the threads run: group/threads, ids, CPUs.
fn bindings(plan: &Plan) -> Vec<String> {
    let (_, table) = plan.dump.split_once("CPU set\n").expect("bindings");
    table
        .lines()
        .map(|l| {
            let mut w = l.split_whitespace();
            let (who, ids, cpus) = (w.next().unwrap_or(""), w.next().unwrap_or(""), w.next_back().unwrap_or(""));
            format!("{who} {ids} {cpus}")
        })
        .collect()
}

#[test]
fn the_layouts_are_haproxys_on_every_machine() {
    let data = include_str!("../data/cpu_topology.txt");
    let mut wrong = String::new();
    let mut n = 0;
    for block in data.split("\ntree ").skip(1) {
        let (name, cases) = block.split_once('\n').expect("name");
        let sys = tempfile::tempdir().expect("dir");
        let (cpus, offline) = machine(name);
        build(sys.path(), &cpus, offline);
        for case in format!("\n{cases}").split("\nconf ").skip(1) {
            n += 1;
            let (conf, want) = case.split_once('\n').unwrap_or((case, ""));
            let (want, dump) = want.split_once("dump\n").map_or((want, None), |(w, d)| (w, d.split_once("\nend")));
            let want: Vec<&str> = want.lines().collect();
            let (mut got, notices) = match planned(sys.path(), conf, first(64), None) {
                Ok(p) => {
                    if let Some((dump, _)) = dump {
                        assert_eq!(p.dump.split("Thread CPU").next().map(str::trim_end), Some(dump), "{name}");
                    }
                    (p.warnings.iter().map(|w| format!("warning {w}")).chain(bindings(&p)).collect::<Vec<_>>(), p.notices)
                }
                Err((notices, alert)) => (vec![format!("alert {alert}")], notices),
            };
            got.splice(0..0, notices.iter().map(|n| format!("notice {n}")));
            if got != want {
                let _ = writeln!(wrong, "{name}: {conf}\n  got  {got:?}\n  want {want:?}");
            }
        }
    }
    assert!(n > 150, "{n} cases read");
    assert!(wrong.is_empty(), "{wrong}");
}

/// A container with a CPU quota: `HAProxy` starts a thread per CPU all the same. Here as many as
/// the quota is worth, and not bound, or every container would take the same CPUs.
#[test]
fn a_quota_limits_the_threads_and_binds_none() {
    let sys = tempfile::tempdir().expect("dir");
    build(sys.path(), &machine("intel2s").0, &[]);
    let of = |lines: &str, quota| {
        let p = planned(sys.path(), lines, first(64), Some(quota)).expect("plan");
        assert_eq!((&p.notices[..], &p.warnings[..]), (&[][..], &[][..]), "{lines}");
        (p.threads.len(), p.groups, bindings(&p))
    };
    assert_eq!(of("", 2), (2, 1, vec!["1/1-2 1-2 0-63".to_string()]));
    assert_eq!(of("", 20), (20, 2, vec!["1/1-10 1-10 0-63".to_string(), "2/1-10 11-20 0-63".to_string()]));
    // What the configuration asks for comes first.
    assert_eq!(planned(sys.path(), "nbthread 5", first(64), Some(2)).expect("plan").threads.len(), 5);
}

/// CPUs taken away at start (`taskset`), and `cpu-set reset` that takes them back.
#[test]
fn only_the_cpus_the_process_was_started_on() {
    let sys = tempfile::tempdir().expect("dir");
    build(sys.path(), &machine("intel2s").0, &[]);
    let of = |lines: &str| planned(sys.path(), lines, CpuSet::parse(["2-5,20"]).expect("set"), None).expect("plan");
    assert_eq!(bindings(&of("")), ["1/1-4 1-4 2-5", "2/1 5 20"]);
    let p = of("cpu-policy first-usable-node");
    assert_eq!(p.notices, ["cpu-policy first-numa-node is ignored when CPUs were externally restricted."]);
    assert_eq!(bindings(&p), ["1/1-5 1-5 2-5,20"]);
    assert_eq!(bindings(&of("cpu-set reset;cpu-policy none")), ["1/1-5 1-5 0-63"]);
}

/// No `/sys` at all: a thread for every CPU the process may use.
#[test]
fn a_machine_that_says_nothing_about_its_cpus() {
    let none = tempfile::tempdir().expect("dir");
    let p = planned(none.path(), "", first(3), None).expect("plan");
    assert_eq!(bindings(&p), ["1/1-3 1-3 0-2"]);
}

/// `thread-groups` alone caps the threads at 64 a group. Not in the data file: `HAProxy` says so
/// only on a real machine with more CPUs than that (`src/thread.c`, "capped at").
#[test]
fn forced_groups_cap_the_threads_of_a_large_machine() {
    let none = tempfile::tempdir().expect("dir");
    let p = planned(none.path(), "thread-groups 1", first(128), None).expect("plan");
    assert_eq!((p.threads.len(), p.groups), (64, 1));
    assert_eq!(p.notices, ["128 usable CPUs detected but 'nbthread' capped at 64 (50%) due to forced 'thread-groups' (1). Remove 'thread-groups' for optimal tuning, or set 'nbthread' to force the value, or 'thread-hard-limit' if the goal was to enforce an arbitrary limitation."]);
}

#[test]
fn the_first_cpus_where_the_system_tells_no_mask() {
    assert_eq!(boot_cpus(CpuSet::default(), 3), (first(3), None));
    assert_eq!(boot_cpus(first(4), 4), (first(4), None));
    assert_eq!(boot_cpus(first(4), 2), (first(4), Some(2)));
}

/// `threads-per-core 1` with `per-ccx`: `HAProxy` puts every thread on the first cache.
#[test]
fn one_thread_per_core_is_spread_over_the_caches() {
    let sys = tempfile::tempdir().expect("dir");
    build(sys.path(), &machine("epyc2s_nps1").0, &[]);
    let p = planned(sys.path(), "cpu-policy group-by-2-ccx threads-per-core 1;cpu-affinity per-ccx", first(64), None).expect("plan");
    assert_eq!(p.threads.len(), 32);
    assert_eq!(bindings(&p)[..3], ["1/1-4 1-4 0-3,32-35", "1/5-8 5-8 4-7,36-39", "2/1-4 9-12 8-11,40-43"]);
}

#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "reads the affinity from /proc")]
fn a_thread_is_bound_and_stays_when_there_is_nothing_to_do() {
    let on = || common_allowed(Path::new("/proc/thread-self/status"));
    let (boot, _) = started_on();
    assert_eq!(boot, on(), "the CPUs of this process");
    bind_thread(&CpuSet::default(), &boot);
    bind_thread(&boot, &boot);
    assert_eq!(on(), boot);
    let mut last = CpuSet::default();
    boot.iter().last().into_iter().for_each(|c| last.set(c));
    // In a thread of its own, which ends with it.
    std::thread::scope(|s| {
        s.spawn(|| {
            bind_thread(&last, &boot);
            assert_eq!(on(), last);
        });
    });
    assert_eq!(on(), boot);
}

/// `Cpus_allowed_list` of a `/proc/.../status`.
fn common_allowed(status: &Path) -> CpuSet {
    let text = std::fs::read_to_string(status).unwrap_or_default();
    let list = text.lines().find_map(|l| l.strip_prefix("Cpus_allowed_list:")).unwrap_or("");
    CpuSet::parse([list.trim()]).expect("list")
}

fn binary() -> String {
    std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string())
}

/// The two CPUs the process tests use.
fn two_cpus() -> Option<(usize, usize)> {
    let mut mine = started_on().0.iter().collect::<Vec<_>>().into_iter();
    Some((mine.next()?, mine.next()?))
}

fn config(dir: &Path, global: &str, fe: std::net::SocketAddr) -> std::path::PathBuf {
    let cfg = dir.join("cfg");
    let lines: String = global.split(';').map(|l| format!("  {l}\n")).collect();
    let text = format!(
        "global\n  stats socket {}/s level admin\n{lines}defaults\n  mode http\n  timeout client 5s\n  timeout connect 1s\n  timeout server 5s\nfrontend f\n  bind {fe}\n  http-request return status 200\n",
        dir.display()
    );
    std::fs::write(&cfg, text).expect("cfg");
    cfg
}

/// Checks a configuration with `-dc -c`, on the first two CPUs only.
fn check(global: &str) -> (Output, String) {
    let dir = tempfile::tempdir().expect("dir");
    let (a, b) = two_cpus().expect("two CPUs");
    let out = Command::new("taskset")
        .args(["-c", &format!("{a},{b}"), &binary(), "-dc", "-c", "-f"])
        .arg(config(dir.path(), global, "127.0.0.1:1".parse().expect("addr")))
        .output()
        .expect("run");
    let err = String::from_utf8_lossy(&out.stderr).into_owned();
    (out, err)
}

/// Runs a configuration; `f` gets the pid and the socket.
fn running(global: &str, f: impl FnOnce(u32, &Path)) {
    let dir = tempfile::tempdir().expect("dir");
    let fe = common::reserve_addr();
    let mut child = Command::new(binary())
        .args(["-db", "-f"])
        .arg(config(dir.path(), global, fe))
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn");
    let up = common::wait_listening(fe);
    let sock = dir.path().join("s");
    let done = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        assert!(up, "never listened");
        f(child.id(), &sock);
        let mut c = std::net::TcpStream::connect(fe).expect("connect");
        c.write_all(b"GET / HTTP/1.1\r\nhost: a\r\nconnection: close\r\n\r\n").expect("send");
        let mut reply = String::new();
        c.read_to_string(&mut reply).expect("reply");
        assert!(reply.starts_with("HTTP/1.1 200"), "{reply}");
    }));
    common::stop(&mut child);
    if let Err(e) = done {
        std::panic::resume_unwind(e);
    }
}

fn info(sock: &Path, name: &str) -> String {
    let mut s = UnixStream::connect(sock).expect("socket");
    s.write_all(b"show info\n").expect("send");
    let mut out = String::new();
    s.read_to_string(&mut out).expect("reply");
    out.lines().find_map(|l| l.strip_prefix(name)?.strip_prefix(": ")).unwrap_or("").to_string()
}

/// The CPU sets of the process's threads.
fn sets(pid: u32) -> BTreeSet<String> {
    std::fs::read_dir(format!("/proc/{pid}/task"))
        .expect("tasks")
        .flatten()
        .map(|t| common_allowed(&t.path().join("status")).to_string())
        .collect()
}

#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "reads the affinity from /proc")]
fn cpu_map_binds_the_running_threads() {
    let Some((a, b)) = two_cpus() else { return };
    running(&format!("nbthread 2;cpu-map 1/1 {a};cpu-map 1/2 {b}"), |pid, sock| {
        let sets = sets(pid);
        assert!(sets.contains(&a.to_string()) && sets.contains(&b.to_string()), "{sets:?}");
        assert_eq!(info(sock, "NbThreadGroups"), "1");
    });
}

#[test]
fn seventy_threads_in_three_groups_serve() {
    running("nbthread 70;thread-groups 3", |_, sock| {
        assert_eq!(info(sock, "Nbthread"), "70");
        assert_eq!(info(sock, "NbThreadGroups"), "3");
    });
}

#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "runs the proxy under `taskset`")]
fn a_check_shows_the_plan_and_its_messages() {
    let Some((a, b)) = two_cpus() else { return };
    let (out, err) = check("nbthread 2;cpu-policy performance");
    let text = String::from_utf8_lossy(&out.stdout);
    let mut both = CpuSet::default();
    [a, b].iter().for_each(|&c| both.set(c));
    assert!(text.contains(&format!("Thread CPU Bindings:\n  Tgrp/Thr  Tid        CPU set\n  1/1-2     1-2        2: {both}\n")), "{text}");
    assert!(err.lines().any(|l| l.starts_with("[NOTICE]") && l.ends_with(") : cpu-policy is ignored when nbthreads is set.")), "{err}");
    assert_eq!(out.status.code(), Some(0), "{err}");

    let (out, err) = check("nbthread 3");
    assert!(err.lines().any(|l| l.starts_with("[WARNING]") && l.contains(") : This configuration binds 3 threads to a total of 2 CPUs via cpu-map")), "{err}");
    assert_eq!(out.status.code(), Some(0), "{err}");
    let (out, err) = check("nbthread 3;zero-warning");
    assert_eq!(out.status.code(), Some(1), "{err}");

    let (out, err) = check("nbthread 1;thread-groups 2");
    assert!(err.contains("More unassigned thread-groups (2) than threads (1). Please reduce thread-groups"), "{err}");
    assert!(!err.contains("Fatal errors"), "{err}");
    assert_eq!(out.status.code(), Some(1));
}

#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "runs the proxy under `taskset`")]
fn a_no_that_global_refuses_ends_like_every_error() {
    let (out, err) = check("no cpu-policy");
    assert_eq!(out.status.code(), Some(1));
    for text in ["negation/default currently supported only for", "config : Error(s) found in configuration file : ", "config : Fatal errors found in configuration."] {
        assert_eq!(err.matches(text).count(), 1, "{text}: {err}");
    }
}

#[test]
fn no_lines_at_all_is_the_default_plan() {
    let dir = tempfile::tempdir().expect("dir");
    build(dir.path(), &machine("vm_nocache").0, &[]);
    let p = plan(&Ask { conf: &ThreadConf::default(), nbthread: None, limit: None, bound: first(6), quota: None, sys: dir.path() }).expect("plan");
    assert_eq!((p.threads.len(), p.groups), (6, 1));
}
