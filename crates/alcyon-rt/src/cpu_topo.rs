// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) Willy Tarreau and HAProxy contributors

//! How the CPUs of the machine are arranged, and which threads, thread groups and CPUs that
//! gives (T736): `src/cpu_topo.c` and the counting half of `src/thread.c`.
//!
//! [`plan`] runs once, before the workers start. It reads `/sys/devices/system`, applies
//! `cpu-set`, `cpu-policy`, `cpu-map` and `thread-group`, and answers a [`Plan`]: the group and
//! the CPUs of every thread.

use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use alcyon_config::threads::{CpuPolicy, CpuSet, MAX_TGROUPS, MAX_THREADS, MAX_THREADS_PER_GROUP, ThreadConf};

/// Threads in a group unless `max-threads-per-group` says otherwise (`DEF_MAX_THREADS_PER_GROUP`).
const DEF_MAX_PER_GROUP: usize = 16;

/// One CPU (`struct ha_cpu_topo`). An id of -1 is not known.
#[derive(Debug, Clone, Copy)]
struct Cpu {
    /// Not to be used: not bound at boot, dropped by `cpu-set`, or by the policy.
    out: bool,
    offline: bool,
    /// The number the system knows it by.
    idx: usize,
    /// The cache of each level, L0 to L4, it shares.
    cache: [i32; 5],
    /// Core.
    core: i32,
    /// Cluster, over the machine and within its node.
    cluster: i32,
    local_cluster: i32,
    node: i32,
    package: i32,
    /// Threads of the core, and which one this is.
    siblings: i32,
    thread: i32,
    capacity: i32,
}

impl Cpu {
    fn usable(&self) -> bool {
        !self.out && !self.offline
    }
}

/// `struct ha_cpu_cluster`.
#[derive(Debug, Clone, Copy, Default)]
struct Cluster {
    idx: i32,
    capacity: i32,
    cores: i32,
    cpus: i32,
}

/// A thread of the plan.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Thread {
    /// Its group, from 0.
    pub group: usize,
    /// Its number in the group, from 0.
    pub local: usize,
    /// The CPUs it may run on; empty means any.
    pub cpus: CpuSet,
}

/// What the workers are started with.
#[derive(Debug, Default)]
pub struct Plan {
    pub threads: Vec<Thread>,
    pub groups: usize,
    /// `[NOTICE]` and `[WARNING]` lines, in order.
    pub notices: Vec<String>,
    pub warnings: Vec<String>,
    /// What `-dc` prints.
    pub dump: String,
}

/// What [`plan`] is asked with, besides the thread settings.
#[derive(Debug, Clone, Copy)]
pub struct Ask<'a> {
    pub conf: &'a ThreadConf,
    pub nbthread: Option<usize>,
    /// `thread-hard-limit`.
    pub limit: Option<usize>,
    /// The CPUs the process was started on.
    pub bound: CpuSet,
    /// The CPUs' worth of time the container may use (cgroup quota), when it is limited.
    pub quota: Option<usize>,
    /// `/sys/devices/system`.
    pub sys: &'a Path,
}

/// glibc's `qsort`, a merge sort. The comparisons skip unknown ids, so they are no total order:
/// the result depends on the algorithm, and `sort_by` may panic on one.
fn merge_sort<T: Copy>(v: &mut [T], cmp: fn(&T, &T) -> Ordering) {
    if v.len() < 2 {
        return;
    }
    let half = v.len() / 2;
    merge_sort(&mut v[..half], cmp);
    merge_sort(&mut v[half..], cmp);
    let (left, right) = (v[..half].to_vec(), v[half..].to_vec());
    let (mut l, mut r) = (left.iter().peekable(), right.iter().peekable());
    for slot in v {
        let from_left = match (l.peek(), r.peek()) {
            (Some(a), Some(b)) => cmp(a, b) != Ordering::Greater,
            (a, _) => a.is_some(),
        };
        if let Some(x) = if from_left { l.next() } else { r.next() } {
            *slot = *x;
        }
    }
}

/// Lower id first; an unknown one compares equal to any.
fn by_id(l: i32, r: i32) -> Ordering {
    if l < 0 || r < 0 { Ordering::Equal } else { l.cmp(&r) }
}

fn by_index(l: &Cpu, r: &Cpu) -> Ordering {
    l.idx.cmp(&r.idx)
}

fn by_place(l: &Cpu, r: &Cpu) -> Ordering {
    r.usable()
        .cmp(&l.usable())
        .then(by_id(l.package, r.package))
        .then(by_id(l.node, r.node))
        .then(by_id(l.cache[4], r.cache[4]))
        .then(by_id(l.cache[3], r.cache[3]))
        .then(by_id(l.cluster, r.cluster))
}

/// `_cmp_cpu_locality`.
fn by_locality(l: &Cpu, r: &Cpu) -> Ordering {
    by_place(l, r)
        .then(by_id(l.cache[2], r.cache[2]))
        .then(by_id(l.core, r.core))
        .then(by_id(l.cache[1], r.cache[1]))
        .then(by_id(l.cache[0], r.cache[0]))
        .then(by_index(l, r))
}

/// `_cmp_cpu_cluster_capa`: the faster CPUs of a cluster first, with 5% of tolerance.
fn by_cluster_capacity(l: &Cpu, r: &Cpu) -> Ordering {
    let capacity = if l.capacity > 0 && l.capacity * 19 > r.capacity * 20 {
        Ordering::Less
    } else if r.capacity > 0 && l.capacity * 20 < r.capacity * 19 {
        Ordering::Greater
    } else {
        Ordering::Equal
    };
    by_place(l, r)
        .then(capacity)
        .then(by_id(l.cache[2], r.cache[2]))
        .then(by_id(l.core, r.core))
        .then(by_id(l.cache[1], r.cache[1]))
        .then(by_id(l.cache[0], r.cache[0]))
        .then(by_index(l, r))
}

/// `_cmp_cluster_avg_capa`: the fastest cores first.
fn by_average(l: &Cluster, r: &Cluster) -> Ordering {
    if l.cores == 0 || r.cores == 0 {
        r.cores.cmp(&l.cores)
    } else {
        (i64::from(r.capacity) * i64::from(l.cores)).cmp(&(i64::from(l.capacity) * i64::from(r.cores)))
    }
}

/// The files under `/sys/devices/system`.
struct Sys<'a>(&'a Path);

impl Sys<'_> {
    fn path(&self, rest: &str) -> PathBuf {
        self.0.join(rest)
    }

    /// The first line of a file.
    fn line(&self, rest: &str) -> Option<String> {
        let text = std::fs::read_to_string(self.path(rest)).ok()?;
        Some(text.lines().next().unwrap_or("").to_string())
    }

    fn cpus(&self, rest: &str) -> Option<CpuSet> {
        self.line(rest).and_then(|l| CpuSet::parse([l.as_str()]).ok())
    }

    /// `str2uic`: the digits it starts with; nothing for an empty file.
    fn number(&self, rest: &str) -> Option<i32> {
        let line = self.line(rest).filter(|l| !l.is_empty())?;
        let digits = line.split(|c: char| !c.is_ascii_digit()).next().unwrap_or("");
        Some(digits.parse().unwrap_or(0))
    }

    /// The numbers of the `<prefix><n>` directories.
    fn numbered(&self, dir: &str, prefix: &str) -> Vec<usize> {
        std::fs::read_dir(self.path(dir))
            .into_iter()
            .flatten()
            .flatten()
            .filter_map(|e| e.file_name().to_str()?.strip_prefix(prefix)?.parse().ok())
            .collect()
    }
}

/// The CPUs, sorted by index between the steps. Only the first `seen` are looked at.
struct Topology {
    cpus: Vec<Cpu>,
    clusters: Vec<Cluster>,
    /// One past the last CPU that is online (`cpu_topo_lastcpu` + 1).
    seen: usize,
    /// Some online CPU was not bound at boot: `taskset` or the like (`cpu_mask_forced`).
    restricted: bool,
}

impl Topology {
    fn new(sys: &Sys, conf: &ThreadConf, bound: &CpuSet) -> Self {
        let n = sys.cpus("cpu/possible").map_or_else(|| sys.numbered("cpu", "cpu").len(), |s| s.count());
        let n = if (1..=CpuSet::SIZE).contains(&n) { n } else { CpuSet::SIZE };
        let blank = |idx| Cpu {
            out: false,
            offline: false,
            idx,
            cache: [-1; 5],
            core: -1,
            cluster: -1,
            local_cluster: -1,
            node: -1,
            package: -1,
            siblings: -1,
            thread: -1,
            capacity: -1,
        };
        let clusters = (0..n).map(|i| Cluster { idx: i32::try_from(i).unwrap_or(0), ..Cluster::default() }).collect();
        let mut t = Self { cpus: (0..n).map(blank).collect(), clusters, seen: 0, restricted: false };
        t.usable(sys, conf, bound);
        t.detect(sys);
        t.complete();
        t.make_clusters();
        for c in &mut t.cpus[..t.seen] {
            let known = |id: i32| usize::try_from(id).ok();
            let set = &conf.cpu_set;
            c.out |= !(set.nodes.keeps(known(c.node))
                && set.clusters.keeps(known(c.local_cluster))
                && set.cores.keeps(known(c.core))
                && set.threads.keeps(known(c.thread)));
        }
        t
    }

    /// `cpu_detect_usable`.
    fn usable(&mut self, sys: &Sys, conf: &ThreadConf, bound: &CpuSet) {
        // Without the list (no `/sys`), the CPUs the process may use are what is known.
        let online = sys.cpus("cpu/online").unwrap_or(*bound);
        for (i, c) in self.cpus.iter_mut().enumerate() {
            let unbound = !conf.cpu_set.reset && !bound.has(i);
            c.out = unbound || !conf.cpu_set.cpus.keeps(Some(i));
            if online.has(i) {
                self.seen = i + 1;
                self.restricted |= unbound;
            } else {
                c.offline = true;
            }
        }
    }

    /// Gives every CPU of `set` that is looked at to `f`.
    fn each(&mut self, set: &CpuSet, mut f: impl FnMut(&mut Cpu)) {
        self.cpus[..self.seen].iter_mut().filter(|c| set.has(c.idx)).for_each(&mut f);
    }

    /// `cpu_detect_topology`, for Linux.
    fn detect(&mut self, sys: &Sys) {
        let mut next_cache = [0; 5];
        let (mut next_core, mut next_cluster, mut next_package) = (0, 0, 0);
        for i in 0..self.seen {
            let dir = format!("cpu/cpu{i}");
            if self.cpus[i].offline || !sys.path(&dir).is_dir() {
                continue;
            }
            self.detect_caches(sys, i, &mut next_cache);

            let mut siblings = CpuSet::default();
            if self.cpus[i].core < 0 || self.cpus[i].cluster < 0 {
                if let Some(set) = sys.cpus(&format!("{dir}/topology/thread_siblings_list")) {
                    let (count, mut nth) = (i32::try_from(set.count()).unwrap_or(0), 0);
                    self.each(&set, |c| {
                        (c.core, c.siblings, c.thread) = (next_core, count, nth);
                        nth += 1;
                    });
                    next_core += 1;
                    siblings = set;
                }
            }
            let list = |first: &str| {
                sys.line(&format!("{dir}/topology/{first}"))
                    .or_else(|| sys.line(&format!("{dir}/topology/core_siblings_list")))
                    .and_then(|l| CpuSet::parse([l.as_str()]).ok())
            };
            if self.cpus[i].cluster < 0 {
                // Some machines report a cluster per CPU or per core: those say nothing.
                if let Some(set) = list("cluster_cpus_list").filter(|s| s.count() > 1 && *s != siblings) {
                    self.each(&set, |c| c.cluster = next_cluster);
                    next_cluster += 1;
                }
            }
            if self.cpus[i].package < 0 {
                if let Some(set) = list("package_cpus_list") {
                    self.each(&set, |c| c.package = next_package);
                    next_package += 1;
                }
            }
            if self.cpus[i].package < 0 {
                self.cpus[i].package = sys.number(&format!("{dir}/topology/physical_package_id")).unwrap_or(-1);
            }
            let smt = self.cpus[i].siblings > 1;
            self.cpus[i].capacity = sys
                .number(&format!("{dir}/cpu_capacity"))
                .or_else(|| {
                    // In kHz. The cores with several threads are the fast ones.
                    let mhz = sys.number(&format!("{dir}/cpufreq/scaling_max_freq"))?.saturating_add(999) / 1000;
                    Some(if smt { mhz * 3 / 2 } else { mhz })
                })
                .or_else(|| sys.number(&format!("{dir}/acpi_cppc/nominal_perf")))
                // `capa` is a short there.
                .map_or(-1, |n| n.min(i32::from(i16::MAX)));
        }
        for node in sys.numbered("node", "node") {
            if let (Some(set), Ok(id)) = (sys.cpus(&format!("node/node{node}/cpulist")), i32::try_from(node)) {
                self.cpus.iter_mut().filter(|c| set.has(c.idx)).for_each(|c| c.node = id);
            }
        }
    }

    fn detect_caches(&mut self, sys: &Sys, i: usize, next: &mut [i32; 5]) {
        let mut guess = 1;
        for idx in 0..10 {
            let dir = format!("cpu/cpu{i}/cache/index{idx}");
            if !sys.path(&dir).is_dir() {
                break;
            }
            if sys.line(&format!("{dir}/type")).as_deref() == Some("Instruction") {
                continue;
            }
            let level = sys.number(&format!("{dir}/level")).unwrap_or(guess);
            guess = level + 1;
            let Some(level) = usize::try_from(level).ok().filter(|&l| l <= 4) else { continue };
            if self.cpus[i].cache[level] >= 0 {
                continue;
            }
            if let Some(set) = sys.cpus(&format!("{dir}/shared_cpu_list")) {
                let id = next[level];
                self.each(&set, |c| c.cache[level] = id);
                next[level] += 1;
            }
        }
    }

    /// Gives the CPUs without an id the first unused one.
    fn fill(&mut self, id: fn(&mut Cpu) -> &mut i32, also: fn(&mut Cpu)) {
        let cpus = &mut self.cpus[..self.seen];
        let used: Vec<i32> = cpus.iter_mut().map(|c| *id(c)).collect();
        let free = (0..).find(|n| !used.contains(n)).unwrap_or(0);
        for c in cpus {
            if *id(c) < 0 {
                *id(c) = free;
                also(c);
            }
        }
    }

    /// `cpu_fixup_topology`.
    fn complete(&mut self) {
        self.fill(|c| &mut c.package, |_| {});
        self.fill(|c| &mut c.node, |_| {});
        self.fill(|c| &mut c.thread, |c| c.siblings = c.thread + 1);

        // Four clusters or more of one or two CPUs describe the inside of the cores, nothing to
        // make groups of.
        let mut sizes: BTreeMap<i32, usize> = BTreeMap::new();
        for c in self.cpus[..self.seen].iter().filter(|c| c.usable() && c.cluster >= 0) {
            *sizes.entry(c.cluster).or_default() += 1;
        }
        sizes.retain(|_, n| *n <= 2);
        if sizes.len() >= 4 {
            for c in self.cpus[..self.seen].iter_mut().filter(|c| c.usable()) {
                if sizes.contains_key(&c.cluster) {
                    c.cluster = -1;
                }
            }
        }

        for c in &mut self.cpus[..self.seen] {
            if c.capacity < 0 {
                c.capacity = if c.siblings > 1 { 100 } else { 50 };
            }
        }

        merge_sort(&mut self.cpus, by_locality);
        self.add_l3();
        // Core numbers without holes, from 0 in each (package, node).
        let (mut core, mut last) = (0, -2);
        for i in 0..self.seen {
            let c = self.cpus[i];
            if i == 0 || !same_node(&c, &self.cpus[i - 1]) {
                core = 0;
            } else if c.core != last || !same_cache(&c, &self.cpus[i - 1]) {
                core += 1;
            }
            last = c.core;
            self.cpus[i].core = core;
        }
        merge_sort(&mut self.cpus, by_index);
    }

    /// Three CPUs or more without an L3 in a node: an L3 is made up, so that they are one group.
    fn add_l3(&mut self) {
        let (mut more, mut start) = (0, 0);
        for i in 0..self.seen {
            let c = self.cpus[i];
            if c.cache[3] >= 0 {
                continue;
            }
            let same = |a: &Cpu| same_node(a, &c) && a.cache[4] == c.cache[4];
            if i == 0 || !same(&self.cpus[i - 1]) {
                (more, start) = (0, i);
            } else {
                more += 1;
                if more >= 2 {
                    self.cpus[start..self.seen].iter_mut().filter(|a| a.cache[3] < 0 && same(a)).for_each(|a| a.cache[3] = 0);
                    start = self.seen;
                }
            }
        }
    }

    /// `cpu_compose_clusters`.
    fn make_clusters(&mut self) {
        merge_sort(&mut self.cpus, by_cluster_capacity);
        let (mut global, mut local, mut last, mut core) = (-1, 0, -2, -1);
        let mut before: Option<Cpu> = None;
        for c in &mut self.cpus[..self.seen] {
            let as_read = *c;
            match before {
                Some(b) if same_node(c, &b) => {
                    let near = c.capacity * 100 >= b.capacity * 95 && c.capacity * 95 <= b.capacity * 100;
                    if c.cluster != last || !same_cache(c, &b) || (c.capacity > 0 && b.capacity > 0 && !near) {
                        global += 1;
                        local += 1;
                    }
                }
                _ => {
                    global += 1;
                    (local, core) = (0, -1);
                }
            }
            last = c.cluster;
            (c.cluster, c.local_cluster) = (global, local);
            if c.usable() {
                if let Some(cl) = usize::try_from(global).ok().and_then(|g| self.clusters.get_mut(g)) {
                    cl.cpus += 1;
                    // A second thread on a core adds about a third.
                    if c.core == core {
                        cl.capacity += c.capacity / 3;
                    } else {
                        cl.cores += 1;
                        cl.capacity += c.capacity;
                        core = c.core;
                    }
                }
            }
            before = Some(as_read);
        }
        merge_sort(&mut self.cpus, by_index);
    }

    fn used(&self) -> impl Iterator<Item = &Cpu> {
        self.cpus[..self.seen].iter().filter(|c| c.usable())
    }

    /// Leaves the CPUs of the clusters `slow` picks out, going through them from the fastest
    /// cores to the slowest, or the other way round.
    fn drop_clusters(&mut self, order: fn(&Cluster, &Cluster) -> Ordering, backwards: bool, slow: fn(&Cluster, i32) -> bool) {
        let mut sorted = self.clusters.clone();
        merge_sort(&mut sorted, order);
        if backwards {
            sorted.reverse();
        }
        let mut capacity = 0;
        for cl in sorted {
            if capacity != 0 && slow(&cl, capacity) {
                self.cpus[..self.seen].iter_mut().filter(|c| c.cluster == cl.idx).for_each(|c| c.out = true);
            } else {
                capacity = if cl.cores == 0 { 0 } else { cl.capacity / cl.cores };
            }
        }
    }

    /// `cpu_topo_debug`.
    fn dump(&self, out: &mut String) {
        let smt = self.cpus[..self.seen].iter().any(|c| c.siblings > 1);
        for c in self.cpus[..self.seen].iter().filter(|c| !c.offline) {
            let kept = if c.usable() { "keep" } else { "----" };
            let _ = write!(
                out,
                "[{kept}] cpu={:3} pk={:02} no={:02} cl={:03}({:03})",
                c.idx, c.package, c.node, c.cluster, c.local_cluster
            );
            for level in (0..5).rev().filter(|&l| c.cache[l] >= 0) {
                let width = if level < 3 { 2 } else { 3 };
                let _ = write!(out, " l{level}={:0width$}", c.cache[level]);
            }
            let _ = write!(out, " ts={:03} capa={}", c.core, c.capacity);
            if c.siblings > 1 {
                let _ = write!(out, " smt={}/{}", c.thread, c.siblings);
            } else if smt {
                let _ = write!(out, " smt={}", c.siblings);
            }
            out.push('\n');
        }
        out.push_str("CPU clusters:\n");
        for cl in self.clusters.iter().filter(|cl| cl.cpus > 0) {
            let _ = writeln!(out, "  {:3}  cpus={:3} cores={:3} capa={}", cl.idx, cl.cpus, cl.cores, cl.capacity);
        }
    }
}

fn same_node(a: &Cpu, b: &Cpu) -> bool {
    a.package == b.package && a.node == b.node
}

/// Whether they share their last cache: L4, else L3, else L2.
fn same_cache(a: &Cpu, b: &Cpu) -> bool {
    a.cache[4] == b.cache[4]
        && (a.cache[4] >= 0 || (a.cache[3] == b.cache[3] && (a.cache[3] >= 0 || a.cache[2] == b.cache[2])))
}

/// The threads and groups while they are being decided (`global.nbthread`, `global.nbtgroups`,
/// `ha_tgroup_info`, `cpu_map`).
struct Count<'a> {
    conf: &'a ThreadConf,
    threads: usize,
    /// First thread and number of threads of each group; 0 threads when not decided.
    groups: Vec<(usize, usize)>,
    max_per_group: usize,
    limit: usize,
    cpus: BTreeMap<(usize, usize), CpuSet>,
    /// The CPUs of the threads that are not in `cpus`.
    others: CpuSet,
}

impl Count<'_> {
    /// `cpu_policy_assign_threads`: groups for `threads` threads on `free`.
    fn add_groups(&mut self, topo: &Topology, threads: usize, mut free: CpuSet) {
        let cpus = free.count();
        let mut left = threads;
        let wanted = threads.div_ceil(self.max_per_group).min(MAX_TGROUPS - self.groups.len()).max(1);
        let mut size = threads.div_ceil(wanted).min(self.max_per_group);
        let affinity = self.conf.affinity;
        // `per-group` with its CPUs shared out is the default.
        let share = !affinity.loose && (affinity.per_group || affinity == Default::default() && !self.conf.one_per_core);
        // Without that the groups go on through the same cores.
        let mut all = if share { Vec::new() } else { self.thread_cpus(topo, &free, threads) }.into_iter();
        let mut nth = 0;
        while left > 0 && self.groups.len() < MAX_TGROUPS && self.threads < MAX_THREADS {
            size = size.min(left).min(MAX_THREADS - self.threads);
            let sets = if share {
                let n = cpus / wanted + usize::from(nth < cpus % wanted);
                let mine = closest(topo, &free, n);
                mine.iter().for_each(|c| free.clear(c));
                self.thread_cpus(topo, &mine, size)
            } else {
                all.by_ref().take(size).collect()
            };
            nth += 1;
            let group = self.groups.len();
            for (local, set) in sets.into_iter().enumerate() {
                self.cpus.insert((group, local), set);
            }
            self.groups.push((self.threads, size));
            self.threads += size;
            left -= size;
        }
    }

    /// The CPUs of each of the `size` threads of a group on `mine` (`cpu-affinity`).
    fn thread_cpus(&self, topo: &Topology, mine: &CpuSet, size: usize) -> Vec<CpuSet> {
        let affinity = self.conf.affinity;
        let one = self.conf.one_per_core;
        let per_core = affinity.per_core || affinity == Default::default() && one;
        if !(per_core || affinity.per_thread || affinity.per_ccx) {
            return vec![*mine; size];
        }
        // The CPUs in lots of one core or one cache, in order of their ids; `per-thread`, of one
        // CPU, so that the second threads of the cores come last.
        let mut lots: BTreeMap<usize, CpuSet> = BTreeMap::new();
        for c in topo.used().filter(|c| mine.has(c.idx)) {
            let id = match () {
                () if per_core || one && affinity.per_thread => c.core,
                () if affinity.per_thread => i32::try_from(c.idx).unwrap_or(-1),
                () => c.cache[3],
            };
            // An unknown one has no lot.
            if let Ok(id) = usize::try_from(id) {
                lots.entry(id).or_default().set(c.idx);
            }
        }
        let mut out = Vec::with_capacity(size);
        for lot in lots.values() {
            if affinity.per_thread && !per_core {
                let mut set = CpuSet::default();
                lot.first().into_iter().for_each(|cpu| set.set(cpu));
                out.push(set);
            } else {
                // With one thread per core a cache has as many as cores. (`HAProxy` 3.6-dev1 puts
                // as many as CPUs on the first cache and leaves the next ones idle.)
                let cores: std::collections::BTreeSet<i32> = topo.used().filter(|c| lot.has(c.idx)).map(|c| c.core).collect();
                out.extend(std::iter::repeat_n(*lot, if one { cores.len() } else { lot.count() }));
            }
        }
        // More threads than places: the last ones share the last place, as there.
        out.resize(size, out.last().copied().unwrap_or(*mine));
        out
    }

    /// `cpu_policy_group_by_ccx` and `cpu_policy_group_by_cluster`: `per` ids of `id` together.
    fn group_by(&mut self, topo: &Topology, id: fn(&Cpu) -> i32, per: u8) {
        let mut done: Vec<i32> = Vec::new();
        while self.groups.len() < MAX_TGROUPS && self.threads < self.limit {
            let mut picked: Option<i32> = None;
            let mut cpus = CpuSet::default();
            let mut cores = CpuSet::default();
            let mut threads = 0;
            for c in topo.used() {
                let lot = id(c) / i32::from(per.max(1));
                if lot < 0 || done.contains(&lot) || lot != *picked.get_or_insert(lot) {
                    continue;
                }
                cpus.set(c.idx);
                let core = usize::try_from(c.core).unwrap_or(CpuSet::SIZE);
                if !(self.conf.one_per_core && cores.has(core)) {
                    threads += 1;
                }
                cores.set(core);
                if self.threads + threads >= self.limit {
                    break;
                }
            }
            let Some(lot) = picked else { break };
            done.push(lot);
            self.add_groups(topo, threads, cpus);
        }
    }
}

/// `n` CPUs of `free`, from as few caches and cores as possible.
fn closest(topo: &Topology, free: &CpuSet, n: usize) -> CpuSet {
    let mut cpus: Vec<&Cpu> = topo.used().filter(|c| free.has(c.idx)).collect();
    cpus.sort_by_key(|c| (c.cache[3], c.idx));
    let mut set = CpuSet::default();
    let mut left = n;
    // A CPU brings the others of its core along. (Core numbers start again in every node, so on
    // several nodes it can bring another core along too, as there.)
    for c in cpus.iter().flat_map(|c| topo.used().filter(|o| o.core == c.core && free.has(o.idx))) {
        if left > 0 && !set.has(c.idx) {
            set.set(c.idx);
            left -= 1;
        }
    }
    set
}

/// The CPUs this process was started on, and the quota when its container has a smaller one
/// (`available_parallelism` answers the lower of both).
#[must_use]
pub fn started_on() -> (CpuSet, Option<usize>) {
    let mut mask = CpuSet::default();
    #[cfg(target_os = "linux")]
    if let Ok(m) = rustix::process::sched_getaffinity(None) {
        (0..CpuSet::SIZE.min(rustix::process::CpuSet::MAX_CPU)).filter(|&c| m.is_set(c)).for_each(|c| mask.set(c));
    }
    boot_cpus(mask, std::thread::available_parallelism().map_or(1, usize::from))
}

/// The CPUs of an affinity mask and the quota, from the number of threads worth starting. Where
/// the system tells no mask, it is the first `n` CPUs.
#[must_use]
pub fn boot_cpus(mask: CpuSet, n: usize) -> (CpuSet, Option<usize>) {
    if !mask.is_empty() {
        return (mask, (n < mask.count()).then_some(n));
    }
    let mut set = CpuSet::default();
    (0..n).for_each(|c| set.set(c));
    (set, None)
}

/// Binds the calling thread to `cpus`; nothing when that is no restriction to `boot`, the CPUs
/// it is on already. A failure leaves it where it was, as in `HAProxy`.
pub fn bind_thread(cpus: &CpuSet, boot: &CpuSet) {
    if cpus.is_empty() || cpus == boot {
        return;
    }
    #[cfg(target_os = "linux")]
    {
        let mut mask = rustix::process::CpuSet::new();
        cpus.iter().filter(|&c| c < rustix::process::CpuSet::MAX_CPU).for_each(|c| mask.set(c));
        let _ = rustix::process::sched_setaffinity(None, &mask);
    }
}

/// Decides the threads, their groups and their CPUs.
///
/// # Errors
/// The notices so far, and `HAProxy`'s alert when `thread-group` and `thread-groups` cannot be
/// met.
pub fn plan(ask: &Ask) -> Result<Plan, (Vec<String>, String)> {
    let conf = ask.conf;
    let mut plan = Plan::default();
    let mut topo = Topology::new(&Sys(ask.sys), conf, &ask.bound);
    let mut count = Count {
        conf,
        threads: ask.nbthread.unwrap_or(0),
        groups: vec![(0, 0); conf.groups.map_or(0, |n| n as usize)],
        max_per_group: conf.max_per_group.map_or(DEF_MAX_PER_GROUP, |n| n as usize),
        limit: ask.limit.unwrap_or(MAX_THREADS).min(MAX_THREADS),
        cpus: conf.cpu_map.iter().map(|(&(g, t), &set)| ((g as usize, t as usize), set)).collect(),
        others: CpuSet::default(),
    };
    detect_count(ask, &mut topo, &mut count, &mut plan.notices);
    if let Err(alert) = assign(&mut count, &mut plan) {
        return Err((plan.notices, alert));
    }
    binding_warnings(ask, &mut plan);
    topo.dump(&mut plan.dump);
    dump_bindings(&mut plan);
    Ok(plan)
}

/// `thread_detect_count`.
fn detect_count(ask: &Ask, topo: &mut Topology, count: &mut Count, notices: &mut Vec<String>) {
    let conf = ask.conf;
    let forced = ask.nbthread;
    let (mut thr_min, mut thr_max) = forced.map_or((1, MAX_THREADS), |n| (n, n));
    let (mut grp_min, grp_max) = conf.groups.map_or((1, MAX_TGROUPS), |n| (n as usize, n as usize));
    if conf.groups.is_some() {
        if conf.max_per_group.is_some() {
            notices.push("max-threads-per-group is used to automatically calculate the optimal number of thread groups. It is ignored when thread-groups is set.".into());
        }
        count.max_per_group = MAX_THREADS_PER_GROUP;
    }
    let max_per_group = count.max_per_group;
    let clamp = |thr_min: usize, thr_max: usize, n: usize| if thr_min <= n && n < thr_max { n } else { thr_max };
    let boot = ask.bound.count().max(1);
    thr_max = clamp(thr_min, thr_max, boot).min(count.limit);
    let online = topo.cpus[..topo.seen].iter().filter(|c| !c.offline).count();
    thr_max = clamp(thr_min, thr_max, online);
    // `HAProxy` does not look at the quota: 64 threads in a container with two CPUs' worth of
    // time. The threads are not bound then either, or every container would take the same CPUs.
    let quota = ask.quota.filter(|&q| forced.is_none() && q < topo.used().count().min(thr_max));
    if let Some(q) = quota {
        thr_max = q.max(1);
    }
    if thr_min < grp_min && thr_max >= grp_min {
        thr_min = grp_min;
    }
    thr_max = clamp(thr_min, thr_max, max_per_group * grp_max);
    grp_min = grp_min.max(thr_min.div_ceil(max_per_group)).min(grp_max);

    let mapped = !count.cpus.is_empty();
    if mapped {
        if conf.policy.is_some() {
            notices.push("cpu-policy is ignored when cpu-map is set.".into());
        }
    } else if quota.is_none() {
        apply_policy(ask, topo, count, thr_max, notices);
    }
    if !count.cpus.contains_key(&(0, 0)) && count.others.is_empty() {
        topo.used().for_each(|c| count.others.set(c.idx));
        thr_max = clamp(thr_min, thr_max, count.others.count());
        // `HAProxy` binds every thread to these, also those of `cpu-map`.
        count.cpus.clear();
    }
    if count.threads == 0 {
        count.threads = thr_max;
    }
    if count.groups.is_empty() {
        // The quota may ask for more than one group's worth.
        let n = if quota.is_some() { thr_max.div_ceil(max_per_group).max(grp_min) } else { grp_min };
        count.groups = vec![(0, 0); n];
    }

    let cpus = online.min(boot);
    if quota.is_none() && !mapped && count.threads < count.limit && count.threads < cpus {
        let (n, percent) = (count.threads, count.threads * 100 / cpus);
        if conf.groups.is_some() && forced.is_none() && n == count.max_per_group * count.groups.len() {
            notices.push(format!("{cpus} usable CPUs detected but 'nbthread' capped at {n} ({percent}%) due to forced 'thread-groups' ({}). Remove 'thread-groups' for optimal tuning, or set 'nbthread' to force the value, or 'thread-hard-limit' if the goal was to enforce an arbitrary limitation.", count.groups.len()));
        }
        if conf.groups.is_none() && forced.is_some() && n > 1 {
            notices.push(format!("{cpus} usable CPUs detected but 'nbthread' forced to {n} ({percent}%). Remove 'nbthread' for optimal tuning."));
        }
    }
    count.threads = count.threads.min(count.max_per_group * count.groups.len());
}

/// `cpu_apply_policy`.
fn apply_policy(ask: &Ask, topo: &mut Topology, count: &mut Count, thr_max: usize, notices: &mut Vec<String>) {
    let conf = ask.conf;
    let policy = conf.policy.unwrap_or_default();
    let mut ignored = |why: &str| {
        if conf.policy.is_some() {
            notices.push(format!("{why}."));
        }
    };
    if policy == CpuPolicy::None {
        return;
    }
    if policy == CpuPolicy::FirstUsableNode && conf.no_numa_mapping {
        return ignored("cpu-policy is ignored when numa-cpu-mapping is set");
    }
    if ask.nbthread.is_some() {
        return ignored("cpu-policy is ignored when nbthreads is set");
    }
    if policy == CpuPolicy::FirstUsableNode {
        if topo.restricted {
            return ignored("cpu-policy first-numa-node is ignored when CPUs were externally restricted");
        }
        return first_node(topo, count, thr_max);
    }
    if conf.groups.is_some() {
        return ignored("cpu-policy is ignored when thread-groups is set");
    }
    match policy {
        CpuPolicy::ByCcx(n) => count.group_by(topo, |c| c.cache[3], n),
        CpuPolicy::ByCluster(n) => count.group_by(topo, |c| c.cluster, n),
        CpuPolicy::Resource => {
            topo.drop_clusters(|l, r| r.capacity.cmp(&l.capacity), true, |_, _| true);
            count.group_by(topo, |c| c.cluster, 1);
        }
        CpuPolicy::Efficiency => {
            topo.drop_clusters(by_average, true, |cl, best| cl.capacity * 8 >= cl.cores * best * 10);
            count.group_by(topo, |c| c.cache[3], 1);
        }
        _ => {
            topo.drop_clusters(by_average, false, |cl, best| cl.capacity * 10 < cl.cores * best * 8);
            count.group_by(topo, |c| c.cache[3], 1);
        }
    }
}

/// `cpu_policy_first_usable_node`: only the CPUs of the first node, when there are several.
/// (`HAProxy` 3.6-dev1 ends up with every thread on all of them whatever `cpu-affinity` says,
/// loses one CPU with `per-thread` and stops with `per-ccx`; here `cpu-affinity` works.)
fn first_node(topo: &mut Topology, count: &mut Count, thr_max: usize) {
    let Some(first) = topo.used().next().map(|c| c.node) else { return };
    if topo.used().all(|c| c.node == first) {
        return;
    }
    topo.cpus[..topo.seen].iter_mut().filter(|c| c.node != first).for_each(|c| c.out = true);
    let mut cores = CpuSet::default();
    for c in topo.used() {
        count.others.set(c.idx);
        cores.set(usize::try_from(c.core).unwrap_or(CpuSet::SIZE));
    }
    let threads = if count.conf.one_per_core { cores.count() } else { count.others.count() };
    count.threads = threads.min(thr_max);
    let sets = count.thread_cpus(topo, &count.others, threads.min(MAX_THREADS_PER_GROUP));
    count.cpus = sets.into_iter().enumerate().map(|(t, set)| ((0, t), set)).collect();
}

/// `thread_map_to_groups`: the threads of `thread-group` lines, then the others in the groups
/// that have none.
fn assign(count: &mut Count, plan: &mut Plan) -> Result<(), String> {
    let total = count.threads;
    let mut group_of: Vec<Option<usize>> = vec![None; total];
    let mut warnings = Vec::new();
    for (g, &(base, n)) in count.groups.iter().enumerate() {
        group_of.iter_mut().skip(base).take(n).for_each(|t| *t = Some(g));
    }
    for g in 0..count.groups.len() {
        if count.groups[g].1 > 0 {
            continue; // the policy made it
        }
        let mine = || count.conf.assigned.iter().filter(|(_, v)| **v as usize == g).map(|(t, _)| *t as usize);
        let (Some(first), Some(last)) = (mine().min(), mine().max()) else { continue };
        let n = last - first + 1;
        if n > count.max_per_group {
            return Err(format!("thread-group {g} assigned too many threads ({n}, max={})", count.max_per_group));
        }
        if first >= total {
            return Err(format!(
                "Thread-group {} only references non-existing threads (max={total}, requested {}-{})",
                g + 1,
                first + 1,
                last + 1
            ));
        }
        if last >= total {
            warnings.push(format!(
                "Reducing thread-group {} to {} threads (requested {}-{}, using {}-{total})",
                g + 1,
                total - first,
                first + 1,
                last + 1,
                first + 1
            ));
        }
        count.groups[g] = (first, n.min(total - first));
        group_of.iter_mut().skip(first).take(n).for_each(|t| *t = Some(g));
    }

    let mut threads = group_of.iter().filter(|t| t.is_none()).count();
    let mut groups = count.groups.iter().filter(|g| g.1 == 0).count();
    if groups > threads {
        return Err(format!("More unassigned thread-groups ({groups}) than threads ({threads}). Please reduce thread-groups"));
    }
    for g in 0..count.groups.len() {
        if count.groups[g].1 > 0 {
            continue;
        }
        let share = threads.div_ceil(groups);
        if share > count.max_per_group {
            return Err(format!("Too many remaining unassigned threads ({threads}) for thread groups ({groups}). Please increase thread-groups or make sure to keep thread numbers contiguous"));
        }
        let Some(base) = group_of.iter().position(Option::is_none) else { break };
        // A group's threads follow each other: it ends where an assigned one begins.
        let n = group_of[base..].iter().take(share).take_while(|t| t.is_none()).count();
        group_of[base..base + n].fill(Some(g));
        count.groups[g] = (base, n);
        threads -= n;
        groups -= 1;
    }
    if threads > 0 {
        return Err(format!("Remaining unassigned threads found ({threads}) because all groups are in use. Please increase 'thread-groups', reduce 'nbthreads' or remove or extend 'thread-group' enumerations."));
    }
    plan.warnings.append(&mut warnings);
    plan.groups = count.groups.len();
    plan.threads = group_of
        .iter()
        .enumerate()
        .map(|(t, g)| {
            let group = g.unwrap_or(0);
            let local = t - count.groups[group].0;
            Thread { group, local, cpus: count.cpus.get(&(group, local)).copied().unwrap_or(count.others) }
        })
        .collect();
    Ok(())
}

/// `thread_detect_binding_discrepancies` and `thread_detect_more_than_cpus`.
fn binding_warnings(ask: &Ask, plan: &mut Plan) {
    let total = plan.threads.len();
    let bound = plan.threads.iter().filter(|t| !t.cpus.is_empty()).count();
    if bound > 0 && bound < total {
        let first = |empty: bool| plan.threads.iter().position(|t| t.cpus.is_empty() == empty).unwrap_or(0);
        plan.warnings.push(format!("Found {bound} thread(s) mapped to a CPU and {} thread(s) not mapped to any CPU. This will result in some threads being randomly assigned to the same CPU, which will occasionally cause severe performance degradation. First thread bound is {} and first thread not bound is {}. Please either bind all threads or none (maybe some cpu-map directives are missing?).", total - bound, first(false), first(true)));
    }
    let mut all = CpuSet::default();
    plan.threads.iter().for_each(|t| all.add(&t.cpus));
    let mapped = all.count();
    if bound < total {
        all.add(&ask.bound);
    }
    if mapped > 0 && bound > mapped {
        plan.warnings.push(format!("This configuration binds {bound} threads to a total of {mapped} CPUs via cpu-map directives. This means that some threads will compete for the same CPU, which will cause severe performance degradation. Please fix either the 'cpu-map' directives or set the global 'nbthread' value accordingly."));
    } else if !all.is_empty() && total > all.count() {
        plan.warnings.push(format!("This configuration enables {total} threads running on a total of {} CPUs. This means that some threads will compete for the same CPU, which will cause severe performance degradation. Please either the 'cpu-map' directives to adjust the CPUs to use, or fix the global 'nbthread' value.", all.count()));
    }
}

/// The second half of `cpu_topo_dump_summary`: the threads with the same CPUs on one line.
fn dump_bindings(plan: &mut Plan) {
    plan.dump.push_str("Thread CPU Bindings:\n  Tgrp/Thr  Tid        CPU set\n");
    let range = |a: usize, b: usize| if a == b { format!("{a}") } else { format!("{a}-{b}") };
    // By group: `thread-group` lines can put a later group on the first threads.
    let mut threads: Vec<(usize, Thread)> = plan.threads.iter().copied().enumerate().collect();
    threads.sort_by_key(|(tid, t)| (t.group, *tid));
    for same in threads.chunk_by(|(_, a), (_, b)| a.group == b.group && a.cpus == b.cpus) {
        let ((tid, first), n) = (same[0], same.len());
        let tid = tid + 1;
        let who = format!("{}/{}", first.group + 1, range(first.local + 1, first.local + n));
        let cpus = match first.cpus.count() {
            0 => "<all>".to_string(),
            n => format!("{n}: {}", first.cpus),
        };
        let _ = writeln!(plan.dump, "  {who:<10}{:<11}{cpus}", range(tid, tid + n - 1));
    }
}
