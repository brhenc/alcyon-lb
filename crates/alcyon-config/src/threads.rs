// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! Threads, thread groups and the CPUs they run on, as the `global` section asks for them
//! (T736): `thread-groups`, `thread-group`, `max-threads-per-group`, `cpu-map`, `cpu-policy`,
//! `cpu-affinity`, `cpu-set` and `numa-cpu-mapping`.
//!
//! This is what the lines say. What the process runs is worked out from it and from the
//! machine's CPUs by `alcyon_rt::cpu_topo`.

use std::collections::BTreeMap;
use std::fmt;

/// The most thread groups (`MAX_TGROUPS`).
pub const MAX_TGROUPS: usize = 32;
/// The most threads in a group (`MAX_THREADS_PER_GROUP`).
pub const MAX_THREADS_PER_GROUP: usize = 64;
/// The most threads (`MAX_THREADS`).
pub const MAX_THREADS: usize = 1024;

/// The threads of a `bind` line (`struct thread_set`). `HAProxy` keeps the absolute numbers and
/// the numbers in each group in the same words, so a line with both kinds in two `thread`
/// keywords reads the one as the other: thread 66 is the second one of group 2.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ThreadSet {
    words: [u64; MAX_TGROUPS],
    /// Numbers in groups were given.
    relative: bool,
}

const ABS_WORDS: usize = MAX_THREADS / 64;

/// The `n` lowest bits.
const fn low_bits(n: usize) -> u64 {
    if n >= 64 {
        u64::MAX
    } else {
        (1 << n) - 1
    }
}

impl ThreadSet {
    /// Adds what a `thread` keyword says (`parse_thread_set`): `all`, `odd`, `even`, `[n][-[m]]`,
    /// separated by commas, each after `<group>/` or none of them.
    ///
    /// # Errors
    /// `HAProxy`'s message.
    pub fn add(&mut self, arg: &str) -> Result<(), String> {
        let relative = arg.trim_start_matches(|c: char| c.is_ascii_digit()).starts_with('/');
        let max = if relative { MAX_THREADS_PER_GROUP } else { MAX_THREADS };
        let mut set = arg;
        while !set.is_empty() {
            let (digits, rest) = leading_digits(set);
            if let Some(c) = rest.chars().next().filter(|c| !digits.is_empty() && !"/-,".contains(*c)) {
                return Err(format!("invalid character '{c}' in thread set specification: '{set}'."));
            }
            let mut group = 0;
            match (relative, rest.strip_prefix('/')) {
                (false, Some(_)) => {
                    return Err(format!("group-relative thread specification '{set}' is not permitted after a absolute thread range."));
                }
                (false, None) => {}
                (true, Some(_)) if digits.is_empty() => return Err(format!("thread group number expected before '{set}'.")),
                (true, None) => {
                    return Err(format!("absolute thread specification '{set}' is not permitted after a group-relative thread range."));
                }
                (true, Some(after)) => {
                    group = atoi(digits);
                    if !(1..=MAX_TGROUPS as i32).contains(&group) {
                        return Err(format!("invalid thread group number '{group}', permitted range is 1..{MAX_TGROUPS} in '{set}'."));
                    }
                    set = after;
                    if set.is_empty() {
                        // A group alone restricts nothing.
                        return Ok(());
                    }
                }
            }
            let (which, next) = one_range(set, group, max)?;
            self.store(group, &which);
            set = next;
        }
        Ok(())
    }

    fn store(&mut self, group: i32, which: &Range) {
        let words = match usize::try_from(group - 1) {
            Ok(g) => {
                // A group whose word was used by an absolute number is not a new one.
                self.relative |= self.words[g] == 0;
                &mut self.words[g..=g]
            }
            Err(_) => &mut self.words[..ABS_WORDS],
        };
        match *which {
            // "all" replaces, as "odd" and "even" do.
            Range::Every(mask) => words.fill(mask),
            Range::Span(low, high) => (low - 1..high).for_each(|n| words[n / 64] |= 1 << (n % 64)),
        }
    }

    /// The threads it means, from 0, when the groups have these `sizes`
    /// (`thread_resolve_group_mask`).
    ///
    /// # Errors
    /// `HAProxy`'s message.
    pub fn resolve(&self, sizes: &[usize]) -> Result<Vec<usize>, String> {
        let mut out = Vec::new();
        let mut add = |base: usize, size: usize, mask: u64| out.extend((0..size.min(64)).filter(|n| mask & 1 << n != 0).map(|n| base + n));
        let bases = sizes.iter().scan(0, |next, &n| {
            let base = *next;
            *next += n;
            Some((base, n))
        });
        if self.relative {
            let mut bases = bases;
            for (g, &mask) in self.words.iter().enumerate() {
                let group = bases.next();
                if mask == 0 {
                    continue;
                }
                let Some((base, size)) = group else {
                    return Err(format!("'thread' directive references non-existing thread group {}", g + 1));
                };
                if mask & low_bits(size) == 0 {
                    return Err(format!("'thread' directive only references threads not belonging to group {}", g + 1));
                }
                add(base, size, mask);
            }
        } else {
            let all = self.words == [0; MAX_TGROUPS];
            for (base, size) in bases {
                let (word, bit) = (base / 64, base % 64);
                let mut mask = self.words.get(word).map_or(0, |w| w >> bit);
                if bit > 0 {
                    mask |= self.words.get(word + 1).map_or(0, |w| w << (64 - bit));
                }
                add(base, size, if all { u64::MAX } else { mask });
            }
        }
        if out.is_empty() {
            return Err("'thread' directive only references non-existing threads".into());
        }
        Ok(out)
    }
}

/// What one part of a thread set says.
enum Range {
    /// These bits of every word.
    Every(u64),
    /// From the first to the last, both from 1.
    Span(usize, usize),
}

/// The digits `s` begins with, and the rest.
fn leading_digits(s: &str) -> (&str, &str) {
    s.split_at(s.bytes().take_while(u8::is_ascii_digit).count())
}

/// `atoi` of digits, which wraps as glibc's does.
fn atoi(digits: &str) -> i32 {
    #[allow(clippy::cast_possible_truncation)]
    digits.parse::<i64>().map_or(if digits.is_empty() { 0 } else { -1 }, |n| n as i32)
}

/// Reads the range `set` begins with, after its group; also what follows its comma.
fn one_range(set: &str, group: i32, max: usize) -> Result<(Range, &str), String> {
    let number = |n: i32| usize::try_from(n).ok().filter(|n| (1..=max).contains(n));
    let (digits, rest) = leading_digits(set);
    if let Some(c) = rest.chars().next().filter(|c| !digits.is_empty() && !"-,".contains(*c)) {
        // After a group, a second slash is one too many.
        return Err(if c == '/' {
            format!("redundant thread group specification '{set}' for group {group}")
        } else {
            format!("invalid character '{c}' in thread set specification: '{set}'.")
        });
    }
    let word = &set[..set.find(['-', ',']).unwrap_or(set.len())];
    let mut rest = &set[word.len()..];
    let mut which = match word {
        "all" => Range::Every(u64::MAX),
        "odd" => Range::Every(u64::MAX / 3),
        "even" => Range::Every(u64::MAX / 3 * 2),
        _ => {
            let first = if word.is_empty() { Some(1) } else { number(atoi(digits)) };
            let first = first.ok_or_else(|| format!("invalid first thread number '{set}', permitted range is 1..{max}, or 'all', 'odd', 'even'."))?;
            Range::Span(first, first)
        }
    };
    if let Some(after) = rest.strip_prefix('-') {
        let Range::Span(first, _) = which else {
            return Err(format!("extraneous range after 'all', 'odd' or 'even': '{set}'."));
        };
        let (digits, tail) = leading_digits(after);
        let open = digits.is_empty() && (tail.is_empty() || tail.starts_with(','));
        let last = if open { Some(max) } else { number(atoi(digits)) };
        let last = last.ok_or_else(|| format!("invalid last thread number '{after}', permitted range is 1..{max}."))?;
        if let Some(c) = tail.chars().next().filter(|&c| c != ',') {
            return Err(format!("invalid character '{c}' after thread set specification: '{after}'."));
        }
        which = Range::Span(first.min(last), first.max(last));
        rest = tail;
    }
    Ok((which, rest.strip_prefix(',').unwrap_or(rest)))
}

/// `shards` of a `bind` line, and `tune.listener.default-shards`: how many sockets it opens.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Shards {
    Count(usize),
    ByThread,
    ByGroup,
}

/// `thread` and `shards` of a `bind` line.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct BindThreads {
    /// What follows `bind`, for the messages.
    pub arg: String,
    pub set: ThreadSet,
    pub shards: Option<Shards>,
    /// Which of the line's sockets each worker polls, `None` for one that does not listen;
    /// worked out at start ([`BindThreads::sockets`]).
    pub socket_of: Vec<Option<usize>>,
}

impl BindThreads {
    /// Which socket each thread polls, when the groups have these `sizes`
    /// (`bind_complete_thread_setup`): the line's threads are dealt out in order, evenly, so a
    /// socket may span two groups. One socket for all where the address cannot have several
    /// (`several` is false). A line that says nothing of `shards` has a socket per thread, as
    /// every other `bind` (`HAProxy`: one per group).
    ///
    /// # Errors
    /// `HAProxy`'s message.
    pub fn sockets(&self, sizes: &[usize], several: bool) -> Result<Vec<Option<usize>>, String> {
        let threads = self.set.resolve(sizes)?;
        let groups = {
            let mut end = 0;
            sizes.iter().filter(|&&n| {
                let from = end;
                end += n;
                threads.iter().any(|t| (from..end).contains(t))
            }).count()
        };
        let shards = match self.shards {
            _ if !several => 1,
            Some(Shards::Count(n)) => n.min(threads.len()),
            Some(Shards::ByGroup) => groups,
            Some(Shards::ByThread) | None => threads.len(),
        };
        let mut out = vec![None; sizes.iter().sum()];
        let mut left = threads.iter();
        let mut done = 0;
        for shard in 0..shards {
            while done < threads.len() {
                let Some(&t) = left.next() else { break };
                out[t] = Some(shard);
                done += shards;
            }
            done -= threads.len();
        }
        Ok(out)
    }
}

/// Works out which worker listens on which `bind` line, with how many sockets, when the thread
/// groups have these `sizes`: [`BindThreads::socket_of`] of every line that says something of
/// it, and of every line at all under `tune.listener.default-shards`. Returns the warnings.
/// Without `reuse_port` (one of several sockets at an address would get every connection, as on
/// `OpenBSD`) each TCP line has one socket, which its workers share.
///
/// # Errors
/// The alerts: all lines whose `thread` names no thread there is.
pub fn place_binds(config: &mut crate::Config, sizes: &[usize], reuse_port: bool) -> Result<Vec<PlaceNote>, Vec<PlaceNote>> {
    let default = config.global.as_ref().and_then(|g| g.threads.default_shards);
    let (mut warnings, mut alerts) = (Vec::new(), Vec::new());
    let listens = config.listens.iter_mut().filter(|l| !l.disabled).map(|l| ("proxy", &l.name, &mut l.binds));
    let frontends = config.frontends.iter_mut().filter(|f| !f.disabled).map(|f| ("frontend", &f.name, &mut f.binds));
    for (kind, name, binds) in listens.chain(frontends) {
        for bind in binds {
            let tcp = bind.unix.is_none() && bind.abstract_bind.is_none();
            if (default.is_some() || !reuse_port) && tcp && !bind.quic {
                let threads = bind.sock.get_or_insert_with(Default::default).threads.get_or_insert_with(Default::default);
                threads.shards = threads.shards.or(default);
            }
            let Some(threads) = bind.sock.as_mut().and_then(|s| s.threads.as_mut()) else { continue };
            let shards = threads.shards;
            if bind.quic {
                // Its workers find their connections by the socket each has for itself.
                threads.shards = Some(Shards::ByThread);
            }
            let several = tcp && (reuse_port || bind.quic);
            match threads.sockets(sizes, several) {
                Err(e) => alerts.push(PlaceNote { line: bind.line, text: format!("{kind} '{name}': {e} in 'bind {}' at ", threads.arg) }),
                Ok(sockets) => {
                    let listening = sockets.iter().flatten().count();
                    let asked = if let Some(Shards::Count(n)) = shards { n.min(listening) } else { listening };
                    if bind.quic && asked < listening {
                        warnings.push(PlaceNote { line: bind.line, text: format!("{kind} '{name}': 'shards' is ignored on a QUIC 'bind': each of its threads has its own socket.") });
                    } else if !several && asked > 1 && matches!(shards, Some(Shards::Count(_))) {
                        let proto = match (&bind.unix, &bind.abstract_bind) {
                            (_, Some(_)) => "abns_stream",
                            (Some(_), _) => "unix_stream",
                            _ if bind.addr.is_ipv4() => "tcpv4",
                            _ => "tcpv6",
                        };
                        warnings.push(PlaceNote { line: bind.line, text: format!("Disabling sharding for listener in {kind} '{name}' because SO_REUSEPORT is disabled for {proto} protocol.") });
                    }
                    threads.socket_of = sockets;
                }
            }
        }
    }
    if alerts.is_empty() { Ok(warnings) } else { Err(alerts) }
}

/// A message of [`place_binds`] on the `bind` at `line`; an alert is followed by its place.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlaceNote {
    pub line: usize,
    pub text: String,
}

/// A set of CPU (or node, cluster, core...) numbers, 0 to 1023 (`struct hap_cpuset`).
#[derive(Clone, Copy, PartialEq, Eq, Default)]
pub struct CpuSet([u64; 16]);

impl CpuSet {
    /// How many numbers it can hold (`ha_cpuset_size`).
    pub const SIZE: usize = 1024;
    /// Every number.
    pub const ALL: Self = Self([u64::MAX; 16]);

    /// Adds `n`; nothing when out of range.
    pub fn set(&mut self, n: usize) {
        if let Some(w) = self.0.get_mut(n / 64) {
            *w |= 1 << (n % 64);
        }
    }

    /// Removes `n`.
    pub fn clear(&mut self, n: usize) {
        if let Some(w) = self.0.get_mut(n / 64) {
            *w &= !(1 << (n % 64));
        }
    }

    #[must_use]
    pub fn has(&self, n: usize) -> bool {
        self.0.get(n / 64).is_some_and(|w| w & (1 << (n % 64)) != 0)
    }

    #[must_use]
    pub fn count(&self) -> usize {
        self.0.iter().map(|w| w.count_ones() as usize).sum()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }

    /// The lowest number in the set.
    #[must_use]
    pub fn first(&self) -> Option<usize> {
        self.iter().next()
    }

    pub fn iter(&self) -> impl Iterator<Item = usize> + '_ {
        (0..Self::SIZE).filter(|&n| self.has(n))
    }

    /// Adds everything in `other`.
    pub fn add(&mut self, other: &Self) {
        self.0.iter_mut().zip(other.0).for_each(|(a, b)| *a |= b);
    }

    /// Keeps what `other` has too.
    pub fn keep(&mut self, other: &Self) {
        self.0.iter_mut().zip(other.0).for_each(|(a, b)| *a &= b);
    }

    /// Reads the CPU sets in `args` (`parse_cpu_set`, `src/cpuset.c`): numbers and ranges, with
    /// commas or in several arguments. `3-1` is `1-3`, `5-` goes to the last number, and an
    /// argument that ends in a comma ends the list there, as in `HAProxy`.
    ///
    /// # Errors
    /// `HAProxy`'s message.
    pub fn parse<'a>(args: impl IntoIterator<Item = &'a str>) -> Result<Self, String> {
        let mut set = Self::default();
        for whole in args {
            if !whole.starts_with(|c: char| c.is_ascii_digit()) {
                if whole.is_empty() {
                    break;
                }
                return Err(format!("'{whole}' is not a CPU range."));
            }
            let mut rest = Some(whole);
            while let Some(arg) = rest {
                if arg.is_empty() {
                    return Ok(set);
                }
                let (item, next) = arg.split_once(',').map_or((arg, None), |(a, b)| (a, Some(b)));
                let low = leading_number(item);
                let high = match item.split_once('-') {
                    Some((_, "")) => Self::SIZE - 1,
                    Some((_, h)) => leading_number(h),
                    None => low,
                };
                let (low, high) = (low.min(high), low.max(high));
                if high >= Self::SIZE {
                    return Err(format!("supports CPU numbers from 0 to {}.", Self::SIZE - 1));
                }
                (low..=high).for_each(|n| set.set(n));
                rest = next;
            }
        }
        Ok(set)
    }
}

impl fmt::Display for CpuSet {
    /// `0-3,8,10-11` (`print_cpu_set`).
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut n = 0;
        let mut sep = "";
        while n < Self::SIZE {
            if !self.has(n) {
                n += 1;
                continue;
            }
            let first = n;
            while self.has(n + 1) {
                n += 1;
            }
            if first == n {
                write!(f, "{sep}{n}")?;
            } else {
                write!(f, "{sep}{first}-{n}")?;
            }
            sep = ",";
            n += 1;
        }
        Ok(())
    }
}

impl fmt::Debug for CpuSet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{{{self}}}")
    }
}

/// The digits `s` starts with (`str2uic`), 0 without any, and too large for any use past
/// `usize`.
fn leading_number(s: &str) -> usize {
    s.bytes().take_while(u8::is_ascii_digit).fold(0, |n: usize, b| n.saturating_mul(10).saturating_add(usize::from(b - b'0')))
}

/// `cpu-policy <name>` (`ha_cpu_policy[]`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CpuPolicy {
    None,
    #[default]
    Performance,
    /// `group-by-<n>-ccx`.
    ByCcx(u8),
    /// `group-by-<n>-clusters`.
    ByCluster(u8),
    Efficiency,
    Resource,
    FirstUsableNode,
}

/// The policies: name, what `HAProxy` says it does.
pub const CPU_POLICIES: [(&str, &str, CpuPolicy); 13] = [
    ("none", "use all available CPUs", CpuPolicy::None),
    ("performance", "make one thread group per perf. core cluster", CpuPolicy::Performance),
    ("group-by-ccx", "make one thread group per CCX", CpuPolicy::ByCcx(1)),
    ("group-by-2-ccx", "make one thread group per 2 CCX", CpuPolicy::ByCcx(2)),
    ("group-by-3-ccx", "make one thread group per 3 CCX", CpuPolicy::ByCcx(3)),
    ("group-by-4-ccx", "make one thread group per 4 CCX", CpuPolicy::ByCcx(4)),
    ("group-by-cluster", "make one thread group per core cluster", CpuPolicy::ByCluster(1)),
    ("group-by-2-clusters", "make one thread group per 2 core clusters", CpuPolicy::ByCluster(2)),
    ("group-by-3-clusters", "make one thread group per 3 core clusters", CpuPolicy::ByCluster(3)),
    ("group-by-4-clusters", "make one thread group per 4 core clusters", CpuPolicy::ByCluster(4)),
    ("efficiency", "make one thread group per eff. core cluster", CpuPolicy::Efficiency),
    ("resource", "make one thread group from the smallest cluster", CpuPolicy::Resource),
    ("first-usable-node", "use only first usable node if nbthreads not set", CpuPolicy::FirstUsableNode),
];

/// `cpu-affinity`: flags, because `HAProxy` adds up what several lines say
/// (`CPU_AFFINITY_*`); the code that reads them looks at them in this order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[allow(clippy::struct_excessive_bools)]
pub struct CpuAffinity {
    pub per_core: bool,
    pub per_thread: bool,
    pub per_ccx: bool,
    pub per_group: bool,
    /// `per-group loose`.
    pub loose: bool,
}

/// The CPUs `cpu-set` keeps and drops, by one kind of number.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeepDrop {
    pub only: CpuSet,
    pub drop: CpuSet,
}

impl Default for KeepDrop {
    fn default() -> Self {
        Self { only: CpuSet::ALL, drop: CpuSet::default() }
    }
}

impl KeepDrop {
    /// Whether number `n` stays. An unknown number (`None`) is in no set, so it does not.
    #[must_use]
    pub fn keeps(&self, n: Option<usize>) -> bool {
        n.is_some_and(|n| self.only.has(n) && !self.drop.has(n))
    }
}

/// `cpu-set`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CpuSetConf {
    /// `reset`: the CPUs the process was started on do not matter.
    pub reset: bool,
    pub cpus: KeepDrop,
    pub nodes: KeepDrop,
    pub clusters: KeepDrop,
    pub cores: KeepDrop,
    pub threads: KeepDrop,
}

/// What the `global` section says about thread groups and CPUs.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ThreadConf {
    /// `thread-groups`.
    pub groups: Option<u32>,
    /// `max-threads-per-group`; `None` when absent or 0.
    pub max_per_group: Option<u32>,
    /// `thread-group <group> <threads>`: the group (from 0) of each thread (from 0) that has
    /// one. The threads of a group follow each other.
    pub assigned: BTreeMap<u32, u32>,
    /// `cpu-map`: the CPUs of (group, thread in the group), both from 0.
    pub cpu_map: BTreeMap<(u32, u32), CpuSet>,
    pub cpu_set: CpuSetConf,
    /// `cpu-policy`; `None` when absent (`performance`, and no notice when it is ignored).
    pub policy: Option<CpuPolicy>,
    /// `threads-per-core 1`.
    pub one_per_core: bool,
    pub affinity: CpuAffinity,
    /// `no numa-cpu-mapping`.
    pub no_numa_mapping: bool,
    /// `tune.listener.default-shards`, for every `bind` without `shards`.
    pub default_shards: Option<Shards>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_set_reads_and_prints_as_haproxy_does() {
        for (args, want) in [
            (&["0-3"][..], "0-3"),
            (&["3", "1", "2", "0"], "0-3"),
            (&["3,2,1,0"], "0-3"),
            (&["0-1", "8", "10-11"], "0-1,8,10-11"),
            (&["3-1"], "1-3"),
            (&["1020-"], "1020-1023"),
            (&["63-64"], "63-64"),
            (&["1,", "5"], "1"),
        ] {
            assert_eq!(CpuSet::parse(args.iter().copied()).unwrap().to_string(), want, "{args:?}");
        }
        // An empty one ends the list: the `cpulist` of a memory-only node is an empty line.
        assert_eq!(CpuSet::parse(["1", "", "3"]).unwrap().to_string(), "1");
        assert!(CpuSet::parse([""]).unwrap().is_empty());
        assert_eq!(CpuSet::parse(["x"]).unwrap_err(), "'x' is not a CPU range.");
        assert_eq!(CpuSet::parse(["1", "-2"]).unwrap_err(), "'-2' is not a CPU range.");
        assert_eq!(CpuSet::parse(["1024"]).unwrap_err(), "supports CPU numbers from 0 to 1023.");
        assert_eq!(CpuSet::ALL.count(), 1024);
    }
}
