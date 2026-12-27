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
