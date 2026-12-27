// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! The `global` keywords on threads, thread groups and CPUs (T736): what each line is answered
//! with, against `HAProxy`'s own answers in `tests/data/thread_keywords.txt`, and what it sets.

use alcyon_config::parse_str;
use alcyon_config::threads::{CpuPolicy, CpuSet, ThreadConf};

fn conf(lines: &str) -> ThreadConf {
    let cfg = format!("global\n{}", lines.split(';').map(|l| format!(" {l}\n")).collect::<String>());
    *parse_str(&cfg).unwrap_or_else(|e| panic!("{lines}: {e}")).global.expect("global").threads
}

fn cpus(text: &str) -> CpuSet {
    CpuSet::parse(text.split(' ')).expect("set")
}

/// One line, spaces run together: `HAProxy` puts line ends in some messages.
fn flat(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

#[test]
fn every_line_is_answered_as_haproxy_answers_it() {
    let data = include_str!("../data/thread_keywords.txt");
    let mut wrong = Vec::new();
    let mut n = 0;
    for case in data.split("\nconf ").skip(1) {
        let mut lines = case.trim_end().lines();
        let conf = lines.next().expect("conf");
        let want: Vec<&str> = lines.collect();
        let cfg = format!("global\n{}", conf.split(';').map(|l| format!(" {l}\n")).collect::<String>());
        let got: Vec<String> = match parse_str(&cfg) {
            Ok(c) => {
                let warnings = c.global.expect("global").load_warnings;
                warnings.iter().chain(&c.proxy_warnings).map(|w| format!("warning {} {}", w.line, flat(&w.text))).collect()
            }
            Err(e) => {
                let text = flat(&e.message);
                let text = text.strip_prefix("config : parsing {at}: ").unwrap_or(&text);
                vec![format!("alert {} {text}", e.line)]
            }
        };
        n += 1;
        // An alert ends the parse here, so the warnings before it are not seen.
        let alert: Vec<&str> = want.iter().copied().filter(|w| w.starts_with("alert")).take(1).collect();
        let want = if alert.is_empty() { want } else { alert };
        if got != want {
            wrong.push(format!("{conf}\n  got  {got:?}\n  want {want:?}"));
        }
    }
    assert!(n > 90, "{n} cases read");
    assert!(wrong.is_empty(), "{} of {n}:\n{}", wrong.len(), wrong.join("\n"));
}

#[test]
fn the_sizes_belong_before_every_other_section() {
    let late = |before: &str, line: &str| parse_str(&format!("{before}global\n {line}\n")).err().map(|e| e.message);
    let refused = |kw: &str| Some(format!("'{kw}' not allowed if a non-global section was previously defined. This parameter must be declared in the first global section"));
    for before in ["defaults\n mode http\n", "listen l\n bind 127.0.0.1:1\n", "global\n maxconn 5\ndefaults\n mode http\n"] {
        assert_eq!(late(before, "nbthread 2"), refused("nbthread"), "{before}");
        assert_eq!(late(before, "thread-groups 2"), refused("thread-groups"), "{before}");
        assert_eq!(late(before, "thread-group 1 1-2"), refused("thread-group"), "{before}");
        assert_eq!(late(before, "cpu-map 1 0"), None, "{before}");
    }
    assert_eq!(late("defaults\n mode http\n", "nbthread 2 3").as_deref(), Some("'nbthread' cannot handle unexpected argument '3'."));
    assert_eq!(late("global\n maxconn 5\n", "nbthread 2"), None, "a second global section alone is fine");
}

#[test]
fn thread_lines_set_groups_and_threads() {
    let c = conf("thread-groups 3;max-threads-per-group 5;thread-group 1 1-2;thread-group 3 4 3");
    assert_eq!((c.groups, c.max_per_group), (Some(3), Some(5)));
    assert_eq!(c.assigned.into_iter().collect::<Vec<_>>(), [(0, 0), (1, 0), (2, 2), (3, 2)]);
    assert_eq!(conf("max-threads-per-group 5;max-threads-per-group 0").max_per_group, None);
    // The last line on a group, and on a thread, counts.
    let c = conf("thread-group 1 1-3;thread-group 1 5;thread-group 2 5-6");
    assert_eq!(c.assigned.into_iter().collect::<Vec<_>>(), [(4, 1), (5, 1)]);
}

#[test]
fn cpu_map_gives_each_thread_its_cpus() {
    let c = conf("cpu-map 1/1-2 0-3 8;cpu-map auto:2/1-2 5,7;cpu-map odd/3 9");
    for (at, want) in [((0, 0), "0-3 8"), ((0, 1), "0-3 8"), ((1, 0), "5"), ((1, 1), "7"), ((0, 2), "9"), ((2, 2), "9"), ((30, 2), "9")] {
        assert_eq!(c.cpu_map.get(&at), Some(&cpus(want)), "{at:?}");
    }
    assert!(!c.cpu_map.contains_key(&(1, 2)) && !c.cpu_map.contains_key(&(32, 2)));
    // `auto:` over groups: each group's first thread in turn; and a later line replaces.
    let c = conf("cpu-map auto:1-2/1 4-5;cpu-map 1/1 6");
    assert_eq!(c.cpu_map.get(&(0, 0)), Some(&cpus("6")));
    assert_eq!(c.cpu_map.len(), 2);
}

#[test]
fn policy_affinity_and_set() {
    let c = conf("cpu-policy group-by-3-clusters threads-per-core 1;cpu-affinity per-group loose;cpu-affinity per-core;no numa-cpu-mapping");
    assert_eq!((c.policy, c.one_per_core, c.no_numa_mapping), (Some(CpuPolicy::ByCluster(3)), true, true));
    let a = c.affinity;
    assert_eq!((a.per_core, a.per_thread, a.per_ccx, a.per_group, a.loose), (true, false, false, true, true));
    assert!(!conf("no numa-cpu-mapping;numa-cpu-mapping").no_numa_mapping);
    let c = conf("cpu-affinity per-thread;cpu-affinity per-ccx;cpu-affinity auto").affinity;
    assert!(c.per_thread && c.per_ccx);

    let s = conf("cpu-set reset only-cpu 0-9 drop-cpu 3 only-cpu 2-20;cpu-set drop-node 1 only-cluster 2 drop-core 0,4 only-thread 0").cpu_set;
    assert!(s.reset);
    let kept: Vec<usize> = (0..30).filter(|&n| s.cpus.keeps(Some(n))).collect();
    assert_eq!(kept, [2, 4, 5, 6, 7, 8, 9]);
    assert!(s.nodes.keeps(Some(0)) && !s.nodes.keeps(Some(1)) && !s.nodes.keeps(None));
    assert!(s.clusters.keeps(Some(2)) && !s.clusters.keeps(Some(0)));
    assert!(s.cores.keeps(Some(1)) && !s.cores.keeps(Some(4)));
    assert!(s.threads.keeps(Some(0)) && !s.threads.keeps(Some(1)));
}
