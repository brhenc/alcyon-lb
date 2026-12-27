// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! `bind ... thread <set> shards <n>` and `tune.listener.default-shards` (T736), against
//! `HAProxy`'s own answers: what each line is refused with (`tests/data/bind_thread_messages.txt`)
//! and which threads poll which socket (`tests/data/bind_threads.txt`, read from its `show fd`
//! and `/proc/<pid>/fd`).

use alcyon_config::threads::{place_binds, PlaceNote};
use alcyon_config::{parse_str, Config};

const REST: &str = "defaults\n mode http\n timeout client 1s\n timeout server 1s\n timeout connect 1s\n";

fn config(global: &str, bind: &str) -> String {
    let global: String = global.split(';').filter(|l| !l.is_empty()).map(|l| format!(" {l}\n")).collect();
    format!("global\n{global}{REST}frontend f\n bind {bind}\n")
}

/// The sockets of the one bind, each with its threads from 1, as the data file writes them.
fn sockets(c: &Config) -> String {
    let of = &c.frontends[0].binds[0].sock.as_ref().expect("sock").threads.as_ref().expect("threads").socket_of;
    let count = of.iter().flatten().max().map_or(0, |n| n + 1);
    let mut out = Vec::new();
    for s in 0..count {
        let on: Vec<usize> = (1..=of.len()).filter(|t| of[t - 1] == Some(s)).collect();
        let mut text = Vec::new();
        for run in on.chunk_by(|a, b| a + 1 == *b) {
            text.push(if run.len() == 1 { run[0].to_string() } else { format!("{}-{}", run[0], run[run.len() - 1]) });
        }
        out.push(text.join(","));
    }
    out.join(" | ")
}

fn sizes(global: &str) -> &'static [usize] {
    match global {
        "nbthread 8;thread-groups 2" | "thread-groups 2" => &[4, 4],
        "nbthread 7;thread-groups 3" => &[3, 2, 2],
        "nbthread 70;thread-groups 2" => &[35, 35],
        "nbthread 4" => &[4],
        "nbthread 1" => &[1],
        g if g.starts_with("tune.listener") => &[4, 4],
        g => panic!("{g}"),
    }
}

#[test]
fn each_thread_polls_the_socket_it_has_on_haproxy() {
    let (mut global, mut n, mut wrong) = ("", 0, Vec::new());
    for line in include_str!("../data/bind_threads.txt").lines() {
        if let Some(g) = line.strip_prefix("global ") {
            global = g;
            continue;
        }
        let (words, want) = line.split_once("=> ").expect(line);
        // Said in full: without it a line has a socket per thread here (docs/differences.md).
        let all = format!("{global};tune.listener.default-shards by-group");
        let mut c = parse_str(&config(&all, &format!("ADDR {words}").replace("ADDR", "127.0.0.1:1"))).unwrap_or_else(|e| panic!("{line}: {e}"));
        let got = match place_binds(&mut c, sizes(global), true) {
            Ok(_) => format!("sockets {}", sockets(&c)),
            Err(a) => format!("alert {}", a[0].text.replace("127.0.0.1:1", "ADDR")),
        };
        n += 1;
        if got != want.split("[FILE:").next().unwrap_or(want) {
            wrong.push(format!("{global} | {words}\n  got  {got}\n  want {want}"));
        }
    }
    assert_eq!(n, 176);
    assert!(wrong.is_empty(), "{}:\n{}", wrong.len(), wrong.join("\n"));
}

#[test]
fn each_line_is_refused_as_on_haproxy() {
    let (mut n, mut wrong) = (0, Vec::new());
    for line in include_str!("../data/bind_thread_messages.txt").lines() {
        let (conf, want) = line.split_once(" => ").expect(line);
        let (global, words) = conf.split_once(" | ").expect(line);
        let got = match parse_str(&config(global, &format!("127.0.0.1:18080 {words}"))) {
            Err(e) => e.message.replace("{at}", "[c.cfg:N]"),
            Ok(mut c) => match place_binds(&mut c, sizes(global), true) {
                Ok(_) => "ok".to_string(),
                Err(a) => format!("{}[c.cfg:N].", a[0].text),
            },
        };
        // The line in the file, and what every parsing message begins with.
        let bare = |t: &str| {
            let t = match (t.find("[c.cfg:"), t.find("] : ")) {
                (Some(_), Some(j)) => &t[j + 4..],
                _ => t.split(" at [c.cfg").next().unwrap_or(t),
            };
            t.trim_start_matches("config : ").to_string()
        };
        n += 1;
        if bare(&got) != bare(want) {
            wrong.push(format!("{conf}\n  got  {got}\n  want {want}"));
        }
    }
    assert_eq!(n, 81);
    assert!(wrong.is_empty(), "{}:\n{}", wrong.len(), wrong.join("\n"));
}

fn placed(global: &str, binds: &[&str]) -> (Config, Result<Vec<PlaceNote>, Vec<PlaceNote>>) {
    let mut c = parse_str(&config(global, &binds.join("\n bind "))).expect("config");
    let r = place_binds(&mut c, &[4, 4], true);
    (c, r)
}

#[test]
fn a_line_without_either_keyword_is_left_alone() {
    let (c, r) = placed("", &["127.0.0.1:1 backlog 5"]);
    assert_eq!(r, Ok(vec![]));
    assert_eq!(c.frontends[0].binds[0].sock.as_ref().expect("sock").threads, None);
    // `thread` alone: a socket for each of the threads it names.
    let (c, _) = placed("", &["127.0.0.1:1 thread 2/1-2"]);
    assert_eq!(sockets(&c), "5 | 6");
}

#[test]
fn every_line_naming_no_thread_is_reported() {
    let (_, r) = placed("", &["127.0.0.1:1 thread 9", "127.0.0.1:2", "127.0.0.1:3 thread 3/1"]);
    let lines: Vec<usize> = r.expect_err("alerts").iter().map(|a| a.line).collect();
    assert_eq!(lines, [8, 10]);
}

#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "keywords or limits only Linux has")]
fn a_unix_socket_is_one_for_all_its_threads() {
    for (bind, proto) in [("unix@/tmp/x.sock", "unix_stream"), ("abns@x", "abns_stream")] {
        let (c, r) = placed("tune.listener.default-shards by-thread", &[&format!("{bind} thread 2/all shards 2")]);
        assert_eq!(sockets(&c), "5-8");
        assert_eq!(r.expect("placed")[0].text, format!("Disabling sharding for listener in frontend 'f' because SO_REUSEPORT is disabled for {proto} protocol."));
        for quiet in ["shards by-thread", "shards by-group", "shards 1", "thread 3 shards 4"] {
            assert_eq!(placed("", &[&format!("{bind} {quiet}")]).1, Ok(vec![]), "{bind} {quiet}");
        }
    }
}

#[test]
fn a_quic_bind_has_a_socket_for_each_thread() {
    let quic = |words: &str| placed("tune.listener.default-shards by-group", &[&format!("quic4@127.0.0.1:1 ssl crt /x.pem {words}")]);
    let (c, r) = quic("thread 1-4 shards 2");
    assert_eq!(sockets(&c), "1 | 2 | 3 | 4");
    assert_eq!(r.expect("placed").len(), 1);
    assert_eq!(quic("thread 1-4 shards 4").1, Ok(vec![]));
    assert_eq!(quic("shards by-thread").1, Ok(vec![]));
}

#[test]
fn a_whole_group_of_64_threads() {
    let mut c = parse_str(&config("", "127.0.0.1:1 thread 2/all shards 1")).expect("config");
    assert_eq!(place_binds(&mut c, &[64, 64], true), Ok(vec![]));
    assert_eq!(sockets(&c), "65-128");
}

/// Where several sockets at one address do not share the connections (`OpenBSD`).
#[test]
fn without_reuse_port_each_line_has_one_socket() {
    let one = |bind: &str| {
        let mut c = parse_str(&config("", bind)).expect("config");
        let r = place_binds(&mut c, &[4, 4], false).expect("placed");
        (sockets(&c), r.into_iter().map(|w| w.text).collect::<Vec<_>>())
    };
    assert_eq!(one("127.0.0.1:1"), ("1-8".to_string(), vec![]));
    assert_eq!(one("127.0.0.1:1 thread 2/all"), ("5-8".to_string(), vec![]));
    for (addr, proto) in [("127.0.0.1:1", "tcpv4"), ("[::1]:1", "tcpv6")] {
        let w = format!("Disabling sharding for listener in frontend 'f' because SO_REUSEPORT is disabled for {proto} protocol.");
        assert_eq!(one(&format!("{addr} shards 2")), ("1-8".to_string(), vec![w]));
    }
    assert_eq!(one("quic4@127.0.0.1:1 ssl crt /x.pem thread 1-2").0, "1 | 2");
}

/// A `log-forward` section reads on one thread of its own.
#[test]
fn a_log_forward_section_refuses_both() {
    let cfg = |words: &str| format!("log-forward l\n bind 127.0.0.1:1 {words}\n log 127.0.0.1:2 local0\n");
    parse_str(&cfg("backlog 5")).expect("without");
    for words in ["thread 1", "shards 2"] {
        let e = parse_str(&cfg(words)).expect_err(words).to_string();
        assert!(e.contains("'bind 127.0.0.1:1' : 'thread' and 'shards' are not implemented in Alcyon in a 'log-forward' section."), "{e}");
    }
}
