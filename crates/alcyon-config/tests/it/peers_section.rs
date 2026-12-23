// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! The `peers` section: what it says to the runtime, and what is refused, each verdict as
//! `haproxy -c` gives it (measured on 3.6-dev1) unless said otherwise.

use alcyon_config::{parse_config, Config};

const TABLE: &str = "backend t\n stick-table type ip size 1k store gpc0 peers p\n";

fn config(text: &str) -> Config {
    parse_config(&format!("global\n localpeer A\n{text}")).unwrap_or_else(|e| panic!("{e}:\n{text}"))
}

/// The configuration with the table of [`TABLE`] is refused, for `why`.
fn refused(section: &str, why: &str) {
    let text = format!("global\n localpeer A\n{section}{TABLE}");
    let e = parse_config(&text).err().unwrap_or_else(|| panic!("accepted:\n{text}"));
    assert!(e.to_string().contains(why), "{e}:\n{text}");
}

fn warnings(c: &Config) -> Vec<&str> {
    c.proxy_warnings.iter().map(|w| w.text.as_str()).collect()
}

#[test]
fn a_section_is_the_same_with_peer_lines_and_with_bind_and_server_lines() {
    let lines = [
        "peers p\n peer A 127.0.0.1:21001\n peer B 127.0.0.1:21002\n peer C localhost:21003\n",
        "peers p\n bind 127.0.0.1:21001\n server A\n server B 127.0.0.1:21002\n server C localhost:21003\n",
        "peers p\n server B 127.0.0.1:21002\n server A\n server C ipv4@127.0.0.1:21003\n bind 127.0.0.1:21001\n",
    ];
    for text in lines {
        let c = config(&format!("{text}{TABLE}"));
        let [p] = c.peers.as_slice() else { panic!("{:?}", c.peers) };
        assert_eq!((p.name.as_str(), p.local.as_str(), p.listen.to_string().as_str()), ("p", "A", "127.0.0.1:21001"));
        let remotes: Vec<_> = p.remotes.iter().map(|r| (r.name.as_str(), r.addr.port())).collect();
        assert_eq!(remotes, [("B", 21002), ("C", 21003)]);
        assert_eq!(c.backends[0].stick_table.as_ref().and_then(|t| t.peers.as_deref()), Some("p"));
        assert!(c.proxy_warnings.is_empty());
    }
}

/// The section goes, and the tables are not shared: `HAProxy` starts with a warning.
#[test]
fn a_section_without_the_local_peer_is_dropped() {
    for text in ["peers p\n peer B 127.0.0.1:21002\n", "peers p\n peer A\n peer B 127.0.0.1:21002\n"] {
        let c = config(&format!("{text}{TABLE}"));
        assert!(c.peers.is_empty());
        assert_eq!(c.backends[0].stick_table.as_ref().map(|t| t.peers.clone()), Some(None));
        assert_eq!(warnings(&c).last(), Some(&"Removing incomplete section 'peers p' (no peer named 'A')."));
    }
}

#[test]
fn a_disabled_section_is_dropped_silently() {
    let c = config(&format!("peers p\n disabled\n peer A 127.0.0.1:21001\n{TABLE}"));
    assert!(c.peers.is_empty() && c.proxy_warnings.is_empty());
    assert_eq!(c.backends[0].stick_table.as_ref().map(|t| t.peers.clone()), Some(None));
    assert_eq!(config(&format!("peers p\n disabled\n enabled\n peer A 127.0.0.1:21001\n{TABLE}")).peers.len(), 1);
    // Nor is what the table of a disabled proxy names looked for.
    config("backend t\n disabled\n stick-table type ip size 1k peers nowhere\n");
}

#[test]
fn a_peer_without_an_address_is_left_out() {
    let c = config(&format!("peers p\n peer A 127.0.0.1:21001\n peer B\n{TABLE}"));
    assert!(c.peers[0].remotes.is_empty());
    assert_eq!(warnings(&c), ["'peer B' : ignoring invalid peer definition (missing address:port)"]);
    // `HAProxy` says it of a `server` line only in diagnostic mode.
    let c = config(&format!("peers p\n bind 127.0.0.1:21001\n server A\n server B\n{TABLE}"));
    assert!(c.peers[0].remotes.is_empty() && c.proxy_warnings.is_empty());
}

/// Alcyon says of each word that it does nothing; `HAProxy` says it of the checks only.
#[test]
fn what_does_nothing_on_a_peer_is_said() {
    let c = config(&format!("peers p\n peer A 127.0.0.1:21001\n peer B 127.0.0.1:21002 weight 3 disabled check inter 2s\n{TABLE}"));
    assert_eq!(
        warnings(&c),
        [
            "'peer B' : 'weight' has no effect on a peer.",
            "'peer B' : 'disabled' has no effect on a peer.",
            "'peer B' : 'inter' has no effect on a peer.",
            "'peer B' : init_addr, resolvers, check and agent are ignored for peers.",
        ]
    );
}

#[test]
fn what_haproxy_refuses() {
    let a = "peers p\n peer A 127.0.0.1:21001\n";
    refused("peers\n", "missing name for peers section.");
    refused("peers p q\n", "'peers' cannot handle unexpected argument 'q'.");
    refused("peers p/q\n", "character '/' is not permitted in 'peers' name 'p/q'.");
    refused(&format!("{a}{a}"), "peers section 'p' has the same name as another peers section declared at {file}:3.");
    refused(&format!("{a} foo\n"), "unknown keyword 'foo' in 'peers' section");
    refused(&format!("{a} bind 127.0.0.1:21002\n"), "mixing \"peer\" and \"bind\" line is forbidden");
    refused("peers p\n bind 127.0.0.1:21002\n peer A 127.0.0.1:21001\n", "mixing \"peer\" and \"bind\" line is forbidden");
    refused("peers p\n bind 127.0.0.1:21002\n bind 127.0.0.1:21003\n", "One listener per \"peers\" section is authorized but another is already configured at [{file}:4].");
    for addr in ["127.0.0.1:21002-21004", "127.0.0.1:21002,127.0.0.1:21003"] {
        refused(&format!("peers p\n bind {addr}\n server A\n"), "Only one listener per \"peers\" section is authorized.");
    }
    refused(&format!("{a} peer A 127.0.0.1:21002\n"), "'peer A' : local peer name already referenced at {file}:4. A");
    refused(&format!("{a} peer B 127.0.0.1:21002\n peer B 127.0.0.1:21003\n"), "another server named 'B' was already defined at line 5, please use a distinct name.");
    refused(&format!("{a} peer B 127.0.0.1\n"), "missing port specification in '127.0.0.1'");
    refused(&format!("{a} peer B nosuch.invalid:21002\n"), "invalid address: 'nosuch.invalid' in 'nosuch.invalid:21002'");
    refused("peers p\n peer A 127.0.0.1\n", "missing port specification in '127.0.0.1'");
    refused("peers p\n server A\n server B 127.0.0.1:21002\n", "Incomplete section 'peers p' (missing listen/bind information for local peer named 'A').");
    refused("peers p\n bind\n server A\n", "Incomplete section 'peers p' (missing listen/bind information for local peer named 'A').");
    refused("", "Proxy 't': unable to find sync peers 'p'.");
    refused("peers p\n", "Proxy 't': unable to find local peer 'A' in peers section 'p'.");
    let e = parse_config("backend t\n stick-table type ip size 1k peers\n").expect_err("no argument");
    assert!(e.to_string().contains("stick-table: missing argument after 'peers'."), "{e}");
}

#[test]
fn shards_and_the_shard_of_a_peer() {
    let parts = |text: &str| {
        let c = config(&format!("{text}{TABLE}"));
        let p = c.peers.last().expect("a section");
        (p.parts, p.remotes.iter().map(|r| r.part).collect::<Vec<_>>(), warnings(&c).iter().map(ToString::to_string).collect::<Vec<_>>())
    };
    let a = "peers p\n peer A 127.0.0.1:21001\n";
    let bc = |b: &str, c: &str| format!(" peer B 127.0.0.1:21002{b}\n peer C 127.0.0.1:21003{c}\n");
    assert_eq!(parts(&format!("{a} shards 3\n{}", bc(" shard 3", ""))), (3, vec![3, 0], vec![]));
    // The last one counts; a negative number is no key's.
    assert_eq!(parts(&format!("{a} shards 3\n shards 2 9\n{}", bc(" shard 1", " shard -1"))), (2, vec![1, -1], vec![]));
    let over = |name, n, of| format!("Peers section 'p': shard ignored for '{name}' local peer because {n} shard value is greater than the section number of shards ({of})");
    assert_eq!(parts(&format!("{a}{}", bc(" shard 1", " shard 2"))), (0, vec![0, 0], vec![over("B", 1, 0), over("C", 2, 0)]));
    assert_eq!(parts(&format!("{a}{} shards 2\n", bc(" shard 3", " shard 2"))), (2, vec![0, 2], vec![over("B", 3, 2)]));
    // Known by then, or by the section before.
    let greater = "'peer C' : 3 peer shard greater value than 2 shards value is ignored.".to_string();
    assert_eq!(parts(&format!("{a} shards 2\n{}", bc("", " shard 3"))), (2, vec![0, 0], vec![greater.clone()]));
    let two = format!("peers o\n shards 2\n disabled\n{a} peer C 127.0.0.1:21003 shard 3\n");
    assert_eq!(parts(&two), (0, vec![0], vec![greater]));
    let local = "peers p\n shards 2\n peer A 127.0.0.1:21001 shard 1\n";
    assert_eq!(parts(local), (2, vec![], vec!["Peers section 'p': shard ignored for 'A' local peer".to_string()]));
    // HAProxy reads no number in these and says nothing.
    for none in [" shard", " shard x", " shard 0"] {
        assert_eq!(parts(&format!("{a} shards 2\n{}", bc("", none))), (2, vec![0, 0], vec!["'peer C' : 'shard' has no effect on a peer.".to_string()]), "{none}");
    }
    for (line, why) in [
        ("shards", "'shards' : missing value"),
        ("shards 0", "'shards' : expects a strictly positive integer argument"),
        ("shards 3x", "'shards' : expects an integer argument, found '3x'"),
        // Loads in HAProxy, which then gives the keys numbers no peer can have.
        ("shards -3", "'shards' : expects a strictly positive integer argument"),
    ] {
        refused(&format!("{a} {line}\n"), why);
    }
}

const RULE: &str = "frontend f\n bind 127.0.0.1:21009\n timeout client 1s\n http-request track-sc0 src table p/t\n";

#[test]
fn a_table_of_the_section_is_named_after_it() {
    let table = " table t type string len 8 size 1k expire 1m store gpc0,http_req_cnt\n";
    let c = config(&format!("peers p\n{table} peer A 127.0.0.1:21001\n table a/b type ip size 10\n{RULE}"));
    c.check_references().expect("the rule finds it");
    let [t, u] = c.section_tables.as_slice() else { panic!("{:?}", c.section_tables) };
    assert_eq!((t.name.as_str(), t.wire_name(), t.table.peers.as_deref()), ("p/t", "/t", Some("p")));
    assert_eq!((t.table.key_type.as_str(), t.table.key_len, t.table.size), ("string", Some(8), 1024));
    assert_eq!(t.table.store_fields, ["gpc0", "http_req_cnt"]);
    assert_eq!((u.name.as_str(), u.wire_name()), ("p/a/b", "/a/b"));
    // A `stick` rule finds it too, and has it store the server.
    let c = config("peers p\n peer A 127.0.0.1:21001\n table t type ip size 1k\nbackend b\n stick on src table p/t\n");
    assert_eq!(c.section_tables[0].table.store_fields, ["server_id"]);
}

/// The table stays, and is shared with nobody.
#[test]
fn a_table_outlives_its_section() {
    for section in ["peers p\n peer B 127.0.0.1:21002\n", "peers p\n", "peers p\n disabled\n peer A 127.0.0.1:21001\n"] {
        let c = config(&format!("{section} table t type ip size 1k\n{RULE}"));
        c.check_references().expect("the rule finds it");
        assert!(c.peers.is_empty());
        assert_eq!((c.section_tables.len(), &c.section_tables[0].table.peers), (1, &None));
    }
}

#[test]
fn what_haproxy_refuses_of_a_table() {
    let a = "peers p\n peer A 127.0.0.1:21001\n";
    for (line, why) in [
        ("table", "table: missing size."),
        ("table t", "table: missing size."),
        ("table t type ip", "table: missing size."),
        ("table t size 10", "table: missing type."),
        ("table t type foo size 1k", "table: unknown type 'foo'."),
        ("table type string size 1k", "table: unknown argument 'string'."),
        ("table t type ip size 1k peers p", "table: unknown argument 'peers'."),
        ("table t type ip size", "table: missing argument after 'size'."),
        ("table t type ip size 1k expire 99d", "table: timer overflow in argument <99d> to <expire>"),
        ("table t type ip size 1k store foo", "table: unknown store option 'foo'."),
        ("table t type ip size 1\n table t type ip size 1", "stick-table name 't' conflicts with table declared in peers 'p' at {file}:5."),
    ] {
        refused(&format!("{a} {line}\n"), why);
    }
    // By its short name it is not found.
    let c = config(&format!("{a} table t type ip size 1k\n{}", RULE.replace("p/t", "t")));
    let e = c.check_references().expect_err("no such table");
    assert!(e.to_string().contains("Proxy 'f': unable to find table 't' referenced by track-sc0."), "{e}");
}

/// `HAProxy` takes these: refused by name, not dropped.
#[test]
fn what_alcyon_does_not_do() {
    let a = "peers p\n peer A 127.0.0.1:21001\n";
    for line in ["default-server ssl", "default-bind ssl", "log global"] {
        let word = line.split(' ').next().unwrap_or("");
        refused(&format!("{a} {line}\n"), &format!("'{word}' in a 'peers' section is not supported by Alcyon"));
    }
    refused(&format!("{a} peer B 127.0.0.1:21002 ssl\n"), "'ssl' is not supported by Alcyon for a peer");
    refused(&format!("{a} peer B 127.0.0.1:99999\n"), "'server A/B' : invalid port '99999'");
    refused(&format!("{a} peer B unix@/tmp/b\n"), "only a TCP address is supported by Alcyon for a peer");
    refused("peers p\n peer A unix@/tmp/a\n", "only a TCP address is supported by Alcyon in a 'peers' section");
    refused("peers p\n bind 127.0.0.1:21001 ssl\n server A\n", "'ssl' is not supported by Alcyon in a 'peers' section");
}

#[test]
fn the_local_peer_has_the_name_of_the_keyword_wherever_it_is() {
    // The variable follows it, in the lines above it too (the binary sets it beforehand).
    let c = parse_config(&format!("peers p\n peer \"${{HAPROXY_LOCALPEER-host}}\" 127.0.0.1:21001\nglobal\n localpeer Z\n{TABLE}")).expect("loads");
    assert_eq!(c.peers[0].local, "Z");
    // Not kept for the next configuration: the host's name is not Z.
    let c = parse_config("peers p\n peer Z 127.0.0.1:21001\n").expect("loads");
    assert!(c.peers.is_empty());
    for (line, why) in [("localpeer", "'localpeer' expects a name as an argument."), ("localpeer a b", "'localpeer' cannot handle unexpected argument 'b'.")] {
        let e = parse_config(&format!("global\n {line}\n")).expect_err(line);
        assert!(e.to_string().contains(why), "{e}");
    }
}

#[test]
fn updates_at_once() {
    let with = |v: &str| parse_config(&format!("global\n tune.peers.max-updates-at-once {v}\n"));
    assert_eq!(with("10").expect("loads").global.and_then(|g| g.peers_updates_at_once), Some(10));
    for v in ["", "0", "-3", "x"] {
        let e = with(v).expect_err(v);
        assert!(e.to_string().contains("'tune.peers.max-updates-at-once' expects an integer argument greater than 0."), "{e}");
    }
    assert!(with("10 20").expect_err("two").to_string().contains("cannot handle unexpected argument '20'."));
}
