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
    refused(&format!("{a}{a}"), "peers section 'p' has the same name as another peers section declared at {at:3}.");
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
    assert_eq!(c.section_tables[0].table.store_fields, ["server_id", "server_key"]);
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
const PAIR: &str = " bind 127.0.0.1:21001\n server A\n server B 127.0.0.1:21002";

#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "keywords or limits only Linux has")]
fn the_options_of_the_lines_reach_the_section() {
    let one = |text: &str| {
        let c = config(&format!("peers p\n{text}\n{TABLE}"));
        assert!(warnings(&c).is_empty(), "{:?}", warnings(&c));
        c.peers[0].clone()
    };
    let plain = one(PAIR);
    assert!(!plain.accept_proxy && plain.sock == alcyon_config::ast::SocketTuning::default() && plain.remotes[0].connect.source.is_none());
    // `default-bind` adds to the one listener there is, before its line or after it.
    let bind = "accept-proxy backlog 9 mss 1000 tcp-ut 3s v4v6";
    for text in [
        PAIR.replace(":21001", &format!(":21001 {bind}")),
        format!(" default-bind {bind}\n{PAIR}"),
        format!("{PAIR}\n default-bind {bind}"),
        format!(" default-bind mss 9\n default-bind accept-proxy\n{}", PAIR.replace(":21001", ":21001 backlog 9 mss 1000 tcp-ut 3s v4v6")),
        format!(" default-bind {bind}\n peer A 127.0.0.1:21001\n peer B 127.0.0.1:21002"),
    ] {
        let p = one(&text);
        let sock = (p.sock.backlog, p.sock.mss, p.sock.tcp_user_timeout.map(|d| d.as_secs()), p.sock.v6only);
        assert_eq!((p.accept_proxy, sock), (true, (Some(9), Some(1000), Some(3), Some(false))), "{text}");
        assert_eq!(p.listen.to_string(), "127.0.0.1:21001");
    }
    let server = "source 127.0.0.3:7 tcp-ut 3s cc reno tfo tcp-md5sig k";
    let p = one(&format!("{PAIR} {server}\n server C 127.0.0.1:21003"));
    let all = |p: &alcyon_config::ast::Peer| {
        let p = &p.connect;
        (p.source.map(|s| s.to_string()), p.tcp_ut, p.cc.clone(), p.tfo, p.md5sig.clone())
    };
    assert_eq!(all(&p.remotes[0]), (Some("127.0.0.3:7".into()), Some(3000), Some("reno".into()), true, Some("k".into())));
    assert_eq!(all(&p.remotes[1]), (None, None, None, false, None));
    // Of the lines after it only.
    let p = one(&format!("{PAIR}\n default-server source 127.0.0.4 cc reno\n server C 127.0.0.1:21003\n server D 127.0.0.1:21004 source 127.0.0.5"));
    let sources: Vec<_> = p.remotes.iter().map(|r| r.connect.source.map(|s| s.to_string())).collect();
    assert_eq!(sources, [None, Some("127.0.0.4:0".to_string()), Some("127.0.0.5:0".to_string())]);
    // The local one is connected to by the process it takes over from.
    assert_eq!(one(&PAIR.replace("server A", "server A source 127.0.0.6")).local_connect.source.map(|s| s.to_string()), Some("127.0.0.6:0".to_string()));
    assert_eq!((p.remotes[0].connect.cc.as_deref(), p.remotes[2].connect.cc.as_deref()), (None, Some("reno")));
}

#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "keywords or limits only Linux has")]
fn an_option_without_effect_is_said() {
    let said = |text: &str| {
        let c = config(&format!("peers p\n{text}\n{TABLE}"));
        assert_eq!(c.peers.len(), 1);
        warnings(&c).iter().map(ToString::to_string).collect::<Vec<_>>()
    };
    let on_bind = said(&PAIR.replace(":21001", ":21001 name x nice 3 maxconn 9 accept-proxy"));
    assert_eq!(on_bind, ["name", "nice", "maxconn"].map(|w| format!("'bind 127.0.0.1:21001' : '{w}' has no effect in a 'peers' section.")));
    assert_eq!(said(&format!(" default-bind id 7\n{PAIR}")), ["'default-bind id' : 'id' has no effect in a 'peers' section."]);
    assert_eq!(said(&format!("{PAIR} cookie x observe layer4")), ["cookie", "observe"].map(|w| format!("'server B' : '{w}' has no effect on a peer.")));
    assert_eq!(said(&format!(" shards 3\n default-server weight 3 shard 2\n{PAIR}")), ["weight", "shard"].map(|w| format!("'default-server' : '{w}' has no effect on a peer.")));
    // HAProxy's words, for each server that has it.
    let ignored = |n: &str| format!("'server {n}' : init_addr, resolvers, check and agent are ignored for peers.");
    let proxy = "'send-proxy*' server option is unsupported there, ignoring it";
    assert_eq!(said(&format!("{PAIR} init-addr last")), [ignored("B")]);
    assert_eq!(said(&format!(" default-server check\n{PAIR}")), [ignored("A"), ignored("B")]);
    assert_eq!(said(&format!(" default-server send-proxy\n{PAIR}")), [proxy, proxy]);
    assert_eq!(said(&format!("{PAIR} send-proxy-v2 proxy-v2-options crc32c")), [proxy]);
    // Nothing is logged there, on either side.
    let log = "'log' has no effect in a 'peers' section: nothing is logged there.";
    assert_eq!(said(&format!(" log 127.0.0.1:514 local0\n{PAIR}")), [log]);
    assert_eq!(said(&format!(" log global\n no log\n{PAIR}")), [log]);
    for text in [" default-bind accept-proxy", " default-server tfo", " log global"] {
        let c = parse_config(&format!("peers p\n{text}\n")).expect("loads");
        assert!(warnings(&c).last().expect("a warning").starts_with("Removing incomplete section 'peers p'"));
    }
}

#[test]
fn what_is_refused_of_an_option() {
    let bind = |w: &str| PAIR.replace(":21001", &format!(":21001 {w}"));
    for (text, why) in [
        (bind("foo"), "'bind 127.0.0.1:21001' in section 'peers': unknown keyword 'foo'"),
        (bind("mss"), "'bind 127.0.0.1:21001' in section 'peers' : 'mss' : "),
        (format!(" default-bind foo\n{PAIR}"), "'default-bind foo' in section 'peers': unknown keyword 'foo'"),
        (format!(" default-server foo\n{PAIR}"), "unknown keyword 'foo'. Hint: no address was expected for this server."),
        (format!("{PAIR} foo"), "'server A/B' : unknown keyword 'foo'"),
        (format!("{PAIR} inter"), "'server A/B' : 'inter' expects a delay as argument."),
        (" peer A 127.0.0.1:21001 accept-proxy".to_string(), "'server A/A' : unknown keyword 'accept-proxy'"),
        (format!(" log\n{PAIR}"), "log : expects <address> and <facility> or global as arguments"),
        (format!(" log 127.0.0.1:514 nowhere\n{PAIR}"), "nowhere"),
    ] {
        refused(&format!("peers p\n{text}\n"), why);
    }
}

#[test]
fn what_alcyon_does_not_do() {
    let a = "peers p\n peer A 127.0.0.1:21001\n";
    for word in ["accept-proxy-v2", "accept-netscaler-cip 5"] {
        let name = word.split(' ').next().expect("a word");
        refused(&format!("peers p\n bind 127.0.0.1:21001 {word}\n server A\n"), &format!("'{name}' is not supported by Alcyon in a 'peers' section"));
    }
    refused(&format!("{a} peer B 127.0.0.1:21002 socks4 127.0.0.1:1\n"), "'socks4' is not supported by Alcyon in a 'peers' section");
    refused(&format!("{a} peer B 127.0.0.1:21002 source 127.0.0.1:7-9\n"), "a range of ports for 'source' is not supported by Alcyon for a peer");
    refused(&format!("{a} peer B 127.0.0.1:21002 source 0.0.0.0 interface lo\n"), "'interface' is not supported");
    refused(&format!("{a} peer B 127.0.0.1:99999\n"), "'server A/B' : invalid port '99999'");
    refused(&format!("{a} peer B unix@/tmp/b\n"), "only a TCP address is supported by Alcyon for a peer");
    refused("peers p\n peer A unix@/tmp/a\n", "only a TCP address is supported by Alcyon in a 'peers' section");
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

#[test]
fn lanes() {
    let with = |v: &str| parse_config(&format!("global\n tune.alcyon.peers-lanes {v}\n"));
    assert_eq!(with("8").expect("loads").global.and_then(|g| g.peers_lanes), Some(8));
    for v in ["", "0", "33", "x"] {
        let e = with(v).expect_err(v);
        assert!(e.to_string().contains("'tune.alcyon.peers-lanes' expects an integer from 1 to 32."), "{e}");
    }
    assert!(with("2 3").expect_err("two").to_string().contains("cannot handle unexpected argument '3'."));
}

#[test]
fn the_tls_of_the_lines_reaches_the_section() {
    let head = "global\n localpeer A\n crt-base /certs\n ca-base /cas\n ssl-default-bind-options ssl-min-ver TLSv1.3\n ssl-default-server-options ssl-min-ver TLSv1.3\n";
    let c = parse_config(&format!(
        "{head}peers p\n default-bind ssl\n default-server ssl ca-file ca.pem\n bind 127.0.0.1:21001 crt a.pem\n server A\n \
         server B 127.0.0.1:21002 sni str(b.test) crt c.pem\n server C 127.0.0.1:21003 no-ssl\n"
    ))
    .expect("loads");
    let p = &c.peers[0];
    let bind = p.tls.as_ref().expect("tls");
    assert_eq!(bind.crt, ["/certs/a.pem"]);
    assert_eq!(bind.min_ver, Some(alcyon_config::TlsVersion::Tls13));
    let local = p.local_connect.tls.as_ref().expect("tls");
    assert_eq!(local.ssl.as_ref().and_then(|s| s.ca_file.as_deref()), Some("/cas/ca.pem"));
    let b = p.remotes[0].connect.tls.as_ref().and_then(|s| s.ssl.as_deref()).expect("tls");
    assert_eq!((b.sni.as_deref(), b.crt.as_deref(), b.min_ver), (Some("str(b.test)"), Some("/certs/c.pem"), Some(alcyon_config::TlsVersion::Tls13)));
    assert_eq!(p.remotes[1].connect.tls, None);
    // What only TLS reads says nothing without it.
    let c = parse_config("global\n localpeer A\npeers p\n bind 127.0.0.1:21001 crt a.pem\n server A\n server B 127.0.0.1:21002 verify none\n").expect("loads");
    assert_eq!((&c.peers[0].tls, &c.peers[0].remotes[0].connect.tls), (&None, &None));
}

#[test]
fn what_is_wrong_with_the_tls_of_a_section() {
    let (bind, server) = ("bind 127.0.0.1:21001 ssl crt a.pem", "server A ssl verify none");
    for (lines, why) in [
        (format!("bind 127.0.0.1:21001 ssl\n {server}"), "Proxy 'A': no SSL certificate specified for bind '127.0.0.1:21001' at {at}"),
        (format!("{bind} verify required\n {server}"), "Proxy 'A': verify is enabled but no CA file specified for bind '127.0.0.1:21001' at {at}"),
        (format!("{bind}\n server A ssl"), "verify is enabled by default but no CA file specified."),
        (format!("{bind}\n {server}\n server B 127.0.0.1:21002 ssl verify required"), "verify is enabled by default but no CA file specified."),
    ] {
        refused(&format!("peers p\n {lines}\n"), why);
    }
    // `ssl-server-verify none` is for them too.
    let c = parse_config(&format!("global\n localpeer A\n ssl-server-verify none\npeers p\n {bind}\n server A ssl\n")).expect("loads");
    assert_eq!(c.peers[0].local_connect.tls.as_ref().and_then(|s| s.ssl.as_ref()).and_then(|s| s.verify), Some(alcyon_config::SslVerify::None));
}

#[test]
fn a_local_peer_in_tls_on_one_side_only_is_said() {
    for (bind, server, listener, client) in [(" ssl crt a.pem", "", "SSL", "non-SSL"), ("", " ssl verify none", "non-SSL", "SSL")] {
        let c = config(&format!("peers p\n bind 127.0.0.1:21001{bind}\n server A{server}\n{TABLE}"));
        let line = c.peers[0].line + 1;
        assert_eq!(warnings(&c), [format!("Peers section 'A': local peer have a {listener} listener and a {client} server configured at line {{file}}:{line}.")]);
    }
}

const DNS: &str = "resolvers dns\n nameserver a 127.0.0.1:53\n";

/// Alcyon only (T684): with `resolvers` the name is looked up all the time, and need not be known yet.
#[test]
fn resolvers_have_a_peer_follow_its_name() {
    let one = |options: &str| {
        let text = format!("{DNS}peers p\n peer A 127.0.0.1:21001\n peer B nosuch.invalid:21002 {options}\n{TABLE}");
        let c = config(&text);
        let said: Vec<String> = warnings(&c).iter().map(ToString::to_string).collect();
        (c.peers[0].remotes[0].clone(), said)
    };
    let waits = "{at} : 'peer B' : could not resolve address 'nosuch.invalid', waiting for 'resolvers'.";
    let (b, said) = one("resolvers dns");
    let name = b.follow.expect("a name");
    assert_eq!((&*name.fqdn, name.resolvers.as_deref(), name.unresolved, b.addr.port()), ("nosuch.invalid", Some("dns"), true, 21002));
    assert_eq!(said, [waits]);
    let (b, said) = one("resolvers dns init-addr none resolve-prefer ipv4 resolve-net 10.0.0.0/8 resolve-opts allow-dup-ip");
    let name = b.follow.expect("a name");
    assert!(name.unresolved && name.resolve.prefer_ipv4 && name.resolve.allow_dup_ip && name.resolve.nets.len() == 1);
    assert!(said.is_empty(), "{said:?}");
    let (b, said) = one("resolvers dns init-addr last,libc,127.0.0.9 resolve-opts ignore-weight check");
    assert_eq!((b.addr.to_string().as_str(), b.follow.map(|n| n.unresolved)), ("127.0.0.9:21002", Some(false)));
    assert_eq!(said, [
        "'peer B' : 'init-addr last' has no effect on a peer.",
        "'peer B' : 'resolve-opts ignore-weight' has no effect on a peer.",
        "'peer B' : check and agent are ignored for peers.",
        "{at} : 'peer B' : could not resolve address 'nosuch.invalid', falling back to configured address.",
    ]);
}

#[test]
fn a_default_server_has_all_peers_follow_their_names() {
    let load = |default: &str, b: &str| config(&format!("{DNS}peers p\n default-server {default}\n peer A 127.0.0.1:21001\n peer B {b}\n{TABLE}"));
    let c = load("resolvers dns resolve-prefer ipv4 init-addr none", "localhost:21002");
    let name = c.peers[0].remotes[0].follow.as_ref().expect("a name");
    assert!(name.resolve.prefer_ipv4 && name.unresolved && c.proxy_warnings.is_empty());
    let c = load("resolve-prefer ipv4", "localhost:21002 resolvers dns");
    let b = &c.peers[0].remotes[0];
    assert!(b.follow.as_ref().is_some_and(|n| n.resolve.prefer_ipv4 && !n.unresolved) && b.addr.ip().is_loopback());
    assert_eq!(warnings(&c), Vec::<&str>::new());
    // There is no name to follow.
    let ignored = "'peer B' : init_addr, resolvers, check and agent are ignored for peers.";
    let c = load("resolvers dns resolve-prefer ipv4", "127.0.0.1:21002");
    assert!(c.peers[0].remotes[0].follow.is_none());
    assert_eq!(warnings(&c), ["'default-server' : 'resolve-prefer' has no effect on a peer.", ignored]);
    let c = load("weight 1", "localhost:21002 resolve-prefer ipv4");
    assert_eq!(warnings(&c), ["'default-server' : 'weight' has no effect on a peer.", "'peer B' : 'resolve-prefer' has no effect on a peer."]);
    // The local peer listens at its address.
    let c = config(&format!("{DNS}peers p\n default-server resolvers dns\n peer A 127.0.0.1:21001 init-addr none\n{TABLE}"));
    assert_eq!(warnings(&c), [ignored.replace('B', "A")]);
}

#[test]
fn what_is_refused_of_a_name_to_follow() {
    for (b, why) in [
        ("b.test:21002 resolvers nowhere", "peers 'p', peer 'B': unable to find required resolvers 'nowhere'"),
        ("_peers._tcp.b.test:21002 resolvers dns", "'peer B' : 'resolvers' : the SRV name '_peers._tcp.b.test' is not supported by Alcyon"),
        ("nosuch.invalid:21002 resolvers dns init-addr libc", "'peer B' : could not resolve address 'nosuch.invalid'."),
        ("b.test:21002 resolvers dns resolve-prefer ipv5", "'resolve-prefer' expects either ipv4 or ipv6 as argument"),
        ("b.test:21002 resolvers dns init-addr soon", "unknown init-addr method 'soon'"),
        ("b.test:21002 resolvers", "'resolvers' expects <resolvers_id> as argument."),
    ] {
        refused(&format!("{DNS}peers p\n peer A 127.0.0.1:21001\n peer B {b}\n"), why);
    }
}

/// Alcyon only (T684): the section of all pods of a service, each of which leaves itself out.
#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "keywords or limits only Linux has")]
fn a_template_has_dns_name_the_peers() {
    let load = |lines: &str| config(&format!("{DNS}peers p\n{lines}\n{TABLE}"));
    let open = "'peer-template _p._tcp.test' : without 'ssl' and 'verify required' whoever can change the answers of the nameserver is sent the tables.";
    let c = load(" bind 127.0.0.1:21001\n peer-template 8 _p._tcp.test resolvers dns resolve-prefer ipv4 tcp-ut 3s\n server X 127.0.0.1:21002");
    let p = &c.peers[0];
    let t = p.template.as_ref().expect("a template");
    assert_eq!((t.max, &*t.name.fqdn, t.name.resolvers.as_deref(), t.connect.tcp_ut), (8, "_p._tcp.test", Some("dns"), Some(3000)));
    assert!(t.name.resolve.prefer_ipv4 && p.remotes.len() == 1);
    assert!(c.backends[0].stick_table.as_ref().is_some_and(|t| t.peers.is_some()));
    assert_eq!(warnings(&c), [open]);
    // `resolvers` may come from a `default-server`; what does nothing is said.
    let c = load(" bind 127.0.0.1:21001\n default-server resolvers dns\n peer-template 1 _p._tcp.test init-addr none");
    assert_eq!(warnings(&c), ["'peer-template _p._tcp.test' : 'init-addr' has no effect on a peer.", open]);
}

#[test]
fn what_a_template_cannot_be() {
    let refused = |lines: &str, why: &str| {
        let e = alcyon_config::parse_str(&format!("{DNS}peers p\n{lines}\n{TABLE}")).expect_err(lines).to_string();
        assert!(e.contains(why), "{lines}: {e}");
    };
    let bound = |line: &str, why: &str| refused(&format!(" bind 127.0.0.1:21001\n {line}"), why);
    bound("peer-template 8 _p._tcp.test", "needs 'resolvers <id>'");
    bound("peer-template 8", "expects <max> <name>");
    for max in ["0", "65", "x", "-1", "8x"] {
        bound(&format!("peer-template {max} _p._tcp.test resolvers dns"), "from 1 to 64");
    }
    bound("peer-template 8 p.test:1024 resolvers dns", "is not the name of SRV records");
    bound("peer-template 8 _p._tcp.test:1024 resolvers dns", "is not the name of SRV records");
    bound("peer-template 8 _p._tcp.test resolvers dns shard 1", "'shard' is not possible");
    bound("peer-template 8 _p._tcp.test resolvers other", "unable to find required resolvers 'other'");
    bound("peer-template 8 _p._tcp.test resolvers dns\n peer-template 8 _q._tcp.test resolvers dns", "there is one already");
    refused(" peer A 127.0.0.1:21001\n peer-template 8 _p._tcp.test resolvers dns", "needs a 'bind' line");
    refused(" peer-template 8 _p._tcp.test resolvers dns", "needs a 'bind' line");
}
