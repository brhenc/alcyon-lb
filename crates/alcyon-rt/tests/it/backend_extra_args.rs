// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! Extra words on a `backend`/`frontend`/`listen` header line. Oracle-switchable via
//! `T281_ORACLE=/path/to/haproxy`.

use std::process::Command;

/// Run `-c -f` on `body` and return the `[ALERT]` lines (file path replaced by `cfg`).
fn alerts(name: &str, body: &str) -> Vec<String> {
    let cfg = std::env::temp_dir().join(format!("alcyon-extra-{name}-{}.cfg", std::process::id()));
    std::fs::write(&cfg, body).unwrap();
    let bin = std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string());
    let out = Command::new(bin).args(["-c", "-f"]).arg(&cfg).output().unwrap();
    let _ = std::fs::remove_file(&cfg);
    let err = String::from_utf8_lossy(&out.stderr).replace(cfg.to_str().unwrap(), "cfg");
    err.lines()
        .filter_map(|l| l.strip_prefix("[ALERT]")?.split_once(") : "))
        .map(|(_, t)| t.to_string())
        .collect()
}

fn rc(name: &str, body: &str) -> i32 {
    let cfg = std::env::temp_dir().join(format!("alcyon-extra-{name}-{}.cfg", std::process::id()));
    std::fs::write(&cfg, body).unwrap();
    let bin = std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string());
    let out = Command::new(bin).args(["-c", "-f"]).arg(&cfg).output().unwrap();
    let _ = std::fs::remove_file(&cfg);
    out.status.code().unwrap()
}

#[test]
fn backend_extra_word_names_the_extra_word() {
    let a = alerts("backend", "backend b extra\n");
    assert_eq!(
        a,
        [
            "config : parsing [cfg:1] : 'backend' cannot handle unexpected argument 'extra'.",
            "config : Error(s) found in configuration file : cfg",
            "config : Fatal errors found in configuration.",
        ]
    );
}

#[test]
fn backend_two_extra_words_names_the_first() {
    let a = alerts("backend2", "backend b extra1 extra2\n");
    assert_eq!(
        a,
        [
            "config : parsing [cfg:1] : 'backend' cannot handle unexpected argument 'extra1'.",
            "config : Error(s) found in configuration file : cfg",
            "config : Fatal errors found in configuration.",
        ]
    );
}

#[test]
fn frontend_extra_word_gets_the_bind_message_with_period() {
    let a = alerts("frontend", "frontend f extra\n");
    assert_eq!(
        a,
        [
            "config : parsing [cfg:1] : please use the 'bind' keyword for listening addresses.",
            "config : Error(s) found in configuration file : cfg",
            "config : Fatal errors found in configuration.",
        ]
    );
}

#[test]
fn listen_extra_word_gets_the_bind_message_with_period() {
    let a = alerts("listen", "listen l 127.0.0.1:8080 extra\n");
    assert_eq!(
        a,
        [
            "config : parsing [cfg:1] : please use the 'bind' keyword for listening addresses.",
            "config : Error(s) found in configuration file : cfg",
            "config : Fatal errors found in configuration.",
        ]
    );
}

#[test]
fn defaults_extra_word_is_accepted() {
    let cfg = "defaults d extra\nlisten l\nbind 127.0.0.1:8080\n";
    assert_eq!(rc("defaults", cfg), 0);
}

#[test]
fn valid_headers_are_accepted() {
    for body in [
        "listen l\nbind 127.0.0.1:8080\nbackend b\n",
        "listen l\nbind 127.0.0.1:8080\nfrontend f\n",
        "listen l\nbind 127.0.0.1:8080\nlisten l2\nbind 127.0.0.1:8081\n",
        "defaults d\nlisten l\nbind 127.0.0.1:8080\nbackend b from d\n",
    ] {
        assert_eq!(rc("valid", body), 0);
    }
}

/// Every header line HAProxy 3.6-dev1 judges by its words alone, and its alerts for it (none: the
/// line is accepted).
#[test]
fn header_lines_get_haproxys_verdict_and_words() {
    const HEAD: &str = "defaults d\n timeout client 1s\n timeout server 1s\n timeout connect 1s\n\
                        defaults d!x\n timeout client 1s\n timeout server 1s\n timeout connect 1s\n";
    // A listener, so that a file with nothing else wrong in it loads.
    const TAIL: &str = "\nlisten last from d\n bind 127.0.0.1:39184\n";
    let bind = "please use the 'bind' keyword for listening addresses.";
    let bad = |kind: &str, name: &str| format!("character '!' is not permitted in '{kind}' name '{name}'.");
    let extra = |kind: &str, word: &str| format!("'{kind}' cannot handle unexpected argument '{word}'.");
    let missing = |what: &str| format!("defaults section '' not found for {what}.");
    let id = |kind: &str| format!("'{kind}' expects an <id> argument");
    let mut wrong = Vec::new();
    for (line, want) in [
        ("backend b from", vec![extra("backend", "from")]),
        ("backend b from d", vec![]),
        ("backend b from d extra", vec![extra("backend", "extra")]),
        ("backend b extra from d", vec![extra("backend", "extra")]),
        ("frontend f from", vec![bind.to_string()]),
        ("frontend f from d extra", vec![extra("frontend", "extra")]),
        ("frontend f extra from d", vec![bind.to_string()]),
        ("listen l from", vec![bind.to_string()]),
        ("listen l from d extra", vec![extra("listen", "extra")]),
        ("backend", vec![id("backend")]),
        ("frontend", vec![id("frontend")]),
        ("listen", vec![id("listen")]),
        ("backend b!x from d", vec![bad("backend", "b!x")]),
        ("frontend f!x from d", vec![bad("frontend", "f!x")]),
        ("listen l!x from d", vec![bad("listen", "l!x")]),
        ("backend b!x extra", vec![bad("backend", "b!x"), extra("backend", "extra")]),
        ("frontend f!x extra", vec![bad("frontend", "f!x"), bind.to_string()]),
        ("backend a.b:c_d-1 from d", vec![]),
        // A name that is `from`.
        ("backend from from d", vec![]),
        ("listen from from d", vec![]),
        ("defaults from", vec![]),
        ("defaults from from d", vec![]),
        ("defaults from d", vec![]),
        ("defaults from d extra", vec![]),
        // Words after a `defaults` name are not read, but a `from` there needs its section.
        ("defaults e extra from d", vec![]),
        ("defaults e from", vec![missing("defaults 'e'")]),
        ("defaults from nope", vec!["defaults section 'nope' not found for defaults ''.".to_string()]),
        ("defaults e!x", vec![]),
        ("defaults d from d", vec!["defaults section 'd' not found for defaults 'd'.".to_string()]),
        ("listen l from nope", vec!["defaults section 'nope' not found for proxy 'l'.".to_string()]),
        ("backend b!x from nope", vec![bad("backend", "b!x"), "defaults section 'nope' not found for backend 'b!x'.".to_string()]),
        (
            "backend b from d!x",
            vec!["character '!' is not permitted in defaults section name 'd!x' when designated by its name (section found at cfg:5).".to_string()],
        ),
    ] {
        // HAProxy stops at these two at once, without its last line.
        let aborts = want.iter().any(|t| t.contains("expects an <id>") || t.contains(" not found for "));
        let mut want: Vec<_> = want.into_iter().map(|t| format!("config : parsing [cfg:9] : {t}")).collect();
        if !want.is_empty() {
            want.push("config : Error(s) found in configuration file : cfg".to_string());
        }
        if !want.is_empty() && !aborts {
            want.push("config : Fatal errors found in configuration.".to_string());
        }
        let got = alerts("table", &format!("{HEAD}{line}{TAIL}"));
        if got != want {
            wrong.push(format!("{line:?}:\n  got  {got:?}\n  want {want:?}"));
        }
    }
    assert!(wrong.is_empty(), "{} wrong:\n{}", wrong.len(), wrong.join("\n"));
}
