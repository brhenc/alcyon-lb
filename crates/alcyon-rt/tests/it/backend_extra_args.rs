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
