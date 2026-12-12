// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and the HAProxy contributors. See the
// `LICENSE` file in the repository for the full text.

//! `option prefer-last-server` and `max-keep-alive-queue <n>` reach the backend's, the
//! `listen` section's and the `defaults`' configuration (KAQUEUE). `HAProxy` stores `n + 1`
//! (`proxy_parse_max_ka_queue`, `src/proxy.c`), parsed by `strtol` with base 0.

use alcyon_config::{parse_str, Config};

fn load(text: &str) -> Result<Config, String> {
    parse_str(text).map_err(|e| e.to_string())
}

fn be_limit(line: &str) -> Option<i32> {
    let c = load(&format!("defaults\n  mode http\nfrontend f\n  bind 127.0.0.1:1\n  default_backend b\nbackend b\n  {line}\n  server s 127.0.0.1:2\n")).expect("loads");
    c.backends[0].max_keep_alive_queue
}

#[test]
fn stored_as_n_plus_one() {
    assert_eq!(be_limit("max-keep-alive-queue 5"), Some(6));
    assert_eq!(be_limit("max-keep-alive-queue -1"), Some(0));
    assert_eq!(be_limit("max-keep-alive-queue 0"), Some(1));
    assert_eq!(be_limit("max-keep-alive-queue +3"), Some(4));
    assert_eq!(be_limit("max-keep-alive-queue -5"), Some(-4));
}

#[test]
fn strtol_base_zero() {
    assert_eq!(be_limit("max-keep-alive-queue 0x10"), Some(17));
    assert_eq!(be_limit("max-keep-alive-queue 010"), Some(9));
}

#[test]
fn refused_texts() {
    let e = load("backend b\n  max-keep-alive-queue\n").unwrap_err();
    assert!(e.contains("expects expects an integer value (or -1 to disable)"), "{e}");
    let e = load("backend b\n  max-keep-alive-queue 0xg\n").unwrap_err();
    assert!(e.contains("unexpected character 'x' in integer value '0xg'"), "{e}");
}

#[test]
fn defaults_and_listen_reach_the_section() {
    let c = load("defaults\n  mode http\n  option prefer-last-server\n  max-keep-alive-queue 2\nbackend b\n  server s 127.0.0.1:2\nbackend n\n  no option prefer-last-server\n  server s 127.0.0.1:2\nlisten l\n  bind 127.0.0.1:1\n  server s 127.0.0.1:2\n").expect("loads");
    assert!(c.backends[0].prefer_last_server);
    assert_eq!(c.backends[0].max_keep_alive_queue, Some(3));
    assert!(!c.backends[1].prefer_last_server);
    assert!(c.listens[0].prefer_last_server);
    assert_eq!(c.listens[0].max_keep_alive_queue, Some(3));
    let c = load("defaults\n  mode http\n  option prefer-last-server\n  no option prefer-last-server\nbackend b\n  server s 127.0.0.1:2\nlisten l\n  bind 127.0.0.1:1\n  option prefer-last-server\n  max-keep-alive-queue 4\n  server s 127.0.0.1:2\nlisten m\n  bind 127.0.0.1:3\n  option prefer-last-server\n  no option prefer-last-server\n  server s 127.0.0.1:2\n").expect("loads");
    assert!(!c.backends[0].prefer_last_server);
    assert!(c.listens[0].prefer_last_server);
    assert_eq!(c.listens[0].max_keep_alive_queue, Some(5));
    assert!(!c.listens[1].prefer_last_server);
}
