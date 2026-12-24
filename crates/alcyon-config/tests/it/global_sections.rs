// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! Several `global` sections are one (T146 item 2). HAProxy reads every `global` section
//! into the same `global` struct: a keyword in a later one adds to what an earlier one
//! set, a second `stats socket` is a second socket, and a scalar keyword set twice keeps
//! the last value. Alcyon used to start a fresh section at each `global` and keep only the
//! last. `alcyon-rt` `tests/global_sections.rs` drives both sockets.

use alcyon_config::parse_str;

const TWO: &str = "global\n  nbthread 2\n  stats socket /tmp/a.sock mode 600 level admin\n\
                   global\n  maxconn 100\n  stats socket /tmp/b.sock level operator\n";

#[test]
fn the_keywords_of_every_global_section_are_kept() {
    let g = parse_str(TWO).expect("parse").global.expect("global");
    assert_eq!(g.nbthread, Some(2), "set by the first section");
    assert_eq!(g.maxconn, Some(100), "set by the second");
}

#[test]
fn every_stats_socket_is_kept_with_its_own_options() {
    let g = parse_str(TWO).expect("parse").global.expect("global");
    assert_eq!(g.stats_socket.as_deref(), Some("/tmp/a.sock"));
    assert_eq!(g.stats_socket_mode, Some(0o600));
    assert_eq!(g.stats_socket_level.as_deref(), Some("admin"));
    assert_eq!(g.extra_stats_sockets.len(), 1);
    let b = &g.extra_stats_sockets[0];
    assert_eq!((b.path.as_str(), b.mode, b.level.as_deref()), ("/tmp/b.sock", None, Some("operator")));
}

#[test]
fn a_scalar_set_twice_keeps_the_last_value() {
    let g = parse_str("global\n  maxconn 10\nglobal\n  maxconn 20\n").expect("parse").global.expect("global");
    assert_eq!(g.maxconn, Some(20));
}

#[test]
fn two_stats_sockets_in_one_section_are_two_sockets() {
    let g = parse_str("global\n  stats socket /tmp/a.sock\n  stats socket /tmp/b.sock level admin\n")
        .expect("parse")
        .global
        .expect("global");
    assert_eq!(g.stats_socket.as_deref(), Some("/tmp/a.sock"));
    assert_eq!(g.extra_stats_sockets.len(), 1);
    assert_eq!(g.extra_stats_sockets[0].path, "/tmp/b.sock");
    assert_eq!(g.extra_stats_sockets[0].level.as_deref(), Some("admin"));
}

// `fd-hard-limit` and `ulimit-n` (global) each take one integer argument and may be set once
// (`cfg_parse_global_limits`, src/cfgparse-global.c). They reach the data path through the
// file-descriptor limit and the automatic `maxconn` at start (see the `alcyon-rt`
// `fd_limits` tests).

#[test]
fn fd_hard_limit_and_ulimit_n_parse_to_the_ast() {
    let g = parse_str("global\n  fd-hard-limit 2048\n  ulimit-n 4096\n")
        .expect("parse")
        .global
        .expect("global");
    assert_eq!(g.fd_hard_limit, Some(2048));
    assert_eq!(g.rlimit_nofile, Some(4096));
}

#[test]
fn fd_hard_limit_and_ulimit_n_syntax_errors_are_haproxys() {
    let refusal = |cfg: &str| match parse_str(cfg) {
        Ok(_) => panic!("accepted:\n{cfg}"),
        Err(e) => e.message,
    };
    assert_eq!(refusal("global\n  fd-hard-limit\n"), "'fd-hard-limit' expects an integer argument.");
    assert_eq!(refusal("global\n  ulimit-n\n"), "'ulimit-n' expects an integer argument.");
    assert_eq!(
        refusal("global\n  fd-hard-limit 100 x\n"),
        "'fd-hard-limit' cannot handle unexpected argument 'x'."
    );
    assert_eq!(
        refusal("global\n  ulimit-n 100 x\n"),
        "'ulimit-n' cannot handle unexpected argument 'x'."
    );
    // `atol` (src/cfgparse-global.c): a non-numeric argument loads as 0, as `HAProxy` accepts it.
    let g = parse_str("global\n  fd-hard-limit abc\n  ulimit-n xyz\n").expect("parse").global.expect("global");
    assert_eq!(g.fd_hard_limit, Some(0));
    assert_eq!(g.rlimit_nofile, Some(0));
}

#[test]
fn a_fd_hard_limit_set_twice_keeps_the_first() {
    let g = parse_str("global\n  fd-hard-limit 100\n  fd-hard-limit 200\n").expect("parse").global.expect("global");
    assert_eq!(g.fd_hard_limit, Some(100));
    assert!(
        g.load_warnings.iter().any(|w| w.text == "'fd-hard-limit' already specified. Continuing."),
        "expected the already-specified warning, got: {:?}",
        g.load_warnings
    );
}

/// QUIC over a TLS library without QUIC support: `HAProxy` ignores it where the library has it,
/// and Alcyon's always does. The ingress controller writes it.
#[test]
fn limited_quic_is_accepted_without_argument() {
    assert!(alcyon_config::parse_config("global\n  limited-quic\n").is_ok());
    let e = alcyon_config::parse_config("global\n  limited-quic on\n").unwrap_err();
    assert!(e.message.contains("'limited-quic' cannot handle unexpected argument 'on'."), "{}", e.message);
}

#[test]
fn a_pidfile_needs_a_name_and_the_first_one_stays() {
    let g = parse_str("global\n  pidfile /tmp/a\n  pidfile /tmp/b\n").expect("parse").global.expect("global");
    assert_eq!(g.pidfile.as_ref().map(|(_, p)| p.as_str()), Some("/tmp/a"));
    assert!(g.load_warnings.iter().any(|w| w.text == "'pidfile' already specified. Continuing."), "{:?}", g.load_warnings);
    let e = parse_str("global\n  pidfile\n").unwrap_err();
    assert!(e.message.contains("'pidfile' expects a file name as an argument."), "{}", e.message);
}
