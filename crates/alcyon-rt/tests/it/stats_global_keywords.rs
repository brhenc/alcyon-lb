// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
//! `stats <word>` in `global`. `HAProxy` (`cli_parse_global`, `src/cli.c`) accepts `socket`,
//! `timeout`, `maxconn`, `calculate-max-counters`, and refuses `bind-process` and anything
//! else. Alcyon accepted every other word and dropped it. The texts are those of `haproxy -c`
//! 3.5-dev8 on the same lines; a word Alcyon does not act on is refused, not dropped.

use std::process::Command;

fn check(line: &str) -> (bool, String) {
    let cfg = tempfile::NamedTempFile::new().expect("tmp");
    std::fs::write(cfg.path(), format!("global\n  {line}\n")).expect("write cfg");
    let out = Command::new(env!("CARGO_BIN_EXE_alcyon")).arg("-c").arg("-f").arg(cfg.path()).output().expect("run alcyon -c");
    (out.status.success(), String::from_utf8_lossy(&out.stderr).into_owned())
}

#[test]
fn a_stats_word_haproxy_refuses_is_refused() {
    for (line, expected) in [
        ("stats", "'stats' only supports 'socket', 'maxconn', 'bind-process', 'calculate-max-counters'  and 'timeout' (got '')"),
        ("stats bogus", "'stats' only supports 'socket', 'maxconn', 'bind-process', 'calculate-max-counters'  and 'timeout' (got 'bogus')"),
        ("stats socket", "'stats socket' in global section expects an address or a path to a UNIX socket"),
        ("stats bind-process 1", "'stats bind-process' is not supported anymore."),
        ("stats maxconn", "'stats maxconn' expects a positive value"),
        ("stats maxconn 0", "'stats maxconn' expects a positive value"),
        ("stats maxconn abc", "'stats maxconn' expects a positive value"),
        ("stats calculate-max-counters", "'calculate-max-counters' only supports 'on' and 'off', received ''"),
        ("stats calculate-max-counters maybe", "'calculate-max-counters' only supports 'on' and 'off', received 'maybe'"),
    ] {
        let (ok, err) = check(line);
        assert!(!ok, "`{line}` was accepted");
        assert!(err.contains(expected), "`{line}`: {err}");
    }
}

/// `HAProxy` accepts these; Alcyon now acts on `calculate-max-counters` (both `on` and
/// `off`), so nothing is left in this list.
#[test]
fn a_stats_word_alcyon_does_not_act_on_is_refused_as_such() {
    for line in ["stats calculate-max-counters off"] {
        let (ok, err) = check(line);
        assert!(ok, "`{line}` was refused: {err}");
    }
}

/// `stats maxconn` limits CLI connections (T239; `cli_limits.rs` checks it does).
#[test]
fn stats_maxconn_with_a_positive_value_is_accepted() {
    let (ok, err) = check("stats maxconn 5");
    assert!(ok, "{err}");
}

/// `on` is what `HAProxy` does without the line.
#[test]
fn calculate_max_counters_on_is_accepted() {
    for line in ["stats calculate-max-counters on", "stats calculate-max-counters ON", "stats calculate-max-counters off", "stats calculate-max-counters OFF"] {
        let (ok, err) = check(line);
        assert!(ok, "`{line}`: {err}");
    }
}
