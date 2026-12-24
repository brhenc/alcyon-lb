// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
//! Two sections cannot share a name: proxies among themselves, with a named `defaults` and with
//! a `log-forward` (HAProxy since 3.3; `cfg_parse_listen` and `cfg_parse_log_forward`).
//!
//! Every line was measured on HAProxy 3.6-dev1; `T699_ORACLE=/path/to/haproxy` runs the tests
//! on it.

use std::process::Command;

const HEAD: &str = "defaults\n  mode http\n  timeout connect 1s\n  timeout client 1s\n  timeout server 1s\n";
const LF: &str = "log-forward n\n  dgram-bind 127.0.0.1:39183\n  log 127.0.0.1:514 local0\n";
const FE: &str = "frontend n\n  bind 127.0.0.1:39181\n  http-request deny\n";
const LI: &str = "listen n\n  bind 127.0.0.1:39182\n";
const BE: &str = "backend n\n";
const DEF: &str = "defaults n\n  mode http\n  timeout connect 1s\n  timeout client 1s\n  timeout server 1s\n";
const SINCE: &str = " This is no longer supported as of 3.3. Please rename one or the other.";

/// Whether the files load, and the lines printed about a name.
fn check(files: &[&str]) -> (bool, Vec<String>) {
    let dir = tempfile::TempDir::new().expect("a temp dir");
    let bin = std::env::var("T699_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string());
    let mut cmd = Command::new(bin);
    cmd.current_dir(dir.path()).arg("-c");
    for (i, text) in files.iter().enumerate() {
        let name = format!("{i}.cfg");
        std::fs::write(dir.path().join(&name), text).expect("write");
        cmd.args(["-f", &name]);
    }
    let out = cmd.output().expect("run");
    let err = String::from_utf8_lossy(&out.stderr);
    let lines = err.lines().filter(|l| l.contains(" same name as ") || l.contains(" ambiguous "));
    // `[ALERT]    (<pid>) : config : <text>`
    let lines = lines.map(|l| {
        let (sev, rest) = l.split_once(' ').expect("a severity");
        format!("{sev} {}", rest.split_once(") : ").expect("a pid").1)
    });
    (!err.contains("[ALERT]"), lines.collect())
}

#[test]
fn two_sections_cannot_share_a_name() {
    let line_of = |first: &str| HEAD.lines().count() + first.lines().count() + 1;
    let mut wrong = Vec::new();
    for (first, second, both, new, old) in [
        (BE, BE, true, "backend", "backend"),
        (FE, FE, true, "frontend", "frontend"),
        (LI, LI, true, "proxy", "proxy"),
        (LI, BE, true, "backend", "proxy"),
        (LI, FE, true, "frontend", "proxy"),
        (BE, LI, true, "proxy", "backend"),
        (FE, LI, true, "proxy", "frontend"),
        // Nothing in common, but the name.
        (FE, BE, false, "backend", "frontend"),
        (BE, FE, false, "frontend", "backend"),
        (DEF, BE, false, "backend", "defaults"),
        (DEF, FE, false, "frontend", "defaults"),
        (DEF, LI, false, "proxy", "defaults"),
        (DEF, "backend n from n\n", false, "backend", "defaults"),
        (BE, DEF, false, "defaults", "backend"),
        (LI, DEF, false, "defaults", "proxy"),
    ] {
        let text = format!("[ALERT] config : Parsing [0.cfg:{}]: {new} 'n' has the same name as {old} 'n' declared at 0.cfg:6.", line_of(first));
        let mut want = vec![format!("{text}{SINCE}")];
        if both {
            want.insert(0, text);
        }
        let got = check(&[&format!("{HEAD}{first}{second}")]);
        if got != (false, want) {
            wrong.push(format!("{first:?} then {second:?}: {got:?}"));
        }
    }
    assert!(wrong.is_empty(), "{} wrong:\n{}", wrong.len(), wrong.join("\n"));
}

#[test]
fn a_log_forward_section_has_a_name_of_its_own() {
    for (new, second) in [("backend", BE), ("frontend", FE), ("defaults", DEF)] {
        let text = format!("[ALERT] config : Parsing [0.cfg:9]: {new} 'n' has the same name as ");
        let mut want = vec![format!("{text}log forward section 'n' declared at 0.cfg:6.")];
        if new == "frontend" {
            // A log-forward section is a frontend.
            want.insert(0, format!("{text}frontend 'n' declared at 0.cfg:6."));
        }
        want.push(format!("{text}frontend 'n' declared at 0.cfg:6.{SINCE}"));
        assert_eq!(check(&[&format!("{HEAD}{LF}{second}")]), (false, want), "{new}");
    }
    let at = "[ALERT] config : Parsing [0.cfg";
    assert_eq!(
        check(&[&format!("{HEAD}{BE}{LF}")]),
        (false, vec![format!("{at}:7]: log forward section 'n' has the same name as backend 'n' declared at 0.cfg:6.")])
    );
    assert_eq!(
        check(&[&format!("{HEAD}{LF}{LF}")]),
        (false, vec![format!("{at}:9]: log-forward section 'n' has the same name as another log-forward section declared at 0.cfg:6.")])
    );
    // Only a warning after a `defaults`.
    assert_eq!(
        check(&[&format!("{HEAD}{DEF}{LF}")]),
        (
            true,
            vec!["[WARNING] config : Parsing [0.cfg:11]: log-forward section 'n' has the same name as defaults 'n' declared at 0.cfg:6. \
                  This is dangerous and will not be supported anymore in version 3.3."
                .to_string()]
        )
    );
}

/// A `defaults` replaces one of its name, unless a section named that one; which of the two a
/// later section means is ambiguous.
#[test]
fn a_defaults_section_that_was_named_is_not_replaced() {
    assert_eq!(check(&[&format!("{HEAD}{DEF}{DEF}backend b\n")]), (true, Vec::new()));
    let ambiguous = "[ALERT] config : parsing [0.cfg:16] : ambiguous defaults section name 'n' referenced by backend 'b' exists at least at 0.cfg:11 and 0.cfg:6.";
    assert_eq!(check(&[&format!("{HEAD}{DEF}{DEF}backend b from n\n")]), (false, vec![ambiguous.to_string()]));
    assert_eq!(check(&[&format!("{HEAD}{DEF}backend b\n{DEF}")]), (true, Vec::new()));
    // Any other word than `from` is not looked at.
    assert_eq!(check(&[&format!("{HEAD}{DEF}defaults m of n\n{DEF}")]), (true, Vec::new()));
    for user in ["backend b from n\n", "defaults m from n\n", "defaults from n\n"] {
        assert_eq!(
            check(&[&format!("{HEAD}{DEF}{user}{DEF}")]),
            (
                false,
                vec!["[ALERT] config : Parsing [0.cfg:12]: defaults 'n' has the same name as another defaults section declared at 0.cfg:6 \
                      which was explicitly referenced hence cannot be replaced. Please remove or rename one of the offending defaults section."
                    .to_string()]
            ),
            "{user}"
        );
    }
}

/// The other section's own file is named, and the case of a name counts.
#[test]
fn the_other_section_is_named_with_its_file() {
    assert_eq!(check(&[&format!("{HEAD}{BE}backend N\n")]), (true, Vec::new()));
    let text = "[ALERT] config : Parsing [1.cfg:3]: backend 'n' has the same name as backend 'n' declared at 0.cfg:6.";
    assert_eq!(check(&[&format!("{HEAD}{BE}"), &format!("\n\n{BE}")]), (false, vec![text.to_string(), format!("{text}{SINCE}")]));
    let peers = "peers p\n  peer a 127.0.0.1:1\n";
    assert_eq!(
        check(&[&format!("{HEAD}{peers}"), &format!("\n\n{peers}")]),
        (false, vec!["[ALERT] config : Parsing [1.cfg:3]: peers section 'p' has the same name as another peers section declared at 0.cfg:6.".to_string()])
    );
}
