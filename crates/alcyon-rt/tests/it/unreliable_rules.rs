// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
//! The report of `http-request` access rules that another form of the same request passes
//! (`deny if { path_beg /x }`), the `no-warn` that silences it for one rule and the global
//! `on-unreliable-rules` that sets how it is made (T688).
//!
//! Measured on HAProxy 3.6-dev1-c28e778eb; `T281_ORACLE=/path/to/haproxy` runs the cases there.

use std::process::Command;

const DEFAULTS: &str = "defaults\n mode http\n timeout connect 1s\n timeout client 5s\n timeout server 5s\n";

/// `-c` on `cfg`: the lines of stderr without the pid, the file's name and the two lines on the
/// version, and the exit code.
fn check(cfg: &str) -> (Vec<String>, i32) {
    let mut f = tempfile::NamedTempFile::new().unwrap();
    std::io::Write::write_all(&mut f, cfg.as_bytes()).unwrap();
    let bin = std::env::var("T281_ORACLE").unwrap_or_else(|_| env!("CARGO_BIN_EXE_alcyon").to_string());
    let child = Command::new(bin).arg("-c").arg("-f").arg(f.path()).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::piped()).spawn().unwrap();
    let pid = format!("({})", child.id());
    let out = child.wait_with_output().unwrap();
    let err = String::from_utf8_lossy(&out.stderr).replace(&f.path().display().to_string(), "F").replace(&pid, "P");
    let lines = err.lines().filter(|l| !l.contains(" version is ") && !l.contains(" path to executable ")).map(str::to_string).collect();
    (lines, out.status.code().unwrap_or(-1))
}

/// A listen section with `lines` in it, the first of them on line 8.
fn listen(lines: &str) -> String {
    format!("{DEFAULTS}listen l\n bind 127.0.0.1:18080\n{lines}")
}

/// The message about the rule `action` on `line`, whose condition starts with `cond` and
/// matches with `kw`.
fn report(sev: &str, line: usize, action: &str, kw: &str, cond: &str) -> String {
    format!(
        "{sev} P : config : parsing [F:{line}] : 'http-request {action}' applies when {kw} matches a pattern, which may be bypassed since \
         HTTP allows many equivalent forms of a same request (case, %-encoding, '//', '/./', '/../', '\\', etc). Only rejecting what was \
         not explicitly accepted is reliable (e.g. 'http-request {action} unless <accepted>'). If this rule is only an extra filter, add \
         'no-warn' before '{cond}' to silence this warning. See 'Secure filtering of HTTP requests' in the configuration manual."
    )
}

const NOTICE: &str = "[NOTICE]  ";
const WARNING: &str = "[WARNING] ";

/// One rule per line, with the fetch it is reported for.
#[track_caller]
fn all(rules: &[(&str, Option<&str>)]) {
    let text: String = rules.iter().map(|(r, _)| format!(" {r}\n")).collect();
    let want: Vec<String> = rules
        .iter()
        .enumerate()
        .filter_map(|(i, (r, kw))| {
            let cond = if r.contains(" unless ") { "unless" } else { "if" };
            kw.map(|kw| report(NOTICE, i + 8, r.split(' ').nth(1).unwrap(), kw, cond))
        })
        .collect();
    assert_eq!(check(&listen(&text)), (want, 0));
}

#[test]
fn a_rule_on_what_has_many_forms_is_reported() {
    all(&[
        ("http-request deny if { path_beg /a }", Some("'path_beg'")),
        ("http-request deny if { path -m beg /a }", Some("'path'")),
        ("http-request deny if { path,lower -m str /a }", Some("'path'")),
        ("http-request deny if { url_param(x) a }", Some("'url_param'")),
        ("http-request deny if { url_param(x),lower,length gt 3 }", Some("'url_param'")),
        ("http-request deny if { urlp_beg(x) a }", Some("'urlp_beg'")),
        ("http-request deny if { base32 1 }", Some("'base32'")),
        ("http-request deny if { query x }", Some("'query'")),
        ("http-request tarpit deny_status 400 if { url_sub a }", Some("'url_sub'")),
        ("http-request auth realm x if { path /a }", Some("'path'")),
        ("http-request reject if { path /a }", Some("'path'")),
        ("http-request silent-drop if { path /a }", Some("'path'")),
        // Neither the action nor what is matched, or no condition at all.
        ("http-request return status 200 if { path /a }", None),
        ("http-request deny if { hdr(x) path }", None),
        ("http-request deny if { var(txn.x) -m found }", None),
        ("http-request deny", None),
    ]);
}

#[test]
fn only_a_term_that_makes_the_condition_true_counts() {
    all(&[
        ("http-request deny if !{ path /a }", None),
        ("http-request deny if ! { path /a }", None),
        ("http-request deny unless { path /a }", None),
        ("http-request deny unless !{ path /a }", Some("'path'")),
        ("http-request deny if { src 1.1.1.1 } or { path /a }", Some("'path'")),
        ("http-request deny if { src 1.1.1.1 } !{ path /a }", None),
    ]);
}

#[test]
fn a_named_acl_is_reported_with_its_first_such_expression() {
    all(&[
        ("acl two src 1.1.1.1", None),
        ("acl two path_beg /x", None),
        ("acl two url_reg y", None),
        ("acl low path,lower -m beg /x", None),
        ("acl ok hdr(a) b", None),
        ("http-request deny if two", Some("'path_beg' (from ACL 'two')")),
        ("http-request deny if low", Some("'path' (from ACL 'low')")),
        ("http-request deny if ok", None),
        ("http-request deny if ok !low or ok two", Some("'path_beg' (from ACL 'two')")),
        ("http-request deny if HTTP_URL_ABS", Some("'url_reg' (from ACL 'HTTP_URL_ABS')")),
        ("http-request deny if HTTP_URL_SLASH", Some("'url_beg' (from ACL 'HTTP_URL_SLASH')")),
        ("http-request deny if HTTP_URL_STAR", Some("'url' (from ACL 'HTTP_URL_STAR')")),
        ("http-request deny if METH_GET", None),
    ]);
}

#[test]
fn no_warn_before_the_condition_silences_it() {
    all(&[
        ("http-request deny no-warn if { path /a }", None),
        ("http-request deny deny_status 400 no-warn if { path /a }", None),
        ("http-request deny no-warn unless !{ path /a }", None),
        ("http-request tarpit no-warn if { path /a }", None),
        ("http-request auth no-warn if { path /a }", None),
        ("http-request auth realm x no-warn if { path /a }", None),
        ("http-request reject no-warn if { path /a }", None),
        ("http-request silent-drop rst-ttl 3 no-warn if { path /a }", None),
        ("stats enable", None),
        ("stats http-request auth no-warn if { path /a }", None),
        ("stats http-request deny if { hdr(a) b }", None),
    ]);
}

/// It is a word of these actions of `http-request` only, once, and only before a condition.
#[test]
fn no_warn_is_refused_elsewhere() {
    for rule in [
        "http-request deny no-warn",
        "http-request auth no-warn",
        "http-request deny no-warn no-warn if { path /a }",
        "http-request deny no-warn status 400 if { path /a }",
        "http-request return no-warn if { path /a }",
        "http-response deny no-warn if { status 200 }",
        "tcp-request content reject no-warn if { path /a }",
    ] {
        let (text, code) = check(&listen(&format!(" {rule}\n")));
        assert_eq!(code, 1, "{rule}: {text:?}");
        assert!(text.iter().any(|l| l.contains("[F:8]") && l.contains("'no-warn'")), "{rule}: {text:?}");
    }
}

/// The global setting is for the rules below it.
#[test]
fn the_global_setting_says_how_from_where_it_stands() {
    let deny = |name: &str| format!("listen {name}\n bind 127.0.0.1:18080\n http-request deny if {{ path /a }}\n");
    let cfg = [
        DEFAULTS,
        &deny("a"),
        "global\n on-unreliable-rules warn\n",
        &deny("b"),
        "global\n on-unreliable-rules ignore\n",
        &deny("c"),
        "global\n on-unreliable-rules notice\n",
        &deny("d"),
    ]
    .concat();
    let at = |sev, line| report(sev, line, "deny", "'path'", "if");
    assert_eq!(check(&cfg), (vec![at(NOTICE, 8), at(WARNING, 13), at(NOTICE, 23)], 0));

    let strict = |how: &str| check(&format!("global\n zero-warning\n on-unreliable-rules {how}\n{DEFAULTS}{}", deny("a")));
    assert_eq!(strict("notice").1, 0);
    assert_eq!(strict("warn").1, 1);
}

#[test]
fn the_global_setting_takes_one_of_three_words() {
    for (args, why) in [
        ("", "'on-unreliable-rules' expects either 'warn', 'notice' or 'ignore' as argument."),
        (" bogus", "'on-unreliable-rules' expects either 'warn', 'notice' or 'ignore' as argument."),
        (" warn x", "'on-unreliable-rules' cannot handle unexpected argument 'x'."),
    ] {
        let (text, code) = check(&format!("global\n on-unreliable-rules{args}\n"));
        assert_eq!(code, 1, "{text:?}");
        assert!(text.iter().any(|l| l.contains(why)), "{args}: {text:?}");
    }
}

/// The rule is the one without the word.
#[test]
fn no_warn_changes_nothing_of_the_rule() {
    let rules = |no_warn: &str| {
        let actions = ["deny deny_status 429", "tarpit", "auth realm x", "reject", "silent-drop rst-ttl 3"];
        let text: String = actions.iter().map(|a| format!(" http-request {a} {no_warn} if {{ path /a }}\n")).collect();
        alcyon_config::parse_config(&listen(&text)).unwrap().listens.remove(0).http_req_rules
    };
    assert_eq!(rules("").len(), 5);
    assert_eq!(rules("no-warn"), rules(""));
}
