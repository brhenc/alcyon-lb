// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

use super::*;

pub(crate) fn refuse_if_check_option(name: &str, kw: &Token) -> Result<(), ConfigError> {
    if CHECK_OPTIONS_THAT_MUST_NOT_BE_IGNORED.contains(&name) {
        return Err(ConfigError::new(
            kw.line,
            kw.col,
            format!(
                "'option {name}' is not supported (the implemented health checks are \
                 httpchk, tcp-check, ssl-hello-chk, smtpchk, redis-check, mysql-check, \
                 ldap-check, pgsql-check and spop-check); accepting it would silently \
                 downgrade the check"
            ),
        ));
    }
    Ok(())
}

#[allow(clippy::unnecessary_wraps)]
/// A section with `http-check` rules or `option httpchk` of its own does not inherit the
/// defaults' (`HAProxy` hands a proxy the defaults' rule set only when it has none): the
/// first of them drops what the section was given.
pub(crate) fn take_own_http_check(
    own: &mut bool,
    httpchk: &mut Option<HttpChkConfig>,
    http_checks: &mut Vec<HttpCheckAction>,
) {
    if !*own {
        *own = true;
        // Whether the checks are HTTP ones stays; the inherited request does not.
        *httpchk = httpchk.as_ref().map(|_| HttpChkConfig { method: None, uri: None, version: None, host: None });
        http_checks.clear();
    }
}

pub(crate) fn parse_httpchk_option(
    httpchk: &mut Option<HttpChkConfig>,
    tokens: &[Token],
    _kw: &Token,
) -> Result<(), ConfigError> {
    let args: Vec<&str> = tokens.iter().skip(2).map(|t| t.text.as_str()).collect();
    let cfg = match args.len() {
        0 => HttpChkConfig {
            method: Some("OPTIONS".to_string()),
            uri: Some("/".to_string()),
            version: Some("HTTP/1.0".to_string()),
            host: None,
        },
        1 => HttpChkConfig {
            method: Some("OPTIONS".to_string()),
            uri: Some(args[0].to_string()),
            version: Some("HTTP/1.0".to_string()),
            host: None,
        },
        2 => HttpChkConfig {
            method: Some(args[0].to_string()),
            uri: Some(args[1].to_string()),
            version: Some("HTTP/1.0".to_string()),
            host: None,
        },
        3 => HttpChkConfig {
            method: Some(args[0].to_string()),
            uri: Some(args[1].to_string()),
            version: Some(args[2].to_string()),
            host: None,
        },
        _ => HttpChkConfig {
            method: Some(args[0].to_string()),
            uri: Some(args[1].to_string()),
            version: Some(args[2].to_string()),
            host: Some(args[3].to_string()),
        },
    };
    *httpchk = Some(cfg);
    Ok(())
}

pub(crate) fn parse_proto_check_option(
    proto_check: &mut Option<ProtoCheckConfig>,
    tokens: &[Token],
    kw: &Token,
) -> Result<bool, ConfigError> {
    if tokens.len() < 2 {
        return Ok(false);
    }
    match tokens[1].text.as_str() {
        "redis-check" => {
            *proto_check = Some(ProtoCheckConfig::Redis);
            Ok(true)
        }
        "smtpchk" => {
            let cmd = if tokens.len() >= 4 && (tokens[2].text == "HELO" || tokens[2].text == "EHLO") {
                Some(format!("{} {}", tokens[2].text, tokens[3].text))
            } else if tokens.len() >= 3 && (tokens[2].text == "HELO" || tokens[2].text == "EHLO") {
                Some(tokens[2].text.clone())
            } else {
                None
            };
            *proto_check = Some(ProtoCheckConfig::Smtp { cmd });
            Ok(true)
        }
        "ldap-check" => {
            *proto_check = Some(ProtoCheckConfig::Ldap);
            Ok(true)
        }
        "mysql-check" => {
            let mut user = None;
            let mut version = MysqlCheckVersion::Post41;
            let mut i = 2;
            while i < tokens.len() {
                if tokens[i].text == "user" {
                    i += 1;
                    if i < tokens.len() {
                        user = Some(tokens[i].text.clone());
                    }
                    i += 1;
                    if i < tokens.len() {
                        match tokens[i].text.as_str() {
                            "pre-41" => version = MysqlCheckVersion::Pre41,
                            "post-41" => version = MysqlCheckVersion::Post41,
                            "post-80" => version = MysqlCheckVersion::Post80,
                            other => {
                                return Err(ConfigError::new(
                                    kw.line,
                                    kw.col,
                                    format!("keyword 'user' only supports 'post-41', 'pre-41' and 'post-80' (got '{other}')."),
                                ));
                            }
                        }
                        i += 1;
                    }
                } else {
                    return Err(ConfigError::new(
                        kw.line,
                        kw.col,
                        format!("'option mysql-check' only supports optional values: 'user' (got '{}').", tokens[i].text),
                    ));
                }
            }
            *proto_check = Some(ProtoCheckConfig::Mysql { user, version });
            Ok(true)
        }
        "pgsql-check" => {
            let mut user = None;
            let mut i = 2;
            while i < tokens.len() {
                if tokens[i].text == "user" {
                    i += 1;
                    if i < tokens.len() {
                        user = Some(tokens[i].text.clone());
                    }
                    i += 1;
                } else {
                    return Err(ConfigError::new(
                        kw.line,
                        kw.col,
                        format!("'option pgsql-check' only supports optional values: 'user' (got '{}').", tokens[i].text),
                    ));
                }
            }
            let Some(u) = user else {
                return Err(ConfigError::new(
                    kw.line,
                    kw.col,
                    "'option pgsql-check' expects 'user <username>' as argument.",
                ));
            };
            *proto_check = Some(ProtoCheckConfig::Pgsql { user: u });
            Ok(true)
        }
        "ssl-hello-chk" => {
            *proto_check = Some(ProtoCheckConfig::SslHello);
            Ok(true)
        }
        "spop-check" => {
            *proto_check = Some(ProtoCheckConfig::Spop);
            Ok(true)
        }
        _ => Ok(false),
    }
}

/// `min-recv`, read as `atol` does (a text that is no number is 0), within -1 to INT_MAX.
fn parse_min_recv(text: &str, kw: &Token) -> Result<i64, ConfigError> {
    let t = text.trim_start();
    let (neg, digits) = match t.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, t.strip_prefix('+').unwrap_or(t)),
    };
    let n: i64 = digits.chars().take_while(char::is_ascii_digit).collect::<String>().parse().unwrap_or(0);
    let n = if neg { -n } else { n };
    if (-1..=i64::from(i32::MAX)).contains(&n) {
        Ok(n)
    } else {
        Err(check_err(kw, "'min-recv' expects -1 or an integer from 0 to INT_MAX"))
    }
}

fn check_err(kw: &Token, msg: impl Into<String>) -> ConfigError {
    ConfigError::new(kw.line, kw.col, msg.into())
}

/// Parses the `set-var(<name>)` / `set-var-fmt(<name>)` / `unset-var(<name>)` token into
/// `(is_fmt, is_set, <name>)`. The name is the variable name between the parentheses; the
/// caller validates it (scope, emptiness). A token that is not one of the three forms, or
/// that is missing the closing parenthesis, is refused.
fn parse_var_token(kw: &Token, other: &str) -> Result<(bool, bool, String), ConfigError> {
    // The caller has already matched one of the three prefixes.
    let (is_fmt, is_set, prefix_len) = if other.starts_with("set-var-fmt(") {
        (true, true, "set-var-fmt(".len())
    } else if other.starts_with("set-var(") {
        (false, true, "set-var(".len())
    } else {
        (false, false, "unset-var(".len())
    };
    let body = &other[prefix_len..];
    let Some(name) = body.strip_suffix(')') else {
        return Err(check_err(kw, format!("'{other}' : missing closing parenthesis")));
    };
    Ok((is_fmt, is_set, name.to_string()))
}

/// The named status of a `tcp-check expect` rule, as `HAProxy`'s parser accepts it: the
/// values are compared in any letter case, and a value outside the list is refused with
/// `HAProxy`'s own message (minus the final `.` its config printer adds).
fn parse_expect_status(kw: &Token, name: &str, val: &str) -> Result<TcpCheckExpectStatus, ConfigError> {
    let lower = val.to_ascii_lowercase();
    if let Some(st) = match (name, lower.as_str()) {
        ("ok-status", "l4ok") => Some(TcpCheckExpectStatus::L4Ok),
        ("ok-status", "l6ok") => Some(TcpCheckExpectStatus::L6Ok),
        ("ok-status", "l7ok") => Some(TcpCheckExpectStatus::L7Ok),
        ("error-status", "l4con") => Some(TcpCheckExpectStatus::L4Con),
        ("error-status", "l6rsp") => Some(TcpCheckExpectStatus::L6Rsp),
        ("error-status", "l7rsp") => Some(TcpCheckExpectStatus::L7Rsp),
        ("error-status", "l7sts") => Some(TcpCheckExpectStatus::L7Sts),
        ("tout-status", "l4tout") => Some(TcpCheckExpectStatus::L4Tout),
        ("tout-status", "l6tout") => Some(TcpCheckExpectStatus::L6Tout),
        ("tout-status", "l7tout") => Some(TcpCheckExpectStatus::L7Tout),
        _ => None,
    } {
        return Ok(st);
    }
    // `L7OKC` ("conditionally passed") puts the server in `HAProxy`'s stopping (NOLB) state,
    // which Alcyon has no notion of: refuse it, in `ok-status` and in `error-status`, in any
    // letter case.
    if (name == "ok-status" || name == "error-status") && lower == "l7okc" {
        return Err(ConfigError::new(
            kw.line,
            kw.col,
            format!(
                "'tcp-check expect {name} L7OKC' is not implemented in Alcyon: the server has \
                 no stopping (NOLB) state"
            ),
        ));
    }
    let supported = match name {
        "ok-status" => "'L4OK', 'L6OK', 'L7OK' or 'L7OKC'",
        "error-status" => "'L4CON', 'L6RSP', 'L7RSP' or 'L7STS'",
        _ => "'L4TOUT', 'L6TOUT' or 'L7TOUT'",
    };
    Err(ConfigError::new(
        kw.line,
        kw.col,
        format!("'{name}' only supports {supported} status (got '{val}')."),
    ))
}

/// `-m <str|beg|end|sub|reg>` after a header `name` or `value` keyword of `expect hdr`.
/// Returns the pattern text and where parsing resumes.
fn parse_hdr_pattern(
    tokens: &[Token],
    mut i: usize,
    what: &str,
    lf: bool,
    kw: &Token,
) -> Result<(HdrPattern, usize), ConfigError> {
    let mut mt = MatchType::Str;
    if tokens.get(i).is_some_and(|t| t.text == "-m") {
        let Some(m) = tokens.get(i + 1) else {
            return Err(check_err(
                kw,
                format!("'{what}' : '-m' expects at a matching pattern ('str', 'beg', 'end', 'sub' or 'reg')"),
            ));
        };
        mt = match m.text.as_str() {
            "str" => MatchType::Str,
            "beg" => MatchType::Beg,
            "end" => MatchType::End,
            "sub" => MatchType::Sub,
            "reg" => {
                if lf {
                    return Err(check_err(
                        kw,
                        format!("'{what}': log-format string is not supported with a regex matching method"),
                    ));
                }
                MatchType::Reg
            }
            other => {
                return Err(check_err(
                    kw,
                    format!("'{what}' : '-m' only supports 'str', 'beg', 'end', 'sub' or 'reg' (got '{other}')"),
                ))
            }
        };
        i += 2;
    }
    let Some(text) = tokens.get(i) else {
        return Err(check_err(kw, format!("'{what}' expect a pattern with the value keyword")));
    };
    if mt == MatchType::Reg {
        validate_regex(text)?;
    }
    Ok((HdrPattern { text: text.text.clone(), lf, mt }, i + 1))
}

/// `http-check expect`: the status list of `status 200-399,404`.
fn parse_status_ranges(text: &str, kw: &Token) -> Result<Vec<(u16, u16)>, ConfigError> {
    let mut out = Vec::new();
    for part in text.split(',') {
        let (lo, hi) = part.split_once('-').unwrap_or((part, part));
        let parse = |s: &str| {
            s.parse::<u16>()
                .map_err(|_| check_err(kw, format!("invalid character in the list of status codes '{text}'")))
        };
        let (lo, hi) = (parse(lo)?, parse(hi)?);
        if lo > hi {
            return Err(check_err(kw, format!("invalid range of status codes '{text}'")));
        }
        out.push((lo, hi));
    }
    Ok(out)
}

/// The three kinds of `http-check` rules that order one another; a `comment`, a
/// variable rule or `send-state` is a step no order check refers to.
#[derive(Clone, Copy, PartialEq)]
enum HttpCheckRuleKind {
    Connect,
    Send,
    Expect,
}

fn http_check_rule_kind(rule: &HttpCheckAction) -> Option<HttpCheckRuleKind> {
    match rule {
        HttpCheckAction::Connect { .. } => Some(HttpCheckRuleKind::Connect),
        HttpCheckAction::Send { .. } => Some(HttpCheckRuleKind::Send),
        HttpCheckAction::Expect { .. } => Some(HttpCheckRuleKind::Expect),
        HttpCheckAction::Comment(_)
        | HttpCheckAction::SendState
        | HttpCheckAction::DisableOn404
        | HttpCheckAction::SetVar { .. }
        | HttpCheckAction::UnsetVar { .. }
        | HttpCheckAction::SetVarFmt { .. } => None,
    }
}

/// The index that `HAProxy` (`do_parse_httpcheck`) would give to the
/// `http-check` rule appended after `rules`: the previous rule's index plus
/// one, or 0 when the ruleset is empty or still holds only the implicit send
/// of `option httpchk`. The implicit send is rule 0 and the first explicit
/// `send` merges into it, keeping index 0; `comment` and variable rules take
/// an index; `send-state` does not (it is a ruleset flag, not a rule).
/// `implicit_send` says whether this section's ruleset already holds the
/// implicit send (its own `option httpchk` line was parsed before `rules`);
/// an inherited `option httpchk` puts it in another section's ruleset. The
/// index a refused rule is reported at is the one computed before any merge.
fn http_check_next_step(rules: &[HttpCheckAction], implicit_send: bool) -> usize {
    let mut implicit = implicit_send;
    let mut last: Option<usize> = None;
    for rule in rules {
        match http_check_rule_kind(rule) {
            None if matches!(rule, HttpCheckAction::SendState | HttpCheckAction::DisableOn404) => {}
            Some(HttpCheckRuleKind::Send) if implicit => {
                implicit = false;
                last = Some(0);
            }
            _ => last = Some(last.map_or(0, |step| step + 1)),
        }
    }
    last.map_or(0, |step| step + 1)
}

/// The `tcpcheck_add_http_rule` checks, run on the section's rules only when
/// `option httpchk` is already enabled (inherited or of the section's own):
/// a `send` must follow a `connect`, an `expect` a `send` or an `expect`, and
/// a `connect` an `expect`; the implicit send of `option httpchk` is never
/// refused. `HAProxy` names the keyword and the 1-based step the rule would
/// have been, and the message ends with two dots because its caller appends
/// its own to the already-dotted one.
fn http_check_add_check(
    rules: &[HttpCheckAction],
    httpchk: bool,
    httpchk_own: bool,
    kind: HttpCheckRuleKind,
    kw: &Token,
) -> Result<(), ConfigError> {
    if !httpchk {
        // Until `option httpchk` enables the http check, `HAProxy` appends the
        // rule to an unused ruleset without checking its order
        // (`do_parse_httpcheck` calls `tcpcheck_add_http_rule` only once the
        // proxy already has http-check enabled).
        return Ok(());
    }
    let step = http_check_next_step(rules, httpchk_own);
    let Some(last) = rules.iter().rev().find_map(http_check_rule_kind) else {
        // Only comments/variable rules, or the implicit send alone: nothing
        // to refuse against.
        return Ok(());
    };
    match (last, kind) {
        (HttpCheckRuleKind::Connect, HttpCheckRuleKind::Send)
        | (HttpCheckRuleKind::Send, HttpCheckRuleKind::Expect)
        | (HttpCheckRuleKind::Expect, HttpCheckRuleKind::Expect | HttpCheckRuleKind::Connect) => Ok(()),
        (_, HttpCheckRuleKind::Send) => Err(check_err(
            kw,
            format!(
                "'http-check send' : unable to add http-check send rule at step {} (missing connect rule)..",
                step + 1
            ),
        )),
        (_, HttpCheckRuleKind::Expect) => Err(check_err(
            kw,
            format!(
                "'http-check expect' : unable to add http-check expect rule at step {} (missing send rule)..",
                step + 1
            ),
        )),
        (_, HttpCheckRuleKind::Connect) => Err(check_err(
            kw,
            format!(
                "'http-check connect' : unable to add http-check connect rule at step {} (missing expect rule)..",
                step + 1
            ),
        )),
    }
}

#[allow(clippy::too_many_lines)]
pub(crate) fn parse_http_check_directive(
    rules: &mut Vec<HttpCheckAction>,
    tokens: &[Token],
    kw: &Token,
    httpchk: bool,
    httpchk_own: bool,
) -> Result<(), ConfigError> {
    if tokens.len() < 2 {
        return Err(check_err(kw, "http-check requires a subcommand"));
    }
    let sub = tokens[1].text.as_str();

    // The `http-check connect` parser refuses a `connect` when the first rule
    // that is not a `comment`, a variable rule or the implicit send of
    // `option httpchk` is not a `connect`; it runs before the arguments are
    // parsed.
    if sub == "connect" {
        for rule in rules.iter() {
            match http_check_rule_kind(rule) {
                Some(HttpCheckRuleKind::Connect) => break,
                None => continue,
                Some(_) => {
                    return Err(check_err(
                        kw,
                        "'http-check connect' : first step MUST also be a 'connect', optionally \
                         preceded by a 'set-var', an 'unset-var' or a 'comment', when there is a \
                         'connect' step in the tcp-check ruleset.",
                    ));
                }
            }
        }
    }

    match sub {
        "send" => {
            let mut method = None;
            let mut uri = None;
            let mut uri_lf = false;
            let mut version = None;
            let mut headers: Vec<(String, String)> = Vec::new();
            let mut body = None;
            let mut body_lf = false;

            let mut i = 2;
            while i < tokens.len() {
                let key = tokens[i].text.as_str();
                let arg = |n: usize| {
                    tokens.get(i + n).map(|t| t.text.clone()).ok_or_else(|| {
                        check_err(kw, format!("'{key}' expects a string as argument."))
                    })
                };
                match key {
                    "meth" => {
                        method = Some(arg(1)?);
                        i += 1;
                    }
                    "uri" | "uri-lf" => {
                        uri_lf = key == "uri-lf";
                        uri = Some(arg(1)?);
                        i += 1;
                    }
                    "ver" => {
                        version = Some(arg(1)?);
                        i += 1;
                    }
                    "hdr" => {
                        if i + 2 >= tokens.len() {
                            return Err(check_err(kw, "'hdr' expects <name> and <value> as arguments"));
                        }
                        let (name, value) = (arg(1)?, arg(2)?);
                        if name.eq_ignore_ascii_case("host")
                            && headers.iter().any(|(n, _)| n.eq_ignore_ascii_case("host"))
                        {
                            return Err(check_err(kw, "'host' header already defined"));
                        }
                        // `HAProxy` drops these two: the length is its own.
                        if !(name.eq_ignore_ascii_case("content-length")
                            || name.eq_ignore_ascii_case("transfer-encoding"))
                        {
                            headers.push((name, value));
                        }
                        i += 2;
                    }
                    "body" | "body-lf" => {
                        body_lf = key == "body-lf";
                        body = Some(arg(1)?);
                        i += 1;
                    }
                    "comment" => {
                        // Only read back in messages about a failing `send`, which Alcyon
                        // does not word: the text is checked and dropped.
                        arg(1)?;
                        i += 1;
                    }
                    other => {
                        return Err(check_err(
                            kw,
                            format!(
                                "expects 'comment', 'meth', 'uri', 'uri-lf', 'ver', 'hdr', 'body' or 'body-lf' but got '{other}' as argument."
                            ),
                        ));
                    }
                }
                i += 1;
            }

            http_check_add_check(rules, httpchk, httpchk_own, HttpCheckRuleKind::Send, kw)?;
            rules.push(HttpCheckAction::Send {
                method,
                uri,
                uri_lf,
                version,
                headers,
                body,
                body_lf,
            });
            Ok(())
        }
        "expect" => {
            let mut negate = false;
            let mut min_recv: i64 = -1;
            let mut comment = None;
            let mut on_success = None;
            let mut on_error = None;
            let mut ok_status = None;
            if tokens.len() < 3 {
                return Err(check_err(
                    kw,
                    "'http-check expect' : expects at least a matching pattern as arguments.",
                ));
            }
            let mut err_status = None;
            let mut tout_status = None;
            let mut pattern = None;
            // A second `status-code` replaces the first (`HAProxy` releases the previous
            // expression), so the last one written is the one evaluated.
            let mut status_code = None;
            let mut i = 2;
            let one_pattern = |pattern: &Option<HttpCheckExpectPattern>| {
                if pattern.is_some() {
                    Err(check_err(kw, "only one pattern expected"))
                } else {
                    Ok(())
                }
            };
            while i < tokens.len() {
                let mut key = tokens[i].text.as_str();
                let mut in_pattern = false;
                while let Some(rest) = key.strip_prefix('!') {
                    negate = !negate;
                    in_pattern = true;
                    key = rest;
                }
                if key.is_empty() {
                    i += 1;
                    key = tokens.get(i).map_or("", |t| t.text.as_str());
                }
                let arg = |n: usize, what: &str| {
                    tokens.get(i + n).ok_or_else(|| check_err(kw, format!("'http-check expect' : '{key}' expects {what} as argument.")))
                };
                match key {
                    "min-recv" if in_pattern => {
                        return Err(check_err(
                            kw,
                            "'http-check expect' : [!] not supported with 'min-recv'.",
                        ));
                    }
                    "min-recv" => {
                        let v = arg(1, "a integer")?;
                        min_recv = parse_min_recv(&v.text, kw)?;
                        i += 1;
                    }
                    "comment" if in_pattern => {
                        return Err(check_err(
                            kw,
                            "'http-check expect' : [!] not supported with 'comment'.",
                        ));
                    }
                    "comment" => {
                        comment = Some(arg(1, "a string")?.text.clone());
                        i += 1;
                    }
                    "status" | "rstatus" => {
                        one_pattern(&pattern)?;
                        let v = arg(1, "a <pattern>")?;
                        pattern = Some(if key == "status" {
                            HttpCheckExpectPattern::Status(parse_status_ranges(&v.text, kw)?)
                        } else {
                            validate_regex_nocapture(v)?;
                            HttpCheckExpectPattern::RStatus(v.text.clone())
                        });
                        i += 1;
                    }
                    "string" | "rstring" | "string-lf" => {
                        one_pattern(&pattern)?;
                        let v = arg(1, "a <pattern>")?;
                        pattern = Some(match key {
                            "string" => HttpCheckExpectPattern::String(v.text.clone()),
                            "string-lf" => HttpCheckExpectPattern::StringLf(v.text.clone()),
                            _ => {
                                validate_regex_nocapture(v)?;
                                HttpCheckExpectPattern::RString(v.text.clone())
                            }
                        });
                        i += 1;
                    }
                    "hdr" | "fhdr" => {
                        one_pattern(&pattern)?;
                        let what = key;
                        let name_kw = tokens.get(i + 1).map(|t| t.text.as_str());
                        if tokens.get(i + 2).is_none() || !matches!(name_kw, Some("name" | "name-lf")) {
                            return Err(check_err(
                                kw,
                                format!("'http-check expect' : '{what}' expects at the name keyword as first argument followed by a pattern."),
                            ));
                        }
                        let (name, next) = parse_hdr_pattern(tokens, i + 2, what, name_kw == Some("name-lf"), kw)?;
                        i = next;
                        let value = match tokens.get(i).map(|t| t.text.as_str()) {
                            Some(v @ ("value" | "value-lf")) => {
                                let (p, next) = parse_hdr_pattern(tokens, i + 1, what, v == "value-lf", kw)?;
                                i = next;
                                Some(p)
                            }
                            _ => None,
                        };
                        pattern = Some(HttpCheckExpectPattern::Hdr { full: what == "fhdr", name, value });
                        // `i` is already past the pattern.
                        continue;
                    }
                    "on-success" | "on-error" => {
                        // `HAProxy` (`parse_tcpcheck_expect`): a log-format string, evaluated
                        // at check time (`SMP_VAL_BE_CHK_RUL`), that overrides the `info` the
                        // check reports -- `on-success` when the rule passes it, `on-error`
                        // when it fails (in place of the reason phrase or the content
                        // messages). The sample expressions in it are load-checked from the
                        // line's tokens, like the other check log-formats.
                        // `HAProxy`'s words (`parse_tcpcheck_expect`), prefix included.
                        if in_pattern {
                            return Err(check_err(kw, format!("'http-check expect' : [!] not supported with '{key}'.")));
                        }
                        let v = tokens
                            .get(i + 1)
                            .ok_or_else(|| check_err(kw, format!("'http-check expect' : '{key}' expects a string as argument.")))?;
                        if key == "on-success" {
                            on_success = Some(v.text.clone());
                        } else {
                            on_error = Some(v.text.clone());
                        }
                        i += 1;
                    }
                    
                    "status-code" if !in_pattern => {
                        let v = arg(1, "an expression")?;
                        status_code = Some(v.text.clone());
                        i += 1;
                    }
                    "status-code" => {
                        return Err(check_err(kw, "[!] not supported with 'status-code'."));
                    }
                    "custom" => {
                        return Err(check_err(
                            kw,
                            format!(
                                "'http-check expect {key}' is not supported: Alcyon does not implement it, and the rule would be evaluated without it"
                            ),
                        ));
                    }
                    // The status the rule makes the check report on success, on failure, or
                    // when `timeout check` expires on it. `L7OKC` would stop the server
                    // (`NOLB`), which Alcyon has no state for.
                    "ok-status" | "error-status" | "tout-status" => {
                        if in_pattern {
                            return Err(check_err(kw, format!("[!] not supported with '{key}'.")));
                        }
                        let v = arg(1, "a string")?;
                        let value = v.text.to_ascii_uppercase();
                        let status = match (key, value.as_str()) {
                            ("ok-status", "L4OK" | "L6OK" | "L7OK") => Some(match value.as_str() {
                                "L4OK" => "L4OK",
                                "L6OK" => "L6OK",
                                _ => "L7OK",
                            }),
                            ("error-status", "L4CON" | "L6RSP" | "L7RSP" | "L7STS") => Some(match value.as_str() {
                                "L4CON" => "L4CON",
                                "L6RSP" => "L6RSP",
                                "L7RSP" => "L7RSP",
                                _ => "L7STS",
                            }),
                            ("tout-status", "L4TOUT" | "L6TOUT" | "L7TOUT") => Some(match value.as_str() {
                                "L4TOUT" => "L4TOUT",
                                "L6TOUT" => "L6TOUT",
                                _ => "L7TOUT",
                            }),
                            ("ok-status" | "error-status", "L7OKC") => {
                                return Err(check_err(
                                    kw,
                                    format!(
                                        "'http-check expect {key} L7OKC' is not implemented in Alcyon: the server has no stopping (NOLB) state"
                                    ),
                                ));
                            }
                            _ => {
                                let list = match key {
                                    "ok-status" => "'L4OK', 'L6OK', 'L7OK' or 'L7OKC'",
                                    "error-status" => "'L4CON', 'L6RSP', 'L7RSP' or 'L7STS'",
                                    _ => "'L4TOUT', 'L6TOUT' or 'L7TOUT'",
                                };
                                return Err(check_err(kw, format!("'{key}' only supports {list} status (got '{v}').", v = v.text)));
                            }
                        };
                        match key {
                            "ok-status" => ok_status = status,
                            "error-status" => err_status = status,
                            _ => tout_status = status,
                        }
                        i += 1;
                    }
                    other => {
                        return Err(check_err(
                            kw,
                            format!(
                                "'only supports min-recv, [!]string', '[!]rstring', '[!]string-lf', '[!]status', '[!]rstatus', [!]hdr, [!]fhdr or comment but got '{other}' as argument."
                            ),
                        ));
                    }
                }
                i += 1;
            }
            if pattern.is_none() && status_code.is_none() && on_success.is_none() && on_error.is_none() {
                return Err(check_err(
                    kw,
                    "'http-check expect' : pattern not found.",
                ));
            }
            http_check_add_check(rules, httpchk, httpchk_own, HttpCheckRuleKind::Expect, kw)?;
            rules.push(HttpCheckAction::Expect { pattern, negate, min_recv, comment, on_success, on_error, ok_status, err_status, tout_status, status_code, line: kw.line });
            Ok(())
        }
        "connect" => {
            // The connection options that change where or how Alcyon connects are the ones
            // implemented; each other is refused rather than dropped.
            let mut addr = None;
            let mut port = None;
            let mut send_proxy = false;
            let mut linger = false;

            let mut i = 2;
            while i < tokens.len() {
                match tokens[i].text.as_str() {
                    "addr" => {
                        i += 1;
                        let Some(t) = tokens.get(i) else {
                            return Err(check_err(kw, "'addr' expects an address as argument"));
                        };
                        if let Ok(sa) = t.text.parse::<SocketAddr>() {
                            addr = Some(sa);
                            port = Some(sa.port());
                        } else if let Ok(ip) = t.text.parse::<IpAddr>() {
                            addr = Some(SocketAddr::new(ip, 0));
                        } else {
                            return Err(check_err(kw, format!("'addr' : cannot parse address '{}'", t.text)));
                        }
                    }
                    "port" => {
                        i += 1;
                        let Some(t) = tokens.get(i) else {
                            return Err(check_err(kw, "'port' expects a port as argument"));
                        };
                        port = Some(parse_u16(t, "port")?);
                    }
                    "send-proxy" => send_proxy = true,
                    "linger" => linger = true,
                    "comment" => {
                        i += 1;
                        if tokens.get(i).is_none() {
                            return Err(check_err(kw, "'comment' expects a string as argument"));
                        }
                    }
                    other => {
                        return Err(check_err(
                            kw,
                            format!("'http-check connect {other}' is not supported: Alcyon does not implement it"),
                        ));
                    }
                }
                i += 1;
            }

            http_check_add_check(rules, httpchk, httpchk_own, HttpCheckRuleKind::Connect, kw)?;
            rules.push(HttpCheckAction::Connect {
                addr,
                port,
                send_proxy,
                linger,
            });
            Ok(())
        }
        "comment" => {
            let Some(t) = tokens.get(2) else {
                return Err(check_err(kw, "'comment' expects a string as argument"));
            };
            rules.push(HttpCheckAction::Comment(t.text.clone()));
            Ok(())
        }
        "send-state" => {
            rules.push(HttpCheckAction::SendState);
            Ok(())
        }
        "disable-on-404" => {
            rules.push(HttpCheckAction::DisableOn404);
            Ok(())
        }
        other if other.starts_with("set-var(") || other.starts_with("unset-var(") || other.starts_with("set-var-fmt(") => {
            let set = other.starts_with("set-var(") || other.starts_with("set-var-fmt(");
            let fmt_mode = other.starts_with("set-var-fmt(");
            let Some(var_name) = other
                .strip_prefix(if fmt_mode { "set-var-fmt(" } else if set { "set-var(" } else { "unset-var(" })
                .and_then(|n| n.strip_suffix(')'))
            else {
                return Err(check_err(kw, format!("'{other}' : missing closing parenthesis")));
            };
            // `set-var-fmt` accepts any scope, like the oracle; `set-var` / `unset-var`
            // are restricted to `check.`.
            if !fmt_mode && (!var_name.starts_with("check.") || var_name.contains(',') || var_name.len() == "check.".len()) {
                return Err(check_err(
                    kw,
                    format!("'{other}' : only variables of the 'check' scope are supported (check.<name>)"),
                ));
            }
            if fmt_mode && (var_name.contains(',') || var_name.is_empty()) {
                return Err(check_err(
                    kw,
                    format!("'{other}' : invalid variable name '{var_name}'"),
                ));
            }
            if set {
                if fmt_mode {
                    let fmt = tokens.get(2).map(|t| t.text.as_str()).unwrap_or("");
                    rules.push(HttpCheckAction::SetVarFmt {
                        var_name: var_name.to_string(),
                        fmt: fmt.to_string(),
                    });
                } else {
                    let Some(expr) = tokens.get(2) else {
                        return Err(check_err(kw, format!("'{other}' expects an expression")));
                    };
                    rules.push(HttpCheckAction::SetVar { var_name: var_name.to_string(), expr: expr.text.clone() });
                }
            } else {
                rules.push(HttpCheckAction::UnsetVar { var_name: var_name.to_string() });
            }
            Ok(())
        }
        other => Err(check_err(kw, format!("'http-check {other}' is not supported"))),
    }
}

#[allow(clippy::too_many_lines)]
pub(crate) fn parse_tcp_check_directive(
    rules: &mut Vec<TcpCheckAction>,
    tokens: &[Token],
    kw: &Token,
) -> Result<(), ConfigError> {
    if tokens.len() < 2 {
        return Err(ConfigError::new(
            kw.line,
            kw.col,
            "tcp-check requires a subcommand",
        ));
    }

    match tokens[1].text.as_str() {
        "connect" => {
            let mut port = None;
            let mut send_proxy = false;
            let mut linger = false;
            let mut comment = None;

            let mut i = 2;
            while i < tokens.len() {
                match tokens[i].text.as_str() {
                    "port" => {
                        i += 1;
                        let Some(t) = tokens.get(i) else {
                            return Err(check_err(kw, "'port' expects a port as argument"));
                        };
                        port = Some(parse_u16(t, "port")?);
                    }
                    "send-proxy" => send_proxy = true,
                    "linger" => linger = true,
                    "comment" => {
                        i += 1;
                        let Some(t) = tokens.get(i) else {
                            return Err(check_err(kw, "'comment' expects a string as argument"));
                        };
                        comment = Some(t.text.clone());
                    }
                    other => {
                        return Err(check_err(
                            kw,
                            format!("'tcp-check connect {other}' is not supported: Alcyon does not implement it"),
                        ));
                    }
                }
                i += 1;
            }

            rules.push(TcpCheckAction::Connect { port, send_proxy, linger, comment });
            Ok(())
        }
        // `send-lf` and `send-binary-lf` render their log-format string at check time;
        // `parse_logformat_string` (with `SMP_VAL_BE_CHK_RUL`) compiles it here, so a bad
        // fetch or converter is refused at load, not sent as written.
        "send-lf" | "send-binary-lf" => {
            let action = tokens[1].text.as_str();
            let Some(fmt) = tokens.get(2) else {
                return Err(check_err(kw, format!("'{0} {action}' : 'string' expects a {action} as argument.", kw.text)));
            };
            let mut comment = None;
            let mut i = 3;
            while i < tokens.len() {
                if tokens[i].text == "comment" {
                    i += 1;
                    let Some(t) = tokens.get(i) else {
                        return Err(check_err(kw, format!("'{0} {action}' : 'comment' expects a string as argument..", kw.text)));
                    };
                    comment = Some(t.text.clone());
                } else {
                    return Err(check_err(
                        kw,
                        format!("'{0} {action}' : expects 'comment' but got '{1}' as argument..", kw.text, tokens[i].text),
                    ));
                }
                i += 1;
            }
            rules.push(if action == "send-lf" {
                TcpCheckAction::SendLf { fmt: fmt.text.clone(), comment }
            } else {
                TcpCheckAction::SendBinaryLf { fmt: fmt.text.clone(), comment }
            });
            Ok(())
        }
        "send" => {
            if tokens.len() < 3 {
                return Err(ConfigError::new(
                    kw.line,
                    kw.col,
                    "tcp-check send requires data",
                ));
            }
            let data = tokens[2].text.clone().into_bytes();
            rules.push(TcpCheckAction::Send(data));
            Ok(())
        }
        "send-binary" => {
            if tokens.len() < 3 {
                return Err(ConfigError::new(
                    kw.line,
                    kw.col,
                    "tcp-check send-binary requires hex data",
                ));
            }
            let data = parse_hex_binary(&tokens[2].text).map_err(|e| {
                ConfigError::new(kw.line, kw.col, format!("invalid hex data: {e}"))
            })?;
            rules.push(TcpCheckAction::Send(data));
            Ok(())
        }
        "expect" => {
            if tokens.len() < 3 {
                return Err(check_err(
                    kw,
                    "'tcp-check expect' : expects at least a matching pattern as arguments.",
                ));
            }

            let mut negate = false;
            let mut min_recv = None;
            let mut comment = None;
            let mut pattern = None;
            let mut ok_status = TcpCheckExpectStatus::Unknown;
            let mut err_status = TcpCheckExpectStatus::Unknown;
            let mut tout_status = TcpCheckExpectStatus::Unknown;
            let mut status_code = None;
            let mut on_success = None;
            let mut on_error = None;

            let mut i = 2;
            while i < tokens.len() {
                // HAProxy (`parse_tcpcheck_expect`) resets `in_pattern` at the start of each
                // iteration and sets it when leading `!` characters are stripped; a bare `!`
                // token then rescans the following token *in the same iteration*
                // (`cur_arg++; goto rescan;`), so a `status-code` after any `!` is refused.
                let mut ptext = "";
                let mut in_pattern = false;
                'rescan: loop {
                    let mut t = tokens[i].text.as_str();
                    while t.starts_with('!') {
                        negate = true;
                        in_pattern = true;
                        t = &t[1..];
                    }
                    if !t.is_empty() {
                        ptext = t;
                        break 'rescan;
                    }
                    i += 1;
                    if i >= tokens.len() {
                        break 'rescan;
                    }
                }
                if ptext.is_empty() {
                    // A trailing bare `!`: HAProxy rescans the (now empty) argument
                    // terminator with `in_pattern` still set and reports it in the
                    // unknown-keyword error, whose text already ends in a period; the
                    // `'tcp-check expect' : %s.` wrapper adds the last one (hence `..`).
                    return Err(check_err(
                        kw,
                        "'tcp-check expect' : 'only supports min-recv, '[!]binary', '[!]string', \
                         '[!]rstring', '[!]string-lf''[!]rbinary', '[!]binary-lf' or comment \
                         but got '' as argument..",
                    ));
                }
                if ptext == "min-recv" {
                    if in_pattern {
                        return Err(check_err(
                            kw,
                            "'tcp-check expect' : [!] not supported with 'min-recv'.",
                        ));
                    }
                    i += 1;
                    let Some(arg) = tokens.get(i) else {
                        return Err(check_err(
                            kw,
                            "'tcp-check expect' : 'min-recv' expects a integer as argument.",
                        ));
                    };
                    min_recv = Some(parse_min_recv(&arg.text, kw)?);
                    i += 1;
                    continue;
                }
                if ptext == "comment" {
                    if in_pattern {
                        return Err(check_err(
                            kw,
                            "'tcp-check expect' : [!] not supported with 'comment'.",
                        ));
                    }
                    i += 1;
                    let Some(arg) = tokens.get(i) else {
                        return Err(check_err(
                            kw,
                            "'tcp-check expect' : 'comment' expects a string as argument.",
                        ));
                    };
                    comment = Some(arg.text.clone());
                    i += 1;
                    continue;
                }

                if matches!(ptext, "string" | "binary" | "rstring" | "rbinary" | "string-lf" | "binary-lf") && pattern.is_some() {
                    return Err(check_err(kw, "only one pattern expected"));
                }
                match ptext {
                    "on-success" | "on-error" => {
                        if in_pattern {
                            return Err(ConfigError::new(
                                kw.line,
                                kw.col,
                                format!("'tcp-check expect' : [!] not supported with '{ptext}'."),
                            ));
                        }
                        i += 1;
                        let Some(t) = tokens.get(i) else {
                            return Err(ConfigError::new(
                                kw.line,
                                kw.col,
                                format!("'tcp-check expect' : '{ptext}' expects a string as argument."),
                            ));
                        };
                        if ptext == "on-success" {
                            on_success = Some(t.text.clone());
                        } else {
                            on_error = Some(t.text.clone());
                        }
                        i += 1;
                        continue;
                    }
                    "string" => {
                        i += 1;
                        let Some(arg) = tokens.get(i) else {
                            return Err(check_err(
                                kw,
                                "'tcp-check expect' : 'string' expects a <pattern> as argument.",
                            ));
                        };
                        pattern = Some(TcpCheckExpectPattern::String(arg.text.clone()));
                    }
                    // `string-lf` / `binary-lf`: the argument is a log-format, compiled at
                    // check time from the check's session (`parse_tcpcheck_expect`).
                    "string-lf" => {
                        i += 1;
                        let Some(arg) = tokens.get(i) else {
                            return Err(check_err(
                                kw,
                                "'tcp-check expect' : 'string-lf' expects a <pattern> as argument.",
                            ));
                        };
                        pattern = Some(TcpCheckExpectPattern::StringLf(arg.text.clone()));
                    }
                    "binary-lf" => {
                        i += 1;
                        let Some(arg) = tokens.get(i) else {
                            return Err(check_err(
                                kw,
                                "'tcp-check expect' : 'binary-lf' expects a <pattern> as argument.",
                            ));
                        };
                        pattern = Some(TcpCheckExpectPattern::BinaryLf(arg.text.clone()));
                    }
                    "binary" => {
                        i += 1;
                        let Some(arg) = tokens.get(i) else {
                            return Err(check_err(
                                kw,
                                "'tcp-check expect' : 'binary' expects a <pattern> as argument.",
                            ));
                        };
                        let b = parse_hex_binary(&arg.text).map_err(|e| {
                            ConfigError::new(kw.line, kw.col, format!("invalid hex pattern: {e}"))
                        })?;
                        pattern = Some(TcpCheckExpectPattern::Binary(b));
                    }
                    "rstring" => {
                        i += 1;
                        let Some(arg) = tokens.get(i) else {
                            return Err(check_err(
                                kw,
                                "'tcp-check expect' : 'rstring' expects a <pattern> as argument.",
                            ));
                        };
                        validate_regex_nocapture(arg)?;
                        pattern = Some(TcpCheckExpectPattern::RString(arg.text.clone()));
                    }
                    "rbinary" => {
                        // `HAProxy` compiles the pattern with `regex_comp` (`RE_NOCAPS`) and
                        // matches it against the reply dumped as uppercase hexadecimal.
                        i += 1;
                        let Some(arg) = tokens.get(i) else {
                            return Err(check_err(
                                kw,
                                "'tcp-check expect' : 'rbinary' expects a <pattern> as argument.",
                            ));
                        };
                        validate_regex_nocapture(arg)?;
                        pattern = Some(TcpCheckExpectPattern::RBinary(arg.text.clone()));
                    }
                    "ok-status" | "error-status" | "tout-status" => {
                        if in_pattern {
                            return Err(ConfigError::new(
                                kw.line,
                                kw.col,
                                format!("[!] not supported with '{ptext}'"),
                            ));
                        }
                        i += 1;
                        let Some(val) = tokens.get(i) else {
                            return Err(ConfigError::new(
                                kw.line,
                                kw.col,
                                format!("'{ptext}' expects a string as argument"),
                            ));
                        };
                        let st = parse_expect_status(kw, ptext, &val.text)?;
                        match ptext {
                            "ok-status" => ok_status = st,
                            "error-status" => err_status = st,
                            _ => tout_status = st,
                        }
                    }
                    "status-code" => {
                        // The directive error is framed by the parser as `'tcp-check expect' : %s.`,
                        // so the message as logged carries the frame and the trailing period.
                        if in_pattern {
                            return Err(check_err(kw, "'tcp-check expect' : [!] not supported with 'status-code'."));
                        }
                        i += 1;
                        let Some(arg) = tokens.get(i) else {
                            return Err(check_err(kw, "'tcp-check expect' : 'status-code' expects an expression as argument."));
                        };
                        status_code = Some((arg.text.clone(), kw.line));
                    }
                    "rstring-lf" => {
                        return Err(ConfigError::new(
                            kw.line,
                            kw.col,
                            format!(
                                "'tcp-check expect {ptext}' is not supported: Alcyon does not implement it, and the \
                                 rule would be evaluated without it"
                            ),
                        ));
                    }
                    other => {
                        return Err(ConfigError::new(
                            kw.line,
                            kw.col,
                            format!("'tcp-check expect {other}' is not supported"),
                        ));
                    }
                }
                i += 1;
            }

            if pattern.is_none() && status_code.is_none() && on_success.is_none() && on_error.is_none() {
                return Err(check_err(
                    kw,
                    "'tcp-check expect' : pattern not found.",
                ));
            }

            rules.push(TcpCheckAction::Expect {
                pattern,
                negate,
                min_recv,
                comment,
                ok_status,
                err_status,
                tout_status,
                status_code,
                on_success,
                on_error,
                line: kw.line,
            });
            Ok(())
        }
        "comment" => {
            let Some(t) = tokens.get(2) else {
                return Err(check_err(kw, "'comment' expects a string as argument"));
            };
            rules.push(TcpCheckAction::Comment(t.text.clone()));
            Ok(())
        }
        other if other.starts_with("set-var(") || other.starts_with("set-var-fmt(") || other.starts_with("unset-var(") => {
            let (is_fmt, is_set, var_name) = parse_var_token(kw, other)?;
            if var_name.is_empty() || var_name.contains(',') {
                return Err(check_err(
                    kw,
                    format!("'{other}' : only variables of the 'check' scope are supported (check.<name>)"),
                ));
            }
            if is_set {
                let Some(expr) = tokens.get(2) else {
                    return Err(check_err(kw, format!("'{other}' expects an expression")));
                };
                if is_fmt {
                    rules.push(TcpCheckAction::SetVarFmt { var_name, fmt: expr.text.clone() });
                } else {
                    rules.push(TcpCheckAction::SetVar { var_name, expr: expr.text.clone() });
                }
            } else {
                rules.push(TcpCheckAction::UnsetVar { var_name });
            }
            Ok(())
        }
        other => Err(ConfigError::new(
            kw.line,
            kw.col,
            format!("'tcp-check {other}' is not supported"),
        )),
    }
}

/// The PROXY protocol header a check's connect sends (`init_srv_check`, src/check.c): for a
/// server with neither a check port nor a check address, the server's `send-proxy` and
/// `send-proxy-v2` turn the check's header on, in addition to `check-send-proxy`; the
/// version is v2 only for a `send-proxy-v2` server.
fn check_connect_send_proxy(server: &Server) -> CheckSendProxy {
    let send = server.check_send_proxy
        || (server.check_port.is_none()
            && server.check_addr().is_none()
            && (server.send_proxy || server.send_proxy_v2));
    if send {
        CheckSendProxy::version(server.send_proxy_v2)
    } else {
        CheckSendProxy::None
    }
}

pub(crate) fn build_resolved_http_check(
    httpchk: Option<&HttpChkConfig>,
    http_checks: &[HttpCheckAction],
    server: &Server,
) -> ResolvedHttpCheck {
    let mut steps = Vec::new();
    let mut send_state = false;
    // `http-check disable-on-404` is a flag: a `404` health-check response passes the check
    // conditionally (`L7OKC`) and puts the server in `NOLB` instead of `DOWN`.
    let mut disable_on_404 = false;
    let mut pending_comment: Option<&String> = None;
    let server_send_proxy = server.send_proxy || server.send_proxy_v2;

    // HAProxy adds an implicit initial connect if the ruleset does not start with one
    // (ignoring comments, send-state, and variable rules).
    let starts_with_connect = http_checks
        .iter()
        .find(|a| {
            !matches!(
                a,
                HttpCheckAction::Comment(_)
                    | HttpCheckAction::SendState
                    | HttpCheckAction::DisableOn404
                    | HttpCheckAction::SetVar { .. }
                    | HttpCheckAction::UnsetVar { .. }
                    | HttpCheckAction::SetVarFmt { .. }
            )
        })
        .is_some_and(|a| matches!(a, HttpCheckAction::Connect { .. }));

    if !starts_with_connect {
        steps.push(ResolvedHttpStep::Connect {
            addr: None,
            port: server.check_port,
            // The server's `check-send-proxy` applies only to the default (implicit)
            // connect; an explicit `http-check connect` has its own `send-proxy`.
            linger: false,
            send_proxy: check_connect_send_proxy(server),
        });
    }

    let has_explicit_send = http_checks.iter().any(|a| matches!(a, HttpCheckAction::Send { .. }));
    // `parse_httpchk_option` sets the method, URI and version together (its defaults are
    // `OPTIONS`, `/`, `HTTP/1.0`), and an inherited request is cleared as a whole, so the
    // three are all present or all absent: no default is needed here.
    let implicit = httpchk
        .filter(|_| !has_explicit_send)
        .and_then(|h| Some((h.method.clone()?, h.uri.clone()?, h.version.clone()?, h)));
    if let Some((method, uri, version, h)) = implicit {
        steps.push(ResolvedHttpStep::Send(ResolvedHttpSend {
            method,
            uri,
            uri_lf: false,
            version,
            host: h.host.clone(),
            headers: Vec::new(),
            body: None,
            body_lf: false,
        }));
    }

    // `HAProxy` numbers each `http-check` line it keeps as a rule (all but `send-state`
    // and `disable-on-404`, which are flags) from 0, in order.
    let mut rule_index = 0usize;

    for act in http_checks {
        let index = rule_index;
        if !matches!(act, HttpCheckAction::SendState | HttpCheckAction::DisableOn404) {
            rule_index += 1;
        }
        match act {
            HttpCheckAction::Send {
                method: req_method,
                uri: req_uri,
                uri_lf: req_uri_lf,
                version: req_version,
                headers: req_headers,
                body: req_body,
                body_lf: req_body_lf,
            } => {
                steps.push(ResolvedHttpStep::Send(ResolvedHttpSend {
                    method: req_method
                        .clone()
                        .or_else(|| httpchk.and_then(|h| h.method.clone()))
                        .unwrap_or_else(|| "OPTIONS".to_string()),
                    uri: req_uri
                        .clone()
                        .or_else(|| httpchk.and_then(|h| h.uri.clone()))
                        .unwrap_or_else(|| "/".to_string()),
                    uri_lf: *req_uri_lf,
                    version: req_version
                        .clone()
                        .or_else(|| httpchk.and_then(|h| h.version.clone()))
                        .unwrap_or_else(|| "HTTP/1.0".to_string()),
                    host: httpchk.and_then(|h| h.host.clone()),
                    headers: req_headers.clone(),
                    body: req_body.clone(),
                    body_lf: *req_body_lf,
                }));
            }
            HttpCheckAction::Expect {
                pattern,
                negate,
                min_recv,
                comment,
                on_success,
                on_error,
                ok_status,
                err_status,
                tout_status,
                status_code,
                ..
            } => {
                steps.push(ResolvedHttpStep::Expect(ResolvedHttpExpectRule {
                    // `None` means the rule defers its `pattern not found` refusal to the
                    // load-time validation (`rule_exprs`); that validation always refuses
                    // the rule, so this placeholder is never evaluated.
                    pattern: pattern.clone().unwrap_or(HttpCheckExpectPattern::Status(vec![(200, 399)])),
                    negate: *negate,
                    min_recv: *min_recv,
                    comment: comment.clone().or_else(|| pending_comment.cloned()),
                    on_success: on_success.clone(),
                    on_error: on_error.clone(),
                    status_code: status_code.clone(),
                    step: index + 1,
                    ok_status: *ok_status,
                    err_status: *err_status,
                    tout_status: *tout_status,
                }));
            }
            HttpCheckAction::SetVar { var_name, expr } => {
                steps.push(ResolvedHttpStep::SetVar {
                    var_name: var_name.clone(),
                    expr: expr.clone(),
                });
            }
            HttpCheckAction::UnsetVar { var_name } => {
                steps.push(ResolvedHttpStep::UnsetVar {
                    var_name: var_name.clone(),
                });
            }
            HttpCheckAction::SetVarFmt { var_name, fmt } => {
                steps.push(ResolvedHttpStep::SetVarFmt {
                    var_name: var_name.clone(),
                    fmt: fmt.clone(),
                });
            }
            HttpCheckAction::Connect { addr, port, send_proxy: sp, linger } => {
                steps.push(ResolvedHttpStep::Connect {
                    addr: *addr,
                    port: port.or(server.check_port),
                    linger: *linger,
                    send_proxy: if *sp || server_send_proxy {
                        CheckSendProxy::version(server.send_proxy_v2)
                    } else {
                        CheckSendProxy::None
                    },
                });
            }
            HttpCheckAction::Comment(c) => {
                pending_comment = Some(c);
                continue;
            }
            HttpCheckAction::SendState => {
                send_state = true;
            }
            HttpCheckAction::DisableOn404 => {
                disable_on_404 = true;
            }
        }
        pending_comment = None;
    }

    let needs_implicit_expect = !steps
        .iter()
        .rev()
        .take_while(|s| !matches!(s, ResolvedHttpStep::Send(_)))
        .any(|s| matches!(s, ResolvedHttpStep::Expect(_)));

    if needs_implicit_expect {
        steps.push(ResolvedHttpStep::Expect(ResolvedHttpExpectRule {
            pattern: HttpCheckExpectPattern::Status(vec![(200, 399)]),
            negate: false,
            min_recv: -1,
            comment: None,
            on_success: None,
            on_error: None,
            status_code: None,
            // After the request: the implicit send of `option httpchk` is rule 0 when
            // the section has no `http-check` line.
            step: rule_index.max(1) + 1,
            ok_status: None,
            err_status: None,
            tout_status: None,
        }));
    }

    // `HAProxy` reports the success through the `ok_status` of the last rule that sets
    // its current step (connect, send or expect); the default `L7OKD` is the same as
    // none of them.
    let ok_status = steps
        .iter()
        .rev()
        .find(|s| matches!(s, ResolvedHttpStep::Connect { .. } | ResolvedHttpStep::Send(_) | ResolvedHttpStep::Expect(_)))
        .and_then(|s| match s {
            ResolvedHttpStep::Expect(r) => r.ok_status,
            _ => None,
        });

    ResolvedHttpCheck {
        send_state,
        steps,
        ok_status,
        disable_on_404,
    }
}

pub(crate) fn build_resolved_tcp_steps(
    tcp_checks: &[TcpCheckAction],
    server: &Server,
) -> Vec<ResolvedTcpStep> {
    let mut steps = Vec::new();
    // HAProxy adds a connect only when the first rule is not one; variable rules and
    // comments before it do not count as the first rule.
    let has_connect = tcp_checks
        .iter()
        .find(|a| {
            !matches!(
                a,
                TcpCheckAction::Comment(_)
                    | TcpCheckAction::SetVar { .. }
                    | TcpCheckAction::SetVarFmt { .. }
                    | TcpCheckAction::UnsetVar { .. }
            )
        })
        .is_some_and(|a| matches!(a, TcpCheckAction::Connect { .. }));

    if !has_connect {
        steps.push(ResolvedTcpStep::Connect {
            port: server.check_port,
            // The server's `check-send-proxy` applies only to the default (implicit)
            // connect; an explicit `tcp-check connect` has its own `send-proxy`.
            linger: false,
            send_proxy: check_connect_send_proxy(server),
            implicit: true,
            rule_port: None,
            comment: None,
        });
    }

    for act in tcp_checks {
        match act {
            TcpCheckAction::Connect { port, send_proxy, linger, comment } => {
                steps.push(ResolvedTcpStep::Connect {
                    port: port.or(server.check_port),
                    linger: *linger,
                    send_proxy: if *send_proxy || server.send_proxy || server.send_proxy_v2 {
                        CheckSendProxy::version(server.send_proxy_v2)
                    } else {
                        CheckSendProxy::None
                    },
                    implicit: false,
                    rule_port: *port,
                    comment: comment.clone(),
                });
            }
            TcpCheckAction::Send(data) => {
                steps.push(ResolvedTcpStep::Send(data.clone()));
            }
            TcpCheckAction::SendLf { fmt, comment } => {
                steps.push(ResolvedTcpStep::SendLf {
                    fmt: fmt.clone(),
                    binary: false,
                    comment: comment.clone(),
                });
            }
            TcpCheckAction::SendBinaryLf { fmt, comment } => {
                steps.push(ResolvedTcpStep::SendLf {
                    fmt: fmt.clone(),
                    binary: true,
                    comment: comment.clone(),
                });
            }
            TcpCheckAction::Expect {
                pattern,
                negate,
                min_recv,
                comment,
                ok_status,
                err_status,
                tout_status,
                status_code,
                on_success,
                on_error,
                ..
            } => {
                steps.push(ResolvedTcpStep::Expect {
                    // `None` means the rule defers its `pattern not found` refusal to the
                    // load-time validation (`rule_exprs`); that validation always refuses
                    // the rule, so this placeholder is never evaluated.
                    pattern: pattern.as_ref().map(ResolvedTcpExpectPattern::from).unwrap_or(ResolvedTcpExpectPattern::String(String::new())),
                    negate: *negate,
                    min_recv: min_recv.unwrap_or(-1),
                    comment: comment.clone(),
                    ok_status: *ok_status,
                    err_status: *err_status,
                    tout_status: *tout_status,
                    status_code: status_code.as_ref().map(|(e, _)| e.clone()),
                    on_success: on_success.clone(),
                    on_error: on_error.clone(),
                });
            }
            TcpCheckAction::Comment(c) => {
                steps.push(ResolvedTcpStep::Comment(c.clone()));
            }
            TcpCheckAction::SetVar { var_name, expr } => {
                steps.push(ResolvedTcpStep::SetVar { var_name: var_name.clone(), expr: expr.clone() });
            }
            TcpCheckAction::SetVarFmt { var_name, fmt } => {
                steps.push(ResolvedTcpStep::SetVarFmt { var_name: var_name.clone(), fmt: fmt.clone() });
            }
            TcpCheckAction::UnsetVar { var_name } => {
                steps.push(ResolvedTcpStep::UnsetVar { var_name: var_name.clone() });
            }
        }
    }

    steps
}

pub(crate) fn register_checks_from_config(config: &Config) {
    clear_resolved_checks();
    let mut proxy_idx = 0;

    for listen in &config.listens {
        register_section_checks(
            proxy_idx,
            listen.httpchk.as_ref(),
            listen.proto_check.as_ref(),
            &listen.http_checks,
            &listen.tcp_checks,
            listen.tcp_check,
            &listen.servers,
            &listen.server_extras,
            &config.healthchecks,
            listen.default_server.as_ref().and_then(|d| d.healthcheck.as_deref()),
        );
        proxy_idx += 1;
    }

    for backend in &config.backends {
        register_section_checks(
            proxy_idx,
            backend.httpchk.as_ref(),
            backend.proto_check.as_ref(),
            &backend.http_checks,
            &backend.tcp_checks,
            backend.tcp_check,
            &backend.servers,
            &backend.server_extras,
            &config.healthchecks,
            backend.default_server.as_ref().and_then(|d| d.healthcheck.as_deref()),
        );
        proxy_idx += 1;
    }
}

/// Resolves the health-check ruleset for a single server given the section's check template.
#[must_use]
pub fn resolve_check_for_server(
    tmpl: Option<&crate::ast::ProxyCheckTemplate>,
    server: &Server,
) -> ResolvedCheckConfig {
    // Only `add server` calls this. HAProxy ORs the server's `send-proxy` into its checks for
    // static servers only (`init_srv_check`, src/check.c: `if (!(srv->flags & SRV_F_DYNAMIC))`):
    // a dynamic server's checks send the PROXY header for `check-send-proxy` alone
    // (reg-test server/cli_add_check_server.vtc, s4 fails, s5 succeeds).
    let mut dynamic = server.clone();
    dynamic.send_proxy = false;
    dynamic.send_proxy_v2 = false;
    let server = &dynamic;
    match tmpl {
        Some(t) => resolve_section_check_parts(
            t.httpchk.as_ref(),
            t.proto_check.as_ref(),
            &t.http_checks,
            &t.tcp_checks,
            t.tcp_check,
            server,
        ),
        None => resolve_section_check_parts(None, None, &[], &[], false, server),
    }
}

fn resolve_section_check_parts(
    httpchk: Option<&HttpChkConfig>,
    proto_check: Option<&ProtoCheckConfig>,
    http_checks: &[HttpCheckAction],
    tcp_checks: &[TcpCheckAction],
    tcp_check: bool,
    server: &Server,
) -> ResolvedCheckConfig {
    if let Some(proto) = proto_check {
        match proto {
            ProtoCheckConfig::Redis => ResolvedCheckConfig::Redis,
            ProtoCheckConfig::Smtp { cmd } => ResolvedCheckConfig::Smtp(cmd.clone()),
            ProtoCheckConfig::Ldap => ResolvedCheckConfig::Ldap,
            ProtoCheckConfig::Mysql { user, version } => ResolvedCheckConfig::Mysql {
                user: user.clone(),
                version: *version,
            },
            ProtoCheckConfig::Pgsql { user } => ResolvedCheckConfig::Pgsql {
                user: user.clone(),
            },
            ProtoCheckConfig::SslHello => ResolvedCheckConfig::SslHello,
            ProtoCheckConfig::Spop => ResolvedCheckConfig::Spop,
        }
    } else if tcp_check || !tcp_checks.is_empty() {
        let steps = build_resolved_tcp_steps(tcp_checks, server);
        ResolvedCheckConfig::TcpSteps(steps)
    } else if httpchk.is_some() {
        let chk = build_resolved_http_check(httpchk, http_checks, server);
        ResolvedCheckConfig::Http(Box::new(chk))
    } else {
        // A plain check: the PROXY protocol is sent for `check-send-proxy` and, when there
        // is neither a check port nor a check address, for the server's `send-proxy` and
        // `send-proxy-v2` (as in `init_srv_check`).
        ResolvedCheckConfig::TcpConnect { send_proxy: check_connect_send_proxy(server) }
    }
}

pub(crate) fn register_section_checks(
    proxy_idx: usize,
    httpchk: Option<&HttpChkConfig>,
    proto_check: Option<&ProtoCheckConfig>,
    http_checks: &[HttpCheckAction],
    tcp_checks: &[TcpCheckAction],
    tcp_check: bool,
    servers: &[Server],
    extras: &crate::ast::server::ServerExtras,
    healthchecks: &[crate::ast::HealthcheckSection],
    default_healthcheck: Option<&str>,
) {
    // The servers of a section mostly resolve to the same check (the server's `port` is
    // folded in, so not always): they share the previous one's when it is equal.
    let mut shared: Option<std::sync::Arc<ResolvedCheckConfig>> = None;
    for (server_idx, server) in servers.iter().enumerate() {
        if !server.check {
            continue;
        }
        // A server with a named healthcheck resolves against the section's check parts,
        // not the backend's (`srv_parse_healthcheck`); the rest resolve against the
        // section's own template.
        let own = extras
            .healthcheck
            .iter()
            .find(|(i, _)| *i == server_idx as u32)
            .map(|(_, h)| h.as_ref());
        let name = own.or(default_healthcheck);
        let named = name.and_then(|n| healthchecks.iter().find(|h| h.name == n));
        let resolved = match named {
            Some(hc) => resolve_section_check_parts(
                hc.httpchk.as_ref(),
                hc.proto_check.as_ref(),
                &hc.http_checks,
                &hc.tcp_checks,
                hc.tcp_check,
                server,
            ),
            None => resolve_section_check_parts(
                httpchk,
                proto_check,
                http_checks,
                tcp_checks,
                tcp_check,
                server,
            ),
        };

        let resolved = match shared.take() {
            Some(prev) if *prev == resolved => prev,
            _ => std::sync::Arc::new(resolved),
        };
        register_resolved_check(proxy_idx, server_idx, std::sync::Arc::clone(&resolved));
        register_resolved_check_for_addr(server.addr, std::sync::Arc::clone(&resolved));
        if let Some(port) = server.check_port {
            register_resolved_check_for_addr(
                SocketAddr::new(server.addr.ip(), port),
                std::sync::Arc::clone(&resolved),
            );
        }
        shared = Some(resolved);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The `ok-status` of a rule does not apply when the check completes on another
    /// rule: the last rule it runs (a `connect`) reports the success, not the expect.
    #[test]
    fn an_ok_status_does_not_apply_when_the_check_completes_on_another_rule() {
        let server = Server::default();
        let expect = |ok_status| HttpCheckAction::Expect {
            pattern: Some(HttpCheckExpectPattern::Status(vec![(200, 399)])),
            negate: false,
            min_recv: -1,
            comment: None,
            on_success: None,
            on_error: None,
            ok_status,
            err_status: None,
            tout_status: None,
            status_code: None,
            line: 1,
        };
        let last_rule_is_connect = build_resolved_http_check(
            None,
            &[expect(Some("L6OK")), HttpCheckAction::Connect { addr: None, port: None, send_proxy: false, linger: false }],
            &server,
        );
        assert_eq!(last_rule_is_connect.ok_status, None);
        let last_rule_is_expect = build_resolved_http_check(
            None,
            &[expect(Some("L6OK")), expect(Some("L4OK"))],
            &server,
        );
        assert_eq!(last_rule_is_expect.ok_status, Some("L4OK"));
    }
}

