// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

use crate::HeadersBinOp;
use super::{
    args_end, parse_acl_condition_from_tokens, parse_error_body_args,
    parse_gpc_array_action, parse_sc_counter_action, parse_sc_counter_action_oracle, parse_u16,
    ConfigError, ErrorPageSource,
    AclCondition, HttpAfterResAction, HttpAfterResRule, HttpReqAction, HttpReqRule, HttpResAction,
    HttpResRule, Located, LogLevel, RedirectCookie, RedirectKind, RedirectRule, RetriesValue, BwlimValue, Token,
};

/// The single sample expression at `tokens[2]` and the optional condition after it, as
/// `sample_parse_expr` then `parse_rule_cond` take them: a second word that is not
/// `if`/`unless` is refused, as is a word that cannot name a fetch.
fn parse_one_expr_and_cond(
    tokens: &[Token],
    act_token: &Token,
) -> Result<(String, Option<AclCondition>), ConfigError> {
    let act = &act_token.text;
    let Some(expr) = tokens.get(2).filter(|t| !matches!(t.text.as_str(), "" | "if" | "unless")) else {
        return Err(ConfigError::new(act_token.line, act_token.col, format!("error detected while parsing 'http-request {act}' rule : missing fetch method.")));
    };
    if !expr.text.starts_with(|c: char| c.is_ascii_alphabetic()) {
        return Err(ConfigError::new(expr.line, expr.col, format!("unknown fetch method '{}'", expr.text)));
    }
    Ok((expr.text.clone(), expect_cond_at(tokens, 3, act_token)?))
}

/// `return [status <code>] [content-type <t>] [body source] [hdr <name> <fmt>]... [if|unless <cond>]`,
/// the arguments of `http-request return` and `http-response return` alike
/// (`http_parse_http_reply`): status, content type, formatted body, error page, condition.
#[allow(clippy::type_complexity)]
fn parse_return_action(
    list: &str,
    tokens: &[Token],
    act_token: &Token,
) -> Result<(u16, Option<String>, Option<String>, Option<ErrorPageSource>, Option<AclCondition>), ConfigError> {
    let cond_idx = args_end(tokens, 2);
    let limit = cond_idx.unwrap_or(tokens.len());

    // `errorfiles <name>` (if present) must pick a single status code out of a whole
    // section, so `status` is resolved first, in a pre-scan, exactly like HAProxy's own
    // two-pass argument parsing for this action; the last `status` wins, as at runtime.
    let mut status = 200u16;
    for i in 2..limit {
        if tokens[i].text == "status" && i + 1 < limit {
            status = parse_u16(&tokens[i + 1], "status")?;
        }
    }

    let (content_type, lf_string, error_page) = parse_error_body_args(tokens, 2, limit, status, Some((list, act_token)))?;

    let cond = if let Some(idx) = cond_idx {
        parse_acl_condition_from_tokens(&tokens[idx..])?
    } else {
        None
    };
    Ok((status, content_type, lf_string, error_page, cond))
}

/// The optional `if`/`unless` condition starting at `tokens[at]`; any other word there is
/// refused, as `HAProxy` refuses it.
/// The `reason <text>` of `set-status <code> reason <text>` (`tokens[3]`, `tokens[4]`), as
/// `HAProxy`'s `parse_http_set_status` takes it: `reason` followed by anything but `if` or
/// `unless`. The text is literal (measured: `%[...]` is not expanded).
fn set_status_reason(tokens: &[Token], what: &str) -> Result<Option<String>, ConfigError> {
    let reason = match (tokens.get(3), tokens.get(4)) {
        (Some(k), Some(t)) if k.text == "reason" && t.text != "if" && t.text != "unless" => Some(t.text.clone()),
        _ => None,
    };
    // Whatever follows has to be the condition, or nothing (`HAProxy`: "expects either 'if'
    // or 'unless' followed by a condition but found ...").
    if let Some(t) = tokens.get(if reason.is_some() { 5 } else { 3 }) {
        if t.text != "if" && t.text != "unless" {
            return Err(ConfigError::new(
                t.line,
                t.col,
                format!("'{what} set-status' expects either 'if' or 'unless' followed by a condition but found '{}'.", t.text),
            ));
        }
    }
    Ok(reason)
}

/// `strict-mode on|off` and the condition after it (`http_parse_strict_mode`,
/// `src/http_act.c`): exactly one value, `on` or `off`; any other value is refused, and so is
/// a missing one.
fn strict_mode_arg(list: &str, tokens: &[Token], act_token: &Token) -> Result<(bool, Option<AclCondition>), ConfigError> {
    let refuse = |t: &Token, msg: String| {
        ConfigError::new(t.line, t.col, format!("error detected while parsing '{list} strict-mode' rule : {msg}"))
    };
    let on = match tokens.get(2).map(|t| (t, t.text.as_str())) {
        Some((_, "on")) => true,
        Some((_, "off")) => false,
        Some((t, other)) => return Err(refuse(t, format!("Unexpected value '{other}'. Only 'on' and 'off' are supported."))),
        None => return Err(refuse(act_token, "expects exactly 1 arguments.".to_string())),
    };
    Ok((on, expect_cond_in(list, tokens, 3, act_token)?))
}

/// The pattern-file actions of `src/http_act.c` (`parse_http_set_map`, one parse function
/// for `add-acl`, `del-acl`, `set-map` and `del-map`): the file is given inside the action's
/// own parentheses (`add-acl(<file>)`, the `file@`/`opt@`/`virt@` prefix included), the key
/// is the following argument and `set-map` takes one more, the value; key and value are
/// log-format strings. Returns `(file, key, value, cond)`, `value` for `set-map` only.
fn parse_pat_file_action(
    list: &str,
    tokens: &[Token],
    act_token: &Token,
) -> Result<(String, String, Option<String>, Option<AclCondition>), ConfigError> {
    let name = act_token.text.split_once('(').map_or("", |(n, _)| n);
    let refuse = |args: usize| {
        ConfigError::new(
            act_token.line,
            act_token.col,
            format!("error detected while parsing '{list} {}' rule : expects exactly {args} arguments.", act_token.text),
        )
    };
    // `HAProxy` counts the arguments before reading the file.
    if name == "set-map" && (tokens.get(2).is_none() || tokens.get(3).is_none()) {
        return Err(refuse(2));
    }
    let Some(key_tok) = tokens.get(2) else {
        return Err(refuse(1));
    };
    // The key and the value are taken by position, as `HAProxy` does: a token whose text is
    // `if` is still an argument, and the condition starts after them.
    let (value, at) = match name {
        "set-map" => (Some(tokens[3].text.clone()), 4),
        _ => (None, 3),
    };
    // The file is the action's own token with `name(` and the last byte dropped: `/f` for
    // `add-acl(/f)`. A token whose parentheses do not balance keeps whatever is left inside
    // and is no error: the name then matches no registered reference and the action does
    // nothing, as in `HAProxy`.
    let end = act_token.text.len().saturating_sub(1).max(8);
    let file = act_token.text.get(8..end).unwrap_or("").to_string();
    let cond = expect_cond_in(list, tokens, at, act_token)?;
    Ok((file, key_tok.text.clone(), value, cond))
}

/// The condition after the one `<format>` argument of `set-path`, `set-pathq`, `set-query`,
/// `set-uri` and `set-method`: another word is refused with `HAProxy`'s arity message
/// (`parse_set_req_line`, `src/http_act.c`), not skipped.
fn one_fmt_cond(tokens: &[Token], act_token: &Token) -> Result<Option<AclCondition>, ConfigError> {
    if let Some(t) = tokens.get(3).filter(|t| t.text != "if" && t.text != "unless") {
        return Err(ConfigError::new(
            t.line,
            t.col,
            format!("error detected while parsing 'http-request {}' rule : expects exactly 1 argument <format>.", act_token.text),
        ));
    }
    expect_cond_at(tokens, 3, act_token)
}

fn expect_cond_at(tokens: &[Token], at: usize, act_token: &Token) -> Result<Option<AclCondition>, ConfigError> {
    expect_cond_in("http-request", tokens, at, act_token)
}

/// `do-ocsp-request [status-var <var>] [reason-var <var>]` (`parse_do_ocsp_request`,
/// `ssl_ocsp.c:2156`): the two options may come in either order, a `status-var` is
/// mandatory, and a condition may follow. `next` is the index just past the action
/// keyword (2 for `http-request`, 3 for `tcp-request content`).
pub(crate) fn parse_do_ocsp_request(
    list: &str,
    tokens: &[Token],
    act_token: &Token,
    next: usize,
) -> Result<(crate::ast::DoOcspRequest, Option<AclCondition>), ConfigError> {
    let mut status_var: Option<String> = None;
    let mut reason_var: Option<String> = None;
    let mut i = next;
    while let Some(t) = tokens.get(i) {
        match t.text.as_str() {
            "status-var" | "reason-var" => {
                let Some(name) = tokens.get(i + 1) else {
                    return Err(ConfigError::new(
                        t.line,
                        t.col,
                        format!(
                            "error detected while parsing '{list} do-ocsp-request' rule : expects a variable name after '{}'.",
                            t.text
                        ),
                    ));
                };
                if t.text == "status-var" {
                    status_var = Some(name.text.clone());
                } else {
                    reason_var = Some(name.text.clone());
                }
                i += 2;
            }
            _ => break,
        }
    }
    let Some(status_var) = status_var else {
        return Err(ConfigError::new(
            act_token.line,
            act_token.col,
            format!(
                "error detected while parsing '{list} do-ocsp-request' rule : a 'status-var' is mandatory."
            ),
        ));
    };
    let cond = expect_cond_in(list, tokens, i, act_token)?;
    Ok((crate::ast::DoOcspRequest { status_var, reason_var }, cond))
}

/// [`expect_cond_at`] for the rule list `list` (`http-request`, `http-response`).
fn expect_cond_in(list: &str, tokens: &[Token], at: usize, act_token: &Token) -> Result<Option<AclCondition>, ConfigError> {
    match tokens.get(at) {
        None => Ok(None),
        Some(t) if t.text == "if" || t.text == "unless" => parse_acl_condition_from_tokens(&tokens[at..]),
        Some(t) => Err(ConfigError::new(
            t.line,
            t.col,
            format!(
                "'{list} {}' expects either 'if' or 'unless' followed by a condition but found '{}'.",
                act_token.text, t.text
            ),
        )),
    }
}

/// The argument of `set-log-level` (`stream_parse_set_log_level`, `src/stream.c`): exactly
/// one, `silent` or a syslog level name, then the optional condition. What it becomes is
/// `s->logs.level`: -1 for `silent`, the level's syslog number plus one for a name;
/// anything else is refused. With `tcp_trailing` the refusal for a trailing word is the
/// `tcp-request` / `tcp-response` one ([`super::parse_rule_condition`]) instead of the
/// HTTP one ([`expect_cond_in`]).
pub(crate) fn parse_set_log_level_arg(
    list: &str,
    tokens: &[Token],
    act_token: &Token,
    tcp_trailing: bool,
) -> Result<(i8, Option<AclCondition>), ConfigError> {
    let bad = || {
        ConfigError::new(
            act_token.line,
            act_token.col,
            format!("'{list} set-log-level' expects exactly 1 argument (log level name or 'silent')"),
        )
    };
    // The argument follows the action keyword wherever it sits: `http-request` rules keep
    // it at `tokens[2]`, `tcp-request|response content` rules one further along (`tokens[3]`).
    let act_idx = tokens.iter().position(|t| std::ptr::eq(t, act_token)).unwrap_or(1);
    let Some(arg) = tokens.get(act_idx + 1) else {
        return Err(bad());
    };
    let level = if arg.text == "silent" {
        -1
    } else {
        super::logging::parse_level(arg).map_or(0, |l| match l {
            LogLevel::Emerg => 1,
            LogLevel::Alert => 2,
            LogLevel::Crit => 3,
            LogLevel::Err => 4,
            LogLevel::Warning => 5,
            LogLevel::Notice => 6,
            LogLevel::Info => 7,
            LogLevel::Debug => 8,
        })
    };
    if level == 0 {
        return Err(bad());
    }
    let cond = if tcp_trailing {
        super::parse_rule_condition(tokens, act_idx + 2).map(|(_, cond)| cond)?
    } else {
        expect_cond_in(list, tokens, act_idx + 2, act_token)?
    };
    Ok((level, cond))
}

/// The argument of `set-*-tos`/`set-*-mark` (`tcp_parse_set_tos`, `tcp_parse_set_mark`): an
/// integer (decimal or `0x` hex), or a sample expression. The expression is validated the way
/// the other expression arguments are, so an unknown fetch method is refused at load; the
/// integer is always accepted (including negatives and out-of-32-bit values, which are
/// clamped/`& 0xff` later by the kernel, as in HAProxy).
fn parse_tos_mark_arg(
    list: &str,
    tokens: &[Token],
    act_token: &Token,
    tcp_trailing: bool,
) -> Result<(String, Option<AclCondition>), ConfigError> {
    let act_idx = tokens.iter().position(|t| t.text == act_token.text).unwrap_or(0);
    let act = act_token.text.clone();
    let bad = || {
        ConfigError::new(
            act_token.line,
            act_token.col,
            format!("error detected in {list} while parsing '{list} {act}' rule : expects an argument."),
        )
    };
    let arg = tokens.get(act_idx + 1).filter(|t| !matches!(t.text.as_str(), "" | "if" | "unless"));
    let expr = match arg {
        Some(a) => a.text.clone(),
        None => return Err(bad()),
    };
    // The argument is an integer (decimal or `0x` hex) or a sample expression; it is validated
    // by `alcyon_rt::rule_exprs::validate_config` (which refuses an unknown fetch method and
    // the expression-section mismatches), so nothing more is checked here.
    let cond = if tcp_trailing {
        super::parse_rule_condition(tokens, act_idx + 2).map(|(_, cond)| cond)?
    } else {
        expect_cond_in(list, tokens, act_idx + 2, act_token)?
    };
    Ok((expr, cond))
}

/// The leading number of a word, the way `atoi` (`src/tools.c`) reads one: over whitespace,
/// a sign, then digits; what follows the digits is ignored, and a word with no number is 0.
fn atoi_word(text: &str) -> i32 {
    let b = text.as_bytes();
    let mut i = 0;
    while i < b.len() && b[i] <= b' ' {
        i += 1;
    }
    let sign: i32 = match b.get(i) {
        Some(b'+') => {
            i += 1;
            1
        }
        Some(b'-') => {
            i += 1;
            -1
        }
        _ => 1,
    };
    let start = i;
    while i < b.len() && b[i].is_ascii_digit() {
        i += 1;
    }
    if start == i {
        return 0;
    }
    let n = b[start..i].iter().fold(0i32, |acc, d| acc.saturating_mul(10).saturating_add(i32::from(d - b'0')));
    sign.saturating_mul(n)
}

/// The argument of `set-nice` (`stream_parse_set_nice`, `src/stream.c`): exactly one, an
/// integer read `atoi`-style and clamped to -1024..=1024, then the optional condition.
pub(crate) fn parse_set_nice_arg(list: &str, tokens: &[Token], act_token: &Token, tcp_trailing: bool) -> Result<(i16, Option<AclCondition>), ConfigError> {
    // The argument follows the action keyword wherever it sits: `http-request|response`
    // rules keep it at `tokens[2]`, `tcp-request|response content` rules one further along
    // (`tokens[3]`).
    let act_idx = tokens.iter().position(|t| std::ptr::eq(t, act_token)).unwrap_or(1);
    let Some(arg) = tokens.get(act_idx + 1) else {
        return Err(ConfigError::new(
            act_token.line,
            act_token.col,
            format!("'{list} set-nice' expects exactly 1 argument (integer value)"),
        ));
    };
    let nice = atoi_word(&arg.text).clamp(-1024, 1024);
    let cond = if tcp_trailing {
        super::parse_rule_condition(tokens, act_idx + 2).map(|(_, cond)| cond)?
    } else {
        expect_cond_in(list, tokens, act_idx + 2, act_token)?
    };
    Ok((nice as i16, cond))
}

/// The optional `rst-ttl <1-255>` of a `silent-drop` rule, `tokens[at]` on: the TTL and the
/// index of the token after it, or `None` when the option is absent. The messages are those
/// of `HAProxy` 3.5 (`parse_rst_ttl`/`strl2uic` in `src/tcp_act.c`).
pub(crate) fn parse_rst_ttl(tokens: &[Token], at: usize) -> Result<Option<(u8, usize)>, ConfigError> {
    let Some(opt) = tokens.get(at).filter(|t| t.text == "rst-ttl") else { return Ok(None) };
    let Some(v) = tokens.get(at + 1) else {
        return Err(ConfigError::new(opt.line, opt.col, "missing rst-ttl value"));
    };
    let err = |m: String| ConfigError::new(v.line, v.col, m);
    let digits = v.text.bytes().take_while(u8::is_ascii_digit).count();
    if v.text.starts_with('-') {
        return Err(err("valid rst-ttl values are [1-255]".into()));
    }
    if digits < v.text.len() {
        return Err(err(format!("invalid character starting at '{}' (value 1-255 expected)", &v.text[digits..])));
    }
    match v.text.parse::<u8>() {
        Ok(n @ 1..) => Ok(Some((n, at + 2))),
        _ => Err(err("valid rst-ttl values are [1-255]".into())),
    }
}

/// The one argument at `tokens[2]` (a `set-var` expression, a `set-var-fmt` format) and
/// the optional condition after it: a second word that is not `if`/`unless` is refused,
/// as `HAProxy` refuses it. Alcyon joined the words and set the variable to something else.
/// The value of `sc-set-gpt0`, `sc-set-gpt` and `sc-add-gpc` and the condition. HAProxy reads
/// the next word as the value's sample fetch, so `if`/`unless` there is `unknown fetch
/// method 'if'`; no word at all is accepted (the value is 0).
fn sc_value_and_cond(tokens: &[Token], kw: &str, act_token: &Token) -> Result<(String, Option<AclCondition>), ConfigError> {
    if let Some(t) = tokens.get(2).filter(|t| t.text == "if" || t.text == "unless") {
        return Err(ConfigError::new(
            t.line,
            t.col,
            format!("error detected while parsing '{kw} {}' rule : unknown fetch method '{}'.", act_token.text, t.text),
        ));
    }
    one_arg_and_cond(tokens, kw, act_token)
}

/// `parse_gpc_array_action` with the list's wording: the rule is named and the text ends
/// with a full stop.
fn http_gpc_action(
    act_str: &str,
    prefix: &str,
    act_token: &Token,
    list: &str,
) -> Result<Option<(usize, u8)>, ConfigError> {
    parse_gpc_array_action(act_str, prefix, act_token).map_err(|mut e| {
        e.message = format!("error detected while parsing '{list} {act_str}' rule : {}.", e.message);
        e
    })
}

/// `parse_gpc_array_action` with `http-after-response`'s wording: the same `HAProxy` function
/// (`parse_inc_gpc`, `parse_add_gpc` and `parse_set_gpt`, `src/stick_table.c`) is called for
/// the rule list, so only the named rule changes.
fn after_res_gpc_action(act_str: &str, prefix: &str, act_token: &Token) -> Result<Option<(usize, u8)>, ConfigError> {
    parse_gpc_array_action(act_str, prefix, act_token).map_err(|mut e| {
        e.message = format!("error detected while parsing 'http-after-response {act_str}' rule : {}.", e.message);
        e
    })
}


/// The legacy single-counter forms of `http-after-response`: `sc-inc-gpc0`, `sc-inc-gpc1`
/// and `sc-set-gpt0` with an optional `(<track ID>)`. `HAProxy`'s `parse_inc_gpc`/
/// `parse_set_gpt` (`src/stick_table.c`) read the ID with `strtol` and name the whole
/// argument in the error: `sc-inc-gpc0`/`sc-inc-gpc1` as
/// `invalid stick table track ID. Expects <arg>(<Track ID>)` and, out of range,
/// `invalid stick table track ID. The max allowed ID is 2 (tune.stick-counters)`;
/// `sc-set-gpt0` as `invalid stick table track ID '<arg>'. Expects sc-set-gpt0(<Track ID>)`
/// and, out of range, `invalid stick table track ID '<arg>'. The max allowed ID is 2`.
/// `strtol` reads nothing from `()`, so an empty `()` is 0, and the first non-digit only
/// has to be the `)`, so `sc-inc-gpc0(3)x` is 3.
fn after_res_sc_counter(act_str: &str, prefix: &str, act_token: &Token) -> Result<Option<u8>, ConfigError> {
    // The same reader as the request-side rules, so the ceiling follows `tune.stick-counters`.
    super::rules_tcp::parse_sc_counter_action(act_str, prefix, act_token)
}

/// `set-var`, `set-var-fmt` and `unset-var` without their `(<var-name>)` (`parse_store`).
fn refuse_bare_var_action(list: &str, act_token: &Token) -> Result<(), ConfigError> {
    let act = act_token.text.as_str();
    if matches!(act, "set-var" | "set-var-fmt" | "unset-var") {
        return Err(ConfigError::new(
            act_token.line,
            act_token.col,
            format!(
                "error detected while parsing '{list} {act}' rule : invalid or incomplete action '{act}'. Expects 'set-var(<var-name>)', 'set-var-fmt(<var-name>)' or 'unset-var(<var-name>)'."
            ),
        ));
    }
    Ok(())
}

fn one_arg_and_cond(tokens: &[Token], kw: &str, act_token: &Token) -> Result<(String, Option<AclCondition>), ConfigError> {
    let arg = tokens.get(2).filter(|t| t.text != "if" && t.text != "unless").map_or_else(String::new, |t| t.text.clone());
    let at = if arg.is_empty() { 2 } else { 3 };
    match tokens.get(at) {
        None => Ok((arg, None)),
        Some(t) if t.text == "if" || t.text == "unless" => Ok((arg, parse_acl_condition_from_tokens(&tokens[at..])?)),
        Some(t) => Err(ConfigError::new(
            t.line,
            t.col,
            format!(
                "'{kw} {}' expects either 'if' or 'unless' followed by a condition but found '{}'.",
                act_token.text, t.text
            ),
        )),
    }
}

/// `add-headers-bin`, `set-headers-bin <sample> [prefix <p>]` and `del-headers-bin <sample>
/// [-m str|beg|end|sub]` of the rule list `list` (`parse_http_set_headers_bin`,
/// `parse_http_del_headers_bin`, `src/http_act.c`): the operation, the sample expression, the
/// prefix (empty for none) and the condition.
fn parse_headers_bin(
    list: &str,
    tokens: &[Token],
    act_token: &Token,
) -> Result<(HeadersBinOp, String, String, Option<AclCondition>), ConfigError> {
    let act = act_token.text.as_str();
    let refuse = |msg: &str| {
        ConfigError::new(act_token.line, act_token.col, format!("error detected while parsing '{list} {act}' rule : {msg}"))
    };
    let word = |i: usize| tokens.get(i).map_or("", |t| t.text.as_str());
    let expr = word(2).to_string();
    if act == "del-headers-bin" {
        if expr.is_empty() {
            return Err(refuse("expects at least 1 argument."));
        }
        let (op, at) = if word(3) == "-m" {
            if word(4).is_empty() {
                return Err(refuse("-m flag expects exactly 1 argument."));
            }
            let op = match word(4) {
                "reg" => return Err(refuse("-m reg is unsupported with del-headers-bin due to performance reasons.")),
                m => HeadersBinOp::del_from_match(m).ok_or_else(|| refuse(&format!("-m with unsupported matching method '{m}'.")))?,
            };
            (op, 5)
        } else {
            (HeadersBinOp::DelStr, 3)
        };
        let cond = expect_cond_in(list, tokens, at, act_token)?;
        return Ok((op, expr, String::new(), cond));
    }
    if expr.is_empty() {
        return Err(refuse("expects exactly one argument or three arguments <headers> prefix <pfx>."));
    }
    let op = if act == "set-headers-bin" { HeadersBinOp::Set } else { HeadersBinOp::Add };
    let (prefix, at) = if word(3) == "prefix" {
        if word(4).is_empty() {
            return Err(refuse("expects 1 argument: <headers>; or 3 arguments: <headers> prefix <pfx>."));
        }
        (word(4).to_string(), 5)
    } else {
        (String::new(), 3)
    };
    let cond = expect_cond_in(list, tokens, at, act_token)?;
    Ok((op, expr, prefix, cond))
}

/// `strtol(s, &end, 0)` with `*end == '\0'`: decimal, `0x` hex or leading-`0` octal, with
/// an optional sign; `None` if anything is left over.
pub(crate) fn strtol0(s: &str) -> Option<i64> {
    let (neg, digits) = match s.as_bytes().first() {
        Some(b'-') => (true, &s[1..]),
        Some(b'+') => (false, &s[1..]),
        _ => (false, s),
    };
    let n = if let Some(hex) = digits.strip_prefix("0x").or_else(|| digits.strip_prefix("0X")) {
        i64::from_str_radix(hex, 16).ok()?
    } else if digits.len() > 1 && digits.starts_with('0') {
        i64::from_str_radix(&digits[1..], 8).ok()?
    } else {
        digits.parse::<i64>().ok()?
    };
    Some(if neg { -n } else { n })
}

/// A time in milliseconds as `parse_time_err(.., TIME_UNIT_MS)` reads it: digits, then
/// `us`, `ms`, `s`, `m`, `h` or `d` (none: milliseconds), `us` rounded up. The messages
/// are `HAProxy`'s.
pub(crate) fn parse_time_ms(text: &str) -> Result<u32, String> {
    const OVERFLOW: &str = "time overflow (maximum value is 2147483647 ms or ~24.8 days).";
    let digits = text.bytes().take_while(u8::is_ascii_digit).count();
    if digits == 0 {
        return Err(format!("unexpected character '{}'.", text.chars().next().unwrap_or('\0')));
    }
    let value: u128 = text[..digits].parse().unwrap_or(u128::MAX);
    let unit = &text[digits..];
    let (mul, div): (u128, u128) = match unit {
        "" | "ms" => (1, 1),
        "us" => (1, 1000),
        "s" => (1000, 1),
        "m" => (60_000, 1),
        "h" => (3_600_000, 1),
        "d" => (86_400_000, 1),
        other => return Err(format!("unexpected character '{}'.", other.chars().next().unwrap_or('\0'))),
    };
    let ms = value.saturating_mul(mul).saturating_add(div - 1) / div;
    u32::try_from(ms).ok().filter(|m| *m < 0x8000_0000).ok_or_else(|| OVERFLOW.to_string())
}

/// A size as `parse_size_err` reads it: digits, then an optional `k`, `m` or `g` (either
/// case), the result within 32 bits. An overflow names the character that overflowed.
pub(crate) fn parse_size_u32(text: &str) -> Result<u32, String> {
    if !text.starts_with(|c: char| c.is_ascii_digit()) {
        return Err(format!("unexpected character '{}'.", text.chars().next().unwrap_or('\0')));
    }
    let mut value: u32 = 0;
    let mut chars = text.chars();
    let mut unit = None;
    for c in chars.by_ref() {
        let Some(d) = c.to_digit(10) else {
            unit = Some(c);
            break;
        };
        value = value
            .checked_mul(10)
            .and_then(|v| v.checked_add(d))
            .ok_or_else(|| format!("unexpected character '{c}'."))?;
    }
    let Some(unit) = unit else { return Ok(value) };
    let shift = match unit.to_ascii_lowercase() {
        'k' => 10,
        'm' => 20,
        'g' => 30,
        other => return Err(format!("unexpected character '{other}'.")),
    };
    if let Some(extra) = chars.next() {
        return Err(format!("unexpected character '{extra}'."));
    }
    value.checked_mul(1 << shift).ok_or_else(|| format!("unexpected character '{unit}'."))
}

/// `set-bandwidth-limit <name> [limit <size>] [period <time>]` (`list` is the rule list,
/// `arg_at` where the name stands): the arguments come in either order, a repeated one
/// replaces the one before, and each omitted one takes the filter's default at run time.
/// A value that is no size (no time) is a sample expression, as `parse_bandwidth_limit`
/// reads it; the load checks the expression with those of the other rules (`rule_exprs`).
/// Gives the name, the two arguments and the index where the condition starts.
pub(crate) fn parse_set_bandwidth_limit_args(
    list: &str,
    tokens: &[Token],
    act_token: &Token,
    arg_at: usize,
) -> Result<(String, Option<BwlimValue>, Option<BwlimValue>, usize), ConfigError> {
    let Some(name) = tokens.get(arg_at).filter(|t| t.text != "if" && t.text != "unless") else {
        return Err(ConfigError::new(
            act_token.line,
            act_token.col,
            format!("error detected while parsing '{list} set-bandwidth-limit' rule : expects a filter name."),
        ));
    };
    let name = name.text.clone();
    let mut limit = None;
    let mut period = None;
    let mut i = arg_at + 1;
    let is_expr = |t: &Token| t.text.starts_with(|c: char| c.is_ascii_alphabetic());
    while let Some(t) = tokens.get(i).filter(|t| t.text != "if" && t.text != "unless") {
        let Some(value) = tokens.get(i + 1) else {
            return Err(ConfigError::new(
                t.line,
                t.col,
                format!("error detected while parsing '{list} set-bandwidth-limit' rule : '{kind}' expects a value.", kind = t.text),
            ));
        };
        match t.text.as_str() {
            "limit" if is_expr(value) => limit = Some(BwlimValue::Expr(value.text.clone())),
            "period" if is_expr(value) => period = Some(BwlimValue::Expr(value.text.clone())),
            "limit" => {
                limit = Some(BwlimValue::Fixed(parse_size_u32(&value.text).map_err(|_| ConfigError::new(
                    value.line,
                    value.col,
                    format!("'limit': invalid size value or unknown fetch method '{}'.", value.text),
                ))?));
            }
            "period" => {
                period = Some(BwlimValue::Fixed(parse_time_ms(&value.text).map_err(|m| ConfigError::new(value.line, value.col, format!("'period': {m}")))?));
            }
            other => {
                return Err(ConfigError::new(
                    t.line,
                    t.col,
                    format!("error detected while parsing '{list} set-bandwidth-limit' rule : unknown keyword '{other}'."),
                ))
            }
        }
        i += 2;
    }
    Ok((name, limit, period, i))
}

/// `wait-for-body time <time> [ at-least <bytes> ] [ if|unless <cond> ]` for
/// `http-request` and `http-response` (`side`): the arguments come in either order and a
/// repeated one replaces the one before; `time` is required.
fn parse_wait_for_body(
    tokens: &[Token],
    side: &str,
    act_token: &Token,
) -> Result<(u32, u32, bool, bool, Option<AclCondition>), ConfigError> {
    let fail = |t: &Token, msg: String| ConfigError::new(t.line, t.col, msg);
    let mut time = None;
    let mut at_least = 0;
    let mut no_fail = false;
    let mut large_buffer = false;
    let mut i = 2;
    while let Some(t) = tokens.get(i) {
        match t.text.as_str() {
            "time" | "at-least" => {
                let Some(arg) = tokens.get(i + 1).filter(|a| !a.text.is_empty()) else {
                    return Err(fail(t, format!("missing argument for '{}'.", t.text)));
                };
                if t.text == "time" {
                    time = Some(parse_time_ms(&arg.text).map_err(|m| fail(arg, m))?);
                } else {
                    at_least = parse_size_u32(&arg.text).map_err(|m| fail(arg, m))?;
                }
                i += 2;
            }
            "no-fail" => {
                no_fail = true;
                i += 1;
            }
            "use-large-buffer" => {
                large_buffer = true;
                i += 1;
            }
            _ => break,
        }
    }
    let Some(time) = time else {
        return Err(fail(act_token, format!("error detected while parsing '{side} wait-for-body' rule : expects time <time> [ at-least <bytes> ].")));
    };
    let cond = match tokens.get(i) {
        None => None,
        Some(t) if t.text == "if" || t.text == "unless" => parse_acl_condition_from_tokens(&tokens[i..])?,
        Some(t) => {
            return Err(fail(
                t,
                format!(
                    "'{side} {}' expects either 'if' or 'unless' followed by a condition but found '{}'.",
                    act_token.text, t.text
                ),
            ));
        }
    };
    Ok((time, at_least, no_fail, large_buffer, cond))
}

/// `parse_http_pause` (src/http_act.c): a time (ms by default), else a sample expression.
/// Returns the time, the expression, and the index the condition starts at.
fn parse_pause(tokens: &[Token], side: &str, act_token: &Token) -> Result<(u32, Option<String>, Option<AclCondition>), ConfigError> {
    let fail = |msg: String| ConfigError::new(act_token.line, act_token.col, format!("error detected while parsing '{side} pause' rule : {msg}"));
    let arg = tokens.get(2).map_or("", |t| t.text.as_str());
    let (time_ms, expr) = match parse_time_ms(arg) {
        Ok(0) => return Err(fail("null value is not valid for a 'pause' rule".to_string())),
        Ok(ms) => (ms, None),
        Err(m) if m.starts_with("time overflow") => {
            return Err(fail(format!("timer overflow in argument '{arg}' to rule 'pause' (maximum value is 2147483647 ms or ~24.8 days)")));
        }
        // Not a time: a sample expression, checked with the rules' others (`rule_exprs`).
        Err(_) if arg.starts_with(|c: char| c.is_ascii_alphabetic()) && !matches!(arg, "if" | "unless") => (0, Some(arg.to_string())),
        Err(_) => return Err(fail(format!("unexpected character '{}' in rule 'pause'", arg.chars().find(|c| !c.is_ascii_digit()).unwrap_or('\0')))),
    };
    let cond = match tokens.get(3) {
        None => None,
        Some(t) if t.text == "if" || t.text == "unless" => parse_acl_condition_from_tokens(&tokens[3..])?,
        Some(t) => {
            return Err(ConfigError::new(
                t.line,
                t.col,
                format!("'{side} pause' expects either 'if' or 'unless' followed by a condition but found '{}'.", t.text),
            ));
        }
    };
    Ok((time_ms, expr, cond))
}

#[allow(clippy::too_many_lines)]
/// Parses one rule and gives what it pushed the line it was written on.
pub(crate) fn parse_http_req_rule(
    rules: &mut Vec<Located<HttpReqRule>>,
    tokens: &[Token],
    kw: &Token,
) -> Result<(), ConfigError> {
    let action = tokens.get(1).map_or("", |t| t.text.as_str());
    // The actions with `KWF_ACCESS_CTRL`. `no-warn` right before the condition is no argument of
    // theirs: it says that the rule is known to be only an extra filter.
    let access = matches!(action, "auth" | "deny" | "reject" | "silent-drop" | "tarpit");
    let no_warn = access.then(|| args_end(tokens, 2)).flatten().map(|cond| cond - 1).filter(|&at| tokens[at].text == "no-warn");
    let rule = match no_warn {
        Some(at) => parse_http_req_rule_at(&[&tokens[..at], &tokens[at + 1..]].concat(), kw)?,
        None => parse_http_req_rule_at(tokens, kw)?,
    };
    if let (true, None, Some(cond)) = (access, no_warn, &rule.cond) {
        super::acl_scope::report_unreliable(kw.line, action, cond);
    }
    // The `redirect` statements stay the last ones.
    rules.insert(crate::ast::redirects_at(rules), Located::at(kw.line, rule)?);
    Ok(())
}

/// `redirect location|prefix|scheme <string> ...` in a section (`proxy_parse_redirect`): a rule
/// that runs after the section's `http-request` rules, wherever it stands among them.
pub(crate) fn parse_redirect_statement(rules: &mut Vec<Located<HttpReqRule>>, tokens: &[Token], kw: &Token, kind: &str, name: &str) -> Result<(), ConfigError> {
    // The arguments are those of `http-request redirect`, one word further on.
    let line = [&tokens[..1], tokens].concat();
    let (mut rule, cond) = parse_req_redirect(&line).map_err(|mut e| {
        if !e.message.contains("no such ACL") {
            let what = e.message.rsplit("rule : ").next().unwrap_or_default().to_string();
            e.message = format!("error detected in {kind} '{name}' while parsing redirect rule : {what}");
        }
        e
    })?;
    rule.statement = true;
    rule.target = rule.target.replace('%', "%%");
    rules.push(Located::at(kw.line, HttpReqRule { action: HttpReqAction::Redirect(rule), cond })?);
    Ok(())
}

/// Warns of a rule HAProxy runs before the ones above it (`warnif_misplaced_http_req`,
/// `warnif_misplaced_redirect`): the first kind found is named.
pub(crate) fn warn_misplaced(kw: &Token, redirects: bool, use_backend: bool, use_server: bool) {
    let after = match (redirects && kw.text != "redirect", use_backend, use_server) {
        (true, ..) => "redirect",
        (_, true, _) => "use_backend",
        (.., true) => "use-server",
        _ => return,
    };
    super::warn::push(
        kw.line,
        crate::ast::global::WarnStyle::Spaced,
        &format!("a '{}' rule placed after a '{after}' rule will still be processed before.", kw.text),
    );
}

#[allow(clippy::too_many_lines)]
fn parse_http_req_rule_at(
    tokens: &[Token],
    kw: &Token,
) -> Result<HttpReqRule, ConfigError> {
    if tokens.len() < 2 || tokens[1].text.is_empty() {
        return Err(ConfigError::new(
            kw.line,
            kw.col,
            "<http-request> expects an action as argument.",
        ));
    }

    let act_token = &tokens[1];
    let act_str = act_token.text.as_str();
    refuse_bare_var_action("http-request", act_token)?;

    if let Some(suffix) = act_str.strip_prefix("track-sc") {
        // `track-sc<n>`: any `n`, read as in `cfg_parse_track_sc_num`; `parse_http_track_sc`
        // (`src/http_act.c`) returns the message as it is, inside the usual wrapper.
        let num = super::rules_tcp::parse_track_sc_num(suffix).map_err(|m| {
            ConfigError::new(act_token.line, act_token.col, m)
        })?;
        if tokens.len() < 3 {
            return Err(ConfigError::new(
                kw.line,
                kw.col,
                format!("error detected while parsing 'http-request {act_str}' rule : missing fetch method."),
            ));
        }
        let (expr, table, cond_start) = super::rules_tcp::parse_track_sc_args(tokens, 2, &|t| {
            ConfigError::new(
                t.line,
                t.col,
                format!("'http-request {act_str}' expects either 'if' or 'unless' followed by a condition but found '{}'.", t.text),
            )
        })?;
        let cond = if let Some(idx) = cond_start {
            parse_acl_condition_from_tokens(&tokens[idx..])?
        } else {
            None
        };
        let action = HttpReqAction::TrackSc { slot: num as u8, expr, table };
        return Ok(HttpReqRule { action, cond });
    } else if let Some(sc) = parse_sc_counter_action(act_str, "sc-inc-gpc0", act_token)? {
        let cond = expect_cond_at(tokens, 2, act_token)?;
        return Ok(HttpReqRule { action: HttpReqAction::ScIncGpc0 { sc }, cond });
    } else if let Some(sc) = parse_sc_counter_action(act_str, "sc-inc-gpc1", act_token)? {
        let cond = expect_cond_at(tokens, 2, act_token)?;
        return Ok(HttpReqRule { action: HttpReqAction::ScIncGpc1 { sc }, cond });
    } else if let Some(sc) = parse_sc_counter_action(act_str, "sc-set-gpt0", act_token)? {
        let (expr, cond) = sc_value_and_cond(tokens, "http-request", act_token)?;
        // No value is 0, as `HAProxy` reads it (`strtol` stops at the end of the line).
        let expr = if expr.is_empty() { "0".to_string() } else { expr };
        return Ok(HttpReqRule { action: HttpReqAction::ScSetGpt0 { sc, expr }, cond });
    } else if let Some((idx, sc)) = http_gpc_action(act_str, "sc-inc-gpc", act_token, "http-request")? {
        let cond = expect_cond_at(tokens, 2, act_token)?;
        return Ok(HttpReqRule { action: HttpReqAction::ScIncGpc { idx, sc }, cond });
    } else if let Some((idx, sc)) = http_gpc_action(act_str, "sc-add-gpc", act_token, "http-request")? {
        let (expr, cond) = sc_value_and_cond(tokens, "http-request", act_token)?;
        // No value is 0: `strtol` reads nothing and the end of the line is what it stopped at.
        let expr = if expr.is_empty() { "0".to_string() } else { expr };
        return Ok(HttpReqRule { action: HttpReqAction::ScAddGpc { idx, sc, expr }, cond });
    } else if let Some((idx, sc)) = http_gpc_action(act_str, "sc-set-gpt", act_token, "http-request")? {
        let (expr, cond) = sc_value_and_cond(tokens, "http-request", act_token)?;
        // No value is 0: `strtol` reads nothing and the end of the line is what it stopped at.
        let expr = if expr.is_empty() { "0".to_string() } else { expr };
        return Ok(HttpReqRule { action: HttpReqAction::ScSetGpt { idx, sc, expr }, cond });
    } else if act_str == "return" {
        let (status, content_type, lf_string, error_page, cond) = parse_return_action("http-request", tokens, act_token)?;
        return Ok(HttpReqRule {
            action: HttpReqAction::Return { status, content_type, lf_string, error_page },
            cond,
        });
    } else if act_str == "deny" || act_str == "tarpit" {
        // `tarpit` takes the arguments of `deny`; its default status is 500, not 403.
        let default_status = if act_str == "tarpit" { 500 } else { 403 };
        let cond_idx = args_end(tokens, 2);
        let limit = cond_idx.unwrap_or(tokens.len());

        // `deny_status` is only accepted as the first argument; `status` anywhere, the last
        // of either winning (`http_parse_http_reply`, measured). `status` is the status of a
        // reply built like `return`'s -- an empty one when nothing gives it a body -- while
        // `deny_status` picks the page the proxy has for the code.
        let mut deny_status = None;
        let mut status_keyword = false;
        let mut i = 2;
        while i < limit {
            let word = tokens[i].text.as_str();
            if word == "deny_status" && i != 2 {
                // Not the first argument, `deny_status` goes through
                // `http_parse_http_reply`, which does not know it.
                return Err(ConfigError::new(
                    tokens[i].line,
                    tokens[i].col,
                    format!("error detected while parsing 'http-request {act_str}' rule : {}.", super::error_pages::unknown_reply_keyword("deny_status", act_str)),
                ));
            }
            if !matches!(word, "deny_status" | "status" | "content-type" | "lf-string" | "string" | "lf-file" | "file" | "hdr" | "default-errorfiles" | "errorfile" | "errorfiles")
                && !word.chars().all(|c| c.is_ascii_digit())
            {
                // The first unknown word is reported, not `deny_status` (`parse_http_deny`,
                // left-to-right). The reply parser would report it too, but the pre-scan
                // would catch `deny_status` first.
                return Err(ConfigError::new(
                    tokens[i].line,
                    tokens[i].col,
                    format!("error detected while parsing 'http-request {act_str}' rule : {}.", super::error_pages::unknown_reply_keyword(word, act_str)),
                ));
            }
            if (word == "status" || word == "deny_status") && i + 1 < limit {
                let code = parse_u16(&tokens[i + 1], "deny_status")?;
                if !(200..=599).contains(&code) {
                    return Err(ConfigError::new(tokens[i + 1].line, tokens[i + 1].col, format!("Unexpected status code '{code}'")));
                }
                deny_status = Some(code);
                status_keyword = word == "status";
            }
            // Skip the argument(s) of the known keyword, so the unknown-word check
            // only fires for genuinely unknown words.
            if word == "status" || word == "deny_status" || word == "content-type" || word == "lf-string" || word == "string" || word == "lf-file" || word == "file" || word == "errorfile" || word == "errorfiles" {
                if i + 1 < limit {
                    i += 1;
                }
            } else if word == "hdr" {
                if i + 2 < limit {
                    i += 2;
                }
            }
            i += 1;
        }

        let (content_type, lf_string, mut error_page) =
            parse_error_body_args(tokens, 2, limit, deny_status.unwrap_or(default_status), Some(("http-request", act_token)))?;

        // HAProxy: "for compatibility purposes, when no argument is defined, or only
        // 'deny_status', the argument 'default-errorfiles' is implied" -- i.e. a bare
        // `deny` (or one with only a `deny_status`) must still consult the proxy's
        // configured error page, not synthesize an empty body the way a bare `return`
        // does; with `status` it does synthesize one.
        if !status_keyword && error_page.is_none() && content_type.is_none() && lf_string.is_none() {
            super::error_pages::check_default_errorfiles(deny_status.unwrap_or(default_status), act_token, "default-errorfiles")?;
            error_page = Some(ErrorPageSource::DefaultErrorfiles);
        }

        let cond = if let Some(idx) = cond_idx {
            parse_acl_condition_from_tokens(&tokens[idx..])?
        } else {
            None
        };
        return Ok(HttpReqRule {
            action: if act_str == "tarpit" {
                HttpReqAction::Tarpit { deny_status, content_type, lf_string, error_page }
            } else {
                HttpReqAction::Deny { deny_status, content_type, lf_string, error_page }
            },
            cond,
        });
    } else if act_str == "use-service" {
        // `http_parse_use_service` (src/http_act.c) takes the name, then looks it up with
        // `service_find`; only the exporter exists here. The `if`/`unless` condition follows.
        let name = tokens.get(2).filter(|t| t.text != "if" && t.text != "unless");
        let Some(name) = name else {
            return Err(ConfigError::new(
                act_token.line,
                act_token.col,
                "error detected while parsing 'http-request use-service' rule : 'use-service' expects a service name..",
            ));
        };
        if name.text != "prometheus-exporter" {
            return Err(ConfigError::new(
                act_token.line,
                act_token.col,
                format!("error detected while parsing 'http-request use-service' rule : '{}' unknown service name..", name.text),
            ));
        }
        let cond = expect_cond_at(tokens, 3, act_token)?;
        return Ok(HttpReqRule { action: HttpReqAction::UseServicePrometheus, cond });
    } else if act_str == "allow" {
        let cond = expect_cond_in("http-request", tokens, 2, act_token)?;
        return Ok(HttpReqRule {
            action: HttpReqAction::Allow,
            cond,
        });
    } else if act_str == "set-header" || act_str == "add-header" {
        if tokens.len() < 4 {
            return Err(ConfigError::new(
                kw.line,
                kw.col,
                format!("error detected while parsing 'http-request {act_str}' rule : expects exactly 2 arguments."),
            ));
        }
        let name = tokens[2].text.clone();
        let fmt = tokens[3].text.clone();
        let cond = expect_cond_in("http-request", tokens, 4, act_token)?;
        let action = if act_str == "set-header" {
            HttpReqAction::SetHeader { name, fmt }
        } else {
            HttpReqAction::AddHeader { name, fmt }
        };
        return Ok(HttpReqRule { action, cond });
    } else if act_str == "early-hint" {
        if tokens.len() < 4 {
            return Err(ConfigError::new(
                kw.line,
                kw.col,
                "error detected while parsing 'http-request early-hint' rule : expects exactly 2 arguments.",
            ));
        }
        let name = tokens[2].text.clone();
        let fmt = tokens[3].text.clone();
        let cond = expect_cond_in("http-request", tokens, 4, act_token)?;
        return Ok(HttpReqRule {
            action: HttpReqAction::EarlyHint { name, fmt },
            cond,
        });
    } else if act_str == "del-header" {
        if tokens.len() < 3 {
            return Err(ConfigError::new(
                kw.line,
                kw.col,
                "error detected while parsing 'http-request del-header' rule : expects at least 1 argument.",
            ));
        }
        let name = tokens[2].text.clone();
        let mut method = None;
        let mut i = 3;
        while tokens.get(i).is_some_and(|t| t.text == "-m") {
            let Some(m) = tokens.get(i + 1) else {
                return Err(ConfigError::new(
                    act_token.line,
                    act_token.col,
                    "error detected while parsing 'http-request del-header' rule : -m flag expects exactly 1 argument.",
                ));
            };
            method = Some(m.text.clone());
            i += 2;
        }
        let cond = expect_cond_in("http-request", tokens, i, act_token)?;
        let encoded_name = match method.as_deref() {
            Some("str") | None => name,
            Some(m) => format!("\0m:{m}:{name}"),
        };
        return Ok(HttpReqRule {
            action: HttpReqAction::DelHeader { name: encoded_name },
            cond,
        });
    } else if matches!(act_str, "add-headers-bin" | "set-headers-bin" | "del-headers-bin") {
        let (op, expr, prefix, cond) = parse_headers_bin("http-request", tokens, act_token)?;
        return Ok(HttpReqRule { action: HttpReqAction::HeadersBin { op, expr, prefix }, cond });
    } else if act_str == "replace-header" {
        if tokens.len() < 5 {
            return Err(ConfigError::new(
                kw.line,
                kw.col,
                "error detected while parsing 'http-request replace-header' rule : expects exactly 3 arguments.",
            ));
        }
        // A regex that cannot be compiled would make the rule do nothing on every request;
        // HAProxy refuses one it cannot compile, and so does this.
        super::scalars::validate_regex(&tokens[3])?;
        let name = tokens[2].text.clone();
        let regex = tokens[3].text.clone();
        let repl = tokens[4].text.clone();
        let cond = expect_cond_in("http-request", tokens, 5, act_token)?;
        return Ok(HttpReqRule {
            action: HttpReqAction::ReplaceHeader { name, regex, repl },
            cond,
        });
    } else if act_str == "replace-value" {
        if tokens.len() < 5 {
            return Err(ConfigError::new(
                kw.line,
                kw.col,
                "error detected while parsing 'http-request replace-value' rule : expects exactly 3 arguments.",
            ));
        }
        // A regex that cannot be compiled would make the rule do nothing on every request;
        // HAProxy refuses one it cannot compile, and so does this.
        super::scalars::validate_regex(&tokens[3])?;
        let name = tokens[2].text.clone();
        let regex = tokens[3].text.clone();
        let repl = tokens[4].text.clone();
        let cond = expect_cond_in("http-request", tokens, 5, act_token)?;
        return Ok(HttpReqRule {
            action: HttpReqAction::ReplaceValue { name, regex, repl },
            cond,
        });
    } else if act_str == "set-path" {
        if tokens.len() < 3 {
            return Err(ConfigError::new(
                kw.line,
                kw.col,
                "error detected while parsing 'http-request set-path' rule : expects exactly 1 argument <format>.",
            ));
        }
        let fmt = tokens[2].text.clone();
        let cond = one_fmt_cond(tokens, act_token)?;
        return Ok(HttpReqRule {
            action: HttpReqAction::SetPath { fmt },
            cond,
        });
    } else if act_str == "replace-path" {
        let (regex, repl, cond) = parse_replace_uri(tokens, "replace-path")?;
        return Ok(HttpReqRule { action: HttpReqAction::ReplacePath { regex, repl }, cond });
    } else if act_str == "set-pathq" {
        if tokens.len() < 3 {
            return Err(ConfigError::new(
                kw.line,
                kw.col,
                "error detected while parsing 'http-request set-pathq' rule : expects exactly 1 argument <format>.",
            ));
        }
        let fmt = tokens[2].text.clone();
        let cond = one_fmt_cond(tokens, act_token)?;
        return Ok(HttpReqRule {
            action: HttpReqAction::SetPathq { fmt },
            cond,
        });
    } else if act_str == "replace-pathq" {
        let (regex, repl, cond) = parse_replace_uri(tokens, "replace-pathq")?;
        return Ok(HttpReqRule { action: HttpReqAction::ReplacePathq { regex, repl }, cond });
    } else if act_str == "replace-uri" {
        let (regex, repl, cond) = parse_replace_uri(tokens, "replace-uri")?;
        return Ok(HttpReqRule { action: HttpReqAction::ReplaceUri { regex, repl }, cond });
    } else if act_str == "set-query" {
        if tokens.len() < 3 {
            return Err(ConfigError::new(
                kw.line,
                kw.col,
                "error detected while parsing 'http-request set-query' rule : expects exactly 1 argument <format>.",
            ));
        }
        let fmt = tokens[2].text.clone();
        let cond = one_fmt_cond(tokens, act_token)?;
        return Ok(HttpReqRule {
            action: HttpReqAction::SetQuery { fmt },
            cond,
        });
    } else if act_str == "set-uri" {
        if tokens.len() < 3 {
            return Err(ConfigError::new(
                kw.line,
                kw.col,
                "error detected while parsing 'http-request set-uri' rule : expects exactly 1 argument <format>.",
            ));
        }
        let fmt = tokens[2].text.clone();
        let cond = one_fmt_cond(tokens, act_token)?;
        return Ok(HttpReqRule {
            action: HttpReqAction::SetUri { fmt },
            cond,
        });
    } else if act_str == "set-method" {
        if tokens.len() < 3 {
            return Err(ConfigError::new(
                kw.line,
                kw.col,
                "error detected while parsing 'http-request set-method' rule : expects exactly 1 argument <format>.",
            ));
        }
        let fmt = tokens[2].text.clone();
        let cond = one_fmt_cond(tokens, act_token)?;
        return Ok(HttpReqRule {
            action: HttpReqAction::SetMethod { fmt },
            cond,
        });
    } else if act_str == "set-src" {
        // One sample expression (`parse_set_src_dst` takes `args[2]` only): a second word
        // that is not `if`/`unless` is refused, not joined into the expression.
        let (expr, cond) = one_arg_and_cond(tokens, "http-request", act_token)?;
        return Ok(HttpReqRule {
            action: HttpReqAction::SetSrc { expr },
            cond,
        });
    } else if act_str == "set-dst" {
        // One sample expression (`parse_set_src_dst` takes `args[2]` only): a second word
        // that is not `if`/`unless` is refused, not joined into the expression.
        let (expr, cond) = one_arg_and_cond(tokens, "http-request", act_token)?;
        return Ok(HttpReqRule {
            action: HttpReqAction::SetDst { expr },
            cond,
        });
    } else if act_str == "set-src-port" {
        let (expr, cond) = parse_one_expr_and_cond(tokens, act_token)?;
        return Ok(HttpReqRule {
            action: HttpReqAction::SetSrcPort { expr },
            cond,
        });
    } else if act_str == "set-fc-tos" || act_str == "set-tos" {
        // `set-tos` is the deprecated name of `set-fc-tos` (see HAProxy tcp_act.c).
        let (expr, cond) = parse_tos_mark_arg("http-request", tokens, act_token, false)?;
        return Ok(HttpReqRule {
            action: HttpReqAction::SetFcTos { expr },
            cond,
        });
    } else if act_str == "set-bc-tos" {
        let (expr, cond) = parse_tos_mark_arg("http-request", tokens, act_token, false)?;
        return Ok(HttpReqRule {
            action: HttpReqAction::SetBcTos { expr },
            cond,
        });
    } else if act_str == "set-fc-mark" || act_str == "set-mark" {
        // `set-mark` is the deprecated name of `set-fc-mark` (see HAProxy tcp_act.c).
        let (expr, cond) = parse_tos_mark_arg("http-request", tokens, act_token, false)?;
        return Ok(HttpReqRule {
            action: HttpReqAction::SetFcMark { expr },
            cond,
        });
    } else if act_str == "set-bc-mark" {
        let (expr, cond) = parse_tos_mark_arg("http-request", tokens, act_token, false)?;
        return Ok(HttpReqRule {
            action: HttpReqAction::SetBcMark { expr },
            cond,
        });
    } else if act_str == "set-priority-class" || act_str == "set-priority-offset" {
        let (expr, cond) = parse_one_expr_and_cond(tokens, act_token)?;
        let action = if act_str == "set-priority-class" {
            HttpReqAction::SetPriorityClass { expr }
        } else {
            HttpReqAction::SetPriorityOffset { expr }
        };
        return Ok(HttpReqRule { action, cond });
    } else if act_str == "set-dst-port" {
        let (expr, cond) = parse_one_expr_and_cond(tokens, act_token)?;
        return Ok(HttpReqRule {
            action: HttpReqAction::SetDstPort { expr },
            cond,
        });
    } else if act_str == "set-retries" {
        // `stream_parse_set_retries` (src/stream.c): an integer as `strtol(.., 0)` reads
        // it, in 0..=100, else an expression. The section checks (no frontend, no
        // defaults) are where the section is known: `parse_frontend_section`,
        // `parse_defaults_section`.
        let Some(arg) = tokens.get(2).filter(|t| !matches!(t.text.as_str(), "" | "if" | "unless")) else {
            return Err(ConfigError::new(
                act_token.line,
                act_token.col,
                "<http-request set-retries> expects exactly 1 argument (an expression or an integer between 1 and 100)",
            ));
        };
        let value = match strtol0(&arg.text) {
            Some(n) if (0..=100).contains(&n) => RetriesValue::Fixed(u16::try_from(n).unwrap_or(0)),
            Some(_) => {
                return Err(ConfigError::new(
                    arg.line,
                    arg.col,
                    "<http-request set-retries> expects an expression or an integer between 1 and 100",
                ))
            }
            None => RetriesValue::Expr(parse_one_expr_and_cond(tokens, act_token)?.0),
        };
        let cond = expect_cond_at(tokens, 3, act_token)?;
        return Ok(HttpReqRule {
            action: HttpReqAction::SetRetries { value },
            cond,
        });
    } else if act_str == "set-bandwidth-limit" {
        let (name, limit, period, next) = parse_set_bandwidth_limit_args("http-request", tokens, act_token, 2)?;
        let cond = expect_cond_at(tokens, next, act_token)?;
        return Ok(HttpReqRule {
            action: HttpReqAction::SetBandwidthLimit { name, limit, period },
            cond,
        });
    } else if act_str == "redirect" {
        let (rule, cond) = parse_req_redirect(tokens)?;
        return Ok(HttpReqRule { action: HttpReqAction::Redirect(rule), cond });
    } else if act_str == "strict-mode" {
        let (on, cond) = strict_mode_arg("http-request", tokens, act_token)?;
        return Ok(HttpReqRule {
            action: HttpReqAction::StrictMode { on },
            cond,
        });
    } else if act_str == "disable-l7-retry" {
        let cond = expect_cond_at(tokens, 2, act_token)?;
        return Ok(HttpReqRule {
            action: HttpReqAction::DisableL7Retry,
            cond,
        });
    } else if act_str == "do-ocsp-request" {
        let (conf, cond) = parse_do_ocsp_request("http-request", tokens, act_token, 2)?;
        return Ok(HttpReqRule { action: HttpReqAction::DoOcspRequest(conf), cond });
    } else if act_str == "do-resolve" || act_str.starts_with("do-resolve(") {
        let (dr, cond) = super::resolvers::parse_do_resolve("http-request", tokens, 2)?;
        return Ok(HttpReqRule { action: HttpReqAction::DoResolve(dr), cond });
    } else if act_str.starts_with("set-var(") || act_str.starts_with("set-var-fmt(") {
        let is_fmt = act_str.starts_with("set-var-fmt(");
        let var_name = act_token
            .text
            .trim_start_matches("set-var(")
            .trim_start_matches("set-var-fmt(")
            .trim_end_matches(')')
            .to_string();
        super::check_set_var_conds(act_token, &var_name)?;
        let (expr, cond) = one_arg_and_cond(tokens, "http-request", act_token)?;
        let action = if is_fmt {
            HttpReqAction::SetVarFmt {
                var_name,
                fmt: expr,
            }
        } else {
            HttpReqAction::SetVar { var_name, expr }
        };
        return Ok(HttpReqRule { action, cond });
    } else if act_str.starts_with("set-vars-from-map(") {
        let (scope, file, type_) = super::set_vars_from_map::parse_set_vars_from_map(act_token)?
            .expect("set-vars-from-map action");
        let cond = expect_cond_in("http-request", tokens, 2, act_token)?;
        return Ok(HttpReqRule {
            action: HttpReqAction::SetVarsFromMap { scope, file, type_ },
            cond,
        });
    } else if act_str.starts_with("unset-var(") {
        let var_name = act_token
            .text
            .trim_start_matches("unset-var(")
            .trim_end_matches(')')
            .to_string();
        let cond = expect_cond_in("http-request", tokens, 2, act_token)?;
        return Ok(HttpReqRule {
            action: HttpReqAction::UnsetVar { var_name },
            cond,
        });
    } else if act_str == "normalize-uri" {
        // An experimental action: `HAProxy` refuses it before it reads an argument, unless a
        // `global` line above it was `expose-experimental-directives`.
        if !super::acl_scope::experimental_allowed() {
            return Err(ConfigError::new(
                act_token.line,
                act_token.col,
                "'normalize-uri' action is experimental, must be allowed via a global 'expose-experimental-directives'",
            ));
        }
        if tokens.len() < 3 {
            return Err(ConfigError::new(
                kw.line,
                kw.col,
                "<http-request normalize-uri> expects a normalizer.",
            ));
        }
        let normalizer = tokens[2].text.clone();
        match normalizer.as_str() {
            "path-merge-slashes" | "query-sort-by-name" | "percent-to-uppercase" | "percent-decode-unreserved" | "fragment-strip" | "fragment-encode"
            | "path-strip-dot" | "path-strip-dotdot" => {}
            _ => {
                return Err(ConfigError::new(
                    tokens[2].line,
                    tokens[2].col,
                    format!("unknown normalizer '{normalizer}'."),
                ));
            }
        }
        // One option, and only where HAProxy takes it (`parse_http_normalize_uri`): `full` after
        // path-strip-dotdot, `strict` after the two percent normalizers; anything else before
        // the condition is refused with HAProxy's message.
        let option = match normalizer.as_str() {
            "path-strip-dotdot" => Some("full"),
            "percent-to-uppercase" | "percent-decode-unreserved" => Some("strict"),
            _ => None,
        };
        let cond_idx = args_end(tokens, 3);
        let limit = cond_idx.unwrap_or(tokens.len());
        let mut next = 3;
        let mut flag = false;
        if let (Some(opt), Some(tok)) = (option, tokens.get(3).filter(|_| limit > 3)) {
            if tok.text != opt {
                return Err(ConfigError::new(
                    tok.line,
                    tok.col,
                    format!("unknown argument '{}' for '{normalizer}' normalizer.", tok.text),
                ));
            }
            flag = true;
            next = 4;
        }
        if let Some(tok) = tokens.get(next).filter(|_| limit > next) {
            return Err(ConfigError::new(
                tok.line,
                tok.col,
                format!("'http-request normalize-uri' expects either 'if' or 'unless' followed by a condition but found '{}'.", tok.text),
            ));
        }
        let full = flag && option == Some("full");
        let strict = flag && option == Some("strict");
        let cond = if let Some(idx) = cond_idx {
            parse_acl_condition_from_tokens(&tokens[idx..])?
        } else {
            None
        };
        return Ok(HttpReqRule {
            action: HttpReqAction::NormalizeUri {
                normalizer,
                full,
                strict,
            },
            cond,
        });
    } else if act_str == "set-timeout" {
        if tokens.len() < 4 {
            return Err(ConfigError::new(
                kw.line,
                kw.col,
                "error detected while parsing 'http-request set-timeout' rule : expects exactly 2 arguments.",
            ));
        }
        let timeout_type = tokens[2].text.clone();
        // `cfg_parse_rule_set_timeout` (src/action.c). Which side the proxy has is checked
        // by the caller, which knows the section ([`set_timeout_sides`]).
        if !matches!(timeout_type.as_str(), "client" | "connect" | "queue" | "server" | "tarpit" | "tunnel") {
            return Err(ConfigError::new(
                kw.line,
                kw.col,
                format!(
                    "error detected while parsing 'http-request set-timeout' rule : 'set-timeout' rule supports 'client'/'connect'/'queue'/'server'/'tarpit'/'tunnel' (got '{timeout_type}')."
                ),
            ));
        }
        // One value (`cfg_parse_rule_set_timeout` reads `args[3]` only); what follows it is
        // the condition or nothing.
        let timeout_val = tokens.get(3).filter(|t| t.text != "if" && t.text != "unless").map_or_else(String::new, |t| t.text.clone());
        let cond_at = if timeout_val.is_empty() { 3 } else { 4 };
        if parse_time_ms(&timeout_val) == Ok(0) {
            return Err(ConfigError::new(
                kw.line,
                kw.col,
                format!("error detected while parsing 'http-request set-timeout' rule : null value is not valid for a 'set-timeout {timeout_type}' rule."),
            ));
        }
        let cond = expect_cond_at(tokens, cond_at, act_token)?;
        return Ok(HttpReqRule {
            action: HttpReqAction::SetTimeout {
                timeout_type,
                timeout_val,
            },
            cond,
        });
    } else if act_str == "auth" {
        // `parse_http_auth` (src/http_act.c): `auth [realm <realm>]`, then a condition.
        let (realm, at) = if tokens.get(2).is_some_and(|t| t.text == "realm") {
            match tokens.get(3) {
                Some(r) if !matches!(r.text.as_str(), "" | "if" | "unless") => (Some(r.text.clone()), 4),
                _ => {
                    return Err(ConfigError::new(
                        act_token.line,
                        act_token.col,
                        "error detected while parsing 'http-request auth' rule : missing realm value.",
                    ))
                }
            }
        } else {
            (None, 2)
        };
        let cond = expect_cond_at(tokens, at, act_token)?;
        return Ok(HttpReqRule {
            action: HttpReqAction::Auth { realm },
            cond,
        });
    } else if act_str == "capture" {
        // `parse_http_req_capture`: `capture <sample> [ len <n> | id <idx> ]`, then nothing but
        // a condition. `len` is read by atoi(3), `id` by strtol with a full-string check.
        let refuse = |what: String| {
            ConfigError::new(act_token.line, act_token.col, format!("error detected while parsing 'http-request capture' rule : {what}"))
        };
        let word = |i: usize| tokens.get(i).map_or("", |t| t.text.as_str());
        let usage = "expects <expression> [ 'len' <length> | id <idx> ].";
        if word(2).is_empty() {
            return Err(refuse(usage.to_string()));
        }
        let mut len = None;
        let mut id = None;
        match word(3) {
            "len" if !word(4).is_empty() => {
                let t = word(4).trim_start();
                let (neg, digits) = t.strip_prefix('-').map_or((false, t.strip_prefix('+').unwrap_or(t)), |d| (true, d));
                let end = digits.find(|c: char| !c.is_ascii_digit()).unwrap_or(digits.len());
                let n = digits[..end].parse::<usize>().unwrap_or(if end == 0 { 0 } else { usize::MAX });
                if neg || n == 0 {
                    return Err(refuse("length must be > 0.".to_string()));
                }
                len = Some(n);
            }
            "id" if !word(4).is_empty() => match word(4).parse::<usize>() {
                Ok(n) if word(4).bytes().all(|c| c.is_ascii_digit()) => id = Some(n),
                _ => return Err(refuse(format!("cannot parse id '{}'.", word(4)))),
            },
            _ => return Err(refuse(usage.to_string())),
        }
        let cond = match tokens.get(5) {
            None => None,
            Some(t) if t.text == "if" || t.text == "unless" => parse_acl_condition_from_tokens(&tokens[5..])?,
            Some(t) => {
                return Err(ConfigError::new(
                    t.line,
                    t.col,
                    format!("'http-request capture' expects either 'if' or 'unless' followed by a condition but found '{}'.", t.text),
                ))
            }
        };
        return Ok(HttpReqRule {
            action: HttpReqAction::Capture { expr: tokens[2].text.clone(), len, id },
            cond,
        });
    } else if act_str == "reject" {
        let cond = expect_cond_at(tokens, 2, act_token)?;
        return Ok(HttpReqRule { action: HttpReqAction::Reject, cond });
    } else if act_str == "silent-drop" {
        let ttl = parse_rst_ttl(tokens, 2)?;
        let cond = expect_cond_at(tokens, ttl.map_or(2, |t| t.1), act_token)?;
        let action = ttl.map_or(HttpReqAction::SilentDrop, |t| HttpReqAction::SilentDropTtl(t.0));
        return Ok(HttpReqRule { action, cond });
    } else if act_str == "wait-for-body" {
        let (time, at_least, no_fail, large_buffer, cond) = parse_wait_for_body(tokens, "http-request", act_token)?;
        return Ok(HttpReqRule { action: HttpReqAction::WaitForBody { time_ms: Some(time), at_least, no_fail, large_buffer }, cond });
    } else if act_str == "wait-for-handshake" {
        let cond = expect_cond_in("http-request", tokens, 2, act_token)?;
        return Ok(HttpReqRule { action: HttpReqAction::WaitForHandshake, cond });
    } else if act_str == "pause" {
        let (time_ms, expr, cond) = parse_pause(tokens, "http-request", act_token)?;
        return Ok(HttpReqRule { action: HttpReqAction::Pause { time_ms, expr }, cond });
    } else if act_str.starts_with("add-acl(")
        || act_str.starts_with("del-acl(")
        || act_str.starts_with("set-map(")
        || act_str.starts_with("del-map(")
    {
        let (file, key, value, cond) = parse_pat_file_action("http-request", tokens, act_token)?;
        let action = match act_str.split_once('(').map(|(n, _)| n) {
            Some("add-acl") => HttpReqAction::AddAcl { file, key },
            Some("del-acl") => HttpReqAction::DelAcl { file, key },
            Some("del-map") => HttpReqAction::DelMap { file, key },
            _ => HttpReqAction::SetMap { file, key, value: value.unwrap_or_default() },
        };
        return Ok(HttpReqRule { action, cond });
    } else if act_str == "do-log" {
        // HAProxy 3.1+: send the stream's line for the `http-req` step, no argument.
        let cond = expect_cond_in("http-request", tokens, 2, act_token)?;
        return Ok(HttpReqRule { action: HttpReqAction::DoLog, cond });
    } else if act_str == "set-log-level" {
        // `stream_parse_set_log_level` (src/stream.c): the stream's lines go out at the
        // named level, `silent` sends none of them.
        let (level, cond) = parse_set_log_level_arg("http-request", tokens, act_token, false)?;
        return Ok(HttpReqRule { action: HttpReqAction::SetLogLevel(level), cond });
    } else if act_str == "set-nice" {
        // `stream_parse_set_nice` (src/stream.c): the stream's task runs with the nice from
        // its next wakeup on.
        let (nice, cond) = parse_set_nice_arg("http-request", tokens, act_token, false)?;
        return Ok(HttpReqRule { action: HttpReqAction::SetNice(nice), cond });
    } else if act_str == "send-spoe-group" {
        // `parse_send_spoe_group` (flt_spoe.c): exactly two arguments, then
        // an optional `if`/`unless` condition.
        if tokens.len() < 4 {
            return Err(ConfigError::new(
                act_token.line,
                act_token.col,
                "send-spoe-group expects 2 arguments: <engine-id> <group-id>",
            ));
        }
        let engine = tokens[2].text.clone();
        let group = tokens[3].text.clone();
        let cond = expect_cond_in("http-request", tokens, 4, act_token)?;
        return Ok(HttpReqRule { action: HttpReqAction::SendSpoeGroup { engine, group }, cond });
    } else {
        return Err(ConfigError::new(
            act_token.line,
            act_token.col,
            format!("unknown http-request action <{act_str}>"),
        ));
    }
}

#[allow(clippy::too_many_lines)]
/// Parses one rule and gives what it pushed the line it was written on.
pub(crate) fn parse_http_res_rule(
    rules: &mut Vec<Located<HttpResRule>>,
    tokens: &[Token],
    kw: &Token,
) -> Result<(), ConfigError> {
    let rule = parse_http_res_rule_at(tokens, kw)?;
    rules.push(Located::at(kw.line, rule)?);
    Ok(())
}

#[allow(clippy::too_many_lines)]
fn parse_http_res_rule_at(
    tokens: &[Token],
    kw: &Token,
) -> Result<HttpResRule, ConfigError> {
    if tokens.len() < 2 || tokens[1].text.is_empty() {
        return Err(ConfigError::new(
            kw.line,
            kw.col,
            "<http-response> expects an action as argument.",
        ));
    }
    let act_token = &tokens[1];
    let act_str = act_token.text.as_str();
    refuse_bare_var_action("http-response", act_token)?;

    if act_str == "set-header" || act_str == "add-header" {
        if tokens.len() < 4 {
            return Err(ConfigError::new(
                kw.line,
                kw.col,
                format!("error detected while parsing 'http-response {act_str}' rule : expects exactly 2 arguments."),
            ));
        }
        let name = tokens[2].text.clone();
        let fmt = tokens[3].text.clone();
        let cond = expect_cond_in("http-response", tokens, 4, act_token)?;
        let action = if act_str == "set-header" {
            HttpResAction::SetHeader { name, fmt }
        } else {
            HttpResAction::AddHeader { name, fmt }
        };
        return Ok(HttpResRule { action, cond });
    } else if act_str == "del-header" {
        if tokens.len() < 3 {
            return Err(ConfigError::new(
                kw.line,
                kw.col,
                "error detected while parsing 'http-response del-header' rule : expects at least 1 argument.",
            ));
        }
        let name = tokens[2].text.clone();
        let mut method = None;
        let mut i = 3;
        while tokens.get(i).is_some_and(|t| t.text == "-m") {
            let Some(m) = tokens.get(i + 1) else {
                return Err(ConfigError::new(
                    act_token.line,
                    act_token.col,
                    "error detected while parsing 'http-response del-header' rule : -m flag expects exactly 1 argument.",
                ));
            };
            method = Some(m.text.clone());
            i += 2;
        }
        let cond = expect_cond_in("http-response", tokens, i, act_token)?;
        let encoded_name = match method.as_deref() {
            Some("str") | None => name,
            Some(m) => format!("\0m:{m}:{name}"),
        };
        return Ok(HttpResRule {
            action: HttpResAction::DelHeader { name: encoded_name },
            cond,
        });
    } else if matches!(act_str, "add-headers-bin" | "set-headers-bin" | "del-headers-bin") {
        let (op, expr, prefix, cond) = parse_headers_bin("http-response", tokens, act_token)?;
        return Ok(HttpResRule { action: HttpResAction::SetHeader { name: op.encode_name(&prefix), fmt: expr }, cond });
    } else if act_str == "set-status" {
        if tokens.len() < 3 {
            return Err(ConfigError::new(
                kw.line,
                kw.col,
                "error detected while parsing 'http-response set-status' rule : expects 1 argument: <status>; or 3 arguments: <status> reason <fmt>.",
            ));
        }
        let status = parse_u16(&tokens[2], "set-status")?;
        let reason = set_status_reason(tokens, "http-response")?;
        let cond = expect_cond_in("http-response", tokens, if reason.is_some() { 5 } else { 3 }, act_token)?;
        return Ok(HttpResRule {
            action: HttpResAction::SetStatus { status, reason },
            cond,
        });
    } else if act_str == "set-bandwidth-limit" {
        let (name, limit, period, next) = parse_set_bandwidth_limit_args("http-response", tokens, act_token, 2)?;
        let cond = expect_cond_in("http-response", tokens, next, act_token)?;
        return Ok(HttpResRule {
            action: HttpResAction::SetBandwidthLimit { name, limit, period },
            cond,
        });
    } else if act_str == "capture" {
        let (expr, id, cond) = parse_res_capture(tokens, act_token, "http-response")?;
        return Ok(HttpResRule { action: HttpResAction::Capture { expr, id }, cond });
    } else if act_str == "replace-header" {
        if tokens.len() < 5 {
            return Err(ConfigError::new(
                kw.line,
                kw.col,
                "error detected while parsing 'http-response replace-header' rule : expects exactly 3 arguments.",
            ));
        }
        // A regex that cannot be compiled would make the rule do nothing on every
        // response; HAProxy refuses one it cannot compile, and so does this.
        super::scalars::validate_regex(&tokens[3])?;
        let name = tokens[2].text.clone();
        let regex = tokens[3].text.clone();
        let repl = tokens[4].text.clone();
        let cond = expect_cond_in("http-response", tokens, 5, act_token)?;
        return Ok(HttpResRule {
            action: HttpResAction::SetHeader {
                name: format!("\0replace-header:{name}"),
                fmt: format!("{regex}\t{repl}"),
            },
            cond,
        });
    } else if act_str == "replace-value" {
        if tokens.len() < 5 {
            return Err(ConfigError::new(
                kw.line,
                kw.col,
                "error detected while parsing 'http-response replace-value' rule : expects exactly 3 arguments.",
            ));
        }
        // A regex that cannot be compiled would make the rule do nothing on every
        // response; HAProxy refuses one it cannot compile, and so does this.
        super::scalars::validate_regex(&tokens[3])?;
        let name = tokens[2].text.clone();
        let regex = tokens[3].text.clone();
        let repl = tokens[4].text.clone();
        let cond = expect_cond_in("http-response", tokens, 5, act_token)?;
        return Ok(HttpResRule {
            action: HttpResAction::SetHeader {
                name: format!("\0replace-value:{name}"),
                fmt: format!("{regex}\t{repl}"),
            },
            cond,
        });
    } else if act_str.starts_with("set-var(") || act_str.starts_with("set-var-fmt(") {
        // `set-var-fmt` takes a log-format string, `set-var` a sample expression; they are
        // told apart by the marker, or `set-var-fmt(txn.x) abc` would be evaluated as a
        // fetch named `abc`.
        let marker = if act_str.starts_with("set-var-fmt(") { "set-var-fmt" } else { "set-var" };
        let var_name = act_token
            .text
            .trim_start_matches("set-var(")
            .trim_start_matches("set-var-fmt(")
            .trim_end_matches(')')
            .to_string();
        super::check_set_var_conds(act_token, &var_name)?;
        let (expr, cond) = one_arg_and_cond(tokens, "http-response", act_token)?;
        return Ok(HttpResRule {
            action: HttpResAction::SetHeader {
                name: format!("\0{marker}:{var_name}"),
                fmt: expr,
            },
            cond,
        });
    } else if act_str.starts_with("set-vars-from-map(") {
        let (scope, file, type_) = super::set_vars_from_map::parse_set_vars_from_map(act_token)?
            .expect("set-vars-from-map action");
        let cond = expect_cond_in("http-response", tokens, 2, act_token)?;
        return Ok(HttpResRule {
            action: HttpResAction::SetVarsFromMap { scope, file, type_ },
            cond,
        });
    } else if act_str.starts_with("unset-var(") {
        let var_name = act_token
            .text
            .trim_start_matches("unset-var(")
            .trim_end_matches(')')
            .to_string();
        let cond = expect_cond_in("http-response", tokens, 2, act_token)?;
        return Ok(HttpResRule {
            action: HttpResAction::DelHeader {
                name: format!("\0unset-var:{var_name}"),
            },
            cond,
        });
    } else if act_str == "strict-mode" {
        let (on, cond) = strict_mode_arg("http-response", tokens, act_token)?;
        return Ok(HttpResRule {
            action: HttpResAction::SetHeader {
                name: "\0strict-mode".to_string(),
                fmt: if on { "on".into() } else { "off".into() },
            },
            cond,
        });
    } else if act_str == "silent-drop" {
        let ttl = parse_rst_ttl(tokens, 2)?;
        let cond = expect_cond_in("http-response", tokens, ttl.map_or(2, |t| t.1), act_token)?;
        let action = ttl.map_or(HttpResAction::SilentDrop, |t| HttpResAction::SilentDropTtl(t.0));
        return Ok(HttpResRule { action, cond });
    } else if act_str == "allow" {
        let cond = expect_cond_in("http-response", tokens, 2, act_token)?;
        return Ok(HttpResRule {
            action: HttpResAction::SetHeader {
                name: "\0allow".to_string(),
                fmt: String::new(),
            },
            cond,
        });
    } else if act_str == "deny" {
        // `parse_http_deny` (`src/http_act.c`): with nothing, or only `deny_status <code>`,
        // the reply is the proxy's page for the status (502 by default here; the argument
        // `default-errorfiles` is implied). Otherwise the words are an `http_reply`,
        // parsed exactly like the one of `return` -- the last `status` wins, and a
        // `deny_status` given first and followed by more arguments is read as `status`.
        let cond_idx = args_end(tokens, 2);
        let limit = cond_idx.unwrap_or(tokens.len());

        let mut deny_status = None;
        let mut status_keyword = false;
        let mut i = 2;
        while i < limit {
            let word = tokens[i].text.as_str();
            if word == "deny_status" && i != 2 {
                // Not the first argument, `deny_status` goes through
                // `http_parse_http_reply`, which does not know it.
                return Err(ConfigError::new(
                    tokens[i].line,
                    tokens[i].col,
                    format!("error detected while parsing 'http-response deny' rule : {}.", super::error_pages::unknown_reply_keyword("deny_status", "deny")),
                ));
            }
            if !matches!(word, "deny_status" | "status" | "content-type" | "lf-string" | "string" | "lf-file" | "file" | "hdr" | "default-errorfiles" | "errorfile" | "errorfiles")
                && !word.chars().all(|c| c.is_ascii_digit())
            {
                // The first unknown word is reported, not `deny_status` (`parse_http_deny`,
                // left-to-right). The reply parser would report it too, but the pre-scan
                // would catch `deny_status` first.
                return Err(ConfigError::new(
                    tokens[i].line,
                    tokens[i].col,
                    format!("error detected while parsing 'http-response deny' rule : {}.", super::error_pages::unknown_reply_keyword(word, "deny")),
                ));
            }
            if (word == "status" || word == "deny_status") && i + 1 < limit {
                let code = parse_u16(&tokens[i + 1], "deny_status")?;
                if !(200..=599).contains(&code) {
                    return Err(ConfigError::new(tokens[i + 1].line, tokens[i + 1].col, format!("Unexpected status code '{code}'")));
                }
                deny_status = Some(code);
                status_keyword = word == "status";
            }
            // Skip the argument(s) of the known keyword, so the unknown-word check
            // only fires for genuinely unknown words.
            if word == "status" || word == "deny_status" || word == "content-type" || word == "lf-string" || word == "string" || word == "lf-file" || word == "file" || word == "errorfile" || word == "errorfiles" {
                if i + 1 < limit {
                    i += 1;
                }
            } else if word == "hdr" {
                if i + 2 < limit {
                    i += 2;
                }
            }
            i += 1;
        }

        let (content_type, lf_string, mut error_page) =
            parse_error_body_args(tokens, 2, limit, deny_status.unwrap_or(502), Some(("http-response", act_token)))?;

        // A bare `deny` (or one with only a `deny_status`) must still consult the proxy's
        // configured error page, not synthesize an empty body the way a `status` without a
        // body does.
        if !status_keyword && error_page.is_none() && content_type.is_none() && lf_string.is_none() {
            super::error_pages::check_default_errorfiles(deny_status.unwrap_or(502), act_token, "default-errorfiles")?;
            error_page = Some(ErrorPageSource::DefaultErrorfiles);
        }

        let cond = if let Some(idx) = cond_idx {
            parse_acl_condition_from_tokens(&tokens[idx..])?
        } else {
            None
        };
        return Ok(HttpResRule {
            action: HttpResAction::Deny {
                status: deny_status.unwrap_or(502),
                content_type,
                lf_string,
                error_page,
            },
            cond,
        });
    } else if act_str == "redirect" {
        let (action, cond) = parse_res_redirect(tokens)?;
        return Ok(HttpResRule { action, cond });
    } else if act_str == "return" {
        let (status, content_type, lf_string, error_page, cond) = parse_return_action("http-response", tokens, act_token)?;
        return Ok(HttpResRule { action: HttpResAction::Return { status, content_type, lf_string, error_page }, cond });
    } else if act_str == "wait-for-body" {
        let (time_ms, at_least, no_fail, large_buffer, cond) = parse_wait_for_body(tokens, "http-response", act_token)?;
        return Ok(HttpResRule { action: HttpResAction::WaitForBody { time_ms, at_least, no_fail, large_buffer }, cond });
    } else if act_str == "pause" {
        let (time_ms, expr, cond) = parse_pause(tokens, "http-response", act_token)?;
        return Ok(HttpResRule { action: HttpResAction::Pause { time_ms, expr }, cond });
    } else if act_str == "do-log" {
        // HAProxy 3.1+: send the stream's line for the `http-res` step, no argument.
        let cond = expect_cond_in("http-response", tokens, 2, act_token)?;
        return Ok(HttpResRule { action: HttpResAction::DoLog, cond });
    } else if act_str == "set-log-level" {
        let (level, cond) = parse_set_log_level_arg("http-response", tokens, act_token, false)?;
        return Ok(HttpResRule { action: HttpResAction::SetLogLevel(level), cond });
    } else if act_str == "set-nice" {
        let (nice, cond) = parse_set_nice_arg("http-response", tokens, act_token, false)?;
        return Ok(HttpResRule { action: HttpResAction::SetNice(nice), cond });
    } else if act_str == "set-fc-tos" || act_str == "set-tos" {
        // `set-tos` is the deprecated name of `set-fc-tos` (see HAProxy tcp_act.c).
        let (expr, cond) = parse_tos_mark_arg("http-response", tokens, act_token, false)?;
        return Ok(HttpResRule {
            action: HttpResAction::SetFcTos { expr },
            cond,
        });
    } else if act_str == "set-fc-mark" || act_str == "set-mark" {
        // `set-mark` is the deprecated name of `set-fc-mark` (see HAProxy tcp_act.c).
        let (expr, cond) = parse_tos_mark_arg("http-response", tokens, act_token, false)?;
        return Ok(HttpResRule {
            action: HttpResAction::SetFcMark { expr },
            cond,
        });
    } else if act_str == "set-timeout" {
        // `parse_http_set_timeout` (src/http_act.c), shared with `http-request`. Which side
        // the proxy has is checked by the caller, which knows the section
        // ([`set_timeout_sides_res`]).
        if tokens.len() < 4 {
            return Err(ConfigError::new(
                kw.line,
                kw.col,
                "error detected while parsing 'http-response set-timeout' rule : expects exactly 2 arguments.",
            ));
        }
        let timeout_type = tokens[2].text.clone();
        if !matches!(timeout_type.as_str(), "client" | "connect" | "queue" | "server" | "tarpit" | "tunnel") {
            return Err(ConfigError::new(
                kw.line,
                kw.col,
                format!(
                    "error detected while parsing 'http-response set-timeout' rule : 'set-timeout' rule supports 'client'/'connect'/'queue'/'server'/'tarpit'/'tunnel' (got '{timeout_type}')."
                ),
            ));
        }
        // One value; what follows it is the condition or nothing.
        let timeout_val = tokens.get(3).filter(|t| t.text != "if" && t.text != "unless").map_or_else(String::new, |t| t.text.clone());
        let cond_at = if timeout_val.is_empty() { 3 } else { 4 };
        if parse_time_ms(&timeout_val) == Ok(0) {
            return Err(ConfigError::new(
                kw.line,
                kw.col,
                format!("error detected while parsing 'http-response set-timeout' rule : null value is not valid for a 'set-timeout {timeout_type}' rule."),
            ));
        }
        let cond = expect_cond_in("http-response", tokens, cond_at, act_token)?;
        return Ok(HttpResRule {
            action: HttpResAction::SetTimeout {
                timeout_type,
                timeout_val,
            },
            cond,
        });
    } else if act_str.starts_with("track-sc") {
        // `track-sc[0-2] <fetch> [table <name>] [if|unless <cond>]`: `HAProxy` registers
        // the action by prefix, so any number of digits is read; an out-of-range one is
        // refused by its message (`cfg_parse_track_sc_num`).
        let num = &act_str["track-sc".len()..];
        let sc = super::rules_tcp::parse_track_sc_num(num).map_err(|m| {
            ConfigError::new(act_token.line, act_token.col, format!("{m}."))
        })? as u8;
        if tokens.len() < 3 {
            return Err(ConfigError::new(
                kw.line,
                kw.col,
                format!("error detected while parsing 'http-response {act_str}' rule : missing fetch method."),
            ));
        }
        let (expr, table, cond_start) = super::rules_tcp::parse_track_sc_args(tokens, 2, &|t| {
            ConfigError::new(
                t.line,
                t.col,
                format!("'http-response {act_str}' expects either 'if' or 'unless' followed by a condition but found '{}'.", t.text),
            )
        })?;
        let cond = if let Some(idx) = cond_start {
            parse_acl_condition_from_tokens(&tokens[idx..])?
        } else {
            None
        };
        let action = HttpResAction::TrackSc { slot: sc, expr, table };
        return Ok(HttpResRule { action, cond });
    } else if let Some(sc) = parse_sc_counter_action_oracle(act_str, "sc-inc-gpc0", act_token)? {
        let cond = expect_cond_in("http-response", tokens, 2, act_token)?;
        return Ok(HttpResRule { action: HttpResAction::ScIncGpc0 { sc }, cond });
    } else if let Some(sc) = parse_sc_counter_action_oracle(act_str, "sc-inc-gpc1", act_token)? {
        let cond = expect_cond_in("http-response", tokens, 2, act_token)?;
        return Ok(HttpResRule { action: HttpResAction::ScIncGpc1 { sc }, cond });
    } else if let Some(sc) = parse_sc_counter_action_oracle(act_str, "sc-set-gpt0", act_token)? {
        let (expr, cond) = sc_value_and_cond(tokens, "http-response", act_token)?;
        // No value is 0, as `HAProxy` reads it (`strtol` stops at the end of the line).
        let expr = if expr.is_empty() { "0".to_string() } else { expr };
        return Ok(HttpResRule { action: HttpResAction::ScSetGpt0 { sc, expr }, cond });
    } else if let Some((idx, sc)) = http_gpc_action(act_str, "sc-inc-gpc", act_token, "http-response")? {
        let cond = expect_cond_in("http-response", tokens, 2, act_token)?;
        return Ok(HttpResRule { action: HttpResAction::ScIncGpc { idx, sc }, cond });
    } else if let Some((idx, sc)) = http_gpc_action(act_str, "sc-add-gpc", act_token, "http-response")? {
        let (expr, cond) = sc_value_and_cond(tokens, "http-response", act_token)?;
        // No value is 0: `strtol` reads nothing and the end of the line is what it stopped at.
        let expr = if expr.is_empty() { "0".to_string() } else { expr };
        return Ok(HttpResRule { action: HttpResAction::ScAddGpc { idx, sc, expr }, cond });
    } else if let Some((idx, sc)) = http_gpc_action(act_str, "sc-set-gpt", act_token, "http-response")? {
        let (expr, cond) = sc_value_and_cond(tokens, "http-response", act_token)?;
        // No value is 0: `strtol` reads nothing and the end of the line is what it stopped at.
        let expr = if expr.is_empty() { "0".to_string() } else { expr };
        return Ok(HttpResRule { action: HttpResAction::ScSetGpt { idx, sc, expr }, cond });
    } else if act_str == "send-spoe-group" {
        // `parse_send_spoe_group` (flt_spoe.c): exactly two arguments, then
        // an optional `if`/`unless` condition.
        if tokens.len() < 4 {
            return Err(ConfigError::new(
                act_token.line,
                act_token.col,
                "send-spoe-group expects 2 arguments: <engine-id> <group-id>",
            ));
        }
        let engine = tokens[2].text.clone();
        let group = tokens[3].text.clone();
        let cond = expect_cond_in("http-response", tokens, 4, act_token)?;
        return Ok(HttpResRule { action: HttpResAction::SendSpoeGroup { engine, group }, cond });
    } else {
        return Err(ConfigError::new(
            act_token.line,
            act_token.col,
            format!("unknown http-response action <{act_str}>"),
        ));
    }
}

/// `http-request replace-path|replace-pathq|replace-uri <match-regex> <replace-format>
/// [if|unless <cond>]` (`parse_replace_uri`, `src/http_act.c`): exactly two arguments, then
/// a condition or nothing; a regex that does not compile stops the load.
fn parse_replace_uri(tokens: &[Token], name: &str) -> Result<(String, String, Option<AclCondition>), ConfigError> {
    let kw = &tokens[1];
    let bad_count = tokens.len() < 4 || tokens.get(4).is_some_and(|t| t.text != "if" && t.text != "unless");
    if bad_count {
        return Err(ConfigError::new(
            kw.line,
            kw.col,
            format!("error detected while parsing 'http-request {name}' rule : expects exactly 2 arguments <match-regex> and <replace-format>."),
        ));
    }
    if let Err(e) = alcyon_regex::UserRegex::new(&tokens[2].text) {
        return Err(ConfigError::new(
            tokens[2].line,
            tokens[2].col,
            format!("error detected while parsing 'http-request {name}' rule : failed to parse the regex : regex '{}' is invalid ({e}).", tokens[2].text),
        ));
    }
    // `bad_count` above left nothing at 4 but `if`/`unless`.
    let cond = if tokens.len() > 4 { parse_acl_condition_from_tokens(&tokens[4..])? } else { None };
    Ok((tokens[2].text.clone(), tokens[3].text.clone(), cond))
}

/// `http-request redirect location|prefix|scheme <fmt> [code <c>] [set-cookie <c> |
/// set-cookie-fmt <f> | clear-cookie <n>] [drop-query | keep-query] [append-slash]
/// [ignore-empty] [if|unless <cond>]` (`http_parse_redirect_rule`, `src/http_act.c`). The
/// last type on the line stands, as does the last cookie option.
fn parse_req_redirect(tokens: &[Token]) -> Result<(RedirectRule, Option<AclCondition>), ConfigError> {
    let cond_idx = args_end(tokens, 2);
    let limit = cond_idx.unwrap_or(tokens.len());
    let mut rule = RedirectRule {
        kind: RedirectKind::Location,
        target: String::new(),
        code: 302,
        cookie: None,
        drop_query: false,
        keep_query: false,
        append_slash: false,
        ignore_empty: false,
        statement: false,
    };
    let mut have_kind = false;
    let mut i = 2;
    while i < limit {
        let t = &tokens[i];
        let word = t.text.as_str();
        let arg = || {
            tokens
                .get(i + 1)
                .filter(|_| i + 1 < limit)
                .ok_or_else(|| ConfigError::new(t.line, t.col, format!("missing argument for '{word}'.")))
        };
        match word {
            "location" | "prefix" | "scheme" => {
                rule.target.clone_from(&arg()?.text);
                rule.kind = match word {
                    "location" => RedirectKind::Location,
                    "prefix" => RedirectKind::Prefix,
                    _ => RedirectKind::Scheme,
                };
                have_kind = true;
                i += 2;
            }
            "code" => {
                let a = arg()?;
                rule.code = match a.text.parse::<u16>() {
                    Ok(c @ (301 | 302 | 303 | 307 | 308)) => c,
                    _ => {
                        return Err(ConfigError::new(
                            a.line,
                            a.col,
                            format!("'code': unsupported HTTP code '{}' (must be one of 301, 302, 303, 307 or 308).", a.text),
                        ))
                    }
                };
                i += 2;
            }
            "set-cookie" => {
                rule.cookie = Some(RedirectCookie::Set(arg()?.text.clone()));
                i += 2;
            }
            "set-cookie-fmt" => {
                rule.cookie = Some(RedirectCookie::SetFmt(arg()?.text.clone()));
                i += 2;
            }
            "clear-cookie" => {
                rule.cookie = Some(RedirectCookie::Clear(arg()?.text.clone()));
                i += 2;
            }
            "drop-query" => {
                rule.drop_query = true;
                i += 1;
            }
            "keep-query" => {
                rule.keep_query = true;
                i += 1;
            }
            "append-slash" => {
                rule.append_slash = true;
                i += 1;
            }
            "ignore-empty" => {
                rule.ignore_empty = true;
                i += 1;
            }
            _ => {
                return Err(ConfigError::new(
                    t.line,
                    t.col,
                    format!(
                        "expects 'code', 'prefix', 'location', 'scheme', 'set-cookie', 'set-cookie-fmt', 'clear-cookie', 'drop-query', 'keep-query', 'ignore-empty' or 'append-slash' (was '{word}')."
                    ),
                ))
            }
        }
    }
    if !have_kind {
        let at = tokens.get(1).unwrap_or(&tokens[0]);
        return Err(ConfigError::new(
            at.line,
            at.col,
            format!("error detected while parsing '{} redirect' rule : redirection type expected ('prefix', 'location', or 'scheme').", tokens[0].text),
        ));
    }
    let cond = cond_idx.map(|idx| parse_acl_condition_from_tokens(&tokens[idx..])).transpose()?.flatten();
    Ok((rule, cond))
}

/// `http-response redirect location <fmt> [code <c>] [set-cookie <c> | clear-cookie <n>]
/// [drop-query | keep-query | append-slash] [if|unless <cond>]` (`http_parse_redirect_rule`,
/// `src/http_act.c`). A response only takes the `location` type; the options that shape a
/// `prefix` or `scheme` redirect do nothing to a location, so they are accepted and not
/// kept. `ignore-empty` is not done by Alcyon, and is refused.
fn parse_res_redirect(tokens: &[Token]) -> Result<(HttpResAction, Option<AclCondition>), ConfigError> {
    #[derive(PartialEq)]
    enum Kind {
        Location,
        Other,
    }
    let cond_idx = args_end(tokens, 2);
    let limit = cond_idx.unwrap_or(tokens.len());
    let (mut kind, mut location, mut code, mut cookie, mut ignore_empty) = (None, String::new(), 302, None, false);
    let mut i = 2;
    while i < limit {
        let t = &tokens[i];
        let word = t.text.as_str();
        let arg = |word: &str| {
            tokens
                .get(i + 1)
                .filter(|_| i + 1 < limit)
                .ok_or_else(|| ConfigError::new(t.line, t.col, format!("missing argument for '{word}'.")))
        };
        match word {
            "location" => {
                location.clone_from(&arg(word)?.text);
                kind = Some(Kind::Location);
                i += 2;
            }
            "prefix" | "scheme" => {
                arg(word)?;
                kind = Some(Kind::Other);
                i += 2;
            }
            "code" => {
                let a = arg(word)?;
                code = match a.text.parse::<u16>() {
                    Ok(c @ (301 | 302 | 303 | 307 | 308)) => c,
                    _ => {
                        return Err(ConfigError::new(
                            a.line,
                            a.col,
                            format!("'code': unsupported HTTP code '{}' (must be one of 301, 302, 303, 307 or 308).", a.text),
                        ))
                    }
                };
                i += 2;
            }
            "set-cookie" => {
                cookie = Some(RedirectCookie::Set(arg(word)?.text.clone()));
                i += 2;
            }
            "clear-cookie" => {
                cookie = Some(RedirectCookie::Clear(arg(word)?.text.clone()));
                i += 2;
            }
            "set-cookie-fmt" => {
                cookie = Some(RedirectCookie::SetFmt(arg(word)?.text.clone()));
                i += 2;
            }
            "ignore-empty" => {
                ignore_empty = true;
                i += 1;
            }
            "drop-query" | "keep-query" | "append-slash" => i += 1,
            _ => {
                return Err(ConfigError::new(
                    t.line,
                    t.col,
                    format!(
                        "expects 'code', 'prefix', 'location', 'scheme', 'set-cookie', 'set-cookie-fmt', 'clear-cookie', 'drop-query', 'keep-query', 'ignore-empty' or 'append-slash' (was '{word}')."
                    ),
                ))
            }
        }
    }
    let at = tokens.get(1).unwrap_or(&tokens[0]);
    match kind {
        None => Err(ConfigError::new(
            at.line,
            at.col,
            format!("error detected while parsing '{} redirect' rule : redirection type expected ('prefix', 'location', or 'scheme').", tokens[0].text),
        )),
        Some(Kind::Other) => Err(ConfigError::new(at.line, at.col, "response only supports redirect type 'location'.")),
        Some(Kind::Location) => {
            let cond = cond_idx.map(|idx| parse_acl_condition_from_tokens(&tokens[idx..])).transpose()?.flatten();
            Ok((HttpResAction::Redirect { location, code, cookie, ignore_empty }, cond))
        }
    }
}

pub(crate) fn parse_http_after_res_rule(
    rules: &mut Vec<Located<HttpAfterResRule>>,
    tokens: &[Token],
    kw: &Token,
) -> Result<(), ConfigError> {
    let rule = parse_http_after_res_rule_at(tokens, kw)?;
    rules.push(Located::at(kw.line, rule)?);
    Ok(())
}

#[allow(clippy::too_many_lines)]
fn parse_http_after_res_rule_at(
    tokens: &[Token],
    kw: &Token,
) -> Result<HttpAfterResRule, ConfigError> {
    if tokens.len() < 2 || tokens[1].text.is_empty() {
        return Err(ConfigError::new(
            kw.line,
            kw.col,
            "<http-after-response> expects an action as argument.",
        ));
    }
    let act_token = &tokens[1];
    let act_str = act_token.text.as_str();
    refuse_bare_var_action("http-after-response", act_token)?;

    if act_str == "set-header" || act_str == "add-header" {
        if tokens.len() < 4 {
            return Err(ConfigError::new(
                kw.line,
                kw.col,
                format!("error detected while parsing 'http-after-response {act_str}' rule : expects exactly 2 arguments."),
            ));
        }
        let name = tokens[2].text.clone();
        let fmt = tokens[3].text.clone();
        let cond = expect_cond_in("http-after-response", tokens, 4, act_token)?;
        let action = if act_str == "set-header" {
            HttpAfterResAction::SetHeader { name, fmt }
        } else {
            HttpAfterResAction::AddHeader { name, fmt }
        };
        return Ok(HttpAfterResRule { action, cond });
    } else if act_str == "del-header" {
        if tokens.len() < 3 {
            return Err(ConfigError::new(
                kw.line,
                kw.col,
                "error detected while parsing 'http-after-response del-header' rule : expects at least 1 argument.",
            ));
        }
        let name = tokens[2].text.clone();
        let mut method = None;
        let mut i = 3;
        while tokens.get(i).is_some_and(|t| t.text == "-m") {
            let Some(m) = tokens.get(i + 1) else {
                return Err(ConfigError::new(
                    act_token.line,
                    act_token.col,
                    "error detected while parsing 'http-after-response del-header' rule : -m flag expects exactly 1 argument.",
                ));
            };
            method = Some(m.text.clone());
            i += 2;
        }
        let cond = expect_cond_in("http-after-response", tokens, i, act_token)?;
        let encoded_name = match method.as_deref() {
            Some("str") | None => name,
            Some(m) => format!("\0m:{m}:{name}"),
        };
        return Ok(HttpAfterResRule {
            action: HttpAfterResAction::DelHeader { name: encoded_name },
            cond,
        });
    } else if matches!(act_str, "add-headers-bin" | "set-headers-bin" | "del-headers-bin") {
        let (op, expr, prefix, cond) = parse_headers_bin("http-after-response", tokens, act_token)?;
        return Ok(HttpAfterResRule { action: HttpAfterResAction::SetHeader { name: op.encode_name(&prefix), fmt: expr }, cond });
    } else if act_str == "set-status" {
        if tokens.len() < 3 {
            return Err(ConfigError::new(
                kw.line,
                kw.col,
                "error detected while parsing 'http-after-response set-status' rule : expects 1 argument: <status>; or 3 arguments: <status> reason <fmt>.",
            ));
        }
        let status = parse_u16(&tokens[2], "set-status")?;
        let reason = set_status_reason(tokens, "http-after-response")?;
        let cond = expect_cond_in("http-after-response", tokens, if reason.is_some() { 5 } else { 3 }, act_token)?;
        return Ok(HttpAfterResRule {
            action: HttpAfterResAction::SetHeader {
                name: "\0set-status".to_string(),
                // Read back by `res_action` (`engine.rs`): `<code>` or `<code>\0<reason>`.
                fmt: match reason {
                    Some(r) => format!("{status}\0{r}"),
                    None => status.to_string(),
                },
            },
            cond,
        });
    } else if act_str == "replace-header" {
        if tokens.len() < 5 {
            return Err(ConfigError::new(
                kw.line,
                kw.col,
                "error detected while parsing 'http-after-response replace-header' rule : expects exactly 3 arguments.",
            ));
        }
        // A regex that cannot be compiled would make the rule do nothing on every
        // response; HAProxy refuses one it cannot compile, and so does this.
        super::scalars::validate_regex(&tokens[3])?;
        let name = tokens[2].text.clone();
        let regex = tokens[3].text.clone();
        let repl = tokens[4].text.clone();
        let cond = expect_cond_in("http-after-response", tokens, 5, act_token)?;
        return Ok(HttpAfterResRule {
            action: HttpAfterResAction::SetHeader {
                name: format!("\0replace-header:{name}"),
                fmt: format!("{regex}\t{repl}"),
            },
            cond,
        });
    } else if act_str == "replace-value" {
        if tokens.len() < 5 {
            return Err(ConfigError::new(
                kw.line,
                kw.col,
                "error detected while parsing 'http-after-response replace-value' rule : expects exactly 3 arguments.",
            ));
        }
        // A regex that cannot be compiled would make the rule do nothing on every
        // response; HAProxy refuses one it cannot compile, and so does this.
        super::scalars::validate_regex(&tokens[3])?;
        let name = tokens[2].text.clone();
        let regex = tokens[3].text.clone();
        let repl = tokens[4].text.clone();
        let cond = expect_cond_in("http-after-response", tokens, 5, act_token)?;
        return Ok(HttpAfterResRule {
            action: HttpAfterResAction::SetHeader {
                name: format!("\0replace-value:{name}"),
                fmt: format!("{regex}\t{repl}"),
            },
            cond,
        });
    } else if act_str.starts_with("set-var(") || act_str.starts_with("set-var-fmt(") {
        // `set-var-fmt` takes a log-format string, `set-var` a sample expression; they are
        // told apart by the marker, or `set-var-fmt(txn.x) abc` would be evaluated as a
        // fetch named `abc`.
        let marker = if act_str.starts_with("set-var-fmt(") { "set-var-fmt" } else { "set-var" };
        let var_name = act_token
            .text
            .trim_start_matches("set-var(")
            .trim_start_matches("set-var-fmt(")
            .trim_end_matches(')')
            .to_string();
        super::check_set_var_conds(act_token, &var_name)?;
        let (expr, cond) = one_arg_and_cond(tokens, "http-after-response", act_token)?;
        return Ok(HttpAfterResRule {
            action: HttpAfterResAction::SetHeader {
                name: format!("\0{marker}:{var_name}"),
                fmt: expr,
            },
            cond,
        });
    } else if act_str.starts_with("unset-var(") {
        let var_name = act_token
            .text
            .trim_start_matches("unset-var(")
            .trim_end_matches(')')
            .to_string();
        let cond = expect_cond_in("http-after-response", tokens, 2, act_token)?;
        return Ok(HttpAfterResRule {
            action: HttpAfterResAction::DelHeader {
                name: format!("\0unset-var:{var_name}"),
            },
            cond,
        });
    } else if act_str == "strict-mode" {
        let (on, cond) = strict_mode_arg("http-after-response", tokens, act_token)?;
        return Ok(HttpAfterResRule {
            action: HttpAfterResAction::SetHeader {
                name: "\0strict-mode".to_string(),
                fmt: if on { "on".into() } else { "off".into() },
            },
            cond,
        });
    } else if act_str == "allow" {
        let cond = expect_cond_in("http-after-response", tokens, 2, act_token)?;
        return Ok(HttpAfterResRule {
            action: HttpAfterResAction::SetHeader {
                name: "\0allow".to_string(),
                fmt: String::new(),
            },
            cond,
        });
    } else if act_str == "capture" {
        let (expr, id, cond) = parse_res_capture(tokens, act_token, "http-after-response")?;
        return Ok(HttpAfterResRule { action: HttpAfterResAction::Capture { expr, id }, cond });
    } else if act_str.starts_with("del-acl(")
        || act_str.starts_with("set-map(")
        || act_str.starts_with("del-map(")
    {
        // `HAProxy` lists `del-acl`, `set-map` and `del-map` for `http-after-response`, not
        // `add-acl` (`http_after_res_actions`, `src/http_act.c`).
        let (file, key, value, cond) = parse_pat_file_action("http-after-response", tokens, act_token)?;
        let action = match act_str.split_once('(').map(|(n, _)| n) {
            Some("del-acl") => HttpAfterResAction::DelAcl { file, key },
            Some("del-map") => HttpAfterResAction::DelMap { file, key },
            _ => HttpAfterResAction::SetMap { file, key, value: value.unwrap_or_default() },
        };
        return Ok(HttpAfterResRule { action, cond });
    } else if act_str == "do-log" {
        // HAProxy 3.1+: send the stream's line for the `http-after-res` step, no argument.
        let cond = expect_cond_in("http-after-response", tokens, 2, act_token)?;
        return Ok(HttpAfterResRule { action: HttpAfterResAction::DoLog, cond });
    } else if act_str == "set-log-level" {
        // `HAProxy` lists `set-log-level` for `http-after-response` (not `set-nice`, which
        // the fall-through below refuses).
        let (level, cond) = parse_set_log_level_arg("http-after-response", tokens, act_token, false)?;
        return Ok(HttpAfterResRule { action: HttpAfterResAction::SetLogLevel(level), cond });
    } else if let Some(sc) = after_res_sc_counter(act_str, "sc-inc-gpc0", act_token)? {
        let cond = expect_cond_in("http-after-response", tokens, 2, act_token)?;
        return Ok(HttpAfterResRule { action: HttpAfterResAction::ScIncGpc0 { sc }, cond });
    } else if let Some(sc) = after_res_sc_counter(act_str, "sc-inc-gpc1", act_token)? {
        let cond = expect_cond_in("http-after-response", tokens, 2, act_token)?;
        return Ok(HttpAfterResRule { action: HttpAfterResAction::ScIncGpc1 { sc }, cond });
    } else if let Some(sc) = after_res_sc_counter(act_str, "sc-set-gpt0", act_token)? {
        let (expr, cond) = sc_value_and_cond(tokens, "http-after-response", act_token)?;
        // No value is 0, as `HAProxy` reads it (`strtol` stops at the end of the line).
        let expr = if expr.is_empty() { "0".to_string() } else { expr };
        return Ok(HttpAfterResRule { action: HttpAfterResAction::ScSetGpt0 { sc, expr }, cond });
    } else if let Some((idx, sc)) = after_res_gpc_action(act_str, "sc-inc-gpc", act_token)? {
        let cond = expect_cond_in("http-after-response", tokens, 2, act_token)?;
        return Ok(HttpAfterResRule { action: HttpAfterResAction::ScIncGpc { idx, sc }, cond });
    } else if let Some((idx, sc)) = after_res_gpc_action(act_str, "sc-add-gpc", act_token)? {
        let (expr, cond) = sc_value_and_cond(tokens, "http-after-response", act_token)?;
        // No value is 0: `strtol` reads nothing and the end of the line is what it stopped at.
        let expr = if expr.is_empty() { "0".to_string() } else { expr };
        return Ok(HttpAfterResRule { action: HttpAfterResAction::ScAddGpc { idx, sc, expr }, cond });
    } else if let Some((idx, sc)) = after_res_gpc_action(act_str, "sc-set-gpt", act_token)? {
        let (expr, cond) = sc_value_and_cond(tokens, "http-after-response", act_token)?;
        // No value is 0: `strtol` reads nothing and the end of the line is what it stopped at.
        let expr = if expr.is_empty() { "0".to_string() } else { expr };
        return Ok(HttpAfterResRule { action: HttpAfterResAction::ScSetGpt { idx, sc, expr }, cond });
    } else if act_str.starts_with("set-vars-from-map(") {
        let (scope, file, type_) = super::set_vars_from_map::parse_set_vars_from_map(act_token)?
            .expect("set-vars-from-map action");
        let cond = expect_cond_in("http-after-response", tokens, 2, act_token)?;
        return Ok(HttpAfterResRule {
            action: HttpAfterResAction::SetVarsFromMap { scope, file, type_ },
            cond,
        });
    } else {
        return Err(ConfigError::new(
            act_token.line,
            act_token.col,
            format!("unknown http-after-response action <{act_str}>"),
        ));
    }
}


/// `cfg_parse_rule_set_timeout`: a `set-timeout` of the server side (`server`, `connect`,
/// `queue`, `tunnel`) needs a proxy with a backend, one of the client side a proxy with a
/// frontend. Run on the rule `parse_http_req_rule` has just added to `rules`.
pub(crate) fn set_timeout_sides(rules: &[Located<HttpReqRule>], kw: &Token, name: &str, has_fe: bool, has_be: bool) -> Result<(), ConfigError> {
    let Some(HttpReqRule { action: HttpReqAction::SetTimeout { timeout_type, .. }, .. }) = rules[..crate::ast::redirects_at(rules)].last().map(|r| &r.rule) else {
        return Ok(());
    };
    let missing = match timeout_type.as_str() {
        "server" | "connect" | "queue" | "tunnel" if !has_be => "backend",
        "client" if !has_fe => "frontend",
        _ => return Ok(()),
    };
    Err(ConfigError::new(
        kw.line,
        kw.col,
        format!("error detected while parsing 'http-request set-timeout' rule : '{name}' has no {missing} capability."),
    ))
}

/// The same capability check for `http-response set-timeout` (`parse_http_set_timeout`
/// serves both rule lists): a `client` needs a frontend, the rest a backend.
pub(crate) fn set_timeout_sides_res(rules: &[Located<HttpResRule>], kw: &Token, name: &str, has_fe: bool, has_be: bool) -> Result<(), ConfigError> {
    let Some(HttpResRule { action: HttpResAction::SetTimeout { timeout_type, .. }, .. }) = rules.last().map(|r| &r.rule) else {
        return Ok(());
    };
    let missing = match timeout_type.as_str() {
        "server" | "connect" | "queue" | "tunnel" if !has_be => "backend",
        "client" if !has_fe => "frontend",
        _ => return Ok(()),
    };
    Err(ConfigError::new(
        kw.line,
        kw.col,
        format!("error detected while parsing 'http-response set-timeout' rule : '{name}' has no {missing} capability."),
    ))
}

/// HAProxy words a rule's parse error "error detected in <kind> '<name>' while parsing ...";
/// the rule parsers do not know the section, so the caller names it here.
pub(crate) fn in_section(r: Result<(), ConfigError>, kind: &str, name: &str) -> Result<(), ConfigError> {
    r.map_err(|mut e| {
        // An unknown ACL is worded by `acl_scope` as HAProxy words it, with no section.
        if e.message.contains("no such ACL") {
            return e;
        }
        if let Some(rest) = e.message.strip_prefix("error detected while parsing") {
            e.message = format!("error detected in {kind} '{name}' while parsing{rest}");
        }
        e
    })
}

/// `parse_http_res_capture` / `parse_http_after_res_capture`: `capture <sample> id <idx>`,
/// and nothing but a condition after it -- unlike `http-request capture` there is no `len`,
/// the slot has one. `rule` is the keyword the rule was written under.
fn parse_res_capture(
    tokens: &[Token],
    act_token: &Token,
    rule: &str,
) -> Result<(String, usize, Option<AclCondition>), ConfigError> {
    let refuse = |at: &Token, what: String| {
        ConfigError::new(at.line, at.col, format!("error detected while parsing '{rule} capture' rule : {what}"))
    };
    let word = |i: usize| tokens.get(i).map_or("", |t| t.text.as_str());
    if word(2).is_empty() || word(3).is_empty() {
        return Err(refuse(act_token, "expects <expression> id <idx>.".to_string()));
    }
    if word(3) != "id" {
        return Err(refuse(act_token, format!("expects 'id', found '{}'.", word(3))));
    }
    if word(4).is_empty() {
        return Err(refuse(act_token, "expects <expression> id <idx>.".to_string()));
    }
    let Ok(id) = word(4).parse::<usize>() else {
        return Err(refuse(act_token, format!("cannot parse id '{}'.", word(4))));
    };
    let cond = match tokens.get(5) {
        None => None,
        Some(t) if t.text == "if" || t.text == "unless" => parse_acl_condition_from_tokens(&tokens[5..])?,
        Some(t) => {
            return Err(ConfigError::new(
                t.line,
                t.col,
                format!("'{rule} capture' expects either 'if' or 'unless' followed by a condition but found '{}'.", t.text),
            ))
        }
    };
    Ok((tokens[2].text.clone(), id, cond))
}
