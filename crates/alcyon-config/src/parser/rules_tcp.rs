// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

use super::*;

// HAProxy's `STKTABLE_MAX_DT_ARRAY_SIZE`: the number of gpc/gpt array entries a stick-table
// exposes; a gpc/gpt index outside 0..99 is refused at load time.
const STKTABLE_MAX_DT_ARRAY_SIZE: usize = 100;

pub(crate) fn parse_tcp_req_connection(
    rules: &mut Vec<Located<TcpReqConnRule>>,
    tokens: &[Token],
    kw: &Token,
) -> Result<(), ConfigError> {
    let rule = parse_tcp_req_connection_at(tokens, kw)?;
    rules.push(Located::at(kw.line, rule)?);
    Ok(())
}

#[allow(clippy::too_many_lines)]
fn parse_tcp_req_connection_at(
    tokens: &[Token],
    kw: &Token,
) -> Result<TcpReqConnRule, ConfigError> {
    if tokens.len() < 3 {
        return Err(ConfigError::new(
            kw.line,
            kw.col,
            "<tcp-request connection> expects <action>",
        ));
    }
    let act_tok = &tokens[2];
    if let Some((var, cond)) = parse_tcp_var(tokens)? {
        let action = match var {
            TcpVarAction::Set { var_name, expr } => TcpReqConnAction::SetVar { var_name, expr },
            TcpVarAction::SetFmt { var_name, fmt } => TcpReqConnAction::SetVarFmt { var_name, fmt },
            TcpVarAction::Unset { var_name } => TcpReqConnAction::UnsetVar { var_name },
            TcpVarAction::SetVarsFromMap { scope, file, type_ } => {
                TcpReqConnAction::SetVarsFromMap { scope, file, type_ }
            }
        };
        return Ok(TcpReqConnRule { action, cond });
    }
    match act_tok.text.as_str() {
        _ if act_tok.text.starts_with("track-sc") => {
            // `track-sc<n>`: any `n`, read as in `cfg_parse_track_sc_num`; the error puts the
            // rule in front, as `src/tcp_rules.c` does.
            let num = parse_track_sc_num(&act_tok.text["track-sc".len()..]).map_err(|m| {
                ConfigError::new(
                    act_tok.line,
                    act_tok.col,
                    format!("'tcp-request connection {}' : {m}", act_tok.text),
                )
            })?;
            let (expr, table, cond_start) = parse_track_sc_args(tokens, 3, &|t| tcp_trailing_word(tokens, t))?;
            let cond = match cond_start {
                Some(idx) => parse_acl_condition_from_tokens(&tokens[idx..])?,
                None => None,
            };
            let action = TcpReqConnAction::TrackSc { slot: num as u8, expr, table };
            return Ok(TcpReqConnRule { action, cond });
        }
        "silent-drop" => {
            let ttl = parse_rst_ttl(tokens, 3)?;
            let (_, cond) = parse_rule_condition(tokens, ttl.map_or(3, |t| t.1))?;
            let action = ttl.map_or(TcpReqConnAction::SilentDrop, |t| TcpReqConnAction::SilentDropTtl(t.0));
            return Ok(TcpReqConnRule { action, cond });
        }
        "reject" => {
            let (_, cond) = parse_rule_condition(tokens, 3)?;
            return Ok(TcpReqConnRule { action: TcpReqConnAction::Reject, cond });
        }
        "accept" => {
            let (_, cond) = parse_rule_condition(tokens, 3)?;
            return Ok(TcpReqConnRule { action: TcpReqConnAction::Accept, cond });
        }
        "set-src" => {
            let (expr, cond) = tcp_arg_and_cond(tokens, 3)?;
            return Ok(TcpReqConnRule { action: TcpReqConnAction::SetSrc { expr }, cond });
        }
        "set-src-port" => {
                let (expr, cond) = tcp_arg_and_cond(tokens, 3)?;
                if expr.is_empty() {
                    return Err(ConfigError::new(act_tok.line, act_tok.col, "missing fetch method"));
                }
                return Ok(TcpReqConnRule { action: TcpReqConnAction::SetSrcPort { expr }, cond });
            }
            "set-dst-port" => {
                let (expr, cond) = tcp_arg_and_cond(tokens, 3)?;
                if expr.is_empty() {
                    return Err(ConfigError::new(act_tok.line, act_tok.col, "missing fetch method"));
                }
                return Ok(TcpReqConnRule { action: TcpReqConnAction::SetDstPort { expr }, cond });
            }
            "set-dst" => {
            let (expr, cond) = tcp_arg_and_cond(tokens, 3)?;
            return Ok(TcpReqConnRule { action: TcpReqConnAction::SetDst { expr }, cond });
        }
        "set-fc-tos" | "set-tos" => {
            // `set-tos` is the deprecated name of `set-fc-tos` (see HAProxy tcp_act.c).
            let (expr, cond) = tcp_arg_and_cond(tokens, 3)?;
            if expr.is_empty() {
                return Err(ConfigError::new(
                    act_tok.line,
                    act_tok.col,
                    "expects an argument",
                ));
            }
            return Ok(TcpReqConnRule { action: TcpReqConnAction::SetFcTos { expr }, cond });
        }
        "set-fc-mark" | "set-mark" => {
            // `set-mark` is the deprecated name of `set-fc-mark` (see HAProxy tcp_act.c).
            let (expr, cond) = tcp_arg_and_cond(tokens, 3)?;
            if expr.is_empty() {
                return Err(ConfigError::new(
                    act_tok.line,
                    act_tok.col,
                    "expects an argument",
                ));
            }
            return Ok(TcpReqConnRule { action: TcpReqConnAction::SetFcMark { expr }, cond });
        }
        "expect-proxy" => {
            // HAProxy: only `layer4`, then `if`/`unless` or nothing.
            let arg = tokens.get(3).map_or("", |t| t.text.as_str());
            if arg != "layer4" {
                return Err(ConfigError::new(
                    act_tok.line,
                    act_tok.col,
                    format!("'tcp-request connection expect-proxy' only supports 'layer4' (got '{arg}')"),
                ));
            }
            let (_, cond) = parse_rule_condition(tokens, 4)?;
            return Ok(TcpReqConnRule { action: TcpReqConnAction::ExpectProxy, cond });
        }
        "expect-netscaler-cip" => {
            // HAProxy: only `layer4`, then `if`/`unless` or nothing.
            let arg = tokens.get(3).map_or("", |t| t.text.as_str());
            if arg != "layer4" {
                return Err(ConfigError::new(
                    act_tok.line,
                    act_tok.col,
                    format!("'tcp-request connection expect-netscaler-cip' only supports 'layer4' (got '{arg}')"),
                ));
            }
            let (_, cond) = parse_rule_condition(tokens, 4)?;
            return Ok(TcpReqConnRule { action: TcpReqConnAction::ExpectNetscalerCip, cond });
        }
        "do-log" => {
            // HAProxy 3.1+: send the stream's line for the `tcp-req-conn` step, no argument.
            let (_, cond) = parse_rule_condition(tokens, 3)?;
            return Ok(TcpReqConnRule { action: TcpReqConnAction::DoLog, cond });
        }
        _ if act_tok.text.starts_with("sc-inc-gpc0") => {
            // `parse_sc_counter_action` only returns `None` when the prefix is missing; the
            // guard above implies it is present, so this is always `Some`.
            let sc = parse_sc_counter_action(act_tok.text.as_str(), "sc-inc-gpc0", act_tok)?.expect("guard");
            let (_, cond) = parse_rule_condition(tokens, 3)?;
            return Ok(TcpReqConnRule { action: TcpReqConnAction::ScIncGpc0 { sc }, cond });
        }
        _ if act_tok.text.starts_with("sc-inc-gpc1") => {
            let sc = parse_sc_counter_action(act_tok.text.as_str(), "sc-inc-gpc1", act_tok)?.expect("guard");
            let (_, cond) = parse_rule_condition(tokens, 3)?;
            return Ok(TcpReqConnRule { action: TcpReqConnAction::ScIncGpc1 { sc }, cond });
        }
        _ if act_tok.text.starts_with("sc-set-gpt0") => {
            let sc = parse_sc_counter_action(act_tok.text.as_str(), "sc-set-gpt0", act_tok)?.expect("guard");
            let (expr, cond) = sc_value_and_cond(tokens)?;
            // No value is 0, as `HAProxy` reads it (`strtol` stops at the end of the line).
            let expr = if expr.is_empty() { "0".to_string() } else { expr };
            return Ok(TcpReqConnRule { action: TcpReqConnAction::ScSetGpt0 { sc, expr }, cond });
        }
        _ if act_tok.text.starts_with("sc-inc-gpc") => {
            let (idx, sc) = parse_gpc_array_action(act_tok.text.as_str(), "sc-inc-gpc", act_tok)?.expect("guard");
            let (_, cond) = parse_rule_condition(tokens, 3)?;
            return Ok(TcpReqConnRule { action: TcpReqConnAction::ScIncGpc { idx, sc }, cond });
        }
        _ if act_tok.text.starts_with("sc-add-gpc") => {
            let (idx, sc) = parse_gpc_array_action(act_tok.text.as_str(), "sc-add-gpc", act_tok)?.expect("guard");
            let (expr, cond) = sc_value_and_cond(tokens)?;
            // No value is 0: `strtol` reads nothing and the end of the line is what it stopped at.
            let expr = if expr.is_empty() { "0".to_string() } else { expr };
            return Ok(TcpReqConnRule { action: TcpReqConnAction::ScAddGpc { idx, sc, expr }, cond });
        }
        _ if act_tok.text.starts_with("sc-set-gpt") => {
            let (idx, sc) = parse_gpc_array_action(act_tok.text.as_str(), "sc-set-gpt", act_tok)?.expect("guard");
            let (expr, cond) = sc_value_and_cond(tokens)?;
            // No value is 0: `strtol` reads nothing and the end of the line is what it stopped at.
            let expr = if expr.is_empty() { "0".to_string() } else { expr };
            return Ok(TcpReqConnRule { action: TcpReqConnAction::ScSetGpt { idx, sc, expr }, cond });
        }
        other => {
            if other.starts_with("lua.") {
                return Err(ConfigError::new(
                    act_tok.line,
                    act_tok.col,
                    format!("lua actions require Lua support, which this build does not have: <{other}>"),
                ));
            }
            return Err(ConfigError::new(
                act_tok.line,
                act_tok.col,
                format!("unknown tcp-request connection action <{other}>"),
            ));
        }
    }
}

#[allow(clippy::too_many_lines)]
pub(crate) fn parse_tcp_req_session(
    rules: &mut Vec<Located<TcpReqSessionRule>>,
    tokens: &[Token],
    kw: &Token,
) -> Result<(), ConfigError> {
    let rule = parse_tcp_req_session_at(tokens, kw)?;
    rules.push(Located::at(kw.line, rule)?);
    Ok(())
}

#[allow(clippy::too_many_lines)]
fn parse_tcp_req_session_at(
    tokens: &[Token],
    kw: &Token,
) -> Result<TcpReqSessionRule, ConfigError> {
    if tokens.len() < 3 {
        return Err(ConfigError::new(
            kw.line,
            kw.col,
            "<tcp-request session> expects <action>",
        ));
    }
    let act_tok = &tokens[2];
    let act_str = &act_tok.text;
    if let Some((var, cond)) = parse_tcp_var(tokens)? {
        let action = match var {
            TcpVarAction::Set { var_name, expr } => TcpReqSessionAction::SetVar { var_name, expr },
            TcpVarAction::SetFmt { var_name, fmt } => TcpReqSessionAction::SetVarFmt { var_name, fmt },
            TcpVarAction::Unset { var_name } => TcpReqSessionAction::UnsetVar { var_name },
            TcpVarAction::SetVarsFromMap { scope, file, type_ } => {
                TcpReqSessionAction::SetVarsFromMap { scope, file, type_ }
            }
        };
        return Ok(TcpReqSessionRule { action, cond });
    } else if let Some(sc) = parse_sc_counter_action(act_str, "sc-inc-gpc0", act_tok)? {
        let (_, cond) = parse_rule_condition(tokens, 3)?;
        return Ok(TcpReqSessionRule { action: TcpReqSessionAction::ScIncGpc0 { sc }, cond });
    } else if let Some(sc) = parse_sc_counter_action(act_str, "sc-inc-gpc1", act_tok)? {
        let (_, cond) = parse_rule_condition(tokens, 3)?;
        return Ok(TcpReqSessionRule { action: TcpReqSessionAction::ScIncGpc1 { sc }, cond });
    } else if let Some(sc) = parse_sc_counter_action(act_str, "sc-set-gpt0", act_tok)? {
        let (expr, cond) = sc_value_and_cond(tokens)?;
        // No value is 0, as `HAProxy` reads it (`strtol` stops at the end of the line).
        let expr = if expr.is_empty() { "0".to_string() } else { expr };
        return Ok(TcpReqSessionRule { action: TcpReqSessionAction::ScSetGpt0 { sc, expr }, cond });
    } else if let Some((idx, sc)) = parse_gpc_array_action(act_str, "sc-inc-gpc", act_tok)? {
        let (_, cond) = parse_rule_condition(tokens, 3)?;
        return Ok(TcpReqSessionRule { action: TcpReqSessionAction::ScIncGpc { idx, sc }, cond });
    } else if let Some((idx, sc)) = parse_gpc_array_action(act_str, "sc-add-gpc", act_tok)? {
        let (expr, cond) = sc_value_and_cond(tokens)?;
        // No value is 0: `strtol` reads nothing and the end of the line is what it stopped at.
        let expr = if expr.is_empty() { "0".to_string() } else { expr };
        return Ok(TcpReqSessionRule { action: TcpReqSessionAction::ScAddGpc { idx, sc, expr }, cond });
    } else if let Some((idx, sc)) = parse_gpc_array_action(act_str, "sc-set-gpt", act_tok)? {
        let (expr, cond) = sc_value_and_cond(tokens)?;
        // No value is 0: `strtol` reads nothing and the end of the line is what it stopped at.
        let expr = if expr.is_empty() { "0".to_string() } else { expr };
        return Ok(TcpReqSessionRule { action: TcpReqSessionAction::ScSetGpt { idx, sc, expr }, cond });
    } else {
        match act_str.as_str() {
            _ if act_str.starts_with("track-sc") => {
                // `track-sc<n>`: any `n`, read as in `cfg_parse_track_sc_num`; the error puts
                // the rule in front, as `src/tcp_rules.c` does.
                let num = parse_track_sc_num(&act_str["track-sc".len()..]).map_err(|m| {
                    ConfigError::new(
                        act_tok.line,
                        act_tok.col,
                        format!("'tcp-request session {act_str}' : {m}"),
                    )
                })?;
                let (expr, table, cond_start) = parse_track_sc_args(tokens, 3, &|t| tcp_trailing_word(tokens, t))?;
                let cond = match cond_start {
                    Some(idx) => parse_acl_condition_from_tokens(&tokens[idx..])?,
                    None => None,
                };
                let action = TcpReqSessionAction::TrackSc { slot: num as u8, expr, table };
                return Ok(TcpReqSessionRule { action, cond });
            }
            "silent-drop" => {
                let ttl = parse_rst_ttl(tokens, 3)?;
                let (_, cond) = parse_rule_condition(tokens, ttl.map_or(3, |t| t.1))?;
                let action = ttl.map_or(TcpReqSessionAction::SilentDrop, |t| TcpReqSessionAction::SilentDropTtl(t.0));
                return Ok(TcpReqSessionRule { action, cond });
            }
            "reject" => {
                let (_, cond) = parse_rule_condition(tokens, 3)?;
                return Ok(TcpReqSessionRule { action: TcpReqSessionAction::Reject, cond });
            }
            "accept" => {
                let (_, cond) = parse_rule_condition(tokens, 3)?;
                return Ok(TcpReqSessionRule { action: TcpReqSessionAction::Accept, cond });
            }
            "set-src" => {
                let (expr, cond) = tcp_arg_and_cond(tokens, 3)?;
                return Ok(TcpReqSessionRule { action: TcpReqSessionAction::SetSrc { expr }, cond });
            }
            "set-src-port" => {
                let (expr, cond) = tcp_arg_and_cond(tokens, 3)?;
                if expr.is_empty() {
                    return Err(ConfigError::new(act_tok.line, act_tok.col, "missing fetch method"));
                }
                return Ok(TcpReqSessionRule { action: TcpReqSessionAction::SetSrcPort { expr }, cond });
            }
            "set-dst-port" => {
                let (expr, cond) = tcp_arg_and_cond(tokens, 3)?;
                if expr.is_empty() {
                    return Err(ConfigError::new(act_tok.line, act_tok.col, "missing fetch method"));
                }
                return Ok(TcpReqSessionRule { action: TcpReqSessionAction::SetDstPort { expr }, cond });
            }
            "set-dst" => {
                let (expr, cond) = tcp_arg_and_cond(tokens, 3)?;
                return Ok(TcpReqSessionRule { action: TcpReqSessionAction::SetDst { expr }, cond });
            }
            "set-fc-tos" | "set-tos" => {
                // `set-tos` is the deprecated name of `set-fc-tos` (see HAProxy tcp_act.c).
                let (expr, cond) = tcp_arg_and_cond(tokens, 3)?;
                if expr.is_empty() {
                    return Err(ConfigError::new(
                        act_tok.line,
                        act_tok.col,
                        "expects an argument",
                    ));
                }
                return Ok(TcpReqSessionRule { action: TcpReqSessionAction::SetFcTos { expr }, cond });
            }
            "set-fc-mark" | "set-mark" => {
                // `set-mark` is the deprecated name of `set-fc-mark` (see HAProxy tcp_act.c).
                let (expr, cond) = tcp_arg_and_cond(tokens, 3)?;
                if expr.is_empty() {
                    return Err(ConfigError::new(
                        act_tok.line,
                        act_tok.col,
                        "expects an argument",
                    ));
                }
                return Ok(TcpReqSessionRule { action: TcpReqSessionAction::SetFcMark { expr }, cond });
            }
            "expect-proxy" => {
                return Err(ConfigError::new(
                    act_tok.line,
                    act_tok.col,
                    "'expect-proxy layer4' is not allowed in 'tcp-request session' rules",
                ));
            }
            "expect-netscaler-cip" => {
                return Err(ConfigError::new(
                    act_tok.line,
                    act_tok.col,
                    "'expect-netscaler-cip layer4' is not allowed in 'tcp-request session' rules",
                ));
            }
            "attach-srv" => {
                return Err(ConfigError::new(
                    act_tok.line,
                    act_tok.col,
                    "action attach-srv is not supported in this build",
                ));
            }
            "do-log" => {
                // HAProxy 3.1+: send the stream's line for the `tcp-req-sess` step.
                let (_, cond) = parse_rule_condition(tokens, 3)?;
                return Ok(TcpReqSessionRule { action: TcpReqSessionAction::DoLog, cond });
            }
            other => {
                if other.starts_with("lua.") {
                    return Err(ConfigError::new(
                        act_tok.line,
                        act_tok.col,
                        format!("lua actions require Lua support, which this build does not have: <{other}>"),
                    ));
                }
                return Err(ConfigError::new(
                    act_tok.line,
                    act_tok.col,
                    format!("unknown tcp-request session action <{other}>"),
                ));
            }
        }
    }
}

/// The variable actions every `tcp-request` rule set shares: `set-var(<name>[,<cond>...])
/// <expr>`, `set-var-fmt(<name>[,<cond>...]) <fmt>` and `unset-var(<name>)`, each followed by
/// an optional `if`/`unless` condition. `None` when the action (`tokens[2]`) is none of them.
pub(crate) enum TcpVarAction {
    Set { var_name: String, expr: String },
    SetFmt { var_name: String, fmt: String },
    Unset { var_name: String },
    SetVarsFromMap { scope: String, file: String, type_: String },
}

pub(crate) fn parse_tcp_var(tokens: &[Token]) -> Result<Option<(TcpVarAction, Option<AclCondition>)>, ConfigError> {
    let act = &tokens[2];
    let spec = |prefix: &str| act.text.strip_prefix(prefix).map(|n| n.trim_end_matches(')').to_string());
    if let Some(var_name) = spec("set-var(").or_else(|| spec("set-var-fmt(")) {
        check_set_var_conds(act, &var_name)?;
        let (expr, cond) = tcp_arg_and_cond(tokens, 3)?;
        let action = if act.text.starts_with("set-var-fmt(") {
            TcpVarAction::SetFmt { var_name, fmt: expr }
        } else {
            TcpVarAction::Set { var_name, expr }
        };
        Ok(Some((action, cond)))
    } else if let Some(var_name) = spec("unset-var(") {
        let (_, cond) = parse_rule_condition(tokens, 3)?;
        Ok(Some((TcpVarAction::Unset { var_name }, cond)))
    } else if let Some((scope, file, type_)) = super::set_vars_from_map::parse_set_vars_from_map(act)? {
        let (_, cond) = parse_rule_condition(tokens, 3)?;
        Ok(Some((TcpVarAction::SetVarsFromMap { scope, file, type_ }, cond)))
    } else {
        Ok(None)
    }
}

pub(crate) fn parse_tcp_content_var(tokens: &[Token]) -> Result<Option<TcpReqContentRule>, ConfigError> {
    Ok(parse_tcp_var(tokens)?.map(|(var, cond)| {
        let action = match var {
            TcpVarAction::Set { var_name, expr } => TcpReqContentAction::SetVar { var_name, expr },
            TcpVarAction::SetFmt { var_name, fmt } => TcpReqContentAction::SetVarFmt { var_name, fmt },
            TcpVarAction::Unset { var_name } => TcpReqContentAction::UnsetVar { var_name },
            TcpVarAction::SetVarsFromMap { scope, file, type_ } => {
                TcpReqContentAction::SetVarsFromMap { scope, file, type_ }
            }
        };
        TcpReqContentRule { action, cond }
    }))
}

pub(crate) fn parse_tcp_content_switch_mode(
    tokens: &[Token],
) -> Result<TcpReqContentRule, ConfigError> {
    let mut proto = None;
    // `switch-mode http [proto <name>]`, then the condition.
    let mut at = 4;
    if let Some(name) = tokens.get(5).filter(|_| tokens.get(4).is_some_and(|t| t.text == "proto")) {
        proto = Some(name.text.clone());
        at = 6;
    }
    let (_, cond) = parse_rule_condition(tokens, at)?;
    Ok(TcpReqContentRule {
        action: TcpReqContentAction::SwitchModeHttp { proto },
        cond,
    })
}

/// `tcp-response content <action>`: the request-side grammar, kept only for the actions
/// the response side runs (`eval_tcp_res_content_rules` in alcyon-rt). `HAProxy` takes a
/// few more there, refused here until they run; the rest it refuses itself
/// (`tcp_parse_tcp_rep`, `src/tcp_rules.c`).
/// Parses one rule and gives what it pushed the line it was written on.
pub(crate) fn parse_tcp_res_content(
    rules: &mut Vec<Located<TcpResContentRule>>,
    tokens: &[Token],
    kw: &Token,
) -> Result<(), ConfigError> {
    let rule = parse_tcp_res_content_at(tokens, kw)?;
    rules.push(Located::at(kw.line, rule)?);
    Ok(())
}

fn parse_tcp_res_content_at(
    tokens: &[Token],
    kw: &Token,
) -> Result<TcpResContentRule, ConfigError> {
    let at = tokens.get(2).unwrap_or(kw);
    let act = at.text.as_str();
    let name = act.split('(').next().unwrap_or(act);
    if matches!(
        name,
        "send-spoe-group" | "set-bandwidth-limit"
    ) {
        return Err(ConfigError::new(at.line, at.col, format!("'tcp-response content {name}' is not implemented")));
    }
    // `close` is response-only: it is not one of the request actions that
    // `parse_tcp_req_content` knows, so it is parsed here, before that call, with its
    // condition. A stray word after it is refused by `parse_rule_condition` with HAProxy's
    // own words (`'tcp-response content close' only accepts 'if' or 'unless', ...`).
    if name == "close" {
        let (_, cond) = parse_rule_condition(tokens, 3)?;
        return Ok(TcpResContentRule { action: TcpResAction::Close, cond });
    }
    let TcpReqContentRule { action, cond } = parse_tcp_req_content_at(tokens, kw)?;
    let action = match action {
        TcpReqContentAction::Accept => TcpResAction::Accept,
        TcpReqContentAction::Reject => TcpResAction::Reject,
        TcpReqContentAction::SilentDrop => TcpResAction::SilentDrop,
        TcpReqContentAction::SilentDropTtl(ttl) => TcpResAction::SilentDropTtl(ttl),
        TcpReqContentAction::SetVar { var_name, expr } => TcpResAction::SetVar { var_name, expr },
        TcpReqContentAction::SetVarFmt { var_name, fmt } => TcpResAction::SetVarFmt { var_name, fmt },
        TcpReqContentAction::UnsetVar { var_name } => TcpResAction::UnsetVar { var_name },
        TcpReqContentAction::SetVarsFromMap { scope, file, type_ } => {
            TcpResAction::SetVarsFromMap { scope, file, type_ }
        }
        TcpReqContentAction::SetLogLevel(level) => TcpResAction::SetLogLevel(level),
        TcpReqContentAction::SetNice(nice) => TcpResAction::SetNice(nice),
        TcpReqContentAction::DoLog => TcpResAction::DoLog,
        TcpReqContentAction::SetFcTos { expr } => TcpResAction::SetFcTos { expr },
        TcpReqContentAction::SetFcMark { expr } => TcpResAction::SetFcMark { expr },
        // The bc actions apply to the connection to the server; they make no sense on the
        // response path, so they are refused (HAProxy refuses them here too).
        TcpReqContentAction::SetBcTos { .. } => {
            return Err(ConfigError::new(at.line, at.col, "'tcp-response content set-bc-tos' is not supported"))
        }
        TcpReqContentAction::SetBcMark { .. } => {
            return Err(ConfigError::new(at.line, at.col, "'tcp-response content set-bc-mark' is not supported"))
        }
        // The stick-counter actions run on the response side too, on the tracked entries
        // (`tcp-request content track-sc* src`), with the expression samples the response
        // (`SMP_OPT_DIR_RES` in `action_set_gpt`, src/stick_table.c).
        TcpReqContentAction::ScIncGpc0 { sc } => TcpResAction::ScIncGpc0 { sc },
        TcpReqContentAction::ScIncGpc1 { sc } => TcpResAction::ScIncGpc1 { sc },
        TcpReqContentAction::ScSetGpt0 { sc, expr } => TcpResAction::ScSetGpt0 { sc, expr },
        TcpReqContentAction::ScIncGpc { idx, sc } => TcpResAction::ScIncGpc { idx, sc },
        TcpReqContentAction::ScAddGpc { idx, sc, expr } => TcpResAction::ScAddGpc { idx, sc, expr },
        TcpReqContentAction::ScSetGpt { idx, sc, expr } => TcpResAction::ScSetGpt { idx, sc, expr },
        _ => {
            return Err(ConfigError::new(
                at.line,
                at.col,
                format!(
                    "'tcp-response content' expects 'accept', 'reject', 'silent-drop', 'close', \
                     'set-var(*)', 'set-var-fmt(*)', 'unset-var(*)', 'sc-inc-gpc0(*)', \
                     'sc-inc-gpc1(*)', 'sc-set-gpt0(*)', 'sc-inc-gpc(*)', 'sc-add-gpc(*)', \
                     'sc-set-gpt(*)', 'set-log-level', 'set-nice' or 'do-log' (got '{act}')"
                ),
            ))
        }
    };
    Ok(TcpResContentRule { action, cond })
}

#[allow(clippy::too_many_lines)]
/// Parses one rule and gives what it pushed the line it was written on.
pub(crate) fn parse_tcp_req_content(
    rules: &mut Vec<Located<TcpReqContentRule>>,
    tokens: &[Token],
    kw: &Token,
) -> Result<(), ConfigError> {
    let rule = parse_tcp_req_content_at(tokens, kw)?;
    rules.push(Located::at(kw.line, rule)?);
    Ok(())
}

#[allow(clippy::too_many_lines)]
fn parse_tcp_req_content_at(
    tokens: &[Token],
    kw: &Token,
) -> Result<TcpReqContentRule, ConfigError> {
    if tokens.len() < 3 {
        return Err(ConfigError::new(
            kw.line,
            kw.col,
            "<tcp-request content> expects <action>",
        ));
    }
    let act_tok = &tokens[2];
    let act_str = &act_tok.text;
    if act_str == "do-resolve" || act_str.starts_with("do-resolve(") {
        let (dr, cond) = super::resolvers::parse_do_resolve("tcp-request content", tokens, 3)?;
        return Ok(TcpReqContentRule { action: TcpReqContentAction::DoResolve(dr), cond });
    } else if let Some(rule) = parse_tcp_content_var(tokens)? {
        return Ok(rule);
    } else if let Some(sc) = parse_sc_counter_action(act_str, "sc-inc-gpc0", act_tok)? {
        let (_, cond) = parse_rule_condition(tokens, 3)?;
        return Ok(TcpReqContentRule { action: TcpReqContentAction::ScIncGpc0 { sc }, cond });
    } else if let Some(sc) = parse_sc_counter_action(act_str, "sc-inc-gpc1", act_tok)? {
        let (_, cond) = parse_rule_condition(tokens, 3)?;
        return Ok(TcpReqContentRule { action: TcpReqContentAction::ScIncGpc1 { sc }, cond });
    } else if let Some(sc) = parse_sc_counter_action(act_str, "sc-set-gpt0", act_tok)? {
        let (expr, cond) = sc_value_and_cond(tokens)?;
        // No value is 0, as `HAProxy` reads it (`strtol` stops at the end of the line).
        let expr = if expr.is_empty() { "0".to_string() } else { expr };
        return Ok(TcpReqContentRule { action: TcpReqContentAction::ScSetGpt0 { sc, expr }, cond });
    } else if let Some((idx, sc)) = parse_gpc_array_action(act_str, "sc-inc-gpc", act_tok)? {
        let (_, cond) = parse_rule_condition(tokens, 3)?;
        return Ok(TcpReqContentRule { action: TcpReqContentAction::ScIncGpc { idx, sc }, cond });
    } else if let Some((idx, sc)) = parse_gpc_array_action(act_str, "sc-add-gpc", act_tok)? {
        let (expr, cond) = sc_value_and_cond(tokens)?;
        // No value is 0: `strtol` reads nothing and the end of the line is what it stopped at.
        let expr = if expr.is_empty() { "0".to_string() } else { expr };
        return Ok(TcpReqContentRule { action: TcpReqContentAction::ScAddGpc { idx, sc, expr }, cond });
    } else if let Some((idx, sc)) = parse_gpc_array_action(act_str, "sc-set-gpt", act_tok)? {
        let (expr, cond) = sc_value_and_cond(tokens)?;
        // No value is 0: `strtol` reads nothing and the end of the line is what it stopped at.
        let expr = if expr.is_empty() { "0".to_string() } else { expr };
        return Ok(TcpReqContentRule { action: TcpReqContentAction::ScSetGpt { idx, sc, expr }, cond });
    } else if act_str.starts_with("lua.") {
        return Err(ConfigError::new(
            act_tok.line,
            act_tok.col,
            format!("lua actions require Lua support, which this build does not have: <{act_str}>"),
        ));
    } else {
        match act_str.as_str() {
            _ if act_str.starts_with("track-sc") => {
                // `track-sc<n>`: any `n`, read as in `cfg_parse_track_sc_num`; the error puts
                // the rule in front, as `src/tcp_rules.c` does.
                let num = parse_track_sc_num(&act_str["track-sc".len()..]).map_err(|m| {
                    ConfigError::new(
                        act_tok.line,
                        act_tok.col,
                        format!("'tcp-request content {act_str}' : {m}"),
                    )
                })?;
                let (expr, table, cond_start) = parse_track_sc_args(tokens, 3, &|t| tcp_trailing_word(tokens, t))?;
                let cond = match cond_start {
                    Some(idx) => parse_acl_condition_from_tokens(&tokens[idx..])?,
                    None => None,
                };
                let action = TcpReqContentAction::TrackSc { slot: num as u8, expr, table };
                return Ok(TcpReqContentRule { action, cond });
            }
            "silent-drop" => {
                let ttl = parse_rst_ttl(tokens, 3)?;
                let (_, cond) = parse_rule_condition(tokens, ttl.map_or(3, |t| t.1))?;
                let action = ttl.map_or(TcpReqContentAction::SilentDrop, |t| TcpReqContentAction::SilentDropTtl(t.0));
                return Ok(TcpReqContentRule { action, cond });
            }
            "reject" => {
                let (_, cond) = parse_rule_condition(tokens, 3)?;
                return Ok(TcpReqContentRule { action: TcpReqContentAction::Reject, cond });
            }
            "accept" => {
                let (_, cond) = parse_rule_condition(tokens, 3)?;
                return Ok(TcpReqContentRule { action: TcpReqContentAction::Accept, cond });
            }
            "set-src" => {
                let (expr, cond) = tcp_arg_and_cond(tokens, 3)?;
                return Ok(TcpReqContentRule { action: TcpReqContentAction::SetSrc { expr }, cond });
            }
            "set-src-port" => {
                let (expr, cond) = tcp_arg_and_cond(tokens, 3)?;
                if expr.is_empty() {
                    return Err(ConfigError::new(act_tok.line, act_tok.col, "missing fetch method"));
                }
                return Ok(TcpReqContentRule { action: TcpReqContentAction::SetSrcPort { expr }, cond });
            }
            "set-dst-port" => {
                let (expr, cond) = tcp_arg_and_cond(tokens, 3)?;
                if expr.is_empty() {
                    return Err(ConfigError::new(act_tok.line, act_tok.col, "missing fetch method"));
                }
                return Ok(TcpReqContentRule { action: TcpReqContentAction::SetDstPort { expr }, cond });
            }
            "set-dst" => {
                let (expr, cond) = tcp_arg_and_cond(tokens, 3)?;
                return Ok(TcpReqContentRule { action: TcpReqContentAction::SetDst { expr }, cond });
            }
            "set-fc-tos" | "set-tos" => {
                // `set-tos` is the deprecated name of `set-fc-tos` (see HAProxy tcp_act.c).
                let (expr, cond) = tcp_arg_and_cond(tokens, 3)?;
                if expr.is_empty() {
                    return Err(ConfigError::new(act_tok.line, act_tok.col, "expects an argument"));
                }
                return Ok(TcpReqContentRule { action: TcpReqContentAction::SetFcTos { expr }, cond });
            }
            "set-fc-mark" | "set-mark" => {
                // `set-mark` is the deprecated name of `set-fc-mark` (see HAProxy tcp_act.c).
                let (expr, cond) = tcp_arg_and_cond(tokens, 3)?;
                if expr.is_empty() {
                    return Err(ConfigError::new(act_tok.line, act_tok.col, "expects an argument"));
                }
                return Ok(TcpReqContentRule { action: TcpReqContentAction::SetFcMark { expr }, cond });
            }
            "set-bandwidth-limit" => {
                let (name, limit, period, next) =
                    super::rules_http::parse_set_bandwidth_limit_args("tcp-request content", tokens, act_tok, 3)?;
                let (_, cond) = parse_rule_condition(tokens, next)?;
                return Ok(TcpReqContentRule { action: TcpReqContentAction::SetBandwidthLimit { name, limit, period }, cond });
            }
            "set-bc-tos" => {
                let (expr, cond) = tcp_arg_and_cond(tokens, 3)?;
                if expr.is_empty() {
                    return Err(ConfigError::new(act_tok.line, act_tok.col, "expects an argument"));
                }
                return Ok(TcpReqContentRule { action: TcpReqContentAction::SetBcTos { expr }, cond });
            }
            "set-bc-mark" => {
                let (expr, cond) = tcp_arg_and_cond(tokens, 3)?;
                if expr.is_empty() {
                    return Err(ConfigError::new(act_tok.line, act_tok.col, "expects an argument"));
                }
                return Ok(TcpReqContentRule { action: TcpReqContentAction::SetBcMark { expr }, cond });
            }
            "capture" => {
                // `tcp_parse_capture`: `capture <sample> len <n>`, the length is mandatory.
                let refuse = |what: &str| {
                    ConfigError::new(act_tok.line, act_tok.col, format!("'tcp-request content capture' : {what}"))
                };
                let word = |i: usize| tokens.get(i).map_or("", |t| t.text.as_str());
                if word(3).is_empty() {
                    return Err(refuse("missing fetch method"));
                }
                let mut len = 0usize;
                let mut next = 4;
                if word(4) == "len" {
                    // atoi(3): digits after an optional sign, anything else reads 0.
                    let t = word(5).trim_start();
                    let (neg, digits) = t.strip_prefix('-').map_or((false, t.strip_prefix('+').unwrap_or(t)), |d| (true, d));
                    let end = digits.find(|c: char| !c.is_ascii_digit()).unwrap_or(digits.len());
                    let n = digits[..end].parse::<usize>().unwrap_or(if end == 0 { 0 } else { usize::MAX });
                    if neg || n == 0 {
                        return Err(refuse("length must be > 0"));
                    }
                    len = n;
                    next = 6;
                }
                if len == 0 {
                    return Err(refuse("a positive 'len' argument is mandatory"));
                }
                let (_, cond) = parse_rule_condition(tokens, next)?;
                let action = TcpReqContentAction::Capture { expr: tokens[3].text.clone(), len, id: None };
                return Ok(TcpReqContentRule { action, cond });
            }
            "switch-mode" => {
                return Ok(parse_tcp_content_switch_mode(tokens)?);
            }
            "use-service" => {
                return Err(ConfigError::new(
                    act_tok.line,
                    act_tok.col,
                    "action use-service is not supported in this build",
                ));
            }
            "do-log" => {
                // HAProxy 3.1+: send the stream's line for the `tcp-req-cont` step.
                let (_, cond) = parse_rule_condition(tokens, 3)?;
                return Ok(TcpReqContentRule { action: TcpReqContentAction::DoLog, cond });
            }
            "do-ocsp-request" => {
                let (conf, cond) = super::rules_http::parse_do_ocsp_request("tcp-request content", tokens, act_tok, 3)?;
                return Ok(TcpReqContentRule { action: TcpReqContentAction::DoOcspRequest(conf), cond });
            }
            "set-log-level" => {
                // One argument, `silent` or a level name, then the condition.
                let side = if tokens.first().is_some_and(|t| t.text == "tcp-response") {
                    "tcp-response content"
                } else {
                    "tcp-request content"
                };
                let (level, cond) = super::rules_http::parse_set_log_level_arg(side, tokens, act_tok, true)?;
                return Ok(TcpReqContentRule { action: TcpReqContentAction::SetLogLevel(level), cond });
            }
            "set-nice" => {
                // `stream_parse_set_nice` (src/stream.c): one integer, atoi-style, clamped
                // to -1024..=1024, then the optional condition.
                let side = if tokens.first().is_some_and(|t| t.text == "tcp-response") {
                    "tcp-response content"
                } else {
                    "tcp-request content"
                };
                let (nice, cond) = super::rules_http::parse_set_nice_arg(side, tokens, act_tok, true)?;
                return Ok(TcpReqContentRule { action: TcpReqContentAction::SetNice(nice), cond });
            }
            "set-priority-class" | "set-priority-offset" => {
                // `tcp_action_set_priority` (src/tcp_act.c): one fetch, then the condition.
                // A missing fetch is refused here; an unknown one is refused when the
                // expression is compiled, as for the other TCP actions.
                let (expr, cond) = tcp_arg_and_cond(tokens, 3)?;
                if expr.is_empty() {
                    return Err(ConfigError::new(act_tok.line, act_tok.col, "missing fetch method"));
                }
                let action = if act_str == "set-priority-class" {
                    TcpReqContentAction::SetPriorityClass { expr }
                } else {
                    TcpReqContentAction::SetPriorityOffset { expr }
                };
                return Ok(TcpReqContentRule { action, cond });
            }
            "set-retries" => {
                // `stream_parse_set_retries` (src/stream.c): an integer as `strtol(.., 0)`
                // reads it, in 0..=100, else an expression. The section checks are where
                // the section is known: `parse_frontend_section`, `parse_defaults_section`.
                let Some(arg) = tokens.get(3).filter(|t| !matches!(t.text.as_str(), "" | "if" | "unless")) else {
                    return Err(ConfigError::new(
                        act_tok.line,
                        act_tok.col,
                        "expects exactly 1 argument (an expression or an integer between 1 and 100)",
                    ));
                };
                let value = match strtol0(&arg.text) {
                    Some(n) if (0..=100).contains(&n) => RetriesValue::Fixed(u16::try_from(n).unwrap_or(0)),
                    Some(_) => {
                        return Err(ConfigError::new(
                            arg.line,
                            arg.col,
                            "expects an expression or an integer between 1 and 100",
                        ))
                    }
                    None => RetriesValue::Expr(arg.text.clone()),
                };
                let (_, cond) = parse_rule_condition(tokens, 4)?;
                return Ok(TcpReqContentRule { action: TcpReqContentAction::SetRetries { value }, cond });
            }
            "send-spoe-group" => {
                // `parse_send_spoe_group` (flt_spoe.c): exactly two arguments,
                // then an optional `if`/`unless` condition.
                if tokens.len() < 5 {
                    return Err(ConfigError::new(
                        act_tok.line,
                        act_tok.col,
                        "send-spoe-group expects 2 arguments: <engine-id> <group-id>",
                    ));
                }
                let engine = tokens[3].text.clone();
                let group = tokens[4].text.clone();
                let (_, cond) = parse_rule_condition(tokens, 5)?;
                return Ok(TcpReqContentRule {
                    action: TcpReqContentAction::SendSpoeGroup { engine, group },
                    cond,
                });
            }
            other => {
                return Err(ConfigError::new(
                    act_tok.line,
                    act_tok.col,
                    format!("unknown tcp-request content action <{other}>"),
                ));
            }
        }
    }
}

pub(crate) fn parse_listen_tcp_request(
    listen: &mut ListenSection,
    tokens: &[Token],
    kw: &Token,
) -> Result<(), ConfigError> {
    if tokens.len() < 2 {
        return Err(ConfigError::new(
            kw.line,
            kw.col,
            "missing argument for 'tcp-request'",
        ));
    }
    match tokens[1].text.as_str() {
        "inspect-delay" => {
            if tokens.len() < 3 {
                return Err(ConfigError::new(
                    kw.line,
                    kw.col,
                    "<tcp-request inspect-delay> expects delay timeout",
                ));
            }
            listen.tcp_req_inspect_delay = Some(parse_inspect_delay(&tokens[2], "request", "proxy", &listen.name)?);
            Ok(())
        }
        "connection" => in_proxy(parse_tcp_req_connection(&mut listen.tcp_req_conn_rules, tokens, kw), "proxy", &listen.name),
        "session" => in_proxy(parse_tcp_req_session(&mut listen.tcp_req_session_rules, tokens, kw), "proxy", &listen.name),
        "content" => in_proxy(parse_tcp_req_content(&mut listen.tcp_req_content_rules, tokens, kw), "proxy", &listen.name),
        other => Err(ConfigError::new(
            tokens[1].line,
            tokens[1].col,
            format!("unknown tcp-request subcommand <{other}>, expects 'inspect-delay', 'connection', 'session', or 'content'"),
        )),
    }
}

pub(crate) fn parse_frontend_tcp_request(
    fe: &mut FrontendSection,
    tokens: &[Token],
    kw: &Token,
) -> Result<(), ConfigError> {
    if tokens.len() < 2 {
        return Err(ConfigError::new(
            kw.line,
            kw.col,
            "missing argument for 'tcp-request'",
        ));
    }
    match tokens[1].text.as_str() {
        "inspect-delay" => {
            if tokens.len() < 3 {
                return Err(ConfigError::new(
                    kw.line,
                    kw.col,
                    "<tcp-request inspect-delay> expects delay timeout",
                ));
            }
            fe.tcp_req_inspect_delay = Some(parse_inspect_delay(&tokens[2], "request", "proxy", &fe.name)?);
            Ok(())
        }
        "connection" => in_proxy(parse_tcp_req_connection(&mut fe.tcp_req_conn_rules, tokens, kw), "frontend", &fe.name),
        "session" => in_proxy(parse_tcp_req_session(&mut fe.tcp_req_session_rules, tokens, kw), "frontend", &fe.name),
        "content" => in_proxy(parse_tcp_req_content(&mut fe.tcp_req_content_rules, tokens, kw), "frontend", &fe.name),
        other => Err(ConfigError::new(
            tokens[1].line,
            tokens[1].col,
            format!("unknown tcp-request subcommand <{other}>, expects 'inspect-delay', 'connection', 'session', or 'content'"),
        )),
    }
}

pub(crate) fn parse_backend_tcp_request(
    be: &mut BackendSection,
    tokens: &[Token],
    kw: &Token,
) -> Result<(), ConfigError> {
    if tokens.len() < 2 {
        return Err(ConfigError::new(
            kw.line,
            kw.col,
            "missing argument for 'tcp-request'",
        ));
    }
    match tokens[1].text.as_str() {
        "inspect-delay" => {
            if tokens.len() < 3 {
                return Err(ConfigError::new(
                    kw.line,
                    kw.col,
                    "<tcp-request inspect-delay> expects delay timeout",
                ));
            }
            be.tcp_req_inspect_delay = Some(parse_inspect_delay(&tokens[2], "request", "proxy", &be.name)?);
            Ok(())
        }
        "content" => in_proxy(parse_tcp_req_content(&mut be.tcp_req_content_rules, tokens, kw), "backend", &be.name),
        "connection" | "session" => Err(ConfigError::new(
            tokens[1].line,
            tokens[1].col,
            format!("'tcp-request {}' is not allowed in a backend", tokens[1].text),
        )),
        other => Err(ConfigError::new(
            tokens[1].line,
            tokens[1].col,
            format!("unknown tcp-request subcommand <{other}>, expects 'inspect-delay' or 'content'"),
        )),
    }
}

/// The legacy counter actions: `sc-inc-gpc0[<n>]`, `sc-inc-gpc1(<n>)` and
/// `sc-set-gpt0(<n>)`, read exactly as `parse_inc_gpc` and `parse_set_gpt` do
/// (`src/stick_table.c`, 3.5-dev11). `act_str` is matched as a prefix, as in the
/// `KWF_MATCH_PREFIX` table, so `sc-inc-gpc0x` is this action with a bad number, not
/// an
/// unknown action. Without a number the counter is 0, the "default stick table id", for all
/// three actions. With one, the number is read `strtol`-style: an optional sign, decimal
/// digits saturating at `i64::MAX` on overflow, and with no digits at all the value is 0 and
/// the scan stops at the first byte; only the byte right after the number is checked, and it
/// must be `)`, so `(1)x` is valid but `(1` is not. The counter must be below
/// `tune.stick-counters`, and with that at 0 the action is refused outright, before anything
/// else is parsed ("Cannot use ..., stick-counters are disabled via tune.stick-counters").
/// `parse_set_gpt` words its errors differently: the word is quoted, the `Expects` names
/// `sc-set-gpt0` itself, and the limit has no `(tune.stick-counters)`.
/// `Ok(None)` if `act_str` does not start with `prefix`.
pub(crate) fn parse_sc_counter_action(
    act_str: &str,
    prefix: &str,
    act_tok: &Token,
) -> Result<Option<u8>, ConfigError> {
    let Some(rest) = act_str.strip_prefix(prefix) else {
        return Ok(None);
    };
    let err = |m: String| ConfigError::new(act_tok.line, act_tok.col, m);
    let stk = STICK_COUNTERS.with(std::cell::Cell::get);
    if stk == 0 {
        return Err(err(format!("Cannot use '{act_str}', stick-counters are disabled via tune.stick-counters")));
    }
    let quoted = prefix == "sc-set-gpt0";
    let expects = if quoted {
        format!("invalid stick table track ID '{act_str}'. Expects sc-set-gpt0(<Track ID>)")
    } else {
        format!("invalid stick table track ID. Expects {act_str}(<Track ID>)")
    };
    if rest.is_empty() {
        return Ok(Some(0));
    }
    let Some(inner) = rest.strip_prefix('(') else {
        return Err(err(expects));
    };
    let b = inner.as_bytes();
    let mut i = 0;
    let mut neg = false;
    if matches!(b.first(), Some(b'-' | b'+')) {
        neg = b[0] == b'-';
        i = 1;
    }
    let digits_start = i;
    let mut mag: i64 = 0;
    while i < b.len() && b[i].is_ascii_digit() {
        mag = mag.saturating_mul(10).saturating_add(i64::from(b[i] - b'0'));
        i += 1;
    }
    // With no digits at all `strtol` converts 0 and leaves `error` at the start of the
    // scan (the sign included), so `(-)` is refused while `()` is counter 0.
    let stop = if i == digits_start { 0 } else { i };
    if b.get(stop) != Some(&b')') {
        return Err(err(expects));
    }
    // `rule->arg.gpc.sc` is an `int`: the `long` that `strtol` returns is truncated to 32 bits
    // (the oracle takes `(4294967296)` as counter 0 and a saturated `(-9999...)` too).
    #[allow(clippy::cast_possible_truncation)]
    let val = (if neg { -mag } else { mag }) as i32;
    // `sc < 0 || sc >= nb`: the ceiling is `tune.stick-counters` (3 by default).
    if val >= 0 && val < i32::from(stk) {
        // The counter, as `parse_inc_gpc`/`parse_set_gpt` store it (`rule->arg.gpc.sc`).
        #[allow(clippy::cast_sign_loss, clippy::cast_possible_truncation)]
        return Ok(Some(val as u8));
    }
    Err(err(if quoted {
        format!("invalid stick table track ID '{act_str}'. The max allowed ID is {}", stk - 1)
    } else {
        format!("invalid stick table track ID. The max allowed ID is {} (tune.stick-counters).", stk - 1)
    }))
}

/// The same action on the `http-response` list. Its messages are the ones
/// [`parse_sc_counter_action`] already gives (the oracle's), so this is that function.
pub(crate) fn parse_sc_counter_action_oracle(
    act_str: &str,
    prefix: &str,
    act_tok: &Token,
) -> Result<Option<u8>, ConfigError> {
    parse_sc_counter_action(act_str, prefix, act_tok)
}

/// The number of a `track-sc<n>` action, read exactly as `cfg_parse_track_sc_num` does
/// (`src/cfgparse.c`, 3.5-dev11): `read_uint64` eats decimal digits only, so the empty
/// suffix is 0 and `-1` is "Wrong"; on overflow it saturates at `u64::MAX`, and the caller
/// stores the result in an `unsigned int`, so the number is truncated to 32 bits. The
/// messages print the parsed number, not the string. `suffix` is everything after
/// `track-sc` in the word.
pub(crate) fn parse_track_sc_num(suffix: &str) -> Result<u32, String> {
    let b = suffix.as_bytes();
    let mut i = 0;
    let mut num: u64 = 0;
    while i < b.len() && b[i].is_ascii_digit() {
        num = num.saturating_mul(10).saturating_add(u64::from(b[i] - b'0'));
        i += 1;
    }
    if i != b.len() {
        return Err(format!("Wrong track-sc number '{suffix}'"));
    }
    // `cfg_parse_track_sc_num` stores the `read_uint64` result in an `unsigned int`: the
    // number is truncated to 32 bits (the oracle parses `track-sc4294967296` as 0).
    #[allow(clippy::cast_possible_truncation)]
    let num = num as u32;
    // `cfg_parse_track_sc_num`: `num >= nb` against `tune.stick-counters`, worded
    // differently when the ceiling is 0.
    let stk = STICK_COUNTERS.with(std::cell::Cell::get);
    if num >= u32::from(stk) {
        return Err(if stk == 0 {
            format!("{num} track-sc number not usable, stick-counters are disabled by tune.stick-counters.")
        } else {
            format!("{num} track-sc number exceeding {} (tune.stick-counters-1) value.", stk - 1)
        });
    }
    Ok(num)
}

pub(crate) fn parse_track_sc_args(
    tokens: &[Token],
    start: usize,
    refuse: &dyn Fn(&Token) -> ConfigError,
) -> Result<(String, Option<String>, Option<usize>), ConfigError> {
    if tokens.len() <= start {
        return Err(ConfigError::new(
            tokens.get(start - 1).map_or(0, |t| t.line),
            tokens.get(start - 1).map_or(0, |t| t.col),
            "track-sc* expects sample expression",
        ));
    }
    let expr = tokens[start].text.clone();
    let mut table = None;
    let mut cond_start = None;
    let mut i = start + 1;
    while i < tokens.len() {
        if tokens[i].text == "table" && i + 1 < tokens.len() {
            table = Some(tokens[i + 1].text.clone());
            i += 2;
        } else if tokens[i].text == "if" || tokens[i].text == "unless" {
            cond_start = Some(i);
            break;
        } else {
            // `track-scN <expr> [table <t>]` and then the condition; a word that is neither
            // is refused, not skipped (a `table` with no name lands here too).
            return Err(refuse(&tokens[i]));
        }
    }
    Ok((expr, table, cond_start))
}


/// The array forms of the general purpose actions: `sc-inc-gpc(<idx>,<sc>)`,
/// `sc-add-gpc(<idx>,<sc>) <value>` and `sc-set-gpt(<idx>,<sc>) <value>` (`parse_inc_gpc`,
/// `parse_add_gpc` and `parse_set_gpt`, `src/stick_table.c`, which words the messages).
/// `None` if `act_str` is not one of them; the legacy `sc-inc-gpc0`, `sc-inc-gpc1` and
/// `sc-set-gpt0` are parsed before this is asked.
pub(crate) fn parse_gpc_array_action(
    act_str: &str,
    prefix: &str,
    act_tok: &Token,
) -> Result<Option<(usize, u8)>, ConfigError> {
    let Some(rest) = act_str.strip_prefix(prefix) else { return Ok(None) };
    let err = |m: String| ConfigError::new(act_tok.line, act_tok.col, m);
    let add = prefix == "sc-add-gpc";
    let what = if prefix == "sc-set-gpt" { "GPT" } else { "GPC" };
    // `sc-inc-gpc` and `sc-set-gpt` refuse everything when stick counters are disabled;
    // `sc-add-gpc` has no such early check, it reports the ceiling as `max allowed ID -1`.
    let stk = STICK_COUNTERS.with(std::cell::Cell::get);
    if stk == 0 && !add {
        return Err(err(format!(
            "Cannot use '{act_str}', stick-counters are disabled via tune.stick-counters"
        )));
    }
    let expects = format!("Expects {prefix}(<{what} ID>,<Track ID>)");
    let Some(args) = rest.strip_prefix('(') else {
        return Err(err(if add {
            format!("Missing or invalid arguments for '{act_str}'. {expects}")
        } else {
            format!("invalid {} ID '{act_str}'. {expects}", what.to_lowercase())
        }));
    };
    // `stktable_parse_array_idx`: the digits, which must be followed by the comma, and the
    // index must be below `STKTABLE_MAX_DT_ARRAY_SIZE` (100).
    let digits = args.bytes().take_while(u8::is_ascii_digit).count();
    let Some(after) = args[digits..].strip_prefix(',') else {
        return Err(err(if add {
            format!(
                "Missing or invalid gpc ID. Expects {act_str}(<GPC ID>,<Track ID>) with <GPC ID> between 0 and 99"
            )
        } else {
            format!(
                "Missing or invalid {} ID '{act_str}'. {expects} with <{} ID> between 0 and 99",
                what.to_lowercase(),
                what
            )
        }));
    };
    let idx = args[..digits].parse::<usize>().unwrap_or(usize::MAX);
    if idx >= STKTABLE_MAX_DT_ARRAY_SIZE {
        return Err(err(if add {
            format!(
                "Missing or invalid gpc ID. Expects {act_str}(<GPC ID>,<Track ID>) with <GPC ID> between 0 and 99"
            )
        } else {
            format!(
                "Missing or invalid {} ID '{act_str}'. {expects} with <{} ID> between 0 and 99",
                what.to_lowercase(),
                what
            )
        }));
    }
    let sc_digits = after.strip_prefix('-').map_or(0, |_| 1) + after.trim_start_matches('-').bytes().take_while(u8::is_ascii_digit).count();
    let Some(tail) = after[sc_digits..].strip_prefix(')').filter(|t| t.is_empty()) else {
        return Err(err(format!(
            "invalid stick table track ID '{}'. {expects}",
            if add { after } else { act_str }
        )));
    };
    debug_assert!(tail.is_empty());
    match after[..sc_digits].parse::<i64>() {
        // `sc < 0 || sc >= nb`: the ceiling is `tune.stick-counters` (3 by default).
        Ok(sc) if (0..stk as i64).contains(&sc) => Ok(Some((idx, sc as u8))),
        _ => Err(err(format!(
            "invalid stick table track ID '{act_str}'. The max allowed ID is {}{}",
            stk as i64 - 1,
            if prefix == "sc-set-gpt" { "" } else { " (tune.stick-counters)" }
        ))),
    }
}

/// The value of `sc-set-gpt0`, `sc-set-gpt` and `sc-add-gpc` and the condition. HAProxy reads
/// the next word as the value's sample fetch, so `if`/`unless` there is `unknown fetch
/// method 'if'`; no word at all is accepted (the value is 0).
fn sc_value_and_cond(tokens: &[Token]) -> Result<(String, Option<AclCondition>), ConfigError> {
    if let Some(t) = tokens.get(3).filter(|t| t.text == "if" || t.text == "unless") {
        return Err(ConfigError::new(t.line, t.col, format!("unknown fetch method '{}'", t.text)));
    }
    tcp_arg_and_cond(tokens, 3)
}
