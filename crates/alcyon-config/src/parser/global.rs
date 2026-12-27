// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

use super::*;
use crate::ast::LoadWarning;
use crate::default_path::{DefaultPath, DefaultPathMode, set_default_path};

/// The named warning for a keyword `HAProxy` accepts that Alcyon has no equivalent for: it is
/// accepted, the value is stored in the global section, and the warning says it has no effect.
fn warn_no_effect(global: &mut GlobalSection, kw: &Token, name: &str) {
    global.load_warnings.push(LoadWarning {
        line: kw.line,
        alert: false,
        text: format!("'{name}' has no effect: Alcyon does not read it."),
        style: crate::ast::global::WarnStyle::Spaced,
    });
}

#[allow(clippy::too_many_lines)]
pub(crate) fn parse_global_directive(
    global: &mut GlobalSection,
    tokens: &[Token],
    kw: &Token,
) -> Result<(), ConfigError> {
    super::platform::global_keyword(kw)?;
    match kw.text.as_str() {
        "nbthread" => {
            if tokens.len() < 2 {
                return Err(ConfigError::new(
                    kw.line,
                    kw.col,
                    "<nbthread> expects an integer.",
                ));
            }
            let n = parse_u32(&tokens[1], "nbthread")?;
            // `HAProxy` cuts `nbthread` to `thread-hard-limit` in `check_config_validity`
            // (`src/cfgparse.c`), so the order of the lines does not matter.
            if let Some(limit) = global.thread_hard_limit {
                if n > limit {
                    warn::push(kw.line, crate::ast::global::WarnStyle::Bare, &format!(
                        "nbthread forced to a higher value ({n}) than the configured thread-hard-limit ({limit}), enforcing the limit. Please fix either value to remove this warning."
                    ));
                    global.nbthread = Some(limit);
                    return Ok(());
                }
            }
            global.nbthread = Some(n);
            Ok(())
        }
        // `cfg_parse_global_spread_checks` (`src/cfgparse-global.c`): one argument, taken
        // with `atol` (a non-numeric word is 0); `spread-checks` is 0..=50 and a second
        // non-zero value warns and keeps the first, `max-spread-checks` is a time in ms.
        "spread-checks" | "max-spread-checks" => {
            if tokens.len() > 2 {
                return Err(ConfigError::new(
                    kw.line,
                    kw.col,
                    format!("'{}' cannot handle unexpected argument '{}'.", kw.text, tokens[2].text),
                ));
            }
            let arg = tokens.get(1).filter(|t| !t.text.is_empty());
            let Some(arg) = arg else {
                return Err(ConfigError::new(
                    kw.line,
                    kw.col,
                    format!("'{}' expects an integer argument (0..50).", kw.text),
                ));
            };
            if kw.text == "spread-checks" {
                if global.spread_checks.is_some_and(|v| v != 0) {
                    global.load_warnings.push(LoadWarning {
                        line: kw.line,
                        alert: false,
                        text: format!("'{}' already specified. Continuing.", kw.text),
                        style: crate::ast::global::WarnStyle::Spaced,
                    });
                    return Ok(());
                }
                let n = super::server_keywords::atol(&arg.text);
                if !(0..=50).contains(&n) {
                    return Err(ConfigError::new(
                        kw.line,
                        kw.col,
                        "'spread-checks' needs a positive value in range 0..50.",
                    ));
                }
                global.spread_checks = Some(u8::try_from(n).unwrap_or_default());
            } else {
                global.max_spread_checks_ms = Some(match parse_time_ms_err(&arg.text) {
                    Ok(ms) => ms,
                    Err(TimeMsErr::Over) => {
                        return Err(ConfigError::new(
                            kw.line,
                            kw.col,
                            format!("timer overflow in argument <{}> to <max-spread-checks>, maximum value is 2147483647 ms (~24.8 days).", arg.text),
                        ));
                    }
                    Err(TimeMsErr::Char(c)) => {
                        return Err(ConfigError::new(
                            kw.line,
                            kw.col,
                            format!("unsupported character '{c}' in 'max-spread-checks' (wants an integer delay)."),
                        ));
                    }
                });
            }
            Ok(())
        }
        "thread-hard-limit" => {
            if tokens.len() > 2 {
                return Err(ConfigError::new(
                    kw.line,
                    kw.col,
                    format!("'thread-hard-limit' cannot handle unexpected argument '{}'.", tokens[2].text),
                ));
            }
            // `HAProxy` runs `strtol(args[1], &errptr, 10)` (`src/thread.c`): an optional
            // leading sign followed by digits. An empty argument, a bare sign, or trailing
            // garbage is "unparsable"; overflow clamps to `LONG_MAX`/`LONG_MIN`; the result
            // is then range-checked to [1, MAX_THREADS].
            let arg = tokens.get(1).map_or("", |t| t.text.as_str());
            let (sign, digits) = if let Some(d) = arg.strip_prefix('+') {
                (1i64, d)
            } else if let Some(d) = arg.strip_prefix('-') {
                (-1i64, d)
            } else {
                (1i64, arg)
            };
            let n = if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
                Err(ConfigError::new(
                    kw.line,
                    kw.col,
                    format!("'thread-hard-limit' passed a missing or unparsable integer value in '{arg}'"),
                ))
            } else {
                Ok(match digits.parse::<i64>() {
                    Ok(v) => sign * v,
                    Err(_) => if sign > 0 { i64::MAX } else { i64::MIN },
                })
            };
            let n = n?;
            if n < 1 || n > 1024 {
                return Err(ConfigError::new(
                    kw.line,
                    kw.col,
                    format!("'thread-hard-limit' value must be at least 1 (was {n})"),
                ));
            }
            global.thread_hard_limit = Some(n as u32);
            // The same cut as the `nbthread` arm, for when this line comes later in the file.
            if let Some(nb) = global.nbthread {
                if nb > n as u32 {
                    warn::push(kw.line, crate::ast::global::WarnStyle::Bare, &format!(
                        "nbthread forced to a higher value ({nb}) than the configured thread-hard-limit ({n}), enforcing the limit. Please fix either value to remove this warning."
                    ));
                    global.nbthread = Some(n as u32);
                }
            }
            Ok(())
        }
        "log" => {
            // `log global` is meaningless here -- this *is* global -- and HAProxy
            // rejects it, so parse_log's inherit form is treated as an error.
            if parse_log(&mut global.logs, tokens, kw)? {
                return Err(ConfigError::new(
                    kw.line,
                    kw.col,
                    "'log global' is not valid in the global section",
                ));
            }
            Ok(())
        }
        "log-tag" => {
            // One argument only here (`alertif_too_many_args`); proxies take extras silently.
            if tokens.len() > 2 {
                return Err(ConfigError::new(kw.line, kw.col, "'log-tag' cannot handle unexpected argument"));
            }
            global.log_tag = Some(parse_log_tag(tokens, kw)?);
            Ok(())
        }
        "log-send-hostname" => {
            // `HAProxy` keeps the first line and warns on the second (`cfgparse-global.c`);
            // without a name the system's hostname goes in the header, which the engine
            // resolves.
            if global.log_send_hostname.is_some() {
                global.load_warnings.push(LoadWarning {
                    line: kw.line,
                    alert: false,
                    text: format!("'{}' already specified. Continuing.", kw.text),
                    style: crate::ast::global::WarnStyle::Spaced,
                });
                return Ok(());
            }
            let name = tokens.get(1).map(|t| t.text.as_str()).filter(|t| !t.is_empty()).unwrap_or("");
            global.log_send_hostname = Some(name.to_string());
            Ok(())
        }
        // `cfg_parse_global_anonkey` (src/cfgparse-global.c): one argument, the key. A
        // non-numeric word is read as 0 (`atoll`), so `anonkey abc` sets no global key. The
        // range check sees the full value, so 4294967296 is rejected rather than wrapped.
        "anonkey" => {
            if tokens.len() > 2 {
                return Err(ConfigError::new(
                    kw.line,
                    kw.col,
                    format!("'anonkey' cannot handle unexpected argument '{}'.", tokens[2].text),
                ));
            }
            if tokens.len() < 2 {
                return Err(ConfigError::new(kw.line, kw.col, "a key is expected after 'anonkey'."));
            }
            let text: &str = &tokens[1].text;
            let (neg, digits) = match text.as_bytes().first() {
                Some(b'-') => (true, &text[1..]),
                Some(b'+') => (false, &text[1..]),
                _ => (false, text),
            };
            let mut n: u128 = 0;
            for d in digits.bytes().take_while(u8::is_ascii_digit) {
                n = n.saturating_mul(10).saturating_add(u128::from(d - b'0'));
            }
            if neg || n > u32::MAX as u128 {
                return Err(ConfigError::new(
                    kw.line,
                    kw.col,
                    format!("'anonkey' value must be within range 0-4294967295 (was '{}').", text),
                ));
            }
            global.anon_key = n as u32;
            Ok(())
        }
        "stats" => {
            // `HAProxy`'s texts (`cli_parse_global`, src/cli.c): until this arm existed the
            // line was accepted and dropped, and every CLI connection kept 60 s (T226).
            if tokens.len() >= 2 && tokens[1].text == "timeout" {
                let empty = Token { text: String::new(), ..tokens[1].clone() };
                let tok = tokens.get(2).unwrap_or(&empty);
                let d = parse_timeout(tok, "stats timeout").map_err(|e| {
                    if e.message.starts_with("timer overflow") {
                        return e;
                    }
                    let bad = tok.text.chars().find(|c| !c.is_ascii_digit()).map_or(String::new(), String::from);
                    ConfigError::new(tok.line, tok.col, format!("'stats timeout' : unexpected character '{bad}'"))
                })?;
                if d.is_zero() {
                    return Err(ConfigError::new(tok.line, tok.col, "'stats timeout' expects a positive value".to_string()));
                }
                global.stats_timeout = Some(d);
                return Ok(());
            }
            let sub = tokens.get(1).map_or("", |t| t.text.as_str());
            let arg = tokens.get(2).map_or("", |t| t.text.as_str());
            let at = tokens.get(2).or_else(|| tokens.get(1)).map_or((kw.line, kw.col), |t| (t.line, t.col));
            let refuse = |msg: String| Err(ConfigError::new(at.0, at.1, msg));
            match sub {
                "socket" if arg.is_empty() => {
                    return refuse("'stats socket' in global section expects an address or a path to a UNIX socket".to_string());
                }
                "socket" => {}
                // The same refusals as `HAProxy` (`atol`: a prefix of digits counts). The value
                // limits the live CLI connections (`Engine::set_cli_maxconn`, T239).
                "maxconn" => {
                    let digits: String = arg.trim_start().chars().take_while(char::is_ascii_digit).collect();
                    let n = digits.parse::<i64>().unwrap_or(0);
                    if n <= 0 {
                        return refuse("'stats maxconn' expects a positive value".to_string());
                    }
                    global.stats_maxconn = Some(u32::try_from(n).unwrap_or(u32::MAX));
                    return Ok(());
                }
                "calculate-max-counters" => {
                    // `cli.c`: the `on` branch only returns 0 -- it does not clear the
                    // flag, so `off` followed by `on` keeps the max counters off.
                    if arg.eq_ignore_ascii_case("off") {
                        global.stats_calculate_max_counters = false;
                        return Ok(());
                    }
                    if arg.eq_ignore_ascii_case("on") {
                        return Ok(());
                    }
                    return refuse(format!("'calculate-max-counters' only supports 'on' and 'off', received '{arg}'"));
                }
                "bind-process" => return refuse("'stats bind-process' is not supported anymore.".to_string()),
                _ => {
                    return refuse(format!(
                        "'stats' only supports 'socket', 'maxconn', 'bind-process', 'calculate-max-counters'  and 'timeout' (got '{sub}')"
                    ));
                }
            }
            if tokens.len() >= 3 {
                // `str2sa_range` (`src/tools.c`) runs `env_expand` on every address, quoted
                // or not, before it reads it: classify the expanded form, but keep the
                // original text for the messages (`HAProxy` prints the argument as written).
                let expanded = expand_vars(tokens[2].text.as_str());
                if expanded.is_empty() {
                    return refuse(format!(
                        "'stats socket' : '{}' resolves to an empty address (environment variable missing?)",
                        tokens[2].text
                    ));
                }
                let addr = stats_socket_addr(&expanded, tokens[2].text.as_str(), tokens[2].line, tokens[2].col)?;
                let path = match &addr {
                    crate::ast::StatsAddr::Unix(p) => p.clone(),
                    other => other.name(),
                };
                let mut sock = crate::ast::StatsSocket {
                    path,
                    addr,
                    // The line of the `stats socket` statement, for the bind-failure line.
                    line: kw.line,
                    ..Default::default()
                };
                // `HAProxy` reads the words after the address with the `bind` keyword table
                // (`cli_parse_global`, `src/cli.c`): `mode`, `level` and `expose-fd` are
                // implemented, every other known `bind` keyword is refused by Alcyon, and
                // everything else is unknown. Nothing is dropped silently.
                let mut i = 3;
                while i < tokens.len() {
                    match tokens[i].text.as_str() {
                        "mode" => {
                            // `bind_parse_mode`: `strtol(word, 8)`; valid only when the whole
                            // word was consumed. `mode` alone is the empty word.
                            let word = tokens.get(i + 1).map_or("", |t| t.text.as_str());
                            let Some(mode_val) = mode_from_stroct(word) else {
                                return Err(ConfigError::new(
                                    tokens[i].line,
                                    tokens[i].col,
                                    format!(
                                        "'stats socket' : ''mode' : missing or invalid mode '{}' (octal integer expected)'",
                                        word
                                    ),
                                ));
                            };
                            if i + 1 < tokens.len() {
                                i += 1;
                            }
                            sock.mode = Some(mode_val);
                        }
                        // `bind_parse_uid`/`bind_parse_gid`/`bind_parse_user`/
                        // `bind_parse_group` (`src/listener.c`), as on a `bind` line:
                        // `uid`/`gid` are `atol`, `user`/`group` are resolved with
                        // `getpwnam`/`getgrnam` at parse time; an unknown name fails the
                        // load. Applied on the temporary name before the rename.
                        "uid" => {
                            let word = tokens.get(i + 1).map_or("", |t| t.text.as_str());
                            if word.is_empty() {
                                return Err(ConfigError::new(
                                    tokens[i].line,
                                    tokens[i].col,
                                    "'stats socket' : ''uid' : missing value'".to_string(),
                                ));
                            }
                            i += 1;
                            sock.uid = Some(super::server_keywords::atol(word) as i32);
                        }
                        "gid" => {
                            let word = tokens.get(i + 1).map_or("", |t| t.text.as_str());
                            if word.is_empty() {
                                return Err(ConfigError::new(
                                    tokens[i].line,
                                    tokens[i].col,
                                    "'stats socket' : ''gid' : missing value'".to_string(),
                                ));
                            }
                            i += 1;
                            sock.gid = Some(super::server_keywords::atol(word) as i32);
                        }
                        "user" => {
                            let word = tokens.get(i + 1).map_or("", |t| t.text.as_str());
                            if word.is_empty() {
                                return Err(ConfigError::new(
                                    tokens[i].line,
                                    tokens[i].col,
                                    "'stats socket' : ''user' : missing user name'".to_string(),
                                ));
                            }
                            let found = nix::unistd::User::from_name(word).map(|u| u.map(|u| u.uid.as_raw()));
                            if let Ok(Some(uid)) = found {
                                sock.uid = Some(uid as i32);
                            } else {
                                return Err(ConfigError::new(
                                    tokens[i + 1].line,
                                    tokens[i + 1].col,
                                    format!("'stats socket' : ''user' : unknown user name '{word}''"),
                                ));
                            }
                            i += 1;
                        }
                        "group" => {
                            let word = tokens.get(i + 1).map_or("", |t| t.text.as_str());
                            if word.is_empty() {
                                return Err(ConfigError::new(
                                    tokens[i].line,
                                    tokens[i].col,
                                    "'stats socket' : ''group' : missing group name'".to_string(),
                                ));
                            }
                            let found = nix::unistd::Group::from_name(word).map(|g| g.map(|g| g.gid.as_raw()));
                            if let Ok(Some(gid)) = found {
                                sock.gid = Some(gid as i32);
                            } else {
                                return Err(ConfigError::new(
                                    tokens[i + 1].line,
                                    tokens[i + 1].col,
                                    format!("'stats socket' : ''group' : unknown group name '{word}''"),
                                ));
                            }
                            i += 1;
                        }
                        "level" => {
                            // `bind_parse_level`: `user`, `operator` or `admin`; `level`
                            // alone is the missing-argument error, not a drop.
                            let word = tokens.get(i + 1).map_or("", |t| t.text.as_str());
                            if word.is_empty() {
                                return Err(ConfigError::new(
                                    tokens[i].line,
                                    tokens[i].col,
                                    "'stats socket' : ''level' : missing level'".to_string(),
                                ));
                            }
                            if !matches!(word, "user" | "operator" | "admin") {
                                return Err(ConfigError::new(
                                    tokens[i].line,
                                    tokens[i].col,
                                    format!(
                                        "'stats socket' : ''level' only supports 'user', 'operator', and 'admin' (got '{word}')'"
                                    ),
                                ));
                            }
                            i += 1;
                            sock.level = Some(word.to_string());
                        }
                        // Until this arm existed, `expose-fd listeners` fell into the
                        // catch-all below and was accepted and dropped -- so a HAProxy
                        // config asking for hitless reload parsed cleanly and got none.
                        "expose-fd" => {
                            // `bind_parse_expose_fd`: `listeners` only.
                            let word = tokens.get(i + 1).map_or("", |t| t.text.as_str());
                            if word.is_empty() {
                                return Err(ConfigError::new(
                                    tokens[i].line,
                                    tokens[i].col,
                                    "'stats socket' : ''expose-fd' : missing fd type'".to_string(),
                                ));
                            }
                            if word != "listeners" {
                                return Err(ConfigError::new(
                                    tokens[i].line,
                                    tokens[i].col,
                                    format!(
                                        "'stats socket' : ''expose-fd' only supports 'listeners' (got '{word}')'"
                                    ),
                                ));
                            }
                            i += 1;
                            sock.expose_fd = true;
                        }
                        // `bind_parse_severity_output` (src/cli.c): `none`, `number` or
                        // `string`; anything else is refused, like the other keywords.
                        "severity-output" => {
                            let word = tokens.get(i + 1).map_or("", |t| t.text.as_str());
                            if word.is_empty() {
                                return Err(ConfigError::new(
                                    tokens[i].line,
                                    tokens[i].col,
                                    "'stats socket' : ''severity-output' : missing severity format'".to_string(),
                                ));
                            }
                            let fmt = match word {
                                "none" => crate::ast::SeverityOutput::None,
                                "number" => crate::ast::SeverityOutput::Number,
                                "string" => crate::ast::SeverityOutput::String,
                                _ => {
                                    return Err(ConfigError::new(
                                        tokens[i].line,
                                        tokens[i].col,
                                        format!(
                                            "'stats socket' : ''severity-output' only supports 'none', 'number', and 'string' (got '{word}')'"
                                        ),
                                    ));
                                }
                            };
                            i += 1;
                            sock.severity_output = fmt;
                        }
                        "maxconn" => {
                            // `bind_parse_maxconn` (src/listener.c): `atol`, `val < 0` is
                            // refused (`must be >= 0`); `0` is accepted (unlimited).
                            let word = tokens.get(i + 1).map_or("", |t| t.text.as_str());
                            if word.is_empty() {
                                return Err(ConfigError::new(
                                    tokens[i].line,
                                    tokens[i].col,
                                    "'stats socket' : ''maxconn' : missing value'".to_string(),
                                ));
                            }
                            // `atol`: a prefix of digits counts.
                            let digits: String = word.trim_start().chars().take_while(|c| c.is_ascii_digit() || *c == '-').collect();
                            let val = digits.parse::<i64>().unwrap_or(0);
                            if val < 0 {
                                return Err(ConfigError::new(
                                    tokens[i].line,
                                    tokens[i].col,
                                    format!(
                                        "'stats socket' : ''maxconn' : invalid value {}, must be >= 0'",
                                        val
                                    ),
                                ));
                            }
                            i += 1;
                            sock.maxconn = Some(u32::try_from(val).unwrap_or(u32::MAX));
                        }
                        "backlog" => {
                            // `bind_parse_backlog` (src/listener.c): `atol`, `val < 0` is
                            // refused (`must be > 0`; the check is `val < 0`, so 0 is accepted).
                            let word = tokens.get(i + 1).map_or("", |t| t.text.as_str());
                            if word.is_empty() {
                                return Err(ConfigError::new(
                                    tokens[i].line,
                                    tokens[i].col,
                                    "'stats socket' : ''backlog' : missing value'".to_string(),
                                ));
                            }
                            // `atol`: a prefix of digits counts.
                            let digits: String = word.trim_start().chars().take_while(|c| c.is_ascii_digit() || *c == '-').collect();
                            let val = digits.parse::<i64>().unwrap_or(0);
                            if val < 0 {
                                return Err(ConfigError::new(
                                    tokens[i].line,
                                    tokens[i].col,
                                    format!(
                                        "'stats socket' : ''backlog' : invalid value {}, must be > 0'",
                                        val
                                    ),
                                ));
                            }
                            i += 1;
                            sock.backlog = Some(u32::try_from(val).unwrap_or(u32::MAX));
                        }
                        word => {
                            // A keyword `HAProxy` knows after `bind` that Alcyon does not
                            // implement on `stats socket`: refuse it, like
                            // `unimplemented_bind_keyword` does on a `bind` line, instead
                            // of serving the socket as if it had taken effect.
                            let msg = if super::bind_keywords::is_bind_keyword(word) {
                                format!(
                                    "'stats socket' : '{word}' is not supported: Alcyon does not implement it, and would serve the socket without it."
                                )
                            } else {
                                format!("'stats socket' : unknown keyword '{word}'.")
                            };
                            return Err(ConfigError::new(tokens[i].line, tokens[i].col, msg));
                        }
                    }
                    i += 1;
                }
                // The first socket fills the fields every other part of Alcyon reads; each
                // later one (in this section or another) is kept beside it.
                if global.stats_socket.is_none() {
                    global.stats_socket = Some(sock.path);
                    global.stats_socket_addr = Some(sock.addr);
                    global.stats_socket_mode = sock.mode;
                    global.stats_socket_uid = sock.uid;
                    global.stats_socket_gid = sock.gid;
                    global.stats_socket_level = sock.level;
                    global.stats_socket_expose_fd = sock.expose_fd;
                    global.stats_socket_severity_output = sock.severity_output;
                    global.stats_socket_maxconn = sock.maxconn;
                    global.stats_socket_backlog = sock.backlog;
                    global.stats_socket_line = sock.line;
                } else {
                    global.extra_stats_sockets.push(sock);
                }
            }
            Ok(())
        }
        // `cfg_parse_idle_pool_shared` (src/server.c): Alcyon has one thread group, so `full`
        // (every thread) and `on` (the threads of the group) are the same.
        "tune.idle-pool.shared" => {
            let arg = tokens.get(1).map_or("", |t| t.text.as_str());
            global.idle_pool_unshared = match arg {
                "full" | "on" => false,
                "off" => true,
                _ => {
                    return Err(ConfigError::new(
                        kw.line,
                        kw.col,
                        format!("'tune.idle-pool.shared' expects 'full', 'on' or 'off' but got '{arg}'."),
                    ));
                }
            };
            Ok(())
        }
        // `cfg_parse_pool_fd_ratio` (src/server.c): `atoi`, so text that is not a number is 0.
        "tune.pool-high-fd-ratio" | "tune.pool-low-fd-ratio" => {
            let name = kw.text.as_str();
            if let Some(extra) = tokens.get(2) {
                return Err(ConfigError::new(kw.line, kw.col, format!("'{name}' cannot handle unexpected argument '{}'.", extra.text)));
            }
            let arg = tokens.get(1).map(|t| t.text.as_str());
            let ratio = arg.map_or(-1, |a| {
                let t = a.trim_start();
                let (neg, digits) = match t.as_bytes().first() {
                    Some(b'-') => (true, &t[1..]),
                    Some(b'+') => (false, &t[1..]),
                    _ => (false, t),
                };
                let mut n: i64 = 0;
                for b in digits.bytes().take_while(u8::is_ascii_digit) {
                    n = (n * 10 + i64::from(b - b'0')).min(i64::from(i32::MAX));
                }
                if neg { -n } else { n }
            });
            let Ok(ratio) = u8::try_from(ratio).map_err(|_| ()).and_then(|r| if r <= 100 { Ok(r) } else { Err(()) }) else {
                return Err(ConfigError::new(kw.line, kw.col, format!("'{name}' expects an integer argument between 0 and 100.")));
            };
            if name == "tune.pool-high-fd-ratio" {
                global.pool_high_fd_ratio = Some(ratio);
            } else {
                global.pool_low_fd_ratio = Some(ratio);
            }
            Ok(())
        }
        // `tune.http.maxhdr` (src/cfgparse-global.c): `atoi`, range 1..=32767. A head may carry
        // the value minus one lines (default 101, so 100); the parsers read it through
        // `alcyon_proto::h1::MAX_HTTP_HDR`, set once when the engine loads this.
        "tune.http.maxhdr" => {
            if let Some(extra) = tokens.get(2) {
                return Err(ConfigError::new(kw.line, kw.col, format!("'{}' cannot handle unexpected argument '{}'.", kw.text, extra.text)));
            }
            let Some(arg) = tokens.get(1) else {
                return Err(ConfigError::new(kw.line, kw.col, format!("'{}' expects an integer argument.", kw.text)));
            };
            let n = c_atoi(&arg.text);
            if n < 1 || n > 32767 {
                return Err(ConfigError::new(kw.line, kw.col, format!("'{}' expects a numeric value between 1 and 32767", kw.text)));
            }
            global.max_http_hdr = Some(n as u16);
            Ok(())
        }
        // `check_parse_global_max_checks` (src/check.c): `too_many_args(1, ...)`, then `atoi`
        // into an `unsigned int` (so `-1` wraps to `u32::MAX`, and non-numeric text is 0).
        "tune.max-checks-per-thread" => {
            if let Some(extra) = tokens.get(2) {
                return Err(ConfigError::new(kw.line, kw.col, format!("'{}' cannot handle unexpected argument '{}'.", kw.text, extra.text)));
            }
            #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
            let n = tokens.get(1).map_or(0, |t| c_atoi(&t.text)) as u32;
            global.max_checks_per_thread = Some(n);
            Ok(())
        }
        // `cfg_parse_quic_tune_setting` (src/cfgparse-quic.c, QUIC oracle 3.5-dev7): one
        // argument, `atoi` into an `unsigned int`, at least 1. So `-1` is 4294967295 and
        // `abc` is refused. Reaches `QuicEndpoint`'s Retry policy through `QuicConfig`.
        "tune.quic.fe.sec.retry-threshold" | "tune.quic.sec.stateless-reset-rate" => {
            if let Some(extra) = tokens.get(2) {
                return Err(ConfigError::new(kw.line, kw.col, format!("'{}' cannot handle unexpected argument '{}'.", kw.text, extra.text)));
            }
            #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
            let n = tokens.get(1).map_or(0, |t| c_atoi(&t.text) as u32);
            if n < 1 {
                return Err(ConfigError::new(kw.line, kw.col, format!("'{}' expects a positive integer.", kw.text)));
            }
            if kw.text == "tune.quic.sec.stateless-reset-rate" {
                global.quic_reset_rate = Some(n);
            } else {
                global.quic_retry_threshold = Some(u64::from(n));
            }
            Ok(())
        }
        // `cfg_parse_reject_privileged_ports` (src/cfgparse-global.c): what follows the value is
        // ignored. Reaches `Listener::accept` and `QuicListener::recv_batch` through
        // `privileged_ports`.
        "harden.reject-privileged-ports.tcp" | "harden.reject-privileged-ports.quic" => {
            let on = match tokens.get(1).map(|t| t.text.as_str()) {
                Some("on") => true,
                Some("off") => false,
                _ => return Err(ConfigError::new(kw.line, kw.col, format!("'{}' expects either 'on' or 'off'.", kw.text))),
            };
            if kw.text.ends_with(".tcp") {
                global.reject_privileged_tcp = Some(on);
            } else {
                global.reject_privileged_quic = Some(on);
            }
            Ok(())
        }
        // `cfg_parse_quic_tune_setting`, as above (T525). Reach `QuicConfig` (the transport
        // parameter `initial_max_streams_bidi`) and the listener (`stream.max-total`) in
        // `engine.rs`, where the QUIC listener is built.
        "tune.quic.fe.stream.max-concurrent" | "tune.quic.fe.stream.max-total" => {
            if let Some(extra) = tokens.get(2) {
                return Err(ConfigError::new(kw.line, kw.col, format!("'{}' cannot handle unexpected argument '{}'.", kw.text, extra.text)));
            }
            #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
            let n = tokens.get(1).map_or(0, |t| c_atoi(&t.text) as u32);
            if n < 1 {
                return Err(ConfigError::new(kw.line, kw.col, format!("'{}' expects a positive integer.", kw.text)));
            }
            if kw.text == "tune.quic.fe.stream.max-concurrent" {
                global.quic_stream_max_concurrent = Some(n);
            } else {
                global.quic_stream_max_total = Some(n);
            }
            Ok(())
        }
        // `cfg_parse_quic_time`: milliseconds, `parse_time_err`.
        "tune.quic.fe.max-idle-timeout" => {
            if let Some(extra) = tokens.get(2) {
                return Err(ConfigError::new(kw.line, kw.col, format!("'{}' cannot handle unexpected argument '{}'.", kw.text, extra.text)));
            }
            let text = tokens.get(1).map_or("", |t| t.text.as_str());
            let name = kw.text.as_str();
            match parse_time_ms_err(text) {
                Ok(ms) => global.quic_max_idle_timeout = Some(ms),
                Err(TimeMsErr::Over) => {
                    return Err(ConfigError::new(
                        kw.line,
                        kw.col,
                        format!("timer overflow in argument '{text}' to '{name}' (maximum value is 2147483647 ms or ~24.8 days)"),
                    ));
                }
                Err(TimeMsErr::Char(c)) => {
                    return Err(ConfigError::new(kw.line, kw.col, format!("unexpected character '{}' in '{name}'", if c == '\0' { String::new() } else { c.to_string() })));
                }
            }
            Ok(())
        }
        // `cfg_parse_quic_tune_on_off`. Read by `engine.rs`: off binds no UDP socket.
        "tune.quic.listen" => {
            if let Some(extra) = tokens.get(2) {
                return Err(ConfigError::new(kw.line, kw.col, format!("'{}' cannot handle unexpected argument '{}'.", kw.text, extra.text)));
            }
            global.quic_listen = match tokens.get(1).map(|t| t.text.as_str()) {
                Some("on") => Some(true),
                Some("off") => Some(false),
                _ => return Err(ConfigError::new(kw.line, kw.col, format!("'{}' expects 'on' or 'off'.", kw.text))),
            };
            Ok(())
        }
        // The oracle's other `tune.quic.*` keywords (congestion control, pacing, GSO, socket per
        // connection, buffers, the backend side). Alcyon has nothing for them to tune: refused,
        // not parsed and dropped (AGENTS.md section 5). Listed in docs/differences.md.
        "tune.quic.mem.tx-max"
        | "tune.quic.zero-copy-fwd-send"
        | "tune.quic.fe.cc.cubic-min-losses"
        | "tune.quic.fe.cc.hystart"
        | "tune.quic.fe.cc.max-frame-loss"
        | "tune.quic.fe.cc.max-win-size"
        | "tune.quic.fe.cc.reorder-ratio"
        | "tune.quic.fe.sec.glitches-threshold"
        | "tune.quic.fe.sock-per-conn"
        | "tune.quic.fe.stream.data-ratio"
        | "tune.quic.fe.stream.rxbuf"
        | "tune.quic.fe.tx.pacing"
        | "tune.quic.fe.tx.udp-gso"
        | "tune.quic.be.cc.cubic-min-losses"
        | "tune.quic.be.cc.hystart"
        | "tune.quic.be.cc.max-frame-loss"
        | "tune.quic.be.cc.max-win-size"
        | "tune.quic.be.cc.reorder-ratio"
        | "tune.quic.be.max-idle-timeout"
        | "tune.quic.be.sec.glitches-threshold"
        | "tune.quic.be.stream.data-ratio"
        | "tune.quic.be.stream.max-concurrent"
        | "tune.quic.be.stream.rxbuf"
        | "tune.quic.be.tx.pacing"
        | "tune.quic.be.tx.udp-gso" => Err(ConfigError::new(kw.line, kw.col, format!("'{}' is not supported by Alcyon.", kw.text))),
        "tune.resolvers.cache-size" => {
            // Alcyon-only (T489): the `do-resolve` answers each worker keeps, at least 1.
            let Some(t) = tokens.get(1) else {
                return Err(ConfigError::new(kw.line, kw.col, "'tune.resolvers.cache-size' expects a positive integer argument."));
            };
            match parse_u32(t, "tune.resolvers.cache-size") {
                Ok(n) if n > 0 => {
                    global.resolvers_cache_size = Some(n as usize);
                    Ok(())
                }
                _ => Err(ConfigError::new(kw.line, kw.col, "'tune.resolvers.cache-size' expects a positive integer argument.")),
            }
        }
        "tune.stick-counters" => {
            // `stk_parse_stick_counters` (`src/stick_table.c`): `strtol` into an `int`, then
            // `0..=100` (the message says `between 1 and 100`, and 0 is what disables the
            // `track-sc*` and `sc-*` actions). Alcyon then applies its own ceiling: three
            // slots per session, so 4 and up are refused on their own.
            let word = tokens.get(1).map_or("", |t| t.text.as_str());
            let Some(n) = super::strtol_word(word) else {
                return Err(ConfigError::new(
                    kw.line,
                    kw.col,
                    format!("tune.stick-counters: '{word}' is an invalid number"),
                ));
            };
            if n < 0 || n > 100 {
                return Err(ConfigError::new(
                    kw.line,
                    kw.col,
                    format!("tune.stick-counters: the number of stick-counters must be between 1 and 100 (was {n})"),
                ));
            }
            let n = u8::try_from(n).expect("0..=100");
            global.stick_counters = Some(n);
            super::STICK_COUNTERS.with(|c| c.set(n));
            Ok(())
        }
        "tune.maxaccept" => {
            // `cfgparse-global.c`: `atol`, so `abc` is 0 (the default); only a value over
            // INT_MAX is refused (`max < -1` is commented out there); a second one is a
            // warning ("already specified. Continuing.") and the first stays.
            let Some(v) = tokens.get(1).filter(|t| !t.text.is_empty()) else {
                return Err(ConfigError::new(kw.line, kw.col, "'tune.maxaccept' expects an integer argument"));
            };
            let Ok(n) = i32::try_from(super::server_keywords::atol(&v.text)) else {
                return Err(ConfigError::new(kw.line, kw.col, "'tune.maxaccept' expects -1 or an integer from 0 to INT_MAX."));
            };
            if global.maxaccept.is_none() {
                global.maxaccept = Some(n);
            }
            Ok(())
        }
        "tune.max-rules-at-once" => {
            // `cfg_parse_global_tune_opts` (src/cfgparse-global.c): `too_many_args(1)`, then
            // `atol`; a negative value is refused, anything else (including `abc`, which is 0)
            // is accepted. Alcyon has no yielding ruleset, so the value is read and warned of.
            if let Some(extra) = tokens.get(2) {
                return Err(ConfigError::new(kw.line, kw.col, format!("'tune.max-rules-at-once' cannot handle unexpected argument '{}'.", extra.text)));
            }
            let word = tokens.get(1).map_or("", |t| t.text.as_str());
            if word.is_empty() {
                return Err(ConfigError::new(kw.line, kw.col, "'tune.max-rules-at-once' expects a positive numeric value"));
            }
            let n = super::server_keywords::atol(word);
            if n < 0 {
                return Err(ConfigError::new(kw.line, kw.col, "'tune.max-rules-at-once' expects a positive numeric value"));
            }
            global.load_warnings.push(LoadWarning { line: kw.line, alert: false, text: "'tune.max-rules-at-once' is accepted but has no effect in Alcyon.".into(), style: crate::ast::global::WarnStyle::Spaced });
            Ok(())
        }
        "tune.streams-elasticity" => {
            // `cfg_parse_global_tune_opts` (src/cfgparse-global.c): `too_many_args(1)`, then
            // `strtol(args[1], &stop, 10)`; the whole word must parse, and it must be 0 or a
            // percentage of 100 or above. Alcyon has no multiplexed-connection setup target,
            // so the value is read and warned of.
            if let Some(extra) = tokens.get(2) {
                return Err(ConfigError::new(kw.line, kw.col, format!("'tune.streams-elasticity' cannot handle unexpected argument '{}'.", extra.text)));
            }
            let word = tokens.get(1).map_or("", |t| t.text.as_str());
            let value = super::strtol_word(word);
            let ok = match value {
                Some(v) if !word.is_empty() => v == 0 || v >= 100,
                _ => false,
            };
            if !ok {
                return Err(ConfigError::new(kw.line, kw.col, "'tune.streams-elasticity' expects 0 or a positive percentage value of 100 or above"));
            }
            global.load_warnings.push(LoadWarning { line: kw.line, alert: false, text: "'tune.streams-elasticity' is accepted but has no effect in Alcyon.".into(), style: crate::ast::global::WarnStyle::Spaced });
            Ok(())
        }
        "tune.ring.queues" => {
            // `cfg_parse_global_tune_opts` (src/cfgparse-global.c): `too_many_args(1)`, then
            // `atoi`; 0..=16 (`RING_WAIT_QUEUES`). Alcyon has no ring-buffer write queues, so
            // the value is read and warned of.
            if let Some(extra) = tokens.get(2) {
                return Err(ConfigError::new(kw.line, kw.col, format!("'tune.ring.queues' cannot handle unexpected argument '{}'.", extra.text)));
            }
            let word = tokens.get(1).map_or("", |t| t.text.as_str());
            let n = super::server_keywords::atol(word);
            if n < 0 || n > 16 {
                return Err(ConfigError::new(kw.line, kw.col, format!("'tune.ring.queues' expects a number between 0 and 16 but got '{}'.", word)));
            }
            global.load_warnings.push(LoadWarning { line: kw.line, alert: false, text: "'tune.ring.queues' is accepted but has no effect in Alcyon.".into(), style: crate::ast::global::WarnStyle::Spaced });
            Ok(())
        }
        "tune.ssl.ssl-ctx-cache-size" => {
            // `ssl_parse_global_int` (src/cfgparse-ssl.c): `too_many_args(1)`, then `atoi`;
            // a negative value is refused. Alcyon has no generated-certificate cache, so the
            // value is read and warned of.
            if let Some(extra) = tokens.get(2) {
                return Err(ConfigError::new(kw.line, kw.col, format!("'tune.ssl.ssl-ctx-cache-size' cannot handle unexpected argument '{}'.", extra.text)));
            }
            let Some(v) = tokens.get(1).filter(|t| !t.text.is_empty()) else {
                return Err(ConfigError::new(kw.line, kw.col, "'tune.ssl.ssl-ctx-cache-size' expects an integer argument."));
            };
            let n = super::server_keywords::atol(&v.text);
            if n < 0 {
                return Err(ConfigError::new(kw.line, kw.col, "'tune.ssl.ssl-ctx-cache-size' expects a positive numeric value."));
            }
            global.load_warnings.push(LoadWarning { line: kw.line, alert: false, text: "'tune.ssl.ssl-ctx-cache-size' is accepted but has no effect in Alcyon.".into(), style: crate::ast::global::WarnStyle::Spaced });
            Ok(())
        }
        "tune.ssl.force-private-cache" => {
            // `ssl_parse_global_int` (src/cfgparse-ssl.c): `too_many_args(0)`, then sets
            // `global_ssl.private_cache = 1`. Alcyon has no shared session cache, so the
            // keyword is read and warned of.
            if let Some(extra) = tokens.get(1) {
                return Err(ConfigError::new(kw.line, kw.col, format!("'tune.ssl.force-private-cache' cannot handle unexpected argument '{}'.", extra.text)));
            }
            global.load_warnings.push(LoadWarning { line: kw.line, alert: false, text: "'tune.ssl.force-private-cache' is accepted but has no effect in Alcyon.".into(), style: crate::ast::global::WarnStyle::Spaced });
            Ok(())
        }
        "tune.renice.startup" | "tune.renice.runtime" => {
            // `cfg_parse_tune_renice` (src/cfgparse-global.c): `too_many_args(1)`, then
            // `strtol(args[1], &stop, 10)`; the whole word must parse and lie in -20..=19, and
            // a missing word is read as 0. Only the value is stored here; `startup` is applied
            // while parsing and `runtime` after parsing, both in `alcyon.rs` before the worker
            // threads start.
            let name = kw.text.as_str();
            if let Some(extra) = tokens.get(2) {
                return Err(ConfigError::new(kw.line, kw.col, format!("'{name}' cannot handle unexpected argument '{}'.", extra.text)));
            }
            let word = tokens.get(1).map_or("", |t| t.text.as_str());
            match parse_renice(word) {
                Some(p) if p < -20 || p > 19 => {
                    return Err(ConfigError::new(kw.line, kw.col, format!("'{name}' only supports values between -20 and 19 inclusive (was given {word})")));
                }
                Some(p) => {
                    if name == "tune.renice.startup" {
                        global.renice_startup = Some(p);
                    } else {
                        global.renice_runtime = Some(p);
                    }
                    Ok(())
                }
                None => {
                    return Err(ConfigError::new(kw.line, kw.col, format!("'{name}' only supports values between -20 and 19 inclusive (was given {word})")));
                }
            }
        }
        "tune.vars.global-max-size"
        | "tune.vars.proc-max-size"
        | "tune.vars.sess-max-size"
        | "tune.vars.txn-max-size"
        | "tune.vars.reqres-max-size"
        | "tune.vars.check-max-size"
        | "tune.vars.from-map.max" => {
            // `vars_max_size` (src/vars.c): `strtol(args[1], &end, 10)` into an `unsigned int`; the
            // whole word must parse, so `12k` is refused, `-5` wraps and no word at all is 0.
            let name = kw.text.as_str();
            let word = tokens.get(1).map_or("", |t| t.text.as_str());
            let digits = word.strip_prefix(['-', '+']).unwrap_or(word);
            if !word.is_empty() && (digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit())) {
                return Err(ConfigError::new(kw.line, kw.col, format!("{name}: '{word}' is an invalid size")));
            }
            let mut n: i64 = 0;
            for b in digits.bytes() {
                n = n.saturating_mul(10).saturating_add(i64::from(b - b'0'));
            }
            if word.starts_with('-') {
                n = -n;
            }
            #[allow(clippy::cast_possible_truncation)] // the C assignment to `unsigned int`
            let v = n as u32;
            let l = &mut global.vars_limits;
            match name {
                "tune.vars.global-max-size" => l.global = v,
                "tune.vars.proc-max-size" => l.proc_ = v,
                "tune.vars.sess-max-size" => l.sess = v,
                "tune.vars.txn-max-size" => l.txn = v,
                "tune.vars.reqres-max-size" => l.reqres = v,
                "tune.vars.check-max-size" => l.check = v,
                _ => l.from_map_max = v,
            }
            Ok(())
        }
        "tune.memory.hot-size" => {
            // `mem_parse_global_hot_size` (src/pool.c): `too_many_args(1)`, then `atol` must be > 0.
            if let Some(extra) = tokens.get(2) {
                return Err(ConfigError::new(extra.line, extra.col, format!("'tune.memory.hot-size' cannot handle unexpected argument '{}'.", extra.text)));
            }
            let n = tokens.get(1).map_or(0, |t| super::server_keywords::atol(&t.text));
            if n <= 0 {
                let at = tokens.get(1).unwrap_or(kw);
                return Err(ConfigError::new(at.line, at.col, "'tune.memory.hot-size' expects a strictly positive value."));
            }
            global.hot_size = Some(usize::try_from(n).unwrap_or(usize::MAX));
            Ok(())
        }
        "tune.http.logurilen" => {
            // `cfgparse-global.c`: `too_many_args(1)`, then `atol` for the kept request-line
            // length (`requri_len = atol + 1`; the parser keeps `requri_len - 1`).
            if let Some(extra) = tokens.get(2) {
                return Err(ConfigError::new(extra.line, extra.col, format!("'tune.http.logurilen' cannot handle unexpected argument '{}'.", extra.text)));
            }
            let Some(v) = tokens.get(1).filter(|t| !t.text.is_empty()) else {
                return Err(ConfigError::new(kw.line, kw.col, "'tune.http.logurilen' expects an integer argument."));
            };
            global.logurilen = Some(usize::try_from(super::server_keywords::atol(&v.text)).unwrap_or(0));
            Ok(())
        }
        "tune.http.cookielen" => {
            // `cfgparse-global.c`: `too_many_args(1)`, then `atol` for the max capture length
            // (`cookie_len = atol + 1`; the capture length is cut to `cookie_len - 1`).
            if let Some(extra) = tokens.get(2) {
                return Err(ConfigError::new(extra.line, extra.col, format!("'tune.http.cookielen' cannot handle unexpected argument '{}'.", extra.text)));
            }
            let Some(v) = tokens.get(1).filter(|t| !t.text.is_empty()) else {
                return Err(ConfigError::new(kw.line, kw.col, "'tune.http.cookielen' expects an integer argument."));
            };
            global.cookielen = Some(usize::try_from(super::server_keywords::atol(&v.text)).unwrap_or(0));
            Ok(())
        }
        "tune.fail-alloc" => {
            // `mem_parse_global_fail_alloc` (src/pool.c): `too_many_args(1)`, `atoi`, 0..=100.
            if let Some(extra) = tokens.get(2) {
                return Err(ConfigError::new(extra.line, extra.col, format!("'tune.fail-alloc' cannot handle unexpected argument '{}'.", extra.text)));
            }
            let n = tokens.get(1).map_or(0, |t| super::server_keywords::atol(&t.text));
            let Ok(rate) = u8::try_from(n).map_err(|_| ()).and_then(|r| if r <= 100 { Ok(r) } else { Err(()) }) else {
                let at = tokens.get(1).unwrap_or(kw);
                return Err(ConfigError::new(at.line, at.col, "'tune.fail-alloc' expects a numeric value between 0 and 100."));
            };
            global.fail_alloc = Some(rate);
            Ok(())
        }
        "tune.buffers.limit" | "tune.buffers.reserve" => {
            // `cfg_parse_tune_buffers_limit` / `_reserve` (src/dynbuf.c): `too_many_args(1)`, `atoi`, >= 0.
            let name = kw.text.as_str();
            if let Some(extra) = tokens.get(2) {
                return Err(ConfigError::new(extra.line, extra.col, format!("'{name}' cannot handle unexpected argument '{}'.", extra.text)));
            }
            let arg = tokens.get(1).map_or("", |t| t.text.as_str());
            let n = super::server_keywords::atol(arg);
            let at = tokens.get(1).unwrap_or(kw);
            if n < 0 {
                return Err(ConfigError::new(at.line, at.col, format!("'{name}' expects a non-negative number but got '{arg}'.")));
            }
            let n = usize::try_from(n).unwrap_or(usize::MAX);
            if name == "tune.buffers.reserve" {
                // Each thread's emergency buffers (S6b): `alcyon_rt::buf::fill_emergency` at start,
                // taken by `Buf::alloc_for` when the pool refuses.
                global.buffers_reserve = Some(n);
                return Ok(());
            }
            global.buffers_limit = Some(if n == 0 { 0 } else { n.max(3) });
            Ok(())
        }
        "busy-polling" => {
            // `cfg_parse_busy_polling` (src/cfgparse-global.c): no argument; any one is refused.
            if let Some(extra) = tokens.get(1) {
                return Err(ConfigError::new(extra.line, extra.col, format!("'busy-polling' cannot handle unexpected argument '{}'.", extra.text)));
            }
            global.busy_polling = Some(true);
            warn_no_effect(global, kw, "busy-polling");
            Ok(())
        }
        "tune.maxpollevents" => {
            // `cfg_parse_global_tune_opts` (src/cfgparse-global.c): one argument, `atol`
            // (a non-numeric word reads 0, a sign is taken), no range check below 1000000.
            if let Some(extra) = tokens.get(2) {
                return Err(ConfigError::new(extra.line, extra.col, format!("'tune.maxpollevents' cannot handle unexpected argument '{}'.", extra.text)));
            }
            let Some(arg) = tokens.get(1).filter(|t| !t.text.is_empty()) else {
                return Err(ConfigError::new(kw.line, kw.col, "'tune.maxpollevents' expects an integer argument."));
            };
            let n = super::server_keywords::atol(&arg.text);
            if n > 1000000 {
                return Err(ConfigError::new(arg.line, arg.col, "'tune.maxpollevents' expects an integer value lower than or equal to 1000000."));
            }
            global.maxpollevents = Some(n);
            warn_no_effect(global, kw, "tune.maxpollevents");
            Ok(())
        }
        "tune.events.max-events-at-once" => {
            // `event_hdl_parse_max_events_at_once` (src/event_hdl.c): one argument, `atoi`,
            // 1..=10000.
            if let Some(extra) = tokens.get(2) {
                return Err(ConfigError::new(extra.line, extra.col, format!("'tune.events.max-events-at-once' cannot handle unexpected argument '{}'.", extra.text)));
            }
            let arg = tokens.get(1).map_or("", |t| t.text.as_str());
            let n = super::server_keywords::atol(arg);
            if !(1..=10000).contains(&n) {
                let at = tokens.get(1).unwrap_or(kw);
                return Err(ConfigError::new(at.line, at.col, "'tune.events.max-events-at-once' expects an integer argument between 1 and 10000."));
            }
            global.max_events_at_once = Some(n);
            warn_no_effect(global, kw, "tune.events.max-events-at-once");
            Ok(())
        }
        "tune.recv_enough" => {
            // `cfg_parse_global_tune_opts` (src/cfgparse-global.c): one argument, a size read
            // by `parse_size_ui` (leading digits, one `k`/`m`/`g` multiplier, no sign), at most
            // INT_MAX.
            if let Some(extra) = tokens.get(2) {
                return Err(ConfigError::new(extra.line, extra.col, format!("'tune.recv_enough' cannot handle unexpected argument '{}'.", extra.text)));
            }
            let Some(arg) = tokens.get(1) else {
                return Err(ConfigError::new(kw.line, kw.col, "'tune.recv_enough' expects an integer argument."));
            };
            let n = parse_tune_size(&arg.text, "tune.recv_enough", arg.line, arg.col)?;
            if n > i32::MAX as usize {
                return Err(ConfigError::new(arg.line, arg.col, format!("'tune.recv_enough' expects a size in bytes from 0 to {}.", i32::MAX)));
            }
            global.recv_enough = Some(n);
            warn_no_effect(global, kw, "tune.recv_enough");
            Ok(())
        }
        "tune.idletimer" => {
            // `cfg_parse_global_tune_opts` (src/cfgparse-global.c): one argument, a timer
            // value 0..=65535 ms read by `parse_time_err(.., TIME_UNIT_MS)`.
            if let Some(extra) = tokens.get(2) {
                return Err(ConfigError::new(extra.line, extra.col, format!("'tune.idletimer' cannot handle unexpected argument '{}'.", extra.text)));
            }
            let Some(arg) = tokens.get(1).filter(|t| !t.text.is_empty()) else {
                return Err(ConfigError::new(kw.line, kw.col, "'tune.idletimer' expects a timer value between 0 and 65535 ms."));
            };
            let text = arg.text.trim_start();
            match parse_time_ms_err(text) {
                Ok(ms) => {
                    if ms > 65535 {
                        return Err(ConfigError::new(arg.line, arg.col, "'tune.idletimer' expects a timer value between 0 and 65535 ms."));
                    }
                    global.idletimer = Some(ms as u16);
                }
                Err(TimeMsErr::Over) => {
                    return Err(ConfigError::new(arg.line, arg.col, format!("timer overflow in argument <{text}> to <tune.idletimer>, maximum value is 65535 ms.")));
                }
                Err(TimeMsErr::Char(c)) => {
                    return Err(ConfigError::new(arg.line, arg.col, format!("unexpected character '{c}' in argument to <tune.idletimer>.")));
                }
            }
            warn_no_effect(global, kw, "tune.idletimer");
            Ok(())
        }
        "tune.memory.prealloc" => {
            // Alcyon extension (T468): HAProxy 3.5-dev8 has no such keyword. Whether `maxconn` or
            // `-m` sizes it is checked at load (`alcyon_rt::prealloc::check`), `-m` being on the
            // command line.
            let Some(arg) = tokens.get(1) else {
                return Err(ConfigError::new(kw.line, kw.col, "'tune.memory.prealloc' expects 'on' or 'off'."));
            };
            if let Some(extra) = tokens.get(2) {
                return Err(ConfigError::new(extra.line, extra.col, format!("'tune.memory.prealloc' cannot handle unexpected argument '{}'.", extra.text)));
            }
            global.memory_prealloc = Some(match arg.text.as_str() {
                "on" => true,
                "off" => false,
                other => return Err(ConfigError::new(arg.line, arg.col, format!("'tune.memory.prealloc' expects 'on' or 'off', got '{other}'."))),
            });
            Ok(())
        }
        // X5 (Alcyon-only): reaches `Proxy::h1_lower` (engine.rs, `build_proxies`), read where a
        // forwarded head's names are written (`rewrite_header_names_before`) and handed to the
        // h1 encoder as `H1EncodeOpts::lowercase`.
        "tune.alcyon.h1-lowercase-headers" => {
            let Some(arg) = tokens.get(1) else {
                return Err(ConfigError::new(kw.line, kw.col, "'tune.alcyon.h1-lowercase-headers' expects 'on' or 'off'."));
            };
            if let Some(extra) = tokens.get(2) {
                return Err(ConfigError::new(extra.line, extra.col, format!("'tune.alcyon.h1-lowercase-headers' cannot handle unexpected argument '{}'.", extra.text)));
            }
            global.h1_lowercase_headers = Some(match arg.text.as_str() {
                "on" => true,
                "off" => false,
                other => return Err(ConfigError::new(arg.line, arg.col, format!("'tune.alcyon.h1-lowercase-headers' expects 'on' or 'off', got '{other}'."))),
            });
            Ok(())
        }
        "tune.alcyon.zero-buffers" => {
            let Some(arg) = tokens.get(1) else {
                return Err(ConfigError::new(kw.line, kw.col, "'tune.alcyon.zero-buffers' expects 'on' or 'off'."));
            };
            if let Some(extra) = tokens.get(2) {
                return Err(ConfigError::new(extra.line, extra.col, format!("'tune.alcyon.zero-buffers' cannot handle unexpected argument '{}'.", extra.text)));
            }
            global.zero_buffers = Some(match arg.text.as_str() {
                "on" => true,
                "off" => false,
                other => return Err(ConfigError::new(arg.line, arg.col, format!("'tune.alcyon.zero-buffers' expects 'on' or 'off', got '{other}'."))),
            });
            Ok(())
        }
        "tune.alcyon.zero-on-free" => {
            let Some(arg) = tokens.get(1) else {
                return Err(ConfigError::new(kw.line, kw.col, "'tune.alcyon.zero-on-free' expects 'off', 'soft' or 'hard'."));
            };
            if let Some(extra) = tokens.get(2) {
                return Err(ConfigError::new(extra.line, extra.col, format!("'tune.alcyon.zero-on-free' cannot handle unexpected argument '{}'.", extra.text)));
            }
            global.zero_on_free = Some(match arg.text.as_str() {
                "off" => crate::ast::ZeroOnFree::Off,
                "soft" => crate::ast::ZeroOnFree::Soft,
                "hard" => crate::ast::ZeroOnFree::Hard,
                other => return Err(ConfigError::new(arg.line, arg.col, format!("'tune.alcyon.zero-on-free' expects 'off', 'soft' or 'hard', got '{other}'."))),
            });
            Ok(())
        }
        "tune.alcyon.counters" => {
            let expected = "'tune.alcyon.counters' expects 'shared' or 'per-thread'";
            let Some(arg) = tokens.get(1) else {
                return Err(ConfigError::new(kw.line, kw.col, format!("{expected}.")));
            };
            if let Some(extra) = tokens.get(2) {
                return Err(ConfigError::new(extra.line, extra.col, format!("'tune.alcyon.counters' cannot handle unexpected argument '{}'.", extra.text)));
            }
            global.counters = Some(match arg.text.as_str() {
                "shared" => crate::ast::CountersMode::Shared,
                "per-thread" => crate::ast::CountersMode::PerThread,
                // Alcyon runs one thread group (`thread-groups` > 1 is refused): per thread group
                // would be `shared` under another name (AGENTS.md section 5).
                "per-tgroup" => {
                    return Err(ConfigError::new(
                        arg.line,
                        arg.col,
                        "'tune.alcyon.counters': 'per-tgroup' is not implemented (one thread group); expected 'shared' or 'per-thread'",
                    ))
                }
                other => return Err(ConfigError::new(arg.line, arg.col, format!("{expected}, got '{other}'."))),
            });
            Ok(())
        }
        "tune.alcyon.zero-spares" => {
            let Some(arg) = tokens.get(1) else {
                return Err(ConfigError::new(kw.line, kw.col, "'tune.alcyon.zero-spares' expects 'on' or 'off'."));
            };
            if let Some(extra) = tokens.get(2) {
                return Err(ConfigError::new(extra.line, extra.col, format!("'tune.alcyon.zero-spares' cannot handle unexpected argument '{}'.", extra.text)));
            }
            global.zero_spares = Some(match arg.text.as_str() {
                "on" => true,
                "off" => false,
                other => return Err(ConfigError::new(arg.line, arg.col, format!("'tune.alcyon.zero-spares' expects 'on' or 'off', got '{other}'."))),
            });
            Ok(())
        }
        "tune.alcyon.ssl-zero-buffers" => {
            let Some(arg) = tokens.get(1) else {
                return Err(ConfigError::new(kw.line, kw.col, "'tune.alcyon.ssl-zero-buffers' expects 'on', 'on-free' or 'off'."));
            };
            if let Some(extra) = tokens.get(2) {
                return Err(ConfigError::new(extra.line, extra.col, format!("'tune.alcyon.ssl-zero-buffers' cannot handle unexpected argument '{}'.", extra.text)));
            }
            global.ssl_zero_on_free = false;
            global.ssl_zero_buffers = Some(match arg.text.as_str() {
                "on" => true,
                "on-free" => {
                    global.ssl_zero_on_free = true;
                    true
                }
                "off" => false,
                other => return Err(ConfigError::new(arg.line, arg.col, format!("'tune.alcyon.ssl-zero-buffers' expects 'on', 'on-free' or 'off', got '{other}'."))),
            });
            Ok(())
        }
        "tune.alcyon.h3-path" => {
            let Some(arg) = tokens.get(1) else {
                return Err(ConfigError::new(kw.line, kw.col, "'tune.alcyon.h3-path' expects 'relay' or 'mux'."));
            };
            if let Some(extra) = tokens.get(2) {
                return Err(ConfigError::new(extra.line, extra.col, format!("'tune.alcyon.h3-path' cannot handle unexpected argument '{}'.", extra.text)));
            }
            global.h3_mux = Some(match arg.text.as_str() {
                "mux" => true,
                "relay" => false,
                other => return Err(ConfigError::new(arg.line, arg.col, format!("'tune.alcyon.h3-path' expects 'relay' or 'mux', got '{other}'."))),
            });
            Ok(())
        }
        // Q0 (Alcyon-only): reach `QuicConfig::ack_frequency` in `engine.rs`, where the QUIC
        // listener is built, and from there `quinn_proto::TransportConfig`.
        // T687 (Alcyon-only): reaches `QuicConfig::migration` in `open_quic_bind` (`engine.rs`).
        "tune.alcyon.quic-migration" => {
            if let Some(extra) = tokens.get(2) {
                return Err(ConfigError::new(extra.line, extra.col, format!("'{}' cannot handle unexpected argument '{}'.", kw.text, extra.text)));
            }
            global.quic_migration = Some(match tokens.get(1).map(|t| t.text.as_str()) {
                Some("on") => true,
                Some("off") => false,
                Some(other) => return Err(ConfigError::new(kw.line, kw.col, format!("'{}' expects 'on' or 'off', got '{other}'.", kw.text))),
                None => return Err(ConfigError::new(kw.line, kw.col, format!("'{}' expects 'on' or 'off'.", kw.text))),
            });
            Ok(())
        }
        "tune.alcyon.quic-ack-frequency" => {
            if let Some(extra) = tokens.get(2) {
                return Err(ConfigError::new(extra.line, extra.col, format!("'{}' cannot handle unexpected argument '{}'.", kw.text, extra.text)));
            }
            global.quic_ack_frequency = Some(match tokens.get(1).map(|t| t.text.as_str()) {
                Some("on") => true,
                Some("off") => false,
                Some(other) => return Err(ConfigError::new(kw.line, kw.col, format!("'{}' expects 'on' or 'off', got '{other}'.", kw.text))),
                None => return Err(ConfigError::new(kw.line, kw.col, format!("'{}' expects 'on' or 'off'.", kw.text))),
            });
            Ok(())
        }
        "tune.alcyon.quic-ack-frequency-threshold" => {
            if let Some(extra) = tokens.get(2) {
                return Err(ConfigError::new(extra.line, extra.col, format!("'{}' cannot handle unexpected argument '{}'.", kw.text, extra.text)));
            }
            let n = tokens.get(1).and_then(|t| t.text.parse::<u32>().ok()).filter(|n| *n <= 255);
            let Some(n) = n else {
                return Err(ConfigError::new(kw.line, kw.col, format!("'{}' expects an integer from 0 to 255.", kw.text)));
            };
            global.quic_ack_frequency_threshold = Some(n);
            Ok(())
        }
        "tune.alcyon.quic-ack-frequency-max-delay" => {
            if let Some(extra) = tokens.get(2) {
                return Err(ConfigError::new(extra.line, extra.col, format!("'{}' cannot handle unexpected argument '{}'.", kw.text, extra.text)));
            }
            let ms = tokens.get(1).and_then(|t| parse_time_ms_err(&t.text).ok()).filter(|ms| (1..=16383).contains(ms));
            let Some(ms) = ms else {
                return Err(ConfigError::new(kw.line, kw.col, format!("'{}' expects a time from 1ms to 16383ms.", kw.text)));
            };
            global.quic_ack_frequency_max_delay_ms = Some(ms);
            Ok(())
        }
        // Q-2 (Alcyon-only): reaches `QuicListener::bind_for_worker` in `engine.rs`, choosing
        // between `quinn-proto` (default) and `FusedEndpoint`.
        "tune.alcyon.quic-transport" => {
            const WANT: &str = "'tune.alcyon.quic-transport' expects 'quinn' or 'fused'";
            let Some(arg) = tokens.get(1) else {
                return Err(ConfigError::new(kw.line, kw.col, format!("{WANT}.")));
            };
            if let Some(extra) = tokens.get(2) {
                return Err(ConfigError::new(
                    extra.line,
                    extra.col,
                    format!("'tune.alcyon.quic-transport' cannot handle unexpected argument '{}'.", extra.text),
                ));
            }
            let Some(mode) = crate::ast::QuicTransportMode::from_name(&arg.text) else {
                return Err(ConfigError::new(arg.line, arg.col, format!("{WANT}, got '{}'.", arg.text)));
            };
            global.quic_transport = Some(mode);
            Ok(())
        }
        "tune.alcyon.crypto-provider" => {
            const WANT: &str = "'tune.alcyon.crypto-provider' expects 'ring' or 'ring-alcyon'";
            let Some(arg) = tokens.get(1) else {
                return Err(ConfigError::new(kw.line, kw.col, format!("{WANT}.")));
            };
            if let Some(extra) = tokens.get(2) {
                return Err(ConfigError::new(extra.line, extra.col, format!("'tune.alcyon.crypto-provider' cannot handle unexpected argument '{}'.", extra.text)));
            }
            let Some(p) = crate::ast::TlsCryptoProvider::from_name(&arg.text) else {
                return Err(ConfigError::new(arg.line, arg.col, format!("{WANT}, got '{}'.", arg.text)));
            };
            global.crypto_provider = Some(p);
            Ok(())
        }
        "tune.maxrewrite" => {
            if tokens.len() < 2 {
                return Err(ConfigError::new(kw.line, kw.col, "'tune.maxrewrite' expects an integer argument."));
            }
            let raw_val = tokens[1].text.parse::<usize>().map_err(|_| {
                ConfigError::new(tokens[1].line, tokens[1].col, format!("'tune.maxrewrite' expects an integer argument, got '{}'", tokens[1].text))
            })?;
            global.maxrewrite = Some(raw_val);
            Ok(())
        }
        "tune.bufsize" => {
            if tokens.len() < 2 {
                return Err(ConfigError::new(kw.line, kw.col, "'tune.bufsize' expects an integer argument."));
            }
            let raw_size = tokens[1].text.parse::<usize>().map_err(|_| {
                ConfigError::new(tokens[1].line, tokens[1].col, format!("'tune.bufsize' expects an integer argument, got '{}'", tokens[1].text))
            })?;
            if raw_size == 0 {
                return Err(ConfigError::new(tokens[1].line, tokens[1].col, "'tune.bufsize' expects a positive integer argument."));
            }
            if raw_size >= 268_435_456 {
                return Err(ConfigError::new(tokens[1].line, tokens[1].col, format!("'tune.bufsize' must be less than 268435456 bytes (256 MB), got {raw_size}")));
            }
            let rounded = (raw_size + 15) & !15;
            global.bufsize = Some(rounded);
            super::error_pages::set_bufsize(rounded);
            Ok(())
        }
        "tune.bufsize.small" => {
            if tokens.len() < 2 {
                return Err(ConfigError::new(kw.line, kw.col, "'tune.bufsize.small' expects an integer argument."));
            }
            let raw_size = tokens[1].text.parse::<usize>().map_err(|_| {
                ConfigError::new(tokens[1].line, tokens[1].col, format!("'tune.bufsize.small' expects an integer argument, got '{}'", tokens[1].text))
            })?;
            if raw_size == 0 {
                return Err(ConfigError::new(tokens[1].line, tokens[1].col, "'tune.bufsize.small' expects a positive integer argument."));
            }
            if raw_size >= 268_435_456 {
                return Err(ConfigError::new(tokens[1].line, tokens[1].col, format!("'tune.bufsize.small' must be less than 268435456 bytes (256 MB), got {raw_size}")));
            }
            let rounded = (raw_size + 15) & !15;
            global.bufsize_small = Some(rounded);
            Ok(())
        }
        "tune.bufsize.large" => {
            if tokens.len() < 2 {
                return Err(ConfigError::new(kw.line, kw.col, "'tune.bufsize.large' expects an integer argument."));
            }
            let raw_size = tokens[1].text.parse::<usize>().map_err(|_| {
                ConfigError::new(tokens[1].line, tokens[1].col, format!("'tune.bufsize.large' expects an integer argument, got '{}'", tokens[1].text))
            })?;
            if raw_size == 0 {
                return Err(ConfigError::new(tokens[1].line, tokens[1].col, "'tune.bufsize.large' expects a positive integer argument."));
            }
            if raw_size >= 268_435_456 {
                return Err(ConfigError::new(tokens[1].line, tokens[1].col, format!("'tune.bufsize.large' must be less than 268435456 bytes (256 MB), got {raw_size}")));
            }
            let rounded = (raw_size + 15) & !15;
            global.bufsize_large = Some(rounded);
            Ok(())
        }
        // `tune.cli.max-payload-size <size>`: the largest payload a CLI command may carry in
        // its dedicated area (larger than the command-line buffer). Default 128 kB. The size is
        // parsed with the same `parse_size_ui` rules as the other size keywords (u32, `k`/`m`/`g`
        // suffixes, the character that overflowed is named).
        "tune.cli.max-payload-size" => {
            let name = kw.text.as_str();
            if let Some(extra) = tokens.get(2) {
                return Err(ConfigError::new(extra.line, extra.col, format!("'{name}' cannot handle unexpected argument '{}'.", extra.text)));
            }
            let Some(arg) = tokens.get(1) else {
                return Err(ConfigError::new(kw.line, kw.col, format!("'{name}' expects a size argument.")));
            };
            let v = parse_tune_size(&arg.text, name, arg.line, arg.col)?;
            global.cli_max_payload_size = Some(v);
            Ok(())
        }
        // `tune.{rcvbuf,sndbuf,notsent-lowat}.{client,server}`: HAProxy sets one socket option
        // on every TCP connection of that side (`session.c` for the client side, `proto_tcp.c`
        // for the server side) -- `SO_RCVBUF`/`SO_SNDBUF` on each accepted client connection and
        // on each connection to a server (before `connect()`), plus `TCP_NOTSENT_LOWAT` on the
        // same connections (IPv4/IPv6 only). `0` means "not set" (no option applied). The size is
        // parsed with `parse_size_ui`, so it accepts a trailing `k`/`m`/`g` multiplier. A second
        // specification only warns and keeps the first value, but only when the first value was
        // non-zero (`if (global.tune.client_rcvbuf != 0)`).
        "tune.rcvbuf.client" | "tune.sndbuf.client" | "tune.notsent-lowat.client"
        | "tune.rcvbuf.server" | "tune.sndbuf.server" | "tune.notsent-lowat.server" => {
            let slot = match kw.text.as_str() {
                "tune.rcvbuf.client" => &mut global.rcvbuf_client,
                "tune.sndbuf.client" => &mut global.sndbuf_client,
                "tune.notsent-lowat.client" => &mut global.notsent_lowat_client,
                "tune.rcvbuf.server" => &mut global.rcvbuf_server,
                "tune.sndbuf.server" => &mut global.sndbuf_server,
                _ => &mut global.notsent_lowat_server,
            };
            let Some(arg) = tokens.get(1) else {
                return Err(ConfigError::new(
                    kw.line,
                    kw.col,
                    format!("'{}' expects an integer argument.", kw.text),
                ));
            };
            let v = parse_tune_size(&arg.text, &kw.text, arg.line, arg.col)?;
            if slot.is_some_and(|cur| cur != 0) {
                global.load_warnings.push(LoadWarning {
                    line: kw.line,
                    alert: false,
                    text: format!("'{}' already specified. Continuing.", kw.text),
                    style: crate::ast::global::WarnStyle::Spaced,
                });
                return Ok(());
            }
            *slot = Some(v);
            Ok(())
        }
        // `h2_parse_max_concurrent_streams` (mux_h2.c): `atoi` (text is 0, a long wraps to int),
        // negative refused; 0 means "the other level" (fe -> global) at run time. Reaches
        // the data path as the SETTINGS value and the cap on the connection's streams
        // (`engine.rs` `global_h2_flood_config.max_concurrent_streams`).
        "tune.h2.max-concurrent-streams" | "tune.h2.fe.max-concurrent-streams" => {
            let name = kw.text.as_str();
            let fe = name == "tune.h2.fe.max-concurrent-streams";
            if let Some(extra) = tokens.get(2).filter(|_| !fe) {
                return Err(ConfigError::new(extra.line, extra.col, format!("'{name}' cannot handle unexpected argument '{}'.", extra.text)));
            }
            let v = parse_h2_uint(tokens.get(1).map_or("", |t| t.text.as_str()), u32::MAX as u64)
                .ok_or_else(|| ConfigError::new(kw.line, kw.col, format!("'{name}' expects a positive numeric value.")))?;
            // `parse_h2_uint` caps the value at `u32::MAX`, so the cast is lossless.
            let v = v as u32;
            if fe {
                let mut i = 2;
                while let Some(opt) = tokens.get(i) {
                    let arg = tokens.get(i + 1).map_or("", |t| t.text.as_str());
                    let positive = |a: &str| c_atoi(a) > 0;
                    match opt.text.as_str() {
                        // The default: the load does not shrink the limit. Anything else
                        // would need the run-queue load, which Alcyon does not compute.
                        "rq-load" if arg == "ignore" => {}
                        "rq-load" if arg == "auto" || positive(arg) => {
                            return Err(ConfigError::new(opt.line, opt.col, format!("'{name}' : 'rq-load {arg}' is not supported (the limit is not adjusted to the run-queue load); only 'rq-load ignore' is.")));
                        }
                        "rq-load" => {
                            return Err(ConfigError::new(kw.line, kw.col, format!("'{name}' expects a strictly positive run-queue length, or 'auto' or 'ignore'.")));
                        }
                        "min" if !positive(arg) => {
                            return Err(ConfigError::new(kw.line, kw.col, format!("'{name}' expects a strictly positive minimum number of streams'.")));
                        }
                        "min" if i64::from(v) < c_atoi(arg) => {
                            return Err(ConfigError::new(kw.line, kw.col, format!("'{name}' minimum number of streams ({}) cannot be higher than the maximum ({v})'.", u32::try_from(c_atoi(arg)).unwrap_or(0))));
                        }
                        "min" => {
                            return Err(ConfigError::new(opt.line, opt.col, format!("'{name}' : 'min {arg}' is not supported (it only matters with an 'rq-load' limit, which is not).")));
                        }
                        other => {
                            return Err(ConfigError::new(kw.line, kw.col, format!("'{name}' only supports 'rq-load' or 'min' after the numeric value, but found '{other}'.")));
                        }
                    }
                    i += 2;
                }
                global.h2_fe_max_concurrent_streams = Some(v);
            } else {
                global.h2_max_concurrent_streams = Some(v);
            }
            Ok(())
        }
        // `h2_parse_header_table_size` (mux_h2.c): a size between 4096 and 65536. The HPACK
        // dynamic table the frontend advertises and that its decoder accepts.
        "tune.h2.header-table-size" => {
            let name = kw.text.as_str();
            if let Some(extra) = tokens.get(2) {
                return Err(ConfigError::new(extra.line, extra.col, format!("'{name}' cannot handle unexpected argument '{}'.", extra.text)));
            }
            let v = c_atoi(tokens.get(1).map_or("", |t| t.text.as_str()));
            if v < 4096 || v > 65536 {
                return Err(ConfigError::new(kw.line, kw.col, format!("'{name}' expects a numeric value between 4096 and 65536.")));
            }
            // `c_atoi` is an `int` (i32) value, so past the range check `v` fits in a `u32`.
            global.h2_header_table_size = Some(v as u32);
            Ok(())
        }
        // `h2_parse_initial_window_size` (mux_h2.c): a non-negative number (a 0 is "unset",
        // the default 16384 applies). The frontend value wins over the common one.
        "tune.h2.initial-window-size" | "tune.h2.fe.initial-window-size" => {
            let name = kw.text.as_str();
            let fe = name == "tune.h2.fe.initial-window-size";
            if let Some(extra) = tokens.get(2) {
                return Err(ConfigError::new(extra.line, extra.col, format!("'{name}' cannot handle unexpected argument '{}'.", extra.text)));
            }
            let v = parse_h2_int(tokens.get(1).map_or("", |t| t.text.as_str()))
                .ok_or_else(|| ConfigError::new(kw.line, kw.col, format!("'{name}' expects a positive numeric value.")))?;
            // `parse_h2_int` caps the value at `i32::MAX`, so the cast is lossless.
            let v = v as u32;
            if fe {
                global.h2_fe_initial_window_size = Some(v);
            } else {
                global.h2_initial_window_size = Some(v);
            }
            Ok(())
        }
        // `h2_parse_max_frame_size` (mux_h2.c): a size between 16384 and 16777215. Advertised
        // capped at `tune.bufsize` (`engine.rs` `global_h2_flood_config.max_frame_size`).
        "tune.h2.max-frame-size" => {
            let name = kw.text.as_str();
            if let Some(extra) = tokens.get(2) {
                return Err(ConfigError::new(extra.line, extra.col, format!("'{name}' cannot handle unexpected argument '{}'.", extra.text)));
            }
            let v = c_atoi(tokens.get(1).map_or("", |t| t.text.as_str()));
            if v < 16384 || v > 16777215 {
                return Err(ConfigError::new(kw.line, kw.col, format!("'{name}' expects a numeric value between 16384 and 16777215.")));
            }
            // `c_atoi` is an `int` (i32) value, so past the range check `v` fits in a `u32`.
            global.h2_max_frame_size = Some(v as u32);
            Ok(())
        }
        // `h2_parse_rxbuf` (mux_h2.c): a size. The budget of what a frontend connection holds
        // for its streams (`engine.rs` `global_h2_flood_config.rxbuf`, `H2MuxContext::rx_budget`).
        "tune.h2.fe.rxbuf" => {
            if let Some(extra) = tokens.get(2) {
                return Err(ConfigError::new(extra.line, extra.col, format!("'tune.h2.fe.rxbuf' cannot handle unexpected argument '{}'.", extra.text)));
            }
            let Some(arg) = tokens.get(1) else {
                // `parse_size_err("")` stops at the NUL, which ends HAProxy's message there.
                return Err(ConfigError::new(kw.line, kw.col, "'tune.h2.fe.rxbuf': unexpected character '"));
            };
            // `parse_size_err`: digits, then one of k, m, g; the first other character is named.
            let t = arg.text.as_str();
            let digits = t.bytes().take_while(u8::is_ascii_digit).count();
            let rest = &t[digits..];
            if !matches!(rest.to_ascii_lowercase().as_str(), "" | "k" | "m" | "g") {
                let bad = if digits < t.len() && rest.len() > 1 && matches!(rest.as_bytes()[0] | 0x20, b'k' | b'm' | b'g') { &rest[1..] } else { rest };
                return Err(ConfigError::new(arg.line, arg.col, format!("'tune.h2.fe.rxbuf': unexpected character '{}' in size argument '{t}'.", bad.chars().next().unwrap_or('\0'))));
            }
            // `parse_size_err` holds the size in 32 bits: the first character that overflows
            // it (a digit, or the k/m/g multiplier) is the one named.
            let mut value: u32 = 0;
            for (n, d) in t.bytes().take(digits).enumerate() {
                value = match value.checked_mul(10).and_then(|v| v.checked_add(u32::from(d - b'0'))) {
                    Some(v) => v,
                    None => return Err(ConfigError::new(arg.line, arg.col, format!("'tune.h2.fe.rxbuf': unexpected character '{}' in size argument '{t}'.", t.as_bytes()[n] as char))),
                };
            }
            let shift = match rest.to_ascii_lowercase().as_str() { "k" => 10, "m" => 20, "g" => 30, _ => 0 };
            if u64::from(value) << shift > u64::from(u32::MAX) {
                return Err(ConfigError::new(arg.line, arg.col, format!("'tune.h2.fe.rxbuf': unexpected character '{}' in size argument '{t}'.", rest.chars().next().unwrap_or('\0'))));
            }
            global.h2_fe_rxbuf = Some((u64::from(value) << shift) as usize);
            Ok(())
        }
        // HAProxy accepts it; Alcyon opens no HTTP/2 connection to a server (`server ... proto h2`
        // is refused, requests go out as HTTP/1.1), so there is no stream to limit.
        "tune.h2.be.max-concurrent-streams" => Err(ConfigError::new(
            kw.line,
            kw.col,
            "'tune.h2.be.max-concurrent-streams' is not supported: Alcyon speaks only HTTP/1.1 to servers, so there is no HTTP/2 connection to a server whose streams it could limit.",
        )),
        "tune.h2.fe.max-total-streams" => {
            if let Some(extra) = tokens.get(2) {
                return Err(ConfigError::new(extra.line, extra.col, format!("'tune.h2.fe.max-total-streams' cannot handle unexpected argument '{}'.", extra.text)));
            }
            let v = parse_h2_uint(tokens.get(1).map_or("", |t| t.text.as_str()), u32::MAX as u64)
                .ok_or_else(|| ConfigError::new(kw.line, kw.col, "'tune.h2.fe.max-total-streams' expects a positive numeric value."))?;
            global.h2_max_total_streams = Some(v as usize);
            Ok(())
        }
        // HAProxy accepts them; Alcyon opens no HTTP/2 connection to a server, so, as for
        // `tune.h2.be.max-concurrent-streams`, there is nothing for them to limit (rule 5).
        "tune.h2.be.glitches-threshold" | "tune.h2.be.max-frames-at-once" => Err(ConfigError::new(
            kw.line,
            kw.col,
            format!("'{}' is not supported: Alcyon speaks only HTTP/1.1 to servers, so there is no HTTP/2 connection to a server for it to apply to.", kw.text),
        )),
        // `h2_parse_glitches_threshold` (mux_h2.c): one argument, `str2irc` (a run of
        // digits, at most `i32::MAX`, or `-0`). Reaches the data path as the demux's
        // glitch-count threshold (`mux_h2.rs` `ctx.flood_config.glitches_threshold`).
        "tune.h2.fe.glitches-threshold" => {
            let name = kw.text.as_str();
            if let Some(extra) = tokens.get(2) {
                return Err(ConfigError::new(extra.line, extra.col, format!("'{name}' cannot handle unexpected argument '{}'.", extra.text)));
            }
            let v = parse_h2_int(tokens.get(1).map_or("", |t| t.text.as_str()))
                .ok_or_else(|| ConfigError::new(kw.line, kw.col, format!("'{name}' expects a positive numeric value.")))?;
            // `parse_h2_int` caps the value at `i32::MAX`, so the cast is lossless.
            global.h2_glitches_threshold = Some(v as usize);
            Ok(())
        }
        // `h2_parse_max_frames_at_once` (mux_h2.c): one argument, `str2uirc` (digits only,
        // at most `u32::MAX`), a second argument refused.
        "tune.h2.fe.max-frames-at-once" => {
            if let Some(extra) = tokens.get(2) {
                return Err(ConfigError::new(extra.line, extra.col, format!("'{}' cannot handle unexpected argument '{}'.", kw.text, extra.text)));
            }
            let v = tokens.get(1).and_then(|t| parse_h2_uint(&t.text, u32::MAX as u64))
                .ok_or_else(|| ConfigError::new(kw.line, kw.col, format!("'{}' expects a positive numeric value.", kw.text)))?;
            global.h2_fe_max_frames_at_once = Some(v as u32);
            Ok(())
        }
        // `h2_parse_log_errors` (mux_h2.c): one of 'none', 'connection', or 'stream' (the
        // default); it picks which HTTP/2 decoding errors get a log line.
        "tune.h2.log-errors" => {
            if let Some(extra) = tokens.get(2) {
                return Err(ConfigError::new(extra.line, extra.col, format!("'tune.h2.log-errors' cannot handle unexpected argument '{}'.", extra.text)));
            }
            let Some(arg) = tokens.get(1) else {
                return Err(ConfigError::new(kw.line, kw.col, "'tune.h2.log-errors' expects 'none', 'connection', or 'stream'"));
            };
            let v = match arg.text.as_str() {
                "none" => crate::ast::H2LogErrors::None,
                "connection" => crate::ast::H2LogErrors::Connection,
                "stream" => crate::ast::H2LogErrors::Stream,
                _ => return Err(ConfigError::new(kw.line, kw.col, "'tune.h2.log-errors' expects 'none', 'connection', or 'stream'")),
            };
            global.h2_log_errors = Some(v);
            Ok(())
        }
        // `cfg_parse_h1_glitches_threshold` (src/mux_h1.c): one argument, `atoi`, and a
        // negative value is refused. `abc` reads as 0, so it is no limit (T281).
        "tune.h1.fe.glitches-threshold" | "tune.h1.be.glitches-threshold" => {
            if let Some(extra) = tokens.get(2) {
                return Err(ConfigError::new(extra.line, extra.col, format!("'{}' cannot handle unexpected argument '{}'.", kw.text, extra.text)));
            }
            let n = tokens.get(1).map_or(0, |t| c_atoi(&t.text));
            if n < 0 {
                return Err(ConfigError::new(kw.line, kw.col, format!("'{}' expects a positive numeric value.", kw.text)));
            }
            // The threshold only needs to compare against the per-connection glitch count (a
            // `u16`), so a value above `u16::MAX` is capped at `u16::MAX`.
            let capped = if n >= u16::MAX as i64 { u16::MAX } else { n as u16 };
            if kw.text == "tune.h1.fe.glitches-threshold" {
                global.h1_fe_glitches_threshold = Some(capped);
            } else {
                global.h1_be_glitches_threshold = Some(capped);
            }
            Ok(())
        }
        "tune.glitches.kill.cpu-usage" => {
            Err(ConfigError::new(
                kw.line,
                kw.col,
                "'tune.glitches.kill.cpu-usage' is not supported (no CPU measurement subsystem in tree)",
            ))
        }
        // `h2_parse_max_frames_at_once` (mux_h2.c): one argument, `str2uirc` (a run of
        // digits, no sign, at most `u32::MAX`). Reaches the data path as the demux's
        // RST_STREAM budget (`mux_h2.rs` `ctx.flood_config.max_rst_at_once`).
        "tune.h2.fe.max-rst-at-once" => {
            let name = kw.text.as_str();
            if let Some(extra) = tokens.get(2) {
                return Err(ConfigError::new(extra.line, extra.col, format!("'{name}' cannot handle unexpected argument '{}'.", extra.text)));
            }
            let v = parse_h2_uint(tokens.get(1).map_or("", |t| t.text.as_str()), u32::MAX as u64)
                .ok_or_else(|| ConfigError::new(kw.line, kw.col, format!("'{name}' expects a positive numeric value.")))?;
            // `parse_h2_uint` caps the value at `u32::MAX`, so the cast is lossless.
            global.h2_max_rst_at_once = Some(v as u32);
            Ok(())
        }
        "thread-groups" => {
            if tokens.len() < 2 {
                return Err(ConfigError::new(
                    kw.line,
                    kw.col,
                    "'thread-groups' expects an integer argument.",
                ));
            }
            let val = tokens[1].text.parse::<u32>().map_err(|_| {
                ConfigError::new(
                    tokens[1].line,
                    tokens[1].col,
                    format!(
                        "'thread-groups' expects an integer argument, got '{}'",
                        tokens[1].text
                    ),
                )
            })?;
            if val == 0 {
                return Err(ConfigError::new(
                    tokens[1].line,
                    tokens[1].col,
                    "'thread-groups' value must be between 1 and 32 (was 0)",
                ));
            }
            if val > 1 {
                return Err(ConfigError::new(
                    tokens[1].line,
                    tokens[1].col,
                    format!("'thread-groups' > 1 is not supported (got {val})"),
                ));
            }
            // val == 1: accepted as inert default (Alcyon single thread group runtime model)
            Ok(())
        }
        "external-check" => {
            Err(ConfigError::new(
                kw.line,
                kw.col,
                "'external-check' is not supported (external health checks are not implemented)",
            ))
        }
        "lua-load" | "lua-load-per-thread" => {
            Err(ConfigError::new(
                kw.line,
                kw.col,
                format!("'{}' is not supported (embedded Lua runtime is not implemented)", kw.text),
            ))
        }
        "dns-accept-family" => {
            // `cfg_parse_dns_accept_family` (measured on 3.5-dev8): `HAProxy` cuts the argument
            // in place at each comma, so the refusal names its first item whichever is wrong.
            if let Some(t) = tokens.get(2) {
                return Err(ConfigError::new(t.line, t.col, format!("'dns-accept-family' cannot handle unexpected argument '{}'.", t.text)));
            }
            let arg = tokens.get(1).map_or("", |t| t.text.as_str());
            let usage = || {
                let first = arg.split(',').next().unwrap_or("");
                ConfigError::new(kw.line, kw.col, format!("'dns-accept-family' expects a comma-delimited list of 'ipv4' and 'ipv6' but got '{first}'."))
            };
            if arg.is_empty() {
                return Err(usage());
            }
            let mut f = crate::ast::DnsAcceptFamily { ipv4: false, ipv6: false, auto: false };
            // `for (arg = ...; arg && *arg; arg = comma)`: a trailing comma ends the list.
            let mut rest = Some(arg);
            while let Some(a) = rest.filter(|a| !a.is_empty()) {
                let (item, next) = a.split_once(',').map_or((a, None), |(i, n)| (i, Some(n)));
                match item {
                    "ipv4" => f.ipv4 = true,
                    "ipv6" => f.ipv6 = true,
                    "auto" => f.auto = true,
                    _ => return Err(usage()),
                }
                rest = next;
            }
            global.dns_accept_family = f;
            Ok(())
        }
        "httpclient.resolvers.disabled" | "httpclient.resolvers.prefer" => {
            Err(ConfigError::new(
                kw.line,
                kw.col,
                format!("'{}' is not supported (HTTP client resolvers are not implemented)", kw.text),
            ))
        }
        "strict-limits" => {
            global.no_strict_limits = false;
            Ok(())
        }
        "no" if tokens.get(1).is_some_and(|t| t.text == "strict-limits") => {
            global.no_strict_limits = true;
            Ok(())
        }
        // `cfg_parse_global_bool_opts` (src/cfgparse-global.c): argument-less switch; any extra
        // argument is refused (`cannot handle unexpected argument`). Sets
        // `GTUNE_DISABLE_H2_WEBSOCKET`, which hides `SETTINGS_ENABLE_CONNECT_PROTOCOL` and
        // refuses an extended `CONNECT` on HTTP/2 frontends.
        "h2-workaround-bogus-websocket-clients" => {
            if let Some(extra) = tokens.get(1) {
                return Err(ConfigError::new(
                    kw.line,
                    kw.col,
                    format!("'{}' cannot handle unexpected argument '{}'.", kw.text, extra.text),
                ));
            }
            global.h2_workaround_bogus_websocket_clients = true;
            Ok(())
        }
        // Lets QUIC run over a TLS library that has no support for it; HAProxy ignores it where
        // the library has, and Alcyon's always does.
        "limited-quic" => match tokens.get(1) {
            Some(extra) => {
                let text = format!("'{}' cannot handle unexpected argument '{}'.", kw.text, extra.text);
                Err(ConfigError::new(kw.line, kw.col, text))
            }
            None => Ok(()),
        },
        // `zero-warning` (cfg_parse_global_mode, src/cfgparse-global.c): set once, at load.
        "zero-warning" => {
            global.zero_warning = true;
            Ok(())
        }
        // `quiet` (cfg_parse_global_mode, src/cfgparse-global.c): set once, at load; the same
        // effect as the `-q` command-line option.
        "quiet" => {
            global.quiet = true;
            Ok(())
        }
        // `h1-accept-payload-with-any-method` and `h1-do-not-close-on-insecure-transfer-encoding`
        // are argument-less switches (`too_many_args(0, ...)` in `mux_h1.c` / `h1.c`); they set a
        // process-wide flag once, at load.
        "h1-accept-payload-with-any-method" | "h1-do-not-close-on-insecure-transfer-encoding" => {
            if let Some(extra) = tokens.get(1) {
                return Err(ConfigError::new(
                    kw.line,
                    kw.col,
                    format!("'{}' cannot handle unexpected argument '{}'.", kw.text, extra.text),
                ));
            }
            match kw.text.as_str() {
                "h1-accept-payload-with-any-method" => global.h1_accept_payload_with_any_method = true,
                _ => global.h1_do_not_close_on_insecure_t_e = true,
            }
            Ok(())
        }
        // `acceptable-http-request-violations` / `acceptable-http-response-violations`
        // (`http_parse_acceptable_http_violations`, `src/http.c`): one comma list, split
        // into `+`/`-` segments; a bare segment replaces the mask, `+` adds, `-` removes.
        // `none` empties a segment, `all` fills it, a name outside the directive's
        // direction is refused, as is an unknown name.
        "acceptable-http-request-violations" | "acceptable-http-response-violations" => {
            let Some(arg) = tokens.get(1) else {
                return Err(ConfigError::new(
                    kw.line,
                    kw.col,
                    format!("Missing violation names for '{}'.", kw.text),
                ));
            };
            if let Some(extra) = tokens.get(2) {
                return Err(ConfigError::new(
                    kw.line,
                    kw.col,
                    format!("'{}' cannot handle unexpected argument '{}'.", kw.text, extra.text),
                ));
            }
            let dir = if kw.text == "acceptable-http-request-violations" {
                alcyon_proto::vio::DIR_REQ
            } else {
                alcyon_proto::vio::DIR_RES
            };
            let target = if dir == alcyon_proto::vio::DIR_REQ {
                &mut global.acc_hreq_vio
            } else {
                &mut global.acc_hres_vio
            };
            let bytes = arg.text.as_bytes();
            let mut p = 0usize;
            let mut op: i8 = 0; // <0 remove, 0 replace, >0 add
            let mut bits: u32 = 0;
            let mut queued = 0usize;
            while p < bytes.len() {
                if bytes[p] == b'+' || bytes[p] == b'-' {
                    // Commit what the previous segment accumulated, then switch operator.
                    if queued > 0 {
                        match op {
                            x if x < 0 => *target &= !bits,
                            x if x > 0 => *target |= bits,
                            _ => *target = bits,
                        }
                        bits = 0;
                        queued = 0;
                    }
                    op = if bytes[p] == b'+' { 1 } else { -1 };
                    p += 1;
                    continue;
                }
                let start = p;
                while p < bytes.len() && bytes[p] != b',' {
                    p += 1;
                }
                let word = &arg.text[start..p];
                if p < bytes.len() {
                    p += 1; // the comma
                }
                let Some(def) = alcyon_proto::vio::lookup(word) else {
                    // The position is the word's offset from the keyword (`b - *args`, the
                    // two words NUL-separated), and a close name is offered as in
                    // `find_word_index_in_array`.
                    let names: Vec<&str> = alcyon_proto::vio::VIOLATION_DEFS.iter().map(|d| d.name).collect();
                    let hint = alcyon_proto::fuzzy::closest_keyword(&names, word)
                        .map_or(String::new(), |n| format!(" Maybe you meant '{n}' ?"));
                    return Err(ConfigError::new(
                        kw.line,
                        kw.col,
                        format!(
                            "Invalid http-violation type '{word}' in '{}' at position {}.{hint}",
                            kw.text,
                            kw.text.len() + 1 + start
                        ),
                    ));
                };
                if def.dir & dir == 0 {
                    return Err(ConfigError::new(
                        kw.line,
                        kw.col,
                        format!("http-violation '{word}' is not compatible with '{}'.", kw.text),
                    ));
                }
                match def.value {
                    alcyon_proto::vio::ViolationValue::None => bits = 0,
                    alcyon_proto::vio::ViolationValue::All => bits = u32::MAX,
                    alcyon_proto::vio::ViolationValue::Bits(b) => bits |= b,
                }
                queued += 1;
            }
            if queued > 0 {
                match op {
                    x if x < 0 => *target &= !bits,
                    x if x > 0 => *target |= bits,
                    _ => *target = bits,
                }
            }
            Ok(())
        }
        "pp2-never-send-local" => {
            if let Some(extra) = tokens.get(1) {
                return Err(ConfigError::new(
                    kw.line,
                    kw.col,
                    format!("'pp2-never-send-local' cannot handle unexpected argument '{}'.", extra.text),
                ));
            }
            global.pp2_never_send_local = true;
            Ok(())
        }
        "maxconn" => {
            if tokens.len() < 2 {
                return Err(ConfigError::new(
                    kw.line,
                    kw.col,
                    "'maxconn' expects an integer argument.",
                ));
            }
            let val = tokens[1].text.parse::<u32>().map_err(|_| {
                ConfigError::new(
                    tokens[1].line,
                    tokens[1].col,
                    format!("'maxconn' expects an integer argument, got '{}'", tokens[1].text),
                )
            })?;
            global.maxconn = Some(val);
            Ok(())
        }
        // `fd-hard-limit` and `ulimit-n` (src/cfgparse-global.c, `cfg_parse_global_limits`):
        // each takes one integer argument and may be specified once. `fd-hard-limit` caps the
        // descriptors planned for `maxsock` and the automatic `maxconn`, and the soft limit is
        // refused above it; `ulimit-n` is the soft `RLIMIT_NOFILE` to set at start.
        "fd-hard-limit" | "ulimit-n" => {
            let slot = match kw.text.as_str() {
                "fd-hard-limit" => &mut global.fd_hard_limit,
                _ => &mut global.rlimit_nofile,
            };
            if let Some(extra) = tokens.get(2) {
                return Err(ConfigError::new(
                    kw.line,
                    kw.col,
                    format!("'{}' cannot handle unexpected argument '{}'.", kw.text, extra.text),
                ));
            }
            let Some(arg) = tokens.get(1) else {
                return Err(ConfigError::new(
                    kw.line,
                    kw.col,
                    format!("'{}' expects an integer argument.", kw.text),
                ));
            };
            // `atol` (src/cfgparse-global.c): any non-empty argument loads, and the value is
            // kept truncated to 32 bits like `HAProxy`'s `int` (e.g. `fd-hard-limit abc` is 0).
            let v = super::server_keywords::atol(&arg.text) as u32;
            if slot.is_some_and(|cur| cur != 0) {
                global.load_warnings.push(LoadWarning {
                    line: kw.line,
                    alert: false,
                    text: format!("'{}' already specified. Continuing.", kw.text),
                    style: crate::ast::global::WarnStyle::Spaced,
                });
                return Ok(());
            }
            *slot = Some(v);
            Ok(())
        }
        // `maxconnrate`, `maxsessrate`, `maxsslrate` (src/cfgparse-global.c,
        // `cfg_parse_global_limits`): per-process per-second limits, read with `atol`,
        // 0 = no limit. The oracle accepts any integer (measured: `maxconnrate 5000000000`
        // loads and `show info` prints `ConnRateLimit: 705032704`, the 32-bit truncation
        // of its `int`, unsigned), so the value is kept truncated like that. A second line
        // only warns and the first value stays, but only when the stored value is not 0
        // (`if (global.cps_lim != 0)`; a negative one is non-zero, measured).
        "maxconnrate" | "maxsessrate" | "maxsslrate" => {
            let slot = match kw.text.as_str() {
                "maxconnrate" => &mut global.maxconnrate,
                "maxsessrate" => &mut global.maxsessrate,
                _ => &mut global.maxsslrate,
            };
            if let Some(extra) = tokens.get(2) {
                return Err(ConfigError::new(
                    kw.line,
                    kw.col,
                    format!("'{}' cannot handle unexpected argument '{}'.", kw.text, extra.text),
                ));
            }
            let Some(arg) = tokens.get(1) else {
                return Err(ConfigError::new(
                    kw.line,
                    kw.col,
                    format!("'{}' expects an integer argument.", kw.text),
                ));
            };
            let v = super::server_keywords::atol(&arg.text) as i32;
            if slot.is_some_and(|cur| cur != 0) {
                global.load_warnings.push(LoadWarning {
                    line: kw.line,
                    alert: false,
                    text: format!("'{}' already specified. Continuing.", kw.text),
                    style: crate::ast::global::WarnStyle::Spaced,
                });
                return Ok(());
            }
            *slot = Some(v);
            Ok(())
        }
        // `maxcomprate` sets a compression rate limit (in kb/s). Alcyon has no HTTP
        // compression, so there is nothing to limit (see docs/differences.md).
        "maxcomprate" => Err(ConfigError::new(
            kw.line,
            kw.col,
            "'maxcomprate' is not supported: Alcyon does not implement HTTP compression.",
        )),
        // Read before everything else (`crate::preproc`), as `HAProxy` does; looked at again here.
        "localpeer" => {
            if let Some(extra) = tokens.get(2) {
                return Err(ConfigError::new(extra.line, extra.col, format!("'localpeer' cannot handle unexpected argument '{}'.", extra.text)));
            }
            if tokens.get(1).is_none_or(|t| t.text.is_empty()) {
                return Err(ConfigError::new(kw.line, kw.col, "'localpeer' expects a name as an argument."));
            }
            if crate::local_peer::is_from_command_line() {
                warn::push(kw.line, crate::ast::global::WarnStyle::Spaced, "'localpeer' ignored since it is already set by using the '-L' command line argument.");
            }
            Ok(())
        }
        "tune.peers.max-updates-at-once" => {
            if let Some(extra) = tokens.get(2) {
                return Err(ConfigError::new(extra.line, extra.col, format!("'tune.peers.max-updates-at-once' cannot handle unexpected argument '{}'.", extra.text)));
            }
            let n = tokens.get(1).map_or(0, |t| super::server_keywords::atol(&t.text));
            let Some(n) = usize::try_from(n).ok().filter(|n| *n > 0) else {
                return Err(ConfigError::new(kw.line, kw.col, "'tune.peers.max-updates-at-once' expects an integer argument greater than 0."));
            };
            global.peers_updates_at_once = Some(n);
            Ok(())
        }
        "tune.alcyon.peers-lanes" => {
            if let Some(extra) = tokens.get(2) {
                return Err(ConfigError::new(extra.line, extra.col, format!("'tune.alcyon.peers-lanes' cannot handle unexpected argument '{}'.", extra.text)));
            }
            let n = tokens.get(1).and_then(|t| t.text.parse().ok()).filter(|n| (1..=32).contains(n));
            let Some(n) = n else {
                return Err(ConfigError::new(kw.line, kw.col, "'tune.alcyon.peers-lanes' expects an integer from 1 to 32."));
            };
            global.peers_lanes = Some(n);
            Ok(())
        }
        // Alcyon only: read by `show info` and `show version` (`stats::reported_version`).
        "tune.alcyon.reported-version" => {
            if let Some(extra) = tokens.get(2) {
                return Err(ConfigError::new(extra.line, extra.col, format!("'tune.alcyon.reported-version' cannot handle unexpected argument '{}'.", extra.text)));
            }
            let is_version = |v: &str| {
                let (numbers, text) = v.split_once('-').map_or((v, None), |(n, t)| (n, Some(t)));
                numbers.split('.').count() == 3
                    && numbers.split('.').all(|n| (1..=5).contains(&n.len()) && n.bytes().all(|b| b.is_ascii_digit()))
                    && text.is_none_or(|t| !t.is_empty() && t.len() <= 64 && t.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-'))
            };
            let Some(v) = tokens.get(1).filter(|t| is_version(&t.text)) else {
                return Err(ConfigError::new(kw.line, kw.col, "'tune.alcyon.reported-version' expects a version such as '3.6.0' or '3.6.0-alcyon'."));
            };
            global.reported_version = Some(v.text.clone());
            Ok(())
        }
        // Alcyon only: the `Name` of `show info` (`stats::set_reported_name`).
        "tune.alcyon.reported-name" => {
            if let Some(extra) = tokens.get(2) {
                return Err(ConfigError::new(extra.line, extra.col, format!("'tune.alcyon.reported-name' cannot handle unexpected argument '{}'.", extra.text)));
            }
            let is_name = |v: &str| !v.is_empty() && v.len() <= 64 && !v.chars().any(|c| c.is_control() || c.is_whitespace());
            let Some(v) = tokens.get(1).filter(|t| is_name(&t.text)) else {
                return Err(ConfigError::new(kw.line, kw.col, "'tune.alcyon.reported-name' expects one word of at most 64 bytes, without control characters."));
            };
            global.reported_name = Some(v.text.clone());
            Ok(())
        }
        // `cfg_parse_global` (src/cfgparse-global.c); reaches `show info` and the stats page
        // through `GlobalSection::node` / `description` (`alcyon-rt` `stats.rs`).
        "node" => {
            if let Some(extra) = tokens.get(2) {
                return Err(ConfigError::new(extra.line, extra.col, format!("'node' cannot handle unexpected argument '{}'.", extra.text)));
            }
            let name = tokens.get(1).map_or("", |t| t.text.as_str());
            if name.is_empty() || !name.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.')) {
                return Err(ConfigError::new(
                    kw.line,
                    kw.col,
                    "'node' requires valid node name - non-empty string with digits(0-9), letters(A-Z, a-z), dot(.), hyphen(-) or underscode(_).",
                ));
            }
            global.node = Some(name.to_string());
            Ok(())
        }
        "description" => {
            global.description = Some(parse_description(tokens, kw)?);
            Ok(())
        }
        "daemon" => {
            global.daemon = Some(kw.line);
            Ok(())
        }
        // Removed in HAProxy 3.5 (`cfg_parse_global`, src/cfgparse-global.c): the mode is
        // chosen on the command line (`-W`, `-Ws`), which `alcyon` handles; accepting and
        // ignoring the keyword started a process with no master (VV-26).
        "master-worker" => {
            if tokens.get(1).is_some_and(|t| t.text == "no-exit-on-failure") {
                return Err(ConfigError::new(kw.line, kw.col, "'master-worker no-exit-on-failure' is only supported in master-worker mode. Use -W or -Ws in the startup script."));
            }
            Err(ConfigError::new(kw.line, kw.col, "support for 'master-worker' was removed in version 3.5. Use -W or -Ws in the startup script instead."))
        }
        // `HAProxy`'s `cfg_parse_global` (src/cfgparse-global.c): the names are resolved
        // here, so an unknown one fails `-c` as well; the ids are applied in `alcyon-rt`
        // (`bin/alcyon/identity.rs`) once every listener is bound.
        "user" | "group" | "uid" | "gid" => parse_identity(global, tokens, kw),
        // `cfg_parse_global_unix_bind` (src/cfgparse-global.c): the default ownership and
        // permissions of every UNIX-socket bind, plus an optional path prefix. `mode` is
        // `strtol(word, NULL, 8)` and `uid`/`gid` are `atol` -- unvalidated, so `mode abc`
        // (read as 0) or `uid abc` (read as 0) load and mean "not set". `user`/`group` are
        // resolved with `getpwnam`/`getgrnam` at parse time; an unknown one fails the load.
        "unix-bind" => {
            let mut i = 1usize;
            while i < tokens.len() {
                let word = tokens[i].text.as_str();
                let value = tokens.get(i + 1).map_or("", |t| t.text.as_str());
                match word {
                    "prefix" => {
                        if global.unix_bind.prefix.is_some() {
                            global.load_warnings.push(LoadWarning {
                                line: kw.line,
                                alert: false,
                                text: "unix-bind 'prefix' already specified. Continuing.".into(),
                                style: crate::ast::global::WarnStyle::Spaced,
                            });
                        } else if value.is_empty() {
                            return Err(ConfigError::new(kw.line, kw.col, "unix_bind 'prefix' expects a path as an argument."));
                        } else {
                            global.unix_bind.prefix = Some(value.to_string());
                        }
                        i += 2;
                    }
                    "mode" => {
                        // `strtol(value, NULL, 8)`: no validation, so a value with no octal
                        // digits (e.g. `abc`) is 0 and the mode stays unset.
                        let mode = strtol_octal(value);
                        if mode != 0 {
                            global.unix_bind.mode = Some(mode as u32);
                        }
                        i += 2;
                    }
                    "uid" => {
                        global.unix_bind.uid = Some(super::server_keywords::atol(value) as i32);
                        i += 2;
                    }
                    "gid" => {
                        global.unix_bind.gid = Some(super::server_keywords::atol(value) as i32);
                        i += 2;
                    }
                    "user" => {
                        let found = nix::unistd::User::from_name(value).map(|u| u.map(|u| u.uid.as_raw()));
                        if let Ok(Some(uid)) = found {
                            global.unix_bind.uid = Some(uid as i32);
                        } else {
                            return Err(ConfigError::new(kw.line, kw.col, format!("'unix-bind' : '{}' unknown user.", value)));
                        }
                        i += 2;
                    }
                    "group" => {
                        let found = nix::unistd::Group::from_name(value).map(|g| g.map(|g| g.gid.as_raw()));
                        if let Ok(Some(gid)) = found {
                            global.unix_bind.gid = Some(gid as i32);
                        } else {
                            return Err(ConfigError::new(kw.line, kw.col, format!("'unix-bind' : '{}' unknown group.", value)));
                        }
                        i += 2;
                    }
                    _ => {
                        return Err(ConfigError::new(
                            kw.line,
                            kw.col,
                            "'unix-bind' only supports the 'prefix', 'mode', 'uid', 'gid', 'user' and 'group' options.",
                        ));
                    }
                }
            }
            Ok(())
        }
        "chroot" => {
            if let Some(extra) = tokens.get(2) {
                return Err(ConfigError::new(extra.line, extra.col, format!("'chroot' cannot handle unexpected argument '{}'.", extra.text)));
            }
            let dir = tokens.get(1).map_or("", |t| t.text.as_str());
            if global.chroot.is_some() {
                global.load_warnings.push(LoadWarning { line: kw.line, alert: false, text: "'chroot' is already specified. Continuing.".into(), style: crate::ast::global::WarnStyle::SpacedBlank });
                return Ok(());
            }
            if dir.is_empty() {
                return Err(ConfigError::new(kw.line, kw.col, "'chroot' expects a directory as an argument."));
            }
            global.chroot = Some(dir.to_string());
            Ok(())
        }
        // `cfg_parse_global` (src/cfgparse-global.c): a second line is an alert that does not
        // fail the load, and words after the path are not looked at. Read by
        // `alcyon-rt` `server_state::apply` when the proxies are built (T490).
        "server-state-file" | "server-state-base" => {
            let file = kw.text == "server-state-file";
            let slot = if file { &mut global.server_state_file } else { &mut global.server_state_base };
            if slot.is_some() {
                global.load_warnings.push(LoadWarning {
                    line: kw.line,
                    alert: true,
                    text: format!("'{}' already specified. Continuing.", kw.text),
                    style: crate::ast::global::WarnStyle::Spaced,
                });
                return Ok(());
            }
            match tokens.get(1).map(|t| t.text.as_str()).filter(|t| !t.is_empty()) {
                Some(path) => {
                    *slot = Some(path.to_string());
                    Ok(())
                }
                None if file => Err(ConfigError::new(kw.line, kw.col, "'server-state-file' expect one argument: a file path.")),
                None => Err(ConfigError::new(kw.line, kw.col, "'server-state-base' expects one argument: a directory path.")),
            }
        }
        "stats-file" => {
            if global.stats_file.is_some() {
                global.load_warnings.push(LoadWarning {
                    line: kw.line,
                    alert: false,
                    text: format!("'{}' already specified. Continuing.", kw.text),
                    style: crate::ast::global::WarnStyle::Spaced,
                });
                return Ok(());
            }
            match tokens.get(1).map(|t| t.text.as_str()).filter(|t| !t.is_empty()) {
                Some(path) => {
                    global.stats_file = Some(path.to_string());
                    Ok(())
                }
                None => Err(ConfigError::new(kw.line, kw.col, "'stats-file' expects one argument: a file path.")),
            }
        }
        "pidfile" => {
            if global.pidfile.is_some() {
                global.load_warnings.push(LoadWarning {
                    line: kw.line,
                    alert: false,
                    text: "'pidfile' already specified. Continuing.".into(),
                    style: crate::ast::global::WarnStyle::Spaced,
                });
                return Ok(());
            }
            let Some(name) = tokens.get(1).filter(|t| !t.text.is_empty()) else {
                return Err(ConfigError::new(kw.line, kw.col, "'pidfile' expects a file name as an argument."));
            };
            global.pidfile = Some((kw.line, name.text.clone()));
            Ok(())
        }
        "http-err-codes" | "http-fail-codes" => {
            if tokens.len() < 2 {
                return Err(ConfigError::new(
                    kw.line,
                    kw.col,
                    format!("Missing status codes range for '{}'.", kw.text),
                ));
            }
            let (slot, mut set) = if kw.text == "http-err-codes" {
                (&mut global.http_err_codes, crate::ast::StatusCodeSet::default_err())
            } else {
                (&mut global.http_fail_codes, crate::ast::StatusCodeSet::default_fail())
            };
            // The list starts from what a previous line left, or the defaults.
            if let Some(prev) = slot {
                set = *prev;
            }
            for tok in &tokens[1..] {
                set.parse_arg(&kw.text, &tok.text).map_err(|m| ConfigError::new(tok.line, tok.col, m))?;
            }
            *slot = Some(set);
            Ok(())
        }
        // `wdt_parse_warn_blocked` (src/wdt.c:209), its texts measured with `haproxy -c`.
        // Words after the time are ignored, as there.
        "warn-blocked-traffic-after" => {
            let name = "warn-blocked-traffic-after";
            let Some(arg) = tokens.get(1).filter(|t| !t.text.is_empty()) else {
                return Err(ConfigError::new(kw.line, kw.col, format!("'{name}' expects <time> as argument between 1 and 1000 ms.")));
            };
            let ms = match parse_time_ms_err(&arg.text) {
                Ok(ms) => ms,
                Err(TimeMsErr::Over) => {
                    return Err(ConfigError::new(arg.line, arg.col, format!("timer overflow in argument '{}' to '{name}' (maximum value is 1000 ms)", arg.text)));
                }
                Err(TimeMsErr::Char(c)) => {
                    return Err(ConfigError::new(arg.line, arg.col, format!("unexpected character '{c}' in argument to <{name}>.")));
                }
            };
            if !(1..=1000).contains(&ms) {
                return Err(ConfigError::new(
                    arg.line,
                    arg.col,
                    format!("timer out of range in argument '{}' to '{name}' (value must be between 1 and 1000 ms)", arg.text),
                ));
            }
            global.warn_blocked_traffic_after = Some(Duration::from_millis(ms.into()));
            Ok(())
        }
        // Alcyon only (an `alcyon.` prefix cannot clash with a HAProxy keyword): the watchdog
        // (T361) keeps its warnings but does not abort the process.
        "alcyon.watchdog-warn-only" => {
            if let Some(extra) = tokens.get(1) {
                return Err(ConfigError::new(extra.line, extra.col, format!("'alcyon.watchdog-warn-only' cannot handle unexpected argument '{}'.", extra.text)));
            }
            global.alcyon_watchdog_warn_only = true;
            Ok(())
        }
        "hard-stop-after" => {
            if tokens.len() >= 2 {
                global.hard_stop_after = Some(parse_timeout(&tokens[1], "hard-stop-after")?);
            }
            Ok(())
        }
        // `proxy_parse_grace` (src/proxy.c): a time in ms (a bare number is milliseconds, and
        // `grace 0` is no grace). The overflow text is the full timer limit.
        "grace" => {
            let name = "grace";
            let Some(arg) = tokens.get(1).filter(|t| !t.text.is_empty()) else {
                return Err(ConfigError::new(kw.line, kw.col, format!("'{name}' expects <time> as argument.")));
            };
            let ms = match parse_time_ms_err(&arg.text) {
                Ok(ms) => ms,
                Err(TimeMsErr::Over) => {
                    return Err(ConfigError::new(
                        arg.line,
                        arg.col,
                        format!(
                            "timer overflow in argument '{}' to '{name}' (maximum value is 2147483647 ms or ~24.8 days)",
                            arg.text
                        ),
                    ));
                }
                Err(TimeMsErr::Char(c)) => {
                    return Err(ConfigError::new(arg.line, arg.col, format!("unexpected character '{c}' in argument to <{name}>.")));
                }
            };
            global.grace = Some(Duration::from_millis(ms.into()));
            Ok(())
        }
        // `maxsslconn` (src/cfgparse-ssl.c, `ssl_parse_global_int`): `atol`, a negative value
        // is refused, 0 (also a word, `atol == 0`) is no limit and loads.
        "maxsslconn" => {
            if let Some(extra) = tokens.get(2) {
                return Err(ConfigError::new(extra.line, extra.col, format!("'maxsslconn' cannot handle unexpected argument '{}'.", extra.text)));
            }
            let Some(arg) = tokens.get(1).filter(|t| !t.text.is_empty()) else {
                return Err(ConfigError::new(kw.line, kw.col, "'maxsslconn' expects an integer argument."));
            };
            match super::server_keywords::atol(&arg.text) {
                0 => {
                    global.maxsslconn = None;
                    Ok(())
                }
                n if n < 0 => Err(ConfigError::new(arg.line, arg.col, "'maxsslconn' expects a positive numeric value.")),
                n => {
                    global.maxsslconn = Some(u32::try_from(n).unwrap_or(u32::MAX));
                    Ok(())
                }
            }
        }
        // `ssl_parse_global_capture_buffer` over `ssl_parse_global_int` (src/cfgparse-ssl.c):
        // the alias warns first, then `too_many_args`, an empty argument, `atoi` (a word is 0)
        // and a negative value are refused, and only then a second occurrence of either name.
        "tune.ssl.capture-buffer-size" | "tune.ssl.capture-cipherlist-size" => {
            let name = kw.text.as_str();
            if name == "tune.ssl.capture-cipherlist-size" {
                global.load_warnings.push(LoadWarning {
                    line: kw.line,
                    alert: false,
                    text: "'tune.ssl.capture-cipherlist-size' is deprecated and will be removed in version 2.7. Please use 'tune.ssl.capture-buffer-size' instead.".into(),
                    style: crate::ast::global::WarnStyle::Tight,
                });
            }
            if let Some(extra) = tokens.get(2) {
                return Err(ConfigError::new(extra.line, extra.col, format!("'{name}' cannot handle unexpected argument '{}'.", extra.text)));
            }
            let Some(arg) = tokens.get(1).filter(|t| !t.text.is_empty()) else {
                return Err(ConfigError::new(kw.line, kw.col, format!("'{name}' expects an integer argument.")));
            };
            let Ok(size) = usize::try_from(c_atoi(&arg.text)) else {
                return Err(ConfigError::new(kw.line, kw.col, format!("'{name}' expects a positive numeric value.")));
            };
            if global.tune_ssl_capture_configured {
                return Err(ConfigError::new(kw.line, kw.col, format!("'{name}' is already configured.")));
            }
            global.tune_ssl_capture_buffer_size = size;
            global.tune_ssl_capture_configured = true;
            Ok(())
        }
        // `ssl_parse_global_keylog` (src/cfgparse-ssl.c): the last one wins.
        "tune.ssl.keylog" => {
            if let Some(extra) = tokens.get(2) {
                return Err(ConfigError::new(extra.line, extra.col, format!("'tune.ssl.keylog' cannot handle unexpected argument '{}'.", extra.text)));
            }
            let arg = tokens.get(1).map_or("", |t| t.text.as_str());
            global.tune_ssl_keylog = match arg {
                "on" => true,
                "off" => false,
                _ => return Err(ConfigError::new(kw.line, kw.col, format!("'tune.ssl.keylog' expects either 'on' or 'off' but got '{arg}'."))),
            };
            Ok(())
        }
        // `ssl_parse_global_int` (src/cfgparse-ssl.c): both keywords share one parser. An extra
        // argument is refused, an empty argument is refused, and a negative value is refused.
        // Unlike the capture size there is no "already configured" check: a second occurrence
        // simply overwrites (the last one wins).
        "tune.ssl.maxrecord" | "tune.ssl.hard-maxrecord" => {
            let name = kw.text.as_str();
            if let Some(extra) = tokens.get(2) {
                return Err(ConfigError::new(extra.line, extra.col, format!("'{name}' cannot handle unexpected argument '{}'.", extra.text)));
            }
            let Some(arg) = tokens.get(1).filter(|t| !t.text.is_empty()) else {
                return Err(ConfigError::new(kw.line, kw.col, format!("'{name}' expects an integer argument.")));
            };
            let Ok(size) = usize::try_from(c_atoi(&arg.text)) else {
                return Err(ConfigError::new(kw.line, kw.col, format!("'{name}' expects a positive numeric value.")));
            };
            if name == "tune.ssl.maxrecord" {
                global.tune_ssl_maxrecord = size;
            } else {
                global.tune_ssl_hard_maxrecord = size;
            }
            Ok(())
        }
        // `ssl_parse_global_int` over `ssl_parse_global_keyupdate_rate_limit` (src/cfgparse-ssl.c):
        // the argument is read `atoi`-style (a non-numeric word is 0), a missing argument and a
        // negative value are refused; a second occurrence overwrites the value, like HAProxy.
        "tune.ssl.keyupdate-rate-limit" => {
            let name = kw.text.as_str();
            if let Some(extra) = tokens.get(2) {
                return Err(ConfigError::new(extra.line, extra.col, format!("'{name}' cannot handle unexpected argument '{}'.", extra.text)));
            }
            let Some(arg) = tokens.get(1).filter(|t| !t.text.is_empty()) else {
                return Err(ConfigError::new(kw.line, kw.col, format!("'{name}' expects a number (KeyUpdates/s, 0 to disable).")));
            };
            let n = c_atoi(&arg.text);
            if n < 0 {
                return Err(ConfigError::new(arg.line, arg.col, format!("'{name}' expects a positive number.")));
            }
            global.tune_ssl_keyupdate_rate_limit = n as usize;
            // Alcyon's TLS layer (rustls) exposes no KeyUpdate event, so the limit is carried
            // but not enforced: say so, naming the keyword, never silently.
            global.load_warnings.push(LoadWarning {
                line: kw.line,
                alert: false,
                text: format!("'{name}' has no effect: Alcyon's TLS layer cannot count KeyUpdate messages."),
                style: crate::ast::global::WarnStyle::Tight,
            });
            Ok(())
        }
        // `ssl_parse_global_int` over `ssl_parse_global_cachesize` (src/cfgparse-ssl.c): the
        // argument is read `atoi`-style (a non-numeric word is 0), a missing argument and a
        // negative value are refused; a second occurrence overwrites the value, like HAProxy.
        "tune.ssl.cachesize" => {
            let name = kw.text.as_str();
            if let Some(extra) = tokens.get(2) {
                return Err(ConfigError::new(extra.line, extra.col, format!("'{name}' cannot handle unexpected argument '{}'.", extra.text)));
            }
            let Some(arg) = tokens.get(1).filter(|t| !t.text.is_empty()) else {
                return Err(ConfigError::new(kw.line, kw.col, format!("'{name}' expects an integer argument.")));
            };
            let Ok(size) = usize::try_from(c_atoi(&arg.text)) else {
                return Err(ConfigError::new(kw.line, kw.col, format!("'{name}' expects a positive numeric value.")));
            };
            global.tune_ssl_cachesize = Some(size);
            Ok(())
        }
        // `ssl_parse_global_lifetime` over `parse_time_err(.., TIME_UNIT_S)` (src/cfgparse-ssl.c):
        // a time in seconds; a missing argument, a non-numeric character, or an overflow are
        // refused; a second occurrence overwrites the value, like HAProxy. `0` loads and keeps
        // the default.
        "tune.ssl.lifetime" => {
            let name = kw.text.as_str();
            if let Some(extra) = tokens.get(2) {
                return Err(ConfigError::new(extra.line, extra.col, format!("'{name}' cannot handle unexpected argument '{}'.", extra.text)));
            }
            let Some(arg) = tokens.get(1).filter(|t| !t.text.is_empty()) else {
                return Err(ConfigError::new(kw.line, kw.col, format!("'{name}' expects ssl sessions <lifetime> in seconds as argument.")));
            };
            let lifetime = match parse_time_secs(&arg.text) {
                Ok(l) => l,
                Err(TimeErr::Char(c)) => {
                    return Err(ConfigError::new(kw.line, kw.col, format!("unexpected character '{c}' in argument to <{name}>.")));
                }
                Err(TimeErr::Over) => {
                    return Err(ConfigError::new(
                        kw.line,
                        kw.col,
                        format!("timer overflow in argument '{}' to <{}> (maximum value is 2147483647 s or ~68 years).", arg.text, name),
                    ));
                }
            };
            global.tune_ssl_lifetime = Some(lifetime);
            Ok(())
        }
        "alcyon.ja4-compat" => {
            let name = kw.text.as_str();
            if let Some(extra) = tokens.get(2) {
                return Err(ConfigError::new(extra.line, extra.col, format!("'{name}' cannot handle unexpected argument '{}'.", extra.text)));
            }
            let spec = match tokens.get(1).map(|t| t.text.as_str()) {
                Some("foxio") => false,
                Some("spec") => true,
                Some(other) => return Err(ConfigError::new(kw.line, kw.col, format!("'{name}' expects 'foxio' or 'spec', not '{other}'."))),
                None => return Err(ConfigError::new(kw.line, kw.col, format!("'{name}' expects 'foxio' or 'spec'."))),
            };
            if global.alcyon_ja4_compat_configured {
                return Err(ConfigError::new(kw.line, kw.col, format!("'{name}' already specified.")));
            }
            global.alcyon_ja4_compat_spec = spec;
            global.alcyon_ja4_compat_configured = true;
            Ok(())
        }
        // `ssl_parse_global_ciphers`, `_ciphersuites`, `_curves` (`src/cfgparse-ssl.c`): the last
        // one counts; `apply_ssl_default_lists` gives them to the lines that name none. HAProxy
        // finds a bad server list here too, on its own `httpclient` servers.
        "ssl-default-bind-ciphers" | "ssl-default-bind-ciphersuites" | "ssl-default-bind-curves" | "ssl-default-server-ciphers"
        | "ssl-default-server-ciphersuites" | "ssl-default-server-curves" => {
            let name = kw.text.as_str();
            if let Some(extra) = tokens.get(2) {
                return Err(ConfigError::new(extra.line, extra.col, format!("'{name}' cannot handle unexpected argument '{}'.", extra.text)));
            }
            let Some(arg) = tokens.get(1).filter(|a| !a.text.is_empty()) else {
                let what = if name.ends_with("curves") { "curves" } else { "cipher" };
                return Err(ConfigError::new(kw.line, kw.col, format!("global statement '{name}' expects a {what} suite as an arguments.")));
            };
            let text = arg.text.clone();
            let backend = name.starts_with("ssl-default-server-");
            let keyword = name.rsplit('-').next().unwrap_or(name);
            let checked = super::list_warning(keyword, &text);
            super::set_default_list(backend, keyword, &text);
            if backend {
                // For `add server`.
                let d = &mut global.ssl_default_server;
                *match keyword {
                    "ciphers" => &mut d.ciphers,
                    "ciphersuites" => &mut d.ciphersuites,
                    _ => &mut d.curves,
                } = Some(text);
            }
            if let Some(text) = checked.map_err(|e| ConfigError::new(arg.line, arg.col, e))? {
                global.load_warnings.push(LoadWarning { line: kw.line, alert: false, text, style: crate::ast::global::WarnStyle::Spaced });
            }
            Ok(())
        }
        // The version words reach `apply_ssl_default_versions` (`mod.rs`) and from there every bind / server.
        "ssl-default-bind-options" => {
            super::tls_versions::default_options(tokens, &mut global.ssl_default_bind_versions, Some(&mut global.ssl_default_bind_flags))
        }
        "ssl-default-server-options" => {
            super::tls_versions::default_options(tokens, &mut global.ssl_default_server.versions, None)
        }
        // Options that switch a poller or a kernel feature off. Alcyon always polls with epoll and
        // does not splice, so they change nothing it does; what they change is the answer of
        // `enabled(...)` in the `.if` lines that follow them (`preproc.rs`).
        "noepoll" | "nopoll" | "nokqueue" | "noevports" | "nosplice" | "nogetaddrinfo" | "noreuseport" | "tune.disable-fast-forward" => {
            if let Some(extra) = tokens.get(1).filter(|t| !t.text.is_empty()) {
                return Err(ConfigError::new(
                    extra.line,
                    extra.col,
                    format!("'{}' cannot handle unexpected argument '{}'.", kw.text, extra.text),
                ));
            }
            Ok(())
        }
        // `mem_parse_global_no_mem_trim` (`src/pool.c`): no argument. Read by `Engine::new`,
        // which hands it to `alcyon_alloc::set_trim_disabled`.
        "no-memory-trimming" => {
            if let Some(extra) = tokens.get(1).filter(|t| !t.text.is_empty()) {
                return Err(ConfigError::new(extra.line, extra.col, format!("'no-memory-trimming' cannot handle unexpected argument '{}'.", extra.text)));
            }
            global.no_memory_trimming = true;
            Ok(())
        }
        "ssl-server-verify" => {
            // `ssl_parse_global_ssl_server_verify` (`src/cfgparse-ssl.c`): the messages of a
            // missing argument and of a wrong one are HAProxy's, odd as the first is.
            let Some(v) = tokens.get(1) else {
                return Err(ConfigError::new(kw.line, kw.col, "'ssl-server-verify' expects an integer argument."));
            };
            global.ssl_server_verify = Some(match v.text.as_str() {
                "none" => SslVerify::None,
                "required" => SslVerify::Required,
                _ => return Err(ConfigError::new(v.line, v.col, "'ssl-server-verify' expects 'none' or 'required' as argument.")),
            });
            Ok(())
        }
        "ssl-load-extra-files" => {
            // `ssl_parse_global_extra_files` (`src/cfgparse-ssl.c`): one or multiple
            // arguments (none, all, bundle, sctl, ocsp, issuer); `none`/`all` must be alone.
            // The default (keyword absent) is `all`.
            let args: Vec<&str> = tokens.iter().skip(1).map(|t| t.text.as_str()).collect();
            if args.is_empty() {
                return Err(ConfigError::new(
                    kw.line,
                    kw.col,
                    "'ssl-load-extra-files' expects one or multiple arguments (none, all, bundle, sctl, ocsp, issuer).",
                ));
            }
            let mut extra_files = SslExtraFiles::none();
            let mut any = false;
            let mut i = 0;
            while i < args.len() {
                match args[i] {
                    "key" => {
                        extra_files.key = true;
                        any = true;
                    }
                    "bundle" => {
                        extra_files.bundle = true;
                        any = true;
                    }
                    "sctl" => {
                        extra_files.sctl = true;
                        any = true;
                    }
                    "ocsp" => {
                        extra_files.ocsp = true;
                        any = true;
                    }
                    "issuer" => {
                        extra_files.issuer = true;
                        any = true;
                    }
                    "none" => {
                        if any {
                            return Err(ConfigError::new(
                                kw.line,
                                kw.col,
                                "'ssl-load-extra-files' 'none' and 'all' can be only used alone",
                            ));
                        }
                        extra_files = SslExtraFiles::none();
                        any = true;
                        i += 1;
                        break;
                    }
                    "all" => {
                        if any {
                            return Err(ConfigError::new(
                                kw.line,
                                kw.col,
                                "'ssl-load-extra-files' 'none' and 'all' can be only used alone",
                            ));
                        }
                        extra_files = SslExtraFiles::all();
                        any = true;
                        i += 1;
                        break;
                    }
                    _ => return Err(ConfigError::new(
                        kw.line,
                        kw.col,
                        "'ssl-load-extra-files' expects one or multiple arguments (none, all, bundle, sctl, ocsp, issuer).",
                    )),
                }
                i += 1;
            }
            // More arguments after `none`/`all`: they must be alone.
            if i < args.len() {
                return Err(ConfigError::new(
                    kw.line,
                    kw.col,
                    "'ssl-load-extra-files' 'none' and 'all' can be only used alone",
                ));
            }
            global.ssl_load_extra_files = extra_files;
            Ok(())
        }
        "ssl-load-extra-del-ext" => {
            // `ssl_parse_global_extra_noext` (`src/cfgparse-ssl.c`): no argument; any extra
            // arguments are ignored.
            global.ssl_load_extra_del_ext = true;
            Ok(())
        }
        "ssl-passphrase-cmd" => {
            // `ssl_parse_global_passphrase_cmd` (`src/cfgparse-ssl.c`): the last one wins, and
            // one without a command is a warning that changes nothing.
            if tokens.len() < 2 {
                warn::push(
                    kw.line,
                    crate::ast::global::WarnStyle::Spaced,
                    "global statement 'ssl-passphrase-cmd' expects a command line to a passphrase-providing tool (script/binary...) and its arguments.",
                );
            } else {
                global.ssl_passphrase_cmd = tokens[1..].iter().map(|t| t.text.clone()).collect();
            }
            Ok(())
        }
        "jwt.decrypt_alg_list" | "jwt.decrypt_enc_list" => {
            // Words after the list are ignored, as in `HAProxy`; no list enables nothing.
            let list = tokens.get(1).map_or("", |t| t.text.as_str());
            let allowed = &mut global.jwe_allowed;
            let set = if kw.text == "jwt.decrypt_alg_list" { allowed.set_algs(list) } else { allowed.set_encs(list) };
            set.map_err(|name| ConfigError::new(kw.line, kw.col, format!("Unknown algorithm/encoding {name}")))
        }
        "crt-base" | "ca-base" => {
            let Some(dir) = tokens.get(1) else {
                return Err(ConfigError::new(
                    kw.line,
                    kw.col,
                    format!("global statement '{}' expects a directory path as an argument.", kw.text),
                ));
            };
            if let Some(extra) = tokens.get(2) {
                return Err(ConfigError::new(
                    extra.line,
                    extra.col,
                    format!("'{}' cannot handle unexpected argument '{}'.", kw.text, extra.text),
                ));
            }
            let slot = if kw.text == "crt-base" { &mut global.crt_base } else { &mut global.ca_base };
            if slot.is_some() {
                return Err(ConfigError::new(kw.line, kw.col, format!("'{}' already specified.", kw.text)));
            }
            *slot = Some(dir.text.clone());
            Ok(())
        }
        "issuers-chain-path" => {
            let Some(dir) = tokens.get(1) else {
                return Err(ConfigError::new(
                    kw.line,
                    kw.col,
                    "global statement 'issuers-chain-path' expects a directory path as an argument.",
                ));
            };
            if let Some(extra) = tokens.get(2) {
                return Err(ConfigError::new(
                    extra.line,
                    extra.col,
                    format!("'issuers-chain-path' cannot handle unexpected argument '{}'.", extra.text),
                ));
            }
            // `HAProxy` stats the path at start: a missing path is the same error as a missing
            // argument, an existing non-directory is a different one.
            match std::fs::metadata(dir.text.as_str()) {
                Ok(m) if !m.is_dir() => return Err(ConfigError::new(
                    kw.line,
                    kw.col,
                    format!(
                        "global statement 'issuers-chain-path': {} is not a directory.",
                        dir.text
                    ),
                )),
                Ok(_) => {}
                Err(_) => return Err(ConfigError::new(
                    kw.line,
                    kw.col,
                    "global statement 'issuers-chain-path' expects a directory path as an argument.",
                )),
            }
            // Re-specifying overwrites the previous value, as `HAProxy` does.
            global.issuers_chain_path = Some(dir.text.clone());
            Ok(())
        }
        "ssl-skip-self-issued-ca" => {
            global.skip_self_issued_ca = true;
            Ok(())
        }
        "set-var" => {
            if tokens.len() >= 3 {
                let var_name = tokens[1].text.clone();
                let expr = tokens[2..].iter().map(|t| t.text.as_str()).collect::<Vec<_>>().join(" ");
                global.set_vars.push(GlobalSetVar {
                    name: var_name,
                    expr,
                    is_fmt: false,
                    line: tokens[0].line,
                });
            }
            Ok(())
        }
        "set-var-fmt" => {
            if tokens.len() >= 3 {
                let var_name = tokens[1].text.clone();
                let expr = tokens[2..].iter().map(|t| t.text.as_str()).collect::<Vec<_>>().join(" ");
                global.set_vars.push(GlobalSetVar {
                    name: var_name,
                    expr,
                    is_fmt: true,
                    line: tokens[0].line,
                });
            }
            Ok(())
        }
        // A test-only fault (T447): a debug build panics in the stream's run, a release build
        // refuses the keyword, so no deployed process can be made to.
        "alcyon.debug.panic" => {
            global.debug_panic = Some(parse_debug_panic(tokens, kw, cfg!(debug_assertions))?);
            Ok(())
        }
        "on-unreliable-rules" => {
            use super::acl_scope::Unreliable;
            if let Some(extra) = tokens.get(2) {
                return Err(ConfigError::new(kw.line, kw.col, format!("'{}' cannot handle unexpected argument '{}'.", kw.text, extra.text)));
            }
            super::acl_scope::set_unreliable(match tokens.get(1).map(|t| t.text.as_str()) {
                Some("warn") => Unreliable::Warn,
                Some("notice") => Unreliable::Notice,
                Some("ignore") => Unreliable::Ignore,
                _ => {
                    let why = format!("'{}' expects either 'warn', 'notice' or 'ignore' as argument.", kw.text);
                    return Err(ConfigError::new(kw.line, kw.col, why));
                }
            });
            Ok(())
        }
        "expose-experimental-directives" => {
            super::acl_scope::allow_experimental();
            Ok(())
        }
        other if IGNORED_GLOBAL_KEYWORDS.iter().any(|(k, _)| *k == other) => Ok(()),
        // The change itself was made while the lines were read (`crate::preproc`), for the
        // `${VAR}` below to see it, and is replayed on the process by the caller
        // (`Config::env_ops`). This arm only refuses what `cfg_parse_global_env_opts` refuses.
        "setenv" | "presetenv" => {
            if let Some(extra) = tokens.get(3) {
                return Err(ConfigError::new(extra.line, extra.col, format!("'{}' cannot handle unexpected argument '{}'.", kw.text, extra.text)));
            }
            let arg = |i: usize| tokens.get(i).map_or("", |t| t.text.as_str());
            if arg(1).is_empty() {
                return Err(ConfigError::new(kw.line, kw.col, format!("'{}' expects environment variable name.\n.", kw.text)));
            }
            if arg(2).is_empty() {
                return Err(ConfigError::new(kw.line, kw.col, format!("'{}' expects environment variable value for '{}'.\n.", kw.text, arg(1))));
            }
            if !crate::env::valid_name(arg(1)) || arg(2).contains('\0') {
                return Err(ConfigError::new(kw.line, kw.col, format!("'{}' failed on variable '{}' : Invalid argument.\n", kw.text, arg(1))));
            }
            Ok(())
        }
        "unsetenv" => {
            if tokens.len() < 2 || tokens[1].text.is_empty() {
                return Err(ConfigError::new(kw.line, kw.col, "'unsetenv' expects at least one variable name.\n"));
            }
            if let Some(t) = tokens[1..].iter().find(|t| !crate::env::valid_name(&t.text)) {
                return Err(ConfigError::new(kw.line, kw.col, format!("'unsetenv' failed on variable '{}' : Invalid argument.\n", t.text)));
            }
            Ok(())
        }
        "resetenv" => Ok(()),
        "h1-case-adjust" => {
            // `cfg_parse_h1_header_case_adjust`, src/mux_h1.c (measured on 3.5-dev8).
            if tokens.len() > 3 {
                return Err(ConfigError::new(
                    tokens[3].line,
                    tokens[3].col,
                    format!("'h1-case-adjust' cannot handle unexpected argument '{}'.", tokens[3].text),
                ));
            }
            let arg = |i: usize| tokens.get(i).map(|t| t.text.as_str()).filter(|a| !a.is_empty());
            let (Some(from), Some(to)) = (arg(1), arg(2)) else {
                return Err(ConfigError::new(kw.line, kw.col, "'h1-case-adjust' expects <from> and <to> as argument."));
            };
            add_h1_case_adjust(&mut global.h1_case_adjust, from, to).map_err(|m| ConfigError::new(kw.line, kw.col, m))
        }
        "h1-case-adjust-file" => {
            if tokens.len() > 2 {
                return Err(ConfigError::new(
                    tokens[2].line,
                    tokens[2].col,
                    format!("'h1-case-adjust-file' cannot handle unexpected argument '{}'.", tokens[2].text),
                ));
            }
            let Some(path) = tokens.get(1).map(|t| t.text.as_str()).filter(|a| !a.is_empty()) else {
                return Err(ConfigError::new(kw.line, kw.col, "'h1-case-adjust-file' expects <file> as argument."));
            };
            // `HAProxy` reads the file after the whole configuration is parsed (and only the
            // last `h1-case-adjust-file`); Alcyon reads each at the keyword. Resolve the path
            // against the current `default-path` base first.
            let resolved = crate::default_path::resolve_path(path, kw.line);
            load_h1_case_adjust_file(&mut global.h1_case_adjust, &resolved).map_err(|m| ConfigError::new(kw.line, kw.col, m))
        }
        "default-path" => {
            // `default-path { current | config | parent | origin <path> }`: where the files named
            // by a relative path in the configuration are loaded from (`cfg_parse_global_def_path`).
            // Alcyon does not `chdir()`; the mode is recorded so the relative paths named afterwards
            // are resolved against the right base when they are read.
            let mode = tokens.get(1).map_or("", |t| t.text.as_str());
            if mode.is_empty() {
                return Err(ConfigError::new(
                    kw.line,
                    kw.col,
                    "missing default-path mode '' for 'default-path', supported modes include 'current', 'config', 'parent', and 'origin'.",
                ));
            }
            match mode {
                "current" => {
                    global.default_path = DefaultPath { mode: DefaultPathMode::Current, origin: None };
                    set_default_path(global.default_path.clone());
                }
                "config" => {
                    global.default_path = DefaultPath { mode: DefaultPathMode::Config, origin: None };
                    set_default_path(global.default_path.clone());
                }
                "parent" => {
                    global.default_path = DefaultPath { mode: DefaultPathMode::Parent, origin: None };
                    set_default_path(global.default_path.clone());
                }
                "origin" => {
                    let origin = tokens.get(2).map_or("", |t| t.text.as_str());
                    if origin.is_empty() {
                        return Err(ConfigError::new(
                            kw.line,
                            kw.col,
                            "'default-path origin' expects a directory as an argument.",
                        ));
                    }
                    if !std::path::Path::new(origin).is_dir() {
                        return Err(ConfigError::new(
                            kw.line,
                            kw.col,
                            format!(
                                "couldn't set 'default-path' to origin '{}': No such file or directory.",
                                origin
                            ),
                        ));
                    }
                    global.default_path = DefaultPath { mode: DefaultPathMode::Origin, origin: Some(origin.to_string()) };
                    set_default_path(global.default_path.clone());
                }
                _ => {
                    return Err(ConfigError::new(
                        kw.line,
                        kw.col,
                        format!(
                            "unsupported default-path mode '{}' for 'default-path', supported modes include 'current', 'config', 'parent', and 'origin'.",
                            mode
                        ),
                    ));
                }
            }
            Ok(())
        }
        _ => Err(ConfigError::new(
            kw.line,
            kw.col,
            format!("unknown keyword '{}' in 'global' section", kw.text),
        )),
    }
}


/// What a `stats socket` address names, with `HAProxy`'s refusals (`str2sa_range`,
/// src/tools.c, called with `PA_O_RESOLVE | PA_O_PORT_OK | PA_O_PORT_MAND | PA_O_PORT_RANGE
/// | PA_O_STREAM`; T222, T246). Measured on 3.5-dev8-885761-29: a name with no leading `/`
/// and no `unix@` prefix is `host:port` (so `./x.sock` has "no port specification"); the 97
/// byte limit counts after `unix@`; `abns@` allows 107; the port is checked before the
/// address (`nosuchhost.invalid:0` is an "invalid port"). Port ranges, `fd@`, `sockpair@`
/// and `mptcp` are accepted by `HAProxy` and refused here, rather than bound as something
/// else (AGENTS.md section 5).
#[allow(clippy::too_many_lines)]
/// `alcyon.debug.panic <request|response|request-locked> <path-prefix>`, a test-only fault
/// (T447). `allowed`: a debug build; a release build refuses it, so that no deployed process
/// can be made to panic.
fn parse_debug_panic(tokens: &[Token], kw: &Token, allowed: bool) -> Result<crate::ast::DebugPanic, ConfigError> {
    let usage = || ConfigError::new(kw.line, kw.col, "'alcyon.debug.panic' expects 'request', 'response' or 'request-locked' and a path prefix.");
    if !allowed {
        return Err(ConfigError::new(kw.line, kw.col, "'alcyon.debug.panic' is only available in debug builds."));
    }
    let (at_response, under_lock) = match tokens.get(1).map(|t| t.text.as_str()) {
        Some("request") => (false, false),
        Some("response") => (true, false),
        Some("request-locked") => (false, true),
        _ => return Err(usage()),
    };
    let path = tokens.get(2).filter(|_| tokens.len() == 3).ok_or_else(usage)?;
    Ok(crate::ast::DebugPanic { at_response, under_lock, path: path.text.clone() })
}

/// `strtol(word, &end, 8)` as `bind_parse_mode` (`src/cfgparse-unix.c`) uses it: skips
/// leading blanks, takes one optional `+` or `-`, then octal digits, stopping at the
/// first other byte. `Some(mode)` only when the whole word was consumed and the word is
/// not empty; overflow saturates like `strtol` (`LONG_MAX`/`LONG_MIN`) and is truncated
/// the way `HAProxy`'s `mode_t` field takes it.
pub(crate) fn mode_from_stroct(word: &str) -> Option<u32> {
    if word.is_empty() {
        return None;
    }
    let rest = word.trim_start_matches(|c: char| matches!(c, ' ' | '\t' | '\n' | '\u{0b}' | '\u{0c}' | '\r'));
    let (neg, rest) = match rest.as_bytes().first() {
        Some(b'+') => (false, &rest[1..]),
        Some(b'-') => (true, &rest[1..]),
        _ => (false, rest),
    };
    let mut val: i64 = 0;
    let mut digits = 0;
    for &b in rest.as_bytes() {
        // `b - b'0'` would underflow (a debug-build panic) for bytes below `0`.
        let Some(d) = char::from(b).to_digit(8).map(i64::from) else {
            return None;
        };
        digits += 1;
        val = if neg {
            match val.checked_mul(-8).and_then(|v| v.checked_sub(d)) {
                Some(v) => v,
                None => return Some(i64::MIN as u32),
            }
        } else {
            match val.checked_mul(8).and_then(|v| v.checked_add(d)) {
                Some(v) => v,
                None => return Some(i64::MAX as u32),
            }
        };
    }
    // `strtol` with no digit at all leaves `endptr` at the start of the word, so
    // `+`, `-` and a run of blanks alone are invalid, like the empty word.
    if digits == 0 {
        return None;
    }
    Some(val as u32)
}

/// `strtol(word, NULL, 8)` as `cfg_parse_global_unix_bind` uses it: skip leading blanks, take
/// one optional `+` or `-`, then as many octal digits as there are, stopping at the first
/// other byte. Returns `0` when there are no digits at all (so `mode abc` is accepted and
/// means "not set"); overflow saturates like `strtol`. Unlike `mode_from_stroct`, the
/// trailing bytes are not an error.
fn strtol_octal(word: &str) -> i64 {
    let rest = word.trim_start_matches(|c: char| matches!(c, ' ' | '\t' | '\n' | '\u{0b}' | '\u{0c}' | '\r'));
    let (neg, rest) = match rest.as_bytes().first() {
        Some(b'+') => (false, &rest[1..]),
        Some(b'-') => (true, &rest[1..]),
        _ => (false, rest),
    };
    let mut val: i64 = 0;
    for &b in rest.as_bytes() {
        match b {
            b'0'..=b'7' => val = val.saturating_mul(8).saturating_add((b - b'0') as i64),
            _ => break,
        }
    }
    if neg { -val } else { val }
}

/// Classifies the `stats socket` address. `expanded` is the address after `expand_vars`
/// (`str2sa_range` reads the expanded form) and drives the classification; `orig` is the
/// token as written, which `HAProxy` keeps in every message it prints for the address.
fn stats_socket_addr(
    expanded: &str,
    orig: &str,
    line: usize,
    col: usize,
) -> Result<crate::ast::StatsAddr, ConfigError> {
    use crate::ast::StatsAddr;
    use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
    #[derive(Clone, Copy, PartialEq)]
    enum Fam {
        Unix,
        Abns(bool),
        Any,
        V4,
        V6,
    }
    let arg = orig;
    let err = |m: String| ConfigError::new(line, col, format!("'stats socket' : {m}"));
    let unsupported = |what: &str| err(format!("{what} are not supported by Alcyon for 'stats socket' in '{arg}'"));
    let mut rest = expanded;
    let mut dgram = false;
    if let Some(r) = rest.strip_prefix("stream+") {
        rest = r;
    } else if let Some(r) = rest.strip_prefix("dgram+") {
        rest = r;
        dgram = true;
    } else if rest.starts_with("quic+") {
        return Err(unsupported("QUIC addresses"));
    }
    let prefixes: [(&str, Option<Fam>, bool); 20] = [
        ("unix@", Some(Fam::Unix), false),
        ("uxdg@", Some(Fam::Unix), true),
        ("uxst@", Some(Fam::Unix), false),
        ("abns@", Some(Fam::Abns(true)), false),
        ("abnsz@", Some(Fam::Abns(false)), false),
        ("ip@", Some(Fam::Any), false),
        ("ipv4@", Some(Fam::V4), false),
        ("ipv6@", Some(Fam::V6), false),
        ("tcp4@", Some(Fam::V4), false),
        ("udp4@", Some(Fam::V4), true),
        ("tcp6@", Some(Fam::V6), false),
        ("udp6@", Some(Fam::V6), true),
        ("tcp@", Some(Fam::Any), false),
        ("udp@", Some(Fam::Any), true),
        ("mptcp4@", None, false),
        ("mptcp6@", None, false),
        ("mptcp@", None, false),
        ("fd@", None, false),
        ("sockpair@", None, false),
        ("rhttp@", None, false),
    ];
    let mut fam = Fam::Any;
    let mut prefixed = false;
    for (p, f, dg) in prefixes {
        if let Some(r) = rest.strip_prefix(p) {
            let Some(f) = f else {
                return Err(match p {
                    "fd@" | "sockpair@" => unsupported("file descriptor addresses"),
                    "rhttp@" => unsupported("reverse HTTP addresses"),
                    _ => unsupported("MPTCP addresses"),
                });
            };
            rest = r;
            fam = f;
            dgram |= dg;
            prefixed = true;
            break;
        }
    }
    if rest.starts_with("quic4@") || rest.starts_with("quic6@") {
        return Err(unsupported("QUIC addresses"));
    }
    if !prefixed && rest.starts_with('/') {
        fam = Fam::Unix;
    }
    let not_acceptable = || err(format!("dgram-type address not acceptable in '{arg}'"));
    #[cfg(not(target_os = "linux"))]
    if matches!(fam, Fam::Abns(_)) {
        return Err(err(format!("'{arg}' is not supported on this system")));
    }
    match fam {
        Fam::Unix | Fam::Abns(_) => {
            let max = if fam == Fam::Unix { super::address::UNIX_BIND_MAX_PATH } else { 107 };
            if rest.len() > max {
                return Err(err(format!("socket path '{arg}' too long (max {max})")));
            }
            if dgram {
                return Err(not_acceptable());
            }
            return Ok(match fam {
                Fam::Abns(padded) => StatsAddr::Abstract { name: rest.to_string(), padded },
                _ => StatsAddr::Unix(rest.to_string()),
            });
        }
        Fam::Any | Fam::V4 | Fam::V6 => {}
    }
    // The port separator: the last ':' unless a ']' comes after it.
    let sep = rest.rfind([':', ']']).map(|i| (i, rest.as_bytes()[i]));
    let Some((colon, b':')) = sep else {
        return Err(err(format!("missing port specification in '{arg}'")));
    };
    let (host, port1) = (&rest[..colon], &rest[colon + 1..]);
    // `strtol`: digits only here (the first byte is checked), saturating like LONG_MAX.
    let strtol = |s: &str| -> Result<u64, ConfigError> {
        let digits = s.bytes().take_while(u8::is_ascii_digit).count();
        if let Some(c) = s[digits..].chars().next() {
            return Err(err(format!("invalid character '{c}' in port number '{s}' in '{arg}'")));
        }
        Ok(s.bytes().fold(0u64, |n, b| n.saturating_mul(10).saturating_add(u64::from(b - b'0'))))
    };
    let port = match port1.bytes().next() {
        None => return Err(err(format!("missing port specification in '{arg}'"))),
        Some(b'-' | b'+') => return Err(err(format!("port offset not permitted here in '{arg}'"))),
        Some(c) if !c.is_ascii_digit() => {
            let c = port1.chars().next().unwrap_or_default();
            return Err(err(format!("invalid character '{c}' in port number '{port1}' in '{arg}'")));
        }
        Some(_) => {
            let (lo, hi) = port1.split_once('-').unwrap_or((port1, port1));
            let (portl, porth) = (strtol(lo)?, strtol(hi)?);
            if !(1..=65535).contains(&portl) {
                return Err(err(format!("invalid port '{lo}'")));
            }
            if !(1..=65535).contains(&porth) {
                return Err(err(format!("invalid port '{hi}'")));
            }
            if portl > porth {
                return Err(err(format!("invalid port range '{portl}-{porth}'")));
            }
            if portl != porth || port1.contains('-') {
                return Err(unsupported("port ranges"));
            }
            u16::try_from(portl).unwrap_or(u16::MAX)
        }
    };
    let invalid = || err(format!("invalid address: '{host}' in '{arg}'"));
    // `str2ip2`: brackets, `::`, `*`/empty, literals, then a resolution.
    let lit = if host.starts_with('[') {
        if host.len() < 4 || !host.ends_with(']') {
            return Err(invalid());
        }
        &host[1..host.len() - 1]
    } else {
        host
    };
    let ip: IpAddr = if lit.is_empty() || lit == "*" {
        if fam == Fam::V6 { IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED) } else { IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED) }
    } else if let Ok(ip) = lit.parse::<IpAddr>() {
        ip
    } else {
        let valid_name = lit.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.' || b == b'_');
        if !valid_name {
            return Err(invalid());
        }
        let found: Vec<SocketAddr> = (lit, 0).to_socket_addrs().map(Iterator::collect).unwrap_or_default();
        // `getaddrinfo` (`GTUNE_USE_GAI`, on by default): the first answer of the family.
        let pick = match fam {
            Fam::V4 => found.iter().find(|a| a.is_ipv4()),
            Fam::V6 => found.iter().find(|a| a.is_ipv6()),
            _ => found.first(),
        };
        pick.map(SocketAddr::ip).ok_or_else(invalid)?
    };
    let fits = match fam {
        Fam::V4 => ip.is_ipv4(),
        Fam::V6 => ip.is_ipv6(),
        _ => true,
    };
    if !fits {
        return Err(invalid());
    }
    if dgram {
        return Err(not_acceptable());
    }
    Ok(StatsAddr::Tcp(SocketAddr::new(ip, port)))
}

/// `add_hdr_case_adjust` (src/mux_h1.c): `to` differs from `from` in case only, `from` is new.
fn add_h1_case_adjust(table: &mut Vec<(String, String)>, from: &str, to: &str) -> Result<(), String> {
    if to.is_empty() {
        return Err("expect <to>".to_string());
    }
    if !from.eq_ignore_ascii_case(to) {
        return Err("<from> and <to> must not differ except the case".to_string());
    }
    if table.iter().any(|(f, _)| f == from) {
        return Err(format!("duplicate entry '{from}'"));
    }
    table.push((from.to_string(), to.to_string()));
    Ok(())
}

/// `cfg_h1_headers_case_adjust_postparser`: one `<from> <to>` per line, blanks around and `#`
/// comment lines ignored.
fn load_h1_case_adjust_file(table: &mut Vec<(String, String)>, path: &str) -> Result<(), String> {
    let text = std::fs::read(path).map_err(|_| format!("h1-headers-case-adjust-file '{path}': failed to open file."))?;
    let text = String::from_utf8_lossy(&text);
    for (i, line) in text.split_inclusive('\n').enumerate() {
        let line = line.trim_start_matches([' ', '\t']);
        if line.is_empty() || line.starts_with(['#', '\r', '\n']) {
            continue;
        }
        let key_end = line.find([' ', '\t', '\n', '\r']).unwrap_or(line.len());
        let (key, rest) = line.split_at(key_end);
        let value = rest.trim_start_matches([' ', '\t']);
        let value = value.split(['\n', '\r']).next().unwrap_or("").trim_end_matches([' ', '\t']);
        add_h1_case_adjust(table, key, value).map_err(|m| format!("h1-headers-case-adjust-file '{path}' : {m} at line {}.", i + 1))?;
    }
    Ok(())
}

/// `user`, `group`, `uid` and `gid`. A second one of a pair is an alert that does not fail
/// the load and keeps the first; a `uid` that is not a number is a warning and no uid.
#[allow(clippy::cast_possible_wrap)] // `(int)ha_user->pw_uid`, as HAProxy.
fn parse_identity(global: &mut GlobalSection, tokens: &[Token], kw: &Token) -> Result<(), ConfigError> {
    let name = kw.text.as_str();
    if let Some(extra) = tokens.get(2) {
        return Err(ConfigError::new(extra.line, extra.col, format!("'{name}' cannot handle unexpected argument '{}'.", extra.text)));
    }
    let arg = tokens.get(1).map_or("", |t| t.text.as_str());
    let is_user = matches!(name, "user" | "uid");
    let slot = if is_user { global.uid } else { global.gid };
    let mut note = |alert: bool, text: String| global.load_warnings.push(LoadWarning { line: kw.line, alert, text, style: crate::ast::global::WarnStyle::Spaced });
    if slot.is_some() {
        note(true, match name {
            "user" | "uid" => "user/uid already specified. Continuing.".into(),
            "group" => "gid/group was already specified. Continuing.".into(),
            _ => "group/gid already specified. Continuing.".into(),
        });
        return Ok(());
    }
    let id = match name {
        "uid" | "gid" => {
            if arg.is_empty() {
                return Err(ConfigError::new(kw.line, kw.col, format!("'{name}' expects an integer argument.")));
            }
            let Some(id) = strl2irc(arg) else {
                let (what, instead) = if is_user { ("uid", "user") } else { ("gid", "group") };
                note(false, format!(
                    " {what}: string '{arg}' is not a number.\n   | You might want to use the '{instead}' parameter to use a system {instead} name."
                ));
                return Ok(());
            };
            id
        }
        _ => {
            // `getpwnam` / `getgrnam` with errno cleared: not found is `(0:Success)`.
            let found = if is_user {
                nix::unistd::User::from_name(arg).map(|u| u.map(|u| u.uid.as_raw()))
            } else {
                nix::unistd::Group::from_name(arg).map(|g| g.map(|g| g.gid.as_raw()))
            };
            if let Ok(Some(id)) = found {
                id as i32
            } else {
                let (errno, why) = found.err().map_or((0, "Success"), |e| (e as i32, e.desc()));
                let what = if is_user { "user" } else { "group" };
                return Err(ConfigError::new(kw.line, kw.col, format!("cannot find {what} id for '{arg}' ({errno}:{why})")));
            }
        }
    };
    if is_user {
        global.uid = Some(id);
    } else {
        global.gid = Some(id);
    }
    Ok(())
}

/// `strl2irc` (src/tools.c): an optional `-`, then digits, within an `int`. As there, a
/// byte below `'0'` is not refused (`j > 9` is the only test).
fn strl2irc(s: &str) -> Option<i32> {
    let (neg, digits) = match s.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, s),
    };
    let mut i: i32 = 0;
    for b in digits.bytes() {
        let j = i32::from(b) - i32::from(b'0');
        if j > 9 {
            return None;
        }
        i = i.checked_mul(10)?;
        i = if neg { i.checked_sub(j)? } else { i.checked_add(j)? };
    }
    Some(i)
}

/// The text of a `description` line: the words joined by one space (`HAProxy` rebuilds it
/// from `args[]`), and an error when there are none.
pub(crate) fn parse_description(tokens: &[Token], kw: &Token) -> Result<String, ConfigError> {
    if tokens.len() < 2 {
        return Err(ConfigError::new(kw.line, kw.col, "'description' expects a string argument."));
    }
    Ok(tokens[1..].iter().map(|t| t.text.as_str()).collect::<Vec<_>>().join(" "))
}

/// The same check for the keywords `HAProxy` reads into an `int` (`str2irc`, a range from 0 to
/// `i32::MAX`): `strtol` takes a minus sign, so `-0` is 0 and in range. The result fits `i32`.
fn parse_h2_int(word: &str) -> Option<u64> {
    match word.strip_prefix('-') {
        Some(rest) => parse_h2_uint(rest, 0),
        None => parse_h2_uint(word, i32::MAX as u64),
    }
}

/// HAProxy 3.5-dev14's `tune.h2.*` numeric check (`strtol` with an endptr check): a run of
/// ASCII digits (no sign, no decimal point, no exponent; leading zeros allowed), at most `max`.
/// Returns `None` for anything else, including an empty word, a value past `max`, or a digit
/// string that overflows the `u64` it is parsed into.
fn parse_h2_uint(word: &str, max: u64) -> Option<u64> {
    if word.is_empty() || !word.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let v: u64 = word.parse().ok()?;
    if v > max {
        return None;
    }
    Some(v)
}

/// C's `atoi`: the leading integer of `s` (0 when there is none), read as `strtol` does and
/// then truncated to an `int`.
fn c_atoi(s: &str) -> i64 {
    let t = s.trim_start();
    let (neg, digits) = match t.as_bytes().first() {
        Some(b'-') => (true, &t[1..]),
        Some(b'+') => (false, &t[1..]),
        _ => (false, t),
    };
    let n = digits.bytes().take_while(u8::is_ascii_digit).fold(0i64, |a, d| a.saturating_mul(10).saturating_add(i64::from(d - b'0')));
    i64::from((if neg { -n } else { n }) as i32)
}

/// A nice value the way `cfg_parse_tune_renice` (src/cfgparse-global.c) reads it:
/// `strtol(args[1], &stop, 10)` -- an optional sign, then digits, with no remainder. An
/// empty word is `0`. Returns `None` when the word does not fully parse as a decimal integer.
fn parse_renice(word: &str) -> Option<i32> {
    if word.is_empty() {
        return Some(0);
    }
    // `word` is a single whitespace-delimited token, so an optional sign followed by digits and
    // nothing else parses exactly as strtol would.
    word.parse().ok()
}

/// A size as HAProxy's `parse_size_ui` (src/tools.c:3030) reads it for the `tune.*` buffer
/// keywords: a run of digits followed by at most one `k`/`m`/`g` multiplier, with an overflow
/// check. Returns the value, or an error reporting the unexpected text the way HAProxy does:
/// `unexpected '<text>' after size passed to '<name>'`.
fn parse_tune_size(text: &str, name: &str, line: usize, col: usize) -> Result<usize, ConfigError> {
    // Ported from `parse_size_ui`: the value is an `unsigned int`, and an error names the text
    // from the character that could not be taken (the digit that overflowed, the multiplier
    // that overflowed, or whatever follows the number).
    let unexpected = |at: usize| {
        Err(ConfigError::new(line, col, format!("unexpected '{}' after size passed to '{}'", &text[at..], name)))
    };
    let b = text.as_bytes();
    if b.first().is_none_or(|c| !c.is_ascii_digit()) {
        return unexpected(0);
    }
    let mut value: u32 = 0;
    let mut i = 0;
    while i < b.len() && b[i].is_ascii_digit() {
        match value.checked_mul(10).and_then(|v| v.checked_add(u32::from(b[i] - b'0'))) {
            Some(v) => value = v,
            None => return unexpected(i),
        }
        i += 1;
    }
    if i < b.len() {
        let shift = match b[i] {
            b'K' | b'k' => 10,
            b'M' | b'm' => 20,
            b'G' | b'g' => 30,
            _ => return unexpected(i),
        };
        if value > u32::MAX >> shift {
            return unexpected(i);
        }
        value <<= shift;
        if i + 1 != b.len() {
            return unexpected(i + 1);
        }
    }
    Ok(value as usize)
}

enum TimeMsErr {
    Over,
    Char(char),
}

/// A time in milliseconds as `parse_time_err(.., TIME_UNIT_MS)` (src/tools.c:2936) reads
/// it: digits, then `us` (rounded up), `ms`, `s`, `m`, `h` or `d`; none is milliseconds.
/// `HAProxy` warns about characters after the unit and takes the value: so does this, without
/// the warning.
fn parse_time_ms_err(text: &str) -> Result<u32, TimeMsErr> {
    let digits = text.bytes().take_while(u8::is_ascii_digit).count();
    if digits == 0 {
        return Err(TimeMsErr::Char(text.chars().next().unwrap_or('\0')));
    }
    let value: u128 = text[..digits].parse().unwrap_or(u128::MAX);
    let unit = &text[digits..];
    // (multiplier, divisor) from the unit to milliseconds.
    let (mul, div): (u128, u128) = if unit.is_empty() || unit.starts_with("ms") {
        (1, 1)
    } else if unit.starts_with("us") {
        (1, 1000)
    } else if unit.starts_with('s') {
        (1000, 1)
    } else if unit.starts_with('m') {
        (60_000, 1)
    } else if unit.starts_with('h') {
        (3_600_000, 1)
    } else if unit.starts_with('d') {
        (86_400_000, 1)
    } else {
        return Err(TimeMsErr::Char(unit.chars().next().unwrap_or('\0')));
    };
    let ms = value.saturating_mul(mul).saturating_add(div - 1) / div;
    u32::try_from(ms).ok().filter(|m| *m < 0x8000_0000).ok_or(TimeMsErr::Over)
}

#[cfg(test)]
mod debug_panic_tests {
    use super::parse_debug_panic;
    use crate::lexer::Token;

    fn toks(words: &[&str]) -> Vec<Token> {
        words.iter().map(|w| Token { text: (*w).to_string(), line: 1, col: 1 }).collect()
    }

    #[test]
    fn a_release_build_refuses_the_fault_and_a_debug_build_takes_it() {
        let t = toks(&["alcyon.debug.panic", "response", "/boom"]);
        let e = parse_debug_panic(&t, &t[0], false).expect_err("release refuses");
        assert!(e.to_string().contains("only available in debug builds"), "{e}");
        let d = parse_debug_panic(&t, &t[0], true).expect("debug takes it");
        assert!(d.at_response && !d.under_lock && d.path == "/boom");
        let t = toks(&["alcyon.debug.panic", "request-locked", "/x"]);
        assert!(parse_debug_panic(&t, &t[0], true).expect("locked").under_lock);
        for bad in [&["alcyon.debug.panic"][..], &["alcyon.debug.panic", "later", "/x"], &["alcyon.debug.panic", "request"], &["alcyon.debug.panic", "request", "/x", "more"]] {
            let t = toks(bad);
            assert!(parse_debug_panic(&t, &t[0], true).expect_err("usage").to_string().contains("expects"), "{bad:?}");
        }
    }
}

#[cfg(test)]
mod strtol_octal_tests {
    use super::strtol_octal;

    #[test]
    fn strtol_octal_mimics_strtol_base8() {
        // Plain octal and the "no digits -> 0" rule (so `mode abc` is accepted and means unset).
        assert_eq!(strtol_octal("600"), 0o600);
        assert_eq!(strtol_octal("0604"), 0o604);
        assert_eq!(strtol_octal("abc"), 0);
        assert_eq!(strtol_octal(""), 0);
        // Leading blanks are skipped.
        assert_eq!(strtol_octal("  600"), 0o600);
        // `+`/`-` are accepted, as in `strtol` (`-0` is 0, i.e. "not set").
        assert_eq!(strtol_octal("+600"), 0o600);
        assert_eq!(strtol_octal("-0"), 0);
        // Trailing bytes are ignored (not an error).
        assert_eq!(strtol_octal("600x"), 0o600);
    }

    #[test]
    fn tune_alcyon_quic_migration_parses_and_refuses_bad_args() {
        let parse = crate::parse_config;
        let got = |s: &str| parse(&format!("global\n  tune.alcyon.quic-migration{s}\n")).map(|c| c.global.expect("g").quic_migration);
        assert_eq!(got(" on").expect("on"), Some(true));
        assert_eq!(got(" off").expect("off"), Some(false));
        for (args, want) in [("", "expects 'on' or 'off'."), (" yes", "got 'yes'"), (" on x", "unexpected argument 'x'")] {
            let e = got(args).expect_err(args).to_string();
            assert!(e.contains(want), "{e}");
        }
    }

    #[test]
    fn tune_alcyon_quic_transport_parses_and_refuses_bad_args() {
        use crate::ast::QuicTransportMode;
        use crate::parse_config as parse;

        let ok_quinn = parse("global\n  tune.alcyon.quic-transport quinn\n").expect("quinn");
        assert_eq!(ok_quinn.global.expect("g").quic_transport, Some(QuicTransportMode::Quinn));
        let ok_fused = parse("global\n  tune.alcyon.quic-transport fused\n").expect("fused");
        assert_eq!(ok_fused.global.expect("g").quic_transport, Some(QuicTransportMode::Fused));

        let missing = parse("global\n  tune.alcyon.quic-transport\n").expect_err("missing arg");
        assert!(missing.to_string().contains("expects 'quinn' or 'fused'"), "{missing}");

        let extra = parse("global\n  tune.alcyon.quic-transport quinn extra\n").expect_err("extra arg");
        assert!(extra.to_string().contains("unexpected argument 'extra'"), "{extra}");

        let bad = parse("global\n  tune.alcyon.quic-transport bogus\n").expect_err("bad arg");
        assert!(bad.to_string().contains("got 'bogus'"), "{bad}");
    }
}
