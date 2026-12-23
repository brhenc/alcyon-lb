// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

use super::*;

/// `env_expand` (`HAProxy` `src/tools.c`): `$VAR` and `${VAR}`, the longest run of
/// letters, digits and `_` after the `$` (an optional `}` is consumed only when a `{`
/// was); an unset variable is the empty string. `parse_bind_addr` runs it on every `bind`
/// address; `stats socket` runs it on its own (`cli_parse_global` runs `str2sa_range` on
/// the address, which does the same expansion), before the address is classified.
pub(crate) fn expand_vars(s: &str) -> String {
    let mut out = String::new();
    let chars: Vec<char> = s.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        if chars[i] == '$' {
            i += 1;
            let mut var_name = String::new();
            let mut has_brace = false;
            if i < chars.len() && chars[i] == '{' {
                has_brace = true;
                i += 1;
            }
            while i < chars.len() && (chars[i].is_alphanumeric() || chars[i] == '_') {
                var_name.push(chars[i]);
                i += 1;
            }
            if has_brace && i < chars.len() && chars[i] == '}' {
                i += 1;
            }
            if let Some(val) = crate::env::get(&var_name) {
                out.push_str(&val);
            }
        } else {
            out.push(chars[i]);
            i += 1;
        }
    }
    out
}

/// Maximum `AF_UNIX` bind path length after any `unix@` prefix (`str2sa_range` in
/// `HAProxy` `src/tools.c`: `sizeof(sun_path) - 1 - strlen(".99999.tmp") = 97`).
pub(crate) const UNIX_BIND_MAX_PATH: usize = 97;

/// Parsed address of one `bind` element: either an inet `SocketAddr` (plain TCP or QUIC) or
/// an `AF_UNIX` stream socket path.
pub(crate) struct ParsedBindAddr {
    pub addr: SocketAddr,
    pub quic: bool,
    pub unix: Option<std::path::PathBuf>,
    /// A Linux abstract `AF_UNIX` socket (`abns@` / `abnsz@`); `None` for inet and path binds.
    pub abstract_bind: Option<crate::ast::AbstractBind>,
    /// End of a `<port>-<end>` element: `Some(end)` listens on `addr.port()..=end`, one
    /// listener per port in increasing order (`create_listeners`, `HAProxy` `src/listener.c`);
    /// `None` for a single port or a unix path.
    pub port_end: Option<u16>,
}

/// The number of listeners one parsed element makes: a `<port>-<end>` range makes
/// `end - port + 1`, everything else one.
pub(crate) fn bind_listener_count(el: &ParsedBindAddr) -> usize {
    el.port_end
        .map_or(1, |end| (end as usize) - (el.addr.port() as usize) + 1)
}

/// Parses a `bind` line's address token in a `frontend` or `listen` section. The address is
/// a **list**, comma-separated (`str2listener`, `HAProxy` `src/cfgparse.c`), and each element
/// may carry a `<port>-<end>` port range (`PA_O_PORT_RANGE`): the result is one parsed
/// element per address, in the order of the list. A trailing comma ends the list; an empty
/// element inside it resolves to nothing.
///
/// Each element accepts `unix@<path>`, bare `/<path>`, `stream+unix@<path>`,
/// `stream+/<path>`, `quic+`, `quic4@`/`quic6@`, and the `ipv4@`/`ipv6@` family prefixes,
/// while keeping `abns@`, `abnsz@`, `uxdg@`, `unix@@`, and QUIC-on-unix refused with
/// `HAProxy`'s measured messages where it has one.
pub(crate) fn parse_bind_addr(token: &Token, prefix: &str, label: &str) -> Result<Vec<ParsedBindAddr>, ConfigError> {
    let expanded = expand_vars(token.text.as_str());
    if expanded.is_empty() && token.text.contains("${") {
        return Err(ConfigError::new(
            token.line,
            token.col,
            format!(
                "'{}' resolves to an empty address (environment variable missing?)",
                token.text
            ),
        ));
    }
    if !expanded.contains(',') {
        return Ok(vec![parse_bind_element(expanded.as_str(), token, true, prefix, label)?]);
    }
    let mut out = Vec::new();
    let mut rest = expanded.as_str();
    while !rest.is_empty() {
        let Some(comma) = rest.find(',') else {
            out.push(parse_bind_element(rest, token, false, prefix, label)?);
            break;
        };
        let (elem, tail) = rest.split_at(comma);
        out.push(parse_bind_element(elem, token, false, prefix, label)?);
        rest = &tail[1..];
    }
    Ok(out)
}

/// One element of the list: the prefixes and the unix path are per element, the inet part
/// through [`parse_bind_inet`]. `whole` is the element that is the entire token (the empty
/// case keeps the historical acceptance instead of the list's "empty address" refusal).
fn parse_bind_element(s0: &str, token: &Token, whole: bool, prefix: &str, label: &str) -> Result<ParsedBindAddr, ConfigError> {
    if s0.is_empty() {
        if whole {
            // `${UNDEF}` without braces and the like: what the single-address path kept.
            return Ok(ParsedBindAddr {
                addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
                quic: false,
                unix: None,
                abstract_bind: None,
                port_end: None,
            });
        }
        // An empty element of the list (`bind ,x`, `bind x,,y`), measured:
        return Err(ConfigError::new(
            token.line,
            token.col,
            "'bind' : '' resolves to an empty address (environment variable missing?)".to_string(),
        ));
    }

    let mut s = s0;
    let mut is_quic_proto = false;
    if let Some(stripped) = s.strip_prefix("stream+") {
        s = stripped;
    } else if let Some(stripped) = s.strip_prefix("quic+") {
        s = stripped;
        is_quic_proto = true;
    }

    // `uxdg@` is a datagram-only unix prefix: HAProxy refuses it on `bind` with this text.
    if s.starts_with("uxdg@") {
        return Err(ConfigError::new(
            token.line,
            token.col,
            format!("'bind' : dgram-type address not acceptable in '{s0}'"),
        ));
    }
    // `unix@@` stays refused in U1 (abstract-looking form; check before `unix@`).
    if s.starts_with("unix@@") {
        return Err(ConfigError::new(
            token.line,
            token.col,
            "address prefix 'unix@@' is not implemented".to_string(),
        ));
    }

    // `abns@<name>` / `abnsz@<name>`: a Linux abstract `AF_UNIX` socket. `abns@` binds the
    // name NUL-padded to the whole `sun_path` (`addrlen = sizeof(sockaddr_un)`), `abnsz@` the
    // exact-length form (`addrlen = 2 + len`); no file, nothing to unlink or chmod.
    if let Some(name) = s.strip_prefix("abns@") {
        return Ok(abstract_bind(name, true, s0, token)?);
    }
    if let Some(name) = s.strip_prefix("abnsz@") {
        return Ok(abstract_bind(name, false, s0, token)?);
    }

    if let Some(path) = s.strip_prefix("unix@").or_else(|| s.starts_with('/').then_some(s)) {
        if is_quic_proto {
            return Err(ConfigError::new(
                token.line,
                token.col,
                format!("'bind' : unsupported stream protocol for datagram family 1 address '{s0}'"),
            ));
        }
        // `unix-bind prefix` is a plain string prepend to the unix path, no slash added, and it
        // applies to both `unix@` and absolute-path binds (src/tools.c). The prefixed path is
        // subject to the same length limit as the path alone.
        let prefixed = if prefix.is_empty() {
            None
        } else {
            Some(format!("{prefix}{path}"))
        };
        let path = prefixed.as_deref().unwrap_or(path);
        if path.is_empty() {
            return Err(ConfigError::new(
                token.line,
                token.col,
                format!("'bind' : empty unix socket path in '{s0}'"),
            ));
        }
        if path.as_bytes().contains(&0) {
            return Err(ConfigError::new(
                token.line,
                token.col,
                format!("'bind' : invalid NUL byte in socket path '{s0}'"),
            ));
        }
        if path.len() > UNIX_BIND_MAX_PATH {
            return Err(ConfigError::new(
                token.line,
                token.col,
                format!("'bind' : socket path '{s0}' too long (max {UNIX_BIND_MAX_PATH})"),
            ));
        }
        return Ok(ParsedBindAddr {
            addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
            quic: false,
            unix: Some(std::path::PathBuf::from(path)),
            abstract_bind: None,
            port_end: None,
        });
    }

    parse_bind_inet(s0, token, is_quic_proto, label)
}

/// One `abns@`/`abnsz@` element: the name is the whole abstract socket name, no NUL byte,
/// at most `sizeof(sun_path) - 1` bytes (`str2sa_range` in `HAProxy` `src/tools.c`).
fn abstract_bind(name: &str, padded: bool, s0: &str, token: &Token) -> Result<ParsedBindAddr, ConfigError> {
    if name.is_empty() {
        return Err(ConfigError::new(
            token.line,
            token.col,
            format!("'bind' : empty abstract socket name in '{s0}'"),
        ));
    }
    if name.as_bytes().contains(&0) {
        return Err(ConfigError::new(
            token.line,
            token.col,
            format!("'bind' : invalid NUL byte in abstract socket name '{s0}'"),
        ));
    }
    if name.len() > 107 {
        return Err(ConfigError::new(
            token.line,
            token.col,
            format!("'bind' : abstract socket name '{s0}' too long (max 107)"),
        ));
    }
    Ok(ParsedBindAddr {
        addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        quic: false,
        unix: None,
        abstract_bind: Some(crate::ast::AbstractBind { name: name.into(), padded }),
        port_end: None,
    })
}

/// The inet part of one `bind` element: the `quic+`/`quic4@`/`quic6@` prefixes, the
/// `ipv4@`/`ipv6@` family prefixes (`str2sa_range` takes them on `bind` too), and the port
/// part with its `<port>-<end>` range (`PA_O_PORT_RANGE`). The single-port messages stay the
/// historical ones; the range and offset messages are `HAProxy`'s, measured.
fn parse_bind_inet(s0: &str, token: &Token, is_quic_proto: bool, label: &str) -> Result<ParsedBindAddr, ConfigError> {
    let mut s = s0;
    let mut quic = is_quic_proto;
    let mut family = None;
    if let Some(stripped) = s.strip_prefix("quic+") {
        s = stripped;
        quic = true;
    } else if let Some(stripped) = s.strip_prefix("quic4@") {
        s = stripped;
        quic = true;
    } else if let Some(stripped) = s.strip_prefix("quic6@") {
        s = stripped;
        quic = true;
    } else if let Some(stripped) = s.strip_prefix("ipv4@") {
        s = stripped;
        family = Some(4);
    } else if let Some(stripped) = s.strip_prefix("ipv6@") {
        s = stripped;
        family = Some(6);
    } else if let Some(stripped) = s.strip_prefix("tcp@") {
        s = stripped;
    } else if let Some(stripped) = s.strip_prefix("tcp4@") {
        s = stripped;
        family = Some(4);
    } else if let Some(stripped) = s.strip_prefix("tcp6@") {
        s = stripped;
        family = Some(6);
    } else if let Some(stripped) = s.strip_prefix("ip@") {
        s = stripped;
    }

    // `udp@`/`udp4@`/`udp6@` select the dgram protocol, which `bind` does not accept.
    if s.starts_with("udp@") || s.starts_with("udp4@") || s.starts_with("udp6@") {
        return Err(ConfigError::new(
            token.line,
            token.col,
            format!("'bind' : dgram-type address not acceptable in '{s0}'"),
        ));
    }

    let unsupported_prefixes = [
        "dgram+", "quic4+", "quic6+", "backend@", "ring@",
        "fd@", "unix@", "uxdg@", "uxst@",
        "mptcp4@", "mptcp6@", "mptcp@", "sockpair@", "rhttp@",
    ];
    for prefix in unsupported_prefixes {
        if s.starts_with(prefix) {
            return Err(ConfigError::new(
                token.line,
                token.col,
                format!("address prefix '{prefix}' is not implemented"),
            ));
        }
    }

    // `str2sa` with `AF_INET`/`AF_INET6` forced: the address must match the family (the
    // wildcard does both, `ipv4@:80` and `ipv6@*:80` are valid, measured).
    let family_ok = |ip: IpAddr, written: &str| -> Result<(), ConfigError> {
        if let Some(f) = family {
            let bad = (f == 4 && ip.is_ipv6())
                || (f == 6 && ip.is_ipv4() && !matches!(ip, IpAddr::V4(Ipv4Addr::UNSPECIFIED)));
            if bad {
                return Err(ConfigError::new(
                    token.line,
                    token.col,
                    format!("'bind' : invalid address: '{written}' in '{s0}'"),
                ));
            }
        }
        Ok(())
    };

    if s.starts_with('[') {
        if let Some(bracket_end) = s.find(']') {
            let ip_str = &s[1..bracket_end];
            let rest = &s[bracket_end + 1..];
            let (port, port_end) = if let Some(port) = rest.strip_prefix(':') {
                bind_port_part(port, s0, token.line, token.col + bracket_end + 1, label)?
            } else {
                return Err(ConfigError::new(
                    token.line,
                    token.col,
                    format!("'bind' : missing port specification in '{s0}'"),
                ));
            };
            let ip = parse_ip(ip_str, token.line, token.col)?;
            family_ok(ip, &format!("[{ip_str}]"))?;
            return Ok(ParsedBindAddr { addr: SocketAddr::new(ip, port), quic, unix: None, abstract_bind: None, port_end });
        }
    }

    if let Some(colon_pos) = s.rfind(':') {
        let (host_part, port_part_with_colon) = s.split_at(colon_pos);
        let port_part = &port_part_with_colon[1..];
        let (port, port_end) = bind_port_part(port_part, s0, token.line, token.col + colon_pos + 1, label)?;
        let ip = parse_ip(host_part, token.line, token.col)?;
        family_ok(ip, host_part)?;
        return Ok(ParsedBindAddr { addr: SocketAddr::new(ip, port), quic, unix: None, abstract_bind: None, port_end });
    }
    if s.is_empty() {
        Ok(ParsedBindAddr {
            addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
            quic,
            unix: None,
            abstract_bind: None,
            port_end: None,
        })
    } else {
        Err(ConfigError::new(
            token.line,
            token.col,
            format!("'bind' : missing port specification in '{s0}'"),
        ))
    }
}

/// The port part of an inet `bind` element: a single port (the historical syntax and
/// messages) or a `<port>-<end>` range. `elem` is the whole element, as `HAProxy` quotes it
/// in the range and offset errors; both range ports must be in 1..=65535 with `end >= port`
/// (`str2sa_range`, `PA_O_PORT_RANGE`), and a leading `+`/`-` is an offset, which `bind` does
/// not permit (`PA_O_PORT_OFS` unset there). A single port must be in 1..=65535 as well:
/// `str2sa` refuses port 0 (`'bind' : invalid port '0'`). `label` is the text quoted in the
/// port-0 refusal: `'bind'` in a `frontend`/`listen` section, but `'bind <addr>'` (the whole
/// address token) in a `log-forward` section, which is what the `HAProxy` oracle emits there.
fn bind_port_part(port: &str, elem: &str, line: usize, col: usize, label: &str) -> Result<(u16, Option<u16>), ConfigError> {
    if port.is_empty() {
        return Ok((0, None));
    }
    if port.starts_with('+') || port.starts_with('-') {
        return Err(ConfigError::new(
            line,
            col,
            format!("'bind' : port offset not permitted here in '{elem}'"),
        ));
    }
    if let Some(dash) = port.find('-') {
        let (lo, hi) = port.split_at(dash);
        let lo = range_port(lo, elem, line, col, label)?;
        let hi = range_port(&hi[1..], elem, line, col, label)?;
        if lo > hi {
            return Err(ConfigError::new(
                line,
                col,
                format!("'bind' : invalid port range '{lo}-{hi}'"),
            ));
        }
        return Ok((u16::try_from(lo).unwrap(), Some(u16::try_from(hi).unwrap())));
    }
    let port: u16 = port.parse().map_err(|_| {
        ConfigError::new(line, col, format!("invalid port '{port}' (must be 0..=65535)"))
    })?;
    // `str2sa` refuses port 0 on `bind` (a listener cannot be created on it); the empty
    // port keeps the historical acceptance (row 33) and is handled before this check.
    if port == 0 {
        return Err(ConfigError::new(
            line,
            col,
            format!("'{}' : invalid port '{}'", label, port),
        ));
    }
    Ok((port, None))
}

/// One port of a range: digits only, then 1..=65535, as `strtol` in `str2sa_range` enforces.
/// `27621-` leaves the high part empty, which is `0` here and refused with the empty text.
fn range_port(part: &str, elem: &str, line: usize, col: usize, label: &str) -> Result<u32, ConfigError> {
    if let Some(b) = part.bytes().find(|b| !b.is_ascii_digit()) {
        return Err(ConfigError::new(
            line,
            col,
            format!("'bind' : invalid character '{}' in port number '{}' in '{elem}'", b as char, part),
        ));
    }
    let v: u32 = if part.is_empty() { 0 } else { part.parse().unwrap_or(u32::MAX) };
    if v < 1 || v > 65535 {
        return Err(ConfigError::new(line, col, format!("'{}' : invalid port '{}'", label, part)));
    }
    Ok(v)
}

pub(crate) fn parse_socket_addr(token: &Token, default_port: Option<u16>) -> Result<(SocketAddr, bool), ConfigError> {
    parse_addr(token, default_port, false, false, false).map(|(a, q, _, _, _, _, _)| (a, q))
}

/// A `server` line's address: as [`parse_socket_addr`], and a host that is not an IP
/// address is a name (`str2sa_range` with `fqdn`), returned third with the unspecified
/// address in its place. It is resolved once the configuration is read
/// (`resolve_server_addrs`, `srv_init_addr` in `HAProxy`). A port starting with `+` or
/// `-` is a port offset (`PA_O_PORT_OFS`): the address is stored with port 0 and the
/// offset is returned fourth; at connect time the proxy adds it to the port the client
/// connected to (`SRV_F_MAPPORTS`).
pub(crate) fn parse_server_addr(
    token: &Token,
    default_port: Option<u16>,
    dynamic: bool,
) -> Result<(SocketAddr, bool, Option<String>, i32, Option<u8>, bool, Option<Box<str>>), ConfigError> {
    parse_addr(token, default_port, true, true, dynamic)
}

/// The address of a `socks4 <addr>:<port>` keyword: as [`parse_server_addr`], but
/// `str2sa_range` without `PA_O_PORT_OFS` (`srv_parse_socks4`), so a port offset is
/// refused with `port offset not permitted here`. A host name is resolved at once
/// (`PA_O_RESOLVE`), limited to the family a `tcp4@`/`tcp6@`/`ipv4@`/`ipv6@` prefix forces;
/// a datagram prefix is refused (`PA_O_STREAM`).
pub(crate) fn parse_socks4_addr(token: &Token) -> Result<(SocketAddr, bool), ConfigError> {
    let (addr, is_quic, name, _, family, is_udp, _) = parse_addr(token, None, true, false, false)?;
    if is_udp {
        return Err(ConfigError::new(
            token.line,
            token.col,
            format!("stream-type address not acceptable in '{}'", token.text),
        ));
    }
    let Some(name) = name else {
        return Ok((addr, is_quic));
    };
    let Some(ip) = libc_resolve_family(&name, family) else {
        return Err(ConfigError::new(
            token.line,
            token.col,
            format!("invalid address: '{name}' in '{}'", token.text),
        ));
    };
    Ok((SocketAddr::new(ip, addr.port()), is_quic))
}

/// The address (and optionally the port, or a port range on a `server` line) of a `source
/// <addr>[:<port>]` keyword (`srv_parse_source`, `str2sa_range` with `PA_O_PORT_RANGE` on the
/// server line only, not set on a section line). The returned errors carry `HAProxy`'s text
/// but not the `'source <arg>' :` prefix and not the trailing period a server line adds —
/// `parse_source_arg` in `server.rs` formats those.
pub(crate) fn parse_source_addr(token: &Token, allow_range: bool) -> Result<ServerSource, ConfigError> {
    let full = &token.text;
    // The port separator: the last `]` or `:`, never the first byte (`str2sa_range`).
    let mut separator: Option<(usize, char)> = None;
    for i in (1..full.len()).rev() {
        let ch = full.as_bytes()[i];
        if ch == b']' || ch == b':' {
            separator = Some((i, ch as char));
            break;
        }
    }
    let (host, port_str) = match separator {
        Some((i, ':')) => (full[..i].to_owned(), full[i + 1..].to_owned()),
        // A `]` separator (bracketed address) or none: the whole string is the address.
        _ => (full.to_owned(), String::new()),
    };

    // The port: a single port, or a range (server line only).
    let (port, range_low, range_high): (u16, u16, u16) = if port_str.is_empty() {
        (0, 0, 0)
    } else if port_str.starts_with('-') || port_str.starts_with('+') {
        return Err(ConfigError::new(token.line, token.col, format!("port offset not permitted here in '{full}'")));
    } else if port_str.as_bytes()[0].is_ascii_digit() {
        if port_str.contains('-') {
            if !allow_range {
                return Err(ConfigError::new(token.line, token.col, format!("port range not permitted here in '{full}'")));
            }
            let (low_s, high_s) = port_str.split_once('-').unwrap();
            let low = parse_port_value(token, low_s, full)?;
            let high = parse_port_value(token, high_s, full)?;
            if low > high {
                return Err(ConfigError::new(token.line, token.col, format!("invalid port range '{port_str}'")));
            }
            (0, low, high)
        } else {
            let port = parse_port_value(token, &port_str, full)?;
            (port, 0, 0)
        }
    } else {
        return Err(ConfigError::new(token.line, token.col, format!(
            "invalid character '{}' in port number '{port_str}' in '{full}'",
            port_str.chars().next().unwrap()
        )));
    };

    // The host: a literal or a name resolved at load. `parse_check_addr_host` ends its
    // "invalid address" text with a period; strip it, the caller adds the level's period.
    let ip = match parse_check_addr_host(&host, 0, token.line, token.col, full) {
        Ok(ip) => ip,
        Err(e) => {
            let msg = e.message.trim_end_matches('.').to_string();
            return Err(ConfigError::new(token.line, token.col, msg));
        }
    };
    Ok(ServerSource { addr: ip, port, range_low, range_high })
}

/// One port of a `source` value: `strtol` into an `int` (the digits up to the first non-digit,
/// clamped), then the range check — `70000` and the like are an "invalid port", and a
/// non-digit is an "invalid character", as `str2sa_range` reports.
fn parse_port_value(token: &Token, port_str: &str, full: &str) -> Result<u16, ConfigError> {
    let mut n: i64 = 0;
    for c in port_str.chars() {
        if let Some(d) = c.to_digit(10) {
            n = n.saturating_mul(10).saturating_add(d as i64);
        } else {
            return Err(ConfigError::new(token.line, token.col, format!(
                "invalid character '{c}' in port number '{port_str}' in '{full}'",
            )));
        }
    }
    if (0..=65535).contains(&n) {
        Ok(n as u16)
    } else {
        Err(ConfigError::new(token.line, token.col, format!("invalid port '{port_str}'")))
    }
}

/// The family's zero address: `0.0.0.0` for IPv4, `::` for IPv6.
fn family_zero(family: u8) -> IpAddr {
    match family {
        4 => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        _ => IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED),
    }
}

/// On the dynamic `add server` path, enforce the address family chosen by the `tcp4@`/
/// `tcp6@`/`ipv4@`/`ipv6@` prefix, as HAProxy's `str2sa_range` does. When the prefix names a
/// family and the address is not a literal of that family (a name, or a literal of the other
/// family), HAProxy does not resolve it (there are no `resolvers` on this path): the text is
/// kept as the server's FQDN and the address becomes the family's zero (`0.0.0.0` for `tcp4@`,
/// `::` for `tcp6@`). The configuration `server` lines resolve their names at start and already
/// follow the family, so they pass `dynamic = false` and are unchanged.
fn enforce_dynamic_family(
    dynamic: bool,
    ip: IpAddr,
    name: &mut Option<String>,
    family: Option<u8>,
) -> IpAddr {
    if !dynamic {
        return ip;
    }
    let Some(f) = family else {
        return ip;
    };
    // A name (`host_ip` returned the zero placeholder and set `name`): keep the name as the
    // FQDN and use the family's zero address.
    if name.is_some() {
        return family_zero(f);
    }
    // A literal: keep it when it matches the family, otherwise the family's zero address and
    // the literal's text as the FQDN.
    match (f, ip) {
        (4, IpAddr::V4(_)) | (6, IpAddr::V6(_)) => ip,
        _ => {
            *name = Some(ip.to_string());
            family_zero(f)
        }
    }
}

/// `localhost` is a name like any other on a server line (libc gives `::1` first on most
/// hosts, A.t1f); elsewhere it is still `127.0.0.1`.
fn host_ip(s: &str, allow_name: bool, name: &mut Option<String>, line: usize, col: usize) -> Result<IpAddr, ConfigError> {
    let t = s.trim();
    if allow_name && !t.is_empty() && t != "*" && t != "0" && t.parse::<IpAddr>().is_err() {
        *name = Some(t.to_string());
        return Ok(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
    }
    parse_ip(s, line, col)
}

/// The port part of a `+offset` / `-offset` address, `str2sa_range` with `PA_O_PORT_OFS`.
/// `part` starts with the sign; `num` is the rest, exactly as `strtol` would see it.
/// There is no range check: `strtol` takes any number, `+` or `-` alone is offset 0, and
/// the value is cut to 32 bits like HAProxy's `int` (`70000` stays, a bigger number wraps).
/// Without `allow_offset` (`bind`, `log`, `stats socket`, `nameserver`) HAProxy's message
/// is `port offset not permitted here in '<the whole address>'`.
fn parse_port_offset(
    part: &str,
    allow_offset: bool,
    full: &str,
    line: usize,
    col: usize,
) -> Result<i32, ConfigError> {
    let num = &part[1..];
    if !allow_offset {
        return Err(ConfigError::new(line, col, format!("port offset not permitted here in '{full}'")));
    }
    // `strtol(num, &endptr, 10)`: an optional sign, then decimal digits. The first sign is
    // `part[0]`; a second one in `num` flips it (HAProxy negates the `strtol` result for
    // `-N`, so `--N` is a positive offset). A token cannot carry blanks: the parser splits
    // on them before `parse_addr` sees the address.
    let mut i = 0;
    let mut neg = part.as_bytes()[0] == b'-';
    if i < num.len() && (num.as_bytes()[i] == b'+' || num.as_bytes()[i] == b'-') {
        neg ^= num.as_bytes()[i] == b'-';
        i += 1;
    }
    let start = i;
    while i < num.len() && num.as_bytes()[i].is_ascii_digit() {
        i += 1;
    }
    if i < num.len() {
        return Err(ConfigError::new(
            line,
            col,
            format!(
                "invalid character '{}' in port number '{}' in '{}'",
                num.as_bytes()[i] as char, num, full
            ),
        ));
    }
    let value: i64 = if i == start {
        0
    } else {
        num[start..i].bytes().fold(0i64, |n, b| n.saturating_mul(10).saturating_add(i64::from(b - b'0')))
    };
    let value = if neg { value.wrapping_neg() } else { value };
    Ok(value as i32)
}

#[allow(clippy::too_many_lines)]
fn parse_addr(
    token: &Token,
    default_port: Option<u16>,
    allow_name: bool,
    allow_offset: bool,
    dynamic: bool,
) -> Result<(SocketAddr, bool, Option<String>, i32, Option<u8>, bool, Option<Box<str>>), ConfigError> {
    let mut name = None;
    let expanded = expand_vars(token.text.as_str());

    // An address that was written as `${VAR}` and expanded to nothing is a deployment that
    // forgot to set the variable, not an address. HAProxy refuses it:
    //
    //     'bind' : '${NO_SUCH}' resolves to an empty address (environment variable missing?)
    //
    // Accepting it hands the operator a listener on an address they did not choose. Note
    // this is deliberately narrow: `${UNDEF}:8080` and `${UNDEF_A}:${UNDEF_B}` are accepted
    // by HAProxy and stay accepted here, because what survives the expansion still parses.
    if expanded.is_empty() && token.text.contains("${") {
        return Err(ConfigError::new(
            token.line,
            token.col,
            format!(
                "'{}' resolves to an empty address (environment variable missing?)",
                token.text
            ),
        ));
    }

    let mut s = expanded.as_str();

    let mut is_quic = false;
    let mut is_inet_quic = false;
    let mut family = None;
    let mut is_udp = false;
    if let Some(stripped) = s.strip_prefix("stream+") {
        s = stripped;
    } else if let Some(stripped) = s.strip_prefix("quic+") {
        s = stripped;
        is_quic = true;
    } else if let Some(stripped) = s.strip_prefix("quic4@") {
        s = stripped;
        is_quic = true;
        is_inet_quic = true;
    } else if let Some(stripped) = s.strip_prefix("quic6@") {
        s = stripped;
        is_quic = true;
        is_inet_quic = true;
    } else if let Some(stripped) = s.strip_prefix("tcp@") {
        s = stripped;
    } else if let Some(stripped) = s.strip_prefix("tcp4@") {
        s = stripped;
        family = Some(4);
    } else if let Some(stripped) = s.strip_prefix("tcp6@") {
        s = stripped;
        family = Some(6);
    } else if let Some(stripped) = s.strip_prefix("ip@") {
        s = stripped;
    } else if let Some(stripped) = s.strip_prefix("ipv4@") {
        s = stripped;
        family = Some(4);
    } else if let Some(stripped) = s.strip_prefix("ipv6@") {
        s = stripped;
        family = Some(6);
    } else if let Some(stripped) = s.strip_prefix("udp@") {
        s = stripped;
        is_udp = true;
    } else if let Some(stripped) = s.strip_prefix("udp4@") {
        s = stripped;
        is_udp = true;
        family = Some(4);
    } else if let Some(stripped) = s.strip_prefix("udp6@") {
        s = stripped;
        is_udp = true;
        family = Some(6);
    }

    let unsupported_prefixes = [
        "dgram+", "quic4+", "quic6+", "backend@", "ring@",
        "fd@", "uxdg@", "uxst@", "abns@", "abnsz@",
        "mptcp4@", "mptcp6@", "mptcp@",
        "sockpair@", "rhttp@",
    ];
    for prefix in unsupported_prefixes {
        if s.starts_with(prefix) {
            return Err(ConfigError::new(
                token.line,
                token.col,
                format!("address prefix '{prefix}' is not implemented"),
            ));
        }
    }

    // `unix@<path>` and a bare `/<path>` are `AF_UNIX` stream sockets (`str2sa_range`,
    // `src/tools.c`). The path is everything after the prefix; no port is taken from it.
    let unix = if let Some(path) = s.strip_prefix("unix@") {
        Some(path.to_string())
    } else if !is_inet_quic && s.starts_with('/') {
        Some(s.to_string())
    } else {
        None
    };
    if let Some(path) = unix {
        if is_quic {
            return Err(ConfigError::new(
                token.line,
                token.col,
                format!("'server' : unsupported stream protocol for datagram family 1 address '{s}'"),
            ));
        }
        if path.is_empty() {
            return Err(ConfigError::new(
                token.line,
                token.col,
                format!("'server' : empty unix socket path in '{s}'"),
            ));
        }
        if path.as_bytes().contains(&0) {
            return Err(ConfigError::new(
                token.line,
                token.col,
                format!("'server' : invalid NUL byte in socket path '{s}'"),
            ));
        }
        if path.len() > UNIX_BIND_MAX_PATH {
            return Err(ConfigError::new(
                token.line,
                token.col,
                format!("'server' : socket path '{s}' too long (max {UNIX_BIND_MAX_PATH})"),
            ));
        }
        return Ok((
            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
            is_quic,
            None,
            0,
            None,
            is_udp,
            Some(path.into_boxed_str()),
        ));
    }

    if s.starts_with('[') {
        if let Some(bracket_end) = s.find(']') {
            let ip_str = &s[1..bracket_end];
            let rest = &s[bracket_end + 1..];
            let (port, ofst) = if let Some(stripped) = rest.strip_prefix(':') {
                if stripped.is_empty() {
                    (default_port.unwrap_or(0), 0)
                } else if stripped.starts_with('+') || stripped.starts_with('-') {
                    (0, parse_port_offset(stripped, allow_offset, expanded.as_str(), token.line, token.col + bracket_end + 1)?)
                } else if stripped.contains('-') {
                    return Err(ConfigError::new(
                        token.line,
                        token.col + bracket_end + 1,
                        format!("port ranges like '{stripped}' are not implemented"),
                    ));
                } else {
                    (
                        stripped.parse::<u16>().map_err(|_| {
                            ConfigError::new(
                                token.line,
                                token.col + bracket_end + 1,
                                format!("invalid port '{stripped}' (must be 0..=65535)"),
                            )
                        })?,
                        0,
                    )
                }
            } else if let Some(port) = default_port {
                (port, 0)
            } else {
                return Err(ConfigError::new(
                    token.line,
                    token.col,
                    format!("missing port in address '{s}'"),
                ));
            };
            let ip = parse_ip(ip_str, token.line, token.col)?;
            let ip = enforce_dynamic_family(dynamic, ip, &mut name, family);
            return Ok((SocketAddr::new(ip, port), is_quic, name, ofst, family, is_udp, None));
        }
    }

    if let Some(colon_pos) = s.rfind(':') {
        let (host_part, port_part_with_colon) = s.split_at(colon_pos);
        let port_part = &port_part_with_colon[1..];

        let (port, ofst): (u16, i32) = if port_part.is_empty() {
            (default_port.unwrap_or(0), 0)
        } else if port_part.starts_with('+') || port_part.starts_with('-') {
            (0, parse_port_offset(port_part, allow_offset, expanded.as_str(), token.line, token.col + colon_pos + 1)?)
        } else if port_part.contains('-') {
            return Err(ConfigError::new(
                token.line,
                token.col + colon_pos + 1,
                format!("port ranges like '{port_part}' are not implemented"),
            ));
        } else {
            (
                port_part.parse().map_err(|_| {
                    ConfigError::new(
                        token.line,
                        token.col + colon_pos + 1,
                        format!("invalid port '{port_part}' (must be 0..=65535)"),
                    )
                })?,
                0,
            )
        };
        let ip = host_ip(host_part, allow_name, &mut name, token.line, token.col)?;
        let ip = enforce_dynamic_family(dynamic, ip, &mut name, family);
        Ok((SocketAddr::new(ip, port), is_quic, name, ofst, family, is_udp, None))
    } else if let Some(port) = default_port {
        let ip = host_ip(s, allow_name, &mut name, token.line, token.col)?;
        let ip = enforce_dynamic_family(dynamic, ip, &mut name, family);
        Ok((SocketAddr::new(ip, port), is_quic, name, 0, family, is_udp, None))
    } else if s.is_empty() {
        let ip = parse_ip(s, token.line, token.col)?;
        let ip = enforce_dynamic_family(dynamic, ip, &mut name, family);
        Ok((SocketAddr::new(ip, 0), is_quic, name, 0, family, is_udp, None))
    } else {
        Err(ConfigError::new(
            token.line,
            token.col,
            format!("missing port in address '{s}'"),
        ))
    }
}

/// The argument of the `addr` server keyword (`srv_parse_addr`, `src/check.c`):
/// `str2sa_range` with `PA_O_RESOLVE | PA_O_PORT_OK | PA_O_STREAM | PA_O_CONNECT`. A host
/// name is resolved at once, a single port may follow the address (a range or offset is
/// refused) and is kept with it, and only stream addresses one can `connect()` to are
/// accepted (no `udp@`, no `fd@`). What Alcyon cannot use at run time (unix and
/// abstract sockets) is refused here, where `HAProxy` would accept it.
///
/// Returns the address and the port that was in the argument (`0` when there was none).
/// The error carries only the inner message; the caller adds its `'addr' : ` prefix.
#[allow(clippy::too_many_lines)]
pub(crate) fn parse_check_addr_kw(token: &Token) -> Result<(IpAddr, u16), ConfigError> {
    let line = token.line;
    let col = token.col;
    let full = token.text.as_str();
    let expanded = expand_vars(full);
    if expanded.is_empty() {
        // A non-empty argument only becomes empty when a variable expands to nothing.
        return Err(ConfigError::new(
            line,
            col,
            format!("'{full}' resolves to an empty address (environment variable missing?)"),
        ));
    }

    let mut s = expanded.as_str();
    // What the prefix forced: datagram (refused below) and the address family an
    // `ipv4@`/`ipv6@` forces (0 when none). `HAProxy`'s `str2sa_range` reads more
    // prefixes than this, but these are all a check address needs: a unix or abstract_bind
    // socket (Alcyon cannot run a check against one), a file descriptor and a datagram
    // (never acceptable here), and the family a prefix forces.
    let mut dgram = false;
    let mut family: u8 = 0;

    // `uxdg@` is a unix datagram socket: `str2sa_range` marks it `SOCK_DGRAM`, which a
    // check address never accepts, so it is refused before the unix sockets below.
    if s.starts_with("uxdg@") {
        dgram = true;
        s = &s["uxdg@".len()..];
    }

    // The unix and abstract sockets: `HAProxy` accepts them but Alcyon cannot connect a
    // check to one, so they are refused. A bare path is a unix socket to `HAProxy`,
    // whatever follows it (even an `@`).
    let unix_prefix: Option<&'static str> = if s.starts_with("unix@") {
        Some("unix@")
    } else if s.starts_with("uxst@") {
        Some("uxst@")
    } else if s.starts_with("abns@") {
        Some("abns@")
    } else if s.starts_with("abnsz@") {
        Some("abnsz@")
    } else if s.starts_with('/') {
        Some("unix@")
    } else {
        None
    };
    if let Some(pfx) = unix_prefix {
        return Err(ConfigError::new(
            line,
            col,
            if dgram {
                // `ctrl_type` is `SOCK_DGRAM` and `PA_O_DGRAM` was not requested.
                format!("dgram-type address not acceptable in '{expanded}'.")
            } else {
                // Alcyon cannot connect a check to a unix or abstract socket.
                format!(
                    "address prefix '{pfx}' is not implemented in Alcyon for 'addr' in '{expanded}'."
                )
            },
        ));
    }
    // `PA_O_SOCKET_FD` is not set: a file descriptor is never acceptable here.
    if s.starts_with("fd@") {
        return Err(ConfigError::new(
            line,
            col,
            format!("a file descriptor is not acceptable here in '{expanded}'."),
        ));
    }
    // The family prefixes that matter for a check address: `udp@` is a datagram (refused
    // below), `ipv4@`/`ipv6@` force the family. Any other `something@` is not a prefix:
    // the whole argument stays an address to parse (and to refuse as one, e.g. a host
    // name that carries an `@` cannot resolve).
    if let Some(rest) = s.strip_prefix("udp@") {
        s = rest;
        dgram = true;
    } else if let Some(rest) = s.strip_prefix("ipv4@") {
        s = rest;
        family = 4;
    } else if let Some(rest) = s.strip_prefix("ipv6@") {
        s = rest;
        family = 6;
    } else if let Some(rest) = s.strip_prefix("tcp4@") {
        s = rest;
        family = 4;
    } else if let Some(rest) = s.strip_prefix("tcp6@") {
        s = rest;
        family = 6;
    } else if s.starts_with("tcp@") || s.starts_with("ip@") {
        // `tcp@`/`ip@` only select the stream protocol, not the family.
        s = if s.starts_with("tcp@") {
            &s["tcp@".len()..]
        } else {
            &s["ip@".len()..]
        };
    }

    // `str2sa_range` searches for the port separator backwards: the last `]` or `:`,
    // never looking at the first byte (`chr > str2`) but checking it when the scan
    // found nothing.
    let mut separator: Option<(usize, char)> = None;
    for i in (1..s.len()).rev() {
        let ch = s.as_bytes()[i];
        if ch == b']' || ch == b':' {
            separator = Some((i, ch as char));
            break;
        }
    }
    if separator.is_none() && !s.is_empty() && s.as_bytes()[0] == b':' {
        separator = Some((0, ':'));
    }
    let (host, port_str) = match separator {
        Some((i, ':')) => (s[..i].to_owned(), s[i + 1..].to_owned()),
        // A `]` separator (bracketed address) or none: the whole string is the address.
        _ => (s.to_owned(), String::new()),
    };

    // The port, with `str2sa_range`'s messages (the last `'%'s` is the original argument).
    let port: u16 = if port_str.is_empty() {
        0
    } else if port_str.starts_with('-') || port_str.starts_with('+') {
        return Err(ConfigError::new(
            line,
            col,
            format!("port offset not permitted here in '{full}'."),
        ));
    } else if port_str.as_bytes()[0].is_ascii_digit() {
        if port_str.contains('-') {
            return Err(ConfigError::new(
                line,
                col,
                format!("port range not permitted here in '{full}'."),
            ));
        }
        // `strtol` into an `int`: the digits up to the first non-digit are the number
        // (a leftover is an "invalid character"), clamped at `LONG_MAX` on overflow, and
        // truncated to 32 bits before the range check -- so `4294967296` is port 0, as
        // `HAProxy`'s. `70000` and the like are an "invalid port".
        match port_str.parse::<i64>() {
            Ok(n) => {
                let t = n as i32;
                if (0..=65535).contains(&t) {
                    t as u16
                } else {
                    return Err(ConfigError::new(
                        line,
                        col,
                        format!("invalid port '{port_str}'."),
                    ));
                }
            }
            Err(_) => {
                // `i64` overflow: C's `strtol` clamps at `LONG_MAX` (its low 32 bits are
                // 2147483647, out of range) -- but a non-digit still wins the message.
                match port_str.find(|c: char| !c.is_ascii_digit()) {
                    None => return Err(ConfigError::new(
                        line,
                        col,
                        format!("invalid port '{port_str}'."),
                    )),
                    Some(j) => {
                        return Err(ConfigError::new(
                            line,
                            col,
                            format!(
                                "invalid character '{}' in port number '{port_str}' in '{full}'.",
                                port_str[j..].chars().next().unwrap()
                            ),
                        ))
                    }
                }
            }
        }
    } else {
        return Err(ConfigError::new(
            line,
            col,
            format!(
                "invalid character '{}' in port number '{port_str}' in '{full}'.",
                port_str.chars().next().unwrap()
            ),
        ));
    };

    // The address, the way `str2ip2` reads it: brackets first, then the family-ordered
    // literals, then a resolution of the host name.
    let ip = parse_check_addr_host(&host, family, line, col, full)?;
    if dgram {
        // `ctrl_type` is `SOCK_DGRAM` and `PA_O_DGRAM` was not requested.
        return Err(ConfigError::new(
            line,
            col,
            format!("dgram-type address not acceptable in '{full}'."),
        ));
    }
    Ok((ip, port))
}

/// The address part of the `addr` argument: a bracketed or bare literal, `::` and the
/// any-addresses, or a host name resolved at load. `family` is the one forced by an
/// `ipv4@`/`ipv6@` (or `tcp4@`/...) prefix, 0 when none.
fn parse_check_addr_host(
    host: &str,
    family: u8,
    line: usize,
    col: usize,
    full: &str,
) -> Result<IpAddr, ConfigError> {
    let err = |m: String| ConfigError::new(line, col, m);
    let mut h = host;
    if h.starts_with('[') {
        // `str2ip2`: a bracketed address is at least `[::]`, at most 40 bytes, and must
        // close its bracket; a bracket that does not close is refused, not resolved.
        let len = h.len();
        if len < 4 || len >= 48 || !h.ends_with(']') {
            return Err(err(format!("invalid address: '{h}' in '{full}'.")));
        }
        h = &h[1..len - 1];
    }
    // `str2ip2`: `::` is the any address only when the family is not forced to IPv4.
    if h == "::" && family != 4 {
        return Ok(IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED));
    }
    // Empty and `*` are the any address, and an unspecified family always takes the
    // IPv4 one, whatever the prefix forced.
    if h.is_empty() || h == "*" {
        return Ok(if family == 6 {
            IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED)
        } else {
            IpAddr::V4(Ipv4Addr::UNSPECIFIED)
        });
    }
    let fam_ok = |ip: &IpAddr| match (family, ip) {
        (0, _) => true,
        (4, IpAddr::V4(_)) => true,
        (6, IpAddr::V6(_)) => true,
        _ => false,
    };
    if let Ok(ip) = h.parse::<IpAddr>() {
        if fam_ok(&ip) {
            return Ok(ip);
        }
    }
    // A host name, resolved now (`PA_O_RESOLVE`), in the forced family when there is one.
    use std::net::ToSocketAddrs;
    if valid_hostname(h) {
        if let Ok(addrs) = (h, 0).to_socket_addrs() {
            if let Some(ip) = addrs.map(|a| a.ip()).find(|ip| fam_ok(ip)) {
                return Ok(ip);
            }
        }
    }
    // The first quote is the host part as `str2sa_range` sees it: brackets kept.
    Err(err(format!("invalid address: '{host}' in '{full}'.")))
}

pub(crate) fn parse_ip(s: &str, line: usize, col: usize) -> Result<IpAddr, ConfigError> {
    let s = s.trim();
    if s.is_empty() || s == "*" || s == "0" {
        return Ok(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
    }
    if s.eq_ignore_ascii_case("localhost") {
        return Ok(IpAddr::V4(Ipv4Addr::LOCALHOST));
    }
    s.parse::<IpAddr>()
        .map_err(|_| ConfigError::new(line, col, format!("invalid IP address '{s}'")))
}


/// `resolv_hostname_validation`: at most 255 characters, labels of at most 63 letters,
/// digits, `-` and `_`.
fn valid_hostname(name: &str) -> bool {
    name.len() <= 255
        && name.split('.').all(|l| l.len() <= 63 && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'))
}

/// `str2ip2(name, .., 1)`: the first address `getaddrinfo` gives for a valid host name
/// (`srv_set_addr_via_libc`). Called while the configuration loads, never after.
pub(crate) fn libc_resolve(name: &str) -> Option<IpAddr> {
    libc_resolve_family(name, None)
}

/// [`libc_resolve`] limited to one family (`4` or `6`), as `str2ip2` asks `getaddrinfo` for
/// the family a `tcp4@`/`tcp6@` prefix set; `None` takes the first answer of any family.
pub(crate) fn libc_resolve_family(name: &str, family: Option<u8>) -> Option<IpAddr> {
    use std::net::ToSocketAddrs;
    if !valid_hostname(name) {
        return None;
    }
    let wanted = |ip: &IpAddr| match family {
        Some(4) => ip.is_ipv4(),
        Some(6) => ip.is_ipv6(),
        _ => true,
    };
    (name, 0).to_socket_addrs().ok()?.map(|a| a.ip()).find(wanted)
}

/// `resolv_str_to_dn_label` fails on an empty label (`a..b`, `.a`); a final dot is allowed.
pub(crate) fn dn_label_ok(name: &str) -> bool {
    let name = name.strip_suffix('.').unwrap_or(name);
    !name.is_empty() && name.split('.').all(|l| !l.is_empty())
}
