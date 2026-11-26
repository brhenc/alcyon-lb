// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

use super::*;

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
pub(crate) fn parse_bind_addr(token: &Token) -> Result<Vec<ParsedBindAddr>, ConfigError> {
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
        return Ok(vec![parse_bind_element(expanded.as_str(), token, true)?]);
    }
    let mut out = Vec::new();
    let mut rest = expanded.as_str();
    while !rest.is_empty() {
        let Some(comma) = rest.find(',') else {
            out.push(parse_bind_element(rest, token, false)?);
            break;
        };
        let (elem, tail) = rest.split_at(comma);
        out.push(parse_bind_element(elem, token, false)?);
        rest = &tail[1..];
    }
    Ok(out)
}

/// One element of the list: the prefixes and the unix path are per element, the inet part
/// through [`parse_bind_inet`]. `whole` is the element that is the entire token (the empty
/// case keeps the historical acceptance instead of the list's "empty address" refusal).
fn parse_bind_element(s0: &str, token: &Token, whole: bool) -> Result<ParsedBindAddr, ConfigError> {
    if s0.is_empty() {
        if whole {
            // `${UNDEF}` without braces and the like: what the single-address path kept.
            return Ok(ParsedBindAddr {
                addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
                quic: false,
                unix: None,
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

    if let Some(path) = s.strip_prefix("unix@").or_else(|| s.starts_with('/').then_some(s)) {
        if is_quic_proto {
            return Err(ConfigError::new(
                token.line,
                token.col,
                format!("'bind' : unsupported stream protocol for datagram family 1 address '{s0}'"),
            ));
        }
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
            port_end: None,
        });
    }

    parse_bind_inet(s0, token, is_quic_proto)
}

/// The inet part of one `bind` element: the `quic+`/`quic4@`/`quic6@` prefixes, the
/// `ipv4@`/`ipv6@` family prefixes (`str2sa_range` takes them on `bind` too), and the port
/// part with its `<port>-<end>` range (`PA_O_PORT_RANGE`). The single-port messages stay the
/// historical ones; the range and offset messages are `HAProxy`'s, measured.
fn parse_bind_inet(s0: &str, token: &Token, is_quic_proto: bool) -> Result<ParsedBindAddr, ConfigError> {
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
    }

    let unsupported_prefixes = [
        "dgram+", "quic4+", "quic6+", "backend@", "ring@",
        "fd@", "unix@", "uxdg@", "uxst@", "abns@", "abnsz@", "ip@",
        "tcp4@", "mptcp4@", "udp4@", "tcp6@", "mptcp6@", "udp6@",
        "tcp@", "mptcp@", "udp@", "sockpair@", "rhttp@",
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
                bind_port_part(port, s0, token.line, token.col + bracket_end + 1)?
            } else {
                return Err(ConfigError::new(
                    token.line,
                    token.col,
                    format!("missing port in address '{s}'"),
                ));
            };
            let ip = parse_ip(ip_str, token.line, token.col)?;
            family_ok(ip, &format!("[{ip_str}]"))?;
            return Ok(ParsedBindAddr { addr: SocketAddr::new(ip, port), quic, unix: None, port_end });
        }
    }

    if let Some(colon_pos) = s.rfind(':') {
        let (host_part, port_part_with_colon) = s.split_at(colon_pos);
        let port_part = &port_part_with_colon[1..];
        let (port, port_end) = bind_port_part(port_part, s0, token.line, token.col + colon_pos + 1)?;
        let ip = parse_ip(host_part, token.line, token.col)?;
        family_ok(ip, host_part)?;
        return Ok(ParsedBindAddr { addr: SocketAddr::new(ip, port), quic, unix: None, port_end });
    }
    if s.is_empty() {
        Ok(ParsedBindAddr {
            addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
            quic,
            unix: None,
            port_end: None,
        })
    } else {
        Err(ConfigError::new(
            token.line,
            token.col,
            format!("missing port in address '{s}'"),
        ))
    }
}

/// The port part of an inet `bind` element: a single port (the historical syntax and
/// messages) or a `<port>-<end>` range. `elem` is the whole element, as `HAProxy` quotes it
/// in the range and offset errors; both range ports must be in 1..=65535 with `end >= port`
/// (`str2sa_range`, `PA_O_PORT_RANGE`), and a leading `+`/`-` is an offset, which `bind` does
/// not permit (`PA_O_PORT_OFS` unset there).
fn bind_port_part(port: &str, elem: &str, line: usize, col: usize) -> Result<(u16, Option<u16>), ConfigError> {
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
        let lo = range_port(lo, elem, line, col)?;
        let hi = range_port(&hi[1..], elem, line, col)?;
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
    Ok((port, None))
}

/// One port of a range: digits only, then 1..=65535, as `strtol` in `str2sa_range` enforces.
/// `27621-` leaves the high part empty, which is `0` here and refused with the empty text.
fn range_port(part: &str, elem: &str, line: usize, col: usize) -> Result<u32, ConfigError> {
    if let Some(b) = part.bytes().find(|b| !b.is_ascii_digit()) {
        return Err(ConfigError::new(
            line,
            col,
            format!("'bind' : invalid character '{}' in port number '{}' in '{elem}'", b as char, part),
        ));
    }
    let v: u32 = if part.is_empty() { 0 } else { part.parse().unwrap_or(u32::MAX) };
    if v < 1 || v > 65535 {
        return Err(ConfigError::new(line, col, format!("'bind' : invalid port '{part}'")));
    }
    Ok(v)
}

pub(crate) fn parse_socket_addr(token: &Token, default_port: Option<u16>) -> Result<(SocketAddr, bool), ConfigError> {
    parse_addr(token, default_port, false).map(|(a, q, _)| (a, q))
}

/// A `server` line's address: as [`parse_socket_addr`], and a host that is not an IP
/// address is a name (`str2sa_range` with `fqdn`), returned third with the unspecified
/// address in its place. It is resolved once the configuration is read
/// (`resolve_server_addrs`, `srv_init_addr` in `HAProxy`).
pub(crate) fn parse_server_addr(token: &Token, default_port: Option<u16>) -> Result<(SocketAddr, bool, Option<String>), ConfigError> {
    parse_addr(token, default_port, true)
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

#[allow(clippy::too_many_lines)]
fn parse_addr(token: &Token, default_port: Option<u16>, allow_name: bool) -> Result<(SocketAddr, bool, Option<String>), ConfigError> {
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
    }

    let unsupported_prefixes = [
        "dgram+", "quic4+", "quic6+", "backend@", "ring@",
        "fd@", "unix@", "uxdg@", "uxst@", "abns@", "abnsz@", "ip@", "ipv4@",
        "ipv6@", "tcp4@", "mptcp4@", "udp4@", "tcp6@", "mptcp6@", "udp6@",
        "tcp@", "mptcp@", "udp@", "sockpair@", "rhttp@",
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

    if !is_inet_quic && s.starts_with('/') {
        return Err(ConfigError::new(
            token.line,
            token.col,
            "address prefix 'unix@' is not implemented".to_string(),
        ));
    }

    if s.starts_with('[') {
        if let Some(bracket_end) = s.find(']') {
            let ip_str = &s[1..bracket_end];
            let rest = &s[bracket_end + 1..];
            let port = if let Some(stripped) = rest.strip_prefix(':') {
                if stripped.is_empty() {
                    default_port.unwrap_or(0)
                } else if stripped.starts_with('+') || stripped.starts_with('-') {
                    return Err(ConfigError::new(
                        token.line,
                        token.col + bracket_end + 1,
                        format!("port offsets like '{stripped}' are not implemented"),
                    ));
                } else if stripped.contains('-') {
                    return Err(ConfigError::new(
                        token.line,
                        token.col + bracket_end + 1,
                        format!("port ranges like '{stripped}' are not implemented"),
                    ));
                } else {
                    stripped.parse::<u16>().map_err(|_| {
                        ConfigError::new(
                            token.line,
                            token.col + bracket_end + 1,
                            format!("invalid port '{stripped}' (must be 0..=65535)"),
                        )
                    })?
                }
            } else if let Some(port) = default_port {
                port
            } else {
                return Err(ConfigError::new(
                    token.line,
                    token.col,
                    format!("missing port in address '{s}'"),
                ));
            };
            let ip = parse_ip(ip_str, token.line, token.col)?;
            return Ok((SocketAddr::new(ip, port), is_quic, name));
        }
    }

    if let Some(colon_pos) = s.rfind(':') {
        let (host_part, port_part_with_colon) = s.split_at(colon_pos);
        let port_part = &port_part_with_colon[1..];
        
        let port: u16 = if port_part.is_empty() {
            default_port.unwrap_or(0)
        } else if port_part.starts_with('+') || port_part.starts_with('-') {
            return Err(ConfigError::new(
                token.line,
                token.col + colon_pos + 1,
                format!("port offsets like '{port_part}' are not implemented"),
            ));
        } else if port_part.contains('-') {
            return Err(ConfigError::new(
                token.line,
                token.col + colon_pos + 1,
                format!("port ranges like '{port_part}' are not implemented"),
            ));
        } else {
            port_part.parse().map_err(|_| {
                ConfigError::new(
                    token.line,
                    token.col + colon_pos + 1,
                    format!("invalid port '{port_part}' (must be 0..=65535)"),
                )
            })?
        };
        let ip = host_ip(host_part, allow_name, &mut name, token.line, token.col)?;
        Ok((SocketAddr::new(ip, port), is_quic, name))
    } else if let Some(port) = default_port {
        let ip = host_ip(s, allow_name, &mut name, token.line, token.col)?;
        Ok((SocketAddr::new(ip, port), is_quic, name))
    } else if s.is_empty() {
        let ip = parse_ip(s, token.line, token.col)?;
        Ok((SocketAddr::new(ip, 0), is_quic, name))
    } else {
        Err(ConfigError::new(
            token.line,
            token.col,
            format!("missing port in address '{s}'"),
        ))
    }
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
    use std::net::ToSocketAddrs;
    if !valid_hostname(name) {
        return None;
    }
    (name, 0).to_socket_addrs().ok()?.next().map(|a| a.ip())
}

/// `resolv_str_to_dn_label` fails on an empty label (`a..b`, `.a`); a final dot is allowed.
pub(crate) fn dn_label_ok(name: &str) -> bool {
    let name = name.strip_suffix('.').unwrap_or(name);
    !name.is_empty() && name.split('.').all(|l| !l.is_empty())
}
