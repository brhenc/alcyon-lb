// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from HAProxy src/cfgparse-peers.c and src/cfgparse.c.
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! The `peers` section, and which of them a `stick-table ... peers` finds.

use super::address::{libc_resolve_family, parse_bind_addr, parse_server_addr};
use super::warn;
use crate::ast::global::WarnStyle;
use crate::ast::{BackendSection, FrontendSection, ListenSection, Peer, PeersSection, SectionTable, StickTableConfigAst};
use crate::error::ConfigError;
use crate::lexer::Token;
use std::net::SocketAddr;

/// A `peers` section as it is being read.
#[derive(Debug)]
pub(crate) struct Reading {
    name: String,
    line: usize,
    /// What this process is called.
    local: String,
    /// Where the local peer listens, and the line that says so.
    listen: Option<(SocketAddr, usize)>,
    /// The line that names the local peer.
    named: Option<usize>,
    remotes: Vec<Peer>,
    tables: Vec<SectionTable>,
    /// `shards`, and the `shard` of the local peer.
    parts: i32,
    local_part: i32,
    /// The last `shards` of the file, which a `shard` is compared with as it is read.
    last_parts: i32,
    /// `bind` and `peer` lines exclude each other.
    bind_line: bool,
    peer_line: bool,
    disabled: bool,
    /// It has a line, so that `HAProxy` made a proxy for it.
    begun: bool,
}

fn err(tok: &Token, msg: impl Into<String>) -> ConfigError {
    ConfigError::new(tok.line, tok.col, msg)
}

/// As [`err`], for a message with `{file}` in it.
fn naming_file(tok: &Token, msg: &str) -> ConfigError {
    ConfigError::alerts(vec![(tok.line, format!("config : parsing {{at}} : {msg}"))])
}

/// The text of `tokens[i]`, empty when there is none.
fn arg(tokens: &[Token], i: usize) -> &str {
    tokens.get(i).map_or("", |t| t.text.as_str())
}

pub(crate) fn parse_header(tokens: &[Token], kw: &Token, done: &[Reading]) -> Result<Reading, ConfigError> {
    let name = arg(tokens, 1);
    if name.is_empty() {
        return Err(err(kw, "missing name for peers section."));
    }
    if let Some(extra) = tokens.get(2) {
        return Err(err(extra, format!("'peers' cannot handle unexpected argument '{}'.", extra.text)));
    }
    if let Some(c) = name.chars().find(|c| !(c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | ':'))) {
        return Err(err(kw, format!("character '{c}' is not permitted in 'peers' name '{name}'.")));
    }
    if let Some(first) = done.iter().find(|p| p.name == name) {
        return Err(ConfigError::alerts(vec![(
            kw.line,
            format!("Parsing {{at}}: peers section '{name}' has the same name as another peers section declared at {{file}}:{}.", first.line),
        )]));
    }
    Ok(Reading {
        name: name.to_string(),
        line: kw.line,
        local: crate::local_peer::name(),
        listen: None,
        named: None,
        remotes: Vec::new(),
        tables: Vec::new(),
        parts: 0,
        local_part: 0,
        last_parts: done.last().map_or(0, |p| p.last_parts),
        bind_line: false,
        peer_line: false,
        disabled: false,
        begun: false,
    })
}

pub(crate) fn parse_directive(p: &mut Reading, tokens: &[Token], kw: &Token) -> Result<(), ConfigError> {
    match kw.text.as_str() {
        "bind" => p.bind(tokens, kw)?,
        "peer" | "server" => p.peer(tokens, kw)?,
        "table" => p.table(tokens, kw)?,
        "shards" => {
            p.parts = parts(tokens, kw)?;
            p.last_parts = p.parts;
            return Ok(());
        }
        "disabled" | "enabled" => {
            p.disabled = kw.text == "disabled";
            return Ok(());
        }
        "default-bind" | "default-server" | "log" => {
            return Err(err(kw, format!("'{}' in a 'peers' section is not supported by Alcyon (see docs/differences.md)", kw.text)));
        }
        other => return Err(err(kw, format!("unknown keyword '{other}' in 'peers' section"))),
    }
    p.begun = true;
    Ok(())
}

/// As `strtol`: the number a word begins with, 0 without one, and what is after it.
fn number(word: &str) -> (i32, &str) {
    let text = word.trim_start();
    let sign = usize::from(text.starts_with(['-', '+']));
    let end = text[sign..].find(|c: char| !c.is_ascii_digit()).map_or(text.len(), |n| n + sign);
    text[..end].parse().map_or((0, word), |n| (n, &text[end..]))
}

fn parts(tokens: &[Token], kw: &Token) -> Result<i32, ConfigError> {
    let word = arg(tokens, 1);
    if word.is_empty() {
        return Err(err(kw, "'shards' : missing value"));
    }
    match number(word) {
        (n, "") if n > 0 => Ok(n),
        (_, "") => Err(err(kw, "'shards' : expects a strictly positive integer argument")),
        _ => Err(err(kw, format!("'shards' : expects an integer argument, found '{word}'"))),
    }
}

impl Reading {
    fn table(&mut self, tokens: &[Token], kw: &Token) -> Result<(), ConfigError> {
        let short = arg(tokens, 1);
        let name = format!("{}/{short}", self.name);
        if let Some(first) = self.tables.iter().find(|t| t.name == name) {
            return Err(naming_file(kw, &format!("stick-table name '{short}' conflicts with table declared in peers '{}' at {{file}}:{}.", self.name, first.line)));
        }
        let mut table = None;
        super::stick::parse_stick_table(&mut table, tokens, kw)?;
        self.tables.extend(table.map(|table| SectionTable {
            name,
            prefix: self.name.len(),
            line: kw.line,
            table: StickTableConfigAst { peers: Some(self.name.clone()), ..table },
        }));
        Ok(())
    }

    fn bind(&mut self, tokens: &[Token], kw: &Token) -> Result<(), ConfigError> {
        if self.peer_line {
            return Err(err(kw, "mixing \"peer\" and \"bind\" line is forbidden"));
        }
        // Without an address `HAProxy` binds nothing, and complains of the section later.
        let Some(addr) = tokens.get(1).filter(|t| !t.text.is_empty()) else { return Ok(()) };
        if let Some((_, first)) = self.listen {
            return Err(naming_file(kw, &format!("One listener per \"peers\" section is authorized but another is already configured at [{{file}}:{first}].")));
        }
        self.listen = Some((listen_addr(addr, "bind")?, kw.line));
        self.bind_line = true;
        if let Some(extra) = tokens.get(2) {
            return Err(err(extra, format!("'bind {}' in section 'peers': '{}' is not supported by Alcyon in a 'peers' section (see docs/differences.md)", addr.text, extra.text)));
        }
        Ok(())
    }

    fn peer(&mut self, tokens: &[Token], kw: &Token) -> Result<(), ConfigError> {
        let (word, name) = (kw.text.as_str(), arg(tokens, 1));
        let is_peer = word == "peer";
        let local = name == self.local;
        if is_peer {
            if self.bind_line {
                return Err(err(kw, "mixing \"peer\" and \"bind\" line is forbidden"));
            }
            self.peer_line = true;
        }
        if let Some(first) = self.named.filter(|_| local) {
            return Err(naming_file(kw, &format!("'{word} {name}' : local peer name already referenced at {{file}}:{first}. {name}")));
        }
        let who = format!("server {}/{name}", self.local);
        // The local peer of a `server` line listens where `bind` says.
        let mut params = 2;
        if is_peer || !local {
            let Some(addr) = tokens.get(2).filter(|t| !t.text.is_empty() && !name.is_empty()) else {
                if is_peer {
                    warn::push(kw.line, WarnStyle::Spaced, &format!("'{word} {name}' : ignoring invalid peer definition (missing address:port)"));
                }
                return Ok(());
            };
            params = 3;
            if local {
                self.listen = Some((listen_addr(addr, &format!("peer {name}"))?, kw.line));
            } else {
                if let Some(first) = self.remotes.iter().find(|p| p.name == name) {
                    return Err(err(kw, format!("'{who}' : another server named '{name}' was already defined at line {}, please use a distinct name.", first.line)));
                }
                self.remotes.push(Peer { name: name.to_string(), addr: remote_addr(addr, &who)?, line: kw.line, part: 0 });
            }
        }
        if local {
            self.named = Some(kw.line);
        }
        let mut ignored = false;
        let mut part = 0;
        while let Some(t) = tokens.get(params) {
            let mut no_effect = true;
            params += match t.text.as_str() {
                "shard" => {
                    part = number(arg(tokens, params + 1)).0;
                    no_effect = part == 0;
                    2
                }
                "check" | "agent-check" => {
                    no_effect = false;
                    ignored = true;
                    1
                }
                // `HAProxy` takes these too, and its peers use none of them.
                "backup" | "disabled" | "enabled" => 1,
                "inter" | "fastinter" | "downinter" | "rise" | "fall" | "weight" | "maxconn" if tokens.len() > params + 1 => 2,
                other => return Err(err(t, format!("'{who}' : '{other}' is not supported by Alcyon for a peer (see docs/differences.md)"))),
            };
            if no_effect {
                warn::push(kw.line, WarnStyle::Spaced, &format!("'{word} {name}' : '{}' has no effect on a peer.", t.text));
            }
        }
        if self.last_parts > 0 && part > self.last_parts {
            warn::push(kw.line, WarnStyle::Spaced, &format!("'{word} {name}' : {part} peer shard greater value than {} shards value is ignored.", self.last_parts));
            part = 0;
        }
        if local {
            self.local_part = part;
        } else if let Some(p) = self.remotes.last_mut() {
            p.part = part;
        }
        if ignored {
            warn::push(kw.line, WarnStyle::Spaced, &format!("'{word} {name}' : init_addr, resolvers, check and agent are ignored for peers."));
        }
        Ok(())
    }
}

/// Where the local peer listens: one address, one port.
fn listen_addr(tok: &Token, label: &str) -> Result<SocketAddr, ConfigError> {
    let all = parse_bind_addr(tok, "", label)?;
    match all.as_slice() {
        [one] if one.port_end.is_none() => {
            if one.quic || one.unix.is_some() || one.abstract_bind.is_some() {
                return Err(err(tok, format!("'{label}' : only a TCP address is supported by Alcyon in a 'peers' section (see docs/differences.md)")));
            }
            Ok(one.addr)
        }
        _ => Err(err(tok, "Only one listener per \"peers\" section is authorized. Multiple listening addresses or port range are not supported.")),
    }
}

/// Where a remote peer is: a name is looked up once, now.
fn remote_addr(tok: &Token, who: &str) -> Result<SocketAddr, ConfigError> {
    let at = |e: ConfigError| err(tok, format!("'{who}' : {}", e.message));
    let (mut addr, quic, name, offset, family, udp, unix) = parse_server_addr(tok, Some(0), false).map_err(at)?;
    if quic || udp || unix.is_some() {
        return Err(err(tok, format!("'{who}' : only a TCP address is supported by Alcyon for a peer (see docs/differences.md)")));
    }
    if addr.port() == 0 || offset != 0 {
        return Err(err(tok, format!("'{who}' : missing port specification in '{}'", tok.text)));
    }
    if let Some(name) = name {
        let Some(ip) = libc_resolve_family(&name, family) else {
            return Err(err(tok, format!("'{who}' : invalid address: '{name}' in '{}'", tok.text)));
        };
        addr.set_ip(ip);
    }
    Ok(addr)
}

/// The tables of the sections, in the order written.
pub(crate) fn take_tables(sections: &mut [Reading]) -> Vec<SectionTable> {
    sections.iter_mut().flat_map(|s| std::mem::take(&mut s.tables)).collect()
}

/// What is left once everything is read: a table's `peers` names a section, and a section
/// without a local peer, or disabled, is dropped with the references to it.
pub(crate) fn finish(
    sections: Vec<Reading>,
    listens: &mut [ListenSection],
    frontends: &mut [FrontendSection],
    backends: &mut [BackendSection],
    section_tables: &mut [SectionTable],
) -> Result<Vec<PeersSection>, ConfigError> {
    let mut alerts = Vec::new();
    let mut tables: Vec<(&str, bool, &mut StickTableConfigAst)> = Vec::new();
    tables.extend(listens.iter_mut().filter_map(|p| Some((p.name.as_str(), p.disabled, p.stick_table.as_mut()?))));
    tables.extend(frontends.iter_mut().filter_map(|p| Some((p.name.as_str(), p.disabled, p.stick_table.as_mut()?))));
    tables.extend(backends.iter_mut().filter_map(|p| Some((p.name.as_str(), p.disabled, p.stick_table.as_mut()?))));
    for (proxy, disabled, table) in &mut tables {
        let Some(name) = table.peers.clone() else { continue };
        let section = sections.iter().find(|s| s.name == name);
        match section {
            _ if *disabled => table.peers = None,
            None => alerts.push((0, format!("Proxy '{proxy}': unable to find sync peers '{name}'."))),
            Some(s) if s.disabled => table.peers = None,
            Some(s) if !s.begun => {
                alerts.push((0, format!("Proxy '{proxy}': unable to find local peer '{}' in peers section '{name}'.", s.local)));
            }
            Some(s) if s.named.is_none() => table.peers = None,
            Some(_) => {}
        }
    }
    for t in section_tables {
        // Whatever is wrong with the section was said of it, or is said below.
        let works = |s: &Reading| !s.disabled && s.named.is_some() && Some(&s.name) == t.table.peers.as_ref();
        if !sections.iter().any(works) {
            t.table.peers = None;
        }
    }
    let mut out = Vec::new();
    // `HAProxy` goes through them from the last one to the first.
    for s in sections.into_iter().rev().filter(|s| !s.disabled) {
        if s.named.is_none() {
            // After those of the lines.
            warn::push(usize::MAX, WarnStyle::Bare, &format!("Removing incomplete section 'peers {}' (no peer named '{}').", s.name, s.local));
        } else if let Some((listen, _)) = s.listen {
            let mut remotes = s.remotes;
            let warn = |name: &str, why: &str| {
                warn::push(usize::MAX, WarnStyle::Bare, &format!("Peers section '{}': shard ignored for '{name}' local peer{why}", s.name));
            };
            if s.local_part != 0 {
                warn(&s.local, "");
            }
            for p in remotes.iter_mut().filter(|p| p.part > s.parts) {
                warn(&p.name, &format!(" because {} shard value is greater than the section number of shards ({})", p.part, s.parts));
                p.part = 0;
            }
            out.push(PeersSection { name: s.name, line: s.line, local: s.local, listen, remotes, parts: s.parts });
        } else {
            alerts.push((0, format!("Incomplete section 'peers {}' (missing listen/bind information for local peer named '{}').", s.name, s.local)));
        }
    }
    if !alerts.is_empty() {
        return Err(ConfigError::alerts(alerts));
    }
    out.reverse();
    Ok(out)
}
