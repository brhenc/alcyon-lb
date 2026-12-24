// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from HAProxy src/cfgparse-peers.c and src/cfgparse.c.
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! The `peers` section, and which of them a `stick-table ... peers` finds.

use super::address::{libc_resolve_family, parse_bind_addr, parse_server_addr};
use super::bind_keywords::{is_bind_keyword, is_tls_keyword};
use super::server::{is_server_keyword, parse_default_server, parse_init_addr, parse_resolve_keyword, parse_server, ServerFrom};
use super::{logging, proxy, warn};
use crate::ast::global::WarnStyle;
use crate::ast::{
    BackendSection, BindConfig, GlobalSection, DefaultServerConfig, FrontendSection, ListenSection, InitAddrMethod, Mode, NoCa, Peer, PeerConnect, PeerTemplate, PeersSection, ResolveOpts, SectionTable, ServerExtras, ServerName, SocketTuning, SslVerify, StickTableConfigAst,
};
use crate::error::ConfigError;
use crate::lexer::Token;
use std::net::{IpAddr, SocketAddr};

/// What an address is replaced with for the parsers of a proxy's lines: the section reads it itself.
const NO_ADDRESS: &str = "127.0.0.1:1";
/// The options of a `bind` line that change something for the peers; and the refused ones.
const BIND_USED: &[&str] =
    &["accept-proxy", "backlog", "cc", "defer-accept", "interface", "mss", "tcp-md5sig", "tcp-ut", "tfo", "transparent", "v4v6", "v6only"];
const BIND_REFUSED: &[&str] = &["accept-proxy-v2", "accept-netscaler-cip"];
/// The same for a `server` line; `shard` is looked at first, and the last ones have a warning
/// of their own.
const SERVER_USED: &[&str] = &[
    "source", "cc", "tcp-md5sig", "tcp-ut", "tfo", "no-tfo", "check", "no-check", "agent-check", "no-agent-check", "init-addr", "resolvers", "send-proxy",
    // Of the TLS of a connection.
    "ssl", "no-ssl", "ca-file", "crl-file", "crt", "verify", "verifyhost", "sni", "alpn", "npn", "ciphers", "ciphersuites", "curves", "sigalgs", "client-sigalgs",
    "ssl-min-ver", "ssl-max-ver", "ssl-reuse", "no-ssl-reuse", "tls-tickets", "no-tls-tickets", "force-sslv3", "force-tlsv10", "force-tlsv11", "force-tlsv12",
    "force-tlsv13", "no-sslv3", "no-tlsv10", "no-tlsv11", "no-tlsv12", "no-tlsv13", "sslv3", "tlsv10", "tlsv11", "tlsv12", "tlsv13",
    "send-proxy-v2", "send-proxy-v2-ssl", "send-proxy-v2-ssl-cn", "no-send-proxy", "no-send-proxy-v2", "proxy-v2-options",
];
const SERVER_REFUSED: &[&str] = &["socks4"];
/// How an address is picked from an answer: for a peer with `resolvers`.
const RESOLVE: &[&str] = &["resolve-prefer", "resolve-net", "resolve-opts"];

/// The word for peers that DNS names, and how many of them a section may have: each is connected to
/// all others, and has a thread for each.
const TEMPLATE: &str = "peer-template";
const TEMPLATE_MAX: i32 = 64;

/// The name of a host, and the family its address is to be of (`4` or `6`).
type Name = (String, Option<u8>);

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
    template: Option<PeerTemplate>,
    tables: Vec<SectionTable>,
    /// `shards`, and the `shard` of the local peer.
    parts: i32,
    local_part: i32,
    local_connect: PeerConnect,
    /// The `server` lines with `ssl` that have no `ca-file`.
    no_ca: Vec<NoCa>,
    /// The last `shards` of the file, which a `shard` is compared with as it is read.
    last_parts: i32,
    /// The options of the `bind` and `default-bind` lines so far, and what they come to.
    bind_words: Vec<Token>,
    accept_proxy: bool,
    tls: Option<Box<BindConfig>>,
    sock: SocketTuning,
    /// The `default-server` lines so far, and their words.
    default_server: Option<DefaultServerConfig>,
    default_words: Vec<Token>,
    /// Those of [`RESOLVE`] on them, each with its line: of no use when no peer follows its name.
    default_resolve: Vec<(usize, String)>,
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
            format!("config : Parsing {{at}}: peers section '{name}' has the same name as another peers section declared at {{at:{}}}.", first.line),
        )]));
    }
    Ok(Reading {
        name: name.to_string(),
        line: kw.line,
        local: crate::local_peer::name(),
        listen: None,
        named: None,
        remotes: Vec::new(),
        template: None,
        tables: Vec::new(),
        parts: 0,
        local_part: 0,
        local_connect: PeerConnect::default(),
        no_ca: Vec::new(),
        last_parts: done.last().map_or(0, |p| p.last_parts),
        bind_words: Vec::new(),
        accept_proxy: false,
        tls: None,
        sock: SocketTuning::default(),
        default_server: None,
        default_words: Vec::new(),
        default_resolve: Vec::new(),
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
        TEMPLATE => p.template(tokens, kw)?,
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
        "default-bind" => p.bind_options(tokens, 1, kw)?,
        "default-server" => p.default_server(tokens, kw)?,
        "log" => {
            if arg(tokens, 1) != "global" && arg(tokens, 2).is_empty() {
                return Err(err(kw, "log : expects <address> and <facility> or global as arguments"));
            }
            logging::parse_log(&mut Vec::new(), tokens, kw)?;
            warn::push(kw.line, WarnStyle::Spaced, "'log' has no effect in a 'peers' section: nothing is logged there.");
        }
        "no" if arg(tokens, 1) == "log" => {}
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
        self.bind_options(tokens, 2, kw)
    }

    /// The options from `tokens[from]` on: `bind` and `default-bind` set those of the one listener.
    fn bind_options(&mut self, tokens: &[Token], from: usize, kw: &Token) -> Result<(), ConfigError> {
        let words = tokens.get(from..).unwrap_or_default();
        let who = format!("'{} {}'", kw.text, arg(tokens, 1));
        refuse(words, BIND_REFUSED)?;
        for t in words.iter().filter(|t| is_bind_keyword(&t.text) && !is_tls_keyword(&t.text) && !BIND_USED.contains(&t.text.as_str())) {
            warn::push(kw.line, WarnStyle::Spaced, &format!("{who} : '{}' has no effect in a 'peers' section.", t.text));
        }
        self.bind_words.extend_from_slice(words);
        let mut line = vec![kw.clone(), Token { text: NO_ADDRESS.to_string(), ..kw.clone() }];
        line.extend_from_slice(&self.bind_words);
        let binds = proxy::parse_bind(&line, kw, "peers", "").map_err(|mut e| {
            e.message = e.message.replace(&format!("'bind {NO_ADDRESS}'"), &who);
            e
        })?;
        for mut b in binds {
            self.accept_proxy = b.accept_proxy;
            self.tls = b.ssl.then(|| {
                // Its messages name the address of the section.
                if let Some((addr, line)) = self.listen {
                    (b.addr, b.line) = (addr, line);
                }
                let addr = b.display_addr();
                if let Some(client) = b.client_auth.as_deref_mut() {
                    client.bind_arg = addr;
                }
                Box::new(b.clone())
            });
            self.sock = b.sock.map_or_else(SocketTuning::default, |s| *s);
        }
        Ok(())
    }

    fn default_server(&mut self, tokens: &[Token], kw: &Token) -> Result<(), ConfigError> {
        let words = tokens.get(1..).unwrap_or_default();
        refuse(words, SERVER_REFUSED)?;
        without_effect(words.iter().filter(|t| !RESOLVE.contains(&t.text.as_str())), "default-server", kw);
        self.default_resolve.extend(words.iter().filter(|t| RESOLVE.contains(&t.text.as_str())).map(|t| (kw.line, t.text.clone())));
        // HAProxy does not hand a `shard` on.
        let (line, shard) = without_shard(tokens);
        if shard.is_some() {
            warn::push(kw.line, WarnStyle::Spaced, "'default-server' : 'shard' has no effect on a peer.");
        }
        self.default_words.extend_from_slice(&line[1..]);
        parse_default_server(&mut self.default_server, &line, kw)
    }

    /// The options of a `peer` or `server` line from `tokens[from]` on, in `peer`; and its `shard`.
    /// `name` is that of a remote one, with its family.
    fn server_options(&mut self, tokens: &[Token], from: usize, kw: &Token, peer: &mut Peer, name: Option<Name>) -> Result<i32, ConfigError> {
        let words = tokens.get(from..).unwrap_or_default();
        let who = format!("{} {}", kw.text, peer.name);
        refuse(words, SERVER_REFUSED)?;
        let (words, shard) = without_shard(words);
        let shard = shard.map(|n| number(&n).0);
        if shard == Some(0) {
            warn::push(kw.line, WarnStyle::Spaced, &format!("'{who}' : 'shard' has no effect on a peer."));
        }
        let called = |text: String| Token { text, ..kw.clone() };
        let mut line = vec![called("server".to_string()), called(format!("{}/{}", self.local, peer.name)), called(NO_ADDRESS.to_string())];
        line.extend_from_slice(&words);
        let (mut servers, mut extras) = (Vec::new(), ServerExtras::default());
        parse_server(&mut servers, &mut extras, self.default_server.as_ref(), &ServerFrom::UnnamedDefault, &self.local, Mode::Tcp, &line, kw)?;
        if let Some((name, family)) = name {
            match extras.resolvers_refs.pop() {
                Some((_, line, resolvers)) => peer.follow = Some(Box::new(self.follow(&who, name, family, line, resolvers, &words, kw)?)),
                None if kw.text == TEMPLATE => return Err(err(kw, format!("'{who}' : needs 'resolvers <id>'."))),
                None => peer.addr.set_ip(look_up(&name, family, &tokens[2], &format!("server {}/{}", self.local, peer.name))?),
            }
        }
        let follows = peer.follow.is_some();
        without_effect(words.iter().filter(|t| !follows || !RESOLVE.contains(&t.text.as_str())), &who, kw);
        if let Some((_, s)) = extras.source.first() {
            if s.range_low != 0 {
                return Err(err(kw, format!("'server {}/{}' : a range of ports for 'source' is not supported by Alcyon for a peer (see docs/differences.md)", self.local, peer.name)));
            }
            peer.connect.source = Some(SocketAddr::new(s.addr, s.port));
        }
        peer.connect.tls = servers.iter().find(|s| s.ssl.as_ref().is_some_and(|ssl| ssl.ssl)).cloned().map(Box::new);
        if peer.connect.tls.is_some() {
            self.no_ca.append(&mut extras.no_ca);
        }
        peer.connect.tfo = servers.iter().any(|s| s.tfo);
        peer.connect.cc = extras.cc.first().map(|(_, v)| v.to_string());
        peer.connect.md5sig = extras.md5sig.first().map(|(_, v)| v.to_string());
        peer.connect.tcp_ut = extras.tcp_ut.first().map(|(_, v)| *v);
        // The last of two that undo each other counts.
        let on = |yes: &[&str], no: &str| {
            let mut all = words.iter().rev().chain(self.default_words.iter().rev());
            all.find(|t| t.text == no || yes.contains(&t.text.as_str())).is_some_and(|t| t.text != no)
        };
        if on(&["send-proxy"], "no-send-proxy") || on(&["send-proxy-v2", "send-proxy-v2-ssl", "send-proxy-v2-ssl-cn", "proxy-v2-options"], "no-send-proxy-v2") {
            warn::push(kw.line, WarnStyle::Spaced, "'send-proxy*' server option is unsupported there, ignoring it");
        }
        // What a `default-server` says of names is for the remote peers.
        let inherits = peer.name == self.local && self.default_server.as_ref().is_some_and(|d| d.resolvers.is_some());
        let of_names = |t: &Token| ["init-addr", "resolvers"].contains(&t.text.as_str());
        let checks = on(&["check"], "no-check") || on(&["agent-check"], "no-agent-check");
        if follows {
            if checks {
                warn::push(kw.line, WarnStyle::Spaced, &format!("'{who}' : check and agent are ignored for peers."));
            }
        } else if checks || words.iter().any(of_names) || (!inherits && self.default_words.iter().any(of_names)) {
            warn::push(kw.line, WarnStyle::Spaced, &format!("'{who}' : init_addr, resolvers, check and agent are ignored for peers."));
        }
        Ok(shard.unwrap_or(0))
    }

    /// The name of a peer whose line, or a `default-server` before it, has `resolvers`.
    #[allow(clippy::too_many_arguments)]
    fn follow(&self, who: &str, fqdn: String, family: Option<u8>, line: u32, resolvers: Box<str>, words: &[Token], kw: &Token) -> Result<ServerName, ConfigError> {
        let template = kw.text == TEMPLATE;
        if fqdn.starts_with('_') && !template {
            return Err(err(kw, format!("'{who}' : 'resolvers' : the SRV name '{fqdn}' is not supported by Alcyon as the address of a peer (see docs/differences.md)")));
        }
        let default = self.default_server.as_ref();
        let mut init_addr = default.and_then(|d| d.init_addr).unwrap_or_default();
        let mut resolve = default.map_or_else(ResolveOpts::default, |d| d.resolve.clone());
        for (i, t) in words.iter().enumerate() {
            if t.text == "init-addr" {
                init_addr = parse_init_addr(words, i, None)?;
            } else if RESOLVE.contains(&t.text.as_str()) {
                parse_resolve_keyword(&mut resolve, words, i, None)?;
            }
        }
        let useless = |what: &str| warn::push(kw.line, WarnStyle::Spaced, &format!("'{who}' : '{what}' has no effect on a peer."));
        if template {
            // The records have the addresses.
            if words.iter().any(|t| t.text == "init-addr") {
                useless("init-addr");
            }
        } else if init_addr.iter().any(|m| m == InitAddrMethod::Last) {
            useless("init-addr last");
        }
        if resolve.ignore_weight {
            useless("resolve-opts ignore-weight");
        }
        Ok(ServerName {
            index: 0,
            line,
            fqdn: fqdn.into_boxed_str(),
            init_addr,
            unresolved: false,
            resolvers: Some(resolvers),
            resolve,
            last_addr: None,
            fqdn_changed: false,
            template: None,
            family,
        })
    }

    /// `peer-template <max> <SRV name> resolvers <id> [options of a server line]` (Alcyon only).
    fn template(&mut self, tokens: &[Token], kw: &Token) -> Result<(), ConfigError> {
        let (max, name) = (arg(tokens, 1), arg(tokens, 2));
        if let Some(first) = &self.template {
            return Err(naming_file(kw, &format!("'{TEMPLATE}' : there is one already in peers section '{}' at {{file}}:{}.", self.name, first.line)));
        }
        if name.is_empty() {
            return Err(err(kw, format!("'{TEMPLATE}' : expects <max> <name> and 'resolvers <id>'.")));
        }
        let max = match number(max) {
            (n @ 1..=TEMPLATE_MAX, "") => usize::try_from(n).unwrap_or(1),
            _ => return Err(err(&tokens[1], format!("'{TEMPLATE}' : expects a number of peers from 1 to {TEMPLATE_MAX}, found '{max}'."))),
        };
        // An address alone does not say who is there.
        if !name.starts_with('_') || name.contains(':') {
            return Err(err(&tokens[2], format!("'{TEMPLATE}' : '{name}' is not the name of SRV records, which begins with '_' and has no port.")));
        }
        // Who has which part cannot depend on who came first.
        if let Some(shard) = tokens.iter().find(|t| t.text == "shard") {
            return Err(err(shard, format!("'{TEMPLATE}' : 'shard' is not possible for peers that come and go.")));
        }
        let mut each = Peer { name: name.to_string(), addr: SocketAddr::from(([0; 4], 0)), follow: None, line: kw.line, part: 0, connect: PeerConnect::default() };
        self.server_options(tokens, 3, kw, &mut each, Some((name.to_string(), None)))?;
        let secure = each.connect.tls.as_ref().and_then(|s| s.ssl.as_ref()).is_some_and(|ssl| ssl.verify != Some(SslVerify::None));
        if !secure {
            warn::push(kw.line, WarnStyle::Spaced, &format!("'{TEMPLATE} {name}' : without 'ssl' and 'verify required' whoever can change the answers of the nameserver is sent the tables."));
        }
        self.template = each.follow.map(|name| PeerTemplate { max, name, line: kw.line, connect: each.connect });
        Ok(())
    }

    /// The local peer has a line, or is one of those that DNS names.
    fn has_local(&self) -> bool {
        self.named.is_some() || self.template.is_some()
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
        let (mut params, mut called) = (2, None);
        let mut this = Peer { name: name.to_string(), addr: SocketAddr::from(([0; 4], 0)), follow: None, line: kw.line, part: 0, connect: PeerConnect::default() };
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
                (this.addr, called) = remote_addr(addr, &who)?;
            }
        }
        if local {
            self.named = Some(kw.line);
        }
        let mut part = self.server_options(tokens, params, kw, &mut this, called)?;
        if self.last_parts > 0 && part > self.last_parts {
            warn::push(kw.line, WarnStyle::Spaced, &format!("'{word} {name}' : {part} peer shard greater value than {} shards value is ignored.", self.last_parts));
            part = 0;
        }
        if local {
            self.local_part = part;
            self.local_connect = this.connect;
        } else {
            self.remotes.push(Peer { part, ..this });
        }
        Ok(())
    }
}

/// Options that would change something, and do not in Alcyon.
fn refuse(words: &[Token], refused: &[&str]) -> Result<(), ConfigError> {
    words.iter().find(|t| refused.contains(&t.text.as_str())).map_or(Ok(()), |t| {
        Err(err(t, format!("'{}' is not supported by Alcyon in a 'peers' section (see docs/differences.md)", t.text)))
    })
}

/// Says which options of a server change nothing for a peer, as in `HAProxy`, which does not say it.
fn without_effect<'a>(words: impl Iterator<Item = &'a Token>, who: &str, kw: &Token) {
    for t in words.filter(|t| t.text != "shard" && is_server_keyword(&t.text) && !SERVER_USED.contains(&t.text.as_str())) {
        warn::push(kw.line, WarnStyle::Spaced, &format!("'{who}' : '{}' has no effect on a peer.", t.text));
    }
}

/// `words` without `shard <n>`, which a proxy's servers do not have; and the `<n>`.
fn without_shard(words: &[Token]) -> (Vec<Token>, Option<String>) {
    let (mut left, mut shard) = (Vec::new(), None);
    let mut words = words.iter();
    while let Some(t) = words.next() {
        if t.text == "shard" {
            shard = Some(words.next().map_or_else(String::new, |n| n.text.clone()));
        } else {
            left.push(t.clone());
        }
    }
    (left, shard)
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

/// Where a remote peer is, or its port and its name, with the family it is to be of.
fn remote_addr(tok: &Token, who: &str) -> Result<(SocketAddr, Option<Name>), ConfigError> {
    let at = |e: ConfigError| err(tok, format!("'{who}' : {}", e.message));
    let (addr, quic, name, offset, family, udp, unix) = parse_server_addr(tok, Some(0), false).map_err(at)?;
    if quic || udp || unix.is_some() {
        return Err(err(tok, format!("'{who}' : only a TCP address is supported by Alcyon for a peer (see docs/differences.md)")));
    }
    if addr.port() == 0 || offset != 0 {
        return Err(err(tok, format!("'{who}' : missing port specification in '{}'", tok.text)));
    }
    Ok((addr, name.map(|n| (n, family))))
}

/// The address of a name that is looked up once, now.
fn look_up(name: &str, family: Option<u8>, tok: &Token, who: &str) -> Result<IpAddr, ConfigError> {
    libc_resolve_family(name, family).ok_or_else(|| err(tok, format!("'{who}' : invalid address: '{name}' in '{}'", tok.text)))
}

/// The tables of the sections, in the order written.
pub(crate) fn take_tables(sections: &mut [Reading]) -> Vec<SectionTable> {
    sections.iter_mut().flat_map(|s| std::mem::take(&mut s.tables)).collect()
}

/// Has the global TLS settings apply to the sections, and checks the TLS of each, as for the
/// proxies: each is one for the time of it, with the name `HAProxy` gives it.
pub(crate) fn finish_tls(sections: &mut [Reading], global: Option<&GlobalSection>) -> Result<(), ConfigError> {
    for s in sections.iter_mut().filter(|s| !s.disabled && s.has_local()) {
        if let Some(t) = s.template.as_ref().filter(|_| s.named.is_none()) {
            // The next process is one of them.
            s.local_connect = t.connect.clone();
        }
        let mut all = [ListenSection { name: s.local.clone(), ..ListenSection::default() }];
        all[0].binds.extend(s.tls.as_deref().cloned());
        let mut connects: Vec<&mut PeerConnect> = s.remotes.iter_mut().map(|p| &mut p.connect).chain(s.template.as_mut().map(|t| &mut t.connect)).chain([&mut s.local_connect]).filter(|c| c.tls.is_some()).collect();
        all[0].servers.extend(connects.iter().filter_map(|c| c.tls.as_deref().cloned()));
        all[0].server_extras.no_ca.append(&mut s.no_ca);
        super::finish_tls(global, &mut all).map_err(|mut e| {
            e.message = e.message.replace("in section 'listen'", "in section 'peers'");
            e
        })?;
        let [proxy] = all;
        if let Some(b) = proxy.binds.first().filter(|b| b.crt.is_empty() && b.crt_lists.is_none()) {
            return Err(ConfigError::alerts(vec![(
                b.line,
                format!("Proxy '{}': no SSL certificate specified for bind '{}' at {{at}} (use 'crt').", s.local, b.display_addr()),
            )]));
        }
        s.tls = proxy.binds.into_iter().next().map(Box::new);
        for (c, server) in connects.iter_mut().zip(proxy.servers) {
            c.tls = Some(Box::new(server));
        }
        let (listener, server) = match (&s.tls, &s.local_connect.tls) {
            (None, Some(_)) => ("non-SSL", "SSL"),
            (Some(_), None) => ("SSL", "non-SSL"),
            _ => continue,
        };
        if let Some((_, line)) = s.listen {
            let text = format!("Peers section '{}': local peer have a {listener} listener and a {server} server configured at line {{file}}:{line}.", s.local);
            warn::push(usize::MAX, WarnStyle::Bare, &text);
        }
    }
    Ok(())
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
            Some(s) if !s.has_local() => table.peers = None,
            Some(_) => {}
        }
    }
    for t in section_tables {
        // Whatever is wrong with the section was said of it, or is said below.
        let works = |s: &Reading| !s.disabled && s.has_local() && Some(&s.name) == t.table.peers.as_ref();
        if !sections.iter().any(works) {
            t.table.peers = None;
        }
    }
    let mut out = Vec::new();
    // `HAProxy` goes through them from the last one to the first.
    for s in sections.into_iter().rev().filter(|s| !s.disabled) {
        if let Some(t) = s.template.as_ref().filter(|_| !s.bind_line) {
            alerts.push((t.line, format!("{{at}} : '{TEMPLATE}' in peers section '{}' needs a 'bind' line, which all of them have in common.", s.name)));
        } else if !s.has_local() {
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
            if remotes.iter().all(|p| p.follow.is_none()) && s.template.is_none() {
                for (line, word) in s.default_resolve {
                    warn::push(line, WarnStyle::Spaced, &format!("'default-server' : '{word}' has no effect on a peer."));
                }
            }
            for p in remotes.iter_mut().filter(|p| p.part > s.parts) {
                warn(&p.name, &format!(" because {} shard value is greater than the section number of shards ({})", p.part, s.parts));
                p.part = 0;
            }
            out.push(PeersSection { name: s.name, line: s.line, local: s.local, local_connect: s.local_connect, listen, accept_proxy: s.accept_proxy, tls: s.tls, sock: s.sock, remotes, template: s.template, parts: s.parts });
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
