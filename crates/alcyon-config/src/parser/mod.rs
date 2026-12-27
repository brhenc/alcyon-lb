// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
//
// HAProxy configuration parser, ported to Rust.
// Derived from HAProxy 1.0 - 3.5 by Willy Tarreau <willy@meta-x.org>.

use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

use crate::ast::{LogForwardSection, LogProfileSection, MailersSection, RingSection, PersistRule, ProxyKind, ServerExtras,
    ServerSource,
    clear_http_errors_sections, clear_http_hardening_profiles, clear_resolved_checks, clear_userlists,
    http_errors_section, http_errors_section_code,
    register_http_hardening_profile, register_userlist, take_userlists,
    Userlist, UserlistUser,
    register_http_errors_section, register_resolved_check, register_resolved_check_for_addr,
    AclCondition, AclRule, AclTerm, BackendSection, BalanceAlgorithm, BindConfig, Config, CookieConfig,
    DefaultServerConfig, DefaultsSection, ErrorPageSource, FrontendSection, GlobalSection, ProxyV2Tlv,
    GlobalSetVar, HashFunction, HashMethod, HashPreserveAffinity, HashType, UriHash, HttpAfterResAction, HttpAfterResRule, HttpCheckAction, HttpCheckExpectPattern,
    HttpChkConfig, HttpReqAction, HttpReqRule, HttpResAction, HttpResRule, HttpReuse, RedirectCookie, RedirectKind, RedirectRule, RetriesValue, BwlimValue,
    CheckSendProxy,
    EmailAlert, HeaderCapture, ListenSection, Located, LogConfig, LogFacility, LogFormatSpec, LogLevel, LogTarget, MatchType, Mode,
    MysqlCheckVersion, ProtoCheckConfig, ResolvedCheckConfig, ResolvedHttpCheck,
    HdrPattern, ResolvedHttpExpectRule, ResolvedHttpSend, ResolvedHttpStep, ResolvedTcpStep, SampleRef, SectionKind, Server, ServerSsl,
    SslExtraFiles, SslVerify, StatsConfig, TlsVersion,
    SrvKey, StickRule, StickRuleType, StickTableConfigAst, TcpCheckAction, TcpCheckExpectPattern, TcpCheckExpectStatus, ResolvedTcpExpectPattern,
    TcpReqConnAction, TcpReqConnRule, TcpReqContentAction, TcpReqContentRule, TcpResAction, TcpResContentRule,
    TcpReqSessionAction, TcpReqSessionRule, TimeoutConfig, UseBackendRule, UseServerRule,
    BwlimDirection, BwlimFilter,
};
use crate::error::ConfigError;
use crate::lexer::{lex, Token};

/// `HAProxy` keywords in `global` section that are deliberately inert or accepted
/// because their absence changes nothing observable in Alcyon's runtime model.
/// Each entry documents why ignoring the keyword preserves compatibility and correctness.
const IGNORED_GLOBAL_KEYWORDS: &[(&str, &str)] = &[
    (
        "expose-experimental-directives",
        "Directive enabling experimental features in HAProxy; inert in Alcyon where supported features are parsed directly",
    ),
    (
        "insecure-fork-wanted",
        "Directive allowing daemon fork under systemd; inert in Alcyon single-process runtime",
    ),
    (
        "tune.ssl.default-dh-param",
        "SSL DH parameter size; inert in Alcyon Rustls-based TLS subsystem",
    ),
];

pub(crate) enum CurrentSection {
    Global(GlobalSection),
    Defaults(DefaultsSection),
    Listen(ListenSection),
    Frontend(FrontendSection),
    Backend(BackendSection),
    /// `userlist <name>`.
    Userlist(Userlist),
    /// `http-errors <name>`: a named, independent set of `errorfile` entries referenced by
    /// proxies via `errorfiles <name> [<code>...]`.
    HttpErrors(String, std::collections::HashMap<u16, Vec<u8>>),
    /// `ring <name>`.
    Ring(RingSection),
    /// `log-forward <name>`.
    LogForward(LogForwardSection),
    /// `log-profile <name>`.
    LogProfile(LogProfileSection),
    /// `resolvers <name>`.
    Resolvers(crate::ast::ResolversSection),
    /// `crt-store [name]`.
    CrtStore(crate::ast::CrtStoreSection),
    /// `mailers <name>`.
    Mailers(MailersSection),
    /// `peers <name>`.
    Peers(peers::Reading),
    /// `http-hardening <name>`: a named profile of request-side checks (NEW-IN-3.5). The
    /// profile's mask is updated by the section's directives; it is registered when the
    /// section is flushed.
    HttpHardening(crate::ast::HttpHardeningProfile),
    /// `healthcheck <name>`.
    Healthcheck(crate::ast::HealthcheckSection),
}

impl CurrentSection {
    /// The kind, the name and the `id` of a proxy section that has given one.
    fn explicit_id(&self) -> Option<(&'static str, &str, u32)> {
        match self {
            Self::Listen(l) => l.id.map(|id| ("listen", l.name.as_str(), id)),
            Self::Frontend(f) => f.id.map(|id| ("frontend", f.name.as_str(), id)),
            Self::Backend(b) => b.id.map(|id| ("backend", b.name.as_str(), id)),
            _ => None,
        }
    }
}

pub(crate) mod global;
pub(crate) use global::*;
pub(crate) mod defaults;
pub(crate) use defaults::*;
pub(crate) mod proxy;
pub(crate) use proxy::*;
pub use proxy::{backend_from_defaults, invalid_name_char, validate_guid_fmt};
pub(crate) mod proxy_options;
pub(crate) use proxy_options::*;
pub(crate) mod checks;
pub(crate) use checks::*;
pub(crate) mod server;
pub(crate) use server::*;
pub(crate) mod ring;
pub(crate) mod resolvers;
pub(crate) mod crt_store;
pub(crate) mod mailers;
pub(crate) mod names;
pub(crate) mod peers;
pub(crate) mod http_hardening;
pub(crate) use http_hardening::*;
pub(crate) mod healthcheck;
pub(crate) mod bind_keywords;
pub(crate) mod platform;
pub(crate) mod tls_versions;
pub mod crt_list;
pub mod ticket_keys;
mod threads;
pub(crate) mod server_keywords;
pub(crate) use server_keywords::*;
pub(crate) mod rules_tcp;
pub(crate) use rules_tcp::*;
pub(crate) mod set_vars_from_map;
pub(crate) mod rules_http;
pub(crate) use rules_http::*;
pub(crate) mod stick;
pub(crate) mod spoe;
pub(crate) use spoe::*;
pub(crate) mod userlist;
pub(crate) use userlist::*;
pub(crate) use stick::*;
pub(crate) mod logging;
pub(crate) use logging::*;
pub(crate) mod logprofile;
pub(crate) mod acl;
pub(crate) use acl::*;
pub(crate) mod address;
pub(crate) use address::*;
pub(crate) mod stats;
pub(crate) use stats::*;
pub(crate) mod scalars;
pub(crate) use scalars::*;
pub(crate) mod error_pages;
pub(crate) mod sample_refs;
pub(crate) mod scope;
pub(crate) mod acl_scope;
pub(crate) mod warn;
pub(crate) mod server_state;
pub(crate) mod refs;
pub use sample_refs::log_format_exprs;
pub(crate) use error_pages::*;

/// Parses `HAProxy` configuration text into a typed `Config` AST.
///
/// # Errors
///
/// Returns a `ConfigError` with line and column information if the configuration
/// contains syntax errors, invalid values, or structural inconsistencies.
#[allow(clippy::too_many_lines)]
pub fn parse_str(input: &str) -> Result<Config, ConfigError> {
    // An empty config is valid: HAProxy 3.5 accepts it and exits 0 under `-c`.
    //
    // `.if` / `.elif` / `.else` / `.endif` are resolved here, before section parsing, the
    // way HAProxy does it. 269 of the 312 reg-tests use them; without this call the
    // preprocessor module existed, was unit-tested, and was reached by nothing, so `.if`
    // still failed with "unknown keyword" and the harness went on stripping the blocks
    // itself.
    error_pages::reset_bufsize();
    let lexed = lex(input);
    if let Some((line, (col, msg))) = lexed.iter().find_map(|l| Some((l.line_number, l.error.clone()?))) {
        return Err(ConfigError::new(line, col, msg));
    }
    let (lines, directive_messages) = crate::preproc::preprocess_with_messages(lexed)?;
    let env_ops = crate::env::take_ops();

    // `http-errors` sections are resolved eagerly into a process-wide registry as they are
    // parsed (see `crate::ast::rules_http`), the same way `crate::ast::checks` resolves
    // checks. Clear it first so a previous `parse_str` call in the same process -- tests
    // parse many configs -- cannot leak a section into this one.
    clear_http_errors_sections();
    clear_userlists();
    // `http-hardening` profiles are resolved into a process-wide registry the way
    // `http-errors` sections are; clear it first so a previous `parse_str` call in the
    // same process (tests parse many configs) cannot leak a profile into this one.
    clear_http_hardening_profiles();
    warn::reset();
    LISTS.take();
    // Reset the `default-path` mode so a previous `parse_str` call in the same process cannot
    // leak its mode into this one; the file starts and working directory are set by the binary
    // before each parse.
    crate::default_path::reset_path_ctx();
    acl_scope::begin();
    // `tune.stick-counters` resets to the default for every config, as the process-wide
    // `global.tune.nb_stk_ctr` starts at `MAX_SESS_STKCTR` for every load.
    STICK_COUNTERS.with(|c| c.set(3));
    struct EndScope;
    impl Drop for EndScope {
        fn drop(&mut self) {
            acl_scope::end();
        }
    }
    let _end_scope = EndScope;

    let mut global: Option<GlobalSection> = None;
    let mut proxy_warnings: Vec<crate::ast::global::LoadWarning> = Vec::new();
    let mut defaults: Option<DefaultsSection> = None;
    let mut named_defaults: std::collections::HashMap<String, DefaultsSection> = std::collections::HashMap::new();
    // Every named `defaults` section in the order written, for `Config::defaults_sections`.
    let mut defaults_sections: Vec<DefaultsSection> = Vec::new();
    let mut listens = Vec::new();
    let mut frontends = Vec::new();
    let mut backends = Vec::new();
    let mut rings: Vec<RingSection> = Vec::new();
    let mut log_forwards: Vec<LogForwardSection> = Vec::new();
    let mut log_profiles: Vec<LogProfileSection> = Vec::new();
    let mut resolvers: Vec<crate::ast::ResolversSection> = Vec::new();
    let mut crt_stores: Vec<crate::ast::CrtStoreSection> = Vec::new();
    let mut mailers: Vec<MailersSection> = Vec::new();
    let mut peers: Vec<peers::Reading> = Vec::new();
    let mut healthchecks: Vec<crate::ast::HealthcheckSection> = Vec::new();
    let mut cur_section: Option<CurrentSection> = None;
    let mut sample_refs = Vec::new();
    let mut first_map_line = None;
    // The proxy sections in the order written, and the explicit `id` of each, for the
    // numbering of the others (`Config::proxy_ids`) and for refusing a reused one.
    let mut proxy_order: Vec<(ProxyKind, usize)> = Vec::new();
    let mut proxy_lines: Vec<usize> = Vec::new();
    let mut names = names::Names::default();
    // The line of each proxy's `guid`, by its place in `proxy_order`.
    let mut guid_lines: std::collections::BTreeMap<usize, usize> = std::collections::BTreeMap::new();
    let mut explicit_ids: Vec<(u32, &'static str, String, usize)> = Vec::new();
    // Where each named defaults section starts, and what kind of section first inherited
    // from it, for [`check_inheritance`].
    let mut defaults_lines: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
    let mut defaults_users: std::collections::HashMap<String, Inheritor> = std::collections::HashMap::new();
    // The unnamed `defaults` sections, for [`AnonDefaults`].
    let mut anon_defaults: Vec<AnonDefaults> = Vec::new();
    // The `email-alert` of the defaults section currently being parsed, tracked outside
    // `DefaultsSection` (which does not carry it) so the proxy sections can inherit it.
    let mut current_email_alert: EmailAlert = EmailAlert::default();
    let mut named_email_alerts: std::collections::HashMap<String, EmailAlert> = std::collections::HashMap::new();

    // Whether a section other than `global` has begun (`non_global_section_parsed`).
    let mut other_section = false;
    for line in &lines {
        let tokens = &line.tokens;
        if tokens.is_empty() {
            continue;
        }
        match cur_section {
            None => {}
            Some(CurrentSection::Global(_)) if other_section => threads::check_first(tokens)?,
            Some(CurrentSection::Global(_)) => {}
            Some(_) => other_section = true,
        }

        scope::check(tokens)?;
        acl_scope::enter_line(tokens);
        crate::default_path::note_files(tokens);
        let kw = &tokens[0];
        match kw.text.as_str() {
            "global" => {
                flush_current_section(
                    &mut cur_section,
                    &mut global,
                    &mut defaults,
                    &mut named_defaults,
                    &mut defaults_sections,
                    &mut listens,
                    &mut frontends,
                    &mut backends,
                    &mut rings,
                    &mut log_forwards,
                    &mut resolvers,
                    &mut crt_stores,
                    &mut log_profiles,
                    &mut mailers,
                    &mut peers,
                    &mut healthchecks,
                    &current_email_alert,
                    &mut named_email_alerts,
                );
                // HAProxy reads every `global` section into the same struct: a later one
                // adds to the earlier ones, it does not replace them.
                cur_section = Some(CurrentSection::Global(global.take().unwrap_or_default()));
            }
            "defaults" => {
                flush_current_section(
                    &mut cur_section,
                    &mut global,
                    &mut defaults,
                    &mut named_defaults,
                    &mut defaults_sections,
                    &mut listens,
                    &mut frontends,
                    &mut backends,
                    &mut rings,
                    &mut log_forwards,
                    &mut resolvers,
                    &mut crt_stores,
                    &mut log_profiles,
                    &mut mailers,
                    &mut peers,
                    &mut healthchecks,
                    &current_email_alert,
                    &mut named_email_alerts,
                );
                names.defaults(tokens, kw)?;
                check_inheritance(Inheritor::Defaults, tokens, &named_defaults, &defaults_lines, &mut defaults_users, defaults.as_ref())?;
                if tokens.len() >= 2 && !tokens[1].text.is_empty() && tokens[1].text != "from" {
                    defaults_lines.insert(tokens[1].text.clone(), kw.line);
                } else {
                    anon_defaults.push(AnonDefaults { line: kw.line, httpchk: false, backend_user: false });
                }
                // The new defaults section's `email-alert` starts from its parent (if it
                // uses `from`), since `DefaultsSection` does not carry the field.
                let mut def_email_alert = EmailAlert::default();
                let def = if tokens.len() >= 2 && !tokens[1].text.is_empty() {
                    if tokens[1].text == "from" {
                        if tokens.len() < 3 || tokens[2].text.is_empty() {
                            return Err(ConfigError::new(tokens[1].line, tokens[1].col, "'from' expects a defaults section name".to_string()));
                        }
                        let parent = &tokens[2].text;
                        let parent_def = named_defaults.get(parent).ok_or_else(|| {
                            ConfigError::new(tokens[2].line, tokens[2].col, format!("defaults section '{parent}' not found for defaults 'unnamed'."))
                        })?;
                        def_email_alert = named_email_alerts.get(parent).cloned().unwrap_or_default();
                        let mut d = parent_def.clone();
                        d.name = None;
                        // The implicit `option httpchk` send lives in the parent's own
                        // ruleset; this section's ruleset only gets one from its own line.
                        // The parent's own lines are not this section's: its first own
                        // line drops the inherited rules, as it does in a backend.
                        d.httpchk_own = false;
                        d.http_check_own = false;
                        d
                    } else {
                        let name = tokens[1].text.clone();
                        if tokens.len() >= 4 && tokens[2].text == "from" {
                            let parent = &tokens[3].text;
                            let parent_def = named_defaults.get(parent).ok_or_else(|| {
                                ConfigError::new(tokens[3].line, tokens[3].col, format!("defaults section '{parent}' not found for defaults '{name}'."))
                            })?;
                            def_email_alert = named_email_alerts.get(parent).cloned().unwrap_or_default();
                            let mut d = parent_def.clone();
                            d.name = Some(name);
                            // The implicit `option httpchk` send lives in the parent's own
                            // ruleset; this section's ruleset only gets one from its own line.
                            // The parent's own lines are not this section's: its first own
                            // line drops the inherited rules, as it does in a backend.
                            d.httpchk_own = false;
                            d.http_check_own = false;
                            d
                        } else if tokens.len() >= 3 && tokens[2].text == "from" {
                            return Err(ConfigError::new(tokens[2].line, tokens[2].col, "'from' expects a defaults section name".to_string()));
                        } else {
                            DefaultsSection {
                                name: Some(name),
                                ..DefaultsSection::default()
                            }
                        }
                    }
                } else {
                    DefaultsSection::default()
                };
                current_email_alert = def_email_alert;
                cur_section = Some(CurrentSection::Defaults(def));
            }
            "listen" => {
                flush_current_section(
                    &mut cur_section,
                    &mut global,
                    &mut defaults,
                    &mut named_defaults,
                    &mut defaults_sections,
                    &mut listens,
                    &mut frontends,
                    &mut backends,
                    &mut rings,
                    &mut log_forwards,
                    &mut resolvers,
                    &mut crt_stores,
                    &mut log_profiles,
                    &mut mailers,
                    &mut peers,
                    &mut healthchecks,
                    &current_email_alert,
                    &mut named_email_alerts,
                );
                names.proxy(names::Kind::Listen, tokens, kw)?;
                check_inheritance(Inheritor::Listen, tokens, &named_defaults, &defaults_lines, &mut defaults_users, defaults.as_ref())?;
                proxy_order.push((ProxyKind::Listen, listens.len()));
                proxy_lines.push(kw.line);
                cur_section = Some(CurrentSection::Listen(parse_listen_header(
                    tokens,
                    kw,
                    &named_defaults,
                    defaults.as_ref(),
                    &current_email_alert,
                    &named_email_alerts,
                )?));
            }
            "frontend" => {
                flush_current_section(
                    &mut cur_section,
                    &mut global,
                    &mut defaults,
                    &mut named_defaults,
                    &mut defaults_sections,
                    &mut listens,
                    &mut frontends,
                    &mut backends,
                    &mut rings,
                    &mut log_forwards,
                    &mut resolvers,
                    &mut crt_stores,
                    &mut log_profiles,
                    &mut mailers,
                    &mut peers,
                    &mut healthchecks,
                    &current_email_alert,
                    &mut named_email_alerts,
                );
                names.proxy(names::Kind::Frontend, tokens, kw)?;
                check_inheritance(Inheritor::Frontend, tokens, &named_defaults, &defaults_lines, &mut defaults_users, defaults.as_ref())?;
                proxy_order.push((ProxyKind::Frontend, frontends.len()));
                proxy_lines.push(kw.line);
                cur_section = Some(CurrentSection::Frontend(parse_frontend_header(
                    tokens,
                    kw,
                    &named_defaults,
                    defaults.as_ref(),
                    &current_email_alert,
                    &named_email_alerts,
                )?));
            }
            "backend" => {
                flush_current_section(
                    &mut cur_section,
                    &mut global,
                    &mut defaults,
                    &mut named_defaults,
                    &mut defaults_sections,
                    &mut listens,
                    &mut frontends,
                    &mut backends,
                    &mut rings,
                    &mut log_forwards,
                    &mut resolvers,
                    &mut crt_stores,
                    &mut log_profiles,
                    &mut mailers,
                    &mut peers,
                    &mut healthchecks,
                    &current_email_alert,
                    &mut named_email_alerts,
                );
                names.proxy(names::Kind::Backend, tokens, kw)?;
                check_inheritance(Inheritor::Backend, tokens, &named_defaults, &defaults_lines, &mut defaults_users, defaults.as_ref())?;
                if !tokens.iter().any(|t| t.text == "from") {
                    if let Some(d) = anon_defaults.last_mut() {
                        d.backend_user = true;
                    }
                }
                proxy_order.push((ProxyKind::Backend, backends.len()));
                proxy_lines.push(kw.line);
                cur_section = Some(CurrentSection::Backend(parse_backend_header(
                    tokens,
                    kw,
                    &named_defaults,
                    defaults.as_ref(),
                    &current_email_alert,
                    &named_email_alerts,
                )?));
            }
            "ring" => {
                flush_current_section(
                    &mut cur_section,
                    &mut global,
                    &mut defaults,
                    &mut named_defaults,
                    &mut defaults_sections,
                    &mut listens,
                    &mut frontends,
                    &mut backends,
                    &mut rings,
                    &mut log_forwards,
                    &mut resolvers,
                    &mut crt_stores,
                    &mut log_profiles,
                    &mut mailers,
                    &mut peers,
                    &mut healthchecks,
                    &current_email_alert,
                    &mut named_email_alerts,
                );
                cur_section = Some(CurrentSection::Ring(ring::parse_ring_header(tokens, kw, &rings)?));
            }
            "log-forward" => {
                flush_current_section(
                    &mut cur_section,
                    &mut global,
                    &mut defaults,
                    &mut named_defaults,
                    &mut defaults_sections,
                    &mut listens,
                    &mut frontends,
                    &mut backends,
                    &mut rings,
                    &mut log_forwards,
                    &mut resolvers,
                    &mut crt_stores,
                    &mut log_profiles,
                    &mut mailers,
                    &mut peers,
                    &mut healthchecks,
                    &current_email_alert,
                    &mut named_email_alerts,
                );
                names.log_forward(tokens, kw)?;
                cur_section = Some(CurrentSection::LogForward(ring::parse_log_forward_header(tokens, kw)?));
            }
            "log-profile" => {
                flush_current_section(
                    &mut cur_section,
                    &mut global,
                    &mut defaults,
                    &mut named_defaults,
                    &mut defaults_sections,
                    &mut listens,
                    &mut frontends,
                    &mut backends,
                    &mut rings,
                    &mut log_forwards,
                    &mut resolvers,
                    &mut crt_stores,
                    &mut log_profiles,
                    &mut mailers,
                    &mut peers,
                    &mut healthchecks,
                    &current_email_alert,
                    &mut named_email_alerts,
                );
                cur_section = Some(CurrentSection::LogProfile(logprofile::parse_log_profile_header(tokens, kw, &log_profiles)?));
            }
            "resolvers" => {
                flush_current_section(
                    &mut cur_section,
                    &mut global,
                    &mut defaults,
                    &mut named_defaults,
                    &mut defaults_sections,
                    &mut listens,
                    &mut frontends,
                    &mut backends,
                    &mut rings,
                    &mut log_forwards,
                    &mut resolvers,
                    &mut crt_stores,
                    &mut log_profiles,
                    &mut mailers,
                    &mut peers,
                    &mut healthchecks,
                    &current_email_alert,
                    &mut named_email_alerts,
                );
                cur_section = Some(CurrentSection::Resolvers(resolvers::parse_resolvers_header(tokens, kw, &resolvers)?));
            }
            "crt-store" => {
                flush_current_section(
                    &mut cur_section,
                    &mut global,
                    &mut defaults,
                    &mut named_defaults,
                    &mut defaults_sections,
                    &mut listens,
                    &mut frontends,
                    &mut backends,
                    &mut rings,
                    &mut log_forwards,
                    &mut resolvers,
                    &mut crt_stores,
                    &mut log_profiles,
                    &mut mailers,
                    &mut peers,
                    &mut healthchecks,
                    &current_email_alert,
                    &mut named_email_alerts,
                );
                cur_section = Some(CurrentSection::CrtStore(
                    crt_store::parse_crtstore_header(tokens, kw)?,
                ));
            }
            "mailers" => {
                flush_current_section(
                    &mut cur_section,
                    &mut global,
                    &mut defaults,
                    &mut named_defaults,
                    &mut defaults_sections,
                    &mut listens,
                    &mut frontends,
                    &mut backends,
                    &mut rings,
                    &mut log_forwards,
                    &mut resolvers,
                    &mut crt_stores,
                    &mut log_profiles,
                    &mut mailers,
                    &mut peers,
                    &mut healthchecks,
                    &current_email_alert,
                    &mut named_email_alerts,
                );
                cur_section = Some(CurrentSection::Mailers(mailers::parse_mailers_header(tokens, kw, &mailers)?));
            }
            "peers" => {
                flush_current_section(
                    &mut cur_section,
                    &mut global,
                    &mut defaults,
                    &mut named_defaults,
                    &mut defaults_sections,
                    &mut listens,
                    &mut frontends,
                    &mut backends,
                    &mut rings,
                    &mut log_forwards,
                    &mut resolvers,
                    &mut crt_stores,
                    &mut log_profiles,
                    &mut mailers,
                    &mut peers,
                    &mut healthchecks,
                    &current_email_alert,
                    &mut named_email_alerts,
                );
                cur_section = Some(CurrentSection::Peers(peers::parse_header(tokens, kw, &peers)?));
            }
            "healthcheck" => {
                flush_current_section(
                    &mut cur_section,
                    &mut global,
                    &mut defaults,
                    &mut named_defaults,
                    &mut defaults_sections,
                    &mut listens,
                    &mut frontends,
                    &mut backends,
                    &mut rings,
                    &mut log_forwards,
                    &mut resolvers,
                    &mut crt_stores,
                    &mut log_profiles,
                    &mut mailers,
                    &mut peers,
                    &mut healthchecks,
                    &current_email_alert,
                    &mut named_email_alerts,
                );
                let header = healthcheck::parse_healthcheck_header(tokens, kw, &healthchecks)?;
                cur_section = Some(CurrentSection::Healthcheck(header));
            }
            "userlist" => {
                flush_current_section(
                    &mut cur_section,
                    &mut global,
                    &mut defaults,
                    &mut named_defaults,
                    &mut defaults_sections,
                    &mut listens,
                    &mut frontends,
                    &mut backends,
                    &mut rings,
                    &mut log_forwards,
                    &mut resolvers,
                    &mut crt_stores,
                    &mut log_profiles,
                    &mut mailers,
                    &mut peers,
                    &mut healthchecks,
                    &current_email_alert,
                    &mut named_email_alerts,
                );
                let Some(name) = tokens.get(1) else {
                    return Err(ConfigError::new(kw.line, kw.col, "'userlist' expects <name> as arguments."));
                };
                cur_section = Some(CurrentSection::Userlist(Userlist { name: name.text.clone(), ..Userlist::default() }));
            }
            "http-errors" => {
                flush_current_section(
                    &mut cur_section,
                    &mut global,
                    &mut defaults,
                    &mut named_defaults,
                    &mut defaults_sections,
                    &mut listens,
                    &mut frontends,
                    &mut backends,
                    &mut rings,
                    &mut log_forwards,
                    &mut resolvers,
                    &mut crt_stores,
                    &mut log_profiles,
                    &mut mailers,
                    &mut peers,
                    &mut healthchecks,
                    &current_email_alert,
                    &mut named_email_alerts,
                );
                if tokens.len() < 2 || tokens[1].text.is_empty() {
                    return Err(ConfigError::new(
                        kw.line,
                        kw.col,
                        "<http-errors> expects a section name",
                    ));
                }
                cur_section = Some(CurrentSection::HttpErrors(
                    tokens[1].text.clone(),
                    std::collections::HashMap::new(),
                ));
            }
            "http-hardening" => {
                flush_current_section(
                    &mut cur_section,
                    &mut global,
                    &mut defaults,
                    &mut named_defaults,
                    &mut defaults_sections,
                    &mut listens,
                    &mut frontends,
                    &mut backends,
                    &mut rings,
                    &mut log_forwards,
                    &mut resolvers,
                    &mut crt_stores,
                    &mut log_profiles,
                    &mut mailers,
                    &mut peers,
                    &mut healthchecks,
                    &current_email_alert,
                    &mut named_email_alerts,
                );
                // NEW-IN-3.5: named HTTP hardening profile (request-side checks).
                let profile = parse_http_hardening_header(tokens, kw)?;
                cur_section = Some(CurrentSection::HttpHardening(profile));
            }
            _ => {
                let section = cur_section
                    .as_mut()
                    .ok_or_else(|| ConfigError::new(kw.line, kw.col, "<listen> expected."))?;
                sample_refs::collect(section, tokens, &mut sample_refs);
                if first_map_line.is_none() && tokens.iter().any(|t| sample_refs::reads_map(&t.text)) {
                    first_map_line = Some(kw.line);
                }
                if matches!(section, CurrentSection::Defaults(d) if d.name.is_none())
                    && kw.text == "option"
                    && tokens.get(1).is_some_and(|t| t.text == "httpchk")
                {
                    if let Some(d) = anon_defaults.last_mut() {
                        d.httpchk = true;
                    }
                }
                // `stats show-desc` with no text and no `global description` yet: a warning,
                // and nothing is set (src/cfgparse-listen.c).
                if kw.text == "stats"
                    && tokens.len() == 2
                    && tokens[1].text == "show-desc"
                    && matches!(section, CurrentSection::Defaults(_) | CurrentSection::Listen(_) | CurrentSection::Frontend(_) | CurrentSection::Backend(_))
                    && !global.as_ref().is_some_and(|g| g.description.is_some())
                {
                    proxy_warnings.push(crate::ast::global::LoadWarning {
                        line: kw.line,
                        alert: false,
                        text: "'show-desc' requires a parameter or 'desc' to be set in the global section.".into(),
                        style: crate::ast::global::WarnStyle::Tight,
                    });
                    continue;
                }
                match &*section {
                    CurrentSection::Listen(l) => warn::set_proxy(&l.name),
                    CurrentSection::Frontend(f) => warn::set_proxy(&f.name),
                    CurrentSection::Backend(b) => warn::set_proxy(&b.name),
                    _ => warn::set_proxy(""),
                }
                if kw.text == "guid" {
                    guid_lines.insert(proxy_order.len(), kw.line);
                }
                // `tune.http.cookielen` is fixed by the global section, which is parsed before
                // the proxies; carry the resolved length to `parse_capture` (default 63).
                let cookie_len = global
                    .as_ref()
                    .and_then(|g| g.cookielen)
                    .unwrap_or(crate::parser::logging::DEFAULT_COOKIE_LEN);
                parse_section_directive(section, tokens, kw, (backends.as_slice(), listens.as_slice()), &mut current_email_alert, cookie_len, global.as_ref().and_then(|g| g.unix_bind.prefix.as_deref()).unwrap_or(""))?;
                if kw.text == "id" {
                    for (kind, name, id) in section.explicit_id() {
                        if let Some((_, okind, oname, oline)) = explicit_ids.iter().find(|e| e.0 == id) {
                            return Err(ConfigError::new(
                                kw.line,
                                kw.col,
                                format!("{kind} {name} reuses same custom id as {okind} {oname} (declared at line {oline})."),
                            ));
                        }
                        explicit_ids.push((id, kind, name.to_string(), kw.line));
                    }
                }
            }
        }
    }

    flush_current_section(
        &mut cur_section,
        &mut global,
        &mut defaults,
        &mut named_defaults,
        &mut defaults_sections,
        &mut listens,
        &mut frontends,
        &mut backends,
        &mut rings,
        &mut log_forwards,
        &mut resolvers,
        &mut crt_stores,
        &mut log_profiles,
        &mut mailers,
        &mut peers,
        &mut healthchecks,
        &current_email_alert,
        &mut named_email_alerts,
    );

    // HAProxy 3.5 accepts a config with no proxy sections -- including a completely
    // empty file -- and exits 0 under `-c`. Verified directly against the oracle for
    // both an empty file and a `global`-only config. Rejecting it makes Alcyon refuse
    // configurations the reference accepts, which is the wrong direction for a
    // compatibility target: `-c` is used in CI and deployment gates, so a spurious
    // failure there blocks a rollout that HAProxy would have allowed.
    //
    // The old "no <listen> line. Nothing to do !" error is HAProxy 1.x wording that
    // modern HAProxy no longer emits.

    // `HAProxy` resolves the arguments of an unnamed `defaults`' `http-check` rules only in
    // the backends that inherit them (`proxy_ref_defaults`): a section with no backend
    // after it, or without `option httpchk`, never resolves them.
    sample_refs.retain(|r| {
        if r.section != SectionKind::Defaults || r.proxy.is_some() || r.directive != "http-check" {
            return true;
        }
        let owner = anon_defaults.iter().rev().find(|d| d.line <= r.line);
        owner.is_some_and(|d| d.httpchk && d.backend_user)
    });

    let maxrewrite = global.as_ref().and_then(|g| g.maxrewrite);
    for l in &mut listens {
        l.stats.maxrewrite = maxrewrite;
    }
    for f in &mut frontends {
        f.stats.maxrewrite = maxrewrite;
    }
    for b in &mut backends {
        b.stats.maxrewrite = maxrewrite;
    }

    if let Some(g) = global.as_ref() {
        apply_ssl_bases(g, &mut listens, &mut frontends, &mut backends, &mut log_forwards);
        rebase_ring_ssl(&mut rings, g.ca_base.as_deref());
    }
    resolve_ssl_paths(&mut listens, &mut frontends, &mut backends, &mut log_forwards);
    check_bind_client_auth(&listens, &frontends, &log_forwards)?;
    apply_ssl_server_verify(global.as_ref().and_then(|g| g.ssl_server_verify), &mut listens, &mut backends)?;
    check_rings(&mut rings, global.as_ref().and_then(|g| g.ssl_server_verify) == Some(SslVerify::None))?;
    apply_early_data(global.as_ref(), &mut listens, &mut frontends)?;
    check_bind_lists(&listens, &frontends)?;
    if let Some(g) = global.as_ref() {
        apply_ssl_default_versions(g, &mut listens, &mut frontends, &mut backends)?;
        apply_ssl_maxrecord(g, &mut listens, &mut frontends, &mut backends);
        apply_issuer_chain_globals(g, &mut listens, &mut frontends);
    }
    if let Some(g) = global.as_ref() {
        apply_ssl_extra_files(g, &mut listens, &mut frontends, &mut backends);
    }

    peers::finish_tls(&mut peers, global.as_ref())?;
    let mut section_tables = peers::take_tables(&mut peers);
    let mut peers = peers::finish(peers, &mut listens, &mut frontends, &mut backends, &mut section_tables)?;
    stick::allocate_server_id(&mut listens, &mut frontends, &mut backends, &mut section_tables);
    validate_config(global.as_ref(), &listens, &frontends, &backends, &section_tables, &proxy_order, &guid_lines)?;
    stats::finish_stats_auth(&mut listens, &mut frontends, &mut backends)?;
    let mut userlists = take_userlists();
    // `HAProxy` puts each section at the head of its list, so the last one is checked first.
    for list in userlists.iter_mut().rev() {
        list.resolve().map_err(ConfigError::after_parse)?;
    }

    // The implicit `default` section (`resolvers_create_default`): before the checks
    // that look sections up by name, so `resolvers default` and `do-resolve(...,default)`
    // find it when no section declares it.
    resolvers::add_implicit_default(&mut resolvers, resolvers::RESOLV_CONF);
    resolvers::check_resolvers(&resolvers);
    check_do_resolve(&mut listens, &mut frontends, &mut backends, &resolvers)?;
    check_server_resolvers(&listens, &backends, &peers, &resolvers)?;
    check_server_healthchecks(&listens, &backends, &healthchecks)?;
    crate::server_state_file::read_names(global.as_ref(), &mut listens, &mut backends);
    let mut init_notices = resolve_server_addrs(&mut listens, &mut backends, &mut peers)?;

    let mut config = Config {
        global,
        defaults,
        defaults_sections,
        listens,
        frontends,
        backends,
        rings,
        log_forwards,
        log_profiles,
        resolvers,
        crt_stores,
        mailers,
        peers,
        section_tables,
        sample_refs,
        first_map_line,
        userlists,
        proxy_order,
        proxy_lines,
        directive_messages,
        env_ops,
        proxy_warnings: {
            proxy_warnings.extend(warn::take());
            proxy_warnings.append(&mut init_notices);
            proxy_warnings.sort_by_key(|w| w.line);
            proxy_warnings
        },
        healthchecks: healthchecks.clone(),
        http_hardening_profiles: crate::ast::take_http_hardening_profiles(),
    };
    register_checks_from_config(&config);

    // A section's list of servers grows by doubling, from four: most backends have fewer.
    for servers in config.backends.iter_mut().map(|b| &mut b.servers).chain(config.listens.iter_mut().map(|l| &mut l.servers)) {
        servers.shrink_to_fit();
    }
    Ok(config)
}

/// Every `do-resolve` names a section (`check_action_do_resolve`): one alert per rule that
/// does not, then the load fails.
fn check_do_resolve(listens: &mut [ListenSection], frontends: &mut [FrontendSection], backends: &mut [BackendSection], sections: &[crate::ast::ResolversSection]) -> Result<(), ConfigError> {
    use crate::ast::{HttpReqAction, TcpReqContentAction};
    let all = listens
        .iter_mut()
        .map(|l| (l.name.as_str(), &mut l.tcp_req_content_rules, &mut l.http_req_rules))
        .chain(frontends.iter_mut().map(|f| (f.name.as_str(), &mut f.tcp_req_content_rules, &mut f.http_req_rules)))
        .chain(backends.iter_mut().map(|b| (b.name.as_str(), &mut b.tcp_req_content_rules, &mut b.http_req_rules)));
    let mut alerts = Vec::new();
    for (px, tcp, http) in all {
        let rules = tcp
            .iter_mut()
            .filter_map(|r| if let TcpReqContentAction::DoResolve(d) = &mut r.action { Some(d) } else { None })
            .chain(http.iter_mut().filter_map(|r| if let HttpReqAction::DoResolve(d) = &mut r.action { Some(d) } else { None }));
        for d in rules {
            match sections.iter().position(|r| r.name == d.resolvers) {
                Some(i) => d.section_idx = u32::try_from(i).unwrap_or(u32::MAX),
                None => alerts.push((0, format!("Proxy '{px}': Can't find resolvers section '{}' for do-resolve action.", d.resolvers))),
            }
        }
    }
    if alerts.is_empty() { Ok(()) } else { Err(ConfigError::alerts(alerts)) }
}

/// Every server's `resolvers` names a section (`resolvers_finalize_config`): `HAProxy`'s alert
/// for each one that does not, then the load fails.
/// Every server's `healthcheck` names a `healthcheck` section (`srv_parse_healthcheck`):
/// one alert per server whose own or inherited (from `default-server`) healthcheck does
/// not, then the load fails.
fn check_server_healthchecks(listens: &[ListenSection], backends: &[BackendSection], sections: &[crate::ast::HealthcheckSection]) -> Result<(), ConfigError> {
    let all = listens
        .iter()
        .filter(|l| !l.disabled)
        .map(|l| ("listen", l.name.as_str(), &l.servers, &l.server_extras, l.default_server.as_ref()))
        .chain(backends.iter().filter(|b| !b.disabled).map(|b| ("backend", b.name.as_str(), &b.servers, &b.server_extras, b.default_server.as_deref())));
    let mut alerts = Vec::new();
    for (_kind, _px, servers, extras, default_server) in all {
        for (idx, name) in &extras.healthcheck {
            if !sections.iter().any(|h| h.name == name.as_ref()) {
                let srv = servers.get(*idx as usize).map_or("", |s| s.id.as_str());
                alerts.push((0, format!("healthcheck section '*healthcheck-{name}' not found for server '{srv}'.")));
            }
        }
        if let Some(ds) = default_server {
            if let Some(name) = &ds.healthcheck {
                if !sections.iter().any(|h| h.name == name.as_ref()) {
                    // HAProxy reports the default-server's healthcheck against each server
                    // that inherits it (`srv_parse_healthcheck`).
                    for srv in servers {
                        alerts.push((0, format!("healthcheck section '*healthcheck-{name}' not found for server '{}'.", srv.id)));
                    }
                }
            }
        }
    }
    if alerts.is_empty() { Ok(()) } else { Err(ConfigError::alerts(alerts)) }
}

fn check_server_resolvers(
    listens: &[ListenSection],
    backends: &[BackendSection],
    peers: &[crate::ast::PeersSection],
    sections: &[crate::ast::ResolversSection],
) -> Result<(), ConfigError> {
    let all = listens
        .iter()
        .filter(|l| !l.disabled)
        .map(|l| ("proxy", l.name.as_str(), &l.servers, &l.server_extras))
        .chain(backends.iter().filter(|b| !b.disabled).map(|b| ("backend", b.name.as_str(), &b.servers, &b.server_extras)));
    let mut alerts = Vec::new();
    for (kind, px, servers, extras) in all {
        for (idx, _line, sec) in &extras.resolvers_refs {
            if !sections.iter().any(|r| *r.name == **sec) {
                let srv = servers.get(*idx as usize).map_or("", |s| s.id.as_str());
                alerts.push((0, format!("{kind} '{px}', server '{srv}': unable to find required resolvers '{sec}'")));
            }
        }
    }
    for (section, peer) in peers.iter().flat_map(|s| s.remotes.iter().map(move |p| (s, p))) {
        let wanted = peer.follow.as_ref().and_then(|f| f.resolvers.as_deref());
        if let Some(sec) = wanted.filter(|sec| !sections.iter().any(|r| r.name == *sec)) {
            alerts.push((peer.line, format!("{{at}} : peers '{}', peer '{}': unable to find required resolvers '{sec}'", section.name, peer.name)));
        }
    }
    for (section, t) in peers.iter().filter_map(|s| Some((s, s.template.as_ref()?))) {
        if let Some(sec) = t.name.resolvers.as_deref().filter(|sec| !sections.iter().any(|r| r.name == *sec)) {
            alerts.push((t.line, format!("{{at}} : peers '{}', 'peer-template': unable to find required resolvers '{sec}'", section.name)));
        }
    }
    if alerts.is_empty() { Ok(()) } else { Err(ConfigError::alerts(alerts)) }
}

thread_local! {
    /// `-dr`: a server whose name does not resolve starts in maintenance instead of failing
    /// the load (`GTUNE_RESOLVE_DONTFAIL`).
    static RESOLVE_DONTFAIL: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

thread_local! {
    /// This process is the `-W` master (no worker child yet): the implicit `default`
    /// resolvers section is not created in it (`resolvers_create_default`'s `if (master)`).
    static MASTER_PROCESS: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// The next [`parse_str`] on this thread runs in the `-W` master process.
pub fn set_master_process(on: bool) {
    MASTER_PROCESS.with(|c| c.set(on));
}

/// Whether the next [`parse_str`] on this thread runs in the `-W` master process.
pub(crate) fn in_master_process() -> bool {
    MASTER_PROCESS.with(|c| c.get())
}

thread_local! {
    /// `global.tune.nb_stk_ctr` as of the line being parsed: `tune.stick-counters`, or 3
    /// (`MAX_SESS_STKCTR`) when the `global` section does not set it. The `track-sc*` and
    /// `sc-inc-gpc*` / `sc-add-gpc*` / `sc-set-gpt*` rule parsers read it the way `HAProxy`
    /// reads the global: at the point the rule line is parsed, so a `tune.stick-counters`
    /// written in a `global` section only binds rules parsed after it. Alcyon implements
    /// 0..=100 slots; `parse_str` resets it to 3.
    static STICK_COUNTERS: std::cell::Cell<u8> = const { std::cell::Cell::new(3) };
}

/// The whole-word `strtol` the `tune.stick-counters` and `sc-*` parsers rely on, measured
/// against the oracle: an optional sign, then as many digits as there are; overflow
/// saturates at `i64::MIN`/`MAX` and then truncates to `i32` the way the `int` there does.
/// `None` when the word holds no number at all, or when it ends before the word does
/// (`*error != 0` in `stk_parse_stick_counters` and the action parsers).
pub(crate) fn strtol_word(word: &str) -> Option<i32> {
    let (neg, rest) = match word.strip_prefix('-') {
        Some(d) => (true, d),
        None => match word.strip_prefix('+') {
            Some(d) => (false, d),
            None => (false, word),
        },
    };
    if rest.is_empty() {
        // No digit: `strtol` reads 0, but only the empty word consumes it (a bare
        // `tune.stick-counters` is valid and means 0); a sign alone leaves `*error` on it.
        return (!neg).then_some(0);
    }
    if !rest.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    // `strtol` clamps at `LONG_MIN`/`LONG_MAX` on overflow, sign included.
    let mut saturated: Option<i64> = None;
    let mut value: i64 = 0;
    for b in rest.bytes() {
        if saturated.is_some() {
            continue;
        }
        match value.checked_mul(10).and_then(|v| v.checked_add(i64::from(b - b'0'))) {
            Some(v) => value = v,
            None => saturated = Some(if neg { i64::MIN } else { i64::MAX }),
        }
    }
    let signed = match saturated {
        Some(clamped) => clamped,
        None => if neg { -value } else { value },
    };
    Some(signed as i32)
}

/// `-dr` on the command line, for the next [`parse_str`] on this thread.
pub fn set_resolve_dontfail(on: bool) {
    RESOLVE_DONTFAIL.with(|c| c.set(on));
}

/// `srv_init_addr`: each server of an enabled backend whose address is a name gets its
/// first address, by its `init-addr` methods in order (`srv_iterate_initaddr`); `last` is
/// what `server_state_file::read_names` found for it. Returns the
/// notices to print; a server no method gives an address fails the load with `HAProxy`'s
/// alerts, every such server's, then one summary (A.t0, d6).
/// The same for the peers with `resolvers` (T684), which wait for them without an address.
fn resolve_server_addrs(
    listens: &mut [ListenSection],
    backends: &mut [BackendSection],
    peers: &mut [crate::ast::PeersSection],
) -> Result<Vec<crate::ast::global::LoadWarning>, ConfigError> {
    let mut notices = Vec::new();
    let mut alerts: Vec<(usize, String)> = Vec::new();
    let sections = listens
        .iter_mut()
        .filter(|l| !l.disabled)
        .map(|l| (l.name.as_str(), &mut l.servers, &mut l.server_extras))
        .chain(backends.iter_mut().filter(|b| !b.disabled).map(|b| (b.name.as_str(), &mut b.servers, &mut b.server_extras)));
    for (px, servers, extras) in sections {
        for entry in &mut extras.names {
            let Some(srv) = servers.get_mut(entry.index as usize) else { continue };
            // The first slot of a `server-template` is named by its prefix (A.t12).
            let who = entry.template.as_deref().map_or_else(|| format!("server {px}/{}", srv.id), |t| format!("server-template {px}/{t}"));
            first_addr(entry, &mut srv.addr, &who, "disabling server", &mut notices, &mut alerts);
        }
    }
    for p in peers.iter_mut().flat_map(|s| &mut s.remotes) {
        if let Some(entry) = &mut p.follow {
            first_addr(entry, &mut p.addr, &format!("peer {}", p.name), "waiting for 'resolvers'", &mut notices, &mut alerts);
        }
    }
    if alerts.is_empty() {
        return Ok(notices);
    }
    alerts.push((0, "Failed to initialize server(s) addr.".to_string()));
    Err(ConfigError::alerts(alerts))
}

/// The first address of one name; `without` says what comes of having none.
fn first_addr(
    entry: &mut crate::ast::ServerName,
    addr: &mut std::net::SocketAddr,
    who: &str,
    without: &str,
    notices: &mut Vec<crate::ast::global::LoadWarning>,
    alerts: &mut Vec<(usize, String)>,
) {
    use crate::ast::global::{LoadWarning, WarnStyle};
    use crate::ast::InitAddrMethod as M;
    let dontfail = RESOLVE_DONTFAIL.with(std::cell::Cell::get);
    let name = &*entry.fqdn;
    let line = entry.line as usize;
    let mut methods = entry.init_addr;
    if methods.methods == 0 {
        // `last,libc`. With `resolvers`, `none`, so that the resolver gives the
        // address (`srv_iterate_initaddr`).
        methods.push(M::Last);
        methods.push(M::Libc);
        if entry.resolvers.is_some() {
            methods.push(M::None);
        }
    }
    if dontfail {
        methods.push(M::None);
    }
    let mut failed = false;
    let mut done = false;
    for m in methods.iter() {
        match m {
            // The server-state file's address (`srv_apply_lastaddr`); none: skipped.
            M::Last => match entry.last_addr.as_deref().map(str::parse::<std::net::IpAddr>) {
                Some(Ok(ip)) => {
                    addr.set_ip(ip);
                    done = true;
                }
                Some(Err(_)) => failed = true,
                None => {}
            },
            // An SRV name (`_...`) is no host name: libc is no method for it.
            M::Libc if name.starts_with('_') => {}
            M::Libc => match address::libc_resolve_family(name, entry.family) {
                Some(ip) => {
                    addr.set_ip(ip);
                    done = true;
                }
                None => failed = true,
            },
            M::None => {
                entry.unresolved = true;
                if failed {
                    let text = format!("{{at}} : '{who}' : could not resolve address '{name}', {without}.");
                    notices.push(LoadWarning { line, alert: false, text, style: WarnStyle::Notice });
                }
                done = true;
            }
            M::Ip => {
                if let Some(ip) = methods.ip {
                    addr.set_ip(ip);
                }
                if failed {
                    let text = format!(
                        "{{at}} : '{who}' : could not resolve address '{name}', falling back to configured address."
                    );
                    notices.push(LoadWarning { line, alert: false, text, style: WarnStyle::Notice });
                }
                done = true;
            }
        }
        if done {
            break;
        }
    }
    if !done {
        let what = if failed { "could not resolve" } else { "no method found to resolve" };
        alerts.push((line, format!("{{at}} : '{who}' : {what} address '{name}'.")));
    }
}

/// `path` under `base` when it is relative (`ssl_sock_load_cert_file`, `ssl_store_load_locations_file`
/// join them with a `/`); an absolute path is kept.
fn under_base(base: Option<&str>, path: &mut String) {
    if let Some(base) = base.filter(|_| !path.starts_with('/')) {
        *path = format!("{base}/{path}");
    }
}

fn rebase_server_ssl(ssl: &mut ServerSsl, crt_base: Option<&str>, ca_base: Option<&str>) {
    if let Some(p) = ssl.crt.as_mut() {
        under_base(crt_base, p);
    }
    // `@system-ca` is not a path.
    if let Some(p) = ssl.ca_file.as_mut().filter(|p| !p.starts_with('@')) {
        under_base(ca_base, p);
    }
    if let Some(p) = ssl.crl_file.as_mut() {
        under_base(ca_base, p);
    }
}

/// Global `crt-base` / `ca-base`: HAProxy applies them when it loads the files, after the
/// whole configuration is read, so the keyword may follow the sections that use it. Alcyon
/// loads from the paths the AST carries, so they are rewritten here.
fn apply_ssl_bases(
    global: &GlobalSection,
    listens: &mut [ListenSection],
    frontends: &mut [FrontendSection],
    backends: &mut [BackendSection],
    log_forwards: &mut [LogForwardSection],
) {
    let (crt_base, ca_base) = (global.crt_base.as_deref(), global.ca_base.as_deref());
    if crt_base.is_none() && ca_base.is_none() {
        return;
    }
    let lf_binds = log_forwards.iter_mut().flat_map(|lf| lf.binds.iter_mut()).filter_map(|b| {
        if let crate::ast::LogForwardBind::Tcp(bind) = b { Some(bind) } else { None }
    });
    let binds = listens
        .iter_mut()
        .flat_map(|l| l.binds.iter_mut())
        .chain(frontends.iter_mut().flat_map(|f| f.binds.iter_mut()))
        .chain(lf_binds);
    for bind in binds {
        for crt in bind.crt.iter_mut().chain(&mut bind.default_crt) {
            under_base(crt_base, crt);
        }
        // A `crt` may be a directory, a list too.
        if let Some(base) = crt_base.filter(|_| bind.crt_lists.is_some() || !bind.crt.is_empty()) {
            bind.crt_lists.get_or_insert_default().base = format!("{base}/");
        }
        if let (Some(lists), Some(base)) = (bind.crt_lists.as_deref_mut(), ca_base) {
            lists.ca_base = format!("{base}/");
        }
        if let Some(ca) = bind.client_auth.as_deref_mut() {
            for slot in [&mut ca.ca_file, &mut ca.ca_verify_file, &mut ca.crl_file] {
                if let Some(p) = slot.as_mut().filter(|p| !p.starts_with('@')) {
                    under_base(ca_base, p);
                }
            }
        }
    }
    let mut servers: Vec<&mut Server> = Vec::new();
    servers.extend(listens.iter_mut().flat_map(|l| l.servers.iter_mut()));
    servers.extend(backends.iter_mut().flat_map(|b| b.servers.iter_mut()));
    for srv in servers {
        if let Some(ssl) = srv.ssl.as_mut() {
            rebase_server_ssl(ssl, crt_base, ca_base);
        }
    }
    for ds in default_servers_mut(listens, backends) {
        rebase_server_ssl(&mut ds.ssl, crt_base, ca_base);
    }
}

/// Every `default-server` of the configuration: the unnamed ones, and the named ones that
/// `add server ... from srv:<name>` reads again at run time.
fn default_servers_mut<'a>(
    listens: &'a mut [ListenSection],
    backends: &'a mut [BackendSection],
) -> impl Iterator<Item = &'a mut crate::ast::DefaultServerConfig> {
    let listens = listens.iter_mut().flat_map(|l| l.default_server.iter_mut().chain(l.named_default_servers.values_mut()));
    listens.chain(backends.iter_mut().flat_map(|b| b.default_server.as_deref_mut().into_iter().chain(b.named_default_servers.values_mut())))
}

/// `ca-base` rewrites a ring server's `ca-file`, the same way it rewrites a server's.
fn rebase_ring_ssl(rings: &mut [crate::ast::RingSection], ca_base: Option<&str>) {
    if ca_base.is_none() {
        return;
    }
    for ring in rings.iter_mut() {
        for srv in &mut ring.servers {
            if let Some(p) = srv.ca_file.as_mut().filter(|p| !p.starts_with('@')) {
                under_base(ca_base, p);
            }
        }
    }
}

/// The TLS passes over the sections of `parse_str`, for `listens` that are not among them.
fn finish_tls(global: Option<&GlobalSection>, listens: &mut [ListenSection]) -> Result<(), ConfigError> {
    if let Some(g) = global {
        apply_ssl_bases(g, listens, &mut [], &mut [], &mut []);
    }
    resolve_ssl_paths(listens, &mut [], &mut [], &mut []);
    check_bind_lists(listens, &[])?;
    check_bind_client_auth(listens, &[], &[])?;
    apply_ssl_server_verify(global.and_then(|g| g.ssl_server_verify), listens, &mut [])?;
    if let Some(g) = global {
        apply_ssl_default_versions(g, listens, &mut [], &mut [])?;
        apply_ssl_maxrecord(g, listens, &mut [], &mut []);
        apply_issuer_chain_globals(g, listens, &mut []);
        apply_ssl_extra_files(g, listens, &mut [], &mut []);
    }
    Ok(())
}

/// Carry the `ssl-load-extra-files` / `ssl-load-extra-del-ext` global settings to every bind and
/// server, so the loader reads the private key from `<crt>.key` as `HAProxy` does. When the global
/// section leaves the defaults (`all` extra files, no extension removal), the fields are left
/// `None` and the loader applies the `HAProxy` defaults.
fn apply_ssl_extra_files(
    global: &GlobalSection,
    listens: &mut [ListenSection],
    frontends: &mut [FrontendSection],
    backends: &mut [BackendSection],
) {
    let extra_files = global.ssl_load_extra_files;
    let del_ext = global.ssl_load_extra_del_ext;
    if extra_files == SslExtraFiles::all() && !del_ext {
        return;
    }
    let binds = listens
        .iter_mut()
        .flat_map(|l| l.binds.iter_mut())
        .chain(frontends.iter_mut().flat_map(|f| f.binds.iter_mut()));
    for bind in binds {
        bind.ssl_load_extra_files = Some(extra_files);
        bind.ssl_load_extra_del_ext = Some(del_ext);
    }
    let mut servers: Vec<&mut Server> = Vec::new();
    servers.extend(listens.iter_mut().flat_map(|l| l.servers.iter_mut()));
    servers.extend(backends.iter_mut().flat_map(|b| b.servers.iter_mut()));
    for srv in servers {
        if let Some(ssl) = srv.ssl.as_mut() {
            ssl.ssl_load_extra_files = Some(extra_files);
            ssl.ssl_load_extra_del_ext = Some(del_ext);
        }
    }
}

/// Resolve the TLS file paths (`crt`, `ca-file`, `ca-verify-file`, `crl-file`) against the current
/// default-path base, after the crt-base/ca-base have been applied. HAProxy loads these files after
/// the whole configuration is read, when the working directory points at the last configuration
/// file, so a relative path is resolved against that file's directory; absolute paths and references
/// that name no file (`@system-ca`) are left alone.
fn resolve_ssl_paths(
    listens: &mut [ListenSection],
    frontends: &mut [FrontendSection],
    backends: &mut [BackendSection],
    log_forwards: &mut [LogForwardSection],
) {
    let lf_binds = log_forwards.iter_mut().flat_map(|lf| lf.binds.iter_mut()).filter_map(|b| {
        if let crate::ast::LogForwardBind::Tcp(bind) = b { Some(bind) } else { None }
    });
    let binds = listens
        .iter_mut()
        .flat_map(|l| l.binds.iter_mut())
        .chain(frontends.iter_mut().flat_map(|f| f.binds.iter_mut()))
        .chain(lf_binds);
    for bind in binds {
        for crt in bind.crt.iter_mut().chain(&mut bind.default_crt) {
            *crt = crate::default_path::resolve_path_last_file(crt);
        }
        if let Some(lists) = bind.crt_lists.as_deref_mut() {
            for (_, file) in &mut lists.files {
                *file = crate::default_path::resolve_path_last_file(file);
            }
            // The base is what comes before the name.
            for base in [&mut lists.base, &mut lists.ca_base] {
                let of = crate::default_path::resolve_path_last_file(&format!("{base}x"));
                *base = of.strip_suffix('x').unwrap_or_default().to_string();
            }
        }
        if let Some(ca) = bind.client_auth.as_deref_mut() {
            for slot in [&mut ca.ca_file, &mut ca.ca_verify_file, &mut ca.crl_file] {
                if let Some(p) = slot.as_mut() {
                    *p = crate::default_path::resolve_path_last_file(p);
                }
            }
        }
    }
    let mut servers: Vec<&mut Server> = Vec::new();
    servers.extend(listens.iter_mut().flat_map(|l| l.servers.iter_mut()));
    servers.extend(backends.iter_mut().flat_map(|b| b.servers.iter_mut()));
    for srv in servers {
        if let Some(ssl) = srv.ssl.as_mut() {
            resolve_server_ssl(ssl);
        }
    }
    for ds in default_servers_mut(listens, backends) {
        resolve_server_ssl(&mut ds.ssl);
    }
}

/// Resolve one server's SSL file paths against the current default-path base.
fn resolve_server_ssl(ssl: &mut ServerSsl) {
    if let Some(p) = ssl.crt.as_mut() {
        *p = crate::default_path::resolve_path_last_file(p);
    }
    if let Some(p) = ssl.ca_file.as_mut() {
        *p = crate::default_path::resolve_path_last_file(p);
    }
    if let Some(p) = ssl.crl_file.as_mut() {
        *p = crate::default_path::resolve_path_last_file(p);
    }
}

/// Decodes one base64 block (ignoring ASCII whitespace) into DER bytes; `None` if malformed.
pub(crate) fn decode_pem_base64(body: &str) -> Option<Vec<u8>> {
    fn val(b: u8) -> Option<u8> {
        match b {
            b'A'..=b'Z' => Some(b - b'A'),
            b'a'..=b'z' => Some(b - b'a' + 26),
            b'0'..=b'9' => Some(b - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    let mut out = Vec::new();
    let mut quad = [0u8; 4];
    let mut qlen = 0usize;
    let mut pad = 0usize;
    for b in body.bytes() {
        if b.is_ascii_whitespace() {
            continue;
        }
        if b == b'=' {
            if qlen < 2 {
                return None;
            }
            quad[qlen] = 0;
            qlen += 1;
            pad += 1;
        } else {
            if pad > 0 {
                return None;
            }
            quad[qlen] = val(b)?;
            qlen += 1;
        }
        if qlen == 4 {
            let n = (u32::from(quad[0]) << 18) | (u32::from(quad[1]) << 12) | (u32::from(quad[2]) << 6) | u32::from(quad[3]);
            out.push((n >> 16) as u8);
            if pad < 2 {
                out.push((n >> 8) as u8);
            }
            if pad == 0 {
                out.push(n as u8);
            }
            qlen = 0;
            if pad > 0 {
                break;
            }
        }
    }
    if qlen != 0 || out.is_empty() {
        return None;
    }
    Some(out)
}

/// Checks that `path` is readable and contains at least one PEM block whose label is in `labels`
/// with valid base64 DER starting with a SEQUENCE (`0x30`).
fn pem_file_has_block(path: &str, labels: &[&str]) -> bool {
    let Ok(text) = std::fs::read_to_string(path) else {
        return false;
    };
    let mut rest = text.as_str();
    while let Some(pos) = rest.find("-----BEGIN ") {
        let after_begin = &rest[pos + "-----BEGIN ".len()..];
        let Some(end_hdr) = after_begin.find("-----") else { break };
        let label = &after_begin[..end_hdr];
        let body_start = &after_begin[end_hdr + "-----".len()..];
        let end_marker = format!("-----END {label}-----");
        let Some(end_pos) = body_start.find(&end_marker) else { break };
        let body = &body_start[..end_pos];
        rest = &body_start[end_pos + end_marker.len()..];
        if labels.contains(&label) {
            if let Some(der) = decode_pem_base64(body) {
                if der.first() == Some(&0x30) {
                    return true;
                }
            }
        }
    }
    false
}

/// Checks that `path` is readable and contains at least one PEM X.509 certificate block
/// (`ssl_store_load_locations_file` in `HAProxy` `src/cfgparse-ssl.c`).
fn pem_ca_file_is_loadable(path: &str) -> bool {
    path == "@system-ca"
        || pem_file_has_block(path, &["CERTIFICATE", "X509 CERTIFICATE", "TRUSTED CERTIFICATE"])
}

/// Checks that `path` is readable and contains at least one PEM X.509 CRL block.
fn pem_crl_file_is_loadable(path: &str) -> bool {
    pem_file_has_block(path, &["X509 CRL"])
}

/// Validates bind `ca-file` / `ca-verify-file` / `crl-file` loadability, QUIC client-auth
/// refusals, and `verify optional|required` requiring a CA file (`ca-file` or `ca-verify-file`),
/// matching `HAProxy`'s `bind_parse_*` (`src/cfgparse-ssl.c`) and `ssl_sock_prepare_ctx`
/// (`src/ssl_sock.c`).
fn check_bind_client_auth(
    listens: &[ListenSection],
    frontends: &[FrontendSection],
    log_forwards: &[LogForwardSection],
) -> Result<(), ConfigError> {
    let check_one = |section: &str, proxy_name: &str, bind: &BindConfig| -> Result<(), ConfigError> {
        let Some(ca) = bind.client_auth.as_deref() else {
            return Ok(());
        };
        let bind_arg = if ca.bind_arg.is_empty() { bind.display_addr() } else { ca.bind_arg.clone() };
        for (kw, path) in [
            ("ca-file", ca.ca_file.as_deref()),
            ("ca-verify-file", ca.ca_verify_file.as_deref()),
        ] {
            if let Some(path) = path {
                if !pem_ca_file_is_loadable(path) {
                    return Err(ConfigError::new(
                        bind.line,
                        1,
                        format!("'bind {bind_arg}' in section '{section}' : '{kw}' : unable to load {path}"),
                    ));
                }
            }
        }
        if let Some(path) = ca.crl_file.as_deref() {
            if !pem_crl_file_is_loadable(path) {
                return Err(ConfigError::new(
                    bind.line,
                    1,
                    format!("'bind {bind_arg}' in section '{section}' : 'crl-file' : unable to load {path}"),
                ));
            }
        }
        if bind.quic {
            let quic_unsupported = if matches!(ca.verify, crate::ast::BindVerify::Optional | crate::ast::BindVerify::Required) {
                Some("verify")
            } else if ca.ca_verify_file.is_some() {
                Some("ca-verify-file")
            } else if ca.crl_file.is_some() {
                Some("crl-file")
            } else if !ca.crt_ignore_err.is_empty() {
                Some("crt-ignore-err")
            } else if !ca.ca_ignore_err.is_empty() {
                Some("ca-ignore-err")
            } else {
                None
            };
            if let Some(kw) = quic_unsupported {
                return Err(ConfigError::new(
                    bind.line,
                    1,
                    format!("'bind {bind_arg}' in section '{section}' : '{kw}' is not supported on QUIC binds yet"),
                ));
            }
        }
        if bind.ssl
            && matches!(ca.verify, crate::ast::BindVerify::Optional | crate::ast::BindVerify::Required)
            && ca.ca_file.is_none()
            && ca.ca_verify_file.is_none()
        {
            return Err(ConfigError::alerts(vec![(
                bind.line,
                format!("Proxy '{proxy_name}': verify is enabled but no CA file specified for bind '{bind_arg}' at {{at}}."),
            )]));
        }
        Ok(())
    };
    for l in listens {
        for bind in &l.binds {
            check_one("listen", &l.name, bind)?;
        }
    }
    for f in frontends {
        for bind in &f.binds {
            check_one("frontend", &f.name, bind)?;
        }
    }
    for lf in log_forwards {
        for b in &lf.binds {
            if let crate::ast::LogForwardBind::Tcp(bind) = b {
                check_one("log-forward", &lf.name, bind)?;
            }
        }
    }
    Ok(())
}

/// Global `ssl-server-verify`: what a `server` line's `verify` is when it does not say
/// (`ssl_sock_prepare_srv_ctx`). `none` turns verification off for those, and it is also
/// what decides whether a TLS server with no CA file is refused: only one that verifies is.
/// Done once the whole file is read, because the keyword may come after the servers.
///
/// # Errors
/// The first TLS server that verifies without a CA file, in `HAProxy`'s words.
fn apply_ssl_server_verify(
    default: Option<SslVerify>,
    listens: &mut [ListenSection],
    backends: &mut [BackendSection],
) -> Result<(), ConfigError> {
    let none = default == Some(SslVerify::None);
    let mut sections: Vec<(&str, &mut Vec<Server>, &ServerExtras)> = Vec::new();
    for l in listens.iter_mut() {
        sections.push((&l.name, &mut l.servers, &l.server_extras));
    }
    for b in backends.iter_mut() {
        sections.push((&b.name, &mut b.servers, &b.server_extras));
    }
    let mut alerts = Vec::new();
    for (px, servers, extras) in sections {
        for e in extras.no_ca.iter().filter(|e| e.explicit || !none) {
            alerts.push((e.line, format!("{{at}} : 'server {px}/{}' : {}", e.server, no_ca_text(none))));
        }
        if none {
            for ssl in servers.iter_mut().filter_map(|s| s.ssl.as_mut()).filter(|s| s.verify.is_none()) {
                ssl.verify = Some(SslVerify::None);
            }
        }
    }
    if alerts.is_empty() { Ok(()) } else { Err(ConfigError::alerts(alerts)) }
}

/// What `HAProxy` says of a server that verifies and has no CA file, by whether
/// `ssl-server-verify none` is set.
fn no_ca_text(default_none: bool) -> &'static str {
    if default_none {
        "verify is enabled but no CA file specified."
    } else {
        "verify is enabled by default but no CA file specified. If you're running on a LAN where you're certain to trust \
         the server's certificate, please set an explicit 'verify none' statement on the 'server' line, or use \
         'ssl-server-verify none' in the global section to disable server-side verifications by default."
    }
}

/// Validates a `ring` section's servers: a `verify required` server needs a `ca-file`
/// (`HAProxy`'s `ssl_sock_prepare_srv_ctx` message), and a `ca-file` that cannot be loaded
/// fails `-c` (`HAProxy`: "'ca-file' : unable to load <path>"). An `ssl` server that names no
/// `verify` takes the global `ssl-server-verify` first, as `HAProxy`'s ring servers do.
fn check_rings(rings: &mut [crate::ast::RingSection], global_ssl_server_verify_none: bool) -> Result<(), ConfigError> {
    for ring in rings.iter_mut() {
        for srv in &mut ring.servers {
            if srv.ssl && !srv.verify_explicit {
                srv.verify_required = !global_ssl_server_verify_none;
            }
            if !srv.ssl || !srv.verify_required {
                continue;
            }
            let who = format!("'server {}/{}'", ring.name, srv.name);
            let Some(path) = srv.ca_file.as_deref() else {
                let text = format!("{{at}} : {who} : {}", no_ca_text(global_ssl_server_verify_none));
                return Err(ConfigError::alerts(vec![(srv.line, text)]));
            };
            if !pem_ca_file_is_loadable(path) {
                return Err(ConfigError::new(
                    srv.line,
                    1,
                    format!("{who} : 'ca-file' : unable to load {path}"),
                ));
            }
        }
    }
    Ok(())
}

/// Global `ssl-default-bind-options` / `ssl-default-server-options`: the TLS version bounds
/// a `bind` or a `server` line that names none gets, one bound at a time (a line's own
/// `ssl-min-ver` wins, the default's `ssl-max-ver` still applies), and a bind's other flags. Done once the whole file
/// is read, because the keyword may come after the lines.
///
/// # Errors
/// A `bind` whose bounds, once the defaults are in, leave no version: `HAProxy`'s alert.
fn apply_ssl_default_versions(
    global: &GlobalSection,
    listens: &mut [ListenSection],
    frontends: &mut [FrontendSection],
    backends: &mut [BackendSection],
) -> Result<(), ConfigError> {
    let default = global.ssl_default_bind_versions;
    let flags = global.ssl_default_bind_flags;
    let mut alerts = Vec::new();
    let binds = listens
        .iter_mut()
        .flat_map(|l| l.binds.iter_mut().map(|b| (&l.name, b)))
        .chain(frontends.iter_mut().flat_map(|f| f.binds.iter_mut().map(|b| (&f.name, b))));
    for (name, bind) in binds.filter(|(_, b)| b.ssl) {
        let range = crate::ast::TlsRange { min: bind.min_ver, max: bind.max_ver }.or(default);
        if range.is_empty() {
            alerts.push((bind.line, format!("Proxy '{name}': all SSL/TLS versions are disabled for bind '{}' at {{at}}.", bind.addr)));
            continue;
        }
        bind.min_ver = range.min;
        bind.max_ver = range.max;
        bind.tls_tickets.get_or_insert(!flags.no_tls_tickets);
        bind.strict_sni.get_or_insert(flags.strict_sni);
        bind.prefer_client_ciphers |= flags.prefer_client_ciphers;
    }
    if !alerts.is_empty() {
        return Err(ConfigError::alerts(alerts));
    }
    let versions = crate::ast::global::ServerTlsDefaults { versions: global.ssl_default_server.versions, ..Default::default() };
    let servers = listens.iter_mut().flat_map(|l| l.servers.iter_mut()).chain(backends.iter_mut().flat_map(|b| b.servers.iter_mut()));
    for ssl in servers.filter_map(|s| s.ssl.as_mut()) {
        versions.fill(ssl);
    }
    Ok(())
}

/// What a `ciphers`, `ciphersuites`, `curves` or `ecdhe` list names that Alcyon does not have,
/// as a warning.
///
/// # Errors
/// Why the list is refused.
pub(super) fn list_warning(keyword: &str, text: &str) -> Result<Option<String>, String> {
    use crate::tls_lists as l;
    match keyword {
        "ciphers" => l::ciphers(text).map(|c| c.warning(keyword)),
        "ciphersuites" => l::ciphersuites(text).map(|c| c.warning(keyword)),
        "ecdhe" => l::groups(text).map(|c| c.warning(keyword)).map_err(|e| format!("unable to set elliptic named curve to '{text}'{e}")),
        _ => l::groups(text).map(|c| c.warning(keyword)).map_err(|e| format!("unable to set SSL curves list to '{text}'{e}")),
    }
}

thread_local! {
    /// The `ssl-default-{bind,server}-{ciphers,ciphersuites,curves}` read so far: a line gets those
    /// that stand above it (`bind_parse_ssl`, `ssl_sock_init_srv`), not those of a `global` below.
    static LISTS: std::cell::RefCell<(BindLists, crate::ast::global::ServerTlsDefaults)> = std::cell::RefCell::default();
}

/// `ciphers`, `ciphersuites` and `curves`.
type BindLists = [Option<String>; 3];

/// The `bind` defaults (`backend` false) or the `server` ones, to set one.
pub(super) fn set_default_list(backend: bool, keyword: &str, text: &str) {
    LISTS.with(|l| {
        let (bind, server) = &mut *l.borrow_mut();
        let [ciphers, suites, curves] = bind;
        let slot = match (backend, keyword) {
            (false, "ciphers") => ciphers,
            (false, "ciphersuites") => suites,
            (false, _) => curves,
            (true, "ciphers") => &mut server.ciphers,
            (true, "ciphersuites") => &mut server.ciphersuites,
            (true, _) => &mut server.curves,
        };
        *slot = Some(text.to_string());
    });
}

/// Gives a `bind ... ssl` line the default lists it does not name, and warns of what its own ones
/// name that Alcyon does not have. One that cannot be used is refused by `check_bind_lists`.
pub(super) fn default_bind_lists(bind: &mut BindConfig) {
    let own = [("ciphers", &bind.ciphers), ("ciphersuites", &bind.ciphersuites), ("curves", &bind.curves), ("ecdhe", &bind.ecdhe)];
    for text in own.into_iter().filter_map(|(k, list)| list_warning(k, list.as_deref()?).ok().flatten()) {
        warn::push(bind.line, crate::ast::global::WarnStyle::Spaced, &text);
    }
    LISTS.with(|l| {
        for (own, default) in [&mut bind.ciphers, &mut bind.ciphersuites, &mut bind.curves].into_iter().zip(&l.borrow().0) {
            if own.is_none() {
                own.clone_from(default);
            }
        }
    });
}

/// Gives a `server` line the default lists it does not name.
pub(super) fn default_server_lists(ssl: &mut crate::ast::ServerSsl) {
    LISTS.with(|l| l.borrow().1.fill(ssl));
}

/// # Errors
/// A `bind` with a list that cannot be used: `HAProxy`'s alert.
fn check_bind_lists(listens: &[ListenSection], frontends: &[FrontendSection]) -> Result<(), ConfigError> {
    let mut alerts = Vec::new();
    let binds = listens.iter().flat_map(|l| l.binds.iter().map(|b| (&l.name, b))).chain(frontends.iter().flat_map(|f| f.binds.iter().map(|b| (&f.name, b))));
    for (name, bind) in binds.filter(|(_, b)| b.ssl) {
        // `ecdhe` counts where there is no `curves`.
        let ecdhe = if bind.curves.is_some() { &None } else { &bind.ecdhe };
        for (keyword, list) in [("ciphers", &bind.ciphers), ("ciphersuites", &bind.ciphersuites), ("curves", &bind.curves), ("ecdhe", ecdhe)] {
            if let Some(Err(e)) = list.as_deref().map(|text| list_warning(keyword, text)) {
                alerts.push((bind.line, format!("Proxy '{name}': {e} for bind '{}' at {{at}}.", bind.addr)));
            }
        }
    }
    if alerts.is_empty() { Ok(()) } else { Err(ConfigError::alerts(alerts)) }
}

/// The early data one connection may send with the default `tune.bufsize` and `tune.maxrewrite`.
pub(crate) const EARLY_DATA_DEFAULT: u32 = 16384 - 1024;

/// The most early data one connection may send whatever `tune.bufsize` says: it is held in one
/// chunk of the TLS output pool (two records) until it is read.
const EARLY_DATA_CAP: usize = 2 * (16384 + 512);

/// Why no QUIC bind can take early data with these global settings: the `quinn` transport, which
/// the `relay` path runs on too, has none.
fn quic_early_data_refusal(global: Option<&GlobalSection>) -> Option<&'static str> {
    let g = global?;
    if g.quic_transport == Some(crate::ast::QuicTransportMode::Quinn) {
        Some("cannot be used on a QUIC bind with 'tune.alcyon.quic-transport quinn'")
    } else if g.h3_mux == Some(false) {
        Some("cannot be used on a QUIC bind with 'tune.alcyon.h3-path relay'")
    } else {
        None
    }
}

/// The binds with `allow-0rtt`: their limit, and the settings that cannot go with it. Alcyon
/// takes early data only with a session it holds and forgets at the first use, which is what
/// makes a replayed first flight harmless, so what removes those sessions is refused. Runs
/// before the global defaults fill in `tls_tickets`: only a bind's own `tls-tickets` conflicts.
fn apply_early_data(
    global: Option<&GlobalSection>,
    listens: &mut [ListenSection],
    frontends: &mut [FrontendSection],
) -> Result<(), ConfigError> {
    let bufsize = global.and_then(|g| g.bufsize).unwrap_or(16384);
    let maxrewrite = global.and_then(|g| g.maxrewrite).unwrap_or(1024);
    // Less than a request buffer: one that early data filled would stop the reads the client's
    // `Finished` comes in.
    let limit = bufsize.saturating_sub(maxrewrite.max(1)).clamp(1, EARLY_DATA_CAP);
    let no_cache = global.and_then(|g| g.tune_ssl_cachesize) == Some(0);
    let binds = listens.iter_mut().flat_map(|l| l.binds.iter_mut()).chain(frontends.iter_mut().flat_map(|f| f.binds.iter_mut()));
    for bind in binds.filter(|b| b.ssl && (b.allow_0rtt.is_some() || b.crt_lists.is_some())) {
        let why = if let Some(why) = quic_early_data_refusal(global).filter(|_| bind.quic) {
            why
        } else if bind.tls_tickets == Some(true) || bind.tls_ticket_keys.is_some() {
            "needs single use sessions: it cannot be used with 'tls-tickets' or 'tls-ticket-keys'"
        } else if no_cache {
            "needs the session cache: it cannot be used with 'tune.ssl.cachesize 0'"
        } else {
            // TLS sets no limit on a QUIC connection's early data (RFC 9001 4.6.1): the windows
            // of the connection do.
            let limit = if bind.quic { u32::MAX } else { u32::try_from(limit).unwrap_or(EARLY_DATA_DEFAULT) };
            if bind.allow_0rtt.is_some() {
                bind.allow_0rtt = Some(limit);
            }
            if let Some(lists) = bind.crt_lists.as_deref_mut() {
                lists.early_data = Some(Ok(limit));
            }
            continue;
        };
        if let Some(lists) = bind.crt_lists.as_deref_mut() {
            lists.early_data = Some(Err(why.to_string()));
        }
        if bind.allow_0rtt.is_none() {
            continue;
        }
        return Err(ConfigError::new(1, 1, format!("bind '{}' : 'allow-0rtt' {why} in Alcyon.", bind.addr)));
    }
    Ok(())
}

/// The effective maximum number of bytes of plaintext in one TLS record: the smaller of
/// `tune.ssl.maxrecord` and `tune.ssl.hard-maxrecord` (0 for either means that one is
/// unlimited). Alcyon has no streamer flag, so unlike `HAProxy` the maxrecord is not skipped
/// for large transfers; both limits apply to every record.
fn ssl_record_limit(maxrecord: usize, hard_maxrecord: usize) -> usize {
    let max = if maxrecord == 0 { usize::MAX } else { maxrecord };
    let hard = if hard_maxrecord == 0 { usize::MAX } else { hard_maxrecord };
    let limit = max.min(hard);
    if limit == usize::MAX { 0 } else { limit }
}

fn apply_ssl_maxrecord(
    global: &GlobalSection,
    listens: &mut [ListenSection],
    frontends: &mut [FrontendSection],
    backends: &mut [BackendSection],
) {
    let limit = ssl_record_limit(global.tune_ssl_maxrecord, global.tune_ssl_hard_maxrecord);
    let binds = listens.iter_mut().flat_map(|l| l.binds.iter_mut()).chain(frontends.iter_mut().flat_map(|f| f.binds.iter_mut()));
    for bind in binds.filter(|b| b.ssl) {
        bind.ssl_maxrecord = limit;
        bind.ssl_keylog = global.tune_ssl_keylog;
    }
    let servers = listens.iter_mut().flat_map(|l| l.servers.iter_mut()).chain(backends.iter_mut().flat_map(|b| b.servers.iter_mut()));
    for ssl in servers.filter_map(|s| s.ssl.as_mut()) {
        ssl.maxrecord = limit;
    }
}

/// Global `issuers-chain-path` / `ssl-skip-self-issued-ca`: the certificate-chain options every
/// `bind` gets (the keywords may come after the bind lines, so this is done once the whole file
/// is read).
fn apply_issuer_chain_globals(global: &GlobalSection, listens: &mut [ListenSection], frontends: &mut [FrontendSection]) {
    let issuers_chain_path = global.issuers_chain_path.as_deref();
    let skip_self_issued_ca = global.skip_self_issued_ca;
    let binds = listens.iter_mut().flat_map(|l| l.binds.iter_mut()).chain(frontends.iter_mut().flat_map(|f| f.binds.iter_mut()));
    for bind in binds {
        bind.issuers_chain_path = issuers_chain_path.map(String::from);
        bind.skip_self_issued_ca = skip_self_issued_ca;
    }
}

/// An unnamed `defaults` section, and what its `http-check` rules need to be resolved.
struct AnonDefaults {
    /// The line of its header.
    line: usize,
    /// It has `option httpchk`: only then do its `http-check` rules reach the backends.
    httpchk: bool,
    /// A `backend` (not a `listen`, whose capabilities are not a backend's alone) without `from` follows it, before the next `defaults`.
    backend_user: bool,
}

/// A kind of section that can inherit from a named `defaults` section.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Inheritor {
    Defaults,
    Listen,
    Frontend,
    Backend,
}

/// What `proxy_ref_defaults` (`src/proxy.c`) refuses when a section is initialised from a
/// named `defaults` section (`<section> ... from <name>`) that defines TCP/HTTP rules:
///
/// * another `defaults` section, or a `listen`, cannot inherit them;
/// * one section kind only can: a frontend and a backend (or listen) cannot both use it;
/// * a backend cannot inherit `tcp-request connection` or `session` rules, and a frontend
///   cannot inherit `tcp-response content` rules.
///
/// Alcyon copies the defaults into each section, so a rule would otherwise run in a section
/// where `HAProxy` has none of them. `HAProxy` words the location as `file:line`; Alcyon's
/// errors carry no file, so only the line is given.
fn check_inheritance(
    kind: Inheritor,
    tokens: &[Token],
    named: &std::collections::HashMap<String, DefaultsSection>,
    lines: &std::collections::HashMap<String, usize>,
    users: &mut std::collections::HashMap<String, Inheritor>,
    current: Option<&DefaultsSection>,
) -> Result<(), ConfigError> {
    // A section with no `from` inherits the last `defaults` section above it, and `HAProxy`
    // checks it just the same (`proxy_ref_defaults`, `src/proxy.c`).
    let at = tokens.iter().skip(1).position(|t| t.text == "from");
    // A `defaults` section with no `from` inherits nothing (`HAProxy` checks it only when it
    // names its parent), so it is never refused here.
    if kind == Inheritor::Defaults && at.is_none() {
        return Ok(());
    }
    let (def, def_name, def_at) = if let Some(at) = at {
        let Some(name_tok) = tokens.get(at + 2) else { return Ok(()) };
        let Some(def) = named.get(&name_tok.text) else { return Ok(()) };
        let def_at = lines.get(&name_tok.text).copied().unwrap_or(0);
        (def, name_tok.text.clone(), def_at)
    } else {
        let Some(def) = current else { return Ok(()) };
        let Some(name) = def.name.clone() else { return Ok(()) };
        let def_at = lines.get(&name).copied().unwrap_or(0);
        (def, name, def_at)
    };
    let l4_l5 = !def.tcp_req_conn_rules.is_empty() || !def.tcp_req_session_rules.is_empty();
    let inspect_res = !def.tcp_res_content_rules.is_empty();
    let defines_rules = l4_l5
        || inspect_res
        || !def.http_req_rules.is_empty()
        || !def.http_res_rules.is_empty()
        || !def.http_after_res_rules.is_empty()
        || !def.tcp_req_content_rules.is_empty();
    if !defines_rules {
        return Ok(());
    }
    let (line, col) = (tokens[0].line, tokens[0].col);
    let err = |msg: String| Err(ConfigError::new(line, col, msg).with_defaults_line(def_at));
    match kind {
        Inheritor::Defaults => {
            return err("a defaults section cannot inherit from a defaults section defining TCP/HTTP rules (defaults section at {defaults_at}).".to_string());
        }
        Inheritor::Listen => {
            return err("a listen section cannot inherit from a defaults section defining TCP/HTTP rules.".to_string());
        }
        Inheritor::Frontend | Inheritor::Backend => {
            if users.get(&def_name).is_some_and(|first| *first != kind) {
                return err("frontends and backends cannot inherit from the same defaults section if it defines TCP/HTTP rules (defaults section at {defaults_at}).".to_string());
            }
            if kind == Inheritor::Backend && l4_l5 {
                return err("a backend section cannot inherit from a defaults section defining 'tcp-request connection' or 'tcp-request session' rules (defaults section at {defaults_at}).".to_string());
            }
            if kind == Inheritor::Frontend && inspect_res {
                return err("a frontend section cannot inherit from a defaults section defining 'tcp-response content' rules (defaults section at {defaults_at}).".to_string());
            }
        }
    }
    users.entry(def_name).or_insert(kind);
    Ok(())
}

pub(crate) fn flush_current_section(
    cur: &mut Option<CurrentSection>,
    global: &mut Option<GlobalSection>,
    defaults: &mut Option<DefaultsSection>,
    named_defaults: &mut std::collections::HashMap<String, DefaultsSection>,
    defaults_sections: &mut Vec<DefaultsSection>,
    listens: &mut Vec<ListenSection>,
    frontends: &mut Vec<FrontendSection>,
    backends: &mut Vec<BackendSection>,
    rings: &mut Vec<RingSection>,
    log_forwards: &mut Vec<LogForwardSection>,
    resolvers: &mut Vec<crate::ast::ResolversSection>,
    crt_stores: &mut Vec<crate::ast::CrtStoreSection>,
    log_profiles: &mut Vec<LogProfileSection>,
    mailers: &mut Vec<MailersSection>,
    peers: &mut Vec<peers::Reading>,
    healthchecks: &mut Vec<crate::ast::HealthcheckSection>,
    email_alert: &EmailAlert,
    named_email_alerts: &mut std::collections::HashMap<String, EmailAlert>,
) {
    if let Some(sec) = cur.take() {
        match sec {
            CurrentSection::Global(g) => *global = Some(g),
            CurrentSection::Defaults(d) => {
                if let Some(ref name) = d.name {
                    named_defaults.insert(name.clone(), d.clone());
                    // `HAProxy` keeps every `defaults` it reads in `defaults_list`, named
                    // ones included, and checks the rules of each of them there.
                    defaults_sections.push(d.clone());
                    // The named defaults section's `email-alert`, carried outside the
                    // section for the proxy sections' `from`-style inheritance.
                    named_email_alerts.insert(name.clone(), email_alert.clone());
                }
                *defaults = Some(d);
            }
            CurrentSection::Listen(l) => listens.push(l),
            CurrentSection::Frontend(f) => frontends.push(f),
            CurrentSection::Backend(b) => backends.push(b),
            CurrentSection::Userlist(u) => register_userlist(u),
            CurrentSection::HttpErrors(name, table) => register_http_errors_section(name, table),
            CurrentSection::Ring(r) => rings.push(r),
            CurrentSection::LogForward(l) => log_forwards.push(l),
            CurrentSection::LogProfile(l) => log_profiles.push(l),
            CurrentSection::Resolvers(r) => resolvers.push(r),
            CurrentSection::CrtStore(c) => crt_stores.push(c),
            CurrentSection::Mailers(m) => mailers.push(m),
            CurrentSection::Peers(p) => peers.push(p),
            // NEW-IN-3.5: register the profile now that its section (and mask) is complete.
            // A duplicate name was already rejected at declaration time, so this cannot
            // fail here.
            CurrentSection::HttpHardening(p) => {
                let _existing = register_http_hardening_profile(p);
            }
            CurrentSection::Healthcheck(h) => healthchecks.push(h),
        }
    }
}




pub(crate) fn parse_section_directive(
    section: &mut CurrentSection,
    tokens: &[Token],
    kw: &Token,
    others: (&[BackendSection], &[ListenSection]),
    email_alert: &mut EmailAlert,
    cookie_len: usize,
    prefix: &str,
) -> Result<(), ConfigError> {
    match section {
        CurrentSection::Global(g) => parse_global_directive(g, tokens, kw),
        CurrentSection::Defaults(d) => parse_defaults_directive(d, tokens, kw, email_alert),
        CurrentSection::Listen(l) => parse_listen_directive(l, tokens, kw, others, cookie_len, prefix),
        CurrentSection::Frontend(f) => parse_frontend_directive(f, tokens, kw, cookie_len, prefix),
        CurrentSection::Backend(b) => parse_backend_directive(b, tokens, kw, others, cookie_len),
        CurrentSection::Userlist(u) => parse_userlist_directive(u, tokens, kw),
        CurrentSection::Ring(r) => ring::parse_ring_directive(r, tokens, kw),
        CurrentSection::LogForward(l) => ring::parse_log_forward_directive(l, tokens, kw),
        CurrentSection::LogProfile(l) => logprofile::parse_log_profile_directive(l, tokens, kw),
        CurrentSection::Resolvers(r) => resolvers::parse_resolvers_directive(r, tokens, kw),
        CurrentSection::CrtStore(c) => crt_store::parse_crtstore_directive(c, tokens, kw),
        CurrentSection::Mailers(m) => mailers::parse_mailers_directive(m, tokens, kw),
        CurrentSection::Peers(p) => peers::parse_directive(p, tokens, kw),
        // NEW-IN-3.5: `http-hardening` section directives toggle checks in the profile mask.
        CurrentSection::HttpHardening(p) => parse_http_hardening_directive(p, tokens, kw),
        CurrentSection::Healthcheck(h) => healthcheck::parse_healthcheck_directive(h, tokens, kw),
        CurrentSection::HttpErrors(_, table) => match kw.text.as_str() {
            "errorfile" => parse_errorfile_directive(table, tokens, kw),
            other => Err(ConfigError::new(
                kw.line,
                kw.col,
                format!("unknown keyword '{other}' in 'http-errors' section, expects 'errorfile'"),
            )),
        },
    }
}









#[allow(clippy::unnecessary_wraps)]
/// Options whose silent absence changes what the daemon *checks*, not merely what it logs.
///
/// `option httpchk GET /health` parsed into nothing and `alcyon -c` reported the config valid.
/// The server then got a bare TCP connect, so a backend accepting connections and answering
/// 500 to everything was reported UP. A health check that silently degrades is how an outage
/// is masked rather than caught, which is worse than one that never started.
///
/// This is deliberately a named list rather than a blanket refusal of unknown options.
/// Making the `global` section strictly reject unknown keywords took the reg-test board from
/// 7 passing to 1 in one commit, because `thread-groups` appears in nearly every `HAProxy`
/// reg-test. Refuse what is dangerous to ignore; keep ignoring what is merely unimplemented.
///
/// `external-check` was ignored the same way until T94. `spop-check` was on this list until
/// C0377 implemented it (a HAPROXY-HELLO / AGENT-HELLO exchange, `check_reply::spop`).
const CHECK_OPTIONS_THAT_MUST_NOT_BE_IGNORED: &[&str] = &["external-check"];

/// Options, other than checks, whose silent absence changes what reaches the server or the
/// client, or which server is used. The same policy as the list above: by name, with the
/// reason; an option `HAProxy` knows and that is not here is accepted with a warning
/// (`parser/proxy_options.rs`). An option `HAProxy` does not know is refused, as `HAProxy`
/// refuses it.
///
/// None of these appears in a reg-test that passed before T94.
const OPTIONS_THAT_MUST_NOT_BE_IGNORED: &[(&str, &str)] = &[
];






pub(crate) fn parse_no_directive(_tokens: &[Token], kw: &Token) -> Result<(), ConfigError> {
    // `no option` and `no log` are handled by the callers; HAProxy (`cfgparse-listen.c`)
    // refuses every other `no <keyword>`, and a bare `no`, with this one message.
    Err(ConfigError::new(
        kw.line,
        kw.col,
        "negation/default currently supported only for options, log, busy-polling, set-dumpable, strict-limits, insecure-fork-wanted and numa-cpu-mapping.".to_string(),
    ))
}

/// Where a `declare` line is, for the sections `HAProxy` refuses it in.
#[derive(Clone, Copy)]
pub(crate) enum DeclareIn {
    Defaults,
    Backend,
}

/// `declare` in a section that cannot have one: `HAProxy` refuses it in a `backend`
/// ("'declare' only available in frontend or listen section") and in `defaults`
/// ("'declare' not available in default section"), whatever follows it.
pub(crate) fn refuse_declare(section: DeclareIn, kw: &Token) -> Result<(), ConfigError> {
    let msg = match section {
        DeclareIn::Defaults => "'declare' not available in default section",
        DeclareIn::Backend => "'declare' only available in frontend or listen section",
    };
    Err(ConfigError::new(kw.line, kw.col, msg.to_string()))
}

/// A `declare` in a frontend or a listen that is not `declare capture` (that one has its own
/// parser, `parse_declare_capture`): `HAProxy` supports `capture` only.
pub(crate) fn parse_declare(tokens: &[Token], kw: &Token) -> Result<(), ConfigError> {
    match tokens.get(1).map(|t| t.text.as_str()) {
        None | Some("") => Err(ConfigError::new(
            kw.line,
            kw.col,
            "'declare' needs a second keyword that specify the type of declaration ('capture')".to_string(),
        )),
        Some(other) => Err(ConfigError::new(
            kw.line,
            kw.col,
            format!("unknown declaration type '{other}' (supports 'capture')"),
        )),
    }
}

pub(crate) fn parse_mode(mode: &mut Mode, tokens: &[Token], kw: &Token) -> Result<(), ConfigError> {
    if tokens.len() < 2 || tokens[1].text.is_empty() {
        return Err(ConfigError::new(kw.line, kw.col, "unknown proxy mode <>."));
    }
    let mode_token = &tokens[1];
    match mode_token.text.as_str() {
        "http" => *mode = Mode::Http,
        "tcp" => *mode = Mode::Tcp,
        "health" => *mode = Mode::Health,
        "log" => *mode = Mode::Log,
        "spop" => *mode = Mode::Spop,
        other => {
            return Err(ConfigError::new(
                mode_token.line,
                mode_token.col,
                format!("unknown proxy mode <{other}>."),
            ));
        }
    }
    Ok(())
}

/// `cookie <name> [options]`, as `cfg_parse_listen` reads it: every option HAProxy has,
/// checked as HAProxy checks them, and the line replaces any earlier one whole (the
/// defaults' included).
pub(crate) fn parse_cookie(
    cookie: &mut Option<CookieConfig>,
    tokens: &[Token],
    kw: &Token,
) -> Result<(), ConfigError> {
    let fail = |msg: String| Err(ConfigError::new(kw.line, kw.col, msg));
    if tokens.len() < 2 || tokens[1].text.is_empty() {
        return fail("'cookie' expects <cookie_name> as argument.".to_string());
    }
    let mut ck = CookieConfig { name: tokens[1].text.clone(), ..CookieConfig::default() };
    let mut i = 2;
    while let Some(opt) = tokens.get(i) {
        let arg = tokens.get(i + 1).map(|t| t.text.as_str()).filter(|a| !a.is_empty());
        match opt.text.as_str() {
            "rewrite" => ck.rewrite = true,
            "indirect" => ck.indirect = true,
            "insert" => ck.insert = true,
            "nocache" => ck.nocache = true,
            "postonly" => ck.postonly = true,
            "preserve" => ck.preserve = true,
            "prefix" => ck.prefix = true,
            "httponly" => ck.httponly = true,
            "secure" => ck.secure = true,
            "domain" => {
                let Some(d) = arg else {
                    return fail("'domain' expects <domain> as argument.".to_string());
                };
                if !d.contains('.') {
                    warn::push(
                        kw.line,
                        crate::ast::global::WarnStyle::Tight,
                        &format!("domain '{d}' contains no embedded dot, this configuration may not work properly (see RFC6265#5.2.3)."),
                    );
                }
                if let Some(c) = d.chars().find(|c| !c.is_ascii_alphanumeric() && !matches!(c, '.' | '_' | '-')) {
                    return fail(format!("character '{c}' is not permitted in domain name '{d}'."));
                }
                ck.domain = Some(match ck.domain.take() {
                    None => d.to_string(),
                    Some(prev) => format!("{prev}; domain={d}"),
                });
                i += 1;
            }
            kw_name @ ("maxidle" | "maxlife") => {
                let Some(v) = arg else {
                    let what = if kw_name == "maxidle" { "idletime" } else { "lifetime" };
                    return fail(format!("'{kw_name}' expects <{what}> in seconds as argument."));
                };
                let secs = match parse_time_secs(v) {
                    Ok(s) => s,
                    Err(TimeErr::Over) => {
                        return fail(format!(
                            "timer overflow in argument <{v}> to <{kw_name}>, maximum value is 2147483647 s (~68 years)."
                        ))
                    }
                    Err(TimeErr::Char(c)) => {
                        return fail(format!("unexpected character '{c}' in argument to <{kw_name}>."))
                    }
                };
                if kw_name == "maxidle" {
                    ck.maxidle = secs;
                } else {
                    ck.maxlife = secs;
                }
                i += 1;
            }
            "dynamic" => {
                ck.dynamic = true;
            }
            "attr" => {
                let Some(v) = arg else {
                    return fail("'attr' expects <value> as argument.".to_string());
                };
                if let Some(b) = v.bytes().find(|b| b.is_ascii_control() || *b == b';') {
                    return fail(format!("character '%x{b:02X}' is not permitted in attribute value."));
                }
                ck.attrs = Some(match ck.attrs.take() {
                    None => v.to_string(),
                    Some(prev) => format!("{prev}; {v}"),
                });
                i += 1;
            }
            _ => {
                return fail(
                    "'cookie' supports 'rewrite', 'insert', 'prefix', 'indirect', 'nocache', 'postonly', 'domain', 'maxidle', 'dynamic', 'maxlife' and 'attr' options.".to_string(),
                )
            }
        }
        i += 1;
    }
    if ck.rewrite && ck.indirect {
        return fail("cookie 'rewrite' and 'indirect' modes are incompatible.".to_string());
    }
    if u8::from(ck.rewrite) + u8::from(ck.insert) + u8::from(ck.prefix) > 1 {
        return fail("cookie 'rewrite', 'insert' and 'prefix' modes are incompatible.".to_string());
    }
    if ck.preserve && !ck.insert && !ck.indirect {
        return fail("cookie 'preserve' requires at least 'insert' or 'indirect'.".to_string());
    }
    *cookie = Some(ck);
    Ok(())
}

pub(crate) enum TimeErr {
    Over,
    Char(char),
}

/// A time in seconds as `parse_time_err(.., TIME_UNIT_S)` reads it: digits, then `us`,
/// `ms`, `s`, `m`, `h` or `d` (none: seconds), rounded up to a whole second.
pub(crate) fn parse_time_secs(text: &str) -> Result<u32, TimeErr> {
    let digits = text.bytes().take_while(u8::is_ascii_digit).count();
    if digits == 0 {
        return Err(TimeErr::Char(text.chars().next().unwrap_or('\0')));
    }
    let value: u128 = text[..digits].parse().unwrap_or(u128::MAX);
    let unit = &text[digits..];
    // (multiplier, divisor) from the unit to seconds.
    let (mul, div): (u128, u128) = if unit.is_empty() || unit.starts_with('s') {
        (1, 1)
    } else if unit.starts_with("us") {
        (1, 1_000_000)
    } else if unit.starts_with("ms") {
        (1, 1000)
    } else if unit.starts_with('m') {
        (60, 1)
    } else if unit.starts_with('h') {
        (3600, 1)
    } else if unit.starts_with('d') {
        (86400, 1)
    } else {
        return Err(TimeErr::Char(unit.chars().next().unwrap_or('\0')));
    };
    let secs = value.saturating_mul(mul).saturating_add(div - 1) / div;
    u32::try_from(secs).ok().filter(|s| *s < 0x8000_0000).ok_or(TimeErr::Over)
}

pub(crate) fn parse_contimeout(kw: &Token) -> Result<(), ConfigError> {
    Err(ConfigError::new(
        kw.line,
        kw.col,
        "'contimeout' was removed in HAProxy 2.1; use 'timeout connect' instead",
    ))
}

pub(crate) fn parse_clitimeout(kw: &Token) -> Result<(), ConfigError> {
    Err(ConfigError::new(
        kw.line,
        kw.col,
        "'clitimeout' was removed in HAProxy 2.1; use 'timeout client' instead",
    ))
}

pub(crate) fn parse_srvtimeout(kw: &Token) -> Result<(), ConfigError> {
    Err(ConfigError::new(
        kw.line,
        kw.col,
        "'srvtimeout' was removed in HAProxy 2.1; use 'timeout server' instead",
    ))
}

/// Where a `timeout` keyword applies, for the capability warning (`proxy_parse_timeout`,
/// `src/proxy.c`): `client-fin` needs the frontend capability, `server-fin` the backend one.
/// A `defaults` or `listen` section has both, so neither is warned there.
pub(crate) enum TimeoutCap<'a> {
    /// Both capabilities (a `defaults` or `listen` section): no capability warning.
    Both,
    /// A frontend: no backend capability, so `server-fin` is kept but warned as ignored.
    Frontend(&'a str),
    /// A backend: no frontend capability, so `client-fin` is kept but warned as ignored.
    Backend(&'a str),
}

pub(crate) fn parse_timeout_directive(
    timeouts: &mut TimeoutConfig,
    tokens: &[Token],
    kw: &Token,
    cap: &TimeoutCap,
) -> Result<(), ConfigError> {
    // `proxy_parse_timeout` (src/proxy.c), measured on 3.5-dev8: the word first, then the
    // value. `handshake` is in HAProxy's list and refused by it all the same.
    let target = tokens.get(1).map_or("", |t| t.text.as_str());
    let slot = match target {
        "connect" => &mut timeouts.connect,
        "client" => &mut timeouts.client,
        "server" => &mut timeouts.server,
        "http-request" => &mut timeouts.http_request,
        "http-keep-alive" => &mut timeouts.http_keep_alive,
        "check" => &mut timeouts.check,
        "queue" => &mut timeouts.queue,
        "tunnel" => &mut timeouts.tunnel,
        "tarpit" => &mut timeouts.tarpit,
        // `mode tcp`: once a side has sent its FIN, this replaces that side's I/O timeout
        // (`sc_set_hcto`, `src/stconn.c`).
        "client-fin" => &mut timeouts.client_fin,
        "server-fin" => &mut timeouts.server_fin,
        // The handshake's timeout (the PROXY or NetScaler header, or the TLS accept) before
        // the session begins; `proxy_parse_timeout` keeps it, frontend-capability only.
        "client-hs" => &mut timeouts.client_hs,
        _ => {
            return Err(ConfigError::new(
                kw.line,
                kw.col,
                format!(
                    "'timeout' supports 'client', 'server', 'connect', 'check', 'queue', 'handshake', 'http-keep-alive', \
                     'http-request', 'tunnel', 'tarpit', 'client-fin' and 'server-fin' (got '{target}')"
                ),
            ));
        }
    };
    let Some(value) = tokens.get(2).filter(|t| !t.text.is_empty()) else {
        return Err(ConfigError::new(kw.line, kw.col, format!("'timeout {target}' expects an integer value (in milliseconds)")));
    };
    let dur = parse_timer(value, "timeout", |a| format!("timer overflow in argument '{a}' to 'timeout {target}' {TIMER_LIMIT}"))
        .map_err(|e| {
            if e.message.starts_with("timer overflow") {
                return e;
            }
            let rest = value.text.trim_start_matches(|c: char| c.is_ascii_digit());
            let unit = ["ms", "s", "m", "h", "d"].into_iter().find(|u| rest.starts_with(u)).map_or(0, str::len);
            let bad = rest[unit..].chars().next().unwrap_or_default();
            ConfigError::new(value.line, value.col, format!("unexpected character '{bad}' in 'timeout {target}'"))
        })?;
    if let Some(extra) = tokens.get(3) {
        return Err(ConfigError::new(
            extra.line,
            extra.col,
            format!("'timeout {target}' : unexpected extra argument '{}' after value '{}'.", extra.text, value.text),
        ));
    }
    // `proxy_parse_timeout`: a timeout that needs a capability the section lacks is kept but
    // warned as ignored. `client-fin` and `client-hs` need the frontend capability,
    // `server-fin` the backend one; a `defaults`/`listen` section has both, so none is warned
    // there.
    if let TimeoutCap::Backend(name) = cap {
        if target == "client-fin" || target == "client-hs" {
            warn::push(kw.line, crate::ast::global::WarnStyle::Spaced, &format!("'timeout {target}' will be ignored because backend '{name}' has no frontend capability"));
        }
    }
    if let TimeoutCap::Frontend(name) = cap {
        if target == "server-fin" {
            warn::push(kw.line, crate::ast::global::WarnStyle::Spaced, &format!("'timeout server-fin' will be ignored because frontend '{name}' has no backend capability"));
        }
    }
    *slot = Some(dur);
    Ok(())
}

/// `option redispatch [<interval>]` (`cfgparse-listen.c`): the interval is read with
/// `atol`, so a non-numeric one is 0, and 0 clears the option. Without one the default is
/// -1, a redispatch on the last retry.
pub(crate) fn set_redispatch(on: &mut bool, after: &mut i32, tokens: &[Token]) {
    *after = -1;
    *on = true;
    if let Some(arg) = tokens.get(2) {
        *after = atol(&arg.text);
        if *after == 0 {
            *on = false;
        }
    }
}

/// C `atol`: leading blanks, an optional sign, then digits; anything after is ignored and
/// no digit is 0. Out-of-range values saturate.
fn atol(s: &str) -> i32 {
    let t = s.trim_start();
    let (neg, digits) = match t.as_bytes().first() {
        Some(b'-') => (true, &t[1..]),
        Some(b'+') => (false, &t[1..]),
        _ => (false, t),
    };
    let mut n: i64 = 0;
    for b in digits.bytes().take_while(u8::is_ascii_digit) {
        n = (n * 10 + i64::from(b - b'0')).min(i64::from(i32::MAX));
    }
    i32::try_from(if neg { -n } else { n }).unwrap_or(0)
}

pub(crate) fn parse_retries(retries: &mut u32, tokens: &[Token], kw: &Token) -> Result<(), ConfigError> {
    if tokens.len() < 2 || tokens[1].text.is_empty() {
        return Err(ConfigError::new(
            kw.line,
            kw.col,
            "<retries> expects an integer argument (dispatch counts for one).",
        ));
    }
    let r = parse_u32(&tokens[1], "retries")?;
    *retries = r;
    Ok(())
}

/// `retry-on <keyword>...`, replacing what was set before (`proxy_parse_retry_on`).
pub(crate) fn parse_retry_on(retry_on: &mut u32, tokens: &[Token], kw: &Token) -> Result<(), ConfigError> {
    use crate::ast::{RE_CONN_FAILED, RE_DISCONNECTED, RE_EARLY_ERROR, RE_JUNK_RESPONSE, RE_STATUSES, RE_TIMEOUT};
    let words: Vec<&str> = tokens.iter().skip(1).map(|t| t.text.as_str()).take_while(|w| !w.is_empty()).collect();
    if words.is_empty() {
        return Err(ConfigError::new(kw.line, kw.col, "'retry-on' needs at least one keyword to specify when to retry"));
    }
    let mut bits = 0;
    for (i, w) in words.iter().enumerate() {
        bits |= match *w {
            "conn-failure" => RE_CONN_FAILED,
            "empty-response" => RE_DISCONNECTED,
            "response-timeout" => RE_TIMEOUT,
            "0rtt-rejected" => RE_EARLY_ERROR,
            "junk-response" => RE_JUNK_RESPONSE,
            "all-retryable-errors" => {
                RE_CONN_FAILED | RE_DISCONNECTED | RE_TIMEOUT | RE_EARLY_ERROR | RE_JUNK_RESPONSE
                    | RE_STATUSES.iter().filter(|(s, _)| matches!(s, 500 | 502 | 503 | 504)).fold(0, |a, (_, b)| a | b)
            }
            "none" => {
                if i != 0 || words.len() > 1 {
                    return Err(ConfigError::new(kw.line, kw.col, "'retry-on' 'none' keyword only usable alone"));
                }
                0
            }
            other => match other.parse::<u16>().ok().and_then(|n| RE_STATUSES.iter().find(|(s, _)| *s == n)) {
                Some((_, b)) => *b,
                None => return Err(ConfigError::new(kw.line, kw.col, format!("'retry-on': unknown keyword '{other}'"))),
            },
        };
    }
    *retry_on = bits;
    Ok(())
}

/// `backlog <n>` of a proxy (HAProxy `cfg_parse_listen`: `"backlog"` -> `curproxy->backlog`).
pub(crate) fn parse_backlog(backlog: &mut u32, tokens: &[Token], kw: &Token) -> Result<(), ConfigError> {
    if tokens.len() < 2 || tokens[1].text.is_empty() {
        return Err(ConfigError::new(kw.line, kw.col, "'backlog' expects an integer argument."));
    }
    *backlog = parse_u32(&tokens[1], "backlog")?;
    Ok(())
}

pub(crate) fn parse_maxconn(maxconn: &mut u32, tokens: &[Token], kw: &Token) -> Result<(), ConfigError> {
    if tokens.len() < 2 || tokens[1].text.is_empty() {
        return Err(ConfigError::new(
            kw.line,
            kw.col,
            "<maxconn> expects an integer argument.",
        ));
    }
    let m = parse_u32(&tokens[1], "maxconn")?;
    *maxconn = m;
    Ok(())
}

/// `max-session-srv-conns <nb>`: C `atoi`; at 0 or less a session keeps no idle connection.
pub(crate) fn parse_max_session_srv_conns(max: &mut Option<u32>, tokens: &[Token], kw: &Token) -> Result<(), ConfigError> {
    if let Some(extra) = tokens.get(2).filter(|t| !t.text.is_empty()) {
        return Err(ConfigError::new(kw.line, kw.col, format!("'{}' cannot handle unexpected argument '{}'.", kw.text, extra.text)));
    }
    let Some(n) = tokens.get(1).filter(|t| !t.text.is_empty()) else {
        return Err(ConfigError::new(kw.line, kw.col, format!("'{}' expects an integer argument.", kw.text)));
    };
    *max = Some(u32::try_from(atol(&n.text) as i32).unwrap_or(0));
    Ok(())
}

/// `fullconn <n>` in a backend (and inherited from `defaults`): the backend's dynamic
/// connection limit (`srv_dynamic_maxconn`). In a frontend it is ignored with a warning
/// (handled in `parse_frontend_directive`). C `atol`: a non-numeric argument is 0, so the
/// backend falls back to the derived default.
pub(crate) fn parse_fullconn(fullconn: &mut u32, tokens: &[Token], kw: &Token) -> Result<(), ConfigError> {
    if tokens.len() < 2 || tokens[1].text.is_empty() {
        return Err(ConfigError::new(
            kw.line,
            kw.col,
            "'fullconn' expects an integer argument.",
        ));
    }
    if let Some(extra) = tokens.get(2) {
        if !extra.text.is_empty() {
            return Err(ConfigError::new(
                kw.line,
                kw.col,
                format!("'fullconn' cannot handle unexpected argument '{}'.", extra.text),
            ));
        }
    }
    let v = atol(&tokens[1].text);
    *fullconn = u32::try_from(v).unwrap_or(0);
    Ok(())
}



/// `grace`, removed from HAProxy in 2.5: refused in every proxy section with its text.
pub(crate) fn parse_grace(kw: &Token) -> Result<(), ConfigError> {
    Err(ConfigError::new(kw.line, kw.col, "the 'grace' keyword is not supported any more since HAProxy version 2.5."))
}

pub(crate) fn parse_redisp(kw: &Token) -> Result<(), ConfigError> {
    Err(ConfigError::new(
        kw.line,
        kw.col,
        "keyword 'redisp' directive is not supported anymore since HAProxy 2.1. Use 'option redispatch'.",
    ))
}

pub(crate) fn parse_dispatch(kw: &Token) -> Result<(), ConfigError> {
    Err(ConfigError::new(
        kw.line,
        kw.col,
        "'dispatch' was removed in HAProxy 3.5; use 'server' or 'default_backend' instead",
    ))
}




pub(crate) fn parse_cliexp(kw: &Token) -> Result<(), ConfigError> {
    Err(ConfigError::new(
        kw.line,
        kw.col,
        "'cliexp' was removed in HAProxy 2.0; use 'http-request replace-path' or 'http-request replace-header' instead",
    ))
}

pub(crate) fn parse_srvexp(kw: &Token) -> Result<(), ConfigError> {
    Err(ConfigError::new(
        kw.line,
        kw.col,
        "'srvexp' was removed in HAProxy 2.0; use 'http-response replace-header' instead",
    ))
}



pub(crate) fn parse_use_backend(
    rules: &mut Vec<UseBackendRule>,
    tokens: &[Token],
    kw: &Token,
) -> Result<(), ConfigError> {
    if tokens.len() < 2 || tokens[1].text.is_empty() {
        return Err(ConfigError::new(
            kw.line,
            kw.col,
            "<use_backend> expects <backend_name> as argument.",
        ));
    }
    // The name may be a log-format expression: `HAProxy` builds it per request
    // (`process_switching_rules`) and looks the result up by name. The written text is
    // kept verbatim; the runtime decides whether it is a static name or a format.
    let backend = tokens[1].text.clone();
    let cond = if tokens.len() >= 3 {
        parse_acl_condition_from_tokens(&tokens[2..])?
    } else {
        None
    };

    rules.push(UseBackendRule { backend, cond });
    Ok(())
}

/// `use-server <server> if|unless <cond>` (`src/cfgparse-listen.c`). The condition is
/// required. A name that is a log-format expression chooses the server per request, which
/// Alcyon does not do, so it is refused rather than read as a literal name.
pub(crate) fn parse_use_server(
    rules: &mut Vec<UseServerRule>,
    tokens: &[Token],
    kw: &Token,
) -> Result<(), ConfigError> {
    if tokens.len() < 2 || tokens[1].text.is_empty() {
        return Err(ConfigError::new(kw.line, kw.col, "'use-server' expects a server name."));
    }
    if !matches!(tokens.get(2).map(|t| t.text.as_str()), Some("if" | "unless")) {
        return Err(ConfigError::new(
            kw.line,
            kw.col,
            "'use-server' requires either 'if' or 'unless' followed by a condition.",
        ));
    }
    // A log-format server name (`%` / `%[`) is allowed: it is compiled at load and evaluated
    // per request (`rule_compiled::use_server`), exactly like `use_backend`.
    // The check above leaves a condition to parse, so this never yields `None`.
    let server = tokens[1].text.clone();
    rules.extend(parse_acl_condition_from_tokens(&tokens[2..])?.map(|cond| UseServerRule { server, cond }));
    Ok(())
}

/// `force-be-switch if|unless <cond>`, in a frontend or a listen section.
pub(crate) fn parse_force_be_switch(
    rules: &mut Vec<AclCondition>,
    tokens: &[Token],
    kw: &Token,
) -> Result<(), ConfigError> {
    if !matches!(tokens.get(1).map(|t| t.text.as_str()), Some("if" | "unless")) {
        return Err(ConfigError::new(
            kw.line,
            kw.col,
            "'force-be-switch' requires either 'if' or 'unless' followed by a condition.",
        ));
    }
    // The check above leaves a condition to parse, so this never yields `None`.
    rules.extend(parse_acl_condition_from_tokens(&tokens[1..])?);
    Ok(())
}

/// `persist rdp-cookie[(<name>)]` (`proxy_parse_persist`): the name of the cookie, `msts` when the
/// statement gives none. What follows the closing parenthesis is ignored, as `HAProxy` does.
pub(crate) fn parse_persist_rdp_cookie(tokens: &[Token], kw: &Token) -> Result<String, ConfigError> {
    let err = |msg: String| Err(ConfigError::new(kw.line, kw.col, msg));
    if let Some(extra) = tokens.get(2) {
        return err(format!("'persist' cannot handle unexpected argument '{}'.", extra.text));
    }
    let Some(method) = tokens.get(1) else {
        return err("missing persist method.".to_owned());
    };
    let Some(rest) = method.text.strip_prefix("rdp-cookie") else {
        return err("unknown persist method.".to_owned());
    };
    if rest.is_empty() {
        return Ok("msts".to_owned());
    }
    match rest.strip_prefix('(').and_then(|r| r.split_once(')')) {
        Some((name, _)) if !name.is_empty() => Ok(name.to_owned()),
        // The lone quote is `HAProxy`'s.
        _ => err("persist rdp-cookie(name)' requires an rdp cookie name.".to_owned()),
    }
}

pub(crate) fn parse_persist_rule(
    rules: &mut Vec<PersistRule>,
    is_force: bool,
    tokens: &[Token],
    kw: &Token,
) -> Result<(), ConfigError> {
    // A keyword followed by something that is not `if`/`unless` is refused; a bare keyword
    // (no following keyword) is handled by the `None` below.
    if let Some(t) = tokens.get(1) {
        if !matches!(t.text.as_str(), "if" | "unless") {
            return Err(ConfigError::new(
                kw.line,
                kw.col,
                format!("'{}' requires either 'if' or 'unless' followed by a condition.", kw.text),
            ));
        }
    }
    let cond = match parse_acl_condition_from_tokens(&tokens[1..])? {
        Some(c) => c,
        None => {
            return Err(ConfigError::new(
                kw.line,
                kw.col,
                format!("'{}' requires either 'if' or 'unless' followed by a condition.", kw.text),
            ));
        }
    };
    rules.push(PersistRule { is_force, cond });
    Ok(())
}

pub(crate) fn parse_default_backend(
    def: &mut Option<String>,
    tokens: &[Token],
    kw: &Token,
) -> Result<(), ConfigError> {
    if tokens.len() < 2 || tokens[1].text.is_empty() {
        return Err(ConfigError::new(
            kw.line,
            kw.col,
            "<default_backend> expects <backend_name> as argument.",
        ));
    }
    *def = Some(tokens[1].text.clone());
    Ok(())
}






















/// Where `track [<proxy>/]<server>` of a server of `px` points: the proxy name is what
/// precedes the last `/`, and a bare name is a server of the same proxy.
#[must_use]
pub fn tracked_target<'a>(px: &'a str, spec: &'a str) -> (&'a str, &'a str) {
    spec.rsplit_once('/').unwrap_or((px, spec))
}

/// `track` is resolved when the configuration loads, the servers taken in the order they
/// are declared, as `srv_apply_track` does (`src/server.c`): the target must exist, must
/// have a check or itself track something (a later server's `track` counts), and the chain
/// it starts must not lead back to the server.
fn validate_tracking(listens: &[ListenSection], backends: &[BackendSection]) -> Result<(), ConfigError> {
    // Most configurations track nothing, and the bookkeeping below allocates per backend.
    let tracks = |servers: &[Server]| servers.iter().any(|s| s.track.is_some());
    if !listens.iter().any(|l| tracks(&l.servers)) && !backends.iter().any(|b| tracks(&b.servers)) {
        return Ok(());
    }
    let all: Vec<(&str, &[Server])> = listens
        .iter()
        .map(|l| (l.name.as_str(), l.servers.as_slice()))
        .chain(backends.iter().map(|b| (b.name.as_str(), b.servers.as_slice())))
        .collect();
    let extras: Vec<&ServerExtras> = listens.iter().map(|l| &l.server_extras).chain(backends.iter().map(|b| &b.server_extras)).collect();
    let find = |px: &str, sv: &str| -> Option<(usize, usize)> {
        let p = all.iter().position(|(n, _)| *n == px)?;
        Some((p, all[p].1.iter().position(|s| s.id == sv)?))
    };
    // The links applied so far.
    let mut link: Vec<Vec<Option<(usize, usize)>>> = all.iter().map(|(_, s)| vec![None; s.len()]).collect();
    for (p, (px, servers)) in all.iter().enumerate() {
        for (s, server) in servers.iter().enumerate() {
            let Some(spec) = &server.track else { continue };
            // HAProxy prints these after the parse, with the `server` line's place and no frame.
            let at = extras[p].track_line.iter().find(|e| e.0 as usize == s).map_or(0, |e| e.1 as usize);
            let err = |msg: String| ConfigError::alerts(vec![(at, format!("{{at}} : 'server {px}/{}' : {msg}", server.id))]);
            if server.check {
                return Err(err("unable to enable checks and tracking at the same time!".to_string()));
            }
            // `_srv_parse_finalize` (src/server.c): `init-state` (even inherited from
            // `default-server`) and `track` are refused together, before the target is sought.
            if server.init_state != crate::InitState::None {
                return Err(err("unable to set init-state and tracking at the same time!".to_string()));
            }
            let (tpx, tsv) = tracked_target(px, spec);
            if !all.iter().any(|(n, _)| *n == tpx) {
                return Err(err(format!("unable to find required proxy '{tpx}' for tracking.")));
            }
            let Some(t) = find(tpx, tsv) else {
                return Err(err(format!("unable to find required server '{tsv}' for tracking.")));
            };
            let target = &all[t.0].1[t.1];
            if !target.check && target.track.is_none() {
                return Err(err(format!("unable to use {tpx}/{tsv} for tracking as it does not have any check nor agent enabled.")));
            }
            let mut at = Some(t);
            while let Some(x) = at {
                if x == (p, s) {
                    return Err(err(format!("unable to track {tpx}/{tsv} as it belongs to a tracking chain looping back to {px}/{}.", server.id)));
                }
                at = link[x.0][x.1];
            }
            link[p][s] = Some(t);
        }
    }
    Ok(())
}

pub(crate) fn validate_config(
    global: Option<&GlobalSection>,
    listens: &[ListenSection],
    frontends: &[FrontendSection],
    backends: &[BackendSection],
    tables: &[crate::ast::SectionTable],
    proxy_order: &[(ProxyKind, usize)],
    guid_lines: &std::collections::BTreeMap<usize, usize>,
) -> Result<(), ConfigError> {
    // `option allbackups` is implemented for `roundrobin`, `static-rr`, `leastconn`,
    // `first` and `random` (any `hash-type`): another algorithm would still send
    // everything to the first backup, which the option exists to prevent.
    for (name, balance, allbackups) in listens
        .iter()
        .map(|l| (&l.name, l.balance, l.allbackups))
        .chain(backends.iter().map(|b| (&b.name, b.balance, b.allbackups)))
    {
        if allbackups
            && !matches!(
                balance,
                crate::ast::BalanceAlgorithm::RoundRobin
                    | crate::ast::BalanceAlgorithm::StaticRr
                    | crate::ast::BalanceAlgorithm::Leastconn
                    | crate::ast::BalanceAlgorithm::First
                    | crate::ast::BalanceAlgorithm::Random(_)
            )
        {
            return Err(ConfigError::after_parse(
                format!("'option allbackups' on proxy '{name}' is only implemented for 'balance roundrobin', 'static-rr', 'leastconn', 'first' and 'random' in Alcyon"),
            ));
        }
    }
    // `persist rdp-cookie` finds a server by its address and port (`proxy_finalize`).
    let rdp = backends.iter().filter(|b| b.rdp_cookie_name.is_some()).map(|b| ("backend", &b.name, &b.servers, &b.server_extras));
    let rdp = rdp.chain(listens.iter().filter(|l| l.rdp_cookie_name.is_some()).map(|l| ("proxy", &l.name, &l.servers, &l.server_extras)));
    for (kind, name, servers, extras) in rdp {
        for (i, s) in servers.iter().enumerate() {
            let i = u32::try_from(i).unwrap_or(u32::MAX);
            // `SRV_F_MAPPORTS`: no port, a port offset, or a UNIX socket.
            if s.addr.port() == 0 || extras.port_ofst.iter().any(|(j, _)| *j == i) || extras.unix.iter().any(|(j, _)| *j == i) {
                warn::push(
                    0,
                    crate::ast::global::WarnStyle::Bare,
                    &format!("{kind} '{name}' : RDP cookie persistence will not work for server '{}' because it lacks an explicit port number.", s.id),
                );
            }
        }
    }

    // `filter spoe`'s `use-backend`: the SPOE agent is reached through a `mode spop`
    // backend (`flt_spoe.c`, after the SPOE file is parsed).
    for f in frontends {
        for filter in &f.spoe_filters {
            let target = &filter.agent.use_backend;
            let be_mode = backends
                .iter()
                .find(|b| &b.name == target)
                .map(|b| b.mode)
                .or_else(|| listens.iter().find(|l| &l.name == target).map(|l| l.mode));
            let Some(mode) = be_mode else {
                return Err(ConfigError::after_parse(
                    format!(
                        "Proxy {} : unknown backend '{}' used by SPOE agent '{}' declared at {}:{}.",
                        f.name, target, filter.agent.id, filter.config, filter.agent.line
                    ),
                ));
            };
            if mode != crate::ast::Mode::Spop {
                return Err(ConfigError::after_parse(
                    format!(
                        "Proxy {} : backend '{}' used by SPOE agent '{}' declared at {}:{} must use SPOP mode.",
                        f.name, target, filter.agent.id, filter.config, filter.agent.line
                    ),
                ));
            }
        }
    }
    // `send-spoe-group` (check_send_spoe_group, flt_spoe.c): the engine must
    // be a `filter spoe` of the rule's own proxy (`flt_find_conf(px, ...)`;
    // its `engine`, or the agent id when the line names none) and the group
    // must be one of that engine's groups. Only a frontend holds `filter
    // spoe` in Alcyon, so a backend's or a listen's rule finds no engine.
    // The run time resolves the engine by name across proxies, so an engine
    // id two frontends define is refused for `send-spoe-group`
    // (docs/differences.md).
    let check_spoe_group = |own: &[crate::ast::SpoeFilter], px: &str, engine: &str, group: &str| -> Option<String> {
        let id = |filter: &crate::ast::SpoeFilter| filter.engine.clone().unwrap_or_else(|| filter.agent.id.clone());
        let Some(filter) = own.iter().find(|filter| id(filter) == engine) else {
            return Some(format!("Proxy '{px}': unable to find SPOE engine '{engine}' used by the send-spoe-group '{group}'."));
        };
        if !filter.groups.iter().any(|g| g.name == group) {
            return Some(format!("Proxy '{px}': unable to find SPOE group '{group}' into SPOE engine '{engine}' configuration."));
        }
        let defined_by = frontends.iter().filter(|f| f.spoe_filters.iter().any(|filter| id(filter) == engine)).count();
        if defined_by > 1 {
            return Some(format!(
                    "Proxy '{px}': send-spoe-group '{group}': SPOE engine '{engine}' is defined by more than one frontend, \
                     which is not implemented (give each frontend's engine its own id)."
                ));
        }
        None
    };
    // Every rule of the first proxy of the file in error is reported, in the order `HAProxy`
    // checks the rule sets.
    for &(kind, i) in proxy_order {
        let no_filters: &[crate::ast::SpoeFilter] = &[];
        let (own, px, req, res, tcp) = match kind {
            ProxyKind::Frontend => {
                let f = &frontends[i];
                (&f.spoe_filters[..], &f.name, &f.http_req_rules, &f.http_res_rules, &f.tcp_req_content_rules)
            }
            ProxyKind::Backend => {
                let b = &backends[i];
                (no_filters, &b.name, &b.http_req_rules, &b.http_res_rules, &b.tcp_req_content_rules)
            }
            ProxyKind::Listen => {
                let l = &listens[i];
                (no_filters, &l.name, &l.http_req_rules, &l.http_res_rules, &l.tcp_req_content_rules)
            }
        };
        let tcp = tcp.iter().filter_map(|r| match &r.action {
            crate::ast::TcpReqContentAction::SendSpoeGroup { engine, group } => Some((engine, group)),
            _ => None,
        });
        let req = req.iter().filter_map(|r| match &r.action {
            crate::ast::HttpReqAction::SendSpoeGroup { engine, group } => Some((engine, group)),
            _ => None,
        });
        let res = res.iter().filter_map(|r| match &r.action {
            crate::ast::HttpResAction::SendSpoeGroup { engine, group } => Some((engine, group)),
            _ => None,
        });
        let alerts: Vec<_> = tcp.chain(req).chain(res).filter_map(|(engine, group)| check_spoe_group(own, px, engine, group)).map(|text| (0, text)).collect();
        if !alerts.is_empty() {
            return Err(ConfigError::alerts(alerts));
        }
    }
    // `mode http`: `HAProxy` applies `client-fin`/`server-fin` in its HTTP multiplexers, which
    // Alcyon does not implement; a mode-http proxy that sets or inherits either is refused.
    for (mode, timeouts) in frontends
        .iter()
        .map(|f| (f.mode, &f.timeouts))
        .chain(backends.iter().map(|b| (b.mode, &b.timeouts)))
        .chain(listens.iter().map(|l| (l.mode, &l.timeouts)))
    {
        if mode != Mode::Http {
            continue;
        }
        if timeouts.client_fin.is_some() || timeouts.server_fin.is_some() {
            let which = if timeouts.client_fin.is_some() { "client-fin" } else { "server-fin" };
            return Err(ConfigError::after_parse(
                format!("'timeout {which}' is implemented for 'mode tcp' only in Alcyon"),
            ));
        }
    }
    // `http-request/response wait-for-body ... use-large-buffer` (`src/http_act.c`): the
    // large buffer is only usable when `tune.bufsize.large` is set.
    // The load stops at the first proxy of the file that has such rules, and names each of them.
    if global.and_then(|g| g.bufsize_large).is_none() {
        let sections = frontends.iter().map(|f| (&f.name, &f.http_req_rules, &f.http_res_rules))
            .chain(backends.iter().map(|b| (&b.name, &b.http_req_rules, &b.http_res_rules)))
            .chain(listens.iter().map(|l| (&l.name, &l.http_req_rules, &l.http_res_rules)));
        let first = sections
            .filter_map(|(name, req, res)| {
                let req = req.iter().filter(|r| matches!(r.rule.action, crate::ast::HttpReqAction::WaitForBody { large_buffer: true, .. })).map(|r| r.line.get());
                let res = res.iter().filter(|r| matches!(r.rule.action, crate::ast::HttpResAction::WaitForBody { large_buffer: true, .. })).map(|r| r.line.get());
                let lines: Vec<_> = req.chain(res).collect();
                lines.iter().min().copied().map(|at| (at, name, lines))
            })
            .min_by_key(|(at, ..)| *at);
        if let Some((_, name, lines)) = first {
            let alert = |l: u32| (l as usize, format!("Proxy '{name}': unable to use large buffers at {{file}}:{l}, 'tune.bufsize.large' global parameter must be set."));
            return Err(ConfigError::alerts(lines.into_iter().map(alert).collect()));
        }
    }
    // `quic` is a mux for HTTP: `src/cfgparse-listen.c` refuses it on a TCP-mode frontend.
    let mut quic_alerts = Vec::new();
    for f in frontends.iter().filter(|f| f.mode != Mode::Http) {
        for b in f.binds.iter().filter(|b| b.quic) {
            let family = if b.addr.is_ipv6() { "quic6" } else { "quic4" };
            quic_alerts.push((
                b.line,
                format!("frontend '{}' : MUX protocol 'quic' is not usable for 'bind {family}@{}' at {{at}}.", f.name, b.addr),
            ));
        }
    }
    for l in listens.iter().filter(|l| l.mode != Mode::Http) {
        for b in l.binds.iter().filter(|b| b.quic) {
            let family = if b.addr.is_ipv6() { "quic6" } else { "quic4" };
            quic_alerts.push((
                b.line,
                format!("proxy '{}' : MUX protocol 'quic' is not usable for 'bind {family}@{}' at {{at}}.", l.name, b.addr),
            ));
        }
    }
    // The h2 mux carries HTTP only, to servers too (`check_config_validity`).
    let tcp_servers = listens.iter().filter(|l| l.mode == Mode::Tcp).map(|l| (l.name.as_str(), &l.servers, &l.server_extras));
    let tcp_servers = tcp_servers.chain(backends.iter().filter(|b| b.mode == Mode::Tcp).map(|b| (b.name.as_str(), &b.servers, &b.server_extras)));
    for (name, servers, extras) in tcp_servers {
        for s in servers.iter().filter(|s| s.proto_h2) {
            let line = extras.name_lines.get(&*s.id).copied().unwrap_or_default();
            quic_alerts.push((line as usize, format!("proxy '{name}' : MUX protocol 'h2' is not usable for server '{}' at {{at}}.", s.id)));
        }
    }
    if !quic_alerts.is_empty() {
        return Err(ConfigError::alerts(quic_alerts));
    }
    for l in listens.iter().filter(|l| l.mode != Mode::Http) {
        for s in l.servers.iter().filter(|s| s.observe() == crate::ObserveMode::Layer7) {
            let line = l.server_extras.name_lines.get(s.id.as_str()).copied().unwrap_or(1) as usize;
            return Err(ConfigError::new(
                line,
                1,
                format!("'server {}/{}' : 'layer7' can only be used in http proxies.", l.name, s.id),
            ));
        }
    }
    for b in backends.iter().filter(|b| b.mode != Mode::Http) {
        for s in b.servers.iter().filter(|s| s.observe() == crate::ObserveMode::Layer7) {
            let line = b.server_extras.name_lines.get(s.id.as_str()).copied().unwrap_or(1) as usize;
            return Err(ConfigError::new(
                line,
                1,
                format!("'server {}/{}' : 'layer7' can only be used in http proxies.", b.name, s.id),
            ));
        }
    }
    // `server ... redir <prefix>` is an HTTP-only feature (`src/proxy.c`): refuse it in any
    // non-HTTP proxy. The proxy is named as `HAProxy` names it (`proxy` for a listen).
    let check_redir = |type_str: &str, name: &str, extras: &ServerExtras| -> Result<(), ConfigError> {
        let alert = |_| (0, format!("{type_str} '{name}' : server cannot have cookie or redirect prefix in non-HTTP mode."));
        let alerts: Vec<_> = extras.redir.iter().map(alert).collect();
        if alerts.is_empty() { Ok(()) } else { Err(ConfigError::alerts(alerts)) }
    };
    for l in listens.iter().filter(|l| l.mode != Mode::Http) {
        check_redir("proxy", &l.name, &l.server_extras)?;
    }
    for b in backends.iter().filter(|b| b.mode != Mode::Http) {
        check_redir("backend", &b.name, &b.server_extras)?;
    }
    let bufsize = global.and_then(|g| g.bufsize).unwrap_or(16384);
    if bufsize < 16384 {
        // `src/proxy.c`: an HTTP proxy (frontend or listen) whose `bind` offers `h2` by ALPN
        // needs a buffer a whole HTTP/2 frame fits in; one alert per such bind, naming it.
        let proxies = listens.iter().map(|l| (&l.name, l.mode, &l.binds)).chain(frontends.iter().map(|f| (&f.name, f.mode, &f.binds)));
        let mut alerts = Vec::new();
        for (name, mode, binds) in proxies {
            if mode != Mode::Http {
                continue;
            }
            for b in binds.iter().filter(|b| b.alpn.iter().any(|a| a == "h2")) {
                alerts.push((
                    b.line,
                    format!("HTTP frontend '{name}' enables HTTP/2 via ALPN at {{at}}, so global.tune.bufsize must be at least 16384 bytes ({bufsize} now)."),
                ));
            }
        }
        if !alerts.is_empty() {
            return Err(ConfigError::alerts(alerts));
        }
        // Alcyon's own refusal, where `HAProxy` loads the configuration: cleartext HTTP/2
        // (`proto h2`, `switch-mode http proto h2`) with a buffer a frame does not fit in.
        // `HAProxy` then fails every HTTP/2 request on that bind (T223); Alcyon does not start
        // a listener that cannot serve.
        let switch_h2 = |rules: &[Located<TcpReqContentRule>]| {
            rules.iter().any(|r| matches!(&r.action, TcpReqContentAction::SwitchModeHttp { proto: Some(p) } if p == "h2"))
        };
        let cleartext = listens.iter().any(|l| l.binds.iter().any(|b| b.proto.as_deref() == Some("h2")) || switch_h2(&l.tcp_req_content_rules))
            || frontends.iter().any(|f| f.binds.iter().any(|b| b.proto.as_deref() == Some("h2")) || switch_h2(&f.tcp_req_content_rules));
        if cleartext {
            return Err(ConfigError::after_parse(
                format!("'tune.bufsize' must be at least 16384 bytes when HTTP/2 is configured (got {bufsize})"),
            ));
        }
    }

    // `use-server` names are resolved when the configuration loads (`check_config_validity`).
    // A log-format name (`%` / `%[`) is resolved per request, so only static names are looked
    // up here.
    for l in listens {
        for r in &l.use_servers {
            if r.server.contains('%') {
                continue;
            }
            if !l.servers.iter().any(|s| s.id == r.server) {
                return Err(ConfigError::alerts(vec![(0, format!(
                    "proxy '{}' : unable to find server '{}' referenced in a 'use-server' rule.", l.name, r.server))]));
            }
        }
    }
    for b in backends {
        for r in &b.use_servers {
            if r.server.contains('%') {
                continue;
            }
            if !b.servers.iter().any(|s| s.id == r.server) {
                return Err(ConfigError::alerts(vec![(0, format!(
                    "backend '{}' : unable to find server '{}' referenced in a 'use-server' rule.", b.name, r.server))]));
            }
        }
    }
    // `init_srv_check` (`src/check.c`): a health check needs a port from somewhere —
    // `check port`, the port of the address of `check addr`, or the server's own port.
    // A server whose port is an offset (`+N`/`-N`) or absent is `SRV_F_MAPPORTS` and has
    // none of those: refuse, unless a `tcp-check` `connect` step carries one. `HAProxy`
    // prints one alert per such server, without file and line.
    let mut check_port_alerts: Vec<(usize, String)> = Vec::new();
    'proxies: for (ptype, name, servers, extras, tcp_check, tcp_checks) in listens
        .iter()
        .map(|l| ("proxy", &l.name, &l.servers, &l.server_extras, l.tcp_check, &l.tcp_checks))
        .chain(backends.iter().map(|b| ("backend", &b.name, &b.servers, &b.server_extras, b.tcp_check, &b.tcp_checks)))
    {
        for s in servers {
            if !s.check {
                continue;
            }
            // The port the check connects to: `check port`, then the server's own port
            // (`check addr` here carries an IP and never a port).
            if s.check_port.is_some_and(|p| p > 0) || s.addr.port() > 0 {
                continue;
            }
            // A server whose address is a name resolves at check time: `init_srv_check`
            // skips the test for non-inet addresses, and so does this one.
            let check_inet = s.pool.as_ref().and_then(|p| p.check_addr).is_some() || !s.addr.ip().is_unspecified();
            if !check_inet {
                continue;
            }
            // The `tcp-check` rules only count with `option tcp-check`; without it
            // `HAProxy` warns and ignores them, so the rule set is empty.
            let rules: &[crate::ast::TcpCheckAction] = if tcp_check { tcp_checks } else { &[] };
            let line = extras.name_lines.get(s.id.as_str()).copied().unwrap_or(0) as usize;
            let msg = if rules.is_empty() {
                format!("config: {ptype} '{name}': server '{}' has neither service port nor check port.", s.id)
            } else {
                // `get_first_tcpcheck_rule`: the first rule after comments.
                let first = rules.iter().find(|r| !matches!(r, crate::ast::TcpCheckAction::Comment(_)));
                let first_has_port = matches!(first, Some(crate::ast::TcpCheckAction::Connect { port: Some(p), .. }) if *p > 0);
                if !first_has_port {
                    format!("config: {ptype} '{name}': server '{}' has neither service port nor check port nor tcp_check rule 'connect' with port information.", s.id)
                } else if rules.iter().any(|r| matches!(r, crate::ast::TcpCheckAction::Connect { port: None, .. }) || matches!(r, crate::ast::TcpCheckAction::Connect { port: Some(0), .. })) {
                    format!("config: {ptype} '{name}': server '{}' has neither service port nor check port, and a tcp_check rule 'connect' with no port information.", s.id)
                } else {
                    continue;
                }
            };
            // `init_srv_check` returns `ERR_ABORT`: the check stops at the first one.
            check_port_alerts.push((line, msg));
            break 'proxies;
        }
    }
    if !check_port_alerts.is_empty() {
        return Err(ConfigError::alerts(check_port_alerts));
    }
    validate_tracking(listens, backends)?;
    listens.iter().try_for_each(|l| check_server_transport(l.mode, &l.server_extras))?;
    backends.iter().try_for_each(|b| check_server_transport(b.mode, &b.server_extras))?;
    validate_guids(listens, frontends, backends, proxy_order, guid_lines)?;
    stick::validate_stick_rules(listens, frontends, backends, tables)?;
    // `log backend@<name>`: the target must name a `mode log` backend (`src/log.c`,
    // `resolve_logger`). One alert per broken reference, named with the section that
    // declared the line, as HAProxy prints it.
    let mut log_alerts: Vec<(usize, String)> = Vec::new();
    let mut check_log_target = |section: &str, name: &str, logs: &[crate::ast::LogConfig]| {
        for cfg in logs {
            let Some(target_name) = cfg.target.backend_name() else { continue };
            let Some(be) = backends.iter().find(|b| b.name == target_name) else {
                log_alerts.push((cfg.line, format!(
                    "log directive declared in {section} section '{name}' at line {} uses unknown log backend '{target_name}'.",
                    cfg.line)));
                continue;
            };
            if be.mode != Mode::Log {
                log_alerts.push((cfg.line, format!(
                    "log directive declared in {section} section '{name}' at line {} uses incompatible log backend '{target_name}'.",
                    cfg.line)));
            }
        }
    };
    if let Some(g) = global {
        check_log_target("global", "global", &g.logs);
    }
    for l in listens {
        check_log_target("proxy", &l.name, &l.logs);
    }
    for f in frontends {
        check_log_target("frontend", &f.name, &f.logs);
    }
    for b in backends {
        check_log_target("backend", &b.name, &b.logs);
    }
    if !log_alerts.is_empty() {
        return Err(ConfigError::alerts(log_alerts));
    }
    backends.iter().filter(|b| b.mode == Mode::Log && !b.disabled).try_for_each(check_log_backend)
}

/// A `udp@` server is for `mode log` backends only, and those have no UNIX ones
/// (`_srv_check_proxy_mode`). The mode is the section's last one, wherever its line is.
fn check_server_transport(mode: Mode, extras: &crate::ast::server::ServerExtras) -> Result<(), ConfigError> {
    for (idx, log) in &extras.log {
        let text = if mode == Mode::Log {
            if !extras.unix.iter().any(|(i, _)| i == idx) {
                continue;
            }
            "{at} : log server address family not supported for log backend server.".to_string()
        } else if log.dgram {
            format!("{{at}} : unsupported transport for server address in '{}' backend.", mode.name())
        } else {
            continue;
        };
        return Err(ConfigError::alerts(vec![(log.line as usize, text), (0, "Fatal errors found in configuration.".to_string())]));
    }
    Ok(())
}

/// What a `mode log` backend cannot have (`postcheck_log_backend`): another way to balance than
/// `HAProxy`'s for logs, a buffer too small to exist, and servers of both kinds.
fn check_log_backend(be: &BackendSection) -> Result<(), ConfigError> {
    use crate::ast::BalanceAlgorithm as B;
    let refuse = |text: String| {
        let failed = format!("log backend '{}': failed to initialize: {text}.", be.name);
        Err(ConfigError::alerts(vec![(0, failed), (0, "Fatal errors found in configuration.".to_string())]))
    };
    if !matches!(be.balance, B::RoundRobin | B::Random(_)) {
        return Err(ConfigError::alerts(vec![
            (0, format!("in backend '{}': \"balance\" only supports 'roundrobin', 'random', 'sticky' and 'log-hash'.", be.name)),
            (0, "Fatal errors found in configuration.".to_string()),
        ]));
    }
    let first = be.server_extras.log_server(0).dgram;
    for (i, srv) in be.servers.iter().enumerate() {
        let log = be.server_extras.log_server(i);
        if !log.dgram && log.room().is_none() {
            return refuse(format!("error when creating sink from '{}' log server", srv.id));
        }
        if log.dgram != first {
            return refuse(format!("cannot mix server types within a log backend, '{}' srv's network type differs from previous server", srv.id));
        }
    }
    Ok(())
}

/// Every GUID of the configuration is one name: those of the proxies and of the servers in the
/// order they were written, as `HAProxy` enters them while it parses, then the listeners'.
fn validate_guids(
    listens: &[ListenSection],
    frontends: &[FrontendSection],
    backends: &[BackendSection],
    proxy_order: &[(ProxyKind, usize)],
    guid_lines: &std::collections::BTreeMap<usize, usize>,
) -> Result<(), ConfigError> {
    let no_servers: (&[Server], &ServerExtras) = (&[], &ServerExtras::default());
    let mut seen: std::collections::BTreeMap<&str, String> = std::collections::BTreeMap::new();
    for (n, &(kind, i)) in proxy_order.iter().enumerate() {
        let (what, name, guid, (servers, extras)) = match kind {
            ProxyKind::Listen => ("proxy", &listens[i].name, &listens[i].guid, (&listens[i].servers[..], &listens[i].server_extras)),
            ProxyKind::Frontend => ("frontend", &frontends[i].name, &frontends[i].guid, no_servers),
            ProxyKind::Backend => ("backend", &backends[i].name, &backends[i].guid, (&backends[i].servers[..], &backends[i].server_extras)),
        };
        // (line, GUID, the server's name): the section's own GUID has no server. `guid_lines`
        // counts the sections from 1.
        let own = guid.as_deref().zip(guid_lines.get(&(n + 1))).map(|(g, &line)| (line, g, None));
        let mut entries: Vec<(usize, &str, Option<&str>)> = own.into_iter().collect();
        for (idx, g) in &extras.guid {
            let id = servers[*idx as usize].id.as_str();
            entries.push((extras.name_lines.get(id).map_or(0, |&l| l as usize), g, Some(id)));
        }
        entries.sort_by_key(|e| e.0);
        for (line, g, server) in entries {
            if let Some(prev) = seen.get(g) {
                let Some(id) = server else {
                    return Err(ConfigError::new(line, 1, format!("'guid': duplicate entry with {prev}")));
                };
                // A server's alert is worded by the server parser, with its own place.
                return Err(ConfigError::alerts(vec![
                    (line, format!("config : {{at}} : 'server {name}/{id}' : 'guid': duplicate entry with {prev}.")),
                    (line, "config : Error(s) found in configuration file : {file}".to_string()),
                    (line, "config : Fatal errors found in configuration.".to_string()),
                ]));
            }
            seen.insert(g, server.map_or_else(|| format!("{what} {name}"), |id| format!("server {name}/{id}")));
        }
    }
    // Listener GUIDs are generated last (`bind_generate_guid` runs at proxy setup), so
    // they collide with anything inserted above and report the other object.
    let file = crate::env::file();
    for l in listens {
        for b in &l.binds {
            if let Some(ref g) = b.guid {
                insert_listener(&mut seen, g, &l.name, &file, b.line)?;
            }
        }
    }
    for f in frontends {
        for b in &f.binds {
            if let Some(ref g) = b.guid {
                insert_listener(&mut seen, g, &f.name, &file, b.line)?;
            }
        }
    }
    Ok(())
}

/// `guid_insert` for a listener GUID: the same tree, the same message, and the same
/// description (`listener <frontend> (<file>:<line>)`) the oracle prints.
fn insert_listener<'a>(
    seen: &mut std::collections::BTreeMap<&'a str, String>,
    guid: &'a str,
    proxy_name: &str,
    file: &str,
    line: usize,
) -> Result<(), ConfigError> {
    if let Some(prev) = seen.get(guid) {
        return Err(ConfigError::new(
            line,
            1,
            format!("error on GUID generation : duplicate entry with {prev}. You may fix it by adjusting guid-prefix."),
        ));
    }
    seen.insert(guid, format!("listener {proxy_name} ({file}:{line})"));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_proxy_section_gives_an_explicit_id() {
        let mut be = BackendSection { name: "b".into(), ..Default::default() };
        assert!(CurrentSection::Backend(be.clone()).explicit_id().is_none());
        be.id = Some(4);
        assert_eq!(CurrentSection::Backend(be).explicit_id(), Some(("backend", "b", 4)));
    }

    #[test]
    fn backend_from_defaults_and_guid_parsing() {
        let cfg = parse_str(
            "defaults dflt\n  mode http\n  timeout connect 2s\n  balance leastconn\n\
             frontend fe\n  bind 127.0.0.1:1\n  guid g_fe\n\
             backend be\n  guid g_be\n  server s1 127.0.0.1:8080 guid g_srv\n\
             listen li\n  bind 127.0.0.1:1\n  guid g_li\n",
        )
        .expect("parse");
        assert_eq!(cfg.frontends[0].guid.as_deref(), Some("g_fe"));
        assert_eq!(cfg.backends[0].guid.as_deref(), Some("g_be"));
        assert_eq!(cfg.backends[0].server_extras.guid.len(), 1);
        assert_eq!(cfg.backends[0].server_extras.guid[0].1.as_ref(), "g_srv");
        assert_eq!(cfg.listens[0].guid.as_deref(), Some("g_li"));

        let be = backend_from_defaults("nb", &cfg.defaults_sections[0], Some(Mode::Tcp), Some("g_nb"));
        assert_eq!(be.name, "nb");
        assert_eq!(be.mode, Mode::Tcp);
        assert_eq!(be.guid.as_deref(), Some("g_nb"));
        assert_eq!(be.balance, BalanceAlgorithm::Leastconn);
        assert_eq!(be.timeouts.connect, Some(Duration::from_secs(2)));

        let err_def = parse_str("defaults d\n  guid g1\n").unwrap_err();
        assert!(err_def.message.contains("'guid' not allowed in 'defaults' section."), "{err_def:?}");
        let err_dup = parse_str("backend b1\n  guid g1\nbackend b2\n  guid g1\n").unwrap_err();
        assert!(err_dup.message.contains("duplicate entry with backend b1"), "{err_dup:?}");
        let err_missing = parse_str("backend b1\n  guid\n").unwrap_err();
        assert!(err_missing.message.contains("'guid' : expects an argument"), "{err_missing:?}");
        let err_srv_fmt = parse_str("backend b1\n  server s1 127.0.0.1:80 guid bad@\n").unwrap_err();
        assert!(err_srv_fmt.message.contains("invalid character '@'"), "{err_srv_fmt:?}");
        let err_li_dup = parse_str(
            "listen l1\n  mode http\n  server s1 127.0.0.1:80 guid gs\n\
             listen l2\n  mode http\n  server s2 127.0.0.1:81 guid gs\n",
        )
        .unwrap_err();
        assert!(err_li_dup.message.contains("duplicate entry with server l1/s1"), "{err_li_dup:?}");
    }

    #[test]
    fn test_parse_example_cfg() {
        let sample = r"
listen proxy1
	bind 0.0.0.0:3128
	mode	http
	cookie SERVERID
 	server srv1 192.168.12.2:8080
 	server srv2 192.168.12.3:8080
	timeout connect	3000
	timeout client	150000
	timeout server	150000
	maxconn 60000
	option redispatch
	retries	3

listen proxy2
	bind 0.0.0.0:3129
	mode	http
	timeout connect	3000
	timeout client	150000
	timeout server	150000
	maxconn 60000
	retries	3

listen health
	bind 0.0.0.0:3130
	mode	health
	timeout client	1500
	timeout server	1500
	maxconn 4
";
        let config = parse_str(sample).unwrap();
        assert_eq!(config.listens.len(), 3);
        assert_eq!(config.listens[0].name, "proxy1");
        assert_eq!(config.listens[0].mode, Mode::Http);
        assert_eq!(config.listens[0].cookie.as_ref().map(|c| c.name.as_str()), Some("SERVERID"));
        assert_eq!(config.listens[0].servers.len(), 2);
        assert_eq!(config.listens[0].retries, 3);
        assert!(config.listens[0].redisp);
        assert_eq!(config.listens[0].maxconn, 60000);
        assert_eq!(
            config.listens[0].timeouts.connect,
            Some(Duration::from_millis(3000))
        );

        assert_eq!(config.listens[1].name, "proxy2");
        assert_eq!(config.listens[1].mode, Mode::Http);

        assert_eq!(config.listens[2].name, "health");
        assert_eq!(config.listens[2].mode, Mode::Health);
        assert_eq!(config.listens[2].maxconn, 4);
    }

    #[test]
    fn test_parse_frontend_backend_content_switching() {
        let sample = r"
frontend web
    bind 0.0.0.0:80
    mode http
    timeout client 10000
    acl is_static path_beg /static
    acl is_api path_beg /api
    use_backend static_be if is_static
    use_backend api_be if is_api !is_static
    default_backend app_be

backend static_be
    mode http
    server s1 127.0.0.1:8081

backend api_be
    mode http
    server s2 127.0.0.1:8082

backend app_be
    mode http
    balance roundrobin
    server app1 127.0.0.1:8083
    server app2 127.0.0.1:8084
";
        let config = parse_str(sample).unwrap();
        assert_eq!(config.frontends.len(), 1);
        assert_eq!(config.backends.len(), 3);

        let fe = &config.frontends[0];
        assert_eq!(fe.name, "web");
        assert_eq!(fe.mode, Mode::Http);
        assert_eq!(fe.acls.len(), 2);
        assert_eq!(fe.acls[0].name, "is_static");
        assert_eq!(fe.acls[0].expr, "path_beg /static");
        assert_eq!(fe.use_backends.len(), 2);
        assert_eq!(fe.use_backends[0].backend, "static_be");
        assert_eq!(fe.default_backend.as_deref(), Some("app_be"));

        let be_app = &config.backends[2];
        assert_eq!(be_app.name, "app_be");
        assert_eq!(be_app.balance, BalanceAlgorithm::RoundRobin);
        assert_eq!(be_app.servers.len(), 2);
    }

    #[test]
    fn test_rejected_directives() {
        let dispatch_err = parse_str("listen p\n dispatch 127.0.0.1:80\n").unwrap_err();
        assert_eq!(
            dispatch_err.message,
            "'dispatch' was removed in HAProxy 3.5; use 'server' or 'default_backend' instead"
        );

        let cliexp_err = parse_str("frontend f\n cliexp ^x y\n").unwrap_err();
        assert_eq!(
            cliexp_err.message,
            "'cliexp' was removed in HAProxy 2.0; use 'http-request replace-path' or 'http-request replace-header' instead"
        );

        let srvexp_err = parse_str("backend b\n srvexp ^x y\n").unwrap_err();
        assert_eq!(
            srvexp_err.message,
            "'srvexp' was removed in HAProxy 2.0; use 'http-response replace-header' instead"
        );

        let contimeout_err = parse_str("defaults\n contimeout 5000\n").unwrap_err();
        assert_eq!(
            contimeout_err.message,
            "'contimeout' was removed in HAProxy 2.1; use 'timeout connect' instead"
        );

        let clitimeout_err = parse_str("frontend f\n clitimeout 5000\n").unwrap_err();
        assert_eq!(
            clitimeout_err.message,
            "'clitimeout' was removed in HAProxy 2.1; use 'timeout client' instead"
        );

        let srvtimeout_err = parse_str("backend b\n srvtimeout 5000\n").unwrap_err();
        assert_eq!(
            srvtimeout_err.message,
            "'srvtimeout' was removed in HAProxy 2.1; use 'timeout server' instead"
        );
    }

    #[test]
    fn test_balance_first_and_random() {
        let sample = "
backend b1
    balance first
    server s1 127.0.0.1:8001

backend b2
    balance random
    server s1 127.0.0.1:8001

backend b3
    balance random(5)
    server s1 127.0.0.1:8001
";
        let config = parse_str(sample).unwrap();
        assert_eq!(config.backends[0].balance, BalanceAlgorithm::First);
        // Bare `random` draws 2, matching HAProxy's default (`arg_opt1 = 2` in
        // `backend_parse_balance` before the optional `(N)` is applied).
        assert_eq!(config.backends[1].balance, BalanceAlgorithm::Random(2));
        assert_eq!(config.backends[2].balance, BalanceAlgorithm::Random(5));

        let bad_draws = parse_str("backend b\n balance random(0)\n server s1 127.0.0.1:8001\n").unwrap_err();
        assert_eq!(bad_draws.message, "balance random : number of draws must be at least 1.");

        let no_paren = parse_str("backend b\n balance random(5\n server s1 127.0.0.1:8001\n").unwrap_err();
        assert_eq!(no_paren.message, "balance random : missing closing parenthesis.");
    }

    #[test]
    fn test_hash_type_and_hash_preserve_affinity() {
        let sample = "
backend b1
    balance uri
    hash-type consistent
    hash-preserve-affinity maxconn
    server s1 127.0.0.1:8001

backend b2
    balance uri
    hash-type map-based
    server s1 127.0.0.1:8001
";
        let config = parse_str(sample).unwrap();
        // `hash-type consistent` alone means `sdbm avalanche` in `cfgparse-listen.c`.
        assert_eq!(
            config.backends[0].hash_type,
            Some(HashType {
                method: HashMethod::Consistent,
                function: HashFunction::Sdbm,
                avalanche: true,
            })
        );
        assert_eq!(
            config.backends[0].hash_preserve_affinity,
            Some(HashPreserveAffinity::MaxConn)
        );
        assert_eq!(
            config.backends[1].hash_type,
            Some(HashType {
                method: HashMethod::MapBased,
                function: HashFunction::Sdbm,
                avalanche: false,
            })
        );
        assert_eq!(config.backends[1].hash_preserve_affinity, None);

        // Naming a function turns the consistent default off; `avalanche` after the
        // function turns it back on, for every function.
        let fn_default = parse_str("backend b\n hash-type consistent sdbm\n server s1 127.0.0.1:8001\n").unwrap();
        assert_eq!(
            fn_default.backends[0].hash_type,
            Some(HashType {
                method: HashMethod::Consistent,
                function: HashFunction::Sdbm,
                avalanche: false,
            })
        );
        let aval = parse_str("backend b\n hash-type consistent djb2 avalanche\n server s1 127.0.0.1:8001\n").unwrap();
        assert_eq!(
            aval.backends[0].hash_type,
            Some(HashType {
                method: HashMethod::Consistent,
                function: HashFunction::Djb2,
                avalanche: true,
            })
        );
        for (name, function) in [
            ("sdbm", HashFunction::Sdbm),
            ("djb2", HashFunction::Djb2),
            ("wt6", HashFunction::Wt6),
            ("crc32", HashFunction::Crc32),
            ("none", HashFunction::None),
        ] {
            let cfg = parse_str(&format!(
                "backend b\n hash-type map-based {name}\n server s1 127.0.0.1:8001\n"
            ))
            .expect("the hash function names parse");
            assert_eq!(
                cfg.backends[0].hash_type,
                Some(HashType {
                    method: HashMethod::MapBased,
                    function,
                    avalanche: false,
                })
            );
        }

        // HAProxy's refusals, same words (`src/cfgparse-listen.c`).
        let md5 = parse_str("backend b\n hash-type map-based md5\n server s1 127.0.0.1:8001\n").unwrap_err();
        assert_eq!(
            md5.message,
            "'hash-type' only supports 'sdbm', 'djb2', 'crc32', or 'wt6' hash functions."
        );
        let upper = parse_str("backend b\n hash-type consistent SDBM\n server s1 127.0.0.1:8001\n").unwrap_err();
        assert_eq!(
            upper.message,
            "'hash-type' only supports 'sdbm', 'djb2', 'crc32', or 'wt6' hash functions."
        );
        let bad_mod = parse_str("backend b\n hash-type consistent sdbm foo\n server s1 127.0.0.1:8001\n").unwrap_err();
        assert_eq!(
            bad_mod.message,
            "'hash-type' only supports 'avalanche' as a modifier for hash functions."
        );
        let legacy = parse_str("backend b\n hash-type avalanche\n server s1 127.0.0.1:8001\n").unwrap_err();
        assert_eq!(
            legacy.message,
            "experimental feature 'hash-type avalanche' is not supported anymore, please use 'hash-type map-based sdbm avalanche' instead."
        );

        let always = parse_str("backend b\n hash-preserve-affinity always\n server s1 127.0.0.1:8001\n").unwrap();
        assert_eq!(always.backends[0].hash_preserve_affinity, Some(HashPreserveAffinity::Always));

        // `hash-preserve-affinity maxqueue` is now implemented: it is accepted.
        let maxqueue = parse_str("backend b\n hash-preserve-affinity maxqueue\n server s1 127.0.0.1:8001\n").unwrap();
        assert_eq!(maxqueue.backends[0].hash_preserve_affinity, Some(HashPreserveAffinity::MaxQueue));

        let bad_hash_type = parse_str("backend b\n hash-type bogus\n server s1 127.0.0.1:8001\n").unwrap_err();
        assert_eq!(bad_hash_type.message, "'hash-type' only supports 'consistent' and 'map-based'.");
    }

    #[test]
    fn test_parse_stick_table_and_rules() {
        let sample = r"
frontend fe_rate
    bind 0.0.0.0:8080
    stick-table type ip size 100k expire 30s store conn_rate(10s),conn_cur
    stick on src
    track-sc0 src
";
        let config = parse_str(sample).unwrap();
        assert_eq!(config.frontends.len(), 1);
        let fe = &config.frontends[0];
        let st = fe.stick_table.as_ref().unwrap();
        assert_eq!(st.key_type, "ip");
        assert_eq!(st.size, 100 * 1024);
        assert_eq!(st.expire, Duration::from_secs(30));
        assert_eq!(st.store_fields, vec!["conn_rate(10s)", "conn_cur"]);
        // `stick on` in a frontend is ignored, as `HAProxy` does; `track-sc0` is kept.
        assert_eq!(fe.stick_rules.len(), 1);
        assert_eq!(fe.stick_rules[0].rule_type, StickRuleType::TrackSc(0));
    }

    #[test]
    fn test_parse_http_cookie_without_servers() {
        // HAProxy 1.x refused it ("has a cookie but no server list"); the oracle loads it.
        let sample = "listen proxy1\n    bind 0.0.0.0:3128\nmode http\ncookie SERVERID\n";
        let config = parse_str(sample).unwrap();
        assert!(config.listens[0].cookie.is_some());
    }

    #[test]
    fn test_parse_server_before_listen() {
        let sample = "server s1 127.0.0.1:8080\n";
        let err = parse_str(sample).unwrap_err();
        assert!(err.message.contains("<listen> expected"));
    }

    #[test]
    fn test_parse_proxy_protocol_options() {
        let sample = r"
frontend fe_in
    bind 0.0.0.0:80 accept-proxy
    mode http
    default_backend be_out

frontend fe_v2
    bind 0.0.0.0:81 accept-proxy-v2
    mode tcp
    default_backend be_out

listen li_proxy
    bind 0.0.0.0:82 accept-proxy
    mode tcp
    server s_v1 127.0.0.1:8081 send-proxy
    server s_v2 127.0.0.1:8082 send-proxy-v2

backend be_out
    mode http
    server s1 127.0.0.1:8083 send-proxy
    server s2 127.0.0.1:8084 send-proxy-v2
";
        let config = parse_str(sample).unwrap();
        assert_eq!(config.frontends.len(), 2);
        assert!(config.frontends[0].accept_proxy);
        assert!(!config.frontends[0].accept_proxy_v2);

        assert!(config.frontends[1].accept_proxy);
        assert!(config.frontends[1].accept_proxy_v2);

        assert_eq!(config.listens.len(), 1);
        assert!(config.listens[0].accept_proxy);
        assert!(config.listens[0].servers[0].send_proxy);
        assert!(!config.listens[0].servers[0].send_proxy_v2);
        assert!(!config.listens[0].servers[1].send_proxy);
        assert!(config.listens[0].servers[1].send_proxy_v2);

        assert_eq!(config.backends.len(), 1);
        assert!(config.backends[0].servers[0].send_proxy);
        assert!(!config.backends[0].servers[0].send_proxy_v2);
        assert!(!config.backends[0].servers[1].send_proxy);
        assert!(config.backends[0].servers[1].send_proxy_v2);
    }

    #[test]
    fn test_parse_canonical_haproxy_35() {
        let sample = include_str!("../../../../examples/canonical_haproxy_35.cfg");
        let config = parse_str(sample).expect("Failed to parse canonical HAProxy 3.5 config");

        // Verify Global
        let global = config.global.expect("global section missing");
        assert_eq!(global.nbthread, Some(4));
        assert_eq!(global.stats_socket.as_deref(), Some("/tmp/alcyon.sock"));
        assert_eq!(global.stats_socket_mode, Some(0o660));
        assert_eq!(global.stats_socket_level.as_deref(), Some("admin"));

        // Verify Defaults
        let defaults = config.defaults.expect("defaults section missing");
        assert_eq!(defaults.mode, Some(Mode::Http));
        assert_eq!(defaults.timeouts.connect, Some(Duration::from_secs(5)));
        assert_eq!(defaults.timeouts.client, Some(Duration::from_secs(30)));
        assert_eq!(defaults.timeouts.server, Some(Duration::from_secs(30)));
        assert_eq!(
            defaults.timeouts.http_request,
            Some(Duration::from_secs(10))
        );
        assert_eq!(
            defaults.timeouts.http_keep_alive,
            Some(Duration::from_secs(60))
        );
        assert!(defaults.log_global);

        // Verify Stick Table Backend
        let st_be = config
            .backends
            .iter()
            .find(|b| b.name == "st_rate_limit")
            .expect("st_rate_limit missing");
        let st = st_be.stick_table.as_ref().expect("stick-table missing");
        assert_eq!(st.key_type, "ipv6");
        assert_eq!(st.size, 1024 * 1024);
        assert_eq!(st.expire, Duration::from_secs(600));
        assert_eq!(
            st.store_fields,
            vec![
                "conn_cnt",
                "conn_rate(10s)",
                "http_req_cnt",
                "http_req_rate(10s)",
                "http_err_rate(10s)"
            ]
        );

        // Verify Frontend
        let fe = config
            .frontends
            .iter()
            .find(|f| f.name == "fe_main")
            .expect("fe_main missing");
        assert_eq!(fe.binds.len(), 2);
        assert_eq!(fe.binds[0].addr, "0.0.0.0:8443".parse().unwrap());
        assert!(fe.binds[0].ssl);
        assert_eq!(fe.binds[0].crt, vec!["/etc/alcyon/certs/".to_string()]);
        assert_eq!(fe.binds[0].alpn, vec!["h2", "http/1.1"]);
        assert!(fe.binds[0].accept_proxy);

        assert_eq!(fe.binds[1].addr, "[::]:8443".parse().unwrap());
        assert!(fe.binds[1].ssl);
        assert_eq!(fe.binds[1].crt, vec!["/etc/alcyon/certs/".to_string()]);
        assert!(fe.binds[1].accept_proxy);

        // Verify Frontend TCP & HTTP Rules
        assert_eq!(fe.tcp_req_conn_rules.len(), 2);
        assert_eq!(fe.http_req_rules.len(), 5);
        assert_eq!(fe.use_backends.len(), 2);
        assert_eq!(fe.default_backend.as_deref(), Some("be_default"));

        // Verify be_default
        let be_def = config
            .backends
            .iter()
            .find(|b| b.name == "be_default")
            .expect("be_default missing");
        assert_eq!(be_def.servers.len(), 3);
        assert_eq!(be_def.servers[0].id, "app-01");
        assert!(be_def.servers[0].check);
        assert_eq!(be_def.servers[0].inter, Some(Duration::from_secs(2)));
        assert_eq!(be_def.servers[0].fall, Some(3));
        assert_eq!(be_def.servers[0].rise, Some(2));
        assert!(be_def.servers[0].send_proxy_v2);
        assert_eq!(be_def.servers[0].weight, Some(100));
        assert_eq!(be_def.servers[0].maxconn, Some(1000));
        assert!(!be_def.servers[0].backup);

        assert_eq!(be_def.servers[2].id, "app-backup");
        assert!(be_def.servers[2].backup);

        assert_eq!(be_def.http_res_rules.len(), 1);
        assert_eq!(be_def.http_after_res_rules.len(), 1);
    }

    #[test]
    fn stats_socket_expose_fd_listeners_is_parsed_and_other_values_are_refused() {
        let cfg = parse_str("global\n  stats socket /tmp/s.sock level admin expose-fd listeners\n")
            .expect("parse");
        assert!(cfg.global.expect("global").stats_socket_expose_fd);

        let plain = parse_str("global\n  stats socket /tmp/s.sock level admin\n").expect("parse");
        assert!(!plain.global.expect("global").stats_socket_expose_fd);

        let err = parse_str("global\n  stats socket /tmp/s.sock expose-fd everything\n")
            .expect_err("only 'listeners' exists");
        assert!(err.message.contains("expose-fd"), "{}", err.message);
    }
}

/// The conditions after the name in `set-var(<name>[,<cond>...])` and `set-var-fmt(...)`
/// (`vars_parse_cond_param`, src/vars.c): `ifexists`, `ifnotexists`, `ifempty`,
/// `ifnotempty`, `ifset`, `ifnotset`, `ifgt` and `iflt` are honoured when the action runs
/// (`ifgt`/`iflt` compare two `sint`). Any other word is HAProxy's
/// "unknown condition".
pub(crate) fn check_set_var_conds(tok: &Token, spec: &str) -> Result<(), ConfigError> {
    for cond in spec.split(',').skip(1).filter(|c| !c.is_empty()) {
        match cond {
            "ifexists" | "ifnotexists" | "ifempty" | "ifnotempty" | "ifset" | "ifnotset" | "ifgt" | "iflt" => {}
            _ => {
                return Err(ConfigError::new(tok.line, tok.col, format!("unknown condition \"{cond}\".")));
            }
        }
    }
    Ok(())
}
