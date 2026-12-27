// SPDX-License-Identifier: GPL-2.0-or-later
// Derived from HAProxy src/ssl_sock.c (ssl_sock_prepare_srv_ctx, ssl_sock_srv_verifycbk),
// src/server.c (srv_configure_auto_sni) and src/tcpcheck.c (tcpcheck_connect_auto_sni).
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! TLS towards a server (T113): what a `server ... ssl` line becomes at load, and how a
//! connection to it is opened.
//!
//! `HAProxy` builds one `SSL_CTX` per server at load (`ssl_sock_prepare_srv_ctx`) and
//! decides the name per connection: the `sni` expression -- in `mode http`, without one,
//! the request's Host header (`srv_configure_auto_sni`: `req.hdr(host),field(1,:)`) -- is
//! sent in SNI and is the name the certificate must carry; without SNI, `verifyhost` is
//! that name; without either the name is not checked (`ssl_sock_srv_verifycbk`). Health
//! checks have their own name: `check-sni`, else the `http-check` Host header
//! (`tcpcheck_connect_auto_sni`), else none; and their own ALPN (`check-alpn`).
//!
//! rustls takes the name as the [`ServerName`] a connection is opened with, so the three
//! cases become: a DNS name on a config that sends SNI; a DNS name on a config that does
//! not (`enable_sni` off); the server's IP address, which rustls never sends and which
//! [`alcyon_tls::tcp::ServerVerifier`] reads as "no name to check".

use crate::xprt::{self, ServerXprt};
use alcyon_config::ast::WsProto;
use alcyon_config::{Server, ServerSsl, SslVerify};
use alcyon_sample::{Expr, Registry, Sample, SampleContext};
use rustls24::pki_types::ServerName;
use rustls24::ClientConfig;
use std::io;
use std::net::IpAddr;
use std::os::fd::AsRawFd;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, PoisonError, RwLock};

/// The two [`ClientConfig`]s of one server line on one provider, which differ only in whether
/// the DNS name they are opened with goes on the wire.
#[derive(Debug)]
struct Built {
    with_sni: Arc<ClientConfig>,
    without_sni: Arc<ClientConfig>,
    /// The crypto provider both run on (T460), counted when a handshake completes.
    provider: alcyon_tls::TlsCryptoProvider,
    /// The plaintext-record limit of the connections this build serves (0 = no limit).
    maxrecord: u32,
    /// The same two for a WebSocket's connection, when `ws` gives it another ALPN (T705).
    ws: Option<(&'static str, [Arc<ClientConfig>; 2])>,
}

/// `ssl-default-server-*`, for the servers of `add server`: the parser gives them to the others.
static DEFAULTS: std::sync::Mutex<Option<alcyon_config::ast::global::ServerTlsDefaults>> = std::sync::Mutex::new(None);

pub(crate) fn set_defaults(d: &alcyon_config::ast::global::ServerTlsDefaults) {
    *DEFAULTS.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = Some(d.clone());
}

/// Gives a server of `add server` the `ssl-default-server-*` it does not name.
pub(crate) fn fill_defaults(ssl: &mut ServerSsl) {
    if let Some(d) = &*DEFAULTS.lock().unwrap_or_else(std::sync::PoisonError::into_inner) {
        d.fill(ssl);
    }
}

/// What the configurations of the line `ssl` are built from.
fn options(ssl: &ServerSsl, alpn: &[String]) -> alcyon_tls::BackendTlsOptions {
    alcyon_tls::BackendTlsOptions {
        verify_required: ssl.verify != Some(SslVerify::None),
        ca_file: ssl.ca_file.as_deref().map(Into::into),
        crl_file: ssl.crl_file.as_deref().map(Into::into),
        client_crt: ssl.crt.as_deref().map(Into::into),
        alpn: alpn.iter().map(|p| p.as_bytes().to_vec()).collect(),
        min_ver: ssl.min_ver,
        max_ver: ssl.max_ver,
        ssl_load_extra_files: ssl.ssl_load_extra_files,
        ssl_load_extra_del_ext: ssl.ssl_load_extra_del_ext,
        no_reuse: ssl.no_reuse,
        maxrecord: ssl.maxrecord,
        curves: ssl.curves.clone(),
        ciphers: ssl.ciphers.clone(),
        ciphersuites: ssl.ciphersuites.clone(),
    }
}

impl Built {
    fn build(ssl: &ServerSsl, alpn: &[String], who: &str, provider: alcyon_tls::TlsCryptoProvider) -> io::Result<Self> {
        let opts = options(ssl, alpn);
        let with_sni = alcyon_tls::tcp::build_backend_client_config_with(&opts, provider)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("{who} : {}", missing_file(ssl, e))))?;
        Ok(Self::of(with_sni, provider, opts.maxrecord as u32))
    }

    fn of(with_sni: Arc<ClientConfig>, provider: alcyon_tls::TlsCryptoProvider, maxrecord: u32) -> Self {
        let mut without = (*with_sni).clone();
        without.enable_sni = false;
        Self { with_sni, without_sni: Arc::new(without), provider, maxrecord, ws: None }
    }

    /// This one, verifying with what the CA and CRL files hold now.
    fn renewed(&self, opts: &alcyon_tls::BackendTlsOptions) -> Result<Self, String> {
        let with_sni = alcyon_tls::tcp::renew_backend_client_config(&self.with_sni, opts)?;
        Ok(Self::of(with_sni, self.provider, self.maxrecord).offering(self.ws.as_ref().map(|w| w.0)))
    }

    /// This one, with the pair for a WebSocket's connection, which offers `alpn` instead.
    fn offering(mut self, alpn: Option<&'static str>) -> Self {
        self.ws = alpn.map(|alpn| {
            let pair = [&self.with_sni, &self.without_sni].map(|c| {
                let mut c = (**c).clone();
                c.alpn_protocols = vec![alpn.as_bytes().into()];
                Arc::new(c)
            });
            (alpn, pair)
        });
        self
    }
}

/// `e`, or what `HAProxy` says when the reason is a file that is not there: of a `ca-file`, two
/// lines (`srv_parse_ca_file`); of a `crt`, one.
fn missing_file(ssl: &ServerSsl, e: String) -> String {
    let missing = |p: Option<&str>| p.and_then(|p| Some((p.to_string(), std::fs::metadata(p).err()?)));
    if let Some((ca, _)) = missing(ssl.ca_file.as_deref()).filter(|_| e.contains("the ca-file")) {
        return format!("{e}\n'ca-file' : unable to load {ca}.");
    }
    match missing(ssl.crt.as_deref()).filter(|(p, _)| e.contains(p.as_str())) {
        Some((crt, err)) => alcyon_tls::config::no_certificate(&crt, &err),
        None => e,
    }
}

/// A server line's configurations: the build of startup; what connections use instead, on each
/// provider: the build on the other one once `set ssl crypto-provider` made it (T460), and the
/// one with the content of a CA or CRL file committed since (T655); and what they are made from.
#[derive(Debug)]
struct Builds {
    home: Arc<Built>,
    /// Whether `later` has one for the provider of `home`.
    renewed: AtomicBool,
    later: RwLock<[Option<Arc<Built>>; 2]>,
    ssl: ServerSsl,
    alpn: Vec<String>,
    /// What a WebSocket's connection offers instead, when that differs ([`ws_alpn`]).
    ws_alpn: Option<&'static str>,
    who: String,
    /// Whether it is the server's instance for `HAProxy`, which has one per server: that of the
    /// checks only when nothing else has TLS.
    counted: bool,
}

impl Builds {
    /// `f` of the build a connection opened now uses: two atomic loads until there is another.
    fn current<R>(&self, f: impl FnOnce(&Built) -> R) -> R {
        let active = alcyon_tls::provider::active();
        if active == self.home.provider && !self.renewed.load(Ordering::Acquire) {
            return f(&self.home);
        }
        f(self.on(active).or_else(|| self.on(self.home.provider)).as_deref().unwrap_or(&self.home))
    }

    fn slot(p: alcyon_tls::TlsCryptoProvider) -> usize {
        usize::from(p != alcyon_tls::TlsCryptoProvider::ALL[0])
    }

    /// The build on `p`, if there is one.
    fn on(&self, p: alcyon_tls::TlsCryptoProvider) -> Option<Arc<Built>> {
        let later = self.later.read().unwrap_or_else(PoisonError::into_inner)[Self::slot(p)].clone();
        later.or_else(|| (p == self.home.provider).then(|| Arc::clone(&self.home)))
    }

    fn put(&self, b: Built) {
        let (own, slot) = (b.provider == self.home.provider, Self::slot(b.provider));
        self.later.write().unwrap_or_else(PoisonError::into_inner)[slot] = Some(Arc::new(b));
        if own {
            self.renewed.store(true, Ordering::Release);
        }
    }
}

impl alcyon_tls::provider::Rebuild for Builds {
    fn prepare(self: Arc<Self>, p: alcyon_tls::TlsCryptoProvider) -> Result<Option<alcyon_tls::provider::Publish>, String> {
        if self.on(p).is_some() {
            return Ok(None);
        }
        let built = Built::build(&self.ssl, &self.alpn, &self.who, p).map_err(|e| e.to_string())?.offering(self.ws_alpn);
        Ok(Some(Box::new(move || self.put(built))))
    }

    /// A server without a `crt` too, which `HAProxy` leaves with what it had.
    fn renew(self: Arc<Self>, file: &Path) -> Result<Option<alcyon_tls::provider::Publish>, String> {
        if self.uses(file).is_none() || self.ssl.verify == Some(SslVerify::None) {
            return Ok(None);
        }
        let opts = options(&self.ssl, &self.alpn);
        let on = alcyon_tls::TlsCryptoProvider::ALL.into_iter().filter_map(|p| self.on(p));
        let built = on.map(|b| b.renewed(&opts).map_err(|e| format!("{} : {e}", self.who))).collect::<Result<Vec<_>, _>>()?;
        Ok(Some(Box::new(move || built.into_iter().for_each(|b| self.put(b)))))
    }

    /// `HAProxy` has an instance for a server with a `crt`, linked to its files when it verifies.
    fn uses(&self, file: &Path) -> Option<usize> {
        let named = [&self.ssl.ca_file, &self.ssl.crl_file].into_iter().flatten().any(|f| Path::new(f) == file);
        named.then(|| usize::from(self.counted && self.ssl.crt.is_some() && self.ssl.verify != Some(SslVerify::None)))
    }
}

/// The one protocol a connection opened for a WebSocket offers, when that is not what the
/// server's `alpn` says (`connect_server`): `http/1.1` or `h2` as `ws` has it, and under
/// `auto` `http/1.1` if `alpn` lists it. A server without `alpn` offers none.
fn ws_alpn(ws: WsProto, alpn: &[String]) -> Option<&'static str> {
    let one = match ws {
        WsProto::H2 => "h2",
        WsProto::Auto if !alpn.iter().any(|p| p == "http/1.1") => return None,
        WsProto::Auto | WsProto::H1 => "http/1.1",
    };
    (!alpn.is_empty() && alpn != [one]).then_some(one)
}

/// The configurations of one server line (or of its checks), and its `verifyhost`.
#[derive(Debug)]
struct Configs {
    builds: Arc<Builds>,
    verifyhost: Option<String>,
}

impl Configs {
    fn build(ssl: &ServerSsl, alpn: &[String], ws_alpn: Option<&'static str>, who: &str, counted: bool) -> io::Result<Self> {
        // A swap or a commit comes before this, or finds it registered.
        let _change = alcyon_tls::tcp::change();
        let home = Built::build(ssl, alpn, who, alcyon_tls::provider::active())?.offering(ws_alpn);
        let builds = Arc::new(Builds { home: Arc::new(home), renewed: AtomicBool::new(false), later: RwLock::default(), counted, ssl: ssl.clone(), alpn: alpn.to_vec(), ws_alpn, who: who.to_string() });
        alcyon_tls::provider::register(Arc::downgrade(&builds) as std::sync::Weak<dyn alcyon_tls::provider::Rebuild>);
        Ok(Self { builds, verifyhost: ssl.verifyhost.clone() })
    }

    /// Opens the TLS transport over the connected `fd`: `sni` is sent and checked when
    /// given (a name that is no DNS name fails the certificate check), else `verifyhost` is
    /// checked without being sent, else no name is checked.
    /// The connection is keyed by `sni` whether or not it could be sent ([`ServerXprt::sni`]).
    fn connect(&self, fd: &impl AsRawFd, sni: Option<&str>, server_ip: IpAddr, ws: bool) -> ServerXprt {
        let mut x = self.connect_named(fd, sni, server_ip, ws);
        x.set_key_name(sni);
        x
    }

    fn connect_named(&self, fd: &impl AsRawFd, sni: Option<&str>, server_ip: IpAddr, ws: bool) -> ServerXprt {
        let (config, name, provider, maxrecord) = self.named(sni, server_ip, ws);
        xprt::connect_tls_on(fd, config, name, provider, maxrecord)
    }

    /// What a connection starts with: the configuration, the name to check, the provider and the
    /// limit of its records. `ws`: it is made for a WebSocket.
    fn named(&self, sni: Option<&str>, server_ip: IpAddr, ws: bool) -> (Arc<ClientConfig>, ServerName<'static>, alcyon_tls::TlsCryptoProvider, u32) {
        let (sent, name) = self.name(sni, server_ip);
        self.builds.current(|b| {
            let [with, without] = b.ws.as_ref().filter(|_| ws).map_or([&b.with_sni, &b.without_sni], |(_, [w, o])| [w, o]);
            (Arc::clone(if sent { with } else { without }), name, b.provider, b.maxrecord)
        })
    }

    /// The name to check, and whether it goes on the wire.
    fn name(&self, sni: Option<&str>, server_ip: IpAddr) -> (bool, ServerName<'static>) {
        let dns = |name: &str| ServerName::try_from(name.to_string()).ok().filter(|n| matches!(n, ServerName::DnsName(_)));
        if let Some(sni) = sni.filter(|s| !s.is_empty()) {
            if let Some(name) = dns(sni) {
                return (true, name);
            }
            // An SNI that is no DNS name (an address, an underscore, a bracketed address) is
            // still the name the certificate must carry, and takes precedence over
            // `verifyhost` (`ssl_sock_srv_verifycbk`; measured on 3.5-dev8: 503 for
            // `Host: 10.9.9.9` and `Host: a_b`, `verifyhost` or not). rustls cannot be opened
            // with it, so it is a name no certificate carries, and nothing goes on the wire.
            #[expect(clippy::expect_used, reason = "a constant, valid DNS name")]
            let none = ServerName::try_from("name-not-in-any-certificate.invalid".to_string()).expect("a DNS name");
            return (false, none);
        }
        if let Some(name) = self.verifyhost.as_deref().and_then(dns) {
            return (false, name);
        }
        (false, ServerName::IpAddress(server_ip.into()))
    }
}

/// A server line's TLS, for the data path.
#[derive(Debug)]
pub struct ServerTls {
    configs: Configs,
    /// The `sni` expression, or the automatic one in `mode http`.
    sni: Sni,
}

/// The name a server connection sends in SNI.
#[derive(Debug)]
enum Sni {
    /// None: no `sni`, and no automatic one (`no-sni-auto`, or not `mode http`).
    None,
    /// The automatic `req.hdr(host),field(1,:)` (`srv_configure_auto_sni`).
    Auto(Expr),
    /// The server's `sni` expression.
    Expr(Expr),
}

/// What the SNI expression of a server reads ([`ServerTls::sni_reads`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SniReads {
    /// Nothing: the connection sends no SNI.
    Nothing,
    /// The request's headers only (the automatic SNI): a context with only those answers it.
    ReqHeaders,
    /// Anything of the stream.
    Stream,
}

impl ServerTls {
    /// What `server ... ssl` becomes, or `None` without `ssl`.
    ///
    /// # Errors
    /// A `ca-file`, `crl-file` or `crt` that cannot be loaded, a version range with
    /// nothing in it, or an `sni` expression that does not parse; `who` names the server.
    pub fn from_server(server: &Server, mode_http: bool, who: &str) -> io::Result<Option<Self>> {
        let Some(ssl) = server.ssl.as_deref().filter(|s| s.ssl) else {
            return Ok(None);
        };
        let configs = Configs::build(ssl, &ssl.alpn, ws_alpn(server.ws(), &ssl.alpn), who, true)?;
        let auto = ssl.sni.is_none();
        let sni = match ssl.sni.as_deref() {
            Some(e) => Some(e),
            None if mode_http && !ssl.no_sni_auto => Some("req.hdr(host),field(1,:)"),
            None => None,
        }
        .map(|e| {
            let bad = |err: String| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("{who} : error detected while parsing sni or pool-conn-name expressions : {err}."),
                )
            };
            let expr = Expr::parse(e).map_err(bad)?;
            // The registry evaluates this at every connection; a fetch it lacks would
            // give no SNI, silently. `HAProxy`: "unknown fetch method 'bogus'".
            if crate::engine::sample_registry().get_fetch(&expr.fetch_name).is_none() {
                return Err(bad(format!("unknown fetch method '{}'", expr.fetch_name)));
            }
            Ok(expr)
        })
        .transpose()?;
        let sni = match sni {
            None => Sni::None,
            Some(e) if auto => Sni::Auto(e),
            Some(e) => Sni::Expr(e),
        };
        Ok(Some(Self { configs, sni }))
    }

    /// What the SNI expression reads, for the context it is evaluated over: none for no SNI,
    /// only the request's headers for the automatic one (T708: the full stream context
    /// costs more than the fetch, at every request).
    #[must_use]
    pub fn sni_reads(&self) -> SniReads {
        match self.sni {
            Sni::None => SniReads::Nothing,
            Sni::Auto(_) => SniReads::ReqHeaders,
            Sni::Expr(_) => SniReads::Stream,
        }
    }

    /// `f` of the name this connection sends in SNI, from the `sni` expression over the
    /// stream (`None`: no SNI). The name is evaluated for every request, which reads it
    /// only, so a text sample is lent to `f` and its string given back to the sample
    /// engine's spares afterwards: the automatic SNI allocates nothing per request.
    pub fn with_sni<R>(&self, registry: &Registry, ctx: &SampleContext<'_>, f: impl FnOnce(Option<&str>) -> R) -> R {
        let expr = match &self.sni {
            Sni::None => return f(None),
            Sni::Auto(e) | Sni::Expr(e) => e,
        };
        let Some(smp) = expr.eval_sample(registry, ctx) else {
            return f(None);
        };
        let r = match &smp {
            Sample::Str(s) => f(Some(s.as_str()).filter(|s| !s.is_empty())),
            other => f(Some(crate::engine::sample_to_string(other).as_str()).filter(|s| !s.is_empty())),
        };
        alcyon_sample::spare::give_sample(smp);
        r
    }

    /// Opens the TLS transport over the connected `fd`; `ws`: for a WebSocket.
    pub fn connect(&self, fd: &impl AsRawFd, sni: Option<&str>, server_ip: IpAddr, ws: bool) -> ServerXprt {
        self.configs.connect(fd, sni, server_ip, ws)
    }

    /// A session with a server that no request is for (a peer): `sni` finds nothing but
    /// constants to say. Without `sni` and `verifyhost` the server is `name`, if there is one.
    /// And the provider it is on.
    pub fn session(&self, name: Option<&str>, server_ip: IpAddr) -> (alcyon_tls::conn::TlsCtx, alcyon_tls::TlsCryptoProvider) {
        self.with_sni(crate::engine::sample_registry(), &SampleContext::default(), |sni| {
            let sni = sni.or(name.filter(|_| self.configs.verifyhost.is_none()));
            let (config, name, provider, maxrecord) = self.configs.named(sni, server_ip, false);
            let mut ctx = alcyon_tls::conn::TlsCtx::connect(&config, name, None);
            ctx.set_maxrecord(maxrecord);
            (ctx, provider)
        })
    }
}

/// A server line's TLS, for its health checks.
#[derive(Debug)]
pub struct CheckTls {
    configs: Configs,
    /// `check-sni`.
    sni: Option<String>,
    /// Without `check-sni`, the `http-check` Host header is sent (`check-sni-auto`).
    auto_sni: bool,
}

impl CheckTls {
    /// What the checks of `server` use, or `None` when they are plaintext
    /// (`ServerSsl::check_uses_tls`).
    ///
    /// # Errors
    /// As [`ServerTls::from_server`].
    pub fn from_server(server: &Server, who: &str) -> io::Result<Option<Self>> {
        let Some(ssl) = server.ssl.as_deref().filter(|s| s.check_uses_tls(server.check_port, server.check_addr())) else {
            return Ok(None);
        };
        // Without `check-alpn` the check offers the server's `alpn` (`HAProxy`: `alpn h2`
        // and `check` gives an h2 check, A.3 row 23; `check-alpn http/1.1` overrides it, row 25).
        let alpn = if ssl.check_alpn.is_empty() { &ssl.alpn } else { &ssl.check_alpn };
        let configs = Configs::build(ssl, alpn, None, who, !ssl.ssl)?;
        Ok(Some(Self {
            configs,
            sni: ssl.check_sni.clone(),
            auto_sni: !ssl.no_check_sni_auto,
        }))
    }

    /// Opens the TLS transport of one check over the connected `fd`. `host` is the Host
    /// header the check sends, if any, with its port stripped as `HAProxy` strips it.
    pub fn connect(&self, fd: &impl AsRawFd, host: Option<&str>, server_ip: IpAddr) -> ServerXprt {
        let auto = host.filter(|_| self.auto_sni).map(strip_port);
        let sni = self.sni.as_deref().or(auto);
        self.configs.connect(fd, sni, server_ip, false)
    }
}

/// `tcpcheck_connect_auto_sni`: everything up to the last `:`, unless a `]` (an IPv6
/// literal's) comes after it.
fn strip_port(host: &str) -> &str {
    match host.rfind([':', ']']) {
        Some(i) if host.as_bytes()[i] == b':' => &host[..i],
        _ => host,
    }
}

#[cfg(test)]
mod tests {
    use super::{strip_port, Configs, ServerTls, Sni, SniReads};
    use alcyon_config::{Server, ServerSsl, SslVerify};
    use alcyon_proto::htx::HtxBuffer;
    use alcyon_sample::{Expr, PhaseCtx, SampleContext};

    /// The name `sni <expr>` gives over an empty stream.
    fn sni_of(expr: &str) -> Option<String> {
        let tls = ServerTls {
            configs: Configs::build(&ServerSsl { verify: Some(SslVerify::None), ..ServerSsl::default() }, &[], None, "t", true).expect("configs"),
            sni: Sni::Expr(Expr::parse(expr).expect("parse")),
        };
        tls.with_sni(crate::engine::sample_registry(), &SampleContext::default(), |s| s.map(str::to_string))
    }

    /// `sample_fetch_as_type(..., SMP_T_STR)`: a sample of another type is sent as its text;
    /// an empty name, or a request without Host under the automatic SNI, sends none.
    #[test]
    fn the_sni_is_the_text_of_the_sample_and_none_when_empty() {
        assert_eq!(sni_of("int(7)").as_deref(), Some("7"));
        assert_eq!(sni_of("str(a.example)").as_deref(), Some("a.example"));
        assert_eq!(sni_of("str()"), None);
        assert_eq!(sni_of("req.hdr(host),field(1,:)"), None);
    }

    /// T708: `Sni::Auto` (`SniReads::ReqHeaders`, evaluated on the minimal `PhaseCtx` with
    /// only `htx_slice` and `req_headers`) produces the exact same SNI name as evaluating the
    /// full `req.hdr(host),field(1,:)` expression on a populated context across hostname,
    /// missing Host, host:port, IPv4, and IPv6 literals — via both `req_headers` and `htx_slice`.
    #[test]
    fn auto_sni_matches_full_expr_on_minimal_and_full_contexts() {
        let srv_auto = Server {
            ssl: Some(Box::new(ServerSsl { ssl: true, verify: Some(SslVerify::None), ..ServerSsl::default() })),
            ..Server::default()
        };
        let auto_tls = ServerTls::from_server(&srv_auto, true, "t").expect("auto").expect("tls");
        assert_eq!(auto_tls.sni_reads(), SniReads::ReqHeaders);

        let srv_expr = Server {
            ssl: Some(Box::new(ServerSsl {
                ssl: true,
                verify: Some(SslVerify::None),
                sni: Some("req.hdr(host),field(1,:)".into()),
                ..ServerSsl::default()
            })),
            ..Server::default()
        };
        let expr_tls = ServerTls::from_server(&srv_expr, true, "t").expect("expr").expect("tls");
        assert_eq!(expr_tls.sni_reads(), SniReads::Stream);

        let srv_none = Server {
            ssl: Some(Box::new(ServerSsl { ssl: true, verify: Some(SslVerify::None), no_sni_auto: true, ..ServerSsl::default() })),
            ..Server::default()
        };
        let none_tls = ServerTls::from_server(&srv_none, true, "t").expect("none").expect("tls");
        assert_eq!(none_tls.sni_reads(), SniReads::Nothing);

        let reg = crate::engine::sample_registry();
        // (Host header value, expected result of `req.hdr(host),field(1,:)`)
        let cases: &[(Option<&str>, Option<&str>)] = &[
            (Some("app.example.com"), Some("app.example.com")),
            (None, None),
            (Some("app.example.com:8443"), Some("app.example.com")),
            (Some("127.0.0.1"), Some("127.0.0.1")),
            (Some("127.0.0.1:8443"), Some("127.0.0.1")),
            // `field(1,:)` splits on the first `:`, which for `[::1]` leaves `[`.
            (Some("[::1]"), Some("[")),
            (Some("[::1]:8443"), Some("[")),
        ];

        for &(host, expected) in cases {
            let hdrs: Vec<(String, String)> = match host {
                Some(h) => vec![("Host".into(), h.into()), ("X-Other".into(), "v".into())],
                None => vec![("X-Other".into(), "v".into())],
            };
            // 1. Via `req_headers` (no HTX):
            let minimal = PhaseCtx { req_headers: Some(&hdrs), ..Default::default() };
            let full = PhaseCtx {
                req_headers: Some(&hdrs),
                req_method: Some("GET"),
                req_uri: Some("/path?q=1"),
                req_version: Some("HTTP/1.1"),
                ..Default::default()
            };
            let got_auto = auto_tls.with_sni(reg, &minimal.as_ctx(), |s| s.map(str::to_string));
            let got_expr = expr_tls.with_sni(reg, &full.as_ctx(), |s| s.map(str::to_string));
            assert_eq!(got_auto.as_deref(), expected, "req_headers auto mismatch for host={host:?}");
            assert_eq!(got_auto, got_expr, "req_headers auto vs full mismatch for host={host:?}");

            // 2. Via `htx_slice` (as on the live HTTP/1.1 & HTTP/2 data path):
            let mut htx = HtxBuffer::new();
            if let Some(h) = host {
                htx.add_header("Host", h).expect("Host header");
            }
            htx.add_header("X-Other", "v").expect("X-Other header");
            let slice = Some(htx.as_slice());
            let minimal_htx = PhaseCtx { htx_slice: slice, ..Default::default() };
            let full_htx = PhaseCtx {
                htx_slice: slice,
                req_headers: Some(&hdrs),
                req_method: Some("GET"),
                req_uri: Some("/path?q=1"),
                req_version: Some("HTTP/1.1"),
                ..Default::default()
            };
            let got_auto_htx = auto_tls.with_sni(reg, &minimal_htx.as_ctx(), |s| s.map(str::to_string));
            let got_expr_htx = expr_tls.with_sni(reg, &full_htx.as_ctx(), |s| s.map(str::to_string));
            assert_eq!(got_auto_htx.as_deref(), expected, "htx_slice auto mismatch for host={host:?}");
            assert_eq!(got_auto_htx, got_expr_htx, "htx_slice auto vs full mismatch for host={host:?}");
        }
    }

    #[test]
    fn the_check_host_loses_its_port_as_haproxy_strips_it() {
        assert_eq!(strip_port("hc.example:8443"), "hc.example");
        assert_eq!(strip_port("hc.example"), "hc.example");
        assert_eq!(strip_port("[::1]:443"), "[::1]");
        assert_eq!(strip_port("[::1]"), "[::1]");
    }
}
