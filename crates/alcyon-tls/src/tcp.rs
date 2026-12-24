// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! The TLS configurations of `bind ... ssl` and `server ... ssl` lines, on rustls 0.24 (T440;
//! QUIC too since T461, and the only rustls the binary links since T479).
//!
//! rustls 0.24 decrypts and encrypts in buffers its caller owns, which is what lets a
//! steady-state request over TLS allocate nothing. A bind is built from its [`BindPlan`]
//! (certificates, names, ALPN, versions).
//!
//! What differs from rustls 0.23 (which Alcyon used before), and how it is kept the same on the
//! wire:
//! - The protocol versions are the provider's cipher suite lists: a provider with no TLS 1.2
//!   suites speaks TLS 1.3 only (there is no `with_protocol_versions`).
//! - ring's ticket key type is private; [`rustls24::TicketRotator`] rotates keys made by the
//!   provider's factory, and [`Hint`] advertises the lifetime 0.23 advertised (twice the
//!   rotation period: the time a key decrypts for).

pub mod crtlist;
mod renew;

pub use renew::uses;
pub use renew::change;
pub(crate) use renew::{commit, credentials, forget, Unfit};
use alcyon_config::parser::crt_list::CrtListOptions;
use renew::{BindCert, Later};

use crate::ca_store::{self, Kind};
use crate::client_verify::{BindClientVerifier, BindClientVerifyOpts};
use crate::config::{
    cert_covers_name, key_mismatch, load_crl_file, load_server_ca, shared_key,
    spoken_versions, unix_now, versions_between, wrong_tag, BackendTlsOptions, BindPlan, CrtStoreMap, PlanCert,
    SESSION_CACHE_SIZE, SESSION_LIFETIME,
};
use crate::cipher_names::openssl_cipher_id_by_name;
use crate::provider;
use crate::resolver::{AlcyonCertResolver, Verifies};
use crate::TlsCryptoProvider;
use alcyon_config::ast::{BindConfig, BindVerify};
use rustls24::crypto::{CryptoProvider, Credentials, Identity, SelectedCredential, TicketProducer};
use rustls24::server::{PreferClientOrder, PreferServerOrder};
use std::borrow::Cow;
use rustls24::pki_types::ServerName;
use rustls24::server::danger::ClientVerifier;
use rustls24::server::{ClientHello, ServerCredentialResolver, ServerSessionKey, StoresServerSessions};
use rustls24::{ClientConfig, ServerConfig};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

pub use rustls24;

/// The two selectors, as `'static` references for `ServerConfig::cipher_suite_selector`. The
/// server picks by the client's order only when the bind asks for it (`prefer-client-ciphers`);
/// otherwise it picks by its own order, which is what HAProxy does.
static PREFER_SERVER_ORDER: PreferServerOrder = PreferServerOrder;
static PREFER_CLIENT_ORDER: PreferClientOrder = PreferClientOrder;

/// The provider of a version range (`ssl-min-ver` / `ssl-max-ver`); `None` when it rules out
/// every version this build speaks.
fn provider_between(
    kind: TlsCryptoProvider,
    min: Option<alcyon_config::TlsVersion>,
    max: Option<alcyon_config::TlsVersion>,
) -> Option<Arc<CryptoProvider>> {
    let v = versions_between(min, max);
    (!v.is_empty()).then(|| provider::of(kind, v.tls12, v.tls13))
}

/// The provider `p` with its `kx_groups` filtered to the named groups, in the order the
/// list gave them. The groups are load-time configuration, so this runs once per
/// configuration build, never per connection.
fn filtered_provider(
    p: Arc<CryptoProvider>,
    names: &[&'static str],
) -> Result<Arc<CryptoProvider>, String> {
    let mut groups: Vec<&'static dyn rustls24::crypto::kx::SupportedKxGroup> = Vec::with_capacity(names.len());
    for name in names {
        // The names are validated by `parse_curves_list`, so this is a defensive fallback.
        let Some(id) = alcyon_config::curve::iana_id_by_name(name) else {
            return Err(format!("unable to set SSL curves list to '{name}'"));
        };
        let group = rustls24::crypto::kx::NamedGroup(id as u16);
        let Some(g) = p.kx_groups.iter().find(|g| g.name() == group) else {
            return Err(format!("unable to set SSL curves list to '{name}'"));
        };
        groups.push(*g);
    }
    let mut filtered = (*p).clone();
    filtered.kx_groups = groups.into();
    Ok(Arc::new(filtered))
}

#[derive(Debug)]
struct TicketKey(Arc<dyn TicketProducer>);

impl TicketProducer for TicketKey {
    fn encrypt(&self, plain: &[u8]) -> Option<Vec<u8>> {
        self.0.encrypt(plain)
    }
    fn decrypt(&self, cipher: &[u8]) -> Option<Vec<u8>> {
        self.0.decrypt(cipher)
    }
    fn lifetime(&self) -> Duration {
        self.0.lifetime()
    }
}

/// A ticket key of provider `ALCYON` (`ring-alcyon` when true): a function, as the rotator wants.
fn ticket_key<const ALCYON: bool>() -> Result<Box<dyn TicketProducer>, rustls24::Error> {
    let kind = if ALCYON { TlsCryptoProvider::RingAlcyon } else { TlsCryptoProvider::Ring };
    Ok(Box::new(TicketKey(provider::ticketer(kind)?)))
}

fn ticket_key_of(kind: TlsCryptoProvider) -> fn() -> Result<Box<dyn TicketProducer>, rustls24::Error> {
    match kind {
        TlsCryptoProvider::Ring => ticket_key::<false>,
        TlsCryptoProvider::RingAlcyon => ticket_key::<true>,
    }
}

/// The rotator, advertising the session lifetime as the ticket lifetime hint, as 0.23 did
/// (rustls 0.24's rotator advertises its rotation period, half of it).
#[derive(Debug)]
struct Hint {
    rotator: rustls24::TicketRotator,
    lifetime: u32,
}

impl TicketProducer for Hint {
    fn encrypt(&self, plain: &[u8]) -> Option<Vec<u8>> {
        self.rotator.encrypt(plain)
    }
    fn decrypt(&self, cipher: &[u8]) -> Option<Vec<u8>> {
        self.rotator.decrypt(cipher)
    }
    fn lifetime(&self) -> Duration {
        Duration::from_secs(u64::from(self.lifetime))
    }
}

/// A ticketer over the file's ring: the key name selects the decryption key, the
/// second-to-last encrypts (HAProxy's `ssl_tlsext_ticket_key_cb`). The ring is shared by
/// every bind naming the file; nothing per connection.
#[derive(Debug)]
struct FileRingTicketer {
    /// Of a bind that verifies its clients: what with. It is sealed in front of the session,
    /// because the keys outlive a commit of the CA and CRL files and other binds have them too
    /// (`ssl_set_session_id_context`).
    verified_with: Option<[u8; 32]>,
    producer: crate::ticket_keys::RingTicketProducer,
}

impl rustls24::crypto::TicketProducer for FileRingTicketer {
    fn encrypt(&self, plain: &[u8]) -> Option<Vec<u8>> {
        match self.verified_with {
            Some(with) => self.producer.encrypt(&[&with, plain].concat()),
            None => self.producer.encrypt(plain),
        }
    }

    fn decrypt(&self, cipher: &[u8]) -> Option<Vec<u8>> {
        let plain = self.producer.decrypt(cipher)?;
        match self.verified_with {
            Some(with) => plain.strip_prefix(&with).map(<[u8]>::to_vec),
            None => Some(plain),
        }
    }

    fn lifetime(&self) -> Duration {
        self.producer.lifetime()
    }
}

/// The session-ID cache: at most `cap` entries, oldest evicted first, entries refused once the
/// configured `lifetime` is reached. It grows as sessions are stored and every growth is
/// fallible: when memory (`-m`, `RLIMIT_DATA`) is short a session is simply not cached, never an
/// abort (T507; rustls's `ServerSessionMemoryCache` reserves its whole capacity up front and
/// aborts).
/// Not an `alcyon_alloc::Pool`: entries are variable-sized and live behind rustls's
/// `StoresServerSessions` API (handshake path, not the request path), and the bound is `cap`.
#[derive(Debug)]
struct ExpiringSessions {
    cap: usize,
    lifetime: u32,
    inner: std::sync::Mutex<SessionMap>,
}

#[derive(Debug, Default)]
struct SessionMap {
    map: std::collections::HashMap<Vec<u8>, Vec<u8>>,
    /// Insertion order; may hold keys already taken (dropped lazily).
    order: std::collections::VecDeque<Vec<u8>>,
}

fn try_copy(src: &[u8], prefix: &[u8]) -> Option<Vec<u8>> {
    let mut v = Vec::new();
    v.try_reserve_exact(prefix.len() + src.len()).ok()?;
    v.extend_from_slice(prefix);
    v.extend_from_slice(src);
    Some(v)
}

impl ExpiringSessions {
    fn new(cap: usize, lifetime: u32) -> Self {
        Self { cap, lifetime, inner: std::sync::Mutex::new(SessionMap::default()) }
    }

    fn fresh(&self, stored: Option<Vec<u8>>) -> Option<Vec<u8>> {
        let mut v = stored?;
        let born = u64::from_be_bytes(v.get(..8)?.try_into().ok()?);
        if unix_now().saturating_sub(born) > u64::from(self.lifetime) {
            return None;
        }
        v.drain(..8);
        Some(v)
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, SessionMap> {
        self.inner.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

impl SessionMap {
    /// Store `value` under `key`; false when memory is short (nothing changed that matters).
    fn insert(&mut self, cap: usize, key: &[u8], value: Vec<u8>) -> bool {
        if let Some(slot) = self.map.get_mut(key) {
            *slot = value;
            return true;
        }
        // Drop taken keys from the order list once it has twice the capacity (no allocation).
        if self.order.len() >= cap.saturating_mul(2) {
            let map = &self.map;
            self.order.retain(|k| map.contains_key(k));
        }
        while self.map.len() >= cap {
            match self.order.pop_front() {
                Some(old) => {
                    self.map.remove(&old);
                }
                None => break,
            }
        }
        let Some(k1) = try_copy(key, &[]) else { return false };
        let Some(k2) = try_copy(key, &[]) else { return false };
        if self.map.try_reserve(1).is_err() || self.order.try_reserve(1).is_err() {
            return false;
        }
        self.order.push_back(k2);
        self.map.insert(k1, value);
        true
    }
}

impl StoresServerSessions for ExpiringSessions {
    fn put(&self, key: ServerSessionKey<'_>, value: Vec<u8>) -> bool {
        let Some(v) = try_copy(&value, &unix_now().to_be_bytes()) else { return false };
        self.lock().insert(self.cap, key.as_ref(), v)
    }
    fn get(&self, key: ServerSessionKey<'_>) -> Option<Vec<u8>> {
        let stored = self.lock().map.get(key.as_ref()).and_then(|v| try_copy(v, &[]));
        self.fresh(stored)
    }
    fn take(&self, key: ServerSessionKey<'_>) -> Option<Vec<u8>> {
        let stored = self.lock().map.remove(key.as_ref());
        self.fresh(stored)
    }
    fn can_cache(&self) -> bool {
        true
    }
}

/// The certificates of a bind, by name, for rustls 0.24.
pub type CertResolver = AlcyonCertResolver<Credentials>;

impl CertResolver {
    /// The certificate a `ClientHello` gets, by its SNI and what it verifies: its index.
    #[must_use]
    pub fn find_for(&self, hello: &ClientHello<'_>) -> Option<u32> {
        let name = hello.server_name();
        self.find(name.as_ref().map(AsRef::as_ref), verifies(hello))
    }
}

/// The signatures a client verifies (`ssl_sock_switchctx_cbk`, `src/ssl_clienthello.c`): RSA when
/// it does not say, and ECDSA only with a cipher suite for it.
fn verifies(hello: &ClientHello<'_>) -> Verifies {
    use rustls24::crypto::SignatureScheme as S;
    let schemes = hello.signature_schemes();
    let ecdsa = schemes.iter().any(|s| matches!(*s, S::ECDSA_NISTP256_SHA256 | S::ECDSA_NISTP384_SHA384 | S::ECDSA_NISTP521_SHA512 | S::ECDSA_SHA1_Legacy));
    let rsa = schemes.is_empty()
        || schemes.iter().any(|s| {
            matches!(*s, S::RSA_PKCS1_SHA1 | S::RSA_PKCS1_SHA256 | S::RSA_PKCS1_SHA384 | S::RSA_PKCS1_SHA512 | S::RSA_PSS_SHA256 | S::RSA_PSS_SHA384 | S::RSA_PSS_SHA512)
        });
    // TLS 1.3's suites go with any key; the others are the ECDHE-ECDSA ones of RFC 8422, 5289
    // and 7905.
    let suite = |s: &rustls24::crypto::CipherSuite| matches!(s.0, 0x1301..=0x1305 | 0xc009 | 0xc00a | 0xc023 | 0xc024 | 0xc02b | 0xc02c | 0xcca9);
    Verifies { ecdsa: ecdsa && hello.cipher_suites().iter().any(suite), rsa }
}

impl ServerCredentialResolver for CertResolver {
    fn resolve(&self, hello: &ClientHello<'_>) -> Result<SelectedCredential, rustls24::Error> {
        let creds = self.find_for(hello).and_then(|i| self.cert(i)).ok_or(rustls24::Error::NoSuitableCertificate)?;
        creds
            .signer(hello.signature_schemes())
            .ok_or(rustls24::Error::PeerIncompatible(rustls24::error::PeerIncompatible::NoSignatureSchemesInCommon))
    }
}

/// What a TCP `bind ... ssl` line serves with: its configuration, the same with no ALPN
/// (for a client whose ALPN list has nothing in common with the bind's, which `HAProxy`
/// completes without ALPN), and its certificates (for the `ssl_f_*` fetches).
#[derive(Debug)]
pub struct BindTls {
    pub config: Arc<ServerConfig>,
    pub no_alpn: Arc<ServerConfig>,
    pub resolver: Arc<CertResolver>,
    /// Client certificate verifier for `verify optional|required`; `None` for `verify none`
    /// (which keeps `with_no_client_auth()` and the unchanged zero-cost handshake path).
    pub client_verifier: Option<Arc<BindClientVerifier>>,
    /// The crypto provider both configurations run on (T460).
    pub provider: TlsCryptoProvider,
    /// The plaintext-record limit of the connections this bind serves (0 = no limit):
    /// `tune.ssl.maxrecord` / `tune.ssl.hard-maxrecord`. Read by `TlsCtx::accept`.
    pub maxrecord: u32,
    /// `tune.ssl.keylog on`: its connections keep their secrets. Read by `TlsCtx::accept`.
    pub keylog: bool,
    /// The session-ID cache size (`tune.ssl.cachesize`; 20000 by default, 0 disables the cache).
    session_cache_size: usize,
    /// The session/ticket lifetime in seconds (`tune.ssl.lifetime`; 7200 by default).
    session_lifetime: u32,
    /// The line it was built from, for a swap to build it again and for the options of a
    /// `crt-list` line (`None`: built in memory).
    source: Option<Arc<BindConfig>>,
    /// What its handshakes use instead of it, after a provider swap or a certificate commit.
    later: Later,
    /// Its certificates, in the order of the line: what a commit makes a new table from.
    certs: Vec<BindCert>,
    /// It with the options of a `crt-list` line over its own settings, for each set of options
    /// its certificates have. They share its certificates.
    variants: Vec<(Arc<CrtListOptions>, Arc<BindTls>)>,
    /// The `crt-list` files and `crt` directories of the line.
    lists: Vec<Arc<str>>,
    /// The `bind` lines served by it (identical ones share it).
    of_lines: std::sync::Mutex<std::collections::BTreeSet<usize>>,
    /// The `crt-store` this bind resolved its `crt @<store>/<name>` references against, so a
    /// provider swap can rebuild the same references. `Arc`-shared with every bind of the same
    /// config, so the loaded certificates are held once, not once per bind.
    store_map: Arc<CrtStoreMap>,
}

impl BindTls {
    /// A bind of these parts, which a swap does not build again.
    #[must_use]
    pub fn from_parts(config: Arc<ServerConfig>, no_alpn: Arc<ServerConfig>, resolver: Arc<CertResolver>, provider: TlsCryptoProvider) -> Self {
        Self { config, no_alpn, resolver, client_verifier: None, provider, maxrecord: 0, keylog: false, session_cache_size: SESSION_CACHE_SIZE, session_lifetime: SESSION_LIFETIME, source: None, later: Later::default(), certs: Vec::new(), variants: Vec::new(), lists: Vec::new(), of_lines: std::sync::Mutex::default(), store_map: Arc::new(CrtStoreMap::new()) }
    }

    /// What a handshake starting now uses: this bind, or what replaced it, which is its build on
    /// the provider a swap made active (T460) or its copy with a certificate committed since
    /// (T685). Two atomic loads until then.
    #[must_use]
    pub fn into_current(self: Arc<Self>) -> Arc<Self> {
        let active = provider::active();
        if active == self.provider && !self.later.is_renewed() {
            return self;
        }
        self.later.get(active).or_else(|| self.later.get(self.provider)).unwrap_or(self)
    }

    /// This bind with the ALPN list `alpn`. A certificate commit reaches it as it does the bind;
    /// a provider swap does not build it again.
    #[must_use]
    pub fn with_alpn(&self, alpn: &[Vec<u8>]) -> Arc<Self> {
        let mut config = (*self.config).clone();
        config.alpn_protocols = alpn.iter().map(|p| p.clone().into()).collect();
        let mut b = Self::from_parts(Arc::new(config), Arc::clone(&self.no_alpn), Arc::clone(&self.resolver), self.provider);
        b.certs.clone_from(&self.certs);
        b.lists.clone_from(&self.lists);
        let b = Arc::new(b);
        renew::register(&b);
        b
    }

    /// What serves its certificate `idx`, when that has options of its own.
    #[must_use]
    pub fn variant(&self, idx: u32) -> Option<Arc<Self>> {
        if self.variants.is_empty() {
            return None;
        }
        let options = self.certs.get(idx as usize)?.line.as_ref()?.options.as_ref()?;
        self.variants.iter().find(|(o, _)| Arc::ptr_eq(o, options) || o == options).map(|(_, b)| Arc::clone(b))
    }

    /// Builds what its certificates with options of their own need and it does not have.
    fn make_variants(&mut self) -> Result<(), String> {
        for (options, line) in self.certs.iter().filter_map(|c| c.line.as_ref()).filter_map(|l| Some((l.options.as_ref()?, l))) {
            if self.variants.iter().any(|(o, _)| o == options) {
                continue;
            }
            let at = |e: String| format!("'crt-list' : error processing line {} in file '{}' : {e}", line.num, line.list);
            let source = self.source.as_deref().filter(|s| !s.quic).ok_or_else(|| at("options in '[]' are not supported on a QUIC bind".to_string()))?;
            let bind = options.over(source).map_err(at)?;
            let plan = BindPlan::settings(&bind, Vec::new(), Vec::new(), self.session_cache_size, self.session_lifetime).map_err(at)?;
            let v = plan.versions(&bind).map_err(at)?;
            let built = build(&plan, self.provider, v.tls12, v.tls13).map_err(at)?;
            self.variants.push((Arc::clone(options), Arc::new(built.resolving(&self.resolver))));
        }
        Ok(())
    }

    fn add_line(&self, line: usize) {
        self.of_lines.lock().unwrap_or_else(std::sync::PoisonError::into_inner).insert(line);
    }

    fn lines(&self) -> usize {
        self.of_lines.lock().unwrap_or_else(std::sync::PoisonError::into_inner).len()
    }
}

impl provider::Rebuild for BindTls {
    fn prepare(self: Arc<Self>, p: TlsCryptoProvider) -> Result<Option<provider::Publish>, String> {
        let Some(source) = self.source.as_ref().filter(|_| p != self.provider && self.later.get(p).is_none()) else {
            return Ok(None);
        };
        let built = Arc::new(build_bind(source, p, &self.store_map, self.session_cache_size, self.session_lifetime).map_err(|e| format!("bind {} ssl: {e}", source.addr))?);
        let built = built.caught_up(&self.now(), source).map_err(|e| format!("bind {} ssl: {e}", source.addr))?;
        Ok(Some(Box::new(move || Later::put(&self, built))))
    }

    fn renew(self: Arc<Self>, file: &Path) -> Result<Option<provider::Publish>, String> {
        let Some(source) = self.source.clone().filter(|_| self.uses(file).is_some_and(|n| n > 0)) else {
            return Ok(None);
        };
        // On a provider it is not built on yet, a swap will find the file's content of now.
        let built = TlsCryptoProvider::ALL
            .into_iter()
            .filter_map(|p| self.on(p))
            .map(|b| b.verifying_anew(&source, file).map_err(|e| format!("bind {} ssl: {e}", source.addr)))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Some(Box::new(move || built.into_iter().for_each(|b| Later::put(&self, b)))))
    }

    fn uses(&self, file: &Path) -> Option<usize> {
        let source = self.source.as_deref()?;
        let now = self.later.get(provider::active()).or_else(|| self.later.get(self.provider));
        let now = now.as_deref().unwrap_or(self);
        // Each certificate is one of HAProxy's instances, with the options of its line.
        let of_cert = |c: &BindCert| match c.line.as_ref().and_then(|l| l.options.as_ref()) {
            Some(o) => names(&o.over(source).ok()?, file),
            None => names(source, file),
        };
        let certs = now.certs.iter().filter_map(of_cert).reduce(|a, b| a + b);
        // The line names it, whether or not a certificate goes by the line's own settings.
        certs.or_else(|| names(source, file).map(|_| 0)).map(|n| n * self.lines())
    }
}

/// Whether the settings of `bind` name the CA or CRL file `file`, and then if they verify with
/// it (1) or not (0).
fn names(bind: &BindConfig, file: &Path) -> Option<usize> {
    let is_it = |f: Option<&str>| f.is_some_and(|f| Path::new(f) == file);
    let named = is_it(bind.ca_file()) || is_it(bind.ca_verify_file()) || is_it(bind.crl_file());
    named.then(|| usize::from(bind.verify() != BindVerify::None))
}

/// Builds the TCP configuration of a `bind ... ssl` line on the [`provider::active`] provider.
/// Identical binds share one: a large `crt` directory is held in memory once, not once per
/// thread per bind.
///
/// # Errors
/// A certificate that cannot be loaded, a missing private key, a key that does not match its
/// certificate, an ALPN list with nothing servable, or a version range with nothing in it.
pub fn from_bind_config(bind: &BindConfig) -> Result<Arc<BindTls>, String> {
    from_bind_config_with(bind, provider::active(), None, None)
}

/// [`from_bind_config`] on provider `kind`, with the global `tune.ssl.cachesize` and
/// `tune.ssl.lifetime` (each `None` means the default).
///
/// # Errors
/// As [`from_bind_config`].
pub fn from_bind_config_with(bind: &BindConfig, kind: TlsCryptoProvider, session_cache_size: Option<usize>, session_lifetime: Option<u32>) -> Result<Arc<BindTls>, String> {
    from_bind_config_with_stores(bind, kind, &empty_stores(), session_cache_size, session_lifetime)
}

static EMPTY_STORES: std::sync::OnceLock<Arc<CrtStoreMap>> = std::sync::OnceLock::new();

/// The empty `crt-store` for builds that have no `crt-store` sections (built in memory, or by
/// callers that do not load stores).
fn empty_stores() -> Arc<CrtStoreMap> {
    EMPTY_STORES.get_or_init(|| Arc::new(CrtStoreMap::new())).clone()
}

/// [`from_bind_config_with`] that resolves `crt @<store>/<name>` references against the given
/// `crt-store` (built once at config load, see [`crate::config::build_crt_store_map`]).
///
/// # Errors
/// As [`from_bind_config_with`].
pub fn from_bind_config_with_stores(
    bind: &BindConfig,
    kind: TlsCryptoProvider,
    stores: &Arc<CrtStoreMap>,
    session_cache_size: Option<usize>,
    session_lifetime: Option<u32>,
) -> Result<Arc<BindTls>, String> {
    type Cache = std::sync::Mutex<std::collections::HashMap<String, std::sync::Weak<BindTls>>>;
    static CACHE: std::sync::OnceLock<Cache> = std::sync::OnceLock::new();
    // Binds alike on two providers are two configurations. A store reference has no file to stat
    // (so `shared_key` cannot see it), so each `crt` is folded into the key with a marker that
    // distinguishes a store reference from a file path -- keeping two binds that name different
    // store entries distinct, and a store reference distinct from a file of the same name.
    // `allow-0rtt` is in it whether or not `shared_key` gives one: a bind never gets another's.
    let mut key = format!("{}\0{:?}\0{}", kind.name(), bind.allow_0rtt, shared_key(bind).unwrap_or_default());
    for crt in &bind.crt {
        let part = if stores.get(crt).is_some() {
            format!("s:{crt}")
        } else {
            format!("f:{crt}")
        };
        key.push_str(&part);
        key.push('|');
    }
    let mut cache = CACHE.get_or_init(Default::default).lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some(live) = cache.get(&key).and_then(std::sync::Weak::upgrade) {
        live.add_line(bind.line);
        return Ok(live);
    }
    // A lifetime of 0 keeps the default (like `if (global_ssl.life_time)` in HAProxy).
    let cache_size = session_cache_size.unwrap_or(SESSION_CACHE_SIZE);
    let lifetime = match session_lifetime {
        Some(0) => SESSION_LIFETIME,
        Some(l) => l,
        None => SESSION_LIFETIME,
    };
    let mut built = build_bind(bind, kind, stores, cache_size, lifetime)?;
    built.add_line(bind.line);
    let built = Arc::new(built);
    renew::register(&built);
    cache.retain(|_, w| w.strong_count() > 0);
    cache.insert(key, Arc::downgrade(&built));
    provider::register(Arc::downgrade(&built) as std::sync::Weak<dyn provider::Rebuild>);
    Ok(built)
}

fn build_bind(bind: &BindConfig, kind: TlsCryptoProvider, stores: &Arc<CrtStoreMap>, session_cache_size: usize, session_lifetime: u32) -> Result<BindTls, String> {
    let plan = BindPlan::of(bind, stores, session_cache_size, session_lifetime)?;
    let v = plan.versions(bind)?;
    let mut built = build(&plan, kind, v.tls12, v.tls13)?;
    built.store_map = Arc::clone(stores);
    built.source = Some(Arc::new(bind.clone()));
    built.make_variants()?;
    Ok(built)
}

impl BindTls {
    /// A bind serving one certificate chain and its key, with `alpn`, TLS 1.2 and 1.3: what a
    /// `bind ... ssl crt <file>` line builds, without the file.
    ///
    /// # Errors
    /// The key does not load or does not match the certificate.
    pub fn single(
        certs: Vec<rustls24::pki_types::CertificateDer<'static>>,
        key: rustls24::pki_types::PrivateKeyDer<'static>,
        alpn: Vec<Vec<u8>>,
    ) -> Result<Arc<Self>, String> {
        Self::single_with(certs, key, alpn, provider::active())
    }

    /// [`Self::single`] on provider `kind`.
    ///
    /// # Errors
    /// As [`Self::single`].
    pub fn single_with(
        certs: Vec<rustls24::pki_types::CertificateDer<'static>>,
        key: rustls24::pki_types::PrivateKeyDer<'static>,
        alpn: Vec<Vec<u8>>,
        kind: TlsCryptoProvider,
    ) -> Result<Arc<Self>, String> {
        build(&BindPlan::single(certs, key, alpn), kind, true, true).map(Arc::new)
    }

    /// [`Self::single`] for QUIC: TLS 1.3 only (RFC 9001), on the active provider. A swap does
    /// not build it again (it has no `bind` line).
    ///
    /// # Errors
    /// As [`Self::single`].
    pub fn single_tls13(
        certs: Vec<rustls24::pki_types::CertificateDer<'static>>,
        key: rustls24::pki_types::PrivateKeyDer<'static>,
        alpn: Vec<Vec<u8>>,
    ) -> Result<Arc<Self>, String> {
        build(&BindPlan::single(certs, key, alpn), provider::active(), false, true).map(Arc::new)
    }
}

/// The provider for this bind: the provider's own suite lists, restricted to the names the
/// bind asked for (`ciphers` for TLS 1.2, `ciphersuites` for TLS 1.3), in the bind's order.
/// Names are validated against the provider at load, so the lookups here cannot fail.
fn provider_with_ciphers(kind: TlsCryptoProvider, tls12: bool, tls13: bool, plan: &BindPlan) -> Result<Arc<CryptoProvider>, String> {
    let prov = provider::of(kind, tls12, tls13);
    if plan.ciphers.is_none() && plan.ciphersuites.is_none() {
        return Ok(prov);
    }
    let mut p = (*prov).clone();
    if let Some(raw) = &plan.ciphers {
        let names: Vec<&str> = raw.split([',', ':']).map(str::trim).filter(|t| !t.is_empty()).collect();
        if names.is_empty() {
            return Err(format!("unable to set SSL cipher list to '{raw}'"));
        }
        let mut v: Vec<&'static rustls24::Tls12CipherSuite> = Vec::with_capacity(names.len());
        for name in names {
            // OpenSSL also takes cipher strings (`HIGH`, `!aNULL`, `ECDHE+AESGCM`, ...): Alcyon
            // does not, and says so.
            let id = openssl_cipher_id_by_name(name).ok_or_else(|| {
                format!("unable to set SSL cipher list to '{raw}' (Alcyon takes suite names only, and '{name}' is none; OpenSSL cipher strings such as 'HIGH' or '!aNULL' are not supported)")
            })?;
            let suite = p.tls12_cipher_suites.iter().find(|s| s.common.suite.0 == id).cloned()
                .ok_or_else(|| format!("unable to set SSL cipher list to '{raw}'"))?;
            v.push(suite);
        }
        p.tls12_cipher_suites = Cow::Owned(v);
    }
    if let Some(raw) = &plan.ciphersuites {
        let names: Vec<&str> = raw.split(':').map(str::trim).filter(|t| !t.is_empty()).collect();
        if names.is_empty() {
            return Err(format!("unable to set TLS 1.3 cipher suites to '{raw}'"));
        }
        let mut v: Vec<&'static rustls24::Tls13CipherSuite> = Vec::with_capacity(names.len());
        for name in names {
            let id = openssl_cipher_id_by_name(name)
                .ok_or_else(|| format!("unable to set TLS 1.3 cipher suites to '{raw}'"))?;
            let suite = p.tls13_cipher_suites.iter().find(|s| s.common.suite.0 == id).cloned()
                .ok_or_else(|| format!("unable to set TLS 1.3 cipher suites to '{raw}'"))?;
            v.push(suite);
        }
        p.tls13_cipher_suites = Cow::Owned(v);
    }
    Ok(Arc::new(p))
}

fn build(plan: &BindPlan, kind: TlsCryptoProvider, tls12: bool, tls13: bool) -> Result<BindTls, String> {
    let certs = plan
        .pairs
        .iter()
        .map(|PlanCert { certs, key, path: file, default, line }| {
            let creds = renew::credentials(certs, key, kind).map_err(|e| match e {
                Unfit::Mismatch => key_mismatch(file),
                Unfit::Certificate => wrong_tag(file),
                Unfit::Key(e) => format!("Invalid private key: {e}"),
            })?;
            Ok(BindCert::new(Arc::from(file.to_string_lossy()), creds, *default, line.clone()))
        })
        .collect::<Result<Vec<_>, String>>()?;
    let resolver = Arc::new(renew::resolver(&certs, plan.strict_sni));
    let prov = provider_with_ciphers(kind, tls12, tls13, plan)?;
    let system = |p: &&Path| p.as_os_str() != "@system-ca";
    let files = [(&plan.ca_file, Kind::Ca), (&plan.ca_verify_file, Kind::Ca), (&plan.crl_file, Kind::Crl)].map(|(f, k)| (f.as_deref().filter(system), k));
    let (builder_with_auth, client_verifier) = match plan.verify {
        BindVerify::None => {
            // Read all the same: the CLI has them, and a line of a `crt-list` may verify with
            // them. The parser refused those that cannot be read.
            for (path, kind) in files {
                let _ = path.map(|p| ca_store::load(p, kind));
            }
            (ServerConfig::builder(prov).with_no_client_auth(), None)
        }
        BindVerify::Optional | BindVerify::Required => {
            if plan.ca_file.is_none() && plan.ca_verify_file.is_none() {
                return Err("verify is enabled but no CA file specified".to_string());
            }
            let mut roots = rustls24::RootCertStore::empty();
            let mut hint_subjects = Vec::new();
            if let Some(ca_path) = plan.ca_file.as_deref() {
                let ca_roots = load_server_ca(ca_path)
                    .map_err(|_| format!("'ca-file' : unable to load {}", ca_path.display()))?;
                if !plan.no_ca_names {
                    hint_subjects = ca_roots.subjects();
                }
                roots.roots.extend(ca_roots.roots);
            }
            if let Some(cv_path) = plan.ca_verify_file.as_deref() {
                let cv_roots = load_server_ca(cv_path)
                    .map_err(|_| format!("'ca-verify-file' : unable to load {}", cv_path.display()))?;
                roots.roots.extend(cv_roots.roots);
            }
            let mut crls = Vec::new();
            if let Some(crl_path) = plan.crl_file.as_deref() {
                let ders = load_crl_file(crl_path)
                    .map_err(|_| format!("'crl-file' : unable to load {}", crl_path.display()))?;
                for der in ders {
                    let parsed = webpki::OwnedCertRevocationList::from_der(der.as_ref()).map_err(|e| {
                        format!("'crl-file' : unable to load {} ({e:?})", crl_path.display())
                    })?;
                    crls.push(webpki::CertRevocationList::Owned(parsed));
                }
            }
            let opts = BindClientVerifyOpts {
                roots: Arc::new(roots),
                root_hint_subjects: hint_subjects,
                crls,
                mandatory: plan.verify == BindVerify::Required,
                crt_ignore_err: plan.crt_ignore_err,
                ca_ignore_err: plan.ca_ignore_err,
            };
            let verifier = BindClientVerifier::from_opts(opts, kind, &prov);
            let builder = ServerConfig::builder(prov)
                .with_client_cert_verifier(Arc::clone(&verifier) as Arc<dyn ClientVerifier>);
            (builder, Some(verifier))
        }
    };
    let mut config = builder_with_auth
        .with_server_credential_resolver(Arc::clone(&resolver) as Arc<dyn ServerCredentialResolver>)
        .map_err(|e| format!("Protocol version error: {e:?}"))?;
    config.cipher_suite_selector = if plan.prefer_client_ciphers {
        &PREFER_CLIENT_ORDER
    } else {
        &PREFER_SERVER_ORDER
    };
    config.alpn_protocols = plan.alpn.iter().map(|p| p.clone().into()).collect();
    // Session resumption as `HAProxy` has it by default: stateless
    // tickets, and a session-ID cache of `tune.ssl.cachesize` (20000) entries. A cache size of
    // 0 disables the session-ID cache entirely (no session ID is offered).
    config.session_storage = if plan.session_cache_size == 0 {
        Arc::new(rustls24::server::NoServerSessionStorage {})
    } else {
        Arc::new(ExpiringSessions::new(plan.session_cache_size, plan.session_lifetime))
    };
    // `no-tls-tickets` drops the ticketer: no TLS 1.2 session tickets (RFC 5077), while the
    // session-ID cache above keeps session-ID resumption working.
    // The keys rotate every half lifetime, at least every second: a period of 0 would rotate on
    // every ticket and leave none decryptable (`tune.ssl.lifetime 1`).
    // `allow-0rtt`: no stateless ticket either. rustls takes early data only with a session of
    // the storage above, which it removes at the first use: that is the replay protection.
    // Not where a certificate that does not verify is let through: a request in early data would
    // be judged before `ssl_c_verify` is known. HAProxy resumes no such session.
    let judged = client_verifier.as_ref().is_some_and(|v| v.ignores());
    if let Some(limit) = plan.early_data.filter(|_| !judged) {
        config.max_early_data_size = limit;
    } else if plan.tls_tickets {
        if let Some(ring) = plan.ticket_keys.as_ref() {
            config.ticketer = Some(Arc::new(FileRingTicketer {
                verified_with: (plan.verify != BindVerify::None).then(|| ca_store::fingerprint(&files)),
                // tune.ssl.lifetime: the hint, and the age past which a ticket is refused.
                producer: crate::ticket_keys::RingTicketProducer::new(std::sync::Arc::clone(ring), plan.session_lifetime),
            }));
        } else {
            config.ticketer = Some(Arc::new(Hint {
                rotator: rustls24::TicketRotator::new(Duration::from_secs(u64::from((plan.session_lifetime / 2).max(1))), ticket_key_of(kind))
                    .map_err(|e| format!("session ticket keys: {e}"))?,
                lifetime: plan.session_lifetime,
            }));
        }
    }
    if plan.keylog {
        config.key_log = Arc::new(crate::keylog::ConnKeyLog);
    }
    let mut no_alpn = config.clone();
    no_alpn.alpn_protocols.clear();
    let mut bind_tls = BindTls::from_parts(Arc::new(config), Arc::new(no_alpn), resolver, kind);
    bind_tls.certs = certs;
    bind_tls.lists.clone_from(&plan.lists);
    bind_tls.client_verifier = client_verifier;
    bind_tls.session_cache_size = plan.session_cache_size;
    bind_tls.session_lifetime = plan.session_lifetime;
    bind_tls.maxrecord = plan.maxrecord as u32;
    bind_tls.keylog = plan.keylog;
    Ok(bind_tls)
}

/// `verify none`: no server authentication, signatures still checked.
#[derive(Debug)]
pub struct NoServerAuth {
    provider: Arc<CryptoProvider>,
}

impl rustls24::client::danger::ServerVerifier for NoServerAuth {
    fn verify_identity<'a>(
        &self,
        identity: &rustls24::client::danger::ServerIdentity<'a, '_>,
    ) -> Result<rustls24::crypto::VerifiedIdentity<'a>, rustls24::Error> {
        Ok(rustls24::crypto::VerifiedIdentity::assertion(identity.identity.clone()))
    }

    fn verify_tls12_signature(
        &self,
        input: &rustls24::client::danger::SignatureVerificationInput<'_>,
    ) -> Result<rustls24::client::danger::HandshakeSignatureValid, rustls24::Error> {
        rustls24::crypto::verify_tls12_signature(input, &self.provider.signature_verification_algorithms)
    }

    fn verify_tls13_signature(
        &self,
        input: &rustls24::client::danger::SignatureVerificationInput<'_>,
    ) -> Result<rustls24::client::danger::HandshakeSignatureValid, rustls24::Error> {
        rustls24::crypto::verify_tls13_signature(input, &self.provider.signature_verification_algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls24::crypto::SignatureScheme> {
        self.provider.signature_verification_algorithms.supported_schemes()
    }

    fn request_ocsp_response(&self) -> bool {
        false
    }

    /// Sessions resumed by a client config are keyed by its verifier: none verifies alike.
    fn hash_config(&self, h: &mut dyn std::hash::Hasher) {
        h.write(b"alcyon:verify-none");
    }
}

/// The server certificate check of a `verify required` server line, with `HAProxy`'s
/// rules (`ssl_sock_srv_verifycbk`, `src/ssl_sock.c`) rather than webpki's.
///
/// The chain is verified by webpki against the `ca-file` anchors (and `crl-file`). The
/// name is where the two differ: `HAProxy` checks it only against the SNI it sent or, when
/// it sent none, against `verifyhost`, and not at all when neither is set; and it falls
/// back to the subject CN when the certificate has no dNSName, which webpki never does.
/// The engine encodes that in the [`ServerName`] it connects with: a DNS name is the name
/// to check (and send, unless the config's `enable_sni` is off), the server's IP address
/// means "no name to check". Measured on 3.5-dev8: a CN-only certificate passes a matching
/// `verifyhost`, and with neither SNI nor `verifyhost` any name passes.
#[derive(Debug)]
pub struct ServerVerifier {
    inner: rustls24::client::WebPkiServerVerifier,
}

impl ServerVerifier {
    /// Builds the verifier of a server line.
    ///
    /// # Errors
    /// No `ca-file` (`HAProxy`: "verify is enabled but no CA file specified"), or one
    /// that cannot be loaded, or a `crl-file` that cannot.
    pub fn from_options(options: &BackendTlsOptions, provider: &CryptoProvider) -> Result<Arc<Self>, String> {
        let Some(ca_path) = options.ca_file.as_deref() else {
            return Err("verify is enabled but no CA file specified".to_string());
        };
        let roots = load_server_ca(ca_path)?;
        let mut builder = rustls24::client::WebPkiServerVerifier::builder(Arc::new(roots), provider);
        if let Some(crl_path) = options.crl_file.as_deref() {
            builder = builder.with_crls(load_crl_file(crl_path)?);
        }
        let inner = builder.build().map_err(|e| format!("unable to set up certificate verification: {e}"))?;
        Ok(Arc::new(Self { inner }))
    }
}

impl rustls24::client::danger::ServerVerifier for ServerVerifier {
    fn verify_identity<'a>(
        &self,
        identity: &rustls24::client::danger::ServerIdentity<'a, '_>,
    ) -> Result<rustls24::crypto::VerifiedIdentity<'a>, rustls24::Error> {
        use rustls24::error::CertificateError;
        use rustls24::Error;
        match self.inner.verify_identity(identity) {
            // webpki verifies the chain before the name, so a name error means the chain
            // is good and only HAProxy's name rule is left to apply.
            Err(Error::InvalidCertificate(CertificateError::NotValidForName | CertificateError::NotValidForNameContext { .. })) => {
                let ok = || Ok(rustls24::crypto::VerifiedIdentity::assertion(identity.identity.clone()));
                // An IP address passes as before. `ServerName` is `non_exhaustive`: a kind of name
                // that is neither checks as the empty name, which no certificate covers. A raw
                // public key needs the client to offer it (it does not): no name either.
                let is_ip = matches!(identity.server_name, ServerName::IpAddress(_));
                let name = if let ServerName::DnsName(n) = identity.server_name { n.as_ref() } else { "" };
                let leaf: &[u8] = if let Identity::X509(c) = identity.identity { c.end_entity.as_ref() } else { &[] };
                if is_ip || cert_covers_name(leaf, name) {
                    ok()
                } else {
                    Err(Error::InvalidCertificate(CertificateError::NotValidForName))
                }
            }
            other => other,
        }
    }

    fn verify_tls12_signature(
        &self,
        input: &rustls24::client::danger::SignatureVerificationInput<'_>,
    ) -> Result<rustls24::client::danger::HandshakeSignatureValid, rustls24::Error> {
        self.inner.verify_tls12_signature(input)
    }

    fn verify_tls13_signature(
        &self,
        input: &rustls24::client::danger::SignatureVerificationInput<'_>,
    ) -> Result<rustls24::client::danger::HandshakeSignatureValid, rustls24::Error> {
        self.inner.verify_tls13_signature(input)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls24::crypto::SignatureScheme> {
        self.inner.supported_verify_schemes()
    }

    fn request_ocsp_response(&self) -> bool {
        self.inner.request_ocsp_response()
    }

    fn hash_config(&self, h: &mut dyn std::hash::Hasher) {
        h.write(b"alcyon:verify-required");
        self.inner.hash_config(h);
    }
}

/// The [`ClientConfig`] of a server line (or its health check) on the [`provider::active`]
/// provider. `enable_sni` is on; the engine clones it off for a connection that verifies
/// against `verifyhost` without sending a name.
///
/// # Errors
/// `verify required` without a loadable `ca-file`, a `crl-file` or `crt` that cannot be
/// loaded, or a version range with nothing in it.
pub fn build_backend_client_config(options: &BackendTlsOptions) -> Result<Arc<ClientConfig>, String> {
    build_backend_client_config_with(options, provider::active())
}

/// [`build_backend_client_config`] on provider `kind`.
///
/// # Errors
/// As [`build_backend_client_config`].
pub fn build_backend_client_config_with(options: &BackendTlsOptions, kind: TlsCryptoProvider) -> Result<Arc<ClientConfig>, String> {
    let Some(provider) = provider_between(kind, options.min_ver, options.max_ver) else {
        return Err(format!(
            "no TLS version is left between 'ssl-min-ver' and 'ssl-max-ver': this build speaks {}",
            spoken_versions()
        ));
    };
    let provider = match options.curves.as_deref() {
        Some(names) => filtered_provider(provider, names)?,
        None => provider,
    };
    let verifier: Arc<dyn rustls24::client::danger::ServerVerifier> = if options.verify_required {
        ServerVerifier::from_options(options, &provider)?
    } else {
        // Read all the same, for `show ssl ca-file`: the oracle lists them then as well.
        for (path, kind) in [(&options.ca_file, Kind::Ca), (&options.crl_file, Kind::Crl)] {
            let _ = path.as_deref().filter(|p| p.as_os_str() != "@system-ca").map(|p| ca_store::load(p, kind));
        }
        Arc::new(NoServerAuth { provider: Arc::clone(&provider) })
    };
    let builder = ClientConfig::builder(provider).dangerous().with_custom_certificate_verifier(verifier);
    let mut config = if let Some(ref crt_path) = options.client_crt {
        let extra_files = options.ssl_load_extra_files.unwrap_or_default();
        let del_ext = options.ssl_load_extra_del_ext.unwrap_or(false);
        let (certs, key) = crate::config::load_cert_file(crt_path, &extra_files, del_ext)?;
        let bad = |e: String| format!("unable to load SSL certificate from file '{}': {e}", crt_path.display());
        let identity = Arc::new(Identity::from_cert_chain(certs).map_err(|e| bad(format!("{e:?}")))?);
        builder.with_client_auth_cert(identity, key).map_err(|e| bad(e.to_string()))?
    } else {
        builder.with_no_client_auth().map_err(|e| format!("Protocol version error: {e:?}"))?
    };
    config.alpn_protocols = options.alpn.iter().map(|p| p.clone().into()).collect();
    if options.no_reuse {
        config.resumption = rustls24::client::Resumption::disabled();
    }
    Ok(Arc::new(config))
}

/// `config` of a `verify required` server line, verifying with what the `ca-file` and the
/// `crl-file` of `options` hold now. No session from before is resumed.
///
/// # Errors
/// As [`ServerVerifier::from_options`].
pub fn renew_backend_client_config(config: &ClientConfig, options: &BackendTlsOptions) -> Result<Arc<ClientConfig>, String> {
    let mut config = config.clone();
    let verifier = ServerVerifier::from_options(options, config.provider())?;
    config.dangerous().set_certificate_verifier(verifier);
    if !options.no_reuse {
        config.resumption = rustls24::client::Resumption::default();
    }
    Ok(Arc::new(config))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stamped(born: u64, v: &[u8]) -> Vec<u8> {
        let mut s = born.to_be_bytes().to_vec();
        s.extend_from_slice(v);
        s
    }

    #[test]
    fn a_cached_session_is_returned_until_it_is_older_than_its_lifetime() {
        let c = ExpiringSessions::new(0, SESSION_LIFETIME);
        let now = unix_now();
        assert_eq!(c.fresh(Some(stamped(now, b"state"))), Some(b"state".to_vec()));
        assert_eq!(c.fresh(Some(stamped(now - u64::from(SESSION_LIFETIME) - 5, b"state"))), None);
        // No entry, and an entry too short to hold its date.
        assert_eq!(c.fresh(None), None);
        assert_eq!(c.fresh(Some(vec![1, 2, 3])), None);
    }

    /// The only lib test that changes the active provider (others read it through
    /// `provider::active` only by building configurations, which no other lib test does).
    #[test]
    fn a_handshake_takes_the_build_of_the_active_provider_when_the_bind_has_one() {
        use rustls24::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
        assert_eq!(provider::active(), TlsCryptoProvider::Ring, "ring until set");
        let c = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).expect("cert");
        let one = |kind| {
            let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(c.key_pair.serialize_der()));
            BindTls::single_with(vec![CertificateDer::from(c.cert.der().to_vec())], key, vec![], kind).expect("bind")
        };
        let ring = one(TlsCryptoProvider::Ring);
        assert!(Arc::ptr_eq(&Arc::clone(&ring).into_current(), &ring), "its own provider");
        provider::set_active(TlsCryptoProvider::RingAlcyon);
        // Built in memory, so no swap built it on ring-alcyon: it serves on its own provider.
        assert!(Arc::ptr_eq(&Arc::clone(&ring).into_current(), &ring), "no other build");
        let alcyon = one(TlsCryptoProvider::RingAlcyon);
        Later::put(&ring, Arc::clone(&alcyon));
        assert!(Arc::ptr_eq(&Arc::clone(&ring).into_current(), &alcyon), "the other build");
        provider::set_active(TlsCryptoProvider::Ring);
        assert!(Arc::ptr_eq(&Arc::clone(&ring).into_current(), &ring), "back");
    }

    /// A backend config built with `curves secp384r1` must keep its groups after a swap:
    /// the swap rebuilds every registered configuration on the new provider, and the
    /// rebuilt one must carry the same `kx_groups`.
    #[test]
    fn a_swap_keeps_the_configured_curves_on_the_rebuilt_config() {
        struct Holder {
            opts: BackendTlsOptions,
            built: std::sync::OnceLock<Arc<ClientConfig>>,
        }
        impl provider::Rebuild for Holder {
            fn prepare(self: Arc<Self>, p: TlsCryptoProvider) -> Result<Option<provider::Publish>, String> {
                if p == provider::active() {
                    return Ok(None);
                }
                let built = build_backend_client_config_with(&self.opts, p)?;
                Ok(Some(Box::new(move || {
                    let _ = self.built.set(built);
                })))
            }
        }
        let opts = BackendTlsOptions { verify_required: false, curves: Some(vec!["secp384r1"]), ..Default::default() };
        let home = build_backend_client_config_with(&opts, TlsCryptoProvider::Ring).expect("home");
        assert_eq!(home.provider().kx_groups.len(), 1, "the home build carries secp384r1");
        let holder = Arc::new(Holder { opts, built: std::sync::OnceLock::new() });
        provider::register(Arc::downgrade(&holder) as std::sync::Weak<dyn provider::Rebuild>);
        // A swap onto the provider the configuration was built for is a no-op.
        assert!(provider::Rebuild::prepare(Arc::clone(&holder), TlsCryptoProvider::Ring).expect("prepare").is_none());
        let was = provider::active();
        provider::set_active(TlsCryptoProvider::Ring);
        let built = provider::swap(TlsCryptoProvider::RingAlcyon).expect("swap");
        assert!(built >= 1, "the swap built the configuration");
        let rebuilt = holder.built.get().expect("the rebuilt config");
        assert_eq!(rebuilt.provider().kx_groups.len(), 1, "the rebuilt config keeps its groups");
        assert_eq!(rebuilt.provider().kx_groups[0].name(), rustls24::crypto::kx::NamedGroup(24), "secp384r1");
        provider::set_active(was);
    }

    #[test]
    fn filtered_provider_refuses_a_name_it_cannot_resolve_and_a_group_the_provider_lacks() {
        let provider = provider::of(TlsCryptoProvider::Ring, true, true);
        // A name the table cannot resolve (defensive: `parse_curves_list` refuses these earlier).
        let err = filtered_provider(std::sync::Arc::clone(&provider), &["not-a-curve"]).unwrap_err();
        assert_eq!(err, "unable to set SSL curves list to 'not-a-curve'");
        // A group the provider does not offer (secp521r1 is OpenSSL-only).
        let err = filtered_provider(provider, &["secp521r1"]).unwrap_err();
        assert_eq!(err, "unable to set SSL curves list to 'secp521r1'");
    }

    #[test]
    fn the_ticket_hint_is_twice_the_rotation_period_and_tickets_round_trip() {
        let hint = Hint { rotator: rustls24::TicketRotator::new(Duration::from_secs(u64::from(SESSION_LIFETIME / 2)), ticket_key::<false>).expect("rotator"), lifetime: SESSION_LIFETIME };
        assert_eq!(hint.lifetime(), Duration::from_secs(u64::from(SESSION_LIFETIME)));
        assert!(ticket_key::<true>().expect("key").lifetime() > Duration::ZERO);
        let ticket = hint.encrypt(b"resume me").expect("encrypt");
        assert_eq!(hint.decrypt(&ticket).as_deref(), Some(&b"resume me"[..]));
    }
}

#[cfg(test)]
mod session_cache_tests {
    use super::*;

    #[test]
    fn the_oldest_session_goes_when_the_cache_is_full() {
        let mut m = SessionMap::default();
        for i in 0u8..3 {
            assert!(m.insert(3, &[i], vec![i]));
        }
        assert!(m.insert(3, &[1], vec![9]), "replace in place");
        assert_eq!(m.map.len(), 3);
        assert!(m.insert(3, &[3], vec![3]));
        assert_eq!(m.map.len(), 3);
        assert!(!m.map.contains_key(&[0u8][..]), "oldest evicted");
        assert_eq!(m.map.get(&[1u8][..]), Some(&vec![9]));
    }

    #[test]
    fn taken_keys_do_not_grow_the_order_list_without_bound() {
        let mut m = SessionMap::default();
        for i in 0u8..40 {
            assert!(m.insert(2, &[i], vec![i]));
            m.map.remove(&[i][..]);
        }
        assert!(m.order.len() <= 4, "{}", m.order.len());
    }

    #[test]
    fn put_get_take_and_expiry() {
        let c = ExpiringSessions::new(4, SESSION_LIFETIME);
        let born = unix_now().to_be_bytes();
        assert!(c.lock().insert(4, b"k", try_copy(b"v", &born).unwrap()));
        assert_eq!(c.fresh(c.lock().map.get(&b"k"[..]).cloned()), Some(b"v".to_vec()));
        let old = (unix_now() - u64::from(SESSION_LIFETIME) - 10).to_be_bytes();
        assert_eq!(c.fresh(try_copy(b"v", &old)), None);
        assert_eq!(c.fresh(Some(vec![1, 2])), None, "too short");
        assert!(c.can_cache());
    }
}
