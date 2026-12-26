// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! TLS configuration types and builders for `alcyon-tls`.

use crate::ca_store::Kind;
use crate::enckey::EncKey;
use crate::tcp::crtlist::{self, Line};
use rustls24::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use std::sync::Arc;

/// What `show ssl cert <file>` prints for one certificate file: the certificates the bind
/// loaded (the leaf first, then the chain, after `issuers-chain-path` completion), and the
/// path of the issuer file that supplied the chain when it came from `issuers-chain-path`.
/// `show ssl cert` shows what is in memory, so the DER is kept here rather than re-read from
/// disk. Populated once, at load, in [`BindPlan::of`]; a file used by several binds is
/// registered once, because the map is keyed by path.
///
/// The same entry also carries the CLI state of `new`/`set`/`commit`/`abort`/`del ssl cert`:
/// an entry made by `new` starts `Empty`, becomes `Unused` on the first `commit`, and a
/// file a live bind serves is `Used`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CertStatus {
    /// Created by `new ssl cert`, no certificate yet.
    Empty,
    /// Filled by a `commit`, but no bind uses it.
    Unused,
    /// A live bind serves it.
    Used,
}

/// A `set ssl cert` payload held until `commit` installs it or `abort` drops it.
/// The key is optional: the oracle accepts a certificate-only payload.
#[derive(Debug)]
struct PendingCert {
    certs: Vec<CertificateDer<'static>>,
    key: Option<PrivateKeyDer<'static>>,
}

impl PendingCert {
    /// Drop the payload, zeroing the key bytes first.
    fn drop_zeroed(mut self) {
        if let Some(key) = self.key.as_mut() {
            zeroize::Zeroize::zeroize(key);
        }
    }
}

#[derive(Debug)]
struct CertFile {
    certs: Vec<CertificateDer<'static>>,
    /// The issuer file that completed the chain (`issuers-chain-path`), when the chain came
    /// from one. `None` for a PEM that carries its own chain or has none.
    chain_path: Option<std::path::PathBuf>,
}

/// Every certificate file and the transaction in flight: `HAProxy` has one at a time, whatever
/// the file (`ckchs_transaction`, `src/ssl_ckch.c`).
struct CertFiles {
    files: std::collections::BTreeMap<std::path::PathBuf, CertFile>,
    transaction: Option<(std::path::PathBuf, PendingCert)>,
}

/// The error of a `bind` whose `crt`, `crt-list` and stores name no certificate at all.
pub const NO_CERTIFICATE: &str = "No certificates loaded for bind";

static CERT_FILES: std::sync::Mutex<CertFiles> =
    std::sync::Mutex::new(CertFiles { files: std::collections::BTreeMap::new(), transaction: None });

fn cert_files() -> std::sync::MutexGuard<'static, CertFiles> {
    CERT_FILES.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Record a certificate file and the certificates it holds, as loaded for a bind; the first
/// bind's is kept (a file several binds load is one entry, and what was committed since the
/// start stays when a crypto provider swap reads the files again).
fn register_cert_file(path: std::path::PathBuf, certs: Vec<CertificateDer<'static>>, chain_path: Option<std::path::PathBuf>) {
    cert_files().files.entry(path).or_insert(CertFile { certs, chain_path });
}

/// `issuers-chain-path` and `ssl-skip-self-issued-ca` (both global) as the binds were loaded
/// with them, for the certificates of a `set ssl cert`. `None` when neither is set.
static CHAIN_RULES: std::sync::Mutex<Option<(Option<IssuerIndex>, bool)>> = std::sync::Mutex::new(None);

/// `new ssl cert <file>`: create an empty entry. `Err(())` when the name is already known
/// (a bind loaded it, or an earlier `new` made it). The path need not exist on disk.
pub fn new_cert_file(path: &std::path::Path) -> Result<(), ()> {
    let mut reg = cert_files();
    if reg.files.contains_key(path) {
        return Err(());
    }
    reg.files.insert(path.to_path_buf(), CertFile { certs: Vec::new(), chain_path: None });
    Ok(())
}

/// Why a `del ssl cert` refused, in the order the oracle checks them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DelCert {
    Deleted,
    /// The transaction in flight is this file's.
    OngoingTransaction,
    /// No entry under this name.
    NotFound,
    /// A live bind serves it.
    InUse,
}

/// `del ssl cert <file>`: remove an entry no bind uses and with no transaction in flight.
pub fn del_cert_file(path: &std::path::Path) -> DelCert {
    let mut reg = cert_files();
    if reg.transaction.as_ref().is_some_and(|(p, _)| p == path) {
        return DelCert::OngoingTransaction;
    }
    if !reg.files.contains_key(path) {
        return DelCert::NotFound;
    }
    if crate::tcp::uses(path) > 0 {
        return DelCert::InUse;
    }
    reg.files.remove(path);
    crate::tcp::forget(path);
    DelCert::Deleted
}

/// The answer of a `set ssl cert`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SetCert {
    /// First `set` on this file: a transaction was created.
    Created,
    /// A transaction was already in flight for this file: its payload was replaced.
    Updated,
    /// The transaction in flight is this other file's.
    OtherTransaction(std::path::PathBuf),
    /// No entry under this name.
    NotReferenced,
    /// The payload is not a certificate and key.
    LoadError(String),
}

/// Parse a `set ssl cert` payload (PEM bytes, not a file): the certificates it holds
/// and its private key, if any (a certificate-only payload is accepted).
fn parse_cert_payload(payload: &str) -> Result<PendingCert, String> {
    // Nothing is decrypted at runtime (`crate::passphrase`); without this the payload would pass
    // for one that has no key.
    if matches!(crate::enckey::find_encrypted_key(payload.as_bytes()), EncKey::Encrypted(_)) {
        return Err("passphrase-protected private keys can only be loaded with the configuration".to_string());
    }
    let mut data = payload.as_bytes();
    let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut data)
        .map(|c| c.map_err(|e| e.to_string()))
        .collect::<Result<Vec<_>, String>>()?;  // covercheck: waived C-BATCH1221-challenge-defensive-residue
    if certs.is_empty() {
        return Err("no start line".to_string());
    }
    let key = rustls_pemfile::private_key(&mut payload.as_bytes()).map_err(|e| e.to_string())?;
    Ok(PendingCert { certs, key })
}

/// `set ssl cert <file>` with a payload: hold the parsed certificates and key as the
/// transaction until `commit` or `abort`.
pub fn set_cert_file(path: &std::path::Path, payload: &str) -> SetCert {
    let mut reg = cert_files();
    if let Some((other, _)) = reg.transaction.as_ref().filter(|(p, _)| p != path) {
        return SetCert::OtherTransaction(other.clone());
    }
    if !reg.files.contains_key(path) {
        return SetCert::NotReferenced;
    }
    let pending = match parse_cert_payload(payload) {
        Ok(p) => p,
        Err(e) => return SetCert::LoadError(e),
    };
    match reg.transaction.replace((path.to_path_buf(), pending)) {
        Some((_, old)) => {
            old.drop_zeroed();
            SetCert::Updated
        }
        None => SetCert::Created,
    }
}

/// The answer of a `commit ssl cert`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CommitCert {
    /// The payload is what the binds serve now; one `.` per use (zero for an unused entry).
    Committed { dots: usize },
    /// No `set` transaction in flight.
    NoTransaction,
    /// The transaction in flight is this other file's.
    OtherTransaction(std::path::PathBuf),
    /// The key is not the certificate's. The transaction stays.
    Mismatch,
    /// Why no bind changed: the payload had no key a bind can use, or a bind could not be built. The transaction is gone.
    Failed(String),
}

/// `commit ssl cert <file>`: every bind that serves the file serves the payload from now on
/// ([`crate::tcp`]'s `renew`), and connections already open keep what they have.
pub fn commit_cert_file(path: &std::path::Path) -> CommitCert {
    // In this order everywhere: a provider swap registers files too.
    let _change = crate::tcp::change();
    let mut reg = cert_files();
    let unreadable = match &reg.transaction {
        None => return CommitCert::NoTransaction,
        Some((other, _)) if other != path => return CommitCert::OtherTransaction(other.clone()),
        Some((_, p)) => {
            let unfit = p.key.as_ref().and_then(|k| crate::tcp::credentials(&p.certs, k, crate::provider::active()).err());
            if unfit == Some(crate::tcp::Unfit::Mismatch) {
                return CommitCert::Mismatch;
            }
            matches!(unfit, Some(crate::tcp::Unfit::Key(_)))
        }
    };
    let Some((_, mut pending)) = reg.transaction.take() else {
        return CommitCert::NoTransaction;
    };
    let chain_path = match &*CHAIN_RULES.lock().unwrap_or_else(std::sync::PoisonError::into_inner) {
        Some((issuers, skip)) => finish_chain(&mut pending.certs, issuers, *skip),
        None => None,
    };
    let dots = crate::tcp::uses(path);
    let done = match &pending.key {
        Some(key) if !unreadable => crate::tcp::commit(path, &pending.certs, key).map_err(|e| format!("unable to load SSL certificate from file '{}': {e}", path.display())),
        _ if dots > 0 => Err(format!("unable to load SSL private key into SSL Context '{}': passed a null parameter", path.display())),
        _ => Ok(()),
    };
    if done.is_ok() {
        reg.files.insert(path.to_path_buf(), CertFile { certs: pending.certs.clone(), chain_path });
    }
    // The signing keys are made; the bytes they were made from go.
    pending.drop_zeroed();
    done.err().map_or(CommitCert::Committed { dots }, CommitCert::Failed)
}

/// The answer of an `abort ssl cert`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AbortCert {
    Aborted,
    NoTransaction,
    /// The transaction in flight is this other file's.
    OtherTransaction(std::path::PathBuf),
}

/// `abort ssl cert <file>`: drop the pending payload, zeroing its key.
pub fn abort_cert_file(path: &std::path::Path) -> AbortCert {
    let mut reg = cert_files();
    match reg.transaction.take() {
        None => AbortCert::NoTransaction,
        Some((p, pending)) if p == path => {
            pending.drop_zeroed();
            AbortCert::Aborted
        }
        Some(other) => {
            let name = other.0.clone();
            reg.transaction = Some(other);
            AbortCert::OtherTransaction(name)
        }
    }
}

/// The file of the transaction in flight and its certificates, for `show ssl cert`.
pub fn cert_transaction() -> Option<(std::path::PathBuf, Vec<CertificateDer<'static>>)> {
    cert_files().transaction.as_ref().map(|(p, c)| (p.clone(), c.certs.clone()))
}

/// The names of every certificate file, sorted, as `show ssl cert` lists them.
pub fn cert_file_names() -> Vec<std::path::PathBuf> {
    cert_files().files.keys().cloned().collect()
}

/// A snapshot of the named file's entry: status, certificates and chain path. `None`
/// when no bind loaded it and no `new ssl cert` created it.
pub fn cert_file_entry(
    path: &std::path::Path,
) -> Option<(CertStatus, Vec<CertificateDer<'static>>, Option<std::path::PathBuf>)> {
    let reg = cert_files();
    let e = reg.files.get(path)?;
    let status = if e.certs.is_empty() {
        CertStatus::Empty
    } else if crate::tcp::uses(path) > 0 {
        CertStatus::Used
    } else {
        CertStatus::Unused
    };
    Some((status, e.certs.clone(), e.chain_path.clone()))
}

/// Sessions a server keeps for resumption by session ID: `HAProxy`'s default
/// `tune.ssl.cachesize`.
pub(crate) const SESSION_CACHE_SIZE: usize = 20000;

/// How long a session can be resumed, in seconds: OpenSSL's default session timeout,
/// which `HAProxy` keeps unless `tune.ssl.lifetime` is set (Alcyon refuses that keyword).
/// Its NewSessionTicket advertises it as the lifetime hint.
pub(crate) const SESSION_LIFETIME: u32 = 7200;

pub(crate) fn unix_now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

/// What the system says of `e`, without the number Rust adds.
pub(crate) fn strerror(e: &std::io::Error) -> String {
    let text = e.to_string();
    text.split(" (os error").next().unwrap_or_default().to_string()
}

/// The refusal of a certificate file that is not there (`ssl_sock_load_cert`).
#[must_use]
pub fn no_certificate(path: &str, e: &std::io::Error) -> String {
    format!("unable to stat SSL certificate from file '{path}' : {}.", strerror(e))
}

/// Loads CA certificates from a PEM file into a root store.
///
/// # Errors
/// Returns an error if reading the file fails or no valid certificates are found.
pub fn load_ca_file(path: &std::path::Path) -> Result<rustls24::RootCertStore, String> {
    roots_of(&crate::ca_store::CaFile::read_ca(path)?)
}

/// The trust anchors of a file.
fn roots_of(file: &crate::ca_store::CaFile) -> Result<rustls24::RootCertStore, String> {
    let mut roots = rustls24::RootCertStore::empty();
    for cert in &file.certs {
        roots.add(cert.clone()).map_err(|e| format!("Failed to add certificate to root store: {e}"))?;
    }
    Ok(roots)
}

/// Standard locations for system CA certificate bundles.
const STANDARD_CA_PATHS: &[&str] = &[
    "/etc/ssl/certs/ca-certificates.crt",
    "/etc/pki/tls/certs/ca-bundle.crt",
    "/etc/ssl/ca-bundle.pem",
    "/etc/pki/tls/cacert.pem",
    "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
    "/etc/ssl/cert.pem",
];

/// Loads the default system root CA certificate store.
#[must_use]
pub fn load_system_ca_roots() -> rustls24::RootCertStore {
    roots_from(std::env::var("SSL_CERT_FILE").ok().as_deref(), STANDARD_CA_PATHS)
}

/// The first non-empty CA bundle among `env_file` and then `standard`; no roots if none.
fn roots_from(env_file: Option<&str>, standard: &[&str]) -> rustls24::RootCertStore {
    if let Some(path) = env_file {
        if let Ok(store) = load_ca_file(std::path::Path::new(path)) {
            if !store.is_empty() {
                return store;
            }
        }
    }
    for path_str in standard {
        let p = std::path::Path::new(path_str);
        if p.exists() {
            if let Ok(store) = load_ca_file(p) {
                if !store.is_empty() {
                    return store;
                }
            }
        }
    }
    rustls24::RootCertStore::empty()
}

/// What a `server` line says about the TLS it speaks (`src/cfgparse-ssl.c`), as the
/// engine hands it over. The name to send and to verify against is decided per
/// connection, so it is not here.
#[derive(Clone, Debug)]
pub struct BackendTlsOptions {
    /// `verify required` (the default, `ssl-server-verify`) or `verify none`.
    pub verify_required: bool,
    /// `ca-file`: a PEM bundle, or `@system-ca` for the system's.
    pub ca_file: Option<std::path::PathBuf>,
    /// `crl-file`: PEM-encoded revocation lists.
    pub crl_file: Option<std::path::PathBuf>,
    /// `crt`: the client certificate and its key, in one PEM file.
    pub client_crt: Option<std::path::PathBuf>,
    /// `alpn`, in order. Empty offers nothing, as `HAProxy` offers nothing without it.
    pub alpn: Vec<Vec<u8>>,
    /// `ssl-min-ver`.
    pub min_ver: Option<alcyon_config::TlsVersion>,
    /// `ssl-max-ver`.
    pub max_ver: Option<alcyon_config::TlsVersion>,
    /// `ssl-load-extra-files` (global): which extra files are looked for when the `crt` PEM
    /// has no private key. `None` when the global section did not set it.
    pub ssl_load_extra_files: Option<alcyon_config::SslExtraFiles>,
    /// `ssl-load-extra-del-ext` (global): remove the `.crt` extension before looking for
    /// `<crt>.key`. `None` when the global section did not set it.
    pub ssl_load_extra_del_ext: Option<bool>,
    /// `no-ssl-reuse`: never resume a session.
    pub no_reuse: bool,
    /// `tune.ssl.maxrecord` / `tune.ssl.hard-maxrecord` (global), applied to the backend's TLS:
    /// the maximum number of bytes of plaintext in one record, 0 for no limit.
    pub maxrecord: usize,
    /// `curves` (and the global `ssl-default-server-curves`), `None` when
    /// neither set it: the provider's own list is used.
    pub curves: Option<String>,
    /// `ciphers` (and `ssl-default-server-ciphers`): the TLS 1.2 suites offered.
    pub ciphers: Option<String>,
    /// `ciphersuites` (and `ssl-default-server-ciphersuites`): the TLS 1.3 suites offered.
    pub ciphersuites: Option<String>,
}

impl Default for BackendTlsOptions {
    fn default() -> Self {
        Self {
            verify_required: true,
            ca_file: None,
            crl_file: None,
            client_crt: None,
            alpn: Vec::new(),
            min_ver: None,
            max_ver: None,
            ssl_load_extra_files: None,
            ssl_load_extra_del_ext: None,
            no_reuse: false,
            maxrecord: 0,
            curves: None,
            ciphers: None,
            ciphersuites: None,
        }
    }
}

/// The protocol versions a handshake may use: TLS 1.2 and TLS 1.3, the two this build speaks
/// (rustls has nothing older). A pair of flags because that is what the provider of a version
/// range is built from ([`crate::provider::of`]: its cipher suite lists).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TlsVersions {
    pub tls12: bool,
    pub tls13: bool,
}

impl TlsVersions {
    /// No version left.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        !self.tls12 && !self.tls13
    }
}

/// The protocol versions between `min` and `max`, out of those this build speaks (TLS 1.2
/// and 1.3): what `ssl-min-ver`, `ssl-max-ver`, `no-tlsvN` and `force-tlsvN` ask a
/// handshake to offer (`bind`) or to accept (`server`).
#[must_use]
pub fn versions_between(min: Option<alcyon_config::TlsVersion>, max: Option<alcyon_config::TlsVersion>) -> TlsVersions {
    use alcyon_config::TlsVersion;
    let allowed = |v: TlsVersion| min.is_none_or(|m| m <= v) && max.is_none_or(|m| v <= m);
    TlsVersions { tls12: allowed(TlsVersion::Tls12), tls13: allowed(TlsVersion::Tls13) }
}

/// What this build speaks, for the error when a server line allows none of it (rustls's
/// names for the versions, newest first, as rustls 0.23's `DEFAULT_VERSIONS` listed them).
pub(crate) fn spoken_versions() -> String {
    "TLSv1_3, TLSv1_2".to_string()
}

/// Loads `path` as the trust anchors of a server line: `@system-ca` is the system's
/// bundle (`HAProxy` warns and loads nothing when it is empty).
///
/// # Errors
/// A bundle that cannot be read, or holds no certificate.
pub fn load_server_ca(path: &std::path::Path) -> Result<rustls24::RootCertStore, String> {
    if path.as_os_str() == "@system-ca" {
        return Ok(load_system_ca_roots());
    }
    crate::ca_store::load(path, Kind::Ca).and_then(|f| roots_of(&f))
}

/// The lists of the `crl-file` `path`.
pub(crate) fn load_crl_file(path: &std::path::Path) -> Result<Vec<rustls24::pki_types::CertificateRevocationListDer<'static>>, String> {
    crate::ca_store::load(path, Kind::Crl).map(|f| f.crls.clone())
}

/// `ssl_sock_srv_hostcheck` (`src/ssl_sock.c`): does the certificate name `pattern` cover
/// `hostname`? Case-insensitive; one `*` is allowed, in the leftmost label only, and
/// covers one label (RFC 6125 6.4.3).
#[must_use]
pub fn hostcheck(pattern: &str, hostname: &str) -> bool {
    if pattern.eq_ignore_ascii_case(hostname) {
        return true;
    }
    // The leftmost label of the pattern, which must end in a dot.
    let Some(pattern_dot) = pattern.find('.') else { return false };
    let left = &pattern[..pattern_dot];
    let mut stars = left.match_indices('*');
    let Some((wild, _)) = stars.next() else { return false };
    if stars.next().is_some() {
        return false;
    }
    // Every label but the leftmost must match.
    let Some(hostname_dot) = hostname.find('.') else { return false };
    if !pattern[pattern_dot..].eq_ignore_ascii_case(&hostname[hostname_dot..]) {
        return false;
    }
    // The leftmost label of the hostname must be long enough for the wildcard to match.
    let hleft = &hostname[..hostname_dot];
    let prefix = &left[..wild];
    let suffix = &left[wild + 1..];
    if hleft.len() < prefix.len() + suffix.len() {
        return false;
    }
    hleft[..prefix.len()].eq_ignore_ascii_case(prefix) && hleft[hleft.len() - suffix.len()..].eq_ignore_ascii_case(suffix)
}

/// `ssl_sock_srv_verifycbk`'s name rule: `name` against the dNSName SANs, or against the
/// subject CN when the certificate has no dNSName at all.
pub(crate) fn cert_covers_name(der: &[u8], name: &str) -> bool {
    let sans = extract_dns_sans(der);
    if !sans.is_empty() {
        return sans.iter().any(|san| hostcheck(san, name));
    }
    extract_subject_cn(der).is_some_and(|cn| hostcheck(&cn, name))
}

/// Parses a server name string (DNS hostname or IP address) into a [`ServerName`].
///
/// # Errors
/// Returns an error if the name is not a valid DNS name or IP address.
pub fn parse_server_name(name: &str) -> Result<ServerName<'static>, String> {
    ServerName::try_from(name.to_string())
        .map_err(|e| format!("Invalid server name '{name}': {e:?}"))
}

use alcyon_config::ast::{BindConfig, BindVerify, X509ErrMask};
use crate::ticket_keys::KeyRing as TicketKeyRing;

/// What a `bind ... ssl` line asks for, whichever rustls builds it: the ALPN list it advertises,
/// the certificates of its `crt` files (loaded), and optional client verification settings.
/// What [`crate::tcp`] builds a bind from (TCP and QUIC alike).
pub(crate) struct BindPlan {
    pub(crate) alpn: Vec<Vec<u8>>,
    pub(crate) pairs: Vec<PlanCert>,
    pub(crate) verify: BindVerify,
    pub(crate) ca_file: Option<std::path::PathBuf>,
    pub(crate) ca_verify_file: Option<std::path::PathBuf>,
    pub(crate) crl_file: Option<std::path::PathBuf>,
    pub(crate) crt_ignore_err: X509ErrMask,
    pub(crate) ca_ignore_err: X509ErrMask,
    pub(crate) no_ca_names: bool,
    /// `no-tls-tickets`: issue no TLS 1.2 session tickets (RFC 5077); the session cache is
    /// kept either way, so session-ID resumption still works.
    pub(crate) tls_tickets: bool,
    /// `allow-0rtt`: the most early data taken from one connection, `None` for none.
    pub(crate) early_data: Option<u32>,
    /// The maximum number of bytes of plaintext in one record (0 for no limit), from the global
    /// `tune.ssl.maxrecord` / `tune.ssl.hard-maxrecord`.
    pub(crate) maxrecord: usize,
    /// `tune.ssl.keylog on`: the connections keep their TLS secrets for the fetches.
    pub(crate) keylog: bool,
    /// `tune.ssl.cachesize`: the session-ID cache's capacity; 0 turns it off.
    pub(crate) session_cache_size: usize,
    /// `tune.ssl.lifetime`: how long a session (or ticket) can be resumed, in seconds.
    pub(crate) session_lifetime: u32,
    /// `strict-sni`: an SNI that matches no certificate refuses the handshake.
    pub(crate) strict_sni: bool,
    /// The `crt-list` files and `crt` directories of the line.
    pub(crate) lists: Vec<Arc<str>>,
    /// The shared ring for the bind's `tls-ticket-keys <file>`, or `None` when the bind
    /// names no key file (the default random ticketer).
    pub(crate) ticket_keys: Option<std::sync::Arc<TicketKeyRing>>,
    /// `ciphers`: restrict the TLS 1.2 suites the bind offers, in the given order. `None`
    /// means the provider's default list.
    pub(crate) ciphers: Option<String>,
    /// `ciphersuites`: restrict the TLS 1.3 suites the bind offers, in the given order.
    /// `None` means the provider's default list.
    pub(crate) ciphersuites: Option<String>,
    /// `curves`, else `ecdhe`: the key-exchange groups the bind takes, in its order.
    pub(crate) curves: Option<String>,
    /// `prefer-client-ciphers`: the server picks the suite by the client's order.
    pub(crate) prefer_client_ciphers: bool,
}

/// A certificate of a bind and its key.
pub(crate) struct PlanCert {
    pub(crate) certs: Vec<CertificateDer<'static>>,
    pub(crate) key: PrivateKeyDer<'static>,
    pub(crate) path: std::path::PathBuf,
    /// The first of the bind, or its `default-crt`.
    pub(crate) default: bool,
    /// The list it comes from.
    pub(crate) line: Option<Line>,
}

impl BindPlan {
    pub(crate) fn single(
        certs: Vec<CertificateDer<'static>>,
        key: PrivateKeyDer<'static>,
        alpn: Vec<Vec<u8>>,
    ) -> Self {
        Self {
            alpn,
            pairs: vec![PlanCert { certs, key, path: std::path::PathBuf::from("(memory)"), default: true, line: None }],
            verify: BindVerify::None,
            ca_file: None,
            ca_verify_file: None,
            crl_file: None,
            crt_ignore_err: X509ErrMask::EMPTY,
            ca_ignore_err: X509ErrMask::EMPTY,
            no_ca_names: false,
            tls_tickets: true,
            early_data: None,
            maxrecord: 0,
            keylog: false,
            session_cache_size: SESSION_CACHE_SIZE,
            session_lifetime: SESSION_LIFETIME,
            strict_sni: false,
            lists: Vec::new(),
            ticket_keys: None,
            ciphers: None,
            ciphersuites: None,
            curves: None,
            prefer_client_ciphers: false,
        }
    }

    pub(crate) fn of(bind: &BindConfig, stores: &CrtStoreMap, session_cache_size: usize, session_lifetime: u32) -> Result<Self, String> {
        // The `ssl-load-extra-files` / `ssl-load-extra-del-ext` global settings, with the
        // `HAProxy` defaults when the global section did not set them.
        let extra_files = bind.ssl_load_extra_files.unwrap_or_default();
        let del_ext = bind.ssl_load_extra_del_ext.unwrap_or(false);
        // The certificates of the `crt`, `crt-list` and `default-crt` keywords, in the order of
        // the line.
        let bases = bind.crt_lists.as_deref().map_or(("", ""), |l| (l.base.as_str(), l.ca_base.as_str()));
        let mut loader = Loader { bases, stores, extra_files, del_ext, pairs: Vec::new(), lists: Vec::new() };
        let of_lists = bind.crt_lists.as_deref();
        for pos in 0..=bind.crt.len() {
            // `default-crt <file>`: a certificate for when the SNI matches none, beside the first
            // one (HAProxy loads it as a default and also registers it in the SNI tree, like a
            // `crt` one). The first `default-crt` on the line wins.
            if let Some(path) = bind.default_crt.as_deref().filter(|_| bind.default_crt_pos == pos) {
                let at = loader.pairs.len();
                loader.crt(path)?;
                let Some(default) = loader.pairs.get_mut(at) else {
                    return Err(format!("No certificates loaded for default-crt '{path}'"));
                };
                default.default = true;
            }
            if let Some(lists) = of_lists {
                for (_, file) in lists.files.iter().filter(|(p, _)| *p == pos) {
                    loader.list(file).map_err(|e| format!("'crt-list' : {e}"))?;
                }
            }
            if let Some(crt) = bind.crt.get(pos) {
                loader.crt(crt)?;
            }
        }
        let Loader { mut pairs, lists, .. } = loader;
        if bind.default_crt.is_some() {
            if bind.strict_sni == Some(true) {
                // HAProxy warns that the two keywords together leave the certificates unused
                // as a fallback: strict-sni refuses the handshake instead.
                alcyon_config::stderr_line!(
                    "[WARNING]  ({}) : bind {}: both 'default-crt' and 'strict-sni' keywords are used in bind '{}' at [<cfg>:{}], certificates won't be used as fallback (use 'crt' instead).",
                    std::process::id(),
                    bind.display_addr(),
                    bind.display_addr(),
                    bind.line
                );
            }
        }
        match pairs.first_mut() {
            Some(first) => first.default = true,
            // Every handshake is refused until `add ssl crt-list` gives it one.
            None if bind.strict_sni == Some(true) && !lists.is_empty() => {
                alcyon_config::stderr_line!(
                    "[WARNING]  ({}) : no SSL certificate specified for bind '{}' at [<cfg>:{}], ssl connections will fail (use 'crt').",
                    std::process::id(),
                    bind.display_addr(),
                    bind.line
                );
            }
            None => return Err(NO_CERTIFICATE.to_string()),
        }
        // Complete the chain from `issuers-chain-path` (only when the PEM carries no chain of
        // its own) and drop self-issued CAs (`ssl-skip-self-issued-ca`). The issuer directory is
        // read here, once, and the result is baked into the certificate vectors, so nothing runs
        // per handshake.
        let issuer_index = bind.issuers_chain_path.as_deref().map(|p| load_issuer_index(std::path::Path::new(p)));
        let mut chain_paths: Vec<Option<std::path::PathBuf>> = Vec::new();
        for PlanCert { certs, .. } in &mut pairs {
            chain_paths.push(finish_chain(certs, &issuer_index, bind.skip_self_issued_ca));
        }
        if issuer_index.is_some() || bind.skip_self_issued_ca {
            *CHAIN_RULES.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = Some((issuer_index, bind.skip_self_issued_ca));
        }
        // Record each certificate file and its in-memory DER so `show ssl cert` can show what
        // is loaded; `HAProxy` shows the in-memory certificate, not a re-read of the file.
        for (PlanCert { certs, path, .. }, chain_path) in pairs.iter().zip(chain_paths) {
            register_cert_file(path.clone(), certs.clone(), chain_path);
        }
        Self::settings(bind, pairs, lists, session_cache_size, session_lifetime)
    }

    /// The plan of `bind` with these certificates.
    pub(crate) fn settings(bind: &BindConfig, pairs: Vec<PlanCert>, lists: Vec<Arc<str>>, session_cache_size: usize, session_lifetime: u32) -> Result<Self, String> {
        // Advertise only what the runtime can actually serve.
        //
        // The default offer was `h2, http/1.1`, and curl duly negotiated h2 against
        // a listener whose stream layer speaks HTTP/1 only -- the handshake succeeded,
        // the certificate verified, and then the connection died with a TLS decode error
        // because neither side was speaking what the other sent. Offering a protocol we
        // cannot serve breaks every client that prefers it, which today is most of them.
        //
        // The h2 mux in `alcyon-proto` is wired into the engine, so `h2` is supported
        // alongside `http/1.1` and `http/1.0`.
        let requested: Vec<String> = if bind.no_alpn {
            // `no-alpn`: offer no ALPN at all, even when `alpn` was given.
            Vec::new()
        } else if bind.alpn.is_empty() {
            vec!["h2".to_string(), "http/1.1".to_string()]
        } else {
            bind.alpn.clone()
        };
        let (supported, unsupported): (Vec<String>, Vec<String>) = requested
            .into_iter()
            .partition(|p| p == "h3" || p == "h2" || p == "http/1.1" || p == "http/1.0");
        for p in &unsupported {
            alcyon_config::stderr_line!(
                "[alcyon] warning: bind {}: ALPN '{p}' is not served by this build and was \
                 not advertised",
                bind.display_addr()
            );
        }
        if !bind.no_alpn && supported.is_empty() {
            return Err(format!(
                "bind {}: none of the requested ALPN protocols ({}) are served by this \
                 build; a client offering only those would have nothing to negotiate",
                bind.display_addr(),
                unsupported.join(", ")
            ));
        }
        Ok(Self {
            alpn: supported.iter().map(|s| s.as_bytes().to_vec()).collect(),
            pairs,
            verify: bind.verify(),
            ca_file: bind.ca_file().map(std::path::PathBuf::from),
            ca_verify_file: bind.ca_verify_file().map(std::path::PathBuf::from),
            crl_file: bind.crl_file().map(std::path::PathBuf::from),
            crt_ignore_err: bind.crt_ignore_err(),
            ca_ignore_err: bind.ca_ignore_err(),
            no_ca_names: bind.no_ca_names(),
            tls_tickets: bind.tls_tickets.unwrap_or(true),
            early_data: bind.allow_0rtt,
            maxrecord: bind.ssl_maxrecord,
            keylog: bind.ssl_keylog,
            session_cache_size,
            session_lifetime,
            strict_sni: bind.strict_sni == Some(true),
            lists,
            ticket_keys: ticket_keys_for(bind)?,
            ciphers: bind.ciphers.clone(),
            ciphersuites: bind.ciphersuites.clone(),
            curves: bind.curves.clone().or_else(|| bind.ecdhe.clone()),
            prefer_client_ciphers: bind.prefer_client_ciphers,
        })
    }

    /// The protocol versions the bind offers.
    pub(crate) fn versions(&self, bind: &BindConfig) -> Result<TlsVersions, String> {
        let mut versions = versions_between(bind.min_ver, bind.max_ver);
        if bind.quic {
            // QUIC is TLS 1.3 by definition (RFC 9001): never offer 1.2 there, whatever
            // the TCP binds of the proxy do.
            if !versions.tls13 {
                return Err(format!("bind {}: QUIC needs TLS 1.3, which 'ssl-max-ver' rules out", bind.display_addr()));
            }
            versions.tls12 = false;
        }
        if versions.is_empty() {
            return Err(format!("all SSL/TLS versions are disabled for bind '{}'", bind.display_addr()));
        }
        Ok(versions)
    }
}

pub(crate) fn key_mismatch(file_path: &std::path::Path) -> String {
    format!("inconsistencies between private key and certificate loaded '{}'.", file_path.display())
}

pub(crate) fn wrong_tag(file_path: &std::path::Path) -> String {
    format!("unable to load certificate from file '{}': wrong tag.", file_path.display())
}

/// The names a certificate is served for: its dNSName SANs, and its subject CN after them
/// (`ckch_inst_new_load_store`, `src/ssl_sock.c`).
pub(crate) fn cert_names(certs: &[CertificateDer<'static>]) -> Vec<String> {
    let Some(cert_der) = certs.first() else { return Vec::new() };
    let mut names = extract_dns_sans(cert_der.as_ref());
    if let Some(cn) = extract_subject_cn(cert_der.as_ref()) {
        if !names.contains(&cn) {
            names.push(cn);
        }
    }
    names
}

/// Metadata stamp of a file on disk: `(len, mtime_nanos, ino)`. Including the inode catches
/// atomic rename replacements even within one coarse filesystem timestamp tick.
fn file_stamp(path: &std::path::Path) -> Option<(u64, u128, u64)> {
    #[cfg(unix)]
    use std::os::unix::fs::MetadataExt as _;
    let m = std::fs::metadata(path).ok()?;
    let t = m.modified().ok()?.duration_since(std::time::UNIX_EPOCH).ok()?;
    #[cfg(unix)]
    let ino = m.ino();
    #[cfg(not(unix))]
    let ino = 0;
    Some((m.len(), t.as_nanos(), ino))
}

fn push_file_stamp(k: &mut String, tag: &str, path: &std::path::Path) -> Option<()> {
    use std::fmt::Write as _;
    let (len, nanos, ino) = file_stamp(path)?;
    let _ = write!(k, "|{tag}:{}:{len}:{nanos}:{ino}", path.display());
    Some(())
}

fn push_hex(k: &mut String, bytes: &[u8]) {
    use std::fmt::Write as _;
    for b in bytes {
        let _ = write!(k, "{b:02x}");
    }
}

fn push_ca_ref(k: &mut String, tag: &str, path: &str, allow_system_ca: bool) -> Option<()> {
    use std::fmt::Write as _;
    if allow_system_ca && path == "@system-ca" {
        let env_file = std::env::var("SSL_CERT_FILE").ok();
        let _ = write!(k, "|{tag}:@system-ca:{env_file:?}");
        if let Some(p) = env_file.as_deref() {
            if let Some((len, nanos, ino)) = file_stamp(std::path::Path::new(p)) {
                let _ = write!(k, ":{len}:{nanos}:{ino}");
            }
        }
        return Some(());
    }
    push_file_stamp(k, tag, std::path::Path::new(path))
}

fn push_sidecar_key(
    k: &mut String,
    path: &std::path::Path,
    extra_files: alcyon_config::SslExtraFiles,
    del_ext: bool,
) {
    if !extra_files.key {
        return;
    }
    let base = if del_ext && path.extension().and_then(|e| e.to_str()) == Some("crt") {
        path.with_extension("")
    } else {
        path.to_path_buf()
    };
    let key_path = with_key_ext(&base);
    if let Some((len, nanos, ino)) = file_stamp(&key_path) {
        use std::fmt::Write as _;
        let _ = write!(k, "|sidecar-key:{}:{len}:{nanos}:{ino}", key_path.display());
    }
}

fn push_crt_ref(
    k: &mut String,
    tag: &str,
    spec: &str,
    stores: &CrtStoreMap,
    extra_files: alcyon_config::SslExtraFiles,
    del_ext: bool,
) -> Option<()> {
    use std::fmt::Write as _;
    if let Some(entry) = stores.get(spec) {
        let _ = write!(k, "|{tag}:s:{spec}:");
        push_hex(k, &entry.fingerprint);
        return Some(());
    }
    let path = std::path::Path::new(spec);
    if std::fs::metadata(path).ok()?.is_dir() {
        let mut files = Vec::new();
        for e in std::fs::read_dir(path).ok()? {
            files.push(e.ok()?.path());
        }
        files.sort();
        let _ = write!(k, "|{tag}:d:{spec}");
        for f in files {
            // A dead link the loader passes over holds nothing to compare but its name.
            if push_file_stamp(k, tag, &f).is_none() {
                f.file_name().filter(|n| beside_a_certificate(n))?;
                let _ = write!(k, "|{tag}:{}:none", f.display());
            }
        }
        return Some(());
    }
    push_file_stamp(k, tag, path)?;
    push_sidecar_key(k, path, extra_files, del_ext);
    Some(())
}

fn push_crt_lists(
    k: &mut String,
    lists: &alcyon_config::ast::CrtLists,
    stores: &CrtStoreMap,
    extra_files: alcyon_config::SslExtraFiles,
    del_ext: bool,
) -> Option<()> {
    use std::fmt::Write as _;
    let mut seen = std::collections::BTreeSet::new();
    for (pos, file) in &lists.files {
        // Its name too: `add ssl crt-list` edits one list, not every list that reads the same.
        let _ = write!(k, "|crt-list {pos}:{file}:");
        // The text itself: it says what the names and per-line options are.
        let text = std::fs::read(file).ok()?;
        k.push_str(&String::from_utf8_lossy(&text));
        for e in crtlist::read(file, (&lists.base, &lists.ca_base)).ok()?.0 {
            if seen.insert(Arc::clone(&e.crt)) {
                push_crt_ref(k, "list-crt", &e.crt, stores, extra_files, del_ext)?;
            }
            if let Some(opts) = &e.options {
                if let Some(p) = opts.ca_file.as_deref() {
                    push_ca_ref(k, "list-ca", p, true)?;
                }
                if let Some(p) = opts.ca_verify_file.as_deref() {
                    push_ca_ref(k, "list-cav", p, true)?;
                }
                if let Some(p) = opts.crl_file.as_deref() {
                    push_ca_ref(k, "list-crl", p, false)?;
                }
            }
        }
    }
    Some(())
}

/// Identity of the config a bind would build: its provider, session cache/lifetime, every TLS
/// option read by [`BindPlan::of`], [`BindPlan::settings`], [`BindPlan::versions`], `build`, and
/// `make_variants`, the content fingerprint of every `crt-store` entry it references, and the
/// size/mtime/inode of every file it reads, so a renewed certificate is never served from a stale
/// entry. Returns `None` when any referenced file or directory cannot be inspected (the caller
/// must then build the bind without consulting or storing in the shared cache).
pub(crate) fn shared_key(
    bind: &BindConfig,
    kind: crate::TlsCryptoProvider,
    stores: &CrtStoreMap,
    session_cache_size: usize,
    session_lifetime: u32,
) -> Option<String> {
    use std::fmt::Write as _;
    let extra_files = bind.ssl_load_extra_files.unwrap_or_default();
    let del_ext = bind.ssl_load_extra_del_ext.unwrap_or(false);
    let crt_list_meta = bind
        .crt_lists
        .as_deref()
        .map(|l| (&l.base, &l.ca_base, &l.early_data));
    let mut k = String::new();
    let _ = write!(
        k,
        "prov={}|cache={session_cache_size}|life={session_lifetime}|crt={:?}|dc={:?}|dc_pos={}|alpn={:?}|no_alpn={}|quic={}|min={:?}|max={:?}",
        kind.name(),
        bind.crt,
        bind.default_crt,
        bind.default_crt_pos,
        bind.alpn,
        bind.no_alpn,
        bind.quic,
        bind.min_ver,
        bind.max_ver,
    );
    let _ = write!(
        k,
        "|verify={:?}|ca={:?}|cav={:?}|crl={:?}|crt_ign={:?}|ca_ign={:?}|no_ca={}|tickets={:?}|0rtt={:?}|tk={:?}|strict_sni={:?}",
        bind.verify(),
        bind.ca_file(),
        bind.ca_verify_file(),
        bind.crl_file(),
        bind.crt_ignore_err(),
        bind.ca_ignore_err(),
        bind.no_ca_names(),
        bind.tls_tickets,
        bind.allow_0rtt,
        bind.tls_ticket_keys,
        bind.strict_sni,
    );
    let _ = write!(
        k,
        "|ciphers={:?}|csuites={:?}|curves={:?}|ecdhe={:?}|pref_cli={}|maxrec={}|keylog={}|issuers={:?}|skip_self={}|extra={:?}|del_ext={}|lists={:?}",
        bind.ciphers,
        bind.ciphersuites,
        bind.curves,
        bind.ecdhe,
        bind.prefer_client_ciphers,
        bind.ssl_maxrecord,
        bind.ssl_keylog,
        bind.issuers_chain_path,
        bind.skip_self_issued_ca,
        extra_files,
        del_ext,
        crt_list_meta,
    );
    if let Some(p) = bind.ca_file() {
        push_ca_ref(&mut k, "ca", p, true)?;
    }
    if let Some(p) = bind.ca_verify_file() {
        push_ca_ref(&mut k, "cav", p, true)?;
    }
    if let Some(p) = bind.crl_file() {
        push_ca_ref(&mut k, "crl", p, false)?;
    }
    if let Some(p) = bind.tls_ticket_keys.as_deref() {
        push_file_stamp(&mut k, "ticket-keys", p)?;
    }
    if let Some(dir) = bind.issuers_chain_path.as_deref() {
        let mut files = Vec::new();
        for e in std::fs::read_dir(dir).ok()? {
            let p = e.ok()?.path();
            if p.is_file() {
                files.push(p);
            }
        }
        files.sort();
        for f in files {
            push_file_stamp(&mut k, "issuer", &f)?;
        }
    }
    if let Some(dc) = bind.default_crt.as_deref() {
        push_crt_ref(&mut k, "default-crt", dc, stores, extra_files, del_ext)?;
    }
    if let Some(lists) = bind.crt_lists.as_deref() {
        push_crt_lists(&mut k, lists, stores, extra_files, del_ext)?;
    }
    for c in &bind.crt {
        push_crt_ref(&mut k, "crt", c, stores, extra_files, del_ext)?;
    }
    Some(k)
}

/// Whether a file of a `crt` directory is not a certificate of its own but what belongs to one
/// (`<crt>.key`, ...), or hidden: `crtlist_load_cert_dir`'s test, which wants a dot in a hidden
/// file's name (it always has one).
fn beside_a_certificate(name: &std::ffi::OsStr) -> bool {
    let name = name.as_encoded_bytes();
    let ext = name.iter().rposition(|&b| b == b'.').map(|dot| &name[dot..]);
    name.first() == Some(&b'.') || matches!(ext, Some(b".issuer" | b".ocsp" | b".sctl" | b".key"))
}

/// Reads what the `crt`, `crt-list` and `default-crt` keywords of a line name.
struct Loader<'a> {
    /// What a relative certificate name of a list follows, and a CA or CRL file in its options.
    bases: (&'a str, &'a str),
    stores: &'a CrtStoreMap,
    extra_files: alcyon_config::SslExtraFiles,
    del_ext: bool,
    pairs: Vec<PlanCert>,
    lists: Vec<Arc<str>>,
}

impl Loader<'_> {
    /// One certificate: an entry of a `crt-store` by its reference (`@web/e`), else a file.
    fn one(&mut self, path: &str, line: Option<Line>) -> Result<(), String> {
        let (certs, key, path) = if let Some(entry) = self.stores.get(path) {
            (entry.certs.clone(), entry.key.clone_key(), entry.path.clone())
        } else if let Some(p) = self.pairs.iter().find(|p| p.path == std::path::Path::new(path)) {
            // A list may name one on many lines.
            (p.certs.clone(), p.key.clone_key(), p.path.clone())
        } else {
            let path = std::path::PathBuf::from(path);
            let (certs, key) = load_cert_file(&path, &self.extra_files, self.del_ext)?;
            (certs, key, path)
        };
        self.pairs.push(PlanCert { certs, key, path, default: false, line });
        Ok(())
    }

    /// What a `crt` names: a certificate, or a directory of them.
    fn crt(&mut self, path: &str) -> Result<(), String> {
        if self.stores.get(path).is_some() {
            return self.one(path, None);
        }
        let metadata = std::fs::metadata(path).map_err(|e| no_certificate(path, &e))?;
        if !metadata.is_dir() {
            return self.one(path, None);
        }
        let name: Arc<str> = crtlist::name_of(path).into();
        let entries = std::fs::read_dir(path).map_err(|e| format!("Failed to read directory {path}: {e}"))?;
        // By name (`scandir` with `alphasort` in `crtlist_load_cert_dir`): the first one is the
        // bind's default certificate.
        let files = entries.map(|e| e.map(|e| e.file_name())).collect::<Result<Vec<_>, _>>();
        let mut files = files.map_err(|e| format!("Failed to read directory entry in {path}: {e}"))?;
        files.sort_unstable();
        let mut found = Vec::new();
        for file in files {
            let file_path = format!("{name}/{}", file.to_string_lossy());
            if beside_a_certificate(&file) {
                continue;
            }
            if std::fs::metadata(&file_path).map_err(|e| no_certificate(&file_path, &e))?.is_file() {
                self.one(&file_path, Some(Line { list: Arc::clone(&name), num: 0, filters: Arc::new([]), options: None }))?;
                found.push(crtlist::Entry { crt: file_path.into(), num: 0, filters: Arc::new([]), options: None });
            }
        }
        crtlist::register(&name, true, self.bases, found, 0);
        self.lists.push(name);
        Ok(())
    }

    /// The certificates of a `crt-list` file.
    fn list(&mut self, file: &str) -> Result<(), String> {
        let name: Arc<str> = crtlist::name_of(file).into();
        let (mut entries, lines) = crtlist::read(&name, self.bases)?;
        for e in &mut entries {
            self.one(&e.crt, Some(Line { list: Arc::clone(&name), num: e.num, filters: Arc::clone(&e.filters), options: e.options.clone() }))
                .map_err(|why| format!("error processing line {} in file '{name}' : {why}", e.num))?;
            // By its file, as the other commands know the certificate of a `crt-store`.
            if let Some(c) = self.pairs.last() {
                e.crt = c.path.to_string_lossy().into();
            }
        }
        crtlist::register(&name, false, self.bases, entries, lines);
        self.lists.push(name);
        Ok(())
    }
}

/// Reads a PEM file, returning the certificates it holds and, if one is present, its private key.
///
/// # Errors
/// Returns an error if the file cannot be opened or the PEM cannot be parsed.
fn load_pem(path: &std::path::Path) -> Result<(Vec<CertificateDer<'static>>, Option<PrivateKeyDer<'static>>), String> {
    let data = read_secret(path)?;
    // `rustls_pemfile` reads the file without the encrypted key: it does not know the block, or
    // stops at its headers.
    let (block, encrypted_key) = open_encrypted(path, &data);
    let mut reader = std::io::Read::chain(&data[..block.start], &data[block.end..]);

    let mut certs = Vec::new();
    let mut private_key = None;

    for item in rustls_pemfile::read_all(&mut reader) {
        let item = item.map_err(|e| format!("Failed to read PEM from {}: {}", path.display(), e))?;
        match item {
            rustls_pemfile::Item::X509Certificate(cert) => certs.push(cert),
            rustls_pemfile::Item::Pkcs1Key(key) => private_key = Some(PrivateKeyDer::Pkcs1(key)),
            rustls_pemfile::Item::Pkcs8Key(key) => private_key = Some(PrivateKeyDer::Pkcs8(key)),
            rustls_pemfile::Item::Sec1Key(key) => private_key = Some(PrivateKeyDer::Sec1(key)),
            _ => {}
        }
    }

    // An encrypted key is the first of the file, which is the one `HAProxy` loads: when it does
    // not open, a later one does not stand in for it.
    Ok((certs, if block.is_empty() { private_key } else { encrypted_key }))
}

/// Reads a file that may hold a private key.
fn read_secret(path: &std::path::Path) -> Result<zeroize::Zeroizing<Vec<u8>>, String> {
    std::fs::read(path).map(Into::into).map_err(|e| format!("Failed to open file {}: {}", path.display(), e))
}

/// The key of a PEM file whose first private key is encrypted, decrypted with a passphrase of
/// `ssl-passphrase-cmd` ([`crate::passphrase`]), and where its block is (an empty range without
/// one). An encrypted key that does not open is a missing key: the alert has said why.
fn open_encrypted(path: &std::path::Path, pem: &[u8]) -> (std::ops::Range<usize>, Option<PrivateKeyDer<'static>>) {
    match crate::enckey::find_encrypted_key(pem) {
        EncKey::Encrypted(key) => (key.block(), crate::passphrase::open_key(path, pem, &key)),
        EncKey::NotEncrypted => (0..0, None),
    }
}

/// Loads certificates and a private key from a PEM file.
///
/// When the PEM has no private key and `extra_files.key` is set, `HAProxy` looks for it in a
/// second file next to it, `<path>.key` (with `del_ext`, the `.crt` extension is removed first:
/// `a.crt` -> `a.key`). The error texts match `HAProxy`'s.
///
/// # Errors
/// Returns an error if the file cannot be opened, PEM parsing fails, or no private key / certificate is found.
pub fn load_cert_file(
    path: &std::path::Path,
    extra_files: &alcyon_config::SslExtraFiles,
    del_ext: bool,
) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>), String> {
    let (certs, private_key) = load_pem(path)?;
    // Remove the `.crt` extension first when `ssl-load-extra-del-ext` is set; `HAProxy` only
    // strips the `.crt` extension (not, e.g., `.pem`). Every extra file is named from this base.
    let base = if del_ext && path.extension().and_then(|e| e.to_str()).map(|e| e == "crt") == Some(true) {
        path.with_extension("")
    } else {
        path.to_path_buf()
    };
    let key = match private_key {
        Some(key) => key,
        None => {
            if !extra_files.key {
                return Err(format!("No Private Key found in '{}'.", base.display()));
            }
            let key_path = with_key_ext(&base);
            if !key_path.exists() {
                return Err(format!("No Private Key found in '{}'.", key_path.display()));
            }
            // `HAProxy` reports the same message whether the file cannot be parsed or contains
            // no key, so both cases fall through to the same error here.
            load_pem(&key_path)
                .ok()
                .and_then(|(_kcerts, k)| k)
                .ok_or_else(|| format!("'{}' is present but cannot be read or parsed'.", key_path.display()))?
        }
    };
    if certs.is_empty() {
        return Err(format!("No certificates found in {}", path.display()));
    }
    warn_unloaded_extra_files(&base, extra_files);

    Ok((certs, key))
}

/// `HAProxy` loads `<crt>.sctl` and `<crt>.ocsp` (and, for the OCSP response, `<crt>.issuer`).
/// Alcyon sends no SCT list and staples no OCSP response, so it says that it leaves such a file
/// alone rather than skip it silently (`docs/differences.md`).
fn warn_unloaded_extra_files(base: &std::path::Path, extra_files: &alcyon_config::SslExtraFiles) {
    for (wanted, ext, what) in [
        (extra_files.sctl, "sctl", "Signed Certificate Timestamp lists"),
        (extra_files.ocsp, "ocsp", "OCSP responses"),
    ] {
        let mut file = base.as_os_str().to_owned();
        file.push(".");
        file.push(ext);
        let file = std::path::PathBuf::from(file);
        if wanted && file.exists() {
            alcyon_config::stderr_line!(
                "[WARNING]  ({}) : '{}' is present but not loaded: Alcyon does not send {}.",
                std::process::id(),
                file.display(),
                what
            );
        }
    }
}

/// Reads the certificates and (optionally) the private key out of one PEM file, without
/// requiring the key to be present. The caller decides where the key comes from.
fn read_pem_items(
    path: &std::path::Path,
) -> Result<(Vec<CertificateDer<'static>>, Option<PrivateKeyDer<'static>>), String> {
    let data = read_secret(path)?;
    let (block, encrypted_key) = open_encrypted(path, &data);
    let rest = || std::io::Read::chain(&data[..block.start], &data[block.end..]);

    // `certs` and `private_key` each skip the other kind of block, and each reads to the end of
    // its input: they get their own reader over the same bytes, or the key after the
    // certificates is never seen. `private_key` recognizes every PEM key encoding (PKCS#1,
    // PKCS#8, SEC1) and returns the first one found.
    let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut rest())
        .map(|c| c.map_err(|e| format!("Failed to read PEM from {}: {}", path.display(), e)))
        .collect::<Result<Vec<_>, String>>()?;
    if !block.is_empty() {
        return Ok((certs, encrypted_key));
    }
    let private_key = rustls_pemfile::private_key(&mut rest())
        .map_err(|e| format!("Failed to read PEM from {}: {}", path.display(), e))?;

    Ok((certs, private_key))
}

/// Fingerprint of a loaded `crt-store` entry: SHA-256 over its source path(s), certificate chain
/// DER bytes, and private key DER bytes. Ties any cached bind using `@store/name` to the exact
/// loaded material so a renewed certificate or a second config in the same process never collides.
fn store_entry_fingerprint(
    cert_path: &std::path::Path,
    key_path: Option<&std::path::Path>,
    certs: &[CertificateDer<'static>],
    key: &PrivateKeyDer<'static>,
) -> [u8; 32] {
    use sha2::Digest;
    let mut h = sha2::Sha256::new();
    let feed = |h: &mut sha2::Sha256, tag: u8, bytes: &[u8]| {
        h.update([tag]);
        h.update((bytes.len() as u64).to_be_bytes());
        h.update(bytes);
    };
    feed(&mut h, b'P', cert_path.as_os_str().as_encoded_bytes());
    if let Some(kp) = key_path {
        feed(&mut h, b'K', kp.as_os_str().as_encoded_bytes());
    }
    for cert in certs {
        feed(&mut h, b'C', cert.as_ref());
    }
    feed(&mut h, b'S', key.secret_der());
    h.finalize().into()
}

/// Loads a `crt-store` entry: a certificate file plus, optionally, a separate key file.
///
/// When a separate key file is given, the key is read from it; otherwise the key must be in
/// the certificate file itself (the normal `crt` case).
pub(crate) fn load_store_entry(
    cert_path: &std::path::Path,
    key_path: Option<&std::path::Path>,
) -> Result<CrtStoreEntry, std::path::PathBuf> {
    // The error is the file that could not be used, which is what `HAProxy` names.
    let (certs, key_in_cert) = read_pem_items(cert_path).map_err(|_| cert_path.to_path_buf())?;
    if certs.is_empty() {
        return Err(cert_path.to_path_buf());
    }
    let key = match key_path {
        Some(k) => read_pem_items(k).ok().and_then(|(_, key)| key).ok_or_else(|| k.to_path_buf())?,
        None => key_in_cert.ok_or_else(|| cert_path.to_path_buf())?,
    };
    let fingerprint = store_entry_fingerprint(cert_path, key_path, &certs, &key);
    Ok(CrtStoreEntry { certs, key, path: cert_path.to_path_buf(), fingerprint })
}

/// One loaded entry of a `crt-store`: its certificate chain, private key, certificate path
/// (for error messages and `show ssl cert`), and content fingerprint (for bind cache isolation).
#[derive(Debug)]
pub struct CrtStoreEntry {
    pub(crate) certs: Vec<CertificateDer<'static>>,
    pub(crate) key: PrivateKeyDer<'static>,
    pub(crate) path: std::path::PathBuf,
    pub(crate) fingerprint: [u8; 32],
}

/// A loaded `crt-store`: the reference name (e.g. `@web/e`) mapped to its loaded entry.
pub type CrtStoreMap = std::collections::HashMap<String, CrtStoreEntry>;

/// Joins a base directory with a path, the way `HAProxy`'s `path_base` does: an absolute path
/// is kept as is, a relative one is prefixed with the base.
fn resolve_path(base: Option<&str>, path: &str) -> std::path::PathBuf {
    match base {
        Some(base) if !path.starts_with('/') => std::path::PathBuf::from(base).join(path),
        _ => std::path::PathBuf::from(path),
    }
}

/// Loads every `crt-store` entry once, so a bind's `crt @<store>/<name>` can find the loaded
/// certificate by its key instead of reading the file again.
///
/// Each entry's certificate and key are resolved against the section's `crt-base`/`key-base`
/// (falling back to the global `crt-base` for the certificate), exactly as `HAProxy` does at
/// store load.
///
/// # Errors
/// The first entry whose certificate or key cannot be read, as `HAProxy` reports it at the
/// `load` line (`'<file>' cannot be read or parsed.`), whether or not a bind uses the entry.
pub fn build_crt_store_map(
    sections: &[alcyon_config::ast::CrtStoreSection],
    global: &Option<alcyon_config::ast::GlobalSection>,
) -> Result<CrtStoreMap, String> {
    let mut map = std::collections::HashMap::new();
    for section in sections {
        let crt_base: Option<&str> = section
            .crt_base
            .as_deref()
            .or_else(|| global.as_ref().and_then(|g| g.crt_base.as_deref()));
        let key_base: Option<&str> = section.key_base.as_deref();
        for entry in &section.entries {
            // Load each entry once. A broken entry fails the load, as in `HAProxy`, which
            // loads the store when it parses the `load` line.
            map.insert(entry.store_key.clone(), load_entry(entry, crt_base, key_base)?);
        }
    }
    Ok(map)
}

/// The files of one `load` line, or the message that refuses it.
fn load_entry(
    entry: &alcyon_config::ast::CrtStoreEntry,
    crt_base: Option<&str>,
    key_base: Option<&str>,
) -> Result<CrtStoreEntry, String> {
    // `default-path` moves the working directory a relative result starts from (`join` keeps an
    // absolute one).
    let locate = |base, path: &str| {
        let path = resolve_path(base, path);
        entry.dir.as_ref().map_or_else(|| path.clone(), |dir| std::path::Path::new(dir).join(&path))
    };
    let crt_path = locate(crt_base, entry.crt.as_str());
    let key_path = entry.key.as_ref().map(|k| locate(key_base, k.as_str()));
    load_store_entry(&crt_path, key_path.as_deref())
        .map_err(|bad| format!("crt-store line {}: '{}' cannot be read or parsed.", entry.line, bad.display()))
}

/// What `jwt_decrypt_cert` can do with each `crt-store` entry, by the name it is given there
/// (`jwt_tree_create_entry_from_store`). Only the entries with `jwt on` are read, and of them
/// only the private key is kept, wiped when the map is dropped.
///
/// # Errors
/// As [`build_crt_store_map`].
pub fn jwt_certs(
    sections: &[alcyon_config::ast::CrtStoreSection],
    global: &Option<alcyon_config::ast::GlobalSection>,
) -> Result<crate::jwe::JwtCerts, String> {
    use crate::jwe::JwtCert;
    let global_base = global.as_ref().and_then(|g| g.crt_base.as_deref());
    let mut map = crate::jwe::JwtCerts::new();
    for section in sections {
        let crt_base = section.crt_base.as_deref().or(global_base);
        for entry in &section.entries {
            let cert = if entry.jwt {
                let mut loaded = load_entry(entry, crt_base, section.key_base.as_deref())?;
                let cert = JwtCert::from_key(&loaded.key);
                zeroize::Zeroize::zeroize(&mut loaded.key);
                cert
            } else {
                JwtCert::Unavailable
            };
            // The global `crt-base` is part of the name of an entry that has only its path.
            let name = if section.name.is_empty() && entry.alias.is_none() {
                resolve_path(global_base, &entry.store_key).display().to_string()
            } else {
                entry.store_key.clone()
            };
            map.insert(name, std::sync::Arc::new(cert));
        }
    }
    Ok(map)
}

/// Appends the literal `.key` suffix to `path` (as `HAProxy` does with `chunk_strcat(fp, ".key")`).
fn with_key_ext(path: &std::path::Path) -> std::path::PathBuf {
    let name = path.file_name().map(|f| f.to_os_string()).unwrap_or_default();
    let mut key_name = name;
    key_name.push(".key");
    path.parent().map(|p| p.join(key_name)).unwrap_or_else(|| std::path::PathBuf::from(".key"))
}

/// A bounds-checked DER cursor.
///
/// Every read is fallible. The previous version indexed slices directly, so a
/// certificate declaring a name longer than the bytes that follow it panicked the
/// process -- reachable from any truncated or corrupt file in a `crt` path, which is
/// to say from an operator mistake as easily as from an attacker.
pub(crate) struct Der<'a> {
    buf: &'a [u8],
    pos: usize,
}

/// One DER element: its tag and its contents.
pub(crate) struct Tlv<'a> {
    pub(crate) tag: u8,
    pub(crate) value: &'a [u8],
}

impl<'a> Der<'a> {
    pub(crate) const fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    pub(crate) const fn is_empty(&self) -> bool {
        self.pos >= self.buf.len()
    }

    /// The tag of the next element, without reading it.
    pub(crate) fn peek_tag(&self) -> Option<u8> {
        self.buf.get(self.pos).copied()
    }

    fn byte(&mut self) -> Option<u8> {
        let b = *self.buf.get(self.pos)?;
        self.pos += 1;
        Some(b)
    }

    /// Reads a definite-form length. Indefinite form is not legal in DER, and a length
    /// wider than a `usize` cannot describe a buffer we are holding, so both are refused
    /// rather than truncated into something that looks plausible.
    fn length(&mut self) -> Option<usize> {
        let first = self.byte()?;
        if first < 0x80 {
            return Some(first as usize);
        }
        let n = (first & 0x7f) as usize;
        if n == 0 || n > std::mem::size_of::<usize>() {
            return None;
        }
        let mut v: usize = 0;
        for _ in 0..n {
            v = v.checked_shl(8)? | self.byte()? as usize;
        }
        Some(v)
    }

    /// Reads one tag-length-value. `None` if the declared length exceeds what is left,
    /// which is the check whose absence caused the panic.
    pub(crate) fn tlv(&mut self) -> Option<Tlv<'a>> {
        let tag = self.byte()?;
        let len = self.length()?;
        let end = self.pos.checked_add(len)?;
        let value = self.buf.get(self.pos..end)?;
        self.pos = end;
        Some(Tlv { tag, value })
    }

    /// Reads the next element and descends into its contents.
    pub(crate) fn child(&mut self) -> Option<Der<'a>> {
        Some(Der::new(self.tlv()?.value))
    }
}

/// id-ce-subjectAltName, 2.5.29.17.
pub(crate) const OID_SUBJECT_ALT_NAME: &[u8] = &[0x55, 0x1d, 0x11];

/// id-ce-authorityInfoAccess, 1.3.6.1.5.5.7.1.1.
pub(crate) const OID_AUTHORITY_INFO_ACCESS: &[u8] = &[0x2a, 0x06, 0x01, 0x05, 0x05, 0x07, 0x01, 0x01];

/// id-ad-ocsp, 1.3.6.1.5.5.7.48.1.
pub(crate) const OID_OCSP: &[u8] = &[0x2a, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01];

/// The DNS names a certificate is valid for, from its subjectAltName extension.
///
/// These are what a client sends in SNI, and what `AlcyonCertResolver` matches on, so they
/// have to come from inside the certificate. Deriving them from the filename -- which an
/// earlier version did -- means `/etc/ssl/wildcard-2024.pem` answers for the hostname
/// "wildcard-2024" and for nothing a client will ever ask for.
///
/// The structure is walked rather than scanned. Searching the whole encoding for the
/// bytes `06 03 55 1D 11` finds them wherever they happen to fall -- inside a public key,
/// a signature, an embedded certificate timestamp, or a subject string someone chose --
/// and then parses whatever follows as if it were the extension.
///
/// Returns an empty vector for anything malformed. A certificate with no usable names is
/// not fatal on its own: it still serves as the default, and `from_bind_config` fails
/// only when no certificate could be loaded at all.
#[must_use]
pub fn extract_dns_sans(der: &[u8]) -> Vec<String> {
    extract_dns_sans_inner(der).unwrap_or_default()
}

fn extract_dns_sans_inner(der: &[u8]) -> Option<Vec<String>> {
    // Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm, signatureValue }
    let mut cert = Der::new(der).child()?;
    // TBSCertificate ::= SEQUENCE { [0] version, serialNumber, signature, issuer,
    //                               validity, subject, subjectPublicKeyInfo, ...
    //                               [3] EXPLICIT extensions OPTIONAL }
    let mut tbs = cert.child()?;

    // Skip forward to the [3] context-specific element. The fields before it vary in
    // number and in whether they are present, so they are stepped over by structure
    // rather than counted.
    let mut extensions = None;
    while !tbs.is_empty() {
        let el = tbs.tlv()?;
        if el.tag == 0xA3 {
            extensions = Some(Der::new(el.value));
            break;
        }
    }
    let mut seq = extensions?.child()?; // Extensions ::= SEQUENCE OF Extension

    let mut names = Vec::new();
    while !seq.is_empty() {
        // Extension ::= SEQUENCE { extnID OID, critical BOOLEAN DEFAULT FALSE,
        //                          extnValue OCTET STRING }
        let Some(ext) = seq.tlv() else { break };
        let mut ext = Der::new(ext.value);
        let Some(oid) = ext.tlv() else { continue };
        if oid.tag != 0x06 || oid.value != OID_SUBJECT_ALT_NAME {
            continue;
        }
        // `critical` is optional and defaults to false, so take whichever comes next and
        // step past it if it turns out to be the boolean.
        let Some(mut next) = ext.tlv() else { continue };
        if next.tag == 0x01 {
            let Some(after) = ext.tlv() else { continue };
            next = after;
        }
        if next.tag != 0x04 {
            continue;
        }
        // GeneralNames ::= SEQUENCE OF GeneralName; dNSName is [2] IA5String.
        let Some(mut general) = Der::new(next.value).child() else {
            continue;
        };
        while !general.is_empty() {
            let Some(name) = general.tlv() else { break };
            if name.tag == 0x82 {
                if let Ok(s) = std::str::from_utf8(name.value) {
                    if !s.is_empty() {
                        names.push(s.to_ascii_lowercase());
                    }
                }
            }
        }
    }
    Some(names)
}

/// Extracts the Subject Common Name (CN) from the certificate, if present.
/// Used as a fallback when no Subject Alternative Names (SANs) are present.
#[must_use]
pub fn extract_subject_cn(der: &[u8]) -> Option<String> {
    let mut cert = Der::new(der).child()?;
    let mut tbs = cert.child()?;

    let first_el = tbs.tlv()?;
    if first_el.tag == 0xA0 {
        let _serial = tbs.tlv()?; // serialNumber
    }
    let _signature = tbs.tlv()?;
    let _issuer = tbs.tlv()?;
    let _validity = tbs.tlv()?;
    let subject = tbs.tlv()?;

    if subject.tag != 0x30 { return None; }
    
    let mut rdn_seq = Der::new(subject.value);
    let mut cn = None;

    while !rdn_seq.is_empty() {
        let set = rdn_seq.tlv()?;
        if set.tag != 0x31 { continue; } // SET
        let mut rdn_set_der = Der::new(set.value);
        while !rdn_set_der.is_empty() {
            let seq = rdn_set_der.tlv()?;
            if seq.tag != 0x30 { continue; } // SEQUENCE
            let mut attr_seq_der = Der::new(seq.value);
            let oid = attr_seq_der.tlv()?;
            if oid.tag == 0x06 && oid.value == [0x55, 0x04, 0x03] {
                let value = attr_seq_der.tlv()?;
                if let Ok(s) = std::str::from_utf8(value.value) {
                    if !s.is_empty() {
                        cn = Some(s.to_string());
                    }
                }
            }
        }
    }
    cn
}

/// id-ce-subjectKeyIdentifier, 2.5.29.14.
const OID_SUBJECT_KEY_IDENTIFIER: &[u8] = &[0x55, 0x1d, 0x0e];

/// id-ce-authorityKeyIdentifier, 2.5.29.35.
const OID_AUTHORITY_KEY_IDENTIFIER: &[u8] = &[0x55, 0x1d, 0x23];

/// The `extnValue` (the OCTET STRING contents) of the extension with the given OID, if present.
///
/// The structure is walked (not searched for the OID bytes) for the same reason `extract_dns_sans`
/// does: the OID could otherwise fall inside a public key or signature and be parsed out of
/// context.
fn extract_ext<'a>(der: &'a [u8], oid: &[u8]) -> Option<&'a [u8]> {
    // Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm, signatureValue }
    let mut cert = Der::new(der).child()?;
    // TBSCertificate ::= SEQUENCE { [0] version, ..., [3] EXPLICIT extensions OPTIONAL }
    let mut tbs = cert.child()?;
    let mut extensions = None;
    while !tbs.is_empty() {
        let el = tbs.tlv()?;
        if el.tag == 0xA3 {
            extensions = Some(Der::new(el.value));
            break;
        }
    }
    let mut seq = extensions?.child()?; // Extensions ::= SEQUENCE OF Extension
    while !seq.is_empty() {
        let Some(ext) = seq.tlv() else { break };
        let mut ext = Der::new(ext.value);
        let Some(oid_tlv) = ext.tlv() else { continue };
        if oid_tlv.tag != 0x06 || oid_tlv.value != oid {
            continue;
        }
        // `critical` is optional and defaults to false: step past it if present.
        let Some(mut next) = ext.tlv() else { continue };
        if next.tag == 0x01 { next = ext.tlv()?; }
        if next.tag != 0x04 { continue; }
        return Some(next.value);
    }
    None
}

/// The Subject Key Identifier of a certificate (the SKI bytes), if present.
fn extract_ski(der: &[u8]) -> Option<Vec<u8>> {
    // SubjectKeyIdentifier ::= OCTET STRING, so the extnValue wraps one more OCTET STRING.
    let ext = extract_ext(der, OID_SUBJECT_KEY_IDENTIFIER)?;
    let mut d = Der::new(ext);
    let Some(el) = d.tlv() else { return None };
    (el.tag == 0x04).then(|| el.value.to_vec())
}

/// The Authority Key Identifier of a certificate (its `keyIdentifier` bytes), if present.
fn extract_aki_keyid(der: &[u8]) -> Option<Vec<u8>> {
    // AuthorityKeyIdentifier ::= SEQUENCE { keyIdentifier [0] OCTET STRING, ... }
    let ext = extract_ext(der, OID_AUTHORITY_KEY_IDENTIFIER)?;
    let mut seq = Der::new(ext).child()?;
    let Some(el) = seq.tlv() else { return None };
    (el.tag == 0x80).then(|| el.value.to_vec())
}

/// The raw DER of a certificate's subject or issuer `Name`, for byte comparison.
fn extract_name(der: &[u8], subject: bool) -> Option<Vec<u8>> {
    let mut cert = Der::new(der).child()?;
    let mut tbs = cert.child()?;
    // TBSCertificate fields after the optional [0] version:
    // 0=serialNumber, 1=signature, 2=issuer, 3=validity, 4=subject.
    let first_el = tbs.tlv()?;
    if first_el.tag == 0xA0 {
        let _serial = tbs.tlv()?; // serialNumber
    }
    let _signature = tbs.tlv()?;
    let name = if subject {
        let _issuer = tbs.tlv()?;
        let _validity = tbs.tlv()?;
        tbs.tlv()? // subject
    } else {
        tbs.tlv()? // issuer
    };
    (name.tag == 0x30).then(|| name.value.to_vec())
}

/// A certificate whose subject is its own issuer (a self-issued root).
fn is_self_issued(der: &[u8]) -> bool {
    extract_name(der, true)
        .zip(extract_name(der, false))
        .map(|(subject, issuer)| subject == issuer)
        .unwrap_or(false)
}

/// An issuer directory loaded once at start: each file's whole chain, indexed by the Subject Key
/// Identifier of its first certificate, with the file's path.
struct IssuerIndex {
    by_ski: std::collections::HashMap<Vec<u8>, (Vec<CertificateDer<'static>>, std::path::PathBuf)>,
}

/// Read the issuer directory: every file's whole chain, indexed by the SKI of its first
/// certificate. A file without a Subject Key Identifier is skipped with a warning, as `HAProxy`
/// does, and does not complete any chain.
fn load_issuer_index(path: &std::path::Path) -> IssuerIndex {
    let mut by_ski = std::collections::HashMap::new();
    if let Ok(entries) = std::fs::read_dir(path) {
        for entry in entries {
            let Ok(entry) = entry else { continue };
            let entry_path = entry.path();
            if !entry_path.is_file() { continue; }
            let Ok(file) = std::fs::File::open(&entry_path) else { continue };
            let mut reader = std::io::BufReader::new(file);
            let mut certs = Vec::new();
            for item in rustls_pemfile::read_all(&mut reader) {
                if let Ok(rustls_pemfile::Item::X509Certificate(cert)) = item {
                    certs.push(cert);
                }
            }
            if certs.is_empty() { continue; }
            match extract_ski(certs[0].as_ref()) {
                Some(ski) => { by_ski.insert(ski, (certs, entry_path)); }
                None => alcyon_config::stderr_line!(
                    "unable to load issuers-chain {} : SubjectKeyIdentifier not found.",
                    entry_path.display()
                ),
            }
        }
    }
    IssuerIndex { by_ski }
}

/// Complete a single-certificate (leaf-only) chain from the issuer directory, and drop any
/// self-issued certificates from the chain (never the leaf). Returns the path of the issuer
/// file that supplied the chain, when the chain came from the issuer directory. Called once at
/// load time; the result is baked into the certificate vector so nothing runs per handshake.
fn finish_chain(
    certs: &mut Vec<CertificateDer<'static>>,
    index: &Option<IssuerIndex>,
    skip_self_issued_ca: bool,
) -> Option<std::path::PathBuf> {
    let mut chain_path = None;
    if let Some(index) = index {
        if certs.len() == 1 {
            let leaf = &certs[0];
            if let Some(aki) = extract_aki_keyid(leaf.as_ref()) {
                if let Some((issuer_chain, path)) = index.by_ski.get(&aki) {
                    // `X509_check_issued`: the issuer's subject must equal the leaf's issuer.
                    if let Some(issuer_subject) = extract_name(issuer_chain[0].as_ref(), true) {
                        if let Some(leaf_issuer) = extract_name(leaf.as_ref(), false) {
                            if leaf_issuer == issuer_subject {
                                certs.extend(issuer_chain.iter().cloned());
                                chain_path = Some(path.clone());
                            }
                        }
                    }
                }
            }
        }
    }
    if skip_self_issued_ca && certs.len() > 1 {
        // Only the chain: `SSL_BUILD_CHAIN_FLAG_NO_ROOT` never drops the certificate itself, so a
        // self-signed leaf stays.
        let leaf = certs.remove(0);
        certs.retain(|c| !is_self_issued(c.as_ref()));
        certs.insert(0, leaf);
    }
    chain_path
}

#[cfg(test)]
mod ca_roots {
    use super::roots_from;

    #[test]
    fn no_bundle_anywhere_is_no_roots() {
        assert!(roots_from(Some("/nonexistent/alcyon-ca.pem"), &["/nonexistent/other.pem"]).is_empty());
        assert!(roots_from(None, &[]).is_empty());
    }

    #[test]
    fn the_environment_bundle_wins_over_the_standard_ones() {
        let c = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).expect("cert");
        let path = std::env::temp_dir().join(format!("alcyon-ca-roots-{}.pem", std::process::id()));
        std::fs::write(&path, c.cert.pem()).expect("write");
        let p = path.to_str().expect("utf8");
        assert_eq!(roots_from(Some(p), &[]).len(), 1);
        assert_eq!(roots_from(Some("/nonexistent/alcyon-ca.pem"), &[p]).len(), 1);
        std::fs::remove_file(&path).ok();
    }
}

/// The shared ring for a bind's `tls-ticket-keys <file>`, or `None` when the bind names no key file.
pub(crate) fn ticket_keys_for(bind: &BindConfig) -> Result<Option<std::sync::Arc<TicketKeyRing>>, String> {
    let Some(path) = bind.tls_ticket_keys.as_deref() else { return Ok(None); };
    crate::ticket_keys::ring_for_file(path).map(Some)
}


#[cfg(test)]
mod ticket_keys_for_tests {
    use super::*;
    use alcyon_config::ast::BindConfig;

    fn bind_with_keys(path: &std::path::Path) -> BindConfig {
        BindConfig {
            line: 0,
            sock: None,
            client_auth: None,
            addr: "127.0.0.1:443".parse().unwrap(),
            unix: None,
            abstract_bind: None,
            quic: false, ssl: true,
            crt: vec![],
            crt_lists: None,
            issuers_chain_path: None,
            skip_self_issued_ca: false,
            alpn: vec![],
            proto: None,
            accept_proxy: false,
            accept_proxy_v2: false,
            accept_netscaler_cip: None,
            name: None,
            id: None,
            min_ver: None,
            max_ver: None,
            tls_tickets: None,
            allow_0rtt: None,
            tls_ticket_keys: Some(path.to_path_buf()),
            strict_sni: None,
            default_crt: None,
            default_crt_pos: 0,
            ciphers: None,
            ciphersuites: None,
            curves: None,
            ecdhe: None,
            prefer_client_ciphers: false,
            nice: 0,
            no_alpn: false,
            ssl_maxrecord: 0,
            ssl_keylog: false,
            unix_mode: None,
            unix_uid: None,
            unix_gid: None,
            ssl_load_extra_files: None,
            ssl_load_extra_del_ext: None,
            guid: None,
            http_hardening: None,
        }
    }

    fn key_file(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("alcyon-ticket-keys-{}-{}", name, std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");
        let path = dir.join("keys.pem");
        std::fs::write(&path, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\nAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEB\nAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgIC\n").expect("write");
        path
    }

    #[test]
    fn the_same_file_yields_the_same_ring_twice() {
        let path = key_file("same");
        let bind = bind_with_keys(&path);
        let first = ticket_keys_for(&bind).expect("first").expect("ring");
        let second = ticket_keys_for(&bind).expect("second").expect("ring");
        assert!(std::sync::Arc::ptr_eq(&first, &second));
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn a_bind_without_a_file_has_no_ring() {
        let mut bind = bind_with_keys(std::path::Path::new("/nonexistent/alcyon-keys.pem"));
        bind.tls_ticket_keys = None;
        assert!(ticket_keys_for(&bind).expect("ok").is_none());
    }

    #[test]
    fn an_unreadable_file_is_an_error() {
        let bind = bind_with_keys(std::path::Path::new("/nonexistent/alcyon-keys.pem"));
        assert!(ticket_keys_for(&bind).is_err());
    }
}
