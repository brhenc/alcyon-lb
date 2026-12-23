// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
// Derived from HAProxy src/jwe.c.

//! The `jwt_decrypt_*` converters: a JSON Web Encryption token (RFC 7516, Compact
//! Serialization) authenticated and decrypted. They differ only in where the key comes from
//! ([`Key`]); [`decrypt`] is the one path all of them take.
//!
//! What a client can see is one answer, no sample, for every token that is not decrypted: a
//! token that is not a JWE, an algorithm the key is not for, a wrong key, a wrong tag. Nothing is
//! decrypted before its tag is checked, and tags are compared in constant time.
//!
//! Keys (the configured one, the unwrapped content key, a key from a variable) are held in
//! [`Zeroizing`], and [`Key`] has no `Debug`, so none can end up in a log or a message.
//!
//! The algorithms are `HAProxy`'s without RSA: no constant-time RSA decryption is available to
//! Alcyon (docs/differences.md). A token that names one is refused like any other it cannot
//! decrypt.

use crate::aes::{cbc_decrypt, gcm_decrypt, kw_unwrap, Aes};
use alcyon_tls::jwe::{EcCurve, EcPrivateKey, EcPublicKey, JweMac, JwtCert, JwtCerts, KdfInfo};
use alcyon_config::ast::global::JweAllowed;
use serde::de::{Deserialize, Deserializer, MapAccess, Visitor};
use serde_json::Value;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, LazyLock, PoisonError, RwLock};
use zeroize::{Zeroize, Zeroizing};

type Secret = Zeroizing<Vec<u8>>;

/// The certificates `jwt_decrypt_cert` can name. Read when a converter is checked or compiled,
/// never on a request: a compiled converter holds its certificate, or the whole map when a
/// variable names it.
static JWT_CERTS: LazyLock<RwLock<Arc<JwtCerts>>> = LazyLock::new(RwLock::default);

/// Sets the certificates `jwt_decrypt_cert` can name, before the rules that use it are read.
pub fn set_jwt_certs(certs: JwtCerts) {
    *JWT_CERTS.write().unwrap_or_else(PoisonError::into_inner) = Arc::new(certs);
}

/// `jwt.decrypt_alg_list` and `jwt.decrypt_enc_list`: set at load, before traffic.
static ALGS: LazyLock<AtomicU32> = LazyLock::new(|| AtomicU32::new(JweAllowed::default().algs));
static ENCS: LazyLock<AtomicU32> = LazyLock::new(|| AtomicU32::new(JweAllowed::default().encs));

/// Sets which algorithms the converters accept.
pub fn set_jwe_allowed(allowed: JweAllowed) {
    ALGS.store(allowed.algs, Ordering::Relaxed);
    ENCS.store(allowed.encs, Ordering::Relaxed);
}

fn jwe_allowed() -> JweAllowed {
    JweAllowed { algs: ALGS.load(Ordering::Relaxed), encs: ENCS.load(Ordering::Relaxed) }
}

fn jwt_certs() -> Arc<JwtCerts> {
    Arc::clone(&JWT_CERTS.read().unwrap_or_else(PoisonError::into_inner))
}

/// The key of a `jwt_decrypt_*` converter, read once at load when it is a literal.
pub(crate) enum Key {
    /// `jwt_decrypt_secret(<base64>)`, decoded.
    Secret(Secret),
    /// `jwt_decrypt_secret(<var>)`: the variable holds the base64 text.
    SecretVar(String),
    /// `jwt_decrypt_jwk(<json>)`, parsed.
    Jwk(Jwk),
    /// `jwt_decrypt_jwk(<var>)`: the variable holds the JSON text.
    JwkVar(String),
    /// `jwt_decrypt_cert(<name>)`: the certificate.
    Cert(Arc<JwtCert>),
    /// `jwt_decrypt_cert(<var>)`: the variable holds the name of one of these.
    CertVar(String, Arc<JwtCerts>),
}

/// A JSON Web Key (RFC 7517).
pub(crate) enum Jwk {
    Oct(Secret),
    Ec(EcPrivateKey),
    /// A key `HAProxy` loads and then decrypts nothing with: an `EC` key with no `d` or one that
    /// is too large, an `oct` key whose `k` is not base64url.
    Unusable,
}

/// A key as [`decrypt`] uses it.
#[derive(Clone, Copy)]
enum KeyRef<'a> {
    Secret(&'a [u8]),
    Ec(&'a EcPrivateKey),
}

impl Jwk {
    /// The key in the JSON text `json`, or why it is refused, in `HAProxy`'s words, or in
    /// Alcyon's for a key only `HAProxy` can use.
    fn parse(json: &[u8]) -> Result<Self, &'static str> {
        const NO_TYPE: &str = "Missing key type (expected 'oct', 'RSA' or 'EC')";
        let jwk = Members::parse(json).ok_or(NO_TYPE)?;
        match jwk.str("kty").ok_or(NO_TYPE)? {
            "oct" => {
                let k = jwk.str("k").ok_or("Missing 'k' field in JWK")?;
                Ok(base64url(k.as_bytes()).map_or(Self::Unusable, Self::Oct))
            }
            "RSA" if ["n", "e", "d", "p", "q", "dp", "dq", "qi"].iter().all(|f| jwk.base64url(f).is_some()) => {
                Err("RSA keys are not implemented by Alcyon (only 'oct' and 'EC' keys are)")
            }
            "RSA" => Err("Failed to parse RSA JWK"),
            "EC" if matches!(jwk.str("crv"), Some("P-521" | "secp521r1")) => {
                Err("the EC curve P-521 is not implemented by Alcyon (only P-256 and P-384 are)")
            }
            "EC" => {
                let (public, d) = ec_key(|f| jwk.str(f)).filter(|(p, _)| p.is_on_curve()).ok_or("Failed to parse EC JWK")?;
                Ok(d.and_then(|d| EcPrivateKey::new(public.curve(), &d)).map_or(Self::Unusable, Self::Ec))
            }
            _ => Err("Unmanaged key type (expected 'oct', 'RSA' or 'EC'"),
        }
    }

    fn decrypt(&self, token: &[u8]) -> Option<Vec<u8>> {
        match self {
            Self::Oct(k) => decrypt(token, KeyRef::Secret(k)),
            Self::Ec(d) => decrypt(token, KeyRef::Ec(d)),
            Self::Unusable => None,
        }
    }
}

/// The public key and the `d`, if there is one, of an `EC` JWK whose string members `field`
/// gives (`build_EC_PKEY_from_buf`).
fn ec_key<'a>(field: impl Fn(&str) -> Option<&'a str>) -> Option<(EcPublicKey, Option<Secret>)> {
    let number = |f| base64url(field(f)?.as_bytes());
    let curve = match field("crv")? {
        "P-256" | "prime256v1" => EcCurve::P256,
        "P-384" | "secp384r1" => EcCurve::P384,
        _ => return None,
    };
    let public = EcPublicKey::new(curve, &number("x")?, &number("y")?)?;
    let d = match field("d") {
        Some(d) => Some(base64url(d.as_bytes())?),
        None => None,
    };
    Some((public, d))
}

impl Key {
    /// The key converter `name` is given by its argument, or why the argument is refused, in
    /// `HAProxy`'s words. `None` when `name` is not one of these converters.
    pub(crate) fn from_args(name: &str, args: &[String]) -> Option<Result<Self, String>> {
        let arg = args.first().map_or("", String::as_str);
        let var = crate::registry::is_var_ref(arg);
        Some(match name {
            "jwt_decrypt_secret" if var => Ok(Self::SecretVar(arg.to_string())),
            "jwt_decrypt_secret" => base64_padded(arg.as_bytes()).map(Self::Secret).ok_or_else(|| {
                "failed to parse secret: argument needs to be base64 encoded, and can either be a string or a variable".to_string()
            }),
            "jwt_decrypt_jwk" if var => Ok(Self::JwkVar(arg.to_string())),
            "jwt_decrypt_jwk" => Jwk::parse(arg.as_bytes()).map(Self::Jwk).map_err(str::to_string),
            "jwt_decrypt_cert" if var => Ok(Self::CertVar(arg.to_string(), jwt_certs())),
            "jwt_decrypt_cert" => {
                let cert = jwt_certs().get(arg).cloned();
                let why = match cert.as_deref() {
                    None => return Some(Err(format!("unknown certificate {arg}"))),
                    Some(JwtCert::Ec(_)) => return cert.map(Self::Cert).map(Ok),
                    Some(JwtCert::Unavailable) => "missing private key or \"jwt\" option not set to \"on\"",
                    Some(JwtCert::Rsa) => "RSA private keys are not implemented by Alcyon, only EC ones on P-256 and P-384 are",
                    Some(JwtCert::OtherKey) => {
                        "its private key is not an EC one on P-256 or P-384, the only ones implemented by Alcyon"
                    }
                };
                Err(format!("unusable certificate {arg} ({why})"))
            }
            _ => return None,
        })
    }

    /// The converter: the plain text of `token`, or `None`.
    pub(crate) fn decrypt(&self, token: &[u8]) -> Option<Vec<u8>> {
        match self {
            Self::Secret(s) => decrypt(token, KeyRef::Secret(s)),
            Self::SecretVar(var) => decrypt(token, KeyRef::Secret(&base64_padded(var_text(var)?.as_bytes())?)),
            Self::Jwk(jwk) => jwk.decrypt(token),
            Self::JwkVar(var) => Jwk::parse(var_text(var)?.as_bytes()).ok()?.decrypt(token),
            Self::Cert(cert) => decrypt_with_cert(token, cert),
            Self::CertVar(var, certs) => decrypt_with_cert(token, certs.get(var_text(var)?.as_str())?),
        }
    }
}

fn decrypt_with_cert(token: &[u8], cert: &JwtCert) -> Option<Vec<u8>> {
    let JwtCert::Ec(key) = cert else { return None };
    decrypt(token, KeyRef::Ec(key))
}

fn var_text(name: &str) -> Option<Zeroizing<String>> {
    crate::vars::var_arg_str(name).map(Zeroizing::new)
}

/// Unpadded base64 in either alphabet; `c62` and `c63` are its last two characters. Bits left
/// over in the last character are ignored, as `HAProxy` ignores them.
fn base64(text: &[u8], c62: u8, c63: u8) -> Option<Secret> {
    if text.len() % 4 == 1 {
        return None;
    }
    // Reserved in full: a buffer that grew would leave a copy of the start of a key behind.
    let mut out = Zeroizing::new(Vec::with_capacity(text.len() / 4 * 3 + 2));
    let (mut acc, mut bits) = (0u32, 0);
    for &c in text {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            _ if c == c62 => 62,
            _ if c == c63 => 63,
            _ => return None,
        };
        acc = acc << 6 | u32::from(v);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits).to_le_bytes()[0]);
        }
    }
    Some(out)
}

fn base64url(text: &[u8]) -> Option<Secret> {
    base64(text, b'-', b'_')
}

/// Base64 with its padding, as `base64dec` wants it.
fn base64_padded(text: &[u8]) -> Option<Secret> {
    if !text.len().is_multiple_of(4) {
        return None;
    }
    let text = text.strip_suffix(b"==").or_else(|| text.strip_suffix(b"=")).unwrap_or(text);
    base64(text, b'+', b'/')
}

/// The members of a JSON object, the first of each name (`mjson_find` stops at the first).
/// The strings are wiped when it is dropped: a JWK holds its key in one.
struct Members(Vec<(String, Value)>);

impl Drop for Members {
    fn drop(&mut self) {
        for (_, v) in &mut self.0 {
            if let Value::String(s) = v {
                s.zeroize();
            }
        }
    }
}

impl Members {
    /// Text after the object is ignored, as `mjson` ignores it.
    fn parse(json: &[u8]) -> Option<Self> {
        Self::deserialize(&mut serde_json::Deserializer::from_slice(json)).ok()
    }

    fn get(&self, name: &str) -> Option<&Value> {
        self.0.iter().find(|(n, _)| n == name).map(|(_, v)| v)
    }

    fn str(&self, name: &str) -> Option<&str> {
        self.get(name)?.as_str()
    }

    /// A member that is a string of base64url.
    fn base64url(&self, name: &str) -> Option<Secret> {
        base64url(self.str(name)?.as_bytes())
    }
}

impl<'de> Deserialize<'de> for Members {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct Object;
        impl<'de> Visitor<'de> for Object {
            type Value = Members;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("an object")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Members, A::Error> {
                let mut members = Members(Vec::new());
                while let Some(member) = map.next_entry()? {
                    members.0.push(member);
                }
                Ok(members)
            }
        }
        d.deserialize_map(Object)
    }
}

/// How the content key is found (`jwe_algs_dflt`); the numbers are AES key lengths.
#[derive(Clone, Copy)]
enum Alg {
    Dir,
    AesKw(usize),
    AesGcmKw(usize),
    /// The agreed key is the content key.
    EcdhEs,
    /// The agreed key unwraps the content key.
    EcdhEsKw(usize),
}

impl Alg {
    fn from_name(name: &str) -> Option<Self> {
        Some(match name {
            "dir" => Self::Dir,
            "A128KW" => Self::AesKw(16),
            "A192KW" => Self::AesKw(24),
            "A256KW" => Self::AesKw(32),
            "A128GCMKW" => Self::AesGcmKw(16),
            "A192GCMKW" => Self::AesGcmKw(24),
            "A256GCMKW" => Self::AesGcmKw(32),
            "ECDH-ES" => Self::EcdhEs,
            "ECDH-ES+A128KW" => Self::EcdhEsKw(16),
            "ECDH-ES+A192KW" => Self::EcdhEsKw(24),
            "ECDH-ES+A256KW" => Self::EcdhEsKw(32),
            _ => return None,
        })
    }
}

/// How the content is encrypted (`jwe_encodings_dflt`); the number is the AES key length.
#[derive(Clone, Copy)]
enum Enc {
    Gcm(usize),
    /// The content key is the HMAC key, then an AES key of the same length.
    Cbc(usize, JweMac),
}

impl Enc {
    fn from_name(name: &str) -> Option<Self> {
        Some(match name {
            "A128GCM" => Self::Gcm(16),
            "A192GCM" => Self::Gcm(24),
            "A256GCM" => Self::Gcm(32),
            "A128CBC-HS256" => Self::Cbc(16, JweMac::Hs256),
            "A192CBC-HS384" => Self::Cbc(24, JweMac::Hs384),
            "A256CBC-HS512" => Self::Cbc(32, JweMac::Hs512),
            _ => return None,
        })
    }

    /// The length of the content key.
    const fn key_len(self) -> usize {
        match self {
            Self::Gcm(len) => len,
            Self::Cbc(len, _) => 2 * len,
        }
    }
}

/// Decrypts a JWE in Compact Serialization. A key longer than the algorithm needs is used for
/// its first bytes and a shorter one is refused, as in `HAProxy`.
fn decrypt(token: &[u8], key: KeyRef<'_>) -> Option<Vec<u8>> {
    let mut parts = token.split(|&c| c == b'.');
    let mut part = || parts.next();
    let (jose, wrapped, iv, cipher, tag) = (part()?, part()?, part()?, part()?, part()?);
    if part().is_some() {
        return None;
    }
    let header = Members::parse(&base64url(jose)?)?;
    let enc_name = header.str("enc")?;
    let enc = Enc::from_name(enc_name)?;
    let allowed = jwe_allowed();
    if !allowed.alg(header.str("alg")?) || !allowed.enc(enc_name) {
        return None;
    }
    let cek = content_key(&header, enc, &base64url(wrapped)?, key)?;
    open(enc, &cek, jose, &base64url(iv)?, &base64url(cipher)?, &base64url(tag)?)
}

/// The content key: `wrapped`, the token's encrypted key, decrypted with `key`.
fn content_key(header: &Members, enc: Enc, wrapped: &[u8], key: KeyRef<'_>) -> Option<Secret> {
    let name = header.str("alg")?;
    match (Alg::from_name(name)?, key) {
        // The encrypted key must be empty with a key used directly (RFC 7516, 5.2 step 10).
        (Alg::Dir, KeyRef::Secret(secret)) => wrapped.is_empty().then(|| Zeroizing::new(secret.to_vec())),
        (Alg::AesKw(len), KeyRef::Secret(secret)) => kw_unwrap(&Aes::new(secret.get(..len)?)?, wrapped),
        (Alg::AesGcmKw(len), KeyRef::Secret(secret)) => {
            let (iv, tag) = (header.base64url("iv")?, header.base64url("tag")?);
            gcm_decrypt(&Aes::new(secret.get(..len)?)?, &iv, b"", wrapped, &tag).map(Zeroizing::new)
        }
        (Alg::EcdhEs, KeyRef::Ec(private)) if wrapped.is_empty() => agreed_key(header, private, header.str("enc")?, enc.key_len()),
        (Alg::EcdhEsKw(len), KeyRef::Ec(private)) => kw_unwrap(&Aes::new(&agreed_key(header, private, name, len)?)?, wrapped),
        // An algorithm the key is not for.
        _ => None,
    }
}

/// The key of `len` bytes `private` agrees on with the token's ephemeral key, `epk`.
fn agreed_key(header: &Members, private: &EcPrivateKey, algorithm: &str, len: usize) -> Option<Secret> {
    let epk = header.get("epk")?.as_object()?;
    // A `d` has no business there, but `HAProxy` refuses the token if it is not base64url.
    let (peer, _) = ec_key(|f| epk.get(f)?.as_str())?;
    // One that is absent, or not a string, is empty.
    let party = |f| header.str(f).map_or(Some(Secret::default()), |t| base64url(t.as_bytes()));
    private.derive(&peer, &KdfInfo { algorithm, apu: &party("apu")?, apv: &party("apv")? }, len)
}

/// Authenticates the content and the header (`aad`, as it is in the token), then decrypts.
fn open(enc: Enc, cek: &[u8], aad: &[u8], iv: &[u8], cipher: &[u8], tag: &[u8]) -> Option<Vec<u8>> {
    match enc {
        Enc::Gcm(len) => gcm_decrypt(&Aes::new(cek.get(..len)?)?, iv, aad, cipher, tag),
        Enc::Cbc(len, mac) => {
            let (mac_key, key) = cek.get(..2 * len)?.split_at(len);
            // Before the padding is looked at: a padding error an attacker could provoke would
            // decrypt the token for them, a byte at a time.
            if !mac.authenticates(mac_key, aad, iv, cipher, tag) {
                return None;
            }
            cbc_decrypt(&Aes::new(key)?, iv.try_into().ok()?, cipher)
        }
    }
}
