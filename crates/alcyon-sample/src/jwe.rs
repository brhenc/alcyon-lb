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
use alcyon_tls::jwe::JweMac;
use serde::de::{Deserialize, Deserializer, MapAccess, Visitor};
use serde_json::Value;
use zeroize::{Zeroize, Zeroizing};

type Secret = Zeroizing<Vec<u8>>;

/// The key of a `jwt_decrypt_*` converter, read once at load when it is a literal.
pub(crate) enum Key {
    /// `jwt_decrypt_secret(<base64>)`, decoded.
    Secret(Secret),
    /// `jwt_decrypt_secret(<var>)`: the variable holds the base64 text.
    SecretVar(String),
}

/// A key as [`decrypt`] uses it.
#[derive(Clone, Copy)]
enum KeyRef<'a> {
    Secret(&'a [u8]),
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
            _ => return None,
        })
    }

    /// The converter: the plain text of `token`, or `None`.
    pub(crate) fn decrypt(&self, token: &[u8]) -> Option<Vec<u8>> {
        match self {
            Self::Secret(s) => decrypt(token, KeyRef::Secret(s)),
            Self::SecretVar(var) => decrypt(token, KeyRef::Secret(&base64_padded(var_text(var)?.as_bytes())?)),
        }
    }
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
            out.push((acc >> bits) as u8);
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
    let alg = Alg::from_name(header.str("alg")?)?;
    let enc = Enc::from_name(header.str("enc")?)?;
    let cek = content_key(&header, alg, &base64url(wrapped)?, key)?;
    open(enc, &cek, jose, &base64url(iv)?, &base64url(cipher)?, &base64url(tag)?)
}

/// The content key: `wrapped`, the token's encrypted key, decrypted with `key`.
fn content_key(header: &Members, alg: Alg, wrapped: &[u8], key: KeyRef<'_>) -> Option<Secret> {
    match (alg, key) {
        // The encrypted key must be empty with a key used directly (RFC 7516, 5.2 step 10).
        (Alg::Dir, KeyRef::Secret(secret)) => wrapped.is_empty().then(|| Zeroizing::new(secret.to_vec())),
        (Alg::AesKw(len), KeyRef::Secret(secret)) => kw_unwrap(&Aes::new(secret.get(..len)?)?, wrapped),
        (Alg::AesGcmKw(len), KeyRef::Secret(secret)) => {
            let (iv, tag) = (header.base64url("iv")?, header.base64url("tag")?);
            gcm_decrypt(&Aes::new(secret.get(..len)?)?, &iv, b"", wrapped, &tag).map(Zeroizing::new)
        }
    }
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
