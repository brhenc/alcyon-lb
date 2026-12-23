// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! Passphrase-protected PEM private keys (C0370).
//!
//! Two formats, the ones `openssl` writes:
//!
//! * PKCS#8 `ENCRYPTED PRIVATE KEY` (RFC 5958) under PBES2 (RFC 8018): PBKDF2 with HMAC-SHA1 or
//!   SHA-2, or scrypt (RFC 7914), then AES-128/192/256-CBC or DES-EDE3-CBC;
//! * the legacy `Proc-Type: 4,ENCRYPTED` block (`RSA PRIVATE KEY`, `EC PRIVATE KEY`), whose
//!   `DEK-Info` names the same ciphers and whose key is OpenSSL's `EVP_BytesToKey` with MD5.
//!
//! Anything else is refused with the name of the scheme.
//!
//! The primitives are `RustCrypto`'s. The PKCS#5 step is done here rather than by the `pkcs5` crate:
//! that one leaves the derived key in memory (0.8.1, `EncryptionKey`), has no limit on the scrypt
//! cost, and allows 100 million PBKDF2 iterations.
//!
//! Secrets: the derived key and the decrypted DER are in [`Zeroizing`] buffers of their final
//! size. The states of the hashes and the ciphers (key schedules, HMAC pads, chaining values) are
//! on the stack below [`decrypt`], which scrubs it before it returns. What is not wiped is scrypt's scratch
//! memory, which the `scrypt` crate frees as it is: the key does not follow from it without the
//! passphrase, but a guess at the passphrase is cheaper to check with it.

use crate::config::{Der, Tlv};
use base64::Engine as _;
use cbc::cipher::{block_padding::Pkcs7, BlockCipher, BlockDecryptMut, KeyInit, KeyIvInit};
use md5::{Digest, Md5};
use pbkdf2::pbkdf2_hmac;
use rustls24::pki_types::{PrivateKeyDer, PrivatePkcs1KeyDer, PrivatePkcs8KeyDer, PrivateSec1KeyDer};
use std::ops::Range;
use zeroize::Zeroizing;

/// The most PBKDF2 iterations a key file may ask for: a few seconds of one CPU. `openssl` writes
/// 2048 by default, and current advice for passwords is around a million. OpenSSL has no limit.
pub const MAX_PBKDF2_ITERATIONS: u64 = 10_000_000;
/// The most memory scrypt may use: OpenSSL's own limit (`SCRYPT_MAX_MEM`), so what it refuses.
const MAX_SCRYPT_MEMORY: u64 = 32 * 1024 * 1024;
/// The most work scrypt may do, as `N * r * p`: 128 times what `openssl pkcs8 -scrypt` writes.
/// The memory limit does not bound `p`, and OpenSSL does not either.
const MAX_SCRYPT_WORK: u64 = 1 << 24;

/// Why a key was not decrypted. Never holds the passphrase or anything derived from it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecryptError {
    /// A scheme this build does not know, by name (or by OID).
    Unsupported(String),
    /// The block is not what its label says; the word names the part.
    Malformed(&'static str),
    /// The key derivation the file asks for is over the limit; the whole message.
    TooCostly(String),
    /// The passphrase does not open the key.
    WrongPassphrase,
}

impl std::fmt::Display for DecryptError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unsupported(name) => write!(f, "unsupported scheme {name}"),
            Self::Malformed(part) => write!(f, "malformed encrypted key ({part})"),
            Self::TooCostly(what) => f.write_str(what),
            Self::WrongPassphrase => f.write_str("wrong passphrase"),
        }
    }
}

impl std::error::Error for DecryptError {}

/// What [`find_encrypted_key`] found.
pub enum EncKey {
    /// The first private key of the PEM is not encrypted, or there is none.
    NotEncrypted,
    /// The first private key of the PEM is encrypted.
    Encrypted(EncryptedKey),
}

/// One encrypted private key block: only what the file says in the clear.
pub struct EncryptedKey {
    block: Range<usize>,
    plan: Result<Plan, DecryptError>,
}

impl EncryptedKey {
    /// Where the block is in the PEM, from its `BEGIN` line to the end of its `END` line.
    #[must_use]
    pub fn block(&self) -> Range<usize> {
        self.block.clone()
    }

    /// Whether some passphrase could open the key: known before one is asked for.
    ///
    /// # Errors
    /// The scheme is not supported, the key derivation is too costly or the block is malformed.
    pub fn supported(&self) -> Result<(), DecryptError> {
        self.plan.as_ref().map(|_| ()).map_err(Clone::clone)
    }
}

/// How to decrypt a block, all read from the file.
struct Plan {
    kdf: Kdf,
    cipher: Cipher,
    iv: Vec<u8>,
    ciphertext: Vec<u8>,
    format: Format,
}

enum Kdf {
    /// `EVP_BytesToKey(MD5, salt = the first 8 bytes of the IV, 1 iteration)`.
    BytesToKey,
    Pbkdf2 { prf: Prf, salt: Vec<u8>, iterations: u32 },
    Scrypt { salt: Vec<u8>, params: scrypt::Params },
}

#[derive(Clone, Copy)]
enum Prf {
    Sha1,
    Sha224,
    Sha256,
    Sha384,
    Sha512,
}

#[derive(Clone, Copy)]
enum Cipher {
    Aes128,
    Aes192,
    Aes256,
    DesEde3,
}

impl Cipher {
    const fn key_len(self) -> usize {
        match self {
            Self::Aes128 => 16,
            Self::Aes192 | Self::DesEde3 => 24,
            Self::Aes256 => 32,
        }
    }
}

/// What the decrypted DER is.
#[derive(Clone, Copy)]
enum Format {
    Pkcs8,
    Pkcs1,
    Sec1,
}

const BEGIN: &str = "-----BEGIN ";
const END: &str = "-----END ";
const DASHES: &str = "-----";

/// Finds the encrypted key block of a PEM, if its first private key is one. The first key is the
/// one `HAProxy` loads (`PEM_read_bio_PrivateKey`).
#[must_use]
pub fn find_encrypted_key(pem: &[u8]) -> EncKey {
    let mut at = 0;
    let mut lines = pem.split_inclusive(|&b| b == b'\n').map(|raw| {
        let start = at;
        at += raw.len();
        // A line that is not text is no PEM boundary, header or base64.
        (start, at, std::str::from_utf8(raw).unwrap_or("\u{fffd}").trim())
    });
    let Some((start, label)) = lines.by_ref().find_map(|(start, _, line)| {
        let label = line.strip_prefix(BEGIN)?.strip_suffix(DASHES)?;
        label.ends_with("PRIVATE KEY").then_some((start, label))
    }) else {
        return EncKey::NotEncrypted;
    };
    let mut end = None;
    let mut body = Vec::new();
    for (_, line_end, line) in lines {
        if line.strip_prefix(END).and_then(|l| l.strip_suffix(DASHES)) == Some(label) {
            end = Some(line_end);
            break;
        }
        body.push(line);
    }
    let legacy = body.first().and_then(|l| l.strip_prefix("Proc-Type:")).is_some_and(|v| v.trim() == "4,ENCRYPTED");
    if label != "ENCRYPTED PRIVATE KEY" && !legacy {
        return EncKey::NotEncrypted;
    }
    let plan = match end {
        None => Err(DecryptError::Malformed("no END line")),
        Some(_) if legacy => legacy_plan(label, &body),
        Some(_) => base64_body(&body).and_then(|der| pkcs8_plan(&der)),
    };
    EncKey::Encrypted(EncryptedKey { block: start..end.unwrap_or(pem.len()), plan })
}

/// Decrypts the key. A passphrase that leaves a valid padding by chance (1 in 256) is still
/// refused: the result must be a DER private key of the format the block announces.
///
/// # Errors
/// A wrong passphrase, or what [`EncryptedKey::supported`] reports.
pub fn decrypt(key: &EncryptedKey, passphrase: &[u8]) -> Result<PrivateKeyDer<'static>, DecryptError> {
    let plan = key.plan.as_ref().map_err(Clone::clone)?;
    let opened = open(plan, passphrase);
    alcyon_alloc::scrub_stack_always();
    opened
}

/// [`decrypt`], in a frame of its own below the one that scrubs.
#[inline(never)]
fn open(plan: &Plan, passphrase: &[u8]) -> Result<PrivateKeyDer<'static>, DecryptError> {
    let mut key = Zeroizing::new([0u8; 32]);
    let key = &mut key[..plan.cipher.key_len()];
    derive(&plan.kdf, &plan.iv, passphrase, key)?;
    // Decrypted in place: the buffer never grows, so there is no other copy to wipe.
    let mut der = Zeroizing::new(plan.ciphertext.clone());
    let len = match plan.cipher {
        Cipher::Aes128 => cbc_open::<aes::Aes128Dec>(key, &plan.iv, &mut der),
        Cipher::Aes192 => cbc_open::<aes::Aes192Dec>(key, &plan.iv, &mut der),
        Cipher::Aes256 => cbc_open::<aes::Aes256Dec>(key, &plan.iv, &mut der),
        Cipher::DesEde3 => cbc_open::<des::TdesEde3>(key, &plan.iv, &mut der),
    }?;
    der.truncate(len);
    if !is_private_key(plan.format, &der) {
        return Err(DecryptError::WrongPassphrase);
    }
    // Moved, not copied: the caller now owns the only plaintext.
    let der = std::mem::take(&mut *der);
    Ok(match plan.format {
        Format::Pkcs8 => PrivatePkcs8KeyDer::from(der).into(),
        Format::Pkcs1 => PrivatePkcs1KeyDer::from(der).into(),
        Format::Sec1 => PrivateSec1KeyDer::from(der).into(),
    })
}

fn derive(kdf: &Kdf, iv: &[u8], passphrase: &[u8], key: &mut [u8]) -> Result<(), DecryptError> {
    match kdf {
        Kdf::BytesToKey => {
            let salt = iv.get(..8).ok_or(DecryptError::Malformed("IV"))?;
            let mut block = Zeroizing::new([0u8; 16]);
            for (i, part) in key.chunks_mut(16).enumerate() {
                let mut h = Md5::new();
                if i > 0 {
                    h.update(&block[..]);
                }
                h.update(passphrase);
                h.update(salt);
                h.finalize_into((&mut *block).into());
                part.copy_from_slice(&block[..part.len()]);
            }
            Ok(())
        }
        Kdf::Pbkdf2 { prf, salt, iterations } => {
            match prf {
                Prf::Sha1 => pbkdf2_hmac::<sha1::Sha1>(passphrase, salt, *iterations, key),
                Prf::Sha224 => pbkdf2_hmac::<sha2::Sha224>(passphrase, salt, *iterations, key),
                Prf::Sha256 => pbkdf2_hmac::<sha2::Sha256>(passphrase, salt, *iterations, key),
                Prf::Sha384 => pbkdf2_hmac::<sha2::Sha384>(passphrase, salt, *iterations, key),
                Prf::Sha512 => pbkdf2_hmac::<sha2::Sha512>(passphrase, salt, *iterations, key),
            }
            Ok(())
        }
        Kdf::Scrypt { salt, params } => scrypt::scrypt(passphrase, salt, params, key).map_err(|_| DecryptError::Malformed("key length")),
    }
}

/// Decrypts `buf` in place and returns the length without the PKCS#7 padding.
fn cbc_open<C: BlockDecryptMut + BlockCipher + KeyInit>(key: &[u8], iv: &[u8], buf: &mut [u8]) -> Result<usize, DecryptError> {
    let cipher = cbc::Decryptor::<C>::new_from_slices(key, iv).map_err(|_| DecryptError::Malformed("IV"))?;
    cipher.decrypt_padded_mut::<Pkcs7>(buf).map(<[u8]>::len).map_err(|_| DecryptError::WrongPassphrase)
}

/// Whether `der` is one DER private key of `format` and nothing after it.
fn is_private_key(format: Format, der: &[u8]) -> bool {
    let mut outer = Der::new(der);
    let Some(Tlv { tag: SEQUENCE, value }) = outer.tlv() else { return false };
    let mut fields = Der::new(value);
    let version = fields.tlv().and_then(|t| uint(&t));
    let mut next_is = |tag| fields.tlv().is_some_and(|t| t.tag == tag);
    outer.is_empty()
        && match format {
            Format::Pkcs8 => matches!(version, Some(0 | 1)) && next_is(SEQUENCE) && next_is(OCTET_STRING),
            // n, e, d, p, q, dP, dQ, qInv.
            Format::Pkcs1 => version == Some(0) && (0..8).all(|_| next_is(INTEGER)),
            Format::Sec1 => version == Some(1) && next_is(OCTET_STRING),
        }
}

fn base64_body(lines: &[&str]) -> Result<Vec<u8>, DecryptError> {
    base64::engine::general_purpose::STANDARD.decode(lines.concat()).map_err(|_| DecryptError::Malformed("base64"))
}

/// The plan of a `Proc-Type: 4,ENCRYPTED` block: `DEK-Info: <cipher>,<IV in hex>` is the second
/// header, and an empty line ends them (`PEM_get_EVP_CIPHER_INFO` accepts no other order).
fn legacy_plan(label: &str, body: &[&str]) -> Result<Plan, DecryptError> {
    let format = match label {
        "RSA PRIVATE KEY" => Format::Pkcs1,
        "EC PRIVATE KEY" => Format::Sec1,
        _ => return Err(DecryptError::Unsupported(label.to_string())),
    };
    let info = body.get(1).and_then(|l| l.strip_prefix("DEK-Info:")).and_then(|v| v.trim().split_once(','));
    let (name, iv) = info.ok_or(DecryptError::Malformed("DEK-Info"))?;
    let cipher = match name {
        "AES-128-CBC" => Cipher::Aes128,
        "AES-192-CBC" => Cipher::Aes192,
        "AES-256-CBC" => Cipher::Aes256,
        "DES-EDE3-CBC" => Cipher::DesEde3,
        _ => return Err(DecryptError::Unsupported(name.to_string())),
    };
    let iv = unhex(iv).ok_or(DecryptError::Malformed("IV"))?;
    let ciphertext = base64_body(&body[2..])?;
    Ok(Plan { kdf: Kdf::BytesToKey, cipher, iv, ciphertext, format })
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    let digits: Option<Vec<u32>> = s.chars().map(|c| c.to_digit(16)).collect();
    digits?.chunks(2).map(|p| u8::try_from(p[0] * 16 + p.get(1)?).ok()).collect()
}

const INTEGER: u8 = 0x02;
const OCTET_STRING: u8 = 0x04;
const OID: u8 = 0x06;
const SEQUENCE: u8 = 0x30;

/// The plan of an `EncryptedPrivateKeyInfo`:
/// `SEQUENCE { AlgorithmIdentifier, encryptedData OCTET STRING }`.
fn pkcs8_plan(der: &[u8]) -> Result<Plan, DecryptError> {
    let mut info = Der::new(der).child().ok_or(DecryptError::Malformed("structure"))?;
    let (scheme, mut params) = algorithm(&mut info)?;
    if scheme != "1.2.840.113549.1.5.13" {
        return Err(unsupported(&scheme));
    }
    let ciphertext = octets(&mut info).ok_or(DecryptError::Malformed("structure"))?;
    // PBES2-params ::= SEQUENCE { keyDerivationFunc, encryptionScheme }.
    let mut pbes2 = params.child().ok_or(DecryptError::Malformed("PBES2 parameters"))?;
    let (kdf, kdf_params) = algorithm(&mut pbes2)?;
    let (cipher, mut iv) = algorithm(&mut pbes2)?;
    let cipher = match cipher.as_str() {
        "2.16.840.1.101.3.4.1.2" => Cipher::Aes128,
        "2.16.840.1.101.3.4.1.22" => Cipher::Aes192,
        "2.16.840.1.101.3.4.1.42" => Cipher::Aes256,
        "1.2.840.113549.3.7" => Cipher::DesEde3,
        other => return Err(unsupported(other)),
    };
    let iv = octets(&mut iv).ok_or(DecryptError::Malformed("IV"))?;
    let kdf = match kdf.as_str() {
        "1.2.840.113549.1.5.12" => pbkdf2_params(kdf_params, cipher)?,
        "1.3.6.1.4.1.11591.4.11" => scrypt_params(kdf_params, cipher)?,
        other => return Err(unsupported(other)),
    };
    Ok(Plan { kdf, cipher, iv, ciphertext, format: Format::Pkcs8 })
}

/// `PBKDF2-params ::= SEQUENCE { salt OCTET STRING, iterationCount INTEGER, keyLength INTEGER
/// OPTIONAL, prf AlgorithmIdentifier DEFAULT hmacWithSHA1 }`.
fn pbkdf2_params(mut params: Der<'_>, cipher: Cipher) -> Result<Kdf, DecryptError> {
    let bad = DecryptError::Malformed("PBKDF2 parameters");
    let Some((salt, n, mut rest)) = params.child().and_then(|mut p| Some((octets(&mut p)?, uint(&p.tlv()?)?, p))) else { return Err(bad) };
    if n == 0 {
        return Err(bad);
    }
    let iterations = u32::try_from(n).ok().filter(|_| n <= MAX_PBKDF2_ITERATIONS);
    let iterations = iterations.ok_or_else(|| DecryptError::TooCostly(format!("PBKDF2 iteration count {n} is over the limit of {MAX_PBKDF2_ITERATIONS}")))?;
    key_length(&mut rest, cipher)?;
    let prf = if rest.is_empty() {
        Prf::Sha1
    } else {
        match algorithm(&mut rest)?.0.as_str() {
            "1.2.840.113549.2.7" => Prf::Sha1,
            "1.2.840.113549.2.8" => Prf::Sha224,
            "1.2.840.113549.2.9" => Prf::Sha256,
            "1.2.840.113549.2.10" => Prf::Sha384,
            "1.2.840.113549.2.11" => Prf::Sha512,
            other => return Err(unsupported(other)),
        }
    };
    Ok(Kdf::Pbkdf2 { prf, salt, iterations })
}

/// `scrypt-params ::= SEQUENCE { salt OCTET STRING, costParameter INTEGER, blockSize INTEGER,
/// parallelizationParameter INTEGER, keyLength INTEGER OPTIONAL }`.
fn scrypt_params(mut params: Der<'_>, cipher: Cipher) -> Result<Kdf, DecryptError> {
    let bad = DecryptError::Malformed("scrypt parameters");
    let fields = params.child().and_then(|mut f| Some((octets(&mut f)?, uint(&f.tlv()?)?, uint(&f.tlv()?)?, uint(&f.tlv()?)?, f)));
    let Some((salt, n, r, p, mut rest)) = fields else { return Err(bad) };
    if n < 2 || !n.is_power_of_two() || r == 0 || p == 0 {
        return Err(bad);
    }
    // What the derivation allocates: V (N blocks of 128 * r bytes), B (p blocks) and two blocks.
    let memory = n.saturating_add(p).saturating_add(2).saturating_mul(r).saturating_mul(128);
    let work = n.saturating_mul(r).saturating_mul(p);
    let params = match (u8::try_from(n.trailing_zeros()), u32::try_from(r), u32::try_from(p)) {
        (Ok(log_n), Ok(r), Ok(p)) if memory <= MAX_SCRYPT_MEMORY && work <= MAX_SCRYPT_WORK => scrypt::Params::new(log_n, r, p).ok(),
        _ => None,
    };
    let params = params.ok_or_else(|| DecryptError::TooCostly(format!("scrypt cost N={n} r={r} p={p} is over the limit")))?;
    key_length(&mut rest, cipher)?;
    Ok(Kdf::Scrypt { salt, params })
}

/// The optional `keyLength` of a key derivation: when it is there, it is the cipher's.
fn key_length(params: &mut Der<'_>, cipher: Cipher) -> Result<(), DecryptError> {
    if params.peek_tag() == Some(INTEGER) && params.tlv().and_then(|t| uint(&t)) != Some(cipher.key_len() as u64) {
        return Err(DecryptError::Malformed("key length"));
    }
    Ok(())
}

/// Reads an `AlgorithmIdentifier`: its OID in dotted form, and its parameters.
fn algorithm<'a>(der: &mut Der<'a>) -> Result<(String, Der<'a>), DecryptError> {
    let id = der.child().and_then(|mut id| Some((dotted(id.tlv().filter(|t| t.tag == OID)?.value)?, id)));
    id.ok_or(DecryptError::Malformed("algorithm identifier"))
}

fn octets(der: &mut Der<'_>) -> Option<Vec<u8>> {
    der.tlv().filter(|t| t.tag == OCTET_STRING).map(|t| t.value.to_vec())
}

/// A non-negative INTEGER; one wider than 64 bits is `u64::MAX` (every caller has a lower limit).
fn uint(t: &Tlv<'_>) -> Option<u64> {
    if t.tag != INTEGER || *t.value.first()? >= 0x80 {
        return None;
    }
    Some(t.value.iter().try_fold(0u64, |v, &b| v.checked_mul(256).map(|v| v | u64::from(b))).unwrap_or(u64::MAX))
}

/// An OBJECT IDENTIFIER in dotted form.
fn dotted(oid: &[u8]) -> Option<String> {
    let mut arcs = Vec::new();
    let mut arc = 0u64;
    for &b in oid {
        arc = arc.checked_mul(128)? | u64::from(b & 0x7f);
        if b < 0x80 {
            if arcs.is_empty() {
                let first = (arc / 40).min(2);
                arcs.push(first.to_string());
                arc -= first * 40;
            }
            arcs.push(arc.to_string());
            arc = 0;
        }
    }
    // Every arc ends in a byte below 0x80.
    (*oid.last()? < 0x80).then(|| arcs.join("."))
}

/// The refusal of a scheme, by OpenSSL's name when it is one an old key may have.
fn unsupported(oid: &str) -> DecryptError {
    const NAMES: [(&str, &str); 14] = [
        ("1.2.840.113549.1.5.1", "PBE-MD2-DES"),
        ("1.2.840.113549.1.5.3", "PBE-MD5-DES"),
        ("1.2.840.113549.1.5.4", "PBE-MD2-RC2-64"),
        ("1.2.840.113549.1.5.6", "PBE-MD5-RC2-64"),
        ("1.2.840.113549.1.5.10", "PBE-SHA1-DES"),
        ("1.2.840.113549.1.5.11", "PBE-SHA1-RC2-64"),
        ("1.2.840.113549.1.12.1.1", "PBE-SHA1-RC4-128"),
        ("1.2.840.113549.1.12.1.2", "PBE-SHA1-RC4-40"),
        ("1.2.840.113549.1.12.1.3", "PBE-SHA1-3DES"),
        ("1.2.840.113549.1.12.1.4", "PBE-SHA1-2DES"),
        ("1.2.840.113549.1.12.1.5", "PBE-SHA1-RC2-128"),
        ("1.2.840.113549.1.12.1.6", "PBE-SHA1-RC2-40"),
        ("1.2.840.113549.3.2", "RC2-CBC"),
        ("1.3.14.3.2.7", "DES-CBC"),
    ];
    let name = NAMES.iter().find(|(o, _)| *o == oid).map_or(oid, |(_, name)| name);
    DecryptError::Unsupported(name.to_string())
}
