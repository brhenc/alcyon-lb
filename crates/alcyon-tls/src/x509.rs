// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! Reading a certificate the way `ssl_sample.c` does, for the `ssl_f_*` fetches (T398).
//!
//! `HAProxy` asks OpenSSL for each piece (`X509_get_version`, `OBJ_nid2sn`, ...); this walks
//! the DER of the certificate instead, with the bounds-checked reader the SNI code uses, and
//! gives the same text. Names `OpenSSL` knows that the tables below do not are a documented
//! gap (see `tradeoff.md`): an attribute or algorithm OID missing here is shown dotted, or as
//! `UNDEF`.

use crate::config::{Der, OID_AUTHORITY_INFO_ACCESS, OID_OCSP, OID_SUBJECT_ALT_NAME};
use std::fmt::Write as _;

/// The serial number's content octets, with the sign padding removed (as OpenSSL's
/// `c2i_ASN1_INTEGER` does): a leading `0x00` that only guards the sign is not part of the
/// value.
fn strip_sign_padding(serial: &[u8]) -> &[u8] {
    match serial {
        [0x00, rest @ ..] if !rest.is_empty() && rest[0] & 0x80 != 0 => rest,
        _ => serial,
    }
}

/// The parts of a certificate the `ssl_*_` fetches read. Everything borrows from the DER.
#[derive(Debug, Clone, Copy)]
pub struct Cert<'a> {
    /// `X509_get_version`: 0 for v1, 2 for v3.
    pub version: u8,
    /// The serial number's content octets (`ASN1_STRING_get0_data`), sign padding included.
    pub serial: &'a [u8],
    /// The signature algorithm OID (content octets).
    pub sig_oid: &'a [u8],
    /// The issuer `Name` (the SEQUENCE's content).
    pub issuer: &'a [u8],
    /// `notBefore`: ASN.1 tag and content.
    pub not_before: (u8, &'a [u8]),
    /// `notAfter`: ASN.1 tag and content.
    pub not_after: (u8, &'a [u8]),
    /// The subject `Name` (the SEQUENCE's content).
    pub subject: &'a [u8],
    /// The public key algorithm OID (content octets).
    pub key_oid: &'a [u8],
}

impl<'a> Cert<'a> {
    /// Parses the leading fields of a DER certificate; `None` for anything malformed.
    #[must_use]
    pub fn parse(der: &'a [u8]) -> Option<Self> {
        let mut cert = Der::new(der).child()?;
        let mut tbs = cert.child()?;
        let first = tbs.tlv()?;
        let (version, serial) = if first.tag == 0xA0 {
            let v = Der::new(first.value).tlv()?;
            (*v.value.last()?, strip_sign_padding(tbs.tlv()?.value))
        } else {
            (0, strip_sign_padding(first.value))
        };
        let sig = tbs.tlv()?;
        let sig_oid = Der::new(sig.value).tlv()?.value;
        let issuer = tbs.tlv()?.value;
        let mut validity = tbs.child()?;
        let nb = validity.tlv()?;
        let na = validity.tlv()?;
        let subject = tbs.tlv()?.value;
        let mut spki = tbs.child()?;
        let alg = spki.tlv()?;
        let key_oid = Der::new(alg.value).tlv()?.value;
        Some(Self {
            version,
            serial,
            sig_oid,
            issuer,
            not_before: (nb.tag, nb.value),
            not_after: (na.tag, na.value),
            subject,
            key_oid,
        })
    }
}

/// A revocation list as `show ssl crl-file` prints it. Everything borrows from the DER.
#[derive(Debug, Clone)]
pub struct Crl<'a> {
    /// `X509_CRL_get_version`: 0 for v1, 1 for v2.
    pub version: u8,
    /// The signature algorithm OID (content octets).
    pub sig_oid: &'a [u8],
    /// The issuer `Name` (the SEQUENCE's content).
    pub issuer: &'a [u8],
    /// `thisUpdate`: ASN.1 tag and content.
    pub last_update: (u8, &'a [u8]),
    /// `nextUpdate`, which a list may leave out.
    pub next_update: Option<(u8, &'a [u8])>,
    /// The serial number and the revocation date of each revoked certificate, in order.
    pub revoked: Vec<(&'a [u8], (u8, &'a [u8]))>,
}

impl<'a> Crl<'a> {
    /// Parses a DER `CertificateList` (RFC 5280, 5.1); `None` for anything malformed.
    #[must_use]
    pub fn parse(der: &'a [u8]) -> Option<Self> {
        let is_time = |tag: u8| tag == 0x17 || tag == 0x18;
        let mut tbs = Der::new(der).child()?.child()?;
        let mut next = tbs.tlv()?;
        let mut version = 0;
        if next.tag == 0x02 {
            version = *next.value.last()?;
            next = tbs.tlv()?;
        }
        let sig_oid = Der::new(next.value).tlv()?.value;
        let issuer = tbs.tlv()?.value;
        let last = tbs.tlv().filter(|t| is_time(t.tag))?;
        let mut crl = Self { version, sig_oid, issuer, last_update: (last.tag, last.value), next_update: None, revoked: Vec::new() };
        let mut rest = tbs.tlv();
        if let Some(t) = rest.as_ref().filter(|t| is_time(t.tag)) {
            crl.next_update = Some((t.tag, t.value));
            rest = tbs.tlv();
        }
        if let Some(list) = rest.filter(|t| t.tag == 0x30) {
            let mut list = Der::new(list.value);
            while let Some(mut entry) = list.child() {
                let serial = strip_sign_padding(entry.tlv()?.value);
                let date = entry.tlv()?;
                crl.revoked.push((serial, (date.tag, date.value)));
            }
        }
        Some(crl)
    }
}

/// The DER certificate inside a PEM block, or the bytes themselves if they are DER.
/// `None` for anything that is neither.
#[must_use]
pub fn cert_der(bytes: &[u8]) -> Option<Vec<u8>> {
    // A PEM certificate: the base64 inside the block is the DER.
    if let Ok(text) = std::str::from_utf8(bytes) {
        let mut rdr = std::io::Cursor::new(text.as_bytes());
        for item in rustls_pemfile::read_all(&mut rdr) {
            if let Ok(rustls_pemfile::Item::X509Certificate(der)) = item {
                return Some(der.to_vec());
            }
        }
    }
    // Not PEM: maybe raw DER.
    if public_key_bytes(bytes).is_some() {
        return Some(bytes.to_vec());
    }
    None
}

/// The raw public key bytes of a certificate (the contents of the SPKI `subjectPublicKey`
/// BIT STRING), for signature verification. `None` for a certificate that is not a
/// certificate.
#[must_use]
pub fn public_key_bytes(der: &[u8]) -> Option<&[u8]> {
    let mut cert = Der::new(der).child()?;
    let mut tbs = cert.child()?;
    let first = tbs.tlv()?;
    if first.tag == 0xA0 {
        let _serial = tbs.tlv()?;
    }
    let _sig = tbs.tlv()?;
    let _issuer = tbs.tlv()?;
    let mut validity = tbs.child()?;
    let _nb = validity.tlv()?;
    let _na = validity.tlv()?;
    let _subject = tbs.tlv()?;
    let mut spki = tbs.child()?;
    let _alg = spki.tlv()?;
    let bit_string = spki.tlv()?;
    if bit_string.tag != 0x03 {
        return None;
    }
    bit_string.value.strip_prefix(&[0])
}

/// `ssl_sock_get_time`: a `GeneralizedTime` without its century (`YYMMDDHHMMSSZ`), a `UTCTime`
/// as it is, and nothing for what is too short or a `UTCTime` from 1950 on (year `5x`-`9x`).
#[must_use]
pub fn time_text(time: (u8, &[u8])) -> Option<&[u8]> {
    let (tag, data) = time;
    match tag {
        0x18 if data.len() >= 12 && data.starts_with(b"20") => data.get(2..),
        0x17 if data.len() >= 10 && data[0] < b'5' => Some(data),
        _ => None,
    }
}

/// `OBJ_nid2sn(X509_get_signature_nid())`; `UNDEF` for what the table lacks.
#[must_use]
pub fn sig_alg_name(oid: &[u8]) -> &'static str {
    const RSA: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01];
    const ECDSA: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04];
    if let Some(rest) = oid.strip_prefix(RSA) {
        return match rest {
            [4] => "RSA-MD5",
            [5] => "RSA-SHA1",
            [10] => "RSASSA-PSS",
            [11] => "RSA-SHA256",
            [12] => "RSA-SHA384",
            [13] => "RSA-SHA512",
            [14] => "RSA-SHA224",
            _ => "UNDEF",
        };
    }
    if let Some(rest) = oid.strip_prefix(ECDSA) {
        return match rest {
            [1] => "ecdsa-with-SHA1",
            [3, 1] => "ecdsa-with-SHA224",
            [3, 2] => "ecdsa-with-SHA256",
            [3, 3] => "ecdsa-with-SHA384",
            [3, 4] => "ecdsa-with-SHA512",
            _ => "UNDEF",
        };
    }
    match oid {
        [0x2B, 0x65, 0x70] => "ED25519",
        [0x2B, 0x65, 0x71] => "ED448",
        _ => "UNDEF",
    }
}

/// `OBJ_nid2ln(X509_CRL_get_signature_nid())`; `undefined` for what the table lacks.
#[must_use]
pub fn sig_alg_long_name(oid: &[u8]) -> &'static str {
    match sig_alg_name(oid) {
        "RSA-MD5" => "md5WithRSAEncryption",
        "RSA-SHA1" => "sha1WithRSAEncryption",
        "RSASSA-PSS" => "rsassaPss",
        "RSA-SHA256" => "sha256WithRSAEncryption",
        "RSA-SHA384" => "sha384WithRSAEncryption",
        "RSA-SHA512" => "sha512WithRSAEncryption",
        "RSA-SHA224" => "sha224WithRSAEncryption",
        "UNDEF" => "undefined",
        same => same,
    }
}

/// `OBJ_nid2sn(OBJ_obj2nid(<public key algorithm>))`; `UNDEF` for what the table lacks.
#[must_use]
pub fn key_alg_name(oid: &[u8]) -> &'static str {
    match oid {
        [0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01] => "rsaEncryption",
        [0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0A] => "RSASSA-PSS",
        [0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01] => "id-ecPublicKey",
        [0x2A, 0x86, 0x48, 0xCE, 0x38, 0x04, 0x01] => "DSA",
        [0x2B, 0x65, 0x6E] => "X25519",
        [0x2B, 0x65, 0x6F] => "X448",
        [0x2B, 0x65, 0x70] => "ED25519",
        [0x2B, 0x65, 0x71] => "ED448",
        _ => "UNDEF",
    }
}

/// The decimal value of `d`, or `None` when a byte is not an ASCII digit.
fn digits(d: &[u8]) -> Option<u32> {
    d.iter().try_fold(0u32, |a, &b| b.is_ascii_digit().then(|| a * 10 + u32::from(b - b'0')))
}

/// `ASN1_TIME_print`: the date in OpenSSL's `Mon DD HH:MM:SS YYYY GMT` form, e.g.
/// `Dec 19 09:31:12 2019 GMT`. `None` for a time that is not a `UTCTime` or
/// `GeneralizedTime`.
#[must_use]
pub fn asn1_time_text(time: (u8, &[u8])) -> Option<String> {
    const MONTHS: &[&str] = &[
        "Jan", "Feb", "Mar", "Apr", "May", "Jun",
        "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    // `UTCTime` (0x17) is `YYMMDDHHMMSSZ`; `GeneralizedTime` (0x18) is `YYYYMMDDHHMMSSZ`.
    let (year, month, day, hour, minute, second) = match time.0 {
        0x17 => {
            let d = time.1;
            if d.len() != 13 || d[12] != b'Z' {
                return None;
            }
            let yy = digits(&d[0..2])?;
            let year = if yy < 50 { 2000 + yy } else { 1900 + yy };
            let month = digits(&d[2..4])?;
            let day = digits(&d[4..6])?;
            let hour = digits(&d[6..8])?;
            let minute = digits(&d[8..10])?;
            let second = digits(&d[10..12])?;
            (year, month, day, hour, minute, second)
        }
        0x18 => {
            let d = time.1;
            if d.len() != 15 || d[14] != b'Z' {
                return None;
            }
            let year = digits(&d[0..4])?;
            let month = digits(&d[4..6])?;
            let day = digits(&d[6..8])?;
            let hour = digits(&d[8..10])?;
            let minute = digits(&d[10..12])?;
            let second = digits(&d[12..14])?;
            (year, month, day, hour, minute, second)
        }
        _ => return None,
    };
    if month < 1 || month > 12 {
        return None;
    }
    let month = MONTHS.get((month - 1) as usize)?;
    let mut out = String::new();
    let _ = write!(out, "{} {:2} {:02}:{:02}:{:02} {} GMT", month, day, hour, minute, second, year);
    Some(out)
}

/// The serial number in upper-case hex, the raw ASN.1 integer octets (sign padding included),
/// as `dump_binary` prints them.
#[must_use]
pub fn serial_hex(serial: &[u8]) -> String {
    const HEX: &[u8] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(serial.len() * 2);
    for &b in serial {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// `ssl_sock_get_san_oneline`: the subjectAltName extension as a one-line string,
/// `DNS:a, DNS:b`. Only the dNSName entries are shown, in the order they appear in the
/// extension; a `", "` separator precedes every entry after the first, exactly as HAProxy
/// does it.
#[must_use]
pub fn san_oneline(der: &[u8]) -> Option<String> {
    // Certificate ::= SEQUENCE { tbsCertificate, ... }
    let mut cert = Der::new(der).child()?;
    // TBSCertificate ::= SEQUENCE { ... [3] EXPLICIT extensions OPTIONAL }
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
    let mut out = String::new();
    let mut i = 0;
    while !seq.is_empty() {
        // Extension ::= SEQUENCE { extnID OID, critical BOOLEAN, extnValue OCTET STRING }
        let Some(ext) = seq.tlv() else { break };
        let mut ext = Der::new(ext.value);
        let Some(oid) = ext.tlv() else { continue };
        if oid.value != OID_SUBJECT_ALT_NAME {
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
        let mut names = Der::new(next.value).child()?; // SEQUENCE OF GeneralName
        while !names.is_empty() {
            let Some(gn) = names.tlv() else { break };
            if i > 0 {
                out.push_str(", ");
            }
            if gn.tag == 0x82 { // GENERAL_NAME dNSName
                if let Ok(name) = std::str::from_utf8(gn.value) {
                    out.push_str("DNS:");
                    out.push_str(name);
                }
            }
            i += 1;
        }
    }
    Some(out)
}

/// `ssl_sock_get_san`: the subjectAltName extension as a comma-space-separated string,
/// matching OpenSSL's `X509V3_EXT_print` (`DNS:a, DNS:b, IP Address:127.0.0.1`). Every
/// GeneralName type OpenSSL prints is shown: `dNSName` (`[2]`), `rfc822Name` (`[1]`),
/// `uniformResourceIdentifier` (`[6]`) and `iPAddress` (`[7]`, 4-byte IPv4 or 16-byte IPv6).
/// Entries of any other type are skipped. `None` when the certificate carries no SAN
/// extension at all; an empty string when it carries one with no printable entries.
#[must_use]
pub fn san_full(der: &[u8]) -> Option<String> {
    // Certificate ::= SEQUENCE { tbsCertificate, ... }
    let mut cert = Der::new(der).child()?;
    // TBSCertificate ::= SEQUENCE { ... [3] EXPLICIT extensions OPTIONAL }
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
    let mut out = String::new();
    let mut first = true;
    while !seq.is_empty() {
        // Extension ::= SEQUENCE { extnID OID, critical BOOLEAN, extnValue OCTET STRING }
        let Some(ext) = seq.tlv() else { break };
        let mut ext = Der::new(ext.value);
        let Some(oid) = ext.tlv() else { continue };
        if oid.value != OID_SUBJECT_ALT_NAME {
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
        let mut names = Der::new(next.value).child()?; // SEQUENCE OF GeneralName
        while !names.is_empty() {
            let Some(gn) = names.tlv() else { break };
            let text = match gn.tag {
                0x82 => std::str::from_utf8(gn.value).ok().map(|n| format!("DNS:{n}")),
                0x81 => std::str::from_utf8(gn.value).ok().map(|n| format!("email:{n}")),
                0x86 => std::str::from_utf8(gn.value).ok().map(|n| format!("URI:{n}")),
                0x87 => match gn.value.len() {
                    4 => Some(format!("IP Address:{}", std::net::Ipv4Addr::new(gn.value[0], gn.value[1], gn.value[2], gn.value[3]))),
                    16 => <[u8; 16]>::try_from(gn.value).ok().map(|a| format!("IP Address:{}", std::net::Ipv6Addr::from(a))),
                    _ => None,
                },
                _ => None,
            };
            let Some(text) = text else { continue };
            if !first {
                out.push_str(", ");
            }
            out.push_str(&text);
            first = false;
        }
    }
    Some(out)
}

/// The OCSP responder URI of the `authorityInfoAccess` extension (`ssl_ocsp_get_uri_from_cert`,
/// `src/ssl_ocsp.c`), as a borrow from the DER: the first `accessMethod` `id-ad-ocsp` whose
/// `accessLocation` is a `uniformResourceIdentifier`. `None` when the certificate carries no
/// such entry, which is what makes `do-ocsp-request` report `inapplicable`.
#[must_use]
pub fn ocsp_uri(der: &[u8]) -> Option<&str> {
    // Certificate ::= SEQUENCE { tbsCertificate, ... }
    let mut cert = Der::new(der).child()?;
    // TBSCertificate ::= SEQUENCE { ... [3] EXPLICIT extensions OPTIONAL }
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
        let Some(oid) = ext.tlv() else { continue };
        if oid.value != OID_AUTHORITY_INFO_ACCESS {
            continue;
        }
        // `critical` is optional and defaults to false, so take whichever comes next and
        // step past it if it turns out to be the boolean.
        let Some(mut next) = ext.tlv() else { continue };
        if next.tag == 0x01 {
            let Some(after) = ext.tlv() else { continue };  // covercheck: waived C-BATCH1221-challenge-defensive-residue
            next = after;  // covercheck: waived C-BATCH1221-challenge-defensive-residue
        }
        if next.tag != 0x04 {
            continue;  // covercheck: waived C-BATCH1221-challenge-defensive-residue
        }
        // AccessDescriptions ::= SEQUENCE OF AccessDescription
        let mut descs = Der::new(next.value).child()?;
        while !descs.is_empty() {
            let Some(desc) = descs.tlv() else { break };
            let mut desc = Der::new(desc.value);
            let Some(method) = desc.tlv() else { continue };
            if method.value != OID_OCSP {
                continue;
            }
            let Some(loc) = desc.tlv() else { continue };
            if loc.tag == 0x86 { // uniformResourceIdentifier: an IA5String
                if let Ok(uri) = std::str::from_utf8(loc.value) {
                    return Some(uri);
                }
            }
        }
    }
    None
}

/// `cert_get_pkey_algo`: the key type and size, e.g. `RSA2048` or `EC384`.
#[must_use]
pub fn key_algo(der: &[u8]) -> Option<String> {
    // Certificate ::= SEQUENCE { tbsCertificate, ... }
    let mut cert = Der::new(der).child()?;
    // TBSCertificate ::= SEQUENCE { ... subjectPublicKeyInfo, ... }
    let mut tbs = cert.child()?;
    while !tbs.is_empty() {
        let el = tbs.tlv()?;
        if el.tag != 0x30 {
            continue;
        }
        // subjectPublicKeyInfo ::= SEQUENCE { algorithm, publicKey BIT STRING }
        let mut spki = Der::new(el.value);
        let Some(alg) = spki.tlv() else { continue };
        let Some(pubkey) = spki.tlv() else { continue };
        if alg.tag != 0x30 || pubkey.tag != 0x03 {
            continue;
        }
        // The public key is a BIT STRING; its first byte is the number of unused bits.
        let key = if pubkey.value.len() > 1 && pubkey.value[0] == 0 {
            &pubkey.value[1..]
        } else {
            &pubkey.value
        };
        // The algorithm OID is the first element of the SPKI algorithm sequence.
        let mut alg = Der::new(alg.value);
        let Some(oid_tlv) = alg.tlv() else { continue };
        return match oid_tlv.value {
            // rsaEncryption
            [0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01] => {
                // RSA: SEQUENCE { modulus INTEGER, exponent INTEGER }
                let mut rsa = Der::new(key).child()?;
                let Some(modulus) = rsa.tlv() else { continue };
                let m = if modulus.value.first() == Some(&0x00) {
                    &modulus.value[1..]
                } else {
                    modulus.value
                };
                Some(format!("RSA{}", bit_length(m)))
            }
            // id-ecPublicKey
            [0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01] => {
                // EC: public key is an uncompressed point 0x04 || X || Y
                if key.len() < 2 {
                    None
                } else {
                    Some(format!("EC{}", (key.len() - 1) * 4))
                }
            }
            _ => None,
        };
    }
    None
}

/// The number of bits in the big-endian integer `m`.
fn bit_length(m: &[u8]) -> u32 {
    if m.is_empty() {
        return 0;
    }
    ((m.len() - 1) as u32 * 8 + (8 - m[0].leading_zeros()))
}

/// The bit length of a DER `INTEGER`'s value (`EVP_PKEY_bits` equivalent): the content bytes,
/// with the leading sign byte (a single `0x00`) dropped, then the high bits counted.
#[must_use]
fn int_bit_len(bytes: &[u8]) -> usize {
    let b = if bytes.first() == Some(&0x00) && bytes.len() > 1 { &bytes[1..] } else { bytes };
    if b.is_empty() {
        return 0;
    }
    (b.len() - 1) * 8 + (8 - b[0].leading_zeros() as usize)
}

/// `cert_get_pkey_algo`: the key's type and size in bits, as HAProxy reports it in the `SSL`
/// PROXY v2 TLV (`"RSA2048"`, `"EC256"`, `"DSA1024"`). Written into `out` (which must be at
/// least 16 bytes) and the length written is returned, so the caller allocates nothing;
/// `None` for what the table lacks.
///
/// The size comes from the public key embedded in the certificate (the modulus for RSA and DSA,
/// the curve for EC), not from the algorithm OID alone.
#[must_use]
pub fn pkey_algo(der: &[u8], out: &mut [u8]) -> Option<usize> {
    const RSA: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01];
    const EC: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01];
    const DSA: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x38, 0x04, 0x01];

    // Reach the SPKI public key (the BIT STRING after the AlgorithmIdentifier).
    let mut cert = Der::new(der).child()?;
    let mut tbs = cert.child()?;
    let first = tbs.tlv()?;
    if first.tag == 0xA0 {
        tbs.tlv()?; // serial
    }
    tbs.tlv()?; // signature
    tbs.tlv()?; // issuer
    tbs.child()?; // validity
    tbs.tlv()?; // subject
    let mut spki = tbs.child()?;
    let alg = spki.tlv()?;
    let key_oid = Der::new(alg.value).tlv()?.value;
    let pk = spki.tlv()?;
    let pk_content = pk.value.get(1..)?;

    // Format `name{bits}` into `out` and return the length, allocating nothing.
    let mut write = |name: &str, bits: usize| -> Option<usize> {
        let mut pos = 0usize;
        for b in name.as_bytes() {
            if pos >= out.len() {
                return None;
            }
            out[pos] = *b;
            pos += 1;
        }
        // The digits of `bits` most-significant first.
        let mut digits = [0u8; 10];
        let mut d = bits;
        let mut n = 0usize;
        if d == 0 {
            digits[n] = b'0';
            n += 1;
        }
        while d > 0 {
            digits[n] = b'0' + (d % 10) as u8;
            n += 1;
            d /= 10;
        }
        for i in (0..n).rev() {
            if pos >= out.len() {
                return None;
            }
            out[pos] = digits[i];
            pos += 1;
        }
        Some(pos)
    };

    match key_oid {
        RSA => {
            // RSAPublicKey SEQUENCE { modulus, exponent }: the modulus gives the size.
            let mut rsa = Der::new(pk_content).child()?;
            let modulus = rsa.tlv()?;
            write("RSA", int_bit_len(modulus.value))
        }
        EC => {
            // The EC public key is a point; the size is the curve, from the SPKI parameters
            // (the AlgorithmIdentifier's second TLV, an OID).
            let mut alg = Der::new(alg.value);
            alg.tlv()?; // the key OID
            let params = alg.tlv()?;
            let curve = params.value;
            let bits = match curve {
                // The named curve (RFC 5480), as `EVP_PKEY_bits` sizes it.
                [0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07] => 256, // prime256v1
                [0x2B, 0x81, 0x04, 0x00, 0x22] => 384,                   // secp384r1
                [0x2B, 0x81, 0x04, 0x00, 0x23] => 521,                   // secp521r1
                [0x2B, 0x81, 0x04, 0x00, 0x21] => 224,                   // secp224r1
                [0x2B, 0x81, 0x04, 0x00, 0x0A] => 256,                   // secp256k1
                [0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x01] => 192, // prime192v1
                _ => return None,
            };
            write("EC", bits)
        }
        DSA => {
            // DSAPublicKey SEQUENCE { p, q, g }: the prime p gives the size.
            let mut dsa = Der::new(pk_content).child()?;
            let p = dsa.tlv()?;
            write("DSA", int_bit_len(p.value))
        }
        _ => None,
    }
}

/// `ssl_sock_get_cert_sig` for the `SSL` PROXY v2 sub-TLV: the signature algorithm's name
/// (`"RSA-SHA256"`, `"ecdsa-with-SHA256"`), from the certificate's signature algorithm.
/// Zero-copy: walks the TBS DER without allocating.
#[must_use]
pub fn cert_sig_alg(der: &[u8]) -> Option<&'static str> {
    let mut cert = Der::new(der).child()?;
    let mut tbs = cert.child()?;
    let first = tbs.tlv()?;
    // A v3 certificate starts with the version (0xA0): skip it to reach the signature.
    if first.tag == 0xA0 {
        tbs.tlv()?; // serial
    }
    let sig = tbs.tlv()?;
    let sig_oid = Der::new(sig.value).tlv()?.value;
    Some(sig_alg_name(&sig_oid))
}

/// The short name `OBJ_nid2sn` gives an attribute type, or its dotted form (`i2t_ASN1_OBJECT`).
fn attr_name(oid: &[u8]) -> String {
    let known = match oid {
        [0x55, 0x04, n] => match n {
            3 => "CN",
            4 => "SN",
            5 => "serialNumber",
            6 => "C",
            7 => "L",
            8 => "ST",
            9 => "street",
            10 => "O",
            11 => "OU",
            12 => "title",
            13 => "description",
            15 => "businessCategory",
            17 => "postalCode",
            41 => "name",
            42 => "GN",
            43 => "initials",
            44 => "generationQualifier",
            46 => "dnQualifier",
            65 => "pseudonym",
            97 => "organizationIdentifier",
            _ => "",
        },
        [0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x01] => "emailAddress",
        [0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x02] => "unstructuredName",
        [0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x08] => "unstructuredAddress",
        [0x09, 0x92, 0x26, 0x89, 0x93, 0xF2, 0x2C, 0x64, 0x01, 0x01] => "UID",
        [0x09, 0x92, 0x26, 0x89, 0x93, 0xF2, 0x2C, 0x64, 0x01, 0x19] => "DC",
        _ => "",
    };
    if known.is_empty() {
        dotted(oid)
    } else {
        known.to_string()
    }
}

/// An OID's content octets as `1.2.3`.
fn dotted(oid: &[u8]) -> String {
    let mut out = String::new();
    let mut acc: u64 = 0;
    let mut first = true;
    for &b in oid {
        acc = acc.checked_shl(7).unwrap_or(0) | u64::from(b & 0x7f);
        if b & 0x80 != 0 {
            continue;
        }
        if first {
            let (a, r) = if acc < 80 { (acc / 40, acc % 40) } else { (2, acc - 80) };
            let _ = write!(out, "{a}.{r}");
            first = false;
        } else {
            let _ = write!(out, ".{acc}");
        }
        acc = 0;
    }
    out
}

/// One `AttributeTypeAndValue`, with the index of the RDN (the SET) it sits in.
struct Entry<'a> {
    rdn: usize,
    oid: &'a [u8],
    tag: u8,
    value: &'a [u8],
}

/// The certificate's common name: the first `CN` in the subject, as the `cert-cn` PROXY v2
/// sub-TLV reports it (`ssl_sock_get_remote_common_name`). Zero-copy: walks the subject DER
/// without allocating, so the caller can copy the value into its own buffer; `None` when there
/// is no CN.
#[must_use]
pub fn cn_bytes(der: &[u8]) -> Option<&[u8]> {
    const CN_OID: &[u8] = &[0x55, 0x04, 0x03];
    let subject = Cert::parse(der)?.subject;
    let mut rdns = Der::new(subject);
    while !rdns.is_empty() {
        let set = rdns.tlv()?;
        let mut set = Der::new(set.value);
        while !set.is_empty() {
            let mut atv = set.child()?;
            let oid = atv.tlv()?;
            let val = atv.tlv()?;
            if oid.value == CN_OID {
                return nul_checked(val.value);
            }
        }
    }
    None
}

/// The entries of a `Name`, in order; `None` when it is malformed.
fn entries(name: &[u8]) -> Option<Vec<Entry<'_>>> {
    let mut out = Vec::new();
    let mut rdns = Der::new(name);
    let mut rdn = 0;
    while !rdns.is_empty() {
        let set = rdns.tlv()?;
        let mut set = Der::new(set.value);
        while !set.is_empty() {
            let mut atv = set.child()?;
            let oid = atv.tlv()?;
            let val = atv.tlv()?;
            out.push(Entry { rdn, oid: oid.value, tag: val.tag, value: val.value });
        }
        rdn += 1;
    }
    Some(out)
}

/// The value as the fetches copy it: an embedded NUL refuses it (`None`), trailing NULs
/// shrink to one (`ssl_sock_get_dn_entry`).
fn nul_checked(v: &[u8]) -> Option<&[u8]> {
    match v.iter().position(|&b| b == 0) {
        None => Some(v),
        Some(p) if v[p..].iter().all(|&b| b == 0) => Some(&v[..=p]),
        Some(_) => None,
    }
}

/// `ssl_sock_get_dn_oneline`: `/CN=a/O=b`, values as they are. `None` for no entry or a value
/// with an embedded NUL.
#[must_use]
pub fn dn_oneline(name: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    for e in entries(name)? {
        let v = nul_checked(e.value)?;
        out.push(b'/');
        out.extend_from_slice(attr_name(e.oid).as_bytes());
        out.push(b'=');
        out.extend_from_slice(v);
    }
    (!out.is_empty()).then_some(out)
}

/// `ssl_sock_get_dn_entry`: the `pos`th occurrence of attribute `entry` (case-insensitive
/// short name), counted from the end when `pos` is negative. Position 0 matches nothing.
#[must_use]
pub fn dn_entry(name: &[u8], entry: &str, pos: i64) -> Option<Vec<u8>> {
    let all = entries(name)?;
    let mut cur: i64 = 0;
    for i in 0..all.len() {
        let e = if pos < 0 { &all[all.len() - 1 - i] } else { &all[i] };
        if !attr_name(e.oid).eq_ignore_ascii_case(entry) {
            continue;
        }
        cur += if pos < 0 { -1 } else { 1 };
        if cur != pos {
            continue;
        }
        return Some(nul_checked(e.value)?.to_vec());
    }
    None
}

/// `X509_NAME_print_ex(XN_FLAG_RFC2253)`: RDNs last to first, joined with `,`, the entries of
/// a multi-valued RDN with `+`, special characters escaped.
#[must_use]
pub fn dn_rfc2253(name: &[u8]) -> Option<Vec<u8>> {
    let all = entries(name)?;
    let mut out = Vec::new();
    let mut i = all.len();
    while i > 0 {
        let rdn = all[i - 1].rdn;
        let mut start = i - 1;
        while start > 0 && all[start - 1].rdn == rdn {
            start -= 1;
        }
        if !out.is_empty() {
            out.push(b',');
        }
        for (k, e) in all[start..i].iter().enumerate() {
            if k > 0 {
                out.push(b'+');
            }
            out.extend_from_slice(attr_name(e.oid).as_bytes());
            out.push(b'=');
            escape_2253(e.tag, e.value, &mut out);
        }
        i = start;
    }
    (!out.is_empty()).then_some(out)
}

fn escape_2253(tag: u8, v: &[u8], out: &mut Vec<u8>) {
    // The string types OpenSSL prints as text; anything else is dumped as `#<hex of DER>`.
    if !matches!(tag, 0x0C | 0x13 | 0x14 | 0x16 | 0x1A) {
        out.push(b'#');
        let mut der = vec![tag];
        if v.len() < 0x80 {
            der.push(u8::try_from(v.len()).unwrap_or(0));
        } else {
            let be = v.len().to_be_bytes();
            let skip = be.iter().take_while(|&&b| b == 0).count();
            der.push(0x80 | u8::try_from(be.len() - skip).unwrap_or(0));
            der.extend_from_slice(&be[skip..]);
        }
        der.extend_from_slice(v);
        for b in der {
            out.extend_from_slice(format!("{b:02X}").as_bytes());
        }
        return;
    }
    let n = v.len();
    for (i, &b) in v.iter().enumerate() {
        let esc = matches!(b, b',' | b'+' | b'"' | b'\\' | b'<' | b'>' | b';')
            || (i == 0 && (b == b' ' || b == b'#'))
            || (i + 1 == n && b == b' ');
        if b < 0x20 || b == 0x7f || b >= 0x80 {
            out.extend_from_slice(format!("\\{b:02X}").as_bytes());
        } else {
            if esc {
                out.push(b'\\');
            }
            out.push(b);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The names `openssl x509 -text` prints.
    #[test]
    fn the_signature_algorithms_have_openssls_long_names() {
        let rsa = |n: u8| [0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, n];
        for (n, name) in [
            (4, "md5WithRSAEncryption"),
            (5, "sha1WithRSAEncryption"),
            (10, "rsassaPss"),
            (11, "sha256WithRSAEncryption"),
            (12, "sha384WithRSAEncryption"),
            (13, "sha512WithRSAEncryption"),
            (14, "sha224WithRSAEncryption"),
            (99, "undefined"),
        ] {
            assert_eq!(sig_alg_long_name(&rsa(n)), name);
        }
        assert_eq!(sig_alg_long_name(&[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 3, 2]), "ecdsa-with-SHA256");
    }

    #[test]
    fn times_are_shown_as_openssl_shows_them() {
        assert_eq!(time_text((0x17, b"330917162600Z")), Some(&b"330917162600Z"[..]));
        assert_eq!(time_text((0x18, b"20510917162600Z")), Some(&b"510917162600Z"[..]));
        // UTCTime from 1950 on, and anything too short, give no sample.
        assert_eq!(time_text((0x17, b"500917162600Z")), None);
        assert_eq!(time_text((0x17, b"3309")), None);
        assert_eq!(time_text((0x18, b"2051")), None);
    }

    #[test]
    fn an_unknown_attribute_is_dotted_and_a_name_is_escaped() {
        // 1.2.840.113549.1.1.1
        assert_eq!(dotted(&[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01]), "1.2.840.113549.1.1.1");
        let mut out = Vec::new();
        escape_2253(0x0C, b" a,b+c#", &mut out);
        assert_eq!(out, b"\\ a\\,b\\+c#");
    }

    #[test]
    fn garbage_is_no_certificate() {
        assert!(Cert::parse(&[0x30, 0x84, 0xff, 0xff, 0xff, 0xff]).is_none());
        assert!(Cert::parse(&[]).is_none());
    }

    /// A minimal certificate whose TBS carries one extension, built from TLVs.
    /// `extn_value` is the DER of the extension's inner structure.
    fn cert_with_extension(extn_id: &[u8], extn_value: &[u8]) -> Vec<u8> {
        let mut extension = tlv(0x06, extn_id);
        extension.extend(tlv(0x04, extn_value));
        let extension = tlv(0x30, &extension);
        let mut tbs = tlv(0xA0, &tlv(0x02, &[2])); // [0] EXPLICIT version
        tbs.extend(tlv(0x02, &[1])); // serial
        tbs.extend(tlv(0x30, &tlv(0x06, &[0x55, 0x1d, 0x13]))); // signature
        tbs.extend(tlv(0x30, &[])); // issuer
        tbs.extend(tlv(0x30, &[])); // validity
        tbs.extend(tlv(0x30, &[])); // subject
        tbs.extend(tlv(0x30, &tlv(0x06, &[0x55, 0x1d, 0x13]))); // subjectPublicKeyInfo
        tbs.extend(tlv(0xA3, &tlv(0x30, &extension))); // [3] EXPLICIT Extensions ::= SEQUENCE OF Extension
        tlv(0x30, &tlv(0x30, &tbs)) // Certificate ::= SEQUENCE { tbsCertificate, ... }
    }

    #[test]
    fn ocsp_uri_reads_the_authority_info_access_extension() {
        // One AccessDescription: id-ad-ocsp -> uniformResourceIdentifier.
        let mut desc = tlv(0x06, OID_OCSP);
        desc.extend(tlv(0x86, b"http://ocsp.example/ocsp"));
        let value = tlv(0x30, &tlv(0x30, &desc));
        let der = cert_with_extension(OID_AUTHORITY_INFO_ACCESS, &value);
        assert_eq!(ocsp_uri(&der), Some("http://ocsp.example/ocsp"));

        // A non-OCSP method is skipped, a non-AIA extension is ignored.
        let mut ca_desc = tlv(0x06, &[0x2a, 0x06, 0x01, 0x05, 0x05, 0x07, 0x09]);
        ca_desc.extend(tlv(0x82, b"ca.example"));
        let der = cert_with_extension(OID_AUTHORITY_INFO_ACCESS, &tlv(0x30, &tlv(0x30, &ca_desc)));
        assert_eq!(ocsp_uri(&der), None);
        let der = cert_with_extension(OID_SUBJECT_ALT_NAME, &tlv(0x30, &[]));
        assert_eq!(ocsp_uri(&der), None);
        assert_eq!(ocsp_uri(&[]), None);
    }

    fn tlv(tag: u8, v: &[u8]) -> Vec<u8> {
        let mut o = vec![tag];
        if v.len() < 0x80 {
            o.push(u8::try_from(v.len()).unwrap());
        } else {
            o.extend_from_slice(&[0x82, u8::try_from(v.len() >> 8).unwrap(), u8::try_from(v.len() & 0xff).unwrap()]);
        }
        o.extend_from_slice(v);
        o
    }

    /// A `Name` with one RDN per slice of (oid, string tag, value).
    fn name(rdns: &[&[(&[u8], u8, &[u8])]]) -> Vec<u8> {
        let mut o = Vec::new();
        for rdn in rdns {
            let mut set = Vec::new();
            for (oid, tag, val) in *rdn {
                let mut atv = tlv(0x06, oid);
                atv.extend(tlv(*tag, val));
                set.extend(tlv(0x30, &atv));
            }
            o.extend(tlv(0x31, &set));
        }
        o
    }

    const CN: &[u8] = &[0x55, 4, 3];
    const O: &[u8] = &[0x55, 4, 10];

    #[test]
    fn a_generated_certificate_is_read_field_by_field() {
        let key = rcgen::KeyPair::generate().unwrap();
        let mut params = rcgen::CertificateParams::new(vec!["x.test".to_string()]).unwrap();
        params.distinguished_name.push(rcgen::DnType::CommonName, "x.test");
        let cert = params.self_signed(&key).unwrap();
        let c = Cert::parse(cert.der()).unwrap();
        assert_eq!(c.version, 2);
        assert_eq!(sig_alg_name(c.sig_oid), "ecdsa-with-SHA256");
        assert_eq!(key_alg_name(c.key_oid), "id-ecPublicKey");
        assert_eq!(dn_oneline(c.subject).unwrap(), b"/CN=x.test");
        assert_eq!(dn_oneline(c.issuer).unwrap(), b"/CN=x.test");
        assert!(matches!(c.not_before.0, 0x17 | 0x18));
    }

    #[test]
    fn a_v1_certificate_has_no_version_field() {
        let alg = |oid: &[u8]| tlv(0x30, &tlv(0x06, oid));
        let mut tbs = tlv(0x02, &[0x01, 0x02]);
        tbs.extend(alg(&[0x2B, 0x65, 0x70]));
        tbs.extend(tlv(0x30, &name(&[&[(CN, 0x0C, b"i")]])));
        tbs.extend(tlv(0x30, &[tlv(0x17, b"330917162600Z"), tlv(0x17, b"430917162600Z")].concat()));
        tbs.extend(tlv(0x30, &name(&[&[(CN, 0x0C, b"s")]])));
        tbs.extend(tlv(0x30, &alg(&[0x2B, 0x65, 0x6E])));
        let der = tlv(0x30, &tlv(0x30, &tbs));
        let c = Cert::parse(&der).unwrap();
        assert_eq!(c.version, 0);
        assert_eq!(c.serial, &[1, 2]);
        assert_eq!(sig_alg_name(c.sig_oid), "ED25519");
        assert_eq!(key_alg_name(c.key_oid), "X25519");
        assert_eq!(time_text(c.not_after), Some(&b"430917162600Z"[..]));
        assert_eq!(dn_oneline(c.subject).unwrap(), b"/CN=s");
    }

    #[test]
    fn asn1_time_text_is_openssl_formatted() {
        // UTCTime: YYMMDDHHMMSSZ, year 2000+YY for YY < 50.
        assert_eq!(asn1_time_text((0x17, b"191219093112Z")), Some("Dec 19 09:31:12 2019 GMT".to_string()));
        assert_eq!(asn1_time_text((0x17, b"230920162600Z")), Some("Sep 20 16:26:00 2023 GMT".to_string()));
        assert_eq!(asn1_time_text((0x17, b"330917162600Z")), Some("Sep 17 16:26:00 2033 GMT".to_string()));
        // UTCTime from 1950 on: 1900+YY.
        assert_eq!(asn1_time_text((0x17, b"500917162600Z")), Some("Sep 17 16:26:00 1950 GMT".to_string()));
        // GeneralizedTime: CCYYMMDDHHMMSSZ.
        assert_eq!(asn1_time_text((0x18, b"20230920162600Z")), Some("Sep 20 16:26:00 2023 GMT".to_string()));
        // Not a valid time: wrong length, missing Z, wrong tag, invalid month.
        assert_eq!(asn1_time_text((0x17, b"3309")), None);
        assert_eq!(asn1_time_text((0x17, b"330917162600")), None);
        assert_eq!(asn1_time_text((0x18, b"20230920162600")), None);
        assert_eq!(asn1_time_text((0x19, b"330917162600Z")), None);
        assert_eq!(asn1_time_text((0x17, b"991317162600Z")), None); // month 13
        assert_eq!(asn1_time_text((0x17, b"990017162600Z")), None); // month 00
    }

    /// A byte that is not a digit is not a time: no underflow on `b - b'0'` (a panic in a debug
    /// build, a wrapped number in a release one), and no colon or slash read as a digit.
    #[test]
    fn asn1_time_text_refuses_non_digits() {
        assert_eq!(asn1_time_text((0x17, b"33 917162600Z")), None);
        assert_eq!(asn1_time_text((0x17, b"3309171626:0Z")), None);
        assert_eq!(asn1_time_text((0x18, b"2023/920162600Z")), None);
        assert_eq!(asn1_time_text((0x18, b"2023092016260\xffZ")), None);
    }

    #[test]
    fn serial_hex_is_upper_case() {
        assert_eq!(serial_hex(&[0x45, 0xb6, 0xc7]), "45B6C7");
        assert_eq!(serial_hex(&[]), "");
    }

    #[test]
    fn bit_length_matches_the_key_size() {
        assert_eq!(bit_length(&[]), 0);
        assert_eq!(bit_length(&[0x00, 0x01]), 8);
        assert_eq!(bit_length(&[0x01]), 1);
        assert_eq!(bit_length(&[0x80]), 8);
        assert_eq!(bit_length(&[0x00, 0xff]), 8);
    }

    /// Build a v1 certificate DER whose TBS carries the given `[3]` extensions, so
    /// `san_oneline` can be exercised with controlled extensions.
    fn cert_with_extensions(exts: &[u8]) -> Vec<u8> {
        let alg = |oid: &[u8]| tlv(0x30, &tlv(0x06, oid));
        let mut tbs = tlv(0x02, &[0x01, 0x02]);
        tbs.extend(alg(&[0x2B, 0x65, 0x70]));
        tbs.extend(tlv(0x30, &name(&[&[(CN, 0x0C, b"i")]])));
        tbs.extend(tlv(0x30, &[tlv(0x17, b"330917162600Z"), tlv(0x17, b"430917162600Z")].concat()));
        tbs.extend(tlv(0x30, &name(&[&[(CN, 0x0C, b"s")]])));
        tbs.extend(tlv(0x30, &alg(&[0x2B, 0x65, 0x6E])));
        tbs.extend(tlv(0xA3, exts));
        tlv(0x30, &tlv(0x30, &tbs))
    }

    #[test]
    fn san_oneline_is_dns_entries_comma_separated() {
        let san_oid: &[u8] = &[0x55, 0x1d, 0x11];
        // A critical extension with two dNSName entries.
        let gns = [tlv(0x82, b"localhost"), tlv(0x82, b"example.com")].concat();
        let extn_value = tlv(0x04, &tlv(0x30, &gns));
        let critical = tlv(0x01, &[0x01]);
        let ext = tlv(0x30, &[tlv(0x06, san_oid), critical, extn_value].concat());
        let exts = tlv(0x30, &ext);
        let der = cert_with_extensions(&exts);
        assert_eq!(san_oneline(&der), Some("DNS:localhost, DNS:example.com".to_string()));
    }

    #[test]
    fn san_oneline_skips_other_extensions() {
        let san_oid: &[u8] = &[0x55, 0x1d, 0x11];
        // A non-critical SAN plus one other (basicConstraints) extension.
        let gns = tlv(0x82, b"localhost");
        let san = tlv(0x30, &[tlv(0x06, san_oid), tlv(0x04, &tlv(0x30, &gns))].concat());
        let other = tlv(0x30, &[tlv(0x06, &[0x55, 0x1d, 0x0f]), tlv(0x04, b"xx")].concat());
        let exts = tlv(0x30, &[san, other].concat());
        let der = cert_with_extensions(&exts);
        assert_eq!(san_oneline(&der), Some("DNS:localhost".to_string()));
    }

    #[test]
    fn san_oneline_returns_empty_without_a_san() {
        // Only a basicConstraints extension: no subjectAltName at all.
        let other = tlv(0x30, &[tlv(0x06, &[0x55, 0x1d, 0x0f]), tlv(0x04, b"xx")].concat());
        let exts = tlv(0x30, &other);
        let der = cert_with_extensions(&exts);
        assert_eq!(san_oneline(&der), Some("".to_string()));
    }

    #[test]
    fn san_oneline_ignores_a_non_octet_string_value() {
        // The SAN OID is present but the value is not an OCTET STRING: skip it.
        let san_oid: &[u8] = &[0x55, 0x1d, 0x11];
        let bad = tlv(0x30, &[tlv(0x06, san_oid), tlv(0x30, b"xx")].concat());
        let exts = tlv(0x30, &bad);
        let der = cert_with_extensions(&exts);
        assert_eq!(san_oneline(&der), Some("".to_string()));
    }

    #[test]
    fn san_full_formats_every_general_name_type() {
        let san_oid: &[u8] = &[0x55, 0x1d, 0x11];
        let mut gns = Vec::new();
        gns.extend(tlv(0x82, b"localhost"));
        gns.extend(tlv(0x81, b"user@example.com"));
        gns.extend(tlv(0x86, b"https://example.com/a"));
        gns.extend(tlv(0x87, &[127, 0, 0, 1]));
        gns.extend(tlv(0x87, &[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]));
        let extn_value = tlv(0x04, &tlv(0x30, &gns));
        let ext = tlv(0x30, &[tlv(0x06, san_oid), extn_value].concat());
        let exts = tlv(0x30, &ext);
        let der = cert_with_extensions(&exts);
        assert_eq!(
            san_full(&der),
            Some("DNS:localhost, email:user@example.com, URI:https://example.com/a, IP Address:127.0.0.1, IP Address:2001:db8::1".to_string())
        );
    }

    #[test]
    fn san_full_skips_unknown_general_name_types() {
        let san_oid: &[u8] = &[0x55, 0x1d, 0x11];
        let gns = [tlv(0x82, b"localhost"), tlv(0x80, b"other"), tlv(0x82, b"example.com")].concat();
        let extn_value = tlv(0x04, &tlv(0x30, &gns));
        let ext = tlv(0x30, &[tlv(0x06, san_oid), extn_value].concat());
        let exts = tlv(0x30, &ext);
        let der = cert_with_extensions(&exts);
        assert_eq!(san_full(&der), Some("DNS:localhost, DNS:example.com".to_string()));
    }

    #[test]
    fn san_full_handles_a_critical_extension() {
        let san_oid: &[u8] = &[0x55, 0x1d, 0x11];
        let gns = tlv(0x82, b"localhost");
        let extn_value = tlv(0x04, &tlv(0x30, &gns));
        let critical = tlv(0x01, &[0x01]);
        let ext = tlv(0x30, &[tlv(0x06, san_oid), critical, extn_value].concat());
        let exts = tlv(0x30, &ext);
        let der = cert_with_extensions(&exts);
        assert_eq!(san_full(&der), Some("DNS:localhost".to_string()));
    }

    #[test]
    fn san_full_skips_a_non_octet_string_value() {
        let san_oid: &[u8] = &[0x55, 0x1d, 0x11];
        let bad = tlv(0x30, &[tlv(0x06, san_oid), tlv(0x30, b"xx")].concat());
        let exts = tlv(0x30, &bad);
        let der = cert_with_extensions(&exts);
        assert_eq!(san_full(&der), Some("".to_string()));
    }

    #[test]
    fn san_full_skips_an_ip_address_of_an_unknown_length() {
        let san_oid: &[u8] = &[0x55, 0x1d, 0x11];
        let gns = [tlv(0x87, &[1, 2, 3, 4, 5]), tlv(0x82, b"localhost")].concat();
        let extn_value = tlv(0x04, &tlv(0x30, &gns));
        let ext = tlv(0x30, &[tlv(0x06, san_oid), extn_value].concat());
        let exts = tlv(0x30, &ext);
        let der = cert_with_extensions(&exts);
        assert_eq!(san_full(&der), Some("DNS:localhost".to_string()));
    }

    #[test]
    fn san_full_without_a_san_extension_is_empty() {
        let other = tlv(0x30, &[tlv(0x06, &[0x55, 0x1d, 0x0f]), tlv(0x04, b"xx")].concat());
        let exts = tlv(0x30, &other);
        let der = cert_with_extensions(&exts);
        assert_eq!(san_full(&der), Some("".to_string()));
    }

    #[test]
    fn pkey_algo_reports_the_key_type_and_size() {
        const RSA_OID: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01];
        const EC_OID: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01];
        const DSA_OID: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x38, 0x04, 0x01];
        const NULL: &[u8] = &[0x05, 0x00];

        fn bit_string(content: &[u8]) -> Vec<u8> {
            let mut b = vec![0x00];
            b.extend(content);
            b
        }
        fn spki(key_oid: &[u8], params: &[u8], public_key: &[u8]) -> Vec<u8> {
            let alg = tlv(0x30, &[tlv(0x06, key_oid), params.to_vec()].concat());
            tlv(0x30, &[alg, tlv(0x03, &bit_string(public_key))].concat())
        }
        // A v3 certificate (with the version field, so `pkey_algo`'s `0xA0` branch is taken)
        // carrying the given SPKI.
        fn cert_with_spki(spki: &[u8]) -> Vec<u8> {
            let mut tbs = tlv(0xA0, &tlv(0x02, &[0x02]));
            tbs.extend(tlv(0x02, &[0x01, 0x02]));
            tbs.extend(tlv(0x30, &tlv(0x06, &[0x2B, 0x65, 0x70])));
            tbs.extend(tlv(0x30, &name(&[&[(CN, 0x0C, b"i")]])));
            tbs.extend(tlv(0x30, &[tlv(0x17, b"330917162600Z"), tlv(0x17, b"430917162600Z")].concat()));
            tbs.extend(tlv(0x30, &name(&[&[(CN, 0x0C, b"s")]])));
            tbs.extend(spki);
            tlv(0x30, &tlv(0x30, &tbs))
        }
        fn algo(der: &[u8]) -> Option<String> {
            let mut out = [0u8; 16];
            let n = pkey_algo(der, &mut out)?;
            Some(String::from_utf8_lossy(&out[..n]).into_owned())
        }

        // RSA: the modulus gives the size.
        let mut modulus = vec![0x00];
        modulus.extend_from_slice(&[0xFF; 32]);
        let rsa_pk = tlv(0x30, &[tlv(0x02, &modulus), tlv(0x02, &[0x01, 0x00, 0x01])].concat());
        assert_eq!(algo(&cert_with_spki(&spki(RSA_OID, NULL, &rsa_pk))), Some("RSA256".to_string()));
        // An empty modulus (zero bits) is still reported, with a zero size.
        let rsa_pk_zero = tlv(0x30, &[tlv(0x02, &[]), tlv(0x02, &[0x01, 0x00, 0x01])].concat());
        assert_eq!(algo(&cert_with_spki(&spki(RSA_OID, NULL, &rsa_pk_zero))), Some("RSA0".to_string()));

        // EC: the curve from the SPKI parameters gives the size.
        let point = &[0x04, 0x00, 0x00];
        for (curve, want) in [
            (&[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x01][..], "EC192"),
            (&[0x2B, 0x81, 0x04, 0x00, 0x21][..], "EC224"),
            (&[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07][..], "EC256"),
            (&[0x2B, 0x81, 0x04, 0x00, 0x0A][..], "EC256"),
            (&[0x2B, 0x81, 0x04, 0x00, 0x22][..], "EC384"),
            (&[0x2B, 0x81, 0x04, 0x00, 0x23][..], "EC521"),
        ] {
            assert_eq!(algo(&cert_with_spki(&spki(EC_OID, &tlv(0x06, curve), point))), Some(want.to_string()));
        }
        // An unknown curve is not reported.
        assert_eq!(
            algo(&cert_with_spki(&spki(EC_OID, &tlv(0x06, &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02]), point))),
            None
        );

        // DSA: the prime p gives the size.
        let mut p = vec![0x00];
        p.extend_from_slice(&[0xFF; 128]);
        let dsa_pk = tlv(0x30, &[tlv(0x02, &p), tlv(0x02, &[0x01, 0x02]), tlv(0x02, &[0x01, 0x03])].concat());
        assert_eq!(algo(&cert_with_spki(&spki(DSA_OID, NULL, &dsa_pk))), Some("DSA1024".to_string()));

        // A key type the table lacks is not reported.
        assert_eq!(algo(&cert_with_spki(&spki(&[0x2B, 0x65, 0x70], NULL, point))), None);

        // An output buffer too small for the name is refused (the name loop's overflow guard).
        let mut out = [0u8; 2];
        assert_eq!(pkey_algo(&cert_with_spki(&spki(RSA_OID, NULL, &rsa_pk)), &mut out), None);
        // A buffer that fits the name but not the digits is refused (the digits loop's guard).
        let mut out = [0u8; 4];
        assert_eq!(pkey_algo(&cert_with_spki(&spki(RSA_OID, NULL, &rsa_pk)), &mut out), None);
    }

    #[test]
    fn cert_sig_alg_reads_the_signature_algorithm() {
        const RSA_OID: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01];
        const EC_OID: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01];
        const NULL: &[u8] = &[0x05, 0x00];

        fn bit_string(content: &[u8]) -> Vec<u8> {
            let mut b = vec![0x00];
            b.extend(content);
            b
        }
        fn spki(key_oid: &[u8], params: &[u8], public_key: &[u8]) -> Vec<u8> {
            let alg = tlv(0x30, &[tlv(0x06, key_oid), params.to_vec()].concat());
            tlv(0x30, &[alg, tlv(0x03, &bit_string(public_key))].concat())
        }
        // A v3 certificate (with the version field, so `cert_sig_alg`'s `0xA0` branch is
        // taken) carrying the given signature algorithm and SPKI.
        fn cert_with_sig(sig_oid: &[u8], spki: &[u8]) -> Vec<u8> {
            let mut tbs = tlv(0xA0, &tlv(0x02, &[0x02]));
            tbs.extend(tlv(0x02, &[0x01, 0x02]));
            tbs.extend(tlv(0x30, &tlv(0x06, sig_oid)));
            tbs.extend(tlv(0x30, &name(&[&[(CN, 0x0C, b"i")]])));
            tbs.extend(tlv(0x30, &[tlv(0x17, b"330917162600Z"), tlv(0x17, b"430917162600Z")].concat()));
            tbs.extend(tlv(0x30, &name(&[&[(CN, 0x0C, b"s")]])));
            tbs.extend(spki);
            tlv(0x30, &tlv(0x30, &tbs))
        }

        let rsa_pk = tlv(0x30, &[tlv(0x02, &vec![0x00, 0xFF, 0xFF]), tlv(0x02, &[0x01, 0x00, 0x01])].concat());
        let point = &[0x04, 0x00, 0x00];

        // RSA-SHA256 (the frontend's certificate).
        assert_eq!(
            cert_sig_alg(&cert_with_sig(&[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 11], &spki(RSA_OID, NULL, &rsa_pk))),
            Some("RSA-SHA256")
        );
        // ECDSA-SHA256.
        assert_eq!(
            cert_sig_alg(&cert_with_sig(
                &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 3, 2],
                &spki(EC_OID, &tlv(0x06, &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x01]), point),
            )),
            Some("ecdsa-with-SHA256")
        );
        // Ed25519.
        assert_eq!(
            cert_sig_alg(&cert_with_sig(&[0x2B, 0x65, 0x70], &spki(&[0x2B, 0x65, 0x6E], NULL, point))),
            Some("ED25519")
        );
        // A signature algorithm the table lacks is reported as UNDEF.
        assert_eq!(
            cert_sig_alg(&cert_with_sig(&[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 99], &spki(RSA_OID, NULL, &rsa_pk))),
            Some("UNDEF")
        );
        // A v1 certificate (no version field) also works.
        let mut tbs = tlv(0x02, &[0x01, 0x02]);
        tbs.extend(tlv(0x30, &tlv(0x06, &[0x2B, 0x65, 0x70])));
        tbs.extend(tlv(0x30, &name(&[&[(CN, 0x0C, b"i")]])));
        tbs.extend(tlv(0x30, &[tlv(0x17, b"330917162600Z"), tlv(0x17, b"430917162600Z")].concat()));
        tbs.extend(tlv(0x30, &name(&[&[(CN, 0x0C, b"s")]])));
        tbs.extend(spki(&[0x2B, 0x65, 0x6E], NULL, point));
        assert_eq!(cert_sig_alg(&tlv(0x30, &tlv(0x30, &tbs))), Some("ED25519"));
        // A malformed certificate is not reported.
        assert_eq!(cert_sig_alg(&[]), None);
    }

    #[test]
    fn cn_bytes_reads_the_common_name() {
        // A v3 certificate: the parser reads the fields in order (version, serial,
        // signature algorithm, issuer, validity, subject, public key), so the subject is the
        // sixth field and the SPKI the seventh.
        let cert = |subject: &[(&[u8], u8, &[u8])]| -> Vec<u8> {
            let mut tbs = tlv(0xA0, &tlv(0x02, &[0x02]));
            tbs.extend(tlv(0x02, &[0x01, 0x02]));
            tbs.extend(tlv(0x30, &tlv(0x06, &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 11])));
            tbs.extend(tlv(0x30, &name(&[&[(CN, 0x0C, b"s")]])));
            tbs.extend(tlv(0x30, &[tlv(0x17, b"330917162600Z"), tlv(0x17, b"430917162600Z")].concat()));
            tbs.extend(tlv(0x30, &name(&[subject])));
            tbs.extend(tlv(0x30, &tlv(0x30, &tlv(0x06, &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01]))));
            tlv(0x30, &tlv(0x30, &tbs))
        };
        // A subject with a CN reports it.
        assert_eq!(cn_bytes(&cert(&[(CN, 0x0C, b"v3-client-valid")])), Some(b"v3-client-valid".as_slice()));
        // A subject without a CN (only the organisation) reports nothing.
        assert_eq!(cn_bytes(&cert(&[(O, 0x0C, b"Acme")])), None);
    }

    #[test]
    fn algorithm_tables() {
        let rsa = |n: u8| [0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, n];
        for (n, want) in [
            (4, "RSA-MD5"),
            (5, "RSA-SHA1"),
            (10, "RSASSA-PSS"),
            (11, "RSA-SHA256"),
            (12, "RSA-SHA384"),
            (13, "RSA-SHA512"),
            (14, "RSA-SHA224"),
            (99, "UNDEF"),
        ] {
            assert_eq!(sig_alg_name(&rsa(n)), want);
        }
        let ec = |t: &[u8]| [&[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04][..], t].concat();
        for (t, want) in [
            (&[1][..], "ecdsa-with-SHA1"),
            (&[3, 1], "ecdsa-with-SHA224"),
            (&[3, 2], "ecdsa-with-SHA256"),
            (&[3, 3], "ecdsa-with-SHA384"),
            (&[3, 4], "ecdsa-with-SHA512"),
            (&[9], "UNDEF"),
        ] {
            assert_eq!(sig_alg_name(&ec(t)), want);
        }
        assert_eq!(sig_alg_name(&[0x2B, 0x65, 0x70]), "ED25519");
        assert_eq!(sig_alg_name(&[0x2B, 0x65, 0x71]), "ED448");
        assert_eq!(sig_alg_name(&[1, 2]), "UNDEF");
        for (oid, want) in [
            (&rsa(1)[..], "rsaEncryption"),
            (&rsa(10), "RSASSA-PSS"),
            (&[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01], "id-ecPublicKey"),
            (&[0x2A, 0x86, 0x48, 0xCE, 0x38, 0x04, 0x01], "DSA"),
            (&[0x2B, 0x65, 0x6E], "X25519"),
            (&[0x2B, 0x65, 0x6F], "X448"),
            (&[0x2B, 0x65, 0x70], "ED25519"),
            (&[0x2B, 0x65, 0x71], "ED448"),
            (&[1, 2], "UNDEF"),
        ] {
            assert_eq!(key_alg_name(oid), want);
        }
    }

    // A certificate whose TBSCertificate contains only the given SPKI, so `key_algo`'s
    // scan finds it directly.
    fn cert_with_spki(spki: &[u8]) -> Vec<u8> {
        // Certificate ::= SEQUENCE { tbsCertificate }, TBSCertificate ::= SEQUENCE { spki }
        tlv(0x30, &tlv(0x30, spki))
    }

    // The SPKI for an algorithm OID and a public-key bit string whose content is `key`.
    fn spki(oid: &[u8], key: &[u8]) -> Vec<u8> {
        let alg = tlv(0x30, &tlv(0x06, oid));
        tlv(0x30, &[alg, tlv(0x03, key)].concat())
    }

    #[test]
    fn key_algo_reports_the_key_type_and_size() {
        let rsa_oid = [0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01];
        let ec_oid = [0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01];
        // RSA: public key is SEQUENCE { modulus INTEGER, exponent INTEGER }; strip the
        // leading 0x00 that marks a positive integer whose top bit is set.
        let rsa = |modulus: &[u8]| {
            let inner = tlv(0x30, &[tlv(0x02, modulus), tlv(0x02, &[0x01, 0x00, 0x01])].concat());
            spki(&rsa_oid, &inner)
        };
        assert_eq!(key_algo(&cert_with_spki(&rsa(&[0x00, 0x01]))), Some("RSA1".to_string()));
        // No leading 0x00: the modulus is used as-is.
        assert_eq!(key_algo(&cert_with_spki(&rsa(&[0xff]))), Some("RSA8".to_string()));
        // EC: public key is an uncompressed point 0x04 || X || Y.
        let ec = |point: &[u8]| spki(&ec_oid, point);
        assert_eq!(key_algo(&cert_with_spki(&ec(&[0x04, 0x01, 0x02]))), Some("EC8".to_string()));
        // Defensive paths: an EC point too short, an unknown algorithm OID, and an RSA
        // public key that is not a SEQUENCE of a modulus.
        assert_eq!(key_algo(&cert_with_spki(&ec(&[0x04]))), None);
        assert_eq!(key_algo(&cert_with_spki(&spki(&[0x2B, 0x65, 0x70], &[0x04]))), None);
        assert_eq!(key_algo(&cert_with_spki(&spki(&rsa_oid, &tlv(0x30, &[])))), None);
    }

    #[test]
    fn attribute_names() {
        for (n, want) in [
            (3, "CN"), (4, "SN"), (5, "serialNumber"), (6, "C"), (7, "L"), (8, "ST"), (9, "street"),
            (10, "O"), (11, "OU"), (12, "title"), (13, "description"), (15, "businessCategory"),
            (17, "postalCode"), (41, "name"), (42, "GN"), (43, "initials"), (44, "generationQualifier"),
            (46, "dnQualifier"), (65, "pseudonym"), (97, "organizationIdentifier"), (99, "2.5.4.99"),
        ] {
            assert_eq!(attr_name(&[0x55, 4, n]), want);
        }
        let pk = |n: u8| [0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, n];
        assert_eq!(attr_name(&pk(1)), "emailAddress");
        assert_eq!(attr_name(&pk(2)), "unstructuredName");
        assert_eq!(attr_name(&pk(8)), "unstructuredAddress");
        assert_eq!(attr_name(&pk(7)), "1.2.840.113549.1.9.7");
        let uid = [0x09, 0x92, 0x26, 0x89, 0x93, 0xF2, 0x2C, 0x64, 0x01];
        assert_eq!(attr_name(&[&uid[..], &[1]].concat()), "UID");
        assert_eq!(attr_name(&[&uid[..], &[0x19]].concat()), "DC");
    }

    #[test]
    fn dn_entry_counts_from_either_end_and_refuses_nul() {
        let n = name(&[&[(CN, 0x0C, b"a")], &[(O, 0x0C, b"b")], &[(CN, 0x0C, b"c")]]);
        assert_eq!(dn_entry(&n, "cn", 1).unwrap(), b"a");
        assert_eq!(dn_entry(&n, "CN", 2).unwrap(), b"c");
        assert_eq!(dn_entry(&n, "CN", -1).unwrap(), b"c");
        assert_eq!(dn_entry(&n, "CN", -2).unwrap(), b"a");
        assert_eq!(dn_entry(&n, "CN", 3), None);
        assert_eq!(dn_entry(&n, "CN", 0), None);
        assert_eq!(dn_entry(&n, "OU", 1), None);
        let mid = name(&[&[(CN, 0x0C, b"a\x00b")]]);
        assert_eq!(dn_entry(&mid, "CN", 1), None);
        assert_eq!(dn_oneline(&mid), None);
        let tail = name(&[&[(CN, 0x0C, b"a\x00\x00")]]);
        assert_eq!(dn_entry(&tail, "CN", 1).unwrap(), b"a\0");
        assert_eq!(dn_oneline(&[]), None);
    }

    #[test]
    fn rfc2253_form() {
        let n = name(&[
            &[(O, 0x0C, b"Org, Inc")],
            &[(CN, 0x13, b"a"), (CN, 0x0C, b" b\x01\xc3\xa9 ")],
            &[(CN, 0x04, b"\x01\x02")],
        ]);
        assert_eq!(dn_rfc2253(&n).unwrap(), b"CN=#04020102,CN=a+CN=\\ b\\01\\C3\\A9\\ ,O=Org\\, Inc".to_vec());
        assert_eq!(dn_rfc2253(&[]), None);
        // Measured on HAProxy 3.5-dev8 for subject `O=Org\, Inc, CN=" b#x", CN=a#`.
        let o = name(&[&[(O, 0x0C, b"Org, Inc")], &[(CN, 0x0C, b" b#x")], &[(CN, 0x0C, b"a#")]]);
        assert_eq!(dn_oneline(&o).unwrap(), b"/O=Org, Inc/CN= b#x/CN=a#");
        assert_eq!(dn_rfc2253(&o).unwrap(), b"CN=a#,CN=\\ b#x,O=Org\\, Inc");
        // A value of 128 bytes of a non-string type gets a long-form length in its hex dump.
        let big = name(&[&[(CN, 0x04, &[7u8; 130])]]);
        let got = dn_rfc2253(&big).unwrap();
        assert!(got.starts_with(b"CN=#04810082") || got.starts_with(b"CN=#048182"), "{}", String::from_utf8_lossy(&got));
        // '#' leads a string value: escaped.
        assert_eq!(dn_rfc2253(&name(&[&[(CN, 0x0C, b"#x")]])).unwrap(), b"CN=\\#x");
    }

    #[test]
    fn a_cut_or_damaged_crl_is_refused_not_panicked_on() {
        let pem = include_bytes!("../../alcyon-rt/tests/data/client_auth/crl-root.pem");
        let der = rustls_pemfile::crls(&mut &pem[..]).next().unwrap().unwrap();
        let crl = Crl::parse(&der).unwrap();
        assert_eq!((crl.version, crl.revoked.len()), (1, 2));
        assert_eq!(crl.revoked.iter().map(|r| serial_hex(r.0)).collect::<Vec<_>>(), ["1001", "1004"]);
        for n in 0..der.len() {
            assert!(Crl::parse(&der[..n]).is_none(), "cut at {n}");
            let mut bad = der.to_vec();
            bad[n] ^= 0xff;
            let _ = Crl::parse(&bad);
        }
    }

    #[test]
    fn malformed_names_and_certificates_are_refused_not_panicked_on() {
        for bad in [&[0x31][..], &[0x31, 0x05, 0x30], &[0x31, 0x02, 0x30, 0x00], &[0x31, 0x84, 0xff, 0xff, 0xff, 0xff]] {
            assert_eq!(dn_oneline(bad), None);
            assert_eq!(dn_rfc2253(bad), None);
            assert_eq!(dn_entry(bad, "CN", 1), None);
        }
        // Every truncation of a real certificate is refused or parsed, never a panic.
        let key = rcgen::KeyPair::generate().unwrap();
        let params = rcgen::CertificateParams::new(vec!["x.test".to_string()]).unwrap();
        let der = params.self_signed(&key).unwrap().der().to_vec();
        for n in 0..der.len() {
            let _ = Cert::parse(&der[..n]);
        }
        // A version with nothing after it.
        let tbs = tlv(0x30, &tlv(0xA0, &tlv(0x02, &[2])));
        assert!(Cert::parse(&tlv(0x30, &tbs)).is_none());
        // A version field with an empty INTEGER.
        let tbs = tlv(0x30, &tlv(0xA0, &tlv(0x02, &[])));
        assert!(Cert::parse(&tlv(0x30, &tbs)).is_none());
    }
}
