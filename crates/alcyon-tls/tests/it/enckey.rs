// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! C0370: passphrase-protected PEM private keys (`alcyon_tls::enckey`). The keys are made at test
//! time with `openssl` in a temporary directory; `HAProxy` 3.6-dev1 (OpenSSL 4.0) loads every one
//! of them with the right passphrase, `Unsupported` ones excepted (it knows PBES1 too).

use alcyon_tls::enckey::{decrypt, find_encrypted_key, DecryptError, EncKey, EncryptedKey};
use base64::Engine as _;
use rustls24::pki_types::{CertificateDer, PrivateKeyDer};
use std::path::Path;
use std::process::Command;

const PASS: &[u8] = b"secret";

fn openssl(dir: &Path, args: &str) -> Vec<u8> {
    let out = Command::new("openssl").current_dir(dir).args(args.split(' ')).output().expect("openssl");
    assert!(out.status.success(), "openssl {args}: {}", String::from_utf8_lossy(&out.stderr));
    out.stdout
}

/// `rsa.key`/`rsa.crt` and `ec.key`/`ec.crt`, all unencrypted.
fn keys() -> tempfile::TempDir {
    let dir = tempfile::tempdir().expect("dir");
    let d = dir.path();
    openssl(d, "genrsa -out rsa.key 2048");
    openssl(d, "ecparam -genkey -name prime256v1 -noout -out ec.key");
    for k in ["rsa", "ec"] {
        openssl(d, &format!("req -x509 -new -key {k}.key -out {k}.crt -days 30 -subj /CN=localhost"));
    }
    dir
}

fn pkcs8(dir: &Path, key: &str, opts: &str) -> Vec<u8> {
    openssl(dir, &format!("pkcs8 -topk8 -in {key}.key -passout pass:secret {opts}"))
}

fn encrypted(pem: &[u8]) -> EncryptedKey {
    match find_encrypted_key(pem) {
        EncKey::Encrypted(k) => k,
        EncKey::NotEncrypted => panic!("not seen as encrypted"),
    }
}

fn open(pem: &[u8], pass: &[u8]) -> Result<PrivateKeyDer<'static>, DecryptError> {
    decrypt(&encrypted(pem), pass)
}

/// The key signs for its certificate: rustls refuses a `ServerConfig` whose key does not match.
fn serves(dir: &Path, cert: &str, key: PrivateKeyDer<'static>) {
    let pem = std::fs::read(dir.join(format!("{cert}.crt"))).expect("crt");
    let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut &*pem).collect::<Result<_, _>>().expect("certs");
    alcyon_tls::tcp::BindTls::single_with(certs, key, vec![], alcyon_tls::TlsCryptoProvider::Ring).expect("the key matches the certificate");
}

#[test]
fn pkcs8_pbes2_keys_decrypt_and_serve() {
    let dir = keys();
    let d = dir.path();
    for (key, opts) in [
        ("rsa", "-v2 aes-256-cbc"),
        ("ec", "-v2 aes-256-cbc"),
        ("rsa", "-v2 aes-192-cbc -v2prf hmacWithSHA512"),
        ("ec", "-v2 aes-256-cbc -v2prf hmacWithSHA384"),
        ("ec", "-v2 aes-256-cbc -v2prf hmacWithSHA224"),
        ("rsa", "-v2 aes-128-cbc -v2prf hmacWithSHA1"),
        ("rsa", "-v2 des3"),
        ("ec", "-v2 aes-256-cbc -iter 100000"),
        ("rsa", "-scrypt"),
    ] {
        let pem = pkcs8(d, key, opts);
        let k = open(&pem, PASS).unwrap_or_else(|e| panic!("{key} {opts}: {e}"));
        assert!(matches!(k, PrivateKeyDer::Pkcs8(_)), "{opts}");
        serves(d, key, k);
    }
}

#[test]
fn legacy_pem_keys_decrypt_and_serve() {
    let dir = keys();
    let d = dir.path();
    for cipher in ["aes128", "aes192", "aes256", "des3"] {
        let pem = openssl(d, &format!("rsa -in rsa.key -{cipher} -traditional -passout pass:secret"));
        assert!(String::from_utf8_lossy(&pem).contains("Proc-Type: 4,ENCRYPTED"));
        let k = open(&pem, PASS).unwrap_or_else(|e| panic!("rsa {cipher}: {e}"));
        assert!(matches!(k, PrivateKeyDer::Pkcs1(_)));
        serves(d, "rsa", k);
        let pem = openssl(d, &format!("ec -in ec.key -{cipher} -passout pass:secret"));
        let k = open(&pem, PASS).unwrap_or_else(|e| panic!("ec {cipher}: {e}"));
        assert!(matches!(k, PrivateKeyDer::Sec1(_)));
        serves(d, "ec", k);
    }
}

/// `serves` proves something: the other key is refused.
#[test]
#[should_panic(expected = "the key matches the certificate")]
fn a_key_of_another_certificate_does_not_serve() {
    let dir = keys();
    let k = open(&pkcs8(dir.path(), "rsa", "-v2 aes-256-cbc"), PASS).expect("decrypts");
    serves(dir.path(), "ec", k);
}

/// A wrong passphrase is never a key. One in 256 leaves a valid padding, so many are tried: those
/// are caught by the DER check.
#[test]
fn a_wrong_passphrase_is_an_error() {
    let dir = keys();
    let d = dir.path();
    let legacy_rsa = openssl(d, "rsa -in rsa.key -aes256 -traditional -passout pass:secret");
    let legacy_ec = openssl(d, "ec -in ec.key -aes256 -passout pass:secret");
    let p8 = pkcs8(d, "rsa", "-v2 aes-256-cbc -iter 1");
    for pem in [legacy_rsa, legacy_ec, p8] {
        let key = encrypted(&pem);
        for i in 0..2000 {
            let e = decrypt(&key, format!("wrong{i}").as_bytes()).expect_err("a wrong passphrase");
            assert_eq!(e, DecryptError::WrongPassphrase);
        }
        for near in [&b""[..], b"secret\n", b"secre"] {
            assert_eq!(decrypt(&key, near).expect_err("near"), DecryptError::WrongPassphrase);
        }
        assert!(decrypt(&key, PASS).is_ok());
    }
}

#[test]
fn pbes1_is_refused_by_name() {
    let dir = keys();
    let pem = pkcs8(dir.path(), "rsa", "-v1 PBE-SHA1-3DES");
    let key = encrypted(&pem);
    assert_eq!(key.supported().expect_err("before any passphrase").to_string(), "unsupported scheme PBE-SHA1-3DES");
    assert_eq!(decrypt(&key, PASS).expect_err("PBES1").to_string(), "unsupported scheme PBE-SHA1-3DES");
}

#[test]
fn a_broken_block_is_an_error() {
    let dir = keys();
    let pem = String::from_utf8(pkcs8(dir.path(), "ec", "-v2 aes-256-cbc")).expect("utf8");
    let lines: Vec<&str> = pem.lines().collect();
    let without = |n: usize| {
        let mut l = lines.clone();
        l.remove(n);
        l.join("\n")
    };
    // A line of the body gone, the END line gone, a body that is not base64, an empty one.
    for bad in [without(1), without(2), without(lines.len() - 1), pem.replace(lines[2], "*!*"), format!("{}\n{}\n", lines[0], lines[lines.len() - 1])] {
        let e = open(bad.as_bytes(), PASS).expect_err("broken");
        assert!(matches!(e, DecryptError::Malformed(_)), "{e:?}");
    }
    // Every truncation: an error or not a key at all, and never a panic.
    for n in 0..pem.len() - 2 {
        if let EncKey::Encrypted(k) = find_encrypted_key(&pem.as_bytes()[..n]) {
            assert!(decrypt(&k, PASS).is_err(), "cut at {n}");
        }
    }
}

#[test]
fn legacy_headers_that_cannot_be_used_are_errors() {
    let pem = |label: &str, headers: &str| format!("-----BEGIN {label}-----\n{headers}\n\nAAAAAAAAAAAAAAAAAAAAAA==\n-----END {label}-----\n");
    let iv = "00112233445566778899AABBCCDDEEFF";
    for (label, headers, want) in [
        ("RSA PRIVATE KEY", format!("Proc-Type: 4,ENCRYPTED\nDEK-Info: RC2-CBC,{iv}"), "unsupported scheme RC2-CBC"),
        ("DSA PRIVATE KEY", format!("Proc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,{iv}"), "unsupported scheme DSA PRIVATE KEY"),
        ("RSA PRIVATE KEY", "Proc-Type: 4,ENCRYPTED".to_string(), "malformed encrypted key (DEK-Info)"),
        ("RSA PRIVATE KEY", "Proc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC".to_string(), "malformed encrypted key (DEK-Info)"),
        ("RSA PRIVATE KEY", "Proc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,0011".to_string(), "malformed encrypted key (IV)"),
        ("RSA PRIVATE KEY", "Proc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,0011223344556677".to_string(), "malformed encrypted key (IV)"),
        ("RSA PRIVATE KEY", "Proc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,001".to_string(), "malformed encrypted key (IV)"),
        ("RSA PRIVATE KEY", "Proc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,zz".to_string(), "malformed encrypted key (IV)"),
        ("RSA PRIVATE KEY", "Proc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,+1".to_string(), "malformed encrypted key (IV)"),
        ("RSA PRIVATE KEY", format!("Proc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,{iv}"), "wrong passphrase"),
    ] {
        let e = open(pem(label, &headers).as_bytes(), PASS).expect_err(&headers);
        assert_eq!(e.to_string(), want, "{headers}");
    }
}

/// The first private key of the file decides, as in `HAProxy`.
#[test]
fn only_the_first_key_counts() {
    let dir = keys();
    let d = dir.path();
    let plain = std::fs::read(d.join("rsa.key")).expect("key");
    let crt = std::fs::read(d.join("rsa.crt")).expect("crt");
    let enc = pkcs8(d, "rsa", "-v2 aes-256-cbc");
    for none in [plain.clone(), crt.clone(), Vec::new(), b"garbage\n".to_vec(), [plain.clone(), enc.clone()].concat()] {
        assert!(matches!(find_encrypted_key(&none), EncKey::NotEncrypted));
    }
    // The block's place in the file, so that a caller can read the rest without it.
    let file = [crt.clone(), enc.clone(), plain].concat();
    let key = encrypted(&file);
    assert_eq!(&file[key.block()], enc.as_slice());
    assert!(decrypt(&key, PASS).is_ok());
    // Windows line ends.
    let crlf = String::from_utf8(enc).expect("utf8").replace('\n', "\r\n");
    assert!(open(crlf.as_bytes(), PASS).is_ok());
}

/// One DER element.
fn tlv(tag: u8, parts: &[&[u8]]) -> Vec<u8> {
    let v = parts.concat();
    let mut o = vec![tag];
    if v.len() < 0x80 {
        o.push(v.len() as u8);
    } else {
        o.extend([0x82, (v.len() >> 8) as u8, v.len() as u8]);
    }
    o.extend(v);
    o
}

fn int(v: u64) -> Vec<u8> {
    let mut b = v.to_be_bytes().to_vec();
    b.insert(0, 0);
    while b.len() > 1 && b[0] == 0 && b[1] < 0x80 {
        b.remove(0);
    }
    tlv(2, &[&b])
}

const OID_PBES2: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x0d];
const OID_PBKDF2: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x0c];
const OID_SCRYPT: &[u8] = &[0x2b, 0x06, 0x01, 0x04, 0x01, 0xda, 0x47, 0x04, 0x0b];
const OID_AES256: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x2a];
const OID_HMAC_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x09];
const SALT: &[u8] = &[7; 16];

/// An `EncryptedPrivateKeyInfo` (PBES2) with the given KDF and cipher.
fn pbes2(kdf_oid: &[u8], kdf_params: &[&[u8]], cipher: &[u8], iv: &[u8]) -> String {
    let kdf = tlv(0x30, &[&tlv(6, &[kdf_oid]), &tlv(0x30, kdf_params)]);
    let enc = tlv(0x30, &[&tlv(6, &[cipher]), &tlv(4, &[iv])]);
    let alg = tlv(0x30, &[&tlv(6, &[OID_PBES2]), &tlv(0x30, &[&kdf, &enc])]);
    armor(&tlv(0x30, &[&alg, &tlv(4, &[&[0u8; 32]])]))
}

fn armor(der: &[u8]) -> String {
    format!("-----BEGIN ENCRYPTED PRIVATE KEY-----\n{}\n-----END ENCRYPTED PRIVATE KEY-----\n", base64::engine::general_purpose::STANDARD.encode(der))
}

fn refusal(pem: &str) -> String {
    let t = std::time::Instant::now();
    let e = open(pem.as_bytes(), PASS).expect_err("refused").to_string();
    assert!(t.elapsed() < std::time::Duration::from_secs(20), "{e} took {:?}", t.elapsed());
    e
}

/// The work a key file may ask for is bounded: a file is not a reason to hang at startup or to
/// run out of memory. The scrypt memory limit is OpenSSL's own (32 MiB); OpenSSL has none for
/// the PBKDF2 iterations (3.6-dev1 loads a 20,000,000-iteration key in 3.6 s) nor for scrypt's `p`.
#[test]
fn an_absurd_kdf_cost_is_refused() {
    let salt = tlv(4, &[SALT]);
    let prf = tlv(0x30, &[&tlv(6, &[OID_HMAC_SHA256]), &tlv(5, &[])]);
    let iter = |n: &[u8]| refusal(&pbes2(OID_PBKDF2, &[&salt, n, &prf], OID_AES256, &[0; 16]));
    assert_eq!(iter(&int(2048)), "wrong passphrase");
    for n in [10_000_001, 0xffff_ffff, u64::MAX] {
        assert_eq!(iter(&int(n)), format!("PBKDF2 iteration count {n} is over the limit of 10000000"));
    }
    // Wider than any integer Alcyon holds.
    assert!(iter(&tlv(2, &[&[0x7f; 40]])).contains("over the limit"));
    assert_eq!(iter(&int(0)), "malformed encrypted key (PBKDF2 parameters)");
    assert_eq!(iter(&tlv(2, &[&[0x80]])), "malformed encrypted key (PBKDF2 parameters)");
    assert_eq!(iter(&tlv(2, &[])), "malformed encrypted key (PBKDF2 parameters)");

    let cost = |n: u64, r: u64, p: u64| refusal(&pbes2(OID_SCRYPT, &[&salt, &int(n), &int(r), &int(p)], OID_AES256, &[0; 16]));
    assert_eq!(cost(16384, 8, 1), "wrong passphrase");
    for (n, r, p) in [(32768, 8, 1), (1 << 40, 8, 1), (1 << 63, 8, 1), (2, 1 << 20, 1), (2, 8, 1 << 20), (2, u64::MAX, u64::MAX), (16384, 8, 1024)] {
        assert_eq!(cost(n, r, p), format!("scrypt cost N={n} r={r} p={p} is over the limit"));
    }
    for (n, r, p) in [(0, 8, 1), (1, 8, 1), (1000, 8, 1), (2, 0, 1), (2, 8, 0)] {
        assert_eq!(cost(n, r, p), "malformed encrypted key (scrypt parameters)", "N={n} r={r} p={p}");
    }
}

#[test]
fn pbes2_parameters_that_cannot_be_used_are_errors() {
    let salt = tlv(4, &[SALT]);
    let it = int(1);
    let hmac = |oid: &[u8]| tlv(0x30, &[&tlv(6, &[oid]), &tlv(5, &[])]);
    let sha256 = hmac(OID_HMAC_SHA256);
    let ok: &[&[u8]] = &[&salt, &it, &sha256];
    let aes = |params: &[&[u8]]| refusal(&pbes2(OID_PBKDF2, params, OID_AES256, &[0; 16]));
    // The optional fields: the PRF defaults to HMAC-SHA1, a stated key length must be the cipher's.
    assert_eq!(aes(&[&salt, &it]), "wrong passphrase");
    assert_eq!(aes(&[&salt, &it, &int(32), &sha256]), "wrong passphrase");
    assert_eq!(aes(&[&salt, &it, &int(16), &sha256]), "malformed encrypted key (key length)");
    // hmacWithSHA1 written out; `openssl` leaves the default away.
    assert_eq!(aes(&[&salt, &it, &hmac(&[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x07])]), "wrong passphrase");
    assert_eq!(aes(&[&salt]), "malformed encrypted key (PBKDF2 parameters)");
    assert_eq!(aes(&[&it, &it]), "malformed encrypted key (PBKDF2 parameters)");
    // HMAC-MD5 (1.2.840.113549.2.5), then a PRF that is not an algorithm.
    assert_eq!(aes(&[&salt, &it, &hmac(&[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x05])]), "unsupported scheme 1.2.840.113549.2.5");
    assert_eq!(aes(&[&salt, &it, &tlv(0x30, &[])]), "malformed encrypted key (algorithm identifier)");
    let scrypt = |params: &[&[u8]]| refusal(&pbes2(OID_SCRYPT, params, OID_AES256, &[0; 16]));
    assert_eq!(scrypt(&[&salt, &int(2), &int(8), &int(1), &int(32)]), "wrong passphrase");
    assert_eq!(scrypt(&[&salt, &int(2), &int(8), &int(1), &int(24)]), "malformed encrypted key (key length)");
    assert_eq!(scrypt(&[&salt, &int(2), &int(8)]), "malformed encrypted key (scrypt parameters)");
    // A KDF that is neither, RC2-CBC, and an IV of the wrong length.
    assert_eq!(refusal(&pbes2(&[0x2a, 0x03], ok, OID_AES256, &[0; 16])), "unsupported scheme 1.2.3");
    assert_eq!(refusal(&pbes2(OID_PBKDF2, ok, &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x03, 0x02], &[0; 8])), "unsupported scheme RC2-CBC");
    assert_eq!(refusal(&pbes2(OID_PBKDF2, ok, OID_AES256, &[0; 8])), "malformed encrypted key (IV)");
    // An OID that does not end, one arc too wide, and an empty one.
    for oid in [&[0x2a, 0x86][..], &[0x2a, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f], &[]] {
        assert_eq!(refusal(&pbes2(oid, ok, OID_AES256, &[0; 16])), "malformed encrypted key (algorithm identifier)");
    }
    // Not the structure at all.
    for der in [&[][..], &[0x30, 0], &[0x30, 2, 0x30, 0], &[0x05, 0], &[0xff; 9]] {
        assert!(refusal(&armor(der)).starts_with("malformed encrypted key ("));
    }
    // PBES2 with nothing in it.
    let alg = tlv(0x30, &[&tlv(6, &[OID_PBES2]), &tlv(0x30, &[])]);
    assert_eq!(refusal(&armor(&tlv(0x30, &[&alg, &tlv(4, &[&[0; 32]])]))), "malformed encrypted key (algorithm identifier)");
}

/// What a caller may print never holds the passphrase or the key.
#[test]
fn errors_do_not_name_the_passphrase() {
    let dir = keys();
    let pem = pkcs8(dir.path(), "ec", "-v2 aes-256-cbc");
    let e = open(&pem, b"hunter2-not-it").expect_err("wrong");
    assert!(!format!("{e} {e:?}").contains("hunter2"), "{e:?}");
}

/// `f` at a fixed depth, between painting the stack below it and copying it out.
#[cfg(target_arch = "x86_64")]
#[inline(never)]
fn probed<T>(snap: &mut [u8], f: impl Fn() -> T) -> T {
    let painted = alcyon_alloc::stack_probe::paint_below(snap.len(), 0xa5);
    let r = f();
    alcyon_alloc::stack_probe::copy_below(snap, painted);
    r
}

/// Leaves a copy of `key` in its own frame.
#[cfg(target_arch = "x86_64")]
#[inline(never)]
fn leave_on_the_stack(key: &[u8; 32]) {
    let copy = *key;
    std::hint::black_box(&copy);
}

/// Neither the derived key nor the passphrase, as it is or in an HMAC pad, is left on the stack,
/// whether the passphrase opens the key or not and whatever `tune.alcyon.ssl-zero-buffers` says.
/// The control is a copy of the key left there on purpose: an optimised derivation may leave none.
#[cfg(target_arch = "x86_64")]
#[test]
fn nothing_secret_is_left_on_the_stack() {
    use md5::{Digest, Md5};
    const GOOD: &str = "a-passphrase-long-enough-to-search-for";
    /// The derived key of the passphrase, made by hand.
    type Derive<'a> = Box<dyn Fn(&str) -> [u8; 32] + 'a>;
    let run = || {
        alcyon_alloc::stack_probe::set_thread_ssl_zero_buffers(false);
        let dir = keys();
        let d = dir.path();
        let legacy = openssl(d, &format!("rsa -in rsa.key -aes256 -traditional -passout pass:{GOOD}"));
        let text = String::from_utf8(legacy.clone()).expect("utf8");
        let iv = text.lines().find_map(|l| l.strip_prefix("DEK-Info: AES-256-CBC,")).expect("IV");
        let md5_salt: Vec<u8> = (0..8).map(|i| u8::from_str_radix(&iv[2 * i..2 * i + 2], 16).expect("hex")).collect();
        let p8 = |opts: &str| openssl(d, &format!("pkcs8 -topk8 -in rsa.key -passout pass:{GOOD} -v2 aes-256-cbc {opts}"));
        let (pbkdf2, scrypt) = (p8("-iter 10"), p8("-scrypt"));
        // The salt is the first OCTET STRING of 16 bytes (or of 8, from an older `openssl`).
        let salt = |pem: &[u8]| {
            let text = String::from_utf8(pem.to_vec()).expect("utf8");
            let b64: String = text.lines().filter(|l| !l.starts_with('-')).collect();
            let der = base64::engine::general_purpose::STANDARD.decode(b64).expect("base64");
            let at = der.windows(2).position(|w| w == [4, 16] || w == [4, 8]).expect("salt");
            der[at + 2..at + 2 + usize::from(der[at + 1])].to_vec()
        };
        let (pbkdf2_salt, scrypt_salt) = (salt(&pbkdf2), salt(&scrypt));
        let cases: [(&[u8], Derive); 3] = [
            (&legacy, Box::new(|pass| {
                let one = Md5::digest([pass.as_bytes(), &md5_salt].concat());
                let two = Md5::digest([&one[..], pass.as_bytes(), &md5_salt].concat());
                [&one[..], &two[..]].concat().try_into().expect("32")
            })),
            (&pbkdf2, Box::new(|pass| {
                let mut k = [0; 32];
                pbkdf2::pbkdf2_hmac::<sha2::Sha256>(pass.as_bytes(), &pbkdf2_salt, 10, &mut k);
                k
            })),
            (&scrypt, Box::new(|pass| {
                let mut k = [0; 32];
                scrypt::scrypt(pass.as_bytes(), &scrypt_salt, &scrypt::Params::new(14, 8, 1).expect("params"), &mut k).expect("scrypt");
                k
            })),
        ];
        let mut snap = vec![0u8; 1024 * 1024];
        for (n, (pem, derive)) in cases.iter().enumerate() {
            let key = encrypted(pem);
            for pass in [GOOD, "another-passphrase-that-opens-nothing"] {
                let derived = derive(pass);
                probed(&mut snap, || leave_on_the_stack(&derived));
                let pad: Vec<u8> = pass.bytes().map(|b| b ^ 0x36).collect();
                let has = |snap: &[u8], secret: &[u8]| snap.windows(16).any(|w| w == &secret[..16]);
                assert!(has(&snap, &derived), "case {n}: the probe does not see the key");
                assert_eq!(probed(&mut snap, || decrypt(&key, pass.as_bytes()).is_ok()), pass == GOOD, "case {n}");
                for (what, secret) in [("the derived key", &derived[..]), ("its second half", &derived[16..]), ("the passphrase", pass.as_bytes()), ("the HMAC pad", &pad)] {
                    assert!(!has(&snap, secret), "case {n}: {what} is on the stack");
                }
            }
        }
    };
    std::thread::Builder::new().stack_size(8 << 20).spawn(run).expect("thread").join().expect("run");
}
