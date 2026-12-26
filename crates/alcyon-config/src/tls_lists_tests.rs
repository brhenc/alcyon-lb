// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

use super::*;

/// 440 cipher strings, fixed and random, each with what OpenSSL 4.0.4 makes of it: the letters
/// of Alcyon's suites, `a` to `f` as in `TLS12`, in the order `openssl ciphers -s -tls1_2 --` lists
/// them. None: OpenSSL refuses the string, or none of them is in its list.
#[test]
fn cipher_strings_choose_what_openssl_chooses() {
    let mut chosen = 0;
    for line in include_str!("tls_lists_openssl.tsv").lines() {
        let (text, want) = line.split_once('\t').expect("a tab");
        let got: String = ciphers(text).map_or(String::new(), |c| {
            c.chosen.iter().map(|id| char::from(b'a' + TLS12.iter().position(|s| s.0 == *id).unwrap() as u8)).collect()
        });
        assert_eq!(got, want, "'{text}'");
        chosen += usize::from(!got.is_empty());
    }
    assert!(chosen > 200, "{chosen}");
}

#[test]
fn what_is_missing_is_named() {
    let c = ciphers("ECDHE+AESGCM:DHE+AESGCM:foo:foo:!bar:!aNULL").unwrap();
    assert_eq!(c.chosen, [0xc02c, 0xc030, 0xc02b, 0xc02f]);
    assert_eq!(c.missing, ["DHE+AESGCM", "foo", "bar"]);
    assert_eq!(c.warning("ciphers").unwrap(), "'ciphers': Alcyon does not have 'DHE+AESGCM', 'foo', 'bar', the rest of the list is used.");
    assert_eq!(ciphers("DEFAULTfoo").unwrap().missing, ["foo"]);
    assert_eq!(ciphers("DEFAULT@SECLEVEL=1").unwrap().missing, [""; 0]);
    assert_eq!(ciphers("HIGH:!aNULL").unwrap().warning("ciphers"), None);
}

#[test]
fn a_string_whose_effect_alcyon_cannot_give_is_refused() {
    for (text, why) in [
        ("ALL:@SECLEVEL=3", "unable to set SSL cipher list to 'ALL:@SECLEVEL=3' (Alcyon does not enforce '@SECLEVEL=3', only levels 0 to 2, which it always meets)"),
        ("SUITEB128", "unable to set SSL cipher list to 'SUITEB128' (Alcyon does not implement 'SUITEB128')"),
        ("PROFILE=SYSTEM", "unable to set SSL cipher list to 'PROFILE=SYSTEM' (Alcyon does not implement 'PROFILE=SYSTEM')"),
        ("AES128-SHA", "unable to set SSL cipher list to 'AES128-SHA' (Alcyon has none of these suites)"),
        ("!ALL", "unable to set SSL cipher list to '!ALL'"),
    ] {
        assert_eq!(ciphers(text).unwrap_err(), why);
    }
}

#[test]
fn ciphersuites_keep_the_order_of_the_list() {
    let c = ciphersuites("tls_chacha20_poly1305_sha256::TLS_AES_128_CCM_SHA256: TLS_AES_128_GCM_SHA256:TLS_AES_128_GCM_SHA256").unwrap();
    assert_eq!((c.chosen, c.missing), (vec![0x1303, 0x1301], vec!["TLS_AES_128_CCM_SHA256".to_string()]));
    assert_eq!(ciphersuites("TLS_AES_256_GCM_SHA384").unwrap().chosen, [0x1302]);
    assert_eq!(ciphersuites(":").unwrap_err(), "unable to set TLS 1.3 cipher suites to ':'");
    assert_eq!(ciphersuites("FOO").unwrap_err(), "unable to set TLS 1.3 cipher suites to 'FOO' (Alcyon has none of these suites)");
}

#[test]
fn groups_are_named_and_kept_in_order() {
    let c = groups("P-521:p-384:?foo: prime256v1:X25519:secp256r1:x25519mlkem768").unwrap();
    assert_eq!((c.chosen, c.missing), (vec!["secp384r1", "secp256r1", "x25519"], vec!["P-521".to_string(), "x25519mlkem768".to_string()]));
    for bad in ["X25519:foo", "", "X25519:", ":", "X25519,P-256", "?"] {
        assert_eq!(groups(bad), Err(String::new()), "'{bad}'");
    }
    for bad in ["X25519/P-256", "*X25519", "P-256:-X25519", "DEFAULT"] {
        assert!(groups(bad).unwrap_err().contains("takes group names only"), "'{bad}'");
    }
    for none in ["P-521", "SecP256r1MLKEM768", "?foo"] {
        assert_eq!(groups(none).unwrap_err(), " (Alcyon has none of these groups)", "'{none}'");
    }
}
