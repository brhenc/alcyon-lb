// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
// curve2name converter: translation table, case-insensitivity, aliases and
// load-time argument validation (iana/ansi/nist).

use alcyon_sample::argspec::check_typed_expr;
use alcyon_sample::registry::{check_converter_args, Registry};
use alcyon_sample::sample::Sample;

fn eval(input: Sample, format: &str) -> Option<Sample> {
    let reg = Registry::new();
    let conv = reg.get_converter("curve2name").expect("curve2name registered");
    (conv.func)(input, &[format.to_string()])
}

#[test]
fn string_input_translates_across_formats() {
    // V1: ANSI input -> all three formats
    assert_eq!(eval(Sample::Str("prime256v1".into()), "iana"), Some(Sample::Str("secp256r1".into())));
    assert_eq!(eval(Sample::Str("prime256v1".into()), "ansi"), Some(Sample::Str("prime256v1".into())));
    assert_eq!(eval(Sample::Str("prime256v1".into()), "nist"), Some(Sample::Str("P-256".into())));
    // V2: case-insensitive NIST input
    assert_eq!(eval(Sample::Str("p-192".into()), "iana"), Some(Sample::Str("secp192r1".into())));
    assert_eq!(eval(Sample::Str("p-192".into()), "ansi"), Some(Sample::Str("prime192v1".into())));
    assert_eq!(eval(Sample::Str("p-192".into()), "nist"), Some(Sample::Str("P-192".into())));
    // V3: IANA input
    assert_eq!(eval(Sample::Str("secp384r1".into()), "iana"), Some(Sample::Str("secp384r1".into())));
    assert_eq!(eval(Sample::Str("secp384r1".into()), "nist"), Some(Sample::Str("P-384".into())));
    // V4: X25519 has no distinct ANSI/NIST name -> passthrough
    assert_eq!(eval(Sample::Str("X25519".into()), "iana"), Some(Sample::Str("x25519".into())));
    assert_eq!(eval(Sample::Str("X25519".into()), "ansi"), Some(Sample::Str("X25519".into())));
    assert_eq!(eval(Sample::Str("X25519".into()), "nist"), Some(Sample::Str("X25519".into())));
    // V5: alias ecdh_x448 -> IANA x448; no ANSI/NIST name -> passthrough
    assert_eq!(eval(Sample::Str("ecdh_x448".into()), "iana"), Some(Sample::Str("x448".into())));
    assert_eq!(eval(Sample::Str("ecdh_x448".into()), "ansi"), Some(Sample::Str("ecdh_x448".into())));
    // V6: post-quantum group name passes through
    assert_eq!(eval(Sample::Str("MLKEM768".into()), "iana"), Some(Sample::Str("MLKEM768".into())));
    assert_eq!(eval(Sample::Str("MLKEM768".into()), "ansi"), Some(Sample::Str("MLKEM768".into())));
    // V7: unknown string passes through unchanged
    assert_eq!(eval(Sample::Str("secp256r1-extra".into()), "iana"), Some(Sample::Str("secp256r1-extra".into())));
    assert_eq!(eval(Sample::Str("secp256r1-extra".into()), "nist"), Some(Sample::Str("secp256r1-extra".into())));
}

#[test]
fn integer_input_translates_by_group_id() {
    // V8: ID 23 -> secp256r1 / prime256v1 / P-256
    assert_eq!(eval(Sample::Sint(23), "iana"), Some(Sample::Str("secp256r1".into())));
    assert_eq!(eval(Sample::Sint(23), "ansi"), Some(Sample::Str("prime256v1".into())));
    assert_eq!(eval(Sample::Sint(23), "nist"), Some(Sample::Str("P-256".into())));
    // V9: ID 29 -> x25519 (IANA only); ANSI/NIST return the decimal string
    assert_eq!(eval(Sample::Sint(29), "iana"), Some(Sample::Str("x25519".into())));
    assert_eq!(eval(Sample::Sint(29), "ansi"), Some(Sample::Str("29".into())));
    assert_eq!(eval(Sample::Sint(29), "nist"), Some(Sample::Str("29".into())));
    // V10: unknown / out-of-range IDs pass through as decimal strings
    assert_eq!(eval(Sample::Sint(65535), "iana"), Some(Sample::Str("65535".into())));
    assert_eq!(eval(Sample::Sint(65535), "nist"), Some(Sample::Str("65535".into())));
    assert_eq!(eval(Sample::Sint(-1), "iana"), Some(Sample::Str("-1".into())));
    assert_eq!(eval(Sample::Sint(4294967319), "iana"), Some(Sample::Str("4294967319".into())));
}

#[test]
fn refused_input_types_return_none() {
    assert_eq!(eval(Sample::Bool(true), "iana"), None);
    assert_eq!(eval(Sample::Bin(vec![1, 2, 3]), "iana"), None);
}

#[test]
fn format_argument_is_case_insensitive() {
    assert_eq!(eval(Sample::Str("prime256v1".into()), "IANA"), Some(Sample::Str("secp256r1".into())));
    assert_eq!(eval(Sample::Str("prime256v1".into()), "NiSt"), Some(Sample::Str("P-256".into())));
    assert_eq!(eval(Sample::Str("prime256v1".into()), "ANSI"), Some(Sample::Str("prime256v1".into())));
}

#[test]
fn load_time_validation() {
    // L1: missing argument refused
    let err = check_typed_expr("str(prime256v1),curve2name", false).expect_err("must refuse");
    assert!(err.contains("invalid args in converter 'curve2name' : expected 'iana', 'ansi' or 'nist'."), "{err}");
    // L2: bogus argument refused
    let err = check_typed_expr("str(prime256v1),curve2name(BOGUS)", false).expect_err("must refuse");
    assert!(err.contains("invalid args in converter 'curve2name' : expected 'iana', 'ansi' or 'nist'."), "{err}");
    // L3: valid argument accepted
    assert!(check_typed_expr("str(prime256v1),curve2name(IANA)", false).is_ok());

    // The direct converter-arg check has no curve2name arm (the validator lives in
    // argspec.rs); both forms pass it, and the load-time check is what refuses.
    assert!(check_converter_args("curve2name", &["iana".to_string()]).is_none());
}
