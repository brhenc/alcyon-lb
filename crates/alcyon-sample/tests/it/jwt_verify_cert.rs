// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! T-jwt_verify_cert: `jwt_verify_cert(<alg>,<cert>)` — verify a JWS against a certificate.
//!
//! Measured on HAProxy 3.5-dev11 (2026-12-12), `/var/tmp/qwen-next-eval/oracle/haproxy`:
//!
//! * V0: `http-request set-header X-Foo %[src,jwt_verify_cert(ES256,c2VjcmV0)]` — `-c` rc=0
//! * A1: `http-request deny unless { var(txn.bearer),jwt_verify_cert(txn.jwt_alg,"<path>") 1 }` — `-c` rc=0
//! * A2: a valid ES256 token — the converter returns 1
//! * A3: the same token with one signature byte changed — the converter returns 0
//! * A4: an HS256 (HMAC) token — the converter returns -3
//! * A5: a malformed token — the converter returns -3
//! * A6: `jwt_verify_cert(ES256)` with the certificate argument missing — `-c` rc=1,
//!   `invalid arg 2 in converter 'jwt_verify_cert' : missing arguments (got 1/2), type 'string' expected.`
//!
//! The certificate and the tokens are public data (a self-signed P-256 certificate and the
//! tokens it signed); the private key is never committed.

use alcyon_sample::argspec::check_typed_expr;
use alcyon_sample::{Registry, Sample, SampleContext};

/// A self-signed P-256 certificate (public data).
const CERT: &str = "-----BEGIN CERTIFICATE-----\nMIIBLTCB1KADAgECAgEBMAoGCCqGSM49BAMCMA8xDTALBgNVBAMMBHRlc3QwHhcN\nMjYxMjE1MTIyNjMzWhcNMjcxMjE1MTIyNjMzWjAPMQ0wCwYDVQQDDAR0ZXN0MFkw\nEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEZibU1WYmWzyivOAAeL8t6MbYkz8v1PAn\nveMWcdg0dcevMrbM9e/RxWGuM3At35Azv1f7xGBW4JBgTvJVpyfRbqMhMB8wDAYD\nVR0TAQH/BAIwADAPBgNVHREECDAGggR0ZXN0MAoGCCqGSM49BAMCA0gAMEUCIC8v\njBsXyHPzX7zKT5NyqZAwIel0OkS6v4qhVSf/0oL6AiEA2kWcfjgnd3AGyYKpQ6mj\nc4u8XCbJ+PT5RierFlqSW4o=\n-----END CERTIFICATE-----\n";

/// A token signed with ES256 by the certificate's key (public data).
const TOKEN: &str = "eyJhbGciOiJFUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJhIn0.qPWJEua89ycsRILNiki_mdRMCNYZOm-pMjoe2ojTNTGKshIyMty5eDE8XzJBFOlOf9RfRU_Vlt21E7RVlQXBcA";

/// The same token with one signature byte changed.
const TOKEN_BAD: &str = "eyJhbGciOiJFUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJhIn0.V_WJEua89ycsRILNiki_mdRMCNYZOm-pMjoe2ojTNTGKshIyMty5eDE8XzJBFOlOf9RfRU_Vlt21E7RVlQXBcA";

/// An HS256 (HMAC) token.
const TOKEN_HS256: &str = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJiIn0.6Y6Mcb3Ibe9ucUAWiU1xp_1i28pyA-NRwEMiDGg1ZYc";

fn cert_path() -> std::path::PathBuf {
    // Written once per process: the tests run in parallel, and a concurrent truncate+write
    // would be read mid-write by another test's converter.
    static PATH: std::sync::OnceLock<std::path::PathBuf> = std::sync::OnceLock::new();
    PATH.get_or_init(|| {
        let dir = std::env::temp_dir().join(format!("jwt_verify_cert_test_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("cert.pem");
        let tmp = dir.join("cert.pem.tmp");
        std::fs::write(&tmp, CERT).unwrap();
        std::fs::rename(&tmp, &path).unwrap();
        path
    }).clone()
}

fn eval_token(token: &str, cert: &str) -> Option<Sample> {
    eval_token_with_alg(token, cert, "ES256")
}

fn eval_token_with_alg(token: &str, cert: &str, alg: &str) -> Option<Sample> {
    let reg = Registry::new();
    let ctx = SampleContext::default();
    let cert_arg = cert.to_string();
    reg.eval(
        "str",
        &[token.to_string()],
        &[("jwt_verify_cert", vec![alg.to_string(), cert_arg])],
        &ctx,
    )
}

#[test]
fn v0_load_is_accepted() {
    // V0: the converter is registered, so the load check passes a literal <alg> and a
    // (non-file) <cert> argument, as the oracle does.
    let registry = Registry::new();
    assert!(registry.has_converter("jwt_verify_cert"));
    assert_eq!(check_typed_expr("str(a),jwt_verify_cert(ES256,c2VjcmV0)", false), Ok(()));
}

#[test]
fn a2_valid_es256_token_is_one() {
    let cert = cert_path();
    let cert = cert.to_str().unwrap().to_string();
    assert_eq!(eval_token(TOKEN, &cert), Some(Sample::Sint(1)));
}

#[test]
fn a3_tampered_token_is_zero() {
    let cert = cert_path();
    let cert = cert.to_str().unwrap().to_string();
    assert_eq!(eval_token(TOKEN_BAD, &cert), Some(Sample::Sint(0)));
}

#[test]
fn a4_hmac_token_is_minus_three() {
    let cert = cert_path();
    let cert = cert.to_str().unwrap().to_string();
    assert_eq!(eval_token(TOKEN_HS256, &cert), Some(Sample::Sint(-3)));
}

#[test]
fn a5_malformed_token_is_minus_three() {
    let cert = cert_path();
    let cert = cert.to_str().unwrap().to_string();
    assert_eq!(eval_token("abc", &cert), Some(Sample::Sint(-3)));
}

// --- T-jwt_verify_cert: the variable algorithm, the malformed paths and the load-time
// checks, all measured on the oracle.

use alcyon_sample::registry::set_current_vars;
use std::collections::HashMap;

fn cert_path_str() -> String {
    cert_path().to_str().unwrap().to_string()
}

fn eval_with_vars(token: &str, alg: &str, cert: &str, vars: HashMap<String, String>) -> Option<Sample> {
    set_current_vars(vars);
    let reg = Registry::new();
    let ctx = SampleContext::default();
    reg.eval(
        "str",
        &[token.to_string()],
        &[("jwt_verify_cert", vec![alg.to_string(), cert.to_string()])],
        &ctx,
    )
}

#[test]
fn var_alg_es256_is_one() {
    let mut vars = HashMap::new();
    vars.insert("txn.jwt_alg".to_string(), "ES256".to_string());
    assert_eq!(eval_with_vars(TOKEN, "txn.jwt_alg", &cert_path_str(), vars), Some(Sample::Sint(1)));
}

#[test]
fn var_alg_none_is_minus_two() {
    let mut vars = HashMap::new();
    vars.insert("txn.jwt_alg".to_string(), "none".to_string());
    assert_eq!(eval_with_vars(TOKEN, "txn.jwt_alg", &cert_path_str(), vars), Some(Sample::Sint(-2)));
}

#[test]
fn var_alg_hs256_is_minus_two() {
    let mut vars = HashMap::new();
    vars.insert("txn.jwt_alg".to_string(), "HS256".to_string());
    assert_eq!(eval_with_vars(TOKEN, "txn.jwt_alg", &cert_path_str(), vars), Some(Sample::Sint(-2)));
}

#[test]
fn var_alg_unknown_is_minus_one() {
    let mut vars = HashMap::new();
    vars.insert("txn.jwt_alg".to_string(), "XX999".to_string());
    assert_eq!(eval_with_vars(TOKEN, "txn.jwt_alg", &cert_path_str(), vars), Some(Sample::Sint(-1)));
}

#[test]
fn var_alg_unset_gives_no_sample() {
    assert_eq!(eval_with_vars(TOKEN, "txn.jwt_alg", &cert_path_str(), HashMap::new()), None);
}

#[test]
fn bad_base64_signature_is_minus_three() {
    let cert = cert_path_str();
    assert_eq!(eval_token("eyJ.eyJ.!!!", &cert), Some(Sample::Sint(-3)));
}

#[test]
fn missing_certificate_is_minus_five() {
    let missing = std::env::temp_dir().join(format!("jwt_verify_cert_absent_{}", std::process::id()));
    let missing = missing.to_str().unwrap().to_string();
    assert_eq!(eval_token(TOKEN, &missing), Some(Sample::Sint(-5)));
}

#[test]
fn es384_length_mismatch_is_minus_three() {
    let cert = cert_path_str();
    let reg = Registry::new();
    let ctx = SampleContext::default();
    assert_eq!(
        reg.eval("str", &[TOKEN.to_string()], &[("jwt_verify_cert", vec!["ES384".to_string(), cert])], &ctx),
        Some(Sample::Sint(-3))
    );
}

#[test]
fn rs256_token_is_zero_not_minus_three() {
    let cert = cert_path_str();
    let reg = Registry::new();
    let ctx = SampleContext::default();
    assert_eq!(
        reg.eval("str", &[TOKEN.to_string()], &[("jwt_verify_cert", vec!["RS256".to_string(), cert])], &ctx),
        Some(Sample::Sint(0))
    );
}

#[test]
fn hmac_literal_is_refused_at_load() {
    let err = check_typed_expr("str(a),jwt_verify_cert(HS256,c2VjcmV0)", false).unwrap_err();
    assert!(err.contains("HMAC-signed tokens can't be processed by this converter"), "{err}");
}

#[test]
fn es512_literal_is_refused_at_load() {
    let err = check_typed_expr("str(a),jwt_verify_cert(ES512,c2VjcmV0)", false).unwrap_err();
    assert!(err.contains("ES512 is not implemented by Alcyon"), "{err}");
}

#[test]
fn unknown_literal_is_refused_at_load() {
    let err = check_typed_expr("str(a),jwt_verify_cert(XX999,c2VjcmV0)", false).unwrap_err();
    assert!(err.contains("unknown JWT algorithm: XX999"), "{err}");
}

#[test]
fn variable_certificate_is_refused_at_load() {
    let err = check_typed_expr("str(a),jwt_verify_cert(ES256,txn.cert)", false).unwrap_err();
    assert!(err.contains("certificate argument must be a literal path"), "{err}");
}


// --- T-jwt_verify_cert: the compiled path (T574), which is what a parsed expression takes.

use alcyon_sample::Expr;

#[test]
fn the_compiled_path_verifies_a_token() {
    let cert = cert_path();
    let cert = cert.to_str().unwrap().to_string();
    let reg = Registry::new();
    let ctx = SampleContext::default();
    let e = Expr::parse(&format!("str({TOKEN}),jwt_verify_cert(ES256,{cert})")).unwrap();
    assert_eq!(e.eval_sample(&reg, &ctx), Some(Sample::Sint(1)));
    let e = Expr::parse(&format!("str({TOKEN_BAD}),jwt_verify_cert(ES256,{cert})")).unwrap();
    assert_eq!(e.eval_sample(&reg, &ctx), Some(Sample::Sint(0)));
}

#[test]
fn the_compiled_path_refuses_a_missing_certificate_at_eval_time() {
    // The compiled path loads the certificate once at compile time; a missing file gives a
    // state with no key, and the converter then returns -5 at eval time (the oracle does the
    // same at runtime).
    let reg = Registry::new();
    let ctx = SampleContext::default();
    let e = Expr::parse(&format!("str({TOKEN}),jwt_verify_cert(ES256,/tmp/jwt_verify_cert_no_such_cert.pem)")).unwrap();
    assert_eq!(e.eval_sample(&reg, &ctx), Some(Sample::Sint(-5)));
}

fn cert_path_for(name: &str, pem: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("jwt_verify_cert_test_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join(format!("cert_{name}.pem"));
    let tmp = dir.join(format!("cert_{name}.pem.tmp"));
    std::fs::write(&tmp, pem).unwrap();
    std::fs::rename(&tmp, &path).unwrap();
    path
}

const CERT_RS384: &str = "-----BEGIN CERTIFICATE-----\nMIICtjCCAZ6gAwIBAgIUbhsxMN32RusnqiEDezdr5GEM9bMwDQYJKoZIhvcNAQEL\nBQAwFTETMBEGA1UEAwwKdGVzdC1SUzM4NDAeFw0yNjEyMTQxNzUyMzlaFw0yNzEy\nMTUxNzUyMzlaMBUxEzARBgNVBAMMCnRlc3QtUlMzODQwggEiMA0GCSqGSIb3DQEB\nAQUAA4IBDwAwggEKAoIBAQCyE0Betw1JSWFk2hO7W73XNRAzlkPhJQ5fXnatfT7R\nwYmWrRe9JVnmScBmTfbRJrJ1XiHaMrkr+wjfalUnHQ0DLWD0Yu7DNZCmwjf1Cz1r\nQ7NXw0Ad1Ltnh4N25X6YQcreQaPGyvzpYwnb1UY+jcSZ/ENvMFrtO+VJDaEQiB9p\nWD/adru+yaNHzAr4cplwsDKlR4sOhQnhR7fMMvUJPGMo3rTqscaDVINcyTzWZhAq\nJbyGzc1vrnWs7bMA9lUuiaYwwXGwhxfYSCkY8eNL2qxdz14hhPQgD9pkwPyoLq0p\nUqHYor6h8vBKU2Wwt4aK52Lwyl0wBkU8EV8HdX/wuBRDAgMBAAEwDQYJKoZIhvcN\nAQELBQADggEBAINFpNObGJjA6zfWwRlvWy5ICwLnfPhWMHqC0jP1pqKzO3RnJiWs\neEsL0UprtcBBjHkVnpyDEvyfUsC+jmqYv8i4GSYnZxm7+fW2V2tbIMyAEAAAyoKz\nel10DH+vhDFKEDYqUgZ2HjaFDspcc4LzYsHVJKGAi/7aT5wSBJGD78JaEbbWxx+0\nsWDaBAnwYGF2JJ9ZpCJnCtHaowWMGll/sPJiGgB88sbrXSDUBmVfiAhNN00A05Vf\ntovNJfqEXqovbiqgiRequFp5bzIGGfIURYcpNpRe1KQ3yf9/HXrt6tDNEd+07CpG\nKriTSQroRy1tezt/eGK5GRq5RzecMJKJvGc=\n-----END CERTIFICATE-----";
const TOKEN_RS384: &str = "eyJhbGciOiJSUzM4NCIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ0In0.e6PNGpG84Kpsj5WB1bWFHI_gcA5GmVRE8-ISeC1C8LhdFsnDHumtHzxQ4ETA46QFEVosHVP1_tmbRjfT3XcTsosYa9iJPohEGZuu-xteV9KRnk0d_A5ure1avQ7c9ywvsrxZvfhxI3-CArmSiwWcHDGjf5pRTXY8j1xEZTdtBeUjjrCBa3CXeVPZPyy9DP1UYjDdLsm0gV4Mw4XQdBgnpvJf_fz9soQ3hS1bpXAA5_c6_mOYn_cWMdxdj4Zakj2vsRAGICH85apl58SXkCY5J-BsbiXZExNCjrGDVghOSA5jIbLcBpMIsC_MA9LUkX6BB2I8f3CY4zht3HJKPnclbw";

#[test]
fn rs384_token_is_one() {
    let path = cert_path_for("rs384", CERT_RS384);
    let cert = path.to_str().unwrap().to_string();
    let reg = Registry::new();
    let ctx = SampleContext::default();
    assert_eq!(
        reg.eval(
            "str",
            &[TOKEN_RS384.to_string()],
            &[("jwt_verify_cert", vec!["RS384".to_string(), cert])],
            &ctx,
        ),
        Some(Sample::Sint(1))
    );
}
const CERT_RS512: &str = "-----BEGIN CERTIFICATE-----\nMIICtjCCAZ6gAwIBAgIUYar4rFLAF6xpxKysmAP5dsvikpkwDQYJKoZIhvcNAQEL\nBQAwFTETMBEGA1UEAwwKdGVzdC1SUzUxMjAeFw0yNjEyMTQxNzUyMzlaFw0yNzEy\nMTUxNzUyMzlaMBUxEzARBgNVBAMMCnRlc3QtUlM1MTIwggEiMA0GCSqGSIb3DQEB\nAQUAA4IBDwAwggEKAoIBAQDF4oaENqIkCBp9q8ZI8P34TgVGfiB+Ce3qj/kMbTEl\nSplQAgjBVHecD0OEtsOqfJh73oqEDWOuaz5mSDM8eVhbJbR3q64QklkEbPg/K+/g\nwVrrs3nXtGy2yK9sD0aL11hkNf3EF6APyYs0dcQEdHI7OH2w/MeA17hWzOdMGkoF\nL3I/eEW41Upm9cjjPYS9kR4cgEMcXT6vpr3ulsbHstZa9yFyKrCCrsfXmV0KhpZp\nlw89fx+9QVxcmHZVA46frIx8OVxKIhl1adN7/QtqpAfkv+221/ITGIaq0UxkhcYw\nbKEB10b28zxqnLLy7oRXmdcs6H04ubbz1pR/TuA3KqYFAgMBAAEwDQYJKoZIhvcN\nAQELBQADggEBALM2gvxyIVZb+M68wtZHM81lcvMeKsuxGuFP+KUbXa4WL6xpJ3SL\nF/oaK5WoxfuKuU49XEBj/ZXbxP87Z+7K7ldAtkqFaUag185jyTsQ+UnEPRSrYZj3\n1EcEL7A55KKnsC3vpqWTzjQMVtJVdMWprBsDlyD87H2wTgmD7bfA8SwAcBTf16pZ\nynULIVgVvFuaTKtrjhsbU+3WSrPiOSjVNc++fBENJq7VzirEBtsYtHdBrqJ9LpOr\nrF9JxhpDiQgcpLrBev6bWXGlyhZu7lx5xBsJsn52ZKXTYaRL1kWIzAZxZQGZrOq8\nnzhregJMgy0Bz9OFrPS3ixQO8wVdUxumz5c=\n-----END CERTIFICATE-----";
const TOKEN_RS512: &str = "eyJhbGciOiJSUzUxMiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ0In0.EAztUPdy3MXCFrX3TxAwCxg0ISK8r36msxCSMVsChCZuK3OpVc8gQFVKnNeLg-ELunfQc28y6IC-1Ar5s2Bu0Zink5n8xcWf9VbU3heYceMy_d-PRtfJJlpKJUGQAiAmVSyJbmURRUQ_DXDWP9zgAofaKSJW9P256BxUhI_k_5aa8DmITn7bYboJBs4rhkfux73ZJoPntWeJh7_Kt3FYFVPUGa3WdaeM-bx7DjFiM5yc_ary0rPj2wvXXeWqF9ozV5NzHiUIcWgJcVfpcpuDdTRBNaE-0cVozarcNxMvn9NlO-QGvAOez8YfWh7uJm3_LYmG_9vN1RDCWEv5c9j1cg";

#[test]
fn rs512_token_is_one() {
    let path = cert_path_for("rs512", CERT_RS512);
    let cert = path.to_str().unwrap().to_string();
    let reg = Registry::new();
    let ctx = SampleContext::default();
    assert_eq!(
        reg.eval(
            "str",
            &[TOKEN_RS512.to_string()],
            &[("jwt_verify_cert", vec!["RS512".to_string(), cert])],
            &ctx,
        ),
        Some(Sample::Sint(1))
    );
}
const CERT_PS384: &str = "-----BEGIN CERTIFICATE-----\nMIICtjCCAZ6gAwIBAgIUdHkK19KyE0WZodCShf9Mf31i+nwwDQYJKoZIhvcNAQEL\nBQAwFTETMBEGA1UEAwwKdGVzdC1QUzM4NDAeFw0yNjEyMTQxNzUyMzlaFw0yNzEy\nMTUxNzUyMzlaMBUxEzARBgNVBAMMCnRlc3QtUFMzODQwggEiMA0GCSqGSIb3DQEB\nAQUAA4IBDwAwggEKAoIBAQDmOZAhUosIWvgnuvKBH9f3Cwte9hdxG+/lUYJA8tpT\nIYDk0qMtCKNUpLMbvZ592JRFcLCNd3skhkC6D36emjy0/ZKJyrVONA+Gs8nRdx3Z\ng32xTI07ZCmWUBg8VIdOooWJG5WtSGNIWWP7a7cOdXIzCgEwxQcqHXmQts0hEejJ\nI/HYesj0c6z+CACSy7jfhBdndinChaQv7kES/9Wk+ZrMxBYCh6SngRYB6L7IGR/+\nE98hGF5o2XP9LlmnA+PFCuNmC+kw1fJGPncOMPcLLVNoqkpfz4W+R0gjTZPq8oz8\nNKWNLWvOU5jW0sxUfn5NEAhS/AqvZi96wxDfCCk/myODAgMBAAEwDQYJKoZIhvcN\nAQELBQADggEBAIiagbO/neIjB10yZFfa4UPaftWrCUw5K+jr1M2Lf4Jgp3XI5Cgl\nNnuAGaeBfAJ0cA0xFBiSfDys/BzlxxBF1TPtOLM4O9hXfQ43/nAlJXIPWTwaKMr+\n2ZvSU+LkmzXE7aThFbp3vVnDjmTZwpzPiCyTGPSZ9bbmwF+o9cFELpyJ/HdlsCv6\nQtUktaNS3Yu30Ss2XV4WIfyth1pnMV5FLOvVb8g2Wr3pFCeRzrOkl6U6NBy/VKfw\nK5DgAmhCFQPJImjwhWRLWZzSaEW8Hkykm5yaqfaXM9i/HeTbh1apZLByJr4e/8p/\nGfeLY8eebknEzZjZ2NA6V2dNHUVmjguYGjI=\n-----END CERTIFICATE-----";
const TOKEN_PS384: &str = "eyJhbGciOiJQUzM4NCIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ0In0.nRGdnFoFjht2VA41NAXvjEhDht2v11lio_6Y3l3lmb4-guYRiwVd7WjWMjRREGi1LQyEa0gEAuBLnGykQTsaH_WxmaPeaX1S_yLgWXdrNawwqdNa9IcptzeKv6zT0HAlEYHcAqAWkK_qxFPEOoBEJidyOOr8ehkht_DmIwkhamd68s6h-8mIb1GTuJIJJTRqkT6_GsHkxdn_gG6szFvMBSHf58gpL0WRBfqK37l4IdNZW3ZEb5Frra_HUWjVUaaO9OotWPMgl1IMDNJiJRsrxmLvVEoddEaZAloo6E3S2I0yyFWWbmJ9nPlPEh7IHy0m7JwgFAkA9NQ2k3yt_kjcXw";

#[test]
fn ps384_token_is_one() {
    let path = cert_path_for("ps384", CERT_PS384);
    let cert = path.to_str().unwrap().to_string();
    let reg = Registry::new();
    let ctx = SampleContext::default();
    assert_eq!(
        reg.eval(
            "str",
            &[TOKEN_PS384.to_string()],
            &[("jwt_verify_cert", vec!["PS384".to_string(), cert])],
            &ctx,
        ),
        Some(Sample::Sint(1))
    );
}
const CERT_PS512: &str = "-----BEGIN CERTIFICATE-----\nMIICtjCCAZ6gAwIBAgIUd6cEMvUBqS0djoAnPUnKL5nH7KQwDQYJKoZIhvcNAQEL\nBQAwFTETMBEGA1UEAwwKdGVzdC1QUzUxMjAeFw0yNjEyMTQxNzUyMzlaFw0yNzEy\nMTUxNzUyMzlaMBUxEzARBgNVBAMMCnRlc3QtUFM1MTIwggEiMA0GCSqGSIb3DQEB\nAQUAA4IBDwAwggEKAoIBAQDh/agggxAcefGzTai6BWpexTBkZ+wA6ufXUcOfx/hQ\nGmYQrqfIKFUJ+eamh/KxdcR/Ll75S6uygWr/O1qlN1hIY+/mHvurYT1PLR9BqFOk\nmfdCe7DiX5f3e1s+fdqJaTPoTNAhQmujcYxfgV/YWgBqP9G/lvXYBwmhhmrCfjmc\nHLcBucxuRR/Nproyg4kQH/QcE9oRgSuKQsZr3fTVC7/R1SqEkd96sQb8BkIoaIM8\nqLUsm6miZMxrHnm6mdUyyw/HiyL7AYpSrr/7K6GE4oecVSHhwH55Lcper84TtIgz\niZL7++ZbfcLGG/hlXqAhZTB9l46mHFYu2S6rl0jBNp3dAgMBAAEwDQYJKoZIhvcN\nAQELBQADggEBABM2mKUgdkvpU/0JrGlIvgWtapj3/Ttn8lr6cQLhxuRbO9GKnIhX\n4vGSFAn9yseFRh00T6KGZfS6nov+ZvUATf/TnwLKmomegvSY+f0GC7MBW9nC0PUF\ng+TtV/C6ItY6fSHGoU7SKYtGv0F07FUSOI74gjNPYiLDl0nqMvEl0djFSru521z8\nNmJNaZEs3o/C1+Y74/zQ2JA6lx9Xr59ACyIk4lnMukTngimOhjwAeLXv6ROzOctw\nNNz/WW7pxYsTU7IN78ykJpKREirTIgU/YsTGNir/ueAqTPyM1Rc7c7kRf/B5IC+Q\n39Jzxm3bHNnzCNjmJjPtVYfFHBxRpHNsJEc=\n-----END CERTIFICATE-----";
const TOKEN_PS512: &str = "eyJhbGciOiJQUzUxMiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ0In0.wGbKYOENG_hfDollGH_UrmMiNFL1NNHl7uKlFJstFDsU1PyGz0yWIHEz4n7DsHBz4pfwuM1LmZDTGD0C_1isIKoAplgnT8tVSuZdz0z-uBU0ijfqspXx-Gb4w4-BI0g2H5d37uh58ZfDRnMtEaSKsgfwcoRaL22iLNscNwSQvbew6IyduqS1GZl9IsL8YSXBuH4vypKX0hcVAAArUB8JE8jsI_WEaAn71AP6Ui5T2IUgOYGyXzuu_x_OuYX3PFRCmlwAk3pqufisVIcj__rj9J9PnwhOJEI2opzALPhm51Nt4NyxtCsSHbef_B8jex6_IW-AXpydKN05yYzxC_Yb9w";

#[test]
fn ps512_token_is_one() {
    let path = cert_path_for("ps512", CERT_PS512);
    let cert = path.to_str().unwrap().to_string();
    let reg = Registry::new();
    let ctx = SampleContext::default();
    assert_eq!(
        reg.eval(
            "str",
            &[TOKEN_PS512.to_string()],
            &[("jwt_verify_cert", vec!["PS512".to_string(), cert])],
            &ctx,
        ),
        Some(Sample::Sint(1))
    );
}

// --- T-jwt_verify_cert: the remaining algorithms and the malformed paths.

const HEX_ES384: &str = "308201563081dda003020102020101300a06082a8648ce3d040303300f310d300b06035504030c0474657374301e170d3236313231353133303531395a170d3236313231363133303531395a300f310d300b06035504030c04746573743076301006072a8648ce3d020106052b8104002203620004aee1da9d1136827664d37d27f64e9b5b7035c573019a5e4f08bc3a663bfa7590c642c5330567ca8a3e4c58489d79826ab88fb09dc38776d3c77b8d95414306b5dd93182c3780f18e36b80319905d4f7c81eb4b934e4312b630830306d97f02d3a30d300b30090603551d1304023000300a06082a8648ce3d0403030368003065023043690789071b06aa232fb16a76c2ca8783062131f49ebd7750844deb2002f2cc6dddf3974844e308877ee2e2a96667af0231009739e9c105db4bd575288016dd81e302e5d3e2f1d3c6c5d0d7e3d46361e2abaf5dff04d156766d9df085c2cf4ac9a5bc";

const CERT_ES384: &str = "-----BEGIN CERTIFICATE-----\nMIIBVjCB3aADAgECAgEBMAoGCCqGSM49BAMDMA8xDTALBgNVBAMMBHRlc3QwHhcN\nMjYxMjE1MTMwNTE5WhcNMjYxMjE2MTMwNTE5WjAPMQ0wCwYDVQQDDAR0ZXN0MHYw\nEAYHKoZIzj0CAQYFK4EEACIDYgAEruHanRE2gnZk030n9k6bW3A1xXMBml5PCLw6\nZjv6dZDGQsUzBWfKij5MWEideYJquI+wncOHdtPHe42VQUMGtd2TGCw3gPGONrgD\nGZBdT3yB60uTTkMStjCDAwbZfwLTow0wCzAJBgNVHRMEAjAAMAoGCCqGSM49BAMD\nA2gAMGUCMENpB4kHGwaqIy+xanbCyoeDBiEx9J69d1CETesgAvLMbd3zl0hE4wiH\nfuLiqWZnrwIxAJc56cEF20vVdSiAFt2B4wLl0+Lx08bF0Nfj1GNh4quvXf8E0VZ2\nbZ3whcLPSsmlvA==\n-----END CERTIFICATE-----";
const TOKEN_ES384: &str = "eyJhbGciOiJFUzM4NCIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJlIn0.KzP_1IXMI5cF1i2uDvTlVxCZMfQK-pt40hAbgPxiCXkBvLpMGwmrDwULZksPZt64NwfBPzHj_nL5jZdDIBUg0_6QKySLIgdelxA5SCMyNGVm0UggPkW_keE8Js2bqT_t";
const CERT_PS256: &str = "-----BEGIN CERTIFICATE-----\nMIICqzCCAZOgAwIBAgIBATANBgkqhkiG9w0BAQsFADAZMRcwFQYDVQQDDA50ZXN0\nLXBzMjU2LXN0ZDAeFw0yNjEyMTQxODI4NDVaFw0yNzEyMTUxODI4NDVaMBkxFzAV\nBgNVBAMMDnRlc3QtcHMyNTYtc3RkMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIB\nCgKCAQEAyakCU0dtvSw3Bwdd4X56Edtv+O4nzcGGNdO6CRcutZFeai6fJWR5ozRi\nel/OLFlNVLFLhSf8MfvMZ9iWktjEXAHoELKwIp0eB3w6oLguqD8/IDxf1F1P9wEA\nJL/4RBIZfNMFZZuBHxLbdPQB/Rb969NihQdFVdLWB+TVFWTtLCSPODxWQJAQUI+g\nXldxZ3uyYaB9w7RPXz3ZS4L2/Z1wux6whaQerN00iFykhUteoIqUe5ZRloyryxfj\nc2AsKkDwjsJaOoPZocA4De0GGXFM+/ZXHH6qHURY/IS7y2oiolH2eMOk/cNLeRfg\ni0FW+Dh0BzYdiBbCuQ0Ivy5PuUlrHQIDAQABMA0GCSqGSIb3DQEBCwUAA4IBAQBM\nPKPoPfxymH9ewJqvIGpt7oAL9YFHDSfqR00bqezNjjEIWHeftgUdghdLFi2Gc+fj\nKQdsK8Izn/EjSUrFVASIHAggAE6vZDCYl47TG0th+0k4Jp4/AGyzqyDDcD7R90SH\nDQvxTd6ScOPHe6kLB22kumyg8So0hyMozeWeOHuc6maAD2MhXT7YjSCcCxRbetUq\nNfU6twW+3874R5Yz5s5ff4aEC53u9rcpY75m+SD6GrFVJkalBfXZOiFWOUhBJ0JW\nsMXzbI+foeJtyZYiX9ORT7I/LjD2WNVnWgOlN7PFa0YWyzq00ovwps082R0+zaoO\n0ew8B6jZiMOwipVV0/cY\n-----END CERTIFICATE-----";
const TOKEN_PS256: &str = "eyJhbGciOiJQUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJpIn0.HFrHmoqlDmjQBrNk56PtjIL_djhKEKoU4q8EO-4r1gNLi9ocu9GpyLeCXFtmf1XGmD7Ens5L3xGzU96ZkM-Kcxr0Jkgwm6rb3277Zby6LPwvlVt2pxr08XGq9MjNUD0P1rQEJt90QO5V2yLeTY7daSjMy9VkBQtLK8aizS5jUIJdF7J2C6JSXkT9LW5In6HPqDzt_8eQ8mJfBbmR-6jpLq333z2IrKWPdgMtfr-a9tKpNjfPq5c3IxytFBxwhDotl7WkKwdslyl8fqcEbqBoG-8THUJBzFef65KWYtUKAsmSn46Dtx1q6CLq9SJKQ9EANd0QUHGH9817E9WiCtg3oA";
const CERT_BAD_BITSTRING: &str = "-----BEGIN CERTIFICATE-----\nMIIBLTCB1KADAgECAgEBMAoGCCqGSM49BAMCMA8xDTALBgNVBAMMBHRlc3QwHhcNMjYxMjE1MTIy\nNjMzWhcNMjcxMjE1MTIyNjMzWjAPMQ0wCwYDVQQDDAR0ZXN0MFkwEwYHKoZIzj0CAQYIKoZIzj0D\nAQcEQgAEZibU1WYmWzyivOAAeL8t6MbYkz8v1PAnveMWcdg0dcevMrbM9e/RxWGuM3At35Azv1f7\nxGBW4JBgTvJVpyfRbqMhMB8wDAYDVR0TAQH/BAIwADAPBgNVHREECDAGggR0ZXN0MAoGCCqGSM49\nBAMCA0gAMEUCIC8vjBsXyHPzX7zKT5NyqZAwIel0OkS6v4qhVSf/0oL6AiEA2kWcfjgnd3AGyYKp\nQ6mjc4u8XCbJ+PT5RierFlqSW4o=\n-----END CERTIFICATE-----";

#[test]
fn es384_token_is_one() {
    let path = cert_path_for("es384", CERT_ES384);
    let path = path.to_str().unwrap().to_string();
    assert_eq!(eval_token_with_alg(TOKEN_ES384, &path, "ES384"), Some(Sample::Sint(1)));
}

#[test]
fn ps256_token_is_one() {
    let path = cert_path_for("ps256", CERT_PS256);
    let path = path.to_str().unwrap().to_string();
    assert_eq!(eval_token_with_alg(TOKEN_PS256, &path, "PS256"), Some(Sample::Sint(1)));
}

#[test]
fn a_raw_der_certificate_is_accepted() {
    // The DER fallback in `cert_der`: a certificate that is not PEM is still a certificate.
    let dir = std::env::temp_dir().join(format!("jwt_verify_cert_der_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("cert.der");
    let der: Vec<u8> = HEX_ES384.as_bytes().chunks(2).map(|c| u8::from_str_radix(std::str::from_utf8(c).unwrap(), 16).unwrap()).collect();
    std::fs::write(&path, der).unwrap();
    let path = path.to_str().unwrap().to_string();
    assert_eq!(eval_token_with_alg(TOKEN_ES384, &path, "ES384"), Some(Sample::Sint(1)));
}

#[test]
fn a_malformed_spki_is_minus_five() {
    // The subjectPublicKey is not a BIT STRING: the certificate cannot be read.
    let path = cert_path_for("bad_bitstring", CERT_BAD_BITSTRING);
    let path = path.to_str().unwrap().to_string();
    assert_eq!(eval_token_with_alg(TOKEN_ES384, &path, "ES384"), Some(Sample::Sint(-5)));
}

// Review (C0350): the order of the checks, measured 2026-12-20 on 3.5-dev11 and 3.5-dev14
// with a variable algorithm: an unknown name (-1) and "none" (-2) are answered before the
// token is parsed, a malformed token (-3) before an HMAC name is refused (-2).
#[test]
fn var_alg_order_against_a_malformed_token() {
    for (alg, want) in [("XX999", -1), ("none", -2), ("HS256", -3), ("ES256", -3)] {
        let mut vars = HashMap::new();
        vars.insert("txn.jwt_alg".to_string(), alg.to_string());
        assert_eq!(
            eval_with_vars("abc", "txn.jwt_alg", &cert_path_str(), vars),
            Some(Sample::Sint(want)),
            "alg {alg}"
        );
    }
}

// Review (C0350): A1, the doc example, names the algorithm with a variable; the oracle loads
// it (rc=0 on 3.5-dev11, 2026-12-20). The model's load check took a variable first argument
// for an HMAC key, as jwt_verify's second argument is, and refused the converter.
#[test]
fn a1_variable_algorithm_is_accepted_at_load() {
    assert_eq!(check_typed_expr("str(a),jwt_verify_cert(txn.jwt_alg,c2VjcmV0)", false), Ok(()));
}
