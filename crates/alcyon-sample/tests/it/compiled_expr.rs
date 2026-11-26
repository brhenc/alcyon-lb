// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! T574 (engine slice R1): an expression resolves its fetch and converters to function
//! pointers once; evaluating it looks up no name. The counter is a debug-build one.

#![cfg(debug_assertions)]

use alcyon_sample::{name_lookups_on_this_thread, Expr, Registry, Sample, SampleContext};

fn lookups_in_one_eval(text: &str) -> (u64, bool, Option<Sample>) {
    let reg = Registry::new();
    let e = Expr::parse(text).unwrap();
    let ctx = SampleContext::default();
    // The first evaluation resolves the names (and may look them up).
    let _ = e.eval(&reg, &ctx);
    let before = name_lookups_on_this_thread();
    let m = e.eval(&reg, &ctx);
    let smp = e.eval_sample(&reg, &ctx);
    let _ = e.eval_all_samples(&reg, &ctx);
    (name_lookups_on_this_thread() - before, m, smp)
}

#[test]
fn evaluating_a_compiled_expression_looks_up_no_name() {
    for text in [
        "str(abc),upper -m str ABC",
        "str(abc),lower,length -m int 3",
        "req.hdr(host),lower -m str x",
        "path -m beg /a",
        "nbsrv(be) -m int 1",
    ] {
        let (n, _, _) = lookups_in_one_eval(text);
        assert_eq!(n, 0, "{text}: {n} name lookups in a second evaluation");
    }
}

#[test]
fn the_compiled_path_gives_the_by_name_answers() {
    let (_, m, smp) = lookups_in_one_eval("str(abc),upper -m str ABC");
    assert!(m);
    assert_eq!(smp, Some(Sample::Str("ABC".into())));
    let (_, m, smp) = lookups_in_one_eval("str(abc),upper,length -m int 4");
    assert!(!m);
    assert_eq!(smp, Some(Sample::Sint(3)));
}

#[test]
fn a_multi_only_fetch_gives_its_first_sample_through_the_compiled_path() {
    // `req.ssl_alpn` (single and multi fetch) with no payload: nothing, and no name looked up.
    let (n, m, smp) = lookups_in_one_eval("req.ssl_alpn -m found");
    assert_eq!(n, 0);
    assert!(!m);
    assert_eq!(smp, None);
}

#[test]
fn an_expression_with_an_unknown_fetch_is_not_compiled_and_still_evaluates() {
    let reg = Registry::new();
    let ctx = SampleContext::default();
    let e = Expr::parse("t574_no_such_fetch -m found").unwrap();
    assert!(!format!("{e:?}").contains("Compiled"));
    assert!(e.eval_all_samples(&reg, &ctx).is_empty());
    assert_eq!(e.eval_sample(&reg, &ctx), None);
    assert!(e.eval_smp(&reg, &ctx).is_none(), "the bytes form takes the by-name path too (R4)");
    assert!(!e.eval(&reg, &ctx));
    let known = Expr::parse("str(abc),upper -m str ABC").unwrap();
    assert!(format!("{known:?}").contains("Compiled"), "{known:?}");
}

/// R2: the rules scenario's two ACLs (`tools/measure/scenarios/rules.body`) and its
/// `set-var(txn.p) path`, evaluated a second time over a parsed request: what each one costs
/// in spare strings and in UTF-8 checks of the HTX's bytes.
fn rules_scenario_costs() -> (u64, u64, Vec<bool>) {
    let reg = Registry::new();
    let api = Expr::parse("path_reg ^/(api|v[0-9]+)/").unwrap();
    let hosty = Expr::parse("hdr(host) -m sub local").unwrap();
    let path = Expr::parse("path").unwrap();
    crate::bytes_samples::with_request_line(b"GET /api/x HTTP/1.1\r\nHost: localhost\r\nUser-Agent: ab\r\nAccept: */*\r\n\r\n", |ctx| {
        let acls = || vec![api.eval(&reg, ctx), hosty.eval(&reg, ctx)];
        let _ = (acls(), path.eval_sample(&reg, ctx));
        let (spares, utf8) = (alcyon_sample::spare::strings_taken_on_this_thread(), alcyon_proto::htx::utf8_checks_on_this_thread());
        let mut verdicts = acls();
        let spares = alcyon_sample::spare::strings_taken_on_this_thread() - spares;
        verdicts.push(path.eval_sample(&reg, ctx).is_some());
        (spares, alcyon_proto::htx::utf8_checks_on_this_thread() - utf8, verdicts)
    })
}

#[test]
fn a_header_acl_takes_no_spare_string() {
    let (spares, _, verdicts) = rules_scenario_costs();
    assert_eq!(verdicts, [true, true, true]);
    // `path` for `set-var` is kept past the rule, as the variable's value (R4): not counted.
    assert_eq!(spares, 0, "{spares} spare strings for `path_reg` and `hdr(host) -m sub`");
}

#[test]
fn a_rule_run_validates_no_utf8() {
    let (_, utf8, _) = rules_scenario_costs();
    assert_eq!(utf8, 0, "{utf8} UTF-8 checks of the request's bytes for 2 ACLs and a path sample");
}

/// R2: the by-name path (an expression with a converter Alcyon does not know is not compiled;
/// the configuration refuses one, the CLI and tests can still evaluate it) reads the same
/// samples in their bytes form: a header iterated, a multi fetch, a single fetch, each ending
/// at the unknown converter; `eval_all` of a fetch with a bytes form and of one without.
#[test]
fn the_by_name_path_reads_the_bytes_forms_too() {
    let reg = Registry::new();
    crate::bytes_samples::with_request_line(b"GET /p HTTP/1.1\r\nHost: localhost\r\n\r\n", |ctx| {
        for text in ["req.hdr(host),t574_no_such_conv -m found", "req.ssl_alpn,t574_no_such_conv -m found", "str(a),t574_no_such_conv -m found"] {
            let e = Expr::parse(text).unwrap();
            assert!(!format!("{e:?}").contains("Compiled"), "{text} was compiled");
            assert!(!e.eval(&reg, ctx), "{text}");
        }
        assert_eq!(reg.eval_all("path", &[], &[], ctx), vec![Sample::Str("/p".into())]);
        assert_eq!(reg.eval_all("str", &["x".to_string()], &[("upper", vec![])], ctx), vec![Sample::Str("X".into())]);
    });
}

/// An ACL with no match method takes a boolean or an integer for its truth (`pat_match_nothing`).
#[test]
fn an_acl_without_a_method_reads_a_boolean_or_an_integer() {
    let reg = Registry::new();
    let ctx = SampleContext::default();
    for (text, want) in [("bool(1)", true), ("bool(0)", false), ("int(2)", true), ("int(0)", false), ("str(x)", true)] {
        let e = Expr::parse(text).unwrap();
        assert!(e.matcher.is_none(), "{text} has a method");
        assert_eq!(e.eval(&reg, &ctx), want, "{text}");
    }
}

/// T662 Step 2: a compiled map expression resolves its `Arc<PatRef>` and default value at parse
/// time and never touches `MAP_REFS` (`map_ref`) during evaluation, while CLI `set map` / `del map`
/// updates through `patref::REFS` are visible immediately.
#[test]
fn a_compiled_map_converter_takes_no_map_refs_lookup_per_request() {
    use alcyon_sample::patref::{self, RefKind};
    let pid = std::process::id();
    let dir = std::env::temp_dir();
    let ip_path = dir.join(format!("alcyon-t662-compiled-{pid}-ip.map"));
    let str_path = dir.join(format!("alcyon-t662-compiled-{pid}-str.map"));
    std::fs::write(&ip_path, "127.0.0.0/8 local\n10.0.0.0/8 ten\n").unwrap();
    std::fs::write(&str_path, "/api/x hit\n").unwrap();
    let ip_s = ip_path.display().to_string();
    let str_s = str_path.display().to_string();

    let reg = Registry::new();
    let e_ip = Expr::parse(&format!("src,map_ip({ip_s},miss)")).unwrap();
    let e_ip_int = Expr::parse(&format!("src,map_ip_int({ip_s},42)")).unwrap();
    let e_str = Expr::parse(&format!("path,map_str({str_s},fallback)")).unwrap();
    let e_key = Expr::parse(&format!("path,map_beg_key({str_s},kdef)")).unwrap();

    crate::bytes_samples::with_request_line(b"GET /api/x/y HTTP/1.1\r\nHost: localhost\r\n\r\n", |ctx| {
        let mut p = ctx.phase.clone();
        p.client_addr = Some("127.0.0.1:1234".parse().unwrap());
        let ctx = p.as_ctx();

        let before = alcyon_sample::map_ref_lookups_on_this_thread();
        assert_eq!(e_ip.eval_sample(&reg, &ctx), Some(Sample::Str("local".into())));
        assert_eq!(e_ip_int.eval_sample(&reg, &ctx), Some(Sample::Sint(42)));
        assert_eq!(e_str.eval_sample(&reg, &ctx), Some(Sample::Str("fallback".into())));
        assert_eq!(e_key.eval_sample(&reg, &ctx), Some(Sample::Str("/api/x".into())));

        // CLI update via patref::REFS is seen immediately through the resolved Arc<PatRef>.
        assert_eq!(patref::command("set", RefKind::Map, &[&ip_s, "127.0.0.0/8", "99"], None), "");
        assert_eq!(e_ip_int.eval_sample(&reg, &ctx), Some(Sample::Sint(99)));
        let after = alcyon_sample::map_ref_lookups_on_this_thread();
        assert_eq!(after - before, 0, "compiled map lookup touched MAP_REFS");
    });
}

/// T662 Step 3: exercises every compiled map match type (`ip` v4/v6, `int`, `dir`, `dom`,
/// `str`, `beg`, `end`, `sub`, `reg`, `regm` including >9 groups and miss), output kind
/// (`str`, `int`, `ip`, `key`, empty value), pre-parsed defaults (`str`, empty, `int`, `ip`
/// v4/v6), `virt@`/`opt@`/missing plain file, non-UTF-8 input fallback, and string-to-addr/int
/// casts on `Smp`.
#[test]
fn compiled_map_covers_all_match_types_outputs_defaults_and_casts() {
    let pid = std::process::id();
    let dir = std::env::temp_dir();
    let write = |name: &str, body: &str| {
        let p = dir.join(format!("alcyon-t662-cov-{pid}-{name}"));
        std::fs::write(&p, body).unwrap();
        p.display().to_string()
    };
    let ip_m = write("ip.map", "127.0.0.0/8 10.1.2.3\n::1/128 ::2\n");
    let int_m = write("int.map", "10-20 ten2twenty\n");
    let str_m = write("str.map", "/a/b ab_val\n.example.com dot_val\n/mid mid_val\nend_s end_val\n^/re/([0-9]+)$ re_\\1\n/empty \n");
    let regm10_m = write(
        "regm10.map",
        "^(a)(b)(c)(d)(e)(f)(g)(h)(i)(j)$ \\10-\\1\n",
    );
    let miss_m = write("miss.map", "never_hit 1\n");
    let missing = dir.join(format!("alcyon-t662-cov-{pid}-nonexistent.map")).display().to_string();

    let reg = Registry::new();
    let eval = |expr: &str, ctx: &SampleContext| Expr::parse(expr).unwrap().eval_sample(&reg, ctx);

    // parse_syntax skips registering maps.
    assert!(Expr::parse_syntax(&format!("path,map_str({missing})")).is_ok());

    crate::bytes_samples::with_request_line(b"GET /a/b HTTP/1.1\r\nHost: a.example.com\r\n\r\n", |ctx| {
        let mut p = ctx.phase.clone();
        p.client_addr = Some("[::1]:1234".parse().unwrap());
        let ctx6 = p.as_ctx();
        assert_eq!(eval(&format!("src,map_ip_ip({ip_m})"), &ctx6), Some(Sample::Ipv6("::2".parse().unwrap())));

        p.client_addr = Some("127.0.0.1:1234".parse().unwrap());
        let ctx4 = p.as_ctx();
        assert_eq!(eval(&format!("src,map_ip_ip({ip_m})"), &ctx4), Some(Sample::Ipv4("10.1.2.3".parse().unwrap())));

        // Str -> Addr cast into map_ip (both v4 and v6) and non-Str cast_addr_smp fallback (Sint -> Addr).
        assert_eq!(eval(&format!("str(127.0.0.1),map_ip({ip_m})"), &ctx4), Some(Sample::Str("10.1.2.3".into())));
        assert_eq!(eval(&format!("str(::1),map_ip({ip_m})"), &ctx4), Some(Sample::Str("::2".into())));
        assert_eq!(eval(&format!("int(2130706433),map_ip({ip_m})"), &ctx4), Some(Sample::Str("10.1.2.3".into())));
        assert_eq!(eval(&format!("str(15),map_int({int_m})"), &ctx4), Some(Sample::Str("ten2twenty".into())));

        // String match types: dir, dom, sub, end, reg, regm (hit + >9 groups + miss), empty value.
        assert_eq!(eval(&format!("path,map_dir({str_m})"), &ctx4), Some(Sample::Str("ab_val".into())));
        assert_eq!(eval(&format!("req.hdr(host),map_dom({str_m})"), &ctx4), Some(Sample::Str("dot_val".into())));
        assert_eq!(eval(&format!("str(xx/midyy),map_sub({str_m})"), &ctx4), Some(Sample::Str("mid_val".into())));
        assert_eq!(eval(&format!("str(x_end_s),map_end({str_m})"), &ctx4), Some(Sample::Str("end_val".into())));
        assert_eq!(eval(&format!("str(/re/7),map_reg({str_m})"), &ctx4), Some(Sample::Str("re_\\1".into())));
        assert_eq!(eval(&format!("str(/re/7),map_regm({str_m})"), &ctx4), Some(Sample::Str("re_7".into())));
        assert_eq!(eval(&format!("str(nomatch),map_regm({str_m},dflt)"), &ctx4), Some(Sample::Str("dflt".into())));
        assert_eq!(eval(&format!("str(abcdefghij),map_regm({regm10_m})"), &ctx4), Some(Sample::Str("a0-a".into())));
        assert_eq!(eval(&format!("str(/empty),map_str({str_m})"), &ctx4), Some(Sample::Str(String::new())));
        assert_eq!(eval(&format!("str(a),map_str({str_m})"), &ctx4), None);

        // Defaults (empty str, ip v4/v6, int), missing plain file, virt@, opt@.
        assert_eq!(eval(&format!("path,map_str({miss_m},)"), &ctx4), Some(Sample::Str(String::new())));
        assert_eq!(eval(&format!("path,map_str_ip({miss_m},1.2.3.4)"), &ctx4), Some(Sample::Ipv4("1.2.3.4".parse().unwrap())));
        assert_eq!(eval(&format!("path,map_str_ip({miss_m},::1)"), &ctx4), Some(Sample::Ipv6("::1".parse().unwrap())));
        assert_eq!(eval(&format!("path,map_str({missing},def)"), &ctx4), Some(Sample::Str("def".into())));
        assert_eq!(eval("path,map_str(virt@t662,vdef)", &ctx4), Some(Sample::Str("vdef".into())));
        assert_eq!(eval(&format!("path,map_str(opt@{missing},odef)"), &ctx4), Some(Sample::Str("odef".into())));

        // Non-UTF-8 input bytes through map_str and map_regm.
        let mut p_raw = p.clone();
        p_raw.req_body = Some(b"\xff\xfe");
        let ctx_raw = p_raw.as_ctx();
        assert_eq!(eval(&format!("req.body,map_str({miss_m},rawdef)"), &ctx_raw), Some(Sample::Str("rawdef".into())));
        assert_eq!(eval(&format!("req.body,map_regm({miss_m},regdef)"), &ctx_raw), Some(Sample::Str("regdef".into())));
    });
}
