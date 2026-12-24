// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See
// https://github.com/cyberia/haproxy for the original. This is a memory-safe
// reimplementation; the license text of the original applies to the parts
// derived from it.

//! Parsing of the `http-hardening <name>` sections (NEW-IN-3.5), as in
//! `cfg_parse_http_hardening` (src/http.c). A section declares a named profile, optionally
//! inheriting from another, and its directives turn individual checks on or off.

use crate::ast::{
    HttpHardeningProfile,
    HTTP_HRD_ALL,
    HTTP_HRD_ALL_DELETE,
    HTTP_HRD_ALL_REJECT,
    HTTP_HRD_DEFAULT,
    HTTP_HRD_DEL_ALL_TLR,
    HTTP_HRD_DEL_UNREG_HDR,
    HTTP_HRD_DEL_UNREG_TLR,
    HTTP_HRD_DEL_USCORE_HDR_NAM,
    HTTP_HRD_DEL_USCORE_TLR_NAM,
    HTTP_HRD_REJ_ADV_METH,
    HTTP_HRD_REJ_CL_DUP,
    HTTP_HRD_REJ_CL_LEAD_ZERO,
    HTTP_HRD_REJ_CL_TE,
    HTTP_HRD_REJ_CTL_IN_HDR,
    HTTP_HRD_REJ_DUP_HOST_HDR,
    HTTP_HRD_REJ_FORB_PAYLOAD,
    HTTP_HRD_REJ_HDR_FOLD,
    HTTP_HRD_REJ_LCASE_METHOD,
    HTTP_HRD_REJ_OOR_STATUS,
    HTTP_HRD_REJ_UNEXP_REQ_PLD,
    HTTP_HRD_REJ_UNEXP_REQ_UPG,
    HTTP_HRD_REJ_USCORE_HDR_NAM,
    HTTP_HRD_REJ_USCORE_TLR_NAM,
    HTTP_HRD_TRUSTED_DEFAULT,
    HTTP_HRD_UNTRUSTED_DEFAULT,
    lookup_http_hardening_profile_full,
    resolve_profile_mask,
};
use crate::env::file;
use crate::error::ConfigError;
use crate::lexer::Token;
use super::proxy::invalid_name_char;

/// The mask of a named hardening directive keyword, or `None` when it is unknown.
fn hardening_keyword_mask(name: &str) -> Option<u32> {
    match name {
        "reject-duplicate-host-header" => Some(HTTP_HRD_REJ_DUP_HOST_HDR),
        "reject-lowercase-method" => Some(HTTP_HRD_REJ_LCASE_METHOD),
        "reject-underscore-in-header-name" => Some(HTTP_HRD_REJ_USCORE_HDR_NAM),
        "reject-underscore-in-trailer-name" => Some(HTTP_HRD_REJ_USCORE_TLR_NAM),
        "delete-underscore-in-header-name" => Some(HTTP_HRD_DEL_USCORE_HDR_NAM),
        "delete-underscore-in-trailer-name" => Some(HTTP_HRD_DEL_USCORE_TLR_NAM),
        "delete-unregistered-header-fields" => Some(HTTP_HRD_DEL_UNREG_HDR),
        "delete-unregistered-trailer-fields" => Some(HTTP_HRD_DEL_UNREG_TLR),
        "delete-all-trailer-fields" => Some(HTTP_HRD_DEL_ALL_TLR),
        "reject-header-trailer-folding" => Some(HTTP_HRD_REJ_HDR_FOLD),
        "reject-ctl-in-header-trailer" => Some(HTTP_HRD_REJ_CTL_IN_HDR),
        "reject-content-length-with-te" => Some(HTTP_HRD_REJ_CL_TE),
        "reject-content-length-leading-zero" => Some(HTTP_HRD_REJ_CL_LEAD_ZERO),
        "reject-duplicate-content-length" => Some(HTTP_HRD_REJ_CL_DUP),
        "reject-forbidden-payload" => Some(HTTP_HRD_REJ_FORB_PAYLOAD),
        "reject-out-of-range-status" => Some(HTTP_HRD_REJ_OOR_STATUS),
        "reject-advanced-methods" => Some(HTTP_HRD_REJ_ADV_METH),
        "reject-unexpected-request-payload" => Some(HTTP_HRD_REJ_UNEXP_REQ_PLD),
        "reject-unexpected-request-upgrade" => Some(HTTP_HRD_REJ_UNEXP_REQ_UPG),
        "all-reject" => Some(HTTP_HRD_ALL_REJECT),
        "all-delete" => Some(HTTP_HRD_ALL_DELETE),
        "all" => Some(HTTP_HRD_ALL),
        _ => None,
    }
}

/// The implicit profile a section of that name reopens, if any, for the self-inheritance
/// check. Only `untrusted` and `trusted` are reopened (`cfg_parse_http_hardening`, 3.6-dev1):
/// a `basic-web` section is a new profile, so `from basic-web` there copies the implicit one.
fn implicit_mask_for(name: &str) -> Option<u32> {
    match name {
        "untrusted" => Some(HTTP_HRD_UNTRUSTED_DEFAULT),
        "trusted" => Some(HTTP_HRD_TRUSTED_DEFAULT),
        _ => None,
    }
}

/// `http-hardening <name> [from <name>]`: a new named profile (NEW-IN-3.5).
pub(crate) fn parse_http_hardening_header(
    tokens: &[Token],
    kw: &Token,
) -> Result<HttpHardeningProfile, ConfigError> {
    let toks: Vec<&Token> = tokens.iter().filter(|t| !t.text.is_empty()).collect();

    let Some(name_tok) = toks.get(1) else {
        return Err(ConfigError::new(kw.line, kw.col, "missing name for http-hardening section."));
    };
    let name = name_tok.text.as_str();
    if let Some(c) = invalid_name_char(name) {
        return Err(ConfigError::new(
            name_tok.line,
            name_tok.col,
            format!("character '{c}' is not permitted in 'http-hardening' name '{name}'."),
        ));
    }
    if name == "auto" {
        return Err(ConfigError::new(
            name_tok.line,
            name_tok.col,
            format!("'{}' name 'auto' is reserved.", kw.text),
        ));
    }

    // Optional `from <name>`: the profile whose settings are inherited.
    let from_name: Option<&str> = if toks.len() >= 3 {
        if toks[2].text == "from" && toks.len() == 4 {
            Some(toks[3].text.as_str())
        } else {
            return Err(ConfigError::new(
                kw.line,
                kw.col,
                format!(
                    "'{} {}' only supports an optional 'from <name>'.",
                    kw.text, name
                ),
            ));
        }
    } else {
        None
    };

    let base_mask: Option<u32> = match from_name {
        Some(from) => match resolve_profile_mask(from, false) {
            Ok(mask) => Some(mask),
            Err(_) => {
                return Err(ConfigError::new(
                    kw.line,
                    kw.col,
                    format!(
                        "'{} {}' cannot inherit from '{}' (not found).",
                        kw.text, name, from
                    ),
                ));
            }
        },
        None => None,
    };

    // A duplicate name is an error reporting the line the profile was first declared at.
    if let Some(prev) = lookup_http_hardening_profile_full(name) {
        return Err(ConfigError::new(
            name_tok.line,
            name_tok.col,
            format!(
                "http-hardening '{}' has same name as another one (declared at {}:{}).",
                name,
                file(),
                prev.line
            ),
        ));
    }

    // Self-inheritance: only reachable for the implicit profiles (custom names are already
    // caught as duplicate or not found).
    if let (Some(base), Some(target)) = (base_mask, implicit_mask_for(name)) {
        if base == target {
            return Err(ConfigError::new(
                kw.line,
                kw.col,
                format!("http-hardening '{}' cannot inherit from itself.", name),
            ));
        }
    }

    // Use the implicit profile's defaults, inherit, or start empty. A `basic-web` section
    // starts empty too: HAProxy reopens only `untrusted` and `trusted`.
    let mask = match base_mask {
        Some(mask) => mask,
        None => match name {
            "untrusted" => HTTP_HRD_UNTRUSTED_DEFAULT,
            "trusted" => HTTP_HRD_TRUSTED_DEFAULT,
            _ => HTTP_HRD_DEFAULT,
        },
    };

    Ok(HttpHardeningProfile {
        name: name.to_string(),
        line: kw.line,
        mask,
    })
}

/// The `http-hardening` section directives, e.g. `reject-lowercase-method on`.
pub(crate) fn parse_http_hardening_directive(
    profile: &mut HttpHardeningProfile,
    tokens: &[Token],
    kw: &Token,
) -> Result<(), ConfigError> {
    let toks: Vec<&Token> = tokens.iter().filter(|t| !t.text.is_empty()).collect();

    let mask = match hardening_keyword_mask(kw.text.as_str()) {
        Some(m) => m,
        None => {
            return Err(ConfigError::new(
                kw.line,
                kw.col,
                format!(
                    "unknown keyword '{}' in http-hardening '{}'.{}",
                    kw.text,
                    profile.name,
                    alcyon_proto::option_hint(&kw.text)
                ),
            ))
        }
    };

    let on = match toks.get(1) {
        Some(t) if t.text == "on" => true,
        Some(t) if t.text == "off" => false,
        _ => {
            return Err(ConfigError::new(
                kw.line,
                kw.col,
                format!("'{}' expects 'on' or 'off'.", kw.text),
            ))
        }
    };

    // A hardening option takes exactly one argument.
    if let Some(extra) = toks.get(2) {
        return Err(ConfigError::new(
            kw.line,
            kw.col,
            format!("'{}' cannot handle unexpected argument '{}'.", kw.text, extra.text),
        ));
    }

    if on {
        profile.mask |= mask;
    } else {
        profile.mask &= !mask;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use crate::ast::http_hardening::{clear_http_hardening_profiles, register_http_hardening_profile};
    use crate::ast::{
        HttpHardeningProfile, HTTP_HRD_ALL, HTTP_HRD_ALL_DELETE, HTTP_HRD_ALL_REJECT, HTTP_HRD_DEL_ALL_TLR,
        HTTP_HRD_DEL_UNREG_HDR, HTTP_HRD_DEL_UNREG_TLR, HTTP_HRD_DEL_USCORE_HDR_NAM,
        HTTP_HRD_DEL_USCORE_TLR_NAM, HTTP_HRD_REJ_CL_LEAD_ZERO, HTTP_HRD_REJ_CL_TE,
        HTTP_HRD_REJ_CTL_IN_HDR, HTTP_HRD_REJ_DUP_HOST_HDR, HTTP_HRD_REJ_HDR_FOLD, HTTP_HRD_REJ_LCASE_METHOD,
        HTTP_HRD_REJ_USCORE_HDR_NAM, HTTP_HRD_REJ_USCORE_TLR_NAM, HTTP_HRD_TRUSTED_DEFAULT,
        HTTP_HRD_UNTRUSTED_DEFAULT,
    };
    use crate::lexer::Token;
    use super::{parse_http_hardening_directive, parse_http_hardening_header};

    fn tok(text: &str) -> Token {
        Token { text: text.to_string(), line: 1, col: 1 }
    }
    fn toks(texts: &[&str]) -> Vec<Token> {
        texts.iter().map(|t| tok(t)).collect()
    }
    fn profile(name: &str) -> HttpHardeningProfile {
        HttpHardeningProfile { name: name.to_string(), line: 1, mask: 0 }
    }
    /// The message of the error, or panics when the result was `Ok`.
    fn expect_err(
        res: Result<HttpHardeningProfile, crate::error::ConfigError>,
        what: &str,
    ) -> String {
        res.expect_err(what).to_string()
    }

    /// Every keyword in `hardening_keyword_mask` turns its bit on; the trailer-related keywords and
    /// `all-delete` are not exercised by the runtime tests, so they are driven here directly.
    #[test]
    fn directive_keywords_turn_their_bits_on() {
        for (kw, expect) in [
            ("reject-duplicate-host-header", HTTP_HRD_REJ_DUP_HOST_HDR),
            ("reject-lowercase-method", HTTP_HRD_REJ_LCASE_METHOD),
            ("reject-underscore-in-header-name", HTTP_HRD_REJ_USCORE_HDR_NAM),
            ("reject-underscore-in-trailer-name", HTTP_HRD_REJ_USCORE_TLR_NAM),
            ("delete-underscore-in-header-name", HTTP_HRD_DEL_USCORE_HDR_NAM),
            ("delete-underscore-in-trailer-name", HTTP_HRD_DEL_USCORE_TLR_NAM),
            ("delete-unregistered-header-fields", HTTP_HRD_DEL_UNREG_HDR),
            ("delete-unregistered-trailer-fields", HTTP_HRD_DEL_UNREG_TLR),
            ("delete-all-trailer-fields", HTTP_HRD_DEL_ALL_TLR),
            ("reject-header-trailer-folding", HTTP_HRD_REJ_HDR_FOLD),
            ("reject-ctl-in-header-trailer", HTTP_HRD_REJ_CTL_IN_HDR),
            ("reject-content-length-with-te", HTTP_HRD_REJ_CL_TE),
            ("reject-content-length-leading-zero", HTTP_HRD_REJ_CL_LEAD_ZERO),
            ("all-reject", HTTP_HRD_ALL_REJECT),
            ("all-delete", HTTP_HRD_ALL_DELETE),
            ("all", HTTP_HRD_ALL),
        ] {
            let mut p = profile("p");
            let tokens = toks(&[kw, "on"]);
            parse_http_hardening_directive(&mut p, &tokens, &tokens[0]).expect("on");
            assert_eq!(p.mask, expect, "{kw}");
        }
    }

    /// `off` clears the bit; a value other than `on`/`off`, a missing value, and an extra argument
    /// are refused (L1-L3).
    #[test]
    fn directive_off_and_refusals() {
        let mut p = profile("p");
        p.mask = HTTP_HRD_ALL;
        let tokens = toks(&["reject-lowercase-method", "off"]);
        parse_http_hardening_directive(&mut p, &tokens, &tokens[0]).expect("off");
        assert_eq!(p.mask, HTTP_HRD_ALL & !HTTP_HRD_REJ_LCASE_METHOD);

        for (tokens, message) in [
            (toks(&["nosuch", "on"]), "unknown keyword 'nosuch' in http-hardening 'p'."),
            (
                toks(&["reject-lowercase-meth", "on"]),
                "unknown keyword 'reject-lowercase-meth' in http-hardening 'p'. Maybe you meant 'reject-lowercase-method' ?",
            ),
            (toks(&["reject-lowercase-method"]), "'reject-lowercase-method' expects 'on' or 'off'."),
            (toks(&["reject-lowercase-method", "yes"]), "'reject-lowercase-method' expects 'on' or 'off'."),
            (toks(&["reject-lowercase-method", "on", "x"]),
                "'reject-lowercase-method' cannot handle unexpected argument 'x'."),
        ] {
            let mut p = profile("p");
            let e = parse_http_hardening_directive(&mut p, &tokens, &tokens[0])
                .expect_err("expected error");
            assert!(e.to_string().ends_with(message), "got: {e}");
        }
    }

    /// The section header: missing name (L9), reserved `auto` (L4), extra arguments (L10),
    /// `from` not found (L5/L6), duplicate name (L7), self-inheritance.
    #[test]
    fn header_refusals() {
        clear_http_hardening_profiles();
        for (tokens, message) in [
            (toks(&["http-hardening"]), "missing name for http-hardening section."),
            (toks(&["http-hardening", "auto"]), "'http-hardening' name 'auto' is reserved."),
            (toks(&["http-hardening", "p", "x"]),
                "'http-hardening p' only supports an optional 'from <name>'."),
            (toks(&["http-hardening", "p", "from"]),
                "'http-hardening p' only supports an optional 'from <name>'."),
            (toks(&["http-hardening", "p", "from", "q"]),
                "'http-hardening p' cannot inherit from 'q' (not found)."),
            (toks(&["http-hardening", "p", "from", "auto"]),
                "'http-hardening p' cannot inherit from 'auto' (not found)."),
        ] {
            let err = expect_err(parse_http_hardening_header(&tokens, &tokens[0]), "should error");
            assert!(err.ends_with(message), "got: {err}");
        }
        // Duplicate name reports the line the profile was first declared at (L7).
        register_http_hardening_profile(HttpHardeningProfile {
            name: "p".to_string(), line: 1, mask: 0,
        });
        let tokens = toks(&["http-hardening", "p"]);
        let err = expect_err(parse_http_hardening_header(&tokens, &tokens[0]), "should error");
        assert!(
            err.contains("http-hardening 'p' has same name as another one (declared at"),
            "got: {err}"
        );
        // Self-inheritance only applies to the implicit profiles.
        clear_http_hardening_profiles();
        let tokens = toks(&["http-hardening", "untrusted", "from", "untrusted"]);
        let err = expect_err(parse_http_hardening_header(&tokens, &tokens[0]), "should error");
        assert!(
            err.ends_with("http-hardening 'untrusted' cannot inherit from itself."),
            "got: {err}"
        );
    }

    /// Invalid name characters (L: `invalid_name_char`), and the valid implicit/declared profiles.
    #[test]
    fn header_names_and_implicit_profiles() {
        clear_http_hardening_profiles();
        let tokens = toks(&["http-hardening", "p@x"]);
        let err = expect_err(parse_http_hardening_header(&tokens, &tokens[0]), "should error");
        assert!(
            err.ends_with("character '@' is not permitted in 'http-hardening' name 'p@x'."),
            "got: {err}"
        );
        // `trusted` starts empty (covers `implicit_mask_for`'s `trusted` arm).
        let tokens = toks(&["http-hardening", "trusted"]);
        assert_eq!(parse_http_hardening_header(&tokens, &tokens[0]).expect("trusted").mask, HTTP_HRD_TRUSTED_DEFAULT);
        // `untrusted` starts with its default checks.
        let tokens = toks(&["http-hardening", "untrusted"]);
        assert_eq!(parse_http_hardening_header(&tokens, &tokens[0]).expect("untrusted").mask, HTTP_HRD_UNTRUSTED_DEFAULT);
        // `from` a declared profile inherits its mask.
        register_http_hardening_profile(HttpHardeningProfile { name: "q".to_string(), line: 1, mask: 0x2 });
        let tokens = toks(&["http-hardening", "p", "from", "q"]);
        assert_eq!(parse_http_hardening_header(&tokens, &tokens[0]).expect("from q").mask, 0x2);
    }
}
