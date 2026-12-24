// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See
// https://github.com/cyberia/haproxy for the original. This is a memory-safe
// reimplementation; the license text of the original applies to the parts
// derived from it.

//! `http-hardening <name>` sections (NEW-IN-3.5): named profiles that turn individual
//! request-side checks on or off. See [`HttpHardeningProfile`].

use std::cell::RefCell;

// The `HTTP_HRD_*` mask bits and derived masks live in `alcyon-proto` (mirroring
// `HAProxy`'s shared `http-t.h`); they are applied by the H1 parser and used here to build a
// profile's mask. The constants are re-exported so the parser and other config code can refer to
// them as `crate::ast::http_hardening::HTTP_HRD_*`.
pub use alcyon_proto::http_hardening::{
    AUTO_PROFILE,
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
    HTTP_HRD_BASIC_WEB_DEFAULT,
    HTTP_HRD_TRUSTED_DEFAULT,
    HTTP_HRD_UNTRUSTED_DEFAULT,
};

/// A parsed `http-hardening <name>` profile (NEW-IN-3.5).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HttpHardeningProfile {
    pub name: String,
    /// The line of the section header, for the duplicate-name error.
    pub line: usize,
    /// The combined mask of the checks this profile turns on.
    pub mask: u32,
}

thread_local! {
    /// The `http-hardening` profiles of the parse in progress on this thread.
    static HTTP_HARDENING_PROFILES: RefCell<Vec<HttpHardeningProfile>> =
        const { RefCell::new(Vec::new()) };
}

/// Forgets this thread's profiles. Called at the start of `parse_str`.
pub fn clear_http_hardening_profiles() {
    HTTP_HARDENING_PROFILES.with_borrow_mut(|all| all.clear());
}

/// Takes the profiles of the parse in progress on this thread, leaving the thread-local
/// empty. Called once, at the end of the parse, to hand the profiles to the `Config`.
pub fn take_http_hardening_profiles() -> Vec<HttpHardeningProfile> {
    HTTP_HARDENING_PROFILES.with_borrow_mut(|all| std::mem::take(&mut *all))
}

/// Keeps a parsed profile. Returns the previously-registered profile of the same name,
/// or `None` when the name is new. `HAProxy` refuses a duplicate name, so the caller
/// reports the error with the existing profile's line.
pub fn register_http_hardening_profile(
    profile: HttpHardeningProfile,
) -> Option<HttpHardeningProfile> {
    HTTP_HARDENING_PROFILES.with_borrow_mut(|all| {
        match all.iter().find(|p| p.name == profile.name) {
            Some(existing) => Some((*existing).clone()),
            None => {
                all.push(profile);
                None
            }
        }
    })
}

/// The mask of the profile named `name` as declared in the user's sections, or `None`.
pub fn lookup_http_hardening_profile(name: &str) -> Option<u32> {
    HTTP_HARDENING_PROFILES.with_borrow(|all| all.iter().find(|p| p.name == name).map(|p| p.mask))
}

/// The index of the profile named `name` in the registry, or `None` when it is not declared
/// (the implicit `basic-web`/`trusted`/`untrusted` profiles are not in the registry).
pub fn profile_index(name: &str) -> Option<u32> {
    // The implicit profiles come first in the runtime registry, so a bind that names one
    // of them gets index 0, 1 or 2; a declared profile gets 3 + its position.
    // `auto` is only valid on a `bind` line and is kept unset: the `AUTO_PROFILE`
    // sentinel is resolved to `trusted` or `untrusted` at connection setup, from
    // the source address.
    if name == "auto" {
        return Some(AUTO_PROFILE);
    }
    if name == "untrusted" {
        return Some(0);
    }
    if name == "trusted" {
        return Some(1);
    }
    if name == "basic-web" {
        return Some(2);
    }
    HTTP_HARDENING_PROFILES.with_borrow(|all| {
        // A section that redefines an implicit profile takes that one's place, not one here.
        all.iter()
            .filter(|p| !matches!(p.name.as_str(), "untrusted" | "trusted" | "basic-web"))
            .position(|p| p.name == name)
            .map(|i| 3 + i as u32)
    })
}

/// The full profile named `name` as declared in the user's sections, or `None`. Used by
/// the duplicate-name error, which reports the line the profile was first declared at.
pub fn lookup_http_hardening_profile_full(name: &str) -> Option<HttpHardeningProfile> {
    HTTP_HARDENING_PROFILES.with_borrow(|all| all.iter().find(|p| p.name == name).cloned())
}

/// The mask of a profile referenced by `name` from a `from <name>` clause. A profile
/// declared in the user's sections is used as-is; otherwise the implicit
/// `basic-web`/`trusted`/`untrusted` profiles are used. `auto` is refused: it is
/// a bind-only, per-connection choice (`profile_index` keeps it unset), and
/// `http_hardening_resolve` refuses it as a reserved name.
pub fn resolve_profile_mask(name: &str, _for_bind: bool) -> Result<u32, String> {
    if let Some(mask) = lookup_http_hardening_profile(name) {
        return Ok(mask);
    }
    match name {
        "untrusted" => Ok(HTTP_HRD_UNTRUSTED_DEFAULT),
        "trusted" => Ok(HTTP_HRD_TRUSTED_DEFAULT),
        "basic-web" => Ok(HTTP_HRD_BASIC_WEB_DEFAULT),
        _ => Err(format!("unknown http-hardening profile '{name}' (it must be declared before)")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn profile(name: &str, line: usize, mask: u32) -> HttpHardeningProfile {
        HttpHardeningProfile { name: name.to_string(), line, mask }
    }

    #[test]
    fn register_returns_existing_on_duplicate() {
        clear_http_hardening_profiles();
        register_http_hardening_profile(profile("p", 1, 0x1));
        let dup = register_http_hardening_profile(profile("p", 2, 0x2));
        assert_eq!(dup.as_ref().map(|p| p.line), Some(1));
        assert_eq!(dup.as_ref().map(|p| p.mask), Some(0x1));
        // A distinct name is registered and reported as new.
        assert!(register_http_hardening_profile(profile("q", 3, 0x4)).is_none());
    }

    #[test]
    fn resolve_profile_mask_uses_declared_and_implicit() {
        clear_http_hardening_profiles();
        register_http_hardening_profile(profile("p", 1, 0x1));
        assert_eq!(resolve_profile_mask("p", true), Ok(0x1));
        assert_eq!(resolve_profile_mask("untrusted", true), Ok(HTTP_HRD_UNTRUSTED_DEFAULT));
        assert_eq!(resolve_profile_mask("trusted", true), Ok(HTTP_HRD_TRUSTED_DEFAULT));
        // `auto` is a bind-only, per-connection choice: no mask resolves at parse time.
        assert!(resolve_profile_mask("auto", true).is_err());
        assert!(resolve_profile_mask("auto", false).is_err());
        assert!(resolve_profile_mask("q", true).is_err());
    }

    #[test]
    fn profile_index_auto_is_a_distinct_sentinel() {
        // `auto` is kept unset (HAProxy's NULL profile) until connection setup picks
        // `trusted` or `untrusted` from the source address; it is not `trusted` itself.
        assert_eq!(profile_index("auto"), Some(AUTO_PROFILE));
        assert_ne!(profile_index("auto"), profile_index("trusted"));
        assert_ne!(profile_index("auto"), profile_index("untrusted"));
        assert_ne!(AUTO_PROFILE, u32::MAX, "auto must not collide with NO_PROFILE");
    }
}
