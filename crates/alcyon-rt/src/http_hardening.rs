// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
//! The `http-hardening` profile registry: the profiles a bind can reference, and the
//! mask of options each one currently has on.
//!
//! Built once at engine start (`build_shared_state`) from the config's
//! `http-hardening` sections plus the three implicit profiles (`basic-web`, `trusted`,
//! `untrusted`), and
//! read per request by the H1 parser through the listener's index. `set http-hardening`
//! flips a bit of a profile's mask at run time; the next request on a bind that uses the
//! profile sees the new mask. Reads are a plain (write-free) atomic load, writes are a
//! single atomic store from the CLI handler.

use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, OnceLock};

/// One profile in the registry. `mask` is the live mask of on-options, in
/// `alcyon_proto::HTTP_HRD_*` bits; `initial` is the mask the config built it with, kept
/// so tests can restore it.
pub struct ProfileEntry {
    pub name: String,
    pub implicit: AtomicBool,
    pub mask: AtomicU32,
    pub initial: AtomicU32,
}

/// The index stored on a listener/session when it references no profile.
pub const NO_PROFILE: u32 = u32::MAX;

/// The `http-hardening auto` sentinel, kept unset (HAProxy's `NULL` profile)
/// until connection setup resolves it from the source address.
pub const AUTO_PROFILE: u32 = alcyon_proto::http_hardening::AUTO_PROFILE;

/// The registry indices of the two implicit profiles `auto` resolves to. The
/// registry is built with `untrusted` first and `trusted` second
/// (`build_shared_state`); a user section redefining either keeps its index.
pub const UNTRUSTED_PROFILE: u32 = 0;
pub const TRUSTED_PROFILE: u32 = 1;

/// Whether `addr` is an untrusted source, per `is_ip_untrusted` in `HAProxy`'s
/// `src/tools.c`: an IPv4 address trusted only in `0.0.0.0/8`, `10.0.0.0/8`,
/// `127.0.0.0/8`, `169.254.0.0/16`, `172.16.0.0/12` and `192.168.0.0/16`; an
/// IPv6 address trusted only in `fc00::/7`, `fe80::/10` and `fec0::/10` (plus
/// `::` and `::1` when the upper 64 bits are zero), with IPv4-mapped addresses
/// decided by the IPv4 check. Anything else is untrusted.
#[must_use]
pub fn is_ip_untrusted(addr: &std::net::SocketAddr) -> bool {
    match addr.ip() {
        std::net::IpAddr::V4(v4) => !ipv4_trusted(v4),
        std::net::IpAddr::V6(v6) => {
            let hi = u64::from_be_bytes(v6.octets()[0..8].try_into().expect("ipv6 hi"));
            let lo = u64::from_be_bytes(v6.octets()[8..16].try_into().expect("ipv6 lo"));
            if hi != 0 {
                // fc00::/7, fe80::/10, fec0::/10.
                !((hi >> 57) == 0b111_1110
                    || (hi >> 54) == 0b1111_1110_10
                    || (hi >> 54) == 0b1111_1110_11)
            } else if (lo >> 32) == 0xFFFF {
                // IPv4-mapped: the low 32 bits decide, as for an IPv4 address.
                !ipv4_trusted(std::net::Ipv4Addr::from((lo & 0xFFFF_FFFF) as u32))
            } else {
                // Only `::` and `::1` are trusted.
                lo > 1
            }
        }
    }
}

fn ipv4_trusted(v4: std::net::Ipv4Addr) -> bool {
    let o = v4.octets();
    matches!(
        o,
        [0, ..] | [10, ..] | [127, ..] | [169, 254, ..] | [172, 16..=31, ..] | [192, 168, ..]
    )
}

/// Resolve a bind's `http-hardening auto`, or no profile, to a profile index from the
/// source address of the session, as the mux fallbacks do:
/// `untrusted` when a source address exists and is untrusted, `trusted`
/// otherwise (including no source address, e.g. a unix socket).
#[must_use]
pub fn resolve_auto(src: Option<std::net::SocketAddr>) -> u32 {
    if src.is_some_and(|a| is_ip_untrusted(&a)) {
        UNTRUSTED_PROFILE
    } else {
        TRUSTED_PROFILE
    }
}

static REGISTRY: OnceLock<Arc<Vec<ProfileEntry>>> = OnceLock::new();

/// Build the registry from the config. Called once per engine; in a process that builds
/// more than one engine (the tests) the registry is shared, so the same-shape case is
/// updated in place. A different shape (a different number of profiles or a different
/// name) is a bug: the registry cannot hold two profile sets and a test that does that
/// must spawn its own process.
pub fn init(profiles: Vec<(String, bool, u32)>) {
    if let Some(reg) = REGISTRY.get() {
        assert_eq!(reg.len(), profiles.len(), "http-hardening registry shape changed");
        for (entry, (name, implicit, mask)) in reg.iter().zip(profiles) {
            assert_eq!(entry.name, name, "http-hardening registry shape changed");
            entry.implicit.store(implicit, Ordering::Relaxed);
            entry.initial.store(mask, Ordering::Relaxed);
            entry.mask.store(mask, Ordering::Relaxed);
        }
        return;
    }
    let entries: Vec<ProfileEntry> = profiles
        .into_iter()
        .map(|(name, implicit, mask)| ProfileEntry {
            name,
            implicit: AtomicBool::new(implicit),
            mask: AtomicU32::new(mask),
            initial: AtomicU32::new(mask),
        })
        .collect();
    let _ = REGISTRY.set(Arc::new(entries));
}

/// Restore every profile's mask to the one the config built it with. Test-only: the
/// engine never calls this.
pub fn reset_masks() {
    // A test may call this before any engine built the registry: nothing to restore.
    if let Some(reg) = registry() {
        for e in reg.iter() {
            e.mask.store(e.initial.load(Ordering::Relaxed), Ordering::Relaxed);
        }
    }
}

/// The registry. The engine builds it before any listener or CLI command exists, so a
/// caller always has it; a session built by a test that never went through
/// `build_shared_state` panics here instead of answering with an empty profile.
pub fn registry() -> Option<&'static [ProfileEntry]> {
    REGISTRY.get().map(|reg| reg.as_slice())
}

/// The live mask of profile `idx` (0 when `idx` is out of range). Per-request read: one
/// plain load.
pub fn mask_at(idx: u32) -> u32 {
    registry().and_then(|reg| reg.get(idx as usize)).map_or(0, |e| e.mask.load(Ordering::Relaxed))
}

/// Store a whole mask (the `set ... all on|off` case).
pub fn set_mask(idx: u32, mask: u32) {
    let entry = registry().and_then(|reg| reg.get(idx as usize)).expect("profile index is in range");
    entry.mask.store(mask, Ordering::Relaxed);
}

/// The mask for the requests of a session of profile `idx` whose source is `src`
/// ([`resolve_auto`] when the bind names no profile). 0 with [`NO_PROFILE`].
#[inline]
pub fn request_mask(idx: u32, src: Option<&std::net::SocketAddr>) -> u32 {
    match idx {
        NO_PROFILE => 0,
        AUTO_PROFILE => mask_at(resolve_auto(src.copied())),
        idx => mask_at(idx),
    }
}

/// The mask for the responses of a server of profile `idx`: `trusted` when it names none
/// or `auto`, whatever its address.
#[inline]
pub fn response_mask(idx: Option<u32>) -> u32 {
    mask_at(idx.filter(|&i| i != AUTO_PROFILE).unwrap_or(TRUSTED_PROFILE))
}

/// The options of profile `idx`, as `(number, name, dir, on)` rows in option order.
pub fn options_at(idx: u32) -> Vec<(u32, &'static str, &'static str, bool)> {
    let entry = registry().and_then(|reg| reg.get(idx as usize)).expect("profile index is in range");
    let mask = entry.mask.load(Ordering::Relaxed);
    let mut rows = Vec::new();
    for opt in alcyon_proto::HTTP_HARDENING_OPTIONS.iter() {
        rows.push((opt.number, opt.name, opt.dir, mask & opt.bit != 0));
    }
    rows
}

/// The `show http-hardening <name>` row for one option: `"<n> <name>"` padded to column 44,
/// then the direction (`req`/`res`/`-`, from the option table), then the state.
pub fn row(number: u32, name: &str, dir: &str, on: bool) -> String {
    let label = format!("{number:2} {name}");
    let mut out = String::with_capacity(64);
    out.push_str(&label);
    while out.len() < 45 {
        out.push(' ');
    }
    out.push_str(dir);
    while out.len() < 50 {
        out.push(' ');
    }
    out.push_str(if on { "on" } else { "off" });
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, SocketAddr};
    use std::str::FromStr as _;

    fn v4(a: u8, b: u8, c: u8, d: u8) -> SocketAddr {
        SocketAddr::new(IpAddr::from([a, b, c, d]), 1234)
    }

    fn v6(s: &str) -> SocketAddr {
        SocketAddr::new(IpAddr::from_str(s).expect("ipv6 literal"), 1234)
    }

    #[test]
    fn untrusted_ipv4_is_the_oracle_trusted_table_negated() {
        // `ipv4_trusted` (src/tools.c): 0.0.0.0/8, 10.0.0.0/8, 127.0.0.0/8,
        // 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16. Everything else is untrusted.
        for trusted in [
            (0, 0, 0, 0), (0, 255, 0, 1), (10, 0, 0, 1), (10, 255, 255, 254),
            (127, 0, 0, 1), (127, 255, 0, 1), (169, 254, 0, 1), (169, 254, 255, 255),
            (172, 16, 0, 1), (172, 31, 255, 255), (192, 168, 0, 1), (192, 168, 255, 255),
        ] {
            assert!(!is_ip_untrusted(&v4(trusted.0, trusted.1, trusted.2, trusted.3)),
                "{trusted:?} must be trusted");
        }
        for untrusted in [
            (1, 0, 0, 1), (11, 0, 0, 1), (100, 64, 0, 1), (169, 253, 0, 1),
            (172, 15, 0, 1), (172, 32, 0, 1), (192, 167, 0, 1), (192, 169, 0, 1),
            (198, 18, 0, 1), (203, 0, 113, 1), (8, 8, 8, 8), (224, 0, 0, 1),
            (255, 255, 255, 255),
        ] {
            assert!(is_ip_untrusted(&v4(untrusted.0, untrusted.1, untrusted.2, untrusted.3)),
                "{untrusted:?} must be untrusted");
        }
    }

    #[test]
    fn untrusted_ipv6_follows_hi_lo_and_mapped_rules() {
        // hi != 0: trusted only in fc00::/7, fe80::/10, fec0::/10.
        for trusted in ["fc00::1", "fdff:ffff::1", "fe80::1", "febf:ffff::1", "fec0::1", "feff:ffff::1"] {
            assert!(!is_ip_untrusted(&v6(trusted)), "{trusted} must be trusted");
        }
        for untrusted in ["2606:4700::1", "fe40::1", "fe00::1", "ff02::1", "2001:db8::1"] {
            assert!(is_ip_untrusted(&v6(untrusted)), "{untrusted} must be untrusted");
        }
        // hi == 0: `::` and `::1` trusted, `lo > 1` untrusted.
        assert!(!is_ip_untrusted(&v6("::")));
        assert!(!is_ip_untrusted(&v6("::1")));
        assert!(is_ip_untrusted(&v6("::2")));
        // The mapped branch takes precedence over the `lo > 1` rule: `::ffff:0:1`
        // is the IPv4 address 0.0.0.1, trusted by the /8 above.
        assert!(!is_ip_untrusted(&v6("::ffff:0:1")));
        // IPv4-mapped: the IPv4 check decides on the low 32 bits.
        assert!(!is_ip_untrusted(&v6("::ffff:127.0.0.1")));
        assert!(!is_ip_untrusted(&v6("::ffff:10.1.2.3")));
        assert!(is_ip_untrusted(&v6("::ffff:8.8.8.8")));
    }

    #[test]
    fn resolve_auto_picks_untrusted_only_for_a_known_non_local_source() {
        // Measured on 3.6-dev1: 127.0.0.1 -> trusted (found 20, fixed 0);
        // 192.0.2.1 -> untrusted (found 20, fixed 16). No source address
        // (unix socket) resolves trusted, as in the mux fallback.
        assert_eq!(resolve_auto(Some(v4(127, 0, 0, 1))), TRUSTED_PROFILE);
        assert_eq!(resolve_auto(Some(v4(192, 168, 1, 9))), TRUSTED_PROFILE);
        assert_eq!(resolve_auto(Some(v4(192, 0, 2, 1))), UNTRUSTED_PROFILE);
        assert_eq!(resolve_auto(Some(v4(8, 8, 8, 8))), UNTRUSTED_PROFILE);
        assert_eq!(resolve_auto(Some(v6("::1"))), TRUSTED_PROFILE);
        assert_eq!(resolve_auto(Some(v6("2606:4700::1"))), UNTRUSTED_PROFILE);
        assert_eq!(resolve_auto(None), TRUSTED_PROFILE);
    }
}
