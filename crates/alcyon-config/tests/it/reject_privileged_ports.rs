// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! `harden.reject-privileged-ports.{tcp,quic}` (`cfg_parse_reject_privileged_ports`,
//! src/cfgparse-global.c): exactly `on` or `off`; what follows is ignored. Measured on
//! HAProxy 3.6-dev1 (`haproxy -c`).

use alcyon_config::parse_str;

fn set(proto: &str, v: &str) -> Result<(Option<bool>, Option<bool>), String> {
    parse_str(&format!("global\n  harden.reject-privileged-ports.{proto} {v}\ndefaults\n  mode http\n"))
        .map(|c| c.global.map_or((None, None), |g| (g.reject_privileged_tcp, g.reject_privileged_quic)))
        .map_err(|e| e.to_string())
}

#[test]
fn each_protocol_has_its_own_switch() {
    assert_eq!(set("tcp", "on"), Ok((Some(true), None)));
    assert_eq!(set("tcp", "off"), Ok((Some(false), None)));
    assert_eq!(set("quic", "off"), Ok((None, Some(false))));
    assert_eq!(set("quic", "on more"), Ok((None, Some(true))));
}

#[test]
fn anything_but_on_and_off_is_refused() {
    for p in ["tcp", "quic"] {
        for v in ["", "ON", "1", "yes"] {
            let e = set(p, v).unwrap_err();
            assert!(e.contains(&format!("'harden.reject-privileged-ports.{p}' expects either 'on' or 'off'.")), "{v:?}: {e}");
        }
    }
    assert!(set("udp", "on").is_err());
}
