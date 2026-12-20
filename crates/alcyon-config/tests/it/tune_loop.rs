// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! `busy-polling`, `tune.maxpollevents`, `tune.events.max-events-at-once`, `tune.recv_enough`,
//! `tune.idletimer` (event-loop tuning globals), read as `HAProxy`'s `cfgparse-global.c` reads
//! them. Measured on 3.5-dev11 (`haproxy -c`): all five load with rc=0;
//! `tune.events.max-events-at-once 0` and `10001` are refused as "expects an integer argument
//! between 1 and 10000."; `tune.maxpollevents abc` is accepted (read as 0); a missing value is
//! "expects an integer argument."; `tune.idletimer 0` is accepted (disables detection) and a
//! negative value is refused as "unexpected character '-' in argument to <tune.idletimer>.";
//! `tune.recv_enough` with no argument is refused as "expects an integer argument.";
//! `busy-polling 1` is refused as "cannot handle unexpected argument '1'."

use alcyon_config::parse_str;

fn global(line: &str) -> alcyon_config::ast::GlobalSection {
    parse_str(&format!("global\n  {line}\n")).expect("accepted").global.expect("global")
}

fn refused(line: &str) -> String {
    parse_str(&format!("global\n  {line}\n")).expect_err(line).message
}

#[test]
fn busy_polling_loads_and_warns() {
    let g = global("busy-polling");
    assert!(g.load_warnings.iter().any(|w| w.text.contains("busy-polling")), "{:?}", g.load_warnings);
}

#[test]
fn maxpollevents_loads_and_warns() {
    let g = global("tune.maxpollevents 200");
    assert!(g.load_warnings.iter().any(|w| w.text.contains("tune.maxpollevents")), "{:?}", g.load_warnings);
}

#[test]
fn max_events_at_once_loads_and_warns() {
    let g = global("tune.events.max-events-at-once 10");
    assert!(g.load_warnings.iter().any(|w| w.text.contains("tune.events.max-events-at-once")), "{:?}", g.load_warnings);
}

#[test]
fn recv_enough_loads_and_warns() {
    let g = global("tune.recv_enough 10136");
    assert!(g.load_warnings.iter().any(|w| w.text.contains("tune.recv_enough")), "{:?}", g.load_warnings);
}

#[test]
fn idletimer_loads_and_warns() {
    let g = global("tune.idletimer 1000");
    assert!(g.load_warnings.iter().any(|w| w.text.contains("tune.idletimer")), "{:?}", g.load_warnings);
}

#[test]
fn max_events_at_once_range_is_checked() {
    for v in ["0", "10001"] {
        assert_eq!(
            refused(&format!("tune.events.max-events-at-once {v}")),
            "'tune.events.max-events-at-once' expects an integer argument between 1 and 10000."
        );
    }
    assert_eq!(refused("tune.events.max-events-at-once 1 2"), "'tune.events.max-events-at-once' cannot handle unexpected argument '2'.");
}

#[test]
fn maxpollevents_reads_abc_as_zero() {
    let g = global("tune.maxpollevents abc");
    assert_eq!(g.maxpollevents, Some(0));
    assert_eq!(refused("tune.maxpollevents"), "'tune.maxpollevents' expects an integer argument.");
    assert_eq!(refused("tune.maxpollevents 10 20"), "'tune.maxpollevents' cannot handle unexpected argument '20'.");
}

#[test]
fn idletimer_zero_is_accepted_and_negative_refused() {
    let g = global("tune.idletimer 0");
    assert_eq!(g.idletimer, Some(0));
    assert_eq!(refused("tune.idletimer -1"), "unexpected character '-' in argument to <tune.idletimer>.");
    assert_eq!(refused("tune.idletimer 10 20"), "'tune.idletimer' cannot handle unexpected argument '20'.");
    assert_eq!(
        refused("tune.idletimer"),
        "'tune.idletimer' expects a timer value between 0 and 65535 ms."
    );
}

#[test]
fn recv_enough_requires_an_argument() {
    assert_eq!(refused("tune.recv_enough"), "'tune.recv_enough' expects an integer argument.");
    assert_eq!(refused("tune.recv_enough 10 20"), "'tune.recv_enough' cannot handle unexpected argument '20'.");
}

#[test]
fn busy_polling_takes_no_argument() {
    assert_eq!(refused("busy-polling 1"), "'busy-polling' cannot handle unexpected argument '1'.");
}

#[test]
fn maxpollevents_is_capped_at_one_million() {
    assert_eq!(
        refused("tune.maxpollevents 1000001"),
        "'tune.maxpollevents' expects an integer value lower than or equal to 1000000."
    );
    assert_eq!(global("tune.maxpollevents 1000000").maxpollevents, Some(1000000));
}

#[test]
fn recv_enough_is_capped_at_int_max() {
    assert_eq!(
        refused("tune.recv_enough 3G"),
        "'tune.recv_enough' expects a size in bytes from 0 to 2147483647."
    );
    assert_eq!(global("tune.recv_enough 2147483647").recv_enough, Some(2147483647));
}

#[test]
fn idletimer_is_capped_at_65535_ms() {
    assert_eq!(
        refused("tune.idletimer 65536"),
        "'tune.idletimer' expects a timer value between 0 and 65535 ms."
    );
    assert_eq!(
        refused("tune.idletimer 999999999999999999999"),
        "timer overflow in argument <999999999999999999999> to <tune.idletimer>, maximum value is 65535 ms."
    );
}
