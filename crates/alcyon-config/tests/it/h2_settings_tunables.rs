// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! `tune.h2.header-table-size`, `tune.h2.initial-window-size`, `tune.h2.fe.initial-window-size`
//! and `tune.h2.max-frame-size`, as `h2_parse_header_table_size` /
//! `h2_parse_initial_window_size` / `h2_parse_max_frame_size` (`mux_h2.c`), read once at load.
//! Measured with `haproxy -c` on 3.5-dev11 (T281): each takes one numeric argument, with the
//! range and message below; the values reach the data path in `alcyon-rt`
//! (`tests/it/h2_settings_tunables.rs` drives them).

use alcyon_config::{parse_str, Config};

/// Parse just the global section and return it.
fn global(line: &str) -> Result<Config, String> {
    parse_str(&format!("global\n\t{line}\n")).map_err(|e| e.message)
}

#[test]
fn the_values_are_read() {
    let g = |line: &str| global(line).unwrap().global.expect("global");
    assert_eq!(g("tune.h2.header-table-size 8192").h2_header_table_size, Some(8192));
    assert_eq!(g("tune.h2.header-table-size 4096").h2_header_table_size, Some(4096));
    assert_eq!(g("tune.h2.header-table-size 65536").h2_header_table_size, Some(65536));
    assert_eq!(g("tune.h2.initial-window-size 100000").h2_initial_window_size, Some(100000));
    assert_eq!(g("tune.h2.fe.initial-window-size 200000").h2_fe_initial_window_size, Some(200000));
    assert_eq!(g("tune.h2.max-frame-size 32768").h2_max_frame_size, Some(32768));
    assert_eq!(g("tune.h2.max-frame-size 16384").h2_max_frame_size, Some(16384));
    assert_eq!(g("tune.h2.max-frame-size 16777215").h2_max_frame_size, Some(16777215));
}

#[test]
fn the_header_table_size_has_a_range() {
    // Too small (L1) and too big, with the exact message.
    for v in ["1024", "4095", "65537", "100000"] {
        let e = global(&format!("tune.h2.header-table-size {v}")).unwrap_err();
        assert!(
            e.contains("'tune.h2.header-table-size' expects a numeric value between 4096 and 65536."),
            "{v}: {e}"
        );
    }
}

#[test]
fn the_initial_window_size_must_be_positive() {
    // A negative value (L3), and an `int` overflow (L4) both give the same message.
    for v in ["-1", "2147483648"] {
        for kw in ["tune.h2.initial-window-size", "tune.h2.fe.initial-window-size"] {
            let e = global(&format!("{kw} {v}")).unwrap_err();
            assert!(
                e.contains(&format!("'{kw}' expects a positive numeric value.")),
                "{kw} {v}: {e}"
            );
        }
    }
}

#[test]
fn the_max_frame_size_has_a_range() {
    // Too small (L2) and too big, with the exact message.
    for v in ["1000", "16383", "16777216", "100000000"] {
        let e = global(&format!("tune.h2.max-frame-size {v}")).unwrap_err();
        assert!(
            e.contains("'tune.h2.max-frame-size' expects a numeric value between 16384 and 16777215."),
            "{v}: {e}"
        );
    }
}

#[test]
fn each_keyword_takes_one_argument() {
    for kw in [
        "tune.h2.header-table-size",
        "tune.h2.initial-window-size",
        "tune.h2.fe.initial-window-size",
        "tune.h2.max-frame-size",
    ] {
        let e = global(&format!("{kw} 5 6")).unwrap_err();
        assert!(
            e.contains(&format!("'{kw}' cannot handle unexpected argument '6'.")),
            "{kw}: {e}"
        );
    }
}
