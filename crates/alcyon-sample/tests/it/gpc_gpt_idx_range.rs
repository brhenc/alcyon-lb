// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
//! gpc/gpt array-index range check in the fetch/converter argument validation, in
//! `HAProxy`'s words ("BUG/MINOR: stick-table: reject invalid gpc/gpt array indexes", 3.5-dev12).
//!
//! The validator is `smp_check_gpc_gpt_idx` / `sample_conv_check_gpc_gpt_idx` in the argspec
//! table (`crates/alcyon-sample/src/argspec_table.rs`); an index outside 0..99 is refused with
//! "invalid array index <n>, must be between 0 and 99" (measured on the 3.6-dev1 oracle). The
//! fetch and converter paths share one check -- there is no per-keyword copy.

use alcyon_sample::argspec::check_typed_expr;

const RANGE_ERR: &str = "invalid array index 100, must be between 0 and 99";

/// One fetch or converter and the first-argument index it should be rejected with.
struct Row<'a> {
    /// The expression as it would appear after `set-var(txn.x)` or as a converter.
    expr: &'a str,
}

fn reject(expr: &str) -> String {
    check_typed_expr(expr, false)
        .err()
        .unwrap_or_else(|| panic!("expected {expr} to be refused, but it was accepted"))
}

fn accept(expr: &str) {
    check_typed_expr(expr, false)
        .unwrap_or_else(|e| panic!("expected {expr} to be accepted, but it was refused: {e}"))
}

#[test]
fn gpc_gpt_fetch_index_out_of_range_is_refused() {
    // Out of range: the index itself is what the validator rejects.
    for expr in [
        "sc_get_gpc(100,0)",
        "sc_get_gpt(100,0)",
        "sc_gpc_rate(100,0)",
        "sc_inc_gpc(100,0)",
        "sc_clr_gpc(100,0)",
        "src_get_gpc(100,st)",
        "src_get_gpt(100,st)",
    ] {
        let err = reject(expr);
        assert!(
            err.contains(RANGE_ERR),
            "{expr}: wanted {RANGE_ERR:?} in the refusal, got {err:?}"
        );
    }
}

#[test]
fn gpc_gpt_converter_index_out_of_range_is_refused() {
    // A converter only runs in `check_typed_expr` when it follows a fetch (a bare converter is
    // not a complete sample expression), so prefix with `src,` as in a `set-var` value.
    for expr in ["src,table_gpc(100,st)", "src,table_gpt(100,st)", "src,table_gpc_rate(100,st)"] {
        let err = reject(expr);
        assert!(
            err.contains(RANGE_ERR),
            "{expr}: wanted {RANGE_ERR:?} in the refusal, got {err:?}"
        );
    }
}

#[test]
fn gpc_gpt_index_within_range_is_accepted() {
    // 0 and 99 are the valid bounds (STKTABLE_MAX_DT_ARRAY_SIZE == 100).
    for expr in [
        "sc_get_gpc(0,0)",
        "sc_get_gpc(99,0)",
        "sc_get_gpt(99,0)",
        "sc_gpc_rate(99,0)",
        "src_get_gpc(0,st)",
        "src,table_gpc(0,st)",
        "src,table_gpc(99,st)",
        "src,table_gpt(99,st)",
        "src,table_gpc_rate(99,st)",
    ] {
        accept(expr);
    }
}
