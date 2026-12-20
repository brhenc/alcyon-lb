// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
// Derived from HAProxy src/ssl_utils.c (`curves_list`, `sample_conv_curve2name`).

//! Re-export of the `curves_list` table, which lives in `alcyon-config` so the parser
//! can validate `curves` lists. `alcyon-sample` keeps the path it has always had.

pub use alcyon_config::curve::*;
