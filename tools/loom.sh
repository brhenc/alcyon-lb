#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
#
# The models of the structures several threads share, under loom (T751): every order the threads
# can take, by the memory model of the language. By hand, when one of those files changes and
# before a release. Arguments go to the test binary (a name, --nocapture).
# LOOM_MAX_PREEMPTIONS=<n> looks deeper than the tests' own limit, for longer.
set -eu
cd "$(dirname "$0")/.."
export RUSTFLAGS="--cfg loom ${RUSTFLAGS:-}"
export CARGO_TARGET_DIR="${ALCYON_LOOM_TARGET:-${CARGO_TARGET_DIR:-target}/loom}"
exec cargo test --release -p alcyon-stick-table --test loom -- "$@"
