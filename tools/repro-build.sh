#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
# Reproducible release build of `alcyon` (M3 / T706).
#
# Remaps all build-environment paths for both rustc (`--remap-path-prefix`) and C/assembly
# dependencies compiled via `cc` (`ring`, `ringalcyon`: `-ffile-prefix-map` and
# `-Wa,--debug-prefix-map`), fixes `SOURCE_DATE_EPOCH`, `TZ=UTC`, `LC_ALL=C`, and
# `CARGO_INCREMENTAL=0`, and runs `cargo build --profile release-perf --bin alcyon --locked`.
#
# Usage:
#   tools/repro-build.sh [cargo build args...]
#
# Environment:
#   CARGO_TARGET_DIR      Target directory (default: <repo>/target)
#   CARGO_HOME            Cargo home directory (default: $HOME/.cargo)
#   CARGO_VENDOR_DIR      Optional vendored crates directory to remap to /cargo/vendor
#   SOURCE_DATE_EPOCH     Unix timestamp for ALCYON_DATE (default: git HEAD commit time)
#   ALCYON_REPRO_PROFILE  Cargo profile (default: release-perf)

set -euo pipefail

SRC_LOGICAL="$(cd "$(dirname "$0")/.." && pwd -L)"
SRC_REAL="$(cd "$(dirname "$0")/.." && pwd -P)"

CARGO_HOME_RAW="${CARGO_HOME:-$HOME/.cargo}"
if [ -d "$CARGO_HOME_RAW" ]; then
    CARGO_HOME_REAL="$(cd "$CARGO_HOME_RAW" && pwd -P)"
else
    CARGO_HOME_REAL="$CARGO_HOME_RAW"
fi

TARGET_RAW="${CARGO_TARGET_DIR:-$SRC_REAL/target}"
mkdir -p "$TARGET_RAW"
TARGET_REAL="$(cd "$TARGET_RAW" && pwd -P)"

PROFILE="${ALCYON_REPRO_PROFILE:-release-perf}"

# Deterministic locale, timezone, and incremental settings.
export TZ=UTC
export LC_ALL=C
export CARGO_INCREMENTAL=0
export CARGO_TARGET_DIR="$TARGET_REAL"

# Default SOURCE_DATE_EPOCH to HEAD commit time when inside a git tree.
if [ -z "${SOURCE_DATE_EPOCH:-}" ] && git -C "$SRC_REAL" rev-parse --is-inside-work-tree >/dev/null 2>&1; then
    SOURCE_DATE_EPOCH="$(git -C "$SRC_REAL" log -1 --format=%ct)"
    export SOURCE_DATE_EPOCH
fi

# Accumulate path remappings for rustc and C/asm compilers.
# Put realpaths and logical paths (when symlinked) so neither can leak.
RUST_REMAP=()
CC_REMAP=()

add_remap() {
    local from="$1"
    local to="$2"
    [ -n "$from" ] || return 0
    RUST_REMAP+=( "--remap-path-prefix=${from}=${to}" )
    CC_REMAP+=( "-ffile-prefix-map=${from}=${to}" "-Wa,--debug-prefix-map=${from}=${to}" )
}

# Remap cargo registry and git checkouts.
add_remap "${CARGO_HOME_RAW}/registry" "/cargo/registry"
if [ "$CARGO_HOME_REAL" != "$CARGO_HOME_RAW" ]; then
    add_remap "${CARGO_HOME_REAL}/registry" "/cargo/registry"
fi
if [ -L "${CARGO_HOME_RAW}/registry" ]; then
    REG_TARGET="$(cd "${CARGO_HOME_RAW}/registry" && pwd -P)"
    if [ "$REG_TARGET" != "${CARGO_HOME_RAW}/registry" ] && [ "$REG_TARGET" != "${CARGO_HOME_REAL}/registry" ]; then
        add_remap "$REG_TARGET" "/cargo/registry"
    fi
fi

add_remap "${CARGO_HOME_RAW}/git" "/cargo/git"
if [ "$CARGO_HOME_REAL" != "$CARGO_HOME_RAW" ]; then
    add_remap "${CARGO_HOME_REAL}/git" "/cargo/git"
fi

if [ -n "${CARGO_VENDOR_DIR:-}" ]; then
    add_remap "$CARGO_VENDOR_DIR" "/cargo/vendor"
    if [ -d "$CARGO_VENDOR_DIR" ]; then
        VENDOR_REAL="$(cd "$CARGO_VENDOR_DIR" && pwd -P)"
        if [ "$VENDOR_REAL" != "$CARGO_VENDOR_DIR" ]; then
            add_remap "$VENDOR_REAL" "/cargo/vendor"
        fi
    fi
fi

# Remap target directory and source tree (most specific last).
add_remap "$TARGET_RAW" "/target"
if [ "$TARGET_REAL" != "$TARGET_RAW" ]; then
    add_remap "$TARGET_REAL" "/target"
fi

add_remap "$SRC_LOGICAL" "/src/alcyon"
if [ "$SRC_REAL" != "$SRC_LOGICAL" ]; then
    add_remap "$SRC_REAL" "/src/alcyon"
fi

export RUSTFLAGS="${RUSTFLAGS:+${RUSTFLAGS} }${RUST_REMAP[*]}"
export CFLAGS="${CFLAGS:+${CFLAGS} }${CC_REMAP[*]}"

cd "$SRC_REAL"
exec cargo build --profile "$PROFILE" --bin alcyon --locked "$@"
