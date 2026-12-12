#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
#
# tools/gate-split.sh [--rerun-failed] [--log-dir DIR] [--] [VAR=value ...]
#
# The supervisor's measuring gate in two parts, so a failure in the checks is found and fixed
# before the 13-minute measurement is paid for, and paid for once:
#
#   part 1, checks:   tools/gate.sh (not exclusive: every stage but measure, which a
#                     non-exclusive gate skips; ALCYON_GATE_SKIP_INSREQ=1, part 2 measures)
#   part 2, measure:  flock -x /tmp/alcyon-load.lock tools/gate.sh --exclusive --only measure
#                     -- only when part 1 passed and measure has not passed on this tree yet
#
# Fixing a failure in part 1: commit the fix and run this again. A fix that only touches
# crates/*/tests/** carries smoke, diff-fuzz, surface and measure from the parent's gate where
# they passed (harness/gatestate.py CARRY), so after a covercheck fix only the suite and the
# stages that read tests run. --rerun-failed (part 1) reruns only the failed stages of this
# same tree, e.g. a flaky test.
#
# Part 2 needs ALCYON_MEASURE_REF (the last measured main) as the full gate does; set it in the
# environment or pass ALCYON_MEASURE_REF=<sha> after `--`. The verdict part 2 prints is every
# stage's last attempt on this tree, so it is the whole gate's verdict.
#
# Exit: part 1's rc when it fails, else part 2's (0 when measure was already passed here).
set -uo pipefail
cd "$(git rev-parse --show-toplevel)" || exit 2
LOG_DIR=""
ARGS=()
EXTRA=()
while [ $# -gt 0 ]; do
  case "$1" in
    --rerun-failed) ARGS+=(--rerun-failed) ;;
    --log-dir) LOG_DIR=$2; shift ;;
    --) shift; EXTRA=("$@"); break ;;
    *) echo "usage: tools/gate-split.sh [--rerun-failed] [--log-dir DIR] [--] [VAR=value ...]" >&2; exit 2 ;;
  esac
  shift
done
for kv in "${EXTRA[@]}"; do export "${kv?}"; done
SHA=$(git rev-parse --short HEAD)
LOG_DIR=${LOG_DIR:-${TMPDIR:-/tmp}/alcyon-gate-split-$SHA}
mkdir -p "$LOG_DIR"

# Both parts, and the key lookup between them, run with the same env: the tree key includes
# ALCYON_GATE_SKIP_INSREQ, so a part 2 without it filed its verdict under another key and reported
# every part 1 stage as "not run" (12-05, 98caab26). Part 2's measure counts ins/req itself.
export ALCYON_GATE_SKIP_INSREQ=1
echo "gate-split: part 1 (checks) on $SHA, log $LOG_DIR/checks.log"
./tools/gate.sh --log "$LOG_DIR/checks.log" "${ARGS[@]}"
rc=$?
if [ $rc -ne 0 ]; then
  echo "gate-split: part 1 failed (rc=$rc); no measurement. Fix, commit, and run tools/gate-split.sh"
  echo "            again (a crates/*/tests/**-only fix carries what passed), or --rerun-failed."
  exit $rc
fi

KEY=$(python3 harness/gatestate.py key) || { echo "gate-split: no tree key ($KEY); is the tree dirty?" >&2; exit 2; }
if [ "$(python3 harness/gatestate.py status --key "$KEY" --stage measure)" = pass ]; then
  echo "gate-split: measure already passed on this tree (or carried from the parent): no part 2;"
  echo "            part 1's verdict above is the whole gate's"
  exit 0
fi
[ -n "${ALCYON_MEASURE_REF:-}" ] || echo "gate-split: warning: ALCYON_MEASURE_REF is not set" >&2
echo "gate-split: part 2 (measure) on $SHA, log $LOG_DIR/measure.log"
flock -o -x /tmp/alcyon-load.lock ./tools/gate.sh --exclusive --only measure --log "$LOG_DIR/measure.log"
