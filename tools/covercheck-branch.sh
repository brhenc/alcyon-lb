#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
#
# tools/covercheck-branch.sh [BASE] [-- EXTRA_SELECTION...]
#
# covercheck for one branch before it goes into a batch gate (12-05: a gate failed on
# covercheck after 25 minutes; this takes about two). Runs harness/covercheck.py --tests with
# the tests the branch itself changed or added:
#   crates/<crate>/tests/it/<mod>.rs  ->  <crate>:it:<mod>::
#   crates/<crate>/tests/<name>.rs    ->  <crate>:<name>
# (covercheck adds the changed crates' lib unit tests). BASE defaults to the merge-base with
# main. EXTRA_SELECTION adds <crate>:<target>[:<filter>] items, for changed code that an
# existing, unchanged test is meant to run.
#
# Builds into its own target, ${CARGO_TARGET_DIR:-~/ibex-targets/<branch>}-cov (instrumented;
# never the plain target), under nice. Takes no gate or load lock: do not run it while a
# measuring gate runs. Advisory like --tests: it lists the changed lines the selected tests did
# not run; a line another test runs shows there too, and the gate decides.
set -uo pipefail
cd "$(git rev-parse --show-toplevel)" || exit 2
BASE=${1:-}
[ "$BASE" = "--" ] && BASE=""
[ -n "$BASE" ] && shift
[ "${1:-}" = "--" ] && shift
BASE=${BASE:-$(git merge-base main HEAD)}
SEL=()
while read -r f; do
  if [[ $f =~ ^crates/([^/]+)/tests/it/([A-Za-z0-9_]+)\.rs$ ]]; then
    [ "${BASH_REMATCH[2]}" = main ] || SEL+=("${BASH_REMATCH[1]}:it:${BASH_REMATCH[2]}::")
  elif [[ $f =~ ^crates/([^/]+)/tests/([A-Za-z0-9_]+)\.rs$ ]]; then
    SEL+=("${BASH_REMATCH[1]}:${BASH_REMATCH[2]}")
  fi
done < <(git diff --name-only --diff-filter=AM "$BASE" HEAD -- 'crates/*/tests/*.rs' 'crates/*/tests/it/*.rs')
SEL+=("$@")
if [ ${#SEL[@]} -eq 0 ]; then
  echo "covercheck-branch: the branch changes no test file; name a selection after --" >&2
  exit 2
fi
BR=$(git rev-parse --abbrev-ref HEAD | tr / -)
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$HOME/ibex-targets/$BR}-cov"
echo "covercheck-branch: base $(git log -1 --format='%h %s' "$BASE" | cut -c1-60)"
echo "covercheck-branch: target $CARGO_TARGET_DIR; tests: ${SEL[*]}"
ARGS=()
for s in "${SEL[@]}"; do ARGS+=(--tests "$s"); done
ALCYON_COVERCHECK_BASE=$BASE exec nice -n 19 python3 harness/covercheck.py "${ARGS[@]}"
