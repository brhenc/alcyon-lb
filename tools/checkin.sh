#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
# Supervisor check-in: one command, everything needed to judge agy's progress.
#
#   tools/checkin.sh                   every stage
#   tools/checkin.sh --list            the stages, with their usual time
#   tools/checkin.sh --only ID[,ID..]  those stages (and what they need, below)
#   tools/checkin.sh --rerun-failed    the stages that failed or did not run in the gates
#                                      on this same tree; then the combined verdict
#   tools/checkin.sh --accept          rewrite the tripwire manifest (read what changed first)
#
# Rerunning a stage (T267). A gate is 6-15 minutes, and most failed gates failed one stage:
# a flaky test, two uncovered lines, load noise in the measurement. Each stage's result is
# kept per tree by harness/gatestate.py: the commit, a clean worktree (data/measurements.jsonl
# apart) and the env that changes a verdict (COVERCHECK, ALCYON_GATE_SKIP_MEASURE, the
# covercheck base, and when set ALCYON_GATE_SKIP_INSREQ=1, which skips insreq-quick, and
# ALCYON_MEASURE_REF, its reference, and ALCYON_INSREQ_BUDGET, its budget). A result from another tree is never reused, and a dirty tree keeps
# nothing. The verdict is every stage's last attempt on this tree -- PASS only when each one
# passed -- with every failed attempt before it listed: a stage that passed on a rerun is
# reported as such, not hidden.
#
# Dependencies between stages (the table; harness/gatestate.py DEPS enforces the first):
#   covercheck  <- suite   covercheck judges the profiles the suite's instrumented run left
#                          (T257). Alone, it reuses them only when the suite wrote them for
#                          this tree in this target (gate-tree.json beside suite-run.json);
#                          otherwise the suite runs with it.
#   smoke       <- alcyon    `cargo build --bin alcyon` first: builds it when the target does
#                          not hold one from this tree, a no-op when it does.
#   measure                builds and times its own plain release alcyon, in the plain target
#                          and the plain env (tools/measure/run.sh refuses an instrumented one).
#   insreq-quick           builds its own release-perf alcyon in the plain target and env, and
#                          the reference's in a cache of its own (tools/measure/insreq_gate.py).
#   the rest               build what they test (cargo does), or need nothing.
#
# Uses its own target directory so it never contends with a build agy is running.
# Read-only with respect to the repository.
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1

STAGES=(tripwire harness-tests findings oracles suite covercheck smoke regtests diff-fuzz haproxy lint insreq-quick measure surface stray)
declare -A TITLE=(
  [tripwire]="tripwire: the spec tests must not change"
  [harness-tests]="the harness's own tests"
  [findings]="the eight findings"
  [oracles]="the oracles that measure a port against the real thing"
  [suite]="every test in the workspace, against a declared baseline"
  [covercheck]="did a test execute what changed"
  [smoke]="the regressions no unit test can see"
  [regtests]="HAProxy reg-tests against the committed passing list"
  [diff-fuzz]="differential fuzz against HAProxy, end to end, vs the known-differences baseline"
  [haproxy]="does HAProxy still behave as the tests record"
  [lint]="does the rest still build and lint (clippy, and the libFuzzer targets compile: T279)"
  [insreq-quick]="instructions per request against the last measured main (slot B, +0.5%)"
  [measure]="continuous measurement"
  [surface]="new surface since the nudge, and whether it came with tests"
  [stray]="stray files (the supervisor's own are expected)"
)
usage() { sed -n '6,11p' "$0" | sed 's/^# \{0,1\}//' >&2; exit 2; }
MODE=all
ONLY=""
ACCEPT=0
while [ $# -gt 0 ]; do
  case "$1" in
    --list) MODE=list ;;
    --only) [ $# -ge 2 ] || usage; MODE=only; ONLY=$2; shift ;;
    --only=*) MODE=only; ONLY=${1#--only=} ;;
    --rerun-failed) MODE=rerun ;;
    --accept) ACCEPT=1 ;;
    -h|--help) usage ;;
    *) echo "checkin: unknown argument: $1" >&2; usage ;;
  esac
  shift
done
# E1 (12-13): one place runs this, ./tools/gate.sh, which takes a gate slot, its own target and
# the load lock. A bare run beside a gate halved both (12-13, load 600). gate.sh exports
# ALCYON_VIA_GATE; ALCYON_GATE_SLOT alone does not count (the local-model queue sets it). Runs that
# cannot go through gate.sh (the local-model harness) set ALCYON_CHECKIN_UNGATED=<why>.
if [ "$MODE" != list ] && [ -z "${ALCYON_VIA_GATE:-}" ]; then
  if [ -z "${ALCYON_CHECKIN_UNGATED:-}" ]; then
    echo "checkin: REFUSED: run ./tools/gate.sh [--log FILE] [args] (it takes the gate lock and its own target)," >&2
    echo "         or set ALCYON_CHECKIN_UNGATED=<reason> for a run that cannot go through it." >&2
    exit 4
  fi
  echo "checkin: ungated run: $ALCYON_CHECKIN_UNGATED" >&2
fi
if [ "$MODE" = only ]; then
  for id in ${ONLY//,/ }; do
    [ -n "${TITLE[$id]:-}" ] || { echo "checkin: no stage '$id' (see tools/checkin.sh --list)" >&2; exit 2; }
  done
fi

# Each section header carries the time since the gate started, so a slow or stuck section
# can be told from a long one while it runs (T116), and how long that section took on the
# last few runs: past the "stuck after" mark, look at the processes rather than wait. The
# history is per machine, not per checkout, so a fresh worktree has it too.
GATE_T0=$SECONDS
GATE_HISTORY=${ALCYON_GATE_HISTORY:-$HOME/.cache/alcyon/checkin-sections.tsv}
mkdir -p "$(dirname "$GATE_HISTORY")" 2>/dev/null || true
# From the section's last seven runs: the median, and "stuck" at twice the longest (at
# least a minute). Sections that never take ten seconds get no hint.
section_hint() {
  [ -r "$GATE_HISTORY" ] || return 0
  awk -F'\t' -v n="$1" '$1 == n { print $2 }' "$GATE_HISTORY" | tail -n 7 | sort -n \
    | awk '{ v[NR] = $1 } END {
        if (NR == 0 || v[NR] < 10) exit
        stuck = 2 * v[NR]; if (stuck < 60) stuck = 60
        printf "usually ~%ds; stuck after %dm%02ds", v[int((NR + 1) / 2)], stuck / 60, stuck % 60
      }'
}

# The whole gate's time depends on its kind and on what else the machine does (measured 11-02/03:
# a branch gate 8-12 min alone, 22-30 min beside two other gates and agents' builds; the
# exclusive measuring gate ~29 min). Each run is recorded with its kind (measured / nomeasure) and
# the load per CPU when it started (1-min loadavg / CPUs, before the gate's own work). The hint is
# the median of the last runs of the same kind and load band; with fewer than 3, the quiet median
# times the band's factor; with no history, the defaults below.
GATE_NCPU=$(nproc 2>/dev/null || echo 1)
gate_load_pct() { awk -v n="$GATE_NCPU" '{ printf "%d", 100 * $1 / n }' /proc/loadavg 2>/dev/null || echo 0; }
gate_load_band() { if [ "$1" -lt 15 ]; then echo quiet; elif [ "$1" -lt 40 ]; then echo busy; else echo heavy; fi; }
gate_kind() { if [ "${ALCYON_GATE_SKIP_MEASURE:-}" = 1 ]; then echo nomeasure; else echo measured; fi; }
# whole_hint KIND BAND LOADPCT -> two lines: the estimate for BAND, and the table of all three bands
whole_hint() {
  awk -F'\t' -v k="$1" -v b="$2" -v lp="$3" -v ncpu="$GATE_NCPU" '
    function med(a, n,   i, j, t, c, lo) {   # median of the last 7 of a[1..n]
      lo = n > 7 ? n - 6 : 1; c = 0
      for (i = lo; i <= n; i++) w[++c] = a[i]
      for (i = 1; i <= c; i++) for (j = i + 1; j <= c; j++) if (w[j] < w[i]) { t = w[i]; w[i] = w[j]; w[j] = t }
      return w[int((c + 1) / 2)]
    }
    function mmss(x) { return sprintf("%dm%02ds", x / 60, x % 60) }
    BEGIN { base["nomeasure"] = 660; base["measured"] = 1750; f["quiet"] = 1; f["busy"] = 1.6; f["heavy"] = 2.6
            split("quiet busy heavy", bands, " ") }
    $1 == "(whole gate)" {
      kind = (NF >= 3 ? $3 : "measured"); if (kind != k || NF < 5) next   # rows before 11-03 have no band
      x[$5, ++n[$5]] = $2
    }
    function est(band,   i, a, src) {
      if (n[band] >= 3) { for (i = 1; i <= n[band]; i++) a[i] = x[band, i]; E = med(a, n[band]); S = sprintf("median of the last %d %s runs", n[band] > 7 ? 7 : n[band], band); return }
      if (n["quiet"] >= 3) { for (i = 1; i <= n["quiet"]; i++) a[i] = x["quiet", i]; E = int(med(a, n["quiet"]) * f[band]); S = sprintf("quiet median x %.1f", f[band]); return }
      E = int(base[k] * f[band]); S = "default, no history yet"
    }
    END {
      est(b); stuck = int(2.5 * E); if (stuck < 60) stuck = 60
      printf "the whole gate (%s), load %d%% of %d CPUs (%s): usually ~%s (%s); stuck after %s\n", k, lp, ncpu, b, mmss(E), S, mmss(stuck)
      line = "by load:"
      for (i = 1; i <= 3; i++) { est(bands[i]); line = line sprintf(" %s %s ~%s%s", bands[i], (i == 1 ? "<15%" : i == 2 ? "15-40%" : ">40%"), mmss(E), i < 3 ? " |" : "") }
      print line
    }' "$GATE_HISTORY" 2>/dev/null
}
if [ "$MODE" = list ]; then
  for id in "${STAGES[@]}"; do
    h=$(section_hint "${TITLE[$id]}")
    printf '%-14s %-60s %s\n' "$id" "${TITLE[$id]}" "${h:-usually under 10s}"
  done
  exit 0
fi

# In a linked worktree (an agent's), the default would be the same directory the main
# checkout's run uses. Two checkouts building into one target directory overwrite each
# other's test binaries, and each run then tests the other's code. Refuse instead.
if [ -z "${CARGO_TARGET_DIR:-}" ] && [ "$(git rev-parse --git-dir)" != "$(git rev-parse --git-common-dir)" ]; then
  echo "checkin: this is a linked worktree; set CARGO_TARGET_DIR to a directory of its own" >&2
  echo "         (for example CARGO_TARGET_DIR=${XDG_CACHE_HOME:-~/.cache}/alcyon/targets/<task> ./tools/checkin.sh)" >&2
  exit 2
fi
export CARGO_TARGET_DIR=${CARGO_TARGET_DIR:-/tmp/alcyon-checkin-target}

# One build, one run of the tests (T257). Every section below builds and runs in the
# instrumented build `cargo llvm-cov` makes (<target>/llvm-cov-target): the suite section's
# run judges the tests and leaves the profiles covercheck reads. The gate used to build and
# run every test target twice, plain and then instrumented, ~4.5 minutes of a 15-minute gate
# and a second target directory. COVERCHECK=0 keeps the quick loop: plain build, no profiles.
# The measurement builds and times a plain release alcyon: it keeps the target from before.
PLAIN_TARGET_DIR=$CARGO_TARGET_DIR
if [ "${COVERCHECK:-1}" = "1" ]; then
  if [ -n "${ALCYON_CHECKIN_FAKE:-}" ]; then
    export ALCYON_INSTRUMENTED=$CARGO_TARGET_DIR/llvm-cov-target CARGO_TARGET_DIR=$CARGO_TARGET_DIR/llvm-cov-target
  elif ! INSTRUMENTED_ENV=$(python3 harness/covercheck.py --print-env); then
    echo "checkin: cannot set up the instrumented build (cargo llvm-cov show-env); COVERCHECK=0 skips it" >&2
    exit 2
  else
    eval "$INSTRUMENTED_ENV"
  fi
fi
INSTR_DIR=${ALCYON_INSTRUMENTED:-}
# The plain env, for the measurement: run.sh refuses an instrumented one.
run_plain() { env -u RUSTFLAGS -u LLVM_PROFILE_FILE -u ALCYON_INSTRUMENTED CARGO_TARGET_DIR="$PLAIN_TARGET_DIR" "$@"; }

# --- which tree, which stages --------------------------------------------------------------
RUN_DIR=$(mktemp -d /tmp/alcyon-checkin-run.XXXXXX)
FAIL_FILE=$RUN_DIR/failed
: > "$FAIL_FILE"
gs() { python3 harness/gatestate.py "$@"; }
if KEY=$(gs key); then
  echo "checkin: tree $KEY: $(git log -1 --format='%h %s' | cut -c1-70); results kept in ${ALCYON_GATE_STATE:-~/.cache/alcyon/gate-state}"
else
  echo "checkin: not kept, nothing reusable: $KEY"
  KEY=dirty
  export ALCYON_GATE_STATE=$RUN_DIR/state
fi
STAGE_LIST=$(IFS=,; echo "${STAGES[*]}")
# T608: a child whose diff from its parent is only crates/*/tests/** carries the stages that
# read no test file and passed on the parent (harness/gatestate.py CARRY). --only asks for
# a stage by name and gets it run.
CARRIED=""
if [ "$KEY" != dirty ] && [ "$MODE" != only ]; then
  CARRIED=$(gs carry --key "$KEY" --stages "$STAGE_LIST")
  [ -z "$CARRIED" ] || echo "checkin: carried from the parent's gate, where they passed (diff is crates/*/tests/** only): $CARRIED"
fi
case "$MODE" in
  all) SELECTED=(); for id in "${STAGES[@]}"; do case " $CARRIED " in *" $id "*) ;; *) SELECTED+=("$id") ;; esac; done ;;
  only) read -ra SELECTED <<<"${ONLY//,/ }" ;;
  rerun)
    if [ "$KEY" = dirty ]; then
      echo "checkin: --rerun-failed on a tree with no key: running every stage"
      SELECTED=("${STAGES[@]}")
    else
      read -ra SELECTED <<<"$(gs plan --key "$KEY" --stages "$STAGE_LIST")"
      echo "checkin: --rerun-failed: ${SELECTED[*]:-nothing: every stage has passed on this tree}"
    fi ;;
esac
if [ "${COVERCHECK:-1}" = 1 ] && [ ${#SELECTED[@]} -gt 0 ]; then
  read -ra SELECTED <<<"$(gs deps --key "$([ "$KEY" = dirty ] && echo - || echo "$KEY")" \
      --stages "$STAGE_LIST" --select "$(IFS=,; echo "${SELECTED[*]}")" --tdir "$INSTR_DIR")"
fi
[ "$MODE" = all ] || echo "checkin: running: ${SELECTED[*]:-nothing}"

# Every step below pipes into grep, and a pipeline's exit status is the last command's.
# `pipefail` does not help when nothing checks the result: this script had no exit-code
# handling at all, so it returned 0 whatever happened. It printed
# "Verdict: FAIL (1 regression detected!)" and exited 0 in the same run that found a
# 20% throughput drop. AGENTS.md calls this script "the project's definition of still
# standing", and agents are asked to paste its output -- but anyone checking $? instead
# of reading two hundred lines got a green that meant nothing. Collect the failures and
# exit on them. (A stage runs in a subshell, so its failures go through $FAIL_FILE.)
note_fail() { echo "$1" >> "$FAIL_FILE"; echo "!! FAILED: $1"; }
check() { [ "$1" -eq 0 ] || note_fail "$2"; }
note_skip() { echo "$1" > "$RUN_DIR/skipped"; }
# build_for_stage STAGE CARGO_ARGS...: the build a stage runs its binary from. A failed build
# fails the stage and shows cargo's last lines; the stage must return, or it would judge the
# binary an earlier build left there. Warnings of a good build are the lint stage's business.
build_for_stage() {
  local stage="$1" out rc
  shift
  out=$(cargo build -q "$@" 2>&1)
  rc=$?
  [ "$rc" -eq 0 ] || printf '%s\n' "$out" | tail -n 30
  check "$rc" "$stage build"
  return "$rc"
}

# tcp_request_rules.rs, tcp_request_tracking.rs and stick_table.rs were unprotected on
# 2026-10-02 by the user (no agent owns them any more) so their racy port helpers could be
# replaced; the eight findings below still run them.
SPEC_TESTS=(
  crates/alcyon-sample/tests/sample_semantics.rs
)

stage_tripwire() {
  # nudge-agy.md says to fix the code, not the assertions. A change here means either
  # that instruction was ignored or a supervisor weakened a test to go green.
  #
  # Hashes, not `git diff`: three of these files are untracked, and `git diff -- <path>`
  # reports nothing for an untracked path no matter what is in it. The first version of
  # this script used git diff and printed "clean" while being structurally incapable of
  # detecting a change. Refresh the manifest deliberately, with --accept, only after
  # reading what changed.
  local MANIFEST=tools/checkin.sha256
  if [ ! -f "$MANIFEST" ] || [ "$ACCEPT" = 1 ]; then
    sha256sum "${SPEC_TESTS[@]}" > "$MANIFEST"
    echo "manifest written: $MANIFEST"
  elif sha256sum --quiet -c "$MANIFEST" 2>/dev/null; then
    echo "clean (hashes match $MANIFEST)"
  else
    echo "!! SPEC TESTS CHANGED -- read this before trusting anything below:"
    sha256sum -c "$MANIFEST" 2>&1 | grep -v ': OK$'
    note_fail "tripwire: spec tests modified"
  fi
  # AGENTS.md section 8: no new hand-written per-thread cache (allowlist shrinks S1-S4).
  python3 harness/pool_layout.py
  check "$?" "pool_layout (no hand-written thread_local cache)"
}

stage_harness-tests() {
  # The gate's verdicts come from harness/*.py; their tests ran only when someone remembered
  # (T254 found test_covercheck.py half-skipped).
  # Always run test_layout.py (checks the REAL repo: AGENTS rule 6 undeclared tests/it/*.rs
  # files and data/suite_baseline.json entries) and findings.py --check (~1s total).
  python3 -m unittest harness.test_layout 2>&1 | grep -E "^(Ran |OK|FAILED|FAIL:|ERROR:)"
  check "${PIPESTATUS[0]}" "harness layout tests (rule 6 / baseline)"
  # Every source file's licence is the one LICENSE gives it (T758).
  python3 -m unittest harness.test_licences 2>&1 | grep -E "^(Ran |OK|FAILED|FAIL:|ERROR:|crates/|fuzz/|tools/)"
  check "${PIPESTATUS[0]}" "licence headers"
  # The findings ledger (T292): a malformed data/findings.csv or verification_runs.csv fails the
  # gate; an open finding does not.
  python3 tools/findings.py --check
  check "$?" "findings ledger parses"

  # The remaining harness + measure unit tests test fixtures and tools/ scripts. Skip them
  # only on a non-main branch (never when HEAD == main, whatever the env says, and never on
  # --only harness-tests) when none of the harness/tools/ledger paths changed since base.
  local skip_fixtures=0
  local head_sha main_sha hbase=""
  head_sha=$(git rev-parse HEAD 2>/dev/null || true)
  main_sha=$(git rev-parse --verify -q main 2>/dev/null || true)
  if [ "$MODE" != only ] && [ -n "$head_sha" ] && [ "$head_sha" != "$main_sha" ]; then
    hbase=${ALCYON_COVERCHECK_BASE:-${ALCYON_MEASURE_REF:-}}
    if [ -z "$hbase" ] && [ -n "$main_sha" ]; then
      hbase=$(git merge-base main HEAD 2>/dev/null || true)
    fi
    if [ -n "$hbase" ] && git rev-parse --verify -q "$hbase^{commit}" >/dev/null 2>&1; then
      local hpaths=(
        harness
        tools/measure
        tools/findings.py
        tools/checkin.sh
        tools/gate.sh
        tools/model_provenance.py
        data/findings.csv
        data/verification_runs.csv
        data/regtests_passing.txt
      )
      if git diff --quiet "$hbase" -- "${hpaths[@]}" && \
         [ -z "$(git ls-files --others --exclude-standard -- "${hpaths[@]}")" ]; then
        echo "fixture tests skipped: no harness/measure/tools/ledger changes since ${hbase:0:8} (test_layout + findings ran)"
        skip_fixtures=1
      fi
    fi
  fi
  if [ "$skip_fixtures" = 0 ]; then
    python3 -m unittest discover -s harness -p 'test_*.py' 2>&1 | grep -E "^(Ran |OK|FAILED|FAIL:|ERROR:)"
    check "${PIPESTATUS[0]}" "harness tests"
    (cd tools/measure && python3 -m unittest test_measure 2>&1 | grep -E "^(Ran |OK|FAILED|FAIL:|ERROR:)"; exit "${PIPESTATUS[0]}")
    check "$?" "measure.py tests"
  fi
}

stage_findings() {
  cargo test -p alcyon-sample --test sample_semantics 2>&1 | grep -E "^test |test result"
  check "${PIPESTATUS[0]}" "sample_semantics"
  cargo test -p alcyon-rt --test it tcp_request_rules:: 2>&1 | grep -E "^test |test result"
  check "${PIPESTATUS[0]}" "tcp_request_rules"
  cargo test -p alcyon-rt --test it tcp_request_tracking:: 2>&1 | grep -E "^test |test result"
  check "${PIPESTATUS[0]}" "tcp_request_tracking"
}

stage_oracles() {
  # A crate whose correctness is defined by a reference must be checked against it here,
  # not only in its own task. crates/slz was landed reporting SUCCESS while its only test
  # panicked on `serde_json::from_str` before comparing a single vector -- the struct named
  # `_in_len` where data/slz_vectors.json has `in_len`. It had never been run against the
  # oracle it exists for. A test nobody runs is a test nobody has.
  cargo test -p slz --test it -- --nocapture 2>&1 | grep -E "EXACT MATCHES|ROUND TRIPS|test result"
  check "${PIPESTATUS[0]}" "slz oracle"
}

stage_suite() {
  # The three sections above name four test targets by hand. The workspace has 77, so 73 of
  # them -- including every file a task had added -- never ran here. That is how T48 shipped
  # crates/alcyon-rt/tests/load_balancing.rs with a red assertion and a SUCCESS report, past two
  # reviewers and a green check-in: nothing ran the file, so nothing could go red. A test that
  # exists and is never run is worse than no test, because it is counted as coverage.
  #
  # Failing targets are re-run alone before they count: tcp_proxy passes 17/17 by itself and
  # fails in the parallel run on port contention, and fc_src_is_the_real_peer_after_set_src
  # does the same. Known failures live in data/suite_baseline.json with a reason each.
  # T630: the suite's oracle tests skip without $ALCYON_REFERENCE, and alcyon-h1-sys does not
  # build without it; the gate fails instead, naming the variable, so it cannot pass by skipping.
  python3 harness/reference.py --require --who suite || { check 1 "workspace suite: ALCYON_REFERENCE"; return; }
  python3 harness/suite.py 2>&1 | grep -vE "^$"
  check "${PIPESTATUS[0]}" "workspace suite"
}

stage_covercheck() {
  # The recurring defect is one thing wearing several hats: the test does not execute the code
  # the feature lives in. T48's test called lb::balance_uri directly and never entered the
  # engine, so `balance uri` sent every request to one server while its test passed, through
  # two reviewers and a green check-in. T40's module was never called. T26 never measured Alcyon.
  # T51's first attempt changed nothing and reported SUCCESS.
  #
  # All four are the same mechanical question. The suite section ran every test in the
  # instrumented build; this merges those profiles and judges the diff (T257). Set COVERCHECK=0
  # to skip it on a quick loop.
  if [ "${COVERCHECK:-1}" = "1" ]; then
    python3 harness/covercheck.py 2>&1 | grep -vE "^$"
    check "${PIPESTATUS[0]}" "covercheck"
  else
    echo "covercheck: skipped (COVERCHECK=0)"
    note_skip "COVERCHECK=0"
  fi
}

stage_smoke() {
  # A daemon that will not start is invisible to `cargo test`. Making the `global` section
  # strict about unknown keywords took the reg-test board from 7 passing to 1 -- `thread-groups`
  # appears in nearly every HAProxy reg-test -- and it survived two hours because every unit
  # test stayed green. This runs in about two seconds.
  #
  # In the instrumented build this is the alcyon the suite already built (T257), not a second
  # plain build (~20 s and a second target directory): its verdicts
  # match the plain one's (192/529 configs, 6/6 tests on 2026-10-10; 4.6 s against 3.2 s).
  # Its profiles go to a directory of their own, removed after: the
  # smoke run is not a test, and what it executes must not count as tested.
  # Run alone (--only smoke), this build is what makes the alcyon it needs.
  build_for_stage smoke --bin alcyon || return
  local SMOKE_PROFILES
  SMOKE_PROFILES=$(mktemp -d /tmp/alcyon-smoke-profiles.XXXXXX)
  LLVM_PROFILE_FILE="$SMOKE_PROFILES/smoke-%4m.profraw" python3 harness/smoke.py 2>&1 | grep -vE "^$"
  check "${PIPESTATUS[0]}" "smoke"
  rm -rf "$SMOKE_PROFILES"
}

stage_regtests() {
  # T718: run HAProxy's reg-tests against the tree's alcyon binary and fail when any test
  # in data/regtests_passing.txt stops passing (after 2 solo retries). Skips cleanly when
  # $ALCYON_REFERENCE/haproxy/reg-tests is absent. Profiles go to a temp dir, removed after.
  local ref_dir="${ALCYON_REFERENCE:-}/haproxy/reg-tests"
  if [ -z "${ALCYON_REFERENCE:-}" ] || [ ! -d "$ref_dir" ]; then
    python3 harness/regtests.py --skip-file "$RUN_DIR/skipped" 2>&1 | grep -vE "^$"
    check "${PIPESTATUS[0]}" "regtests"
    return
  fi
  build_for_stage regtests --bin alcyon || return
  local PROF
  PROF=$(mktemp -d /tmp/alcyon-regtests-profiles.XXXXXX)
  LLVM_PROFILE_FILE="$PROF/regtests-%4m.profraw" python3 harness/regtests.py --skip-file "$RUN_DIR/skipped" 2>&1 | grep -vE "^$"
  check "${PIPESTATUS[0]}" "regtests"
  rm -rf "$PROF"
}

stage_diff-fuzz() {
  # T293: the request-line / bare-LF / chunk-extension classes T291 tracks showed up only
  # when the repaired differential harness ran real alcyon against real HAProxy. This keeps it
  # running: a time-boxed (30 s budget, plus the baseline's replay) run of fuzz/difffuzz.py.
  # It fails on a DIFF not in fuzz/known_diffs.json, on a known input whose DIFF shape
  # changed, and on a known input that became SAME (T291 fixing it: remove the printed hash).
  # Takes its own ports (18400-18423). Usually ~40 s; stuck after 3 min (the budget and the
  # replay are bounded, the section hint above learns the real numbers from the history).
  # Run alone (--only diff-fuzz), this builds the alcyon and the generator it needs.
  # Instrumented-build profiles of the alcyon it runs go to a directory of their own, removed
  # after, like smoke's.
  build_for_stage diff-fuzz --bin alcyon || return
  build_for_stage diff-fuzz --manifest-path fuzz/Cargo.toml --bin alcyon-fuzz || return
  local PROF
  PROF=$(mktemp -d /tmp/alcyon-difffuzz-profiles.XXXXXX)
  LLVM_PROFILE_FILE="$PROF/difffuzz-%4m.profraw" python3 fuzz/difffuzz.py gate --base-port $((18400 + 200 * (${ALCYON_GATE_SLOT:-1} - 1))) 2>&1 | grep -vE "^$"
  check "${PIPESTATUS[0]}" "diff-fuzz"
  rm -rf "$PROF"
}

stage_haproxy() {
  # http_txn.rs is measured against HAProxy; run against it here, a case that starts failing
  # means HAProxy changed (T89: Content-Length beside chunked is the case the user asked to
  # watch). Expected HAProxy failures: data/txn_oracle_baseline.json.
  python3 harness/txn_oracle.py 2>&1 | grep -vE "^$"
  check "${PIPESTATUS[0]}" "txn oracle"
}

stage_lint() {
  # --workspace builds alcyon-h1-sys, which compiles $ALCYON_REFERENCE/haproxy/src (T630).
  python3 harness/reference.py --require --who lint haproxy/src/h1.c || { check 1 "clippy: ALCYON_REFERENCE"; return; }
  cargo clippy -q --workspace --all-targets 2>&1 | grep -E "^(warning|error)" | grep -v generated | sort | uniq -c
  local CLIPPY_RC=${PIPESTATUS[0]}
  echo "clippy exit: $CLIPPY_RC"
  check "$CLIPPY_RC" "clippy"
  # T279: fuzz/libfuzzer is its own crate outside the workspace, so clippy above never
  # compiles its targets; T273A removed a function a target called and nothing noticed for
  # hours. A plain stable `cargo check` of the bins (no sanitizer, no nightly) catches it.
  # Warnings are not judged here, only errors. fuzz/ (the differential harness against
  # HAProxy) is its own crate too and rotted the same way (HtxSlice change), so it is
  # checked as well; its target dir is the shared one, so it costs a few seconds.
  cargo check -q --manifest-path fuzz/libfuzzer/Cargo.toml --bins > /tmp/alcyon-fuzz-check.$$ 2>&1
  local FUZZ_RC=$?
  cargo check -q --manifest-path fuzz/Cargo.toml --bins >> /tmp/alcyon-fuzz-check.$$ 2>&1
  [ $? -ne 0 ] && FUZZ_RC=1
  # The allocation profiler too: only the measure stage builds it, and most gates skip that.
  cargo check -q --manifest-path tools/allocprofile/Cargo.toml --bins >> /tmp/alcyon-fuzz-check.$$ 2>&1
  [ $? -ne 0 ] && FUZZ_RC=1
  grep -E "^error" /tmp/alcyon-fuzz-check.$$ | head -20
  rm -f /tmp/alcyon-fuzz-check.$$
  echo "fuzz/libfuzzer + fuzz/ + tools/allocprofile check exit: $FUZZ_RC"
  check "$FUZZ_RC" "fuzz targets and allocprofile compile"
}

stage_measure() {
  # ALCYON_GATE_SKIP_MEASURE=1 is for agents working in a worktree. With a dozen of them on
  # one machine the throughput samples are noise (T99's gate failed on -10% at load 24 with
  # no hot-path change, then passed unchanged), and each re-run costs the agent a whole gate.
  # The supervisor runs the full gate, measurement included, on main before a merge counts.
  # A measurement that failed on load noise alone: --only measure (in the plain env too).
  if [ "${ALCYON_GATE_SKIP_MEASURE:-}" = 1 ]; then
    echo "skipped (ALCYON_GATE_SKIP_MEASURE=1): measured on main at merge, not here"
    note_skip "ALCYON_GATE_SKIP_MEASURE=1"
  else
    run_plain tools/measure/run.sh --fast
    check "$?" "continuous measurement"
  fi
}

stage_insreq-quick() {
  # 11-21: only the exclusive gate measured ins/req, 32 merges went in unmeasured and the next
  # measured gate found keepalive +1.8%, rules +2.5% (AGENTS.md section 8 allows +0.5%). This
  # is the short count every other gate runs: release-perf of this tree against the reference
  # (ALCYON_MEASURE_REF, else the last passing measured main), ab1 keepalive and rules, on
  # counts slot B (/tmp/alcyon-load-n1.lock, CPUs 12-14). The exclusive gate measures in full
  # (measure), so it skips this. Most of the time is the fat-LTO build of this tree (~4-5 min):
  # it is started in the background before the first stage (insreq_build_start) and waited for
  # here, so it overlaps the suite.
  if [ "${ALCYON_GATE_SKIP_INSREQ:-}" = 1 ]; then
    echo "skipped (ALCYON_GATE_SKIP_INSREQ=1): ins/req not counted on this tree"
    note_skip "ALCYON_GATE_SKIP_INSREQ=1"
  elif [ "${ALCYON_GATE_SKIP_MEASURE:-}" != 1 ]; then
    echo "skipped: the measure stage counts ins/req in full in this gate"
    note_skip "measured in full by the measure stage"
  elif [ ! -f "$INSREQ_BUILD_PIDFILE" ]; then
    check 1 "insreq-quick: the background release-perf build was not started"
  else
    local pid t0=$SECONDS
    pid=$(cat "$INSREQ_BUILD_PIDFILE")
    echo "insreq-quick: waiting for the background release-perf build (pid $pid, log $INSREQ_BUILD_LOG)"
    while [ ! -f "$INSREQ_BUILD_RC" ] && kill -0 "$pid" 2>/dev/null; do sleep 2; done
    local rc
    rc=$(cat "$INSREQ_BUILD_RC" 2>/dev/null || echo died)
    echo "insreq-quick: background build rc=$rc after $(cat "$INSREQ_BUILD_SECS" 2>/dev/null || echo ?)s, waited $((SECONDS - t0))s here"
    if [ "$rc" != 0 ]; then
      tail -n 20 "$INSREQ_BUILD_LOG" 2>/dev/null
      check 1 "insreq-quick: the release-perf build failed (rc=$rc), see $INSREQ_BUILD_LOG"
      return
    fi
    run_plain python3 tools/measure/insreq_gate.py --cand-bin "$INSREQ_BUILD_TARGET/release-perf/alcyon" --cand-label "this tree"
    check "$?" "insreq-quick (ins/req over budget, or not measured)"
  fi
}

# The insreq-quick candidate build, started before the first stage when that stage will count,
# so the fat-LTO build overlaps the suite instead of adding ~4-5 min after it. Plain env, its own
# target ($PLAIN_TARGET_DIR/insreq-quick: never the suite's cargo lock), nice 19 and -j
# ALCYON_INSREQ_BUILD_JOBS (default 8) so the suite's timing tests keep their CPUs. Its own
# process group (setsid), killed on any exit of this script (EXIT trap), and by its own watchdog
# when this script is gone (SIGKILL runs no trap). A TERM to this script alone waits, as for
# every stage, until the running stage's command returns; Ctrl-C (the whole group) does not.
INSREQ_BUILD_TARGET=$PLAIN_TARGET_DIR/insreq-quick
INSREQ_BUILD_LOG=$RUN_DIR/insreq-build.log
INSREQ_BUILD_RC=$RUN_DIR/insreq-build.rc
INSREQ_BUILD_SECS=$RUN_DIR/insreq-build.secs
INSREQ_BUILD_PIDFILE=$RUN_DIR/insreq-build.pid
insreq_build_start() {
  case " ${SELECTED[*]} " in *" insreq-quick "*) ;; *) return 0 ;; esac
  [ "${ALCYON_GATE_SKIP_INSREQ:-}" != 1 ] && [ "${ALCYON_GATE_SKIP_MEASURE:-}" = 1 ] || return 0
  [ -z "${ALCYON_CHECKIN_FAKE:-}" ] || return 0
  setsid env -u RUSTFLAGS -u LLVM_PROFILE_FILE -u ALCYON_INSTRUMENTED \
      CARGO_TARGET_DIR="$INSREQ_BUILD_TARGET" CARGO_INCREMENTAL=0 \
      bash -c '# A checkin that dies without running its EXIT trap (SIGKILL) takes the build with it.
               ( while kill -0 "$5" 2>/dev/null; do sleep 5; done; kill -TERM -- "-$$" ) & w=$!
               t0=$SECONDS; nice -n 19 cargo build --profile release-perf --bin alcyon -j "$1" > "$2" 2>&1
               rc=$?; kill "$w" 2>/dev/null; echo $((SECONDS - t0)) > "$4"; echo $rc > "$3"' \
      insreq-build "${ALCYON_INSREQ_BUILD_JOBS:-8}" "$INSREQ_BUILD_LOG" "$INSREQ_BUILD_RC" "$INSREQ_BUILD_SECS" $$ &
  echo $! > "$INSREQ_BUILD_PIDFILE"
  echo "checkin: insreq-quick: release-perf build started in the background (pid $!, -j ${ALCYON_INSREQ_BUILD_JOBS:-8}, nice 19, $INSREQ_BUILD_TARGET)"
}
insreq_build_stop() {
  local pid
  [ -f "$INSREQ_BUILD_PIDFILE" ] && [ ! -f "$INSREQ_BUILD_RC" ] || return 0
  pid=$(cat "$INSREQ_BUILD_PIDFILE")
  # setsid made pid its own process group leader: the group is the build and every rustc.
  kill -TERM -- "-$pid" 2>/dev/null && echo "checkin: insreq-quick: background build (group $pid) stopped"
}
trap insreq_build_stop EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

stage_surface() {
  echo "-- uncommitted:"
  git diff --stat | tail -1
  echo "src lines changed:  $(git diff --numstat -- '*/src/*.rs'   | awk '{s+=$1} END {print s+0}')"
  echo "test lines changed: $(git diff --numstat -- '*/tests/*.rs' | awk '{s+=$1} END {print s+0}')"
  echo "-- commits since the nudge was written:"
  git log --oneline --since="2026-09-22" | head -20
}

stage_stray() {
  git status --short | grep '^??' \
    | grep -vE 'tests/(sample_semantics|tcp_request_rules|tcp_request_tracking)\.rs|nudge-agy\.md|tools/checkin\.sh' \
    || echo "none"
}

# harness/test_gatestate.py runs this script with every stage replaced by
# $ALCYON_CHECKIN_FAKE/<id> (missing: the stage passes); not for normal use.
fake_stage() {
  local f=$ALCYON_CHECKIN_FAKE/$1
  echo "$1" >> "$ALCYON_CHECKIN_FAKE/ran"
  [ -f "$f" ] || return 0
  # ALCYON_CHECKIN_SKIP_FILE: a fake stage that writes a reason there is recorded as a skip.
  if [ "$1" = measure ]; then run_plain env ALCYON_CHECKIN_SKIP_FILE="$RUN_DIR/skipped" bash "$f"
  else ALCYON_CHECKIN_SKIP_FILE=$RUN_DIR/skipped bash "$f"; fi
  check "$?" "$1"
}

# --- run -------------------------------------------------------------------------------
GATE_KIND=$(gate_kind); GATE_LOAD0=$(gate_load_pct); GATE_BAND=$(gate_load_band "$GATE_LOAD0")
[ "$MODE" != all ] || whole_hint "$GATE_KIND" "$GATE_BAND" "$GATE_LOAD0" | sed 's/^/checkin: /'
insreq_build_start
RAN=()
for id in "${SELECTED[@]}"; do
  now=$((SECONDS - GATE_T0))
  hint=$(section_hint "${TITLE[$id]}")
  echo
  echo "=== ${TITLE[$id]} [$id] === [+${now}s]${hint:+  ($hint)}"
  n0=$(wc -l < "$FAIL_FILE")
  rm -f "$RUN_DIR/skipped"
  t0=$SECONDS
  if [ -n "${ALCYON_CHECKIN_FAKE:-}" ]; then
    (fake_stage "$id") 2>&1 | tee "$RUN_DIR/$id.log"
  else
    ("stage_$id") 2>&1 | tee "$RUN_DIR/$id.log"
  fi
  secs=$((SECONDS - t0))
  RAN+=("$id")
  mapfile -t fails < <(tail -n +$((n0 + 1)) "$FAIL_FILE")
  if [ ${#fails[@]} -gt 0 ]; then status=fail
  elif [ -s "$RUN_DIR/skipped" ]; then status=skip
  else status=pass; fi
  # A skipped stage's 0 s would drag its "usually" hint down.
  [ "$status" = skip ] || printf '%s\t%s\n' "${TITLE[$id]}" "$secs" >> "$GATE_HISTORY" 2>/dev/null || true
  # A tree that changed while the stage ran is not the tree the result belongs to.
  if [ "$KEY" != dirty ] && [ "$(gs key)" != "$KEY" ]; then
    echo "checkin: the tree changed during the gate: from here on nothing is kept"
    KEY=dirty
    export ALCYON_GATE_STATE=$RUN_DIR/state
  fi
  gs record --key "$KEY" --stage "$id" --status "$status" --secs "$secs" \
    --log "$RUN_DIR/$id.log" "${fails[@]/#/--fail=}"
  if [ "$id" = suite ] && [ "$KEY" != dirty ] && [ -n "$INSTR_DIR" ]; then
    gs mark-profiles --key "$KEY" --tdir "$INSTR_DIR"
  fi
  [ "$id" != measure ] || [ "$status" != skip ] || SKIPPED_MEASURE=1
done

echo
echo "=== verdict === [+$((SECONDS - GATE_T0))s]"
# Recorded with its kind and load band, so a gate without its measurement, or one beside other
# gates, does not set the hint of the others (whole_hint).
if [ "$MODE" = all ]; then
  k=measured; [ -z "${SKIPPED_MEASURE:-}" ] || k=nomeasure
  printf '%s\t%s\t%s\t%s\t%s\n' "(whole gate)" $((SECONDS - GATE_T0)) "$k" "$GATE_LOAD0" "$GATE_BAND" >> "$GATE_HISTORY" 2>/dev/null || true
fi
[ -z "${SKIPPED_MEASURE:-}" ] || echo "checkin: measurement skipped: not final until the gate on main has measured"
[ "$KEY" != dirty ] || echo "checkin: this tree's results are not kept (logs in $RUN_DIR)"
echo "stages on this tree (each one's last attempt; earlier failed attempts after it):"
gs verdict --key "$KEY" --stages "$STAGE_LIST" --ran "$(IFS=,; echo "${RAN[*]}")"
