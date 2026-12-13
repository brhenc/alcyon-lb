#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
#
# First free counts-only measure slot (instruction counts, never timing claims; slot A,
# /tmp/alcyon-load.lock CPUs 4-6, stays the only slot for timing). Holds the slot's lock while
# the command runs and exports ALCYON_MEASURE_CPUS (what insreq.sh reads) and ALCYON_MEASURE_SLOT.
#
#   tools/measure/slot.sh [--wait] [A] -- <cmd> [args...]
#
#   A  /tmp/alcyon-load.lock     CPUs 4,5,6     (the timing slot; only when named, never a fallback)
#   B  /tmp/alcyon-load-n1.lock  CPUs 12,13,14  (node 1; ALCYON_SLOT_B_CPUS on a smaller host)
#   C  /tmp/alcyon-load-n2.lock  CPUs 20,21,22  (node 2; load on 16-23)
#   D  /tmp/alcyon-load-n3.lock  CPUs 28,29,30  (node 3, shared with another project; only
#                                              when ALCYON_MEASURE_SLOT_D=1)
#
# Tries B, C, D in order without blocking. All held: exit 75 (EX_TEMPFAIL) and the command is not
# run; with --wait, retry every ALCYON_SLOT_POLL_SECS (default 5) until one frees up.
# ALCYON_SLOT_LOCK_DIR replaces /tmp for the lock files (tests).
set -u
WAIT=0
ONLY_A=0
[ "${1:-}" = --wait ] && { WAIT=1; shift; }
[ "${1:-}" = A ] && { ONLY_A=1; shift; }
[ "${1:-}" = -- ] && shift
[ $# -ge 1 ] || { sed -n '5,20p' "$0"; exit 2; }
D=${ALCYON_SLOT_LOCK_DIR:-/tmp}
SLOTS="B:$D/alcyon-load-n1.lock:${ALCYON_SLOT_B_CPUS:-12,13,14} C:$D/alcyon-load-n2.lock:20,21,22"
[ "${ALCYON_MEASURE_SLOT_D:-}" = 1 ] && SLOTS="$SLOTS D:$D/alcyon-load-n3.lock:28,29,30"
[ $ONLY_A = 1 ] && SLOTS="A:$D/alcyon-load.lock:4,5,6"
while :; do
  for s in $SLOTS; do
    IFS=: read -r name lock cpus <<< "$s"
    exec 9>>"$lock" || continue
    if flock -n 9; then
      export ALCYON_MEASURE_CPUS=$cpus ALCYON_MEASURE_SLOT=$name
      echo "slot.sh: slot $name (CPUs $cpus)" >&2
      # The child inherits fd 9 and so the lock; it is released when the last holder exits.
      "$@"; exit $?
    fi
    exec 9>&-
  done
  if [ $WAIT = 0 ]; then echo "slot.sh: every slot asked for is held" >&2; exit 75; fi
  sleep "${ALCYON_SLOT_POLL_SECS:-5}"
done
