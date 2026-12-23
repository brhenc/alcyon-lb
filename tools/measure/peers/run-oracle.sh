#!/bin/bash
# Per-session ceiling of HAProxy's peers, and how it scales with the number of PEERS (K).
# About K+1 busy threads. Run only in a quiet slot, under the project's load lock, by the supervisor.
H=${1:-$ALCYON_REFERENCE/haproxy/haproxy}; N=${2:-1000000}; T=${3:-32}
cat /proc/loadavg
for k in 1 2 4 8; do for r in 1 2 3; do
  echo "== K=$k run $r"; python3 "$(dirname "$0")/peerflood.py" "$H" "$N" $k "$T" || exit 1
done; done
cat /proc/loadavg
