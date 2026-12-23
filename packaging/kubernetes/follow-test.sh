#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-or-later
# Run on a host with kubectl for the cluster, on the node of the pods (the times are read
# from /proc/uptime, on both sides). Deletes and scales pods of namespace alcyon-test under
# the load of load.yaml and writes the requests and the events to OUT (default /tmp/follow).
# Usage: follow-test.sh <directory of the manifests>
set -eu
m=$1
out=${OUT:-/tmp/follow}
k="kubectl -n alcyon-test"
mkdir -p "$out"
: > "$out/events"
now() { cut -d' ' -f1 /proc/uptime; }
event() { echo "$(now) $*" | tee -a "$out/events"; }
pods() { $k get pods -l app=echo --no-headers --field-selector=status.phase=Running | awk '$2 == "1/1" && $3 == "Running" {print $1}'; }
settle() {
    $k rollout status deploy/echo --timeout=90s >/dev/null
    $k rollout status sts/alcyon --timeout=90s >/dev/null
    sleep 12
}

$k delete pod load --ignore-not-found --wait >/dev/null
$k apply -f "$m/load.yaml" >/dev/null
$k wait --for=condition=Ready pod/load --timeout=60s >/dev/null
settle

event "begin balance"; sleep 10
event "begin delete-one"; $k delete pod "$(pods | head -n 1)" --wait=false >/dev/null; sleep 5; settle
event "begin kill-one"; $k delete pod "$(pods | head -n 1)" --grace-period=0 --force --wait=false >/dev/null 2>&1; sleep 2; settle
event "begin scale-3-to-6"; $k scale deploy/echo --replicas=6 >/dev/null; settle
event "begin scale-6-to-2"; $k scale deploy/echo --replicas=2 >/dev/null; sleep 8; settle
event "begin scale-2-to-3"; $k scale deploy/echo --replicas=3 >/dev/null; settle
event "begin rollout-echo"; $k rollout restart deploy/echo >/dev/null; settle
event "begin kill-all"; $k delete pod -l app=echo --grace-period=0 --force --wait=false >/dev/null 2>&1; sleep 2; settle
event "begin delete-alcyon-0"; $k delete pod alcyon-0 --wait=false >/dev/null; sleep 10; settle
event "begin rollout-alcyon"; $k rollout restart sts/alcyon >/dev/null; sleep 5; settle
event "end"

$k logs load > "$out/requests"
for p in alcyon-0 alcyon-1; do $k logs "$p" > "$out/$p.log"; done
$k delete pod load --wait=false >/dev/null
