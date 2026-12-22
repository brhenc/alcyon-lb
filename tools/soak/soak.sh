#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
#
# M1 soak: topology 05 (3 x node.js, roundrobin + cookie backends, HTTP checks), Alcyon and
# HAProxy side by side, same config, each with its own three nodes and its own light load.
#   ./soak.sh start | stop | status | cycler (internal)
# Every CYCLE_S one node (n1, n2, n3 in turn) is restarted in both sets at the same time.
HERE=$(cd "$(dirname "$0")" && pwd)
RUN=${RUN:-$HERE/run}
ALCYON_BIN=${ALCYON_BIN:-$HERE/bin/alcyon}
HAPROXY_BIN=${HAPROXY_BIN:-$HOME/reference/haproxy/haproxy}
CLIENTS=${CLIENTS:-4}; DELAY_MS=${DELAY_MS:-20}       # ~150-200 req/s per proxy
CYCLE_S=${CYCLE_S:-1800}; SAMPLE_S=${SAMPLE_S:-60}
base_of() { [ "$1" = alcyon ] && echo 23 || echo 24; }

bg() { setsid nohup "$@" < /dev/null > /dev/null 2>&1 & echo $! >> "$RUN/pids"; }
start_node() {  # start_node PROXY N
    local b; b=$(base_of "$1")
    setsid nohup node "$HERE/app.js" "${b}00$2" "n$2" < /dev/null >> "$RUN/$1-app.log" 2>&1 &
    echo $! > "$RUN/$1-n$2.pid"
}

case "$1" in
start)
    [ -e "$RUN/pids" ] && { echo "already running ($RUN/pids exists)"; exit 1; }
    mkdir -p "$RUN"; : > "$RUN/pids"
    { date -Is; "$ALCYON_BIN" -v 2>&1 | head -1; "$HAPROXY_BIN" -v | head -1; } > "$RUN/versions"
    for p in alcyon haproxy; do
        b=$(base_of $p)
        for n in 1 2 3; do start_node $p $n; done
        sed -e "s/@PROXY_PORT@/${b}080/" -e "s/@STICKY_PORT@/${b}081/" \
            -e "s/@APP_PORT1@/${b}001/" -e "s/@APP_PORT2@/${b}002/" -e "s/@APP_PORT3@/${b}003/" \
            -e "s#@SOCK@#$RUN/$p.sock#" "$HERE/proxy.cfg" > "$RUN/$p.cfg"
        bin=$ALCYON_BIN; [ $p = haproxy ] && bin=$HAPROXY_BIN
        "$bin" -c -f "$RUN/$p.cfg" || { echo "$p: config check failed"; exit 2; }
        setsid nohup "$bin" -f "$RUN/$p.cfg" < /dev/null >> "$RUN/$p.log" 2>&1 &
        echo $! > "$RUN/$p.pid"
    done
    sleep 3
    for p in alcyon haproxy; do
        b=$(base_of $p)
        bg node "$HERE/load.js" "http://127.0.0.1:${b}080/" "$CLIENTS" "$DELAY_MS" "$RUN/$p-load.jsonl"
        bg node "$HERE/load.js" "http://127.0.0.1:${b}081/" 1 200 "$RUN/$p-sticky.jsonl" sticky
    done
    bg python3 "$HERE/sample.py" "$RUN" "$SAMPLE_S"
    bg "$0" cycler
    echo "started $(date -Is); run dir $RUN"; "$0" status ;;
cycler)
    i=0
    while sleep "$CYCLE_S"; do
        n=$(( i % 3 + 1 )); i=$((i + 1))
        for p in alcyon haproxy; do kill "$(cat "$RUN/$p-n$n.pid")"; done
        echo "$(date -Is) restart n$n" >> "$RUN/cycler.log"
        sleep 5
        for p in alcyon haproxy; do start_node $p $n; done
    done ;;
stop)
    [ -e "$RUN/pids" ] || { echo "not running"; exit 1; }
    for f in $(cat "$RUN/pids"); do kill "$f" 2>/dev/null; done
    sleep 1
    for f in "$RUN"/*.pid; do kill "$(cat "$f")" 2>/dev/null; done
    mv "$RUN/pids" "$RUN/pids.stopped-$(date +%Y%m%d-%H%M%S)"; echo stopped ;;
status)
    for f in "$RUN"/alcyon.pid "$RUN"/haproxy.pid; do
        p=$(cat "$f"); n=$(basename "$f" .pid)
        if kill -0 "$p" 2>/dev/null; then
            echo "$n pid $p up since $(ps -o lstart= -p "$p"), RSS $(awk '/VmRSS/{print $2" kB"}' /proc/$p/status), fds $(ls /proc/$p/fd | wc -l)"
        else echo "$n pid $p NOT RUNNING"; fi
    done
    echo "helpers: $(for p in $(cat "$RUN/pids" 2>/dev/null); do kill -0 $p 2>/dev/null && echo -n "+" || echo -n "-"; done) (load x4, sampler, cycler)"
    echo "samples: $(wc -l < "$RUN/samples.jsonl" 2>/dev/null || echo 0)" ;;
*) echo "usage: $0 start|stop|status"; exit 1 ;;
esac
