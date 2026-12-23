#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-or-later
# Starts the image and a backend (the same image), sends requests through it, checks a
# configuration with -c, reloads it, stops it with a request in flight. Exits non-zero on
# the first failure. Usage: smoke.sh <image>   (ENGINE=docker|podman)
set -eu
image=${1:?usage: smoke.sh <image>}
engine=${ENGINE:-$(command -v podman >/dev/null 2>&1 && echo podman || echo docker)}
dir=$(mktemp -d)
net=alcyon-smoke-$$
proxy= backend=
cleanup() {
    for c in $proxy $backend; do "$engine" rm -f "$c" >/dev/null 2>&1 || true; done
    "$engine" network rm "$net" >/dev/null 2>&1 || true
    rm -rf "$dir"
}
trap cleanup EXIT
trap 'exit 1' INT TERM
fail() {
    echo "FAIL: $*" >&2
    [ -z "$proxy" ] || "$engine" logs "$proxy" >&2 2>&1 || true
    exit 1
}
# As the Kubernetes manifests run it: read-only root, no capabilities.
locked="--read-only --cap-drop=all --security-opt=no-new-privileges --tmpfs /tmp:rw,mode=1777"

# The backend answers after 3 s under /slow, at once otherwise.
cat > "$dir/backend.cfg" <<EOF
defaults
    mode http
    timeout connect 3s
    timeout client 30s
    timeout server 30s
frontend web
    bind :8080
    tcp-request inspect-delay 3s
    tcp-request content accept if { path_beg /slow } WAIT_END
    tcp-request content accept unless { path_beg /slow }
    http-request return status 200 content-type text/plain string "from-backend\n"
EOF
cat > "$dir/proxy.cfg" <<EOF
global
    log stdout format raw local0
    hard-stop-after 20s
defaults
    mode http
    log global
    option httplog
    timeout connect 3s
    timeout client 30s
    timeout server 30s
frontend web
    bind :8080
    default_backend app
backend app
    server s1 backend:8080 check
EOF
printf 'global\n    no-such-keyword\n' > "$dir/bad.cfg"
chmod 644 "$dir"/*.cfg

check() { # <file>: alcyon -c in a fresh container
    "$engine" run --rm --network none $locked -v "$dir/$1:/etc/alcyon/alcyon.cfg:ro,Z" \
        "$image" -c -f /etc/alcyon/alcyon.cfg
}
# The proxy's name `backend` must resolve for -c, as for a start.
sed 's/backend:8080/127.0.0.1:8080/' "$dir/proxy.cfg" > "$dir/check.cfg"
chmod 644 "$dir/check.cfg"
check check.cfg || fail "-c refused a good configuration"
if check bad.cfg; then fail "-c accepted a bad configuration"; fi
echo "ok: -c"

"$engine" network create "$net" >/dev/null
backend=$("$engine" run -d --network "$net" --network-alias backend $locked \
    -v "$dir/backend.cfg:/etc/alcyon/alcyon.cfg:ro,Z" "$image")
proxy=$("$engine" run -d --network "$net" -p 127.0.0.1::8080 $locked \
    -v "$dir/proxy.cfg:/etc/alcyon/alcyon.cfg:ro,Z" "$image")
addr=$("$engine" port "$proxy" 8080/tcp | head -n 1)

get() { curl -sS --fail --max-time 10 "http://$addr$1"; }
n=0
until [ "$(get / 2>/dev/null)" = from-backend ]; do
    n=$((n + 1))
    [ "$n" -lt 50 ] || fail "no answer through the proxy"
    sleep 0.2
done
i=0
while [ $i -lt 50 ]; do
    [ "$(get /)" = from-backend ] || fail "request $i"
    i=$((i + 1))
done
echo "ok: 50 requests through the proxy"
"$engine" logs "$proxy" 2>&1 | grep -q 'web app/s1 .* 200 ' || fail "no access log on stdout"
echo "ok: access log on stdout"

pid1=$("$engine" inspect -f '{{.State.Pid}}' "$proxy")
"$engine" kill -s USR2 "$proxy" >/dev/null
i=0
while [ $i -lt 100 ]; do
    [ "$(get /)" = from-backend ] || fail "request $i during the reload"
    i=$((i + 1))
done
[ "$("$engine" inspect -f '{{.State.Running}} {{.State.Pid}}' "$proxy")" = "true $pid1" ] \
    || fail "PID 1 did not survive the reload"
echo "ok: reload (SIGUSR2): 100 requests, same PID 1"

get /slow > "$dir/slow.out" 2> "$dir/slow.err" &
slow=$!
sleep 1
start=$(date +%s%N)
"$engine" stop -t 15 "$proxy" >/dev/null
ms=$((($(date +%s%N) - start) / 1000000))
wait $slow || fail "the request in flight failed: $(cat "$dir/slow.err")"
[ "$(cat "$dir/slow.out")" = from-backend ] || fail "the request in flight got: $(cat "$dir/slow.out")"
code=$("$engine" inspect -f '{{.State.ExitCode}}' "$proxy")
[ "$code" = 0 ] || fail "exit status $code after stop (137 = killed)"
# Some 2 s of the request were left: a stop that came back sooner did not wait for it.
[ "$ms" -gt 1000 ] && [ "$ms" -lt 10000 ] || fail "stop took ${ms} ms"
echo "ok: stop: request in flight completed, exit 0 after ${ms} ms"
echo "PASS"
