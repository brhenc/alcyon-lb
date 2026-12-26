#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
#
# Runs Alcyon under SELinux on a throw-away-able Fedora VM and reports every denial.
#
#   packaging/selinux/check.sh root@ADDRESS [SSH options...]
#
# The VM needs the alcyon and alcyon-selinux packages installed, SELinux enforcing and
# curl (with HTTP/3), nc (nmap-ncat), openssl, python3, semanage, setsebool, ausearch.
# It replaces the alcyon service's configuration through a drop-in while it runs, and
# removes the drop-in, its files, port labels and boolean settings at the end.
# Run it on a VM where alcyon.service does nothing else.
# NODONTAUDIT=1 also disables dontaudit rules for the run (semodule -DB, then -B).
# PERMISSIVE=1 allows a run with alcyon_t permissive, to collect what a rule is missing for.
set -uo pipefail

if [ "${1:-}" != --remote ]; then
    host=${1:?usage: check.sh root@ADDRESS [ssh options]}; shift
    exec ssh "$@" "$host" "NODONTAUDIT=${NODONTAUDIT:-} PERMISSIVE=${PERMISSIVE:-} bash -s -- --remote" < "$0"
fi

T=/etc/alcyon/selinux-test                 # configurations, maps, errorfiles (alcyon_conf_t)
W=/root/alcyon-selinux/check               # the test's own files, never read by alcyon
P=/etc/pki/alcyon-selinux-test             # certificate with the system's cert_t
DROP=/etc/systemd/system/alcyon.service.d/selinux-test.conf
STATE=/var/lib/alcyon/selinux-test.state
pass=0; fail=0

[ "$(getenforce)" = Enforcing ] || { echo "SELinux is not enforcing"; exit 1; }
semanage permissive -l | grep -qw alcyon_t && [ -z "${PERMISSIVE:-}" ] && { echo "alcyon_t is permissive"; exit 1; }
made_certs=; [ -d /etc/alcyon/certs ] || made_certs=1
mkdir -p "$T" "$W" "$P" /etc/alcyon/certs /etc/systemd/system/alcyon.service.d /run/alcyon /run/alcyon-test
restorecon -R /etc/alcyon "$P" /run/alcyon

kernel_state() {
    echo "kernel: tainted=$(cat /proc/sys/kernel/tainted)"
}
cleanup() {
    systemctl stop alcyon alcyon-selinux-backends 2>/dev/null
    systemctl reset-failed alcyon alcyon-selinux-backends 2>/dev/null
    setsebool alcyon_connect_any off; setsebool alcyon_net_admin off
    semanage port -d -p tcp 5555 2>/dev/null; semanage port -d -p udp 8443 2>/dev/null
    rm -rf "$DROP" "$T" "$P" /etc/alcyon/certs/selinux-test{,-link}.pem "$STATE" /run/alcyon-test
    rm -f /run/alcyon/*.sock /var/lib/alcyon/selinux-test.sock
    rmdir /etc/systemd/system/alcyon.service.d 2>/dev/null
    [ -n "$made_certs" ] && rmdir /etc/alcyon/certs 2>/dev/null
    systemctl daemon-reload
    [ -n "${NODONTAUDIT:-}" ] && semodule -B
    kernel_state
}
trap cleanup EXIT

kernel_state
[ -n "${NODONTAUDIT:-}" ] && semodule -DB

# --- fixtures
ec=(-newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 2)
openssl req -x509 "${ec[@]}" -subj /CN=selinux-test-ca -keyout "$W/ca.key" -out "$P/ca.pem" 2>/dev/null
openssl req -x509 "${ec[@]}" -subj /CN=localhost -CA "$P/ca.pem" -CAkey "$W/ca.key" -addext subjectAltName=DNS:localhost \
    -addext basicConstraints=critical,CA:FALSE -keyout "$W/key.pem" -out "$W/crt.pem" 2>/dev/null
cat "$W/crt.pem" "$W/key.pem" > "$P/server.pem"
cp "$P/server.pem" /etc/alcyon/certs/selinux-test.pem
ln -sfn selinux-test.pem /etc/alcyon/certs/selinux-test-link.pem
restorecon -R "$P" /etc/alcyon
echo "/blocked yes" > "$T/map"; echo "127.0.0.2" > "$T/acl"
printf 'HTTP/1.1 503 x\r\nContent-Length: 9\r\nConnection: close\r\n\r\nfrom-file' > "$T/503.http"
printf 'HTTP/1.1 503 x\r\nContent-Length: 6\r\nConnection: close\r\n\r\nsecret' > "$W/secret-home"
cp "$W/secret-home" "$W/secret-shadow"
chcon -t user_home_t "$W/secret-home"; chcon -t shadow_t "$W/secret-shadow"

cat > "$W/backends.py" <<'PY'
import http.server, os, socket, socketserver, sys, threading
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(s):
        s.send_response(200); s.send_header("Content-Length", "7"); s.end_headers(); s.wfile.write(b"backend")
    do_OPTIONS = do_GET
    def log_message(s, *a): pass
def serve(srv): threading.Thread(target=srv.serve_forever, daemon=True).start()
class U(socketserver.ThreadingUnixStreamServer):
    def get_request(s):
        c, _ = s.socket.accept(); return c, ("unix", 0)
for port in (8008, 5556): serve(http.server.ThreadingHTTPServer(("127.0.0.1", port), H))
for p in ("/run/alcyon-test/be.sock", "/run/alcyon/be.sock"):
    if os.path.exists(p): os.unlink(p)
    serve(U(p, H))
peer = socket.create_server(("127.0.0.1", 10002))
def peers():
    while True:
        c, _ = peer.accept(); open("/run/alcyon-test/peer-connected", "w").close()
threading.Thread(target=peers, daemon=True).start()
udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); udp.bind(("127.0.0.1", 5140))
while True:
    udp.recv(65535); open("/run/alcyon-test/udp-log", "w").close()
PY
systemctl reset-failed alcyon-selinux-backends 2>/dev/null
systemd-run -q --unit=alcyon-selinux-backends /usr/bin/python3 -I "$W/backends.py"
for _ in $(seq 50); do [ -S /run/alcyon/be.sock ] && break; sleep 0.1; done

# --- helpers
G='global
    log /dev/log local2
    user alcyon
    group alcyon
    chroot /var/lib/alcyon
    stats socket /run/alcyon/admin.sock mode 600 level admin
'
RET='http-request return status 200 content-type text/plain lf-string'
D='defaults
    mode http
    log global
    option httplog
    timeout connect 2s
    timeout client 5s
    timeout server 5s
'
wc -l < /var/log/audit/audit.log > "$W/mark" # a file: denials() runs in subshells
denials() { # denials since the last call, one line per distinct (perm, source, target, class)
    sleep 0.3
    tail -n +"$(($(cat "$W/mark") + 1))" /var/log/audit/audit.log | grep -E '^type=(AVC|USER_AVC|SELINUX_ERR)' |
        grep -E 'alcyon|haproxy_t|SELINUX_ERR' |
        sed -E 's/.*denied  \{ ([^}]*)\}.*comm="?([^" ]*)"?(.*)scontext=[^ ]*_r:([^:]*):[^ ]* tcontext=[^ ]*:[^ ]*:([^:]*):[^ ]* tclass=([a-z0-9_]*).*/{\1} \4 -> \5:\6 comm=\2/' |
        sort | uniq -c
    wc -l < /var/log/audit/audit.log > "$W/mark"
}
start() { # start the service with the configuration on stdin
    systemctl stop alcyon; systemctl reset-failed alcyon 2>/dev/null
    cat > "$T/alcyon.cfg"; restorecon "$T/alcyon.cfg"
    printf '[Service]\nEnvironment=CONFIG=%s\nRestart=no\nTimeoutStartSec=15\n' "$T/alcyon.cfg" > "$DROP"
    systemctl daemon-reload
    since=$(date '+%Y-%m-%d %H:%M:%S')
    systemctl start alcyon 2>/dev/null
}
why() { journalctl -u alcyon --since "$since" -o cat --no-pager | grep -vE '^(Starting|Started|alcyon.service)' | grep -iE 'alert|error|denied|cannot|fail' | head -3; }
get() { curl -sS -m 4 "$@" 2>&1; }
ok() { # ok NAME EXPECTED ACTUAL
    if [[ "$3" == *"$2"* ]]; then pass=$((pass + 1)); echo "PASS $1"; else fail=$((fail + 1)); echo "FAIL $1: wanted '$2', got '$3'"; why; fi
    denials | sed 's/^/     denial: /'
}
cli() { echo "$2" | nc -U -w 3 "$1" 2>&1; }
active() { systemctl is-active alcyon; }

echo "== packaged configuration"
systemctl stop alcyon; rm -f "$DROP"; systemctl daemon-reload; since=$(date '+%Y-%m-%d %H:%M:%S'); systemctl start alcyon
ok "start" active "$(active)"
ok "domain of master and worker" "alcyon_t" "$(ps -eo label,comm | awk '$2 == "alcyon" {print $1}' | sort -u | tr '\n' ' ')"
ok "GET :8080" "Alcyon is running" "$(get http://127.0.0.1:8080/)"
ok "CLI on the stats socket" "Uptime" "$(cli /run/alcyon.sock 'show info')"
ok "master CLI" "worker" "$(cli /run/alcyon-master.sock 'show proc')"
old=$(cli /run/alcyon-master.sock 'show proc' | awk '$2 == "worker" {print $1; exit}')
r=$(systemctl reload alcyon 2>&1 && echo reloaded); sleep 1
new=$(cli /run/alcyon-master.sock 'show proc' | awk '$2 == "worker" {print $1; exit}')
ok "reload" reloaded "$r"
ok "new worker after reload" different "$([ -n "$new" ] && [ "$old" != "$new" ] && echo different || echo "$old $new")"
ok "GET after reload" "Alcyon is running" "$(get http://127.0.0.1:8080/)"
ok "alcyon -c from a shell" valid "$(alcyon -c -f /etc/alcyon/alcyon.cfg 2>&1 && echo valid)"
systemctl stop alcyon
ok "stop" inactive "$(active)"
ok "no process left" none "$(pgrep -x alcyon >/dev/null || echo none)"

echo "== ports, certificates, files, sockets"
rm -f /run/alcyon-test/peer-connected /run/alcyon-test/udp-log
{ echo 1; echo "# be_id be_name srv_id srv_name srv_addr srv_op_state srv_admin_state srv_uweight srv_iweight srv_time_since_last_change srv_check_status srv_check_result srv_check_health srv_check_state srv_agent_state bk_f_forced_id srv_f_forced_id srv_fqdn srv_port srvrecord";
  echo "3 be_app 1 app 127.0.0.1 2 0 7 1 5 6 3 4 6 0 0 0 - 8008 -"; } > "$STATE" # weight 7: shows it was loaded
restorecon "$STATE"
start <<CFG
$G
    log 127.0.0.1:5140 local0
    server-state-file $STATE
$D
    load-server-state-from-file global
    errorfile 503 $T/503.http
resolvers dns
    nameserver local 127.0.0.53:53
peers mesh
    bind 127.0.0.1:10001
    server $(hostname)
    server other 127.0.0.1:10002
frontend web
    bind 127.0.0.1:80
    bind 127.0.0.1:8080
    bind 127.0.0.1:443 ssl crt $P/server.pem alpn h2,http/1.1
    bind 127.0.0.1:8443 ssl crt /etc/alcyon/certs/selinux-test-link.pem
    bind unix@/run/alcyon/fe.sock mode 660 user alcyon group alcyon
    bind unix@/var/lib/alcyon/selinux-test.sock mode 660
    bind quic4@127.0.0.1:443 ssl crt $P/server.pem alpn h3
    $RET %[path,map($T/map)] if { path,map($T/map) -m found }
    http-request deny if { src -f $T/acl }
    use_backend be_none if { path /none }
    use_backend be_tls if { path /tls }
    use_backend be_dns if { path /dns }
    use_backend be_unix if { path /unix }
    default_backend be_app
backend be_app
    option httpchk
    server app 127.0.0.1:8008 check inter 500
backend be_none
    server gone 127.0.0.1:8009
backend be_tls
    server self 127.0.0.1:443 ssl verify required ca-file $P/ca.pem sni str(localhost) alpn http/1.1
    http-request set-path /blocked
backend be_dns
    server byname localhost:8008 check resolvers dns
backend be_unix
    server u unix@/run/alcyon-test/be.sock
CFG
sleep 1.5
ok "start" active "$(active)"
ok "GET :80, backend on 8008" backend "$(get http://127.0.0.1/)"
ok "GET :8080" backend "$(get http://127.0.0.1:8080/)"
ok "TLS :443, certificate under /etc/pki" backend "$(get --cacert "$P/ca.pem" https://localhost/)"
ok "TLS :8443, linked certificate under /etc/alcyon" backend "$(get --cacert "$P/ca.pem" https://localhost:8443/)"
ok "QUIC :443" backend "$(get --http3-only --cacert "$P/ca.pem" https://localhost/)"
ok "UNIX bind in /run/alcyon" backend "$(get --unix-socket /run/alcyon/fe.sock http://x/)"
ok "UNIX bind in the chroot directory" backend "$(get --unix-socket /var/lib/alcyon/selinux-test.sock http://x/)"
ok "map file" yes "$(get http://127.0.0.1/blocked)"
ok "errorfile" from-file "$(get http://127.0.0.1/none)"
ok "TLS to a server, ca-file" yes "$(get http://127.0.0.1/tls)"
ok "server by name, resolvers, health check" backend "$(get http://127.0.0.1/dns)"
ok "server-state file loaded (weight 7)" "be_app 1 app 127.0.0.1 2 0 7" "$(cli /run/alcyon/admin.sock 'show servers state be_app')"
cli /run/alcyon/admin.sock "add map $T/map /added after" >/dev/null
ok "worker runs as alcyon" alcyon "$(ps -eo user,comm | awk '$2 ~ /^alcyon-w/ || $2 == "alcyon" {print $1}' | sort -u | tr '\n' ' ')"
ok "mode and owner of the UNIX socket" "660 alcyon alcyon" "$(stat -c '%a %U %G' /run/alcyon/fe.sock)"
ok "add map over the CLI" after "$(get http://127.0.0.1/added)"
ok "peers: listen 10001, connect 10002" connected "$([ -e /run/alcyon-test/peer-connected ] && echo connected)"
ok "syslog to a UDP port" sent "$([ -e /run/alcyon-test/udp-log ] && echo sent)"
ok "UNIX server of another domain: refused" "503" "$(get -o /dev/null -w '%{http_code}' http://127.0.0.1/unix)"

r=$(systemctl reload alcyon 2>&1 && echo reloaded); sleep 1.5
ok "reload with all of the above" reloaded "$r"
ok "GET after that reload, TLS" backend "$(get --cacert "$P/ca.pem" https://localhost/)"
ok "GET after that reload, QUIC" backend "$(get --http3-only --cacert "$P/ca.pem" https://localhost/)"

echo "== the alcyon user, no chroot, log to stdout"
start <<CFG
global
    log stdout format raw local0
    # Not with `chroot`: the path is looked up inside it, and the log lines are lost.
    log /dev/log local2
    nbthread 4
$D
frontend web
    bind 127.0.0.1:8080
    $RET plain
CFG
ok "start without user and chroot" plain "$(get http://127.0.0.1:8080/)"
sleep 0.5
logged() { journalctl _TRANSPORT="$1" --since "$since" -o cat --no-pager | grep -m1 'GET /'; }
ok "log to stdout reaches the journal" "GET /" "$(logged stdout)"
ok "log to /dev/log reaches the journal" "GET /" "$(logged syslog)"

echo "== a listener on a port HTTP does not use"
nonhttp() { start <<CFG
$G
$D
frontend web
    bind 127.0.0.1:5555
    $RET nonhttp
CFG
get http://127.0.0.1:5555/; }
ok "bind 5555: refused" "Failed to connect" "$(nonhttp)"
semanage port -a -t http_port_t -p tcp 5555
ok "bind 5555 labelled http_port_t" nonhttp "$(nonhttp)"
semanage port -d -p tcp 5555
setsebool alcyon_connect_any on
ok "bind 5555 with alcyon_connect_any" nonhttp "$(nonhttp)"
setsebool alcyon_connect_any off

echo "== a server on an unusual port"
unusual() { start <<CFG
$G
$D
frontend web
    bind 127.0.0.1:8080
    default_backend be
backend be
    server s 127.0.0.1:5556
CFG
get -o /dev/null -w '%{http_code} ' http://127.0.0.1:8080/; get http://127.0.0.1:8080/; }
ok "connect 5556: refused" 503 "$(unusual)"
setsebool alcyon_connect_any on
ok "connect 5556 with alcyon_connect_any" "200 backend" "$(unusual)"
setsebool alcyon_connect_any off

echo "== QUIC and peers on other ports"
quic() { start <<CFG
$G
$D
frontend web
    bind quic4@127.0.0.1:8443 ssl crt $P/server.pem alpn h3
    $RET quic
CFG
get --http3-only --cacert "$P/ca.pem" https://localhost:8443/; }
ok "QUIC bind on UDP 8443: refused" "curl: " "$(quic)"
semanage port -a -t http_port_t -p udp 8443
ok "QUIC bind on UDP 8443 labelled http_port_t" quic "$(quic)"
semanage port -d -p udp 8443
start <<CFG
$G
$D
peers mesh
    bind 127.0.0.1:10000
    server $(hostname)
frontend web
    bind 127.0.0.1:8080
CFG
ok "peers bind on 10000: refused" failed "$(active)"

echo "== options that need CAP_NET_ADMIN"
netadmin() { start <<CFG
$G
$D
frontend web
    bind 127.0.0.1:8009 transparent
    http-request silent-drop if { path /drop }
    http-request set-fc-mark 7
    $RET marked
CFG
get -m 1 http://127.0.0.1:8009/drop >/dev/null; get http://127.0.0.1:8009/; }
r=$(netadmin); echo "info: boolean off: $r"; d=$(denials); echo "$d" | sed 's/^/     denial: /'
ok "CAP_NET_RAW refused with the boolean off" "net_raw" "$d"
setsebool alcyon_net_admin on
ok "transparent and set-fc-mark with alcyon_net_admin" marked "$(netadmin)"
ok "no denial with the boolean on" none "$(d=$(denials); [ -z "$d" ] && echo none || echo "$d")"
setsebool alcyon_net_admin off

echo "== what the policy allows, as the kernel has it (CPU pinning is not exercised here)"
ok "may set its own threads' affinity" setsched "$(sesearch -A -s alcyon_t -t alcyon_t -c process -p setsched)"
ok "may read /sys/devices/system/cpu" sysfs_t "$(sesearch -A -s alcyon_t -t sysfs_t -c file -p read)"
ok "no execmem" none "$(sesearch -A -s alcyon_t -c process -p execmem | grep -q . || echo none)"
ok "no unconfined attribute" none "$(seinfo -t alcyon_t -x | grep -q unconfined_domain_type || echo none)"

echo "== what the policy keeps Alcyon away from"
confined() { start <<CFG
$G
$D
    errorfile 503 $1
frontend web
    bind 127.0.0.1:8080
    default_backend be
backend be
CFG
get http://127.0.0.1:8080/; }
cp "$W/secret-home" "$T/control"; restorecon "$T/control"
ok "control: the same errorfile labelled alcyon_conf_t" secret "$(confined "$T/control")"
ok "errorfile labelled user_home_t: unreadable" failed "$(confined "$W/secret-home"; active)"
ok "errorfile labelled shadow_t: unreadable" failed "$(confined "$W/secret-shadow"; active)"

echo "== result: $pass passed, $fail failed"
[ "$fail" = 0 ]
