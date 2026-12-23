cd "$(dirname "$0")"
$ALCYON_REFERENCE/haproxy/haproxy -f probe-a.cfg -db > /tmp/peers-probe.log 2>&1 & P=$!
sleep 1; python3 wireprobe.py; kill $P; wait $P 2>/dev/null; tail -5 /tmp/peers-probe.log
