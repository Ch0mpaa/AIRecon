#!/bin/bash
# Runs INSIDE unshare --user --map-root-user --mount --net
mount -t tmpfs tmpfs /run
ip link set lo up
sysctl -wq net.ipv4.conf.all.route_localnet=1 2>/dev/null
export PATH=$HOME/phase4-venv/bin:$PATH
cd $HOME/AIRecon
$HOME/phase4-venv/bin/python /tmp/p4_api_server.py 8099 > /tmp/p4_api.log 2>&1 &
APIPID=$!
sleep 2
echo "schema sanity:"
curl -s -o /dev/null -w "openapi.json=%{http_code} " http://127.0.0.1:8099/openapi.json
curl -s -o /dev/null -w "boom=%{http_code} ok=" http://127.0.0.1:8099/boom
curl -s -o /dev/null -w "%{http_code}\n" http://127.0.0.1:8099/ok
s=$(date +%s.%N)
.qa-venv/bin/python -m airecon 127.0.0.1 --force-services "8099:http" --only-plugins "API Schema Fuzz (Schemathesis)" -o /tmp/p4_sc_out > /tmp/p4_sc_cli.log 2>&1
rc=$?
e=$(date +%s.%N)
echo "SCHEMATHESIS-VIA-AIRECON EXIT=$rc WALL=$(echo "$e-$s"|bc)s"
kill $APIPID 2>/dev/null
