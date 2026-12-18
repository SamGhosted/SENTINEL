#!/bin/bash
# Copyright (c) 2026 SamGhosted. All rights reserved.
# Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
# without the author's written permission (see LICENSE at the repository root).
# Kept as the reproducible procedure of rapports/A4.md (real ghostd, logrotate, restart).
# Build first: (cd ghost && CGO_ENABLED=0 go build -o /tmp/a4/ghostd ./cmd/ghostd)
# A4 real test: ghostd + file connector + logrotate + restart.
set -u
W=/tmp/a4/w; rm -rf $W; mkdir -p $W/d; D=$W/d; B=/tmp/a4/ghostd
NB=$(date -u -d '-1 hour' +%Y-%m-%dT%H:%M:%SZ); NA=$(date -u -d '+1 day' +%Y-%m-%dT%H:%M:%SZ)
cat > $D/world.json <<JSON
{"modules": ["red","blue"], "instance_admins": ["sam"],
 "assets": [{"id":"a-web","org":"labo","kind":"host","identifier":"192.0.2.10","preproduction":true}],
 "proofs": [{"asset":"a-web"}], "operators": [], "approvers": [], "notifications": [], "presence": [], "resolve": {},
 "blue": {"silence_minutes": 1, "sources": [{"id":"s-lab","org":"labo","mandate":"m-labo","rate_per_second":500,"burst":5000}]}}
JSON
cat > $W/m.json <<JSON
{"ID":"m-labo","OrgID":"labo","AssetIDs":["a-web"],"MaxLevel":3,"Version":1,"NotBefore":"$NB","NotAfter":"$NA","Rules":{"MaxRequestsPerSecond":5,"SOCContact":"soc@labo.test"}}
JSON
chmod -R go-rwx $D
$B mandate sign -data $D -in $W/m.json -signer officer -key-id k1 -out $W/m.s.json >/dev/null || exit 1
rec() { printf '{"time":"%s","kind":"auth","action":"login","outcome":"failure","host":"192.0.2.10","id":"%s","user":"u%s"}\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$1" "$1"; }
start() { GHOST_BLUE_FILES="source=s-lab,format=v1,path=$W/app.log" $B serve -data $D >> $W/ghostd.log 2>&1 & GP=$!
  for i in $(seq 1 50); do [ -S $D/ghostd.sock ] && break; sleep 0.2; done; }
h() { $B blue sources -data $D -as sam | python3 -c 'import json,sys;d=json.load(sys.stdin);s=d["sources"][0];print("blind=%d status=%s covered=%s received=%d accepted=%d rejected=%s lag=%s conn=%s running=%s"%(d["blind"],s["status"],s["covered"],s["received"],s["accepted"],s["rejected"],s.get("lag_seconds"),s.get("connector"),s.get("connector_running")))'; }
start
$B mandate publish -data $D -in $W/m.s.json -as officer >/dev/null || exit 1
echo "== 1. before any event"; h
rec 1 >> $W/app.log; rec 2 >> $W/app.log; rec 2 >> $W/app.log; echo 'not json' >> $W/app.log
sleep 3; echo "== 2. after 4 lines (one duplicate, one unreadable)"; h
cat > $W/lr.conf <<CONF
$W/app.log {
  rotate 3
  create 0600
  missingok
}
CONF
# Lines written just before the rotation, then the rotation, then a line in the new file.
rec 3 >> $W/app.log; rec 4 >> $W/app.log; logrotate -f -s $W/lr.state $W/lr.conf; rec 5 >> $W/app.log
ls -la $W | grep app.log
sleep 3; echo "== 3. after logrotate (3,4 in the old file, 5 in the new one)"; h
echo "== 4. waiting 130 s without events"; sleep 130; h
$B blue alerts -data $D -as sam 2>&1 | grep -c 'ghost.source.silent' | sed 's/^/silence alerts: /'
kill -TERM $GP; wait $GP; echo "== 5. stopped"; python3 -c 'import json;print(json.load(open("'$D'/blue-health.json")))'
start; echo "== 6. restarted"; h
sleep 1; rec 6 >> $W/app.log; sleep 3; echo "== 7. after one new line"; h
kill -TERM $GP; wait $GP
$B verify -data $D | tail -2
