#!/usr/bin/env bash
# Copyright (c) 2026 SamGhosted. All rights reserved.
# Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
# without the author's written permission (see LICENSE at the repository root).
# GHOST permanent laboratory, part 2 (roadmap C1): Red L2 to L5, Blue
# alert -> response -> release, and an Apicu agent installed from the
# console, all replayed in a real browser against a real ghostd, a real
# ghost-enforce and the laboratory's real Nginx.
#
# Sourced by run.sh (it uses its record, log, fatal, PIDS, LABO_WORK, C and
# GHOST). Alone, for debugging: LABO_STANDALONE=1 ghost/labo/ci/red-blue.sh
# (starts only the Nginx target).
#
# Every key is generated for this run in $LABO_WORK: the mandate signatory,
# the approvers' Ed25519 keys, the enforcement token, the console accounts.
if [ "${LABO_STANDALONE:-0}" = 1 ]; then
  set -uo pipefail
  umask 077
  HERE=$(cd "$(dirname "$0")" && pwd)
  GHOST=$(cd "$HERE/../.." && pwd)
  export LABO_WORK=${LABO_WORK:-$(mktemp -d)}
  RESULTS="$LABO_WORK/results"
  mkdir -p "$RESULTS" "$LABO_WORK"/{certs,nginx-ghost,bin}
  chmod 0755 "$LABO_WORK" "$LABO_WORK"/{certs,nginx-ghost}
  PIDS=()
  log() { printf '[labo] %s\n' "$*"; }
  fatal() { log "FATAL: $*"; exit 2; }
  pass=0; failed=0
  record() {
    if [ "$2" = ok ]; then pass=$((pass+1)); printf 'ok   %s — %s\n' "$1" "$3"; else failed=$((failed+1)); printf 'FAIL %s — %s\n' "$1" "$3"; fi
    printf '{"name":"%s","ok":%s,"detail":%s}\n' "$1" "$([ "$2" = ok ] && echo true || echo false)" "$(printf '%s' "$3" | python3 -c 'import json,sys;print(json.dumps(sys.stdin.read()))')" >> "$RESULTS/checks.jsonl"
  }
  trap 'for p in "${PIDS[@]:-}"; do [ -n "$p" ] && kill "$p" 2>/dev/null; done; [ "${LABO_KEEP:-0}" = 1 ] || (cd "$HERE" && docker compose rm -sf target >/dev/null 2>&1)' EXIT
  C="$LABO_WORK/certs"
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj "/CN=GHOST labo CA" -keyout "$C/ca.key" -out "$C/ca.crt" 2>/dev/null
  : > "$LABO_WORK/nginx-ghost/deny.conf"; chmod 0644 "$LABO_WORK/nginx-ghost/deny.conf" "$C/ca.crt"
  (cd "$HERE" && docker compose up -d --quiet-pull target >/dev/null) || fatal "docker compose up target"
fi
RB="$LABO_WORK/redblue"
D="$RB/data"
mkdir -p "$RB" "$D" "$RB/keys" "$RB/enforce" "$RB/apicu" "$RB/dl"
CA="$C/ca.crt"

log "Red, Blue and Apicu journeys (part 2)"
T=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' ghost-labo-target-1)
G=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.Gateway}}{{end}}' ghost-labo-target-1)
[ -n "$T" ] && [ -n "$G" ] || fatal "addresses of the target container"
log "target $T, enforcement point (this machine on the laboratory network) $G"

(cd "$GHOST" && CGO_ENABLED=0 go build -o "$LABO_WORK/bin/" ./cmd/ghostd ./cmd/ghost-console ./cmd/ghost-enforce ./cmd/ghost-apicu) || fatal "build"
B="$LABO_WORK/bin"

# Enforcement bridge certificate, for the address GHOST resolves for it.
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=$G" -keyout "$RB/enforce/key" -out "$RB/enforce/csr" 2>/dev/null
printf 'subjectAltName=IP:%s\nextendedKeyUsage=serverAuth\n' "$G" > "$RB/enforce/ext"
openssl x509 -req -in "$RB/enforce/csr" -CA "$C/ca.crt" -CAkey "$C/ca.key" -CAcreateserial -days 2 -extfile "$RB/enforce/ext" -out "$RB/enforce/crt" 2>/dev/null \
  || fatal "enforcement certificate"

# Approvers' keys (Ed25519, raw 64-byte private key in base64, the format of
# "ghostd approval sign"), generated with openssl.
for who in bob carol; do
  openssl genpkey -algorithm ed25519 -out "$RB/keys/$who.pem" 2>/dev/null
  seed=$(openssl pkey -in "$RB/keys/$who.pem" -outform DER | tail -c 32 | base64 -w0)
  pub=$(openssl pkey -in "$RB/keys/$who.pem" -pubout -outform DER | tail -c 32 | base64 -w0)
  python3 -c "import base64,sys;print(base64.b64encode(base64.b64decode(sys.argv[1])+base64.b64decode(sys.argv[2])).decode())" "$seed" "$pub" > "$RB/keys/$who.key"
  # Registered key: the post-quantum one "ghostd approval sign" uses (P9).
  "$LABO_WORK/bin/ghostd" pqkey -key "$RB/keys/$who.key" -use approval > "$RB/keys/$who.pub" || fatal "pqkey $who"
done

NB=$(date -u -d '-1 hour' +%Y-%m-%dT%H:%M:%SZ)
NA=$(date -u -d '+1 day' +%Y-%m-%dT%H:%M:%SZ)
cat > "$D/world.json" <<JSON
{"modules": ["red", "blue"], "instance_admins": ["sam"],
 "assets": [{"id": "a-web", "org": "labo", "kind": "host", "identifier": "$T", "preproduction": true},
            {"id": "a-fw", "org": "labo", "kind": "host", "identifier": "$G"}],
 "proofs": [{"asset": "a-web"}, {"asset": "a-fw"}],
 "operators": [{"mandate": "m-labo", "subject": "ana"}, {"mandate": "m-labo", "subject": "ghost-responder"}],
 "approvers": [{"mandate": "m-labo", "subject": "bob", "role": "provider"}, {"mandate": "m-labo", "subject": "carol", "role": "client"}],
 "approval_keys": [{"subject": "bob", "key_id": "bob-labo", "public_key": "$(cat "$RB/keys/bob.pub")"},
                   {"subject": "carol", "key_id": "carol-labo", "public_key": "$(cat "$RB/keys/carol.pub")"}],
 "notifications": [
   {"mandate": "m-labo", "campaign": "c-labo", "techniques": ["exposed-resource-check", "resource-characterization", "web-exposure-check", "reversible-config-change"], "not_before": "$NB", "not_after": "$NA"},
   {"mandate": "m-labo", "campaign": "blue-response", "techniques": ["address-block", "response-release"], "not_before": "$NB", "not_after": "$NA"}],
 "presence": [], "resolve": {},
 "blue": {
   "sources": [{"id": "s-lab", "org": "labo", "mandate": "m-labo", "rate_per_second": 500, "burst": 5000}],
   "response": {
     "responder": "ghost-responder", "executor": "api",
     "enforcement": {"address-block": "$G"},
     "endpoints": {"address-block": {"url": "https://$G:18445", "ca_file": "$CA"}},
     "playbook": [{"rule": "auth.failures.source", "action": "address-block", "mode": "propose", "duration_minutes": 30}]
   }}}
JSON
cat > "$RB/mandate.json" <<JSON
{"ID": "m-labo", "OrgID": "labo", "AssetIDs": ["a-web", "a-fw"], "MaxLevel": 5, "Version": 1, "NotBefore": "$NB", "NotAfter": "$NA",
 "Rules": {"MaxRequestsPerSecond": 20, "SOCContact": "soc@labo.test"}}
JSON
chmod -R go-rwx "$D"
"$B/ghostd" mandate sign -data "$D" -in "$RB/mandate.json" -signer officer -key-id k1 -out "$RB/mandate.signed.json" > /dev/null || fatal "mandate sign"

ENF_TOKEN=$(openssl rand -hex 24)
mkdir -p "$RB/enforce/state"
GHOST_ENFORCE_LISTEN="$G:18445" GHOST_ENFORCE_TLS_CERT="$RB/enforce/crt" GHOST_ENFORCE_TLS_KEY="$RB/enforce/key" \
  GHOST_ENFORCE_TOKEN="$ENF_TOKEN" GHOST_ENFORCE_STATE="$RB/enforce/state/state.json" GHOST_ENFORCE_BACKEND=nginx \
  GHOST_ENFORCE_DENYLIST="$LABO_WORK/nginx-ghost/deny.conf" GHOST_ENFORCE_RELOAD="docker exec ghost-labo-target-1 nginx -s reload" \
  "$B/ghost-enforce" > "$RB/enforce/log" 2>&1 & PIDS+=($!)

GHOST_BLUE_ENFORCE_TOKEN_ADDRESS_BLOCK="$ENF_TOKEN" "$B/ghostd" serve -data "$D" > "$RB/ghostd.log" 2>&1 & PIDS+=($!)
for i in $(seq 1 50); do [ -S "$D/ghostd.sock" ] && break; sleep 0.2; done
[ -S "$D/ghostd.sock" ] || { tail -20 "$RB/ghostd.log"; fatal "ghostd did not start"; }
"$B/ghostd" mandate publish -data "$D" -in "$RB/mandate.signed.json" -as officer > /dev/null 2>&1 || fatal "mandate publish"

# Console with local accounts (password and TOTP), wired to ghostd, with
# the Apicu hub for the agents.
W="$RB/console"
"$B/ghost-console" init -workspace "$W" -org "Labo GHOST" -admin sam > "$RB/sam.log" || fatal "console init"
for u in ana bob carol; do "$B/ghost-console" user-add -workspace "$W" -org "Labo GHOST" -name "$u" > "$RB/$u.log" || fatal "user $u"; done
"$B/ghost-console" serve -workspace "$W" -org "Labo GHOST" -addr 127.0.0.1:18771 -agents-addr 127.0.0.1:18772 \
  -ghostd-sock "$D/ghostd.sock" -bin "" > "$RB/console.log" 2>&1 & PIDS+=($!)
for i in $(seq 1 40); do curl -ksf -o /dev/null https://127.0.0.1:18771/ && break || sleep 0.5; done

creds() { printf '%s\t%s' "$(sed -n 's/^Mot de passe.*: //p' "$RB/$1.log")" "$(sed -n 's/^  lien : //p' "$RB/$1.log")"; }
export RB_CONSOLE=https://127.0.0.1:18771 RB_TARGET="$T" RB_GHOSTD="$B/ghostd" RB_KEYS="$RB/keys" RB_DL="$RB/dl" RB_DATA="$D" \
  RB_APICU="$B/ghost-apicu" RB_APICU_DIR="$RB/apicu" RB_WORKSPACE="$W" RB_RESULT="$RESULTS/redblue.json"
export RB_SAM="$(creds sam)" RB_ANA="$(creds ana)" RB_BOB="$(creds bob)" RB_CAROL="$(creds carol)"
HERE_RB=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
node "$HERE_RB/scenarios/redblue.cjs" > "$RB/scenario.log" 2>&1 || true
cat "$RB/scenario.log"
if [ -s "$RESULTS/redblue.json" ]; then
  python3 - "$RESULTS/redblue.json" >> "$RESULTS/checks.jsonl" <<'PY'
import json,sys
for c in json.load(open(sys.argv[1])): print(json.dumps(c))
PY
  RBC=$(python3 -c 'import json,sys;l=json.load(open(sys.argv[1]));print(sum(1 for c in l if c["ok"]), sum(1 for c in l if not c["ok"]))' "$RESULTS/redblue.json")
  pass=$((pass + ${RBC% *})); failed=$((failed + ${RBC#* }))
else
  record redblue.scenario fail "no result from the browser scenario"
fi
# The ledger of this run must verify after all these actions.
if "$B/ghostd" verify -data "$D" > "$RB/verify.log" 2>&1; then record redblue.ledger ok "ghostd ledger verifies after the journeys"
else record redblue.ledger fail "$(tail -3 "$RB/verify.log")"; fi
if [ "${LABO_STANDALONE:-0}" = 1 ]; then
  log "summary: $pass passed, $failed failed"
  [ "$failed" -eq 0 ]
fi
