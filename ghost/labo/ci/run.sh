#!/usr/bin/env bash
# Copyright (c) 2026 SamGhosted. All rights reserved.
# Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
# without the author's written permission (see LICENSE at the repository root).
# GHOST permanent laboratory (roadmap C1, docs/ghost/LABO-CI.md).
#
#   ghost/labo/ci/run.sh            start the laboratory, run every scenario, stop it
#   LABO_KEEP=1 ghost/labo/ci/run.sh  leave it running afterwards (debugging)
#
# Real outside systems in Docker (Keycloak, an SMTP relay requiring
# STARTTLS, an Nginx website); GHOST's own programs built from this tree
# and run natively. Every secret (client secret, passwords, tokens, keys)
# is generated for this run in $LABO_WORK and destroyed with it.
set -uo pipefail
umask 077
HERE=$(cd "$(dirname "$0")" && pwd)
GHOST=$(cd "$HERE/../.." && pwd)
export LABO_WORK=${LABO_WORK:-$(mktemp -d)}
RUN_ID=$(date -u +%Y%m%dT%H%M%SZ)
RESULTS="$LABO_WORK/results"
mkdir -p "$RESULTS" "$LABO_WORK"/{certs,keycloak,nginx-ghost,bin,console,enforce}
chmod 0755 "$LABO_WORK" "$LABO_WORK"/{certs,keycloak,nginx-ghost} # read by the containers (laboratory only)
fatal() { log "FATAL: $*"; exit 2; }
PIDS=()
log() { printf '[labo] %s\n' "$*"; }
pass=0; failed=0
record() { # name ok detail
  if [ "$2" = ok ]; then pass=$((pass+1)); printf 'ok   %s — %s\n' "$1" "$3"; else failed=$((failed+1)); printf 'FAIL %s — %s\n' "$1" "$3"; fi
  printf '{"name":"%s","ok":%s,"detail":%s}\n' "$1" "$([ "$2" = ok ] && echo true || echo false)" "$(printf '%s' "$3" | python3 -c 'import json,sys;print(json.dumps(sys.stdin.read()))')" >> "$RESULTS/checks.jsonl"
}
cleanup() {
  for p in "${PIDS[@]:-}"; do [ -n "$p" ] && kill "$p" 2>/dev/null || true; done
  if [ "${LABO_KEEP:-0}" != 1 ]; then
    (cd "$HERE" && docker compose down -v --remove-orphans >/dev/null 2>&1) || true
  fi
}
trap cleanup EXIT

rand() { openssl rand -hex "$1"; }
export KC_ADMIN_PASSWORD=$(rand 16)
USER_PASSWORD=$(rand 12)
CLIENT_SECRET=$(rand 24)
ENFORCE_TOKEN=$(rand 24)

log "certificates (laboratory authority, valid 2 days)"
C="$LABO_WORK/certs"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj "/CN=GHOST labo CA" -keyout "$C/ca.key" -out "$C/ca.crt" 2>/dev/null
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=127.0.0.1" -keyout "$C/server.key" -out "$C/server.csr" 2>/dev/null
printf 'subjectAltName=IP:127.0.0.1,DNS:localhost\nextendedKeyUsage=serverAuth\n' > "$C/ext"
openssl x509 -req -in "$C/server.csr" -CA "$C/ca.crt" -CAkey "$C/ca.key" -CAcreateserial -days 2 -extfile "$C/ext" -out "$C/server.crt" 2>/dev/null
chmod 0644 "$C/server.key" # read by the containers' own users (laboratory only, destroyed with the run)

sed -e "s/@USER_PASSWORD@/$USER_PASSWORD/g" -e "s/@CLIENT_SECRET@/$CLIENT_SECRET/g" "$HERE/keycloak/realm-labo.json.tpl" > "$LABO_WORK/keycloak/realm-labo.json"
: > "$LABO_WORK/nginx-ghost/deny.conf"
chmod 0644 "$LABO_WORK/keycloak/realm-labo.json" "$LABO_WORK/nginx-ghost/deny.conf" "$C/ca.crt" "$C/server.crt"

log "outside systems (Docker)"
(cd "$HERE" && docker compose up -d --quiet-pull >/dev/null) || fatal "docker compose up"
for i in $(seq 1 90); do
  curl -fsS --cacert "$C/ca.crt" https://127.0.0.1:18443/realms/labo/.well-known/openid-configuration >/dev/null 2>&1 && break || sleep 2
done
curl -fsS --cacert "$C/ca.crt" https://127.0.0.1:18443/realms/labo/.well-known/openid-configuration >/dev/null || { log "Keycloak did not start"; (cd "$HERE" && docker compose logs keycloak | tail -40); exit 1; }

log "GHOST programs (built from this tree)"
(cd "$GHOST" && CGO_ENABLED=0 go build -o "$LABO_WORK/bin/" ./cmd/ghost-console ./cmd/ghost-enforce ./labo/ci/smtpcheck) || fatal "build"

# --- Scenario 1: the enforcement bridge in front of a real Nginx ---------
log "scenario: ghost-enforce in front of Nginx"
export GHOST_ENFORCE_LISTEN=127.0.0.1:18444 GHOST_ENFORCE_TLS_CERT="$C/server.crt" GHOST_ENFORCE_TLS_KEY="$C/server.key"
export GHOST_ENFORCE_TOKEN="$ENFORCE_TOKEN" GHOST_ENFORCE_STATE="$LABO_WORK/enforce/state.json" GHOST_ENFORCE_BACKEND=nginx
export GHOST_ENFORCE_DENYLIST="$LABO_WORK/nginx-ghost/deny.conf" GHOST_ENFORCE_RELOAD="docker exec ghost-labo-target-1 nginx -s reload"
"$LABO_WORK/bin/ghost-enforce" > "$LABO_WORK/enforce/log" 2>&1 & PIDS+=($!)
for i in $(seq 1 30); do curl -s --cacert "$C/ca.crt" -o /dev/null https://127.0.0.1:18444/ && break || sleep 0.5; done
code() { curl -s -o /dev/null -w '%{http_code}' -H "X-Forwarded-For: $1" http://127.0.0.1:18080/; }
[ "$(code 203.0.113.9)" = 200 ] && record enforce.before ok "200 before the block" || record enforce.before fail "site not reachable"
ORDER=$(curl -s --cacert "$C/ca.crt" -H "Authorization: Bearer $ENFORCE_TOKEN" -X POST https://127.0.0.1:18444/orders \
  -d '{"order":"labo-1","action":"address-block","target":"site.labo","subject":"203.0.113.9","duration_seconds":600,"expires_at":"2099-01-01T00:00:00Z"}')
REF=$(printf '%s' "$ORDER" | python3 -c 'import json,sys;print(json.load(sys.stdin).get("ref",""))' 2>/dev/null || true)
sleep 1
[ -n "$REF" ] && [ "$(code 203.0.113.9)" = 403 ] && record enforce.block ok "203.0.113.9 refused (403)" || record enforce.block fail "order: $ORDER"
[ "$(code 203.0.113.10)" = 200 ] && record enforce.others ok "other addresses still served" || record enforce.others fail "another address was blocked"
BAD=$(curl -s -o /dev/null -w '%{http_code}' --cacert "$C/ca.crt" -H "Authorization: Bearer wrong-$ENFORCE_TOKEN" -X POST https://127.0.0.1:18444/orders -d '{}')
[ "$BAD" = 401 ] && record enforce.token ok "wrong token refused (401)" || record enforce.token fail "wrong token: $BAD"
curl -s --cacert "$C/ca.crt" -H "Authorization: Bearer $ENFORCE_TOKEN" -X DELETE "https://127.0.0.1:18444/orders/$REF" -o /dev/null
sleep 1
[ "$(code 203.0.113.9)" = 200 ] && record enforce.release ok "lifted: 200 again" || record enforce.release fail "still blocked after release"

# --- Scenario 2: email alert through a relay requiring STARTTLS ----------
log "scenario: email channel (STARTTLS)"
if SSL_CERT_FILE="$C/ca.crt" SMTP_ADDR=127.0.0.1:11025 RUN_ID="$RUN_ID" "$LABO_WORK/bin/smtpcheck" > "$RESULTS/smtp.log" 2>&1; then
  sleep 1
  if curl -fsS http://127.0.0.1:18025/api/v1/messages | grep -q "Labo $RUN_ID"; then
    record smtp.starttls ok "alert received by the relay over STARTTLS"
  else record smtp.starttls fail "sent but not found in the relay"; fi
  # C12: the subject names what happened (here the title), never empty.
  SUBJ=$(curl -fsS http://127.0.0.1:18025/api/v1/messages | python3 -c 'import json,sys
r=sys.argv[1]
for m in json.load(sys.stdin).get("messages",[]):
    if ("Labo "+r) in m.get("Subject",""): print(m["Subject"]); break' "$RUN_ID")
  if [ "$SUBJ" = "[GHOST ÉLEVÉ] Essai du labo $RUN_ID (Labo $RUN_ID)" ]; then record smtp.subject ok "subject: $SUBJ"
  else record smtp.subject fail "subject: '$SUBJ'"; fi
else record smtp.starttls fail "$(cat "$RESULTS/smtp.log")"; fi
# The relay's certificate is not trusted without the laboratory authority:
if SSL_CERT_FILE=/dev/null SMTP_ADDR=127.0.0.1:11025 RUN_ID=x "$LABO_WORK/bin/smtpcheck" >/dev/null 2>&1; then
  record smtp.untrusted-refused fail "sent to a relay whose certificate is not trusted"
else record smtp.untrusted-refused ok "untrusted relay certificate refused"; fi

# --- Scenario 3: directory login in a browser, through Apicu -------------
log "scenario: console behind Apicu, directory login (browser)"
W="$LABO_WORK/console"
"$LABO_WORK/bin/ghost-console" init -workspace "$W/ws" -org "Labo GHOST" -admin sam > "$W/init.log" || fatal "console init"
printf '[{"group":"ghost-analysts","role":"analyste"},{"group":"ghost-admins","role":"admin"}]' > "$W/sso-map.json"
printf '%s' "$CLIENT_SECRET" > "$W/oidc.secret"; chmod 0600 "$W/oidc.secret"
SSL_CERT_FILE="$C/ca.crt" "$LABO_WORK/bin/ghost-console" serve -workspace "$W/ws" -org "Labo GHOST" -addr 127.0.0.1:18770 \
  -public-url https://127.0.0.1:18770 -sso-map "$W/sso-map.json" -oidc-name Keycloak \
  -oidc-issuer https://127.0.0.1:18443/realms/labo -oidc-client ghost-console -oidc-secret-file "$W/oidc.secret" \
  -bin "" > "$W/serve.log" 2>&1 & PIDS+=($!)
for i in $(seq 1 40); do curl -ksf -o /dev/null https://127.0.0.1:18770/ && break || sleep 0.5; done
ATTACK=$(curl -ks -o /dev/null -w '%{http_code}' "https://127.0.0.1:18770/?q=%27%20or%201%3D1--")
[ "$ATTACK" = 403 ] && record apicu.front ok "SQL injection attempt on the console refused by Apicu (403)" || record apicu.front fail "attack answered $ATTACK"
if USER_PASSWORD="$USER_PASSWORD" RESULT_FILE="$RESULTS/sso.json" node "$HERE/scenarios/sso.cjs"; then :; fi
python3 - "$RESULTS/sso.json" >> "$RESULTS/checks.jsonl" <<'PY'
import json,sys
for c in json.load(open(sys.argv[1])): print(json.dumps(c))
PY
SSO_OK=$(python3 -c 'import json,sys;print(sum(1 for c in json.load(open(sys.argv[1])) if c["ok"]), sum(1 for c in json.load(open(sys.argv[1])) if not c["ok"]))' "$RESULTS/sso.json")
pass=$((pass + ${SSO_OK% *})); failed=$((failed + ${SSO_OK#* }))

# --- Part 2: Red L2-L5, Blue alert -> response -> release, Apicu agent ---
. "$HERE/red-blue.sh"

# --- Failure bench (B3): disk full, kill -9, tampered ledger, expired ---
# mandate, console journal unwritable, on the real programs. It mounts a
# tmpfs and sets immutable flags: root is needed (sudo on the CI runner).
log "failure bench (ghost/labo/pannes)"
(cd "$GHOST" && CGO_ENABLED=0 go build -o "$LABO_WORK/bin/" ./cmd/ghost-verify) || fatal "build ghost-verify"
SUDO=""; [ "$(id -u)" = 0 ] || SUDO="sudo -n -E"
if [ -n "$SUDO" ] && ! sudo -n true 2>/dev/null; then
  record pannes.root fail "the failure bench needs root (tmpfs, immutable files): run as root or with passwordless sudo"
else
  $SUDO env GHOSTD="$LABO_WORK/bin/ghostd" GHOST_CONSOLE="$LABO_WORK/bin/ghost-console" GHOST_VERIFY="$LABO_WORK/bin/ghost-verify" \
    TARGET="$G" PORT=19099 bash "$GHOST/labo/pannes/run.sh" > "$RESULTS/pannes.log" 2>&1
  while IFS= read -r line; do
    case "$line" in
      "OK    "*) record "pannes" ok "${line#OK    }" ;;
      "ÉCHEC "*) record "pannes" fail "${line#ÉCHEC }" ;;
    esac
  done < "$RESULTS/pannes.log"
  grep -q "réussi(s)" "$RESULTS/pannes.log" || record pannes.run fail "the bench did not finish: $(tail -3 "$RESULTS/pannes.log")"
fi

log "summary: $pass passed, $failed failed (details: $RESULTS/checks.jsonl)"
cp "$RESULTS/checks.jsonl" "${LABO_RESULTS:-/dev/null}" 2>/dev/null || true
[ "$failed" -eq 0 ]
