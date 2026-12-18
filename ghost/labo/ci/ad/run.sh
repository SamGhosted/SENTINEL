#!/usr/bin/env bash
# Copyright (c) 2026 SamGhosted. All rights reserved.
# Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
# without the author's written permission (see LICENSE at the repository root).
# B44 laboratory: a real Active Directory domain controller (Samba AD DC,
# LDAPS) read live by "ghostd adlive" with a read-only account.
#
#   sudo ghost/labo/ci/ad/run.sh GHOSTD_BINARY WORK_DIR
#
# Provisions a throw-away domain LABO.LOCAL in WORK_DIR (no system file is
# touched except the samba process), creates users, nested groups, a
# computer and an account without Kerberos pre-authentication, reads the
# domain with ghostd and checks what it found. Every password is generated
# for this run and destroyed with WORK_DIR.
set -euo pipefail
umask 077
GHOSTD=$1
W=$2
mkdir -p "$W"/{private,state,cache,lock,etc,ghost}
rand() { openssl rand -hex "$1"; }
ADMIN_PW="A1-$(rand 12)"
export GHOST_VAULT_PASSPHRASE="$(rand 24)"
READER_PW="R1-$(rand 12)"
CONF="$W/etc/smb.conf"
log() { printf '[ad] %s\n' "$*"; }

log "laboratory authority and controller certificate"
# Samba's self-generated authority has a negative serial number, which Go
# (rightly) refuses: the laboratory issues its own.
T_DIR="$W/tls"; mkdir -p "$T_DIR"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj "/CN=GHOST labo AD CA" -keyout "$T_DIR/ca.key" -out "$T_DIR/ca.pem" 2>/dev/null
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=dc1.labo.local" -keyout "$T_DIR/key.pem" -out "$T_DIR/dc.csr" 2>/dev/null
printf 'subjectAltName=DNS:dc1.labo.local\nextendedKeyUsage=serverAuth\n' > "$T_DIR/ext"
openssl x509 -req -in "$T_DIR/dc.csr" -CA "$T_DIR/ca.pem" -CAkey "$T_DIR/ca.key" -CAcreateserial -days 2 -extfile "$T_DIR/ext" -out "$T_DIR/cert.pem" 2>/dev/null
chmod 0600 "$T_DIR/key.pem"

log "provision LABO.LOCAL"
${SAMBA_TOOL:-samba-tool} domain provision --realm=LABO.LOCAL --domain=LABO --server-role=dc --use-rfc2307 \
  --adminpass="$ADMIN_PW" --dns-backend=NONE --host-name=dc1 \
  --targetdir="$W" --option="server services = ldap, kdc, cldap" --option="interfaces = lo" --option="bind interfaces only = yes" \
  --option="pid directory = $W/run" --option="tls enabled = yes" --option="tls keyfile = $T_DIR/key.pem" --option="tls certfile = $T_DIR/cert.pem" --option="tls cafile = $T_DIR/ca.pem" >"$W/provision.log" 2>&1 || { tail -40 "$W/provision.log"; exit 1; }
CONF="$W/etc/smb.conf"
mkdir -p "$W/run"
samba -s "$CONF" -D || { echo "samba did not start"; exit 1; }
trap 'kill "$(cat "$W/run/samba.pid" 2>/dev/null)" 2>/dev/null || true' EXIT
for i in $(seq 1 60); do (echo > /dev/tcp/127.0.0.1/636) 2>/dev/null && break || sleep 1; done
sleep 2

T="${SAMBA_TOOL:-samba-tool}"
log "directory content"
$T user create ghost-reader "$READER_PW" -s "$CONF" >/dev/null
$T user create alice "U1-$(rand 10)" -s "$CONF" >/dev/null
$T user create bob "U1-$(rand 10)" -s "$CONF" >/dev/null
$T user create svc-legacy "U1-$(rand 10)" -s "$CONF" >/dev/null
$T group add helpdesk -s "$CONF" >/dev/null
$T group addmembers helpdesk alice -s "$CONF" >/dev/null
$T group addmembers "Domain Admins" helpdesk -s "$CONF" >/dev/null   # nested: alice is a domain admin through helpdesk
$T computer create pc-compta -s "$CONF" >/dev/null
# svc-legacy: Kerberos pre-authentication not required (an entry point).
DN=$($T user show svc-legacy -s "$CONF" | sed -n 's/^dn: //p')
printf 'dn: %s\nchangetype: modify\nreplace: userAccountControl\nuserAccountControl: 4260352\n' "$DN" | ldbmodify -H "$W/private/sam.ldb" >/dev/null

log "GHOST vault: read-only account, scope 127.0.0.1, CA of the controller"
CA="$T_DIR/ca.pem"
openssl genpkey -algorithm ed25519 -out "$W/ghost/journal.key" 2>/dev/null
GHOST_VAULT_SECRET="$READER_PW" "$GHOSTD" vault add -path "$W/ghost/vault.json" -id ad-ro -kind directory -label "AD labo (lecture)" -scope 127.0.0.1 \
  -user 'ghost-reader@labo.local' -ca-file "$CA"

log "live reading"
GHOST_SIGNING_KEY_FILE="$W/ghost/journal.key" "$GHOSTD" adlive -data "$W/ghost" -credential ad-ro -addr 127.0.0.1:636 \
  -server-name dc1.labo.local -base DC=labo,DC=local -out "$W/ghost/inventory.json"

log "checks"
python3 - "$W/ghost/inventory.json" <<'PY'
import json, sys
inv = json.load(open(sys.argv[1]))
fails = []
def need(cond, what):
    print(("ok   " if cond else "FAIL ") + what)
    if not cond: fails.append(what)
need(inv.get("format") == "ghost.idacquire.ad.v1", "ad.v1 inventory")
users = {u["name"]: u for u in inv["users"]}
groups = {g["name"]: g["id"] for g in inv["groups"]}
for n in ("alice", "bob", "ghost-reader", "svc-legacy"):
    need(n in users, "user " + n)
need(users.get("svc-legacy", {}).get("entry") is True, "svc-legacy (no Kerberos pre-authentication) is an entry point")
need(not users.get("alice", {}).get("entry"), "alice is not an entry point")
m = {(x["member"], x["group"]) for x in inv["memberships"]}
need((users["alice"]["id"], groups["helpdesk"]) in m and (groups["helpdesk"], groups["Domain Admins"]) in m, "nested membership alice > helpdesk > Domain Admins")
assets = {a["name"].lower(): a for a in inv["assets"]}
need(assets.get("dc1$", {}).get("critical") is True, "domain controller marked critical")
need("pc-compta$" in assets and not assets["pc-compta$"].get("critical"), "workstation pc-compta present, not critical")
sys.exit(1 if fails else 0)
PY
log "a controller outside the credential's scope is refused"
if GHOST_SIGNING_KEY_FILE="$W/ghost/journal.key" "$GHOSTD" adlive -data "$W/ghost" -credential ad-ro -addr 127.0.0.2:636 \
  -server-name dc1.labo.local -base DC=labo,DC=local -out "$W/ghost/other.json" 2>/dev/null; then
  echo "FAIL reading outside the scope was accepted"; exit 1
fi
echo "ok   reading outside the scope refused"
log "done"
