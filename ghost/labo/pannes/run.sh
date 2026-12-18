#!/bin/bash
# Copyright (c) 2026 SamGhosted. All rights reserved.
# Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
# without the author's written permission (see LICENSE at the repository root).
# Banc de pannes de GHOST (feuille de route 2027, chantier B3).
#
# Fait tourner les VRAIS programmes (ghostd, ghost-verify) et provoque des
# pannes réelles : disque plein (tmpfs minuscule), arrêt brutal pendant des
# écritures, registre altéré, mandat arrivé à échéance. Pour chacune, il
# vérifie la règle de GHOST : aucune action sans trace, un refus visible,
# et un retour à l'état sain une fois la cause retirée.
#
# À lancer en root sur une machine Linux de test (montage tmpfs) :
#   sudo GHOSTD=/chemin/ghostd GHOST_VERIFY=/chemin/ghost-verify TARGET=192.0.2.2 bash ghost/labo/pannes/run.sh
# TARGET est une adresse de CETTE machine (pas 127.0.0.1 : le contrôleur de
# sortie refuse la boucle locale). Une petite écoute y compte les connexions.
set -u
GHOSTD=${GHOSTD:-ghostd}
CONSOLE=${GHOST_CONSOLE:-ghost-console}
VERIFY=${GHOST_VERIFY:-ghost-verify}
TARGET=${TARGET:?adresse IP locale de test, par ex. 192.0.2.2}
PORT=${PORT:-9099}
W=$(mktemp -d /tmp/ghost-pannes.XXXXXX)
D=$W/data
S=$D/s.sock
PASS=0
FAIL=0
ok() { echo "OK    $1"; PASS=$((PASS + 1)); }
ko() { echo "ÉCHEC $1${2:+ — $2}"; FAIL=$((FAIL + 1)); }

cleanup() {
	pkill -INT -f "$GHOSTD serve -data $D" 2>/dev/null
	pkill -TERM -f "$CONSOLE serve -workspace $W/ws" 2>/dev/null
	kill "$LISTENER" 2>/dev/null
	for _ in $(seq 1 40); do pgrep -f "serve -(data $D|workspace $W/ws)" > /dev/null || break; sleep 0.25; done
	pkill -9 -f "serve -(data $D|workspace $W/ws)" 2>/dev/null
	umount "$D" "$W/ws" 2>/dev/null
	rm -rf "$W"
}
trap cleanup EXIT

# Écoute de la cible : compte chaque connexion reçue (la preuve qu'une
# exécution a eu lieu, ou non).
: > "$W/hits"
python3 -c "
import socket
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(('$TARGET', $PORT)); s.listen(64)
while True:
    c, _ = s.accept(); open('$W/hits', 'a').write('x'); c.close()
" &
LISTENER=$!
hits() { wc -c < "$W/hits"; }

# Données sur un disque de 6 Mo : on pourra le remplir.
mkdir -p "$D" && mount -t tmpfs -o size=6m,mode=0700 tmpfs "$D" || { echo "montage tmpfs impossible (root requis)"; exit 2; }

NB=$(date -u -d '-1 hour' +%Y-%m-%dT%H:%M:%SZ)
NA=$(date -u -d '+1 day' +%Y-%m-%dT%H:%M:%SZ)
cat > "$D/world.json" <<JSON
{"instance_admins": ["sam"], "modules": ["red"],
 "assets": [{"id": "a-t", "org": "labo", "kind": "ip_range", "identifier": "$TARGET/32"}],
 "proofs": [{"asset": "a-t"}],
 "operators": [{"mandate": "m-p", "subject": "sam"}, {"mandate": "m-court", "subject": "sam"}],
 "notifications": [{"mandate": "m-p", "campaign": "c-p", "kind": "soc", "techniques": ["surface-discovery"], "not_before": "$NB", "not_after": "$NA"},
                   {"mandate": "m-court", "campaign": "c-p", "kind": "soc", "techniques": ["surface-discovery"], "not_before": "$NB", "not_after": "$NA"}]}
JSON
chmod 600 "$D/world.json"
mandate() { # id, fin
	echo "{\"ID\":\"$1\",\"OrgID\":\"labo\",\"AssetIDs\":[\"a-t\"],\"MaxLevel\":2,\"Version\":1,\"NotBefore\":\"$NB\",\"NotAfter\":\"$2\",\"Rules\":{\"MaxRequestsPerSecond\":20,\"SOCContact\":\"soc@labo.invalid\"}}" > "$W/$1.json"
	"$GHOSTD" mandate sign -data "$D" -sock "$S" -in "$W/$1.json" -signer officer -key-id k1 -out "$W/$1.signed.json" > /dev/null 2>&1
}
SHORT_END=$(date -u -d '+50 seconds' +%Y-%m-%dT%H:%M:%SZ)
mandate m-p "$NA"
mandate m-court "$SHORT_END"

# listening: the socket accepts a connection (a file left by a killed
# process is not enough).
listening() { python3 -c "import socket,sys; s=socket.socket(socket.AF_UNIX); s.settimeout(1); s.connect(sys.argv[1])" "$S" 2> /dev/null; }
start() {
	("$GHOSTD" serve -data "$D" -sock "$S" -engine-isolation degraded > "$W/serve.log" 2>&1 &)
	for _ in $(seq 1 60); do listening && return 0; sleep 0.25; done
	return 1
}
stop() { pkill -INT -f "$GHOSTD serve -data $D"; for _ in $(seq 1 40); do pgrep -f "$GHOSTD serve -data $D" > /dev/null || return 0; sleep 0.25; done; }
submit() { # mandat → sortie de ghostd submit
	echo "{\"mandate\":\"$1\",\"engine\":\"discovery\",\"technique\":\"surface-discovery\",\"targets\":[\"$TARGET/32\"],\"level\":\"L2\",\"justification\":\"banc de pannes\",\"params\":{\"ports\":\"$PORT\",\"campaign\":\"c-p\",\"rate_rps\":\"5\"}}" |
		"$GHOSTD" submit -data "$D" -sock "$S" -in - -as sam 2>&1
}
ledger_ok() { "$VERIFY" -key "$D/ledger-pub.pem" "$D/ledger" > "$W/verify.out" 2>&1; }

start || { echo "ghostd ne démarre pas :"; cat "$W/serve.log"; exit 2; }
for m in m-p m-court; do "$GHOSTD" mandate publish -data "$D" -sock "$S" -in "$W/$m.signed.json" > /dev/null 2>&1; done
out=$(submit m-p)
if echo "$out" | grep -q executed && [ "$(hits)" -gt 0 ]; then ok "état sain : une découverte L2 s'exécute et touche la cible"; else ko "état sain" "$out"; fi

# ---- P1. Disque plein : rien ne s'exécute, le refus est visible, puis tout repart.
before=$(hits)
dd if=/dev/zero of="$D/remplissage" bs=64k > /dev/null 2>&1
out=$(submit m-p)
after=$(hits)
if [ "$after" -eq "$before" ] && ! echo "$out" | grep -q '"status": *"executed"'; then
	ok "P1 disque plein : demande refusée, aucune connexion vers la cible ($(echo "$out" | grep -oE 'no space left on device|journal[^"]*' | head -1))"
else
	ko "P1 disque plein" "connexions $before → $after ; $out"
fi
rm -f "$D/remplissage"
out=$(submit m-p)
if echo "$out" | grep -q executed; then ok "P1 retour à l'état sain : place libérée, la demande suivante s'exécute"; else ko "P1 retour à l'état sain" "$out"; fi
if ledger_ok; then ok "P1 registre intègre après le disque plein"; else ko "P1 registre" "$(tail -2 "$W/verify.out")"; fi

# ---- P2. Arrêt brutal (kill -9) pendant une rafale d'écritures.
pids=""
for _ in $(seq 1 15); do submit m-p > /dev/null & pids="$pids $!"; done
sleep 0.3
pkill -9 -f "$GHOSTD serve -data $D"
for p in $pids; do wait "$p" 2> /dev/null; done
sleep 1
if start; then ok "P2 arrêt brutal : ghostd redémarre"; else ko "P2 redémarrage" "$(tail -3 "$W/serve.log" | tr '\n' ' ')"; fi
if ledger_ok; then ok "P2 registre intègre après l'arrêt brutal ($(grep -oE '[0-9]+ entr[a-z]*' "$W/verify.out" | head -1))"; else ko "P2 registre" "$(tail -2 "$W/verify.out")"; fi
out=$(submit m-p)
if echo "$out" | grep -q executed; then ok "P2 la demande suivante s'exécute"; else ko "P2 après redémarrage" "$out"; fi

# ---- P3. Registre altéré : détecté, et ghostd refuse de s'en servir.
stop
seg=$(ls "$D/ledger"/segment-*.jsonl | tail -1)
cp "$seg" "$W/segment.sauvegarde"
python3 - "$seg" <<'PY'
import sys
p = sys.argv[1]
lines = open(p).read().splitlines(True)
i = len(lines) // 2
lines[i] = lines[i].replace('"sam"', '"eve"', 1) if '"sam"' in lines[i] else lines[i].replace('"', "'", 1)
open(p, "w").writelines(lines)
PY
if ledger_ok; then ko "P3 altération non détectée par ghost-verify"; else ok "P3 ghost-verify détecte l'altération ($(grep -m1 -oiE 'seq[^:]*|line [0-9]+|hash[^ ]*' "$W/verify.out" | head -1))"; fi
if start; then
	out=$(submit m-p)
	if echo "$out" | grep -q executed; then ko "P3 ghostd agit sur un registre altéré" "$out"; else ok "P3 ghostd démarre mais n'agit pas sur un registre altéré"; fi
	stop
else
	ok "P3 ghostd refuse de démarrer sur un registre altéré ($(grep -m1 -iE 'error|ledger' "$W/serve.log" | cut -c1-120))"
fi
cp "$W/segment.sauvegarde" "$seg"
if start && echo "$(submit m-p)" | grep -q executed; then ok "P3 retour à l'état sain avec le segment restauré"; else ko "P3 restauration" "$(tail -3 "$W/serve.log")"; fi

# ---- P4. Mandat arrivé à échéance : refusé, sans connexion.
wait_s=$(($(date -d "$SHORT_END" +%s) - $(date +%s) + 2))
[ "$wait_s" -gt 0 ] && sleep "$wait_s"
before=$(hits)
out=$(submit m-court)
if [ "$(hits)" -eq "$before" ] && ! echo "$out" | grep -q '"status": *"executed"'; then ok "P4 mandat échu : demande refusée ($(echo "$out" | grep -oE 'mandate[^"]{0,60}' | head -1))"; else ko "P4 mandat échu" "$out"; fi

# ---- P5. Console sur disque plein : aucune session sans connexion journalisée.
# Espace de travail de la console sur une petite image ext4 : on peut la
# remplir, et rendre ses fichiers immuables (chattr +i, même pour root).
mkdir -p "$W/ws" && truncate -s 16M "$W/ws.img" && mkfs.ext4 -q "$W/ws.img" && mount -o loop "$W/ws.img" "$W/ws" && chmod 700 "$W/ws" || { echo "image ext4 impossible (mkfs.ext4, boucle)"; exit 2; }
"$CONSOLE" init -workspace "$W/ws" -org Labo -admin sam > "$W/init.txt" 2>&1
PW=$(grep -oP 'Mot de passe \(affiché une seule fois\) : \K.*' "$W/init.txt")
SECRET=$(grep -oP 'secret=\K[A-Z2-7]+' "$W/init.txt")
if curl -sk -o /dev/null https://127.0.0.1:18799/; then echo "le port 18799 est déjà pris (console d'un essai précédent ?)"; exit 2; fi
console_start() {
	("$CONSOLE" serve -workspace "$W/ws" -org Labo -addr 127.0.0.1:18799 -bin "" -ghostd-sock "$S" -apicu=false >> "$W/console.log" 2>&1 &)
	for _ in $(seq 1 40); do curl -sk -o /dev/null https://127.0.0.1:18799/ && return 0; sleep 0.25; done
	return 1
}
console_stop() { pkill -TERM -f "$CONSOLE serve -workspace $W/ws"; for _ in $(seq 1 40); do pgrep -f "$CONSOLE serve -workspace $W/ws" > /dev/null || return 0; sleep 0.25; done; }
console_start
login() { # → code HTTP
	code=$(python3 -c "
import base64,hmac,hashlib,struct,time,sys
k=base64.b32decode(sys.argv[1]); h=hmac.new(k,struct.pack('>Q',int(time.time())//30),hashlib.sha1).digest(); o=h[19]&15
print('%06d'%((struct.unpack('>I',h[o:o+4])[0]&0x7fffffff)%1000000))" "$SECRET")
	curl -sk -o "$W/login.out" -w '%{http_code}' -H 'Content-Type: application/json' \
		--data "{\"User\":\"sam\",\"Password\":\"$PW\",\"Code\":\"$code\"}" https://127.0.0.1:18799/api/login
}
# a) Disque plein : une entrée courte peut encore tenir dans le dernier bloc
#    déjà réservé au fichier du journal. La règle n'est donc pas « refuser »
#    mais « jamais de session sans sa trace ».
dd if=/dev/zero of="$W/ws/remplissage" bs=64k > /dev/null 2>&1
n0=$(cat "$W"/ws/ledger/segment-*.jsonl | grep -c '"console.login"')
c=$(login)
n1=$(cat "$W"/ws/ledger/segment-*.jsonl | grep -c '"console.login"')
if [ "$c" = 200 ] && [ "$n1" -gt "$n0" ]; then ok "P5a console, disque plein : la connexion n'est ouverte qu'avec sa trace écrite"
elif [ "$c" != 200 ]; then ok "P5a console, disque plein : connexion refusée ($c)"
else ko "P5a console, disque plein : session ouverte SANS trace" "$c"; fi
rm -f "$W/ws/remplissage"
# b) Journal impossible à écrire : ses fichiers rendus immuables pendant que
#    la console tourne. La connexion doit être refusée, sans session.
sleep 31 # nouveau code TOTP
chattr +i "$W"/ws/ledger/*.jsonl "$W/ws/ledger"
c=$(login)
if [ "$c" != 200 ] && ! grep -q '"csrf"' "$W/login.out"; then ok "P5b console, journal impossible à écrire : connexion refusée ($c, $(grep -o 'journal[^\"]*' "$W/login.out" | head -1))"; else ko "P5b console, journal impossible à écrire : session ouverte" "$c $(cat "$W/login.out")"; fi
chattr -i "$W"/ws/ledger/*.jsonl "$W/ws/ledger"
# Après un échec d'écriture dont l'état sur disque n'est pas sûr, le journal
# se désactive (audit.FileLedger : « ledger disabled after unrecoverable
# write error ») : la reprise passe par un redémarrage, qui revérifie tout.
sleep 31
c=$(login)
if [ "$c" = 503 ]; then
	ok "P5 console, disque réparé : refus maintenu tant que le journal n'est pas revérifié (journal désactivé)"
	console_stop && console_start
	sleep 31
	c=$(login)
	if [ "$c" = 200 ]; then ok "P5 console redémarrée : journal revérifié, la connexion réussit"; else ko "P5 console après redémarrage" "$c $(cat "$W/login.out")"; fi
elif [ "$c" = 200 ]; then ok "P5 console, disque réparé : la connexion réussit"
else ko "P5 console après réparation" "$c $(cat "$W/login.out")"; fi

if ledger_ok; then ok "registre final intègre"; else ko "registre final" "$(tail -2 "$W/verify.out")"; fi
echo "---"
echo "$PASS réussi(s), $FAIL échec(s)"
[ "$FAIL" -eq 0 ]
