#!/bin/sh
# Installe GHOST sur la machine `ghost` du laboratoire (docs/ghost/labo/LABO-TESTS.md §3).
# Construit tous les programmes depuis le dépôt (code tiers intégré : aucun
# téléchargement à la compilation) et prépare les répertoires. N'installe
# aucun secret : les clés et comptes sont créés par les commandes « init ».
#
#   sudo sh scripts/install-ghost-labo.sh [/usr/local/bin]
set -eu
BIN=${1:-/usr/local/bin}
cd "$(dirname "$0")/../ghost"
export CGO_ENABLED=0 GOFLAGS=-mod=vendor
for c in ghostd ghost-verify ghost-console ghost-apicu ghost-apicu-hub ghost-pkgvuln ghost-toolimport ghost-pme ghost-nis2 ghost-roe ghost-gouvernance ghost-enforce ghost-trust; do
	echo "construction de $c"
	go build -trimpath -o "$BIN/$c" "./cmd/$c"
done
install -d -m 700 /var/lib/ghost /var/lib/ghost/console /var/lib/ghost/pkgdb
[ -f /var/lib/ghost/world.json ] || install -m 600 ../docs/ghost/labo/world.labo.json /var/lib/ghost/world.json
install -d -m 755 /usr/local/share/ghost/collectors
cp -r collectors/. /usr/local/share/ghost/collectors/
echo "Installé dans $BIN. Étapes suivantes : docs/ghost/labo/LABO-TESTS.md §3."
