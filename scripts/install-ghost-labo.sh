#!/bin/sh
# Copyright (c) 2026 SamGhosted. All rights reserved.
# Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
# without the author's written permission (see LICENSE at the repository root).
# Installe GHOST sur la machine `ghost` du laboratoire (docs/ghost/labo/INSTALLATION-VM.md).
# Construit tous les programmes depuis le dépôt (code tiers intégré : aucun
# téléchargement à la compilation), crée le compte système `ghost`, prépare
# les répertoires et installe les services systemd. N'installe aucun
# secret : les clés et comptes sont créés par les commandes « init ».
# Peut être relancé (mise à jour) : les données existantes sont conservées.
#
#   sudo env PATH="$PATH" sh scripts/install-ghost-labo.sh [/usr/local/bin]
set -eu
BIN=${1:-/usr/local/bin}
if [ "$(id -u)" -ne 0 ]; then
	echo "à lancer avec sudo" >&2
	exit 1
fi
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT/ghost"
export CGO_ENABLED=0 GOFLAGS=-mod=vendor
for c in ghostd ghost-verify ghost-console ghost-apicu ghost-apicu-hub ghost-pkgvuln ghost-toolimport ghost-pme ghost-nis2 ghost-roe ghost-gouvernance ghost-enforce ghost-trust; do
	echo "construction de $c"
	go build -trimpath -o "$BIN/$c" "./cmd/$c"
done

# Compte système dédié : GHOST ne tourne ni en root ni sous un compte personnel.
if ! id ghost >/dev/null 2>&1; then
	useradd --system --home-dir /var/lib/ghost --no-create-home --shell /usr/sbin/nologin ghost
	echo "compte système « ghost » créé"
fi
install -d -m 700 -o ghost -g ghost /var/lib/ghost /var/lib/ghost/console /var/lib/ghost/pkgdb
# Données d'une installation précédente (faite sous un autre compte) : rendues au compte ghost.
chown -R ghost:ghost /var/lib/ghost
[ -f /var/lib/ghost/world.json ] || install -m 600 -o ghost -g ghost ../docs/ghost/labo/world.labo.json /var/lib/ghost/world.json
install -d -m 755 /usr/local/share/ghost/collectors
cp -r collectors/. /usr/local/share/ghost/collectors/

# Services systemd.
install -d -m 755 /etc/ghost
[ -f /etc/ghost/console.env ] || install -m 644 deploy/labo/console.env.example /etc/ghost/console.env
install -m 644 deploy/labo/ghostd-labo.service deploy/labo/ghost-console.service /etc/systemd/system/
systemctl daemon-reload
systemctl enable ghostd-labo.service ghost-console.service >/dev/null 2>&1
systemctl restart ghostd-labo.service

echo
runuser -u ghost -- "$BIN/ghostd" selfcheck -data /var/lib/ghost || {
	echo "selfcheck en échec : voir les lignes FAILED ci-dessus" >&2
	exit 1
}
if [ -f /var/lib/ghost/console/users.json ]; then
	systemctl restart ghost-console.service
	echo "console redémarrée : systemctl status ghost-console"
else
	echo "Console à initialiser (une seule fois) :"
	echo "  sudo -u ghost ghost-console init -workspace /var/lib/ghost/console -org \"Labo GHOST\" -admin <nom>"
	echo "puis régler /etc/ghost/console.env et : sudo systemctl start ghost-console"
fi
echo "Installé dans $BIN. Suite : docs/ghost/labo/INSTALLATION-VM.md."
