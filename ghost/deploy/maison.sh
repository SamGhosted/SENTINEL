#!/usr/bin/env bash
# Copyright (c) 2026 SamGhosted. All rights reserved.
# Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
# without the author's written permission (see LICENSE at the repository root).
#
# GHOST for a household, in one command (docs/ghost/MAISON.md), on Debian 12+
# or Ubuntu 24.04+ (also inside WSL on Windows 11):
#
#   curl -fsSL https://raw.githubusercontent.com/SamGhosted/SENTINEL/main/ghost/deploy/maison.sh -o maison.sh
#   sudo bash maison.sh [--admin NAME] [--maison-net 192.168.1.0/24] [--version X.Y.Z]
#
# 1. finds the latest signed GHOST release (or --version);
# 2. downloads the package, the signed SHA256SUMS and ghostd, checks the
#    digests, then the release signature against the release key published
#    in this repository (docs/ghost/MAISON.md says what this first check
#    trusts: GitHub's HTTPS for this script);
# 3. installs the package and runs install.sh --maison: console and DNS
#    filter on the home network, reachable from it only.
set -euo pipefail

REPO=SamGhosted/SENTINEL
ADMIN=${SUDO_USER:-}
NET="" VERSION=""
while [ $# -gt 0 ]; do
	case "$1" in
	--admin) ADMIN=${2:?}; shift 2 ;;
	--maison-net) NET=${2:?}; shift 2 ;;
	--version) VERSION=${2:?}; shift 2 ;;
	-h | --help) sed -n '5,18p' "$0"; exit 0 ;;
	*) echo "maison.sh: option inconnue $1" >&2; exit 2 ;;
	esac
done
die() { echo "maison.sh : $*" >&2; exit 1; }
[ "$(id -u)" -eq 0 ] || die "lancez-le avec sudo"
[[ "$ADMIN" =~ ^[A-Za-z0-9][A-Za-z0-9._@-]{0,63}$ ]] || die "nom de l'administrateur attendu : --admin NOM"
for c in curl dpkg sha256sum ip; do command -v "$c" >/dev/null || die "commande absente : $c (apt install $c)"; done
ARCH=$(dpkg --print-architecture)
case "$ARCH" in amd64 | arm64) ;; *) die "architecture $ARCH non publiée" ;; esac
get() { curl -fsSL --proto '=https' --tlsv1.2 --retry 3 --max-time 600 --max-filesize 314572800 "$@"; }

if [ -z "$VERSION" ]; then
	VERSION=$(get "https://api.github.com/repos/$REPO/releases/latest" | sed -n 's/.*"tag_name" *: *"ghost-v\([0-9.]*\)".*/\1/p' | head -1)
	[ -n "$VERSION" ] || die "dernière version introuvable : donnez --version X.Y.Z"
fi
[[ "$VERSION" =~ ^[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4}$ ]] || die "--version : X.Y.Z attendu"
echo "== GHOST $VERSION pour la maison"

W=$(mktemp -d)
trap 'rm -rf "$W"' EXIT
URL="https://github.com/$REPO/releases/download/ghost-v$VERSION"
DEB="ghost_${VERSION}_${ARCH}.deb" GD="ghostd-v$VERSION-linux-$ARCH"
for f in SHA256SUMS SHA256SUMS.sig ghost-provenance.json "$DEB" "$GD"; do
	get -o "$W/$f" "$URL/$f" || die "téléchargement impossible : $f"
done
get -o "$W/release-trust.json" "https://raw.githubusercontent.com/$REPO/main/ghost/deploy/release-trust.json" || die "clé de publication introuvable"
(cd "$W" && grep -E "  ($DEB|$GD)\$" SHA256SUMS | sha256sum -c --quiet -) || die "empreintes différentes de SHA256SUMS : rien n'est installé"
chmod 0755 "$W/$GD"
"$W/$GD" release verify -sums "$W/SHA256SUMS" -trust "$W/release-trust.json" -only "$DEB" || die "signature refusée : rien n'est installé"

echo "== installation du paquet"
DEBIAN_FRONTEND=noninteractive apt-get install -y -q "$W/$DEB" || dpkg -i "$W/$DEB"
set -- --admin "$ADMIN" --org "Maison" --binaries /opt/ghost/bin
if [ -n "$NET" ]; then set -- "$@" --maison-net "$NET"; else set -- "$@" --maison; fi
/opt/ghost/deploy/install.sh "$@"
cat <<EOF

GHOST protège maintenant la maison.
  1. Ouvrez le lien de premier accès affiché ci-dessus (mot de passe, double authentification).
  2. Dans la console : Ma maison › Accueil › « Analyser mon réseau ».
  3. Pour filtrer les sites dangereux pour tous les appareils : réglez le DNS
     de la box sur l'adresse de cette machine (guide : docs/ghost/MAISON.md).
EOF
