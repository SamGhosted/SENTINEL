#!/usr/bin/env bash
# Copyright (c) 2026 SamGhosted. All rights reserved.
# Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
# without the author's written permission (see LICENSE at the repository root).
# Builds the installable GHOST packages (docs/ghost/PAQUETS.md):
#   ghost-VERSION-linux-ARCH.tar.gz   self-contained archive (programs + installer)
#   ghost_VERSION_ARCH.deb            Debian / Ubuntu package (same content in /opt/ghost)
#   ghost-agent-VERSION-x64.msi       Windows agent installer (needs wixl, package msitools)
#
#   ghost/deploy/package/build.sh VERSION OUTDIR [linux|deb|msi|all]
#
# Programs are built here from the tree (static, CGO_ENABLED=0, reproducible
# flags). Nothing is signed here: the release workflow signs every file
# through SHA256SUMS. The .deb installs files only; the instance itself is
# set up by the installer, which needs the administrator and organization
# names (see the message printed after installation).
set -euo pipefail
VERSION=${1:?version, e.g. 0.3.0}
OUT=${2:?output directory}
WHAT=${3:-all}
case "$VERSION" in [0-9]*.[0-9]*.[0-9]*) ;; *) echo "version must be X.Y.Z" >&2; exit 2 ;; esac
HERE=$(cd "$(dirname "$0")" && pwd)
GHOST=$(cd "$HERE/../.." && pwd)
mkdir -p "$OUT"
OUT=$(cd "$OUT" && pwd)
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
export CGO_ENABLED=0
EPOCH=${SOURCE_DATE_EPOCH:-$(git -C "$GHOST" log -1 --format=%ct 2>/dev/null || date +%s)}

SERVER_CMDS="ghostd ghost-console ghost-verify ghost-enforce ghost-updater ghost-agent ghost-trust ghost-pkgvuln ghost-apicu ghost-dns"
DEPLOY_FILES="install.sh ghost@.service ghost-console@.service ghost-firewall@.service ghost-backup@.service ghost-backup@.timer
ghost-backup.sh ghost-restore-test.sh ghost-perimetre ghost-perimetre@.path ghost-perimetre@.service ghost-agent.service ghost-intel.service ghost-intel.timer ghost-updater.service ghost-updater@.service ghost-mise-a-jour ghost-mise-a-jour@.path ghost-mise-a-jour@.service ghost-dns@.service world.example.json release-trust.json"

build() { # os arch cmd out
	(cd "$GHOST" && GOOS=$1 GOARCH=$2 go build -trimpath -buildvcs=false -ldflags="-s -w -buildid=" -o "$4" "./cmd/$3")
}

tree() { # arch dir: the common layout bin/ deploy/ LISEZMOI.txt
	local arch=$1 d=$2
	mkdir -p "$d/bin" "$d/deploy" "$d/collectors"
	install -m 0644 "$GHOST"/collectors/collect-*.sh "$GHOST"/collectors/collect-*.ps1 "$d/collectors/"
	for c in $SERVER_CMDS; do build linux "$arch" "$c" "$d/bin/$c"; done
	# ghost-cle runs on each approver's own computer: offered by the console.
	mkdir -p "$d/outils"
	build windows amd64 ghost-cle "$d/outils/ghost-cle-windows.exe"
	build darwin arm64 ghost-cle "$d/outils/ghost-cle-macos-arm64"
	build darwin amd64 ghost-cle "$d/outils/ghost-cle-macos-intel"
	build linux amd64 ghost-cle "$d/outils/ghost-cle-linux"
	for f in $DEPLOY_FILES; do install -m 0644 "$GHOST/deploy/$f" "$d/deploy/$f"; done
	chmod 0755 "$d/deploy/install.sh" "$d/deploy/ghost-backup.sh" "$d/deploy/ghost-restore-test.sh" "$d/deploy/ghost-perimetre" "$d/deploy/ghost-mise-a-jour"
	sed "s/@VERSION@/$VERSION/g; s|@ROOT@|${3:-.}|g" "$HERE/LISEZMOI.txt" > "$d/LISEZMOI.txt"
	echo "$VERSION" > "$d/VERSION"
}

stamp() { find "$1" -exec touch -h -d "@$EPOCH" {} +; }

linux() {
	for arch in amd64 arm64; do
		local name="ghost-$VERSION-linux-$arch" d="$WORK/tar/ghost-$VERSION-linux-$arch"
		tree "$arch" "$d" "."
		stamp "$d"
		tar --sort=name --owner=0 --group=0 --numeric-owner --mtime="@$EPOCH" -C "$WORK/tar" -czf "$OUT/$name.tar.gz" "$name"
		echo "$OUT/$name.tar.gz"
	done
}

deb() {
	for arch in amd64 arm64; do
		local r="$WORK/deb-$arch"
		tree "$arch" "$r/opt/ghost" "/opt/ghost"
		mkdir -p "$r/DEBIAN" "$r/usr/share/doc/ghost"
		cat > "$r/DEBIAN/control" <<CTL
Package: ghost
Version: $VERSION
Architecture: $arch
Maintainer: SENTINEL GHOST <ghost@invalid>
Section: admin
Priority: optional
Depends: systemd, nftables, openssl, adduser
Homepage: https://github.com/SamGhosted/SENTINEL
Description: GHOST - authorized security assessment and monitoring center
 Programs (ghostd, ghost-console, ghost-verify, ghost-enforce, ghost-updater,
 ghost-agent) and their installer in /opt/ghost. The instance is set up by
 /opt/ghost/deploy/install.sh (administrator and organization names needed).
CTL
		cat > "$r/DEBIAN/postinst" <<'PI'
#!/bin/sh
set -e
if [ "$1" = configure ]; then
	cat <<'MSG'

GHOST est installé dans /opt/ghost. Pour créer (ou mettre à jour) l'instance :

  sudo /opt/ghost/deploy/install.sh --binaries /opt/ghost/bin --admin NOM --org "ORGANISATION"

Ajouter --dry-run pour voir chaque étape sans rien changer. Détails : /opt/ghost/LISEZMOI.txt
MSG
fi
exit 0
PI
		cat > "$r/DEBIAN/prerm" <<'PR'
#!/bin/sh
# Removing the package never removes an instance, its data or its journal
# (no trace is erased): the services keep the programs installed by
# install.sh under /usr/local/bin.
exit 0
PR
		chmod 0755 "$r/DEBIAN/postinst" "$r/DEBIAN/prerm"
		cp "$r/opt/ghost/LISEZMOI.txt" "$r/usr/share/doc/ghost/LISEZMOI.txt"
		stamp "$r"
		dpkg-deb --root-owner-group -Zxz --build "$r" "$OUT/ghost_${VERSION}_${arch}.deb" >/dev/null
		echo "$OUT/ghost_${VERSION}_${arch}.deb"
	done
}

msi() {
	command -v wixl >/dev/null || { echo "wixl is missing (package msitools)" >&2; exit 2; }
	local d="$WORK/msi"
	mkdir -p "$d"
	build windows amd64 ghost-agent "$d/ghost-agent.exe"
	cp "$GHOST/deploy/windows/ghost-agent.wxs" "$GHOST/deploy/windows/LICENCE.rtf" "$d/" 2>/dev/null || cp "$GHOST/deploy/windows/ghost-agent.wxs" "$d/"
	(cd "$d" && wixl -a x64 -D Version="$VERSION" -o "$OUT/ghost-agent-$VERSION-x64.msi" ghost-agent.wxs)
	# wixl ignores HideTarget: set msidbCustomActionTypeHideTarget (0x2000)
	# on the enrollment so its command line (with the one-time token) never
	# reaches the installer's log. Checked on Windows by the CI.
	msibuild "$OUT/ghost-agent-$VERSION-x64.msi" -q "UPDATE \`CustomAction\` SET \`Type\` = 11282 WHERE \`Action\` = 'Enroll'"
	msiinfo export "$OUT/ghost-agent-$VERSION-x64.msi" CustomAction | grep -q '^Enroll	11282	' || { echo "enrollment not hidden" >&2; exit 1; }
	echo "$OUT/ghost-agent-$VERSION-x64.msi"
}

case "$WHAT" in
	linux) linux ;;
	deb) deb ;;
	msi) msi ;;
	all) linux; deb; msi ;;
	*) echo "unknown target $WHAT" >&2; exit 2 ;;
esac
