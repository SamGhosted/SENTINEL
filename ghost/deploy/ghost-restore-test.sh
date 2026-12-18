#!/bin/sh
# Copyright (c) 2026 SamGhosted. All rights reserved.
# Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
# without the author's written permission (see LICENSE at the repository root).
# Automated restore test of a GHOST backup (E20: "sauvegarde chiffrée de
# l'instance, avec un test de restauration automatisé"). It proves a backup
# is actually restorable and intact — a backup never restored is not a backup.
#
#   ghost-restore-test.sh ARCHIVE [EXPECTED_DATA_DIR]
#
# ARCHIVE is a .tar.gz (or .tar.gz.age) produced by ghost-backup.sh. The test:
#   1. decrypts it with age if it ends in .age (needs AGE_IDENTITY),
#   2. extracts it into a throwaway root,
#   3. verifies the ledger inside the restored copy with ghost-verify,
#   4. runs "ghostd integrity verify" against the restored data if a
#      fingerprint manifest is present,
#   5. if EXPECTED_DATA_DIR is given, compares the restored tree to it
#      (same files, same SHA-256), so a silent corruption is caught.
# Exit 0: the backup restores and verifies. Exit 1: it does not — alert.
#
# Binaries are taken from PATH, or from $GHOSTD and $GHOST_VERIFY. Run it from
# cron/systemd on the latest archive so a broken backup is found before it is
# needed.
set -eu
archive="${1:?usage: ghost-restore-test.sh ARCHIVE [EXPECTED_DATA_DIR]}"
expect="${2:-}"
ghostd="${GHOSTD:-ghostd}"
verify="${GHOST_VERIFY:-ghost-verify}"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
umask 077

tarball="$archive"
case "$archive" in
*.age)
	: "${AGE_IDENTITY:?restoring an encrypted archive needs AGE_IDENTITY (the age private key file)}"
	tarball="$work/restore.tar.gz"
	age -d -i "$AGE_IDENTITY" -o "$tarball" "$archive"
	;;
esac

root="$work/root"
mkdir -p "$root"
tar -C "$root" -xzf "$tarball"

# Locate the restored data directory (var/lib/ghost/INSTANCE) inside the root.
data="$(find "$root" -type f -name ledger -printf '%h\n' 2>/dev/null | head -n1 || true)"
if [ -z "$data" ]; then
	echo "ghost-restore-test: no ledger found in the archive; restore FAILED" >&2
	exit 1
fi

# 3. Ledger verification inside the restored copy.
anchor="$(find "$root" -type f -name '*.jsonl' | head -n1 || true)"
if command -v "$verify" >/dev/null 2>&1; then
	if [ -n "$anchor" ]; then
		"$verify" -key "$data/ledger-pub.pem" -anchor "$anchor" "$data/ledger"
	else
		"$verify" -key "$data/ledger-pub.pem" "$data/ledger"
	fi
	echo "ghost-restore-test: ledger verified in the restored copy"
else
	echo "ghost-restore-test: warning: $verify not found, ledger not re-verified" >&2
fi

# 4. Instance integrity of the restored data, if a manifest was backed up.
if [ -f "$data/integrity.json" ] && command -v "$ghostd" >/dev/null 2>&1; then
	"$ghostd" integrity verify -data "$data" || {
		echo "ghost-restore-test: integrity manifest does not match the restored data; restore FAILED" >&2
		exit 1
	}
fi

# 5. Tree comparison against the live data directory, if given.
if [ -n "$expect" ]; then
	tree_sums() { ( cd "$1" && find . -type f ! -name '.selfcheck' ! -name 'integrity.json' | LC_ALL=C sort | while read -r p; do sha256sum "$p"; done ); }
	tree_sums "$expect" >"$work/expect.sums"
	tree_sums "$data" >"$work/data.sums"
	if ! diff "$work/expect.sums" "$work/data.sums" >"$work/diff" 2>&1; then
		echo "ghost-restore-test: restored data differs from $expect; restore FAILED" >&2
		sed 's/^/  /' "$work/diff" >&2
		exit 1
	fi
	echo "ghost-restore-test: restored tree matches $expect byte for byte"
fi

echo "ghost-restore-test: OK — $archive restores and verifies"
