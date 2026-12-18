#!/bin/sh
# Copyright (c) 2026 SamGhosted. All rights reserved.
# Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
# without the author's written permission (see LICENSE at the repository root).
# Verified backup of one GHOST instance (docs/ghost/DEPLOIEMENT.md §10).
#
#   ghost-backup.sh acme /srv/backups
#
# 1. asks the running daemon for a checkpoint (the ledger tail is signed),
# 2. archives the data directory and the anchors,
# 3. verifies the ledger INSIDE the archive with ghost-verify (a backup that
#    does not verify is reported as failed and kept aside, never rotated in),
# 4. encrypts the archive with age if AGE_RECIPIENT is set (recommended:
#    the archive holds the signing key and the client's events).
set -eu
inst="${1:?usage: ghost-backup.sh INSTANCE DEST_DIR}"
dest="${2:?usage: ghost-backup.sh INSTANCE DEST_DIR}"
data="/var/lib/ghost/$inst"
anchors="/var/lib/ghost-anchors/$inst.jsonl"
sock="/run/ghost/$inst/ghost.sock"
stamp="$(date -u +%Y%m%dT%H%M%SZ)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
umask 077

if [ -S "$sock" ]; then
	# Run by root (the daily timer), the checkpoint is asked by the "ghost"
	# account: with local_users, the socket only answers registered accounts.
	if [ "$(id -u)" -eq 0 ] && id ghost >/dev/null 2>&1; then
		runuser -u ghost -- ghostd checkpoint -sock "$sock" -anchors "$anchors"
	else
		ghostd checkpoint -sock "$sock" -anchors "$anchors"
	fi
fi
tar -C / -czf "$work/ghost-$inst-$stamp.tar.gz" "${data#/}" "${anchors#/}"

mkdir "$work/check"
tar -C "$work/check" -xzf "$work/ghost-$inst-$stamp.tar.gz"
if ! ghost-verify -key "$work/check$data/ledger-pub.pem" -anchor "$work/check$anchors" "$work/check$data/ledger"; then
	mkdir -p "$dest/FAILED"
	mv "$work/ghost-$inst-$stamp.tar.gz" "$dest/FAILED/"
	echo "ghost-backup: the ledger in the archive does not verify; archive kept in $dest/FAILED" >&2
	exit 1
fi

out="$dest/ghost-$inst-$stamp.tar.gz"
if [ -n "${AGE_RECIPIENT:-}" ]; then
	age -r "$AGE_RECIPIENT" -o "$out.age" "$work/ghost-$inst-$stamp.tar.gz"
	out="$out.age"
else
	echo "ghost-backup: warning: AGE_RECIPIENT not set, the archive is NOT encrypted" >&2
	mv "$work/ghost-$inst-$stamp.tar.gz" "$out"
fi
echo "ghost-backup: verified backup $out"
