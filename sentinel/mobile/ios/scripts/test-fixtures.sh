#!/usr/bin/env bash
# Copyright (c) 2026 SamGhosted. All rights reserved.
# Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
# without the author's written permission (see LICENSE at the repository root).
# Throwaway development keys and signed sample alerts for `swift test`
# (generated at run time, never committed). Prints the fixtures directory.
set -euo pipefail
IOS="$(cd "$(dirname "$0")/.." && pwd)"
DIR="$IOS/build/fixtures"
cd "$IOS/../.."
rm -rf "$DIR" && mkdir -p "$DIR"
K="cargo run -q -p sentinel-tools --bin sentinel-keytool --"
$K dev-ceremony "$DIR" FR 41,-5.5,51.5,10 1800000000 2>/dev/null
$K dev-alert "$DIR" actual 48.85,2.35 1800000000 "$DIR/actual.sal"
$K dev-alert "$DIR" exercise 48.85,2.35 1800000010 "$DIR/exercise.sal"
$K dev-pack "$DIR" FR 1 1800000000 "$DIR/pack"
echo "$DIR"
