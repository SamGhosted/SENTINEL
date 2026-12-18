#!/usr/bin/env bash
# Copyright (c) 2026 SamGhosted. All rights reserved.
# Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
# without the author's written permission (see LICENSE at the repository root).
# Builds the SENTINEL fork of gods-eye-view (D7, D52) as a patch series:
# pinned upstream commit + SENTINEL overlay files + patches. Nothing of the
# upstream tree is committed here (work/ is git-ignored).
#   sentinel/eye-advanced/scripts/fork.sh            # prepare work/
#   sentinel/eye-advanced/scripts/fork.sh test       # + npm ci, tests
#   sentinel/eye-advanced/scripts/fork.sh build      # + production build
# Node 24 or 26 is required by upstream.
set -euo pipefail
HERE="$(cd "$(dirname "$0")/.." && pwd)"
WORK="$HERE/work"
. "$HERE/UPSTREAM"
if [ ! -d "$WORK/.git" ] || [ "$(git -C "$WORK" rev-parse HEAD)" != "$commit" ]; then
  rm -rf "$WORK"
  git init -q "$WORK"
  git -C "$WORK" remote add origin "$url"
  git -C "$WORK" fetch -q --depth 1 origin "$commit"
  git -C "$WORK" checkout -q FETCH_HEAD
fi
git -C "$WORK" reset -q --hard "$commit"
git -C "$WORK" clean -qfd -e node_modules
cp -R "$HERE/overlay/." "$WORK/"
# Single source of truth for the event filter and ratings (shared with the
# PWA, the Go server and the phones through test vectors).
cp "$HERE/../pwa/eye-core.js" "$WORK/src/sentinel/eye-core.js"
for p in "$HERE"/patches/*.patch; do git -C "$WORK" apply --whitespace=nowarn "$p"; done
echo "fork ready: $WORK"
case "${1:-}" in
  test|build)
    cd "$WORK"
    rm -rf node_modules/.vite-temp
    npm ci --no-audit --no-fund
    node --test src/sentinel/*.test.mjs server/sentinel/*.test.mjs
    npm test
    ;;
esac
if [ "${1:-}" = build ]; then npm run build; fi
