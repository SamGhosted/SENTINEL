#!/usr/bin/env bash
# Copyright (c) 2026 SamGhosted. All rights reserved.
# Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
# without the author's written permission (see LICENSE at the repository root).
# Short fuzzing pass over every Go fuzz target of the GHOST module.
#
# Usage (from the repository root or anywhere):
#   ghost-fuzz.sh list                    # print "<package> <FuzzTarget>" pairs
#   ghost-fuzz.sh run SHARD SHARDS TIME   # fuzz the targets of one shard
#
# Targets are discovered with `go test -list`, so a new Fuzz* function is
# picked up without touching the CI. They are sorted and dealt round-robin
# over SHARDS shards; shard SHARD (0-based) fuzzes each of its targets for
# TIME (a Go duration such as 20s). The script exits non-zero as soon as one
# target fails, after running all of them, so that every failure is reported.
set -euo pipefail

# Key lines of a failed attempt, encoded for a GitHub annotation message.
failure_excerpt() {
	local lines
	lines="$(grep -E -m 8 'fuzzing process|panic:|--- FAIL|\.go:[0-9]+:|deadline|hung|terminated|signal|exit status|Error|error' "$1" | cut -c1-300 || true)"
	lines="${lines//'%'/'%25'}"
	lines="${lines//$'\r'/'%0D'}"
	printf '%s' "${lines//$'\n'/'%0A'}"
}

GHOST_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../ghost" && pwd)"
cd "$GHOST_DIR"

list_targets() {
	# `go test -list` prints the matching names of a package, then a line
	# "ok <pkg> <time>". A compile failure makes the whole listing fail.
	local out
	out="$(go test -list '^Fuzz' ./...)"
	awk '
		/^Fuzz[A-Za-z0-9_]*$/ { names[n++] = $1; next }
		/^ok[ \t]/ { for (i = 0; i < n; i++) print $2, names[i]; n = 0; next }
		/^\?[ \t]/ { n = 0; next }
	' <<<"$out" | LC_ALL=C sort
}

case "${1:-}" in
list)
	list_targets
	;;
run)
	shard="${2:?shard index required}"
	shards="${3:?shard count required}"
	fuzztime="${4:?fuzz time required}"
	[[ "$shard" =~ ^[0-9]+$ && "$shards" =~ ^[1-9][0-9]*$ ]] || { echo "invalid shard spec" >&2; exit 2; }
	(( shard < shards )) || { echo "shard index out of range" >&2; exit 2; }
	[[ "$fuzztime" =~ ^[1-9][0-9]*(s|m)$ ]] || { echo "invalid fuzz time: $fuzztime" >&2; exit 2; }

	mapfile -t all < <(list_targets)
	total=${#all[@]}
	if (( total == 0 )); then
		echo "no fuzz target found: discovery is broken" >&2
		exit 1
	fi

	# Logs of failed attempts go there, for upload as a CI artifact.
	logdir="${FUZZ_LOG_DIR:-$(mktemp -d)}"
	mkdir -p "$logdir"

	ran=0
	failed=()
	for i in "${!all[@]}"; do
		(( i % shards == shard )) || continue
		read -r pkg target <<<"${all[$i]}"
		corpus="$(go list -f '{{.Dir}}' "$pkg")/testdata/fuzz/$target"
		ok=0
		for attempt in 1 2; do
			log="$logdir/$target.$attempt.log"
			echo "::group::$target ($pkg, $fuzztime, attempt $attempt)"
			if go test -run '^$' -fuzz "^${target}\$" -fuzztime "$fuzztime" "$pkg" 2>&1 | tee "$log"; then
				echo "::endgroup::"
				rm -f "$log"
				ok=1
				break
			fi
			echo "::endgroup::"
			# A new, untracked input under testdata/fuzz is a reproducible
			# finding: never retried. A failure without one (fuzzing worker
			# that hung or died, a known intermittent issue of the Go fuzzing
			# engine under load) is retried once, and fails if it recurs.
			if [[ -n "$(git status --porcelain --untracked-files=all -- "$corpus" 2>/dev/null)" ]]; then
				echo "::error title=Fuzz finding::$target in $pkg wrote a failing input under testdata/fuzz/$target"
				break
			fi
			excerpt="$(failure_excerpt "$log")"
			if (( attempt == 1 )); then
				echo "::warning title=Fuzz retry::$target in $pkg failed without a failing input; retrying once%0A$excerpt"
				# Lets the workflow keep the logs even if the retry passes.
				if [[ -n "${GITHUB_OUTPUT:-}" ]]; then echo "retried=true" >>"$GITHUB_OUTPUT"; fi
			else
				echo "::error title=Fuzz failure::$target in $pkg failed twice without a failing input%0A$excerpt"
			fi
		done
		(( ok )) || failed+=("$pkg $target")
		ran=$((ran + 1))
	done

	echo "shard $shard/$shards: $ran of $total targets fuzzed for $fuzztime each"
	if (( ran == 0 && total >= shards )); then
		echo "shard ran no target although there are enough for every shard" >&2
		exit 1
	fi
	if (( ${#failed[@]} > 0 )); then
		printf 'failed: %s\n' "${failed[@]}" >&2
		exit 1
	fi
	;;
*)
	echo "usage: $0 list | run SHARD SHARDS TIME" >&2
	exit 2
	;;
esac
