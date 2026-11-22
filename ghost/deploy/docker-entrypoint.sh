#!/bin/sh
# Runs the installation check before the daemon (exit 1 stops the
# container: an instance that cannot isolate its engines must not start).
set -eu
if [ "${1:-}" = "serve" ]; then
	chmod 0700 /var/lib/ghost /var/lib/ghost-anchors
	/usr/local/bin/ghostd selfcheck -data /var/lib/ghost
fi
exec /usr/local/bin/ghostd "$@"
