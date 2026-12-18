#!/bin/bash
# Copyright (c) 2026 SamGhosted. All rights reserved.
# Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
# without the author's written permission (see LICENSE at the repository root).
# Real test of deploy/install.sh (A7) in systemd containers: Ubuntu 24.04
# (image built here) and Debian 12 (kindest/node, the Kubernetes project's
# Debian 12 image with systemd and nftables). Needs root and Docker.
#
#   ghost/labo/installation-systemd.sh            # both systems
#   ghost/labo/installation-systemd.sh ubuntu     # one of them
#
# Behind an HTTPS-only proxy, give it to apt: APT_PROXY=http://host:port
# APT_CA=/path/ca.crt. Each check prints OK or FAILED; the exit code is the
# number of failures.
set -u
GHOST=$(cd "$(dirname "$0")/.." && pwd)
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"; for n in a7-ubuntu a7-debian; do docker rm -f $n >/dev/null 2>&1; done' EXIT
FAILS=0
ok() { echo "OK      $*"; }
ko() { echo "FAILED  $*"; FAILS=$((FAILS + 1)); }
check() { local what=$1; shift; if "$@" >/dev/null 2>&1; then ok "$what"; else ko "$what"; fi; }

echo "== build (CGO_ENABLED=0, vendored)"
for p in ghostd ghost-console ghost-verify; do
	(cd "$GHOST" && CGO_ENABLED=0 GOFLAGS=-mod=vendor go build -trimpath -o "$WORK/bin/$p" "./cmd/$p") || exit 1
done

ubuntu_image() {
	mkdir -p "$WORK/img"
	local proxy=""
	if [ -n "${APT_PROXY:-}" ]; then
		cp "${APT_CA:?APT_CA with APT_PROXY}" "$WORK/img/ca.crt"
		proxy="COPY ca.crt /tmp/ca.crt
RUN sed -i 's|http://|https://|g' /etc/apt/sources.list.d/ubuntu.sources && printf 'Acquire::https::Proxy \"$APT_PROXY\";\nAcquire::https::CAInfo \"/tmp/ca.crt\";\n' > /etc/apt/apt.conf.d/99proxy"
	else
		: > "$WORK/img/ca.crt"
	fi
	cat > "$WORK/img/Dockerfile" <<DOCKER
FROM ubuntu:24.04
$proxy
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends systemd systemd-sysv nftables openssl ca-certificates curl passwd && apt-get clean && rm -f /etc/apt/apt.conf.d/99proxy
STOPSIGNAL SIGRTMIN+3
DOCKER
	docker build --network host -q -t ghost-a7-ubuntu "$WORK/img" >/dev/null
}

run_on() { # name image
	local NAME=$1 IMG=$2
	echo
	echo "== $NAME ($IMG)"
	docker rm -f "$NAME" >/dev/null 2>&1
	docker run -d --name "$NAME" --privileged --cgroupns=host -v /sys/fs/cgroup:/sys/fs/cgroup:rw --tmpfs /run --tmpfs /run/lock \
		-v "$GHOST/deploy:/src/deploy:ro" -v "$WORK/bin:/a7bin:ro" --entrypoint /sbin/init "$IMG" >/dev/null || { ko "$NAME: container"; return; }
	X() { docker exec "$NAME" bash -c "$*"; }
	X 'for i in $(seq 1 60); do systemctl is-system-running 2>/dev/null | grep -qE "running|degraded" && break; sleep 0.5; done'
	X 'systemctl mask --now kubelet.service containerd.service' >/dev/null 2>&1
	X 'cp -r /src/deploy /root/deploy'
	local I='/root/deploy/install.sh --admin sam --org "Client Essai" --binaries /a7bin --allow 127.0.0.0/8,10.0.0.0/8'
	check "$NAME: --dry-run changes nothing" X "$I --dry-run && test ! -e /var/lib/ghost && test ! -e /etc/ghost && ! id ghost"
	check "$NAME: installation" X "$I > /tmp/i1.log 2>&1"
	check "$NAME: services active" X 'systemctl is-active ghost@main ghost-console@main ghost-firewall@main ghost-backup@main.timer'
	check "$NAME: first-access link shown" X 'grep -q "#premier-acces/" /tmp/i1.log'
	check "$NAME: console over https, instance authority" X 'test "$(curl -s -o /dev/null -w %{http_code} --cacert /etc/ghost/main/tls/ca.crt https://localhost:8770/)" = 200'
	check "$NAME: ghost account reaches ghostd" X 'runuser -u ghost -- ghostd modules -sock /run/ghost/main/ghost.sock | grep -q red'
	local IP
	IP=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$NAME")
	check "$NAME: console port closed to other networks" bash -c "! curl -sk --noproxy '*' --max-time 4 https://$IP:8770/"
	check "$NAME: drops counted by the firewall" X 'nft list table inet ghost_main | grep -q "counter packets [1-9]"'
	check "$NAME: second run (idempotent)" X "$I > /tmp/i2.log 2>&1 && ! grep -q 'wrote\\|useradd' /tmp/i2.log && grep -q 'console already initialized' /tmp/i2.log"
	check "$NAME: verified backup" X 'systemctl start ghost-backup@main.service && ls /var/backups/ghost/main/ghost-main-*.tar.gz'
	check "$NAME: change outside the installer stops the update" X "printf x >> /usr/local/bin/ghost-verify; ! $I > /tmp/i3.log 2>&1 && grep -q 'ghost-verify: changed' /tmp/i3.log && ! cmp -s /a7bin/ghost-verify /usr/local/bin/ghost-verify"
	X 'cp /a7bin/ghost-verify /usr/local/bin/ghost-verify'
	check "$NAME: world.json change refused without --record-current" X "sed -i 's/\"red\"/\"red\", \"blue\"/' /var/lib/ghost/main/world.json; ! $I > /tmp/i4.log 2>&1 && grep -q 'world.json: changed' /tmp/i4.log"
	check "$NAME: accepted with --record-current, instance restarted" X "$I --record-current > /tmp/i5.log 2>&1 && systemctl is-active ghost@main ghost-console@main && runuser -u ghost -- ghostd integrity verify -data /var/lib/ghost/main"
	docker rm -f "$NAME" >/dev/null
}

what=${1:-all}
if [ "$what" = all ] || [ "$what" = ubuntu ]; then ubuntu_image && run_on a7-ubuntu ghost-a7-ubuntu; fi
if [ "$what" = all ] || [ "$what" = debian ]; then docker pull -q kindest/node:v1.31.0 >/dev/null && run_on a7-debian kindest/node:v1.31.0; fi
echo
echo "failures: $FAILS"
exit "$FAILS"
