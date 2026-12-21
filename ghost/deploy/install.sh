#!/usr/bin/env bash
# Copyright (c) 2026 SamGhosted. All rights reserved.
# Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
# without the author's written permission (see LICENSE at the repository root).
# Install (or update) one GHOST instance on Debian 12+ or Ubuntu 24.04+
# (roadmap A7, docs/ghost/GUIDE-DEPLOIEMENT.md "Installation rapide").
#
#   sudo ghost/deploy/install.sh --admin sam --org "Client" [options]
#   ghost/deploy/install.sh --dry-run --admin sam --org "Client"   # shows everything, changes nothing
#
# What it does, each step only when needed (it can be run again: an update
# keeps the data, the accounts and the settings already there):
#   1. checks the system (Debian 12+ or Ubuntu 24.04+, systemd, nft, openssl);
#   2. installs the programs ghostd, ghost-console, ghost-verify (built from
#      this checkout with CGO_ENABLED=0, or copied from --binaries DIR);
#   3. creates the service accounts "ghost" (ghostd) and "ghost-console"
#      (the console, member of the group "ghost" to reach the socket);
#   4. writes a minimal world.json, only if there is none: the first
#      administrator, the console allowed to act for that person only;
#   5. issues the console certificate from an authority made for this
#      instance (or installs --cert/--key);
#   6. initializes the console with its first administrator (once: the
#      password and the TOTP link are shown here, once);
#   7. host firewall: an nftables table of its own that restricts the
#      console port to --allow (nothing else of the host is touched);
#   8. daily verified backup (systemd timer);
#   9. records the instance fingerprint (ghostd integrity), runs selfcheck,
#      starts the services.
#
# No secret is ever written in Git or on the command line: the console
# passwords are created by the console itself, the keys stay on this host.
#
# Integrity: before an update replaces a program or world.json, the
# fingerprint recorded at the previous installation is verified. If it does
# not match, the installation stops: something changed outside the
# installer, and re-recording would hide it.
set -euo pipefail

usage() {
	cat <<'EOF'
usage: install.sh --admin NAME --org NAME [options]
  --admin NAME          first administrator of the console (also instance administrator)
  --org NAME            organization (client) name shown by the console
  --instance NAME       instance name, lowercase letters and digits (default: main)
  --console-addr ADDR   address the console listens on (default: 127.0.0.1:8770)
  --allow NETS          networks allowed to reach the console port, comma-separated
                        (default: 127.0.0.0/8,::1/128)
  --cert FILE --key FILE  console certificate and key (default: issued by a local authority)
  --binaries DIR        take ghostd, ghost-console, ghost-verify from DIR instead of building them
  --modules LIST        modules of a new world.json (default: red,blue)
  --prefix DIR          where the programs go (default: /usr/local/bin)
  --root DIR            install under DIR instead of / (tests; no systemd, no firewall)
  --record-current      the changes found by the fingerprint check are yours (world.json
                        edited, say): show them, accept them and record them again
  --maison              home mode: console and DNS filter reachable from the home
                        network found on this machine (or --maison-net), the
                        dns-malware and dns-phishing bases, the "Maison" space
  --maison-net CIDR     the home network (default: the one of the default route)
  --dry-run             print every action, change nothing
EOF
}

ADMIN="" ORG="" INST="main" ADDR="127.0.0.1:8770" ALLOW="127.0.0.0/8,::1/128"
CERT="" KEY="" BINDIR="" MODULES="red,blue" PREFIX="/usr/local/bin" ROOT="" DRY=0 ACCEPT=0 MAISON=0 MAISON_NET=""
while [ $# -gt 0 ]; do
	case "$1" in
	--admin) ADMIN=${2:?}; shift 2 ;;
	--org) ORG=${2:?}; shift 2 ;;
	--instance) INST=${2:?}; shift 2 ;;
	--console-addr) ADDR=${2:?}; shift 2 ;;
	--allow) ALLOW=${2:?}; shift 2 ;;
	--cert) CERT=${2:?}; shift 2 ;;
	--key) KEY=${2:?}; shift 2 ;;
	--binaries) BINDIR=${2:?}; shift 2 ;;
	--modules) MODULES=${2:?}; shift 2 ;;
	--prefix) PREFIX=${2:?}; shift 2 ;;
	--root) ROOT=${2:?}; shift 2 ;;
	--dry-run) DRY=1; shift ;;
	--record-current) ACCEPT=1; shift ;;
	--maison) MAISON=1; shift ;;
	--maison-net) MAISON=1; MAISON_NET=${2:?}; shift 2 ;;
	-h | --help) usage; exit 0 ;;
	*) echo "install.sh: unknown option $1" >&2; usage >&2; exit 2 ;;
	esac
done

die() { echo "install.sh: $*" >&2; exit 1; }
say() { printf '\n== %s\n' "$*"; }
# run: a command that changes the system (printed, and skipped in dry-run).
run() {
	if [ "$DRY" = 1 ]; then printf '  [dry-run] %s\n' "$*"; else printf '  + %s\n' "$*"; "$@"; fi
}
# put: install content (stdin) at path with mode and owner, only if it
# differs; reports "unchanged" otherwise. Sets CHANGED=1 when it writes.
put() {
	local path=$1 mode=$2 owner=$3 tmp
	tmp=$(mktemp)
	cat > "$tmp"
	if [ -f "$path" ] && cmp -s "$tmp" "$path"; then
		echo "  = $path (unchanged)"
		rm -f "$tmp"
		return
	fi
	CHANGED=1
	if [ "$DRY" = 1 ]; then
		printf '  [dry-run] write %s (mode %s, owner %s)%s\n' "$path" "$mode" "$owner" "$([ -f "$path" ] && echo ', replacing the current one')"
		rm -f "$tmp"
		return
	fi
	install -D -m "$mode" -o "${owner%:*}" -g "${owner#*:}" "$tmp" "$path"
	rm -f "$tmp"
	echo "  + wrote $path"
}

[[ "$INST" =~ ^[a-z][a-z0-9]{0,31}$ ]] || die "--instance: lowercase letters and digits, starting with a letter (it names the nftables table and the units)"
[[ "$ADMIN" =~ ^[A-Za-z0-9][A-Za-z0-9._@-]{0,63}$ ]] || die "--admin NAME is required (letters, digits, . _ @ -)"
[ -n "$ORG" ] || die "--org NAME is required"
[[ "$ORG" != *$'\n'* && ${#ORG} -le 128 ]] || die "--org: one line, at most 128 characters"
# Home mode: this machine's address on the home network (default route).
MAISON_IP=""
if [ "$MAISON" = 1 ]; then
	if [ -z "$MAISON_NET" ]; then
		dev=$(ip -4 route show default 2>/dev/null | awk '{for(i=1;i<NF;i++) if($i=="dev"){print $(i+1); exit}}')
		[ -n "$dev" ] || die "--maison: no default route found; give the home network with --maison-net 192.168.1.0/24"
		MAISON_NET=$(ip -4 -o addr show dev "$dev" scope global | awk '{print $4; exit}')
	fi
	[[ "$MAISON_NET" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}/([0-9]{1,2})$ ]] || die "--maison-net: an IPv4 network such as 192.168.1.0/24"
	bits=${MAISON_NET#*/}
	[ "$bits" -ge 16 ] && [ "$bits" -le 30 ] || die "--maison-net: between /16 and /30"
	IFS=. read -r a b c d <<< "${MAISON_NET%/*}"
	for o in "$a" "$b" "$c" "$d"; do [ "$o" -le 255 ] || die "--maison-net: invalid address"; done
	n=$(( (a << 24 | b << 16 | c << 8 | d) & (0xffffffff << (32 - bits)) & 0xffffffff ))
	MAISON_NET="$((n >> 24 & 255)).$((n >> 16 & 255)).$((n >> 8 & 255)).$((n & 255))/$bits"
	case "$MAISON_NET" in
	10.* | 192.168.* | 172.1[6-9].* | 172.2[0-9].* | 172.3[01].*) ;;
	*) die "--maison: $MAISON_NET is not a home (private) network" ;;
	esac
	# This machine's own address on that network.
	# (directly connected: a route "via" a gateway is not the home network)
	rt=$(ip -4 route get "$(( n >> 24 & 255 )).$(( n >> 16 & 255 )).$(( n >> 8 & 255 )).$(( (n & 255) + 1 ))" 2>/dev/null | head -1)
	MAISON_IP=""
	[[ "$rt" == *" via "* ]] || MAISON_IP=$(grep -o 'src [0-9.]*' <<< "$rt" | cut -d' ' -f2)
	[ -n "$MAISON_IP" ] || die "--maison: this machine has no address on $MAISON_NET"
	# The console answers on the home network, reachable from it only.
	[ "$ADDR" != "127.0.0.1:8770" ] || ADDR="$MAISON_IP:8770"
	[ "$ALLOW" != "127.0.0.0/8,::1/128" ] || ALLOW="127.0.0.0/8,::1/128,$MAISON_NET"
	echo "home mode: network $MAISON_NET, this machine $MAISON_IP"
fi
PORT=${ADDR##*:}
[[ "$PORT" =~ ^[0-9]{1,5}$ ]] && [ "$PORT" -ge 1 ] && [ "$PORT" -le 65535 ] || die "--console-addr: host:port"
{ [ -z "$CERT" ] && [ -z "$KEY" ]; } || { [ -f "$CERT" ] && [ -f "$KEY" ]; } || die "--cert and --key go together and must exist"
SYSTEMD=1
[ -z "$ROOT" ] || SYSTEMD=0

HERE=$(cd "$(dirname "$0")" && pwd)
GHOSTSRC=$(cd "$HERE/.." && pwd)
R=${ROOT%/}
DATA=$R/var/lib/ghost/$INST
CWS=$R/var/lib/ghost-console/$INST
ETC=$R/etc/ghost/$INST
TLS=$ETC/tls
BIN=$R$PREFIX
LIB=$R/usr/local/lib/ghost
UNITS=$R/etc/systemd/system
CHANGED=0

# ---------------------------------------------------------------- 1. system
say "1. system"
if [ "$DRY" = 0 ] && [ "$(id -u)" -ne 0 ]; then die "run it with sudo (or --dry-run to see what it would do)"; fi
if [ -r /etc/os-release ]; then
	. /etc/os-release
	# Minimum versions, not a fixed list: every later release is accepted.
	# What GHOST needs from the system (systemd sandboxing, nftables) is
	# present from Debian 12 and Ubuntu 24.04 on. Debian testing/sid have no
	# VERSION_ID and are accepted too.
	major=${VERSION_ID%%.*}
	case "${ID:-}" in
	ubuntu) min=24 ;;
	debian) min=12 ;;
	*) min= ;;
	esac
	if [ -z "$min" ]; then
		die "${PRETTY_NAME:-this system} is not supported (Debian 12+ or Ubuntu 24.04+)"
	elif [ -z "${VERSION_ID:-}" ] && [ "$ID" = debian ]; then
		echo "  $PRETTY_NAME (Debian testing/unstable): supported"
	elif ! [ "$major" -ge "$min" ] 2>/dev/null; then
		die "$PRETTY_NAME is too old (Debian 12+ or Ubuntu 24.04+)"
	else
		echo "  $PRETTY_NAME: supported"
	fi
else
	die "no /etc/os-release: unsupported system"
fi
for c in openssl install runuser useradd; do command -v "$c" >/dev/null || die "missing command: $c"; done
if [ "$SYSTEMD" = 1 ]; then
	for c in systemctl nft; do command -v "$c" >/dev/null || die "missing command: $c (apt install nftables)"; done
fi

# ---------------------------------------------------------------- 2. programs
say "2. programs ($BIN)"
PROGS="ghostd ghost-console ghost-verify ghost-trust ghost-updater ghost-pkgvuln ghost-apicu ghost-dns"
STAGE=$(mktemp -d)
trap 'rm -rf "$STAGE"' EXIT
if [ -n "$BINDIR" ]; then
	for p in $PROGS; do [ -x "$BINDIR/$p" ] || die "--binaries: $BINDIR/$p is missing"; cp "$BINDIR/$p" "$STAGE/$p"; done
else
	command -v go >/dev/null || die "no Go toolchain: build the programs elsewhere and give --binaries DIR"
	echo "  building from $GHOSTSRC (CGO_ENABLED=0, vendored code: nothing downloaded)"
	for p in $PROGS; do
		(cd "$GHOSTSRC" && CGO_ENABLED=0 GOFLAGS=-mod=vendor go build -trimpath -o "$STAGE/$p" "./cmd/$p") || die "build of $p failed"
	done
fi
PROG_CHANGED=0
for p in $PROGS; do
	if [ -f "$BIN/$p" ] && cmp -s "$STAGE/$p" "$BIN/$p"; then echo "  = $BIN/$p (unchanged)"; else PROG_CHANGED=1; fi
done

# Integrity before an update (see the header).
MANIFEST=$DATA/integrity.json
if [ -f "$MANIFEST" ] && [ -x "$BIN/ghostd" ]; then
	echo "  verifying the fingerprint of the current installation before touching it"
	RUNAS=ghost; id ghost >/dev/null 2>&1 || RUNAS=root
	if runuser -u "$RUNAS" -- "$BIN/ghostd" integrity verify -data "$DATA" >"$STAGE/verify.out" 2>&1; then
		echo "  fingerprint verified"
	elif [ "$ACCEPT" = 1 ]; then
		sed 's/^/    /' "$STAGE/verify.out"
		echo "  --record-current: these changes are accepted as yours and will be recorded again"
		CHANGED=1
	else
		sed 's/^/    /' "$STAGE/verify.out" >&2
		die "the current installation does not match its recorded fingerprint (above): nothing was changed. Investigate; if the change is yours (world.json edited, say), run again with --record-current"
	fi
fi
for p in $PROGS; do
	if ! { [ -f "$BIN/$p" ] && cmp -s "$STAGE/$p" "$BIN/$p"; }; then run install -D -m 0755 "$STAGE/$p" "$BIN/$p"; CHANGED=1; fi
done
run install -d -m 0755 "$LIB"
put "$LIB/ghost-backup.sh" 0755 root:root < "$HERE/ghost-backup.sh"
run install -d -m 0755 "$R/usr/local/sbin"
put "$R/usr/local/sbin/ghost-perimetre" 0755 root:root < "$HERE/ghost-perimetre"
put "$R/usr/local/sbin/ghost-mise-a-jour" 0755 root:root < "$HERE/ghost-mise-a-jour"
# ghost-cle for the approvers' own computers, offered by the console.
if [ -d "$GHOSTSRC/outils" ]; then
	run install -d -m 0755 "$R/usr/local/share/ghost/outils"
	for f in "$GHOSTSRC"/outils/ghost-cle-*; do put "$R/usr/local/share/ghost/outils/$(basename "$f")" 0644 root:root < "$f"; done
fi
# Read-only collectors the console's "Relever les machines" sends over SSH
# or WinRM (ghostd collect's default paths).
run install -d -m 0755 "$R/usr/local/share/ghost/collectors"
for f in "$GHOSTSRC"/collectors/collect-*.sh "$GHOSTSRC"/collectors/collect-*.ps1; do
	[ -f "$f" ] || die "missing collector $f"
	put "$R/usr/local/share/ghost/collectors/$(basename "$f")" 0644 root:root < "$f"
done

# ---------------------------------------------------------------- 3. accounts
say "3. service accounts"
if [ -n "$ROOT" ]; then
	echo "  --root: accounts are those of this host (not created)"
fi
for u in ghost ghost-console; do
	if id "$u" >/dev/null 2>&1; then
		echo "  = account $u exists (uid $(id -u "$u"))"
	elif [ -z "$ROOT" ]; then
		run useradd --system --user-group --home-dir /nonexistent --no-create-home --shell /usr/sbin/nologin "$u"
	fi
done
if id ghost-console >/dev/null 2>&1 && ! id -nG ghost-console | tr ' ' '\n' | grep -qx ghost; then
	run usermod -a -G ghost ghost-console
fi
uid_of() { id -u "$1" 2>/dev/null || echo 0; }
gid_of() { getent group "$1" | cut -d: -f3 || echo 0; }
GHOST_UID=$(uid_of ghost) GHOST_GID=$(gid_of ghost) CONSOLE_UID=$(uid_of ghost-console)
if [ "$DRY" = 1 ] && [ "$GHOST_UID" = 0 ]; then GHOST_UID=999 GHOST_GID=999 CONSOLE_UID=998; echo "  [dry-run] (identifiers shown as 999/998: the accounts do not exist yet)"; fi
OWN_G=ghost:ghost OWN_C=ghost-console:ghost-console
id ghost >/dev/null 2>&1 || OWN_G=root:root
id ghost-console >/dev/null 2>&1 || OWN_C=root:root

run install -d -m 0700 -o "${OWN_G%:*}" -g "${OWN_G#*:}" "$DATA" "$R/var/lib/ghost-anchors"
run install -d -m 0700 -o "${OWN_C%:*}" -g "${OWN_C#*:}" "$CWS" "$CWS/work" "$CWS/mandats" "$CWS/mandats/depot" "$CWS/mandats/resultats" "$CWS/pkgdb" "$CWS/bases" "$CWS/mise-a-jour"
run install -d -m 0755 "$ETC"
if [ "$MAISON" = 1 ]; then
	run install -d -m 0700 -o "${OWN_C%:*}" -g "${OWN_C#*:}" "$CWS/maison" "$CWS/maison/dns" "$CWS/maison/listes"
fi
run install -d -m 0750 -o root -g "${OWN_C#*:}" "$TLS"

# ---------------------------------------------------------------- 4. world.json
say "4. scope (world.json)"
if [ -f "$DATA/world.json" ]; then
	echo "  = $DATA/world.json exists: kept as it is (yours to edit; record the fingerprint again after a change)"
	# Installations made before the defense module was on by default: the
	# installer's own untouched line gains "blue" (nothing else is changed).
	if grep -qx '  "modules": \["red"\],' "$DATA/world.json"; then
		run sed -i 's/^  "modules": \["red"\],$/  "modules": ["red", "blue"],/' "$DATA/world.json"
		echo "  + defense module (blue) enabled"
		CHANGED=1
	fi
else
	mods=""
	IFS=, read -ra ml <<< "$MODULES"
	for m in "${ml[@]}"; do
		m=$(echo "$m" | tr -d ' ')
		[ -n "$m" ] || continue
		[[ "$m" =~ ^[a-z]{1,16}$ ]] || die "--modules: invalid module $m"
		mods="$mods${mods:+, }\"$m\""
	done
	# The "ghost" account (CLI: sudo -u ghost ghostd ...) acts as the first
	# administrator; the console may act for that person only (add the
	# console's other users to console_delegates, by name, after creating them).
	cat > "$STAGE/world.json" <<EOF
{
  "instance_admins": ["$ADMIN"],
  "modules": [$mods],
  "assets": [], "proofs": [], "operators": [], "approvers": [],
  "notifications": [], "presence": [], "resolve": {},
  "local_users": [{"uid": $GHOST_UID, "subject": "$ADMIN"}],
  "socket_group_id": $GHOST_GID,
  "console_delegates": [{"uid": $CONSOLE_UID, "subjects": ["$ADMIN"]}]
}
EOF
	put "$DATA/world.json" 0600 "$OWN_G" < "$STAGE/world.json"
	WORLD_NEW=1
fi

# ---------------------------------------------------------------- 5. certificate
say "5. console certificate ($TLS)"
# Names and addresses the console is reached by. Listening on every address
# (0.0.0.0, ::): every address of this machine, so that the browser of an
# administrator on the network trusts it without a warning. A change (new
# address) issues a new certificate at the next run.
host=${ADDR%:*}; host=${host#[}; host=${host%]}
SAN="DNS:localhost,IP:127.0.0.1,DNS:$(hostname -f 2>/dev/null || hostname)"
case "$host" in
"" | 0.0.0.0 | "::")
	for ip in $(hostname -I 2>/dev/null); do
		case "$ip" in 127.* | ::1 | fe80:*) ;; *) SAN="$SAN,IP:$ip" ;; esac
	done ;;
127.0.0.1 | localhost) ;;
*[!0-9.]*) [[ "$host" == *:* ]] && SAN="$SAN,IP:$host" || SAN="$SAN,DNS:$host" ;;
*) SAN="$SAN,IP:$host" ;;
esac
if [ -n "$CERT" ]; then
	put "$TLS/console.crt" 0644 "root:${OWN_C#*:}" < "$CERT"
	put "$TLS/console.key" 0640 "root:${OWN_C#*:}" < "$KEY"
elif [ -f "$TLS/console.crt" ] && [ -f "$TLS/console.key" ] && [ -f "$TLS/ca.crt" ] &&
	[ "$(cat "$TLS/console.san" 2>/dev/null)" = "$SAN" ] &&
	openssl x509 -in "$TLS/ca.crt" -noout -ext nameConstraints 2>/dev/null | grep -q Permitted &&
	openssl x509 -in "$TLS/console.crt" -noout -checkend $((30 * 86400)) >/dev/null 2>&1; then
	echo "  = certificate valid for more than 30 days, same names and addresses: kept"
else
	san=$SAN
	echo "  issuing a certificate for $san (authority of this instance: $TLS/ca.crt, to import in the administrators' browsers)"
	if [ "$DRY" = 0 ]; then
		# The authority is meant to be trusted by a whole fleet: it is limited
		# (critical name constraints) to the console's own names and
		# addresses, so it can never vouch for another site. An older
		# unconstrained authority, or one for other names, is replaced.
		nc=""
		IFS=, read -ra parts <<< "$SAN"
		for x in "${parts[@]}"; do
			case "$x" in
			DNS:*) nc="$nc,permitted;$x" ;;
			IP:*:*) nc="$nc,permitted;$x/ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff" ;;
			IP:*) nc="$nc,permitted;$x/255.255.255.255" ;;
			esac
		done
		if [ ! -f "$TLS/ca.key" ] || [ "$(cat "$TLS/ca.san" 2>/dev/null)" != "$SAN" ] ||
			! openssl x509 -in "$TLS/ca.crt" -noout -ext nameConstraints 2>/dev/null | grep -q Permitted; then
			[ -f "$TLS/ca.key" ] && echo "  ! new authority (limited to this console's names): distribute the new ca.crt to the workstations again"
			openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 3650 \
				-subj "/CN=GHOST $INST local authority" -keyout "$TLS/ca.key" -out "$TLS/ca.crt" \
				-addext "basicConstraints=critical,CA:TRUE,pathlen:0" -addext "keyUsage=critical,keyCertSign,cRLSign" \
				-addext "nameConstraints=critical${nc}" 2>/dev/null
			chmod 0600 "$TLS/ca.key"; chmod 0644 "$TLS/ca.crt"
			printf '%s\n' "$SAN" > "$TLS/ca.san"
		fi
		openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=GHOST console $INST" \
			-keyout "$STAGE/console.key" -out "$STAGE/console.csr" 2>/dev/null
		printf 'subjectAltName=%s\nextendedKeyUsage=serverAuth\nkeyUsage=digitalSignature\n' "$san" > "$STAGE/ext"
		openssl x509 -req -in "$STAGE/console.csr" -CA "$TLS/ca.crt" -CAkey "$TLS/ca.key" -CAcreateserial \
			-days 397 -extfile "$STAGE/ext" -out "$STAGE/console.crt" 2>/dev/null
		rm -f "$TLS/ca.srl"
	else
		: > "$STAGE/console.crt"; : > "$STAGE/console.key"
	fi
	put "$TLS/console.crt" 0644 "root:${OWN_C#*:}" < "$STAGE/console.crt"
	put "$TLS/console.key" 0640 "root:${OWN_C#*:}" < "$STAGE/console.key"
	printf '%s\n' "$san" | put "$TLS/console.san" 0644 root:root
fi

# Console settings (no secret).
put "$ETC/console.env" 0644 root:root <<EOF
# GHOST console of instance $INST (written by deploy/install.sh; no secret here).
GHOST_ORG=$ORG
GHOST_CONSOLE_ADDR=$ADDR
GHOST_CONSOLE_CERT=/etc/ghost/$INST/tls/console.crt
GHOST_CONSOLE_KEY=/etc/ghost/$INST/tls/console.key
$([ "$MAISON" = 1 ] && echo "# Home mode: the agents of the house's computers report to this server.
GHOST_CONSOLE_EXTRA=-agents-addr $MAISON_IP:8771")
EOF

# Secrets of the console's actions (never in Git, never in console.env):
# the passphrase of the vault the console's "Confier un accès" fills.
# Generated once, kept across updates.
if [ ! -f "$ETC/console-secrets.env" ]; then
	if [ "$DRY" = 1 ]; then
		echo "  [dry-run] write $ETC/console-secrets.env (random vault passphrase, mode 0640, root:ghost-console)"
	else
		old_umask=$(umask); umask 077
		printf '# Secrets of the GHOST console actions (deploy/install.sh). Never in Git.\nGHOST_VAULT_PASSPHRASE=%s\n' "$(openssl rand -base64 33 | tr -d '/+=\n')" > "$STAGE/console-secrets.env"
		umask "$old_umask"
		put "$ETC/console-secrets.env" 0640 "root:${OWN_C#*:}" < "$STAGE/console-secrets.env"
	fi
fi

# ---------------------------------------------------------------- 6. console
say "6. console"
# Address the administrators' browsers use (first-access link).
case "$host" in
"" | 0.0.0.0 | "::") chost=$(hostname -I 2>/dev/null | tr ' ' '\n' | grep -Ev '^(127\.|::1|fe80:|$)' | head -1); chost=${chost:-127.0.0.1} ;;
localhost) chost=127.0.0.1 ;;
*) chost=$host ;;
esac
[[ "$chost" == *:* ]] && chost="[$chost]"
CONSOLE_URL="https://$chost:$PORT"
ADMIN_SECRET=""
if [ -f "$CWS/users.json" ]; then
	echo "  = console already initialized: accounts kept"
elif [ "$DRY" = 1 ]; then
	echo "  [dry-run] ghost-console init -workspace $CWS -org \"$ORG\" -admin $ADMIN (as ghost-console)"
else
	ADMIN_SECRET=$(runuser -u "${OWN_C%:*}" -- "$BIN/ghost-console" init -invite -public-url "$CONSOLE_URL" -workspace "$CWS" -org "$ORG" -admin "$ADMIN")
fi

# ---------------------------------------------------------------- 7. firewall
say "7. host firewall (console port $PORT)"
v4="" v6=""
IFS=, read -ra nets <<< "$ALLOW"
for n in "${nets[@]}"; do
	n=$(echo "$n" | tr -d ' ')
	[ -n "$n" ] || continue
	[[ "$n" =~ ^[0-9a-fA-F:./]+$ ]] || die "--allow: invalid network $n"
	if [[ "$n" == *:* ]]; then v6="$v6${v6:+, }$n"; else v4="$v4${v4:+, }$n"; fi
done
{
	echo "# GHOST instance $INST: only the console port is restricted (deploy/install.sh)."
	echo "table inet ghost_$INST"
	echo "delete table inet ghost_$INST"
	echo "table inet ghost_$INST {"
	[ -z "$v4" ] || echo "	set console4 { type ipv4_addr; flags interval; elements = { $v4 } }"
	[ -z "$v6" ] || echo "	set console6 { type ipv6_addr; flags interval; elements = { $v6 } }"
	echo "	chain input {"
	echo "		type filter hook input priority -10; policy accept;"
	[ -z "$v4" ] || echo "		tcp dport $PORT ip saddr @console4 accept"
	[ -z "$v6" ] || echo "		tcp dport $PORT ip6 saddr @console6 accept"
	echo "		tcp dport $PORT counter drop"
	if [ "$MAISON" = 1 ]; then
		# WSL's own resolver (DNS tunneling, 10.255.255.254) answers on this
		# machine: local traffic stays allowed, or the machine loses DNS.
		echo "		meta l4proto { udp, tcp } th dport 53 iif lo accept"
		echo "		meta l4proto { udp, tcp } th dport 53 ip saddr { 127.0.0.0/8, $MAISON_NET } accept"
		echo "		meta l4proto { udp, tcp } th dport 53 counter drop"
	fi
	echo "	}"
	echo "}"
} > "$STAGE/firewall.nft"
if [ "$SYSTEMD" = 1 ] && [ "$DRY" = 0 ]; then
	nft -c -f "$STAGE/firewall.nft" || die "the firewall rules do not load (see above)"
fi
put "$ETC/firewall.nft" 0644 root:root < "$STAGE/firewall.nft"

# ---------------------------------------------------------------- 8. units
say "8. services and daily backup"
for u in ghost@.service ghost-console@.service ghost-firewall@.service ghost-backup@.service ghost-backup@.timer ghost-perimetre@.path ghost-perimetre@.service ghost-updater@.service ghost-mise-a-jour@.path ghost-mise-a-jour@.service ghost-dns@.service; do
	put "$UNITS/$u" 0644 root:root < "$HERE/$u"
done
put "$R/etc/ghost/backup.env" 0600 root:root <<'EOF'
# GHOST backups (deploy/install.sh). Set the age recipient to encrypt them
# (recommended: an archive holds the instance's signing key and events).
#AGE_RECIPIENT=age1...
EOF
# The settings of this installation (no secret), replayed by ghost-mise-a-jour
# when an administrator installs a newer version from the console.
{
	echo "# GHOST instance $INST: settings of the last install.sh run (no secret)."
	for v in ADMIN ORG ADDR ALLOW MODULES PREFIX CERT KEY MAISON MAISON_NET; do printf '%s=%q\n' "$v" "${!v}"; done
} | put "$ETC/install.args" 0600 root:root
if [ "$MAISON" = 1 ]; then
	put "$ETC/dns.env" 0644 root:root <<EOF
# GHOST home DNS filter (deploy/install.sh --maison): address it answers on.
GHOST_DNS_LISTEN=$MAISON_IP:53
EOF
fi
# ghost@.service reads /etc/ghost/INSTANCE.env (secrets of the instance, 0600).
[ -f "$R/etc/ghost/$INST.env" ] || put "$R/etc/ghost/$INST.env" 0600 root:root <<'EOF'
# Secrets of this GHOST instance (environment of ghostd), never in Git.
EOF

# The console runs the engines (network assessment...) without privilege:
# their isolation needs unprivileged user namespaces, which Ubuntu 23.10+
# restricts with AppArmor. Allow them for ghostd only (Ubuntu's own way, as
# for browsers); the engines stay confined by GHOST's isolation (no network,
# empty root). Nothing changes for other programs.
if [ -d "$R/etc/apparmor.d" ]; then
	put "$R/etc/apparmor.d/ghostd" 0644 root:root <<EOF
# GHOST (deploy/install.sh): lets ghostd create the user namespace that
# isolates its engines. Nothing else is granted or confined.
abi <abi/4.0>,
include <tunables/global>
profile ghostd $PREFIX/ghostd flags=(unconfined) {
  userns,
  include if exists <local/ghostd>
}
EOF
	if [ "$SYSTEMD" = 1 ] && [ "$DRY" = 0 ] && command -v apparmor_parser >/dev/null && [ -d /sys/kernel/security/apparmor ]; then
		apparmor_parser -r "$R/etc/apparmor.d/ghostd" || die "the AppArmor profile for ghostd does not load"
	fi
fi

# ---------------------------------------------------------------- 9. fingerprint, checks, start
say "9. fingerprint, checks, start"
if [ "$DRY" = 1 ]; then
	echo "  [dry-run] ghostd integrity record (as ghost), ghostd selfcheck, systemctl enable --now ghost-firewall@$INST ghost@$INST ghost-console@$INST ghost-backup@$INST.timer"
	echo
	echo "Dry run: nothing was changed."
	exit 0
fi
# Fingerprinted beside ghostd and world.json (ghostd's own choice): the other
# programs, the units and the settings this installer wrote, all readable by
# the account ghost (selfcheck verifies them at every start). Not the secrets
# (/etc/ghost/INSTANCE.env, the TLS key): unreadable by ghost, on purpose.
FINGERPRINTED="$BIN/ghost-console $BIN/ghost-verify $BIN/ghost-trust $BIN/ghost-updater $BIN/ghost-pkgvuln $BIN/ghost-apicu $BIN/ghost-dns $LIB/ghost-backup.sh $ETC/console.env $ETC/firewall.nft"
for u in ghost@.service ghost-console@.service ghost-firewall@.service ghost-backup@.service ghost-backup@.timer ghost-perimetre@.path ghost-perimetre@.service ghost-updater@.service ghost-mise-a-jour@.path ghost-mise-a-jour@.service ghost-dns@.service; do FINGERPRINTED="$FINGERPRINTED $UNITS/$u"; done
# For ghost-perimetre, which records the fingerprint again after a scope change.
printf '%s\n' "$FINGERPRINTED" | put "$ETC/fingerprinted.list" 0644 root:root
if [ -n "$ADMIN" ] && [ ! -f "$ETC/admin" ]; then printf '%s\n' "$ADMIN" | put "$ETC/admin" 0644 root:root; fi
if [ "$CHANGED" = 1 ] || [ ! -f "$MANIFEST" ]; then
	# shellcheck disable=SC2086 # a list of paths without spaces
	run runuser -u "${OWN_G%:*}" -- "$BIN/ghostd" integrity record -data "$DATA" -note "install.sh $(date -u +%Y-%m-%dT%H:%M:%SZ)" $FINGERPRINTED
fi
if [ "$SYSTEMD" = 1 ]; then
	# Restart only what an update changed; otherwise just make sure it runs.
	act=start
	[ "$CHANGED" = 0 ] || act=restart
	run systemctl daemon-reload
	run systemctl enable "ghost-firewall@$INST.service" "ghost@$INST.service" "ghost-console@$INST.service" "ghost-backup@$INST.timer" "ghost-perimetre@$INST.path" "ghost-updater@$INST.service" "ghost-mise-a-jour@$INST.path"
	run systemctl "$act" "ghost-firewall@$INST.service"
	run systemctl "$act" "ghost@$INST.service"
	for i in $(seq 1 50); do [ -S "/run/ghost/$INST/ghost.sock" ] && break; sleep 0.2; done
	[ -S "/run/ghost/$INST/ghost.sock" ] || { systemctl status --no-pager "ghost@$INST.service" | tail -20; die "ghostd did not start"; }
	run systemctl "$act" "ghost-console@$INST.service"
	run systemctl start "ghost-backup@$INST.timer" "ghost-perimetre@$INST.path" "ghost-mise-a-jour@$INST.path"
	run systemctl "$act" "ghost-updater@$INST.service"
	if [ "$MAISON" = 1 ]; then
		run systemctl enable "ghost-dns@$INST.service"
		run systemctl "$act" "ghost-dns@$INST.service"
	fi
	sleep 1
	systemctl is-active --quiet "ghost-console@$INST.service" || { systemctl status --no-pager "ghost-console@$INST.service" | tail -20; die "the console did not start"; }
else
	runuser -u "${OWN_G%:*}" -- "$BIN/ghostd" selfcheck -data "$DATA" || true
fi

echo
echo "GHOST instance $INST installed."
echo "  console      https://$ADDR  (allowed from: $ALLOW)"
[ -f "$TLS/ca.crt" ] && echo "  authority    $TLS/ca.crt  (to be distributed by IT to the administrators' workstations, see the user guide §3)" &&
	echo "               fingerprint $(openssl x509 -in "$TLS/ca.crt" -noout -fingerprint -sha256 2>/dev/null | cut -d= -f2)"
echo "  data         $DATA   console: $CWS"
echo "  backups      daily, /var/backups/ghost/$INST (set AGE_RECIPIENT in /etc/ghost/backup.env to encrypt)"
echo "  status       systemctl status ghost@$INST ghost-console@$INST"
if [ -n "$ADMIN_SECRET" ]; then
	LINK=$(printf '%s\n' "$ADMIN_SECRET" | grep -o 'https://[^ ]*#premier-acces/[^ ]*' | head -1)
	echo
	echo "################################################################################"
	echo "#  PREMIER ACCÈS ($ADMIN) — tout se fait maintenant dans le navigateur"
	echo "################################################################################"
	echo "  1. Importez l'autorité $TLS/ca.crt dans votre navigateur (guide §3),"
	echo "     ou acceptez l'avertissement une seule fois."
	echo "  2. Ouvrez ce lien (une seule fois, valable 72 h) :"
	echo
	echo "     $LINK"
	echo
	echo "  3. Choisissez votre mot de passe, scannez le QR code avec Google Authenticator"
	echo "     (ou Aegis, FreeOTP), saisissez le code affiché : c'est prêt."
	echo "  Lien perdu ou expiré :  sudo -u ghost-console $BIN/ghost-console invite -workspace $CWS -name $ADMIN -public-url $CONSOLE_URL"
fi
