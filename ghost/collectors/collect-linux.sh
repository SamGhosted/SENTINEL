#!/bin/sh
# Copyright (c) 2026 SamGhosted. All rights reserved.
# Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
# without the author's written permission (see LICENSE at the repository root).
# GHOST configuration collector for Linux (docs/ghost/AUDIT-CONFIGURATION.md).
#
# READ-ONLY: it reads settings and writes ONE JSON file; it changes nothing,
# installs nothing and sends nothing over the network. Run it as root (or
# with sudo) for complete results; without root some checks are "unknown".
#
#   sh collect-linux.sh > linux-$(hostname).json
#
# Then hand the file to GHOST:  ghostd confaudit -in linux-host.json
set -u
LC_ALL=C
export LC_ALL

esc() { # JSON string escape (backslash, quote, control characters)
	printf '%s' "$1" | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g' -e 's/	/\\t/g' | tr -d '\000-\010\013\014\016-\037' | awk 'BEGIN{ORS=""} NR>1{print "\\n"} {print}'
}
str() { printf '"%s"' "$(esc "$1")"; }
arr() { # lines on stdin -> JSON array of strings
	first=1; printf '['
	while IFS= read -r l; do
		[ -z "$l" ] && continue
		[ $first -eq 1 ] || printf ','
		first=0; str "$l"
	done
	printf ']'
}
have() { command -v "$1" >/dev/null 2>&1; }

host=$(hostname 2>/dev/null || cat /etc/hostname 2>/dev/null || echo unknown)
now=$(date -u +%Y-%m-%dT%H:%M:%SZ)

# Stable identity: two machines may share a name (lab correction C15). The
# machine-id is hashed, never sent as is.
mid=""
[ -r /etc/machine-id ] && mid=$(sha256sum /etc/machine-id 2>/dev/null | cut -c1-32)
addrs=$( (ip -4 -o addr show scope global 2>/dev/null | awk '{split($4,a,"/"); print a[1]}') | arr)
printf '{"format":"ghost.confcollect.v1","platform":"linux","host":%s,"identity":{"machine_id":%s,"addresses":%s},"collected_at":"%s","collector":"collect-linux.sh 2","data":{' "$(str "$host")" "$(str "$mid")" "$addrs" "$now"

# --- SSH: effective configuration (sshd -T) -----------------------------
printf '"sshd":{'
if have sshd && cfg=$(sshd -T 2>/dev/null); then
	first=1
	for k in permitrootlogin passwordauthentication permitemptypasswords maxauthtries ciphers macs kbdinteractiveauthentication x11forwarding; do
		v=$(printf '%s\n' "$cfg" | awk -v k="$k" '$1==k {$1=""; sub(/^ /,""); print; exit}')
		[ -z "$v" ] && continue
		[ $first -eq 1 ] || printf ','
		first=0; printf '"%s":%s' "$k" "$(str "$v")"
	done
fi
printf '},'

# --- Accounts ---------------------------------------------------------
printf '"accounts":{"uid0":%s' "$(awk -F: '$3==0{print $1}' /etc/passwd | arr)"
if [ -r /etc/shadow ]; then
	printf ',"empty_password":%s' "$(awk -F: '$2==""{print $1}' /etc/shadow | arr)"
fi
printf '},'

# --- login.defs ---------------------------------------------------------
pmd=$(awk '$1=="PASS_MAX_DAYS"{print $2; exit}' /etc/login.defs 2>/dev/null)
printf '"login_defs":{'
[ -n "$pmd" ] && printf '"pass_max_days":%s' "$pmd"
printf '},'

# --- sudo: NOPASSWD rules -----------------------------------------------
printf '"sudo":{'
if [ -r /etc/sudoers ]; then
	printf '"nopasswd":%s' "$(cat /etc/sudoers /etc/sudoers.d/* 2>/dev/null | grep -v '^[[:space:]]*#' | grep -i 'NOPASSWD' | arr)"
fi
printf '},'

# --- Security updates pending -------------------------------------------
printf '"updates":{'
n=""
if have apt-get; then
	n=$(apt-get -s upgrade 2>/dev/null | grep -c '^Inst .*[Ss]ecurity')
elif have dnf; then
	n=$(dnf -q updateinfo list --security 2>/dev/null | grep -c .)
elif have yum; then
	n=$(yum -q updateinfo list security 2>/dev/null | grep -c .)
fi
[ -n "$n" ] && printf '"security_pending":%s' "$n"
printf '},'

# --- Firewall -----------------------------------------------------------
fw=""
if have nft && [ -n "$(nft list ruleset 2>/dev/null | grep -E 'hook input' )" ]; then fw=true
elif have ufw && ufw status 2>/dev/null | grep -q 'Status: active'; then fw=true
elif have firewall-cmd && firewall-cmd --state 2>/dev/null | grep -q running; then fw=true
elif have iptables && [ "$(iptables -S INPUT 2>/dev/null | wc -l)" -gt 1 ]; then fw=true
elif have nft || have iptables || have ufw || have firewall-cmd; then fw=false
fi
printf '"firewall":{'
[ -n "$fw" ] && printf '"active":%s' "$fw"
printf '},'

# --- Logging and time ---------------------------------------------------
active() { have systemctl && systemctl is-active --quiet "$1" 2>/dev/null; }
printf '"logging":{"auditd_active":%s' "$(active auditd && echo true || echo false)"
if grep -RqsE '^[^#]*@@?[A-Za-z0-9.-]+' /etc/rsyslog.conf /etc/rsyslog.d 2>/dev/null || grep -qs '^[^#]*ForwardToSyslog' /etc/systemd/journal-upload.conf; then
	printf ',"remote":true'
else
	printf ',"remote":false'
fi
printf '},'
if have timedatectl; then
	s=$(timedatectl show -p NTPSynchronized --value 2>/dev/null)
	printf '"time":{"synchronized":%s},' "$( [ "$s" = yes ] && echo true || echo false)"
else
	printf '"time":{},'
fi

# --- Kernel parameters --------------------------------------------------
sc() { v=$(sysctl -n "$1" 2>/dev/null) && printf ',"%s":%s' "$1" "$v"; }
printf '"sysctl":{"collector":1'
sc kernel.randomize_va_space; sc net.ipv4.ip_forward; sc net.ipv4.conf.all.accept_redirects
printf '},'

# --- World-writable system files (bounded) -------------------------------
printf '"files":{"world_writable":%s},' "$(find /etc /usr /bin /sbin -xdev -type f -perm -0002 2>/dev/null | head -50 | arr)"

# --- Mounts -------------------------------------------------------------
t=$(awk '$2=="/tmp"{print $4; exit}' /proc/mounts 2>/dev/null)
printf '"mounts":{"tmp_options":%s},' "$(str "${t:-not a separate mount}")"

# --- Installed packages (authenticated vulnerability assessment) -----------
# The OSV ecosystem names the exact distribution release; the source package
# is what Debian and Ubuntu advisories name (docs/ghost/ANALYSE-AUTHENTIFIEE.md).
eco=$( (. /etc/os-release 2>/dev/null
	case "${ID:-}" in
	debian) echo "Debian:${VERSION_ID%%.*}" ;;
	ubuntu) case "${VERSION:-}" in *LTS*) echo "Ubuntu:${VERSION_ID}:LTS" ;; *) echo "Ubuntu:${VERSION_ID}" ;; esac ;;
	almalinux) echo "AlmaLinux:${VERSION_ID%%.*}" ;;
	rocky) echo "Rocky Linux:${VERSION_ID%%.*}" ;;
	alpine) echo "Alpine:v$(echo "${VERSION_ID:-}" | cut -d. -f1,2)" ;;
	esac) 2>/dev/null)
pj() { # tab-separated name version source source_version arch -> JSON objects
	awk -F '\t' 'function e(s){gsub(/\\/,"\\\\",s); gsub(/"/,"\\\"",s); return s}
	NF>=2 && $1!="" { if (c++) printf ","; printf "{\"name\":\"%s\",\"version\":\"%s\"", e($1), e($2)
		if ($3!="" && $3!=$1) printf ",\"source\":\"%s\"", e($3)
		if ($4!="" && $4!=$2) printf ",\"source_version\":\"%s\"", e($4)
		if ($5!="") printf ",\"arch\":\"%s\"", e($5)
		printf "}"; if (c>=50000) exit }'
}
printf '"packages":{"ecosystem":%s,' "$(str "$eco")"
if have dpkg-query; then
	printf '"manager":"dpkg","items":['
	dpkg-query -W -f '${db:Status-Abbrev}\t${Package}\t${Version}\t${source:Package}\t${source:Version}\t${Architecture}\n' 2>/dev/null |
		awk -F '\t' '$1 ~ /^ii/ {print $2"\t"$3"\t"$4"\t"$5"\t"$6}' | pj
	printf ']},'
elif have rpm; then
	printf '"manager":"rpm","items":['
	rpm -qa --qf '%{NAME}\t%{EPOCH}:%{VERSION}-%{RELEASE}\t\t\t%{ARCH}\n' 2>/dev/null | sed 's/\t(none):/\t/' | pj
	printf ']},'
elif [ -r /lib/apk/db/installed ]; then
	printf '"manager":"apk","items":['
	awk -F: '/^P:/{n=substr($0,3)} /^V:/{v=substr($0,3)} /^o:/{o=substr($0,3)} /^A:/{a=substr($0,3)}
		/^$/{ if (n!="") print n"\t"v"\t"o"\t\t"a; n=v=o=a="" } END{ if (n!="") print n"\t"v"\t"o"\t\t"a }' /lib/apk/db/installed | pj
	printf ']},'
else
	printf '"manager":"","items":[]},'
fi

# --- Listening sockets --------------------------------------------------
printf '"network":{"listening":['
if have ss; then
	ss -Hltnup 2>/dev/null | awk '{
		local=$5; n=split(local, a, ":"); port=a[n]; addr=substr(local,1,length(local)-length(port)-1)
		proc=$7; gsub(/"/,"",proc); gsub(/\\/,"",proc)
		if (port ~ /^[0-9]+$/) { if (c++) printf ","; printf "{\"address\":\"%s\",\"port\":%s,\"process\":\"%s\",\"proto\":\"%s\"}", addr, port, substr(proc,1,60), $1 }
	}'
fi
printf ']}'

printf '}}\n'
