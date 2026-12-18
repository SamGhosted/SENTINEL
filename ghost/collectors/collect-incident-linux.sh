#!/bin/sh
# Copyright (c) 2026 SamGhosted. All rights reserved.
# Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
# without the author's written permission (see LICENSE at the repository root).
# GHOST incident evidence collector for Linux (docs/ghost/REPONSE-INCIDENT.md, E16).
#
# READ-ONLY: it reads the state of the machine and writes ONE JSON file; it
# changes nothing, kills nothing, installs nothing and sends nothing over
# the network. Its only effect on the machine is the commands it runs
# (listed below), as any administrator would. Run it as root for complete
# results.
#
#   sh collect-incident-linux.sh > incident-$(hostname).json
#
# Then hand the file to GHOST: each element becomes an artifact of the case,
# with its SHA-256 and its custody journaled:
#   ghostd blue case evidence -id CASE -as NAME -in incident-host.json
set -u
LC_ALL=C
export LC_ALL

esc() { # JSON string escape (backslash, quote, control characters)
	printf '%s' "$1" | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g' -e 's/	/\\t/g' | tr -d '\000-\010\013\014\016-\037' | awk 'BEGIN{ORS=""} NR>1{print "\\n"} {print}'
}
have() { command -v "$1" >/dev/null 2>&1; }
# Each element is bounded (2 000 lines) to stay within one request to GHOST.
cap() { head -n 2000; }

host=$(hostname 2>/dev/null || cat /etc/hostname 2>/dev/null || echo unknown)
now=$(date -u +%Y-%m-%dT%H:%M:%SZ)

processes=$(ps -eo pid,ppid,user,lstart,args 2>/dev/null | cap)
if have ss; then connections=$(ss -tunap 2>/dev/null | cap); else connections=$(netstat -tunap 2>/dev/null | cap); fi
sessions=$( (who -a 2>/dev/null; echo; last -n 50 -F 2>/dev/null) | cap)
scheduled=$( (for f in /etc/crontab /etc/cron.d/* /var/spool/cron/crontabs/* /var/spool/cron/*; do [ -f "$f" ] && { echo "== $f"; cat "$f"; }; done
	have systemctl && systemctl list-timers --all --no-pager 2>/dev/null) 2>/dev/null | cap)
if have journalctl; then logs=$(journalctl --since "-24h" --no-pager -o short-iso 2>/dev/null | tail -n 2000)
else logs=$( (tail -n 1000 /var/log/auth.log 2>/dev/null; tail -n 1000 /var/log/secure 2>/dev/null; tail -n 1000 /var/log/syslog 2>/dev/null) ); fi
accounts=$( (getent passwd | awk -F: '$3==0 || $3>=1000'; echo; ls -la /root/.ssh /home/*/.ssh 2>/dev/null) | cap)

printf '{"format":"ghost.incident.evidence.v1","host":"%s","collected_at":"%s","tool":"collect-incident-linux.sh 1.0","elements":{' "$(esc "$host")" "$now"
printf '"processus":"%s",' "$(esc "$processes")"
printf '"connexions":"%s",' "$(esc "$connections")"
printf '"sessions":"%s",' "$(esc "$sessions")"
printf '"taches-planifiees":"%s",' "$(esc "$scheduled")"
printf '"comptes":"%s",' "$(esc "$accounts")"
printf '"journaux-24h":"%s"' "$(esc "$logs")"
printf '}}\n'
