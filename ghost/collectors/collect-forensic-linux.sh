#!/bin/sh
# Copyright (c) 2026 SamGhosted. All rights reserved.
# Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
# without the author's written permission (see LICENSE at the repository root).
# GHOST forensic collector for Linux (docs/ghost/INVESTIGATION-NUMERIQUE.md).
#
# READ-ONLY: it reads logs and artefacts and writes them, one file per
# artefact, to an output directory; it changes nothing on the system,
# installs nothing and sends nothing over the network. Its only effects:
# the processes it starts (cat, find, ps, ss, last) and, on file systems
# mounted without noatime/relatime, the access times of the files it reads.
# Run it as root, on the administrator's explicit decision, then hand the
# directory to GHOST:
#
#   sh collect-forensic-linux.sh /mnt/usb/lnx-forensic
#   ghostd forensics collect -case INC-2026-007 -from /mnt/usb/lnx-forensic -host lnx -admin sam -reason "..."
set -u
LC_ALL=C
export LC_ALL
out=${1:?usage: collect-forensic-linux.sh OUTPUT_DIR}
umask 077
mkdir -p "$out" || exit 1

files() { # files with a "### path mtime" header
	for f in "$@"; do [ -f "$f" ] && echo "### $f $(stat -c %Y "$f")" && cat "$f"; done
}

cat /etc/passwd > "$out/passwd.out" 2>/dev/null
cat /etc/group > "$out/group.out" 2>/dev/null
cat /var/log/auth.log > "$out/auth.log.out" 2>/dev/null
cat /var/log/secure > "$out/secure.out" 2>/dev/null
cat /var/log/syslog > "$out/syslog.out" 2>/dev/null
cat /etc/crontab > "$out/crontab.out" 2>/dev/null
files /etc/cron.d/* /var/spool/cron/crontabs/* /var/spool/cron/* > "$out/cron.d.out" 2>/dev/null
files /root/.ssh/authorized_keys /home/*/.ssh/authorized_keys > "$out/authorized_keys.out" 2>/dev/null
files /root/.bash_history /home/*/.bash_history /root/.zsh_history /home/*/.zsh_history > "$out/shell_history.out" 2>/dev/null
last -F -w -x 2>/dev/null | head -n 5000 > "$out/last.out"
ps -eo pid,ppid,user,lstart,args --no-headers > "$out/processes.out" 2>/dev/null
ss -tunap > "$out/connections.out" 2>/dev/null
cat /proc/modules > "$out/modules.out" 2>/dev/null
{ systemctl list-units --type=service --all --no-pager --plain; systemctl list-timers --all --no-pager; } > "$out/services.out" 2>/dev/null
find /bin /sbin /usr/bin /usr/sbin /usr/local/bin /usr/local/sbin -xdev -type f -mtime -30 -printf '%T@ %p\n' 2>/dev/null | sort -n | tail -n 2000 > "$out/recent_binaries.out"
find /tmp /var/tmp /dev/shm -xdev -type f -mtime -30 -printf '%T@ %s %p\n' 2>/dev/null | sort -n | tail -n 2000 > "$out/tmp_files.out"

# Digests of what was written, for the chain of custody.
( cd "$out" && sha256sum ./*.out > SHA256SUMS )
echo "collected into $out on $(hostname) at $(date -u +%Y-%m-%dT%H:%M:%SZ) by $(id -un)" > "$out/COLLECTION.txt"
