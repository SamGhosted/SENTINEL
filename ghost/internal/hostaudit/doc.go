// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

// Package hostaudit is the GHOST local host inventory (layer "terrain
// knowledge"): installed on a machine, GHOST discovers what that machine is
// and what it exposes. It is 100% read-only and defensive.
//
// What it reads (Linux first, through /proc and plain files; other systems
// degrade to what the standard library offers and mark the rest
// "unavailable"):
//
//   - operating system, kernel, host name, network interfaces and addresses;
//   - listening sockets (TCP, and bound UDP) with the owning process and user
//     when /proc lets the caller see it;
//   - running processes (pid, parent, name, user: never the command line,
//     which may carry secrets, and never the environment);
//   - enabled services (names of systemd "wants" entries);
//   - installed packages (dpkg and apk databases read as files; rpm through
//     one fixed, read-only query);
//   - local users and groups from /etc/passwd and /etc/group (never
//     /etc/shadow, never the comment field);
//   - a few basic hardening observations: unnecessary listeners on every
//     interface, sensitive files writable or readable by everyone (mode bits
//     only: the content is never read), a second UID 0 account, remote root
//     login allowed in sshd_config (only that one fact is extracted).
//
// Execution model. The audit must read the host, so it does NOT run in the
// network-less engine child (docs/ghost/ISOLATION.md): it runs in the host
// process. It is nevertheless framed like every GHOST action:
//
//   - it needs an explicit authorization (the operator confirms owning the
//     machine, and names themselves);
//   - it is journaled BEFORE anything is read (fail closed: no journal, no
//     read; a journal that refuses the entry stops the run), and a closing
//     entry records the counts and the evidence digest;
//   - it opens no socket, executes nothing but the fixed rpm query, writes
//     nothing on the system, and is bounded (entries per section, bytes per
//     file, one overall timeout);
//   - the evidence holds inventory facts only, bounded and sanitized (see
//     oneLine): no file content, no secret, no password hash.
package hostaudit
