// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package hostaudit

import (
	"io/fs"
	"os"
	"strconv"
	"strings"
)

// Rule identifiers of the hardening observations.
const (
	RuleListeningService = "HOSTAUDIT-LISTENING-SERVICE" // info: a service listens
	RuleRiskyListener    = "HOSTAUDIT-RISKY-LISTENER"    // medium: a legacy or data service on every interface
	RuleWeakPermission   = "HOSTAUDIT-WEAK-PERMISSION"   // medium/high: a sensitive file too open
	RuleExtraRoot        = "HOSTAUDIT-EXTRA-ROOT"        // medium: a second account with UID 0
	RuleSSHRootLogin     = "HOSTAUDIT-SSH-ROOT-LOGIN"    // medium: sshd allows root login
)

// riskyPorts are services that should not be reachable on every interface of
// a typical machine: legacy clear-text protocols and data stores that are
// meant for a private network.
var riskyPorts = map[int]string{
	21: "ftp", 23: "telnet", 69: "tftp", 111: "rpcbind", 135: "msrpc", 139: "netbios", 445: "smb",
	512: "rexec", 513: "rlogin", 514: "rsh", 2049: "nfs", 3306: "mysql", 3389: "rdp",
	5432: "postgresql", 5900: "vnc", 6379: "redis", 9200: "elasticsearch", 11211: "memcached", 27017: "mongodb",
}

// sensitiveFile is a file whose permissions are checked (mode bits only).
type sensitiveFile struct {
	path string
	// maxMode is the most permissive mode accepted (bits outside it are
	// reported).
	maxMode fs.FileMode
	// severity when group/other write is found; reading too wide is medium.
	writeSeverity string
}

var sensitiveFiles = []sensitiveFile{
	{"/etc/passwd", 0o644, "high"},
	{"/etc/group", 0o644, "high"},
	{"/etc/shadow", 0o640, "high"},
	{"/etc/gshadow", 0o640, "high"},
	{"/etc/sudoers", 0o440, "high"},
	{"/etc/ssh/sshd_config", 0o644, "high"},
	{"/etc/crontab", 0o644, "high"},
}

func (c *collector) hardening(rep *Report, add func(Section)) {
	st := Section{Name: "hardening", Status: StatusOK}
	obs := func(rule, sev, target, detail string, key ...string) {
		if len(rep.Observations) < c.opt.MaxEntries {
			o := Observation{Rule: rule, Severity: sev, Target: target, Detail: detail}
			if len(key) > 0 {
				o.Key = key[0]
			}
			rep.Observations = append(rep.Observations, o)
		}
	}
	// Listeners.
	seen := map[string]bool{}
	for _, s := range rep.Sockets {
		key := s.Protocol + ":" + strconv.Itoa(s.Port) + ":" + s.Scope
		if seen[key] {
			continue // the same service listening on several addresses: one line per port and scope
		}
		seen[key] = true
		target := "local:" + strconv.Itoa(s.Port) + "/" + baseProto(s.Protocol)
		detail := "listening on " + s.Scope
		if s.Owner != nil && s.Owner.Process != "" {
			detail += ", process " + s.Owner.Process
		}
		obs(RuleListeningService, "info", target, detail, s.Scope)
		if name, bad := riskyPorts[s.Port]; bad && s.Scope == "all-interfaces" && strings.HasPrefix(s.Protocol, "tcp") {
			obs(RuleRiskyListener, "medium", target, name+" service reachable on every interface; restrict it to the addresses that need it", s.Scope)
		}
	}
	// Sensitive file permissions: mode bits only, content never read.
	for _, f := range sensitiveFiles {
		fi, err := os.Lstat(c.path(f.path))
		if err != nil || fi.Mode()&fs.ModeSymlink != 0 {
			continue
		}
		perm := fi.Mode().Perm()
		target := "local:file" + f.path
		switch {
		case perm&0o022 != 0:
			obs(RuleWeakPermission, f.writeSeverity, target, "writable by group or others (mode "+modeString(perm)+")")
		case perm&^f.maxMode != 0:
			obs(RuleWeakPermission, "medium", target, "more permissive than expected (mode "+modeString(perm)+", expected at most "+modeString(f.maxMode)+")")
		}
	}
	for _, d := range []string{"/tmp", "/var/tmp"} {
		if fi, err := os.Stat(c.path(d)); err == nil && fi.IsDir() {
			if fi.Mode().Perm()&0o002 != 0 && fi.Mode()&os.ModeSticky == 0 {
				obs(RuleWeakPermission, "medium", "local:file"+d, "world-writable directory without the sticky bit (mode "+modeString(fi.Mode().Perm())+")")
			}
		}
	}
	// Private host keys readable by others.
	if ents, err := os.ReadDir(c.path("/etc/ssh")); err == nil {
		for _, e := range ents {
			n := e.Name()
			if !strings.HasPrefix(n, "ssh_host_") || !strings.HasSuffix(n, "_key") {
				continue
			}
			if fi, err := os.Lstat(c.path("/etc/ssh/" + n)); err == nil && fi.Mode().IsRegular() && fi.Mode().Perm()&0o077 != 0 {
				obs(RuleWeakPermission, "high", "local:file/etc/ssh/"+n, "private host key accessible to group or others (mode "+modeString(fi.Mode().Perm())+")")
			}
		}
	}
	// A second UID 0 account.
	for _, u := range rep.Users {
		if u.UID == 0 && u.Name != "root" {
			obs(RuleExtraRoot, "medium", "local:user/"+safeName(u.Name), "an account other than root has UID 0")
		}
	}
	// sshd: only the one fact "PermitRootLogin yes", never the file.
	if b, err := c.readFile("/etc/ssh/sshd_config", 256<<10); err == nil && permitsRootLogin(string(b)) {
		obs(RuleSSHRootLogin, "medium", "local:file/etc/ssh/sshd_config", "sshd allows remote root login with a password")
	}
	st.Count = len(rep.Observations)
	add(st)
}

// permitsRootLogin reports whether the effective (first, as sshd reads them)
// PermitRootLogin setting is "yes".
func permitsRootLogin(conf string) bool {
	for _, l := range strings.Split(conf, "\n") {
		f := strings.Fields(strings.TrimSpace(l))
		if len(f) >= 2 && strings.EqualFold(f[0], "PermitRootLogin") {
			return strings.EqualFold(f[1], "yes")
		}
	}
	return false
}

func baseProto(p string) string { return strings.TrimSuffix(p, "6") }

func modeString(m fs.FileMode) string {
	s := strconv.FormatUint(uint64(m.Perm()), 8)
	for len(s) < 4 {
		s = "0" + s
	}
	return s
}

// safeName keeps characters allowed in a finding target.
func safeName(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_' || r == '-' || r == '.' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	if b.Len() == 0 {
		return "_"
	}
	return b.String()
}
