// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package hostaudit

import (
	"fmt"
	"strings"
)

// RenderText is the human-readable summary of a report: what the audit saw,
// what it could not read, and the observations. Long inventories (processes,
// packages) are summarized; the JSON evidence holds everything.
func RenderText(r Report) string {
	var b strings.Builder
	w := func(f string, a ...any) { fmt.Fprintf(&b, f, a...) }
	w("GHOST host audit (%s), read-only, local machine\n", r.Format)
	w("Generated %s; authorized by %s; journaled before reading: %v\n\n", r.GeneratedAt, r.Authorization.Operator, r.Journaled)
	h := r.Host
	w("Host: %s  (%s/%s", orDash(h.Hostname), h.OS, h.Architecture)
	if h.Distribution != "" {
		w(", %s %s", h.Distribution, h.Version)
	}
	if h.Kernel != "" {
		w(", kernel %s", h.Kernel)
	}
	w(")\n\nInterfaces:\n")
	for _, i := range r.Interfaces {
		w("  %-12s up=%-5v %s\n", i.Name, i.Up, strings.Join(i.Addresses, " "))
	}
	w("\nListening sockets (%d):\n", len(r.Sockets))
	for _, s := range r.Sockets {
		own := "owner unreadable"
		switch {
		case s.Owner != nil:
			own = fmt.Sprintf("pid %d %s (%s)", s.Owner.PID, s.Owner.Process, s.Owner.User)
		case s.User != "":
			own = "user " + s.User
		}
		w("  %-5s %s:%d  [%s]  %s\n", s.Protocol, s.Address, s.Port, s.Scope, own)
	}
	w("\nProcesses: %d running; services enabled: %d; packages installed: %d; users: %d; groups: %d\n",
		len(r.Processes), len(r.Services), len(r.Packages), len(r.Users), len(r.Groups))
	w("\nHardening observations (%d):\n", len(r.Observations))
	for _, o := range r.Observations {
		w("  [%-6s] %-28s %s: %s\n", o.Severity, o.Rule, o.Target, o.Detail)
	}
	w("\nSections:\n")
	for _, s := range r.Sections {
		w("  %-13s %-11s %5d  %s\n", s.Name, s.Status, s.Count, s.Note)
	}
	w("\nLimits:\n")
	for _, l := range r.Limits {
		w("  - %s\n", l)
	}
	return b.String()
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}
