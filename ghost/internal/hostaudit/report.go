// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package hostaudit

import (
	"encoding/json"
	"sort"
	"strings"
	"unicode/utf8"
)

// ReportFormat identifies the evidence format.
const ReportFormat = "ghost.hostaudit.v1"

// Section statuses.
const (
	StatusOK          = "ok"
	StatusPartial     = "partial"     // readable in part (permissions) or cut by a bound
	StatusUnavailable = "unavailable" // not readable or not supported on this system
)

// Host is what identifies the machine.
type Host struct {
	Hostname     string `json:"hostname,omitempty"`
	OS           string `json:"os"`
	Architecture string `json:"architecture"`
	Distribution string `json:"distribution,omitempty"`
	Version      string `json:"version,omitempty"`
	Kernel       string `json:"kernel,omitempty"`
}

// Interface is a network interface and its addresses.
type Interface struct {
	Name      string   `json:"name"`
	MTU       int      `json:"mtu"`
	Up        bool     `json:"up"`
	Loopback  bool     `json:"loopback"`
	Addresses []string `json:"addresses"`
}

// Owner is the process that owns a socket, when it was readable.
type Owner struct {
	PID     int    `json:"pid"`
	Process string `json:"process,omitempty"`
	User    string `json:"user,omitempty"`
}

// Socket is a listening TCP socket or a bound UDP socket.
type Socket struct {
	Protocol string `json:"protocol"` // tcp, tcp6, udp, udp6
	Address  string `json:"address"`
	Port     int    `json:"port"`
	// Scope is all-interfaces, loopback or specific.
	Scope string `json:"scope"`
	// User is the socket owner from the kernel table (always present when
	// the uid is known); Owner adds the process when /proc let us see it.
	User  string `json:"user,omitempty"`
	Owner *Owner `json:"owner,omitempty"`
}

// Process is a running process. The command line is never recorded.
type Process struct {
	PID  int    `json:"pid"`
	PPID int    `json:"ppid"`
	Name string `json:"name"`
	User string `json:"user,omitempty"`
}

// Package is an installed package.
type Package struct {
	Manager string `json:"manager"`
	Name    string `json:"name"`
	Version string `json:"version"`
	Arch    string `json:"arch,omitempty"`
}

// User is a local account (no password field, no comment field).
type User struct {
	Name       string `json:"name"`
	UID        int    `json:"uid"`
	GID        int    `json:"gid"`
	Home       string `json:"home,omitempty"`
	Shell      string `json:"shell,omitempty"`
	LoginShell bool   `json:"login_shell"`
}

// Group is a local group and its listed members.
type Group struct {
	Name    string   `json:"name"`
	GID     int      `json:"gid"`
	Members []string `json:"members"`
}

// Observation is a basic hardening observation (an inventory fact judged
// against a short, fixed list of rules; never file content).
type Observation struct {
	Rule     string `json:"rule"`
	Severity string `json:"severity"`
	Target   string `json:"target"`
	// Key distinguishes two observations of one rule on one target (for
	// example the scope of a listener); it is part of the finding identity.
	Key    string `json:"key,omitempty"`
	Detail string `json:"detail"`
}

// Section tells what could be read for one part of the inventory.
type Section struct {
	Name   string `json:"name"`
	Status string `json:"status"`
	Count  int    `json:"count"`
	Note   string `json:"note,omitempty"`
}

// Authorization records who confirmed owning the machine.
type Authorization struct {
	Operator  string `json:"operator"`
	Statement string `json:"statement"`
}

// Report is the evidence of one audit. Lists are sorted and the clock is
// injected: the same machine state gives the same bytes (§13).
type Report struct {
	Format        string        `json:"format"`
	Engine        string        `json:"engine"`
	Version       string        `json:"version"`
	GeneratedAt   string        `json:"generated_at"`
	Scope         string        `json:"scope"`
	Authorization Authorization `json:"authorization"`
	Journaled     bool          `json:"journaled"`
	Host          Host          `json:"host"`
	Interfaces    []Interface   `json:"interfaces"`
	Sockets       []Socket      `json:"sockets"`
	Processes     []Process     `json:"processes"`
	Services      []string      `json:"services"`
	Packages      []Package     `json:"packages"`
	Users         []User        `json:"users"`
	Groups        []Group       `json:"groups"`
	Observations  []Observation `json:"observations"`
	Sections      []Section     `json:"sections"`
	Limits        []string      `json:"limits"`
}

// Marshal encodes the report deterministically.
func (r Report) Marshal() ([]byte, error) { return json.MarshalIndent(r, "", "  ") }

func (r *Report) sortAll() {
	sort.Slice(r.Interfaces, func(i, j int) bool { return r.Interfaces[i].Name < r.Interfaces[j].Name })
	for i := range r.Interfaces {
		sort.Strings(r.Interfaces[i].Addresses)
	}
	sort.Slice(r.Sockets, func(i, j int) bool {
		a, b := r.Sockets[i], r.Sockets[j]
		if a.Protocol != b.Protocol {
			return a.Protocol < b.Protocol
		}
		if a.Port != b.Port {
			return a.Port < b.Port
		}
		return a.Address < b.Address
	})
	sort.Slice(r.Processes, func(i, j int) bool { return r.Processes[i].PID < r.Processes[j].PID })
	sort.Strings(r.Services)
	sort.Slice(r.Packages, func(i, j int) bool {
		a, b := r.Packages[i], r.Packages[j]
		if a.Manager != b.Manager {
			return a.Manager < b.Manager
		}
		if a.Name != b.Name {
			return a.Name < b.Name
		}
		return a.Arch < b.Arch
	})
	sort.Slice(r.Users, func(i, j int) bool {
		if r.Users[i].UID != r.Users[j].UID {
			return r.Users[i].UID < r.Users[j].UID
		}
		return r.Users[i].Name < r.Users[j].Name
	})
	sort.Slice(r.Groups, func(i, j int) bool {
		if r.Groups[i].GID != r.Groups[j].GID {
			return r.Groups[i].GID < r.Groups[j].GID
		}
		return r.Groups[i].Name < r.Groups[j].Name
	})
	for i := range r.Groups {
		sort.Strings(r.Groups[i].Members)
	}
	sort.Slice(r.Observations, func(i, j int) bool {
		a, b := r.Observations[i], r.Observations[j]
		if a.Rule != b.Rule {
			return a.Rule < b.Rule
		}
		if a.Target != b.Target {
			return a.Target < b.Target
		}
		return a.Key < b.Key
	})
	sort.Slice(r.Sections, func(i, j int) bool { return r.Sections[i].Name < r.Sections[j].Name })
}

// cutNote marks a section cut by the entry bound.
const cutNote = "cut at the entry bound"

// maxField bounds any value read from the machine and copied in the evidence.
const maxField = 120

// oneLine bounds and sanitizes a value read from the machine (a process
// name, a package version, a user name): control characters are removed or
// become a space, the result is valid UTF-8 and is cut to maxField bytes on a
// rune boundary.
func oneLine(s string) string {
	s = strings.Map(func(r rune) rune {
		switch {
		case r == '\r' || r == '\n' || r == '\t':
			return ' '
		case r < 0x20 || r == 0x7f:
			return -1
		default:
			return r
		}
	}, s)
	s = strings.ToValidUTF8(s, "")
	s = strings.TrimSpace(s)
	if len(s) <= maxField {
		return s
	}
	cut := maxField
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "…"
}
