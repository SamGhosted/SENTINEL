// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package hostaudit

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"runtime"
	"strings"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/audit"
)

const (
	// Name is the engine name, as written in findings.
	Name    = "hostaudit"
	Version = "0.1.0"
	// Technique is the technique name written in findings.
	Technique = "host-inventory"

	// OwnershipStatement is the explicit statement the operator confirms: the
	// audit reads the local machine only, and only the owner may ask for it.
	OwnershipStatement = "I own or administer this machine and authorize a read-only audit of it"

	// Default bounds (entries per section). Hard ceilings apply whatever the
	// options say.
	defaultMaxEntries = 5000
	hardMaxEntries    = 50000
	defaultTimeout    = 60 * time.Second
	hardTimeout       = 10 * time.Minute
	// maxFileBytes bounds what is read of any single file.
	maxFileBytes = 32 << 20
)

// Journal is the part of the audit ledger the audit uses. *audit.FileLedger
// satisfies it. The ledger is append-only: there is no way to remove an entry.
type Journal interface {
	Append(ctx context.Context, e audit.Event) (audit.Entry, error)
}

// Options configure one audit.
type Options struct {
	// OwnershipConfirmed must be true: the operator states, explicitly, that
	// they own or administer the machine (see OwnershipStatement).
	OwnershipConfirmed bool
	// Operator names the person who confirms (required).
	Operator string
	// Journal receives the "before" and "after" entries. Required: without a
	// journal nothing is read (fail closed).
	Journal Journal
	// MandateID is written in the journal entries (default "local-host-audit").
	MandateID string
	// Clock is the time source (injected for reproducible tests).
	Clock func() time.Time
	// MaxEntries bounds the entries of each section (default 5000, at most
	// 50000).
	MaxEntries int
	// Timeout bounds the whole run (default 60 s, at most 10 minutes).
	Timeout time.Duration

	// Root is the file system root read for /proc, /etc, /var (default "/").
	// Tests point it at a fixture tree.
	Root string
	// Platform defaults to runtime.GOOS.
	Platform string
	// Hostname and Interfaces default to the standard library; tests inject.
	Hostname   func() (string, error)
	Interfaces func() ([]net.Interface, error)
	// Addrs returns the addresses of an interface (default: iface.Addrs).
	Addrs func(net.Interface) ([]net.Addr, error)
	// RunRPM runs the fixed read-only rpm query. Nil means exec of the real
	// rpm binary when Root is "/" and the platform is linux.
	RunRPM func(ctx context.Context) ([]byte, error)
}

// ErrNotAuthorized is returned when the explicit authorization is missing.
var ErrNotAuthorized = errors.New("hostaudit: no explicit authorization: the operator must confirm owning the machine")

// Run performs the audit. Nothing is read before the "start" entry is
// accepted by the journal. It returns the evidence (the encoded Report) and
// the Report.
func Run(ctx context.Context, opt Options) ([]byte, Report, error) {
	if !opt.OwnershipConfirmed || strings.TrimSpace(opt.Operator) == "" {
		return nil, Report{}, ErrNotAuthorized
	}
	if opt.Journal == nil {
		return nil, Report{}, errors.New("hostaudit: no journal: refusing to read the host without recording it first")
	}
	op := oneLine(opt.Operator)
	if op == "" || len(op) > 64 {
		return nil, Report{}, errors.New("hostaudit: operator name must be 1 to 64 characters")
	}
	now := opt.Clock
	if now == nil {
		now = func() time.Time { return time.Now().UTC() }
	}
	if opt.MaxEntries <= 0 {
		opt.MaxEntries = defaultMaxEntries
	}
	opt.MaxEntries = min(opt.MaxEntries, hardMaxEntries)
	if opt.Timeout <= 0 {
		opt.Timeout = defaultTimeout
	}
	opt.Timeout = min(opt.Timeout, hardTimeout)
	if opt.Root == "" {
		opt.Root = "/"
	}
	if opt.Platform == "" {
		opt.Platform = runtime.GOOS
	}
	if opt.MandateID == "" {
		opt.MandateID = "local-host-audit"
	}
	if opt.Hostname == nil {
		opt.Hostname = os.Hostname
	}
	if opt.Interfaces == nil {
		opt.Interfaces = net.Interfaces
	}
	if opt.Addrs == nil {
		opt.Addrs = func(i net.Interface) ([]net.Addr, error) { return i.Addrs() }
	}

	ctx, cancel := context.WithTimeout(ctx, opt.Timeout)
	defer cancel()
	started := now().UTC()
	stmt := sha256.Sum256([]byte(OwnershipStatement))
	reqID := "hostaudit-" + started.Format("20060102T150405Z")

	// Journal first: if the ledger refuses, nothing is read.
	if _, err := opt.Journal.Append(ctx, audit.Event{
		Time: started, Actor: op, Kind: "hostaudit.start", MandateID: opt.MandateID, RequestID: reqID,
		Data: map[string]string{
			"scope": "local-host", "mode": "read-only", "platform": opt.Platform,
			"ownership_statement_sha256": hex.EncodeToString(stmt[:]),
			"max_entries":                fmt.Sprint(opt.MaxEntries),
		},
	}); err != nil {
		return nil, Report{}, fmt.Errorf("hostaudit: journal refused the start entry, nothing read: %w", err)
	}

	c := &collector{opt: opt, ctx: ctx}
	rep := Report{
		Format: ReportFormat, Engine: Name, Version: Version,
		GeneratedAt: started.Format(time.RFC3339), Scope: "local host (read-only)",
		Authorization: Authorization{Operator: op, Statement: OwnershipStatement},
		Journaled:     true,
		Interfaces:    []Interface{}, Sockets: []Socket{}, Processes: []Process{}, Services: []string{},
		Packages: []Package{}, Users: []User{}, Groups: []Group{}, Observations: []Observation{},
	}
	c.collect(&rep)
	if err := ctx.Err(); err != nil {
		return nil, Report{}, fmt.Errorf("hostaudit: stopped before completion: %w", err)
	}
	rep.Limits = limits()
	rep.sortAll()
	data, err := rep.Marshal()
	if err != nil {
		return nil, Report{}, err
	}
	sum := sha256.Sum256(data)
	if _, err := opt.Journal.Append(ctx, audit.Event{
		Time: now().UTC(), Actor: op, Kind: "hostaudit.done", MandateID: opt.MandateID, RequestID: reqID,
		Data: map[string]string{
			// Counts and a digest only, never the inventory.
			"sockets": fmt.Sprint(len(rep.Sockets)), "processes": fmt.Sprint(len(rep.Processes)),
			"packages": fmt.Sprint(len(rep.Packages)), "users": fmt.Sprint(len(rep.Users)),
			"observations": fmt.Sprint(len(rep.Observations)), "evidence_sha256": hex.EncodeToString(sum[:]),
		},
	}); err != nil {
		return nil, Report{}, fmt.Errorf("hostaudit: journal refused the closing entry: %w", err)
	}
	return data, rep, nil
}

func limits() []string {
	return []string{
		"local machine only: no network traffic is generated and no other machine is looked at",
		"read-only: nothing is modified, no file content is recorded, command lines and environments are never read",
		"processes and sockets of other users are listed but their owners may be unreadable without administrator rights",
		"installed software comes from the package databases: software installed by hand or in containers is not listed",
		"hardening observations are a short fixed list of basic checks, not a compliance audit",
		"sections marked unavailable or partial were not fully readable on this system",
	}
}

// collector holds the state shared by the section readers.
type collector struct {
	opt Options
	ctx context.Context
	// uids resolves a numeric uid to a name (from /etc/passwd of the root).
	uids map[int]string
}

func (c *collector) path(p string) string {
	if c.opt.Root == "/" || c.opt.Root == "" {
		return p
	}
	return strings.TrimRight(c.opt.Root, "/") + p
}

func (c *collector) collect(rep *Report) {
	add := func(s Section) { rep.Sections = append(rep.Sections, s) }
	c.hostInfo(rep, add)
	c.interfaces(rep, add)
	linux := c.opt.Platform == "linux"
	if !linux {
		for _, n := range []string{"sockets", "processes", "services", "packages", "users-groups", "hardening"} {
			add(Section{Name: n, Status: StatusUnavailable, Note: "not supported on " + c.opt.Platform + " yet"})
		}
		return
	}
	c.usersGroups(rep, add)
	c.processes(rep, add)
	c.sockets(rep, add)
	c.services(rep, add)
	c.packages(rep, add)
	c.hardening(rep, add)
}

func (c *collector) hostInfo(rep *Report, add func(Section)) {
	h := Host{OS: c.opt.Platform, Architecture: runtime.GOARCH}
	if name, err := c.opt.Hostname(); err == nil {
		h.Hostname = oneLine(name)
	}
	if c.opt.Platform == "linux" {
		if b, err := c.readFile("/proc/sys/kernel/osrelease", 256); err == nil {
			h.Kernel = oneLine(string(b))
		}
		if h.Hostname == "" {
			if b, err := c.readFile("/proc/sys/kernel/hostname", 256); err == nil {
				h.Hostname = oneLine(string(b))
			}
		}
		if b, err := c.readFile("/etc/os-release", 16<<10); err == nil {
			kv := parseOSRelease(string(b))
			h.Distribution, h.Version = oneLine(kv["ID"]), oneLine(kv["VERSION_ID"])
		}
	}
	rep.Host = h
	st := Section{Name: "host", Status: StatusOK, Count: 1}
	if h.Hostname == "" || (c.opt.Platform == "linux" && h.Distribution == "") {
		st.Status, st.Note = StatusPartial, "host name or distribution not readable"
	}
	add(st)
}

func parseOSRelease(s string) map[string]string {
	kv := map[string]string{}
	for _, l := range strings.Split(s, "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(l), "=")
		if !ok || strings.HasPrefix(k, "#") {
			continue
		}
		kv[k] = strings.Trim(v, `"'`)
	}
	return kv
}

func (c *collector) interfaces(rep *Report, add func(Section)) {
	ifs, err := c.opt.Interfaces()
	if err != nil {
		add(Section{Name: "interfaces", Status: StatusUnavailable, Note: "interfaces not listable"})
		return
	}
	st := Section{Name: "interfaces", Status: StatusOK}
	for _, i := range ifs {
		if len(rep.Interfaces) >= c.opt.MaxEntries {
			st.Status, st.Note = StatusPartial, cutNote
			break
		}
		ni := Interface{Name: oneLine(i.Name), MTU: i.MTU, Up: i.Flags&net.FlagUp != 0, Loopback: i.Flags&net.FlagLoopback != 0, Addresses: []string{}}
		if addrs, err := c.opt.Addrs(i); err == nil {
			for _, a := range addrs {
				ni.Addresses = append(ni.Addresses, a.String())
			}
		}
		rep.Interfaces = append(rep.Interfaces, ni)
	}
	st.Count = len(rep.Interfaces)
	add(st)
}
