// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

// Package collect gathers configuration from a machine without installing an
// agent (E2): it opens a read-only session with a credential from the vault
// and runs GHOST's own collector (the same read-only script the operator
// would run by hand), then feeds the result into the inventory and the
// configuration review. It never runs an arbitrary command: only the bundled
// collector script, sent on standard input.
//
// Orchestration (which hosts, how often) belongs to a scheduler that goes
// through the decision point and the journal; this package is the mechanism.
package collect

import (
	"context"
	"errors"
	"fmt"

	"github.com/SamGhosted/SENTINEL/ghost/internal/inventory"
)

// MaxOutput bounds a collector's output.
const MaxOutput = 32 << 20

// Runner runs one read-only program on a host and returns its standard
// output. Implementations: SSHRunner (this package) for Linux and network
// equipment; a WinRM runner later for Windows. A fake Runner makes the
// collection logic testable without the network.
type Runner interface {
	// Run feeds script on standard input to a shell on host and returns what
	// it wrote to standard output, bounded to MaxOutput.
	Run(ctx context.Context, host string, script []byte) ([]byte, error)
}

// Result is one collection.
type Result struct {
	Host     string
	DeviceID string // inventory id, "" if the export had no identity
	Export   []byte // the collector's JSON (ghost.confcollect.v1)
}

// LinuxCollector runs the Linux collector over a Runner.
type LinuxCollector struct {
	Runner Runner
	Script []byte // the collect-linux.sh content; required
}

// Collect runs the collector on host and feeds inv. The export is returned so
// the caller can also pass it to the configuration and package reviews.
func (c LinuxCollector) Collect(ctx context.Context, host string, inv *inventory.Inventory) (Result, error) {
	if c.Runner == nil || len(c.Script) == 0 {
		return Result{}, errors.New("collect: a runner and the collector script are required")
	}
	out, err := c.Runner.Run(ctx, host, c.Script)
	if err != nil {
		return Result{}, fmt.Errorf("collect %s: %w", host, err)
	}
	if len(out) == 0 || len(out) > MaxOutput {
		return Result{}, fmt.Errorf("collect %s: empty or oversized output", host)
	}
	r := Result{Host: host, Export: out}
	if inv != nil {
		r.DeviceID = inv.FromExport(out)
	}
	return r, nil
}
