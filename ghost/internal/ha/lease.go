// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

// Package ha decides which GHOST node may write (B35). Two nodes share a
// lease file; the holder renews it before it expires. A standby takes over
// only once the lease has expired, with a higher term; a former primary
// that sees a higher term stops writing (fencing). The lease is a file on
// storage both nodes reach: it is not a consensus protocol, and a split
// storage needs an operator decision (docs/ghost/rapports/B35.md).
package ha

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// LeaseFile is the lease's name in the shared directory.
const LeaseFile = "primary.lease"

// Lease says which node is primary until when.
type Lease struct {
	Holder string    `json:"holder"`
	Term   uint64    `json:"term"`
	Until  time.Time `json:"until"`
}

// ErrHeld: another node holds a valid lease.
var ErrHeld = errors.New("ha: lease held by another node")

// ErrFenced: this node lost the lease; it must stop writing.
var ErrFenced = errors.New("ha: lease lost, stop writing")

// Read returns the current lease (zero when none).
func Read(dir string) (Lease, error) {
	b, err := os.ReadFile(filepath.Join(dir, LeaseFile)) // #nosec G304 -- shared HA directory
	if errors.Is(err, os.ErrNotExist) {
		return Lease{}, nil
	}
	if err != nil {
		return Lease{}, err
	}
	var l Lease
	if err := json.Unmarshal(b, &l); err != nil {
		return Lease{}, fmt.Errorf("ha: lease unreadable: %w", err)
	}
	return l, nil
}

func write(dir string, l Lease) error {
	b, _ := json.Marshal(l)
	tmp := filepath.Join(dir, fmt.Sprintf(".%s.%s.tmp", LeaseFile, l.Holder))
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600) // #nosec G304 -- shared HA directory
	if err != nil {
		return err
	}
	if _, err := f.Write(b); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(dir, LeaseFile))
}

// Acquire takes the lease for node when it is free or expired (new term),
// or renews it when node already holds it (same term). journal is called
// before the lease changes hands (fail closed).
func Acquire(dir, node string, now time.Time, ttl time.Duration, journal func(Lease) error) (Lease, error) {
	if node == "" || ttl <= 0 || journal == nil {
		return Lease{}, errors.New("ha: node, ttl and journal are required")
	}
	cur, err := Read(dir)
	if err != nil {
		return Lease{}, err
	}
	next := Lease{Holder: node, Term: cur.Term, Until: now.Add(ttl).UTC()}
	switch {
	case cur.Holder == node && now.Before(cur.Until):
	case cur.Holder != "" && now.Before(cur.Until):
		return cur, ErrHeld
	default:
		next.Term = cur.Term + 1
		if err := journal(next); err != nil {
			return cur, fmt.Errorf("ha: takeover not journaled, nothing changed: %w", err)
		}
	}
	if err := write(dir, next); err != nil {
		return cur, err
	}
	return next, nil
}

// Check is called by the primary before each write: it fails once the
// lease expired or another node took a higher term.
func Check(dir, node string, term uint64, now time.Time) error {
	cur, err := Read(dir)
	if err != nil {
		return err
	}
	if cur.Holder != node || cur.Term != term || !now.Before(cur.Until) {
		return ErrFenced
	}
	return nil
}
