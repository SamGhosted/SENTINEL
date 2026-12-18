// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package agentupdate

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"time"
)

// Pending is the state of an update not yet confirmed, kept in the agent's
// state directory.
type Pending struct {
	From     string    `json:"from"`
	To       string    `json:"to"`
	Deadline time.Time `json:"deadline"`
	Starts   int       `json:"starts"`
}

// MaxStarts is the number of starts of a new version without
// confirmation after which it is rolled back (it keeps crashing).
const MaxStarts = 3

func pendingPath(stateDir string) string { return filepath.Join(stateDir, "update-pending.json") }

func savePending(stateDir string, p Pending) error {
	b, _ := json.Marshal(p)
	tmp := pendingPath(stateDir) + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, pendingPath(stateDir))
}

func loadPending(stateDir string) (Pending, bool, error) {
	b, err := os.ReadFile(pendingPath(stateDir))
	if errors.Is(err, os.ErrNotExist) {
		return Pending{}, false, nil
	}
	if err != nil {
		return Pending{}, false, err
	}
	var p Pending
	if err := json.Unmarshal(b, &p); err != nil {
		return Pending{}, false, err
	}
	return p, true, nil
}

// Apply installs program (already verified with Verify) in place of bin:
// the running program is kept as bin.prev, and the update stays pending
// until Confirm. The caller then exits for the service manager to start
// the new version.
func Apply(bin string, program []byte, r Release, stateDir, current string, now time.Time, grace time.Duration) error {
	if grace <= 0 {
		grace = 15 * time.Minute
	}
	if _, ok, err := loadPending(stateDir); err != nil || ok {
		if err == nil {
			err = errors.New("agentupdate: an update is already pending")
		}
		return err
	}
	next := bin + ".new"
	if err := os.WriteFile(next, program, 0o755); err != nil { // #nosec G306 -- an executable program
		return err
	}
	if err := savePending(stateDir, Pending{From: current, To: r.Version, Deadline: now.Add(grace)}); err != nil {
		_ = os.Remove(next)
		return err
	}
	_ = os.Remove(bin + ".prev")
	if err := os.Rename(bin, bin+".prev"); err != nil {
		_ = os.Remove(pendingPath(stateDir))
		return err
	}
	if err := os.Rename(next, bin); err != nil {
		_ = os.Rename(bin+".prev", bin) // put the running program back
		_ = os.Remove(pendingPath(stateDir))
		return err
	}
	return nil
}

// Outcome of Recover.
type Outcome int

const (
	Nothing    Outcome = iota // no update pending
	Trial                     // the new version runs on trial: confirm it
	RolledBack                // the previous program is back: exit to start it
	Abandoned                 // the previous version runs again: the update was undone
)

// Recover is called at start. It counts the starts of a new version and
// restores the previous program when the new one keeps failing or has
// not confirmed before its deadline.
func Recover(bin, stateDir, running string, now time.Time) (Outcome, Pending, error) {
	p, ok, err := loadPending(stateDir)
	if err != nil || !ok {
		return Nothing, p, err
	}
	if running != p.To {
		// The previous program runs (restored by hand or by the service
		// manager): the update is over.
		return Abandoned, p, os.Remove(pendingPath(stateDir))
	}
	p.Starts++
	if p.Starts > MaxStarts || now.After(p.Deadline) {
		return RolledBack, p, Rollback(bin, stateDir)
	}
	return Trial, p, savePending(stateDir, p)
}

// Due reports whether a pending update has passed its deadline without
// confirmation (a new version that hangs instead of crashing).
func Due(stateDir string, now time.Time) bool {
	p, ok, err := loadPending(stateDir)
	return err == nil && ok && now.After(p.Deadline)
}

// Rollback restores bin.prev; the failed program is kept as bin.failed
// for the investigation.
func Rollback(bin, stateDir string) error {
	if _, err := os.Stat(bin + ".prev"); err != nil {
		return errors.New("agentupdate: no previous program to restore")
	}
	_ = os.Remove(bin + ".failed")
	if err := os.Rename(bin, bin+".failed"); err != nil {
		return err
	}
	if err := os.Rename(bin+".prev", bin); err != nil {
		return err
	}
	return os.Remove(pendingPath(stateDir))
}

// Confirm ends the trial once the new version has delivered a heartbeat.
func Confirm(stateDir string) error {
	err := os.Remove(pendingPath(stateDir))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}
