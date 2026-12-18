// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

// Package upgrade versions the layout of a GHOST data directory and
// migrates it with rollback (B34).
//
// The schema version is in schema.json (absent: version 1). A migration
// changes some files of the data directory; it never touches the ledger
// (no rewriting of traces). Before a migration, the files it may touch are
// copied aside (snapshot); the migration is journaled first; if it fails or
// the check after it fails, the snapshot is put back and the version stays.
// A binary refuses a data directory newer than itself.
package upgrade

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// SchemaFile holds the data directory's schema version.
const SchemaFile = "schema.json"

// ContinuityFile holds the recovery objectives (RPO, RTO) of the instance.
const ContinuityFile = "continuity.json"

// Continuity are the recovery objectives the backups are checked against.
type Continuity struct {
	RPOHours int `json:"rpo_hours"` // most data that may be lost: the age of the last good backup
	RTOHours int `json:"rto_hours"` // longest time to restore the service
}

// DefaultContinuity: a verified backup at least daily, restoration in 4 hours.
var DefaultContinuity = Continuity{RPOHours: 24, RTOHours: 4}

// Migration moves the data directory from version To-1 to To. Touches
// names the files (relative to the data directory) it may create, change
// or remove: they are what the snapshot keeps.
type Migration struct {
	To      int
	Title   string
	Touches []string
	Up      func(dir string) error
	Down    func(dir string) error
}

// Migrations of the data directory, in order.
var Migrations = []Migration{
	{To: 2, Title: "objectifs de reprise (RPO, RTO) déclarés", Touches: []string{ContinuityFile},
		Up: func(dir string) error {
			if _, err := os.Stat(filepath.Join(dir, ContinuityFile)); err == nil {
				return nil
			}
			b, _ := json.MarshalIndent(DefaultContinuity, "", "  ")
			return os.WriteFile(filepath.Join(dir, ContinuityFile), b, 0o600)
		},
		Down: func(dir string) error {
			err := os.Remove(filepath.Join(dir, ContinuityFile))
			if errors.Is(err, os.ErrNotExist) {
				return nil
			}
			return err
		}},
}

// Current is the schema version this binary writes.
func Current() int { return Migrations[len(Migrations)-1].To }

type schema struct {
	Version  int       `json:"version"`
	Migrated time.Time `json:"migrated,omitempty"`
}

// Version reads the data directory's version (1 when never migrated).
func Version(dir string) (int, error) {
	b, err := os.ReadFile(filepath.Join(dir, SchemaFile)) // #nosec G304 -- GHOST's own data directory
	if errors.Is(err, os.ErrNotExist) {
		return 1, nil
	}
	if err != nil {
		return 0, err
	}
	var s schema
	if err := json.Unmarshal(b, &s); err != nil || s.Version < 1 {
		return 0, fmt.Errorf("upgrade: %s is invalid", SchemaFile)
	}
	return s.Version, nil
}

// Check refuses a data directory written by a newer GHOST.
func Check(dir string) error {
	v, err := Version(dir)
	if err != nil {
		return err
	}
	if v > Current() {
		return fmt.Errorf("upgrade: data directory schema %d is newer than this GHOST (%d): install the newer version or roll back with it", v, Current())
	}
	return nil
}

func writeVersion(dir string, v int, now time.Time) error {
	if v == 1 { // version 1 is the absence of the file
		err := os.Remove(filepath.Join(dir, SchemaFile))
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	b, _ := json.Marshal(schema{Version: v, Migrated: now.UTC()})
	tmp := filepath.Join(dir, SchemaFile+".tmp")
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(dir, SchemaFile))
}

// Journal records a step before it is taken (fail closed).
type Journal func(kind string, data map[string]string) error

// Config of a migration run.
type Config struct {
	Dir     string
	Journal Journal
	Now     func() time.Time
	// Verify checks the data directory after each step (for instance the
	// ledger verification); an error rolls the step back.
	Verify func(dir string) error
	list   []Migration // tests
}

func (c Config) migrations() []Migration {
	if c.list != nil {
		return c.list
	}
	return Migrations
}

// Step is what one migration did.
type Step struct {
	From, To   int
	Title      string
	RolledBack bool   `json:",omitempty"`
	Error      string `json:",omitempty"`
}

func snapshotDir(dir string, v int) string {
	return filepath.Join(dir, fmt.Sprintf(".upgrade-snapshot-%d", v))
}

func copyFile(src, dst string) error {
	in, err := os.Open(src) // #nosec G304 -- inside the data directory
	if err != nil {
		return err
	}
	defer in.Close()
	if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
		return err
	}
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600) // #nosec G304 -- inside the data directory
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		return err
	}
	return out.Close()
}

func guard(name string) error {
	if name == "" || filepath.IsAbs(name) || strings.HasPrefix(filepath.Clean(name), "..") || strings.HasPrefix(filepath.Clean(name), "ledger") {
		return fmt.Errorf("upgrade: a migration may not touch %q", name)
	}
	return nil
}

// snapshot keeps the files a step may touch; a missing file is recorded as
// absent, so the rollback removes it.
func snapshot(dir, snap string, files []string) error {
	_ = os.RemoveAll(snap)
	if err := os.MkdirAll(snap, 0o700); err != nil {
		return err
	}
	var absent []string
	for _, f := range append([]string{SchemaFile}, files...) {
		if err := guard(f); err != nil {
			return err
		}
		src := filepath.Join(dir, f)
		if _, err := os.Stat(src); errors.Is(err, os.ErrNotExist) {
			absent = append(absent, f)
			continue
		}
		if err := copyFile(src, filepath.Join(snap, f)); err != nil {
			return err
		}
	}
	b, _ := json.Marshal(absent)
	return os.WriteFile(filepath.Join(snap, ".absent"), b, 0o600)
}

func restore(dir, snap string, files []string) error {
	var absent []string
	b, err := os.ReadFile(filepath.Join(snap, ".absent")) // #nosec G304 -- own snapshot
	if err != nil {
		return err
	}
	_ = json.Unmarshal(b, &absent)
	gone := map[string]bool{}
	for _, f := range absent {
		gone[f] = true
	}
	var errs []error
	for _, f := range append([]string{SchemaFile}, files...) {
		if gone[f] {
			if err := os.Remove(filepath.Join(dir, f)); err != nil && !errors.Is(err, os.ErrNotExist) {
				errs = append(errs, err)
			}
			continue
		}
		errs = append(errs, copyFile(filepath.Join(snap, f), filepath.Join(dir, f)))
	}
	return errors.Join(errs...)
}

// Migrate brings the data directory to target (up or down), one step at
// a time; it stops at the first step that fails, after rolling it back.
func Migrate(c Config, target int) ([]Step, error) {
	if c.Journal == nil || c.Now == nil {
		return nil, errors.New("upgrade: a journal and a clock are required")
	}
	ms := c.migrations()
	sort.Slice(ms, func(i, j int) bool { return ms[i].To < ms[j].To })
	if target < 1 || target > ms[len(ms)-1].To {
		return nil, fmt.Errorf("upgrade: target %d out of range (1 to %d)", target, ms[len(ms)-1].To)
	}
	var steps []Step
	for {
		v, err := Version(c.Dir)
		if err != nil {
			return steps, err
		}
		if v == target {
			return steps, nil
		}
		up := target > v
		var m Migration
		for _, x := range ms {
			if (up && x.To == v+1) || (!up && x.To == v) {
				m = x
			}
		}
		if m.To == 0 {
			return steps, fmt.Errorf("upgrade: no migration from %d", v)
		}
		next, run := m.To, m.Up
		if !up {
			next, run = m.To-1, m.Down
		}
		st := Step{From: v, To: next, Title: m.Title}
		if err := c.Journal("ghost.upgrade.migrate", map[string]string{"from": fmt.Sprint(v), "to": fmt.Sprint(next), "title": m.Title}); err != nil {
			return steps, fmt.Errorf("upgrade: not journaled, nothing changed: %w", err)
		}
		snap := snapshotDir(c.Dir, v)
		if err := snapshot(c.Dir, snap, m.Touches); err != nil {
			return steps, err
		}
		err = run(c.Dir)
		if err == nil {
			err = writeVersion(c.Dir, next, c.Now())
		}
		if err == nil && c.Verify != nil {
			err = c.Verify(c.Dir)
		}
		if err != nil {
			rerr := restore(c.Dir, snap, m.Touches)
			st.RolledBack, st.Error = true, err.Error()
			steps = append(steps, st)
			_ = c.Journal("ghost.upgrade.rolledback", map[string]string{"from": fmt.Sprint(v), "to": fmt.Sprint(next), "error": err.Error()})
			if rerr != nil {
				return steps, fmt.Errorf("upgrade: step failed (%v) and its rollback failed: %w; snapshot kept in %s", err, rerr, snap)
			}
			_ = os.RemoveAll(snap)
			return steps, fmt.Errorf("upgrade: step %d→%d rolled back: %w", v, next, err)
		}
		_ = os.RemoveAll(snap)
		steps = append(steps, st)
	}
}

// ReadContinuity reads the recovery objectives (defaults when absent).
func ReadContinuity(dir string) (Continuity, error) {
	b, err := os.ReadFile(filepath.Join(dir, ContinuityFile)) // #nosec G304 -- GHOST's own data directory
	if errors.Is(err, os.ErrNotExist) {
		return DefaultContinuity, nil
	}
	if err != nil {
		return Continuity{}, err
	}
	var c Continuity
	if err := json.Unmarshal(b, &c); err != nil || c.RPOHours < 1 || c.RTOHours < 1 {
		return Continuity{}, fmt.Errorf("upgrade: %s is invalid", ContinuityFile)
	}
	return c, nil
}

// RPOMet reports whether the last verified backup is recent enough.
func (c Continuity) RPOMet(lastGood, now time.Time) bool {
	return !lastGood.IsZero() && now.Sub(lastGood) <= time.Duration(c.RPOHours)*time.Hour
}
