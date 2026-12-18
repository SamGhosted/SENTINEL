// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package upgrade

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"
)

func tree(t *testing.T, dir string) string {
	var lines []string
	_ = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, _ := os.ReadFile(p)
		s := sha256.Sum256(b)
		rel, _ := filepath.Rel(dir, p)
		lines = append(lines, rel+" "+hex.EncodeToString(s[:]))
		return nil
	})
	sort.Strings(lines)
	return strings.Join(lines, "\n")
}

func cfg(dir string, kinds *[]string) Config {
	return Config{Dir: dir, Now: func() time.Time { return time.Date(2026, 12, 9, 0, 0, 0, 0, time.UTC) },
		Journal: func(kind string, _ map[string]string) error { *kinds = append(*kinds, kind); return nil }}
}

// B34: up, down, a failing step rolled back to the exact previous tree,
// the ledger never touched, a newer directory refused.
func TestB34MigrateAndRollback(t *testing.T) {
	dir := t.TempDir()
	_ = os.MkdirAll(filepath.Join(dir, "ledger"), 0o700)
	_ = os.WriteFile(filepath.Join(dir, "ledger", "000001.seg"), []byte("chain"), 0o600)
	_ = os.WriteFile(filepath.Join(dir, "world.json"), []byte(`{"a":1}`), 0o600)
	var kinds []string
	c := cfg(dir, &kinds)
	before := tree(t, dir)
	if _, err := Migrate(c, Current()); err != nil {
		t.Fatal(err)
	}
	if v, _ := Version(dir); v != Current() {
		t.Fatal(v)
	}
	if co, err := ReadContinuity(dir); err != nil || co.RPOHours != 24 {
		t.Fatal(co, err)
	}
	if _, err := Migrate(c, 1); err != nil {
		t.Fatal(err)
	}
	if after := tree(t, dir); after != before {
		t.Fatalf("down did not restore the tree:\n%s\n--\n%s", before, after)
	}
	// A step that breaks world.json then fails is rolled back exactly.
	c.list = []Migration{Migrations[0], {To: 3, Title: "casse", Touches: []string{"world.json", "new.json"},
		Up: func(d string) error {
			_ = os.WriteFile(filepath.Join(d, "world.json"), []byte("broken"), 0o600)
			_ = os.WriteFile(filepath.Join(d, "new.json"), []byte("x"), 0o600)
			return errors.New("boom")
		}, Down: func(string) error { return nil }}}
	if _, err := Migrate(c, 2); err != nil {
		t.Fatal(err)
	}
	mid := tree(t, dir)
	steps, err := Migrate(c, 3)
	if err == nil || len(steps) != 1 || !steps[0].RolledBack {
		t.Fatalf("%v %+v", err, steps)
	}
	if got := tree(t, dir); got != mid {
		t.Fatalf("rollback not exact:\n%s\n--\n%s", mid, got)
	}
	// Verification failure after a step also rolls back.
	c.list = nil
	_, _ = Migrate(c, 1)
	c.Verify = func(string) error { return errors.New("ledger does not verify") }
	if _, err := Migrate(c, 2); err == nil {
		t.Fatal("unverified step kept")
	}
	if v, _ := Version(dir); v != 1 {
		t.Fatal("version moved despite rollback", v)
	}
	// Migrations cannot touch the ledger.
	c.Verify, c.list = nil, []Migration{{To: 2, Touches: []string{"ledger/000001.seg"}, Up: func(string) error { return nil }, Down: func(string) error { return nil }}}
	if _, err := Migrate(c, 2); err == nil {
		t.Fatal("ledger touched")
	}
	// Journal first.
	c.list = nil
	c.Journal = func(string, map[string]string) error { return errors.New("ledger down") }
	if _, err := Migrate(c, 2); err == nil {
		t.Fatal("migrated without journal")
	}
	_ = writeVersion(dir, Current()+1, time.Now())
	if err := Check(dir); err == nil {
		t.Fatal("newer data accepted")
	}
	if kinds[0] != "ghost.upgrade.migrate" {
		t.Fatal(kinds)
	}
}

func TestRPO(t *testing.T) {
	now := time.Now()
	if !DefaultContinuity.RPOMet(now.Add(-23*time.Hour), now) || DefaultContinuity.RPOMet(now.Add(-25*time.Hour), now) || DefaultContinuity.RPOMet(time.Time{}, now) {
		t.Fatal()
	}
}
