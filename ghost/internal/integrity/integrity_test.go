// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package integrity

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func write(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestBuildVerifyUnchanged(t *testing.T) {
	dir := t.TempDir()
	a := filepath.Join(dir, "bin")
	b := filepath.Join(dir, "world.json")
	write(t, a, "binary-bytes")
	write(t, b, `{"assets":[]}`)

	m, err := Build([]string{b, a, a}, "v1", time.Now()) // duplicate a, unsorted
	if err != nil {
		t.Fatal(err)
	}
	if len(m.Entries) != 2 {
		t.Fatalf("want 2 entries (dedup), got %d", len(m.Entries))
	}
	if m.Entries[0].Path >= m.Entries[1].Path {
		t.Fatal("entries not sorted by path")
	}
	if ch := m.Verify(); len(ch) != 0 {
		t.Fatalf("unchanged files reported as changed: %v", ch)
	}
}

func TestVerifyDetectsChange(t *testing.T) {
	dir := t.TempDir()
	a := filepath.Join(dir, "bin")
	write(t, a, "original")
	m, err := Build([]string{a}, "", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	write(t, a, "tampered!") // same-ish file, different content
	ch := m.Verify()
	if len(ch) != 1 || ch[0].Kind != Changed {
		t.Fatalf("want one Changed, got %v", ch)
	}
}

func TestVerifyDetectsMissing(t *testing.T) {
	dir := t.TempDir()
	a := filepath.Join(dir, "bin")
	write(t, a, "x")
	m, _ := Build([]string{a}, "", time.Now())
	if err := os.Remove(a); err != nil {
		t.Fatal(err)
	}
	ch := m.Verify()
	if len(ch) != 1 || ch[0].Kind != Missing {
		t.Fatalf("want one Missing, got %v", ch)
	}
}

func TestSaveLoadRoundTrip(t *testing.T) {
	dir := t.TempDir()
	a := filepath.Join(dir, "bin")
	write(t, a, "data")
	m, _ := Build([]string{a}, "note-x", time.Now())
	mp := filepath.Join(dir, "integrity.json")
	if err := m.Save(mp); err != nil {
		t.Fatal(err)
	}
	// 0600 perms.
	st, _ := os.Stat(mp)
	if st.Mode().Perm()&0o077 != 0 {
		t.Fatalf("manifest world-readable: %v", st.Mode().Perm())
	}
	got, err := Load(mp)
	if err != nil {
		t.Fatal(err)
	}
	if got.Note != "note-x" || len(got.Entries) != 1 || got.Entries[0].SHA256 != m.Entries[0].SHA256 {
		t.Fatalf("round-trip mismatch: %+v", got)
	}
	if ch := got.Verify(); len(ch) != 0 {
		t.Fatalf("loaded manifest should verify clean: %v", ch)
	}
}

func TestLoadRejectsWrongVersion(t *testing.T) {
	dir := t.TempDir()
	mp := filepath.Join(dir, "m.json")
	write(t, mp, `{"version":"ghost.integrity.v999","entries":[]}`)
	if _, err := Load(mp); err == nil {
		t.Fatal("want error on unknown manifest version")
	}
}

func TestBuildFailsOnMissingFile(t *testing.T) {
	if _, err := Build([]string{filepath.Join(t.TempDir(), "nope")}, "", time.Now()); err == nil {
		t.Fatal("want error building from a missing file")
	}
}

func TestSelfPath(t *testing.T) {
	p, err := SelfPath()
	if err != nil {
		t.Fatal(err)
	}
	if !filepath.IsAbs(p) {
		t.Fatalf("SelfPath not absolute: %s", p)
	}
}
