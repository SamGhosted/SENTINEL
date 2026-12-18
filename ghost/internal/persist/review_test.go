// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package persist

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// PERS-R1: a valid but non-canonical JSON payload (whitespace, HTML
// characters) must not make the journal unreadable at the next start.
func TestNonCanonicalPayloadReloads(t *testing.T) {
	p := filepath.Join(t.TempDir(), "j.jsonl")
	j, _ := open(t, p)
	for _, d := range []string{`{"a": 1}`, `{"s":"<b>&"}`, "[1,\n2]"} {
		if err := j.Append([]byte(d)); err != nil {
			t.Fatal(err)
		}
	}
	_ = j.Close()
	j, ps, err := Open(p, "t")
	if err != nil {
		t.Fatalf("journal written by Append refused at start: %v", err)
	}
	defer j.Close()
	if len(ps) != 3 {
		t.Fatalf("got %d entries", len(ps))
	}
}

// PERS-R2: a write whose fsync fails is reported as not recorded; it must
// not reappear after a restart, and the journal stays poisoned.
func TestFailedSyncIsRolledBack(t *testing.T) {
	p := filepath.Join(t.TempDir(), "j.jsonl")
	j, _ := open(t, p)
	if err := j.Append([]byte(`{"a":1}`)); err != nil {
		t.Fatal(err)
	}
	j.sync = func() error { return errors.New("disk gone") }
	if err := j.Append([]byte(`{"a":2}`)); err == nil {
		t.Fatal("append succeeded although fsync failed")
	}
	j.sync = j.f.Sync
	if err := j.Append([]byte(`{"a":3}`)); err == nil {
		t.Fatal("journal accepted an append after a failure")
	}
	_ = j.Close()
	j, ps, err := Open(p, "t")
	if err != nil {
		t.Fatal(err)
	}
	defer j.Close()
	if len(ps) != 1 {
		t.Fatalf("an entry reported as not recorded survived the restart: %q", ps)
	}
}

// PERS-R3 (coverage): a state directory writable by others is refused.
func TestWritableDirectoryRefused(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "s")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o777); err != nil {
		t.Fatal(err)
	}
	if j, _, err := Open(filepath.Join(dir, "j.jsonl"), "t"); err == nil {
		_ = j.Close()
		t.Fatal("world-writable state directory accepted")
	}
}

// Coverage: an empty line, a leading empty line and an empty file are
// handled strictly.
func TestStrictLines(t *testing.T) {
	p := filepath.Join(t.TempDir(), "j.jsonl")
	j, _ := open(t, p)
	_ = j.Append([]byte(`1`))
	_ = j.Close()
	b, _ := os.ReadFile(p)
	for name, content := range map[string][]byte{
		"empty line":   append(append([]byte{}, b...), '\n'),
		"leading line": append([]byte("\n"), b...),
	} {
		if err := os.WriteFile(p, content, 0o600); err != nil {
			t.Fatal(err)
		}
		if j, _, err := Open(p, "t"); err == nil {
			_ = j.Close()
			t.Fatalf("%s accepted", name)
		}
	}
	if err := os.WriteFile(p, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	j, ps, err := Open(p, "t")
	if err != nil || len(ps) != 0 {
		t.Fatalf("empty journal: %v %d", err, len(ps))
	}
	_ = j.Close()
}
