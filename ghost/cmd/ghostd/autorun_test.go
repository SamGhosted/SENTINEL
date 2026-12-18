// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestAutorunUsage: malformed invocations are refused before anything is
// planned or submitted.
func TestAutorunUsage(t *testing.T) {
	d := t.TempDir()
	base := []string{"autorun", "-sock", filepath.Join(d, "none.sock"), "-data", d}
	cases := map[string][]string{
		"missing flags":    {},
		"no mandate":       {"-as", "alice", "-targets", "192.0.2.3/32", "-max-level", "L2"},
		"no targets":       {"-mandate", "m", "-as", "alice", "-max-level", "L2"},
		"no max-level":     {"-mandate", "m", "-as", "alice", "-targets", "192.0.2.3/32"},
		"bad format":       {"-mandate", "m", "-as", "alice", "-targets", "192.0.2.3/32", "-max-level", "L2", "-format", "text"},
		"bad level L5":     {"-mandate", "m", "-as", "alice", "-targets", "192.0.2.3/32", "-max-level", "L5"},
		"bad level word":   {"-mandate", "m", "-as", "alice", "-targets", "192.0.2.3/32", "-max-level", "deep"},
		"bad ports":        {"-mandate", "m", "-as", "alice", "-targets", "192.0.2.3/32", "-max-level", "L2", "-ports", "x"},
		"identities alone": {"-mandate", "m", "-as", "alice", "-targets", "192.0.2.3/32", "-max-level", "L2", "-identities", filepath.Join(d, "id.json")},
	}
	for name, extra := range cases {
		var out, errb bytes.Buffer
		if code := run(append(append([]string(nil), base...), extra...), &out, &errb); code == exitOK {
			t.Errorf("%s: accepted (exit %d, out %q, err %q)", name, code, out.String(), errb.String())
		}
	}
}

// TestAutorunFailsClosedWithoutServer: with no running core, discovery (L2,
// the first spec) cannot be submitted, so the run reports a failure and
// nothing is written. No approval is ever granted on the command's own
// initiative: this is also exercised by the autorun package's own tests.
func TestAutorunFailsClosedWithoutServer(t *testing.T) {
	d := t.TempDir()
	sock := filepath.Join(d, "none.sock")
	var out, errb bytes.Buffer
	args := []string{"autorun", "-sock", sock, "-data", d, "-mandate", "m-1", "-as", "alice",
		"-targets", "192.0.2.0/28", "-max-level", "L2", "-ports", "80"}
	if code := run(args, &out, &errb); code == exitOK {
		t.Fatalf("no core: exit %d, out %q", code, out.String())
	}
	if strings.Contains(out.String(), "autorun: complete") {
		t.Errorf("a run with no core must not report completion: %s", out.String())
	}
}

// TestAutorunBindingsMismatch: an identities export without matching
// bindings, or the reverse, is refused before any planning.
func TestAutorunBindingsMismatch(t *testing.T) {
	d := t.TempDir()
	idPath := filepath.Join(d, "id.json")
	if err := os.WriteFile(idPath, []byte(`{"format":"ghost.idgraph.export.v1"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errb bytes.Buffer
	args := []string{"autorun", "-sock", filepath.Join(d, "none.sock"), "-data", d,
		"-mandate", "m-1", "-as", "alice", "-targets", "192.0.2.0/28", "-max-level", "L2",
		"-identities", idPath}
	if code := run(args, &out, &errb); code != exitUsage {
		t.Errorf("identities without bindings: exit %d, %q", code, errb.String())
	}
}

func TestProfilePreset(t *testing.T) {
	cases := map[string]struct {
		level string
		rate  int
		ok    bool
	}{
		"rapide":       {"L2", 10, true},
		"standard":     {"L3", 20, true},
		"approfondi":   {"L3", 40, true},
		"personnalise": {"", 0, true},
		"nimporte":     {"", 0, false},
	}
	for name, want := range cases {
		lvl, rate, ok := profilePreset(name)
		if lvl != want.level || rate != want.rate || ok != want.ok {
			t.Errorf("%s: got (%q,%d,%v) want (%q,%d,%v)", name, lvl, rate, ok, want.level, want.rate, want.ok)
		}
	}
}
