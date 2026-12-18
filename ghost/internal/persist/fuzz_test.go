// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package persist

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

// FuzzOpen feeds arbitrary file contents to Open. Whatever is accepted must
// stay consistent: appending to it and reopening returns the same payloads
// plus the new one, and no input may panic.
func FuzzOpen(f *testing.F) {
	dir := f.TempDir()
	p := filepath.Join(dir, "seed.jsonl")
	j, _, err := Open(p, "t")
	if err != nil {
		f.Fatal(err)
	}
	for _, d := range []string{`{"a":1}`, `"x"`, `[1,2]`} {
		_ = j.Append([]byte(d))
	}
	_ = j.Close()
	seed, _ := os.ReadFile(p)
	f.Add(seed)
	f.Add([]byte{})
	f.Add([]byte("\n"))
	f.Add(seed[:len(seed)-1])
	f.Fuzz(func(t *testing.T, content []byte) {
		p := filepath.Join(t.TempDir(), "j.jsonl")
		if err := os.WriteFile(p, content, 0o600); err != nil {
			t.Fatal(err)
		}
		j, ps, err := Open(p, "t")
		if err != nil {
			return
		}
		if err := j.Append([]byte(`{"z":true}`)); err != nil {
			t.Fatal(err)
		}
		_ = j.Close()
		j, ps2, err := Open(p, "t")
		if err != nil {
			t.Fatalf("accepted journal broken by one append: %v", err)
		}
		defer j.Close()
		if len(ps2) != len(ps)+1 {
			t.Fatalf("%d entries, then %d", len(ps), len(ps2))
		}
		for i := range ps {
			if !bytes.Equal(ps[i], ps2[i]) {
				t.Fatalf("entry %d changed", i+1)
			}
		}
	})
}

// FuzzAppend: any valid JSON payload accepted by Append is read back after a
// restart.
func FuzzAppend(f *testing.F) {
	for _, s := range []string{`{"a": 1}`, `"<&>"`, "\" \"", `[ ]`, `null`, `1e9`} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		p := filepath.Join(t.TempDir(), "j.jsonl")
		j, _, err := Open(p, "t")
		if err != nil {
			t.Fatal(err)
		}
		accepted := j.Append(data) == nil
		_ = j.Close()
		j, ps, err := Open(p, "t")
		if err != nil {
			t.Fatalf("payload %q accepted but journal refused at start: %v", data, err)
		}
		defer j.Close()
		if accepted != (len(ps) == 1) {
			t.Fatalf("accepted=%v, %d entries", accepted, len(ps))
		}
	})
}
