// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package persist

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func open(t *testing.T, p string) (*Journal, [][]byte) {
	t.Helper()
	j, ps, err := Open(p, "t")
	if err != nil {
		t.Fatal(err)
	}
	return j, ps
}

func TestReloadAfterRestart(t *testing.T) {
	p := filepath.Join(t.TempDir(), "s", "j.jsonl")
	j, _ := open(t, p)
	for _, d := range []string{`{"a":1}`, `{"a":2}`} {
		if err := j.Append([]byte(d)); err != nil {
			t.Fatal(err)
		}
	}
	_ = j.Close()
	j, ps := open(t, p)
	defer j.Close()
	if len(ps) != 2 || string(ps[1]) != `{"a":2}` {
		t.Fatalf("got %q", ps)
	}
	if err := j.Append([]byte(`{"a":3}`)); err != nil {
		t.Fatal(err)
	}
}

func TestCorruptionRefusesStart(t *testing.T) {
	good := func(t *testing.T) (string, []byte) {
		p := filepath.Join(t.TempDir(), "j.jsonl")
		j, _ := open(t, p)
		for _, d := range []string{`{"a":1}`, `{"a":2}`, `{"a":3}`} {
			_ = j.Append([]byte(d))
		}
		_ = j.Close()
		b, _ := os.ReadFile(p)
		return p, b
	}
	cases := map[string]func([]byte) []byte{
		"edited payload": func(b []byte) []byte { return []byte(strings.Replace(string(b), `{"a":2}`, `{"a":9}`, 1)) },
		"torn tail":      func(b []byte) []byte { return b[:len(b)-5] },
		"garbage line":   func(b []byte) []byte { return append(b, []byte("not json\n")...) },
		"removed middle": func(b []byte) []byte {
			ls := strings.SplitAfter(string(b), "\n")
			return []byte(ls[0] + ls[2] + ls[3])
		},
		"swapped lines": func(b []byte) []byte {
			ls := strings.SplitAfter(string(b), "\n")
			return []byte(ls[1] + ls[0] + ls[2] + ls[3])
		},
		"unknown field": func(b []byte) []byte { return []byte(strings.Replace(string(b), `"n":1`, `"n":1,"x":0`, 1)) },
	}
	for name, mut := range cases {
		t.Run(name, func(t *testing.T) {
			p, b := good(t)
			if err := os.WriteFile(p, mut(b), 0o600); err != nil {
				t.Fatal(err)
			}
			if j, _, err := Open(p, "t"); err == nil {
				_ = j.Close()
				t.Fatal("corrupted journal accepted")
			}
			// The lock must not leak after a refused open.
			if err := os.WriteFile(p, b, 0o600); err != nil {
				t.Fatal(err)
			}
			j, _ := open(t, p)
			_ = j.Close()
		})
	}
}

func TestLabelBound(t *testing.T) {
	p := filepath.Join(t.TempDir(), "j.jsonl")
	j, _ := open(t, p)
	_ = j.Append([]byte(`1`))
	_ = j.Close()
	if j, _, err := Open(p, "other"); err == nil {
		_ = j.Close()
		t.Fatal("journal of another store accepted")
	}
}

func TestSingleWriterAndModes(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "j.jsonl")
	j, _ := open(t, p)
	if j2, _, err := Open(p, "t"); err == nil {
		_ = j2.Close()
		t.Fatal("second writer accepted")
	}
	_ = j.Close()
	if err := os.Chmod(p, 0o666); err != nil {
		t.Fatal(err)
	}
	if j, _, err := Open(p, "t"); err == nil {
		_ = j.Close()
		t.Fatal("group/world-writable journal accepted")
	}
	_ = os.Chmod(p, 0o600)
	link := filepath.Join(dir, "l.jsonl")
	if err := os.Symlink(p, link); err == nil {
		if j, _, err := Open(link, "t"); err == nil {
			_ = j.Close()
			t.Fatal("symlink accepted")
		}
	}
}

func TestConcurrentAppend(t *testing.T) {
	p := filepath.Join(t.TempDir(), "j.jsonl")
	j, _ := open(t, p)
	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := j.Append([]byte(`{"x":1}`)); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	_ = j.Close()
	j, ps := open(t, p)
	defer j.Close()
	if len(ps) != 50 {
		t.Fatalf("got %d entries", len(ps))
	}
	if err := j.Append([]byte(`not json`)); err == nil {
		t.Fatal("invalid payload accepted")
	}
}
