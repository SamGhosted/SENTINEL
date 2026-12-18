// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package persist

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAppendBatch(t *testing.T) {
	p := filepath.Join(t.TempDir(), "j.jsonl")
	j, _, err := Open(p, "t")
	if err != nil {
		t.Fatal(err)
	}
	if err := j.Append([]byte(`{"a":1}`)); err != nil {
		t.Fatal(err)
	}
	if err := j.AppendBatch([][]byte{[]byte(`{"b":2}`), []byte(`"c"`), []byte(`[3]`)}); err != nil {
		t.Fatal(err)
	}
	if err := j.AppendBatch(nil); err != nil {
		t.Fatal(err)
	}
	n, head := j.Head()
	size := j.Size()
	_ = j.Close()
	ps, n2, head2, err := ReadVerified(p, "t")
	if err != nil || len(ps) != 4 || n2 != 4 || n != 4 || head2 != head || string(ps[2]) != `"c"` {
		t.Fatalf("%q %d %v", ps, n2, err)
	}
	if fi, _ := os.Stat(p); fi.Size() != size {
		t.Fatal("size")
	}
	// The label is bound into the chain.
	if _, _, _, err := ReadVerified(p, "other"); err == nil {
		t.Fatal("verified with another label")
	}
	j, ps, err = Open(p, "t")
	if err != nil || len(ps) != 4 {
		t.Fatal(err)
	}
	defer j.Close()
}

func TestAppendBatchIsAllOrNothing(t *testing.T) {
	p := filepath.Join(t.TempDir(), "j.jsonl")
	j, _, err := Open(p, "t")
	if err != nil {
		t.Fatal(err)
	}
	if err := j.AppendBatch([][]byte{[]byte(`{"ok":1}`), []byte(`not json`)}); err == nil {
		t.Fatal("invalid payload accepted")
	}
	if n, _ := j.Head(); n != 0 {
		t.Fatal("partial batch recorded")
	}
	boom := errors.New("disk full")
	j.sync = func() error { return boom }
	if err := j.AppendBatch([][]byte{[]byte(`1`), []byte(`2`)}); !errors.Is(err, boom) {
		t.Fatal(err)
	}
	if err := j.AppendBatch([][]byte{[]byte(`3`)}); err == nil || !strings.Contains(err.Error(), "unusable") {
		t.Fatal("journal not poisoned")
	}
	_ = j.Close()
	if ps, n, _, err := ReadVerified(p, "t"); err != nil || n != 0 || len(ps) != 0 {
		t.Fatalf("failed batch came back: %d %v", n, err)
	}
}

func TestReadVerifiedRefusesTampering(t *testing.T) {
	p := filepath.Join(t.TempDir(), "j.jsonl")
	j, _, _ := Open(p, "t")
	_ = j.AppendBatch([][]byte{[]byte(`{"v":1}`), []byte(`{"v":2}`)})
	_ = j.Close()
	b, _ := os.ReadFile(p)
	if err := os.WriteFile(p, []byte(strings.Replace(string(b), `"v":2`, `"v":3`, 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := ReadVerified(p, "t"); err == nil {
		t.Fatal("tampered file verified")
	}
	if _, _, _, err := ReadVerified(filepath.Join(t.TempDir(), "missing"), "t"); err == nil {
		t.Fatal("missing file verified")
	}
}
