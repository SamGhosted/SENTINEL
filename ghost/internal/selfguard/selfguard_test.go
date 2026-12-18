// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package selfguard

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestManifest(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "ghostd")
	os.WriteFile(p, []byte("binary v1"), 0o755)
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	m, err := Build("1.2.0", []string{p}, priv, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(m)
	got, err := Open(raw, pub)
	if err != nil {
		t.Fatal(err)
	}
	if st := Check(got); !st[0].OK {
		t.Fatalf("%+v", st)
	}
	os.WriteFile(p, []byte("binary v1 + implant"), 0o755)
	if st := Check(got); st[0].OK {
		t.Fatal("modified program accepted")
	}
	m.Version = "9.9.9"
	raw, _ = json.Marshal(m)
	if _, err := Open(raw, pub); err == nil {
		t.Fatal("altered manifest accepted")
	}
	other, _, _ := ed25519.GenerateKey(rand.Reader)
	if _, err := Open(raw, other); err == nil {
		t.Fatal("other key accepted")
	}
	if r := Snapshot(dir); r.Goroutines == 0 {
		t.Fatalf("%+v", r)
	}
}
