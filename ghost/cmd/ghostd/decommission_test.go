// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestDecommission(t *testing.T) {
	data := filepath.Join(t.TempDir(), "data")
	var out, errb bytes.Buffer
	if code := run([]string{"-data", data, "-anchors", filepath.Join(t.TempDir(), "a.jsonl")}, &out, &errb); code != 0 {
		t.Fatalf("demo: %d %s", code, errb.String())
	}
	if err := os.WriteFile(filepath.Join(data, "vault.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 9, 0, 0, 0, 0, time.UTC)

	// Dry run: archive only, secrets kept, no marker in the data dir.
	dry := filepath.Join(t.TempDir(), "dry")
	rec, err := decommission(data, "acme", "", dry, 30, now)
	if err != nil || len(rec.Removed) != 0 || len(rec.Archive) == 0 {
		t.Fatalf("dry: %v %+v", err, rec)
	}
	if _, err := os.Stat(filepath.Join(data, "dev-signing.key")); err != nil {
		t.Fatal("dry run removed a key")
	}
	if _, ok := rec.Archive["dev-signing.key"]; ok {
		t.Fatal("private key archived")
	}

	// Wrong confirmation behaves as dry run; right one removes secrets only.
	arc := filepath.Join(t.TempDir(), "arc")
	rec, err = decommission(data, "acme", "acme", arc, 30, now)
	if err != nil || len(rec.Removed) < 2 {
		t.Fatalf("real: %v %+v", err, rec)
	}
	for _, f := range []string{"dev-signing.key", "vault.json"} {
		if _, err := os.Stat(filepath.Join(data, f)); !os.IsNotExist(err) {
			t.Errorf("%s still present", f)
		}
	}
	if _, err := os.Stat(filepath.Join(data, "ledger-pub.pem")); err != nil {
		t.Error("public key removed")
	}
	if _, err := os.Stat(filepath.Join(arc, "ledger-pub.pem")); err != nil {
		t.Error("public key not archived")
	}
	if !rec.RetainUntil.Equal(now.AddDate(0, 0, 30)) {
		t.Error("retention")
	}
	if _, err := decommission(data, "acme", "acme", filepath.Join(t.TempDir(), "x"), 30, now); err == nil {
		t.Error("second decommission accepted")
	}
}

func TestDecommissionTamperedLedger(t *testing.T) {
	data := filepath.Join(t.TempDir(), "data")
	var out, errb bytes.Buffer
	if code := run([]string{"-data", data, "-anchors", filepath.Join(t.TempDir(), "a.jsonl")}, &out, &errb); code != 0 {
		t.Fatal(errb.String())
	}
	if err := os.WriteFile(filepath.Join(data, "ledger-pub.pem"), []byte("bad"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := decommission(data, "acme", "acme", filepath.Join(t.TempDir(), "o"), 30, time.Now()); err == nil {
		t.Fatal("decommission without valid ledger")
	}
	if _, err := os.Stat(filepath.Join(data, "dev-signing.key")); err != nil {
		t.Fatal("key removed despite failed verification")
	}
}
