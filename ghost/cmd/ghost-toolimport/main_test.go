// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/SamGhosted/SENTINEL/ghost/internal/finding"
)

func TestImportJournaledAndScoped(t *testing.T) {
	dir := t.TempDir()
	out := filepath.Join(dir, "set.json")
	var so, se bytes.Buffer
	code := run(context.Background(), []string{"-tool", "zap", "-in", "../../internal/toolimport/testdata/zap.json",
		"-mandate", "MND-1", "-operator", "auditeur", "-hosts", "app.example.org", "-observed-at", "2026-11-20T10:00:00Z",
		"-data", dir, "-out", out}, &so, &se)
	if code != 0 {
		t.Fatalf("code %d: %s", code, se.String())
	}
	raw, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	set, err := finding.ParseSet(raw)
	if err != nil || len(set.Findings) != 1 {
		t.Fatalf("%v %d", err, len(set.Findings))
	}
	if !strings.Contains(se.String(), "1 hors périmètre") {
		t.Error(se.String())
	}
	if ents, _ := os.ReadDir(filepath.Join(dir, ledgerDir)); len(ents) == 0 {
		t.Error("nothing journaled")
	}
}

func TestRefusedWithoutMandateOrScope(t *testing.T) {
	for _, a := range [][]string{
		{"-tool", "zap", "-in", "x", "-operator", "o", "-hosts", "h"},
		{"-tool", "zap", "-in", "x", "-mandate", "m", "-operator", "o"},
	} {
		var so, se bytes.Buffer
		if run(context.Background(), append(a, "-data", t.TempDir()), &so, &se) == 0 {
			t.Errorf("accepted %v", a)
		}
	}
}
