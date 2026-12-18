// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package app

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/audit"
	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
)

func newApp(t *testing.T, dir string) *App {
	t.Helper()
	a, err := New(Config{DataDir: dir, KeyPath: filepath.Join(dir, "k", "dev.key")})
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func verifyKeys(t *testing.T, a *App) []audit.Entry {
	t.Helper()
	pemData, err := os.ReadFile(a.PubPath)
	if err != nil {
		t.Fatal(err)
	}
	keys, err := audit.ParsePublicKeysPEM(pemData)
	if err != nil {
		t.Fatal(err)
	}
	var got []audit.Entry
	rep, err := audit.ReadVerified(a.Dir, keys, nil, func(e audit.Entry) error {
		got = append(got, e)
		return nil
	})
	if err != nil {
		t.Fatalf("ledger invalid: %v", err)
	}
	if rep.Entries != uint64(len(got)) || rep.UnanchoredEntries != 0 || rep.Checkpoints == 0 {
		t.Fatalf("unexpected report %+v", rep)
	}
	return got
}

// End to end: Decide -> FileLedger on disk -> verifier.
func TestEndToEnd(t *testing.T) {
	ctx := context.Background()
	a := newApp(t, t.TempDir())
	want := map[string]model.Outcome{}
	for _, req := range DemoRequests(time.Now().UTC()) {
		d, err := a.Decide(ctx, req)
		if err != nil {
			t.Fatalf("%s: %v", req.ID, err)
		}
		want[req.ID] = d.Outcome
	}
	if want["req-allow-scan"] != model.Allow || want["req-allow-passive"] != model.Allow {
		t.Fatalf("expected allows, got %v", want)
	}
	for _, id := range []string{"req-deny-scope", "req-deny-level", "req-deny-mandate"} {
		if want[id] != model.Deny {
			t.Fatalf("%s: outcome %s, want deny", id, want[id])
		}
	}
	if err := a.Close(ctx); err != nil {
		t.Fatal(err)
	}

	entries := verifyKeys(t, a)
	if len(entries) != len(want) {
		t.Fatalf("%d entries, want %d", len(entries), len(want))
	}
	for _, e := range entries {
		if e.Event.Kind != "decision" || e.Event.Actor != "ghost.pdp" {
			t.Fatalf("unexpected event %+v", e.Event)
		}
		if got := model.Outcome(e.Event.Data["outcome"]); got != want[e.Event.RequestID] {
			t.Fatalf("%s journaled %s, decided %s", e.Event.RequestID, got, want[e.Event.RequestID])
		}
	}
}

// The ledger survives a restart with the same key and keeps verifying.
func TestReopenSameKey(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	reqs := DemoRequests(time.Now().UTC())
	for _, req := range reqs[:2] {
		a := newApp(t, dir)
		if _, err := a.Decide(ctx, req); err != nil {
			t.Fatal(err)
		}
		if err := a.Close(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if n := len(verifyKeys(t, newAppClosed(t, dir))); n != 2 {
		t.Fatalf("%d entries, want 2", n)
	}
}

func newAppClosed(t *testing.T, dir string) *App {
	a := newApp(t, dir)
	if err := a.Ledger.Close(); err != nil {
		t.Fatal(err)
	}
	return a
}

// Fail closed: when the ledger cannot write, Decide refuses and errors.
func TestFailClosedWhenLedgerClosed(t *testing.T) {
	ctx := context.Background()
	a := newApp(t, t.TempDir())
	if err := a.Ledger.Close(); err != nil {
		t.Fatal(err)
	}
	d, err := a.Decide(ctx, DemoRequests(time.Now().UTC())[0])
	if err == nil {
		t.Fatal("Decide succeeded with an unwritable ledger")
	}
	if d.Outcome == model.Allow {
		t.Fatal("an allow was returned without a journal entry")
	}
	if len(d.Reasons) == 0 || !strings.HasPrefix(d.Reasons[0], "audit_unavailable") {
		t.Fatalf("reasons %v", d.Reasons)
	}
}

func TestKeyPersistsAndIsPrivate(t *testing.T) {
	path := filepath.Join(t.TempDir(), "dev.key")
	k1, created, err := LoadOrCreateKey(path)
	if err != nil || !created {
		t.Fatalf("create: %v %v", created, err)
	}
	if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", fi.Mode())
	}
	k2, created, err := LoadOrCreateKey(path)
	if err != nil || created || !k1.Equal(k2) {
		t.Fatalf("reload: %v %v", created, err)
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := LoadOrCreateKey(path); err == nil {
		t.Fatal("accepted a world-readable key")
	}
	if k, _, err := LoadOrCreateKey(""); err != nil || len(k) == 0 {
		t.Fatalf("ephemeral: %v", err)
	}
}
