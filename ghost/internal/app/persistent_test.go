// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package app

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
	"github.com/SamGhosted/SENTINEL/ghost/internal/policy"
)

func newPersistent(t *testing.T, dir string) (*App, error) {
	t.Helper()
	return New(Config{DataDir: dir, StateDir: filepath.Join(dir, StateSubdir), KeyPath: filepath.Join(dir, "k", "dev.key")})
}

func TestPersistentStateSurvivesRestart(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	a, err := newPersistent(t, dir)
	if err != nil {
		t.Fatal(err)
	}
	var req model.ActionRequest
	for _, r := range DemoRequests(time.Now().UTC()) {
		if r.ID == "req-allow-scan" {
			req = r
		}
	}
	d, err := a.Decide(ctx, req)
	if err != nil || d.Outcome != model.Allow {
		t.Fatalf("decide: %v %v", d.Outcome, err)
	}
	if _, err := a.IssueToken(ctx, req, d); err != nil {
		t.Fatal(err)
	}
	if err := a.ApprovalData.Engage(ctx, "org1"); err != nil {
		t.Fatal(err)
	}
	if err := a.Close(ctx); err != nil {
		t.Fatal(err)
	}

	a, err = newPersistent(t, dir)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close(ctx)
	d, err = a.Decide(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.IssueToken(ctx, req, d); err == nil || !errors.Is(err, policy.ErrAlreadyIssued) {
		t.Fatalf("token replayed after restart: %v", err)
	}
	if on, _ := a.ApprovalData.Engaged(ctx, "org1"); !on {
		t.Fatal("kill switch lost")
	}
}

func TestCorruptStateRefusesStart(t *testing.T) {
	ctx := context.Background()
	for _, name := range []string{ApprovalsFile, IssuanceFile} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			a, err := newPersistent(t, dir)
			if err != nil {
				t.Fatal(err)
			}
			_ = a.ApprovalData.RecordStart(ctx, [32]byte{1})
			_ = a.Stores // issuance written below through the engine path in the other test
			_ = a.Close(ctx)
			p := filepath.Join(dir, StateSubdir, name)
			if err := os.WriteFile(p, []byte(strings.Repeat("x", 10)+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			if a, err := newPersistent(t, dir); err == nil {
				_ = a.Close(ctx)
				t.Fatal("start accepted with a corrupted journal")
			}
			// The failed start released everything: fixing the file works.
			if err := os.Remove(p); err != nil {
				t.Fatal(err)
			}
			a, err = newPersistent(t, dir)
			if err != nil {
				t.Fatalf("restart after repair: %v", err)
			}
			_ = a.Close(ctx)
		})
	}
}
