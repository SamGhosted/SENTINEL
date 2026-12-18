// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package app

import (
	"context"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
	"github.com/SamGhosted/SENTINEL/ghost/internal/orchestrator"
	"github.com/SamGhosted/SENTINEL/ghost/internal/policy"
)

// Checks of the D17 review: the administrator's durations reach the decision
// point and the approval service as one truth.

type stepClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *stepClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *stepClock) advance(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

// A shortened L3 validity is applied by both the approval service (Status)
// and the decision point (Submit): an approval older than the configured
// duration is refused by both, one younger is accepted by both.
func TestConfiguredApprovalValidityEndToEnd(t *testing.T) {
	clock := &stepClock{t: time.Now().UTC()}
	env := newITEnv(t, func(c *Config) {
		c.Clock = clock
		c.Durations = policy.Durations{ApprovalL3: 10 * time.Minute}
	})
	ctx := context.Background()
	req := itRequest("r-d17", model.L3)
	announce(env.a.Stores, "m1", req.ID, req.Technique, policy.NotifySOC)
	a, err := env.a.Approvals.Approve(ctx, req, "bob", model.Signature{})
	if err != nil {
		t.Fatal(err)
	}
	if got := a.ExpiresAt.Sub(a.ApprovedAt); got != 10*time.Minute {
		t.Fatalf("approval lifetime = %v", got)
	}
	clock.advance(9 * time.Minute)
	if st, err := env.a.Approvals.Status(ctx, req); err != nil || !st.Satisfied {
		t.Fatalf("young approval not satisfied: %+v %v", st, err)
	}
	if d, err := env.a.Engine.Decide(ctx, req); err != nil || d.Outcome != model.Allow {
		t.Fatalf("young approval refused by the decision point: %+v %v", d, err)
	}
	clock.advance(2 * time.Minute)
	if st, err := env.a.Approvals.Status(ctx, req); err != nil || st.Satisfied {
		t.Fatalf("expired approval still satisfied: %+v %v", st, err)
	}
	if out, err := env.a.Submit(ctx, req); err != nil || out.Status != orchestrator.StatusAwaitingApproval {
		t.Fatalf("expired approval released the action: %v %+v", err, out)
	}
	if env.eng.executed.Load() != 0 {
		t.Fatal("engine ran on an expired approval")
	}
}

// Out-of-bounds durations stop the assembly (fail closed), never clamped.
func TestAppRefusesDurationsOutOfBounds(t *testing.T) {
	dir := t.TempDir()
	if _, err := New(Config{DataDir: dir, KeyPath: filepath.Join(dir, "k", "dev.key"), Stores: policy.NewMemStore(), MandateKeys: itKeys{},
		Durations: policy.Durations{ApprovalL3: 24 * time.Hour, ApprovalL4: time.Minute, ApprovalL5: 4 * time.Hour, ProofTTL: policy.MaxProofTTL}}); err != nil {
		t.Fatalf("durations at the ceilings refused: %v", err)
	}
	for _, d := range []policy.Durations{
		{ApprovalL3: 24*time.Hour + time.Nanosecond}, {ApprovalL4: 25 * time.Hour},
		{ApprovalL5: 4*time.Hour + time.Minute}, {ApprovalL5: -time.Minute}, {ProofTTL: policy.MaxProofTTL + 1},
	} {
		dir := t.TempDir()
		_, err := New(Config{DataDir: dir, KeyPath: filepath.Join(dir, "k", "dev.key"),
			Stores: policy.NewMemStore(), MandateKeys: itKeys{}, Durations: d})
		if err == nil {
			t.Errorf("%+v accepted", d)
		}
	}
}
