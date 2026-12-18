// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package autorun_test

import (
	"context"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/autorun"
	"github.com/SamGhosted/SENTINEL/ghost/internal/engines/active"
	"github.com/SamGhosted/SENTINEL/ghost/internal/engines/webcheck"
	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
)

// TestPrepareApproveResume: the L3 requests are planned up front, approved
// out of band, then a single run executes them as saved; nothing is ever
// approved by autorun itself (lab correction C24).
func TestPrepareApproveResume(t *testing.T) {
	lab := startLab(t)
	h := newHarness(t, options{mandateLevel: model.L3, campaign: []string{active.TechniqueExposedResource, webcheck.TechniqueWebExposure}})
	obj := objective(lab, model.L3, active.TechniqueExposedResource, webcheck.TechniqueWebExposure)
	ctx := context.Background()

	r := h.runner(t, false)
	reqs, err := r.Prepare(ctx, obj)
	if err != nil || len(reqs) != 2 {
		t.Fatalf("prepare: %d requests, %v", len(reqs), err)
	}
	// Without the approvals, the run halts at the first L3 step.
	res, err := r.Run(ctx, obj)
	if err != nil || res.Halted == nil || res.Halted.Engine != active.Name {
		t.Fatalf("unapproved run: %+v %v", res.Halted, err)
	}
	// Approved out of band, with the saved requests (planned at another time).
	saved := map[string]model.ActionRequest{}
	for _, q := range reqs {
		q.CreatedAt = q.CreatedAt.Add(-time.Minute) // the date they were saved
		if _, err := h.app.Approvals.Approve(ctx, q, approver, model.Signature{}); err != nil {
			t.Fatal(err)
		}
		saved[q.ID] = q
	}
	resumed, err := autorun.New(autorun.Config{Guard: h.app, Engines: h.engines, Clock: h.clk, Resume: saved})
	if err != nil {
		t.Fatal(err)
	}
	obj.RunID = "t1" // same plan as the saved requests
	res, err = resumed.Run(ctx, obj)
	if err != nil || res.Halted != nil {
		t.Fatalf("resumed run halted: %+v %v", res.Halted, err)
	}
	if stepStatus(res, active.Name) != autorun.StatusExecuted || stepStatus(res, webcheck.Name) != autorun.StatusExecuted {
		t.Fatalf("steps: %+v", res.Steps)
	}
}
