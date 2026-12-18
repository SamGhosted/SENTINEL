// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package remediate

import (
	"context"
	"testing"

	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
	"github.com/SamGhosted/SENTINEL/ghost/internal/orchestrator"
	"github.com/SamGhosted/SENTINEL/ghost/internal/orchestrator/paramtest"
)

// TestCheckRequest: the planned request passes the check made before the
// decision; one missing a required parameter, or whose rollback plan text
// was changed after planning, is refused there (C10).
func TestCheckRequest(t *testing.T) {
	e := New(Config{})
	var _ orchestrator.RequestChecker = e
	reqs, err := e.Plan(context.Background(), orchestrator.Objective{MandateID: "m1", RequestedBy: "alice", Targets: []string{"192.0.2.3/32"}, Params: goodParams()})
	if err != nil || len(reqs) != 1 {
		t.Fatal(err, len(reqs))
	}
	if err := e.CheckRequest(reqs[0]); err != nil {
		t.Fatalf("planned request refused: %v", err)
	}
	for _, k := range []string{ParamEndpoint, ParamMethod, ParamRollbackEndpoint, ParamRollbackPlan} {
		r := reqs[0]
		r.Params = clone(reqs[0].Params)
		delete(r.Params, k)
		if err := e.CheckRequest(r); err == nil {
			t.Errorf("without %s: accepted", k)
		}
	}
	r := reqs[0]
	r.Params = clone(reqs[0].Params)
	r.Params[ParamRollbackPlan] += " (edited)"
	if err := e.CheckRequest(r); err == nil {
		t.Error("edited rollback plan accepted")
	}
}

// TestDeclaredParams: what the technique declares is what CheckRequest
// enforces.
func TestDeclaredParams(t *testing.T) {
	paramtest.Declared(t, New(Config{}), TechniqueReversibleConfigChange, "192.0.2.3/32", map[string]string{ParamJustification: "close the exposed option", ParamHost: "192.0.2.3"})
}

// TestCompleteRequest (C12): a request built by hand with the structured
// rollback but no rollback plan text (the console) is completed with the
// text Plan writes, and then passes the check; a text already given is
// never overwritten.
func TestCompleteRequest(t *testing.T) {
	e := New(Config{})
	var _ orchestrator.RequestCompleter = e
	reqs, err := e.Plan(context.Background(), orchestrator.Objective{MandateID: "m1", RequestedBy: "alice", Targets: []string{"192.0.2.3/32"}, Params: goodParams()})
	if err != nil || len(reqs) != 1 {
		t.Fatal(err, len(reqs))
	}
	hand := reqs[0]
	hand.Params = clone(reqs[0].Params)
	delete(hand.Params, ParamRollbackPlan)
	delete(hand.Params, ParamImpact)
	if err := e.CheckRequest(hand); err == nil {
		t.Fatal("a request without rollback plan must be refused before completion")
	}
	done := e.CompleteRequest(hand)
	if done.Params[ParamRollbackPlan] != reqs[0].Params[ParamRollbackPlan] || done.Params[ParamImpact] != reqs[0].Params[ParamImpact] {
		t.Fatalf("completed %q / %q", done.Params[ParamRollbackPlan], done.Params[ParamImpact])
	}
	if err := e.CheckRequest(done); err != nil {
		t.Fatalf("completed request refused: %v", err)
	}
	if _, ok := hand.Params[ParamRollbackPlan]; ok {
		t.Fatal("the caller's request was modified")
	}
	typed := reqs[0]
	typed.Params = clone(reqs[0].Params)
	typed.Params[ParamRollbackPlan] = "typed by hand"
	if got := e.CompleteRequest(typed); got.Params[ParamRollbackPlan] != "typed by hand" {
		t.Fatal("a given rollback plan was overwritten")
	}
	broken := orchestratorlessRequest()
	if got := e.CompleteRequest(broken); got.Params[ParamRollbackPlan] != "" {
		t.Fatal("an incomplete structured rollback must not be completed")
	}
}

func orchestratorlessRequest() model.ActionRequest {
	return model.ActionRequest{Engine: Name, Targets: []string{"192.0.2.3/32"}, Params: map[string]string{ParamJustification: "x"}}
}
