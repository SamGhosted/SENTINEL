// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package investigate

import (
	"context"
	"testing"

	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
	"github.com/SamGhosted/SENTINEL/ghost/internal/orchestrator"
	"github.com/SamGhosted/SENTINEL/ghost/internal/orchestrator/paramtest"
)

// TestCheckRequest: a planned request passes the check made before the
// decision; the same request without what Execute needs is refused there,
// instead of after its approval (C10).
func TestCheckRequest(t *testing.T) {
	e := New(Config{})
	var _ orchestrator.RequestChecker = e
	reqs, err := e.Plan(context.Background(), orchestrator.Objective{
		MandateID: "m1", RequestedBy: "alice", Targets: []string{"example.org"},
		Params: map[string]string{ParamPaths: "/a", ParamSignatures: "aws-secret=AKIAEXAMPLEMARKER"},
	})
	if err != nil || len(reqs) != 1 {
		t.Fatal(err, len(reqs))
	}
	if err := e.CheckRequest(reqs[0]); err != nil {
		t.Fatalf("planned request refused: %v", err)
	}
	for name, mutate := range map[string]func(*model.ActionRequest){
		"no paths":      func(r *model.ActionRequest) { delete(r.Params, ParamPaths) },
		"no signatures": func(r *model.ActionRequest) { delete(r.Params, ParamSignatures) },
		"two targets":   func(r *model.ActionRequest) { r.Targets = append(r.Targets, "other.example") },
		"bad scheme":    func(r *model.ActionRequest) { r.Params["scheme"] = "gopher" },
	} {
		r := reqs[0]
		r.Params = map[string]string{}
		for k, v := range reqs[0].Params {
			r.Params[k] = v
		}
		r.Targets = append([]string(nil), reqs[0].Targets...)
		mutate(&r)
		if err := e.CheckRequest(r); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// TestDeclaredParams: what the technique declares is what CheckRequest
// enforces.
func TestDeclaredParams(t *testing.T) {
	paramtest.Declared(t, New(Config{}), TechniqueResourceCharacterization, "example.org", nil)
}
