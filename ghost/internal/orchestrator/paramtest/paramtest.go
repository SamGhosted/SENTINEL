// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

// Package paramtest checks, in an engine's tests, that the parameters a
// technique declares (orchestrator.Param) are the ones its CheckRequest
// enforces: a form built from the declaration never sends a request the
// engine refuses once approved (C10).
package paramtest

import (
	"context"
	"testing"

	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
	"github.com/SamGhosted/SENTINEL/ghost/internal/orchestrator"
)

// Engine is what the check needs.
type Engine interface {
	orchestrator.Engine
	orchestrator.RequestChecker
}

// Declared plans technique on target with the declared examples of its
// required parameters (plus base, for what is not a technique parameter,
// such as a justification), and checks that:
//   - the planned request passes CheckRequest;
//   - without any one required parameter (or without every member of a
//     group), it is refused;
//   - one member of a group is enough.
func Declared(t *testing.T, e Engine, technique, target string, base map[string]string) {
	t.Helper()
	var tech *orchestrator.Technique
	for _, x := range e.Describe().Techniques {
		if x.Name == technique {
			tech = &x
		}
	}
	if tech == nil {
		t.Fatalf("technique %q not described", technique)
	}
	params := map[string]string{}
	for k, v := range base {
		params[k] = v
	}
	groups := map[string][]string{}
	for _, p := range tech.Params {
		if p.Required && p.Example == "" {
			t.Errorf("%s: required parameter without an example", p.Name)
		}
		if p.Required {
			params[p.Name] = p.Example
			if p.Group != "" {
				groups[p.Group] = append(groups[p.Group], p.Name)
			}
		}
	}
	plan := func(p map[string]string) (model.ActionRequest, error) {
		reqs, err := e.Plan(context.Background(), orchestrator.Objective{
			MandateID: "m1", RequestedBy: "alice", Targets: []string{target}, Params: p,
		})
		if err != nil {
			return model.ActionRequest{}, err
		}
		if len(reqs) != 1 {
			t.Fatalf("planned %d requests", len(reqs))
		}
		return reqs[0], nil
	}
	req, err := plan(params)
	if err != nil {
		t.Fatalf("plan with the declared examples: %v", err)
	}
	if err := e.CheckRequest(req); err != nil {
		t.Fatalf("planned request with the declared examples refused: %v", err)
	}
	without := func(names ...string) model.ActionRequest {
		r := req
		r.Params = map[string]string{}
		for k, v := range req.Params {
			r.Params[k] = v
		}
		for _, n := range names {
			delete(r.Params, n)
		}
		return r
	}
	for _, p := range tech.Params {
		if p.Required && p.Group == "" {
			if err := e.CheckRequest(without(p.Name)); err == nil {
				t.Errorf("declared required, accepted without: %s", p.Name)
			}
		}
	}
	for g, names := range groups {
		if err := e.CheckRequest(without(names...)); err == nil {
			t.Errorf("group %s: accepted without any of %v", g, names)
		}
		for i := range names {
			others := append(append([]string(nil), names[:i]...), names[i+1:]...)
			if err := e.CheckRequest(without(others...)); err != nil {
				t.Errorf("group %s: %s alone refused: %v", g, names[i], err)
			}
		}
	}
	// A parameter not declared required must not be needed.
	for _, p := range tech.Params {
		if !p.Required {
			if err := e.CheckRequest(without(p.Name)); err != nil {
				t.Errorf("not declared required, refused without: %s: %v", p.Name, err)
			}
		}
	}
}
