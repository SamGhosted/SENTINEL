// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package isolation

import (
	"context"
	"testing"

	"github.com/SamGhosted/SENTINEL/ghost/internal/egress"
	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
	"github.com/SamGhosted/SENTINEL/ghost/internal/orchestrator"
)

// witnessInner is a minimal engine that records the minter it is given.
type witnessInner struct {
	got func(string, string) (string, error)
}

func (w *witnessInner) Describe() orchestrator.Description {
	return orchestrator.Description{Name: "w"}
}
func (w *witnessInner) Plan(context.Context, orchestrator.Objective) ([]model.ActionRequest, error) {
	return nil, nil
}
func (w *witnessInner) Execute(context.Context, model.ExecutionToken, model.ActionRequest) (orchestrator.Result, error) {
	return orchestrator.Result{}, nil
}
func (w *witnessInner) SetWitnessFunc(f func(mandateID, requestID string) (host string, err error)) {
	w.got = f
}

// TestIsolationForwardsWitnessFunc checks that the host-process wrapper relays
// the minter to the inner engine, so Plan (which runs in the parent) can place
// a witness even when Execute is isolated.
func TestIsolationForwardsWitnessFunc(t *testing.T) {
	inner := &witnessInner{}
	build := Factory(func(*egress.Controller) orchestrator.Engine { return inner }, nil, Config{})
	eng := build(nil)

	s, ok := eng.(interface {
		SetWitnessFunc(func(mandateID, requestID string) (host string, err error))
	})
	if !ok {
		t.Fatal("the isolation wrapper must accept a witness minter")
	}
	s.SetWitnessFunc(func(m, r string) (string, error) { return "tok." + m, nil })

	if inner.got == nil {
		t.Fatal("the minter was not forwarded to the inner engine")
	}
	host, err := inner.got("dom", "req")
	if err != nil || host != "tok.dom" {
		t.Fatalf("forwarded minter misbehaves: host=%q err=%v", host, err)
	}
}
