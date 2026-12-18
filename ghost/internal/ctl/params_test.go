// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package ctl

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

// TestEnginesDeclareParamsAndPorts: the engine list tells the console which
// parameters each technique needs and whether it has default ports (C10).
func TestEnginesDeclareParamsAndPorts(t *testing.T) {
	r := newRig(t)
	s := r.start()
	defer r.stop(s)
	raw, err := r.op(s, OpEngines, "alice", nil)
	if err != nil {
		t.Fatal(err)
	}
	var engines []EngineJSON
	if err := json.Unmarshal(raw, &engines); err != nil {
		t.Fatal(err)
	}
	find := func(engine, technique string) *TechniqueJSON {
		for _, e := range engines {
			for i, x := range e.Techniques {
				if e.Name == engine && x.Name == technique {
					return &e.Techniques[i]
				}
			}
		}
		t.Fatalf("%s/%s not listed", engine, technique)
		return nil
	}
	active := find("active", "exposed-resource-check")
	if len(active.DefaultPorts) != 0 {
		t.Errorf("active: default ports %v", active.DefaultPorts)
	}
	paths := false
	for _, p := range active.Params {
		paths = paths || (p.Name == "paths" && p.Required && p.Example != "")
	}
	if !paths {
		t.Errorf("active: paths not declared required: %+v", active.Params)
	}
	if fp := find("fingerprint", "service-fingerprint"); len(fp.DefaultPorts) == 0 {
		t.Error("fingerprint: no default ports listed")
	}
}

// TestSubmitWithoutRequiredParamsRefused: ghostd refuses, at submission,
// a request missing what its engine needs, whatever sent it; no approval is
// opened for it (C10: "active: paths is required" used to appear only once
// approved).
func TestSubmitWithoutRequiredParamsRefused(t *testing.T) {
	r := newRig(t)
	v1 := r.signed(1, []string{"a-dom"}, r.clock.Now().Add(24*time.Hour))
	s := r.start()
	defer r.stop(s)
	if _, err := r.op(s, OpMandatePublish, "officer", v1); err != nil {
		t.Fatal(err)
	}
	req := RequestJSON{
		Mandate: "m-1", Engine: "active", Technique: "exposed-resource-check", Targets: []string{"app.acme.example"},
		Params: map[string]string{"campaign": "c-1", "rate_rps": "1", "ports": "443"}, Level: 3, Justification: "confirm private paths",
	}
	raw, err := r.op(s, OpSubmit, "alice", req)
	if err == nil || !strings.Contains(err.Error(), "invalid request parameters") || !strings.Contains(err.Error(), "paths is required") {
		t.Fatalf("err = %v", err)
	}
	var res SubmitResult
	_ = json.Unmarshal(raw, &res)
	if res.Status == "awaiting_approval" || res.Approval != nil {
		t.Fatalf("approval opened for an incomplete request: %+v", res)
	}
}
