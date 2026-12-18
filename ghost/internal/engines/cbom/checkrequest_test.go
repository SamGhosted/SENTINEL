// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package cbom

import (
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
	"github.com/SamGhosted/SENTINEL/ghost/internal/orchestrator"
)

// TestCheckRequest: a published inventory needs its chain before the
// decision, not once approved (C10); active inventory needs none.
func TestCheckRequest(t *testing.T) {
	_, pemData := selfSigned(t, "a.test", t0.Add(time.Hour), 0)
	e := New(Config{Clock: fixedClock{t0}})
	var _ orchestrator.RequestChecker = e
	req := model.ActionRequest{Engine: Name, Technique: TechniquePublished, Targets: []string{"a.test"},
		Params: map[string]string{ParamCertificatePEM: pemData}}
	if err := e.CheckRequest(req); err != nil {
		t.Fatalf("published with its chain: %v", err)
	}
	for name, p := range map[string]map[string]string{
		"no chain":  {},
		"bad chain": {ParamCertificatePEM: "not a certificate"},
	} {
		req.Params = p
		if err := e.CheckRequest(req); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	req.Technique, req.Params = TechniqueActive, nil
	if err := e.CheckRequest(req); err != nil {
		t.Fatalf("active needs no chain: %v", err)
	}
	req.Targets = []string{"a.test", "b.test"}
	if err := e.CheckRequest(req); err == nil {
		t.Error("two targets accepted")
	}
}
