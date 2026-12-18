// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package webactive

import (
	"context"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
	"github.com/SamGhosted/SENTINEL/ghost/internal/orchestrator"
)

func TestDescribeAndCatalog(t *testing.T) {
	d := New(Config{}).Describe()
	if d.Name != Name || d.Version != Version {
		t.Fatalf("describe name/version = %q/%q", d.Name, d.Version)
	}
	cat := Catalog()
	for _, name := range []string{TechniqueBOLA, TechniqueCORS} {
		info, ok := cat[name]
		if !ok || info.MinLevel != model.L3 || info.FragileSafe || !info.ActiveValidation {
			t.Fatalf("catalogue entry %q = %+v (ok=%v)", name, info, ok)
		}
	}
	// Describe must list exactly what Catalog declares (cross-check invariant).
	if len(d.Techniques) != len(cat) {
		t.Fatalf("describe lists %d techniques, catalogue has %d", len(d.Techniques), len(cat))
	}
	for _, tq := range d.Techniques {
		if _, ok := cat[tq.Name]; !ok || tq.MinLevel != model.L3 {
			t.Fatalf("describe technique %+v not in catalogue or not L3", tq)
		}
	}
}

func objective() orchestrator.Objective {
	return orchestrator.Objective{
		MandateID: "m-1", RequestedBy: "op", Targets: []string{"example.test"},
		Params: map[string]string{
			ParamScheme:       "https",
			ParamObjectPath:   "/api/invoices/1001",
			ParamBaselinePath: "/api/invoices/999999999",
		},
	}
}

func TestPlanCanonicalizesAndRefuses(t *testing.T) {
	e := New(Config{Clock: fixed})

	reqs, err := e.Plan(context.Background(), objective())
	if err != nil {
		t.Fatalf("plan: %v", err)
	}
	if len(reqs) != 1 {
		t.Fatalf("want 1 request, got %d", len(reqs))
	}
	r := reqs[0]
	if r.Engine != Name || r.Technique != TechniqueBOLA || r.Level != model.L3 {
		t.Fatalf("request shape = %+v", r)
	}
	if r.Params[ParamScheme] != "https" || r.Params[ParamRate] == "" {
		t.Fatalf("params not canonicalized: %+v", r.Params)
	}

	// Missing required params.
	o := objective()
	delete(o.Params, ParamObjectPath)
	if _, err := e.Plan(context.Background(), o); err == nil {
		t.Fatal("missing object_path must fail")
	}

	// Object and baseline must differ.
	o = objective()
	o.Params[ParamBaselinePath] = o.Params[ParamObjectPath]
	if _, err := e.Plan(context.Background(), o); err == nil {
		t.Fatal("identical object and baseline must fail")
	}

	// Injection attempt in a path.
	o = objective()
	o.Params[ParamObjectPath] = "/a HTTP/1.1\r\nX: y"
	if _, err := e.Plan(context.Background(), o); err == nil {
		t.Fatal("a path with CRLF must be refused")
	}

	// No target.
	o = objective()
	o.Targets = nil
	if _, err := e.Plan(context.Background(), o); err == nil {
		t.Fatal("no target must fail")
	}
}

var fixed = fixedClock(time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC))

type fixedClock time.Time

func (c fixedClock) Now() time.Time { return time.Time(c) }

func TestExecuteGuardrails(t *testing.T) {
	e := New(Config{Clock: fixed}) // no egress
	req := e.mustPlan(t)

	bad := req
	bad.Engine = "other"
	if _, err := e.Execute(context.Background(), matchingToken(bad), bad); err == nil {
		t.Fatal("request for another engine must be refused")
	}

	low := req
	low.Level = model.L2
	if _, err := e.Execute(context.Background(), matchingToken(low), low); err == nil {
		t.Fatal("level below L3 must be refused")
	}

	two := req
	two.Targets = []string{"a.test", "b.test"}
	if _, err := e.Execute(context.Background(), matchingToken(two), two); err == nil {
		t.Fatal("more than one target must be refused")
	}

	other := req
	other.ID = "wa-other"
	if _, err := e.Execute(context.Background(), matchingToken(other), req); err == nil {
		t.Fatal("a token bound to another request must be refused")
	}

	// Matching token but no egress controller: fail closed.
	if _, err := e.Execute(context.Background(), matchingToken(req), req); err == nil {
		t.Fatal("missing egress must fail closed")
	}
}

// mustPlan returns the single request Plan produces for the standard objective.
func (e *Engine) mustPlan(t *testing.T) model.ActionRequest {
	t.Helper()
	reqs, err := e.Plan(context.Background(), objective())
	if err != nil {
		t.Fatal(err)
	}
	return reqs[0]
}

func matchingToken(req model.ActionRequest) model.ExecutionToken {
	return model.ExecutionToken{RequestID: req.ID, RequestDigest: req.Digest()}
}
