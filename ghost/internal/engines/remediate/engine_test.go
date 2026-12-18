// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package remediate

import (
	"context"
	"strings"
	"testing"

	"github.com/SamGhosted/SENTINEL/ghost/internal/egress"
	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
	"github.com/SamGhosted/SENTINEL/ghost/internal/orchestrator"
)

func goodParams() map[string]string {
	return map[string]string{
		ParamEndpoint: "/cfg", ParamMethod: "put", ParamChangeBody: `{"a":2}`,
		ParamRollbackMethod: "PUT", ParamRollbackEndpoint: "/cfg", ParamRollbackBody: `{"a":1}`,
		ParamVerifyPath: "/cfg", ParamJustification: "close the exposed option", ParamScheme: "http", ParamHost: "192.0.2.3",
	}
}

func clone(m map[string]string) map[string]string {
	o := map[string]string{}
	for k, v := range m {
		o[k] = v
	}
	return o
}

func TestParseSpecRejects(t *testing.T) {
	long := strings.Repeat("x", maxBodyBytes+1)
	cases := map[string]func(p map[string]string){
		"no rollback method":          func(p map[string]string) { delete(p, ParamRollbackMethod) },
		"no rollback endpoint":        func(p map[string]string) { delete(p, ParamRollbackEndpoint) },
		"no rollback body":            func(p map[string]string) { delete(p, ParamRollbackBody) },
		"rollback method not allowed": func(p map[string]string) { p[ParamRollbackMethod] = "GET" },
		"rollback endpoint injection": func(p map[string]string) { p[ParamRollbackEndpoint] = "/a\r\nHost: evil" },
		"method GET":                  func(p map[string]string) { p[ParamMethod] = "GET" },
		"method custom":               func(p map[string]string) { p[ParamMethod] = "TRACE" },
		"method injection":            func(p map[string]string) { p[ParamMethod] = "PUT / HTTP/1.1\r\nX:" },
		"no method":                   func(p map[string]string) { delete(p, ParamMethod) },
		"no endpoint":                 func(p map[string]string) { delete(p, ParamEndpoint) },
		"endpoint injection":          func(p map[string]string) { p[ParamEndpoint] = "/a b" },
		"endpoint dotdot":             func(p map[string]string) { p[ParamEndpoint] = "/a/../b" },
		"verify injection":            func(p map[string]string) { p[ParamVerifyPath] = "/v\r\n" },
		"no change body":              func(p map[string]string) { delete(p, ParamChangeBody) },
		"body too large":              func(p map[string]string) { p[ParamChangeBody] = long },
		"body NUL":                    func(p map[string]string) { p[ParamChangeBody] = "a\x00b" },
		"DELETE with body":            func(p map[string]string) { p[ParamMethod] = "DELETE" },
		"content-type CRLF":           func(p map[string]string) { p[ParamContentType] = "text/plain\r\nX: y" },
		"no justification":            func(p map[string]string) { delete(p, ParamJustification) },
		"blank justification":         func(p map[string]string) { p[ParamJustification] = "   " },
		"justification control char":  func(p map[string]string) { p[ParamJustification] = "a\nb" },
	}
	for name, mut := range cases {
		p := goodParams()
		mut(p)
		if _, err := parseSpec(p, p[ParamJustification]); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// DELETE without a body is valid, for the change and for the rollback.
	p := goodParams()
	p[ParamMethod], p[ParamChangeBody] = "DELETE", ""
	p[ParamRollbackMethod], p[ParamRollbackBody] = "delete", ""
	sp, err := parseSpec(p, p[ParamJustification])
	if err != nil || sp.method != "DELETE" || sp.rbMethod != "DELETE" {
		t.Fatalf("DELETE: %+v %v", sp, err)
	}
	for _, m := range []string{"PUT", "PATCH", "POST", "DELETE"} {
		if _, err := normalizeMethod("m", m); err != nil {
			t.Errorf("%s refused", m)
		}
	}
}

func TestPlanCanonicalises(t *testing.T) {
	e := New(Config{})
	reqs, err := e.Plan(context.Background(), orchestrator.Objective{MandateID: "m1", RequestedBy: "alice", Targets: []string{"192.0.2.3/32"}, Params: goodParams()})
	if err != nil || len(reqs) != 1 {
		t.Fatalf("%v %d", err, len(reqs))
	}
	r := reqs[0]
	if r.Level != model.L5 || r.Technique != TechniqueReversibleConfigChange || r.Justification != "close the exposed option" {
		t.Fatalf("request: %+v", r)
	}
	if r.Params[ParamMethod] != "PUT" || r.Params[ParamContentType] != defaultContentType ||
		r.Params[ParamRollbackPlan] != `PUT /cfg with body: {"a":1}` || !strings.Contains(r.Params[ParamImpact], "MODIFIES") {
		t.Fatalf("params: %v", r.Params)
	}
	// The rollback plan is part of the digest: changing it changes the digest.
	d1, _ := r.CheckedDigest()
	r2 := r
	r2.Params = clone(r.Params)
	r2.Params[ParamRollbackBody] = `{"a":9}`
	d2, _ := r2.CheckedDigest()
	if d1 == d2 {
		t.Fatal("rollback body is not in the digest")
	}
	// Plan refuses what Execute would.
	bad := goodParams()
	delete(bad, ParamRollbackEndpoint)
	if _, err := e.Plan(context.Background(), orchestrator.Objective{Targets: []string{"x"}, Params: bad}); err == nil {
		t.Fatal("Plan accepted a request without rollback plan")
	}
}

type noOpener struct{ t *testing.T }

func (o noOpener) OpenDialer(context.Context, model.ExecutionToken) (egress.Dialer, error) {
	o.t.Error("egress opened for a request that must be refused")
	return nil, nil
}

func tokenFor(r model.ActionRequest) model.ExecutionToken {
	d, _ := r.CheckedDigest()
	return model.ExecutionToken{RequestID: r.ID, RequestDigest: d, Addresses: []string{"192.0.2.3/32"}, Ports: []int{80}, Protocols: []string{"tcp"}, MaxRate: 10}
}

func TestExecuteRefusals(t *testing.T) {
	e := New(Config{Egress: noOpener{t}})
	plan := func() model.ActionRequest {
		rs, err := e.Plan(context.Background(), orchestrator.Objective{MandateID: "m1", RequestedBy: "alice", Targets: []string{"192.0.2.3/32"}, Params: goodParams()})
		if err != nil {
			t.Fatal(err)
		}
		return rs[0]
	}
	run := func(name string, mut func(r *model.ActionRequest, tok *model.ExecutionToken), eng *Engine) {
		t.Helper()
		r := plan()
		r.Params = clone(r.Params)
		tok := tokenFor(r)
		mut(&r, &tok)
		if _, err := eng.Execute(context.Background(), tok, r); err == nil {
			t.Errorf("%s: executed", name)
		}
	}
	// Mutations that keep the token valid for the mutated request (re-digest).
	redigest := func(mut func(r *model.ActionRequest)) func(*model.ActionRequest, *model.ExecutionToken) {
		return func(r *model.ActionRequest, tok *model.ExecutionToken) {
			mut(r)
			*tok = tokenFor(*r)
		}
	}
	run("no rollback plan", redigest(func(r *model.ActionRequest) { delete(r.Params, ParamRollbackEndpoint) }), e)
	run("no justification", redigest(func(r *model.ActionRequest) { r.Justification = "" }), e)
	run("method GET", redigest(func(r *model.ActionRequest) { r.Params[ParamMethod] = "GET" }), e)
	run("bad endpoint", redigest(func(r *model.ActionRequest) { r.Params[ParamEndpoint] = "/x\r\ny" }), e)
	run("bad host", redigest(func(r *model.ActionRequest) { r.Params[ParamHost] = "evil\r\nhost" }), e)
	run("level L4", redigest(func(r *model.ActionRequest) { r.Level = model.L4 }), e)
	run("rollback_plan text altered", redigest(func(r *model.ActionRequest) { r.Params[ParamRollbackPlan] = "nothing to see" }), e)
	run("token for another digest", func(r *model.ActionRequest, tok *model.ExecutionToken) { r.Params[ParamChangeBody] = `{"a":3}` }, e)
	run("token other request id", func(r *model.ActionRequest, tok *model.ExecutionToken) { tok.RequestID = "other" }, e)
	run("no tcp", func(r *model.ActionRequest, tok *model.ExecutionToken) { tok.Protocols = []string{"udp"} }, e)
	run("two ports", func(r *model.ActionRequest, tok *model.ExecutionToken) { tok.Ports = []int{80, 81} }, e)
	run("two addresses", func(r *model.ActionRequest, tok *model.ExecutionToken) {
		tok.Addresses = []string{"192.0.2.3", "192.0.2.4"}
	}, e)
	run("no egress", func(r *model.ActionRequest, tok *model.ExecutionToken) {}, New(Config{}))
}

func TestFindingsRejectsJunk(t *testing.T) {
	if _, err := Findings(nil); err == nil {
		t.Fatal("accepted empty evidence")
	}
	if _, err := Findings(make([]byte, maxEvidence+1)); err == nil {
		t.Fatal("accepted oversized evidence")
	}
	if _, err := Findings([]byte(`{"format":"ghost.investigate.v1"}`)); err == nil {
		t.Fatal("accepted a foreign report format")
	}
	if _, err := Findings([]byte(`{"format":"ghost.remediate.v1","unknown":1}`)); err == nil {
		t.Fatal("accepted a report with unknown fields")
	}
}

func TestCatalog(t *testing.T) {
	c := Catalog()[TechniqueReversibleConfigChange]
	if c.MinLevel != model.L5 || c.FragileSafe {
		t.Fatalf("catalog: %+v", c)
	}
}
