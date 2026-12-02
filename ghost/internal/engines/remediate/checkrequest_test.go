package remediate

import (
	"context"
	"testing"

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
