package webactive

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
	"github.com/SamGhosted/SENTINEL/ghost/internal/orchestrator"
)

func TestDescribeSocleHasNoTechniqueYet(t *testing.T) {
	d := New(Config{}).Describe()
	if d.Name != Name {
		t.Fatalf("name = %q, want %q", d.Name, Name)
	}
	if d.Version != Version {
		t.Fatalf("version = %q, want %q", d.Version, Version)
	}
	if len(d.Techniques) != 0 {
		t.Fatalf("socle must declare no technique, got %d", len(d.Techniques))
	}
	if len(Catalog()) != 0 {
		t.Fatalf("socle catalogue must be empty, got %d", len(Catalog()))
	}
}

func TestPlanRefusals(t *testing.T) {
	e := New(Config{})
	if _, err := e.Plan(context.Background(), orchestrator.Objective{}); err == nil {
		t.Fatal("plan with no target must fail")
	}
	many := make([]string, hardMaxTargets+1)
	for i := range many {
		many[i] = "example.test"
	}
	if _, err := e.Plan(context.Background(), orchestrator.Objective{Targets: many}); err == nil {
		t.Fatal("plan over the target ceiling must fail")
	}
	_, err := e.Plan(context.Background(), orchestrator.Objective{Targets: []string{"example.test"}})
	if !errors.Is(err, ErrNoTechnique) {
		t.Fatalf("socle plan must return ErrNoTechnique, got %v", err)
	}
}

func baseRequest() model.ActionRequest {
	return model.ActionRequest{
		ID: "wa-1", MandateID: "m-1", Engine: Name, Technique: "future-technique",
		RequestedBy: "op", Targets: []string{"example.test"}, Level: model.L3,
		CreatedAt: time.Date(2026, 11, 30, 0, 0, 0, 0, time.UTC),
	}
}

func matchingToken(req model.ActionRequest) model.ExecutionToken {
	return model.ExecutionToken{RequestID: req.ID, RequestDigest: req.Digest()}
}

func TestExecuteGuardrails(t *testing.T) {
	e := New(Config{}) // no egress

	// Wrong engine.
	bad := baseRequest()
	bad.Engine = "other"
	if _, err := e.Execute(context.Background(), matchingToken(bad), bad); err == nil {
		t.Fatal("request for another engine must be refused")
	}

	// Below L3.
	low := baseRequest()
	low.Level = model.L2
	if _, err := e.Execute(context.Background(), matchingToken(low), low); err == nil {
		t.Fatal("level below L3 must be refused")
	}

	// Two targets.
	two := baseRequest()
	two.Targets = []string{"a.test", "b.test"}
	if _, err := e.Execute(context.Background(), matchingToken(two), two); err == nil {
		t.Fatal("more than one target must be refused")
	}

	// Token bound to a different request.
	req := baseRequest()
	other := baseRequest()
	other.ID = "wa-2"
	if _, err := e.Execute(context.Background(), matchingToken(other), req); err == nil {
		t.Fatal("a token that does not match the request must be refused")
	}

	// Matching token but no egress controller.
	_, err := e.Execute(context.Background(), matchingToken(req), req)
	if err == nil || !strings.Contains(err.Error(), "no egress controller") {
		t.Fatalf("missing egress must fail closed, got %v", err)
	}
}
