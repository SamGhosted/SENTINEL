// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package app

import (
	"context"
	"strings"
	"testing"

	"github.com/SamGhosted/SENTINEL/ghost/internal/egress"
	"github.com/SamGhosted/SENTINEL/ghost/internal/engines/webactive"
	"github.com/SamGhosted/SENTINEL/ghost/internal/oob"
	"github.com/SamGhosted/SENTINEL/ghost/internal/orchestrator"
)

// webFactory builds a real webactive engine and keeps the instance so the test
// can plan against the very engine the assembly injected the minter into.
func webFactory(hold *webactive.Engine) (EngineFactory, *webactive.Engine) {
	return func(ctl *egress.Controller) orchestrator.Engine {
		*hold = *webactive.New(webactive.Config{Egress: ctl})
		return hold
	}, hold
}

func interactionObjective() orchestrator.Objective {
	return orchestrator.Objective{
		MandateID: "m-1", RequestedBy: "op", Targets: []string{"192.0.2.1", "192.0.2.2"},
		Params: map[string]string{
			webactive.ParamScheme: "http", webactive.ParamHost: "192.0.2.1",
			webactive.ParamSSRFParam: "/fetch:url",
		},
	}
}

// TestOOBDisabledByDefault: with no collector domain, no registry and the
// engine mints nothing (Plan has no witness to place).
func TestOOBDisabledByDefault(t *testing.T) {
	var eng webactive.Engine
	f, held := webFactory(&eng)
	a, err := New(Config{DataDir: t.TempDir(), Engines: []EngineFactory{f}})
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close(context.Background())
	if a.OOB != nil {
		t.Fatal("no collector domain: the registry must be nil")
	}
	// With no minter injected, interaction-check cannot mint a witness, so Plan
	// fails closed rather than inventing one.
	if _, err := held.Plan(context.Background(), interactionObjective()); err == nil {
		t.Fatal("without a collector, planning interaction-check must fail (no witness)")
	}
}

// TestOOBInjectsMinter: with a collector domain (and no listeners bound), the
// shared registry exists and the engine auto-mints one distinct witness per
// request under that domain — proof the assembly injected the shared minter.
func TestOOBInjectsMinter(t *testing.T) {
	const domain = "oob.inst.example"
	var eng webactive.Engine
	f, held := webFactory(&eng)
	a, err := New(Config{
		DataDir: t.TempDir(),
		Engines: []EngineFactory{f},
		OOB:     OOBConfig{Domain: domain}, // no DNSAddr/HTTPAddr: no port bound
	})
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close(context.Background())
	if a.OOB == nil {
		t.Fatal("a collector domain must create the shared registry")
	}

	reqs, err := held.Plan(context.Background(), interactionObjective())
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, r := range reqs {
		w := r.Params[webactive.ParamOOBWitness]
		if !strings.HasSuffix(w, "."+domain) {
			t.Fatalf("witness %q not under the collector domain", w)
		}
		tok, ok := oob.TokenFromWitness(w)
		if !ok {
			t.Fatalf("witness %q carries no valid token", w)
		}
		if seen[tok] {
			t.Fatalf("witness token %q reused across requests", tok)
		}
		seen[tok] = true
	}
	if len(seen) != 2 {
		t.Fatalf("want two distinct witnesses, got %d", len(seen))
	}
}
