// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package orchestrator

import (
	"context"
	"fmt"
	"sync/atomic"

	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
)

// EchoEngine is a dummy engine for tests: it performs no network access and
// "executes" by echoing the request and token back as evidence.
type EchoEngine struct {
	Name string
	// Level is the level declared for the "echo" technique (L1 if unset).
	Level model.Level
	// Fail makes Execute return this error.
	Fail error

	// Executed counts Execute calls. Tests use it to assert that nothing ran.
	Executed atomic.Int64
}

// EchoTechnique is the only technique of EchoEngine.
const EchoTechnique = "echo"

func (e *EchoEngine) level() model.Level {
	if e.Level.Valid() {
		return e.Level
	}
	return model.L1
}

func (e *EchoEngine) Describe() Description {
	return Description{
		Name: e.Name, Version: "test",
		Techniques: []Technique{{Name: EchoTechnique, MinLevel: e.level(), Impact: "none"}},
	}
}

func (e *EchoEngine) Plan(_ context.Context, obj Objective) ([]model.ActionRequest, error) {
	return []model.ActionRequest{{
		MandateID: obj.MandateID, Engine: e.Name, Technique: EchoTechnique,
		RequestedBy: obj.RequestedBy, Targets: obj.Targets, Params: obj.Params,
		Level: e.level(),
	}}, nil
}

func (e *EchoEngine) Execute(_ context.Context, tok model.ExecutionToken, req model.ActionRequest) (Result, error) {
	e.Executed.Add(1)
	if e.Fail != nil {
		return Result{}, e.Fail
	}
	return Result{
		Summary:  "echo",
		Evidence: []byte(fmt.Sprintf("%s %v %v", req.ID, tok.Addresses, req.Targets)),
	}, nil
}
