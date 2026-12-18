// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

//go:build windows

package isolation

import (
	"encoding/json"

	"github.com/SamGhosted/SENTINEL/ghost/internal/egress"
	"github.com/SamGhosted/SENTINEL/ghost/internal/orchestrator"
)

// ChildFactory builds, inside an isolated child, the engine named in a
// Registry. There is no isolated child on Windows (the engine runs in the host
// process, see runner_windows.go), so the registry is only used for API parity
// and for the host/child coverage guard test; its factories are not invoked
// here.
type ChildFactory func(options json.RawMessage, dial egress.Opener) (orchestrator.Engine, error)

// Registry lists the engines a child can run, by name.
type Registry map[string]ChildFactory

// MaybeRunChild is a no-op on Windows: there is no re-executed engine child.
// It is kept so the same main() compiles and runs on every platform.
func MaybeRunChild(Registry) {}
