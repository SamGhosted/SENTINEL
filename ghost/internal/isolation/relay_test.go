// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package isolation_test

import (
	"testing"

	"github.com/SamGhosted/SENTINEL/ghost/internal/egress"
	"github.com/SamGhosted/SENTINEL/ghost/internal/engines/remediate"
	"github.com/SamGhosted/SENTINEL/ghost/internal/isolation"
	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
	"github.com/SamGhosted/SENTINEL/ghost/internal/orchestrator"
)

// C12 (found by the laboratory): an isolated engine relays the completion
// of its derived parameters, as it relays its request check. Without the
// relay, a remediate request from the console was never completed in
// production, where every engine is isolated.
func TestIsolatedEngineRelaysCompletion(t *testing.T) {
	f := isolation.Factory(func(*egress.Controller) orchestrator.Engine { return remediate.New(remediate.Config{}) }, nil, isolation.Config{})
	eng := f(nil)
	rc, ok := eng.(orchestrator.RequestCompleter)
	if !ok {
		t.Fatal("the isolated engine does not relay CompleteRequest")
	}
	req := model.ActionRequest{Engine: remediate.Name, Targets: []string{"192.0.2.3/32"}, Justification: "retirer le témoin laissé en préproduction",
		Params: map[string]string{remediate.ParamEndpoint: "/w", remediate.ParamMethod: "DELETE",
			remediate.ParamRollbackMethod: "DELETE", remediate.ParamRollbackEndpoint: "/w"}}
	done := rc.CompleteRequest(req)
	if done.Params[remediate.ParamRollbackPlan] == "" {
		t.Fatal("not completed through the isolation layer")
	}
	if err := eng.(orchestrator.RequestChecker).CheckRequest(done); err != nil {
		t.Fatalf("completed request refused: %v", err)
	}
}
