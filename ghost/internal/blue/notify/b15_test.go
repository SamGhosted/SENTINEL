// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package notify

import (
	"testing"

	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/detect"
)

// B15: every built-in rule carries its own plain-language explanation.
func TestEveryBuiltinRuleExplained(t *testing.T) {
	for _, r := range detect.Builtin() {
		if _, ok := explanations[r.ID]; !ok {
			t.Errorf("%s: no explanation", r.ID)
		}
	}
}
