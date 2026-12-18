// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package console

import "testing"

func TestEveryActionHasABrief(t *testing.T) {
	for _, a := range Actions {
		if a.Brief == nil || a.Brief.Effect == "" || a.Brief.Risk == "" || a.Brief.Expect == "" {
			t.Errorf("action %s has no complete brief", a.ID)
		}
	}
}
