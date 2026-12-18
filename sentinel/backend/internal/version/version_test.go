// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package version

import "testing"

func TestVersionSet(t *testing.T) {
	if Version == "" {
		t.Fatal("version must not be empty")
	}
}
