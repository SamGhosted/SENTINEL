// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package main

import (
	"bytes"
	"context"
	"strings"
	"testing"
)

// FQ-R7: "findings diff" has no standard input to read; "-" crashed on a
// nil reader instead of being refused.
func TestFindingsDiffRefusesStandardInput(t *testing.T) {
	var out, errb bytes.Buffer
	code := runCtx(context.Background(), []string{"findings", "diff", "-before", "-", "-after", "-"}, strings.NewReader(""), &out, &errb)
	if code == exitOK || !strings.Contains(errb.String(), "file") {
		t.Fatalf("code %d, %q", code, errb.String())
	}
}
