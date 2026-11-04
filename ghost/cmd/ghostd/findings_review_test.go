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
