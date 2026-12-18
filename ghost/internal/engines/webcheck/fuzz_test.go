// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package webcheck_test

import (
	"testing"

	"github.com/SamGhosted/SENTINEL/ghost/internal/engines/webcheck"
)

// FuzzFindings feeds arbitrary bytes to the evidence-to-findings adapter
// (the boundary between what an engine wrote and the common representation,
// §13). The only property is that it never panics, whatever the input.
func FuzzFindings(f *testing.F) {
	f.Add([]byte(`{"format":"` + webcheck.ReportFormat + `","complete":true}`))
	f.Add([]byte(`{"format":"` + webcheck.ReportFormat + `","complete":true,"addresses":[]}`))
	f.Add([]byte(""))
	f.Add([]byte("not json"))
	f.Fuzz(func(t *testing.T, raw []byte) {
		_, _ = webcheck.Findings(raw)
	})
}
