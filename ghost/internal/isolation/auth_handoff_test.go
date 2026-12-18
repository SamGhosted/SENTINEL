// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

//go:build unix

package isolation_test

import (
	"strings"
	"testing"

	"github.com/SamGhosted/SENTINEL/ghost/internal/isolation"
	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
)

// TestAuthHeaderCrossesToIsolatedChild proves the authenticated-technique
// handoff: a credential resolved in the parent reaches the engine running in
// the isolated child process, applied there, without being part of the
// journaled request. The resolver stands for the credential broker.
func TestAuthHeaderCrossesToIsolatedChild(t *testing.T) {
	const headerName, headerValue = "Authorization", "Bearer witness-token-value"

	resolver := func(req model.ActionRequest) (string, string, bool) {
		// A real resolver checks the broker's scope for this request; here we
		// resolve only for the probe's "auth" run.
		if req.Params["mode"] == "auth" {
			return headerName, headerValue, true
		}
		return "", "", false
	}

	e := newEnv(t, isolation.Config{}, resolver)

	out, err := e.probe("auth", testHost+"/32", nil)
	if err != nil {
		t.Fatal(err)
	}
	rep := e.report(out)
	if rep.Auth != headerName+": "+headerValue {
		t.Fatalf("the credential did not cross to the child: got %q", rep.Auth)
	}

	// The credential must not appear in the journal (ledger() closes the app).
	for _, entry := range e.ledger() {
		for k, v := range entry.Event.Data {
			if strings.Contains(v, headerValue) {
				t.Fatalf("the credential leaked into the ledger (%s=%q)", k, v)
			}
		}
	}
}
