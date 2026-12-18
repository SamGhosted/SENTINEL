// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package apispec

import "testing"

// FuzzParse feeds arbitrary bytes to the API-spec parser (OpenAPI 3, Swagger 2
// and Postman, over JSON or YAML). The parser reads attacker-supplied
// documents (E28), so it must never panic, hang or read out of bounds: it
// returns an error or a bounded inventory. A successful parse is exercised
// further (TestPlan) to reach the downstream builders.
func FuzzParse(f *testing.F) {
	f.Add([]byte(`{"openapi":"3.0.0","info":{"title":"x"},"paths":{"/a/{id}":{"get":{}}}}`))
	f.Add([]byte(`{"swagger":"2.0","info":{"title":"x"},"paths":{"/b":{"post":{}}}}`))
	f.Add([]byte(`{"item":[{"name":"r","request":{"method":"GET","url":"https://h/c/1"}}]}`))
	f.Add([]byte("openapi: \"3.0.0\"\ninfo:\n  title: y\npaths:\n  /z: {}\n"))
	f.Add([]byte(`{}`))
	f.Add([]byte(``))
	f.Add([]byte(`not a document`))

	f.Fuzz(func(t *testing.T, raw []byte) {
		inv, err := Parse(raw)
		if err != nil {
			return
		}
		// A parsed inventory must be self-consistent and bounded; exercise the
		// downstream plan builder on it too.
		_ = inv.Plan()
		for _, e := range inv.Endpoints {
			if e.Path == "" {
				t.Fatalf("parsed endpoint with empty path from %q", raw)
			}
		}
	})
}
