// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package console

import (
	"encoding/json"
	"strings"
	"testing"
)

// TestEmptyWorkspaceSendsNoNullLists: at first start nothing is imported yet;
// every view must still render, so the API sends [] and never a null list
// (lab correction C4: Audit and Vulnerabilities views broke on null).
func TestEmptyWorkspaceSendsNoNullLists(t *testing.T) {
	_, h, users := setup(t)
	c := login(t, h, "sam", users["sam"])
	for _, p := range []string{"/api/overview", "/api/findings", "/api/config", "/api/vulns", "/api/conformity?fw=nis2", "/api/conformity?fw=iso",
		"/api/nis2", "/api/apicu", "/api/apicu/events", "/api/journal", "/api/trust"} {
		w := c.do("GET", p, nil)
		if w.Code != 200 {
			t.Fatalf("%s: %d %s", p, w.Code, w.Body)
		}
		var v any
		if err := json.Unmarshal(w.Body.Bytes(), &v); err != nil {
			t.Fatalf("%s: %v", p, err)
		}
		if path := findNull(v, p); path != "" {
			t.Errorf("null list in %s", path)
		}
	}
}

// optionalNull lists the fields where null means "not evaluated yet" and the
// interface checks for it; any other null is a list sent as null.
var optionalNull = map[string]bool{"/api/overview.maturity": true}

// findNull reports the first unexpected null value.
func findNull(v any, at string) string {
	switch x := v.(type) {
	case nil:
		if optionalNull[at] {
			return ""
		}
		return at
	case []any:
		for _, e := range x {
			if p := findNull(e, at+"[]"); p != "" {
				return p
			}
		}
	case map[string]any:
		for k, e := range x {
			if p := findNull(e, at+"."+k); p != "" {
				return p
			}
		}
	}
	return ""
}

func TestEmptyListsKeepsValues(t *testing.T) {
	type in struct {
		A []string
		B []int
		M map[string][]string
		P *struct{ L []string }
		R json.RawMessage
		b []string
	}
	raw, _ := json.Marshal(emptyLists(in{B: []int{1}, M: map[string][]string{"k": nil}, P: &struct{ L []string }{}, b: []string{"x"}}))
	got := string(raw)
	for _, want := range []string{`"A":[]`, `"B":[1]`, `"M":{"k":[]}`, `"P":{"L":[]}`, `"R":null`} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %s in %s", want, got)
		}
	}
}
