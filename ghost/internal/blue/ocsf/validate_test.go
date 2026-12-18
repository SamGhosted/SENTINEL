// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package ocsf

import (
	"strings"
	"testing"
)

// B13: every event GHOST can emit conforms to the official OCSF schema
// (embedded copy of the published export; the CI also checks the live one).
func TestSamplesConformToOfficialSchema(t *testing.T) {
	s := Official()
	if s.Version != Version {
		t.Fatalf("embedded schema %s, emitted %s", s.Version, Version)
	}
	for _, e := range Samples() {
		r, _ := Convert(e)
		n, err := Normalize(r)
		if err != nil {
			t.Fatal(err)
		}
		if is := s.Validate(n); len(is) > 0 {
			t.Errorf("%s: %v", e.Action, is)
		}
	}
}

func TestValidatorCatchesDeviations(t *testing.T) {
	r, _ := Convert(Samples()[0])
	n, _ := Normalize(r)
	n["activity_id"] = 42
	n["severity_id"] = "high"
	n["invented"] = true
	delete(n, "metadata")
	got := map[string]bool{}
	for _, is := range Official().Validate(n) {
		got[is.Path+": "+strings.SplitN(is.Reason, " ", 2)[0]] = true
	}
	for _, want := range []string{"activity_id: 42", "severity_id: must", "invented: attribute", "metadata: required", "type_uid: 0"} {
		found := false
		for k := range got {
			if strings.HasPrefix(k, want) || strings.HasPrefix(k, strings.SplitN(want, ":", 2)[0]+":") {
				found = true
			}
		}
		if !found {
			t.Errorf("not reported: %s (got %v)", want, got)
		}
	}
	n2, _ := Normalize(r)
	n2["class_uid"] = 777
	if is := Official().Validate(n2); len(is) != 1 || is[0].Path != "class_uid" {
		t.Errorf("unknown class: %v", is)
	}
}
