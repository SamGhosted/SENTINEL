// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package catalog

import (
	"encoding/json"
	"testing"

	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
)

// FuzzValidate feeds fuzzed strings into one Technique and checks Validate
// (internal/catalog.Validate is exported "so a future loaded extension can
// be held to the same rules" — doc comment, catalog.go): it must never
// panic, and anything it accepts must actually satisfy the rules it just
// checked (a kebab-case ID, and a value that marshals back to JSON cleanly).
func FuzzValidate(f *testing.F) {
	f.Add("host-inventory", "Local host inventory", string(DomainInfrastructure), 1, "read-only inventory", string(FrameworkATTCK), "T1082")
	f.Add("", "", "", 0, "", "", "")
	f.Add("a", "b", string(DomainCrypto), 5, "c", string(FrameworkPTES), "reporting")
	f.Fuzz(func(t *testing.T, id, title, domain string, level int, observable, framework, refID string) {
		tech := Technique{
			ID: id, Title: title, Domain: Domain(domain), Level: model.Level(level), Observable: observable,
			Refs: []Ref{{Framework: Framework(framework), ID: refID}},
		}
		err := Validate([]Technique{tech})
		if err != nil {
			return
		}
		if !kebab(tech.ID) {
			t.Fatalf("accepted a non-kebab id %q", tech.ID)
		}
		if _, err := json.Marshal(tech); err != nil {
			t.Fatalf("accepted technique does not marshal: %v", err)
		}
	})
}
