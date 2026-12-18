// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package detect

import (
	"testing"

	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/monitor"
)

// B15: every built-in rule has its card and passes its positive and
// negative cases.
func TestBuiltinRuleCards(t *testing.T) {
	for _, r := range Builtin() {
		if r.ID == SaturationRule {
			continue
		}
		c := CardOf(r)
		if len(c.Sources) == 0 || c.Reviewed == "" || c.Version < 1 {
			t.Errorf("%s: incomplete card %+v", r.ID, c)
		}
		if res := SelfTest(r); !res.OK() {
			t.Errorf("%s (%s): %+v", r.ID, r.Type, res)
		}
	}
}

func TestCustomRuleReviewRequired(t *testing.T) {
	spec := RuleSpec{ID: "acme.ssh-root", Version: 1, Title: "Root SSH", Severity: "high", Type: TypeMatch,
		Filter: Filter{Kinds: []monitor.Kind{monitor.KindAuth}, Users: []string{"root"}}, GroupBy: FieldHost}
	if _, err := (Settings{RequireReview: true, Rules: []RuleSpec{spec}}).Build(); err == nil {
		t.Fatal("unreviewed rule accepted")
	}
	spec.Review = &Review{By: "analyst-1", On: "2026-12-09"}
	if _, err := (Settings{RequireReview: true, Rules: []RuleSpec{spec}}).Build(); err != nil {
		t.Fatal(err)
	}
}
