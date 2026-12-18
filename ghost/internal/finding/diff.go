// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package finding

import (
	"errors"
	"fmt"
	"sort"
)

// Comparison is the result of a re-test: what appeared, what is gone and what
// remains between two runs of the same demand (§13: a weakness is closed only
// after a successful re-test).
type Comparison struct {
	// SameBasis is true when both sets answer the very same demand.
	SameBasis bool `json:"same_basis"`
	// BeforeComplete and AfterComplete repeat the completeness of each run.
	// When the earlier run was incomplete, a "new" finding may only be one
	// that was not looked at before.
	BeforeComplete bool `json:"before_complete"`
	AfterComplete  bool `json:"after_complete"`
	// New: present after, absent before. Gone: present before, absent after
	// (candidate fixes). Unchanged: present in both (shown as after).
	New  []Finding `json:"new"`
	Gone []Finding `json:"gone"`
	// Unverified: present before, absent after, but the second run was
	// incomplete: nothing shows these are fixed.
	Unverified []Finding `json:"unverified"`
	Unchanged  []Finding `json:"unchanged"`
	// Changed lists the IDs of unchanged findings whose severity or
	// confidence differs between the two runs.
	Changed []string `json:"changed"`
}

// Compare classifies the findings of before and after by ID. The sets must
// have the same scope (engine, technique, targets): otherwise "gone" would
// only mean "not looked at", and the comparison would claim a fix that was
// never checked (fail closed).
func Compare(before, after Set) (Comparison, error) {
	if before.Format != SetFormat || after.Format != SetFormat {
		return Comparison{}, errors.New("finding: both sets must be ghost.findings/v1")
	}
	// Same rules as a set read from a file: no duplicate, no invalid
	// finding, canonical order (a Set value may have been built by hand).
	var err error
	if before, err = before.canonical(); err != nil {
		return Comparison{}, fmt.Errorf("before: %w", err)
	}
	if after, err = after.canonical(); err != nil {
		return Comparison{}, fmt.Errorf("after: %w", err)
	}
	if before.Source.scope() != after.Source.scope() {
		return Comparison{}, fmt.Errorf("finding: the sets do not cover the same engine, technique and targets (%s/%s %v and %s/%s %v): a comparison would prove nothing",
			before.Source.Engine, before.Source.Technique, before.Source.Targets,
			after.Source.Engine, after.Source.Technique, after.Source.Targets)
	}
	old := map[string]Finding{}
	for _, f := range before.Findings {
		old[f.ID] = f
	}
	c := Comparison{SameBasis: before.Source.Basis == after.Source.Basis,
		BeforeComplete: before.Complete, AfterComplete: after.Complete,
		New: []Finding{}, Gone: []Finding{}, Unverified: []Finding{}, Unchanged: []Finding{}, Changed: []string{}}
	seen := map[string]bool{}
	for _, f := range after.Findings {
		seen[f.ID] = true
		o, ok := old[f.ID]
		switch {
		case !ok:
			c.New = append(c.New, f)
		default:
			c.Unchanged = append(c.Unchanged, f)
			if o.Severity != f.Severity || o.Confidence != f.Confidence {
				c.Changed = append(c.Changed, f.ID)
			}
		}
	}
	for _, f := range before.Findings {
		switch {
		case seen[f.ID]:
		case after.Complete:
			c.Gone = append(c.Gone, f)
		default:
			c.Unverified = append(c.Unverified, f)
		}
	}
	for _, l := range [][]Finding{c.New, c.Gone, c.Unverified, c.Unchanged} {
		Sort(l)
	}
	sort.Strings(c.Changed)
	return c, nil
}
