// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package policy

import (
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"fmt"
	"io/fs"
	"sort"

	cedar "github.com/cedar-policy/cedar-go"
)

//go:embed policies/*.cedar
var policyFS embed.FS

// rule is the metadata of one Cedar policy, taken from its annotations.
type rule struct {
	id     string
	reason string
	offset int // position in the file, which gives the §4.2 reporting order
}

type ruleSet struct {
	policies *cedar.PolicySet
	rules    map[cedar.PolicyID]rule
}

// policySets holds the two Cedar policy sets and the version hash.
type policySets struct {
	execute *ruleSet // Action::"execute": deny rules of §4.2
	release *ruleSet // Action::"release": approval requirements of §7
	version string
}

func loadPolicies() (*policySets, error) {
	execute, err := loadRuleSet("policies/authorize.cedar")
	if err != nil {
		return nil, err
	}
	release, err := loadRuleSet("policies/approvals.cedar")
	if err != nil {
		return nil, err
	}
	version, err := policyVersion()
	if err != nil {
		return nil, err
	}
	return &policySets{execute: execute, release: release, version: version}, nil
}

func loadRuleSet(path string) (*ruleSet, error) {
	src, err := policyFS.ReadFile(path)
	if err != nil {
		return nil, err
	}
	ps, err := cedar.NewPolicySetFromBytes(path, src)
	if err != nil {
		return nil, fmt.Errorf("policy: parse %s: %w", path, err)
	}
	rs := &ruleSet{policies: ps, rules: map[cedar.PolicyID]rule{}}
	seen := map[string]bool{}
	for pid, p := range ps.All() {
		if p.Effect() != cedar.Forbid {
			continue
		}
		ann := p.Annotations()
		id, reason := string(ann["id"]), string(ann["reason"])
		if id == "" || reason == "" {
			return nil, fmt.Errorf("policy: %s: forbid rule without @id or @reason", path)
		}
		if seen[id] {
			return nil, fmt.Errorf("policy: %s: duplicate rule id %q", path, id)
		}
		seen[id] = true
		rs.rules[pid] = rule{id: id, reason: reason, offset: p.Position().Offset}
	}
	return rs, nil
}

// policyVersion hashes the embedded policy files (name and content, sorted by
// name) so a decision records exactly which rules produced it.
func policyVersion() (string, error) {
	entries, err := fs.ReadDir(policyFS, "policies")
	if err != nil {
		return "", err
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		names = append(names, e.Name())
	}
	sort.Strings(names)
	h := sha256.New()
	for _, n := range names {
		b, err := policyFS.ReadFile("policies/" + n)
		if err != nil {
			return "", err
		}
		fmt.Fprintf(h, "%s\x00%d\x00", n, len(b))
		h.Write(b)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// forbidden evaluates the set and returns the reasons of every matching
// forbid rule, in file order. Any evaluation error counts as a refusal: a
// forbid rule that fails to evaluate must never silently turn into a permit.
func (rs *ruleSet) forbidden(req cedar.Request) (denied bool, reasons []string) {
	dec, diag := cedar.Authorize(rs.policies, nil, req)
	var hits []rule
	for _, r := range diag.Reasons {
		if m, ok := rs.rules[r.PolicyID]; ok && dec == cedar.Deny {
			hits = append(hits, m)
		}
	}
	sort.Slice(hits, func(i, j int) bool { return hits[i].offset < hits[j].offset })
	for _, h := range hits {
		reasons = append(reasons, h.id+": "+h.reason)
	}
	if len(diag.Errors) > 0 {
		reasons = append(reasons, "policy_error: a rule failed to evaluate")
		return true, reasons
	}
	if dec == cedar.Deny && len(reasons) == 0 {
		reasons = append(reasons, "no_permit: no rule permits this request")
	}
	return dec == cedar.Deny, reasons
}
