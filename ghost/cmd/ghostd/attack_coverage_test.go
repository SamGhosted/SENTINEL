// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/detect"
)

// stixBundle builds a minimal ATT&CK bundle: every tactic and technique GHOST
// knows, as they are, plus the given overrides.
func stixBundle(t *testing.T, mutate func(objs []map[string]any) []map[string]any) string {
	t.Helper()
	short := map[string]string{}
	objs := []map[string]any{{"type": "x-mitre-collection", "x_mitre_version": "99.0", "modified": "2026-12-01T00:00:00Z"}}
	for _, ta := range detect.TacticNames() {
		sn := strings.ToLower(strings.ReplaceAll(ta[1], " ", "-"))
		short[ta[0]] = sn
		objs = append(objs, map[string]any{"type": "x-mitre-tactic", "name": ta[1], "x_mitre_shortname": sn,
			"external_references": []map[string]string{{"source_name": "mitre-attack", "external_id": ta[0]}}})
	}
	for id := range attackIDs() {
		name, phases := id, []map[string]string{}
		if te, ok := detect.LookupTechnique(id); ok {
			name = te.Name
			for _, ta := range te.Tactics {
				phases = append(phases, map[string]string{"kill_chain_name": "mitre-attack", "phase_name": short[string(ta)]})
			}
		}
		objs = append(objs, map[string]any{"type": "attack-pattern", "name": name, "kill_chain_phases": phases,
			"external_references": []map[string]string{{"source_name": "mitre-attack", "external_id": id}}})
	}
	if mutate != nil {
		objs = mutate(objs)
	}
	b, _ := json.Marshal(map[string]any{"type": "bundle", "objects": objs})
	p := filepath.Join(t.TempDir(), "enterprise-attack.json")
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestAttackCoverageChecked(t *testing.T) {
	var out, errb bytes.Buffer
	if code := cmdAttackCoverage([]string{"-stix", stixBundle(t, nil)}, &out, &errb); code != exitOK {
		t.Fatalf("clean bundle: %d %s", code, errb.String())
	}
	var r attackCoverage
	if err := json.Unmarshal(out.Bytes(), &r); err != nil || !r.Attack.Checked || r.Attack.Version != "99.0" || len(r.Blue.Techniques) == 0 || len(r.Red.Covered) == 0 || r.GeneratedAt == "" || len(r.Limits) == 0 {
		t.Fatalf("report: %v %+v", err, r.Attack)
	}
	// A technique GHOST uses, revoked upstream: the check fails and names it.
	revoked := stixBundle(t, func(objs []map[string]any) []map[string]any {
		for _, o := range objs {
			if refs, ok := o["external_references"].([]map[string]string); ok && refs[0]["external_id"] == "T1110" {
				o["revoked"] = true
			}
		}
		return objs
	})
	errb.Reset()
	if code := cmdAttackCoverage([]string{"-stix", revoked}, &bytes.Buffer{}, &errb); code == exitOK || !strings.Contains(errb.String(), "T1110: revoked") {
		t.Fatalf("revoked technique accepted: %s", errb.String())
	}
	// A tactic added upstream and missing from GHOST is a problem too.
	newTactic := stixBundle(t, func(objs []map[string]any) []map[string]any {
		return append(objs, map[string]any{"type": "x-mitre-tactic", "name": "New Tactic", "x_mitre_shortname": "new-tactic",
			"external_references": []map[string]string{{"source_name": "mitre-attack", "external_id": "TA0999"}}})
	})
	errb.Reset()
	if code := cmdAttackCoverage([]string{"-stix", newTactic}, &bytes.Buffer{}, &errb); code == exitOK || !strings.Contains(errb.String(), "TA0999") {
		t.Fatalf("missing tactic accepted: %s", errb.String())
	}
	// Without -stix the report says it is not checked, and Markdown renders.
	out.Reset()
	if code := cmdAttackCoverage([]string{"-format", "md"}, &out, &errb); code != exitOK || !strings.Contains(out.String(), "non vérifiée") {
		t.Fatalf("markdown: %s", out.String())
	}
}
