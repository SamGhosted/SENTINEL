// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package idgraph_test

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/idgraph"
)

func mustJSON(t *testing.T, exp idgraph.Export) []byte {
	t.Helper()
	exp.Format = idgraph.ExportFormat
	b, err := json.Marshal(exp)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func analyze(t *testing.T, exp idgraph.Export) idgraph.Report {
	t.Helper()
	parsed, err := idgraph.ParseExport(mustJSON(t, exp))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	return idgraph.Analyze(parsed, time.Unix(1700000000, 0).UTC())
}

var baseGraph = idgraph.Export{
	Principals: []idgraph.Principal{
		{ID: "u:alice", Kind: "user", Entry: true},
		{ID: "u:bob", Kind: "user", Entry: true},
		{ID: "g:admins", Kind: "group"},
		{ID: "r:cloud-admin", Kind: "role"},
	},
	Assets: []idgraph.Asset{
		{ID: "a:db", Label: "prod database", Critical: true},
		{ID: "a:logs", Label: "logs", Critical: false},
	},
	Edges: []idgraph.Edge{
		{From: "u:alice", To: "g:admins", Kind: "member_of"},
		{From: "u:bob", To: "g:admins", Kind: "member_of"},
		{From: "g:admins", To: "r:cloud-admin", Kind: "has_role"},
		{From: "r:cloud-admin", To: "a:db", Kind: "controls"},
		{From: "r:cloud-admin", To: "a:logs", Kind: "controls"},
	},
}

func TestEscalationPathsAndCuts(t *testing.T) {
	rep := analyze(t, baseGraph)
	if rep.Format != idgraph.ReportFormat || rep.Level != "L2" || !rep.Complete || rep.Truncated {
		t.Fatalf("report head: %+v", rep)
	}
	st := rep.Stats
	if st.Principals != 4 || st.Assets != 2 || st.Edges != 5 || st.Entries != 2 || st.Critical != 1 ||
		st.ReachablePairs != 2 || st.PathsReported != 2 {
		t.Fatalf("stats: %+v", st)
	}
	if len(rep.Paths) != 2 {
		t.Fatalf("%d paths", len(rep.Paths))
	}
	// Sorted by entry then asset: alice before bob.
	if rep.Paths[0].Entry != "u:alice" || rep.Paths[1].Entry != "u:bob" {
		t.Fatalf("path order: %+v", rep.Paths)
	}
	for _, p := range rep.Paths {
		if p.Asset != "a:db" || len(p.Steps) != 3 {
			t.Fatalf("path: %+v", p)
		}
		// The only critical asset is reached; logs is never a target.
		if p.Steps[len(p.Steps)-1].To != "a:db" {
			t.Fatalf("last step: %+v", p.Steps)
		}
	}
	// The two shared relations lie on both paths; they rank first with coverage 2.
	if len(rep.Recommendations) < 2 {
		t.Fatalf("recommendations: %+v", rep.Recommendations)
	}
	top := map[string]int{}
	for _, r := range rep.Recommendations[:2] {
		if r.PathsCovered != 2 || r.TotalPaths != 2 {
			t.Fatalf("top rec not shared: %+v", r)
		}
		top[r.Edge.From+"->"+r.Edge.To] = r.PathsCovered
	}
	if top["g:admins->r:cloud-admin"] != 2 || top["r:cloud-admin->a:db"] != 2 {
		t.Fatalf("shared edges not ranked first: %+v", rep.Recommendations)
	}
}

func TestDeterministic(t *testing.T) {
	parsed, err := idgraph.ParseExport(mustJSON(t, baseGraph))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1700000000, 0).UTC()
	a, _ := idgraph.Analyze(parsed, now).Marshal()
	b, _ := idgraph.Analyze(parsed, now).Marshal()
	if string(a) != string(b) {
		t.Fatal("two analyses of the same snapshot differ")
	}
}

func TestShortestPathChosen(t *testing.T) {
	// alice can reach the role both via the group (2 hops) and directly (1 hop);
	// the direct, shorter path must be the example.
	exp := idgraph.Export{
		Principals: []idgraph.Principal{
			{ID: "u:alice", Kind: "user", Entry: true},
			{ID: "g:admins", Kind: "group"},
			{ID: "r:role", Kind: "role"},
		},
		Assets: []idgraph.Asset{{ID: "a:crown", Critical: true}},
		Edges: []idgraph.Edge{
			{From: "u:alice", To: "g:admins", Kind: "member_of"},
			{From: "g:admins", To: "r:role", Kind: "has_role"},
			{From: "u:alice", To: "r:role", Kind: "can_assume"},
			{From: "r:role", To: "a:crown", Kind: "controls"},
		},
	}
	rep := analyze(t, exp)
	if len(rep.Paths) != 1 || len(rep.Paths[0].Steps) != 2 {
		t.Fatalf("expected one 2-step path: %+v", rep.Paths)
	}
	if rep.Paths[0].Steps[0].Kind != "can_assume" {
		t.Fatalf("did not take the direct edge: %+v", rep.Paths[0].Steps)
	}
}

func TestCycleTerminatesAndIsCorrect(t *testing.T) {
	exp := idgraph.Export{
		Principals: []idgraph.Principal{
			{ID: "u:a", Kind: "user", Entry: true},
			{ID: "g:x", Kind: "group"},
			{ID: "g:y", Kind: "group"},
		},
		Assets: []idgraph.Asset{{ID: "a:t", Critical: true}},
		Edges: []idgraph.Edge{
			{From: "u:a", To: "g:x", Kind: "member_of"},
			{From: "g:x", To: "g:y", Kind: "member_of"},
			{From: "g:y", To: "g:x", Kind: "member_of"}, // cycle
			{From: "g:y", To: "a:t", Kind: "controls"},
		},
	}
	rep := analyze(t, exp)
	if len(rep.Paths) != 1 || len(rep.Paths[0].Steps) != 3 {
		t.Fatalf("cycle path: %+v", rep.Paths)
	}
}

func TestNoEntryOrNoCritical(t *testing.T) {
	// No entry declared.
	noEntry := baseGraph
	noEntry.Principals = append([]idgraph.Principal(nil), baseGraph.Principals...)
	for i := range noEntry.Principals {
		noEntry.Principals[i].Entry = false
	}
	if rep := analyze(t, noEntry); len(rep.Paths) != 0 || rep.Stats.Entries != 0 {
		t.Fatalf("no entry should give no path: %+v", rep.Paths)
	}
	// No critical asset.
	noCrit := baseGraph
	noCrit.Assets = []idgraph.Asset{{ID: "a:db"}, {ID: "a:logs"}}
	if rep := analyze(t, noCrit); len(rep.Paths) != 0 || rep.Stats.Critical != 0 {
		t.Fatalf("no critical asset should give no path: %+v", rep.Paths)
	}
}

func TestParseRejects(t *testing.T) {
	cases := map[string]idgraph.Export{
		"dup id": {Principals: []idgraph.Principal{{ID: "x", Kind: "user"}, {ID: "x", Kind: "group"}}},
		"edge to unknown": {
			Principals: []idgraph.Principal{{ID: "x", Kind: "user"}},
			Edges:      []idgraph.Edge{{From: "x", To: "ghost", Kind: "member_of"}},
		},
		"bad kind":   {Principals: []idgraph.Principal{{ID: "x", Kind: "wizard"}}},
		"empty id":   {Principals: []idgraph.Principal{{ID: "", Kind: "user"}}},
		"control id": {Principals: []idgraph.Principal{{ID: "a\nb", Kind: "user"}}},
		"bad edgekind": {
			Principals: []idgraph.Principal{{ID: "x", Kind: "user"}, {ID: "y", Kind: "group"}},
			Edges:      []idgraph.Edge{{From: "x", To: "y", Kind: "has role"}},
		},
	}
	for name, exp := range cases {
		if _, err := idgraph.ParseExport(mustJSON(t, exp)); err == nil {
			t.Fatalf("accepted invalid export: %s", name)
		}
	}
	// Wrong / missing format.
	if _, err := idgraph.ParseExport([]byte(`{"format":"nope"}`)); err == nil {
		t.Fatal("accepted wrong format")
	}
	if _, err := idgraph.ParseExport([]byte(`{"format":"ghost.idgraph.export.v1","unknown":1}`)); err == nil {
		t.Fatal("accepted unknown field")
	}
	if _, err := idgraph.ParseExport(nil); err == nil {
		t.Fatal("accepted empty")
	}
}

func TestFindings(t *testing.T) {
	rep := analyze(t, baseGraph)
	ev, err := rep.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	batch, err := idgraph.Findings(ev)
	if err != nil {
		t.Fatal(err)
	}
	if len(batch.Findings) != 2 || !batch.Complete {
		t.Fatalf("findings: %+v", batch)
	}
	for _, f := range batch.Findings {
		if f.Severity != "high" || f.Confidence != "probable" || f.Rule != idgraph.RuleEscalationPath {
			t.Fatalf("finding: %+v", f)
		}
		if !strings.HasPrefix(f.Target, "a:db#from=") {
			t.Fatalf("finding target: %q", f.Target)
		}
	}
	// Junk rejected.
	if _, err := idgraph.Findings([]byte(`{"format":"ghost.active.v1"}`)); err == nil {
		t.Fatal("accepted a foreign report")
	}
	if _, err := idgraph.Findings(nil); err == nil {
		t.Fatal("accepted empty evidence")
	}
}
