// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package attackpath_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/attackpath"
	"github.com/SamGhosted/SENTINEL/ghost/internal/finding"
	"github.com/SamGhosted/SENTINEL/ghost/internal/idgraph"
)

var now = time.Unix(1700000000, 0).UTC()

const observed = "2023-11-14T22:13:20Z"

func mkFinding(t *testing.T, engine, technique, target, rule string, sev finding.Severity, conf finding.Confidence) finding.Finding {
	t.Helper()
	f, err := finding.New(finding.Draft{
		Engine: engine, Technique: technique, Target: target, Rule: rule, Title: "Test finding " + rule,
		Severity: sev, Confidence: conf, ObservedAt: observed,
		EvidenceOf: finding.Evidence{Ref: finding.Ref(strings.Repeat("a", 64), "/x"), SHA256: strings.Repeat("b", 64)},
	})
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func mkSet(t *testing.T, fs ...finding.Finding) finding.Set {
	t.Helper()
	s, err := finding.NewSet(finding.Source{Engine: "webcheck", Technique: "web-exposure-check", Targets: []string{"192.0.2.3/32"}, Basis: strings.Repeat("c", 64)},
		finding.Batch{Findings: fs, Complete: true})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// webFindings: one exposure of each severity on 192.0.2.3, one on a host
// that has no bound identity, and an informational one.
func webFindings(t *testing.T) []finding.Finding {
	t.Helper()
	return []finding.Finding{
		mkFinding(t, "webcheck", "web-exposure-check", "http://192.0.2.3:8080/echo?q", "WEBCHECK-OUTPUT-ENCODING", finding.High, finding.Confirmed),
		mkFinding(t, "webcheck", "web-exposure-check", "http://192.0.2.3:8080/bare", "WEBCHECK-MISSING-HEADER", finding.Low, finding.Confirmed),
		mkFinding(t, "webcheck", "web-exposure-check", "http://192.0.2.9:8080/bare", "WEBCHECK-MISSING-HEADER", finding.Low, finding.Confirmed),
		mkFinding(t, "webcheck", "web-exposure-check", "http://192.0.2.3:8080/info", "WEBCHECK-NOTE", finding.Info, finding.Confirmed),
	}
}

var graph = idgraph.Export{
	Format: idgraph.ExportFormat,
	Principals: []idgraph.Principal{
		{ID: "svc:web", Kind: "service"},
		{ID: "svc:batch", Kind: "service"},
		{ID: "g:ops", Kind: "group"},
		{ID: "r:admin", Kind: "role"},
	},
	Assets: []idgraph.Asset{
		{ID: "a:db", Label: "prod database", Critical: true},
		{ID: "a:vault", Label: "secret vault", Critical: true},
		{ID: "a:logs", Label: "logs"},
	},
	Edges: []idgraph.Edge{
		{From: "svc:web", To: "g:ops", Kind: "member_of"},
		{From: "g:ops", To: "r:admin", Kind: "has_role"},
		{From: "r:admin", To: "a:db", Kind: "controls"},
		{From: "svc:web", To: "a:vault", Kind: "reads"},
		{From: "r:admin", To: "a:logs", Kind: "controls"},
		{From: "svc:batch", To: "a:logs", Kind: "controls"},
	},
}

func input(t *testing.T, set finding.Set, g idgraph.Export, b []attackpath.Binding) []byte {
	t.Helper()
	sb, err := set.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	gb, err := json.Marshal(g)
	if err != nil {
		t.Fatal(err)
	}
	out, err := json.Marshal(attackpath.Input{Format: attackpath.InputFormat, Findings: sb, IDGraph: gb, Bindings: b})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func analyze(t *testing.T, raw []byte) attackpath.Report {
	t.Helper()
	p, err := attackpath.Parse(raw)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	return attackpath.Analyze(p, now)
}

func TestComposition(t *testing.T) {
	raw := input(t, mkSet(t, webFindings(t)...), graph, []attackpath.Binding{
		{Host: "192.0.2.3", Principal: "svc:web"},
		{Host: "192.0.2.9", Principal: "svc:batch"}, // reaches only a non-critical asset
		{Host: "192.0.2.77", Principal: "svc:web"},  // no exposure finding on that host
	})
	rep := analyze(t, raw)
	if rep.Format != attackpath.ReportFormat || rep.Level != "L2" || !rep.Complete || rep.Truncated {
		t.Fatalf("head: %+v", rep)
	}
	st := rep.Stats
	if st.Findings != 4 || st.ExposureFindings != 3 || st.Bindings != 3 || st.HostsExposed != 1 || st.CriticalAssets != 2 || st.Scenarios != 2 {
		t.Fatalf("stats: %+v", st)
	}
	if len(rep.Scenarios) != 2 {
		t.Fatalf("scenarios: %+v", rep.Scenarios)
	}
	// Ordered by score: the one-step path to the vault first.
	v, d := rep.Scenarios[0], rep.Scenarios[1]
	if v.Asset != "a:vault" || v.Rank != 1 || len(v.Steps) != 1 || d.Asset != "a:db" || d.Rank != 2 || len(d.Steps) != 3 {
		t.Fatalf("order: %+v / %+v", v, d)
	}
	if v.Score <= d.Score {
		t.Fatalf("scores %d %d", v.Score, d.Score)
	}
	// The entry is the strongest exposure on the host; the others are counted.
	if v.Entry.Rule != "WEBCHECK-OUTPUT-ENCODING" || v.Entry.Severity != "high" || v.OtherEntries != 1 || v.Host != "192.0.2.3" || v.Principal != "svc:web" {
		t.Fatalf("entry: %+v", v)
	}
	if d.Steps[0].From != "svc:web" || d.Steps[2].To != "a:db" || d.Steps[2].Kind != "controls" {
		t.Fatalf("steps: %+v", d.Steps)
	}
	for _, s := range rep.Scenarios {
		if !s.Hypothesis || !strings.Contains(s.Note, "not proven") {
			t.Fatalf("a scenario must say it is a hypothesis: %+v", s)
		}
	}
}

func TestNoBindingNoScenario(t *testing.T) {
	rep := analyze(t, input(t, mkSet(t, webFindings(t)...), graph, nil))
	if len(rep.Scenarios) != 0 || rep.Stats.Scenarios != 0 || !rep.Complete {
		t.Fatalf("%+v", rep)
	}
	// An exposure-free set composes nothing either.
	rep = analyze(t, input(t, mkSet(t), graph, []attackpath.Binding{{Host: "192.0.2.3", Principal: "svc:web"}}))
	if len(rep.Scenarios) != 0 {
		t.Fatalf("%+v", rep)
	}
}

func TestIdentityGraphFindingsAreNotExposures(t *testing.T) {
	f := mkFinding(t, "idgraph", "identity-graph", "a:db#from=svc:web", "IDGRAPH-ESCALATION-PATH", finding.High, finding.Probable)
	set, err := finding.NewSet(finding.Source{Engine: "idgraph", Technique: "identity-graph", Targets: []string{"a:db"}, Basis: strings.Repeat("c", 64)},
		finding.Batch{Findings: []finding.Finding{f}, Complete: true})
	if err != nil {
		t.Fatal(err)
	}
	rep := analyze(t, input(t, set, graph, []attackpath.Binding{{Host: "a", Principal: "svc:web"}}))
	if rep.Stats.ExposureFindings != 0 || len(rep.Scenarios) != 0 {
		t.Fatalf("%+v", rep.Stats)
	}
}

func TestDeterministic(t *testing.T) {
	b := []attackpath.Binding{{Host: "192.0.2.3", Principal: "svc:web"}}
	fs := webFindings(t)
	rev := []finding.Finding{fs[3], fs[2], fs[1], fs[0]}
	a, _ := analyze(t, input(t, mkSet(t, fs...), graph, b)).Marshal()
	c, _ := analyze(t, input(t, mkSet(t, rev...), graph, b)).Marshal()
	d, _ := analyze(t, input(t, mkSet(t, fs...), graph, b)).Marshal()
	if !bytes.Equal(a, c) || !bytes.Equal(a, d) {
		t.Fatal("same input, different bytes")
	}
	// Findings are deterministic too, and valid.
	b1, err := attackpath.Findings(a)
	if err != nil {
		t.Fatal(err)
	}
	b2, _ := attackpath.Findings(c)
	j1, _ := json.Marshal(b1)
	j2, _ := json.Marshal(b2)
	if !bytes.Equal(j1, j2) {
		t.Fatal("findings differ")
	}
}

func TestFindings(t *testing.T) {
	rep := analyze(t, input(t, mkSet(t, webFindings(t)...), graph, []attackpath.Binding{{Host: "192.0.2.3", Principal: "svc:web"}}))
	data, _ := rep.Marshal()
	batch, err := attackpath.Findings(data)
	if err != nil {
		t.Fatal(err)
	}
	if len(batch.Findings) != 2 || !batch.Complete {
		t.Fatalf("%d findings", len(batch.Findings))
	}
	for _, f := range batch.Findings {
		if f.Rule != attackpath.RuleScenario || f.Severity != finding.High || f.Confidence != finding.Probable ||
			f.Engine != attackpath.Engine || f.Technique != attackpath.Technique {
			t.Fatalf("finding: %+v", f)
		}
		if !strings.Contains(f.Title, "hypothesis") || !strings.Contains(f.Title, "not demonstrated") {
			t.Fatalf("the title must say it is unproven: %q", f.Title)
		}
		if err := f.Validate(); err != nil {
			t.Fatal(err)
		}
	}
	if batch.Findings[0].ID == batch.Findings[1].ID {
		t.Fatal("distinct scenarios share an id")
	}
	for _, bad := range []string{"", "{}", `{"format":"ghost.idgraph.v1"}`, `{"format":"ghost.attackpath.v1","x":1}`} {
		if _, err := attackpath.Findings([]byte(bad)); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestOddIdentifiersStillGiveValidFindings(t *testing.T) {
	g := idgraph.Export{
		Format:     idgraph.ExportFormat,
		Principals: []idgraph.Principal{{ID: "CN=svc (web),OU=a b", Kind: "service"}},
		Assets:     []idgraph.Asset{{ID: "(db) <prod>", Critical: true}, {ID: "[db] {prod}", Critical: true}},
		Edges: []idgraph.Edge{
			{From: "CN=svc (web),OU=a b", To: "(db) <prod>", Kind: "controls"},
			{From: "CN=svc (web),OU=a b", To: "[db] {prod}", Kind: "controls"},
		},
	}
	rep := analyze(t, input(t, mkSet(t, webFindings(t)...), g, []attackpath.Binding{{Host: "192.0.2.3", Principal: "CN=svc (web),OU=a b"}}))
	data, _ := rep.Marshal()
	batch, err := attackpath.Findings(data)
	if err != nil {
		t.Fatal(err)
	}
	if len(batch.Findings) != 2 || batch.Findings[0].ID == batch.Findings[1].ID {
		t.Fatalf("identifiers that reduce alike must stay distinct: %+v", batch.Findings)
	}
}

func TestHostFormsAreNormalized(t *testing.T) {
	targets := []string{
		"https://EXAMPLE.org:8443/x", "svc@192.0.2.3:22", "192.0.2.3:443/tcp", "[2001:db8::1]:443", "http://[2001:db8::1]:80/p", "192.0.2.3",
	}
	var fs []finding.Finding
	for i, tg := range targets {
		fs = append(fs, mkFinding(t, "webcheck", "web-exposure-check", tg, fmt.Sprintf("R-%d", i), finding.Low, finding.Confirmed))
	}
	b := []attackpath.Binding{
		{Host: "example.ORG", Principal: "svc:web"}, {Host: "192.0.2.3", Principal: "svc:web"}, {Host: "2001:DB8:0::1", Principal: "svc:web"},
	}
	rep := analyze(t, input(t, mkSet(t, fs...), graph, b))
	hosts := map[string]bool{}
	for _, s := range rep.Scenarios {
		hosts[s.Host] = true
	}
	if len(hosts) != 3 || !hosts["example.org"] || !hosts["192.0.2.3"] || !hosts["2001:db8::1"] {
		t.Fatalf("hosts: %v", hosts)
	}
}

func TestRejectsMalformedInput(t *testing.T) {
	good := input(t, mkSet(t, webFindings(t)...), graph, []attackpath.Binding{{Host: "192.0.2.3", Principal: "svc:web"}})
	if _, err := attackpath.Parse(good); err != nil {
		t.Fatal(err)
	}
	set := mkSet(t, webFindings(t)...)
	sb, _ := set.Marshal()
	gb, _ := json.Marshal(graph)
	wrap := func(format string, f, g []byte, b string) []byte {
		return []byte(fmt.Sprintf(`{"format":%q,"findings":%s,"idgraph":%s,"bindings":%s}`, format, f, g, b))
	}
	okB := `[{"host":"192.0.2.3","principal":"svc:web"}]`
	cases := map[string][]byte{
		"empty":             nil,
		"not json":          []byte("nope"),
		"trailing data":     append(append([]byte{}, good...), []byte(`{}`)...),
		"unknown field":     []byte(`{"format":"` + attackpath.InputFormat + `","extra":1}`),
		"wrong format":      wrap("ghost.other", sb, gb, okB),
		"missing findings":  []byte(`{"format":"` + attackpath.InputFormat + `","idgraph":` + string(gb) + `,"bindings":[]}`),
		"missing graph":     []byte(`{"format":"` + attackpath.InputFormat + `","findings":` + string(sb) + `,"bindings":[]}`),
		"bad finding set":   wrap(attackpath.InputFormat, []byte(`{"format":"nope"}`), gb, okB),
		"bad graph":         wrap(attackpath.InputFormat, sb, []byte(`{"format":"nope"}`), okB),
		"unknown principal": wrap(attackpath.InputFormat, sb, gb, `[{"host":"192.0.2.3","principal":"svc:ghost"}]`),
		"empty host":        wrap(attackpath.InputFormat, sb, gb, `[{"host":"","principal":"svc:web"}]`),
		"host with space":   wrap(attackpath.InputFormat, sb, gb, `[{"host":"a b","principal":"svc:web"}]`),
		"binding extra":     wrap(attackpath.InputFormat, sb, gb, `[{"host":"a","principal":"svc:web","x":1}]`),
		"too large":         bytes.Repeat([]byte(" "), 42<<20),
	}
	for name, raw := range cases {
		if _, err := attackpath.Parse(raw); err == nil {
			t.Errorf("accepted: %s", name)
		}
	}
}

func TestBounds(t *testing.T) {
	set := mkSet(t, webFindings(t)...)
	// More bindings than the ceiling.
	var many []attackpath.Binding
	for i := 0; i < 201; i++ {
		many = append(many, attackpath.Binding{Host: fmt.Sprintf("h%d.example", i), Principal: "svc:web"})
	}
	if _, err := attackpath.Parse(input(t, set, graph, many)); err == nil {
		t.Fatal("more bindings than the ceiling must be refused")
	}

	// Scenarios are capped at 500 and the report says it is truncated.
	g := idgraph.Export{Format: idgraph.ExportFormat, Principals: []idgraph.Principal{{ID: "p", Kind: "service"}}}
	for i := 0; i < 300; i++ {
		id := fmt.Sprintf("a%03d", i)
		g.Assets = append(g.Assets, idgraph.Asset{ID: id, Critical: true})
		g.Edges = append(g.Edges, idgraph.Edge{From: "p", To: id, Kind: "controls"})
	}
	var bs []attackpath.Binding
	var fs []finding.Finding
	for i := 0; i < 2; i++ {
		h := fmt.Sprintf("192.0.2.%d", 10+i)
		bs = append(bs, attackpath.Binding{Host: h, Principal: "p"})
		fs = append(fs, mkFinding(t, "webcheck", "web-exposure-check", "http://"+h+":80/", "R-X", finding.Medium, finding.Confirmed))
	}
	rep := analyze(t, input(t, mkSet(t, fs...), g, bs))
	if len(rep.Scenarios) != 500 || !rep.Truncated || rep.Complete {
		t.Fatalf("%d scenarios, truncated=%v", len(rep.Scenarios), rep.Truncated)
	}
	data, _ := rep.Marshal()
	if b, err := attackpath.Findings(data); err != nil || b.Complete {
		t.Fatalf("a truncated report must give an incomplete batch: %v %v", err, b.Complete)
	}

	// A chain longer than 12 steps is not reported; 12 steps are.
	chain := func(n int) idgraph.Export {
		c := idgraph.Export{Format: idgraph.ExportFormat, Principals: []idgraph.Principal{{ID: "n0", Kind: "service"}}, Assets: []idgraph.Asset{{ID: "crit", Critical: true}}}
		prev := "n0"
		for i := 1; i < n; i++ {
			id := fmt.Sprintf("n%d", i)
			c.Principals = append(c.Principals, idgraph.Principal{ID: id, Kind: "role"})
			c.Edges = append(c.Edges, idgraph.Edge{From: prev, To: id, Kind: "has_role"})
			prev = id
		}
		c.Edges = append(c.Edges, idgraph.Edge{From: prev, To: "crit", Kind: "controls"})
		return c
	}
	one := []attackpath.Binding{{Host: "192.0.2.10", Principal: "n0"}}
	if r := analyze(t, input(t, mkSet(t, fs[0]), chain(12), one)); len(r.Scenarios) != 1 || len(r.Scenarios[0].Steps) != 12 {
		t.Fatalf("12 steps must be reported: %+v", r.Scenarios)
	}
	if r := analyze(t, input(t, mkSet(t, fs[0]), chain(13), one)); len(r.Scenarios) != 0 {
		t.Fatalf("13 steps must not be reported: %+v", r.Scenarios)
	}
}
