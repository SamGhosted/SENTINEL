// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package attackpath

import (
	"sort"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/finding"
	"github.com/SamGhosted/SENTINEL/ghost/internal/idgraph"
)

// Analyze composes the scenarios of a parsed, validated input. It is pure:
// the only non-deterministic input, the generation time, is passed in.
//
// An exposure finding is any finding that is not itself an identity-graph
// result and is not merely informational. For each host with at least one
// exposure finding and a bound principal, every critical asset reachable
// from that principal within maxPathSteps yields one scenario, entered
// through the host's strongest exposure finding.
func Analyze(in Parsed, now time.Time) Report {
	var st Stats
	st.Findings = len(in.Findings.Findings)
	st.Bindings = len(in.Bindings)

	// Exposure findings per host, strongest first.
	byHost := map[string][]finding.Finding{}
	for _, f := range in.Findings.Findings {
		if f.Engine == idgraph.Engine || f.Severity == finding.Info {
			continue
		}
		h := hostOf(f.Target)
		if h == "" {
			continue
		}
		byHost[h] = append(byHost[h], f)
		st.ExposureFindings++
	}
	for h := range byHost {
		fs := byHost[h]
		sort.Slice(fs, func(i, j int) bool { return stronger(fs[i], fs[j]) })
	}

	g := buildGraph(in.Graph)
	st.CriticalAssets = len(g.critical)

	var scenarios []Scenario
	truncated := false
	reach := map[string]map[int]path{} // principal -> asset index -> path (BFS once per principal)
	hostsHit := map[string]bool{}
	for _, b := range in.Bindings {
		fs := byHost[b.Host]
		if len(fs) == 0 {
			continue
		}
		paths, ok := reach[b.Principal]
		if !ok {
			paths = g.shortestToCritical(b.Principal)
			reach[b.Principal] = paths
		}
		assets := make([]int, 0, len(paths))
		for a := range paths {
			assets = append(assets, a)
		}
		sort.Slice(assets, func(i, j int) bool { return g.id[assets[i]] < g.id[assets[j]] })
		for _, a := range assets {
			if len(scenarios) >= maxScenarios {
				truncated = true
				break
			}
			p := paths[a]
			entry := fs[0]
			hostsHit[b.Host] = true
			steps := make([]Step, len(p.steps))
			for i, e := range p.steps {
				steps[i] = Step{From: e.From, To: e.To, Kind: e.Kind}
			}
			scenarios = append(scenarios, Scenario{
				Score: score(entry, len(steps)), Host: b.Host,
				Entry: EntryFinding{
					ID: entry.ID, Rule: entry.Rule, Target: entry.Target,
					Severity: string(entry.Severity), Confidence: string(entry.Confidence),
				},
				OtherEntries: len(fs) - 1, Principal: b.Principal, Asset: g.id[a], AssetLabel: g.label[a],
				Steps: steps, Hypothesis: true, Note: scenarioNote,
			})
		}
	}
	sort.SliceStable(scenarios, func(i, j int) bool {
		a, b := scenarios[i], scenarios[j]
		switch {
		case a.Score != b.Score:
			return a.Score > b.Score
		case a.Host != b.Host:
			return a.Host < b.Host
		case a.Asset != b.Asset:
			return a.Asset < b.Asset
		case a.Principal != b.Principal:
			return a.Principal < b.Principal
		}
		return a.Entry.ID < b.Entry.ID
	})
	for i := range scenarios {
		scenarios[i].Rank = i + 1
	}
	st.HostsExposed = len(hostsHit)
	st.Scenarios = len(scenarios)
	return buildReport(now, st, truncated, scenarios)
}

// stronger orders exposure findings: severity, then confidence, then ID.
func stronger(a, b finding.Finding) bool {
	if sa, sb := sevPoints(a.Severity), sevPoints(b.Severity); sa != sb {
		return sa > sb
	}
	if ca, cb := confPoints(a.Confidence), confPoints(b.Confidence); ca != cb {
		return ca > cb
	}
	return a.ID < b.ID
}

func sevPoints(s finding.Severity) int {
	switch s {
	case finding.High:
		return 40
	case finding.Medium:
		return 25
	case finding.Low:
		return 10
	}
	return 0
}

func confPoints(c finding.Confidence) int {
	switch c {
	case finding.Confirmed:
		return 20
	case finding.Probable:
		return 10
	}
	return 0
}

// score is a triage order, 0..100: exposure severity (up to 40), exposure
// confidence (up to 20), and how short the escalation path is (up to 40: 40
// for one step, 4 fewer per extra step).
func score(entry finding.Finding, steps int) int {
	short := max(0, 40-4*(steps-1))
	return sevPoints(entry.Severity) + confPoints(entry.Confidence) + short
}

// path is one shortest escalation path.
type path struct{ steps []idgraph.Edge }

// graph is the export indexed for traversal.
type graph struct {
	exp      idgraph.Export
	idx      map[string]int
	id       []string
	label    []string
	adj      [][]arc
	critical []int
}

type arc struct{ to, edge int }

func buildGraph(exp idgraph.Export) *graph {
	g := &graph{exp: exp, idx: map[string]int{}}
	add := func(id, label string, critical bool) {
		g.idx[id] = len(g.id)
		g.id = append(g.id, id)
		g.label = append(g.label, label)
		if critical {
			g.critical = append(g.critical, len(g.id)-1)
		}
	}
	for _, p := range exp.Principals {
		add(p.ID, p.Label, false)
	}
	for _, a := range exp.Assets {
		add(a.ID, a.Label, a.Critical)
	}
	g.adj = make([][]arc, len(g.id))
	for i, e := range exp.Edges {
		u := g.idx[e.From]
		g.adj[u] = append(g.adj[u], arc{to: g.idx[e.To], edge: i})
	}
	// Deterministic neighbour order fixes which shortest path BFS finds.
	for u := range g.adj {
		a := g.adj[u]
		sort.Slice(a, func(i, j int) bool {
			if a[i].to != a[j].to {
				return g.id[a[i].to] < g.id[a[j].to]
			}
			ki, kj := exp.Edges[a[i].edge].Kind, exp.Edges[a[j].edge].Kind
			if ki != kj {
				return ki < kj
			}
			return a[i].edge < a[j].edge
		})
	}
	return g
}

// shortestToCritical runs one breadth-first search from the principal, to a
// depth of maxPathSteps, and returns one shortest path to every reachable
// critical asset (a critical asset that is the start itself is not a path).
func (g *graph) shortestToCritical(principal string) map[int]path {
	s, ok := g.idx[principal]
	if !ok {
		return nil
	}
	dist := make([]int, len(g.id))
	predNode := make([]int, len(g.id))
	predEdge := make([]int, len(g.id))
	for i := range dist {
		dist[i], predNode[i], predEdge[i] = -1, -1, -1
	}
	dist[s] = 0
	queue := []int{s}
	for qi := 0; qi < len(queue); qi++ {
		u := queue[qi]
		if dist[u] >= maxPathSteps {
			continue
		}
		for _, a := range g.adj[u] {
			if dist[a.to] == -1 {
				dist[a.to] = dist[u] + 1
				predNode[a.to] = u
				predEdge[a.to] = a.edge
				queue = append(queue, a.to)
			}
		}
	}
	out := map[int]path{}
	for _, c := range g.critical {
		if dist[c] <= 0 {
			continue
		}
		var rev []idgraph.Edge
		for cur := c; cur != s; cur = predNode[cur] {
			rev = append(rev, g.exp.Edges[predEdge[cur]])
		}
		for i, j := 0, len(rev)-1; i < j; i, j = i+1, j-1 {
			rev[i], rev[j] = rev[j], rev[i]
		}
		out[c] = path{steps: rev}
	}
	return out
}
