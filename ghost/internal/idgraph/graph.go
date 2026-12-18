// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package idgraph

import (
	"sort"
	"time"
)

// Result ceilings: an analysis reports at most this many escalation paths and
// recommended cuts, so the evidence stays bounded even on a dense graph.
const (
	maxPairs           = 20000
	maxRecommendations = 25
)

type arc struct {
	to   int
	edge int // index into Export.Edges
}

// Analyze computes the escalation paths and recommended cuts of a parsed,
// validated snapshot. It is pure: the only non-deterministic input, the
// generation time, is passed in. The same export and the same time give the
// same report.
func Analyze(exp Export, now time.Time) Report {
	n := len(exp.Principals) + len(exp.Assets)
	idx := make(map[string]int, n)
	nodeID := make([]string, 0, n)
	nodeLabel := make([]string, 0, n)
	isEntry := make([]bool, 0, n)
	isCritical := make([]bool, 0, n)
	add := func(id, label string, entry, critical bool) {
		idx[id] = len(nodeID)
		nodeID = append(nodeID, id)
		nodeLabel = append(nodeLabel, label)
		isEntry = append(isEntry, entry)
		isCritical = append(isCritical, critical)
	}
	for _, p := range exp.Principals {
		add(p.ID, p.Label, p.Entry, false)
	}
	for _, a := range exp.Assets {
		add(a.ID, a.Label, false, a.Critical)
	}

	adj := make([][]arc, len(nodeID))
	for i, e := range exp.Edges {
		u, v := idx[e.From], idx[e.To]
		adj[u] = append(adj[u], arc{to: v, edge: i})
	}
	// Deterministic neighbour order: by target id, then edge kind, then the
	// edge's position in the export. This fixes which shortest path BFS finds.
	for u := range adj {
		a := adj[u]
		sort.Slice(a, func(i, j int) bool {
			if a[i].to != a[j].to {
				return nodeID[a[i].to] < nodeID[a[j].to]
			}
			if exp.Edges[a[i].edge].Kind != exp.Edges[a[j].edge].Kind {
				return exp.Edges[a[i].edge].Kind < exp.Edges[a[j].edge].Kind
			}
			return a[i].edge < a[j].edge
		})
	}

	entries := sortedNodes(nodeID, isEntry)
	criticals := sortedNodes(nodeID, isCritical)

	// Reusable BFS buffers.
	dist := make([]int, len(nodeID))
	predNode := make([]int, len(nodeID))
	predEdge := make([]int, len(nodeID))
	queue := make([]int, 0, len(nodeID))

	var paths []PathResult
	edgeCount := make([]int, len(exp.Edges))
	truncated := false
	reachablePairs := 0

	for _, s := range entries {
		for i := range dist {
			dist[i], predNode[i], predEdge[i] = -1, -1, -1
		}
		queue = queue[:0]
		queue = append(queue, s)
		dist[s] = 0
		for qi := 0; qi < len(queue); qi++ {
			u := queue[qi]
			for _, a := range adj[u] {
				if dist[a.to] == -1 {
					dist[a.to] = dist[u] + 1
					predNode[a.to] = u
					predEdge[a.to] = a.edge
					queue = append(queue, a.to)
				}
			}
		}
		for _, c := range criticals {
			if dist[c] <= 0 { // unreachable, or the node is itself (a critical asset is never an entry)
				continue
			}
			reachablePairs++
			if len(paths) >= maxPairs {
				truncated = true
				continue
			}
			steps := reconstruct(predNode, predEdge, s, c)
			for _, st := range steps {
				edgeCount[st.edge]++
			}
			paths = append(paths, PathResult{
				Entry: nodeID[s], EntryLabel: nodeLabel[s],
				Asset: nodeID[c], AssetLabel: nodeLabel[c],
				Steps: toSteps(exp, steps),
			})
		}
	}

	return buildReport(now, exp, len(entries), len(criticals), reachablePairs, len(paths), truncated, paths, recommend(exp, edgeCount, len(paths)))
}

// step is one edge on a reconstructed path (kept with its edge index so edge
// frequency can be counted before the public Step form is built).
type step struct {
	edge int
}

// reconstruct walks predecessors from the asset back to the entry and returns
// the path's edges in entry→asset order.
func reconstruct(predNode, predEdge []int, s, c int) []step {
	var rev []step
	for cur := c; cur != s; cur = predNode[cur] {
		rev = append(rev, step{edge: predEdge[cur]})
	}
	// rev is asset→entry; reverse it.
	for i, j := 0, len(rev)-1; i < j; i, j = i+1, j-1 {
		rev[i], rev[j] = rev[j], rev[i]
	}
	return rev
}

func toSteps(exp Export, steps []step) []Step {
	out := make([]Step, len(steps))
	for i, s := range steps {
		e := exp.Edges[s.edge]
		out[i] = Step(e)
	}
	return out
}

// recommend ranks the edges that appear on the most example escalation paths.
// This is a heuristic ("cutting this relation removes it from N of the paths
// found"), not a proven minimum cut, and the report says so.
func recommend(exp Export, edgeCount []int, totalPaths int) []Recommendation {
	type ec struct {
		edge, count int
	}
	var ranked []ec
	for i, c := range edgeCount {
		if c > 0 {
			ranked = append(ranked, ec{i, c})
		}
	}
	sort.Slice(ranked, func(i, j int) bool {
		if ranked[i].count != ranked[j].count {
			return ranked[i].count > ranked[j].count
		}
		return ranked[i].edge < ranked[j].edge // stable, deterministic tie-break
	})
	if len(ranked) > maxRecommendations {
		ranked = ranked[:maxRecommendations]
	}
	out := make([]Recommendation, len(ranked))
	for i, r := range ranked {
		e := exp.Edges[r.edge]
		out[i] = Recommendation{
			Edge: Step(e), PathsCovered: r.count, TotalPaths: totalPaths,
		}
	}
	return out
}

// sortedNodes returns the indices whose flag is set, ordered by node id.
func sortedNodes(nodeID []string, flag []bool) []int {
	var out []int
	for i, on := range flag {
		if on {
			out = append(out, i)
		}
	}
	sort.Slice(out, func(i, j int) bool { return nodeID[out[i]] < nodeID[out[j]] })
	return out
}
