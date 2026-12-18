// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package idgraph

import (
	"encoding/json"
	"time"
)

// ReportFormat identifies the evidence format.
const ReportFormat = "ghost.idgraph.v1"

// Step is one access relation on an escalation path.
type Step struct {
	From string `json:"from"`
	To   string `json:"to"`
	Kind string `json:"kind"`
}

// PathResult is one escalation path: from an entry principal, following access
// relations, to a critical asset. Steps is one shortest example path (there may
// be others); its length is the number of relations traversed.
type PathResult struct {
	Entry      string `json:"entry"`
	EntryLabel string `json:"entry_label,omitempty"`
	Asset      string `json:"asset"`
	AssetLabel string `json:"asset_label,omitempty"`
	Steps      []Step `json:"steps"`
}

// Recommendation is an access relation worth cutting, with how many of the
// escalation paths found it lies on. It is a ranking by coverage of the example
// paths, not a proven minimum cut (see Limits).
type Recommendation struct {
	Edge         Step `json:"edge"`
	PathsCovered int  `json:"paths_covered"`
	TotalPaths   int  `json:"total_paths"`
}

// Stats are the counts of the analysis.
type Stats struct {
	Principals int `json:"principals"`
	Assets     int `json:"assets"`
	Edges      int `json:"edges"`
	Entries    int `json:"entries"`
	Critical   int `json:"critical_assets"`
	// ReachablePairs is the number of (entry, critical asset) pairs with at
	// least one escalation path; PathsReported is how many are detailed (capped
	// at maxPairs, hence Truncated).
	ReachablePairs int `json:"reachable_pairs"`
	PathsReported  int `json:"paths_reported"`
}

// Report is the evidence of one analysis. The same export and time give the
// same bytes (§13): every list is produced in a fixed order.
type Report struct {
	Format      string `json:"format"`
	Version     string `json:"version"`
	GeneratedAt string `json:"generated_at"`
	Level       string `json:"level"`
	// Complete is false when the result was truncated at a ceiling: the counts
	// in Stats still describe the whole graph, but Paths lists only the first
	// maxPairs.
	Complete        bool             `json:"complete"`
	Truncated       bool             `json:"truncated"`
	Stats           Stats            `json:"stats"`
	Paths           []PathResult     `json:"paths"`
	Recommendations []Recommendation `json:"recommendations"`
	Limits          []string         `json:"limits"`
}

// Version is the analysis version.
const Version = "0.1.0"

// Marshal encodes the report deterministically.
func (r Report) Marshal() ([]byte, error) { return json.MarshalIndent(r, "", "  ") }

func buildReport(now time.Time, exp Export, entries, criticals, reachablePairs, reported int, truncated bool, paths []PathResult, recs []Recommendation) Report {
	if paths == nil {
		paths = []PathResult{}
	}
	if recs == nil {
		recs = []Recommendation{}
	}
	limits := []string{
		"the analysis reasons only over the relations in the snapshot: a path it does not know about is not reported, and a stale snapshot can both miss paths and show ones already removed",
		"each path is one shortest example; other paths to the same asset may exist, and a recommended cut removes the relation from the paths found, it is not a proven minimum cut",
		"an escalation step is any declared relation; whether a relation is truly exploitable depends on the client's configuration and is for the client to confirm",
		"read-only: this analysis changes nothing; it only reads the client-provided snapshot",
	}
	return Report{
		Format: ReportFormat, Version: Version, GeneratedAt: now.UTC().Format(time.RFC3339), Level: "L2",
		Complete: !truncated, Truncated: truncated,
		Stats: Stats{
			Principals: len(exp.Principals), Assets: len(exp.Assets), Edges: len(exp.Edges),
			Entries: entries, Critical: criticals, ReachablePairs: reachablePairs, PathsReported: reported,
		},
		Paths: paths, Recommendations: recs, Limits: limits,
	}
}
