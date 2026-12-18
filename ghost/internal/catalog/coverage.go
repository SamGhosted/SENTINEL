// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package catalog

import (
	"encoding/json"
	"sort"
)

// CoverageFormat identifies the coverage-map format.
const CoverageFormat = "ghost.catalog.coverage.v1"

// Count is a covered/total pair.
type Count struct {
	Total   int `json:"total"`
	Covered int `json:"covered"`
	Gaps    int `json:"gaps"`
}

func (c *Count) add(covered bool) {
	c.Total++
	if covered {
		c.Covered++
	} else {
		c.Gaps++
	}
}

// Entry is a compact view of a technique for the map's lists.
type Entry struct {
	ID     string `json:"id"`
	Title  string `json:"title"`
	Domain Domain `json:"domain"`
	Level  string `json:"level"`
	Engine string `json:"engine,omitempty"`
}

// CoverageReport is the methodology coverage map: how much of the catalogue a
// GHOST engine performs today, broken down by domain, level and framework, with
// the explicit lists of what is covered and what is a gap. It is fully
// deterministic.
type CoverageReport struct {
	Format  string `json:"format"`
	Version string `json:"version"`
	Overall Count  `json:"overall"`
	// ByDomain, ByLevel and ByFramework are keyed maps rendered in sorted order
	// by json.Marshal (Go sorts string map keys).
	ByDomain    map[string]Count `json:"by_domain"`
	ByLevel     map[string]Count `json:"by_level"`
	ByFramework map[string]Count `json:"by_framework"`
	Covered     []Entry          `json:"covered"`
	Gaps        []Entry          `json:"gaps"`
}

// Marshal encodes the report deterministically.
func (r CoverageReport) Marshal() ([]byte, error) { return json.MarshalIndent(r, "", "  ") }

// Coverage computes the coverage map of a set of techniques (typically
// Catalog()). A technique counts toward a framework bucket if it cites that
// framework at least once.
func Coverage(ts []Technique) CoverageReport {
	r := CoverageReport{
		Format: CoverageFormat, Version: Version,
		ByDomain: map[string]Count{}, ByLevel: map[string]Count{}, ByFramework: map[string]Count{},
		Covered: []Entry{}, Gaps: []Entry{},
	}
	for _, t := range ts {
		cov := t.Covered()
		r.Overall.add(cov)
		addKeyed(r.ByDomain, string(t.Domain), cov)
		addKeyed(r.ByLevel, t.Level.String(), cov)
		seen := map[Framework]bool{}
		for _, ref := range t.Refs {
			if !seen[ref.Framework] {
				seen[ref.Framework] = true
				addKeyed(r.ByFramework, string(ref.Framework), cov)
			}
		}
		e := Entry{ID: t.ID, Title: t.Title, Domain: t.Domain, Level: t.Level.String(), Engine: t.Engine}
		if cov {
			r.Covered = append(r.Covered, e)
		} else {
			r.Gaps = append(r.Gaps, e)
		}
	}
	sort.Slice(r.Covered, func(i, j int) bool { return r.Covered[i].ID < r.Covered[j].ID })
	sort.Slice(r.Gaps, func(i, j int) bool { return r.Gaps[i].ID < r.Gaps[j].ID })
	return r
}

func addKeyed(m map[string]Count, key string, covered bool) {
	c := m[key]
	c.add(covered)
	m[key] = c
}

// Version is the catalogue version.
const Version = "0.1.0"
