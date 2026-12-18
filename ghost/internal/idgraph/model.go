// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package idgraph

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// ExportFormat identifies the input snapshot format.
const ExportFormat = "ghost.idgraph.export.v1"

// Ceilings, whatever the input. They bound memory and running time: the
// analysis is reachability-based (polynomial), and these keep even a hostile or
// mistaken export from turning it into something unbounded.
const (
	maxExportBytes = 32 << 20
	maxNodes       = 50000 // principals + assets
	maxEdges       = 200000
	maxEntries     = 5000
	maxIDBytes     = 200
	maxLabelBytes  = 200
	maxKindBytes   = 40
)

// principalKinds is the accepted set of principal kinds; "other" is the escape
// hatch for a model GHOST does not name.
var principalKinds = map[string]bool{
	"user": true, "group": true, "role": true, "service": true, "computer": true, "other": true,
}

// Principal is an identity in the snapshot.
type Principal struct {
	ID    string `json:"id"`
	Kind  string `json:"kind"`
	Label string `json:"label,omitempty"`
	// Entry marks a principal an attacker is assumed to be able to act as at
	// the start (for example "any authenticated user", or a known foothold).
	Entry bool `json:"entry,omitempty"`
}

// Asset is a resource in the snapshot. Only the critical ones are escalation
// targets.
type Asset struct {
	ID       string `json:"id"`
	Label    string `json:"label,omitempty"`
	Critical bool   `json:"critical,omitempty"`
}

// Edge is one directed access relation: holding From grants a step toward To
// (membership, an assumable role, control, a password reset, ownership…). Kind
// is informative and carried into the evidence; the analysis treats every edge
// as one escalation step whatever its kind.
type Edge struct {
	From string `json:"from"`
	To   string `json:"to"`
	Kind string `json:"kind"`
}

// Export is the client-provided snapshot.
type Export struct {
	Format     string      `json:"format"`
	Principals []Principal `json:"principals"`
	Assets     []Asset     `json:"assets"`
	Edges      []Edge      `json:"edges"`
}

// ParseExport decodes and validates a snapshot. It rejects anything malformed,
// over a ceiling, or internally inconsistent (a duplicate id, an edge to an
// unknown node): the analysis only ever runs on a well-formed graph.
func ParseExport(data []byte) (Export, error) {
	var exp Export
	if len(data) == 0 || len(data) > maxExportBytes {
		return exp, errors.New("idgraph: export is empty or too large")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&exp); err != nil {
		return exp, fmt.Errorf("idgraph: cannot parse export: %w", err)
	}
	if exp.Format != ExportFormat {
		return exp, fmt.Errorf("idgraph: unexpected format %q", clip(exp.Format))
	}
	if len(exp.Principals)+len(exp.Assets) > maxNodes {
		return exp, fmt.Errorf("idgraph: more than %d nodes", maxNodes)
	}
	if len(exp.Edges) > maxEdges {
		return exp, fmt.Errorf("idgraph: more than %d edges", maxEdges)
	}

	ids := make(map[string]bool, len(exp.Principals)+len(exp.Assets))
	entries := 0
	addID := func(id, what string) error {
		if !validID(id) {
			return fmt.Errorf("idgraph: invalid %s id %q", what, clip(id))
		}
		if ids[id] {
			return fmt.Errorf("idgraph: duplicate id %q", clip(id))
		}
		ids[id] = true
		return nil
	}
	for _, p := range exp.Principals {
		if err := addID(p.ID, "principal"); err != nil {
			return exp, err
		}
		if !principalKinds[p.Kind] {
			return exp, fmt.Errorf("idgraph: principal %q has unknown kind %q", clip(p.ID), clip(p.Kind))
		}
		if !validLabel(p.Label) {
			return exp, fmt.Errorf("idgraph: principal %q has an invalid label", clip(p.ID))
		}
		if p.Entry {
			entries++
		}
	}
	for _, a := range exp.Assets {
		if err := addID(a.ID, "asset"); err != nil {
			return exp, err
		}
		if !validLabel(a.Label) {
			return exp, fmt.Errorf("idgraph: asset %q has an invalid label", clip(a.ID))
		}
	}
	if entries > maxEntries {
		return exp, fmt.Errorf("idgraph: more than %d entry principals", maxEntries)
	}
	for i, e := range exp.Edges {
		if !ids[e.From] || !ids[e.To] {
			return exp, fmt.Errorf("idgraph: edge %d refers to an unknown node (%q -> %q)", i, clip(e.From), clip(e.To))
		}
		if !validKind(e.Kind) {
			return exp, fmt.Errorf("idgraph: edge %d has an invalid kind %q", i, clip(e.Kind))
		}
	}
	return exp, nil
}

// validID accepts a non-empty run of printable ASCII (no control byte) within
// the length bound: directory and cloud identifiers vary widely, so the rule is
// "printable and bounded", not a narrow charset.
func validID(s string) bool {
	if s == "" || len(s) > maxIDBytes {
		return false
	}
	return printableASCII(s)
}

func validLabel(s string) bool { return len(s) <= maxLabelBytes && printableASCII(s) }

// validKind accepts a short identifier: letters, digits, "_", "-", or empty.
func validKind(s string) bool {
	if len(s) > maxKindBytes {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '_', c == '-':
		default:
			return false
		}
	}
	return true
}

func printableASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

func clip(s string) string {
	if len(s) > 40 {
		return s[:40] + "…"
	}
	return strings.TrimSpace(s)
}
