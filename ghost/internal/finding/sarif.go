// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package finding

import (
	"encoding/json"
	"errors"
	"sort"
)

// SARIF 2.1.0 (OASIS) export. Only the subset a ticketing or code-scanning
// tool needs; no network call, the caller writes the bytes where it wants.
const (
	sarifVersion = "2.1.0"
	sarifSchema  = "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json"
	// FingerprintKey names the stable identity in partialFingerprints, so a
	// tool can follow the same finding from one upload to the next.
	FingerprintKey = "ghostFindingId/v1"
	toolName       = "GHOST"
)

type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool       sarifTool      `json:"tool"`
	Results    []sarifResult  `json:"results"`
	Properties map[string]any `json:"properties,omitempty"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string      `json:"name"`
	InformationURI string      `json:"informationUri,omitempty"`
	Rules          []sarifRule `json:"rules"`
}

type sarifRule struct {
	ID               string         `json:"id"`
	Name             string         `json:"name,omitempty"`
	ShortDescription sarifText      `json:"shortDescription"`
	Properties       map[string]any `json:"properties,omitempty"`
}

type sarifText struct {
	Text string `json:"text"`
}

type sarifResult struct {
	RuleID              string            `json:"ruleId"`
	RuleIndex           int               `json:"ruleIndex"`
	Level               string            `json:"level"`
	Message             sarifText         `json:"message"`
	Locations           []sarifLocation   `json:"locations"`
	PartialFingerprints map[string]string `json:"partialFingerprints"`
	Properties          map[string]any    `json:"properties"`
}

type sarifLocation struct {
	LogicalLocations []sarifLogical `json:"logicalLocations"`
}

type sarifLogical struct {
	Name string `json:"name"`
	Kind string `json:"kind"`
}

func sarifLevel(s Severity) string {
	switch s {
	case High:
		return "error"
	case Medium:
		return "warning"
	}
	return "note" // low, info
}

// securitySeverity is the 0-10 score code-scanning tools read from
// properties["security-severity"], derived from our four levels only.
func securitySeverity(s Severity) string {
	switch s {
	case High:
		return "8.0"
	case Medium:
		return "5.5"
	case Low:
		return "3.0"
	}
	return "0.0"
}

// SARIF encodes the set as a SARIF 2.1.0 log. Rules and results are sorted,
// there is no clock reading and no map with unsorted iteration in the
// output: the same set gives the same bytes. The version of the tool is a
// parameter so that the document says which build produced it.
func (s Set) SARIF(toolVersion string) ([]byte, error) {
	if !versionRe.MatchString(toolVersion) {
		return nil, errors.New("finding: tool version is not a plain version string")
	}
	s, err := s.canonical()
	if err != nil {
		return nil, err
	}
	type ruleInfo struct {
		title string
		sev   Severity
	}
	rules := map[string]ruleInfo{}
	for _, f := range s.Findings {
		// One rule per (engine, rule): the most serious severity seen gives
		// the rule's score; the title is the first in canonical order.
		id := f.Engine + "/" + f.Rule
		if r, ok := rules[id]; !ok || f.Severity.rank() < r.sev.rank() {
			title := f.Title
			if ok {
				title = r.title
			}
			rules[id] = ruleInfo{title, f.Severity}
		}
	}
	ids := make([]string, 0, len(rules))
	for id := range rules {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	index := map[string]int{}
	driver := sarifDriver{Name: toolName, Rules: make([]sarifRule, 0, len(ids))}
	for i, id := range ids {
		index[id] = i
		driver.Rules = append(driver.Rules, sarifRule{
			ID: id, Name: id, ShortDescription: sarifText{rules[id].title},
			Properties: map[string]any{"security-severity": securitySeverity(rules[id].sev)},
		})
	}
	run := sarifRun{
		Tool:    sarifTool{Driver: driver},
		Results: make([]sarifResult, 0, len(s.Findings)),
		Properties: map[string]any{
			"ghost:engine": s.Source.Engine, "ghost:technique": s.Source.Technique,
			"ghost:basis": s.Source.Basis, "ghost:generatedAt": s.GeneratedAt,
			"ghost:toolVersion": toolVersion,
		},
	}
	for _, f := range s.Findings {
		id := f.Engine + "/" + f.Rule
		run.Results = append(run.Results, sarifResult{
			RuleID: id, RuleIndex: index[id], Level: sarifLevel(f.Severity),
			Message:             sarifText{f.Title + " [" + string(f.Confidence) + "]"},
			Locations:           []sarifLocation{{LogicalLocations: []sarifLogical{{Name: f.Target, Kind: "resource"}}}},
			PartialFingerprints: map[string]string{FingerprintKey: f.ID},
			Properties: map[string]any{
				"confidence": string(f.Confidence), "severity": string(f.Severity),
				"ghost:technique": f.Technique, "ghost:observedAt": f.ObservedAt,
				"ghost:evidenceRef": f.Evidence.Ref, "ghost:evidenceSha256": f.Evidence.SHA256,
			},
		})
	}
	b, err := json.MarshalIndent(sarifLog{Schema: sarifSchema, Version: sarifVersion, Runs: []sarifRun{run}}, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

// Marshal encodes a comparison with a final newline.
func (c Comparison) Marshal() ([]byte, error) {
	b, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}
