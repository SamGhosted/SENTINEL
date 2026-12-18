// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package attackpath

import (
	"encoding/json"
	"time"
)

// ReportFormat identifies the evidence format.
const ReportFormat = "ghost.attackpath.v1"

// Version is the analysis version.
const Version = "0.1.0"

// Step is one access relation on the escalation part of a scenario.
type Step struct {
	From string `json:"from"`
	To   string `json:"to"`
	Kind string `json:"kind"`
}

// EntryFinding is the exposure finding a scenario starts from.
type EntryFinding struct {
	ID         string `json:"id"`
	Rule       string `json:"rule"`
	Target     string `json:"target"`
	Severity   string `json:"severity"`
	Confidence string `json:"confidence"`
}

// Scenario is one path hypothesis: an exposure on Host, the identity bound to
// that host, and one shortest escalation path from it to a critical asset.
// It is a hypothesis, not a proof (Hypothesis is always true).
type Scenario struct {
	Rank  int          `json:"rank"`
	Score int          `json:"score"`
	Host  string       `json:"host"`
	Entry EntryFinding `json:"entry_finding"`
	// OtherEntries counts the other exposure findings on the same host; the
	// scenario keeps the strongest one as its entry.
	OtherEntries int    `json:"other_entry_findings"`
	Principal    string `json:"principal"`
	Asset        string `json:"asset"`
	AssetLabel   string `json:"asset_label,omitempty"`
	Steps        []Step `json:"steps"`
	Hypothesis   bool   `json:"hypothesis"`
	Note         string `json:"note"`
}

// Stats are the counts of the analysis.
type Stats struct {
	Findings         int `json:"findings"`
	ExposureFindings int `json:"exposure_findings"`
	Bindings         int `json:"bindings"`
	HostsExposed     int `json:"hosts_exposed"`
	CriticalAssets   int `json:"critical_assets"`
	Scenarios        int `json:"scenarios"`
}

// Report is the evidence of one analysis. The same input and time give the
// same bytes (§13): every list is produced in a fixed order.
type Report struct {
	Format      string `json:"format"`
	Version     string `json:"version"`
	GeneratedAt string `json:"generated_at"`
	Level       string `json:"level"`
	// Complete is false when scenarios were cut at the ceiling.
	Complete  bool       `json:"complete"`
	Truncated bool       `json:"truncated"`
	Stats     Stats      `json:"stats"`
	Scenarios []Scenario `json:"scenarios"`
	Limits    []string   `json:"limits"`
}

// Marshal encodes the report deterministically.
func (r Report) Marshal() ([]byte, error) { return json.MarshalIndent(r, "", "  ") }

const scenarioNote = "hypothesis, not proven: the exposure and the escalation path were established separately, and nothing here shows that one leads to the other"

func buildReport(now time.Time, st Stats, truncated bool, sc []Scenario) Report {
	if sc == nil {
		sc = []Scenario{}
	}
	return Report{
		Format: ReportFormat, Version: Version, GeneratedAt: now.UTC().Format(time.RFC3339), Level: "L2",
		Complete: !truncated, Truncated: truncated, Stats: st, Scenarios: sc,
		Limits: []string{
			"offline and read-only: this analysis reads one input document; it opens no connection and runs nothing",
			"every scenario is a hypothesis built from a client-declared host-to-identity binding; it is not a demonstrated attack path and not a claim that the exposure can be used to act as the identity",
			"each scenario uses one shortest escalation path and the strongest exposure finding of the host; other paths and findings may exist",
			"the score orders scenarios for triage (exposure severity and confidence, shortness of the path); it is not a probability",
			"only escalation paths of at most 12 steps and at most 500 scenarios are reported",
		},
	}
}
