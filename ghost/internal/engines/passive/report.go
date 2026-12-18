// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package passive

import (
	"encoding/json"
	"fmt"
)

// Confidence follows architecture §13.
type Confidence string

const (
	Confirmed   Confidence = "confirmed"   // shown directly by the analysed data
	Probable    Confidence = "probable"    // deduced, e.g. from the absence of a record in a snapshot
	Theoretical Confidence = "theoretical" // possible, not verifiable from this data
)

// Finding is one weakness (or observation) with its proof.
type Finding struct {
	ID         string     `json:"id"`
	Title      string     `json:"title"`
	Severity   string     `json:"severity"` // info, low, medium, high
	Confidence Confidence `json:"confidence"`
	// Evidence is the excerpt of the input that supports the finding, so a
	// reader can check it. It never contains secrets: cookie values and
	// credentials are not copied.
	Evidence string `json:"evidence"`
}

// Report is the structured result. It holds no wall-clock time: the
// reference time is the request's, so the same request gives the same bytes.
type Report struct {
	Engine        string            `json:"engine"`
	Version       string            `json:"version"`
	Technique     string            `json:"technique"`
	Subject       string            `json:"subject"`
	Source        string            `json:"source,omitempty"`
	InputSHA256   string            `json:"input_sha256"`
	ReferenceTime string            `json:"reference_time"`
	Observations  map[string]string `json:"observations,omitempty"`
	Findings      []Finding         `json:"findings"`
}

// Marshal is the canonical encoding (struct order, sorted map keys).
func (r Report) Marshal() ([]byte, error) {
	if r.Findings == nil {
		r.Findings = []Finding{}
	}
	return json.Marshal(r)
}

// Summary is the short non-sensitive line that reaches the ledger.
func (r Report) Summary() string {
	n := map[Confidence]int{}
	for _, f := range r.Findings {
		n[f.Confidence]++
	}
	return fmt.Sprintf("%s/%s: %d findings (%d confirmed, %d probable, %d theoretical)",
		Name, r.Technique, len(r.Findings), n[Confirmed], n[Probable], n[Theoretical])
}
