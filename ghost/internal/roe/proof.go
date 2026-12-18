// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package roe

import (
	"fmt"
	"strings"
)

// ProofRules are the rules every proof of a weakness follows; they are
// printed in the convention and in the report.
var ProofRules = []string{
	"show that the weakness exists, never use it beyond what that requires",
	"keep the minimal proof (a response, a screenshot) and its SHA-256, never the client's data",
	"mask any personal or secret data appearing in a proof before it is stored",
	"leave nothing installed, changed or created on the client's systems; if a test account or file was agreed, remove it and record it",
	"stop and call the client's emergency contact at the first sign of disruption",
}

// Proof records how a weakness was demonstrated.
type Proof struct {
	FindingID   string `json:"finding_id"`
	Step        Step   `json:"step"`
	Description string `json:"description"`     // what was shown, in plain words
	EvidenceSHA string `json:"evidence_sha256"` // digest of the stored, masked proof
	DataKept    string `json:"data_kept"`       // "none" or "masked"
	Cleanup     string `json:"cleanup"`         // "nothing-to-clean" or what was removed
	Disruption  bool   `json:"disruption"`      // any impact seen on the service
}

// Problems lists what makes a proof record unacceptable.
func (p Proof) Problems() []string {
	var r []string
	if p.FindingID == "" || strings.TrimSpace(p.Description) == "" {
		r = append(r, "finding and description required")
	}
	if len(p.EvidenceSHA) != 64 {
		r = append(r, "evidence_sha256 required")
	}
	if p.DataKept != "none" && p.DataKept != "masked" {
		r = append(r, fmt.Sprintf("data_kept must be none or masked, not %q", p.DataKept))
	}
	if strings.TrimSpace(p.Cleanup) == "" {
		r = append(r, "cleanup must be stated (nothing-to-clean or what was removed)")
	}
	if p.Disruption {
		r = append(r, "a disruption was seen: the incident procedure of the convention applies before any further step")
	}
	return r
}
