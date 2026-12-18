// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package remediate

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/SamGhosted/SENTINEL/ghost/internal/finding"
)

const (
	maxEvidence = 8 << 20

	// RuleChangeApplied: the declared change was submitted and kept. This is not
	// a weakness: it is the trace of an action GHOST took on the client system.
	RuleChangeApplied = "REMEDIATE-CHANGE-APPLIED"
	// RuleChangeRolledBack: the change was submitted and the declared rollback
	// ran (or was attempted). Also an action trace, not a weakness.
	RuleChangeRolledBack = "REMEDIATE-CHANGE-ROLLED-BACK"
)

// Findings is the adapter to the common representation (§13). It reads the
// report this engine produced (Result.Evidence) and leaves it untouched. Every
// execution yields exactly one Info/Confirmed finding: the record of the
// reversible action performed on the endpoint, with its outcome. It documents
// an action, it does not claim a weakness. No response content is in it.
func Findings(evidence []byte) (finding.Batch, error) {
	if len(evidence) == 0 || len(evidence) > maxEvidence {
		return finding.Batch{}, errors.New("remediate: evidence is empty or too large")
	}
	var rep Report
	dec := json.NewDecoder(bytes.NewReader(evidence))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&rep); err != nil {
		return finding.Batch{}, fmt.Errorf("remediate: not a remediate report: %w", err)
	}
	if rep.Format != ReportFormat {
		return finding.Batch{}, errors.New("remediate: not a remediate report")
	}
	sum := sha256.Sum256(evidence)
	repSHA := hex.EncodeToString(sum[:])

	rule := RuleChangeApplied
	title := fmt.Sprintf("Approved reversible change applied: %s %s (status %d), kept", rep.Change.Method, rep.Change.Endpoint, rep.Change.Status)
	if rep.Outcome != OutcomeApplied {
		rule = RuleChangeRolledBack
		title = fmt.Sprintf("Approved reversible change %s %s (status %d) did not hold: %s (rollback %s %s, status %d)",
			rep.Change.Method, rep.Change.Endpoint, rep.Change.Status, rep.Outcome,
			rep.Rollback.Plan.Method, rep.Rollback.Plan.Endpoint, rep.Rollback.Plan.Status)
	}
	excerpt, err := json.Marshal(struct {
		Change   Request  `json:"change"`
		Rollback Rollback `json:"rollback"`
		Outcome  string   `json:"outcome"`
	}{rep.Change, rep.Rollback, rep.Outcome})
	if err != nil {
		return finding.Batch{}, err
	}
	target := fmt.Sprintf("%s://%s:%d%s", rep.Scheme, rep.Address, rep.Port, rep.Change.Endpoint)
	fd, err := finding.New(finding.Draft{
		Engine: Name, Technique: TechniqueReversibleConfigChange, Target: target, Rule: rule, Title: title,
		Severity: finding.Info, Confidence: finding.Confirmed,
		// Identity is the target, method and outcome class: the same approved
		// change observed again is the same record.
		Key: rep.Change.Method,
		EvidenceOf: finding.Evidence{
			Ref:    finding.Ref(repSHA, "/change"),
			SHA256: finding.Digest(string(excerpt)),
		},
		ObservedAt: rep.GeneratedAt,
	})
	if err != nil {
		return finding.Batch{}, err
	}
	return finding.Batch{Findings: []finding.Finding{fd}, Complete: rep.Complete}, nil
}
