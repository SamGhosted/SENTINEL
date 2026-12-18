// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package detectcheck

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

	// RuleTechniqueReplayed records one replayed technique. It is not a
	// weakness but the reference trace of what was emitted: severity is info
	// and confidence confirmed (the request was written, as the egress
	// ledger also shows).
	RuleTechniqueReplayed = "DETECTCHECK-TECHNIQUE-REPLAYED"
)

// Findings is the adapter to the common representation (§13). It reads the
// replay report this engine produced (Result.Evidence) and leaves it
// untouched. Every technique whose request was emitted becomes one
// informational record; one that could not be emitted is not reported.
func Findings(evidence []byte) (finding.Batch, error) {
	if len(evidence) == 0 || len(evidence) > maxEvidence {
		return finding.Batch{}, errors.New("detectcheck: evidence is empty or too large")
	}
	var rep Report
	dec := json.NewDecoder(bytes.NewReader(evidence))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&rep); err != nil {
		return finding.Batch{}, fmt.Errorf("detectcheck: not a detectcheck report: %w", err)
	}
	if rep.Format != ReportFormat {
		return finding.Batch{}, errors.New("detectcheck: not a detectcheck report")
	}
	sum := sha256.Sum256(evidence)
	repSHA := hex.EncodeToString(sum[:])
	out := []finding.Finding{}
	for ai, a := range rep.Addresses {
		for ti, t := range a.Techniques {
			if !t.Emitted {
				continue
			}
			excerpt, err := json.Marshal(t)
			if err != nil {
				return finding.Batch{}, err
			}
			target := fmt.Sprintf("%s://%s:%d%s", rep.Scheme, a.Address, a.Port, t.Path)
			fd, err := finding.New(finding.Draft{
				Engine: Name, Technique: TechniqueDetectionReplay, Target: target, Rule: RuleTechniqueReplayed,
				Title:      fmt.Sprintf("Technique %s replayed on %s (reference trace)", t.AttckID, t.Path),
				Severity:   finding.Info,
				Confidence: finding.Confirmed,
				// Two techniques may share a path: the identifier tells them apart.
				Key: t.AttckID,
				EvidenceOf: finding.Evidence{
					Ref:    finding.Ref(repSHA, fmt.Sprintf("/addresses/%d/techniques/%d", ai, ti)),
					SHA256: finding.Digest(string(excerpt)),
				},
				ObservedAt: rep.GeneratedAt,
			})
			if err != nil {
				return finding.Batch{}, err
			}
			out = append(out, fd)
		}
	}
	finding.Sort(out)
	return finding.Batch{Findings: out, Complete: rep.Complete}, nil
}
