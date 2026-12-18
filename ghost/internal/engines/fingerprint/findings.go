// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package fingerprint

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

	// RuleService is the engine's only rule: a record of what answers, not a
	// weakness. Severity is info; the confidence is the one the engine gave
	// the identification.
	RuleService = "FINGERPRINT-SERVICE"
)

// Findings is the adapter to the common representation (§13). It reads the
// report this engine produced (Result.Evidence) and leaves it untouched.
// Each identified service becomes one informational finding on
// "address:port/tcp". Ports left "unidentified" are not reported. The banner
// is never copied into a finding: the proof digest covers the service entry,
// whose banner is already bounded by the engine.
func Findings(evidence []byte) (finding.Batch, error) {
	if len(evidence) == 0 || len(evidence) > maxEvidence {
		return finding.Batch{}, errors.New("fingerprint: evidence is empty or too large")
	}
	var rep Report
	dec := json.NewDecoder(bytes.NewReader(evidence))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&rep); err != nil {
		return finding.Batch{}, fmt.Errorf("fingerprint: not a fingerprint report: %w", err)
	}
	if rep.Format != ReportFormat {
		return finding.Batch{}, errors.New("fingerprint: not a fingerprint report")
	}
	sum := sha256.Sum256(evidence)
	repSHA := hex.EncodeToString(sum[:])
	out := []finding.Finding{}
	for hi, h := range rep.Hosts {
		for si, s := range h.Services {
			if s.Service == unidentified {
				continue
			}
			excerpt, err := json.Marshal(s)
			if err != nil {
				return finding.Batch{}, err
			}
			target := fmt.Sprintf("%s:%d/%s", h.Address, s.Port, s.Protocol)
			fd, err := finding.New(finding.Draft{
				Engine: Name, Technique: Technique, Target: target, Rule: RuleService,
				Title:    fmt.Sprintf("Service identifié sur le port %d/%s : %s", s.Port, s.Protocol, s.Service),
				Severity: finding.Info, Confidence: finding.Confidence(s.Confidence),
				// Identity = the endpoint: a version change shows as a
				// change of evidence, not as a service that disappeared.
				Key: "",
				EvidenceOf: finding.Evidence{
					Ref:    finding.Ref(repSHA, fmt.Sprintf("/hosts/%d/services/%d", hi, si)),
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
