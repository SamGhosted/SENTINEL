// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package discovery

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
	maxEvidence = 32 << 20

	// RuleServiceExposed is the single rule of this engine: an inventory
	// reports what answers, it does not judge it. Severity is info; the
	// confidence is the one the engine gave the identification.
	RuleServiceExposed = "DISC-SERVICE-EXPOSED"
)

// Findings is the adapter to the common representation (§13). It reads the
// report this engine produced (Result.Evidence) and leaves it untouched.
// Each open service becomes one informational finding on "address:port/tcp",
// so a service that disappears or appears between two runs shows in a
// comparison (identity: the port, not the service name). The banner is never copied: the proof digest covers the
// service entry, whose banner is already truncated by the engine.
func Findings(evidence []byte) (finding.Batch, error) {
	if len(evidence) == 0 || len(evidence) > maxEvidence {
		return finding.Batch{}, errors.New("discovery: evidence is empty or too large")
	}
	var rep Report
	dec := json.NewDecoder(bytes.NewReader(evidence))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&rep); err != nil {
		return finding.Batch{}, fmt.Errorf("discovery: not a discovery report: %w", err)
	}
	if rep.Format != ReportFormat {
		return finding.Batch{}, errors.New("discovery: not a discovery report")
	}
	sum := sha256.Sum256(evidence)
	repSHA := hex.EncodeToString(sum[:])
	out := []finding.Finding{}
	for hi, h := range rep.Hosts {
		for si, s := range h.Services {
			excerpt, err := json.Marshal(s)
			if err != nil {
				return finding.Batch{}, err
			}
			target := fmt.Sprintf("%s:%d/%s", h.Address, s.Port, s.Protocol)
			fd, err := finding.New(finding.Draft{
				Engine: Name, Technique: Technique, Target: target, Rule: RuleServiceExposed,
				Title:    fmt.Sprintf("Service joignable sur le port %d/%s", s.Port, s.Protocol),
				Severity: finding.Info, Confidence: finding.Confidence(s.Confidence),
				// Identity = the open port (address:port/protocol, the
				// target): the identification of the service may vary between
				// runs (late banner, guess from the port convention), and a
				// port that stays open must never show as gone. A change of
				// identification shows as a change of confidence.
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
