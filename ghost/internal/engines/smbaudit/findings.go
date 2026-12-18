// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package smbaudit

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/SamGhosted/SENTINEL/ghost/internal/finding"
)

const maxEvidence = 32 << 20

// Rules. Each is raised only from a response the engine actually parsed; a
// port where nothing was negotiated yields no finding (the honest note is in
// the evidence, not asserted as a weakness).
const (
	// RuleSMBv1Enabled: the service answered the legacy SMBv1 negotiation.
	RuleSMBv1Enabled = "SMBAUDIT-SMBV1-ENABLED"
	// RuleSigningNotRequired: an SMB2 service that does not require message
	// signing (enables SMB relay attacks).
	RuleSigningNotRequired = "SMBAUDIT-SIGNING-NOT-REQUIRED"
)

// Findings is the adapter to the common representation (§13). It reads the
// report this engine produced (Result.Evidence) and leaves it untouched. The
// run is always Complete: the engine halts fail closed (no evidence produced)
// rather than return a partial sweep.
func Findings(evidence []byte) (finding.Batch, error) {
	if len(evidence) == 0 || len(evidence) > maxEvidence {
		return finding.Batch{}, errors.New("smbaudit: evidence is empty or too large")
	}
	var rep Report
	dec := json.NewDecoder(bytes.NewReader(evidence))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&rep); err != nil {
		return finding.Batch{}, fmt.Errorf("smbaudit: not an smbaudit report: %w", err)
	}
	if rep.Format != ReportFormat {
		return finding.Batch{}, errors.New("smbaudit: not an smbaudit report")
	}
	sum := sha256.Sum256(evidence)
	repSHA := hex.EncodeToString(sum[:])
	out := []finding.Finding{}
	for hi, h := range rep.Hosts {
		for si, s := range h.Services {
			target := fmt.Sprintf("%s:%d/%s", h.Address, s.Port, s.Protocol)
			ptr := fmt.Sprintf("/hosts/%d/services/%d", hi, si)
			for _, w := range weaknesses(s) {
				fd, err := finding.New(finding.Draft{
					Engine: Name, Technique: Technique, Target: target, Rule: w.rule,
					Title: w.title, Severity: w.severity, Confidence: finding.Confirmed,
					// The rule already identifies the weakness category; the
					// finding stays identified across runs while it applies.
					Key: "",
					EvidenceOf: finding.Evidence{
						Ref:    finding.Ref(repSHA, ptr),
						SHA256: finding.Digest(evidenceExcerpt(s)),
					},
					ObservedAt: rep.GeneratedAt,
				})
				if err != nil {
					return finding.Batch{}, err
				}
				out = append(out, fd)
			}
		}
	}
	finding.Sort(out)
	return finding.Batch{Findings: out, Complete: true}, nil
}

func evidenceExcerpt(s Service) string {
	b, _ := json.Marshal(s)
	return string(b)
}

type weakness struct {
	rule     string
	title    string
	severity finding.Severity
}

// weaknesses evaluates one service. Only responses the engine parsed can raise
// a finding: an SMBv1 answer, and an SMB2 service that does not require signing.
// The negotiated SMB2 dialect is recorded in the evidence but never judged (the
// engine offers up to SMB 3.0.2 only, so it is a floor, not the maximum).
func weaknesses(s Service) []weakness {
	var out []weakness
	if s.SMB1Responded {
		out = append(out, weakness{RuleSMBv1Enabled, "Legacy SMBv1 protocol reachable on the service", finding.High})
	}
	if s.SMB2Negotiated && !s.SigningRequired {
		out = append(out, weakness{RuleSigningNotRequired, "SMB message signing not required (enables SMB relay attacks)", finding.Medium})
	}
	return out
}
