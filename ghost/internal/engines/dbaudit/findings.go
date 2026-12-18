// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package dbaudit

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"

	"github.com/SamGhosted/SENTINEL/ghost/internal/engines/netinv"
	"github.com/SamGhosted/SENTINEL/ghost/internal/finding"
)

// Rules, at most one of each per service.
const (
	RuleNoTLS  = "DBAUDIT-NO-TLS"            // the database service offers no TLS
	RuleNoAuth = "DBAUDIT-NO-AUTHENTICATION" // commands run without authentication
)

// Findings turns the report into the common representation (§13). Nothing is
// asserted about what the opening step did not reveal.
func Findings(evidence []byte) (finding.Batch, error) {
	rep, err := netinv.DecodeReport(evidence, ReportFormat, Name)
	if err != nil {
		return finding.Batch{}, err
	}
	sum := sha256.Sum256(evidence)
	repSHA := hex.EncodeToString(sum[:])
	out := []finding.Finding{}
	for hi, h := range rep.Hosts {
		for si, raw := range h.Services {
			var s Service
			if err := json.Unmarshal(raw, &s); err != nil {
				return finding.Batch{}, fmt.Errorf("dbaudit: malformed service in evidence: %w", err)
			}
			if !s.Identified {
				continue
			}
			target := fmt.Sprintf("%s:%d/%s", h.Address, s.Port, s.Protocol)
			add := func(rule, title string, sev finding.Severity) error {
				fd, err := finding.New(finding.Draft{
					Engine: Name, Technique: Technique, Target: target, Rule: rule,
					Title: title, Severity: sev, Confidence: finding.Confirmed,
					EvidenceOf: finding.Evidence{Ref: finding.Ref(repSHA, fmt.Sprintf("/hosts/%d/services/%d", hi, si)), SHA256: finding.Digest(string(raw))},
					ObservedAt: rep.GeneratedAt,
				})
				if err == nil {
					out = append(out, fd)
				}
				return err
			}
			if s.AuthKnown && s.NoAuthentication {
				if err := add(RuleNoAuth, "Database service executes commands without authentication", finding.High); err != nil {
					return finding.Batch{}, err
				}
			}
			if s.TLSKnown && !s.TLSOffered {
				if err := add(RuleNoTLS, "Database service offers no TLS transport security", finding.Medium); err != nil {
					return finding.Batch{}, err
				}
			}
		}
	}
	finding.Sort(out)
	return finding.Batch{Findings: out, Complete: true}, nil
}
