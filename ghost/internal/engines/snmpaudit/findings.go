// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package snmpaudit

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"

	"github.com/SamGhosted/SENTINEL/ghost/internal/engines/netinv"
	"github.com/SamGhosted/SENTINEL/ghost/internal/finding"
)

// RuleDefaultCommunity: the agent answers the factory-default community.
const RuleDefaultCommunity = "SNMPAUDIT-DEFAULT-COMMUNITY"

// Findings turns the report into the common representation (§13).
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
				return finding.Batch{}, fmt.Errorf("snmpaudit: malformed service in evidence: %w", err)
			}
			if !s.DefaultCommunityAccepted {
				continue
			}
			fd, err := finding.New(finding.Draft{
				Engine: Name, Technique: Technique, Target: fmt.Sprintf("%s:%d/%s", h.Address, s.Port, s.Protocol),
				Rule: RuleDefaultCommunity, Title: "SNMP agent answers the factory-default community string",
				Severity: finding.High, Confidence: finding.Confirmed,
				EvidenceOf: finding.Evidence{Ref: finding.Ref(repSHA, fmt.Sprintf("/hosts/%d/services/%d", hi, si)), SHA256: finding.Digest(string(raw))},
				ObservedAt: rep.GeneratedAt,
			})
			if err != nil {
				return finding.Batch{}, err
			}
			out = append(out, fd)
		}
	}
	finding.Sort(out)
	return finding.Batch{Findings: out, Complete: true}, nil
}
