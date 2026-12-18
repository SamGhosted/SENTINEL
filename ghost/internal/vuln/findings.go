// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package vuln

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/SamGhosted/SENTINEL/ghost/internal/finding"
)

// RuleCVE is the single rule: a known weakness matches a component.
const RuleCVE = "VULN-CVE-MATCH"

// Findings is the adapter to the common representation (§13). Each match is
// one finding on the component's target, annotated with the CVE identifier in
// the title and keyed by it (identity: target + CVE). The score maps to the
// severity: 7.0 and above high; 4.0 and above medium;
// otherwise low. The confidence is probable.
func Findings(evidence []byte) (finding.Batch, error) {
	if len(evidence) == 0 || len(evidence) > maxDataBytes {
		return finding.Batch{}, errors.New("vuln: evidence is empty or too large")
	}
	var rep Report
	dec := json.NewDecoder(bytes.NewReader(evidence))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&rep); err != nil || rep.Format != ReportFormat {
		return finding.Batch{}, errors.New("vuln: not a correlation report")
	}
	sum := sha256.Sum256(evidence)
	repSHA := hex.EncodeToString(sum[:])
	out := []finding.Finding{}
	for i, m := range rep.Matches {
		ex, err := json.Marshal(m)
		if err != nil {
			return finding.Batch{}, err
		}
		fd, err := finding.New(finding.Draft{
			Engine: Name, Technique: Technique, Target: m.Component.Target, Rule: RuleCVE,
			Title:    fmt.Sprintf("Vulnérabilité connue %s (score %.1f) dans %s %s", m.CVE, m.CVSS, m.Component.Product, m.Component.Version),
			Severity: severity(m.CVSS), Confidence: finding.Probable, Key: m.CVE,
			EvidenceOf: finding.Evidence{Ref: finding.Ref(repSHA, fmt.Sprintf("/matches/%d", i)), SHA256: finding.Digest(string(ex))},
			ObservedAt: rep.GeneratedAt,
		})
		if err != nil {
			return finding.Batch{}, err
		}
		out = append(out, fd)
	}
	finding.Sort(out)
	return finding.Batch{Findings: out, Complete: rep.Complete}, nil
}

func severity(score float64) finding.Severity {
	switch {
	case score >= 7:
		return finding.High
	case score >= 4:
		return finding.Medium
	}
	return finding.Low
}
