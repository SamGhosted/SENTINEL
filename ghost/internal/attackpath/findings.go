// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package attackpath

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/SamGhosted/SENTINEL/ghost/internal/finding"
)

const (
	maxEvidence = 8 << 20

	// Engine and Technique name this analysis in the common representation.
	Engine    = "attackpath"
	Technique = "attack-path-composition"

	// RuleScenario: an exposure on a host may be a first step toward a critical
	// asset through the identity bound to that host. Severity is high (a
	// critical asset is at stake) and confidence is probable at best: the
	// scenario is composed from two separate sources and is not demonstrated.
	RuleScenario = "ATTACKPATH-SCENARIO"
)

// Findings is the adapter to the common representation (§13). It reads the
// report this analysis produced and leaves it untouched: one finding per
// scenario, each stating that it is an unproven hypothesis.
func Findings(evidence []byte) (finding.Batch, error) {
	if len(evidence) == 0 || len(evidence) > maxEvidence {
		return finding.Batch{}, errors.New("attackpath: evidence is empty or too large")
	}
	var rep Report
	dec := json.NewDecoder(bytes.NewReader(evidence))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&rep); err != nil {
		return finding.Batch{}, fmt.Errorf("attackpath: not an attackpath report: %w", err)
	}
	if rep.Format != ReportFormat {
		return finding.Batch{}, errors.New("attackpath: not an attackpath report")
	}
	sum := sha256.Sum256(evidence)
	repSHA := hex.EncodeToString(sum[:])
	out := []finding.Finding{}
	for i, s := range rep.Scenarios {
		excerpt, err := json.Marshal(s)
		if err != nil {
			return finding.Batch{}, err
		}
		host, asset := plain(s.Host), plain(s.Asset)
		fd, err := finding.New(finding.Draft{
			Engine: Engine, Technique: Technique,
			// The target is the critical asset at risk, tagged with the host the
			// scenario starts from. Identifiers are reduced to the characters a
			// target accepts; the raw values go into Key, so two identifiers
			// that reduce alike remain distinct findings.
			Target: asset + "#via=" + host, Rule: RuleScenario,
			Title: fmt.Sprintf("Unproven attack-path hypothesis: exposure on %s may lead to critical asset %s in %d step(s) (hypothesis, not demonstrated)",
				host, asset, len(s.Steps)),
			Severity:   finding.High,
			Confidence: finding.Probable,
			Key:        s.Host + "\x00" + s.Principal + "\x00" + s.Asset,
			EvidenceOf: finding.Evidence{
				Ref:    finding.Ref(repSHA, fmt.Sprintf("/scenarios/%d", i)),
				SHA256: finding.Digest(string(excerpt)),
			},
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

// plain reduces an identifier to what a finding target and title accept
// (letters, digits and "._:/@=+-"), bounded in length. It is only a display
// form: identity lives in the finding's key.
func plain(s string) string {
	var b strings.Builder
	for i := 0; i < len(s) && b.Len() < 60; i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9',
			c == '.', c == '_', c == '-', c == ':', c == '/', c == '@', c == '=', c == '+':
			b.WriteByte(c)
		default:
			b.WriteByte('_')
		}
	}
	out := b.String()
	if out == "" || !(out[0] >= 'a' && out[0] <= 'z' || out[0] >= 'A' && out[0] <= 'Z' || out[0] >= '0' && out[0] <= '9') {
		out = "n" + out
	}
	return out
}
