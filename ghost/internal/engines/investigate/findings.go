// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package investigate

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

	// RuleSensitiveContent is the engine's only rule: a path answered and its
	// body matched at least one declared sensitive marker. Severity is high (a
	// confirmed exposure of content the operator declared as sensitive, more
	// serious than mere reachability) and confidence is confirmed: the match
	// was demonstrated by the read itself, not inferred.
	RuleSensitiveContent = "INVESTIGATE-SENSITIVE-CONTENT"
)

// Findings is the adapter to the common representation (§13). It reads the
// report this engine produced (Result.Evidence) and leaves it untouched. Only
// confirmed observations (at least one declared marker matched) become
// findings: a path that answered but matched nothing is not reported as a
// weakness, matching the engine's benign, abstain-when-unsure posture.
func Findings(evidence []byte) (finding.Batch, error) {
	if len(evidence) == 0 || len(evidence) > maxEvidence {
		return finding.Batch{}, errors.New("investigate: evidence is empty or too large")
	}
	var rep Report
	dec := json.NewDecoder(bytes.NewReader(evidence))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&rep); err != nil {
		return finding.Batch{}, fmt.Errorf("investigate: not an investigate report: %w", err)
	}
	if rep.Format != ReportFormat {
		return finding.Batch{}, errors.New("investigate: not an investigate report")
	}
	sum := sha256.Sum256(evidence)
	repSHA := hex.EncodeToString(sum[:])
	out := []finding.Finding{}
	for ai, a := range rep.Addresses {
		for pi, p := range a.Paths {
			if len(p.Matched) == 0 {
				continue
			}
			excerpt, err := json.Marshal(p)
			if err != nil {
				return finding.Batch{}, err
			}
			target := fmt.Sprintf("%s://%s:%d%s", rep.Scheme, a.Address, a.Port, p.Path)
			fd, err := finding.New(finding.Draft{
				Engine: Name, Technique: TechniqueResourceCharacterization, Target: target, Rule: RuleSensitiveContent,
				Title:      fmt.Sprintf("Path %s exposes content matching declared marker(s): %s", p.Path, strings.Join(p.Matched, ", ")),
				Severity:   finding.High,
				Confidence: finding.Confirmed,
				// Identity is the address, port, path and scheme together: a
				// path that stops matching must show as gone, one that moves
				// to another port or scheme as a distinct observation.
				Key: "",
				EvidenceOf: finding.Evidence{
					Ref:    finding.Ref(repSHA, fmt.Sprintf("/addresses/%d/paths/%d", ai, pi)),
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
