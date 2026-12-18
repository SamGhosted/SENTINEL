// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package active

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

	// RuleExposedResource is the engine's only rule: a path the operator
	// declared as expected-private answered with a 2xx status. Severity is
	// medium (a real exposure of unknown content, needing triage, never
	// assumed critical by this engine) and confidence is confirmed: a 2xx
	// status was demonstrated by the request itself, not inferred.
	RuleExposedResource = "ACTIVE-EXPOSED-RESOURCE"
)

// Findings is the adapter to the common representation (§13). It reads the
// report this engine produced (Result.Evidence) and leaves it untouched.
// Only confirmed observations (a 2xx status) become findings: every other
// outcome (not reachable, redirected, refused, requires authentication) is
// not reported as a weakness, matching the engine's benign, abstain-when-
// unsure posture (doc.go).
func Findings(evidence []byte) (finding.Batch, error) {
	if len(evidence) == 0 || len(evidence) > maxEvidence {
		return finding.Batch{}, errors.New("active: evidence is empty or too large")
	}
	var rep Report
	dec := json.NewDecoder(bytes.NewReader(evidence))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&rep); err != nil {
		return finding.Batch{}, fmt.Errorf("active: not an active report: %w", err)
	}
	if rep.Format != ReportFormat {
		return finding.Batch{}, errors.New("active: not an active report")
	}
	sum := sha256.Sum256(evidence)
	repSHA := hex.EncodeToString(sum[:])
	out := []finding.Finding{}
	for ai, a := range rep.Addresses {
		for pi, p := range a.Paths {
			if p.Status < 200 || p.Status >= 300 {
				continue
			}
			title, sev, conf := fmt.Sprintf("Chemin %s accessible publiquement (HTTP %d)", p.Path, p.Status), finding.Medium, finding.Confirmed
			if p.SameAsWitness {
				// Lab correction C35: the site answers every path with the
				// same page; this path is probably not there.
				title = fmt.Sprintf("Chemin %s : même réponse qu'une adresse inexistante, exposition non concluante", p.Path)
				sev, conf = finding.Info, finding.Theoretical
			}
			excerpt, err := json.Marshal(p)
			if err != nil {
				return finding.Batch{}, err
			}
			target := fmt.Sprintf("%s://%s:%d%s", rep.Scheme, a.Address, a.Port, p.Path)
			fd, err := finding.New(finding.Draft{
				Engine: Name, Technique: TechniqueExposedResource, Target: target, Rule: RuleExposedResource,
				Title:      title,
				Severity:   sev,
				Confidence: conf,
				// Identity is the address, port, path and scheme together
				// (the target): a path that stops answering must show as
				// gone, one that moves to another port or scheme as a
				// distinct observation.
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
