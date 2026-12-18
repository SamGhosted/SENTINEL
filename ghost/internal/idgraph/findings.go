// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package idgraph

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

	// Engine and Technique name this analysis in the common representation.
	Engine    = "idgraph"
	Technique = "identity-graph"

	// RuleEscalationPath: an entry identity can reach a critical asset by
	// following access relations. Severity is high (a path to a critical asset
	// is a real escalation risk) and confidence is probable: it is deduced from
	// the client's configuration snapshot (§13), not demonstrated by acting on
	// it.
	RuleEscalationPath = "IDGRAPH-ESCALATION-PATH"
)

// Findings is the adapter to the common representation (§13). It reads the
// report this analysis produced and leaves it untouched. Each escalation path
// becomes one finding; a snapshot with no reachable critical asset yields none.
func Findings(evidence []byte) (finding.Batch, error) {
	if len(evidence) == 0 || len(evidence) > maxEvidence {
		return finding.Batch{}, errors.New("idgraph: evidence is empty or too large")
	}
	var rep Report
	dec := json.NewDecoder(bytes.NewReader(evidence))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&rep); err != nil {
		return finding.Batch{}, fmt.Errorf("idgraph: not an idgraph report: %w", err)
	}
	if rep.Format != ReportFormat {
		return finding.Batch{}, errors.New("idgraph: not an idgraph report")
	}
	sum := sha256.Sum256(evidence)
	repSHA := hex.EncodeToString(sum[:])
	out := []finding.Finding{}
	for i, p := range rep.Paths {
		excerpt, err := json.Marshal(p)
		if err != nil {
			return finding.Batch{}, err
		}
		fd, err := finding.New(finding.Draft{
			Engine: Engine, Technique: Technique,
			// The target is the critical asset at risk, tagged with the entry it
			// is reachable from, so two different entries reaching the same asset
			// are distinct findings. The form avoids spaces and markup
			// characters the common representation refuses in a target.
			Target: p.Asset + "#from=" + p.Entry, Rule: RuleEscalationPath,
			Title:      fmt.Sprintf("Privilege-escalation path: %s can reach critical asset %s in %d step(s)", p.Entry, p.Asset, len(p.Steps)),
			Severity:   finding.High,
			Confidence: finding.Probable,
			Key:        "",
			EvidenceOf: finding.Evidence{
				Ref:    finding.Ref(repSHA, fmt.Sprintf("/paths/%d", i)),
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
	// Complete reflects whether the path list is the whole set (false when the
	// analysis truncated at its ceiling).
	return finding.Batch{Findings: out, Complete: rep.Complete}, nil
}
