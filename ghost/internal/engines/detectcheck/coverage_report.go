// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package detectcheck

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/finding"
)

// CoverageFormat identifies the coverage map format.
const CoverageFormat = "ghost.detectcheck.coverage.v1"

// RuleCoverageGap: a technique was replayed and the client's detection did
// not report it. Severity follows the weight declared for the technique
// (medium by default); confidence is confirmed, since the replay did take
// place (the GHOST ledger holds the connection). A detected technique yields
// no finding.
const RuleCoverageGap = "DETECTCHECK-COVERAGE-GAP"

// CoverageEntry is the state of one replayed technique.
type CoverageEntry struct {
	AttckID    string `json:"attck_id"`
	Path       string `json:"path"`
	ReplayedAt string `json:"replayed_at,omitempty"`
	State      string `json:"state"`
	// Weight is the severity a gap on this technique carries.
	Weight     string `json:"weight"`
	DetectedAt string `json:"detected_at,omitempty"`
}

// CoverageStats are the counts of the comparison.
type CoverageStats struct {
	Replayed    int `json:"replayed"`
	Detected    int `json:"detected"`
	Partial     int `json:"partial"`
	NotDetected int `json:"not_detected"`
	NotReplayed int `json:"not_replayed"`
	// UnmatchedDetections counts techniques in the client export that this
	// replay did not cover: ignored, never a credit for a replayed one.
	UnmatchedDetections int `json:"unmatched_detections"`
}

// CoverageMap is the result of the comparison: per replayed technique,
// detected / not_detected / partial, and the techniques whose detection rule
// is missing or incomplete.
type CoverageMap struct {
	Format      string `json:"format"`
	Version     string `json:"version"`
	Level       string `json:"level"`
	GeneratedAt string `json:"generated_at"`
	// Target and Scheme are copied from the replay evidence, and ReplaySHA256
	// is its digest: the map says exactly which register it was built from.
	Target       string          `json:"target"`
	Scheme       string          `json:"scheme"`
	ReplaySHA256 string          `json:"replay_sha256"`
	Complete     bool            `json:"complete"`
	Stats        CoverageStats   `json:"stats"`
	Techniques   []CoverageEntry `json:"techniques"`
	// Missing lists the not_detected techniques (rules to add); Partial those
	// detected incompletely (rules to complete). Both sorted.
	Missing []string `json:"missing"`
	Partial []string `json:"partial"`
	Limits  []string `json:"limits"`
}

// Marshal encodes the map deterministically.
func (m CoverageMap) Marshal() ([]byte, error) { return json.MarshalIndent(m, "", "  ") }

func (m *CoverageMap) finish(now time.Time, rep Report, replaySHA string) {
	m.Format, m.Version, m.Level = CoverageFormat, Version, "L3"
	m.GeneratedAt = now.UTC().Format(time.RFC3339)
	m.Target, m.Scheme, m.ReplaySHA256 = rep.Target, rep.Scheme, replaySHA
	m.Complete = rep.Complete
	m.Limits = []string{
		"a technique counts as detected only if the client's export says so: the comparison trusts that export and cannot tell a detection of this replay from an unrelated alert on the same technique",
		"the replay stands for the trace of a technique, not the technique itself: a gap here means the trace went unnoticed, not that the real technique would succeed",
		"a technique whose request could not be emitted is reported as not_replayed and is neither a detection nor a gap",
		"offline and read-only: this comparison changes nothing; it only reads the replay register and the client's export",
	}
}

// CoverageFindings is the adapter to the common representation (§13) for a
// coverage map: it reads the bytes of a map (CoverageMap.Marshal) and emits
// one finding per replayed-but-not-detected technique. Partial and detected
// techniques yield none (benign posture).
func CoverageFindings(evidence []byte) (finding.Batch, error) {
	if len(evidence) == 0 || len(evidence) > maxEvidence {
		return finding.Batch{}, errors.New("detectcheck: coverage map is empty or too large")
	}
	var m CoverageMap
	dec := json.NewDecoder(bytes.NewReader(evidence))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&m); err != nil {
		return finding.Batch{}, fmt.Errorf("detectcheck: not a coverage map: %w", err)
	}
	if m.Format != CoverageFormat {
		return finding.Batch{}, errors.New("detectcheck: not a coverage map")
	}
	sum := sha256.Sum256(evidence)
	mapSHA := hex.EncodeToString(sum[:])
	out := []finding.Finding{}
	for i, e := range m.Techniques {
		if e.State != StateNotDetected {
			continue
		}
		sev := finding.Severity(e.Weight)
		if !sev.Valid() {
			sev = finding.Medium
		}
		excerpt, err := json.Marshal(e)
		if err != nil {
			return finding.Batch{}, err
		}
		fd, err := finding.New(finding.Draft{
			Engine: Name, Technique: TechniqueDetectionReplay,
			// The target is the replayed asset tagged with the technique, so
			// each gap is its own finding.
			Target: m.Target + "#technique=" + e.AttckID, Rule: RuleCoverageGap,
			Title:      fmt.Sprintf("Technique %s was replayed but not detected", e.AttckID),
			Severity:   sev,
			Confidence: finding.Confirmed,
			Key:        "",
			EvidenceOf: finding.Evidence{
				Ref:    finding.Ref(mapSHA, fmt.Sprintf("/techniques/%d", i)),
				SHA256: finding.Digest(string(excerpt)),
			},
			ObservedAt: m.GeneratedAt,
		})
		if err != nil {
			return finding.Batch{}, err
		}
		out = append(out, fd)
	}
	finding.Sort(out)
	return finding.Batch{Findings: out, Complete: m.Complete}, nil
}
