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
	"io"
	"sort"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/finding"
)

// Bounds on the client-provided detection export. The comparator is offline
// and reads untrusted input: everything is size- and count-limited, unknown
// fields are refused.
const (
	maxDetectionsBytes = 1 << 20
	maxDetections      = 1000
	maxWeights         = 1000
)

// Detection levels a client export may declare.
const (
	LevelDetected = "detected"
	LevelPartial  = "partial"
)

// Coverage states of a replayed technique.
const (
	StateDetected    = "detected"
	StateNotDetected = "not_detected"
	StatePartial     = "partial"
	// StateNotReplayed marks a declared technique whose request was never
	// written (connection failure): there is no trace to expect, so it is
	// neither a detection nor a gap.
	StateNotReplayed = "not_replayed"
)

// Detection is one line of the client's detection export: a technique its
// SOC detected, optionally when, and whether the detection was complete.
type Detection struct {
	AttckID    string `json:"attck_id"`
	Level      string `json:"level,omitempty"`       // "detected" (default) or "partial"
	DetectedAt string `json:"detected_at,omitempty"` // RFC 3339
}

// Detections is the client-provided export. Weights optionally declare, per
// technique, how serious a gap would be: "high", "medium", "low" or "info"
// (default medium).
type Detections struct {
	Detections []Detection       `json:"detections"`
	Weights    map[string]string `json:"weights,omitempty"`
}

type parsedDetections struct {
	level   map[string]string // attckID → best level
	at      map[string]string // attckID → earliest detected_at, "" if none
	weights map[string]finding.Severity
}

func parseDetections(raw []byte) (parsedDetections, error) {
	var zero parsedDetections
	if len(raw) == 0 || len(raw) > maxDetectionsBytes {
		return zero, errors.New("detectcheck: detection export is empty or too large")
	}
	var in Detections
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil {
		return zero, fmt.Errorf("detectcheck: invalid detection export: %w", err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return zero, errors.New("detectcheck: invalid detection export: trailing data")
	}
	if len(in.Detections) > maxDetections || len(in.Weights) > maxWeights {
		return zero, errors.New("detectcheck: detection export has too many entries")
	}
	p := parsedDetections{level: map[string]string{}, at: map[string]string{}, weights: map[string]finding.Severity{}}
	for i, d := range in.Detections {
		if !validAttckID(d.AttckID) {
			return zero, fmt.Errorf("detectcheck: detection %d: invalid attck_id %q", i, clip(d.AttckID))
		}
		lvl := d.Level
		if lvl == "" {
			lvl = LevelDetected
		}
		if lvl != LevelDetected && lvl != LevelPartial {
			return zero, fmt.Errorf("detectcheck: detection %d: level must be %q or %q", i, LevelDetected, LevelPartial)
		}
		if d.DetectedAt != "" {
			ts, err := time.Parse(time.RFC3339, d.DetectedAt)
			if err != nil {
				return zero, fmt.Errorf("detectcheck: detection %d: detected_at is not RFC 3339", i)
			}
			norm := ts.UTC().Format(time.RFC3339)
			if cur, ok := p.at[d.AttckID]; !ok || cur == "" || norm < cur {
				p.at[d.AttckID] = norm
			}
		}
		// Several lines for one technique: the best level wins.
		if prev, ok := p.level[d.AttckID]; !ok || (prev == LevelPartial && lvl == LevelDetected) {
			p.level[d.AttckID] = lvl
		}
	}
	for id, w := range in.Weights {
		if !validAttckID(id) {
			return zero, fmt.Errorf("detectcheck: weight: invalid attck_id %q", clip(id))
		}
		sev := finding.Severity(w)
		if !sev.Valid() {
			return zero, fmt.Errorf("detectcheck: weight for %s must be high, medium, low or info", id)
		}
		p.weights[id] = sev
	}
	return p, nil
}

// parseReplay decodes and checks the replay evidence this engine produced.
func parseReplay(evidence []byte) (Report, error) {
	var rep Report
	if len(evidence) == 0 || len(evidence) > maxEvidence {
		return rep, errors.New("detectcheck: replay evidence is empty or too large")
	}
	dec := json.NewDecoder(bytes.NewReader(evidence))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&rep); err != nil {
		return rep, fmt.Errorf("detectcheck: not a detectcheck report: %w", err)
	}
	if rep.Format != ReportFormat {
		return rep, errors.New("detectcheck: not a detectcheck report")
	}
	return rep, nil
}

// Compare links the replay register (what GHOST emitted, per technique and
// time) to the client's detection export and returns the coverage map. It is
// offline and deterministic: the same two inputs and the same now give the
// same bytes. A technique is judged per ATT&CK identifier; when it was
// replayed on several addresses, it counts as replayed if any request was
// emitted, and its replay time is the earliest.
func Compare(now time.Time, replayEvidence, detectionExport []byte) (CoverageMap, error) {
	rep, err := parseReplay(replayEvidence)
	if err != nil {
		return CoverageMap{}, err
	}
	det, err := parseDetections(detectionExport)
	if err != nil {
		return CoverageMap{}, err
	}
	sum := sha256.Sum256(replayEvidence)

	type agg struct {
		path, at string
		emitted  bool
	}
	byID := map[string]*agg{}
	for _, a := range rep.Addresses {
		for _, t := range a.Techniques {
			g := byID[t.AttckID]
			if g == nil {
				g = &agg{path: t.Path}
				byID[t.AttckID] = g
			}
			if t.Emitted {
				g.emitted = true
				if g.at == "" || t.ReplayedAt < g.at {
					g.at = t.ReplayedAt
				}
			}
		}
	}
	ids := make([]string, 0, len(byID))
	for id := range byID {
		ids = append(ids, id)
	}
	sort.Strings(ids)

	m := CoverageMap{Techniques: []CoverageEntry{}, Missing: []string{}, Partial: []string{}}
	for _, id := range ids {
		g := byID[id]
		w := finding.Medium
		if dw, ok := det.weights[id]; ok {
			w = dw
		}
		e := CoverageEntry{AttckID: id, Path: g.path, ReplayedAt: g.at, Weight: string(w)}
		switch {
		case !g.emitted:
			e.State = StateNotReplayed
			m.Stats.NotReplayed++
		case det.level[id] == LevelDetected:
			e.State, e.DetectedAt = StateDetected, det.at[id]
			m.Stats.Detected++
		case det.level[id] == LevelPartial:
			e.State, e.DetectedAt = StatePartial, det.at[id]
			m.Stats.Partial++
			m.Partial = append(m.Partial, id)
		default:
			e.State = StateNotDetected
			m.Stats.NotDetected++
			m.Missing = append(m.Missing, id)
		}
		if g.emitted {
			m.Stats.Replayed++
		}
		m.Techniques = append(m.Techniques, e)
	}
	for id := range det.level {
		if _, ok := byID[id]; !ok {
			m.Stats.UnmatchedDetections++
		}
	}
	m.finish(now, rep, hex.EncodeToString(sum[:]))
	return m, nil
}
