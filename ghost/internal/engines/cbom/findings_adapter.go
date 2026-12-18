// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package cbom

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/SamGhosted/SENTINEL/ghost/internal/finding"
	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
)

const maxEvidence = 16 << 20

// certRef is the reference to a certificate that certificate findings start
// with: "<role> <subject> (sha256 <16 hex>)". Greedy, so a subject that
// imitates the format stays inside the reference.
var certRef = regexp.MustCompile(`^.*\(sha256 [0-9a-f]{16}\)`)

// certKey is the certificate a certificate finding is about.
func certKey(evidence string) string { return certRef.FindString(evidence) }

// identityKey is what distinguishes two findings of one rule on an endpoint,
// without the values that change while the weakness stays (§13 re-test):
//   - certificate findings: the certificate (role, subject, digest prefix),
//     not its countdown of days;
//   - suite findings: the protocol version, not the list of suites (removing
//     one weak suite of two is not a fix);
//   - trust: nothing (the reason may be reworded while the chain stays
//     untrusted);
//   - the others carry a fixed excerpt and keep it.
func identityKey(f Finding) string {
	switch f.ID {
	case "CBOM-CERT-EXPIRED", "CBOM-CERT-EXPIRING", "CBOM-KEY-WEAK", "CBOM-SIG-WEAK":
		if k := certKey(f.Evidence); k != "" {
			return k
		}
	case "CBOM-SUITE-WEAK", "CBOM-SUITE-NOFS":
		if v, _, ok := strings.Cut(f.Evidence, ": "); ok {
			return v
		}
	case "CBOM-CERT-UNTRUSTED":
		return ""
	}
	return f.Evidence
}

// Findings is the adapter to the common representation (§13). It reads the
// report this engine produced (Result.Evidence) and leaves it untouched.
// Everything the engine observed directly (handshakes, certificates) is
// confirmed; "TLS 1.3 not supported" rests on one failed handshake and is
// probable.
func Findings(evidence []byte) (finding.Batch, error) {
	if len(evidence) == 0 || len(evidence) > maxEvidence {
		return finding.Batch{}, errors.New("cbom: evidence is empty or too large")
	}
	var rep struct {
		Format      string    `json:"format"`
		GeneratedAt string    `json:"generated_at"`
		Level       string    `json:"level"`
		Findings    []Finding `json:"findings"`
		Endpoints   []struct {
			NotInventoried string `json:"not_inventoried"`
		} `json:"endpoints"`
	}
	// Other fields of the report are skipped: only these are needed.
	if err := json.NewDecoder(bytes.NewReader(evidence)).Decode(&rep); err != nil {
		return finding.Batch{}, fmt.Errorf("cbom: not a cbom report: %w", err)
	}
	if rep.Format != ReportFormat {
		return finding.Batch{}, errors.New("cbom: not a cbom report")
	}
	// The level tells the technique: L1 is the published-chain analysis.
	technique := TechniqueActive
	if rep.Level == model.L1.String() {
		technique = TechniquePublished
	}
	complete := true
	for _, ep := range rep.Endpoints {
		if ep.NotInventoried != "" {
			complete = false
		}
	}
	sum := sha256.Sum256(evidence)
	repSHA := hex.EncodeToString(sum[:])
	out := make([]finding.Finding, 0, len(rep.Findings))
	for i, f := range rep.Findings {
		conf := finding.Confirmed
		if f.ID == "CBOM-TLS-NO13" {
			conf = finding.Probable
		}
		fd, err := finding.New(finding.Draft{
			Engine: Name, Technique: technique, Target: f.Endpoint, Rule: f.ID, Title: f.Title,
			Severity: finding.Severity(f.Severity), Confidence: conf,
			Key:        identityKey(f),
			EvidenceOf: finding.Evidence{Ref: finding.Ref(repSHA, fmt.Sprintf("/findings/%d/evidence", i)), SHA256: finding.Digest(f.Evidence)},
			ObservedAt: rep.GeneratedAt,
		})
		if err != nil {
			return finding.Batch{}, err
		}
		out = append(out, fd)
	}
	finding.Sort(out)
	return finding.Batch{Findings: out, Complete: complete}, nil
}
