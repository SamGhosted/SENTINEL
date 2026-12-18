// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package passive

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

// maxEvidence bounds the report an adapter decodes.
const maxEvidence = 4 << 20

// Findings is the adapter to the common representation (§13). It reads the
// report this engine produced (Result.Evidence) and leaves it untouched.
// The proof of each finding is a reference into the report plus the SHA-256
// of its excerpt; the excerpt itself is not copied.
// identityKey is what distinguishes two findings of one rule on the subject.
// Every rule fires at most once per report except the cookie rules, one per
// cookie: their key is the cookie name (the excerpt holds the name, never
// the value). For the others the key is empty: the value in the excerpt
// (an HSTS max-age, a CSP, an SPF record, a server version) can change while
// the weakness stays, and a re-test must not report that as a fix.
func identityKey(f Finding) string {
	if strings.HasPrefix(f.ID, "HDR-COOKIE-") {
		return f.Evidence
	}
	return ""
}

func Findings(evidence []byte) (finding.Batch, error) {
	if len(evidence) == 0 || len(evidence) > maxEvidence {
		return finding.Batch{}, errors.New("passive: evidence is empty or too large")
	}
	var rep Report
	dec := json.NewDecoder(bytes.NewReader(evidence))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&rep); err != nil {
		return finding.Batch{}, fmt.Errorf("passive: not a passive report: %w", err)
	}
	if rep.Engine != Name || rep.Subject == "" || rep.Technique == "" {
		return finding.Batch{}, errors.New("passive: not a passive report")
	}
	sum := sha256.Sum256(evidence)
	repSHA := hex.EncodeToString(sum[:])
	out := make([]finding.Finding, 0, len(rep.Findings))
	for i, f := range rep.Findings {
		fd, err := finding.New(finding.Draft{
			Engine: Name, Technique: rep.Technique, Target: rep.Subject, Rule: f.ID, Title: f.Title,
			Severity: finding.Severity(f.Severity), Confidence: finding.Confidence(f.Confidence),
			Key:        identityKey(f),
			EvidenceOf: finding.Evidence{Ref: finding.Ref(repSHA, fmt.Sprintf("/findings/%d/evidence", i)), SHA256: finding.Digest(f.Evidence)},
			ObservedAt: rep.ReferenceTime,
		})
		if err != nil {
			return finding.Batch{}, err
		}
		out = append(out, fd)
	}
	finding.Sort(out)
	return finding.Batch{Findings: out, Complete: true}, nil
}
