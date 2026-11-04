package passive

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/SamGhosted/SENTINEL/ghost/internal/finding"
)

// maxEvidence bounds the report an adapter decodes.
const maxEvidence = 4 << 20

// Findings is the adapter to the common representation (§13). It reads the
// report this engine produced (Result.Evidence) and leaves it untouched.
// The proof of each finding is a reference into the report plus the SHA-256
// of its excerpt; the excerpt itself is not copied.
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
			// The excerpt (a record, a header) distinguishes several findings
			// of one rule, such as two cookies; it is hashed, not stored.
			Key:        f.Evidence,
			EvidenceOf: finding.Evidence{Ref: finding.Ref(repSHA, fmt.Sprintf("/findings/%d", i)), SHA256: finding.Digest(f.Evidence)},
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
