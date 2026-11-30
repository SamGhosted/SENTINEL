package webactive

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

	// RuleBOLAExposed: a witness object the operator declared as
	// expected-private answered without authentication (2xx), while a
	// non-existent sibling identifier did not answer the same way. Severity
	// is medium (a real access-control gap of unknown reach, needing triage,
	// never assumed critical by this engine) and confidence is confirmed:
	// the answer was demonstrated by the request, not inferred.
	RuleBOLAExposed = "WEBACTIVE-BOLA-EXPOSED"
)

// Findings is the adapter to the common representation (§13). It reads the
// report this engine produced and leaves it untouched. Only confirmed
// observations become medium findings; an inconclusive 2xx (same answer as a
// non-existent identifier) is reported as info/theoretical so a reviewer
// sees it was checked, matching the engine's abstain-when-unsure posture.
func Findings(evidence []byte) (finding.Batch, error) {
	if len(evidence) == 0 || len(evidence) > maxEvidence {
		return finding.Batch{}, errors.New("webactive: evidence is empty or too large")
	}
	var rep Report
	dec := json.NewDecoder(bytes.NewReader(evidence))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&rep); err != nil {
		return finding.Batch{}, fmt.Errorf("webactive: not a webactive report: %w", err)
	}
	if rep.Format != ReportFormat {
		return finding.Batch{}, errors.New("webactive: not a webactive report")
	}
	sum := sha256.Sum256(evidence)
	repSHA := hex.EncodeToString(sum[:])
	out := []finding.Finding{}
	for i, r := range rep.Results {
		if !r.Exposed && !r.Inconclusive {
			continue
		}
		title, sev, conf := fmt.Sprintf("Objet %s accessible sans authentification (HTTP %d)", rep.ObjectPath, r.Object.Status), finding.Medium, finding.Confirmed
		if r.Inconclusive {
			title = fmt.Sprintf("Objet %s : même réponse qu'un identifiant inexistant, accès non concluant", rep.ObjectPath)
			sev, conf = finding.Info, finding.Theoretical
		}
		excerpt, err := json.Marshal(r)
		if err != nil {
			return finding.Batch{}, err
		}
		target := fmt.Sprintf("%s://%s:%d%s", rep.Scheme, r.Address, r.Port, rep.ObjectPath)
		fd, err := finding.New(finding.Draft{
			Engine: Name, Technique: TechniqueBOLA, Target: target, Rule: RuleBOLAExposed,
			Title:      title,
			Severity:   sev,
			Confidence: conf,
			// Identity is the target (address, port, scheme, object path):
			// the same object reference keeps the same finding across runs.
			Key: "",
			EvidenceOf: finding.Evidence{
				Ref:    finding.Ref(repSHA, fmt.Sprintf("/results/%d", i)),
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
