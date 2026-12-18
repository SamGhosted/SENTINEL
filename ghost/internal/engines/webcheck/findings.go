// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package webcheck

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

	// The rules of the engine: one finding per detected defect. Each is
	// confirmed: the response to the request showed the defect, it was not
	// inferred.
	RuleMissingHeader   = "WEBCHECK-MISSING-HEADER"   // low
	RuleDirListing      = "WEBCHECK-DIR-LISTING"      // medium
	RuleOpenRedirect    = "WEBCHECK-OPEN-REDIRECT"    // medium
	RuleOutputEncoding  = "WEBCHECK-OUTPUT-ENCODING"  // high
	RuleErrorDisclosure = "WEBCHECK-ERROR-DISCLOSURE" // medium
	RuleSQLInjection    = "WEBCHECK-SQL-INJECTION"    // high (time-based proof)
)

// Findings is the adapter to the common representation (§13). It reads the
// report this engine produced (Result.Evidence) and leaves it untouched.
// Everything that is not a detected defect (unreachable, encoded reflection,
// no signature) is recorded in the report but is not a finding: the engine
// abstains rather than guess.
func Findings(evidence []byte) (finding.Batch, error) {
	if len(evidence) == 0 || len(evidence) > maxEvidence {
		return finding.Batch{}, errors.New("webcheck: evidence is empty or too large")
	}
	var rep Report
	dec := json.NewDecoder(bytes.NewReader(evidence))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&rep); err != nil {
		return finding.Batch{}, fmt.Errorf("webcheck: not a webcheck report: %w", err)
	}
	if rep.Format != ReportFormat {
		return finding.Batch{}, errors.New("webcheck: not a webcheck report")
	}
	sum := sha256.Sum256(evidence)
	repSHA := hex.EncodeToString(sum[:])
	out := []finding.Finding{}
	add := func(target, rule, title string, sev finding.Severity, key, pointer string, excerpt any) error {
		b, err := json.Marshal(excerpt)
		if err != nil {
			return err
		}
		fd, err := finding.New(finding.Draft{
			Engine: Name, Technique: TechniqueWebExposure, Target: target, Rule: rule, Title: title,
			Severity: sev, Confidence: finding.Confirmed,
			// The key distinguishes two defects of the same rule on the same
			// target (two headers missing from one page).
			Key:        key,
			EvidenceOf: finding.Evidence{Ref: finding.Ref(repSHA, pointer), SHA256: finding.Digest(string(b))},
			ObservedAt: rep.GeneratedAt,
		})
		if err != nil {
			return err
		}
		out = append(out, fd)
		return nil
	}
	for ai, a := range rep.Addresses {
		base := fmt.Sprintf("%s://%s:%d", rep.Scheme, a.Address, a.Port)
		for i, p := range a.Pages {
			ptr := fmt.Sprintf("/addresses/%d/pages/%d", ai, i)
			for _, h := range p.MissingHeaders {
				if err := add(base+p.Path, RuleMissingHeader, fmt.Sprintf("En-tête de sécurité %s absent sur %s", h, p.Path),
					finding.Low, h, ptr, p); err != nil {
					return finding.Batch{}, err
				}
			}
			if p.DirectoryListing {
				if err := add(base+p.Path, RuleDirListing, fmt.Sprintf("Liste du contenu d'un répertoire affichée sur %s", p.Path),
					finding.Medium, "", ptr, p); err != nil {
					return finding.Batch{}, err
				}
			}
		}
		for i, r := range a.Redirects {
			if !r.RedirectsToWitness {
				continue
			}
			if err := add(base+r.Path+"?"+r.Param, RuleOpenRedirect,
				fmt.Sprintf("Le paramètre %s de %s redirige vers un domaine extérieur (HTTP %d)", r.Param, r.Path, r.Status),
				finding.Medium, "", fmt.Sprintf("/addresses/%d/redirects/%d", ai, i), r); err != nil {
				return finding.Batch{}, err
			}
		}
		for i, r := range a.Reflections {
			if !r.Unencoded {
				continue
			}
			if err := add(base+r.Path+"?"+r.Param, RuleOutputEncoding,
				fmt.Sprintf("Le paramètre %s de %s est renvoyé dans la page sans encodage (risque XSS)", r.Param, r.Path),
				finding.High, "", fmt.Sprintf("/addresses/%d/reflections/%d", ai, i), r); err != nil {
				return finding.Batch{}, err
			}
		}
		for i, r := range a.SQLTimes {
			if !r.Confirmed {
				continue
			}
			if err := add(base+r.Path+"?"+r.Param, RuleSQLInjection,
				fmt.Sprintf("Injection SQL confirmée sur %s (paramètre %s) : réponse retardée de %d s à la demande, preuve par le temps, sans lecture de données", r.Path, r.Param, r.DelaySeconds),
				finding.High, "", fmt.Sprintf("/addresses/%d/sql_times/%d", ai, i), r); err != nil {
				return finding.Batch{}, err
			}
		}
		for i, r := range a.Errors {
			if len(r.Signatures) == 0 {
				continue
			}
			if err := add(base+r.Path+"?"+r.Param, RuleErrorDisclosure,
				fmt.Sprintf("Détails d'erreur internes divulgués sur %s (paramètre %s)", r.Path, r.Param),
				finding.Medium, "", fmt.Sprintf("/addresses/%d/errors/%d", ai, i), r); err != nil {
				return finding.Batch{}, err
			}
		}
	}
	finding.Sort(out)
	return finding.Batch{Findings: out, Complete: rep.Complete}, nil
}
