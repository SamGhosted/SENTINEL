// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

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

	// RuleCORSReflected: the endpoint reflected an arbitrary Origin in
	// Access-Control-Allow-Origin. High when credentials are also allowed
	// (any site could read authenticated responses), medium otherwise; low
	// for a bare wildcard (credentials cannot be combined with it).
	RuleCORSReflected = "WEBACTIVE-CORS-REFLECTED"

	// RuleHostHeaderReflected: an arbitrary X-Forwarded-Host was reflected
	// into a redirect Location (the host-header-injection vector behind
	// password-reset poisoning). Medium confirmed.
	RuleHostHeaderReflected = "WEBACTIVE-HOST-HEADER-REFLECTED"

	// RuleNTLMDisclosure: an endpoint offering NTLM authentication answered a
	// credential-less Type-1 negotiate token with a Type-2 challenge that
	// leaked internal NetBIOS or DNS names. Low confirmed: an information
	// leak, not an access-control gap, but one that aids reconnaissance.
	RuleNTLMDisclosure = "WEBACTIVE-NTLM-DISCLOSURE"
)

// Findings is the adapter to the common representation (§13). It reads the
// report this engine produced, routes on its format, and leaves it untouched.
func Findings(evidence []byte) (finding.Batch, error) {
	if len(evidence) == 0 || len(evidence) > maxEvidence {
		return finding.Batch{}, errors.New("webactive: evidence is empty or too large")
	}
	var head struct {
		Format string `json:"format"`
	}
	if err := json.Unmarshal(evidence, &head); err != nil {
		return finding.Batch{}, fmt.Errorf("webactive: not a webactive report: %w", err)
	}
	switch head.Format {
	case ReportFormat:
		return findingsBOLA(evidence)
	case CORSReportFormat:
		return findingsCORS(evidence)
	case HHReportFormat:
		return findingsHostHeader(evidence)
	case NTLMReportFormat:
		return findingsNTLM(evidence)
	case OOBReportFormat:
		// The engine only placed the witness; whether an interaction occurred
		// is the collector's out-of-band evidence, correlated to the request
		// outside the engine. No finding is produced from this evidence alone.
		return finding.Batch{Findings: []finding.Finding{}, Complete: true}, nil
	default:
		return finding.Batch{}, errors.New("webactive: not a webactive report")
	}
}

// findingsBOLA converts a bola-witness-check report. Only confirmed
// observations become medium findings; an inconclusive 2xx (same answer as a
// non-existent identifier) is reported as info/theoretical so a reviewer sees
// it was checked, matching the engine's abstain-when-unsure posture.
func findingsBOLA(evidence []byte) (finding.Batch, error) {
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

// findingsHostHeader converts a host-header-check report. A reflected witness
// host in the redirect Location is a confirmed medium finding.
func findingsHostHeader(evidence []byte) (finding.Batch, error) {
	var rep HHReport
	dec := json.NewDecoder(bytes.NewReader(evidence))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&rep); err != nil {
		return finding.Batch{}, fmt.Errorf("webactive: not a webactive host-header report: %w", err)
	}
	if rep.Format != HHReportFormat {
		return finding.Batch{}, errors.New("webactive: not a webactive host-header report")
	}
	sum := sha256.Sum256(evidence)
	repSHA := hex.EncodeToString(sum[:])
	out := []finding.Finding{}
	for i, r := range rep.Results {
		if !r.Reflected {
			continue
		}
		excerpt, err := json.Marshal(r)
		if err != nil {
			return finding.Batch{}, err
		}
		target := fmt.Sprintf("%s://%s:%d%s", rep.Scheme, r.Address, r.Port, rep.Path)
		fd, err := finding.New(finding.Draft{
			Engine: Name, Technique: TechniqueHostHeader, Target: target, Rule: RuleHostHeaderReflected,
			Title:      fmt.Sprintf("Injection d'en-tête Host reflétée dans la redirection de %s", rep.Path),
			Severity:   finding.Medium,
			Confidence: finding.Confirmed,
			Key:        "",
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

// findingsNTLM converts an ntlm-info-check report. A Type-2 challenge that
// disclosed at least one internal name is a confirmed low finding (information
// leak aiding reconnaissance). An endpoint that merely offers NTLM without
// leaking a name is not a finding.
func findingsNTLM(evidence []byte) (finding.Batch, error) {
	var rep NTLMReport
	dec := json.NewDecoder(bytes.NewReader(evidence))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&rep); err != nil {
		return finding.Batch{}, fmt.Errorf("webactive: not a webactive ntlm report: %w", err)
	}
	if rep.Format != NTLMReportFormat {
		return finding.Batch{}, errors.New("webactive: not a webactive ntlm report")
	}
	sum := sha256.Sum256(evidence)
	repSHA := hex.EncodeToString(sum[:])
	out := []finding.Finding{}
	for i, r := range rep.Results {
		if !r.Disclosed {
			continue
		}
		excerpt, err := json.Marshal(r)
		if err != nil {
			return finding.Batch{}, err
		}
		target := fmt.Sprintf("%s://%s:%d%s", rep.Scheme, r.Address, r.Port, rep.Path)
		fd, err := finding.New(finding.Draft{
			Engine: Name, Technique: TechniqueNTLM, Target: target, Rule: RuleNTLMDisclosure,
			Title:      fmt.Sprintf("NTLM : le défi Type-2 de %s divulgue des noms internes", rep.Path),
			Severity:   finding.Low,
			Confidence: finding.Confirmed,
			Key:        "",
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

// findingsCORS converts a cors-witness-check report. A reflected arbitrary
// origin is a confirmed finding; severity rises to high when credentials are
// also allowed. A bare wildcard is a low hygiene finding.
func findingsCORS(evidence []byte) (finding.Batch, error) {
	var rep CORSReport
	dec := json.NewDecoder(bytes.NewReader(evidence))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&rep); err != nil {
		return finding.Batch{}, fmt.Errorf("webactive: not a webactive cors report: %w", err)
	}
	if rep.Format != CORSReportFormat {
		return finding.Batch{}, errors.New("webactive: not a webactive cors report")
	}
	sum := sha256.Sum256(evidence)
	repSHA := hex.EncodeToString(sum[:])
	out := []finding.Finding{}
	for i, r := range rep.Results {
		var title string
		var sev finding.Severity
		switch {
		case r.Reflected && r.Credentials:
			title = fmt.Sprintf("CORS : origine arbitraire renvoyée avec Access-Control-Allow-Credentials: true sur %s", rep.Path)
			sev = finding.High
		case r.Reflected:
			title = fmt.Sprintf("CORS : origine arbitraire renvoyée dans Access-Control-Allow-Origin sur %s", rep.Path)
			sev = finding.Medium
		case r.Wildcard:
			title = fmt.Sprintf("CORS : Access-Control-Allow-Origin à \"*\" sur %s", rep.Path)
			sev = finding.Low
		default:
			continue
		}
		excerpt, err := json.Marshal(r)
		if err != nil {
			return finding.Batch{}, err
		}
		target := fmt.Sprintf("%s://%s:%d%s", rep.Scheme, r.Address, r.Port, rep.Path)
		fd, err := finding.New(finding.Draft{
			Engine: Name, Technique: TechniqueCORS, Target: target, Rule: RuleCORSReflected,
			Title:      title,
			Severity:   sev,
			Confidence: finding.Confirmed, // the response header was demonstrated by the request
			Key:        "",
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
