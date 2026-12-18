// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package hostaudit

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/SamGhosted/SENTINEL/ghost/internal/finding"
)

const maxEvidence = 64 << 20

// Findings is the adapter to the common representation (§13). It reads the
// report this package produced and leaves it untouched. Each hardening
// observation becomes one finding; its proof is the pointer to the
// observation in the report, never the observation text itself. Listening
// services are info, permission and configuration weaknesses carry their own
// severity. A section the audit could not read does not make a finding: the
// report says so in Sections.
func Findings(evidence []byte) (finding.Batch, error) {
	if len(evidence) == 0 || len(evidence) > maxEvidence {
		return finding.Batch{}, errors.New("hostaudit: evidence is empty or too large")
	}
	var rep Report
	dec := json.NewDecoder(bytes.NewReader(evidence))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&rep); err != nil {
		return finding.Batch{}, fmt.Errorf("hostaudit: not a host audit report: %w", err)
	}
	if rep.Format != ReportFormat {
		return finding.Batch{}, errors.New("hostaudit: not a host audit report")
	}
	sum := sha256.Sum256(evidence)
	repSHA := hex.EncodeToString(sum[:])
	complete := true
	for _, s := range rep.Sections {
		if s.Status == StatusPartial && s.Note == cutNote {
			complete = false
		}
	}
	out := []finding.Finding{}
	for i, o := range rep.Observations {
		excerpt, err := json.Marshal(o)
		if err != nil {
			return finding.Batch{}, err
		}
		conf := finding.Confirmed
		fd, err := finding.New(finding.Draft{
			Engine: Name, Technique: Technique, Target: o.Target, Rule: o.Rule,
			Title:    title(o),
			Severity: finding.Severity(o.Severity), Confidence: conf, Key: o.Key,
			EvidenceOf: finding.Evidence{
				Ref:    finding.Ref(repSHA, fmt.Sprintf("/observations/%d", i)),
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
	return finding.Batch{Findings: out, Complete: complete}, nil
}

func title(o Observation) string {
	switch o.Rule {
	case RuleListeningService:
		return "Service listening on this host"
	case RuleRiskyListener:
		return "Legacy or data service reachable on every interface"
	case RuleWeakPermission:
		return "Sensitive file or directory with weak permissions"
	case RuleExtraRoot:
		return "Second account with administrator identity"
	case RuleSSHRootLogin:
		return "Remote administrator login allowed in sshd configuration"
	}
	return "Host hardening observation"
}
