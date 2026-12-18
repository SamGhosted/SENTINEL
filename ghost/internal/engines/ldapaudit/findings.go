// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package ldapaudit

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"

	"github.com/SamGhosted/SENTINEL/ghost/internal/engines/netinv"
	"github.com/SamGhosted/SENTINEL/ghost/internal/finding"
)

// Rules, at most one of each per service.
const (
	RuleAnonymousRead  = "LDAPAUDIT-ANONYMOUS-READ" // an anonymous client can read the directory's contents
	RuleNoTransportTLS = "LDAPAUDIT-NO-TLS"         // plaintext service with no StartTLS option
	RuleLegacyVersion  = "LDAPAUDIT-LEGACY-VERSION" // the obsolete LDAPv2 is offered
)

// Findings reads the report this engine produced and turns the weaknesses it
// records into the common representation (§13). The run is always Complete:
// the engine halts fail closed rather than return a partial sweep.
func Findings(evidence []byte) (finding.Batch, error) {
	rep, err := netinv.DecodeReport(evidence, ReportFormat, Name)
	if err != nil {
		return finding.Batch{}, err
	}
	sum := sha256.Sum256(evidence)
	repSHA := hex.EncodeToString(sum[:])
	out := []finding.Finding{}
	for hi, h := range rep.Hosts {
		for si, raw := range h.Services {
			var s Service
			if err := json.Unmarshal(raw, &s); err != nil {
				return finding.Batch{}, fmt.Errorf("ldapaudit: malformed service in evidence: %w", err)
			}
			target := fmt.Sprintf("%s:%d/%s", h.Address, s.Port, s.Protocol)
			ptr := fmt.Sprintf("/hosts/%d/services/%d", hi, si)
			for _, w := range weaknesses(s) {
				fd, err := finding.New(finding.Draft{
					Engine: Name, Technique: Technique, Target: target, Rule: w.rule,
					Title: w.title, Severity: w.severity, Confidence: finding.Confirmed,
					EvidenceOf: finding.Evidence{Ref: finding.Ref(repSHA, ptr), SHA256: finding.Digest(string(raw))},
					ObservedAt: rep.GeneratedAt,
				})
				if err != nil {
					return finding.Batch{}, err
				}
				out = append(out, fd)
			}
		}
	}
	finding.Sort(out)
	return finding.Batch{Findings: out, Complete: true}, nil
}

type weakness struct {
	rule     string
	title    string
	severity finding.Severity
}

func weaknesses(s Service) []weakness {
	// No claim is made about a service whose RootDSE was not read: the engine
	// never presented credentials, so it only judges what the directory itself
	// disclosed to an anonymous connection.
	if !s.Identified || !s.CapabilitiesRead {
		return nil
	}
	var out []weakness
	// Anonymous read: the directory disclosed its own naming contexts to a
	// credential-less connection, i.e. an anonymous client can enumerate it.
	if s.NamingContextCount > 0 {
		out = append(out, weakness{RuleAnonymousRead, "Directory readable by an anonymous (credential-less) client", finding.Medium})
	}
	// No transport security option on a plaintext service.
	if !s.StartTLSAdvertised {
		out = append(out, weakness{RuleNoTransportTLS, "Plaintext LDAP service offers no StartTLS transport security", finding.Medium})
	}
	// Obsolete LDAPv2.
	for _, v := range s.SupportedVersions {
		if v == "2" {
			out = append(out, weakness{RuleLegacyVersion, "Obsolete LDAPv2 protocol version offered", finding.Low})
			break
		}
	}
	return out
}
