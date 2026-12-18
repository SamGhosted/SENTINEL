// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package udpdiscovery

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"

	"github.com/SamGhosted/SENTINEL/ghost/internal/engines/netinv"
	"github.com/SamGhosted/SENTINEL/ghost/internal/finding"
)

// exposure is how an identified UDP service is reported: these services are
// rarely meant to answer the outside, and some amplify traffic (DNS with
// recursion, NTP, SSDP: reflection in denial-of-service attacks).
var exposure = map[string]struct {
	rule  string
	title string
	sev   finding.Severity
}{
	"dns":        {"UDPDISC-DNS-EXPOSED", "DNS server answers", finding.Low},
	"ntp":        {"UDPDISC-NTP-EXPOSED", "NTP server answers (possible traffic reflection)", finding.Low},
	"netbios-ns": {"UDPDISC-NETBIOS-EXPOSED", "NetBIOS name service answers (machine and domain names disclosed)", finding.Medium},
	"snmp":       {"UDPDISC-SNMP-EXPOSED", "SNMP agent answers (management protocol reachable)", finding.Medium},
	"ssdp":       {"UDPDISC-SSDP-EXPOSED", "SSDP (UPnP) answers (device details disclosed, traffic reflection)", finding.Medium},
	"mdns":       {"UDPDISC-MDNS-EXPOSED", "mDNS answers (local services disclosed)", finding.Low},
}

// Findings turns the report into the common representation (§13): one
// finding per identified service; an unidentified answer stays in the
// evidence (open port) without a finding.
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
				return finding.Batch{}, fmt.Errorf("udpdiscovery: malformed service in evidence: %w", err)
			}
			x, ok := exposure[s.Service]
			if !s.Identified || !ok {
				continue
			}
			sev := x.sev
			if s.Service == "dns" && len(s.Detail) > 0 && contains(s.Detail, "recursion available true") {
				sev = finding.Medium // an open resolver amplifies attacks
			}
			fd, err := finding.New(finding.Draft{
				Engine: Name, Technique: Technique, Target: fmt.Sprintf("%s:%d/udp", h.Address, s.Port),
				Rule: x.rule, Title: x.title, Severity: sev, Confidence: finding.Confirmed,
				EvidenceOf: finding.Evidence{Ref: finding.Ref(repSHA, fmt.Sprintf("/hosts/%d/services/%d", hi, si)), SHA256: finding.Digest(string(raw))},
				ObservedAt: rep.GeneratedAt,
			})
			if err != nil {
				return finding.Batch{}, err
			}
			out = append(out, fd)
		}
	}
	finding.Sort(out)
	return finding.Batch{Findings: out, Complete: true}, nil
}

func contains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}
