// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package cbom

import (
	"fmt"
	"sort"
	"strings"
)

// Severities, from the most to the least serious.
const (
	SevHigh   = "high"
	SevMedium = "medium"
	SevLow    = "low"
	SevInfo   = "info"
)

var sevRank = map[string]int{SevHigh: 0, SevMedium: 1, SevLow: 2, SevInfo: 3}

// Finding is a weakness found in the current configuration, independent of
// the post-quantum migration: obsolete protocols, weak suites or keys,
// expiry, trust. Each carries the evidence that supports it (§13).
type Finding struct {
	ID       string `json:"id"`
	Severity string `json:"severity"`
	Endpoint string `json:"endpoint"`
	Title    string `json:"title"`
	Evidence string `json:"evidence"`
}

// Thresholds for the expiry findings.
const (
	expiringSoonDays  = 30
	expiringLaterDays = 90
)

func findingsFor(eps []Endpoint) []Finding {
	var out []Finding
	add := func(ep Endpoint, id, sev, title, evidence string) {
		out = append(out, Finding{ID: id, Severity: sev, Endpoint: ep.Key(), Title: title, Evidence: evidence})
	}
	for _, ep := range eps {
		for _, p := range ep.Protocols {
			if !p.Accepted {
				continue
			}
			if p.Version == "TLS 1.0" || p.Version == "TLS 1.1" {
				add(ep, "CBOM-TLS-OBSOLETE", SevHigh, "Obsolete protocol accepted",
					p.Version+" handshake completed")
			}
			var weak, noFS []string
			for _, s := range p.CipherSuites {
				if weakCipher(s) {
					weak = append(weak, s)
				}
				if rsaKeyExchange(s) {
					noFS = append(noFS, s)
				}
			}
			if len(weak) > 0 {
				add(ep, "CBOM-SUITE-WEAK", SevHigh, "Insecure cipher suites accepted",
					p.Version+": "+strings.Join(weak, ", "))
			}
			if len(noFS) > 0 {
				add(ep, "CBOM-SUITE-NOFS", SevMedium, "Cipher suites without forward secrecy accepted",
					p.Version+": "+strings.Join(noFS, ", "))
			}
		}
		if ep.Source == SourceActive && ep.Reachable && !accepted(ep, "TLS 1.3") {
			add(ep, "CBOM-TLS-NO13", SevLow, "TLS 1.3 not supported", "TLS 1.3 handshake failed")
		}
		for _, c := range ep.Chain {
			ref := fmt.Sprintf("%s %s (sha256 %s)", c.Role, c.Subject, c.SHA256[:16])
			switch {
			case c.DaysRemaining < 0:
				add(ep, "CBOM-CERT-EXPIRED", SevHigh, "Certificate expired", fmt.Sprintf("%s: not after %s", ref, c.NotAfter))
			case c.DaysRemaining <= expiringSoonDays:
				add(ep, "CBOM-CERT-EXPIRING", SevMedium, "Certificate expires within 30 days",
					fmt.Sprintf("%s: not after %s (%d days)", ref, c.NotAfter, c.DaysRemaining))
			case c.DaysRemaining <= expiringLaterDays:
				add(ep, "CBOM-CERT-EXPIRING", SevLow, "Certificate expires within 90 days",
					fmt.Sprintf("%s: not after %s (%d days)", ref, c.NotAfter, c.DaysRemaining))
			}
			if c.PublicKeyAlgorithm == "RSA" && c.KeyBits < 2048 || c.PublicKeyAlgorithm == "ECDSA" && c.KeyBits < 256 {
				add(ep, "CBOM-KEY-WEAK", SevHigh, "Public key too small",
					fmt.Sprintf("%s: %s %d bits", ref, c.PublicKeyAlgorithm, c.KeyBits))
			}
			// A root's own signature is never checked by a verifier, so only
			// the other certificates are judged on their signature hash.
			if c.Role != "root" && (strings.Contains(c.SignatureAlgorithm, "SHA1") || strings.Contains(c.SignatureAlgorithm, "MD5") || strings.Contains(c.SignatureAlgorithm, "MD2")) {
				add(ep, "CBOM-SIG-WEAK", SevHigh, "Broken signature hash", ref+": "+c.SignatureAlgorithm)
			}
		}
		if strings.HasPrefix(ep.Trust, "untrusted") {
			add(ep, "CBOM-CERT-UNTRUSTED", SevMedium, "Certificate chain not trusted", ep.Trust)
		}
		if ep.HostnameMatch == "no" {
			add(ep, "CBOM-CERT-HOSTNAME", SevMedium, "Certificate does not match the host name", "name "+ep.SNI)
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if sevRank[a.Severity] != sevRank[b.Severity] {
			return sevRank[a.Severity] < sevRank[b.Severity]
		}
		if a.Endpoint != b.Endpoint {
			return a.Endpoint < b.Endpoint
		}
		if a.ID != b.ID {
			return a.ID < b.ID
		}
		return a.Evidence < b.Evidence
	})
	return out
}

func accepted(ep Endpoint, version string) bool {
	for _, p := range ep.Protocols {
		if p.Version == version {
			return p.Accepted
		}
	}
	return false
}
