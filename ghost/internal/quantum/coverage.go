// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package quantum

import (
	"fmt"
	"strings"
)

// Usage is one cryptographic use declared or collected outside TLS, SSH
// and X.509 (P9 B4): a VPN, a token, a signed zone, a signed binary.
type Usage struct {
	Asset    string `json:"asset"`
	Protocol string `json:"protocol"` // ikev2, wireguard, openvpn, jwt, saml, smime, codesign, dnssec
	Alg      string `json:"alg"`      // as the protocol names it (RS256, 13, ML-KEM-768…)
	// Extra lists further algorithms: IKEv2 additional key exchanges
	// (RFC 9370), a WireGuard pre-shared key ("psk").
	Extra []string `json:"extra,omitempty"`
}

// FromUsages classifies each usage into an observation; an unknown
// protocol is an error (never silently "safe").
func FromUsages(us []Usage) ([]Observation, error) {
	var out []Observation
	for _, u := range us {
		o, err := classify(u)
		if err != nil {
			return nil, err
		}
		out = append(out, o)
	}
	return out, nil
}

func pqName(a string) bool {
	a = strings.ToLower(a)
	return strings.Contains(a, "mlkem") || strings.Contains(a, "ml-kem") || strings.Contains(a, "mldsa") ||
		strings.Contains(a, "ml-dsa") || strings.Contains(a, "slh-dsa") || strings.Contains(a, "kyber") || strings.Contains(a, "dilithium")
}

func classify(u Usage) (Observation, error) {
	o := Observation{Asset: u.Asset, Detail: u.Protocol + " " + u.Alg}
	alg := strings.ToUpper(strings.TrimSpace(u.Alg))
	switch strings.ToLower(u.Protocol) {
	case "ikev2":
		o.Kind = KindVPN
		for _, e := range u.Extra {
			if pqName(e) { // RFC 9370 additional key exchange
				o.HybridKEX = true
			}
		}
		o.HybridOnly = o.HybridKEX && pqName(alg)
		o.Weak = alg == "MODP1024" || alg == "MODP768" || alg == "DH2" || alg == "DH1"
	case "wireguard":
		// X25519 only; a pre-shared key mixed in protects recorded
		// traffic (WireGuard's own post-quantum advice).
		o.Kind = KindVPN
		for _, e := range u.Extra {
			if strings.EqualFold(e, "psk") {
				o.HybridKEX = true
			}
		}
	case "openvpn":
		o.Kind = KindVPN
		o.HybridKEX = pqName(alg)
		o.Weak = strings.Contains(alg, "BF-") || strings.Contains(alg, "DES")
	case "jwt", "saml", "smime", "codesign":
		o.Kind = KindSignature
		o.HybridKEX = pqName(alg)
		o.Weak = alg == "NONE" || strings.Contains(alg, "SHA1") || alg == "RS1"
	case "dnssec":
		o.Kind = KindSignature
		// IANA DNSSEC algorithm numbers: 1 RSAMD5, 3 DSA, 5 RSASHA1, 6, 7
		// (SHA-1) are weak today; 8, 10, 13, 14, 15, 16 are classical.
		switch alg {
		case "1", "3", "5", "6", "7", "RSAMD5", "DSA", "RSASHA1":
			o.Weak = true
		}
		o.HybridKEX = pqName(alg)
	default:
		return Observation{}, fmt.Errorf("quantum: unknown protocol %q for %s", u.Protocol, u.Asset)
	}
	return o, nil
}
