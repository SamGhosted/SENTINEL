// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package quantum

import "testing"

func TestFromUsages(t *testing.T) {
	obs, err := FromUsages([]Usage{
		{Asset: "vpn1", Protocol: "ikev2", Alg: "ecp256", Extra: []string{"ML-KEM-768"}},
		{Asset: "wg", Protocol: "wireguard", Alg: "x25519"},
		{Asset: "api", Protocol: "jwt", Alg: "RS256"},
		{Asset: "zone", Protocol: "dnssec", Alg: "5"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !obs[0].HybridKEX || obs[0].Kind != KindVPN || obs[1].HybridKEX || obs[2].Kind != KindSignature || obs[2].HybridKEX || !obs[3].Weak {
		t.Fatalf("%+v", obs)
	}
	if _, err := FromUsages([]Usage{{Asset: "x", Protocol: "telnet"}}); err == nil {
		t.Fatal("unknown protocol accepted")
	}
}
