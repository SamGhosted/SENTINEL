// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package apicu

import (
	"crypto/ed25519"
	"testing"

	"github.com/SamGhosted/SENTINEL/ghost/internal/pqsig"
)

func TestSignPolicyHybrid(t *testing.T) {
	k, _ := pqsig.GenerateKey()
	raw, err := SignPolicyHybrid(Policy{Version: 1, Agent: "a"}, k)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := OpenPolicy(raw, []ed25519.PublicKey{k.Public().Bytes()}, "a", 0); err != nil {
		t.Fatal(err)
	}
}
