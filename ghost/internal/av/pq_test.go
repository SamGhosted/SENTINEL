// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package av

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"testing"

	"github.com/SamGhosted/SENTINEL/ghost/internal/pqsig"
)

func TestHybridPackAndApprovers(t *testing.T) {
	k, err := pqsig.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	keys := []ed25519.PublicKey{ed25519.PublicKey(k.Public().Bytes())}
	p, err := SignPackHybrid(Pack{Version: 1}, k)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(p)
	if _, err := OpenPack(raw, keys, 0); err != nil {
		t.Fatalf("hybrid pack: %v", err)
	}
	ap, _ := pqsig.GenerateKey()
	list := Approvers{MinApprovals: 2, Version: 1, Keys: []ApproverKey{
		{KeyID: "a", PublicKey: base64.StdEncoding.EncodeToString(ap.Public().Bytes()), Subject: "a", Role: RoleProvider},
		{KeyID: "b", PublicKey: base64.StdEncoding.EncodeToString(ap.Public().Bytes()), Subject: "b", Role: RoleClient}}}
	sl, err := SignApproversHybrid(list, k)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ = json.Marshal(sl)
	if _, err := OpenApprovers(raw, keys, 0); err != nil {
		t.Fatalf("hybrid approvers: %v", err)
	}
	p.Version = 2 // altered after signing
	raw, _ = json.Marshal(p)
	if _, err := OpenPack(raw, keys, 0); err == nil {
		t.Fatal("altered hybrid pack accepted")
	}
}
