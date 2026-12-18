// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package mandate

import (
	"context"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
	"github.com/SamGhosted/SENTINEL/ghost/internal/pqsig"
)

type oneKey SignerKey

func (k oneKey) SignerKey(_ context.Context, org, id string) (SignerKey, error) {
	if org == k.OrgID && id == k.KeyID {
		return SignerKey(k), nil
	}
	return SignerKey{}, ErrKeyNotFound
}

func TestSignHybrid(t *testing.T) {
	k, _ := pqsig.GenerateKey()
	m := model.Mandate{ID: "m1", OrgID: "o", Version: 1}
	sig, err := SignHybrid(m, "dir", "k1", k, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	v := Validator{Keys: oneKey{OrgID: "o", Signer: "dir", KeyID: "k1", PublicKey: k.Public().Bytes()}}
	if err := v.VerifySignature(context.Background(), m, sig); err != nil {
		t.Fatal(err)
	}
	m.Version = 2
	if err := v.VerifySignature(context.Background(), m, sig); err == nil {
		t.Fatal("altered mandate accepted")
	}
}
