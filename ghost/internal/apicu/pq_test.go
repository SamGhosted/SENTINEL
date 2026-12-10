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
