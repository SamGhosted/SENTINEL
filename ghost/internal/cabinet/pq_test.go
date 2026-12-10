package cabinet

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/pqsig"
)

func TestSealHybrid(t *testing.T) {
	k, _ := pqsig.GenerateKey()
	s, err := SealHybrid([]byte("rapport"), k, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(s)
	if _, err := Verify([]byte("rapport"), raw, k.Public().Bytes()); err != nil {
		t.Fatal(err)
	}
	if _, err := Verify([]byte("rapport modifié"), raw, k.Public().Bytes()); err == nil {
		t.Fatal("modified document accepted")
	}
}
