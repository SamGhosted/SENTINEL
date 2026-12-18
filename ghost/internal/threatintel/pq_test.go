// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package threatintel

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/SamGhosted/SENTINEL/ghost/internal/pqsig"
)

// P9 A4: a pack signed post-quantum verifies with the hybrid key from a
// trust file; altered, it is refused.
func TestPackHybridSignature(t *testing.T) {
	p, _, _ := buildPack(t, nil)
	k, err := pqsig.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	if err := p.SignHybrid(k); err != nil {
		t.Fatal(err)
	}
	tf := `{"keys":[{"key_id":"` + k.Public().KeyID() + `","public_key":"` + base64.StdEncoding.EncodeToString(k.Public().Bytes()) + `"}]}`
	tr, err := ParseTrusted([]byte(tf))
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(p)
	if _, err := Open(raw, tr); err != nil {
		t.Fatal(err)
	}
	altered := strings.Replace(string(raw), `"before":"1.27.4"`, `"before":"1.0.0"`, 1)
	if _, err := Open([]byte(altered), tr); !errors.Is(err, ErrUntrusted) {
		t.Fatal("altered hybrid pack accepted", err)
	}
}
