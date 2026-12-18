// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package wire

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"testing"
)

func TestFramedAndVerify(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(nil)
	sig, err := Sign(priv, LabelAlert, []byte("m"))
	if err != nil {
		t.Fatal(err)
	}
	if !Verify(pub, LabelAlert, []byte("m"), sig) {
		t.Fatal("valid signature rejected")
	}
	if Verify(pub, LabelPackManifest, []byte("m"), sig) {
		t.Fatal("domain separation broken")
	}
	if _, err := Framed("", nil); err == nil {
		t.Fatal("empty label accepted")
	}
	f, _ := Framed("ab", []byte{1})
	if hex.EncodeToString(f) != "02616201" {
		t.Fatalf("framing %x", f)
	}
}

func TestSHA256PartsUnambiguous(t *testing.T) {
	a := SHA256Parts([]byte("ab"), []byte("c"))
	b := SHA256Parts([]byte("a"), []byte("bc"))
	if a == b {
		t.Fatal("ambiguous")
	}
	// Known layout: 8-byte BE length prefix.
	h := sha256.Sum256(append([]byte{0, 0, 0, 0, 0, 0, 0, 1}, 'x'))
	if SHA256Parts([]byte("x")) != h {
		t.Fatal("layout mismatch")
	}
}
