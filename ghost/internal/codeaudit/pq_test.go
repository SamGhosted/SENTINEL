// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package codeaudit

import "testing"

func hasRule(is []Issue, id string) bool {
	for _, i := range is {
		if i.Rule == id {
			return true
		}
	}
	return false
}

func TestPostQuantumAgility(t *testing.T) {
	classical := File{Path: "a.go", Lang: "go", Data: []byte("package a\nimport \"crypto/rsa\"\nvar _ = rsa.GenerateKey\n")}
	if !hasRule(scanGo(classical), "GO-PQ-NOT-AGILE") {
		t.Fatal("classical RSA not flagged")
	}
	hybrid := File{Path: "b.go", Lang: "go", Data: []byte("package a\nimport (\n\"crypto/ecdh\"\n\"crypto/mlkem\"\n)\nvar _ = ecdh.X25519\nvar _ = mlkem.SharedKeySize\n")}
	if hasRule(scanGo(hybrid), "GO-PQ-NOT-AGILE") {
		t.Fatal("hybrid flagged")
	}
	groups := File{Path: "c.go", Lang: "go", Data: []byte("package a\nimport \"crypto/tls\"\nvar _ = tls.Config{CurvePreferences: []tls.CurveID{tls.X25519}}\n")}
	if !hasRule(scanGo(groups), "GO-PQ-TLS-GROUPS") {
		t.Fatal("fixed classical groups not flagged")
	}
	py := File{Path: "k.py", Lang: "python", Data: []byte("key = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n")}
	if !hasRule(scanText(py), "PQ-NOT-AGILE") {
		t.Fatal("python RSA not flagged")
	}
}
