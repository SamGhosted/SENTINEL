// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package cryptoinv

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/trust"
)

func TestB32(t *testing.T) {
	yes := true
	now := time.Now()
	certs := []trust.CertInfo{
		{Endpoint: "www.acme.example:443", Fingerprint: "a", Key: "ECDSA-P256", Signature: "ECDSA-SHA256", TLSVersion: "TLS 1.3", PQHybrid: &yes, NotBefore: now, NotAfter: now.Add(90 * 24 * time.Hour)},
		{Endpoint: "old.acme.example:443", Fingerprint: "b", Key: "RSA-1024", Signature: "SHA1-RSA", TLSVersion: "TLS 1.0", NotBefore: now, NotAfter: now.Add(700 * 24 * time.Hour)},
		{Endpoint: "down:443", Error: "refused"},
	}
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "a.go"), []byte("package a\nimport (\n\t\"crypto/md5\"\n\t\"crypto/rsa\"\n\t\"crypto/mlkem\"\n)\n// crypto/md5 again: \"crypto/md5\"\n"), 0o600)
	_ = os.WriteFile(filepath.Join(dir, "b.py"), []byte("import hashlib\nh = hashlib.sha1(b'x')\n"), 0o600)
	_ = os.MkdirAll(filepath.Join(dir, "vendor"), 0o755)
	_ = os.WriteFile(filepath.Join(dir, "vendor", "v.go"), []byte(`import "crypto/des"`), 0o600)

	us := FromCerts(certs)
	code, err := FromCode(dir, "app")
	if err != nil || len(code) != 4 {
		t.Fatalf("%+v %v", code, err)
	}
	rep := Report(append(us, code...))
	if len(rep) != 3 || rep[0].Asset != "app" {
		t.Fatalf("%+v", rep)
	}
	for _, a := range rep {
		switch a.Asset {
		case "app":
			if a.Counts[Broken] != 2 || a.Counts[Quantum] != 1 || a.Counts[PostQuant] != 1 || a.Cost != 24 {
				t.Fatalf("%+v", a)
			}
		case "old.acme.example":
			if a.Counts[Broken] != 3 {
				t.Fatalf("%+v", a)
			}
		case "www.acme.example":
			if a.Counts[PostQuant] != 1 || a.Counts[Quantum] != 2 || a.Cost != 2 {
				t.Fatalf("%+v", a)
			}
		}
	}
}
