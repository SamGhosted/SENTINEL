// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package supply

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func envelope(t *testing.T, priv ed25519.PrivateKey, keyID string, digest string) []byte {
	st := map[string]any{
		"_type":         "https://in-toto.io/Statement/v1",
		"subject":       []any{map[string]any{"name": "app", "digest": map[string]string{"sha256": digest}}},
		"predicateType": "https://slsa.dev/provenance/v1",
		"predicate": map[string]any{
			"buildDefinition": map[string]any{"resolvedDependencies": []any{map[string]any{"uri": "git+https://github.com/acme/app", "digest": map[string]string{"gitCommit": "abc123"}}}},
			"runDetails":      map[string]any{"builder": map[string]string{"id": "https://github.com/acme/app/.github/workflows/release.yml@refs/tags/v1"}},
		},
	}
	body, _ := json.Marshal(st)
	sig := ed25519.Sign(priv, pae(InTotoType, body))
	env := map[string]any{"payloadType": InTotoType, "payload": base64.StdEncoding.EncodeToString(body),
		"signatures": []any{map[string]string{"keyid": keyID, "sig": base64.StdEncoding.EncodeToString(sig)}}}
	raw, _ := json.Marshal(env)
	return raw
}

func TestB31Substitution(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	dir := t.TempDir()
	good := []byte("approved build")
	sum := sha256.Sum256(good)
	digest := hex.EncodeToString(sum[:])
	keys := map[string]ed25519.PublicKey{"release": pub}

	approved, err := ReadProvenance(envelope(t, priv, "release", digest), keys)
	if err != nil || len(approved) != 1 || approved[0].Source != "git+https://github.com/acme/app@abc123" || approved[0].KeyID != "release" {
		t.Fatalf("%+v %v", approved, err)
	}
	// Untrusted key or altered payload: refused.
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	if _, err := ReadProvenance(envelope(t, other, "release", digest), keys); err != ErrSignature {
		t.Fatal("foreign signature accepted")
	}
	var env Envelope
	_ = json.Unmarshal(envelope(t, priv, "release", digest), &env)
	env.Payload = base64.StdEncoding.EncodeToString([]byte(`{"_type":"https://in-toto.io/Statement/v1","subject":[]}`))
	raw, _ := json.Marshal(env)
	if _, err := ReadProvenance(raw, keys); err != ErrSignature {
		t.Fatal("altered payload accepted")
	}

	pol := Policy{Builders: []string{"https://github.com/acme/app/.github/workflows/release.yml@"}}
	_ = os.WriteFile(filepath.Join(dir, "app"), good, 0o600)
	dep, _ := HashFiles(dir)
	if f := Check(approved, dep, pol); len(f) != 0 {
		t.Fatalf("clean deployment flagged: %+v", f)
	}
	// The lab substitution: same name, other content.
	_ = os.WriteFile(filepath.Join(dir, "app"), []byte("substituted"), 0o600)
	_ = os.WriteFile(filepath.Join(dir, "extra"), []byte("x"), 0o600)
	dep, _ = HashFiles(dir)
	f := Check(approved, dep, pol)
	if len(f) != 2 || f[0].Rule != "SUPPLY-SUBSTITUTED" || f[1].Rule != "SUPPLY-UNAPPROVED" {
		t.Fatalf("%+v", f)
	}
	if f := Check(approved, dep, Policy{Builders: []string{"https://github.com/other/"}, OnlyApprovedNames: true}); len(f) != 2 || f[0].Rule != "SUPPLY-SUBSTITUTED" || f[1].Rule != "SUPPLY-BUILDER" {
		t.Fatalf("%+v", f)
	}

	now := time.Date(2026, 12, 9, 0, 0, 0, 0, time.UTC)
	ab := Abandoned([]Dependency{
		{PURL: "pkg:npm/left-pad@1.3.0", LastRelease: now.AddDate(-5, 0, 0)},
		{PURL: "pkg:golang/x@1", LastRelease: now.AddDate(0, -3, 0)},
		{PURL: "pkg:pypi/old@1", Archived: true},
		{PURL: "pkg:npm/req@2", Deprecated: true},
	}, now, 2)
	if len(ab) != 3 {
		t.Fatalf("%+v", ab)
	}
}
