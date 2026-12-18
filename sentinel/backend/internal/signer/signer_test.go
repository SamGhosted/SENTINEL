// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package signer_test

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/sentinel/backend/internal/alert"
	"github.com/SamGhosted/SENTINEL/sentinel/backend/internal/signer"
	"github.com/SamGhosted/SENTINEL/sentinel/backend/internal/testutil"
	"github.com/SamGhosted/SENTINEL/sentinel/backend/internal/wire"
)

const now = 1_800_000_000

func sample() *alert.Alert {
	a := &alert.Alert{
		Identifier: "FR-1", Country: "FR", Sent: now, Expires: now + 3600, Status: "Actual", MsgType: "Alert",
		Category: "Met", Event: "Crue", Urgency: "Immediate", Severity: "Severe", Certainty: "Observed",
		Language: "fr", Headline: "Crue",
		Areas:  []alert.Area{{Desc: "Paris", Circles: []alert.Circle{{Center: alert.Point{Lat: 48.85, Lon: 2.35}, RadiusKm: 5}}}},
		Source: alert.SourceRef{Sender: "s", Identifier: "i"},
	}
	a.Normalize()
	return a
}

func TestIsolatedSignerEnforcesJurisdiction(t *testing.T) {
	key, cert := testutil.Cert("FR", []alert.BBox{testutil.France}, now-60, now+86400)
	dir := t.TempDir()
	sock := filepath.Join(dir, "signer.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Skip("unix sockets unavailable:", err)
	}
	defer l.Close()
	pol := &signer.Policy{Cert: cert, MaxPerMinute: 3, Now: func() time.Time { return time.Unix(now, 0) }}
	go func() { _ = signer.Serve(l, key, pol) }()
	c := &signer.Client{Path: sock}
	if c.PublicKeyHex() != cert.Body.Key {
		t.Fatal("pub mismatch")
	}
	env, err := alert.Envelope(cert, c, sample(), now, true)
	if err != nil {
		t.Fatal(err)
	}
	if !alert.VerifyEnvelopeSignature(env) {
		t.Fatal("bad signature from isolated signer")
	}
	// A compromised caller bypassing alert.Envelope asks for an out-of-zone alert.
	bad := sample()
	bad.Areas[0].Circles[0].Center = alert.Point{Lat: 35.68, Lon: 139.69}
	p, _ := json.Marshal(bad)
	d := cert.Digest()
	if _, err := c.SignAlert(append(d[:], p...)); err == nil {
		t.Fatal("isolated signer signed an out-of-zone alert")
	}
	// Arbitrary bytes are never signed.
	if _, err := c.SignAlert([]byte("anything at all, e.g. a pack manifest")); err == nil {
		t.Fatal("arbitrary message signed")
	}
	// Rate limit (3 per minute; 1 success + 2 refusals already counted).
	good, _ := json.Marshal(sample())
	if _, err := c.SignAlert(append(d[:], good...)); err == nil {
		t.Fatal("rate limit not enforced")
	}
}

func TestLoadKeyFilePermissions(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(nil)
	p := filepath.Join(t.TempDir(), "issuer.key")
	if err := os.WriteFile(p, []byte(hex.EncodeToString(priv.Seed())), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := signer.LoadKeyFile(p); err == nil {
		t.Fatal("world-readable key accepted")
	}
	_ = os.Chmod(p, 0o600)
	k, err := signer.LoadKeyFile(p)
	if err != nil || !k.Equal(priv) {
		t.Fatal("key not loaded")
	}
	sig, _ := signer.Local{Key: k}.SignAlert([]byte("x"))
	if !wire.Verify(priv.Public().(ed25519.PublicKey), wire.LabelAlert, []byte("x"), sig) {
		t.Fatal("local signature")
	}
}
