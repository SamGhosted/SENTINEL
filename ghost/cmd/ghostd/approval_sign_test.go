// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"github.com/SamGhosted/SENTINEL/ghost/internal/pqsig"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/approval"
	"github.com/SamGhosted/SENTINEL/ghost/internal/ctl"
)

// "ghostd approval sign" signs offline: it contacts no daemon and prints a
// signature that verifies against the approval message of that request.
func TestApprovalSignOffline(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	dir := t.TempDir()
	keyFile := filepath.Join(dir, "bob.key")
	if err := os.WriteFile(keyFile, []byte(base64.StdEncoding.EncodeToString(priv)), 0o600); err != nil {
		t.Fatal(err)
	}
	at := time.Date(2026, 11, 28, 9, 0, 0, 0, time.UTC)
	req := ctl.RequestJSON{ID: "REQ-1", Mandate: "m-1", Engine: "webcheck", Technique: "web-exposure", As: "sam",
		Targets: []string{"http://localhost:8089"}, Level: 5, Justification: "preuve", CreatedAt: &at}
	raw, _ := json.Marshal(req)
	var out, errb strings.Builder
	code := runCtx(context.Background(), []string{"approval", "sign", "-in", "-", "-as", "bob", "-key-id", "bob-1", "-signing-key", keyFile,
		"-sock", filepath.Join(dir, "absent.sock")}, strings.NewReader(string(raw)), &out, &errb)
	if code != exitOK {
		t.Fatalf("exit %d: %s", code, errb.String())
	}
	sig, err := base64.StdEncoding.DecodeString(strings.TrimSpace(out.String()))
	if err != nil {
		t.Fatalf("not base64: %q", out.String())
	}
	action := req.Action(time.Now(), func() string { return req.ID })
	hk, _ := pqsig.FromEd25519(priv, labelApproval)
	_ = pub
	if !pqsig.VerifyAny(hk.Public().Bytes(), "ghost.approval.v1", approval.ApprovalSigningMessage("bob", "bob-1", action.Digest()), sig) {
		t.Fatal("signature does not verify against the approval message")
	}
	// Without the key: refused, nothing printed.
	out.Reset()
	if code := runCtx(context.Background(), []string{"approval", "sign", "-in", "-", "-as", "bob", "-key-id", "bob-1"}, strings.NewReader(string(raw)), &out, &errb); code == exitOK || out.Len() != 0 {
		t.Fatalf("signed without a key: %d %q", code, out.String())
	}
}
