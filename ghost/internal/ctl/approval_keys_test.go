// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package ctl

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/approval"
	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
)

func TestWorldApprovalKeyRegistry(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	w := World{ApprovalKeys: []WorldApprovalKey{{Subject: "Analyst-A", KeyID: "key-1", PublicKey: base64.StdEncoding.EncodeToString(pub)}}}
	if err := w.check(); err != nil {
		t.Fatal(err)
	}
	r, err := w.ApprovalKeyRegistry()
	if err != nil {
		t.Fatal(err)
	}
	got, err := r.ApproverKey(context.Background(), "analyst-a", "key-1")
	if err != nil || !ed25519.PublicKey(got).Equal(pub) {
		t.Fatalf("registered key lookup: %v", err)
	}
	dup := w
	dup.ApprovalKeys = append(append([]WorldApprovalKey(nil), w.ApprovalKeys...), w.ApprovalKeys[0])
	if err := dup.check(); err == nil {
		t.Fatal("accepted a duplicate approval key")
	}
	w.ApprovalKeys[0].PublicKey = "not-base64"
	if err := w.check(); err == nil {
		t.Fatal("accepted a malformed public key")
	}
}

// With approval_keys in world.json, L4 requests can gather signed
// approvals; a missing or forged signature is refused (codex/red-team-center).
func TestSignedApprovalsUnlockL4(t *testing.T) {
	r := newRig(t)
	keys := map[string]ed25519.PrivateKey{}
	var w map[string]any
	_ = json.Unmarshal([]byte(reviewWorld), &w)
	var entries []map[string]string
	for _, who := range []string{"bob", "carol", "dave"} {
		pub, priv, _ := ed25519.GenerateKey(nil)
		keys[who] = priv
		entries = append(entries, map[string]string{"subject": who, "key_id": who + "-k1", "public_key": base64.StdEncoding.EncodeToString(pub)})
	}
	w["approval_keys"] = entries
	now := r.clock.Now()
	w["notifications"] = []map[string]any{{"mandate": "m-1", "campaign": "c-1", "techniques": []string{"dns-records"},
		"not_before": now.Add(-time.Hour), "not_after": now.Add(24 * time.Hour)}}
	b, _ := json.Marshal(w)
	if err := os.WriteFile(filepath.Join(r.data, WorldFile), b, 0o600); err != nil {
		t.Fatal(err)
	}
	m := r.signed(1, []string{"a-dom", "a-net"}, r.clock.Now().Add(24*time.Hour))
	m.MaxLevel = model.L5
	m, err := SignMandate(r.data, m, "officer", "k1", r.clock.Now())
	if err != nil {
		t.Fatal(err)
	}
	s := r.start()
	defer r.stop(s)
	if _, err := r.op(s, OpMandatePublish, "officer", m); err != nil {
		t.Fatal(err)
	}
	req := r.l1Request()
	req.Level = 4
	req.Params["campaign"] = "c-1"
	raw, _ := r.op(s, OpSubmit, "alice", req)
	var res SubmitResult
	if err := json.Unmarshal(raw, &res); err != nil || res.Status != "awaiting_approval" {
		t.Fatalf("submit: %s %v", raw, err)
	}
	digest := res.Request.Action(r.clock.Now(), newID).Digest()
	sign := func(who string) ApprovalRequest {
		sig := ed25519.Sign(keys[who], approval.ApprovalSigningMessage(who, who+"-k1", digest))
		return ApprovalRequest{Request: res.Request, KeyID: who + "-k1", Signature: base64.StdEncoding.EncodeToString(sig)}
	}
	if _, err := r.op(s, OpApprove, "bob", ApprovalRequest{Request: res.Request}); err == nil {
		t.Fatal("an unsigned L4 approval was accepted")
	}
	forged := sign("carol")
	forged.KeyID = "bob-k1"
	if _, err := r.op(s, OpApprove, "bob", forged); err == nil {
		t.Fatal("a signature by another approver's key was accepted")
	}
	var view ApprovalJSON
	for _, who := range []string{"bob", "carol", "dave"} {
		raw, err := r.op(s, OpApprove, who, sign(who))
		if err != nil {
			t.Fatalf("signed approval by %s refused: %v", who, err)
		}
		_ = json.Unmarshal(raw, &view)
	}
	if !view.Satisfied {
		t.Fatalf("approvals not satisfied after three signed approvals: %+v", view)
	}
}
