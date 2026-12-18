// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package av

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// orderSetup: an agent, a detected file, a signed approver list (two
// approvals, one client) and a function that drafts, approves and signs.
func orderSetup(t *testing.T, minClient int, revoked ...string) (*Agent, *approverKit, ed25519.PrivateKey, func(mut func(*Order), approvers ...string) []byte) {
	t.Helper()
	a, priv, _, _ := newAgent(t)
	k := newApprovers(t, a, priv, minClient, revoked...)
	path := filepath.Join(a.Cfg.Watch[0], "eicar.com")
	_ = os.WriteFile(path, []byte(eicar), 0o640)
	ds, _ := a.scanner.ScanFile(path)
	build := func(mut func(*Order), approvers ...string) []byte {
		o := NewOrderDraft(Order{Agent: "lnx", Action: "quarantine", Path: path, SHA256: ds[0].SHA256, Alert: "A-1", Mandate: "m-1", Requester: "analyste1"}, time.Hour, time.Now())
		for _, ap := range approvers {
			o = k.approve(o, ap)
		}
		if mut != nil {
			mut(&o)
		}
		b, _ := json.Marshal(SignOrder(o, priv))
		return b
	}
	return a, k, priv, build
}

func mustRefuse(t *testing.T, a *Agent, raw []byte, why, want string) {
	t.Helper()
	_, err := a.Execute(context.Background(), raw)
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("%s: err = %v, want %q", why, err, want)
	}
}

// TestOrderNegative (A2): every case the roadmap lists is refused by the
// agent itself, whatever the console signed.
func TestOrderNegative(t *testing.T) {
	a, k, console, build := orderSetup(t, 1)

	mustRefuse(t, a, build(nil, "chef", "chef"), "approver twice", "approved twice")
	mustRefuse(t, a, build(nil, "chef", "stagiaire"), "no client role", "client")
	mustRefuse(t, a, build(nil, "analyste1", "rssi"), "requester approves", "cannot approve")

	// Role claimed beyond what the key grants.
	mustRefuse(t, a, build(func(o *Order) { o.Approvals[0].Role = RoleClient }, "chef", "rssi"), "role", "the key grants")
	// A key used under another name.
	mustRefuse(t, a, build(func(o *Order) { o.Approvals[0].Approver = "rssi2" }, "chef", "rssi"), "name", "belongs to")
	// Target or digest changed after approval (the console re-signs).
	mustRefuse(t, a, build(func(o *Order) { o.Path = "/etc/passwd" }, "chef", "rssi"), "target changed", "invalid signature")
	mustRefuse(t, a, build(func(o *Order) { o.SHA256 = strings.Repeat("0", 64) }, "chef", "rssi"), "digest changed", "invalid signature")
	mustRefuse(t, a, build(func(o *Order) { o.Mandate = "m-2" }, "chef", "rssi"), "mandate changed", "invalid signature")
	mustRefuse(t, a, build(func(o *Order) { o.Requester = "stagiaire" }, "chef", "rssi"), "requester changed", "invalid signature")
	// Approval extended by the console beyond what was signed.
	mustRefuse(t, a, build(func(o *Order) {
		o.Approvals[1].Expires = time.Now().Add(50 * time.Minute).UTC().Format(time.RFC3339)
	}, "chef", "rssi"), "approval expiry changed", "invalid signature")
	// Unknown key.
	mustRefuse(t, a, build(func(o *Order) { o.Approvals[0].KeyID = "k-nobody" }, "chef", "rssi"), "unknown key", "unknown key")

	// Expired approval: signed with an expiry already past.
	mustRefuse(t, a, buildWith(t, a, k, console, func(o Order) Order {
		o, _ = Approve(o, "chef", RoleProvider, "k-chef", k.keys["chef"], time.Now().Add(-time.Minute), time.Now().Add(-2*time.Minute))
		return k.approve(o, "rssi")
	}), "expired approval", "expired")

	// Nothing above ran: the file is in place.
	if _, err := os.Stat(filepath.Join(a.Cfg.Watch[0], "eicar.com")); err != nil {
		t.Fatal("file moved by a refused order")
	}
}

// buildWith drafts an order for the detected file and lets approve add
// approvals as the case needs.
func buildWith(t *testing.T, a *Agent, k *approverKit, console ed25519.PrivateKey, approve func(Order) Order) []byte {
	t.Helper()
	path := filepath.Join(a.Cfg.Watch[0], "eicar.com")
	ds, _ := a.scanner.ScanFile(path)
	o := NewOrderDraft(Order{Agent: "lnx", Action: "quarantine", Path: path, SHA256: ds[0].SHA256, Alert: "A-1", Mandate: "m-1", Requester: "analyste1"}, time.Hour, time.Now())
	b, _ := json.Marshal(SignOrder(approve(o), console))
	return b
}

// A revoked key no longer approves; an older list (which could bring it
// back) is refused.
func TestOrderRevokedKeyAndOldList(t *testing.T) {
	a, k, console, build := orderSetup(t, 0)
	// Version 2 of the list revokes rssi.
	list := Approvers{MinApprovals: 2, Version: 2}
	for name, role := range k.roles {
		pub := k.keys[name].Public().(ed25519.PublicKey)
		list.Keys = append(list.Keys, ApproverKey{KeyID: "k-" + name, PublicKey: base64.StdEncoding.EncodeToString(pub), Subject: name, Role: role, Revoked: name == "rssi"})
	}
	sl, _ := SignApprovers(list, console)
	raw, _ := json.Marshal(sl)
	if _, err := a.InstallApprovers(context.Background(), raw); err != nil {
		t.Fatal(err)
	}
	mustRefuse(t, a, build(nil, "chef", "rssi"), "revoked key", "revoked")
	// Reinstalling version 1 (before the revocation) is refused.
	list.Version, list.Keys[0].Revoked = 1, false
	for i := range list.Keys {
		list.Keys[i].Revoked = false
	}
	old, _ := SignApprovers(list, console)
	rawOld, _ := json.Marshal(old)
	if _, err := a.InstallApprovers(context.Background(), rawOld); err == nil {
		t.Fatal("older approver list installed")
	}
	// A list signed by another key is refused.
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	list.Version = 9
	forged, _ := SignApprovers(list, other)
	rawF, _ := json.Marshal(forged)
	if _, err := a.InstallApprovers(context.Background(), rawF); err == nil {
		t.Fatal("approver list from an untrusted key installed")
	}
	// The valid pair still works.
	if _, err := a.Execute(context.Background(), build(nil, "chef", "stagiaire")); err != nil {
		t.Fatal(err)
	}
}

// Replay: an executed order never runs again, even after a restart of the
// agent (the record is on disk); an order reusing its nonce is refused.
func TestOrderReplayAfterRestart(t *testing.T) {
	a, k, console, build := orderSetup(t, 1)
	raw := build(nil, "chef", "rssi")
	msg, err := a.Execute(context.Background(), raw)
	if err != nil {
		t.Fatal(err)
	}
	qid := strings.Fields(msg)[1]
	// Put the file back by hand, restart the agent (reload its state).
	path := filepath.Join(a.Cfg.Watch[0], "eicar.com")
	_ = os.WriteFile(path, []byte(eicar), 0o640)
	if err := a.Load(); err != nil {
		t.Fatal(err)
	}
	mustRefuse(t, a, raw, "replay after restart", "already executed")
	// Same nonce under a new identifier.
	var o Order
	_ = json.Unmarshal(raw, &o)
	o.ID = "O-other"
	o.Approvals = nil
	o = k.approve(k.approve(o, "chef"), "rssi")
	b, _ := json.Marshal(SignOrder(o, console))
	mustRefuse(t, a, b, "nonce reused", "already executed")
	_ = qid
	// Refusals are journaled.
	j := a.Journal.(*memJournal)
	if !strings.Contains(strings.Join(j.kinds, ","), "av.order.refused") {
		t.Fatalf("refusal not journaled: %v", j.kinds)
	}
}

// Without an approver list, every order is refused (fail closed).
func TestOrderWithoutApproverList(t *testing.T) {
	a, priv, _, _ := newAgent(t)
	o := NewOrderDraft(Order{Agent: "lnx", Action: "quarantine", Path: "/x", SHA256: strings.Repeat("a", 64), Alert: "A", Mandate: "m", Requester: "r"}, time.Hour, time.Now())
	b, _ := json.Marshal(SignOrder(o, priv))
	mustRefuse(t, a, b, "no list", "no approver list")
}

// A damaged record of executed orders stops the agent from loading rather
// than forgetting them.
func TestReplayFileDamaged(t *testing.T) {
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "orders-executed.jsonl"), []byte("garbage\n{\"key\":\"O-1/n\",\"expires\":\"2030-01-01T00:00:00Z\"}\n"), 0o600)
	if _, err := OpenReplay(dir); err == nil {
		t.Fatal("damaged record accepted")
	}
}
