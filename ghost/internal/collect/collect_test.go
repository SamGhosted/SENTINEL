// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package collect

import (
	"context"
	"testing"

	"github.com/SamGhosted/SENTINEL/ghost/internal/inventory"
	"github.com/SamGhosted/SENTINEL/ghost/internal/vault"
)

type fakeRunner struct {
	out []byte
	err error
	got []byte
}

func (f *fakeRunner) Run(_ context.Context, _ string, script []byte) ([]byte, error) {
	f.got = script
	return f.out, f.err
}

const linuxExport = `{"format":"ghost.confcollect.v1","platform":"linux","host":"lnx",
"identity":{"machine_id":"aabbccddeeff0011","addresses":["10.66.0.40"]},
"collected_at":"2026-11-27T10:00:00Z","collector":"collect-linux.sh 2",
"data":{"packages":{"items":[{"name":"nginx"}]}}}`

func TestLinuxCollectorFeedsInventory(t *testing.T) {
	fr := &fakeRunner{out: []byte(linuxExport)}
	inv := inventory.New()
	c := LinuxCollector{Runner: fr, Script: []byte("#!/bin/sh\necho hi\n")}
	res, err := c.Collect(context.Background(), "10.66.0.40", inv)
	if err != nil {
		t.Fatal(err)
	}
	if string(fr.got) == "" {
		t.Fatal("the collector script was not sent")
	}
	if res.DeviceID != "mid:aabbccddeeff0011" {
		t.Fatalf("device id %q", res.DeviceID)
	}
	d := inv.Devices[res.DeviceID]
	if d == nil || d.Hostname.Value != "lnx" || len(d.Software) != 1 {
		t.Fatalf("inventory not fed: %+v", d)
	}
}

func TestEmptyOutputRefused(t *testing.T) {
	c := LinuxCollector{Runner: &fakeRunner{out: nil}, Script: []byte("x")}
	if _, err := c.Collect(context.Background(), "h", inventory.New()); err == nil {
		t.Fatal("empty collector output accepted")
	}
}

func TestRunnerAndScriptRequired(t *testing.T) {
	if _, err := (LinuxCollector{}).Collect(context.Background(), "h", nil); err == nil {
		t.Fatal("missing runner/script accepted")
	}
}

func TestKnownHostsTOFU(t *testing.T) {
	p := t.TempDir() + "/known.json"
	kh, err := LoadKnownHosts(p)
	if err != nil {
		t.Fatal(err)
	}
	var firstSeen string
	kh.OnFirstSee = func(host, fp string) { firstSeen = host }
	cb := kh.Callback()
	k1 := testKey(t, 1)
	// First use: trusted and recorded.
	if err := cb("10.0.0.1:22", nil, k1); err != nil {
		t.Fatalf("first use refused: %v", err)
	}
	if firstSeen != "10.0.0.1" {
		t.Fatal("first-see hook not called")
	}
	// Same key again: accepted.
	if err := cb("10.0.0.1:22", nil, k1); err != nil {
		t.Fatalf("same key refused: %v", err)
	}
	// A different key for the same host: refused.
	if err := cb("10.0.0.1:22", nil, testKey(t, 2)); err == nil {
		t.Fatal("changed host key accepted")
	}
	// Persisted: a reload still knows the host.
	kh2, _ := LoadKnownHosts(p)
	if err := kh2.Callback()("10.0.0.1:22", nil, testKey(t, 2)); err == nil {
		t.Fatal("changed key accepted after reload")
	}
}

func TestSchedulerPlanAndRunOnce(t *testing.T) {
	dir := t.TempDir()
	// Vault with one SSH credential scoped to 10.66.0.0/24.
	v, _ := vaultOpen(t, dir)
	// Inventory seeded with two hosts: one in scope, one out.
	invPath := dir + "/inv.json"
	inv := inventory.New()
	inv.Apply(inventory.Observation{Source: "discovery", Seen: timeNow(), Addresses: []string{"10.66.0.40"}})
	inv.Apply(inventory.Observation{Source: "discovery", Seen: timeNow(), Addresses: []string{"192.168.1.5"}})
	_ = inv.Save(invPath)

	targets := Plan(v, inv)
	if len(targets) != 1 || targets[0].Host != "10.66.0.40" {
		t.Fatalf("plan: %+v", targets)
	}

	// RunOnce with a fake dialer that serves the SSH export.
	kh, _ := LoadKnownHosts(dir + "/known.json")
	var results []string
	s := &Scheduler{Vault: v, Known: kh, Script: []byte("x"), InvPath: invPath,
		Dial: fakeSSHDial(t), OnResult: func(h, d string, err error) {
			results = append(results, h+"/"+d+"/"+errStr(err))
		}}
	if err := s.RunOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(results) != 1 || results[0] != "10.66.0.40/mid:aabbccddeeff0011/" {
		t.Fatalf("results: %v", results)
	}
	// The inventory now has the collected hostname.
	back, _ := inventory.Load(invPath)
	if back.Devices["mid:aabbccddeeff0011"] == nil {
		t.Fatal("scheduled collection did not update the inventory")
	}
}

func errStr(e error) string {
	if e == nil {
		return ""
	}
	return e.Error()
}

func TestRefusedAccessFallsBackToTheNextOne(t *testing.T) {
	dir := t.TempDir()
	v, _ := vaultOpen(t, dir)
	if err := v.Put(vault.Entry{ID: "a0", Kind: vault.KindSSH, Label: "a", Scope: []string{"10.66.0.40/32"}},
		vault.Secret{Username: "roott", Password: "wrong"}); err != nil {
		t.Fatal(err)
	}
	invPath := dir + "/inv.json"
	inv := inventory.New()
	inv.Apply(inventory.Observation{Source: "discovery", Seen: timeNow(), Addresses: []string{"10.66.0.40"}})
	_ = inv.Save(invPath)
	plan := Plan(v, inv)
	if len(plan) != 1 || len(plan[0].Fallbacks) != 1 {
		t.Fatalf("plan: %+v", plan)
	}
	kh, _ := LoadKnownHosts(dir + "/known.json")
	var refused, journaled []string
	var results []string
	s := &Scheduler{Vault: v, Known: kh, Script: []byte("x"), InvPath: invPath, Dial: fakeSSHDial(t),
		BeforeEach: func(t Target) error { journaled = append(journaled, t.CredentialID); return nil },
		OnRefused:  func(t Target, _ error) { refused = append(refused, t.CredentialID) },
		OnResult:   func(h, d string, err error) { results = append(results, h+"/"+errStr(err)) }}
	if err := s.RunOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(refused) != 1 || len(journaled) != 2 || len(results) != 1 || results[0] != "10.66.0.40/" {
		t.Fatalf("refused %v journaled %v results %v", refused, journaled, results)
	}
}
