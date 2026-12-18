// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package inventory

import (
	"testing"
	"time"
)

func TestMergeAndIdentityReconciliation(t *testing.T) {
	inv := New()
	t0 := time.Date(2026, 11, 27, 10, 0, 0, 0, time.UTC)
	// 1. Network discovery sees a host by IP and MAC, low confidence.
	inv.Apply(Observation{Source: "discovery", Seen: t0, Addresses: []string{"10.66.0.40"}, MACs: []string{"AA:BB:CC:00:11:22"},
		Type: TypeServer, Confidence: Probable, Services: []Service{{Port: 22, Protocol: "tcp", Name: "ssh", Source: "discovery"}}})
	if len(inv.Devices) != 1 {
		t.Fatalf("after discovery: %d devices", len(inv.Devices))
	}
	// 2. Authenticated SSH collection learns the machine-id and hostname: it
	// must reconcile with the device discovered by MAC/IP, not create a new one.
	mid := "abcdef0123456789"
	inv.Apply(Observation{Source: "ssh", Seen: t0.Add(time.Minute), MachineID: mid, Addresses: []string{"10.66.0.40"},
		MACs: []string{"AA:BB:CC:00:11:22"}, Hostname: "lnx", OS: "Ubuntu 20.04", Confidence: Confirmed,
		Software: []string{"nginx", "openssh"}})
	if len(inv.Devices) != 1 {
		t.Fatalf("after ssh: %d devices (should reconcile)", len(inv.Devices))
	}
	d := inv.Devices["mid:"+mid]
	if d == nil {
		t.Fatal("device not keyed by machine-id after authenticated read")
	}
	if d.Hostname.Value != "lnx" || d.OS.Value != "Ubuntu 20.04" || d.Hostname.Confidence != Confirmed {
		t.Fatalf("fields: %+v", d)
	}
	if len(d.Software) != 2 || len(d.Services) != 1 {
		t.Fatalf("software/services: %+v", d)
	}
	// 3. A lower-confidence source must not overwrite a confirmed value.
	inv.Apply(Observation{Source: "discovery", Seen: t0.Add(2 * time.Minute), MachineID: mid, Hostname: "wrong", Confidence: Probable})
	if inv.Devices["mid:"+mid].Hostname.Value != "lnx" {
		t.Fatal("confirmed hostname overwritten by a probable one")
	}
}

func TestHypervisorHosting(t *testing.T) {
	inv := New()
	t0 := time.Now().UTC()
	inv.Apply(Observation{Source: "hypervisor", Seen: t0, MachineID: "hv1", Type: TypeHypervisor, Confidence: Confirmed, Hosts: []string{"ip:10.0.0.5"}})
	inv.Apply(Observation{Source: "hypervisor", Seen: t0, Addresses: []string{"10.0.0.5"}, Type: TypeVM, HostedBy: "mid:hv1", Confidence: Confirmed})
	if inv.Devices["mid:hv1"].Hosts[0] != "ip:10.0.0.5" || inv.Devices["ip:10.0.0.5"].HostedBy != "mid:hv1" {
		t.Fatal("hypervisor/VM relation not recorded")
	}
}

func TestAbsenceAndHistory(t *testing.T) {
	inv := New()
	t0 := time.Date(2026, 11, 27, 10, 0, 0, 0, time.UTC)
	inv.Apply(Observation{Source: "discovery", Seen: t0, Addresses: []string{"10.0.0.9"}, Type: TypeServer})
	inv.MarkAbsent(t0.Add(time.Hour))
	if inv.Devices["ip:10.0.0.9"].Present {
		t.Fatal("device not marked absent")
	}
	found := false
	for _, c := range inv.History {
		if c.What == "present" && c.To == "false" {
			found = true
		}
	}
	if !found {
		t.Fatal("absence not recorded in history")
	}
}

func TestFromNetmap(t *testing.T) {
	m := netmapMap()
	inv := New()
	inv.FromNetmap(m, time.Now().UTC())
	if len(inv.Devices) != 1 {
		t.Fatalf("%d devices", len(inv.Devices))
	}
	d := inv.Devices["ip:10.66.0.30"]
	if d == nil || d.Type.Value != TypeServer || len(d.Services) == 0 {
		t.Fatalf("%+v", d)
	}
}

func TestFromExportAndPersistence(t *testing.T) {
	inv := New()
	raw := []byte(`{"format":"ghost.confcollect.v1","platform":"linux","host":"lnx",
	"identity":{"machine_id":"332106974528fd4b","addresses":["10.66.0.40"]},
	"collected_at":"2026-11-27T10:00:00Z","collector":"t",
	"data":{"packages":{"items":[{"name":"nginx"},{"name":"openssl"}]}}}`)
	id := inv.FromExport(raw)
	if id != "mid:332106974528fd4b" {
		t.Fatalf("id %q", id)
	}
	d := inv.Devices[id]
	if d.Hostname.Value != "lnx" || d.OS.Value != "Linux" || d.Hostname.Confidence != Confirmed || len(d.Software) != 2 {
		t.Fatalf("%+v", d)
	}
	// Save and reload.
	p := t.TempDir() + "/inv.json"
	if err := inv.Save(p); err != nil {
		t.Fatal(err)
	}
	back, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if back.Devices[id].Hostname.Value != "lnx" {
		t.Fatal("inventory did not round-trip")
	}
	// Load of a missing file is an empty inventory, not an error.
	empty, err := Load(t.TempDir() + "/none.json")
	if err != nil || len(empty.Devices) != 0 {
		t.Fatalf("missing file: %v %d", err, len(empty.Devices))
	}
}
