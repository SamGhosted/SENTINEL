package collect

import (
	"context"
	"testing"

	"github.com/SamGhosted/SENTINEL/ghost/internal/inventory"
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
