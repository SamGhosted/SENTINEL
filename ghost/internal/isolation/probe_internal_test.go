//go:build linux

package isolation

import (
	"os/exec"
	"testing"
)

// TestProbeIsStable: on a host that grants isolation, the probe must say so
// every time (lab correction C16: the old witness exited before its
// namespace was read and the answer was "no isolation" now and then).
func TestProbeIsStable(t *testing.T) {
	if !Available() {
		t.Skip("no isolation on this host")
	}
	path, err := exec.LookPath("cat")
	if err != nil {
		t.Skip(err)
	}
	mode := ""
	for _, m := range defaultModes {
		if probeOnce(path, m) {
			mode = m
			break
		}
	}
	if mode == "" {
		t.Fatal("Available is true but no mode answers")
	}
	for i := range 100 {
		if !probeOnce(path, mode) {
			t.Fatalf("probe %d answered no isolation", i)
		}
	}
}
