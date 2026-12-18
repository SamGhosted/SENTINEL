// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

//go:build linux

package isolation

import (
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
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

// C12: the probe must exercise the whole confinement. A host that grants
// the namespaces but refuses a later step (Ubuntu 24.04's AppArmor refuses
// chroot and the user change inside an unprivileged user namespace) must
// read as "not available". The refusal is reproduced here by steps the
// kernel refuses whatever the host: a root that is not a directory, a user
// the namespace does not map.
func TestConfinementProbeSeesLaterRefusals(t *testing.T) {
	granted := ""
	for _, m := range defaultModes {
		if confinementWorks(m) {
			granted = m
			break
		}
	}
	if Available() != (granted != "") {
		t.Fatalf("Available()=%v but confinement granted in %q", Available(), granted)
	}
	if granted == "" {
		t.Skip("no isolation on this host")
	}
	file := filepath.Join(t.TempDir(), "not-a-dir")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	attr, err := sysProcAttr(granted, file)
	if err != nil {
		t.Fatal(err)
	}
	if startErrIsAbsentProgram(attr) {
		t.Fatal("a refused chroot was taken for a granted confinement")
	}
	attr, _ = sysProcAttr(granted, t.TempDir())
	attr.Credential = &syscall.Credential{Uid: 4242, Gid: 4242}
	if granted == modeUserNetNS {
		// Only id 1 is mapped in the namespace: 4242 is refused.
		if startErrIsAbsentProgram(attr) {
			t.Fatal("a refused user change was taken for a granted confinement")
		}
	}
}
