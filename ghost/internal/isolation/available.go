// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

//go:build unix

package isolation

import (
	"os/exec"
	"sync"
)

var (
	availOnce sync.Once
	availOK   bool
)

// Available reports whether this host can start a process in a new network
// namespace (the real isolation). It starts a witness process once to find
// out. It says nothing about the fallback, which exists everywhere.
//
// The witness is "cat" blocked on an open pipe, so it is still alive while
// its namespace is read: with a program that exits at once ("true", before
// the lab correction C16), the read could come after its exit and fail,
// which was taken for "no isolation" and refused a whole assessment now and
// then. Each mode is also tried a few times before it is given up. A mode
// counts only if the whole confinement of a real child (empty root,
// unprivileged user) is granted too: see confinementWorks.
func Available() bool {
	availOnce.Do(func() {
		path, err := exec.LookPath("cat")
		if err != nil {
			return
		}
		for _, mode := range defaultModes {
			for try := 0; try < 3 && !availOK; try++ {
				availOK = probeOnce(path, mode)
			}
			// The namespace alone is not enough: the real child is also
			// put in an empty root under an unprivileged user (C12).
			availOK = availOK && confinementWorks(mode)
			if availOK {
				return
			}
		}
	})
	return availOK
}

// probeOnce starts the witness in mode and reports whether it lives in
// another network namespace.
func probeOnce(path, mode string) bool {
	attr, err := probeAttr(mode)
	if err != nil {
		return false
	}
	cmd := exec.Command(path) // #nosec G204 -- the "cat" program, no argument
	cmd.SysProcAttr = attr
	in, err := cmd.StdinPipe()
	if err != nil {
		return false
	}
	if err := cmd.Start(); err != nil {
		_ = in.Close()
		return false
	}
	ok := !sameNetNS(cmd.Process.Pid)
	_ = in.Close() // end of input: the witness exits
	_ = cmd.Wait()
	return ok
}

// NoIsolationForTest returns a Config whose runner finds no isolation mode,
// whatever the host grants: it reproduces an environment without privileges.
func NoIsolationForTest() Config { return Config{modes: []string{}} }
