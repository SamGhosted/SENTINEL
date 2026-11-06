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
// namespace (the real isolation). It runs a trivial program once to find out.
// It says nothing about the fallback, which exists everywhere.
func Available() bool {
	availOnce.Do(func() {
		path, err := exec.LookPath("true")
		if err != nil {
			return
		}
		for _, mode := range defaultModes {
			attr, err := probeAttr(mode)
			if err != nil {
				continue
			}
			cmd := exec.Command(path) // #nosec G204 -- the "true" program, no argument
			cmd.SysProcAttr = attr
			if err := cmd.Start(); err != nil {
				continue
			}
			ok := !sameNetNS(cmd.Process.Pid)
			_ = cmd.Wait()
			if ok {
				availOK = true
				return
			}
		}
	})
	return availOK
}

// NoIsolationForTest returns a Config whose runner finds no isolation mode,
// whatever the host grants: it reproduces an environment without privileges.
func NoIsolationForTest() Config { return Config{modes: []string{}} }
