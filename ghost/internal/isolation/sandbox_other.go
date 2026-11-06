//go:build unix && !linux

package isolation

import (
	"errors"
	"syscall"
)

const (
	modeNetNS     = "netns"
	modeUserNetNS = "userns+netns"
	modeNone      = "none"
)

func isolatedMode(m string) bool { return false }

// Only Linux can remove the network from a process: elsewhere there is no
// isolated mode, and the fail-closed policy refuses to run engines.
var defaultModes = []string{}

func sysProcAttr(mode, _ string) (*syscall.SysProcAttr, error) {
	if mode == modeNone {
		return &syscall.SysProcAttr{Setpgid: true}, nil
	}
	return nil, errors.New("isolation: network isolation is only implemented on Linux")
}

func sameNetNS(int) bool { return true }

func killGroup(pid int) {
	_ = syscall.Kill(-pid, syscall.SIGKILL)
	_ = syscall.Kill(pid, syscall.SIGKILL)
}

func noNewPrivs() error { return nil }

func confined(int, string) error {
	return errors.New("isolation: confinement is only implemented on Linux")
}

func probeAttr(mode string) (*syscall.SysProcAttr, error) { return sysProcAttr(mode, "") }
