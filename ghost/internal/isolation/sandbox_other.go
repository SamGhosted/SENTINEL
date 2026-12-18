// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

//go:build unix && !linux

package isolation

import (
	"errors"
	"os"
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

func confined(int, string) error {
	return errors.New("isolation: confinement is only implemented on Linux")
}

func probeAttr(mode string) (*syscall.SysProcAttr, error) { return sysProcAttr(mode, "") }

// confineSyscalls: no isolated mode exists here (only the explicit, journaled
// fallback), so there is nothing to confine.
func confineSyscalls() error { return nil }

// socketPair creates the control socket; without SOCK_CLOEXEC, the fork lock
// keeps another start from inheriting it before it is close-on-exec.
func socketPair() (parent, child *os.File, err error) {
	syscall.ForkLock.RLock()
	defer syscall.ForkLock.RUnlock()
	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	if err != nil {
		return nil, nil, err
	}
	syscall.CloseOnExec(fds[0])
	syscall.CloseOnExec(fds[1])
	return os.NewFile(uintptr(fds[0]), "parent"), os.NewFile(uintptr(fds[1]), "child"), nil
}

func confinementWorks(string) bool { return false }
