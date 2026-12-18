// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

//go:build linux

package isolation

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
)

// How a child is cut off from the network.
const (
	modeNetNS     = "netns"        // new network namespace (needs CAP_SYS_ADMIN)
	modeUserNetNS = "userns+netns" // new user + network namespace (unprivileged)
	modeNone      = "none"         // NOT isolated: only the documented fallback
)

// isolatedMode reports whether a mode really removes the network.
func isolatedMode(m string) bool { return m == modeNetNS || m == modeUserNetNS }

// defaultModes are tried in order; the first one the kernel grants wins.
var defaultModes = []string{modeNetNS, modeUserNetNS}

// sysProcAttr builds the process attributes of a child for mode.
//
// A new network namespace holds no interface but a down loopback: no socket
// of the child can reach anything, and abstract unix sockets of the host are
// out of reach too. IPC and UTS are unshared as well (cheap, and they remove
// two more ways to talk to the host).
//
// The child also gets its own PID namespace: it is process 1 there and sees
// no process of the host, so it can neither signal nor trace one — not the
// parent (which, in user-namespace mode, runs under the same user id), not
// another engine child (in netns mode they all share the unprivileged id).
// And when it dies, the kernel kills everything it may have started: no
// descendant can survive it holding a socket.
//
// The child is also confined, by the kernel and before it runs a line of Go:
// its root is an empty directory (root) holding only a copy of the program,
// so no file of the host (signing key, ledger, data directory) can be
// opened, and it runs as an unprivileged user, so that exec leaves it with
// no capability: it cannot leave the root, join another namespace, or create
// sockets elsewhere. (Doing this from inside the Go process would not hold:
// capabilities are per thread.) For modeNone nothing of this applies.
func sysProcAttr(mode, root string) (*syscall.SysProcAttr, error) {
	a := &syscall.SysProcAttr{Setpgid: true}
	switch mode {
	case modeNetNS:
		a.Cloneflags = syscall.CLONE_NEWNET | syscall.CLONE_NEWPID | syscall.CLONE_NEWIPC | syscall.CLONE_NEWUTS
		a.Chroot = root
		a.Credential = &syscall.Credential{Uid: unprivUID, Gid: unprivUID}
	case modeUserNetNS:
		a.Cloneflags = syscall.CLONE_NEWUSER | syscall.CLONE_NEWNET | syscall.CLONE_NEWPID | syscall.CLONE_NEWIPC | syscall.CLONE_NEWUTS
		// Uid 0 of the namespace stays unmapped: nobody in it is root.
		a.UidMappings = []syscall.SysProcIDMap{{ContainerID: 1, HostID: os.Getuid(), Size: 1}}
		a.GidMappings = []syscall.SysProcIDMap{{ContainerID: 1, HostID: os.Getgid(), Size: 1}}
		a.GidMappingsEnableSetgroups = false
		a.Chroot = root
		a.Credential = &syscall.Credential{Uid: 1, Gid: 1, NoSetGroups: true}
	case modeNone:
	default:
		return nil, fmt.Errorf("isolation: unknown mode %q", mode)
	}
	return a, nil
}

// probeAttr is sysProcAttr without the confinement: it only asks the kernel
// for the namespaces.
func probeAttr(mode string) (*syscall.SysProcAttr, error) {
	a, err := sysProcAttr(mode, "")
	if err != nil {
		return nil, err
	}
	a.Chroot, a.Credential = "", nil
	for i := range a.UidMappings {
		a.UidMappings[i].ContainerID = 0
	}
	for i := range a.GidMappings {
		a.GidMappings[i].ContainerID = 0
	}
	return a, nil
}

const unprivUID = 65534

// confined checks from the outside that the child, started in an isolated
// mode, really has its own network namespace, the empty root and no
// capability. Anything unreadable counts as not confined.
func confined(pid int, root string) error {
	if sameNetNS(pid) {
		return errNotIsolatedChild
	}
	if sameNS(pid, "pid") {
		return errors.New("child shares the host PID namespace")
	}
	want, err := filepath.EvalSymlinks(root)
	if err != nil {
		return err
	}
	got, err := os.Readlink(fmt.Sprintf("/proc/%d/root", pid))
	if err != nil || got != want {
		return fmt.Errorf("child root is %q, want %q (%v)", got, want, err)
	}
	st, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
	if err != nil {
		return err
	}
	seen := 0
	for _, line := range strings.Split(string(st), "\n") {
		for _, k := range []string{"CapInh:", "CapPrm:", "CapEff:", "CapAmb:"} {
			if strings.HasPrefix(line, k) {
				seen++
				if strings.Trim(strings.TrimPrefix(line, k), " \t0") != "" {
					return fmt.Errorf("child holds capabilities: %s", strings.TrimSpace(line))
				}
			}
		}
	}
	if seen != 4 {
		return errors.New("child capabilities unreadable")
	}
	return nil
}

// sameNetNS reports whether the process pid shares this process's network
// namespace. An unreadable answer counts as "same": the caller refuses.
func sameNetNS(pid int) bool { return sameNS(pid, "net") }

// sameNS reports whether the process pid shares this process's namespace of
// the given kind ("net", "pid"...). An unreadable answer counts as "same".
func sameNS(pid int, kind string) bool {
	mine, err := os.Readlink("/proc/self/ns/" + kind)
	if err != nil {
		return true
	}
	theirs, err := os.Readlink(fmt.Sprintf("/proc/%d/ns/%s", pid, kind))
	if err != nil {
		return true
	}
	return mine == theirs
}

// killGroup kills the child and everything it started.
func killGroup(pid int) {
	_ = syscall.Kill(-pid, syscall.SIGKILL)
	_ = syscall.Kill(pid, syscall.SIGKILL)
}

// socketPair creates the control socket, close-on-exec from the start: no
// other process the host starts meanwhile can inherit it.
func socketPair() (parent, child *os.File, err error) {
	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, nil, err
	}
	return os.NewFile(uintptr(fds[0]), "parent"), os.NewFile(uintptr(fds[1]), "child"), nil
}

// confinementWorks tries, for mode, the whole confinement of a real child
// (namespaces, empty root, unprivileged user) up to the exec, and execs a
// program that does not exist in the empty root. ENOENT from exec proves
// every earlier step was granted; any other error (EPERM from chroot or
// setuid, as under Ubuntu 24.04's AppArmor restriction of unprivileged user
// namespaces) means the real isolation would fail (C12: the witness alone,
// started without chroot nor user change, answered "available" there).
func confinementWorks(mode string) bool {
	root, err := os.MkdirTemp("", "ghost-probe-")
	if err != nil {
		return false
	}
	defer func() { _ = os.RemoveAll(root) }()
	if err := os.Chmod(root, 0o755); err != nil { // #nosec G302 -- an empty directory, as for a real child
		return false
	}
	attr, err := sysProcAttr(mode, root)
	if err != nil {
		return false
	}
	return startErrIsAbsentProgram(attr)
}

// startErrIsAbsentProgram starts "/ghost-probe-absent" with attr and reports
// whether the start failed only because that program does not exist.
func startErrIsAbsentProgram(attr *syscall.SysProcAttr) bool {
	cmd := exec.Command("/ghost-probe-absent") // #nosec G204 -- a fixed path that exists nowhere
	cmd.Env = []string{}
	cmd.SysProcAttr = attr
	err := cmd.Start()
	if err == nil {
		// Something answered to that name: not the expected outcome.
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		return false
	}
	return errors.Is(err, syscall.ENOENT)
}
