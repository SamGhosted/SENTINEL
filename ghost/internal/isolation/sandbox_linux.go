//go:build linux

package isolation

import (
	"fmt"
	"os"
	"syscall"
	"unsafe"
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

// sysProcAttr builds the process attributes of a child for mode. A new
// network namespace holds no interface but a down loopback: no socket of the
// child can reach anything, and abstract unix sockets of the host are out of
// reach too. IPC and UTS are unshared as well (cheap, and they remove two
// more ways to talk to the host).
func sysProcAttr(mode string) (*syscall.SysProcAttr, error) {
	a := &syscall.SysProcAttr{Setpgid: true}
	switch mode {
	case modeNetNS:
		a.Cloneflags = syscall.CLONE_NEWNET | syscall.CLONE_NEWIPC | syscall.CLONE_NEWUTS
	case modeUserNetNS:
		a.Cloneflags = syscall.CLONE_NEWUSER | syscall.CLONE_NEWNET | syscall.CLONE_NEWIPC | syscall.CLONE_NEWUTS
		a.UidMappings = []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getuid(), Size: 1}}
		a.GidMappings = []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getgid(), Size: 1}}
		a.GidMappingsEnableSetgroups = false
	case modeNone:
	default:
		return nil, fmt.Errorf("isolation: unknown mode %q", mode)
	}
	return a, nil
}

// sameNetNS reports whether the process pid shares this process's network
// namespace. An unreadable answer counts as "same": the caller refuses.
func sameNetNS(pid int) bool {
	mine, err := os.Readlink("/proc/self/ns/net")
	if err != nil {
		return true
	}
	theirs, err := os.Readlink(fmt.Sprintf("/proc/%d/ns/net", pid))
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

// harden confines the child once it runs: the working directory (an empty
// directory the parent made) becomes the root, so no file of the host — the
// signing key, the ledger, the data directory — can be opened; every
// capability is dropped, so the child can neither leave the root nor
// join another namespace; and it can never gain privileges again. The order
// matters: chroot needs a capability. Anything that fails is reported, and
// the parent refuses an isolated child that is not hardened.
func harden() error {
	if err := syscall.Chroot("."); err != nil {
		return fmt.Errorf("chroot: %w", err)
	}
	if err := syscall.Chdir("/"); err != nil {
		return fmt.Errorf("chdir: %w", err)
	}
	if err := dropCapabilities(); err != nil {
		return fmt.Errorf("capabilities: %w", err)
	}
	return noNewPrivs()
}

// dropCapabilities empties the effective, permitted and inheritable sets and
// the bounding set, on every thread of the process (capabilities are per
// thread: a single-thread capset would leave the others privileged).
func dropCapabilities() error {
	for c := 0; c < 64; c++ { // PR_CAPBSET_DROP; EINVAL past the last capability
		if _, _, e := syscall.AllThreadsSyscall(syscall.SYS_PRCTL, 24, uintptr(c), 0); e != 0 && e != syscall.EINVAL {
			return e
		}
	}
	hdr := struct {
		version uint32
		pid     int32
	}{version: 0x20080522} // _LINUX_CAPABILITY_VERSION_3
	var data [2]struct{ effective, permitted, inheritable uint32 }
	if _, _, e := syscall.AllThreadsSyscall(syscall.SYS_CAPSET, uintptr(unsafe.Pointer(&hdr)), uintptr(unsafe.Pointer(&data[0])), 0); e != 0 {
		return e
	}
	return nil
}

// noNewPrivs stops the child from ever gaining privileges (PR_SET_NO_NEW_PRIVS).
func noNewPrivs() error {
	if _, _, e := syscall.AllThreadsSyscall6(syscall.SYS_PRCTL, 38, 1, 0, 0, 0, 0); e != 0 {
		return e
	}
	return nil
}
