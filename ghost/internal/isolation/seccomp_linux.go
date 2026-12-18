// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

//go:build linux

package isolation

import (
	"errors"
	"fmt"
	"runtime"
	"syscall"
	"unsafe"
)

// A network namespace removes the interfaces, but not every socket family is
// tied to one: AF_VSOCK, for instance, talks to the hypervisor whatever the
// namespace, and io_uring can create sockets without the socket system call.
// So, before it runs any engine code, the child installs a seccomp filter
// (kernel BPF, applied to every thread at once and irrevocable) that leaves
// it only unix sockets — the control channel and the sockets the parent
// hands over are already open and unaffected — and no io_uring. A system
// call of another architecture (x32, 32-bit compat) kills the process.
//
// This is defence in depth on top of the namespaces, not a replacement.

const (
	seccompSetModeFilter   = 1          // SECCOMP_SET_MODE_FILTER
	seccompFilterFlagTSync = 1          // SECCOMP_FILTER_FLAG_TSYNC
	seccompRetKillProcess  = 0x80000000 // SECCOMP_RET_KILL_PROCESS
	seccompRetErrno        = 0x00050000 // SECCOMP_RET_ERRNO
	seccompRetAllow        = 0x7fff0000 // SECCOMP_RET_ALLOW
	prSetNoNewPrivs        = 38         // PR_SET_NO_NEW_PRIVS

	// The io_uring system calls have the same numbers on every architecture.
	sysIOUringSetup    = 425
	sysIOUringEnter    = 426
	sysIOUringRegister = 427

	// Offsets in struct seccomp_data.
	offNr   = 0
	offArch = 4
	offArg0 = 16 // low 32 bits of args[0] (little-endian architectures)
)

// bpfInsn is one instruction of the filter, with symbolic jump targets.
type bpfInsn struct {
	code   uint16
	k      uint32
	jt, jf string // labels; "" is the next instruction
	label  string // the label of this instruction, if any
}

// assemble resolves the labels of prog into a kernel filter.
func assemble(prog []bpfInsn) ([]syscall.SockFilter, error) {
	at := map[string]int{}
	for i, in := range prog {
		if in.label != "" {
			if _, dup := at[in.label]; dup {
				return nil, fmt.Errorf("seccomp: label %q twice", in.label)
			}
			at[in.label] = i
		}
	}
	jump := func(i int, l string) (uint8, error) {
		if l == "" {
			return 0, nil
		}
		t, ok := at[l]
		if !ok || t <= i || t-i-1 > 255 {
			return 0, fmt.Errorf("seccomp: bad jump to %q", l)
		}
		return uint8(t - i - 1), nil // #nosec G115 -- 0 <= t-i-1 <= 255, checked above
	}
	out := make([]syscall.SockFilter, len(prog))
	for i, in := range prog {
		jt, err := jump(i, in.jt)
		if err != nil {
			return nil, err
		}
		jf, err := jump(i, in.jf)
		if err != nil {
			return nil, err
		}
		out[i] = syscall.SockFilter{Code: in.code, Jt: jt, Jf: jf, K: in.k}
	}
	return out, nil
}

// confineSyscalls sets no_new_privs and installs the child's filter on every
// thread of the process. An error means the child must not run an engine.
func confineSyscalls() error {
	prog, err := childFilter()
	if err != nil {
		return err
	}
	filter, err := assemble(prog)
	if err != nil {
		return err
	}
	// no_new_privs is per thread: set it on the thread that installs the
	// filter; TSYNC then sets it, with the filter, on every other thread.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if _, _, e := syscall.RawSyscall6(syscall.SYS_PRCTL, prSetNoNewPrivs, 1, 0, 0, 0, 0); e != 0 {
		return fmt.Errorf("seccomp: no_new_privs: %w", e)
	}
	if len(filter) == 0 || len(filter) > 4096 { // BPF_MAXINSNS
		return errors.New("seccomp: bad filter length")
	}
	fprog := syscall.SockFprog{Len: uint16(len(filter)), Filter: &filter[0]} // #nosec G115 -- checked above
	// #nosec G103 -- seccomp(2) takes a pointer to the filter program
	r, _, e := syscall.RawSyscall(sysSeccomp, seccompSetModeFilter, seccompFilterFlagTSync, uintptr(unsafe.Pointer(&fprog)))
	runtime.KeepAlive(filter)
	if e != 0 {
		return fmt.Errorf("seccomp: %w", e)
	}
	if r != 0 { // TSYNC: the id of a thread that could not be synchronised
		return fmt.Errorf("seccomp: thread %d not synchronised", r)
	}
	return nil
}
