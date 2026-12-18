// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

//go:build linux && (amd64 || arm64)

package isolation

import (
	"errors"
	"syscall"
)

// childFilter is the program of the child's seccomp filter: unix sockets
// only, no io_uring, no system call of another architecture.
func childFilter() ([]bpfInsn, error) {
	if auditArch == 0 {
		return nil, errors.New("seccomp: architecture not supported")
	}
	const (
		ld   = syscall.BPF_LD | syscall.BPF_W | syscall.BPF_ABS
		jeq  = syscall.BPF_JMP | syscall.BPF_JEQ | syscall.BPF_K
		jset = syscall.BPF_JMP | syscall.BPF_JSET | syscall.BPF_K
		ret  = syscall.BPF_RET | syscall.BPF_K
	)
	p := []bpfInsn{
		{code: ld, k: offArch},
		{code: jeq, k: auditArch, jf: "kill"},
		{code: ld, k: offNr},
	}
	if x32Bit != 0 {
		p = append(p, bpfInsn{code: jset, k: x32Bit, jt: "kill"})
	}
	p = append(p,
		bpfInsn{code: jeq, k: uint32(syscall.SYS_SOCKET), jt: "family"},
		bpfInsn{code: jeq, k: uint32(syscall.SYS_SOCKETPAIR), jt: "family"},
		bpfInsn{code: jeq, k: sysIOUringSetup, jt: "nosys"},
		bpfInsn{code: jeq, k: sysIOUringEnter, jt: "nosys"},
		bpfInsn{code: jeq, k: sysIOUringRegister, jt: "nosys"},
		bpfInsn{code: ret, k: seccompRetAllow},
		bpfInsn{label: "family", code: ld, k: offArg0},
		bpfInsn{code: jeq, k: syscall.AF_UNIX, jt: "allow"},
		bpfInsn{code: ret, k: seccompRetErrno | uint32(syscall.EAFNOSUPPORT)},
		bpfInsn{label: "allow", code: ret, k: seccompRetAllow},
		bpfInsn{label: "nosys", code: ret, k: seccompRetErrno | uint32(syscall.ENOSYS)},
		bpfInsn{label: "kill", code: ret, k: seccompRetKillProcess},
	)
	return p, nil
}
