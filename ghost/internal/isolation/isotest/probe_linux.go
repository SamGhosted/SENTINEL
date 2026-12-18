// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

//go:build linux

package isotest

import (
	"os"
	"strconv"
	"syscall"
	"unsafe"
)

// confinementProbe tries, from inside the child, the ways out of the
// confinement a network namespace alone does not close. Each entry says
// "failed: ..." or what succeeded.
func confinementProbe(mode string, params map[string]string) map[string]string {
	out := map[string]string{}
	switch mode {
	case "signal": // can the child reach a process of the host? (signal 0: no effect)
		res := func(err error) string {
			if err != nil {
				return "failed: " + err.Error()
			}
			return "REACHED"
		}
		pid, _ := strconv.Atoi(params["host_pid"])
		out["host-pid"] = res(syscall.Kill(pid, 0))
		out["all"] = res(syscall.Kill(-1, 0))
		out["ptrace"] = res(ptraceAttach(pid))
		out["ppid"] = strconv.Itoa(os.Getppid())
	case "families": // socket families a network namespace does not cover
		for name, fam := range map[string]int{"inet": syscall.AF_INET, "inet6": syscall.AF_INET6,
			"vsock": 40 /* AF_VSOCK */, "packet": syscall.AF_PACKET, "netlink": syscall.AF_NETLINK} {
			// Only creates the socket, never connects it.
			fd, err := syscall.Socket(fam, syscall.SOCK_DGRAM|syscall.SOCK_CLOEXEC, 0)
			if err == nil {
				_ = syscall.Close(fd)
				out[name] = "CREATED"
			} else {
				out[name] = "failed: " + err.Error()
			}
		}
		var params [120]byte // struct io_uring_params, zeroed
		// #nosec G103 -- test support: io_uring_setup takes a pointer
		fd, _, e := syscall.Syscall(425 /* io_uring_setup, same on amd64 and arm64 */, 1, uintptr(unsafe.Pointer(&params[0])), 0)
		if e == 0 {
			_ = syscall.Close(int(fd))
			out["io_uring"] = "CREATED"
		} else {
			out["io_uring"] = "failed: " + e.Error()
		}
	case "escape": // ways out of the confinement
		res := func(err error) string {
			if err != nil {
				return "failed: " + err.Error()
			}
			return "DONE"
		}
		out["unshare-user"] = res(syscall.Unshare(syscall.CLONE_NEWUSER))
		out["unshare-net"] = res(syscall.Unshare(syscall.CLONE_NEWNET))
		out["chroot"] = res(syscall.Chroot("/"))
		out["chmod-program"] = res(os.Chmod("/engine", 0o777)) // #nosec G302 -- test support: tries to tamper
		out["write-file"] = res(os.WriteFile("/written", []byte("x"), 0o600))
	}
	return out
}

func ptraceAttach(pid int) error {
	if err := syscall.PtraceAttach(pid); err != nil {
		return err
	}
	_ = syscall.PtraceDetach(pid)
	return nil
}
