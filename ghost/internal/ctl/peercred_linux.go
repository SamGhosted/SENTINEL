//go:build linux

package ctl

import (
	"errors"
	"fmt"
	"net"
	"syscall"
)

// peerUID returns the UID supplied by the Linux kernel for this connected
// Unix-domain socket. It never trusts the request envelope.
func peerUID(c net.Conn) (uint32, error) {
	u, ok := c.(*net.UnixConn)
	if !ok {
		return 0, errors.New("authenticated control requires a Unix-domain socket")
	}
	raw, err := u.SyscallConn()
	if err != nil {
		return 0, err
	}
	var cred *syscall.Ucred
	var socketErr error
	if err := raw.Control(func(fd uintptr) {
		cred, socketErr = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	}); err != nil {
		return 0, err
	}
	if socketErr != nil {
		return 0, socketErr
	}
	if cred == nil {
		return 0, fmt.Errorf("kernel returned no peer credentials")
	}
	return cred.Uid, nil
}
