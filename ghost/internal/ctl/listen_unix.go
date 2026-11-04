//go:build unix

package ctl

import (
	"net"
	"syscall"
)

func listenRestricted(path string) (net.Listener, error) {
	old := syscall.Umask(0o177)
	defer syscall.Umask(old)
	return net.Listen("unix", path)
}
