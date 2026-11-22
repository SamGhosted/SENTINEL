//go:build !linux

package ctl

import (
	"errors"
	"net"
)

func peerUID(net.Conn) (uint32, error) {
	return 0, errors.New("authenticated control peer credentials are supported only on Linux")
}
