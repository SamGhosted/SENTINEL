//go:build !unix

package ctl

import (
	"errors"
	"net"
)

func listenRestricted(string) (net.Listener, error) {
	return nil, errors.New("ctl: the control socket needs a Unix system")
}

func setSocketGroup(string, uint32) error {
	return errors.New("ctl: the control socket needs a Unix system")
}
