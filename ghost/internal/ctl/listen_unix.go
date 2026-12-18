// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

//go:build unix

package ctl

import (
	"net"
	"os"
	"syscall"
)

func listenRestricted(path string) (net.Listener, error) {
	old := syscall.Umask(0o177)
	defer syscall.Umask(old)
	return net.Listen("unix", path)
}

// setSocketGroup gives the socket to the operators' group, read and write
// for that group only (world.json socket_group_id).
func setSocketGroup(path string, gid uint32) error {
	if err := os.Chown(path, -1, int(gid)); err != nil {
		return err
	}
	return os.Chmod(path, 0o660) // #nosec G302 -- deliberately 0660 for the operators' group only (world.json socket_group_id); the socket is created 0600 by the umask in listenRestricted
}
