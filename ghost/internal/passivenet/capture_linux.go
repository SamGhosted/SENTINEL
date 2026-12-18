// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

//go:build linux

package passivenet

import (
	"context"
	"errors"
	"fmt"
	"net"
	"time"

	"golang.org/x/sys/unix"

	"github.com/SamGhosted/SENTINEL/ghost/internal/inventory"
	"github.com/SamGhosted/SENTINEL/ghost/internal/oui"
)

// Listen reads the frames the interface receives until ctx ends or d
// elapses, and returns the observations. The socket is receive-only: no
// frame is written, and the interface is not put in promiscuous mode, so only
// broadcast, multicast and this machine's own traffic are seen. Needs
// CAP_NET_RAW.
func Listen(ctx context.Context, iface string, d time.Duration, t oui.Table) (frames int, out []inventory.Observation, err error) {
	ifi, err := net.InterfaceByName(iface)
	if err != nil {
		return 0, nil, err
	}
	proto := htons(unix.ETH_P_ALL)
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW|unix.SOCK_CLOEXEC, int(proto))
	if err != nil {
		return 0, nil, fmt.Errorf("passivenet: raw socket (CAP_NET_RAW needed): %w", err)
	}
	defer unix.Close(fd)
	if err := unix.Bind(fd, &unix.SockaddrLinklayer{Protocol: proto, Ifindex: ifi.Index}); err != nil {
		return 0, nil, err
	}
	// Our own outgoing frames teach nothing about other machines.
	_ = unix.SetsockoptInt(fd, unix.SOL_PACKET, unix.PACKET_IGNORE_OUTGOING, 1)
	tv := unix.NsecToTimeval(int64(500 * time.Millisecond))
	if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv); err != nil {
		return 0, nil, err
	}
	end := time.Now().Add(d)
	buf := make([]byte, 9216)
	for time.Now().Before(end) && ctx.Err() == nil {
		n, _, err := unix.Recvfrom(fd, buf, 0)
		if err != nil {
			if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EINTR) {
				continue
			}
			return frames, out, err
		}
		frames++
		out = append(out, Decode(buf[:n], time.Now().UTC(), t)...)
	}
	return frames, out, nil
}

func htons(v uint16) uint16 { return v<<8 | v>>8 }
