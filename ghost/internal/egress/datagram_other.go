// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

//go:build !linux

package egress

import (
	"context"
	"errors"
	"os"
)

// ErrDatagramNetwork: only UDP goes through the datagram relay.
var ErrDatagramNetwork = errors.New("egress: only udp datagrams are relayed")

// Datagram relay message kinds (see datagram.go).
const (
	DatagramData    byte = 0
	DatagramRefused byte = 1
)

// DialDatagramRelay is only available on Linux (engine isolation is Linux).
func (s *Session) DialDatagramRelay(ctx context.Context, network, address string) (*os.File, error) {
	return nil, s.deny(ctx, network, address, errors.New("egress: datagram relay needs Linux"))
}
