// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

//go:build linux

package egress

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"syscall"
)

// Datagram relay (B49). A UDP socket cannot be handed to an isolated engine:
// once handed over, the session could no longer charge each datagram to the
// rate limit. Instead the parent keeps the UDP socket (a metered, journaled
// session connection) and hands the engine one end of a unix SOCK_SEQPACKET
// pair. Every datagram the engine writes crosses the parent, which sends it
// through the session (rate limit, accounting, session end); every datagram
// received goes back the same way.
//
// Each message on the pair starts with one byte, so that an empty datagram
// (a legitimate probe) is never mistaken for the end of the relay. Engine to
// parent: DatagramData followed by the payload. Parent to engine: the same,
// or DatagramRefused alone when the target answered "port unreachable"
// (ICMP), so the engine can still tell a closed port from silence.
const (
	DatagramData    byte = 0
	DatagramRefused byte = 1

	maxDatagram = 65535
)

// ErrDatagramNetwork: only UDP goes through the datagram relay.
var ErrDatagramNetwork = errors.New("egress: only udp datagrams are relayed")

// DialDatagramRelay connects exactly as DialContext does over UDP (token,
// scope, journal) and returns the engine's end of the relay. The relay ends
// when the session ends, when the engine closes its end, or on an error; the
// UDP socket is then closed.
func (s *Session) DialDatagramRelay(ctx context.Context, network, address string) (*os.File, error) {
	switch network {
	case "udp", "udp4", "udp6":
	default:
		return nil, s.deny(ctx, network, address, fmt.Errorf("%w (network %q)", ErrDatagramNetwork, network))
	}
	conn, err := s.DialContext(ctx, network, address)
	if err != nil {
		return nil, err
	}
	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_SEQPACKET|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("egress: datagram relay: %w", err)
	}
	mine, theirs := os.NewFile(uintptr(fds[0]), "relay-parent"), os.NewFile(uintptr(fds[1]), "relay-engine")
	pc, err := net.FileConn(mine)
	_ = mine.Close()
	if err != nil {
		_ = conn.Close()
		_ = theirs.Close()
		return nil, err
	}
	stop := func() { _ = pc.Close(); _ = conn.Close() }
	go func() {
		<-s.Done()
		stop()
	}()
	// engine -> target: each write goes through the metered connection.
	go func() {
		defer stop()
		buf := make([]byte, maxDatagram+1)
		for {
			n, err := pc.Read(buf)
			if err != nil || n == 0 || buf[0] != DatagramData {
				return // closed by the engine, or a malformed message
			}
			if _, err := conn.Write(buf[1:n]); err != nil {
				return // rate exceeded or session ended: the relay ends (fail closed)
			}
		}
	}()
	// target -> engine.
	go func() {
		defer stop()
		buf := make([]byte, maxDatagram+1)
		for {
			n, err := conn.Read(buf[1:])
			switch {
			case err != nil && errors.Is(err, syscall.ECONNREFUSED):
				if _, err := pc.Write([]byte{DatagramRefused}); err != nil {
					return
				}
				continue
			case err != nil:
				return
			}
			buf[0] = DatagramData
			if _, err := pc.Write(buf[:n+1]); err != nil {
				return
			}
		}
	}()
	return theirs, nil
}
