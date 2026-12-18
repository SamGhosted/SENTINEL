// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package oob

import (
	"context"
	"net"
	"time"
)

// maxDNSPacket bounds a single UDP read (standard DNS/UDP without EDNS is 512
// bytes; this is generous and still a hard cap against oversized datagrams).
const maxDNSPacket = 1500

// ServeDNS reads DNS queries from conn and answers witness queries until ctx is
// done. One datagram at a time, bounded read, no per-source state beyond the
// registry's caps. A malformed or non-witness datagram draws no response.
func (d *DNSReceiver) ServeDNS(ctx context.Context, conn net.PacketConn) error {
	buf := make([]byte, maxDNSPacket)
	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		_ = conn.SetReadDeadline(time.Now().Add(time.Second))
		n, src, err := conn.ReadFrom(buf)
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				continue // deadline: loop to re-check ctx
			}
			return err
		}
		// Copy the exact bytes read; never alias the shared buffer.
		payload := make([]byte, n)
		copy(payload, buf[:n])
		srcAddr := ""
		if src != nil {
			srcAddr = src.String()
		}
		if resp := d.HandlePacket(srcAddr, payload); resp != nil {
			_ = conn.SetWriteDeadline(time.Now().Add(time.Second))
			_, _ = conn.WriteTo(resp, src)
		}
	}
}
