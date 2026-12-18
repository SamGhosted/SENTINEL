// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package connect

import (
	"encoding/binary"
	"net/netip"
	"strconv"
)

// FormatSFlow is the binary sFlow v5 format (UDP listener only, E4).
const FormatSFlow Format = "sflow5"

// sFlow v5 (sflow.org, sFlow Version 5): the agent samples one packet in
// N and sends the first bytes of each sampled packet with the sampling
// rate. GHOST reads the flow samples' raw packet headers (Ethernet,
// optional 802.1Q tags, IPv4 or IPv6, TCP or UDP ports), and estimates the
// volume as frame length × sampling rate. Counter samples are not flows and
// are skipped. One sampled packet does not tell whether a TCP session was
// established: the outcome stays unknown. There is no absolute time in sFlow: a flow is stamped with
// the reception time.

const (
	maxSFlowSamples = 256 // samples read from one datagram
	maxSFlowRecords = 32  // records read from one sample
	sflowRawHeader  = 1   // flow record format: raw packet header
	sflowFlowSample = 1   // sample formats (enterprise 0)
	sflowExpanded   = 3
	sflowEthernet   = 1 // header protocol: Ethernet (ISO 8802-3)
	sflowIPv4Proto  = 11
	sflowIPv6Proto  = 12
)

// sreader reads big-endian XDR words with bounds checks.
type sreader struct {
	b   []byte
	bad bool
}

func (r *sreader) u32() uint32 {
	if len(r.b) < 4 {
		r.bad = true
		return 0
	}
	v := binary.BigEndian.Uint32(r.b)
	r.b = r.b[4:]
	return v
}

func (r *sreader) bytes(n int) []byte {
	if n < 0 || len(r.b) < n {
		r.bad = true
		return nil
	}
	v := r.b[:n]
	r.b = r.b[n:]
	return v
}

// opaque reads n bytes padded to a multiple of 4 (XDR).
func (r *sreader) opaque(n int) []byte {
	v := r.bytes(n)
	if pad := (4 - n%4) % 4; !r.bad && pad > 0 {
		r.bytes(pad)
	}
	return v
}

// AdaptSFlow maps an sFlow v5 datagram to one v1 record per sampled packet
// that carries IP addresses. The host is the agent (switch, router), an
// asset of the mandate.
func AdaptSFlow(dgram []byte, c Context) [][]byte {
	bad := func(out [][]byte) [][]byte { return append(out, []byte(`"malformed sflow v5 datagram"`)) }
	r := &sreader{b: dgram}
	if r.u32() != 5 {
		return bad(nil)
	}
	switch r.u32() { // agent address
	case 1:
		r.bytes(4)
	case 2:
		r.bytes(16)
	default:
		return bad(nil)
	}
	r.u32() // sub-agent
	r.u32() // sequence
	r.u32() // uptime
	n := int(r.u32())
	if r.bad || n > maxSFlowSamples {
		return bad(nil)
	}
	var out [][]byte
	for i := 0; i < n; i++ {
		format := r.u32()
		length := int(r.u32())
		body := r.opaque(length)
		if r.bad {
			return bad(out)
		}
		if format>>12 != 0 { // enterprise-specific sample
			continue
		}
		switch format & 0xfff {
		case sflowFlowSample, sflowExpanded:
			recs, ok := sflowSample(body, format&0xfff == sflowExpanded, c)
			out = append(out, recs...)
			if !ok {
				return bad(out)
			}
		}
	}
	return out
}

func sflowSample(b []byte, expanded bool, c Context) ([][]byte, bool) {
	r := &sreader{b: b}
	r.u32() // sequence
	if expanded {
		r.u32() // source id type
		r.u32() // source id index
	} else {
		r.u32() // source id
	}
	rate := uint64(r.u32())
	r.u32() // sample pool
	r.u32() // drops
	if expanded {
		r.bytes(16) // input and output interface (format, value)
	} else {
		r.bytes(8)
	}
	n := int(r.u32())
	if r.bad || n > maxSFlowRecords {
		return nil, false
	}
	if rate == 0 {
		rate = 1
	}
	var out [][]byte
	for i := 0; i < n; i++ {
		format := r.u32()
		length := int(r.u32())
		body := r.opaque(length)
		if r.bad {
			return out, false
		}
		if format != sflowRawHeader {
			continue
		}
		h := &sreader{b: body}
		proto := h.u32()
		frame := uint64(h.u32())
		h.u32() // stripped
		hl := int(h.u32())
		hdr := h.bytes(hl)
		if h.bad || proto != sflowEthernet {
			continue
		}
		if rec, ok := sflowPacket(hdr, frame, rate, c); ok {
			out = append(out, rec)
		}
	}
	return out, true
}

// sflowPacket decodes an Ethernet frame header far enough to name the flow.
func sflowPacket(b []byte, frame, rate uint64, c Context) ([]byte, bool) {
	if len(b) < 14 {
		return nil, false
	}
	etype := binary.BigEndian.Uint16(b[12:14])
	b = b[14:]
	for tags := 0; (etype == 0x8100 || etype == 0x88a8) && tags < 2; tags++ {
		if len(b) < 4 {
			return nil, false
		}
		etype = binary.BigEndian.Uint16(b[2:4])
		b = b[4:]
	}
	var src, dst netip.Addr
	var proto int
	switch etype {
	case 0x0800:
		if len(b) < 20 || b[0]>>4 != 4 {
			return nil, false
		}
		ihl := int(b[0]&0x0f) * 4
		if ihl < 20 || len(b) < ihl {
			return nil, false
		}
		proto = int(b[9])
		src, dst = netip.AddrFrom4([4]byte(b[12:16])), netip.AddrFrom4([4]byte(b[16:20]))
		if binary.BigEndian.Uint16(b[6:8])&0x1fff != 0 {
			b = nil // a later fragment carries no ports
		} else {
			b = b[ihl:]
		}
	case 0x86dd:
		if len(b) < 40 || b[0]>>4 != 6 {
			return nil, false
		}
		proto = int(b[6])
		src, dst = netip.AddrFrom16([16]byte(b[8:24])).Unmap(), netip.AddrFrom16([16]byte(b[24:40])).Unmap()
		b = b[40:] // extension headers are not followed: ports stay unknown for them
	default:
		return nil, false
	}
	sp, dp := 0, 0
	if (proto == 6 || proto == 17) && len(b) >= 4 {
		sp, dp = int(binary.BigEndian.Uint16(b[0:2])), int(binary.BigEndian.Uint16(b[2:4]))
	}
	extra := map[string]string{"sampling_rate": strconv.FormatUint(rate, 10)}
	// One sampled packet stands for rate packets of about frame bytes.
	return flowV1(c.Now, c, src, dst, sp, dp, proto, 0, false, satMul(frame, rate), rate, extra), true
}

func satMul(a, b uint64) uint64 {
	if a != 0 && b > ^uint64(0)/a {
		return ^uint64(0)
	}
	return a * b
}
