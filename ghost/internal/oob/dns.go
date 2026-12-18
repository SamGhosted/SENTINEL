// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package oob

import (
	"encoding/binary"
	"net/netip"
	"strings"
)

// DNS wire-format bounds. Every one is enforced against the untrusted packet.
const (
	dnsHeaderLen   = 12
	dnsMaxName     = 255
	dnsMaxLabels   = 128
	dnsMinQuestion = dnsHeaderLen + 1 + 4 // header + root name + qtype/qclass
)

// DNSReceiver records DNS callbacks to witness names under the instance
// domain. It answers the minimal NODATA response (no address records), which
// is non-actionable: the query having reached us is the proof. For a query it
// does not record, it returns no response at all (fail closed / silence).
type DNSReceiver struct {
	reg    *Registry
	domain string
	// answer, when valid, is the collector's own address returned for a
	// recorded witness query so an HTTP callback can follow DNS resolution.
	// Zero (unset) means NODATA: the query reaching us is already the proof.
	answer netip.Addr
}

// NewDNSReceiver builds a DNS receiver for the instance domain.
func NewDNSReceiver(reg *Registry, domain string) *DNSReceiver {
	return &DNSReceiver{reg: reg, domain: domain}
}

// SetAnswer sets the collector address returned for recorded witness queries
// (so the target can then make an HTTP callback). It is the collector's own
// logging address, never a target-supplied value. Leave unset for DNS-only
// proof (NODATA).
func (d *DNSReceiver) SetAnswer(ip netip.Addr) { d.answer = ip }

// HandlePacket processes one raw DNS query from src. It returns the raw
// response to send back, or nil to send nothing. It never panics on malformed
// input and never retains any body.
func (d *DNSReceiver) HandlePacket(src string, payload []byte) []byte {
	name, qEnd, ok := parseFirstQName(payload)
	if !ok {
		return nil
	}
	tok, ok := extractToken(name, d.domain)
	if !ok {
		return nil // not a witness query: stay silent
	}
	if !d.reg.Record(Interaction{Token: tok, Protocol: ProtoDNS, Source: clientIP(src), Name: name}) {
		return nil // nothing logged: answer nothing
	}
	if d.answer.IsValid() && qtypeMatches(payload, qEnd, d.answer) {
		return buildAddressResponse(payload, qEnd, d.answer)
	}
	return buildNoDataResponse(payload, qEnd)
}

// qtypeMatches reports whether the question's QTYPE asks for the record family
// the configured answer provides (A for IPv4, AAAA for IPv6).
func qtypeMatches(req []byte, qEnd int, ip netip.Addr) bool {
	if qEnd < 4 || qEnd > len(req) {
		return false
	}
	qtype := binary.BigEndian.Uint16(req[qEnd-4 : qEnd-2])
	if ip.Is4() {
		return qtype == 1 // A
	}
	return qtype == 28 // AAAA
}

// buildAddressResponse answers the recorded witness query with one address
// record pointing at the collector's own address (non-actionable: it is where
// we log). The name is a compression pointer to the question (offset 12).
func buildAddressResponse(req []byte, qEnd int, ip netip.Addr) []byte {
	out := buildNoDataResponse(req, qEnd)
	binary.BigEndian.PutUint16(out[6:8], 1) // ANCOUNT = 1
	rdata := ip.AsSlice()
	rtype := uint16(1) // A
	if ip.Is6() {
		rtype = 28 // AAAA
	}
	ans := make([]byte, 0, 12+len(rdata))
	ans = append(ans, 0xC0, 0x0C)            // NAME: pointer to the question name at offset 12
	ans = appendU16(ans, rtype)              // TYPE
	ans = appendU16(ans, 1)                  // CLASS IN
	ans = appendU16(ans, 0)                  // TTL high
	ans = appendU16(ans, 30)                 // TTL low (30s)
	ans = appendU16(ans, uint16(len(rdata))) // #nosec G115 -- rdata is a short record built here (< 512 bytes)
	ans = append(ans, rdata...)
	return append(out, ans...)
}

func appendU16(b []byte, v uint16) []byte { return append(b, byte(v>>8), byte(v)) } // #nosec G115 -- byte split of a uint16

// parseFirstQName extracts the first question's name (lowercased, dot-joined)
// and the byte offset just past that question, with every length and offset
// checked against the packet. Compression pointers are rejected in a question
// (they do not belong there). It returns ok=false on any inconsistency.
func parseFirstQName(msg []byte) (name string, questionEnd int, ok bool) {
	if len(msg) < dnsMinQuestion {
		return "", 0, false
	}
	if binary.BigEndian.Uint16(msg[4:6]) < 1 { // QDCOUNT
		return "", 0, false
	}
	var labels []string
	off := dnsHeaderLen
	total := 0
	for i := 0; i < dnsMaxLabels; i++ {
		if off >= len(msg) {
			return "", 0, false
		}
		l := int(msg[off])
		if l == 0 { // root label: name complete
			off++
			// QTYPE (2) + QCLASS (2) must follow.
			if off+4 > len(msg) {
				return "", 0, false
			}
			return strings.ToLower(strings.Join(labels, ".")), off + 4, true
		}
		if l&0xC0 != 0 { // compression pointer or reserved: not valid here
			return "", 0, false
		}
		off++
		if off+l > len(msg) {
			return "", 0, false
		}
		total += l + 1
		if total > dnsMaxName {
			return "", 0, false
		}
		labels = append(labels, string(msg[off:off+l]))
		off += l
	}
	return "", 0, false // too many labels
}

// buildNoDataResponse echoes the question with QR=1, AA=1 and RCODE=0 and no
// answer, authority or additional records. The caller guarantees qEnd is a
// valid offset returned by parseFirstQName.
func buildNoDataResponse(req []byte, qEnd int) []byte {
	out := make([]byte, dnsHeaderLen, qEnd)
	copy(out[0:2], req[0:2]) // transaction ID
	// Flags. byte2: QR=1, keep Opcode (bits 3-6), AA=1, keep RD (bit 0).
	out[2] = 0x80 | (req[2] & 0x78) | 0x04 | (req[2] & 0x01)
	out[3] = 0x00                           // RA=0, Z=0, RCODE=0 (NOERROR / NODATA)
	binary.BigEndian.PutUint16(out[4:6], 1) // QDCOUNT: the echoed question
	// ANCOUNT, NSCOUNT, ARCOUNT stay zero.
	out = append(out, req[dnsHeaderLen:qEnd]...)
	return out
}
