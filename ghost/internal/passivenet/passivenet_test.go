// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package passivenet

import (
	"encoding/binary"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/oui"
)

var (
	now   = time.Date(2026, 12, 3, 0, 0, 0, 0, time.UTC)
	cisco = []byte{0x00, 0x00, 0x0c, 1, 2, 3}
	bcast = []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}
	table = oui.Table{"00000C": "Cisco Systems, Inc"}
)

func eth(dst, src []byte, et uint16, body []byte) []byte {
	f := append(append(append([]byte{}, dst...), src...), byte(et>>8), byte(et))
	return append(f, body...)
}

func TestARPReply(t *testing.T) {
	b := []byte{0, 1, 8, 0, 6, 4, 0, 2}
	b = append(b, cisco...)
	b = append(b, 192, 168, 1, 10)
	b = append(b, make([]byte, 10)...)
	o := Decode(eth(bcast, cisco, etherARP, b), now, table)
	if len(o) != 1 || o[0].Addresses[0] != "192.168.1.10" || o[0].Vendor != "Cisco Systems, Inc" || o[0].MACs[0] != "00:00:0c:01:02:03" {
		t.Fatalf("%+v", o)
	}
	probe := append([]byte{}, b...)
	copy(probe[14:18], []byte{0, 0, 0, 0})
	if Decode(eth(bcast, cisco, etherARP, probe), now, table) != nil {
		t.Fatal("ARP probe must teach nothing")
	}
}

func udp4(src [4]byte, sport, dport uint16, payload []byte) []byte {
	ip := make([]byte, 20)
	ip[0], ip[9] = 0x45, 17
	binary.BigEndian.PutUint16(ip[2:], uint16(28+len(payload)))
	copy(ip[12:16], src[:])
	u := make([]byte, 8)
	binary.BigEndian.PutUint16(u[0:], sport)
	binary.BigEndian.PutUint16(u[2:], dport)
	return append(append(ip, u...), payload...)
}

func TestDHCPRequest(t *testing.T) {
	m := make([]byte, 240)
	m[0], m[1], m[2] = 1, 1, 6
	copy(m[28:], cisco)
	binary.BigEndian.PutUint32(m[236:], 0x63825363)
	m = append(m, 12, 6, 'p', 'c', '-', 'r', 'h', 0x01, 60, 8, 'M', 'S', 'F', 'T', ' ', '5', '.', '0', 50, 4, 10, 0, 0, 7, 255)
	o := Decode(eth(bcast, cisco, etherIPv4, udp4([4]byte{}, 68, 67, m)), now, table)
	if len(o) != 1 || o[0].Hostname != "pc-rh" || o[0].OS != "Windows" || o[0].Addresses[0] != "10.0.0.7" {
		t.Fatalf("%+v", o)
	}
	m[len(m)-6] = 200 // option length beyond the frame
	if Decode(eth(bcast, cisco, etherIPv4, udp4([4]byte{}, 68, 67, m[:len(m)-3])), now, table) != nil {
		t.Fatal("truncated option accepted")
	}
}

func TestMDNSResponse(t *testing.T) {
	p := []byte{0, 0, 0x84, 0, 0, 0, 0, 1, 0, 0, 0, 0}
	p = append(p, 7, 'p', 'r', 'i', 'n', 't', 'e', 'r', 5, 'l', 'o', 'c', 'a', 'l', 0)
	p = append(p, 0, 1, 0x80, 1, 0, 0, 0, 120, 0, 4, 192, 168, 1, 50)
	o := Decode(eth(bcast, cisco, etherIPv4, udp4([4]byte{192, 168, 1, 50}, 5353, 5353, p)), now, table)
	if len(o) != 1 || o[0].Hostname != "printer" || o[0].Addresses[0] != "192.168.1.50" {
		t.Fatalf("%+v", o)
	}
	loop := []byte{0, 0, 0x84, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0xc0, 12}
	if Decode(eth(bcast, cisco, etherIPv4, udp4([4]byte{192, 168, 1, 50}, 5353, 5353, loop)), now, table) != nil {
		t.Fatal("compression loop accepted")
	}
}

func tlv(typ, l int, v []byte) []byte {
	return append([]byte{byte(typ<<1 | l>>8), byte(l)}, v...)
}

func TestLLDP(t *testing.T) {
	b := append(tlv(5, 4, []byte("sw-1")), tlv(6, 9, []byte("Cisco IOS"))...)
	b = append(b, tlv(8, 6, []byte{5, 1, 10, 0, 0, 2})...)
	b = append(b, 0, 0)
	o := Decode(eth([]byte{1, 0x80, 0xc2, 0, 0, 0x0e}, cisco, etherLLDP, b), now, table)
	if len(o) != 1 || o[0].Hostname != "sw-1" || o[0].Model != "Cisco IOS" || o[0].Type != "network" || o[0].Addresses[0] != "10.0.0.2" {
		t.Fatalf("%+v", o)
	}
}

func FuzzDecode(f *testing.F) {
	f.Add(eth(bcast, cisco, etherARP, make([]byte, 28)))
	f.Fuzz(func(t *testing.T, b []byte) { _ = Decode(b, now, table) })
}
