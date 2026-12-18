// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

// Package passivenet learns the machines of the local segment by listening
// only (E3): ARP, DHCP, mDNS and LLDP frames that machines broadcast anyway.
// It never sends a frame. Each decoded frame becomes an
// inventory.Observation (MAC, address, hostname, manufacturer from the OUI
// table, LLDP system name and description).
//
// Parsing is bounded: every length is checked against the frame before use,
// and a malformed frame is dropped, never half read.
package passivenet

import (
	"encoding/binary"
	"fmt"
	"net"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/SamGhosted/SENTINEL/ghost/internal/inventory"
	"github.com/SamGhosted/SENTINEL/ghost/internal/oui"
)

// Source is the observation source name in the inventory.
const Source = "passive-listen"

const (
	etherIPv4 = 0x0800
	etherARP  = 0x0806
	etherVLAN = 0x8100
	etherLLDP = 0x88cc
)

// Decode turns one Ethernet frame into observations (zero, one or two: an
// ARP reply names its sender only; a frame that teaches nothing yields none).
func Decode(frame []byte, seen time.Time, t oui.Table) []inventory.Observation {
	if len(frame) < 14 {
		return nil
	}
	src := net.HardwareAddr(frame[6:12])
	et := binary.BigEndian.Uint16(frame[12:14])
	body := frame[14:]
	if et == etherVLAN && len(body) >= 4 {
		et = binary.BigEndian.Uint16(body[2:4])
		body = body[4:]
	}
	var o *inventory.Observation
	switch et {
	case etherARP:
		o = arp(body)
	case etherLLDP:
		o = lldp(body)
		if o != nil {
			o.MACs = []string{src.String()}
		}
	case etherIPv4:
		o = ipv4(body, src)
	}
	if o == nil || len(o.MACs) == 0 || isZeroOrBroadcast(o.MACs[0]) {
		return nil
	}
	o.Source, o.Seen, o.Confidence = Source, seen, inventory.Probable
	if t != nil && o.Vendor == "" {
		o.Vendor = t.Lookup(o.MACs[0])
	}
	return []inventory.Observation{*o}
}

func isZeroOrBroadcast(mac string) bool {
	return mac == "00:00:00:00:00:00" || mac == "ff:ff:ff:ff:ff:ff"
}

// arp: Ethernet/IPv4 only; the sender pair is what the machine says of itself.
func arp(b []byte) *inventory.Observation {
	if len(b) < 28 || binary.BigEndian.Uint16(b[0:2]) != 1 || binary.BigEndian.Uint16(b[2:4]) != etherIPv4 || b[4] != 6 || b[5] != 4 {
		return nil
	}
	ip := net.IP(b[14:18])
	if ip.IsUnspecified() {
		return nil // ARP probe: the sender has no address yet
	}
	return &inventory.Observation{MACs: []string{net.HardwareAddr(b[8:14]).String()}, Addresses: []string{ip.String()}}
}

// ipv4 handles UDP: DHCP (client to server, port 67) and mDNS (port 5353).
func ipv4(b []byte, src net.HardwareAddr) *inventory.Observation {
	if len(b) < 20 || b[0]>>4 != 4 || b[9] != 17 {
		return nil
	}
	ihl := int(b[0]&0x0f) * 4
	total := int(binary.BigEndian.Uint16(b[2:4]))
	if ihl < 20 || total < ihl+8 || total > len(b) {
		return nil
	}
	srcIP := net.IP(b[12:16])
	udp := b[ihl:total]
	sport, dport := binary.BigEndian.Uint16(udp[0:2]), binary.BigEndian.Uint16(udp[2:4])
	payload := udp[8:]
	switch {
	case sport == 68 && dport == 67:
		return dhcp(payload)
	case dport == 5353 && sport == 5353:
		name := mdnsName(payload)
		if name == "" || srcIP.IsUnspecified() {
			return nil
		}
		return &inventory.Observation{MACs: []string{src.String()}, Addresses: []string{srcIP.String()}, Hostname: name}
	}
	return nil
}

// dhcp reads a client message: chaddr, option 12 (host name), option 60
// (vendor class, e.g. "MSFT 5.0", "android-dhcp-14"), option 50 (requested
// address).
func dhcp(b []byte) *inventory.Observation {
	if len(b) < 240 || b[0] != 1 || b[1] != 1 || b[2] != 6 || binary.BigEndian.Uint32(b[236:240]) != 0x63825363 {
		return nil
	}
	o := &inventory.Observation{MACs: []string{net.HardwareAddr(b[28:34]).String()}}
	if ci := net.IP(b[12:16]); !ci.IsUnspecified() {
		o.Addresses = []string{ci.String()}
	}
	opts := b[240:]
	for len(opts) > 0 {
		code := opts[0]
		if code == 255 {
			break
		}
		if code == 0 {
			opts = opts[1:]
			continue
		}
		if len(opts) < 2 || len(opts) < 2+int(opts[1]) {
			return nil
		}
		v := opts[2 : 2+int(opts[1])]
		switch code {
		case 12:
			o.Hostname = clean(v)
		case 60:
			o.OS = osFromVendorClass(clean(v))
		case 50:
			if len(v) == 4 && o.Addresses == nil {
				o.Addresses = []string{net.IP(v).String()}
			}
		}
		opts = opts[2+int(opts[1]):]
	}
	return o
}

func osFromVendorClass(v string) string {
	l := strings.ToLower(v)
	switch {
	case strings.HasPrefix(l, "msft"):
		return "Windows"
	case strings.HasPrefix(l, "android"):
		return "Android"
	case strings.HasPrefix(l, "dhcpcd"), strings.HasPrefix(l, "udhcp"):
		return "Linux"
	}
	return ""
}

// mdnsName returns the first ".local" name of an mDNS response's answers
// (A records), or "".
func mdnsName(b []byte) string {
	if len(b) < 12 || b[2]&0x80 == 0 { // responses only
		return ""
	}
	qd, an := int(binary.BigEndian.Uint16(b[4:6])), int(binary.BigEndian.Uint16(b[6:8]))
	off := 12
	for i := 0; i < qd; i++ {
		_, n, ok := dnsName(b, off)
		if !ok || n+4 > len(b) {
			return ""
		}
		off = n + 4
	}
	for i := 0; i < an && i < 32; i++ {
		name, n, ok := dnsName(b, off)
		if !ok || n+10 > len(b) {
			return ""
		}
		typ := binary.BigEndian.Uint16(b[n : n+2])
		rdl := int(binary.BigEndian.Uint16(b[n+8 : n+10]))
		if n+10+rdl > len(b) {
			return ""
		}
		if typ == 1 && strings.HasSuffix(name, ".local") {
			return strings.TrimSuffix(name, ".local")
		}
		off = n + 10 + rdl
	}
	return ""
}

// dnsName reads a (possibly compressed) name at off; it returns the name and
// the offset just after it in the original position.
func dnsName(b []byte, off int) (string, int, bool) {
	var labels []string
	end, jumps := -1, 0
	for {
		if off >= len(b) {
			return "", 0, false
		}
		l := int(b[off])
		switch {
		case l == 0:
			if end < 0 {
				end = off + 1
			}
			return strings.Join(labels, "."), end, true
		case l&0xc0 == 0xc0:
			if off+1 >= len(b) || jumps > 10 {
				return "", 0, false
			}
			if end < 0 {
				end = off + 2
			}
			off = int(binary.BigEndian.Uint16(b[off:off+2]) & 0x3fff)
			jumps++
		case l > 63 || off+1+l > len(b):
			return "", 0, false
		default:
			labels = append(labels, clean(b[off+1:off+1+l]))
			off += 1 + l
		}
	}
}

// lldp reads chassis-independent TLVs: system name (5) and description (6).
func lldp(b []byte) *inventory.Observation {
	o := &inventory.Observation{Type: "network"}
	for len(b) >= 2 {
		h := binary.BigEndian.Uint16(b[0:2])
		typ, l := int(h>>9), int(h&0x1ff)
		if typ == 0 {
			break
		}
		if len(b) < 2+l {
			return nil
		}
		v := b[2 : 2+l]
		switch typ {
		case 5:
			o.Hostname = clean(v)
		case 6:
			o.Model = clean(v)
		case 8: // management address: length, subtype, address
			if l >= 6 && v[1] == 1 && v[0] == 5 {
				o.Addresses = []string{net.IP(v[2:6]).String()}
			}
		}
		b = b[2+l:]
	}
	if o.Hostname == "" && o.Model == "" {
		return nil
	}
	return o
}

// clean keeps printable UTF-8, at most 128 bytes.
func clean(b []byte) string {
	if len(b) > 128 {
		b = b[:128]
	}
	s := strings.ToValidUTF8(string(b), "")
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || r == utf8.RuneError {
			return -1
		}
		return r
	}, s)
	return strings.TrimSpace(s)
}

// Summary describes a capture for the journal.
func Summary(frames, obs int, d time.Duration) string {
	return fmt.Sprintf("%d frames, %d observations, %s", frames, obs, d.Round(time.Second))
}
