// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package udpdiscovery

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"syscall"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/engines/netinv"
)

const maxDatagram = 4096

// question is the datagram sent to a port, and how to read the answer.
type question struct {
	service string
	build   func(id uint16, host string) []byte
	read    func(id uint16, msg []byte) (detail string, ok bool)
}

var questions = map[int]question{
	53:   {"dns", dnsQuery(".", 2), dnsAnswer},                               // NS of the root
	5353: {"mdns", dnsQuery("_services._dns-sd._udp.local.", 12), dnsAnswer}, // PTR
	123:  {"ntp", ntpQuery, ntpAnswer},
	137:  {"netbios-ns", nbstatQuery, nbstatAnswer},
	161:  {"snmp", snmpv3Discovery, snmpv3Answer},
	1900: {"ssdp", ssdpSearch, ssdpAnswer},
}

func probe(ctx context.Context, d netinv.Dialer, host string, port int, env netinv.ProbeEnv) (netinv.Result, error) {
	dctx, cancel := context.WithTimeout(ctx, env.ConnectTimeout)
	defer cancel()
	conn, err := d.DialContext(dctx, "udp", netinv.Address(host, port))
	if err != nil {
		if netinv.Fatal(ctx, err) {
			return netinv.Result{}, fmt.Errorf("udpdiscovery: %w", err)
		}
		return netinv.Result{State: netinv.NoResponse}, nil
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(env.ReadTimeout))
	var idb [2]byte
	if _, err := rand.Read(idb[:]); err != nil {
		return netinv.Result{}, fmt.Errorf("udpdiscovery: %w", err)
	}
	id := binary.BigEndian.Uint16(idb[:])
	q, known := questions[port]
	var payload []byte
	if known {
		payload = q.build(id, host)
	}
	if _, err := conn.Write(payload); err != nil {
		if netinv.Fatal(ctx, err) {
			return netinv.Result{}, fmt.Errorf("udpdiscovery: %w", err)
		}
		return netinv.Result{State: netinv.NoResponse}, nil
	}
	buf := make([]byte, maxDatagram)
	n, err := conn.Read(buf)
	if err != nil {
		if netinv.Fatal(ctx, err) {
			return netinv.Result{}, fmt.Errorf("udpdiscovery: %w", err)
		}
		if errors.Is(err, syscall.ECONNREFUSED) { // ICMP port unreachable
			return netinv.Result{State: netinv.Closed}, nil
		}
		return netinv.Result{State: netinv.NoResponse}, nil // silence: no claim
	}
	svc := Service{Port: port, Protocol: "udp"}
	if known {
		detail, ok := q.read(id, buf[:n])
		if !ok {
			// Something answered, but not to our question: open, unidentified.
			return netinv.Result{State: netinv.Open, Service: svc}, nil
		}
		svc.Service, svc.Identified, svc.Detail = q.service, true, netinv.OneLine(detail)
		return netinv.Result{State: netinv.Open, Identified: true, Service: svc}, nil
	}
	return netinv.Result{State: netinv.Open, Service: svc}, nil
}

// ---- DNS and mDNS: one standard query (RD off), answered with our id.

func dnsQuery(name string, qtype uint16) func(uint16, string) []byte {
	return func(id uint16, _ string) []byte {
		b := make([]byte, 12, 64)
		binary.BigEndian.PutUint16(b[0:], id)
		binary.BigEndian.PutUint16(b[4:], 1) // one question
		for _, label := range strings.Split(strings.Trim(name, "."), ".") {
			if label == "" || len(label) > 63 { // RFC 1035: a label is 63 octets at most
				continue
			}
			b = append(b, byte(len(label))) // #nosec G115 -- bounded to 63 above
			b = append(b, label...)
		}
		b = append(b, 0)
		b = binary.BigEndian.AppendUint16(b, qtype)
		return binary.BigEndian.AppendUint16(b, 1) // class IN
	}
}

func dnsAnswer(id uint16, m []byte) (string, bool) {
	if len(m) < 12 || binary.BigEndian.Uint16(m) != id || m[2]&0x80 == 0 { // QR set: a response
		return "", false
	}
	rcode := m[3] & 0x0f
	answers := binary.BigEndian.Uint16(m[6:])
	recursion := m[3]&0x80 != 0
	return fmt.Sprintf("rcode %d, %d answer(s), recursion available %t", rcode, answers, recursion), true
}

// ---- NTP: a version 4 client request (mode 3), 48 bytes.

func ntpQuery(_ uint16, _ string) []byte {
	b := make([]byte, 48)
	b[0] = 0x23 // LI 0, VN 4, mode 3 (client)
	return b
}

func ntpAnswer(_ uint16, m []byte) (string, bool) {
	if len(m) < 48 || m[0]&0x07 != 4 { // mode 4: server
		return "", false
	}
	return fmt.Sprintf("version %d, stratum %d", (m[0]>>3)&0x07, m[1]), true
}

// ---- NetBIOS: a node status request for "*" (what nbtstat -A asks).

func nbstatQuery(id uint16, _ string) []byte {
	b := make([]byte, 12, 50)
	binary.BigEndian.PutUint16(b[0:], id)
	binary.BigEndian.PutUint16(b[4:], 1)
	name := make([]byte, 16) // "*" padded with zeros, first-level encoded
	name[0] = '*'
	b = append(b, 32)
	for _, c := range name {
		b = append(b, 'A'+c>>4, 'A'+c&0x0f)
	}
	b = append(b, 0)
	b = binary.BigEndian.AppendUint16(b, 0x21) // NBSTAT
	return binary.BigEndian.AppendUint16(b, 1)
}

func nbstatAnswer(id uint16, m []byte) (string, bool) {
	if len(m) < 57 || binary.BigEndian.Uint16(m) != id || m[2]&0x80 == 0 {
		return "", false
	}
	// Answer: header 12, name 34, type 2, class 2, ttl 4, rdlength 2, then
	// the count of names and 18 bytes per name (15 characters, suffix, flags).
	p := 12 + 34 + 2 + 2 + 4 + 2
	count := int(m[p])
	if p+1+count*18 > len(m) || count == 0 {
		return "", true // a NetBIOS answer, without readable names
	}
	first := strings.TrimRight(string(m[p+1:p+16]), " \x00")
	return fmt.Sprintf("%d name(s), first %q", count, first), true
}

// ---- SNMPv3 engine discovery: no user, no authentication, reportable. An
// agent answers with a Report carrying its engine ID before any credential.

func snmpv3Discovery(id uint16, _ string) []byte {
	const tagInt, tagOctets, tagSeq, tagGet = 0x02, 0x04, 0x30, 0xa0
	msgID := int(id)
	header := netinv.BERTLV(tagSeq, cat(
		netinv.BERInt(tagInt, msgID),
		netinv.BERInt(tagInt, 65507),           // msgMaxSize
		netinv.BERTLV(tagOctets, []byte{0x04}), // msgFlags: reportable, no auth, no priv
		netinv.BERInt(tagInt, 3),               // msgSecurityModel: USM
	))
	usm := netinv.BERTLV(tagOctets, netinv.BERTLV(tagSeq, cat(
		netinv.BERTLV(tagOctets, nil), // engine ID: unknown
		netinv.BERInt(tagInt, 0), netinv.BERInt(tagInt, 0),
		netinv.BERTLV(tagOctets, nil), netinv.BERTLV(tagOctets, nil), netinv.BERTLV(tagOctets, nil),
	)))
	pdu := netinv.BERTLV(tagGet, cat(netinv.BERInt(tagInt, msgID), netinv.BERInt(tagInt, 0), netinv.BERInt(tagInt, 0), netinv.BERTLV(tagSeq, nil)))
	scoped := netinv.BERTLV(tagSeq, cat(netinv.BERTLV(tagOctets, nil), netinv.BERTLV(tagOctets, nil), pdu))
	return netinv.BERTLV(tagSeq, cat(netinv.BERInt(tagInt, 3), header, usm, scoped))
}

func snmpv3Answer(id uint16, m []byte) (string, bool) {
	top, rest, err := netinv.BERParse(m)
	if err != nil || top.Tag != 0x30 || len(rest) != 0 {
		return "", false
	}
	parts, err := netinv.BERChildren(top.Content)
	if err != nil || len(parts) < 3 {
		return "", false
	}
	if v, ok := netinv.BERAsInt(parts[0].Content); !ok || v != 3 {
		return "", false
	}
	hdr, err := netinv.BERChildren(parts[1].Content)
	if err != nil || len(hdr) < 1 {
		return "", false
	}
	if mid, ok := netinv.BERAsInt(hdr[0].Content); !ok || mid != int(id) {
		return "", false
	}
	engine := ""
	if usm, _, err := netinv.BERParse(parts[2].Content); err == nil {
		if f, err := netinv.BERChildren(usm.Content); err == nil && len(f) > 0 {
			engine = fmt.Sprintf("%x", f[0].Content)
		}
	}
	return "SNMPv3 agent, engine ID " + engine, true
}

// ---- SSDP: one unicast search.

func ssdpSearch(_ uint16, host string) []byte {
	return []byte("M-SEARCH * HTTP/1.1\r\nHOST: " + netinv.Address(host, 1900) + "\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\nST: ssdp:all\r\n\r\n")
}

func ssdpAnswer(_ uint16, m []byte) (string, bool) {
	if !bytes.HasPrefix(m, []byte("HTTP/1.1 200")) {
		return "", false
	}
	for _, line := range strings.Split(string(m), "\r\n") {
		if k, v, ok := strings.Cut(line, ":"); ok && strings.EqualFold(strings.TrimSpace(k), "server") {
			return "server " + strings.TrimSpace(v), true
		}
	}
	return "SSDP answer", true
}

func cat(parts ...[]byte) []byte {
	var out []byte
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}
