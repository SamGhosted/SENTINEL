// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package snmpaudit

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"syscall"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/engines/netinv"
)

// BER tags used by SNMP (RFC 3416).
const (
	tagInteger     = 0x02
	tagOctetString = 0x04
	tagNull        = 0x05
	tagOID         = 0x06
	tagSequence    = 0x30
	tagGetRequest  = 0xa0
	tagResponse    = 0xa2

	versionV2c  = 1
	maxDatagram = 4096
)

// oidSysDescr is 1.3.6.1.2.1.1.1.0 (sysDescr.0), BER-encoded.
var oidSysDescr = []byte{0x2b, 0x06, 0x01, 0x02, 0x01, 0x01, 0x01, 0x00}

// probe sends one GET and reads one reply (see the package comment).
func probe(ctx context.Context, d netinv.Dialer, host string, port int, env netinv.ProbeEnv) (netinv.Result, error) {
	dctx, cancel := context.WithTimeout(ctx, env.ConnectTimeout)
	defer cancel()
	conn, err := d.DialContext(dctx, "udp", netinv.Address(host, port))
	if err != nil {
		if netinv.Fatal(ctx, err) {
			return netinv.Result{}, fmt.Errorf("snmpaudit: %w", err)
		}
		return netinv.Result{State: netinv.NoResponse}, nil
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(env.ReadTimeout))

	var idb [4]byte
	if _, err := rand.Read(idb[:]); err != nil {
		return netinv.Result{}, fmt.Errorf("snmpaudit: %w", err)
	}
	reqID := int(binary.BigEndian.Uint32(idb[:]) & 0x7fffffff)
	if _, err := conn.Write(getRequest(reqID)); err != nil {
		if netinv.Fatal(ctx, err) {
			return netinv.Result{}, fmt.Errorf("snmpaudit: %w", err)
		}
		return netinv.Result{State: netinv.NoResponse}, nil
	}
	buf := make([]byte, maxDatagram)
	n, err := conn.Read(buf)
	if err != nil {
		if netinv.Fatal(ctx, err) {
			return netinv.Result{}, fmt.Errorf("snmpaudit: %w", err)
		}
		if errors.Is(err, syscall.ECONNREFUSED) { // ICMP port unreachable
			return netinv.Result{State: netinv.Closed}, nil
		}
		return netinv.Result{State: netinv.NoResponse}, nil // silence: no claim
	}
	svc := Service{Port: port, Protocol: "udp"}
	descr, status, ok := parseResponse(buf[:n], reqID)
	if !ok {
		return netinv.Result{State: netinv.NoResponse}, nil // not an answer to our request
	}
	svc.Identified, svc.DefaultCommunityAccepted = true, true
	svc.SysDescr, svc.ErrorStatus = netinv.OneLine(descr), status
	return netinv.Result{State: netinv.Open, Identified: true, Service: svc}, nil
}

// getRequest builds an SNMPv2c GetRequest for sysDescr.0.
func getRequest(reqID int) []byte {
	varbind := netinv.BERTLV(tagSequence, append(netinv.BERTLV(tagOID, oidSysDescr), netinv.BERTLV(tagNull, nil)...))
	pdu := netinv.BERTLV(tagGetRequest, concat(
		netinv.BERInt(tagInteger, reqID),
		netinv.BERInt(tagInteger, 0), // error-status
		netinv.BERInt(tagInteger, 0), // error-index
		netinv.BERTLV(tagSequence, varbind),
	))
	return netinv.BERTLV(tagSequence, concat(
		netinv.BERInt(tagInteger, versionV2c),
		netinv.BERTLV(tagOctetString, []byte(DefaultCommunity)),
		pdu,
	))
}

// parseResponse checks that msg is a Response-PDU to request reqID and
// returns sysDescr.0 when present, and the error-status.
func parseResponse(msg []byte, reqID int) (descr string, status int, ok bool) {
	top, rest, err := netinv.BERParse(msg)
	if err != nil || top.Tag != tagSequence || len(rest) != 0 {
		return "", 0, false
	}
	parts, err := netinv.BERChildren(top.Content)
	if err != nil || len(parts) != 3 || parts[0].Tag != tagInteger || parts[1].Tag != tagOctetString || parts[2].Tag != tagResponse {
		return "", 0, false
	}
	pdu, err := netinv.BERChildren(parts[2].Content)
	if err != nil || len(pdu) != 4 || pdu[0].Tag != tagInteger || pdu[1].Tag != tagInteger || pdu[3].Tag != tagSequence {
		return "", 0, false
	}
	if id, okID := netinv.BERAsInt(pdu[0].Content); !okID || id != reqID {
		return "", 0, false
	}
	status, _ = netinv.BERAsInt(pdu[1].Content)
	binds, err := netinv.BERChildren(pdu[3].Content)
	if err != nil {
		return "", 0, false
	}
	for _, b := range binds {
		vb, err := netinv.BERChildren(b.Content)
		if err != nil || len(vb) != 2 {
			continue
		}
		if vb[0].Tag == tagOID && bytes.Equal(vb[0].Content, oidSysDescr) && vb[1].Tag == tagOctetString {
			descr = string(vb[1].Content)
		}
	}
	return descr, status, true
}

func concat(parts ...[]byte) []byte {
	var out []byte
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}
