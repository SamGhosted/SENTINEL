// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package smbaudit

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"
)

// smb2NegResp hand-builds an SMB2 NEGOTIATE response (MS-SMB2 §2.2.4) from the
// documented layout, independent of the engine's own parser, so the parser is
// tested against bytes it did not produce.
func smb2NegResp(dialect, securityMode uint16) []byte {
	msg := make([]byte, smb2HeaderLen+64)
	copy(msg[0:4], []byte{0xFE, 'S', 'M', 'B'})
	binary.LittleEndian.PutUint16(msg[4:6], 64)           // header StructureSize
	binary.LittleEndian.PutUint16(msg[12:14], 0x0000)     // NEGOTIATE
	binary.LittleEndian.PutUint32(msg[16:20], 0x00000001) // SERVER_TO_REDIR
	body := msg[smb2HeaderLen:]
	binary.LittleEndian.PutUint16(body[0:2], 65) // response StructureSize
	binary.LittleEndian.PutUint16(body[2:4], securityMode)
	binary.LittleEndian.PutUint16(body[4:6], dialect)
	return msg
}

func TestParseSMB2Negotiate(t *testing.T) {
	// Signing required and enabled, dialect 3.0.2.
	neg, err := parseSMB2Negotiate(smb2NegResp(0x0302, signingEnabled|signingRequired))
	if err != nil {
		t.Fatal(err)
	}
	if neg.Dialect != 0x0302 || !neg.SigningEnabled || !neg.SigningRequired {
		t.Fatalf("got %+v", neg)
	}
	if dialectName(neg.Dialect) != "3.0.2" {
		t.Fatalf("dialect name %q", dialectName(neg.Dialect))
	}

	// Signing enabled but NOT required (the common relay-enabling case).
	neg, err = parseSMB2Negotiate(smb2NegResp(0x0210, signingEnabled))
	if err != nil {
		t.Fatal(err)
	}
	if neg.SigningRequired || !neg.SigningEnabled || dialectName(neg.Dialect) != "2.1" {
		t.Fatalf("got %+v", neg)
	}

	// Rejections: wrong protocol id, wrong command, short, wrong structure size.
	bad := smb2NegResp(0x0302, 0)
	bad[0] = 0xFF
	if _, err := parseSMB2Negotiate(bad); err == nil {
		t.Error("accepted non-SMB2 protocol id")
	}
	bad = smb2NegResp(0x0302, 0)
	binary.LittleEndian.PutUint16(bad[12:14], 0x0005) // not NEGOTIATE
	if _, err := parseSMB2Negotiate(bad); err == nil {
		t.Error("accepted non-NEGOTIATE command")
	}
	bad = smb2NegResp(0x0302, 0)
	binary.LittleEndian.PutUint16(bad[smb2HeaderLen:smb2HeaderLen+2], 10) // wrong StructureSize
	if _, err := parseSMB2Negotiate(bad); err == nil {
		t.Error("accepted wrong structure size")
	}
	if _, err := parseSMB2Negotiate([]byte{0xFE, 'S', 'M', 'B'}); err == nil {
		t.Error("accepted a truncated message")
	}
}

func TestIsSMB1NegotiateResponse(t *testing.T) {
	smb1 := append([]byte{0xFF, 'S', 'M', 'B', smb1NegotiateCmd}, make([]byte, 30)...)
	if !isSMB1NegotiateResponse(smb1) {
		t.Error("did not recognise an SMB1 negotiate response")
	}
	// An SMB2 reply to the SMB1 probe is NOT SMBv1 reachable.
	if isSMB1NegotiateResponse(smb2NegResp(0x0302, 0)) {
		t.Error("treated an SMB2 reply as SMBv1")
	}
	// Wrong command, and too short.
	wrong := append([]byte{0xFF, 'S', 'M', 'B', 0x73}, make([]byte, 30)...)
	if isSMB1NegotiateResponse(wrong) {
		t.Error("accepted a non-NEGOTIATE SMB1 command")
	}
	if isSMB1NegotiateResponse([]byte{0xFF, 'S', 'M'}) {
		t.Error("accepted a truncated message")
	}
}

func TestSMB2NegotiateRequest(t *testing.T) {
	req := smb2NegotiateRequest()
	if !bytes.Equal(req[0:4], smb2ProtocolID) {
		t.Fatal("wrong protocol id")
	}
	if binary.LittleEndian.Uint16(req[12:14]) != smb2NegotiateCmd {
		t.Fatal("wrong command")
	}
	body := req[smb2HeaderLen:]
	if binary.LittleEndian.Uint16(body[0:2]) != 36 {
		t.Fatal("wrong request StructureSize")
	}
	if int(binary.LittleEndian.Uint16(body[2:4])) != len(offeredDialects) {
		t.Fatal("wrong dialect count")
	}
	if len(body) != 36+2*len(offeredDialects) {
		t.Fatalf("wrong body length %d", len(body))
	}
	for i, d := range offeredDialects {
		if binary.LittleEndian.Uint16(body[36+2*i:]) != d {
			t.Fatalf("dialect %d mismatch", i)
		}
	}
	// SMB 3.1.1 must not be offered (it needs negotiate contexts).
	for _, d := range offeredDialects {
		if d == 0x0311 {
			t.Fatal("must not offer SMB 3.1.1 without negotiate contexts")
		}
	}
}

func TestSMB1NegotiateRequest(t *testing.T) {
	req := smb1NegotiateRequest()
	if !bytes.Equal(req[0:4], smb1ProtocolID) || req[4] != smb1NegotiateCmd {
		t.Fatal("wrong SMB1 header")
	}
	if !bytes.Contains(req, []byte("NT LM 0.12")) {
		t.Fatal("missing NT LM 0.12 dialect")
	}
}

func TestDirectTCPRoundTrip(t *testing.T) {
	payload := []byte("hello-smb")
	var buf bytes.Buffer
	if err := writeDirectTCP(&buf, payload); err != nil {
		t.Fatal(err)
	}
	// The 4-byte header: zero, then 24-bit big-endian length.
	framed := buf.Bytes()
	if framed[0] != 0 || int(framed[1])<<16|int(framed[2])<<8|int(framed[3]) != len(payload) {
		t.Fatalf("bad direct-tcp header %v", framed[:4])
	}
	got, err := readDirectTCP(bytes.NewReader(framed))
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("round trip: %v %q", err, got)
	}
	// A zero-length message is rejected.
	if _, err := readDirectTCP(bytes.NewReader([]byte{0, 0, 0, 0})); err == nil {
		t.Error("accepted a zero-length message")
	}
	// An over-long declared length is rejected before allocation.
	if _, err := readDirectTCP(bytes.NewReader([]byte{0, 0xFF, 0xFF, 0xFF})); err == nil {
		t.Error("accepted an over-long message")
	}
}

func TestWeaknesses(t *testing.T) {
	// Nothing negotiated: no finding.
	if w := weaknesses(Service{}); len(w) != 0 {
		t.Fatalf("empty service produced %v", w)
	}
	// SMB2 with signing required: no finding.
	if w := weaknesses(Service{SMB2Negotiated: true, SigningRequired: true}); len(w) != 0 {
		t.Fatalf("signing-required produced %v", w)
	}
	// SMB2 without signing required: one finding.
	w := weaknesses(Service{SMB2Negotiated: true, SigningRequired: false})
	if len(w) != 1 || w[0].rule != RuleSigningNotRequired {
		t.Fatalf("got %v", w)
	}
	// SMBv1 reachable: one finding.
	w = weaknesses(Service{SMB1Responded: true})
	if len(w) != 1 || w[0].rule != RuleSMBv1Enabled {
		t.Fatalf("got %v", w)
	}
	// Both at once.
	w = weaknesses(Service{SMB2Negotiated: true, SigningRequired: false, SMB1Responded: true})
	if len(w) != 2 {
		t.Fatalf("got %v", w)
	}
}

// --- prober integration test over a real loopback TCP connection ---
// This exercises the full SMB2 + SMB1 request/response round-trip against an
// independent fake server (its own encoders), without the egress guarded path
// (127.0.0.1, which egress refuses by design; the guarded path is covered by
// the skipped e2e and the red-module isolation parity test).

func frameWrite(c net.Conn, msg []byte) {
	_, _ = c.Write([]byte{0, byte(len(msg) >> 16), byte(len(msg) >> 8), byte(len(msg))})
	_, _ = c.Write(msg)
}

func frameRead(c net.Conn) ([]byte, error) {
	var h [4]byte
	if _, err := io.ReadFull(c, h[:]); err != nil {
		return nil, err
	}
	n := int(h[1])<<16 | int(h[2])<<8 | int(h[3])
	b := make([]byte, n)
	_, err := io.ReadFull(c, b)
	return b, err
}

func rawSMB2Resp(dialect, mode uint16) []byte {
	m := make([]byte, 64+64)
	copy(m[0:4], []byte{0xFE, 'S', 'M', 'B'})
	binary.LittleEndian.PutUint16(m[12:14], 0)
	binary.LittleEndian.PutUint16(m[64:66], 65)
	binary.LittleEndian.PutUint16(m[66:68], mode)
	binary.LittleEndian.PutUint16(m[68:70], dialect)
	return m
}

func TestProberAgainstLocalServer(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skipf("no loopback listener: %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(3 * time.Second))
				msg, err := frameRead(c)
				if err != nil || len(msg) == 0 {
					return
				}
				switch msg[0] {
				case 0xFE: // SMB2 negotiate -> signing enabled, not required, 3.0.2
					frameWrite(c, rawSMB2Resp(0x0302, 0x0001))
				case 0xFF: // SMB1 negotiate -> SMBv1 reachable
					resp := make([]byte, 39)
					copy(resp[0:5], []byte{0xFF, 'S', 'M', 'B', 0x72})
					frameWrite(c, resp)
				}
			}()
		}
	}()

	port := ln.Addr().(*net.TCPAddr).Port
	p := &prober{
		d: &net.Dialer{Timeout: time.Second}, pace: func(context.Context) error { return nil },
		connectTimeout: time.Second, readTimeout: time.Second, budget: 10, now: time.Now,
	}
	hosts, st, err := p.sweep(context.Background(), []netip.Addr{netip.MustParseAddr("127.0.0.1")}, []int{port})
	if err != nil {
		t.Fatal(err)
	}
	if len(hosts) != 1 || len(hosts[0].Services) != 1 {
		t.Fatalf("hosts: %+v", hosts)
	}
	svc := hosts[0].Services[0]
	if !svc.SMB2Negotiated || svc.Dialect != "3.0.2" || svc.SigningRequired || !svc.SMB1Responded {
		t.Fatalf("service: %+v", svc)
	}
	if st.Connections != 2 || st.SMB2Negotiated != 1 || st.SMB1Responded != 1 {
		t.Fatalf("stats: %+v", st)
	}
}
