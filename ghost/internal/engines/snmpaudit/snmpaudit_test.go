// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package snmpaudit

import (
	"net"
	"testing"

	"github.com/SamGhosted/SENTINEL/ghost/internal/engines/netinv"
	"github.com/SamGhosted/SENTINEL/ghost/internal/engines/netinv/netinvtest"
	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
)

// agent is a fake SNMP agent: it answers a v2c GET whose community it accepts.
func agent(t *testing.T, accept string, reply func(reqID []byte) []byte) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			top, _, err := netinv.BERParse(buf[:n])
			if err != nil {
				continue
			}
			parts, err := netinv.BERChildren(top.Content)
			if err != nil || len(parts) != 3 || string(parts[1].Content) != accept || parts[2].Tag != 0xa0 {
				continue // wrong community or not a GET: stay silent, as agents do
			}
			pdu, err := netinv.BERChildren(parts[2].Content)
			if err != nil || len(pdu) != 4 {
				continue
			}
			_, _ = pc.WriteTo(reply(pdu[0].Content), from)
		}
	}()
	return pc.LocalAddr().String()
}

// response hand-builds a v2c Response-PDU carrying sysDescr.0 = descr.
func response(reqID []byte, descr string) []byte {
	tlv := func(tag byte, c []byte) []byte { return append([]byte{tag, byte(len(c))}, c...) }
	oid := []byte{0x2b, 0x06, 0x01, 0x02, 0x01, 0x01, 0x01, 0x00}
	vb := tlv(0x30, append(tlv(0x06, oid), tlv(0x04, []byte(descr))...))
	pdu := tlv(0xa2, append(append(append(tlv(0x02, reqID), tlv(0x02, []byte{0})...), tlv(0x02, []byte{0})...), tlv(0x30, vb)...))
	return tlv(0x30, append(append(tlv(0x02, []byte{1}), tlv(0x04, []byte("public"))...), pdu...))
}

func rules(t *testing.T, ev []byte) int {
	t.Helper()
	b, err := Findings(ev)
	if err != nil {
		t.Fatal(err)
	}
	return len(b.Findings)
}

func TestDefaultCommunityIsFlagged(t *testing.T) {
	addr := agent(t, "public", func(id []byte) []byte { return response(id, "Acme Router\r\nfw 1.2") })
	ev := netinvtest.Run(t, New(Config{Egress: netinvtest.Opener{}}), addr, "udp", nil)
	if rules(t, ev) != 1 {
		t.Fatalf("expected one finding; evidence:\n%s", ev)
	}
	rep, _ := netinv.DecodeReport(ev, ReportFormat, Name)
	if s := string(rep.Hosts[0].Services[0]); !contains(s, "Acme Router  fw 1.2") {
		t.Errorf("sysDescr not kept sanitized: %s", s)
	}
}

func TestOtherCommunityStaysSilentAndYieldsNothing(t *testing.T) {
	addr := agent(t, "s3cret-community", func(id []byte) []byte { return response(id, "x") })
	ev := netinvtest.Run(t, New(Config{Egress: netinvtest.Opener{}, ReadTimeout: 300_000_000}), addr, "udp", nil)
	if rules(t, ev) != 0 {
		t.Errorf("a silent agent must yield no finding")
	}
}

func TestReplyToAnotherRequestIsIgnored(t *testing.T) {
	addr := agent(t, "public", func([]byte) []byte { return response([]byte{0x01, 0x02}, "spoofed") })
	ev := netinvtest.Run(t, New(Config{Egress: netinvtest.Opener{}, ReadTimeout: 300_000_000}), addr, "udp", nil)
	if rules(t, ev) != 0 {
		t.Errorf("a reply with another request id must be ignored")
	}
}

func TestParseResponseRejectsHostileInput(t *testing.T) {
	for _, b := range [][]byte{nil, {0x30}, {0x30, 0x84, 0xff, 0xff, 0xff, 0xff}, {0x30, 0x02, 0x02, 0x00}, []byte("public")} {
		if _, _, ok := parseResponse(b, 1); ok {
			t.Errorf("accepted %x", b)
		}
	}
}

func TestIsLevel3AndPlansUDP(t *testing.T) {
	eng := New(Config{})
	d := eng.Describe()
	if d.Techniques[0].MinLevel != model.L3 {
		t.Errorf("level = %s, want L3", d.Techniques[0].MinLevel)
	}
	if got := Catalog()[Technique]; got.MinLevel != model.L3 || got.FragileSafe {
		t.Errorf("catalog = %+v", got)
	}
}

func contains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}
