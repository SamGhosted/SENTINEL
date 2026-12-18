// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package oob

import (
	"encoding/binary"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

const testDomain = "oob.ghost-instance.example"

func fixedClock(t time.Time) func() time.Time { return func() time.Time { return t } }

func TestMintAndRecordConfirms(t *testing.T) {
	now := time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)
	r := NewRegistry(fixedClock(now))
	tok, err := r.Mint("m-1", "req-1", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if !looksLikeToken(tok) {
		t.Fatalf("minted token has wrong shape: %q", tok)
	}
	if ok := r.Record(Interaction{Token: tok, Protocol: ProtoDNS, Source: "198.51.100.7"}); !ok {
		t.Fatal("a minted, in-window interaction must be recorded")
	}
	got := r.InteractionsFor("req-1")
	if len(got) != 1 || !got[0].InWindow || got[0].Protocol != ProtoDNS {
		t.Fatalf("want one in-window DNS interaction, got %+v", got)
	}
}

func TestRecordRejectsUnknownAndExpired(t *testing.T) {
	now := time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)
	r := NewRegistry(fixedClock(now))
	// Unknown token: well-formed shape but never minted.
	unknown := tokenPrefix + strings.Repeat("a", tokenEncodedLen-len(tokenPrefix))
	if r.Record(Interaction{Token: unknown, Protocol: ProtoHTTP}) {
		t.Fatal("an unknown token must not be recorded")
	}
	// Garbage shape.
	if r.Record(Interaction{Token: "not-a-token", Protocol: ProtoHTTP}) {
		t.Fatal("a malformed token must not be recorded")
	}
	// Expired token: callback arrives after the window.
	tok, _ := r.Mint("m-1", "req-x", time.Minute)
	late := Interaction{Token: tok, Protocol: ProtoHTTP, At: now.Add(2 * time.Minute)}
	if r.Record(late) {
		t.Fatal("an out-of-window callback must not be recorded")
	}
	if len(r.InteractionsFor("req-x")) != 0 {
		t.Fatal("no in-window interaction expected")
	}
	_, _, droppedUnk, _, _ := r.Stats()
	if droppedUnk < 3 {
		t.Fatalf("dropped-unknown counter should count all three, got %d", droppedUnk)
	}
}

func TestRecordPerTokenCap(t *testing.T) {
	now := time.Now().UTC()
	r := NewRegistry(fixedClock(now))
	r.maxPerToken = 2
	tok, _ := r.Mint("m", "req", time.Hour)
	for i := 0; i < 2; i++ {
		if !r.Record(Interaction{Token: tok}) {
			t.Fatalf("record %d within cap refused", i+1)
		}
	}
	if r.Record(Interaction{Token: tok}) {
		t.Fatal("third beyond the per-token cap must be refused (fail closed)")
	}
}

func TestExtractToken(t *testing.T) {
	r := NewRegistry(nil)
	tok, _ := r.Mint("m", "req", time.Hour)
	cases := []struct {
		name string
		in   string
		want string
		ok   bool
	}{
		{"witness", tok + "." + testDomain, tok, true},
		{"prepended label", "x." + tok + "." + testDomain, tok, true},
		{"uppercase", strings.ToUpper(tok) + "." + testDomain, tok, true},
		{"bare domain", testDomain, "", false},
		{"wrong domain", tok + ".evil.example", "", false},
		{"no token", "www." + testDomain, "", false},
	}
	for _, c := range cases {
		got, ok := extractToken(c.in, testDomain)
		if ok != c.ok || (ok && got != c.want) {
			t.Errorf("%s: extractToken(%q)=%q,%v want %q,%v", c.name, c.in, got, ok, c.want, c.ok)
		}
	}
}

func TestHTTPReceiverRecordsWitnessOnly(t *testing.T) {
	now := time.Now().UTC()
	reg := NewRegistry(fixedClock(now))
	tok, _ := reg.Mint("m", "req-http", time.Hour)
	h := NewHTTPReceiver(reg, testDomain, false)

	// Witness callback with a body: must record, must not retain the body.
	const secret = "SECRET-EXFIL-ATTEMPT"
	req := httptest.NewRequest(http.MethodPost, "http://"+tok+"."+testDomain+"/cb", strings.NewReader(secret))
	req.RemoteAddr = "203.0.113.9:40000"
	rw := httptest.NewRecorder()
	h.ServeHTTP(rw, req)
	if rw.Code != http.StatusNoContent || rw.Body.Len() != 0 {
		t.Fatalf("receiver must answer 204 empty, got %d / %d bytes", rw.Code, rw.Body.Len())
	}
	got := reg.InteractionsFor("req-http")
	if len(got) != 1 || !got[0].BodyPresent || got[0].BodyBytes != len(secret) {
		t.Fatalf("want one interaction noting a body, got %+v", got)
	}
	if strings.Contains(got[0].Path, secret) || strings.Contains(got[0].Name, secret) {
		t.Fatal("no request content may be retained")
	}

	// Non-witness host: nothing recorded.
	req2 := httptest.NewRequest(http.MethodGet, "http://www."+testDomain+"/", nil)
	h.ServeHTTP(httptest.NewRecorder(), req2)
	if len(reg.InteractionsFor("req-http")) != 1 {
		t.Fatal("a non-witness callback must not be recorded")
	}
}

// dnsQuery builds a minimal DNS query packet for name (A/IN).
func dnsQuery(id uint16, name string) []byte {
	msg := make([]byte, dnsHeaderLen)
	binary.BigEndian.PutUint16(msg[0:2], id)
	msg[2] = 0x01                           // RD
	binary.BigEndian.PutUint16(msg[4:6], 1) // QDCOUNT
	for _, label := range strings.Split(name, ".") {
		msg = append(msg, byte(len(label)))
		msg = append(msg, label...)
	}
	msg = append(msg, 0x00)       // root
	msg = append(msg, 0x00, 0x01) // QTYPE A
	msg = append(msg, 0x00, 0x01) // QCLASS IN
	return msg
}

func TestDNSReceiverRecordsAndAnswers(t *testing.T) {
	now := time.Now().UTC()
	reg := NewRegistry(fixedClock(now))
	tok, _ := reg.Mint("m", "req-dns", time.Hour)
	d := NewDNSReceiver(reg, testDomain)

	resp := d.HandlePacket("198.51.100.1:5353", dnsQuery(0xABCD, tok+"."+testDomain))
	if resp == nil {
		t.Fatal("a witness query must draw a response")
	}
	if binary.BigEndian.Uint16(resp[0:2]) != 0xABCD {
		t.Fatal("response must echo the transaction ID")
	}
	if resp[2]&0x80 == 0 {
		t.Fatal("response must have QR=1")
	}
	if binary.BigEndian.Uint16(resp[6:8]) != 0 {
		t.Fatal("response must carry no answer records (non-actionable NODATA)")
	}
	if len(reg.InteractionsFor("req-dns")) != 1 {
		t.Fatal("the DNS interaction must be recorded")
	}

	// A non-witness query draws no response and records nothing.
	if d.HandlePacket("198.51.100.1:5353", dnsQuery(1, "www."+testDomain)) != nil {
		t.Fatal("a non-witness query must draw no response")
	}
}

func TestParseFirstQNameHostileInput(t *testing.T) {
	compression := append(dnsQuery(1, "a."+testDomain)[:dnsHeaderLen], 0xC0, 0x0C) // pointer in question
	cases := [][]byte{
		nil,
		{},
		make([]byte, dnsHeaderLen),               // qdcount 0
		dnsQuery(1, testDomain)[:dnsHeaderLen+3], // truncated mid-name
		append(dnsQuery(1, "x")[:dnsHeaderLen], 0x3f), // label length runs past end
		compression,
	}
	for i, c := range cases {
		if _, _, ok := parseFirstQName(c); ok {
			t.Errorf("case %d: malformed packet must not parse", i)
		}
	}
	// A valid packet still parses.
	if name, _, ok := parseFirstQName(dnsQuery(1, "abc."+testDomain)); !ok || name != "abc."+testDomain {
		t.Fatalf("valid packet must parse, got %q,%v", name, ok)
	}
}
