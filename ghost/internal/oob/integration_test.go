// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package oob

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"
)

// failSeal always fails, to exercise the fail-closed sealing path.
type failSeal struct{}

func (failSeal) Seal(Interaction) error { return errors.New("sink down") }

// countSeal records how many interactions were sealed.
type countSeal struct{ n int }

func (c *countSeal) Seal(Interaction) error { c.n++; return nil }

func TestSealingFailClosed(t *testing.T) {
	reg := NewRegistry(nil)
	reg.SetSealer(failSeal{})
	tok, _ := reg.Mint("m", "req", time.Hour)
	if reg.Record(Interaction{Token: tok}) {
		t.Fatal("record must fail closed when sealing fails")
	}
	if len(reg.InteractionsFor("req")) != 0 {
		t.Fatal("an unsealed interaction must not be stored")
	}
	if _, _, _, _, droppedSeal := reg.Stats(); droppedSeal != 1 {
		t.Fatalf("droppedSeal = %d, want 1", droppedSeal)
	}
}

func TestSealingSuccessStores(t *testing.T) {
	reg := NewRegistry(nil)
	c := &countSeal{}
	reg.SetSealer(c)
	tok, _ := reg.Mint("m", "req", time.Hour)
	if !reg.Record(Interaction{Token: tok}) {
		t.Fatal("a sealable interaction must be recorded")
	}
	if c.n != 1 || len(reg.InteractionsFor("req")) != 1 {
		t.Fatalf("want one sealed and stored interaction, sealed=%d", c.n)
	}
}

func TestDNSAnswerARecord(t *testing.T) {
	reg := NewRegistry(nil)
	tok, _ := reg.Mint("m", "req", time.Hour)
	d := NewDNSReceiver(reg, testDomain)
	d.SetAnswer(netip.MustParseAddr("192.0.2.53"))

	resp := d.HandlePacket("198.51.100.1:5353", dnsQuery(0x1111, tok+"."+testDomain))
	if resp == nil {
		t.Fatal("a witness query must draw a response")
	}
	if got := binaryU16(resp[6:8]); got != 1 {
		t.Fatalf("ANCOUNT = %d, want 1", got)
	}
	// The A record's RDATA (last 4 bytes) must be the collector address.
	rdata := resp[len(resp)-4:]
	if net.IP(rdata).String() != "192.0.2.53" {
		t.Fatalf("answer RDATA = %v, want 192.0.2.53", net.IP(rdata))
	}
}

func binaryU16(b []byte) uint16 { return uint16(b[0])<<8 | uint16(b[1]) }

// TestEndToEndOverRealSockets drives the HTTP and DNS receivers over real
// loopback sockets, proving the collector records a genuine callback.
func TestEndToEndOverRealSockets(t *testing.T) {
	reg := NewRegistry(nil)
	httpTok, _ := reg.Mint("m", "req-http", time.Hour)
	dnsTok, _ := reg.Mint("m", "req-dns", time.Hour)

	// HTTP receiver on a real server. The witness host is carried in the Host
	// header (the client dials loopback but presents the witness name).
	srv := httptest.NewServer(NewHTTPReceiver(reg, testDomain, false))
	defer srv.Close()
	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/cb", nil)
	req.Host = httpTok + "." + testDomain
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("http receiver status = %d", resp.StatusCode)
	}
	if len(reg.InteractionsFor("req-http")) != 1 {
		t.Fatal("the real HTTP callback must be recorded")
	}

	// DNS receiver on a real UDP socket.
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	d := NewDNSReceiver(reg, testDomain)
	go func() { _ = d.ServeDNS(ctx, pc) }()

	client, err := net.Dial("udp", pc.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if _, err := client.Write(dnsQuery(0x2222, dnsTok+"."+testDomain)); err != nil {
		t.Fatal(err)
	}
	_ = client.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 512)
	if _, err := client.Read(buf); err != nil {
		t.Fatalf("no DNS response: %v", err)
	}
	// Give the server goroutine a moment to record before asserting.
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		if len(reg.InteractionsFor("req-dns")) == 1 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("the real DNS callback must be recorded; got %d", len(reg.InteractionsFor("req-dns")))
}
