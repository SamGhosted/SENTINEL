// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

//go:build linux

package egress

import (
	"net"
	"strconv"
	"testing"
	"time"
)

func udpEcho(t *testing.T) int {
	t.Helper()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Skip("no loopback:", err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	go func() {
		buf := make([]byte, 2048)
		for {
			n, a, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = pc.WriteTo(buf[:n], a)
		}
	}()
	return pc.LocalAddr().(*net.UDPAddr).Port
}

func relayConn(t *testing.T, s *Session, port int) net.Conn {
	t.Helper()
	f, err := s.DialDatagramRelay(bg, "udp", "127.0.0.1:"+strconv.Itoa(port))
	if err != nil {
		t.Fatal(err)
	}
	c, err := net.FileConn(f)
	_ = f.Close()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	return c
}

func TestDatagramRelayEchoesAndMeters(t *testing.T) {
	port := udpEcho(t)
	clock := &fakeClock{t: t0}
	rec := &recorder{}
	c := newController(t, clock, rec.journal)
	tok := token(clock, "u1", []string{"127.0.0.1"}, []int{port}, 3)
	tok.Protocols = []string{"udp"}
	s := open(t, c, tok)
	conn := relayConn(t, s, port)
	if _, err := conn.Write([]byte{DatagramData, 'h', 'e', 'l', 'l', 'o'}); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 64)
	n, err := conn.Read(buf)
	if err != nil || n != 6 || buf[0] != DatagramData || string(buf[1:n]) != "hello" {
		t.Fatalf("echo: %q %v", buf[:n], err)
	}
	// The clock does not move: the rate budget runs out and the relay ends,
	// instead of sending unmetered datagrams.
	ended := false
	for i := 0; i < 20 && !ended; i++ {
		if _, err := conn.Write([]byte{DatagramData, 'x'}); err != nil {
			ended = true
			break
		}
		_ = conn.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		if n, err := conn.Read(buf); err != nil || n == 0 {
			ended = true
		}
	}
	if !ended {
		t.Fatal("datagrams beyond the rate limit were relayed")
	}
	if len(rec.kinds("egress.denied"))+len(rec.kinds("egress.refused")) == 0 && len(rec.events) == 0 {
		t.Fatal("nothing journaled")
	}
}

func TestDatagramRelayReportsUnreachableAndEndsWithSession(t *testing.T) {
	pc, _ := net.ListenPacket("udp4", "127.0.0.1:0")
	port := pc.LocalAddr().(*net.UDPAddr).Port
	_ = pc.Close() // nothing listens: the kernel answers "port unreachable"
	clock := &fakeClock{t: t0}
	c := newController(t, clock, nil)
	tok := token(clock, "u2", []string{"127.0.0.1"}, []int{port}, 50)
	tok.Protocols = []string{"udp"}
	s := open(t, c, tok)
	conn := relayConn(t, s, port)
	_, _ = conn.Write([]byte{DatagramData})
	buf := make([]byte, 16)
	if n, err := conn.Read(buf); err != nil || n != 1 || buf[0] != DatagramRefused {
		t.Fatalf("unreachable: %v %v", buf[:n], err)
	}
	s.Close()
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	if n, err := conn.Read(buf); err == nil && n > 0 {
		t.Fatal("relay still open after the session ended")
	}
	if _, err := s.DialDatagramRelay(bg, "tcp", "127.0.0.1:1"); err == nil {
		t.Fatal("tcp accepted by the datagram relay")
	}
}
