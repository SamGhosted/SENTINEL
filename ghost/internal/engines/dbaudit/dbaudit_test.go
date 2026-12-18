// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package dbaudit

import (
	"encoding/binary"
	"encoding/json"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/engines/netinv"
	"github.com/SamGhosted/SENTINEL/ghost/internal/engines/netinv/netinvtest"
)

func serve(t *testing.T, handle func(net.Conn)) (addr, port string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(3 * time.Second))
				handle(c)
			}()
		}
	}()
	_, port, _ = net.SplitHostPort(ln.Addr().String())
	return ln.Addr().String(), port
}

// mysqlGreetingBytes builds a protocol-10 greeting with the given lower
// capability flags.
func mysqlGreetingBytes(version string, caps uint16) []byte {
	p := []byte{0x0a}
	p = append(p, version...)
	p = append(p, 0)
	p = append(p, 1, 0, 0, 0)    // thread id
	p = append(p, "abcdefgh"...) // auth data part 1
	p = append(p, 0)             // filler
	p = binary.LittleEndian.AppendUint16(p, caps)
	p = append(p, make([]byte, 16)...)
	return append([]byte{byte(len(p)), byte(len(p) >> 8), byte(len(p) >> 16), 0}, p...)
}

func run(t *testing.T, addr, port, kind string) (Service, map[string]bool) {
	t.Helper()
	ev := netinvtest.Run(t, New(Config{Egress: netinvtest.Opener{}}), addr, "tcp", map[string]string{ParamProbes: port + "=" + kind})
	rep, err := netinv.DecodeReport(ev, ReportFormat, Name)
	if err != nil {
		t.Fatal(err)
	}
	var svc Service
	if len(rep.Hosts) == 1 && len(rep.Hosts[0].Services) == 1 {
		if err := json.Unmarshal(rep.Hosts[0].Services[0], &svc); err != nil {
			t.Fatal(err)
		}
	}
	b, err := Findings(ev)
	if err != nil {
		t.Fatal(err)
	}
	rules := map[string]bool{}
	for _, f := range b.Findings {
		rules[f.Rule] = true
	}
	return svc, rules
}

func TestMySQL(t *testing.T) {
	addr, port := serve(t, func(c net.Conn) { _, _ = c.Write(mysqlGreetingBytes("8.0.36", 0xf7ff&^0x0800)) })
	svc, rules := run(t, addr, port, KindMySQL)
	if !svc.Identified || svc.Version != "8.0.36" || !svc.TLSKnown || svc.TLSOffered || !rules[RuleNoTLS] {
		t.Errorf("no-TLS MySQL: %+v %v", svc, rules)
	}
	addr, port = serve(t, func(c net.Conn) { _, _ = c.Write(mysqlGreetingBytes("5.5.5-10.6.12-MariaDB", 0xffff)) })
	svc, rules = run(t, addr, port, KindMySQL)
	if !svc.TLSOffered || len(rules) != 0 || svc.Version != "5.5.5-10.6.12-MariaDB" {
		t.Errorf("TLS MySQL: %+v %v", svc, rules)
	}
	// A host-not-allowed error packet identifies the service but says nothing about TLS.
	addr, port = serve(t, func(c net.Conn) { _, _ = c.Write([]byte{5, 0, 0, 0, 0xff, 0x6a, 0x04, 'n', 'o'}) })
	svc, rules = run(t, addr, port, KindMySQL)
	if !svc.Identified || svc.TLSKnown || len(rules) != 0 {
		t.Errorf("refused MySQL: %+v %v", svc, rules)
	}
}

func TestPostgres(t *testing.T) {
	answer := func(b byte) func(net.Conn) {
		return func(c net.Conn) {
			var req [8]byte
			if _, err := c.Read(req[:]); err != nil {
				return
			}
			if binary.BigEndian.Uint32(req[4:]) == 80877103 {
				_, _ = c.Write([]byte{b})
			}
		}
	}
	addr, port := serve(t, answer('N'))
	if svc, rules := run(t, addr, port, KindPostgres); !svc.Identified || !rules[RuleNoTLS] {
		t.Errorf("no-TLS PostgreSQL: %+v %v", svc, rules)
	}
	addr, port = serve(t, answer('S'))
	if svc, rules := run(t, addr, port, KindPostgres); !svc.TLSOffered || len(rules) != 0 {
		t.Errorf("TLS PostgreSQL: %+v %v", svc, rules)
	}
}

func TestRedis(t *testing.T) {
	answer := func(line string) func(net.Conn) {
		return func(c net.Conn) {
			buf := make([]byte, 16)
			n, _ := c.Read(buf)
			if string(buf[:n]) == "PING\r\n" {
				_, _ = c.Write([]byte(line + "\r\n"))
			}
		}
	}
	addr, port := serve(t, answer("+PONG"))
	if svc, rules := run(t, addr, port, KindRedis); !svc.NoAuthentication || !rules[RuleNoAuth] {
		t.Errorf("open Redis: %+v %v", svc, rules)
	}
	addr, port = serve(t, answer("-NOAUTH Authentication required."))
	if svc, rules := run(t, addr, port, KindRedis); !svc.Identified || svc.NoAuthentication || len(rules) != 0 {
		t.Errorf("protected Redis: %+v %v", svc, rules)
	}
}

func TestWrongProtocolYieldsNothing(t *testing.T) {
	addr, port := serve(t, func(c net.Conn) { _, _ = c.Write([]byte("HTTP/1.1 400 Bad Request\r\n\r\n")) })
	for _, kind := range []string{KindMySQL, KindPostgres, KindRedis} {
		if svc, rules := run(t, addr, port, kind); svc.Identified || len(rules) != 0 {
			t.Errorf("%s against a web server: %+v %v", kind, svc, rules)
		}
	}
}

func TestUndeclaredPortIsRefused(t *testing.T) {
	addr, _ := serve(t, func(net.Conn) {})
	_, err := netinvtest.TryRun(New(Config{Egress: netinvtest.Opener{}}), addr, "tcp", nil)
	if err == nil || !strings.Contains(err.Error(), "no protocol declared") {
		t.Errorf("expected a refusal for an undeclared port, got %v", err)
	}
	for _, bad := range []string{"x", "70000=mysql", "5432=oracle", "=redis"} {
		if _, err := parseProbes(bad); err == nil {
			t.Errorf("parseProbes(%q) accepted", bad)
		}
	}
}
