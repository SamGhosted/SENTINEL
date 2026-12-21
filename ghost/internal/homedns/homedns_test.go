// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package homedns

import (
	"context"
	"encoding/json"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
)

func query(t *testing.T, name string) []byte {
	t.Helper()
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 0x4242, RecursionDesired: true})
	_ = b.StartQuestions()
	_ = b.Question(dnsmessage.Question{Name: dnsmessage.MustNewName(name), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET})
	q, err := b.Finish()
	if err != nil {
		t.Fatal(err)
	}
	return q
}

func rcode(t *testing.T, raw []byte) dnsmessage.RCode {
	t.Helper()
	var p dnsmessage.Parser
	h, err := p.Start(raw)
	if err != nil || !h.Response || h.ID != 0x4242 {
		t.Fatalf("bad reply %v %+v", err, h)
	}
	return h.RCode
}

// fakeUpstream answers every question with NOERROR.
func fakeUpstream(t *testing.T) string {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			var p dnsmessage.Parser
			h, _ := p.Start(buf[:n])
			qs, _ := p.AllQuestions()
			_, _ = pc.WriteTo(reply(h, qs, dnsmessage.RCodeSuccess), from)
		}
	}()
	return pc.LocalAddr().String()
}

func TestFilter(t *testing.T) {
	dir, lists := t.TempDir(), t.TempDir()
	_ = os.WriteFile(filepath.Join(lists, "urlhaus.hosts"), []byte("# comment\n0.0.0.0 evil.example\n127.0.0.1 bad.test # x\nnot a domain\n"), 0o600)
	_ = os.WriteFile(filepath.Join(lists, "perso.txt"), []byte("phish.example.org\n"), 0o600)
	s := &Server{Upstream: []string{fakeUpstream(t)}, Dir: dir, Lists: []string{lists}}
	s.Reload()
	if s.list.Size() != 3 {
		t.Fatalf("lists: %d", s.list.Size())
	}
	home := netip.MustParseAddr("192.168.1.20")
	ctx := context.Background()
	if c := rcode(t, s.Answer(ctx, query(t, "cdn.evil.example."), home)); c != dnsmessage.RCodeNameError {
		t.Fatalf("subdomain of a blocked domain: %v", c)
	}
	if c := rcode(t, s.Answer(ctx, query(t, "phish.example.org."), home)); c != dnsmessage.RCodeNameError {
		t.Fatalf("own list: %v", c)
	}
	if c := rcode(t, s.Answer(ctx, query(t, "example.org."), home)); c != dnsmessage.RCodeSuccess {
		t.Fatalf("allowed domain: %v", c)
	}
	// Not an open resolver.
	if out := s.Answer(ctx, query(t, "example.org."), netip.MustParseAddr("203.0.113.9")); out != nil {
		t.Fatal("answered an Internet address")
	}
	// Garbage is ignored.
	if out := s.Answer(ctx, []byte{1, 2, 3}, home); out != nil {
		t.Fatal("answered garbage")
	}
	if err := s.Flush(); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(filepath.Join(dir, "bloques.jsonl"))
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	var b Blocked
	if len(lines) != 2 || json.Unmarshal([]byte(lines[0]), &b) != nil || b.Domain != "cdn.evil.example" || b.List != "urlhaus" || b.Client != "192.168.1.20" {
		t.Fatalf("blocked log: %q", raw)
	}
	// Privacy: the allowed name is written nowhere.
	cl, _ := os.ReadFile(filepath.Join(dir, "clients.json"))
	if strings.Contains(string(raw)+string(cl), "example.org\"") && strings.Contains(string(raw), "\"example.org\"") {
		t.Fatal("an allowed lookup was recorded")
	}
	if !strings.Contains(string(cl), "192.168.1.20") {
		t.Fatalf("clients: %s", cl)
	}
}

func TestRateLimit(t *testing.T) {
	s := &Server{Dir: t.TempDir(), Lists: []string{t.TempDir()}}
	home := netip.MustParseAddr("192.168.1.30")
	n := 0
	for i := 0; i < 1000; i++ {
		if s.Answer(context.Background(), query(t, "x.invalid."), home) != nil {
			n++
		}
	}
	if n > int(rateBurst)+5 {
		t.Fatalf("no limit: %d answers", n)
	}
}

// TestTCP: a client that retries over TCP gets its answer, forwarded over
// TCP too, and a blocked name is refused the same way.
func TestTCP(t *testing.T) {
	up, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { up.Close() })
	go func() {
		for {
			c, err := up.Accept()
			if err != nil {
				return
			}
			q, err := readTCP(c)
			if err == nil {
				var p dnsmessage.Parser
				h, _ := p.Start(q)
				qs, _ := p.AllQuestions()
				_ = writeTCP(c, reply(h, qs, dnsmessage.RCodeSuccess))
			}
			c.Close()
		}
	}()
	lists := t.TempDir()
	_ = os.WriteFile(filepath.Join(lists, "perso.txt"), []byte("evil.example\n"), 0o600)
	s := &Server{Upstream: []string{up.Addr().String()}, Dir: t.TempDir(), Lists: []string{lists}}
	s.Reload()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go s.ServeTCP(ctx, ln)
	ask := func(name string) dnsmessage.RCode {
		c, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		if err := writeTCP(c, query(t, name)); err != nil {
			t.Fatal(err)
		}
		out, err := readTCP(c)
		if err != nil {
			t.Fatal(err)
		}
		return rcode(t, out)
	}
	if c := ask("example.org."); c != dnsmessage.RCodeSuccess {
		t.Fatalf("allowed over TCP: %v", c)
	}
	if c := ask("www.evil.example."); c != dnsmessage.RCodeNameError {
		t.Fatalf("blocked over TCP: %v", c)
	}
}
