// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

//go:build linux

package apicu

import (
	"bytes"
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/google/nftables/expr"
	"golang.org/x/sys/unix"
)

// packet is what the test evaluator matches.
type packet struct {
	iif, oif string
	src, dst netip.Addr
	proto    byte
	dport    uint16
	state    uint32
}

// eval runs a rule on a packet: the verdict, or false when it does not
// match. It knows the expressions the gateway generates.
func eval(rule []expr.Any, p packet, sets map[string][]netip.Prefix) (expr.VerdictKind, bool) {
	var reg []byte
	for _, e := range rule {
		switch x := e.(type) {
		case *expr.Meta:
			switch x.Key {
			case expr.MetaKeyIIFNAME:
				reg = ifname(p.iif)
			case expr.MetaKeyOIFNAME:
				reg = ifname(p.oif)
			case expr.MetaKeyL4PROTO:
				reg = []byte{p.proto}
			case expr.MetaKeyNFPROTO:
				reg = []byte{unix.NFPROTO_IPV4}
				if p.src.Is6() {
					reg = []byte{unix.NFPROTO_IPV6}
				}
			}
		case *expr.Ct:
			reg = binary.NativeEndian.AppendUint32(nil, p.state)
		case *expr.Bitwise:
			out := make([]byte, len(reg))
			for i := range reg {
				out[i] = reg[i] & x.Mask[i]
			}
			reg = out
		case *expr.Payload:
			if x.Base == expr.PayloadBaseTransportHeader {
				reg = binary.BigEndian.AppendUint16(nil, p.dport)
				continue
			}
			src := (x.Offset == 12 && x.Len == 4) || (x.Offset == 8 && x.Len == 16)
			if src {
				reg = p.src.AsSlice()
			} else {
				reg = p.dst.AsSlice()
			}
		case *expr.Cmp:
			eq := bytes.Equal(reg, x.Data)
			if x.Op == expr.CmpOpEq && !eq || x.Op == expr.CmpOpNeq && eq {
				return 0, false
			}
		case *expr.Lookup:
			a, _ := netip.AddrFromSlice(reg)
			in := false
			for _, pr := range sets[x.SetName] {
				in = in || pr.Contains(a)
			}
			if !in {
				return 0, false
			}
		case *expr.Limit:
			// under the bound in this evaluator
			if x.Over {
				return 0, false
			}
		case *expr.Verdict:
			return x.Kind, true
		}
	}
	return 0, false
}

func decide(t *testing.T, g Gateway, p packet) expr.VerdictKind {
	t.Helper()
	rules, err := g.ForwardRules()
	if err != nil {
		t.Fatal(err)
	}
	rep, _ := parseAddrs(g.Reputation)
	sets := map[string][]netip.Prefix{"reputation4": rep, "reputation6": rep}
	for _, r := range rules {
		if v, ok := eval(r, p, sets); ok {
			return v
		}
	}
	return expr.VerdictDrop // chain policy
}

func labGateway() Gateway {
	g := Gateway{
		Zones: []Zone{{Name: "postes", Iface: "eth1", Ranges: []string{"10.66.1.0/24"}}, {Name: "serveurs", Iface: "eth2", Ranges: []string{"10.66.0.0/24"}},
			{Name: "admin", Iface: "eth3", Ranges: []string{"10.66.9.0/24"}}},
		GHOST: []string{"10.66.9.10"}, Reputation: []string{"203.0.113.0/24"}, SSHPerMinute: 10,
	}
	g.Rules = StandardRules("postes", "serveurs", "admin", []string{"10.66.0.25"})
	return g
}

const newState = expr.CtStateBitNEW

// TestGatewayBlocksWithoutCuttingGHOST is E6's end criterion, evaluated on
// the generated rules: a forbidden flow between the two lab zones is
// blocked, GHOST keeps its access, allowed flows pass.
func TestGatewayBlocksWithoutCuttingGHOST(t *testing.T) {
	g := labGateway()
	post, srv := netip.MustParseAddr("10.66.1.50"), netip.MustParseAddr("10.66.0.20")
	if v := decide(t, g, packet{iif: "eth1", oif: "eth2", src: post, dst: srv, proto: unix.IPPROTO_TCP, dport: 5432, state: newState}); v != expr.VerdictDrop {
		t.Fatal("workstation reached the database")
	}
	if v := decide(t, g, packet{iif: "eth1", oif: "eth2", src: post, dst: srv, proto: unix.IPPROTO_TCP, dport: 443, state: newState}); v != expr.VerdictAccept {
		t.Fatal("web refused")
	}
	if v := decide(t, g, packet{iif: "eth1", oif: "eth2", src: post, dst: srv, proto: unix.IPPROTO_TCP, dport: 3389, state: newState}); v != expr.VerdictDrop {
		t.Fatal("direct RDP allowed")
	}
	ghost := netip.MustParseAddr("10.66.9.10")
	for _, port := range []uint16{22, 5432, 3389, 9999} {
		if v := decide(t, g, packet{iif: "eth3", oif: "eth2", src: ghost, dst: srv, proto: unix.IPPROTO_TCP, dport: port, state: newState}); v != expr.VerdictAccept {
			t.Fatalf("GHOST cut off on port %d", port)
		}
		if v := decide(t, g, packet{iif: "eth2", oif: "eth3", src: srv, dst: ghost, proto: unix.IPPROTO_TCP, dport: port, state: newState}); v != expr.VerdictAccept {
			t.Fatalf("answers to GHOST cut off on port %d", port)
		}
	}
	// Even a plan that forbids everything keeps GHOST.
	g2 := g
	g2.Rules = []GatewayRule{{ID: "all", From: "admin", To: "serveurs", Proto: "any", Action: "drop", Basis: BasisAdmin, Explain: "tout refuser"}}
	if v := decide(t, g2, packet{iif: "eth3", oif: "eth2", src: ghost, dst: srv, proto: unix.IPPROTO_TCP, dport: 22, state: newState}); v != expr.VerdictAccept {
		t.Fatal("GHOST cut off by a drop-all rule")
	}
	// Reputation: dropped both ways.
	bad := netip.MustParseAddr("203.0.113.7")
	if v := decide(t, g, packet{iif: "eth1", oif: "eth2", src: bad, dst: srv, proto: unix.IPPROTO_TCP, dport: 443, state: newState}); v != expr.VerdictDrop {
		t.Fatal("malicious source allowed")
	}
	// Established traffic passes.
	if v := decide(t, g, packet{iif: "eth2", oif: "eth1", src: srv, dst: post, proto: unix.IPPROTO_TCP, dport: 51000, state: expr.CtStateBitESTABLISHED}); v != expr.VerdictAccept {
		t.Fatal("established refused")
	}
	if !strings.Contains(g.Render(), "bases de données non joignables depuis les postes") {
		t.Fatal(g.Render())
	}
}

func TestGatewayCheckAndPolicy(t *testing.T) {
	g := labGateway()
	g.GHOST = nil
	if g.Check() == nil {
		t.Fatal("gateway without GHOST accepted")
	}
	g = labGateway()
	g.Rules[0].Explain = ""
	if g.Check() == nil {
		t.Fatal("rule without explanation accepted")
	}
	p := DefaultPolicy("gw", false)
	p.Gateway = &g
	if _, err := Build(p, NewBans(10)); err == nil {
		t.Fatal("policy with a bad gateway compiled")
	}
	g = labGateway()
	p.Gateway = &g
	if _, err := Build(p, NewBans(10)); err != nil {
		t.Fatal(err)
	}
	els := repElements([]string{"203.0.113.0/24", "2001:db8::/32"}, false)
	if len(els) != 2 || !els[1].IntervalEnd || net.IP(els[1].Key).String() != "203.0.114.0" {
		t.Fatalf("%+v", els)
	}
}

func TestLearnProposes(t *testing.T) {
	g := labGateway()
	now := time.Now()
	var fl []Flow
	for i := 0; i < 5; i++ {
		fl = append(fl, Flow{Time: now, Src: "10.66.1.5" + string(rune('0'+i)), Dst: "10.66.0.30", Proto: "tcp", Port: 8080})
		fl = append(fl, Flow{Time: now, Src: "10.66.1.60", Dst: "10.66.0.20", Proto: "tcp", Port: 443}) // already allowed
	}
	ps := LearnFlows(g, fl, 3)
	if len(ps) != 1 || ps[0].Rule.Ports[0] != 8080 || ps[0].Rule.Basis != BasisLearned || ps[0].Sources != 5 {
		t.Fatalf("%+v", ps)
	}
}

func dnsQuery(name string) []byte {
	b := []byte{0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0}
	for _, l := range strings.Split(name, ".") {
		b = append(b, byte(len(l)))
		b = append(b, l...)
	}
	return append(b, 0, 0, 1, 0, 1)
}

func TestDNSFilter(t *testing.T) {
	f := &DNSFilter{Blocked: ParseBlocklist("# list\n0.0.0.0 evil.example\nbad.test\n"), MaxDistinct: 20}
	for _, c := range []struct {
		name, rule string
	}{
		{"www.evil.example", "blocklist"}, {"bad.test", "blocklist"},
		{strings.Repeat("a", 60) + ".t.example", "tunnel-label"},
		{"x7f3k9q2m8z1v4b6n0c5x8d2w4e6r1t3.t.example", "tunnel-entropy"},
		{"www.example.org", ""},
	} {
		d := f.Decide(c.name)
		if d.Rule != c.rule || d.Allow != (c.rule == "") {
			t.Errorf("%s: %+v", c.name, d)
		}
	}
	var last DNSDecision
	for i := 0; i < 25; i++ {
		last = f.Decide("h" + string(rune('a'+i)) + ".exfil.example")
	}
	if last.Rule != "tunnel-volume" {
		t.Fatalf("%+v", last)
	}
	name, err := QueryName(dnsQuery("www.example.org"))
	if err != nil || name != "www.example.org" {
		t.Fatal(name, err)
	}
	if _, err := QueryName([]byte{1, 2, 3}); err == nil {
		t.Fatal("short message accepted")
	}
	// The proxy: blocked names get REFUSED, others are forwarded.
	up, _ := net.ListenPacket("udp", "127.0.0.1:0")
	defer up.Close()
	go func() {
		buf := make([]byte, 512)
		for {
			n, a, err := up.ReadFrom(buf)
			if err != nil {
				return
			}
			r := append([]byte(nil), buf[:n]...)
			r[2] |= 0x80
			up.WriteTo(r, a)
		}
	}()
	pc, _ := net.ListenPacket("udp", "127.0.0.1:0")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go (&DNSProxy{Filter: f, Upstream: up.LocalAddr().String()}).Serve(ctx, pc)
	cl, _ := net.Dial("udp", pc.LocalAddr().String())
	defer cl.Close()
	ask := func(n string) byte {
		cl.SetDeadline(time.Now().Add(2 * time.Second))
		cl.Write(dnsQuery(n))
		b := make([]byte, 512)
		k, err := cl.Read(b)
		if err != nil || k < 4 {
			t.Fatalf("%s: %v", n, err)
		}
		return b[3] & 0x0F
	}
	if ask("www.evil.example") != 5 || ask("www.example.org") != 0 {
		t.Fatal("proxy verdicts")
	}
}

// TestGatewayLive applies the table in a throw-away network namespace
// (GHOST_NFT_NETNS=1, run as: unshare -n go test -run TestGatewayLive).
func TestGatewayLive(t *testing.T) {
	if os.Getenv("GHOST_NFT_NETNS") != "1" {
		t.Skip("run in a disposable network namespace with GHOST_NFT_NETNS=1")
	}
	g := labGateway()
	if err := g.Apply(); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command("nft", "list", "table", "inet", nftGatewayTable).CombinedOutput()
	if err != nil {
		t.Fatalf("%v %s", err, out)
	}
	s := string(out)
	for _, want := range []string{"hook forward", "policy drop", "set reputation4", "203.0.113.0/24", "10.66.9.10", "dport 5432 drop"} {
		if !strings.Contains(s, want) {
			t.Errorf("missing %q in:\n%s", want, s)
		}
	}
	if err := RemoveGateway(); err != nil {
		t.Fatal(err)
	}
}
