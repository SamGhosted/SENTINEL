// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

//go:build linux

package apicu

import (
	"net/netip"

	"github.com/google/nftables"
	"github.com/google/nftables/binaryutil"
	"github.com/google/nftables/expr"
	"golang.org/x/sys/unix"
)

func ifaceMatch(key expr.MetaKey, name string) []expr.Any {
	return []expr.Any{&expr.Meta{Key: key, Register: 1}, &expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: ifname(name)}}
}

func protoMatch(proto byte) []expr.Any {
	return []expr.Any{&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1}, &expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{proto}}}
}

func verdict(k expr.VerdictKind) []expr.Any { return []expr.Any{&expr.Verdict{Kind: k}} }

func join(parts ...[]expr.Any) []expr.Any {
	var out []expr.Any
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

// newConn matches a connection's first packet (ct state new).
func newConn() []expr.Any {
	return []expr.Any{
		&expr.Ct{Register: 1, Key: expr.CtKeySTATE},
		&expr.Bitwise{SourceRegister: 1, DestRegister: 1, Len: 4, Mask: binaryutil.NativeEndian.PutUint32(expr.CtStateBitNEW), Xor: binaryutil.NativeEndian.PutUint32(0)},
		&expr.Cmp{Op: expr.CmpOpNeq, Register: 1, Data: binaryutil.NativeEndian.PutUint32(0)},
	}
}

// ForwardRules returns the forward chain (exposed for tests and review),
// in order: established, GHOST, reputation, SSH, the plan's rules.
func (g Gateway) ForwardRules() ([][]expr.Any, error) {
	if err := g.Check(); err != nil {
		return nil, err
	}
	var out [][]expr.Any
	out = append(out, acceptEstablished())
	ghost, _ := parseAddrs(g.GHOST)
	for _, p := range ghost {
		out = append(out, accept(addrMatch(p, true)), accept(addrMatch(p, false)))
	}
	if len(g.Reputation) > 0 {
		for _, fam := range []string{"4", "6"} {
			for _, src := range []bool{true, false} {
				out = append(out, join(repLookup(fam, src), verdict(expr.VerdictDrop)))
			}
		}
	}
	if len(g.SSHAllow) > 0 {
		allow, _ := parseAddrs(g.SSHAllow)
		for _, p := range allow {
			out = append(out, join(addrMatch(p, true), portMatch(unix.IPPROTO_TCP, 22), newConn(), sshLimit(g.SSHPerMinute), verdict(expr.VerdictAccept)))
		}
		out = append(out, join(portMatch(unix.IPPROTO_TCP, 22), verdict(expr.VerdictDrop)))
	} else if g.SSHPerMinute > 0 {
		// Over the bound: dropped; under it, the plan's rules decide.
		out = append(out, join(portMatch(unix.IPPROTO_TCP, 22), newConn(), []expr.Any{&expr.Limit{Type: expr.LimitTypePkts, Rate: uint64(g.SSHPerMinute), Unit: expr.LimitTimeMinute, Over: true, Burst: g.SSHPerMinute}}, verdict(expr.VerdictDrop)))
	}
	for _, r := range g.Rules {
		from, to := g.zone(r.From), g.zone(r.To)
		srcs, _ := parseAddrs(r.Sources)
		if len(srcs) == 0 {
			srcs = []netip.Prefix{{}}
		}
		for _, s := range srcs {
			base := join(ifaceMatch(expr.MetaKeyIIFNAME, from.Iface), ifaceMatch(expr.MetaKeyOIFNAME, to.Iface))
			if s.IsValid() {
				base = join(base, addrMatch(s, true))
			}
			v := expr.VerdictAccept
			if r.Action == "drop" {
				v = expr.VerdictDrop
			}
			switch {
			case r.Proto == "any":
				out = append(out, join(base, verdict(v)))
			case r.Proto == "icmp":
				out = append(out, join(base, protoMatch(unix.IPPROTO_ICMP), verdict(v)), join(base, protoMatch(unix.IPPROTO_ICMPV6), verdict(v)))
			case len(r.Ports) == 0:
				p := byte(unix.IPPROTO_TCP)
				if r.Proto == "udp" {
					p = unix.IPPROTO_UDP
				}
				out = append(out, join(base, protoMatch(p), verdict(v)))
			default:
				p := byte(unix.IPPROTO_TCP)
				if r.Proto == "udp" {
					p = unix.IPPROTO_UDP
				}
				for _, port := range r.Ports {
					out = append(out, join(base, portMatch(p, port), verdict(v)))
				}
			}
		}
	}
	return out, nil
}

func sshLimit(perMinute uint32) []expr.Any {
	if perMinute == 0 {
		return nil
	}
	return []expr.Any{&expr.Limit{Type: expr.LimitTypePkts, Rate: uint64(perMinute), Unit: expr.LimitTimeMinute, Burst: perMinute}}
}

func repSetName(fam string) string { return "reputation" + fam }

// repLookup matches the source (or destination) address in the reputation set.
func repLookup(fam string, src bool) []expr.Any {
	var family byte = unix.NFPROTO_IPV4
	off, size := uint32(16), uint32(4)
	if src {
		off = 12
	}
	if fam == "6" {
		family, size, off = unix.NFPROTO_IPV6, 16, 24
		if src {
			off = 8
		}
	}
	return []expr.Any{
		&expr.Meta{Key: expr.MetaKeyNFPROTO, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{family}},
		&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseNetworkHeader, Offset: off, Len: size},
		&expr.Lookup{SourceRegister: 1, SetName: repSetName(fam)},
	}
}

// repElements are the interval elements of a reputation set.
func repElements(list []string, v6 bool) []nftables.SetElement {
	ps, _ := parseAddrs(list)
	var out []nftables.SetElement
	for _, p := range ps {
		if p.Addr().Is6() != v6 || p.Addr().Is4In6() {
			continue
		}
		start := p.Masked().Addr()
		end := lastAddr(p).Next()
		out = append(out, nftables.SetElement{Key: start.AsSlice()})
		if end.IsValid() {
			out = append(out, nftables.SetElement{Key: end.AsSlice(), IntervalEnd: true})
		}
	}
	return out
}

func lastAddr(p netip.Prefix) netip.Addr {
	b := p.Masked().Addr().AsSlice()
	for i := p.Bits(); i < len(b)*8; i++ {
		b[i/8] |= 0x80 >> (i % 8)
	}
	a, _ := netip.AddrFromSlice(b)
	return a
}

// Apply replaces the gateway table atomically (one netlink batch). Needs
// CAP_NET_ADMIN on the gateway machine.
func (g Gateway) Apply() error {
	rules, err := g.ForwardRules()
	if err != nil {
		return err
	}
	c, err := nftables.New()
	if err != nil {
		return err
	}
	t := &nftables.Table{Family: nftables.TableFamilyINet, Name: nftGatewayTable}
	c.AddTable(t)
	c.DelTable(t)
	t = c.AddTable(t)
	drop := nftables.ChainPolicyDrop
	fw := c.AddChain(&nftables.Chain{Name: "forward", Table: t, Type: nftables.ChainTypeFilter, Hooknum: nftables.ChainHookForward, Priority: nftables.ChainPriorityFilter, Policy: &drop})
	if len(g.Reputation) > 0 {
		for _, fam := range []string{"4", "6"} {
			kt := nftables.TypeIPAddr
			if fam == "6" {
				kt = nftables.TypeIP6Addr
			}
			s := &nftables.Set{Table: t, Name: repSetName(fam), KeyType: kt, Interval: true}
			if err := c.AddSet(s, repElements(g.Reputation, fam == "6")); err != nil {
				return err
			}
		}
	}
	for _, e := range rules {
		c.AddRule(&nftables.Rule{Table: t, Chain: fw, Exprs: e})
	}
	return c.Flush()
}

// RemoveGateway deletes the gateway table (forwarding back to the
// machine's own rules).
func RemoveGateway() error {
	c, err := nftables.New()
	if err != nil {
		return err
	}
	c.DelTable(&nftables.Table{Family: nftables.TableFamilyINet, Name: nftGatewayTable})
	return c.Flush()
}
